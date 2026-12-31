package web

import (
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"patchsight/internal/proprank"
	"patchsight/internal/store"
)

// gateSource is a proprank.Source that blocks every call until gate is closed:
// a ranking run that uses it stays busy (like a long re-rank in a deployment).
type gateSource struct {
	sig  proprank.Signals
	gate chan struct{}
}

func (g gateSource) Signals(ctx context.Context, _, _ []string) (proprank.Signals, error) {
	select {
	case <-g.gate:
		return g.sig, nil
	case <-ctx.Done():
		return proprank.Signals{}, ctx.Err()
	}
}

type pageRow struct {
	id      int64
	pending bool
}

var proposalRowRe = regexp.MustCompile(`(?s)<tr><td class="nw state-[^"]*">.*?</tr>`)
var proposalIDRe = regexp.MustCompile(`href="/proposals/(\d+)"`)

// proposalRows reads the rows of the /proposals page in order.
func proposalRows(body string) []pageRow {
	var out []pageRow
	for _, tr := range proposalRowRe.FindAllString(body, -1) {
		m := proposalIDRe.FindStringSubmatch(tr)
		if m == nil {
			continue
		}
		id, _ := strconv.ParseInt(m[1], 10, 64)
		out = append(out, pageRow{id: id, pending: strings.Contains(tr, "ranking pending")})
	}
	return out
}

func rowIDs(rs []pageRow) []int64 {
	out := make([]int64, len(rs))
	for i, r := range rs {
		out[i] = r.id
	}
	return out
}

// getWithin runs GET path and fails the test when it takes longer than d (the
// old code ranked inside the request and waited for the ranking run).
func getWithin(t *testing.T, e *leakEnv, path string, d time.Duration) string {
	t.Helper()
	done := make(chan string, 1)
	start := time.Now()
	go func() {
		w := do(e.env, "GET", path, uGViewer, nil)
		if w.Code != 200 {
			done <- "status " + strconv.Itoa(w.Code)
			return
		}
		done <- w.Body.String()
	}()
	select {
	case body := <-done:
		if strings.HasPrefix(body, "status ") {
			t.Fatalf("GET %s: %s", path, body)
		}
		if took := time.Since(start); took > d {
			t.Fatalf("GET %s took %v", path, took)
		}
		return body
	case <-time.After(d):
		t.Fatalf("GET %s did not answer within %v: it waits for the ranking run", path, d)
	}
	return ""
}

// While a ranking run is busy (the inputs changed and a proposal lost its rank),
// GET /proposals, the proposal page and MCP list_proposals answer at once from
// the stored ranks: the order is the old one, the proposal without a rank is
// listed after the ranked ones as "ranking pending", and the note tells that the
// order is outdated. After the run the page shows the full new order.
func TestProposalsPageDoesNotWaitForRanking(t *testing.T) {
	ctx := context.Background()
	e := newLeakEnv(t)
	// the old ranking: no KEV, no exposure data
	if err := proprank.Ensure(ctx, e.st, proprank.Source(fixedSource{}), 0); err != nil {
		t.Fatal(err)
	}
	old := proposalRows(do(e.env, "GET", "/proposals", uGViewer, nil).Body.String())
	if len(old) != len(leakHosts) {
		t.Fatalf("old page: %v", old)
	}
	// new inputs: alpha-web is the only exposed host and every host has a KEV CVE,
	// so alpha-web moves to the top
	exp := map[string]string{}
	for _, h := range leakHosts {
		exp[h.name] = "mgmt"
	}
	exp["alpha-web"] = "internet"
	gate := make(chan struct{})
	newSrc := gateSource{sig: proprank.Signals{KEVState: proprank.FeedOK, KEVDate: "2026-12-01", KEV: map[string]bool{"CVE-2026-1000": true},
		EPSSState: proprank.FeedOff, ExposureOn: true, ExposureGenerated: "2026-12-01T00:00:00Z", Exposure: exp}, gate: gate}
	if err := e.st.BumpRankEpochForTest(ctx); err != nil {
		t.Fatal(err)
	}
	// the first proposal of the old order gets a new finding: its rank row is dropped
	firstHost := ""
	for h, id := range e.proposal {
		if id == old[0].id {
			firstHost = h
		}
	}
	if err := e.st.SaveScan(ctx, firstHost, "h2", "db", []store.Finding{
		{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-1000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "shared"},
		{Pkg: "otherpkg", Installed: "1", VulnID: "CVE-2026-2000", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed", Title: "other side"},
		{Pkg: "zlib", Installed: "1", VulnID: "CVE-2026-4000", Severity: "MEDIUM", FixedVersion: "2", Status: "fixed", Title: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SyncProposals(ctx, firstHost, ""); err != nil {
		t.Fatal(err)
	}

	e.srv.rank = newSrc
	bg := &proprank.Refresher{Store: e.st, Source: newSrc, Every: time.Hour, Settle: 10 * time.Millisecond}
	e.srv.rankBG = bg
	runCtx, cancel := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { bg.Run(runCtx); close(ran) }()
	t.Cleanup(func() { cancel(); <-ran })
	// the run is now busy (blocked in the source) and holds the ranking lock

	body := getWithin(t, e, "/proposals", 3*time.Second)
	rows := proposalRows(body)
	if len(rows) != len(leakHosts) {
		t.Fatalf("busy page: %v", rows)
	}
	if !strings.Contains(body, "Ranking update pending; order from ") && !strings.Contains(body, "Ranking update running; order from ") {
		t.Errorf("no outdated note: %.600s", body)
	}
	// the ranked ones keep the old order, the changed proposal is pending and last
	last := rows[len(rows)-1]
	if !last.pending || slices.ContainsFunc(rows[:len(rows)-1], func(r pageRow) bool { return r.pending }) {
		t.Errorf("pending row not last or not marked: %+v", rows)
	}
	var oldRanked []int64
	for _, r := range old {
		if r.id != old[0].id {
			oldRanked = append(oldRanked, r.id)
		}
	}
	if !slices.Equal(rowIDs(rows[:len(rows)-1]), oldRanked) {
		t.Errorf("ranked rows %v, want the old order %v", rowIDs(rows[:len(rows)-1]), oldRanked)
	}
	pb := getWithin(t, e, "/proposals/"+strconv.FormatInt(last.id, 10), 3*time.Second)
	if !strings.Contains(pb, "Ranking pending") {
		t.Errorf("proposal page of the pending proposal: no pending reason")
	}
	mcpDone := make(chan int, 1)
	go func() {
		st, _ := e.mcpCall(t, uGViewer, "list_proposals", map[string]any{})
		mcpDone <- st
	}()
	select {
	case st := <-mcpDone:
		if st != 200 {
			t.Errorf("mcp list_proposals: %d", st)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mcp list_proposals waits for the ranking run")
	}

	// the ranking run ends: the page shows the new order, no note, nothing pending
	close(gate)
	deadline := time.Now().Add(15 * time.Second)
	for {
		body = getWithin(t, e, "/proposals", 3*time.Second)
		rows = proposalRows(body)
		if !strings.Contains(body, "Ranking update") && !slices.ContainsFunc(rows, func(r pageRow) bool { return r.pending }) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background ranking did not finish: %+v %.400s", rows, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	want, _, err := proprank.Page(ctx, e.st, newSrc, nil, store.AllScope, true, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := make([]int64, len(want))
	for i, it := range want {
		wantIDs[i] = it.ID
	}
	if !slices.Equal(rowIDs(rows), wantIDs) {
		t.Errorf("order after the run %v, want %v", rowIDs(rows), wantIDs)
	}
	if rows[0].id != e.proposal["alpha-web"] {
		t.Errorf("the new inputs did not reach the order: first %d, alpha-web %d", rows[0].id, e.proposal["alpha-web"])
	}
}

// Inventory refreshes bump the epoch (and wake the background ranking) while
// many requests read the proposals: no deadlock, no data race (run with -race),
// every request answers, and in the end the stored order is the fresh one.
func TestProposalsBackgroundRankingConcurrent(t *testing.T) {
	ctx := context.Background()
	e := newLeakEnv(t)
	src := fixedSource{proprank.Signals{KEVState: proprank.FeedOK, KEVDate: "2026-12-01", KEV: map[string]bool{"CVE-2026-2000": true}, EPSSState: proprank.FeedOff}}
	e.srv.rank = src
	bg := &proprank.Refresher{Store: e.st, Source: src, Every: 5 * time.Millisecond, Settle: time.Millisecond}
	e.srv.rankBG = bg
	e.st.SetRankChangedHook(bg.Kick)
	t.Cleanup(func() { e.st.SetRankChangedHook(nil) })
	runCtx, cancel := context.WithCancel(ctx)
	ran := make(chan struct{})
	go func() { bg.Run(runCtx); close(ran) }()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				path := "/proposals"
				if i%2 == 1 {
					path = "/proposals/" + strconv.FormatInt(e.proposal["bravo-db"], 10)
				}
				if w := do(e.env, "GET", path, uGViewer, nil); w.Code != 200 {
					select {
					case errs <- path + ": " + strconv.Itoa(w.Code):
					default:
					}
				}
			}
		}(i)
	}
	// the writer: inventory refreshes with changing apt candidates bump the epoch
	snaps := make([]store.HostSnapshot, 0, len(leakHosts))
	for i, h := range leakHosts {
		snaps = append(snaps, store.HostSnapshot{Name: h.name, ZabbixID: strconv.Itoa(i + 1), PackagesAt: time.Now(), TenantID: h.tenant, Ambiguous: h.ambiguous, IPs: []string{h.ip},
			Packages: leakPackages(h.tenant), Lang: leakLang(h.tenant), Containers: leakContainers(h.name, h.tenant), ContainersKnown: true, Origin: leakOrigins(h.tenant)})
	}
	for round := 0; round < 6; round++ {
		for i := range snaps {
			snaps[i].Upgradable = leakUpgradable(snaps[i].TenantID)
			if round%2 == 1 {
				snaps[i].Upgradable = nil
			}
		}
		if err := e.st.ReplaceSnapshot(ctx, snaps); err != nil {
			t.Fatal(err)
		}
		if err := e.st.BumpRankEpochForTest(ctx); err != nil {
			t.Fatal(err)
		}
		bg.Kick()
		time.Sleep(30 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	cancel()
	select {
	case <-ran:
	case <-time.After(10 * time.Second):
		t.Fatal("background ranking does not stop")
	}
	close(errs)
	for m := range errs {
		t.Error(m)
	}
	// one last run with the final data; then the page order is the fresh order
	if err := proprank.Ensure(ctx, e.st, src, 0); err != nil {
		t.Fatal(err)
	}
	st, err := proprank.StatusOf(ctx, e.st)
	if err != nil || st.Outdated || st.Running {
		t.Fatalf("status after the last run: %+v %v", st, err)
	}
	rows := proposalRows(do(e.env, "GET", "/proposals", uGViewer, nil).Body.String())
	want, _, err := proprank.Page(ctx, e.st, src, nil, store.AllScope, true, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantIDs := make([]int64, len(want))
	for i, it := range want {
		wantIDs[i] = it.ID
	}
	if !slices.Equal(rowIDs(rows), wantIDs) {
		t.Errorf("order %v, want %v", rowIDs(rows), wantIDs)
	}
}
