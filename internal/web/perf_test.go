package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/mcpapi"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/testsupport/perffix"
	"patchsight/internal/vuln"
	"patchsight/internal/vulncheck"
)

// perfLimit is the budget of every GET page on the 200-host fleet.
const perfLimit = time.Second

func perfServer(t *testing.T, st *store.Store) *env {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 100})
	srv, err := New(Options{Assets: true, History: true, Crypto: true, Firmware: true, Store: st, ReadStore: perfPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: true,
		Tenants: []TenantAccess{
			{ID: "t1", ViewerGroup: "pw-t1-viewer", AdminGroup: "pw-t1-admin"},
			{ID: "t2", ViewerGroup: "pw-t2-viewer", AdminGroup: "pw-t2-admin"},
			{ID: "t3", ViewerGroup: "pw-t3-viewer", AdminGroup: "pw-t3-admin"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	return &env{srv: srv, h: srv.Handler(), st: st}
}

// perfStore opens (or builds) the fixture database. PW_PERF_DB names a file that
// is reused between runs; without it the fleet is built in a temp dir.
// perfDBPath is the database file of the last perfStore call (for tests that seed rows directly).
var perfDBPath string

func perfStore(t *testing.T, cfg perffix.Config) (*store.Store, perffix.Fleet) {
	t.Helper()
	path := os.Getenv("PW_PERF_DB")
	if path == "" || cfg.Hosts != 200 {
		path = filepath.Join(t.TempDir(), "perf.db")
	}
	perfDBPath = path
	_, statErr := os.Stat(path)
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	start := time.Now()
	// the fixture is deterministic: Build returns the description even for a reused DB
	if statErr == nil {
		return st, describe(t, st)
	}
	if os.Getenv("PW_PERF_PARKED") != "" {
		// stress run: everything is built 60 days ago, so every finding without a fix is parked
		st.SetClock(func() time.Time { return time.Now().Add(-60 * 24 * time.Hour) })
	}
	fl, err := perffix.Build(context.Background(), st, cfg)
	if os.Getenv("PW_PERF_PARKED") != "" {
		// only then: SetClock makes the park cutoff exact, so no read is kept between requests (as in no real run)
		st.SetClock(time.Now)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture: %d hosts, %d packages, %d findings, %d image findings, %d proposals, built in %s",
		len(fl.Hosts), fl.Packages, fl.Findings, fl.ImgFinds, fl.Proposals, time.Since(start).Round(time.Second))
	return st, describe(t, st)
}

func describe(t *testing.T, st *store.Store) perffix.Fleet {
	t.Helper()
	ctx := context.Background()
	hs, err := st.ListHosts(ctx)
	if err != nil || len(hs) == 0 {
		t.Fatalf("reused fixture is empty: %v", err)
	}
	fl := perffix.Fleet{SampleHost: hs[3].Name, SampleImage: "registry.example.org/team0/app00"}
	// the CVE of the first finding of the sample host (shared with other hosts: it is a core package)
	if l, err := st.ListCombinedScoped(ctx, store.AllScope, store.CombinedFilter{FindingFilter: store.FindingFilter{Host: fl.SampleHost}, Location: store.LocHost}, 5); err == nil && len(l.Findings) > 0 {
		fl.SampleCVE = l.Findings[0].VulnID
	}
	for _, h := range hs {
		fl.Hosts = append(fl.Hosts, h.Name)
	}
	ps, _ := st.ListProposals(ctx, 100000)
	fl.Proposals = len(ps)
	if len(ps) > 0 {
		fl.SampleProposal = ps[0].ID
	}
	fl.SampleHostWithImages = hs[0].Name
	for _, h := range hs {
		d, ok, _ := st.GetHostScoped(ctx, store.AllScope, h.Name)
		if ok && len(d.ContainerViews) > 0 {
			fl.SampleHostWithImages = h.Name
			break
		}
	}
	return fl
}

type perfRow struct {
	name string
	d    time.Duration
	code int
	size int
}

func perfPaths(fl perffix.Fleet) []string {
	return append(perfPathsBase(fl), perfSortedPaths()...)
}

// perfSortedPaths are the sorted and searched /vulns paths: every key of both views, both
// directions, the first page and a deep page, and the text search with a sort and in both views.
func perfSortedPaths() []string {
	return append(sortedVulnPaths(), "/vulns?q=lib&sort=pkgs", "/vulns?q=lib&sort=vendor&dir=desc", "/vulns?q=lib&sort=hosts&dir=desc", "/vulns?view=findings&q=lib",
		"/vulns?view=findings&q=lib&sort=vex", "/vulns?view=findings&q=lib&sort=status&dir=desc", "/vulns?view=findings&q=lib&sort=seen", "/vulns?view=findings&q=openssl&sort=fix&page=3")
}

func perfPathsBase(fl perffix.Fleet) []string {
	h := fl.SampleHost
	return []string{
		"/", "/hosts", "/hosts?q=host01", "/hosts?state=actnow", "/hosts/" + h, "/hosts/" + fl.SampleHostWithImages,
		// the host sub-pages (hostpages.go)
		"/hosts/" + h + "/vulns", "/hosts/" + h + "/vulns?severity=HIGH&fix=available&sort=package&dir=desc&per=100&page=2", "/hosts/" + h + "/vulns?q=lib&status=all",
		"/hosts/" + fl.SampleHostWithImages + "/vulns", "/hosts/" + fl.SampleHostWithImages + "/vulns?source=container",
		"/hosts/" + h + "/software", "/hosts/" + h + "/software?origin=upgradable&sort=name", "/hosts/" + h + "/software?q=lib&sort=version&dir=desc&per=250",
		"/hosts/" + fl.SampleHostWithImages + "/software?origin=outside", "/hosts/" + fl.SampleHostWithImages + "/containers", "/hosts/" + h + "/containers",
		"/hosts/" + h + "/facts", "/hosts/" + h + "/history",
		"/vulns", "/vulns?severity=CRITICAL", "/vulns?q=openssl", "/vulns?q=lib", "/vulns?q=src00&severity=HIGH", "/vulns?q=" + fl.SampleCVE, "/vulns?host=" + h,
		"/vulns?severity=HIGH&vector=network&impact=code-exec", "/vulns?priority=now", "/vulns?kernel=inactive", "/vulns?fix=parked", "/vulns?fix=none", "/vulns?fix=parked&q=openssl", "/vulns?subnet=10.1.0.0/16",
		// every sort key of both /vulns tables, both directions
		"/vulns?sort=whynow", "/vulns?sort=whynow&dir=desc", "/vulns?sort=fix", "/vulns?sort=fix&dir=desc", "/vulns?sort=hosts", "/vulns?sort=id&dir=desc",
		"/vulns?view=findings&sort=attack", "/vulns?view=findings&sort=attack&dir=desc", "/vulns?view=findings&sort=package", "/vulns?view=findings&sort=seen&dir=desc",
		"/vulns?view=findings&sort=host&dir=desc",
		"/vulns?view=findings&sort=fix", "/vulns?view=findings&sort=fix&dir=desc", "/vulns?view=findings&sort=status", "/vulns?view=findings&sort=whynow", "/vulns?view=findings&sort=whynow&dir=desc", "/vulns?view=findings&sort=whynow&page=40", "/vulns?view=findings&sort=severity&q=lib",
		"/packages", "/packages?q=libpkg00", "/packages?q=openssl", "/packages?q=lib&kind=dpkg",
		"/containers", "/containers?q=app0", "/containers?host=" + fl.SampleHostWithImages,
		"/proposals", fmt.Sprintf("/proposals/%d", fl.SampleProposal),
		"/assets", "/approvals",
		"/cves/" + fl.SampleCVE,
		"/vulns/assess?cve=" + fl.SampleCVE, "/hosts/" + h + "/assess?cve=" + fl.SampleCVE,
		"/vulns/assess?cve=" + fl.SampleCVE + "&image=" + fl.SampleImage,
	}
}

// measure requests every path as a global admin and as a tenant viewer.
func measure(t *testing.T, e *env, fl perffix.Fleet) []perfRow {
	var rows []perfRow
	users := map[string]http.Header{"admin": hdr("a@x", "patchsight-admin"), "t1viewer": hdr("v@x", "pw-t1-viewer")}
	for _, u := range []string{"admin", "t1viewer"} {
		for _, p := range perfPaths(fl) {
			if only := os.Getenv("PW_PERF_ONLY"); only != "" && !strings.Contains(p, only) {
				continue
			}
			start := time.Now()
			w := do(e, "GET", p, users[u], nil)
			d := time.Since(start)
			rows = append(rows, perfRow{u + " " + p, d, w.Code, w.Body.Len()})
		}
	}
	return rows
}

// perfFixActions times the MCP tool list_fix_actions (first page and the whole
// list through the cursor) for the admin and a tenant scope.
func perfFixActions(t *testing.T, st *store.Store) []perfRow {
	t.Helper()
	var rows []perfRow
	for name, sc := range map[string]store.Scope{"all": store.AllScope, "t1": store.TenantScope("t1")} {
		sc := sc
		h, err := mcpapi.Handler(mcpapi.Options{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Identify: func(*http.Request) (mcpapi.Caller, int) { return mcpapi.Caller{Name: "perf", Scope: sc}, 0 }})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		defer srv.Close()
		call := func(args map[string]any) (out struct {
			Actions    []any
			NextCursor string
		}, d time.Duration) {
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "list_fix_actions", "arguments": args}})
			req, _ := http.NewRequest("POST", srv.URL+mcpapi.Path, bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			start := time.Now()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var r struct {
				Result struct {
					IsError           bool
					StructuredContent struct {
						Actions    []any  `json:"actions"`
						NextCursor string `json:"next_cursor"`
					} `json:"structuredContent"`
				}
			}
			b, _ := io.ReadAll(resp.Body)
			d = time.Since(start)
			if json.Unmarshal(b, &r) != nil || resp.StatusCode != 200 || r.Result.IsError {
				t.Fatalf("list_fix_actions %s: status %d: %.300s", name, resp.StatusCode, b)
			}
			out.Actions, out.NextCursor = r.Result.StructuredContent.Actions, r.Result.StructuredContent.NextCursor
			return out, d
		}
		first, d := call(map[string]any{"limit": 200, "bucket": []string{"do_now", "matters", "background"}})
		rows = append(rows, perfRow{"mcp list_fix_actions first page " + name, d, 200, 0})
		n, pages := len(first.Actions), 1
		for cur := first.NextCursor; cur != "" && pages < 400; pages++ {
			var page struct {
				Actions    []any
				NextCursor string
			}
			page, d = call(map[string]any{"limit": 200, "cursor": cur, "bucket": []string{"do_now", "matters", "background"}})
			rows = append(rows, perfRow{"mcp list_fix_actions cursor page " + name, d, 200, 0})
			n += len(page.Actions)
			cur = page.NextCursor
		}
		t.Logf("list_fix_actions %s: %d actions in %d pages", name, n, pages)
	}
	return rows
}

func TestPerfFleet200(t *testing.T) {
	if os.Getenv("PW_PERF") == "" {
		t.Skip("set PW_PERF=1 to build the 200-host fleet and time every page")
	}
	runPerf(t, perffix.Default())
}

// TestPerfSmallFleet is the always-on version on a small fleet; it catches the
// big regressions (a per-host query loop, a lost index) in a few seconds.
func TestPerfSmallFleet(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("short, or under the race detector: the limits are not checked and the fixture is slow")
	}
	runPerf(t, perffix.Small())
}

func runPerf(t *testing.T, cfg perffix.Config) {
	st, fl := perfStore(t, cfg)
	e := perfServer(t, st)
	limit := perfLimit
	if cfg.Hosts < 200 {
		limit = 500 * time.Millisecond
	}
	// warm up once (template parse, page cache), then measure
	do(e, "GET", "/hosts", hdr("a@x", "patchsight-admin"), nil)
	rows := measure(t, e, fl)
	// the MCP / chat bot path
	ctx := context.Background()
	var vrows []perfRow
	for _, sc := range []store.Scope{store.AllScope, store.TenantScope("t1")} {
		c := &vulncheck.Checker{Store: st, Scope: sc}
		start := time.Now()
		if err := c.Prepare(ctx); err != nil {
			t.Fatal(err)
		}
		vrows = append(vrows, perfRow{fmt.Sprintf("vulncheck.Prepare %v", sc.All), time.Since(start), 200, 0})
		start = time.Now()
		if _, err := c.CVE(ctx, fl.SampleCVE); err != nil {
			t.Fatal(err)
		}
		vrows = append(vrows, perfRow{fmt.Sprintf("vulncheck.CVE %v", sc.All), time.Since(start), 200, 0})
		start = time.Now()
		if _, err := c.Package(ctx, "openssl"); err != nil {
			t.Fatal(err)
		}
		vrows = append(vrows, perfRow{fmt.Sprintf("vulncheck.Package %v", sc.All), time.Since(start), 200, 0})
	}
	rows = append(rows, vrows...)
	rows = append(rows, perfFixActions(t, st)...)
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].d > rows[j].d })
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%8s  %3d  %8dB  %s\n", r.d.Round(time.Millisecond), r.code, r.size, r.name)
	}
	t.Logf("timings (slowest first):\n%s", b.String())
	if raceEnabled {
		return
	}
	for _, r := range rows {
		// a tenant viewer gets 404 for objects of other tenants; the admin sees every page
		if r.code != 200 && !(r.code == 404 && strings.HasPrefix(r.name, "t1viewer")) {
			t.Errorf("%s: status %d", r.name, r.code)
		}
		lim := limit
		if strings.Contains(r.name, "list_fix_actions first page") {
			lim = 2 * limit // computes the whole list of actions (about 0.9 s on a quiet machine, 1 s is the target); the cursor pages then come from a 30 s cache
		}
		if r.d > lim {
			t.Errorf("%s took %s, limit %s", r.name, r.d, lim)
		}
	}
}

// perfWarm opens every connection of the read pool before the requests, as the server does at start
// (the scale test sets it). A cold pool makes a page read in order.
var perfWarm bool

func perfPool(t *testing.T, st *store.Store) *store.Store {
	t.Helper()
	rp := testPool(t, st)
	if perfWarm {
		rp.WarmConns(context.Background())
	}
	return rp
}
