package web

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/exploit"
	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
)

// TestPerfProposals times the proposals area on a fleet that pw-scalegen built with its proposal
// history (the default of -proposal-rounds): the list in every sort, the pages, the pages of the
// biggest proposals, /approvals, and the approve action while Semaphore answers slowly.
//
// It needs PW_PERF=1 and PW_SCALE_DB, the path of a COPY of the database (the approve requests
// write). Limits (the test fails above them): list and detail p95 under 1 s, approve under 2 s.
// PW_PERF_N is the number of timed requests per path (default 10), PW_PERF_SEM_DELAY the answer
// time of the fake Semaphore (default 4s; it must be longer than the second the approve request
// waits for the task start, or the slow path is not tested).
func TestPerfProposals(t *testing.T) {
	path := os.Getenv("PW_SCALE_DB")
	if os.Getenv("PW_PERF") == "" || path == "" {
		t.Skip("set PW_PERF=1 and PW_SCALE_DB (a copy of a pw-scalegen database)")
	}
	n := 10
	if v, err := strconv.Atoi(os.Getenv("PW_PERF_N")); err == nil && v > 0 {
		n = v
	}
	delay := 4 * time.Second
	if d, err := time.ParseDuration(os.Getenv("PW_PERF_SEM_DELAY")); err == nil {
		delay = d
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	e := perfProposalsServer(t, st, delay)
	ctx := context.Background()
	ps, err := st.ListProposals(ctx, 1000000)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 50 {
		t.Fatalf("only %d proposals: build the database with pw-scalegen (proposal history on)", len(ps))
	}
	// the biggest proposals of every kind, and the open ones that can be approved
	sort.Slice(ps, func(i, j int) bool { return len(ps[i].Targets) > len(ps[j].Targets) })
	var big, open []int64
	for _, p := range ps {
		if len(big) < 4 {
			big = append(big, p.ID)
		}
		if p.State == store.StateOpen && len(open) < 3 {
			open = append(open, p.ID)
		}
	}
	paths := []string{"/proposals", "/approvals", "/confirmations", "/proposals?per=100", "/proposals?per=100&page=3", "/proposals?page=2"}
	for _, c := range []string{"state", "host", "id", "updated", "fix", "cves", "tier", "template"} {
		paths = append(paths, "/proposals?sort="+c, "/proposals?sort="+c+"&desc=1")
	}
	for _, id := range big {
		paths = append(paths, store.ProposalPath(id))
	}
	adm := hdr("a@x", "patchsight-admin")
	var b strings.Builder
	var worst time.Duration
	for _, p := range paths {
		do(e, "GET", p, adm, nil)
		ds := make([]time.Duration, 0, n)
		code := 0
		for i := 0; i < n; i++ {
			s := time.Now()
			code = do(e, "GET", p, adm, nil).Code
			ds = append(ds, time.Since(s))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		p95 := ds[(n*95+99)/100-1]
		worst = max(worst, p95)
		fmt.Fprintf(&b, "p50 %7s p95 %7s %d %s\n", ds[n/2].Round(100*time.Microsecond), p95.Round(100*time.Microsecond), code, p)
		if code != 200 {
			t.Errorf("%s: status %d", p, code)
		}
		if p95 > time.Second {
			t.Errorf("%s: p95 %v is over 1s", p, p95)
		}
	}
	// the background ranking of every open proposal (what the refresher does when the inventory
	// changed): it must finish in a few seconds, and the list must stay fast while it runs
	if err := st.BumpRankEpochForTest(ctx); err != nil {
		t.Fatal(err)
	}
	rs := time.Now()
	ranked := make(chan error, 1)
	go func() { ranked <- proprank.Ensure(ctx, st, e.srv.rank, 0) }()
	var during []time.Duration
	for running := true; running; {
		select {
		case err := <-ranked:
			if err != nil {
				t.Fatal(err)
			}
			running = false
		default:
			s := time.Now()
			do(e, "GET", "/proposals?sort=state", adm, nil)
			during = append(during, time.Since(s))
		}
	}
	sort.Slice(during, func(i, j int) bool { return during[i] < during[j] })
	fmt.Fprintf(&b, "ranking run %v; %d list requests during it, slowest %v\n", time.Since(rs).Round(time.Millisecond), len(during), during[max(len(during)-1, 0):])
	if len(during) > 0 && during[len(during)-1] > time.Second {
		t.Errorf("a list request took %v while the ranking ran", during[len(during)-1])
	}
	// the approve action: Semaphore answers after delay, the request must not wait for it
	c, csrf := loginAs(t, e, "a@x")
	for _, id := range open {
		s := time.Now()
		w := do(e, "POST", fmt.Sprintf("/proposals/%d/approve", id), withOrigin(adm), url.Values{"csrf_token": {csrf}}, c)
		d := time.Since(s)
		fmt.Fprintf(&b, "POST approve %7s %d /proposals/%d/approve (Semaphore answers after %v)\n", d.Round(time.Millisecond), w.Code, id, delay)
		if w.Code != http.StatusSeeOther && w.Code != http.StatusUnprocessableEntity {
			t.Errorf("approve %d: status %d %s", id, w.Code, w.Body)
		}
		if d > 2*time.Second {
			t.Errorf("approve %d took %v, limit 2s", id, d)
		}
		if w.Code == http.StatusSeeOther {
			// the page right after the approve must load at once, with the proposal as "approved" or "started"
			s = time.Now()
			if pw := do(e, "GET", store.ProposalPath(id), adm, nil); pw.Code != 200 || time.Since(s) > time.Second {
				t.Errorf("proposal page after approve: %d in %v", pw.Code, time.Since(s))
			}
		}
	}
	// the slow starts finish in the background and are recorded
	if len(open) > 0 {
		deadline := time.Now().Add(delay*time.Duration(len(open)) + 10*time.Second)
		for time.Now().Before(deadline) {
			pending := 0
			for _, id := range open {
				if p, _, _, _ := st.GetProposal(ctx, id); p.State == store.StateApproved {
					pending++
				}
			}
			if pending == 0 {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	t.Logf("\n%s", b.String())
}

// loginAs is login for any user: it returns the session cookie and the CSRF token of user.
func loginAs(t *testing.T, e *env, user string) (*http.Cookie, string) {
	t.Helper()
	w := do(e, "GET", "/proposals", hdr(user, "patchsight-admin"), nil)
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			return k, e.srv.csrfToken(k.Value, user)
		}
	}
	t.Fatal("no session cookie")
	return nil, ""
}

// perfProposalsServer is a server like the program's with the features of a production install
// that the proposals area touches: stored ranking with the background refresher (never run here, so
// no request ranks), the ranking data note (exposure file, feeds), Semaphore approvals against a fake
// that answers after delay (or never, with a negative delay).
func perfProposalsServer(t *testing.T, st *store.Store, delay time.Duration) *env {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay < 0 {
			<-r.Context().Done()
			return
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		if r.Method == http.MethodPost {
			w.Header().Set("X-Semaphore-Task-Id", "42")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates:  map[string]semaphore.Template{"os_update": {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}}},
		HostExists: st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 1000})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rp := perfPool(t, st)
	rp.SetPageMemo(2 * time.Minute) // as in cmd/patchsight
	exp := filepath.Join(t.TempDir(), "exposure.toml")
	if err := os.WriteFile(exp, []byte("version = 1\ngenerated = \""+time.Now().UTC().Format(time.RFC3339)+"\"\n[hosts]\n\"host0000.example.org\" = \"dmz\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prov := &exploit.Provider{Store: rp, KEVOn: true, EPSSOn: true, Refresh: 24 * time.Hour, Exposure: exploit.NewExposure(exp, log)}
	srv, err := New(Options{Assets: true, History: true, Crypto: true, Firmware: true, Store: st, ReadStore: rp, Runner: runner, Log: log,
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: true,
		Rank: prov, RankStatus: prov.Status, RankBackground: &proprank.Refresher{Store: st}})
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, h: srv.Handler(), st: st}
}
