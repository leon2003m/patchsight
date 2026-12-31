package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// The leak fixture: tenant A (alpha-*), tenant B (bravo-*), one host with no
// tenant (orphan-x) and one ambiguous host (ambig-x). Every host has the same
// CVE in the same package name (the overlap); the B side and the unassigned
// hosts also have findings of their own.
type leakEnv struct {
	*env
	proposal map[string]int64 // host -> proposal id
}

var leakHosts = []struct {
	name, tenant, ip string
	ambiguous        bool
}{
	{"alpha-web", "a", "10.1.0.1", false},
	{"alpha-db", "a", "10.1.0.2", false},
	{"bravo-web", "b", "10.2.0.1", false},
	{"bravo-db", "b", "10.2.0.2", false},
	{"orphan-x", "", "10.9.0.1", false},
	{"ambig-x", "", "10.9.0.2", true},
}

// Users of the leak tests.
var (
	uAViewer = hdr("a-viewer@x", "pw-a-viewer,unrelated")
	uAAdmin  = hdr("a-admin@x", "pw-a-admin")
	uGViewer = hdr("g-viewer@x", "patchsight-viewer")
	uGAdmin  = hdr("g-admin@x", "patchsight-admin")
	uNobody  = hdr("nobody@x", "unrelated,pw-c-viewer")
)

func newLeakEnv(t *testing.T) *leakEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "leak.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetParkDays(30)
	var snaps []store.HostSnapshot
	for i, h := range leakHosts {
		snaps = append(snaps, store.HostSnapshot{
			Name: h.name, ZabbixID: strconv.Itoa(i + 1), PackagesAt: time.Now(), OS: inventory.OS{ID: "ubuntu", Version: "24.04", Pretty: "Ubuntu 24.04.5 LTS"}, TenantID: h.tenant, Ambiguous: h.ambiguous, IPs: []string{h.ip},
			Packages: leakPackages(h.tenant), Lang: leakLang(h.tenant),
			// apt offers the fixed versions, so the fixes count as clear
			Upgradable: leakUpgradable(h.tenant),
			Containers: leakContainers(h.name, h.tenant), ContainersKnown: true,
			Origin: leakOrigins(h.tenant),
		})
	}
	if err := st.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	proposal := map[string]int64{}
	for _, h := range leakHosts {
		fs := []store.Finding{{Pkg: "openssl", Installed: "1", VulnID: "CVE-2026-1000", Severity: "HIGH", FixedVersion: "2", Status: "fixed", Title: "shared"}}
		if h.tenant != "a" {
			// findings only the other tenants and the unassigned hosts have
			fs = append(fs,
				store.Finding{Pkg: "otherpkg", Installed: "1", VulnID: "CVE-2026-2000", Severity: "CRITICAL", FixedVersion: "2", Status: "fixed", Title: "other side"},
				store.Finding{Pkg: "otherpkg", Installed: "1", VulnID: "CVE-2026-2001", Severity: "LOW", Status: "affected", Title: "other side 2"})
		}
		st.SetClock(func() time.Time { return time.Now().Add(-60 * 24 * time.Hour) }) // the no-fix finding CVE-2026-2001 is parked
		err := st.SaveScan(ctx, h.name, "h", "db", fs)
		st.SetClock(time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SyncProposals(ctx, h.name, ""); err != nil {
			t.Fatal(err)
		}
	}
	ps, err := st.ListProposals(ctx, 100)
	if err != nil || len(ps) != len(leakHosts) {
		t.Fatalf("proposals: %v %d", err, len(ps))
	}
	for _, p := range ps {
		proposal[p.Host] = p.ID
	}
	// image findings: the shared image has a CVE on every host, the other side's image its own
	for repo, c := range map[string]struct{ digest, cve string }{
		leakSharedRepo: {leakDigest("c"), "CVE-2026-3000"}, leakOtherRepo: {leakDigest("b"), "CVE-2026-3001"}} {
		if err := st.SaveImageScan(ctx, c.digest, repo+"@"+c.digest, "db", 0, []store.Finding{
			{Pkg: "libz-" + c.cve, Installed: "1", VulnID: c.cve, Severity: "CRITICAL", Status: "affected", Title: "image " + c.cve}}); err != nil {
			t.Fatal(err)
		}
	}
	// approvals on both sides and the unassigned host (not linked to a proposal)
	for _, h := range []string{"alpha-web", "bravo-web", "orphan-x"} {
		if _, err := st.CreateApproval(ctx, "someone@x", h, "os_update", `{"host":"`+h+`"}`); err != nil {
			t.Fatal(err)
		}
	}
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Semaphore-Task-Id", "99")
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
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: true, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 100})
	// one external asset per tenant
	if err := st.SyncAssets(ctx, []store.AssetRow{
		{ID: "alpha-fw", TenantID: "a", Kind: "manual", Name: "Alpha firewall", CPEVendor: "alphavendor", CPEProduct: "fw", Version: "1.2.3", VersionSource: "config", Owner: "ops-a", ReviewDays: 90},
		{ID: "bravo-fw", TenantID: "b", Kind: "saas", Name: "Bravo firewall", CPEVendor: "bravovendor", CPEProduct: "fw", VersionSource: "none", Owner: "ops-b", ReviewDays: 90},
	}); err != nil {
		t.Fatal(err)
	}
	// one finding per asset; the other tenant's CVE and reason must never show
	for asset, f := range map[string]store.AssetFinding{
		"alpha-fw": {VulnID: "CVE-2026-7001", Source: "nvd", State: store.AssetAffected, Severity: "HIGH", Reason: "alpha reason"},
		"bravo-fw": {VulnID: "CVE-2026-7002", Source: "kev", State: store.AssetAssess, Severity: "UNKNOWN", KEV: true, Reason: "bravo-secret-reason"},
	} {
		f.AssetID = asset
		if err := st.ReplaceAssetFindings(ctx, asset, []store.AssetFinding{f}); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(Options{Assets: true, Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: true,
		Tenants: []TenantAccess{
			{ID: "a", ViewerGroup: "pw-a-viewer", AdminGroup: "pw-a-admin"},
			{ID: "b", ViewerGroup: "pw-b-viewer", AdminGroup: "pw-b-admin"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	srv.vulnDB = func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }
	return &leakEnv{env: &env{srv: srv, h: srv.Handler(), st: st}, proposal: proposal}
}

// concretePaths expands a route pattern into one path per object, so every
// route is requested for every host and every proposal. An unknown placeholder
// fails the test: a new kind of route must teach this test its objects.
func (e *leakEnv) concretePaths(t *testing.T, pattern string) []string {
	t.Helper()
	switch {
	case pattern == "/{$}":
		return []string{"/"}
	case strings.Contains(pattern, "{name}"):
		var out []string
		names := []string{"no-such-host"}
		for _, h := range leakHosts {
			names = append(names, h.name)
		}
		for _, n := range names {
			p := strings.ReplaceAll(pattern, "{name}", n)
			if strings.HasSuffix(pattern, "/assess") {
				// the assessment page takes the CVE as a query: one shared CVE and one
				// that only the other side has, and the same for the image findings
				out = append(out, p+"?cve=CVE-2026-1000", p+"?cve=CVE-2026-2000", p,
					p+"?cve=CVE-2026-3000&image="+leakSharedRepo, p+"?cve=CVE-2026-3001&image="+leakOtherRepo,
					p+"?cve=CVE-2026-3000&image="+leakOtherRepo, p+"?cve=CVE-2026-3000&image=")
				continue
			}
			out = append(out, p)
		}
		return out
	case pattern == "/vulns/assess":
		// the bulk page takes a CVE: shared, only the other side's, image CVEs, none, unknown
		var out []string
		for _, c := range []string{"CVE-2026-1000", "CVE-2026-2000", "CVE-2026-3000", "CVE-2026-3001", "", "CVE-NONE"} {
			out = append(out, pattern+"?cve="+c)
		}
		return out
	case strings.Contains(pattern, "{asset}"):
		// every asset of both tenants and one that does not exist
		var out []string
		for _, a := range []string{"alpha-fw", "bravo-fw", "no-such-asset"} {
			out = append(out, strings.ReplaceAll(pattern, "{asset}", a))
		}
		return out
	case strings.Contains(pattern, "{id}"):
		var out []string
		for _, id := range e.proposal {
			out = append(out, strings.ReplaceAll(pattern, "{id}", strconv.FormatInt(id, 10)))
		}
		return append(out, strings.ReplaceAll(pattern, "{id}", "9999"))
	case strings.Contains(pattern, "{digest}"):
		// the digest both sides run, the one only the other side runs, and one nobody runs
		var out []string
		for _, c := range []string{"c", "b", "a"} {
			out = append(out, strings.ReplaceAll(pattern, "{digest}", leakDigest(c)))
		}
		return append(out, strings.ReplaceAll(pattern, "{digest}", "not-a-digest"))
	case strings.Contains(pattern, "{origin}"):
		var out []string
		for _, o := range []string{"SharedRepo", "zz-origin-b", "no-such-origin"} {
			out = append(out, strings.ReplaceAll(pattern, "{origin}", o))
		}
		return out
	case strings.Contains(pattern, "{"):
		t.Fatalf("route %q has a placeholder the leak test does not know", pattern)
	}
	return []string{pattern}
}

// extraQueries are added to the list pages (filters and query parameters that
// name other tenants' objects).
var extraQueries = []string{
	"", "?host=bravo-web", "?host=orphan-x&severity=CRITICAL", "?subnet=10.2.0.0/24", "?subnet=10.9.0.0/16&hide_unknown=1",
	"?q=openssl", "?q=zz-img-b", "?q=zz-ctr-b", "?q=ctr-bravo", "?q=zz-onlypkg-b", "?q=zz-lang-b&kind=npm", "?kind=npm", "?priority=now&location=container", "?kernel=inactive", "?host=alpha-web", "?update=missing", "?update=unknown",
	"?fix=parked", "?fix=none", "?fix=parked&host=bravo-web", "?fix=parked&q=zz-onlypkg-b",
}

// session returns the session cookie and CSRF token of user h.
func (e *leakEnv) session(t *testing.T, h http.Header) (*http.Cookie, string) {
	t.Helper()
	w := do(e.env, "GET", "/hosts", h, nil)
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			return k, e.srv.csrfToken(k.Value, h.Get("X-Forwarded-Email"))
		}
	}
	t.Fatalf("no session cookie for %s (status %d)", h.Get("X-Forwarded-Email"), w.Code)
	return nil, ""
}

// post sends a POST with a valid session, CSRF token and Origin.
func (e *leakEnv) post(t *testing.T, h http.Header, path string) *httptest.ResponseRecorder {
	c, tok := e.session(t, h)
	return do(e.env, "POST", path, withOrigin(h), approveForm(tok), c)
}

// request is one concrete request of the route walk.
type leakReq struct{ method, path string }

func (e *leakEnv) walk(t *testing.T) []leakReq {
	t.Helper()
	var out []leakReq
	for _, rt := range e.srv.Routes() {
		paths := e.concretePaths(t, strings.TrimPrefix(rt.Path, ""))
		if len(paths) == 0 {
			t.Fatalf("route %s %s expands to no request", rt.Method, rt.Path)
		}
		for _, p := range paths {
			if rt.Method == http.MethodGet && !strings.Contains(rt.Path, "{") && rt.Path != "/{$}" && rt.Path != "/static/" && rt.Path != "/vulns/assess" {
				for _, q := range extraQueries {
					out = append(out, leakReq{rt.Method, p + q})
				}
				continue
			}
			out = append(out, leakReq{rt.Method, p})
		}
	}
	return out
}

// otherSide are strings a tenant A user must never get back: B's and the
// unassigned/ambiguous hosts' names, IPs, container names, their own findings.
func (e *leakEnv) otherSide() []string {
	bad := []string{"bravo", "orphan-x", "ambig-x", "10.2.", "10.9.", "CVE-2026-2000", "CVE-2026-2001", "otherpkg", "ops-b", "CVE-2026-7002", "bravo-secret-reason", "zz-onlypkg-b", "zz-lang-b", "zz-img-b", "zz-ctr-b", "ctr-bravo", "CVE-2026-3001", "libz-CVE-2026-3001", "zz-origin-b", "zz-tool-b", leakDigest("b")}
	for h, id := range e.proposal {
		if !strings.HasPrefix(h, "alpha") {
			bad = append(bad, store.ProposalPath(id)+`"`, store.ProposalPath(id)+"/")
		}
	}
	return bad
}

// stripEcho removes the filter values the user typed itself, only where they
// are echoed back into their own form field (value="..."); the same text
// anywhere else in the page is still checked. Values under 3 characters stay.
func stripEcho(body, path string) string {
	i := strings.Index(path, "?")
	if i < 0 {
		return body
	}
	q, err := url.ParseQuery(path[i+1:])
	if err != nil {
		return body
	}
	for _, vs := range q {
		for _, v := range vs {
			if len(v) >= 3 {
				body = strings.ReplaceAll(body, `value="`+v+`"`, `value=""`)
				body = strings.ReplaceAll(body, `value="`+strings.ReplaceAll(v, "/", "&#47;")+`"`, `value=""`)
				body = strings.ReplaceAll(body, ">"+v+"</option>", "></option>")
				body = strings.ReplaceAll(body, ">"+strings.ReplaceAll(v, "/", "&#47;")+"</option>", "></option>")
				// The fix summary links carry the active filters, encoded.
				body = strings.ReplaceAll(body, url.QueryEscape(v), "")
			}
		}
	}
	return body
}

func TestLeakTenantAUsersNeverSeeOtherSide(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, rq := range e.walk(t) {
			if rq.method != http.MethodGet {
				continue
			}
			w := do(e.env, rq.method, rq.path, h, nil)
			body := stripEcho(w.Body.String(), rq.path)
			for _, bad := range e.otherSide() {
				if strings.Contains(body, bad) {
					t.Errorf("%s GET %s (%d) leaks %q", name, rq.path, w.Code, bad)
				}
			}
			// every object of the other side is a 404, never a page or a 403
			for _, o := range leakHosts {
				if !strings.HasPrefix(o.name, "alpha") && rq.path == "/hosts/"+o.name && w.Code != http.StatusNotFound {
					t.Errorf("%s GET %s: %d, want 404", name, rq.path, w.Code)
				}
			}
			for host, id := range e.proposal {
				if !strings.HasPrefix(host, "alpha") && rq.path == store.ProposalPath(id) && w.Code != http.StatusNotFound {
					t.Errorf("%s GET %s: %d, want 404", name, rq.path, w.Code)
				}
			}
			if rq.path == "/assets/bravo-fw" && w.Code != http.StatusNotFound {
				t.Errorf("%s GET %s: %d, want 404", name, rq.path, w.Code)
			}
			if rq.path == "/hosts/no-such-host" && w.Code != http.StatusNotFound {
				t.Errorf("%s: missing host %d", name, w.Code)
			}
		}
		// own side is there
		for _, p := range []string{"/hosts", "/vulns", "/approvals", "/proposals"} {
			if b := do(e.env, "GET", p, h, nil).Body.String(); !strings.Contains(b, "alpha-web") {
				t.Errorf("%s GET %s: own host missing", name, p)
			}
		}
		if b := do(e.env, "GET", "/assets", h, nil).Body.String(); !strings.Contains(b, "alpha-fw") {
			t.Errorf("%s GET /assets: own asset missing", name)
		}
		if w := do(e.env, "GET", "/assets/alpha-fw", h, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "CVE-2026-7001") {
			t.Errorf("%s own asset page: %d", name, w.Code)
		}
		if w := do(e.env, "GET", "/hosts/alpha-web", h, nil); w.Code != 200 {
			t.Errorf("%s own host page: %d", name, w.Code)
		}
	}
}

func TestLeakBannersAreGlobalOnly(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	ctx := context.Background()
	if err := e.st.RecordSkippedHosts(ctx, []string{"4242"}); err != nil {
		t.Fatal(err)
	}
	// The unassigned/ambiguous counters are written by the collector.
	e.srv.store = withCounters{e.srv.store}
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		for _, bad := range []string{"4242", "match no tenant", "more than one tenant", "could not be taken"} {
			if strings.Contains(b, bad) {
				t.Errorf("%s sees global banner %q", name, bad)
			}
		}
	}
	for name, h := range map[string]http.Header{"g-viewer": uGViewer, "g-admin": uGAdmin} {
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		for _, want := range []string{"4242", "match no tenant", "more than one tenant"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s misses banner %q", name, want)
			}
		}
	}
}

// withCounters reports unassigned and ambiguous hosts in the refresh state.
type withCounters struct{ webStore }

func (w withCounters) RefreshState(ctx context.Context) (store.RefreshState, error) {
	rs, err := w.webStore.RefreshState(ctx)
	rs.UnassignedCount, rs.AmbiguousCount = 1, 1
	return rs, err
}

func TestLeakGlobalUsersSeeEverything(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"g-viewer": uGViewer, "g-admin": uGAdmin} {
		for _, p := range []string{"/hosts", "/vulns", "/approvals", "/proposals"} {
			b := do(e.env, "GET", p, h, nil).Body.String()
			for _, want := range []string{"alpha-web", "bravo-web"} {
				if !strings.Contains(b, want) {
					t.Errorf("%s GET %s misses %s", name, p, want)
				}
			}
		}
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		for _, want := range []string{"orphan-x", "ambig-x", "10.9.0.1"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s /hosts misses %s", name, want)
			}
		}
		for _, o := range leakHosts {
			if w := do(e.env, "GET", "/hosts/"+o.name, h, nil); w.Code != 200 {
				t.Errorf("%s host %s: %d", name, o.name, w.Code)
			}
		}
		for host, id := range e.proposal {
			if w := do(e.env, "GET", store.ProposalPath(id), h, nil); w.Code != 200 {
				t.Errorf("%s proposal of %s: %d", name, host, w.Code)
			}
		}
	}
	if b := do(e.env, "GET", "/proposals", uGViewer, nil).Body.String(); strings.Contains(b, "csrf_token") {
		t.Error("global viewer sees approve controls")
	}
}

func TestLeakNoGroupUserIs403Everywhere(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for _, rq := range e.walk(t) {
		w := do(e.env, rq.method, rq.path, withOrigin(uNobody), url.Values{"csrf_token": {"x"}})
		if rq.method == http.MethodGet {
			w = do(e.env, rq.method, rq.path, uNobody, nil)
		}
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s: %d, want 403", rq.method, rq.path, w.Code)
			continue
		}
		if b := w.Body.String(); !strings.Contains(b, "patchsight-viewer") {
			t.Errorf("%s %s: 403 does not name the global viewer group: %q", rq.method, rq.path, b)
		}
		// the tenants' groups would reveal which tenants exist
		for _, bad := range []string{"alpha-web", "bravo-web", "orphan-x", "pw-a-", "pw-b-"} {
			if strings.Contains(w.Body.String(), bad) {
				t.Errorf("%s %s leaks %s", rq.method, rq.path, bad)
			}
		}
	}
	// an unauthenticated request is still 401, before the group check
	if w := do(e.env, "GET", "/hosts", http.Header{}, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no identity: %d", w.Code)
	}
}

func TestLeakApproveRules(t *testing.T) {
	t.Parallel()
	approve := func(host string) string { return "/hosts/" + host + "/approve" }
	t.Run("tenant admin on the other side is 404", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, host := range []string{"bravo-web", "bravo-db", "orphan-x", "ambig-x", "no-such-host"} {
			if w := e.post(t, uAAdmin, approve(host)); w.Code != http.StatusNotFound {
				t.Errorf("approve %s: %d, want 404", host, w.Code)
			}
			if host != "no-such-host" {
				if w := e.post(t, uAAdmin, "/proposals/"+strconv.FormatInt(e.proposal[host], 10)+"/approve"); w.Code != http.StatusNotFound {
					t.Errorf("approve proposal of %s: %d, want 404", host, w.Code)
				}
			}
		}
		ps, _ := e.st.ListProposals(context.Background(), 100)
		for _, p := range ps {
			if p.State != store.StateOpen {
				t.Errorf("proposal %d of %s changed to %s", p.ID, p.Host, p.State)
			}
		}
		as, _ := e.st.ListApprovals(context.Background(), 100)
		if len(as) != 3 {
			t.Errorf("approvals were recorded: %d", len(as))
		}
	})
	t.Run("tenant viewer is 403 on its own side and nothing else", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, host := range []string{"alpha-web", "bravo-web", "orphan-x"} {
			if w := e.post(t, uAViewer, approve(host)); w.Code != http.StatusForbidden {
				t.Errorf("viewer approve %s: %d, want 403", host, w.Code)
			}
		}
		if w := e.post(t, uAViewer, "/proposals/"+strconv.FormatInt(e.proposal["alpha-web"], 10)+"/approve"); w.Code != http.StatusForbidden {
			t.Errorf("viewer approve proposal: %d, want 403", w.Code)
		}
		if w := e.post(t, uGViewer, approve("alpha-web")); w.Code != http.StatusForbidden {
			t.Errorf("global viewer approve: %d, want 403", w.Code)
		}
	})
	t.Run("viewer here, admin elsewhere: role follows the host's tenant", func(t *testing.T) {
		e := newLeakEnv(t)
		mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
		if w := e.post(t, mixed, approve("alpha-web")); w.Code != http.StatusForbidden {
			t.Errorf("approve in the tenant it only views: %d, want 403", w.Code)
		}
		if w := e.post(t, mixed, approve("bravo-web")); w.Code != http.StatusSeeOther {
			t.Errorf("approve in the tenant it administers: %d, want 303", w.Code)
		}
		if w := e.post(t, mixed, approve("orphan-x")); w.Code != http.StatusNotFound {
			t.Errorf("approve unassigned host: %d, want 404", w.Code)
		}
	})
	t.Run("tenant admin approves on its own side", func(t *testing.T) {
		e := newLeakEnv(t)
		if w := e.post(t, uAAdmin, approve("alpha-web")); w.Code != http.StatusSeeOther {
			t.Errorf("approve alpha-web: %d %s", w.Code, w.Body)
		}
		id := e.proposal["alpha-db"]
		if w := e.post(t, uAAdmin, "/proposals/"+strconv.FormatInt(id, 10)+"/approve"); w.Code != http.StatusSeeOther {
			t.Errorf("approve proposal of alpha-db: %d %s", w.Code, w.Body)
		}
		// the audit entries carry the tenant of the host
		es, err := e.st.AuditList(context.Background(), 20)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range es {
			if a.Actor == "a-admin@x" && a.Action == "approve" {
				n++
				if !strings.HasSuffix(a.Params, " tenant=a") {
					t.Errorf("audit entry without tenant: %+v", a)
				}
			}
		}
		if n != 2 {
			t.Errorf("approve audit entries: %d", n)
		}
	})
	t.Run("csrf and origin still apply", func(t *testing.T) {
		e := newLeakEnv(t)
		c, _ := e.session(t, uAAdmin)
		if w := do(e.env, "POST", approve("alpha-web"), withOrigin(uAAdmin), approveForm("wrong"), c); w.Code != http.StatusForbidden {
			t.Errorf("bad csrf: %d", w.Code)
		}
		if w := do(e.env, "POST", approve("alpha-web"), uAAdmin, approveForm("x"), c); w.Code != http.StatusForbidden {
			t.Errorf("no origin: %d", w.Code)
		}
	})
	t.Run("global admin approves everywhere, unassigned hosts included", func(t *testing.T) {
		e := newLeakEnv(t)
		for _, host := range []string{"alpha-web", "bravo-web", "orphan-x", "ambig-x"} {
			if w := e.post(t, uGAdmin, approve(host)); w.Code != http.StatusSeeOther {
				t.Errorf("global admin approve %s: %d %s", host, w.Code, w.Body)
			}
		}
	})
}

func TestLeakApproveButtonsFollowTheHostsTenant(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	mixed := hdr("mixed@x", "pw-a-viewer,pw-b-admin")
	has := func(h http.Header, path string) bool {
		return strings.Contains(do(e.env, "GET", path, h, nil).Body.String(), "Approve and start")
	}
	if has(uAViewer, "/hosts/alpha-web") || has(uGViewer, "/hosts/alpha-web") {
		t.Error("viewer sees approve form")
	}
	if !has(uAAdmin, "/hosts/alpha-web") || !has(uGAdmin, "/hosts/bravo-web") || !has(uGAdmin, "/hosts/orphan-x") {
		t.Error("admin misses approve form")
	}
	if has(mixed, "/hosts/alpha-web") || !has(mixed, "/hosts/bravo-web") {
		t.Error("buttons do not follow the host's tenant")
	}
	p := func(host string) string { return store.ProposalPath(e.proposal[host]) }
	pb := func(h http.Header, path string) bool {
		return strings.Contains(do(e.env, "GET", path, h, nil).Body.String(), `action="`+path+`/approve"`)
	}
	if pb(mixed, p("alpha-web")) || !pb(mixed, p("bravo-web")) || !pb(uAAdmin, p("alpha-web")) || pb(uAViewer, p("alpha-web")) {
		t.Error("proposal approve button does not follow the host's tenant")
	}
}

// leakUpgradable is the apt data of a leak-fixture host: only the other
// tenants' hosts have "otherpkg" (it must not show up for tenant a).
func leakUpgradable(tenant string) []inventory.Upgradable {
	u := []inventory.Upgradable{{Name: "openssl", Current: "1", Candidate: "2"}}
	if tenant != "a" {
		u = append(u, inventory.Upgradable{Name: "otherpkg", Current: "1", Candidate: "2"})
	}
	return u
}

// leakPackages is the dpkg list of a leak-fixture host: every host has openssl,
// only the other tenants' and the unassigned hosts have zz-onlypkg-b.
func leakPackages(tenant string) []inventory.Package {
	ps := []inventory.Package{{Name: "openssl", Version: "1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1"}}
	if tenant != "a" {
		ps = append(ps, inventory.Package{Name: "zz-onlypkg-b", Version: "9", Arch: "amd64", SourceName: "zz-onlypkg-b", SourceVersion: "9"})
	}
	return ps
}

// leakLang is the language-package list: only the other side has zz-lang-b.
func leakLang(tenant string) *inventory.LangScan {
	l := &inventory.LangScan{GeneratedAt: time.Now().UTC(), Packages: []inventory.LangPackage{{Ecosystem: "pypi", Name: "requests", Version: "2", Path: "/x", Count: 1}}}
	if tenant != "a" {
		l.Packages = append(l.Packages, inventory.LangPackage{Ecosystem: "npm", Name: "zz-lang-b", Version: "1", Path: "/y", Count: 1})
	}
	return l
}

// leakContainers: every host runs ctr-<host>; only the other side runs zz-img-b.
// leakSharedRepo is the image every host runs; leakOtherRepo only the other side.
const (
	leakSharedRepo = "registry.example/shared-app"
	leakOtherRepo  = "registry.example/zz-img-b"
)

// leakOrigins: every host has a package of the shared source; only the other side has zz-origin-b.
func leakOrigins(tenant string) *inventory.Origins {
	o := &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "shared-tool", Version: "1.0", Origin: "SharedRepo"}}}
	if tenant != "a" {
		o.Packages = append(o.Packages, inventory.OutOfDistro{Name: "zz-tool-b", Version: "1.0", Origin: "zz-origin-b"})
	}
	return o
}

func leakDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

func leakContainers(host, tenant string) []inventory.Container {
	cs := []inventory.Container{{Name: "ctr-" + host, ImageRef: "img-" + host + ":1", State: "running"},
		// every host runs the shared image (same digest): the overlap of the image assessments
		{Name: "shared-" + host, ImageRef: leakSharedRepo + ":2", ImageDigest: leakDigest("c"), State: "running", ScanRef: leakSharedRepo + "@" + leakDigest("c")}}
	if tenant != "a" {
		cs = append(cs, inventory.Container{Name: "zz-ctr-b", ImageRef: "registry.example/zz-img-b:3", ImageDigest: "sha256:" + strings.Repeat("b", 64), State: "running",
			ScanRef: "registry.example/zz-img-b@sha256:" + strings.Repeat("b", 64)})
	}
	return cs
}

func TestLeakContainersPage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		b := do(e.env, "GET", "/containers?q=ctr-alpha", h, nil).Body.String()
		if !strings.Contains(b, "ctr-alpha-web") || !strings.Contains(b, "alpha-db") {
			t.Errorf("%s: own containers missing from /containers", name)
		}
	}
	b := do(e.env, "GET", "/containers?q=zz-img-b", uGViewer, nil).Body.String()
	for _, want := range []string{"zz-ctr-b", "bravo-web", "orphan-x"} {
		if !strings.Contains(b, want) {
			t.Errorf("global viewer misses %s", want)
		}
	}
}

func TestLeakPackagesPage(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		b := do(e.env, "GET", "/packages?q=openssl", h, nil).Body.String()
		if !strings.Contains(b, "alpha-web") || !strings.Contains(b, "alpha-db") {
			t.Errorf("%s: own hosts missing from /packages", name)
		}
		// the other tenant's ecosystem is not even offered as a kind
		if b := do(e.env, "GET", "/packages", h, nil).Body.String(); strings.Contains(b, `value="npm"`) {
			t.Errorf("%s: kind npm offered, only the other side has it", name)
		}
	}
	b := do(e.env, "GET", "/packages?q=zz-onlypkg-b", uGViewer, nil).Body.String()
	for _, want := range []string{"bravo-web", "orphan-x", "ambig-x"} {
		if !strings.Contains(b, want) {
			t.Errorf("global viewer misses %s", want)
		}
	}
	if b := do(e.env, "GET", "/packages?q=zz-lang-b", uGViewer, nil).Body.String(); !strings.Contains(b, "bravo-db") {
		t.Error("global viewer misses the language package")
	}
}

// The pies on /hosts count through the scoped store query: a tenant A viewer
// sees only its own two hosts, not the other side's critical findings.
func TestLeakOverviewCharts(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		for _, want := range []string{
			`aria-label="Hosts by worst open severity: 2 in total"`,
			// every fixture host runs the shared image with a critical finding
			`Critical, fix available</a><strong>2</strong>`,
		} {
			if !strings.Contains(b, want) {
				t.Errorf("%s: /hosts misses %q", name, want)
			}
		}
	}
	b := do(e.env, "GET", "/hosts", uGViewer, nil).Body.String()
	for _, want := range []string{
		`aria-label="Hosts by worst open severity: 6 in total"`,
		`Critical, fix available</a><strong>6</strong>`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("global viewer: /hosts misses %q", want)
		}
	}
}

// TestLeakParkedBucketIsScoped: CVE-2026-2001 (no fix, 60 days old) is parked on
// the four hosts outside tenant a. Tenant a has nothing parked and must not see
// the others' count or findings; the global user sees all four.
func TestLeakParkedBucketIsScoped(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		for _, p := range []string{"/vulns", "/vulns?fix=parked", "/vulns?fix=none", "/hosts"} {
			b := do(e.env, "GET", p, h, nil).Body.String()
			if regexp.MustCompile(`[0-9]+ (of them )?parked`).MatchString(b) {
				t.Errorf("%s GET %s mentions parked findings: tenant a has none", name, p)
			}
			if strings.Contains(b, "CVE-2026-2001") {
				t.Errorf("%s GET %s leaks CVE-2026-2001", name, p)
			}
		}
	}
	def := do(e.env, "GET", "/vulns", uGViewer, nil).Body.String()
	if !strings.Contains(def, "4 parked: no fix for 30+ days") {
		t.Errorf("global /vulns lacks the parked count")
	}
	if strings.Contains(def, ">CVE-2026-2001<") {
		t.Errorf("global default /vulns lists a parked finding")
	}
	if b := do(e.env, "GET", "/vulns?fix=parked&view=findings", uGViewer, nil).Body.String(); strings.Count(b, ">CVE-2026-2001<") != 4 {
		t.Errorf("global bucket lists %d rows, want 4", strings.Count(b, ">CVE-2026-2001<"))
	}
	if b := do(e.env, "GET", "/hosts", uGViewer, nil).Body.String(); !strings.Contains(b, "4 parked</a>") {
		t.Errorf("global /hosts lacks the parked count")
	}
}
