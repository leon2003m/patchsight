package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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

type env struct {
	srv    *Server
	h      http.Handler
	st     *store.Store
	kill   string
	calls  *int
	semURL string // base URL of the fake Semaphore
}

func setup(t *testing.T, enabled bool) *env { return setupMode(t, enabled, true, "") }

// setupAnalysis is the V1 default: semaphore.enabled = false.
func setupAnalysis(t *testing.T, semURL string) *env {
	e := setupMode(t, false, false, semURL)
	e.st.SetAnalysisOnly(true)
	return e
}

// setupMode: enabled is the runner state, approvals whether the approve
// routes exist.
func setupMode(t *testing.T, enabled, approvals bool, semURL string) *env {
	return setupFeatures(t, enabled, approvals, semURL, false)
}

// setupFeatures is setupMode with the crypto and firmware features off when featuresOff is true.
func setupFeatures(t *testing.T, enabled, approvals bool, semURL string, featuresOff bool) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{
		Name: "web1", ZabbixID: "1",
		Packages:   []inventory.Package{{Name: "<script>", Version: "1", Arch: "amd64", SourceName: "x", SourceVersion: "1"}},
		Upgradable: []inventory.Upgradable{{Name: "bash", Current: "5", Candidate: "6"}},
		Containers: []inventory.Container{{Name: "c1", ImageRef: "nginx:1", State: "running"}},
	}}); err != nil {
		t.Fatal(err)
	}
	calls := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("X-Semaphore-Task-Id", "99")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{
		BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates: map[string]semaphore.Template{
			"os_update":    {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}, TemplateID: 7},
			"stack_update": {Alias: "alias-stack-2", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost, semaphore.VarStack, semaphore.VarTag}},
		},
		Stacks:     []string{"grafana"},
		HostExists: st.HostExists,
	})
	if err != nil {
		t.Fatal(err)
	}
	kill := filepath.Join(t.TempDir(), "KILL")
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: enabled, KillSwitchPath: kill, MaxPerHour: 10})
	srv, err := New(Options{Store: st, ReadStore: testPool(t, st), Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer",
		Crypto: !featuresOff, Firmware: !featuresOff, Approvals: approvals, SemaphoreURL: semURL})
	if err != nil {
		t.Fatal(err)
	}
	return &env{srv: srv, h: srv.Handler(), st: st, kill: kill, calls: &calls, semURL: fake.URL}
}

func hdr(user, groups string) http.Header {
	h := http.Header{}
	if user != "" {
		h.Set("X-Forwarded-Email", user)
	}
	if groups != "" {
		h.Set("X-Forwarded-Groups", groups)
	}
	return h
}

func do(e *env, method, path string, h http.Header, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Host = "pw.test"
	for k, v := range h {
		r.Header[k] = v
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var (
	admin  = hdr("admin@x", "patchsight-admin")
	viewer = hdr("v@x", "other,patchsight-viewer")
)

// login does a GET as admin and returns the session cookie and CSRF token.
func login(t *testing.T, e *env) (*http.Cookie, string) {
	w := do(e, "GET", "/hosts/web1", admin, nil)
	if w.Code != 200 {
		t.Fatalf("host page: %d %s", w.Code, w.Body)
	}
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			c = k
		}
	}
	if c == nil {
		t.Fatal("no session cookie")
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie flags: %+v", c)
	}
	return c, e.srv.csrfToken(c.Value, "admin@x")
}

func approveForm(csrf string) url.Values {
	return url.Values{"csrf_token": {csrf}, "template": {"os_update"}}
}

func withOrigin(h http.Header) http.Header {
	n := h.Clone()
	n.Set("Origin", "http://pw.test")
	return n
}

func TestAuthRequired(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	for _, rt := range e.srv.Routes() {
		path := strings.NewReplacer("{name}", "web1", "{id}", "1", "{$}", "").Replace(rt.Path)
		if w := do(e, rt.Method, path, nil, url.Values{}); w.Code != 401 {
			t.Errorf("%s %s without headers: %d", rt.Method, path, w.Code)
		} else {
			assertDialogBody(t, rt.Method+" "+path+" without headers", w)
		}
		if w := do(e, rt.Method, path, hdr("u@x", "unrelated"), url.Values{}); w.Code != 403 {
			t.Errorf("%s %s without group: %d", rt.Method, path, w.Code)
		} else {
			assertDialogBody(t, rt.Method+" "+path+" without group", w)
		}
	}
	// Control characters in headers are refused.
	h := hdr("", "patchsight-admin")
	h.Set("X-Forwarded-Email", "a@x\x01")
	if w := do(e, "GET", "/hosts", h, nil); w.Code != 401 {
		t.Errorf("control char header: %d", w.Code)
	}
	// Groups alone are not an identity.
	if w := do(e, "GET", "/hosts", hdr("", "patchsight-admin"), nil); w.Code != 401 {
		t.Errorf("groups only: %d", w.Code)
	}
	// X-Forwarded-User works when email is absent.
	h = http.Header{}
	h.Set("X-Forwarded-User", "bob")
	h.Set("X-Forwarded-Groups", "patchsight-viewer")
	if w := do(e, "GET", "/hosts", h, nil); w.Code != 200 {
		t.Errorf("user header: %d", w.Code)
	}
}

func TestPagesAndHeaders(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	w := do(e, "GET", "/hosts", viewer, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "web1") {
		t.Fatalf("hosts: %d %s", w.Code, w.Body)
	}
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
	} {
		if w.Header().Get(k) != want {
			t.Errorf("%s=%q", k, w.Header().Get(k))
		}
	}
	csp := w.Header().Get("Content-Security-Policy")
	for _, s := range []string{"default-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, s) {
			t.Errorf("CSP missing %q: %s", s, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("unsafe-inline in CSP")
	}
	// Host data is escaped.
	w = do(e, "GET", "/hosts/web1/software", viewer, nil)
	if strings.Contains(w.Body.String(), "<script>") || !strings.Contains(w.Body.String(), "&lt;script&gt;") {
		t.Error("package name not escaped")
	}
	if strings.Contains(w.Body.String(), "Approve") && strings.Contains(w.Body.String(), "csrf_token") {
		t.Error("viewer must not see approve forms")
	}
	if w := do(e, "GET", "/hosts/nope", viewer, nil); w.Code != 404 {
		t.Errorf("unknown host: %d", w.Code)
	}
	if w := do(e, "GET", "/approvals", viewer, nil); w.Code != 200 {
		t.Errorf("approvals: %d", w.Code)
	}
	if w := do(e, "GET", "/static/pico.classless.min.css", viewer, nil); w.Code != 200 {
		t.Errorf("static: %d", w.Code)
	}
	if w := do(e, "GET", "/static/", viewer, nil); w.Code != 404 {
		t.Errorf("static listing: %d", w.Code)
	}
	if w := do(e, "GET", "/", viewer, nil); w.Code != 200 {
		t.Errorf("root: %d", w.Code)
	}
}

func TestApproveViewerForbidden(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	w := do(e, "POST", "/hosts/web1/approve", withOrigin(viewer), approveForm("x"))
	if w.Code != 403 {
		t.Fatalf("viewer POST: %d", w.Code)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)

	cases := map[string]struct {
		h    http.Header
		form url.Values
		c    []*http.Cookie
	}{
		"no origin":        {admin, approveForm(csrf), []*http.Cookie{c}},
		"evil origin":      {func() http.Header { h := admin.Clone(); h.Set("Origin", "http://evil.test"); return h }(), approveForm(csrf), []*http.Cookie{c}},
		"null origin":      {func() http.Header { h := admin.Clone(); h.Set("Origin", "null"); return h }(), approveForm(csrf), []*http.Cookie{c}},
		"evil referer":     {func() http.Header { h := admin.Clone(); h.Set("Referer", "http://evil.test/x"); return h }(), approveForm(csrf), []*http.Cookie{c}},
		"no token":         {withOrigin(admin), url.Values{"template": {"os_update"}}, []*http.Cookie{c}},
		"wrong token":      {withOrigin(admin), approveForm("deadbeef"), []*http.Cookie{c}},
		"no cookie":        {withOrigin(admin), approveForm(csrf), nil},
		"other user token": {withOrigin(hdr("other@x", "patchsight-admin")), approveForm(csrf), []*http.Cookie{c}},
	}
	for name, tc := range cases {
		if w := do(e, "POST", "/hosts/web1/approve", tc.h, tc.form, tc.c...); w.Code != 403 {
			t.Errorf("%s: want 403, got %d", name, w.Code)
		}
	}
	as, _ := e.st.ListApprovals(context.Background(), 10)
	if len(as) != 0 {
		t.Fatal("approval created despite failed checks")
	}
	// Referer instead of Origin is accepted.
	h := admin.Clone()
	h.Set("Referer", "http://pw.test/hosts/web1")
	if w := do(e, "POST", "/hosts/web1/approve", h, approveForm(csrf), c); w.Code != 303 {
		t.Errorf("referer ok: %d %s", w.Code, w.Body)
	}
	// GET never needs a token.
	if w := do(e, "GET", "/approvals", admin, nil); w.Code != 200 {
		t.Error("GET failed")
	}
}

func TestApproveCreatesApprovalAndStartsTask(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), approveForm(csrf), c)
	if w.Code != 303 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	as, _ := e.st.ListApprovals(context.Background(), 10)
	if len(as) != 1 || as[0].Status != "started" || as[0].TaskID != 99 || as[0].RequestedBy != "admin@x" {
		t.Fatalf("%+v", as)
	}
	if *e.calls != 1 {
		t.Errorf("semaphore calls: %d", *e.calls)
	}
	log, _ := e.st.AuditList(context.Background(), 10)
	if len(log) != 2 || log[1].Action != "approve" || log[0].Action != "task_started" {
		t.Errorf("audit: %+v", log)
	}
	if err := e.st.Verify(context.Background()); err != nil {
		t.Error(err)
	}
}

// With the runner disabled (audit verification failed at startup) an approval
// is refused up front: nothing is recorded, so nothing stays "approved", and
// the response is not a success redirect.
func TestApproveWithRunnerDisabledRecordsNothing(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	c, csrf := login(t, e)
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), approveForm(csrf), c); w.Code != 503 {
		t.Fatalf("host approve: %d", w.Code)
	}
	as, _ := e.st.ListApprovals(context.Background(), 10)
	if len(as) != 0 || *e.calls != 0 {
		t.Fatalf("%+v calls=%d", as, *e.calls)
	}
	if log, _ := e.st.AuditList(context.Background(), 10); len(log) != 0 {
		t.Errorf("audit rows written for a refused approval: %+v", log)
	}
}

func TestApproveKillSwitch(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	_ = os.WriteFile(e.kill, nil, 0o600)
	w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), approveForm(csrf), c)
	if w.Code != 503 {
		t.Fatalf("%d", w.Code)
	}
	as, _ := e.st.ListApprovals(context.Background(), 10)
	if len(as) != 1 || as[0].Status != "refused" || *e.calls != 0 {
		t.Fatalf("%+v calls=%d", as, *e.calls)
	}
}

func TestApproveRejectsBadInput(t *testing.T) {
	t.Parallel()
	e := setup(t, true)
	c, csrf := login(t, e)
	for name, f := range map[string]url.Values{
		"unknown template": {"csrf_token": {csrf}, "template": {"rm_rf"}},
		"bad tag":          {"csrf_token": {csrf}, "template": {"stack_update"}, "stack": {"grafana"}, "image_tag": {"1;id"}},
		"bad stack":        {"csrf_token": {csrf}, "template": {"stack_update"}, "stack": {"evil"}, "image_tag": {"1"}},
		"missing tag":      {"csrf_token": {csrf}, "template": {"stack_update"}, "stack": {"grafana"}},
	} {
		if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), f, c); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// A host in the form cannot override the path host; unknown host in path -> 404.
	if w := do(e, "POST", "/hosts/ghost/approve", withOrigin(admin), approveForm(csrf), c); w.Code != 404 {
		t.Errorf("ghost: %d", w.Code)
	}
	if as, _ := e.st.ListApprovals(context.Background(), 10); len(as) != 0 || *e.calls != 0 {
		t.Error("nothing may be created")
	}
	// Valid stack update works.
	f := url.Values{"csrf_token": {csrf}, "template": {"stack_update"}, "stack": {"grafana"}, "image_tag": {"v1.2"}}
	if w := do(e, "POST", "/hosts/web1/approve", withOrigin(admin), f, c); w.Code != 303 {
		t.Errorf("valid: %d %s", w.Code, w.Body)
	}
}

func TestListenLoopbackOnly(t *testing.T) {
	t.Parallel()
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.1:0", "example.com:80", "[::]:0", "nonsense"} {
		if l, err := ListenContext(context.Background(), addr, false); err == nil {
			_ = l.Close()
			t.Errorf("%s must be refused", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := ListenContext(context.Background(), addr, false)
		if err != nil {
			t.Logf("%s: %v (ipv6 may be unavailable)", addr, err)
			continue
		}
		_ = l.Close()
	}
	l, err := ListenContext(context.Background(), "0.0.0.0:0", true)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err = ListenContext(context.Background(), "unix:"+sock, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
}

func TestVulnsPage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if w := do(e, "GET", "/vulns?view=findings", viewer, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "disabled") {
		t.Fatalf("disabled: %d %s", w.Code, w.Body)
	}
	if w := do(e, "GET", "/hosts", viewer, nil); !strings.Contains(w.Body.String(), `<span class="unk">not scanned</span>`) || strings.Contains(w.Body.String(), "n/a") {
		t.Error("unscanned host should show not scanned, never n/a")
	}
	err := e.st.SaveScan(ctx, "web1", "h", "db", []store.Finding{
		{Pkg: "libx", Installed: "1", VulnID: "CVE-1", Severity: "LOW", FixedVersion: "2", Status: "fixed", Title: "low <b>one</b>"},
		{Pkg: "liby", Installed: "1", VulnID: "CVE-2", Severity: "CRITICAL", Status: "affected", Title: "crit", URL: "https://avd.example/cve-2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	db := vuln.DBStatus{Present: true, UpdatedAt: time.Now().Add(-72 * time.Hour), Stale: true}
	e.srv.vulnDB = func() vuln.DBStatus { return db }
	e.h = e.srv.Handler()

	body := do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String()
	if !strings.Contains(body, "older than 48h") || !strings.Contains(body, "NO FIX") ||
		strings.Index(body, "CVE-2") > strings.Index(body, "CVE-1") || strings.Contains(body, "<b>one</b>") ||
		!strings.Contains(body, `href="/cves/CVE-2"`) {
		t.Errorf("page:\n%s", body)
	}
	body = do(e, "GET", "/vulns?view=findings&severity=LOW", viewer, nil).Body.String()
	if strings.Contains(body, "CVE-2") || !strings.Contains(body, "CVE-1") {
		t.Error("severity filter")
	}
	if body = do(e, "GET", "/vulns?view=findings&host=nope&severity=bogus", viewer, nil).Body.String(); !strings.Contains(body, "No findings") {
		t.Error("host filter")
	}
	if body = do(e, "GET", "/hosts", viewer, nil).Body.String(); !strings.Contains(body, "/vulns?host=web1") || !strings.Contains(body, "<b>1</b> critical, no fix") || !strings.Contains(body, "<b>1</b> no fix") {
		t.Errorf("host list counts:\n%s", body)
	}
	if body = do(e, "GET", "/hosts/web1", viewer, nil).Body.String(); !strings.Contains(body, "Open CVEs") || !strings.Contains(body, "older than 48h") {
		t.Error("host detail")
	}
	db = vuln.DBStatus{Stale: true}
	if body = do(e, "GET", "/vulns?view=findings", viewer, nil).Body.String(); !strings.Contains(body, "DB is missing") {
		t.Error("missing DB banner")
	}
}
