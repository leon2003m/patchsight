// End-to-end test of the [advisories] path as it runs without a GitHub token
// (enabled, detect_repos, packagist, update_check): agent item -> detection ->
// admin decision in the web UI -> advisory fetch -> findings -> update notice.
// GitHub, Packagist and the local AI are fake servers; the store is the real one.
// External package: the web package imports advisory.
package advisory_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/advisory"
	"patchsight/internal/inventory"
	"patchsight/internal/llm"
	"patchsight/internal/rollout"
	"patchsight/internal/secret"
	"patchsight/internal/store"
	"patchsight/internal/web"
)

const (
	e2eTenant   = "main"
	e2eAdmin    = "g-admin@x"
	e2eGHSA     = "GHSA-aaaa-bbbb-cccc"
	e2eGLPIRepo = "glpi-project/glpi"
	e2eAcmeRepo = "acme-org/helpdesk"
)

var reCSRF = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// e2eFakes are the three outside services. limited makes GitHub answer every
// request like an exhausted anonymous rate limit.
type e2eFakes struct {
	github, packagist, ai *httptest.Server
	limited               atomic.Bool

	mu         sync.Mutex
	ghPaths    []string
	pkgPaths   []string
	withAuth   []string // requests to GitHub or Packagist that carried credentials
	aiRequests []string // schema name of every AI request
}

func (f *e2eFakes) record(list *[]string, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	*list = append(*list, r.URL.Path)
	if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 || r.URL.User != nil {
		f.withAuth = append(f.withAuth, r.URL.Path)
	}
}

// seen returns a copy of one of the request lists.
func (f *e2eFakes) seen(list *[]string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(*list)
}

func newE2EFakes(t *testing.T) *e2eFakes {
	t.Helper()
	f := &e2eFakes{}
	composer := func(name string) string {
		return fmt.Sprintf(`{"type":"file","encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(`{"name":"`+name+`"}`)))
	}
	answers := map[string]string{
		"/repos/" + e2eGLPIRepo:                             `{"full_name":"glpi-project/glpi","default_branch":"main"}`,
		"/repos/" + e2eGLPIRepo + "/git/ref/tags/10.0.11":   `{"ref":"refs/tags/10.0.11"}`,
		"/repos/" + e2eGLPIRepo + "/contents/composer.json": composer("glpi/glpi"),
		"/repos/" + e2eGLPIRepo + "/releases":               `[{"tag_name":"10.0.12","body":"Fixes a security vulnerability in the login form."}]`,
		"/repos/" + e2eGLPIRepo + "/security-advisories": `[
 {"ghsa_id":"` + e2eGHSA + `","cve_id":"CVE-2026-1111","html_url":"https://github.com/glpi-project/glpi/security/advisories/` + e2eGHSA + `",
  "summary":"SQL injection in the login form","severity":"high","state":"published",
  "vulnerabilities":[{"vulnerable_version_range":">= 10.0.0, < 10.0.12","patched_versions":"10.0.12"}]},
 {"ghsa_id":"GHSA-2222-3333-4444","summary":"only the next major","severity":"low","state":"published",
  "vulnerabilities":[{"vulnerable_version_range":">= 11.0.0, < 11.0.2","patched_versions":"11.0.2"}]}]`,
		"/search/repositories":                              `{"items":[]}`,
		"/repos/" + e2eAcmeRepo:                             `{"full_name":"acme-org/helpdesk","default_branch":"main"}`,
		"/repos/" + e2eAcmeRepo + "/contents/composer.json": composer("acme/helpdesk"),
	}
	f.github = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.record(&f.ghPaths, r)
		if f.limited.Load() {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"API rate limit exceeded"}`)
			return
		}
		body, ok := answers[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(f.github.Close)
	f.packagist = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.record(&f.pkgPaths, r)
		if r.URL.Path != "/p2/glpi/glpi.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"packages":{"glpi/glpi":[{"source":{"url":"https://github.com/glpi-project/glpi.git"}}]}}`)
	}))
	t.Cleanup(f.packagist.Close)
	f.ai = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ResponseFormat struct {
				JSONSchema struct {
					Name string `json:"name"`
				} `json:"json_schema"`
			} `json:"response_format"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		name := req.ResponseFormat.JSONSchema.Name
		f.mu.Lock()
		f.aiRequests = append(f.aiRequests, name)
		f.mu.Unlock()
		content := ""
		switch name {
		case "repo_candidates": // one real candidate and one that does not exist
			content = `{"repos":["acme-org/helpdesk","ghost/none"]}`
		case "release_notes":
			content = `{"security":true,"feature":false,"bugfix":false,"breaking":false,"summary":"","evidence":[{"flag":"security","quote":"Fixes a security vulnerability"}]}`
		}
		b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
			"finish_reason": "stop", "message": map[string]string{"role": "assistant", "content": content}}}})
		_, _ = w.Write(b)
	}))
	t.Cleanup(f.ai.Close)
	return f
}

type e2eEnv struct {
	fakes    *e2eFakes
	st       *store.Store
	clock    *time.Time // the store's clock, in the past so that the loop's real-time due check always fires
	h        http.Handler
	detector *advisory.Detector
	loop     *advisory.Loop
	updater  *advisory.Updater
}

// e2eHost is a host as the collector stores it, with the composer root package
// taken from the value of the agent's lang item.
func e2eHost(t *testing.T, host, name, version, path string) store.HostSnapshot {
	t.Helper()
	lang, err := inventory.ParseLang("#pw-v1 lang\n@generated\t" + time.Now().UTC().Format(time.RFC3339) + "\n@truncated\t0\n" +
		"composer\t" + name + "\t" + version + "\t" + path + "\t1\n")
	if err != nil || lang.Rejected != 0 || len(lang.Packages) != 1 || !lang.Packages[0].IsApp() {
		t.Fatalf("lang item: %+v %v", lang, err)
	}
	return store.HostSnapshot{Name: host, ZabbixID: host, TenantID: e2eTenant, Origin: &inventory.Origins{Known: true},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &lang}
}

// newE2E wires the parts the way cmd/patchsight does without advisories.token_file.
func newE2E(t *testing.T, snaps ...store.HostSnapshot) *e2eEnv {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := newE2EFakes(t)
	st, err := store.Open(filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Now().UTC().Add(-10 * time.Hour)
	st.SetClock(func() time.Time { return clock })
	st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, Apps: map[string]string{}, DetectRepos: true, UpdateCheck: true})
	if err := st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	gh := advisory.NewClientForTest(f.github.URL, f.github.Client().Transport, secret.Secret{})
	cl, err := llm.NewClient(llm.Config{URL: f.ai.URL, Model: "m", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := web.New(web.Options{Store: st, Log: log,
		Runner:     rollout.New(rollout.Options{Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 1}),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", RepoDetect: true, UpdateCheck: true,
		Tenants: []web.TenantAccess{{ID: e2eTenant, ViewerGroup: "pw-main-viewer", AdminGroup: "pw-main-admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	return &e2eEnv{fakes: f, st: st, clock: &clock, h: srv.Handler(),
		detector: &advisory.Detector{GitHub: gh, Packagist: advisory.NewPackagistForTest(f.packagist.URL, f.packagist.Client().Transport),
			AI: llm.NewRepoSuggester(cl), Store: st, Interval: time.Hour, Log: log},
		loop:    &advisory.Loop{Fetcher: gh, Store: st, Interval: time.Hour, Log: log},
		updater: &advisory.Updater{GitHub: gh, Store: st, Analyzer: llm.NewNotesLLM(cl), Interval: time.Hour, Log: log},
	}
}

// request is one request of the global admin, as the auth proxy forwards it.
func (e *e2eEnv) request(method, path string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.Host = "pw.test"
	r.Header.Set("X-Forwarded-Email", e2eAdmin)
	r.Header.Set("X-Forwarded-Groups", "patchsight-admin")
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://pw.test")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *e2eEnv) page(t *testing.T, host string) string {
	t.Helper()
	w := e.request(http.MethodGet, "/hosts/"+host+"/software?origin=php", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("page of %s: %d", host, w.Code)
	}
	return w.Body.String()
}

// decide posts a confirm or reject with the session and CSRF token of the page.
func (e *e2eEnv) decide(t *testing.T, host, action, app, repo string) {
	t.Helper()
	cookies := e.request(http.MethodGet, "/hosts", nil, nil).Result().Cookies()
	m := reCSRF.FindStringSubmatch(e.request(http.MethodGet, "/hosts/"+host+"/software?origin=php", nil, cookies).Body.String())
	if m == nil {
		t.Fatalf("no CSRF token on the page of %s", host)
	}
	w := e.request(http.MethodPost, "/hosts/"+host+"/apps/repo",
		url.Values{"action": {action}, "app": {app}, "repo": {repo}, "csrf_token": {m[1]}}, cookies)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%s %s: %d %s", action, repo, w.Code, w.Body.String())
	}
}

func (e *e2eEnv) app(t *testing.T, host string) store.AppView {
	t.Helper()
	d, ok, err := e.st.GetHost(context.Background(), host)
	if err != nil || !ok || len(d.AppViews) != 1 {
		t.Fatalf("host %s: %v %v %+v", host, ok, err, d.AppViews)
	}
	return d.AppViews[0]
}

func (e *e2eEnv) findings(t *testing.T, tenant, host string) []store.Finding {
	t.Helper()
	fs, _, err := e.st.ListFindingsScoped(context.Background(), store.TenantScope(tenant), host, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func glpiHost(t *testing.T) store.HostSnapshot {
	t.Helper()
	return e2eHost(t, "glpi-web", "glpi/glpi", "10.0.11", "/var/www/glpi/vendor/composer/installed.php")
}

func TestE2EAdvisoriesAnonymous(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newE2E(t, glpiHost(t), e2eHost(t, "acme-web", "acme/helpdesk", "2.1.0", "/var/www/acme/vendor/composer/installed.php"))

	// Detection: Packagist names GLPI's repository; for the other application only the AI has an idea.
	e.detector.Once(ctx)
	glpi, acme := e.app(t, "glpi-web"), e.app(t, "acme-web")
	if len(glpi.Suggestions) != 1 || glpi.Suggestions[0].Repo != e2eGLPIRepo || glpi.Suggestions[0].Source != store.SuggestPackagist ||
		glpi.Suggestions[0].TagState != store.TagFound {
		t.Fatalf("glpi suggestion: %+v", glpi.Suggestions)
	}
	if len(acme.Suggestions) != 1 || acme.Suggestions[0].Repo != e2eAcmeRepo || acme.Suggestions[0].Source != store.SuggestAI ||
		acme.Suggestions[0].TagState != store.TagMissing {
		t.Fatalf("acme suggestion: %+v", acme.Suggestions)
	}
	// Two acme candidates fail verification: the composer name itself (acme/helpdesk) and
	// the AI's ghost/none.
	checks, err := e.st.AppRepoChecks(ctx)
	if err != nil || len(checks) != 2 || checks[0].Name != "acme/helpdesk" || checks[0].Unverified != 2 {
		t.Errorf("checks: %+v %v", checks, err)
	}
	if got := e.fakes.seen(&e.fakes.aiRequests); !slices.Equal(got, []string{"repo_candidates"}) {
		t.Errorf("AI requests (only the unplaced application may be asked about): %v", got)
	}

	// A suggestion counts for nothing: no fetch, no finding, not covered.
	e.loop.Once(ctx)
	if v := e.app(t, "glpi-web"); v.Covered || len(e.findings(t, e2eTenant, "")) != 0 {
		t.Fatalf("a suggestion counted: %+v", v)
	}
	if got := e.fakes.seen(&e.fakes.ghPaths); slices.Contains(got, "/repos/"+e2eGLPIRepo+"/security-advisories") {
		t.Errorf("advisories fetched before a confirm: %v", got)
	}
	b := e.page(t, "acme-web")
	for _, want := range []string{"a guess of the local AI", "Confirm repo", ">Reject<", "Not scanned</span>"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	// The admin decides in the UI.
	e.decide(t, "glpi-web", "confirm", "glpi/glpi", e2eGLPIRepo)
	e.decide(t, "acme-web", "reject", "acme/helpdesk", e2eAcmeRepo)
	eff, err := e.st.EffectiveAppRepos(ctx)
	if err != nil || len(eff) != 1 || eff["glpi/glpi"] != e2eGLPIRepo {
		t.Fatalf("mappings: %v %v", eff, err)
	}
	// The audit log names actor, host, application, repository and tenant.
	entries, err := e.st.AuditList(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var audit []string
	for _, a := range entries {
		if strings.HasPrefix(a.Action, "app_repo_") {
			audit = append(audit, a.Actor+" "+a.Action+" "+a.Target+" "+a.Params)
		}
	}
	slices.Sort(audit)
	want := []string{
		e2eAdmin + " app_repo_confirm glpi-web app=glpi/glpi repo=" + e2eGLPIRepo + " tenant=" + e2eTenant,
		e2eAdmin + " app_repo_reject acme-web app=acme/helpdesk repo=" + e2eAcmeRepo + " tenant=" + e2eTenant,
	}
	if !slices.Equal(audit, want) {
		t.Errorf("audit:\n%q\nwant\n%q", audit, want)
	}

	// Fetch and match.
	e.loop.Once(ctx)
	fs := e.findings(t, e2eTenant, "glpi-web")
	if len(fs) != 1 || fs[0].VulnID != "CVE-2026-1111" || fs[0].Ecosystem != store.EcoGitHubRepo || fs[0].Severity != "HIGH" ||
		fs[0].Installed != "10.0.11" || fs[0].FixedVersion != "10.0.12" {
		t.Fatalf("findings: %+v", fs)
	}
	// Tenant scoping: the fleet-wide list has the finding for its tenant only.
	if got := e.findings(t, e2eTenant, ""); len(got) != 1 {
		t.Errorf("tenant list: %+v", got)
	}
	if got := e.findings(t, "other", ""); len(got) != 0 {
		t.Errorf("another tenant sees the finding: %+v", got)
	}
	if v := e.app(t, "glpi-web"); !v.Covered || v.MappingSource != store.MapConfirmed || len(v.Findings) != 1 || len(v.Review) != 0 {
		t.Errorf("glpi view: %+v", v)
	}
	if v := e.app(t, "acme-web"); v.Covered || len(v.Suggestions) != 0 {
		t.Errorf("rejected application: %+v", v)
	}

	// The next detection round: the rejected repository does not come back, the mapped application is left alone.
	packagistBefore := len(e.fakes.seen(&e.fakes.pkgPaths))
	e.detector.Once(ctx)
	if v := e.app(t, "acme-web"); len(v.Suggestions) != 0 || v.Covered {
		t.Errorf("rejected suggestion is back: %+v", v)
	}
	if got := e.fakes.seen(&e.fakes.pkgPaths)[packagistBefore:]; !slices.Equal(got, []string{"/p2/acme/helpdesk.json"}) {
		t.Errorf("second round asked packagist for %v", got)
	}

	// Update check with the release notes read by the AI.
	e.updater.Once(ctx)
	rels, err := e.st.Releases(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r := rels[e2eGLPIRepo]; r.Latest != "10.0.12" || len(r.Notes) != 1 || !r.Notes[0].Security {
		t.Fatalf("release: %+v", r)
	}
	b = e.page(t, "glpi-web")
	for _, w := range []string{"confirmed by an admin", "Update available:", `chip-high">Security</span>`} {
		if !strings.Contains(b, w) {
			t.Errorf("page lacks %q", w)
		}
	}

	// A rate limit after a successful fetch keeps the last known findings; once the data is
	// older than two intervals the application is not covered any more.
	e.fakes.limited.Store(true)
	e.loop.Once(ctx)
	src, err := e.st.AdvisorySources(ctx)
	if err != nil || src[e2eGLPIRepo].OK || !strings.Contains(src[e2eGLPIRepo].Error, "403") || src[e2eGLPIRepo].LastOK == "" {
		t.Fatalf("source after the rate limit: %+v %v", src, err)
	}
	if got := e.findings(t, e2eTenant, "glpi-web"); len(got) != 1 {
		t.Errorf("findings lost: %+v", got)
	}
	*e.clock = e.clock.Add(3 * time.Hour)
	e.loop.Once(ctx)
	if v := e.app(t, "glpi-web"); v.Covered || len(v.Findings) != 1 || !strings.Contains(strings.Join(v.Reasons, ";"), "advisories stale") {
		t.Errorf("stale data: %+v", v)
	}

	// No token is configured: no request carried credentials.
	e.fakes.mu.Lock()
	defer e.fakes.mu.Unlock()
	if len(e.fakes.ghPaths) == 0 || len(e.fakes.pkgPaths) == 0 || len(e.fakes.withAuth) != 0 {
		t.Errorf("github %d, packagist %d requests, with credentials: %v", len(e.fakes.ghPaths), len(e.fakes.pkgPaths), e.fakes.withAuth)
	}
}

// With an exhausted rate limit and nothing fetched yet, an application is never clean.
func TestE2EAdvisoriesRateLimitIsNeverClean(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newE2E(t, glpiHost(t))

	// Detection under the limit: nothing is stored as checked, and the AI is not asked instead.
	e.fakes.limited.Store(true)
	e.detector.Once(ctx)
	if checks, err := e.st.AppRepoChecks(ctx); err != nil || len(checks) != 0 {
		t.Errorf("a rate-limited round was recorded: %+v %v", checks, err)
	}
	if v := e.app(t, "glpi-web"); v.Covered || len(v.Suggestions) != 0 {
		t.Errorf("after limited detection: %+v", v)
	}
	if got := e.fakes.seen(&e.fakes.aiRequests); len(got) != 0 {
		t.Errorf("AI asked under the rate limit: %v", got)
	}

	// The detector pauses after a rate limit, so a second one finds the repository.
	e.fakes.limited.Store(false)
	e.detector = &advisory.Detector{GitHub: e.detector.GitHub, Packagist: e.detector.Packagist, AI: e.detector.AI,
		Store: e.st, Interval: time.Hour, Log: e.detector.Log}
	e.detector.Once(ctx)
	e.decide(t, "glpi-web", "confirm", "glpi/glpi", e2eGLPIRepo)

	// The first fetch hits the limit.
	e.fakes.limited.Store(true)
	e.loop.Once(ctx)
	v := e.app(t, "glpi-web")
	if v.Covered || len(v.Findings) != 0 || !slices.Contains(v.Reasons, "advisories not fetched yet") {
		t.Errorf("never fetched: %+v", v)
	}
	if got := e.findings(t, e2eTenant, ""); len(got) != 0 {
		t.Errorf("findings out of nothing: %+v", got)
	}
	src, err := e.st.AdvisorySources(ctx)
	if err != nil || src[e2eGLPIRepo].OK || src[e2eGLPIRepo].LastOK != "" || !strings.Contains(src[e2eGLPIRepo].Error, "403") {
		t.Errorf("source: %+v %v", src, err)
	}
	// The update check under the limit stores no release.
	e.updater.Once(ctx)
	if rels, err := e.st.Releases(ctx); err != nil || len(rels) != 0 {
		t.Errorf("release under the rate limit: %+v %v", rels, err)
	}
	if got := e.fakes.seen(&e.fakes.withAuth); len(got) != 0 {
		t.Errorf("requests with credentials: %v", got)
	}
}
