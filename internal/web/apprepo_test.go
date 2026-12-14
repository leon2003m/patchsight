package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
)

// repoEnv: three hosts that each run one composer application: alpha-web
// (tenant a), bravo-web (tenant b) and orphan-x (no tenant). Every application
// has one verified suggestion. Repository detection and update checks are on.
type repoEnv struct{ *env }

var (
	rAAdmin  = hdr("a-admin@x", "pw-a-admin")
	rAViewer = hdr("a-viewer@x", "pw-a-viewer")
	rGAdmin  = hdr("g-admin@x", "patchsight-admin")
	rGViewer = hdr("g-viewer@x", "patchsight-viewer")
)

func newRepoEnv(t *testing.T) *repoEnv {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	app := func(host, tenant, name, version string) store.HostSnapshot {
		return store.HostSnapshot{Name: host, ZabbixID: host, TenantID: tenant, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true,
			Lang: &inventory.LangScan{GeneratedAt: time.Now(), Packages: []inventory.LangPackage{{Ecosystem: "composer", Name: name,
				Version: version, Path: "/var/www/x/vendor/composer/installed.php", Count: 1}}}}
	}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		app("alpha-web", "a", "glpi/glpi", "10.0.11"), app("bravo-web", "b", "bravo/secretapp", "1.0.0"), app("orphan-x", "", "orphan/app", "2.0.0")}); err != nil {
		t.Fatal(err)
	}
	st.SetAdvisoryPolicy(store.AdvisoryPolicy{Enabled: true, Interval: time.Hour, DetectRepos: true, UpdateCheck: true})
	for name, repo := range map[string]string{"glpi/glpi": "glpi-project/glpi", "bravo/secretapp": "bravo-org/secretrepo", "orphan/app": "orphan-org/app"} {
		if err := st.SaveSuggestions(ctx, name, []store.RepoSuggestion{{Name: name, Repo: repo, Source: store.SuggestSearch, TagState: store.TagFound, Version: "1", Ref: "1"}}, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	runner := rollout.New(rollout.Options{Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 1})
	srv, err := New(Options{Store: st, Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", RepoDetect: true, UpdateCheck: true,
		Tenants: []TenantAccess{
			{ID: "a", ViewerGroup: "pw-a-viewer", AdminGroup: "pw-a-admin"},
			{ID: "b", ViewerGroup: "pw-b-viewer", AdminGroup: "pw-b-admin"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	return &repoEnv{&env{srv: srv, h: srv.Handler(), st: st}}
}

func (e *repoEnv) post(t *testing.T, h http.Header, host string, form url.Values, csrf bool) int {
	t.Helper()
	w := do(e.env, "GET", "/hosts", h, nil)
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			c = k
		}
	}
	if c == nil {
		t.Fatalf("no session for %s (%d)", h.Get("X-Forwarded-Email"), w.Code)
	}
	if csrf {
		form.Set("csrf_token", e.srv.csrfToken(c.Value, h.Get("X-Forwarded-Email")))
	}
	return do(e.env, "POST", "/hosts/"+host+"/apps/repo", withOrigin(h), form, c).Code
}

func (e *repoEnv) effective(t *testing.T) map[string]string {
	t.Helper()
	m, err := e.st.EffectiveAppRepos(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRepoSuggestionIsShownWithEvidenceAndButtonsOnlyForGlobalAdmin(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	b := do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rGAdmin, nil).Body.String()
	for _, want := range []string{"Suggested repository (not confirmed, does not count yet)", `href="https://github.com/glpi-project/glpi"`,
		"GitHub search by the package name", "Claims the name, not verified", "says <code>glpi/glpi</code>", "A tag for version 1 exists",
		"Confirm repo", ">Reject<", "A suggested repository counts only after an admin confirmed it", "Update notices are not security findings", "Not scanned</span>"} {
		if !strings.Contains(b, want) {
			t.Errorf("global admin page lacks %q", want)
		}
	}
	// other roles see the suggestion and the evidence, but no buttons
	for name, h := range map[string]http.Header{"global viewer": rGViewer, "tenant admin": rAAdmin, "tenant viewer": rAViewer} {
		b := do(e.env, "GET", "/hosts/alpha-web/software?origin=php", h, nil).Body.String()
		if !strings.Contains(b, "glpi-project/glpi") || strings.Contains(b, "Confirm repo") || strings.Contains(b, "/apps/repo") {
			t.Errorf("%s: suggestion/buttons wrong", name)
		}
	}
}

func TestRepoConfirmFlowAndEscaping(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	ctx := context.Background()
	form := func(action, app, repo string) url.Values {
		return url.Values{"action": {action}, "app": {app}, "repo": {repo}}
	}
	if code := e.post(t, rGAdmin, "alpha-web", form("confirm", "glpi/glpi", "glpi-project/glpi"), true); code != http.StatusSeeOther {
		t.Fatalf("confirm: %d", code)
	}
	if got := e.effective(t); got["glpi/glpi"] != "glpi-project/glpi" || len(got) != 1 {
		t.Fatalf("effective: %v", got)
	}
	b := do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rGAdmin, nil).Body.String()
	if !strings.Contains(b, "confirmed by an admin") || strings.Contains(b, "Confirm repo") || !strings.Contains(b, "Remove this mapping") {
		t.Errorf("page after confirm:\n%s", b)
	}
	// update notice: shown separately, with the link
	if err := e.st.SaveRelease(ctx, "glpi-project/glpi", "10.1.0", "release"); err != nil {
		t.Fatal(err)
	}
	b = do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rGViewer, nil).Body.String()
	if !strings.Contains(b, "Update available: <a href=\"https://github.com/glpi-project/glpi/releases/tag/10.1.0\"") || !strings.Contains(b, "(installed 10.0.11)") ||
		!strings.Contains(b, "update notice, not a security finding") || !strings.Contains(b, `<span class="chip chip-info">Feature</span>`) {
		t.Errorf("update notice:\n%s", b)
	}
	// reject on another host's application; the repository is not suggested again
	if code := e.post(t, rGAdmin, "orphan-x", form("reject", "orphan/app", "orphan-org/app"), true); code != http.StatusSeeOther {
		t.Fatalf("reject: %d", code)
	}
	if b := do(e.env, "GET", "/hosts/orphan-x/software?origin=php", rGAdmin, nil).Body.String(); strings.Contains(b, "orphan-org/app") {
		t.Error("rejected suggestion still shown")
	}
	if got := e.effective(t); len(got) != 1 {
		t.Errorf("a reject changed the mapping: %v", got)
	}
	// undo
	if code := e.post(t, rGAdmin, "alpha-web", url.Values{"action": {"unconfirm"}, "app": {"glpi/glpi"}}, true); code != http.StatusSeeOther {
		t.Fatalf("unconfirm: %d", code)
	}
	if got := e.effective(t); len(got) != 0 {
		t.Errorf("after unconfirm: %v", got)
	}
	// hostile stored values are escaped, and a repository that is not owner/name is no link
	if err := e.st.SaveSuggestions(ctx, "orphan/app", []store.RepoSuggestion{{Name: "orphan/app", Repo: `x/"><script>alert(1)</script>`, Source: "weird", TagState: "weird", Version: "<i>", Ref: `<b>`}}, 0, ""); err != nil {
		t.Fatal(err)
	}
	b = do(e.env, "GET", "/hosts/orphan-x/software?origin=php", rGAdmin, nil).Body.String()
	if strings.Contains(b, "<script>alert(1)") || strings.Contains(b, "(<b>)") || strings.Contains(b, `href="https://github.com/x/`) {
		t.Errorf("unescaped suggestion text:\n%s", b)
	}
}

func TestRepoDecisionAuthorization(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	okForm := func() url.Values {
		return url.Values{"action": {"confirm"}, "app": {"glpi/glpi"}, "repo": {"glpi-project/glpi"}}
	}
	// a viewer is refused by the route table, a tenant admin by the handler (a mapping is global)
	for name, h := range map[string]http.Header{"global viewer": rGViewer, "tenant viewer": rAViewer, "tenant admin of the host": rAAdmin, "no group": hdr("n@x", "unrelated"), "no auth": nil} {
		code := e.post0(t, h, "alpha-web", okForm())
		if code != http.StatusForbidden && code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want refusal", name, code)
		}
	}
	if got := e.effective(t); len(got) != 0 {
		t.Fatalf("a refused request changed the mapping: %v", got)
	}
	// CSRF is enforced: missing token, wrong token, foreign origin
	if code := e.post(t, rGAdmin, "alpha-web", okForm(), false); code != http.StatusForbidden {
		t.Errorf("no csrf token: %d", code)
	}
	f := okForm()
	f.Set("csrf_token", strings.Repeat("0", 64))
	if code := e.postRaw(t, rGAdmin, "alpha-web", f, true); code != http.StatusForbidden {
		t.Errorf("wrong csrf token: %d", code)
	}
	if code := e.postRaw(t, rGAdmin, "alpha-web", okForm(), false); code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", code)
	}
	if got := e.effective(t); len(got) != 0 {
		t.Fatalf("a request without csrf changed the mapping: %v", got)
	}
	// bad input
	for name, f := range map[string]url.Values{
		"repo is a URL":      {"action": {"confirm"}, "app": {"glpi/glpi"}, "repo": {"https://github.com/evil/x"}},
		"app not composer":   {"action": {"confirm"}, "app": {"GLPI"}, "repo": {"glpi-project/glpi"}},
		"unknown action":     {"action": {"drop"}, "app": {"glpi/glpi"}, "repo": {"glpi-project/glpi"}},
		"never suggested":    {"action": {"confirm"}, "app": {"glpi/glpi"}, "repo": {"evil/repo"}},
		"app not on host":    {"action": {"confirm"}, "app": {"orphan/app"}, "repo": {"orphan-org/app"}},
		"unconfirm no entry": {"action": {"unconfirm"}, "app": {"glpi/glpi"}},
	} {
		if code := e.post(t, rGAdmin, "alpha-web", f, true); code < 400 {
			t.Errorf("%s: %d, want an error", name, code)
		}
	}
	if got := e.effective(t); len(got) != 0 {
		t.Fatalf("invalid input changed the mapping: %v", got)
	}
}

func TestRepoTenantLeaks(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	// tenant a sees its own application, never the other tenant's or the unassigned host's
	b := do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rAViewer, nil).Body.String()
	if !strings.Contains(b, "glpi-project/glpi") {
		t.Fatal("own suggestion missing")
	}
	for _, bad := range []string{"bravo", "secretrepo", "orphan"} {
		if strings.Contains(b, bad) {
			t.Errorf("tenant a page leaks %q", bad)
		}
	}
	for _, host := range []string{"bravo-web", "orphan-x"} {
		for _, h := range []http.Header{rAViewer, rAAdmin} {
			if w := do(e.env, "GET", "/hosts/"+host, h, nil); w.Code != 404 || strings.Contains(w.Body.String(), "secretrepo") || strings.Contains(w.Body.String(), "orphan-org") {
				t.Errorf("GET %s: %d", host, w.Code)
			}
		}
	}
	// a tenant admin cannot decide anything, not even on the other tenant's host
	for _, host := range []string{"bravo-web", "orphan-x", "alpha-web"} {
		if code := e.post0(t, rAAdmin, host, url.Values{"action": {"confirm"}, "app": {"bravo/secretapp"}, "repo": {"bravo-org/secretrepo"}}); code < 400 {
			t.Errorf("tenant admin POST %s: %d", host, code)
		}
	}
	// a global admin must name a host that runs the application: the other tenant's application on alpha-web is a 404
	if code := e.post(t, rGAdmin, "alpha-web", url.Values{"action": {"confirm"}, "app": {"bravo/secretapp"}, "repo": {"bravo-org/secretrepo"}}, true); code != http.StatusNotFound {
		t.Errorf("foreign application: %d", code)
	}
	if got := e.effective(t); len(got) != 0 {
		t.Errorf("leak test changed the mapping: %v", got)
	}
	// the chat-facing and API views stay scoped: tenant a's not-covered list holds only its own application
	apps, err := e.st.NotCoveredAppsScoped(context.Background(), store.TenantScope("a"))
	if err != nil || len(apps) != 1 || apps[0].Name != "glpi/glpi" {
		t.Errorf("scoped apps: %+v %v", apps, err)
	}
}

// post0 sends a POST with a session cookie and token of h (no token possible without auth).
func (e *repoEnv) post0(t *testing.T, h http.Header, host string, form url.Values) int {
	t.Helper()
	if h == nil {
		h = http.Header{}
	}
	if len(h) == 0 || do(e.env, "GET", "/hosts", h, nil).Code == http.StatusForbidden {
		// no identity, or an identity in no group: there is no session to take a token from
		return do(e.env, "POST", "/hosts/"+host+"/apps/repo", withOrigin(h), form).Code
	}
	return e.post(t, h, host, form, true)
}

// postRaw sends the form exactly as given. goodOrigin=false sends a foreign Origin.
func (e *repoEnv) postRaw(t *testing.T, h http.Header, host string, form url.Values, goodOrigin bool) int {
	t.Helper()
	w := do(e.env, "GET", "/hosts", h, nil)
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			c = k
		}
	}
	hh := withOrigin(h)
	if !goodOrigin {
		hh.Set("Origin", "http://evil.test")
		form.Set("csrf_token", e.srv.csrfToken(c.Value, h.Get("X-Forwarded-Email")))
	}
	return do(e.env, "POST", "/hosts/"+host+"/apps/repo", hh, form, c).Code
}

// The categories on the host page and on the fleet page: a feature or security
// release is a notice with a chip; a bug-fix release is only a quiet, collapsed line.
func TestAppUpdateCategories(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	ctx := context.Background()
	for _, m := range [][3]string{{"alpha-web", "glpi/glpi", "glpi-project/glpi"}, {"bravo-web", "bravo/secretapp", "bravo-org/secretrepo"}, {"orphan-x", "orphan/app", "orphan-org/app"}} {
		if code := e.post(t, rGAdmin, m[0], url.Values{"action": {"confirm"}, "app": {m[1]}, "repo": {m[2]}}, true); code != http.StatusSeeOther {
			t.Fatalf("confirm %s: %d", m[1], code)
		}
	}
	for repo, latest := range map[string]string{"glpi-project/glpi": "10.0.20", "bravo-org/secretrepo": "1.1.0", "orphan-org/app": "2.0.1"} {
		if err := e.st.SaveRelease(ctx, repo, latest, "release"); err != nil {
			t.Fatal(err)
		}
	}
	// bug-fix only: no prominent notice, no chip of a notice, a collapsed line
	b := do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rGAdmin, nil).Body.String()
	if strings.Contains(b, "<strong>Update available:") || !strings.Contains(b, "release(s) behind") || !strings.Contains(b, `<details class="more"><summary><span class="chip chip-unk">Bug fix</span>`) {
		t.Errorf("bug-fix on the host page:\n%s", b)
	}
	// the fleet page: the feature release is listed, the bug-fix ones are collapsed
	b = do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String()
	i := strings.Index(b, "behind by bug-fix releases only")
	if i < 0 || !strings.Contains(b[:i], "bravo/secretapp") || !strings.Contains(b[:i], `chip-info">Feature`) || strings.Contains(b[:i], "glpi/glpi") ||
		!strings.Contains(b[i:], "glpi/glpi") || !strings.Contains(b[i:], "orphan/app") || !strings.Contains(b, "not security findings") {
		t.Errorf("fleet page:\n%s", b)
	}
	// a security advisory that the new release fixes: labelled as such
	if err := e.st.SaveAdvisoryMatches(ctx, []store.Finding{{Host: "alpha-web", Ecosystem: store.EcoGitHubRepo, Pkg: "glpi/glpi", Installed: "10.0.11",
		Path: "/var/www/x/vendor/composer/installed.php", VulnID: "CVE-2026-1", Severity: "HIGH", FixedVersion: "10.0.12", Status: "affected", Title: "t"}}, nil); err != nil {
		t.Fatal(err)
	}
	b = do(e.env, "GET", "/hosts/alpha-web/software?origin=php", rGAdmin, nil).Body.String()
	if !strings.Contains(b, `<span class="chip chip-high">Security</span>`) || !strings.Contains(b, "fixes a security problem") {
		t.Errorf("security on the host page:\n%s", b)
	}
	b = do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String()
	if i := strings.Index(b, "behind by bug-fix releases only"); i < 0 || !strings.Contains(b[:i], "glpi/glpi") || !strings.Contains(b[:i], `chip-high">Security`) {
		t.Errorf("security on the fleet page:\n%s", b)
	}
	// a tenant sees only its own hosts
	b = do(e.env, "GET", "/app-updates", rAViewer, nil).Body.String()
	if strings.Contains(b, "bravo/secretapp") || strings.Contains(b, "orphan/app") || !strings.Contains(b, "glpi/glpi") {
		t.Errorf("tenant a fleet page:\n%s", b)
	}
}
