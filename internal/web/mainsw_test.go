package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func newMainEnv(t *testing.T) *repoEnv {
	t.Helper()
	e := newRepoEnv(t)
	ctx := context.Background()
	snap := func(host, tenant string) store.HostSnapshot {
		return store.HostSnapshot{Name: host, ZabbixID: host, TenantID: tenant, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()},
			Containers: []inventory.Container{{Name: "immich", ImageRef: "ghcr.io/immich-app/immich-server:v1.119.0", State: "running"}}}
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap("alpha-web", "a"), snap("bravo-web", "b")}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RecordGitCheckouts(ctx, "alpha-web", []inventory.GitCheckout{{Path: "/opt/mailcow-dockerized", Remote: "https://github.com/mailcow/mailcow-dockerized.git", Head: "abcdef0", Describe: "2024-12"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *repoEnv) postMain(t *testing.T, h http.Header, host string, form url.Values, csrf bool) int {
	t.Helper()
	w := do(e.env, "GET", "/hosts", h, nil)
	var c *http.Cookie
	for _, k := range w.Result().Cookies() {
		if k.Name == sessionCookie {
			c = k
		}
	}
	if c == nil {
		t.Fatalf("no session for %s", h.Get("X-Forwarded-Email"))
	}
	if csrf {
		form.Set("csrf_token", e.srv.csrfToken(c.Value, h.Get("X-Forwarded-Email")))
	}
	return do(e.env, "POST", "/hosts/"+host+"/main-software", withOrigin(h), form, c).Code
}

func TestMainSoftwareSectionAndConfirmFlow(t *testing.T) {
	t.Parallel()
	e := newMainEnv(t)
	ctx := context.Background()
	b := do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String()
	for _, want := range []string{`id="main"`, "Main software of this host", "mailcow-dockerized", "git checkout", "container image",
		`href="https://github.com/mailcow/mailcow-dockerized"`, `value="immich-app/immich-server"`, "the image name (a guess)",
		"This is the main software", "Add software by hand", "never updates anything on a host"} {
		if !strings.Contains(b, want) {
			t.Errorf("global admin page lacks %q", want)
		}
	}
	// other roles see the candidates but no forms
	for name, h := range map[string]http.Header{"global viewer": rGViewer, "tenant admin": rAAdmin, "tenant viewer": rAViewer} {
		b := do(e.env, "GET", "/hosts/alpha-web/software", h, nil).Body.String()
		if !strings.Contains(b, "mailcow-dockerized") || strings.Contains(b, "This is the main software") || strings.Contains(b, "/main-software") {
			t.Errorf("%s: candidates/forms wrong", name)
		}
	}
	confirm := func(ref, repo string) url.Values {
		return url.Values{"action": {"confirm"}, "kind": {"git"}, "ref": {ref}, "repo": {repo}}
	}
	// refused: no CSRF token, viewer, tenant admin (global mapping rule), invalid repository
	if c := e.postMain(t, rGAdmin, "alpha-web", confirm("/opt/mailcow-dockerized", "mailcow/mailcow-dockerized"), false); c != http.StatusForbidden {
		t.Errorf("no csrf: %d", c)
	}
	for name, h := range map[string]http.Header{"global viewer": rGViewer, "tenant admin": rAAdmin} {
		if c := e.postMain(t, h, "alpha-web", confirm("/opt/mailcow-dockerized", "mailcow/mailcow-dockerized"), true); c != http.StatusForbidden {
			t.Errorf("%s: %d", name, c)
		}
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", confirm("/opt/mailcow-dockerized", "../evil"), true); c != http.StatusBadRequest {
		t.Errorf("bad repo: %d", c)
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", confirm("/opt/other", "o/r"), true); c != http.StatusConflict {
		t.Errorf("unknown item: %d", c)
	}
	if m, _ := e.st.MainSoftwareAll(ctx); len(m) != 1 || !m[0].Auto {
		t.Fatalf("a refused request changed state: %+v", m)
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", confirm("/opt/mailcow-dockerized", "mailcow/mailcow-dockerized"), true); c != http.StatusSeeOther {
		t.Fatalf("confirm: %d", c)
	}
	// the manual entry: name and version are validated, markup is refused
	manual := func(name, ver string) url.Values {
		return url.Values{"action": {"confirm"}, "kind": {"manual"}, "name": {name}, "version": {ver}, "repo": {"AdguardTeam/AdGuardHome"}}
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", manual("<script>x</script>", "1.0.0"), true); c != http.StatusBadRequest {
		t.Errorf("markup in a name: %d", c)
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", manual("AdGuardHome", "latest"), true); c != http.StatusBadRequest {
		t.Errorf("version: %d", c)
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", manual("AdGuardHome", "0.107.52"), true); c != http.StatusSeeOther {
		t.Fatalf("manual: %d", c)
	}
	// a release newer than the installed versions: the section and the fleet page show them
	if err := e.st.SaveRelease(ctx, "mailcow/mailcow-dockerized", "2025-01", "tag"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveRelease(ctx, "AdguardTeam/AdGuardHome", "v0.107.60", "release"); err != nil {
		t.Fatal(err)
	}
	b = do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String()
	for _, want := range []string{"AdGuardHome", "0.107.52", "added by hand", "Bug fix", "by version number", "version cannot be compared", "Remove"} {
		if !strings.Contains(b, want) {
			t.Errorf("confirmed section lacks %q", want)
		}
	}
	// the fleet page lists the bug-fix entry (collapsed) with its type; the tenant of the other host sees nothing of it
	f := do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String()
	if !strings.Contains(f, "manual entry") || !strings.Contains(f, "AdGuardHome") || !strings.Contains(f, "<th>Type</th>") {
		t.Errorf("fleet page: %s", f)
	}
	if f := do(e.env, "GET", "/app-updates", hdr("b-viewer@x", "pw-b-viewer"), nil).Body.String(); strings.Contains(f, "AdGuardHome") {
		t.Error("another tenant's main software leaks to the fleet page")
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", url.Values{"action": {"remove"}, "kind": {"manual"}, "ref": {"AdGuardHome"}}, true); c != http.StatusSeeOther {
		t.Errorf("remove: %d", c)
	}
	if m, _ := e.st.MainSoftwareAll(ctx); len(m) != 1 || m[0].Auto {
		t.Errorf("after remove: %+v", m)
	}
}

func TestMainSoftwareFlagsWhyBlockAndEscaping(t *testing.T) {
	t.Parallel()
	e := newMainEnv(t)
	ctx := context.Background()
	if err := e.st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "alpha-web", store.MainManual, "AdGuardHome", "AdguardTeam/AdGuardHome", "0.107.52"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveRelease(ctx, "AdguardTeam/AdGuardHome", "v0.107.54", "release"); err != nil {
		t.Fatal(err)
	}
	notes := "Fixes CVE-2026-1 <script>alert(1)</script>. New: dark mode."
	if _, err := e.st.SyncReleaseNotes(ctx, "AdguardTeam/AdGuardHome", []store.NoteInput{{Version: "v0.107.54", Notes: notes}}); err != nil {
		t.Fatal(err)
	}
	page := func() string { return do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String() }
	// not analysed yet: the old result, labelled; never empty
	if b := page(); !strings.Contains(b, "by version number, notes not analysed yet") || !strings.Contains(b, "Bug fix") {
		t.Errorf("fallback label missing")
	}
	// analysed: two flags at once, the summary and the escaped evidence
	p, _ := e.st.PendingReleaseNotes(ctx, 5, time.Now())
	res := store.ReleaseNote{Security: true, Feature: true, Summary: "Dark mode <b>now</b>", Model: "m",
		Evidence: []store.NoteEvidence{{Flag: "security", Quotes: []string{"Fixes CVE-2026-1 <script>alert(1)</script>."}}, {Flag: "feature", Quotes: []string{"New: dark mode."}}}}
	if err := e.st.SaveNotesAnalysis(ctx, p[0].Repo, p[0].Version, p[0].Hash, res, time.Now()); err != nil {
		t.Fatal(err)
	}
	b := page()
	for _, want := range []string{`chip chip-high">Security`, `chip chip-info">Feature`, "<summary>Why</summary>", "release notes read by the local AI",
		"Dark mode &lt;b&gt;now&lt;/b&gt;", "&lt;script&gt;alert(1)&lt;/script&gt;"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(b, "<script>alert(1)") || strings.Contains(b, "<b>now</b>") {
		t.Error("AI output or release notes rendered unescaped")
	}
	if f := do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String(); !strings.Contains(f, `chip-high">Security`) || !strings.Contains(f, "Feature") {
		t.Errorf("fleet page chips: %s", f)
	}
}
