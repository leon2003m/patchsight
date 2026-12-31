package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// The navigation restructure keeps every old URL: a page that moved answers 302 and
// the new place keeps every query parameter (except the one that became part of the path).
func TestOldURLsRedirect(t *testing.T) {
	e := newHistEnv(t)
	for _, tc := range []struct{ from, to string }{
		{"/history/cve?id=CVE-2026-5000", "/cves/CVE-2026-5000/timeline"},
		{"/history/cve?id=CVE-2026-5000&date=2026-11-28&mode=exposed", "/cves/CVE-2026-5000/timeline?date=2026-11-28&mode=exposed"},
		{"/history/cve?id=CVE-2026-5000&tbl=hlives&sort=host&dir=asc&per=50&page=2", "/cves/CVE-2026-5000/timeline?dir=asc&page=2&per=50&sort=host&tbl=hlives"},
		{"/history/package?name=openssl", "/package/history?name=openssl"},
		{"/history/package?name=openssl&sort=duration&dir=desc&per=50&page=2", "/package/history?dir=desc&name=openssl&page=2&per=50&sort=duration"},
		{"/history/package", "/packages"},
		{"/history/cve", "/history"},
		{"/history/cve?id=", "/history"},
	} {
		w := do(e.env, "GET", tc.from, histG, nil)
		if w.Code != http.StatusFound || w.Header().Get("Location") != tc.to {
			t.Errorf("%s: %d -> %q, want 302 -> %q", tc.from, w.Code, w.Header().Get("Location"), tc.to)
		}
	}
	// an id that is no id is an error on /history (TestHistoryLookupInlineError); a redirect never carries it into a path
	if w := do(e.env, "GET", "/history/cve?id=../x", histG, nil); w.Code != http.StatusUnprocessableEntity || w.Header().Get("Location") != "" {
		t.Errorf("hostile id: status %d, want 422", w.Code)
	}
}

// getL is a GET as the global viewer of the leak fixture; it fails the test on another status.
func getL(t *testing.T, e *leakEnv, path string, want int) string {
	t.Helper()
	w := do(e.env, "GET", path, uGViewer, nil)
	if w.Code != want {
		t.Fatalf("GET %s: %d, want %d", path, w.Code, want)
	}
	return w.Body.String()
}

// The CVE page is one flat page: no tab row, the table "Affected here" sorted and paged on the server,
// one breadcrumb, a link to the timeline. The old tab URLs redirect to its sections.
func TestCVEFlatPage(t *testing.T) {
	e := newLeakEnv(t)
	e.srv.history = true // the link to the timeline
	e.h = e.srv.Handler()
	base := "/cves/CVE-2026-2000"
	ov := getL(t, e, base, 200)
	for _, bad := range []string{`aria-label="CVE sections"`, `class="seg subnav"`} {
		if strings.Contains(ov, bad) {
			t.Errorf("the CVE page has a tab row (%s)", bad)
		}
	}
	if n := strings.Count(ov, `aria-label="Breadcrumb"`); n != 1 {
		t.Errorf("the CVE page has %d breadcrumbs, want 1", n)
	}
	for _, want := range []string{`id="affected"`, `data-serversort`, `class="sortlink"`, "Items per page", "Affected here", `href="/hosts/bravo-web"`, `href="/hosts/bravo-web/assess?cve=CVE-2026-2000"`,
		`href="` + base + `/timeline"`} {
		if !strings.Contains(ov, want) {
			t.Errorf("the CVE page lacks %q", want)
		}
	}
	asc := getL(t, e, base+"?sort=host&dir=asc", 200)
	desc := getL(t, e, base+"?sort=host&dir=desc", 200)
	first := func(b string) bool {
		return strings.Index(b, `href="/hosts/bravo-web"`) < strings.Index(b, `href="/hosts/orphan-x"`)
	}
	if first(asc) == first(desc) {
		t.Error("the host sort does not flip the rows")
	}
	for from, to := range map[string]string{
		base + "/hosts":                    base + "#affected",
		base + "/hosts?sort=host&dir=desc": base + "?sort=host&dir=desc#affected",
		base + "/assessment":               base + "#assessments",
	} {
		w := do(e.env, "GET", from, uGViewer, nil)
		if w.Code != http.StatusFound || w.Header().Get("Location") != to {
			t.Errorf("%s: %d -> %q, want 302 -> %q", from, w.Code, w.Header().Get("Location"), to)
		}
	}
	tl := getL(t, e, base+"/timeline", 200)
	if strings.Count(tl, `aria-label="Breadcrumb"`) != 1 || !strings.Contains(tl, `<a href="`+base+`">CVE-2026-2000</a>`) {
		t.Error("the timeline page lacks its single breadcrumb")
	}
	if strings.Contains(tl, "Lives per container</h2>") || strings.Contains(tl, "<h3>Data of the chart</h3>") {
		t.Error("the timeline page renders tables that were not asked for")
	}
}

// Every page below the top level has a breadcrumb line that leads back up; a top-level
// page has none.
func TestBreadcrumbs(t *testing.T) {
	e := newLeakEnv(t)
	crumb := regexp.MustCompile(`(?s)<div class="crumb"[^>]*>(.*?)</div>`)
	const sep = ` <span aria-hidden="true">/</span> `
	for path, want := range map[string]string{
		"/cves/CVE-2026-2000":                       `<span class="grp">Inventory <span aria-hidden="true">/</span> </span><a href="/vulns">Vulnerabilities</a>` + sep + `<span aria-current="page">CVE-2026-2000</span>`,
		"/cves/CVE-2026-2000/timeline":              `<a href="/cves/CVE-2026-2000">CVE-2026-2000</a>` + sep + `<span aria-current="page">Timeline</span>`,
		"/hosts/bravo-web":                          `<a href="/hosts">Hosts</a>` + sep + `<span aria-current="page">bravo-web</span>`,
		"/hosts/bravo-web/vulns":                    `<a href="/hosts/bravo-web">bravo-web</a>` + sep + `<span aria-current="page">Vulnerabilities</span>`,
		"/hosts/bravo-web/assess?cve=CVE-2026-2000": `<a href="/cves/CVE-2026-2000">CVE-2026-2000</a>`,
	} {
		b := getL(t, e, path, 200)
		m := crumb.FindStringSubmatch(b)
		if m == nil || !strings.Contains(m[1], want) {
			t.Errorf("%s: breadcrumb %q lacks %q", path, strings.TrimSpace(strings.Join(m, "")), want)
		}
	}
	for _, path := range []string{"/", "/hosts", "/vulns", "/packages", "/containers", "/proposals", "/history", "/history/changes", "/history/day", "/history/trends"} {
		if b := getL(t, e, path, 200); strings.Contains(b, `class="crumb"`) {
			t.Errorf("%s: a top-level page has a breadcrumb", path)
		}
	}
}

// The package page has no tab row: it links to the CVE history (its own page) and to the CVEs of the package.
func TestPackagePageLinks(t *testing.T) {
	e := newHistEnv(t)
	hosts := e.get(t, histG, "/package?kind=dpkg&name=openssl", 200)
	hist := e.get(t, histG, "/package/history?kind=dpkg&name=openssl", 200)
	for _, want := range []string{`href="/package/history?kind=dpkg&amp;name=openssl"`, `href="/vulns?q=openssl"`} {
		if !strings.Contains(hosts, want) {
			t.Errorf("the package page lacks %q", want)
		}
	}
	for page, b := range map[string]string{"package": hosts, "history": hist} {
		if strings.Contains(b, `aria-label="Package sections"`) || strings.Contains(b, `class="seg subnav"`) {
			t.Errorf("the %s page has a tab row", page)
		}
		if n := strings.Count(b, `aria-label="Breadcrumb"`); n != 1 {
			t.Errorf("the %s page has %d breadcrumbs", page, n)
		}
		if !strings.Contains(b, "openssl") {
			t.Errorf("the %s page does not show the package asked for", page)
		}
	}
	if strings.Contains(hosts, "Open for") || strings.Contains(hist, "Installed version") {
		t.Error("a package page renders the table of the other page")
	}
}

// The group of a trail follows its first step; a page without a trail has no group. Every group name
// is one of the menu.
func TestCrumbGroups(t *testing.T) {
	if got := crumbGroup(nil); got != "" {
		t.Errorf("no trail: %q", got)
	}
	for page, p := range crumbParent {
		if crumbGroup([]crumb{p}) == "" {
			t.Errorf("%s: the trail has no menu group", page)
		}
	}
	for _, page := range []string{"history_day", "history_changes", "history_trends", "crypto_libs"} {
		if c := autoCrumbs(page, pageData{Title: "x"}); c != nil {
			t.Errorf("%s has a section bar and a breadcrumb: %v", page, c)
		}
	}
}
