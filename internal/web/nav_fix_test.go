package web

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// To fix has three tabs, each with its own URL; /overdue redirects to the Overdue tab and keeps its parameters.
func TestFixTabsAndOverdueRedirect(t *testing.T) {
	e, _ := slaEnv(t, true)
	// without KEV data there is no KEV tab on the other tabs (a dead tab); the URL itself still answers
	if _, b := get(e, "/fix"); strings.Contains(b, `href="/fix/kev"`) {
		t.Error("the KEV tab is shown without KEV data")
	}
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	for path, label := range map[string]string{"/fix": "Fix now", "/fix/overdue": "Overdue", "/fix/kev": "KEV"} {
		code, b := get(e, path)
		if code != 200 {
			t.Fatalf("%s: status %d", path, code)
		}
		if !strings.Contains(b, `<a href="`+path+`" class="on" aria-current="page">`+label) {
			t.Errorf("%s: the tab %q is not marked", path, label)
		}
		for _, other := range []string{"/fix", "/fix/overdue", "/fix/kev"} {
			if !strings.Contains(b, `href="`+other+`"`) {
				t.Errorf("%s: no link to the tab %s", path, other)
			}
		}
	}
	for from, to := range map[string]string{
		"/overdue":               "/fix/overdue",
		"/overdue?source=images": "/fix/overdue?source=images",
		"/overdue?tier=0&sort=due&dir=desc&per=25": "/fix/overdue?tier=0&sort=due&dir=desc&per=25",
		"/overdue?host=u1&page=2":                  "/fix/overdue?host=u1&page=2",
	} {
		w := do(e, "GET", from, viewer, nil)
		if w.Code != 302 || w.Header().Get("Location") != to {
			t.Errorf("%s: %d -> %q, want 302 -> %q", from, w.Code, w.Header().Get("Location"), to)
		}
	}
	// without [sla] the tab is not there and the old URL stays a 404, as before
	off, _ := slaEnv(t, false)
	if _, b := get(off, "/fix"); strings.Contains(b, "/fix/overdue") {
		t.Error("the Overdue tab is shown with [sla] off")
	}
	if code, _ := get(off, "/overdue"); code != 404 {
		t.Errorf("/overdue with [sla] off: %d", code)
	}
}

// The KEV tab lists the open CVEs of the CISA list, each linked to its own page; the update tables sort on the server.
func TestFixKEVAndUpdates(t *testing.T) {
	e := fixEnv(t)
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-HFIX", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	_, kev := get(e, "/fix/kev")
	if !strings.Contains(kev, `<a href="/cves/CVE-2026-HFIX">CVE-2026-HFIX</a>`) || strings.Contains(kev, "CVE-2026-HNO") || !strings.Contains(kev, "data-serversort") {
		t.Errorf("KEV tab: %s", regexp.MustCompile(`(?s)<main.*</main>`).FindString(kev))
	}
	_, fix := get(e, "/fix")
	for _, want := range []string{`id="do-now-list"`, `class="sortlink"`, "Items per page", `href="/hosts/web1"`} {
		if !strings.Contains(fix, want) {
			t.Errorf("Fix now tab lacks %q", want)
		}
	}
}

// Packages and images are two views of Fix now, one list at a time; the default is packages.
func TestFixNowShowsOneListAtATime(t *testing.T) {
	e := fixEnv(t)
	if err := e.st.ReplaceKEV(context.Background(), []store.KEVRow{{CVE: "CVE-2026-HFIX", DateAdded: "2026-01-01"}, {CVE: "CVE-2026-CFIX", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	_, pk := get(e, "/fix")
	if !strings.Contains(pk, `id="do-now-list"`) || strings.Contains(pk, `id="do-now-images"`) {
		t.Error("/fix does not show the package list alone")
	}
	_, im := get(e, "/fix?show=images")
	if strings.Contains(im, `id="do-now-list"`) {
		t.Error("/fix?show=images still shows the package list")
	}
}
