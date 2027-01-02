package web

import (
	"strings"
	"testing"
)

// A filtered /vulns is a drill-down: the result list comes first under a heading that
// names the filters, with a way back to the overview and no overview blocks.
func TestVulnsDrillDownLeadsWithList(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	body := do(e.env, "GET", "/vulns?host=bravo-web&severity=CRITICAL&fix=available", uGViewer, nil).Body.String()
	for _, want := range []string{
		`id="drill-title">Critical CVEs with a fix on bravo-web`,
		`Back to the overview`,
		`href="/vulns"`,
		`Change the filters`,
		`data-serversort`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("drill-down lacks %q", want)
		}
	}
	for _, bad := range []string{`class="funnel"`, `Package updates to install now`, `Findings by priority`, `Act-now CVEs:`} {
		if strings.Contains(body, bad) {
			t.Errorf("drill-down still renders overview block %q", bad)
		}
	}
	if strings.Index(body, `id="drill-title"`) > strings.Index(body, `data-serversort`) {
		t.Error("heading must come before the list")
	}
	// the findings view works the same
	fb := do(e.env, "GET", "/vulns?view=findings&severity=CRITICAL&fix=available", uGViewer, nil).Body.String()
	if !strings.Contains(fb, `id="drill-title">Critical findings with a fix`) || strings.Contains(fb, `class="funnel"`) {
		t.Errorf("findings drill-down wrong")
	}
	// the view and the first page alone do not make a drill-down; a sort or a later page does
	sb := do(e.env, "GET", "/vulns?view=findings&page=1&per=50", uGViewer, nil).Body.String()
	if strings.Contains(sb, `id="drill-title"`) {
		t.Error("the view, the first page and the page size must not make a drill-down")
	}
	for _, q := range []string{"/vulns?sort=severity", "/vulns?view=findings&sort=seen&dir=desc", "/vulns?page=2&per=25"} {
		body := do(e.env, "GET", q, uGViewer, nil).Body.String()
		if !strings.Contains(body, `id="drill-title"`) {
			t.Errorf("%s: the list must start the page with its heading", q)
		}
		for _, bad := range []string{`class="funnel"`, `Package updates to install now`, `Findings by priority`} {
			if strings.Contains(body, bad) {
				t.Errorf("%s still renders the overview block %q", q, bad)
			}
		}
	}
}

func TestVulnsPlainKeepsOverview(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	body := do(e.env, "GET", "/vulns", uGViewer, nil).Body.String()
	if strings.Contains(body, `id="drill-title"`) || strings.Contains(body, "Back to the overview") {
		t.Error("plain /vulns must not be a drill-down")
	}
	if !strings.Contains(body, "Findings by priority") {
		t.Error("plain /vulns lost the overview")
	}
}
