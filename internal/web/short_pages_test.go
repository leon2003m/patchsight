package web

import (
	"strings"
	"testing"
)

// Legends, "How to read" blocks and "Why these?" are closed by default.
func TestLongBlocksClosedByDefault(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	seen := 0
	for _, path := range []string{"/hosts", "/vulns", "/vulns?view=findings"} {
		body := do(e, "GET", path, viewer, nil).Body.String()
		for _, d := range strings.Split(body, "<details")[1:] {
			tag := d[:strings.Index(d, ">")]
			if !strings.Contains(tag, `class="legendbox`) && !strings.Contains(tag, `class="how`) {
				continue
			}
			seen++
			if strings.Contains(tag, " open") {
				t.Errorf("%s: <details%s> is open by default", path, tag)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no legend or how block found")
	}
}

// The default page size is 25 and the selector shows it as chosen; per= still wins.
func TestDefaultPageSize25(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	n := 0
	for _, path := range []string{"/vulns", "/vulns?view=findings", "/proposals", "/fix/overdue"} {
		body := do(e, "GET", path, viewer, nil).Body.String()
		i := strings.Index(body, `class="pagesize"`)
		if i < 0 {
			continue // the table is empty in this fixture
		}
		n++
		sel := body[i : i+strings.Index(body[i:], "</select>")]
		if !strings.Contains(sel, `<option value="25" selected>`) {
			t.Errorf("%s: default is not 25: %s", path, sel)
		}
	}
	if n == 0 {
		t.Fatal("no page size selector found")
	}
	body := do(e, "GET", "/vulns?per=100", viewer, nil).Body.String()
	if !strings.Contains(body, `<option value="100" selected>`) {
		t.Errorf("per=100 not chosen")
	}
}

// The five charts sit in one card with tabs: a tab list with one tab per panel
// (roles and aria links), the first tab selected, and tabs.js is loaded.
func TestSevChartTabs(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/history", 200)
	for _, want := range []string{`data-tabs`, `role="tablist"`, `role="tabpanel"`, `aria-controls="hp-4"`, `aria-labelledby="ht-4"`, `/static/tabs.js`} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q", want)
		}
	}
	if n := strings.Count(b, `role="tab"`); n != 5 {
		t.Errorf("want 5 tabs, got %d", n)
	}
	if strings.Count(b, `aria-selected="true"`) != 1 {
		t.Errorf("want exactly one selected tab")
	}
}
