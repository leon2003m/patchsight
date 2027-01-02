package web

import (
	"bytes"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func TestBuildPieZeroTotal(t *testing.T) {
	t.Parallel()
	c := buildPie(Chart{Slices: []Slice{{Label: "a"}, {Label: "b"}}})
	if c.Total != 0 {
		t.Fatalf("total %d", c.Total)
	}
	for _, s := range c.Slices {
		if s.Path != "" || s.Full || s.Pct != "0%" {
			t.Errorf("empty pie must draw nothing: %+v", s)
		}
	}
}

func TestBuildPieSingleFullSlice(t *testing.T) {
	t.Parallel()
	c := buildPie(Chart{Slices: []Slice{{Label: "a", Count: 7}, {Label: "b"}}})
	if !c.Slices[0].Full || c.Slices[0].Path != "" || c.Slices[0].Pct != "100.0%" {
		t.Errorf("a 100%% slice is a circle, not an arc: %+v", c.Slices[0])
	}
	if c.Slices[1].Full || c.Slices[1].Path != "" {
		t.Errorf("zero slice must not draw: %+v", c.Slices[1])
	}
}

func TestBuildPieWedges(t *testing.T) {
	t.Parallel()
	c := buildPie(Chart{Slices: []Slice{{Label: "a", Count: 3}, {Label: "b", Count: 1}}})
	if !strings.Contains(c.Slices[0].Path, " 0 1 1 ") || c.Slices[0].Pct != "75.0%" {
		t.Errorf("75%% wedge needs the large-arc flag: %+v", c.Slices[0])
	}
	if !strings.Contains(c.Slices[1].Path, " 0 0 1 ") {
		t.Errorf("25%% wedge: %+v", c.Slices[1])
	}
	// the second wedge starts where the first ends
	end := func(p string) string { i := strings.LastIndex(p, " 1 "); return strings.TrimSuffix(p[i+3:], " Z") }
	start := func(p string) string { f := strings.Fields(p); return strings.TrimPrefix(f[1], "L") }
	if end(c.Slices[0].Path) != start(c.Slices[1].Path) {
		t.Errorf("wedges do not meet: %q / %q", c.Slices[0].Path, c.Slices[1].Path)
	}
}

func TestOverviewChartsRender(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	render := func(o store.Overview) string {
		var buf bytes.Buffer
		if err := e.srv.pages["hosts"].ExecuteTemplate(&buf, "layout", pageData{Charts: overviewCharts(o)}); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	empty := render(store.Overview{})
	if !strings.Contains(empty, "Nothing to show yet") || strings.Contains(empty, `<rect class="pie-`) || strings.Contains(empty, "NaN") {
		t.Error("zero total must render no bar segment")
	}
	one := render(store.Overview{Hosts: 3, HostsNoKnown: 3, HostsCodeExecNone: 3, Packages: 5, PackagesVulnerable: 0})
	if !strings.Contains(one, `<rect class="pie-ok"`) || strings.Contains(one, "NaN") {
		t.Error("single slice must render as a full-width bar segment")
	}
	if !strings.Contains(one, "No known findings</span><strong>") || strings.Contains(strings.ToLower(one), "safe</span><strong>") {
		t.Error("label must be 'no known findings', never 'safe'")
	}
	many := render(store.Overview{Hosts: 4, HostsCritical: 3, HostsCriticalReboot: 1, HostsCriticalNoAction: 1, HostsHigh: 1, HostsNotCovered: 2})
	for _, want := range []string{`Not covered / scan failing</span><strong>`, `href="/vulns?severity=CRITICAL"`, `<rect class="pie-c1"`, `Critical, fix available</a><strong>1</strong>`, `Critical, only no-fix, orphaned or old-kernel cleanup</a><strong>1</strong>`, `fix=available`, `Critical, fixed but reboot pending</a><strong>1</strong>`, `kernel=reboot`} {
		if !strings.Contains(many, want) {
			t.Errorf("missing %q", want)
		}
	}
}
