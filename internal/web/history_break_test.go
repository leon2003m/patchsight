package web

import (
	"fmt"
	"html/template"
	"math"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

func noBadSVG(t *testing.T, name, b string) {
	t.Helper()
	svg := histSVG(b)
	if svg == "" {
		t.Errorf("%s: no chart", name)
		return
	}
	for _, bad := range []string{"NaN", "style=", "<script", "javascript:"} {
		if strings.Contains(svg, bad) {
			t.Errorf("%s: chart contains %q", name, bad)
		}
	}
}

func TestHistoryOverviewPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/history", 200)
	for _, s := range []string{"Open at the same time, by severity", `class="hchart"`, "Data of the chart", "/history/day",
		"/history/changes", "/history/trends", "data-serversort", `href="/history" class="on"`} {
		if !strings.Contains(b, s) {
			t.Errorf("overview lacks %q", s)
		}
	}
	noBadSVG(t, "overview", b)
	// one clickable column per snapshot day of tenant a (days 0, 2, 5, 8, 10), each leading to that day's breakdown
	if n := strings.Count(histSVG(b), `class="hf-hit"`); n != 5 {
		t.Errorf("hit areas: %d, want 5", n)
	}
	if !strings.Contains(b, `href="/history/day?date=`+e.day(5)+`"`) {
		t.Errorf("no link to day %s", e.day(5))
	}
	if strings.Contains(b, "bravo") {
		t.Error("tenant a sees tenant b")
	}
	// the numbers are the store's: day 0 of tenant a has findings of both of its tenants' hosts, not the other tenant's
	ser, err := e.st.HistorySevSeries(t.Context(), store.TenantScope("a"), "", 0, time.Now().Unix()+86400)
	if err != nil || len(ser) != 5 {
		t.Fatalf("series: %+v %v", ser, err)
	}
	g, _ := e.st.HistorySevSeries(t.Context(), store.AllScope, "", 0, time.Now().Unix()+86400)
	if g[0].Total() <= ser[0].Total() {
		t.Errorf("global %d must exceed tenant a %d", g[0].Total(), ser[0].Total())
	}
	for _, p := range []string{"/history?range=30d", "/history?range=all", "/history?range=bogus", "/history?sort=total&dir=asc&per=25", "/history?sort=x'%3Bdrop"} {
		e.get(t, histA, p, 200)
	}
	if a := e.get(t, histA, "/history?sort=total&dir=desc", 200); !strings.Contains(a, "data-serversort") {
		t.Error("sortable table")
	}
	if x := e.get(t, hdr("nobody@x", "unrelated"), "/history", 403); strings.Contains(x, "alpha-") {
		t.Error("no-tenant user")
	}
	// the nav entry leads here, from every page
	if v := e.get(t, histA, "/history/day", 200); !strings.Contains(v, `href="/history"`) {
		t.Error("nav item")
	}
}

func TestHistoryDayBreakdown(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	d3 := e.day(3)
	b := e.get(t, histA, "/history/day?date="+d3, 200)
	for _, s := range []string{`/history/day?date=` + d3 + `&amp;host=alpha-1`, "data-serversort"} {
		if !strings.Contains(b, s) {
			t.Errorf("fleet day lacks %q", s)
		}
	}
	// the CVE list is the second view of the page (?show=cves)
	cb := e.get(t, histA, "/history/day?date="+d3+"&show=cves", 200)
	for _, s := range []string{"CVEs open on " + d3, "CVE-2026-5000", `/cves/CVE-2026-5000`, "data-serversort"} {
		if !strings.Contains(cb, s) {
			t.Errorf("fleet day CVE view lacks %q", s)
		}
	}
	for _, bad := range []string{"CVE-2026-5001", "bravo"} {
		if strings.Contains(b, bad) || strings.Contains(cb, bad) {
			t.Errorf("tenant a sees %q", bad)
		}
	}
	if gb := e.get(t, histG, "/history/day?date="+d3+"&show=cves", 200); !strings.Contains(gb, "CVE-2026-5001") {
		t.Error("global viewer sees the other tenant's CVE")
	}
	// one host: alpha-1 still had CVE-2026-5000 on day 3 (fixed on day 5)
	h := e.get(t, histA, "/history/day?date="+d3+"&host=alpha-1", 200)
	for _, s := range []string{"alpha-1 on " + d3, "CVE-2026-5000", `/cves/CVE-2026-5000`, `/package/history?kind=os&amp;name=openssl`, "Open for", "<th", "data-serversort"} {
		if !strings.Contains(h, s) {
			t.Errorf("host day lacks %q", s)
		}
	}
	if strings.Contains(h, "alpha-2") || strings.Contains(h, "still open") {
		t.Error("host day shows other hosts, or says still open for a finding that closed later")
	}
	if after := e.get(t, histA, "/history/day?date="+e.day(7)+"&host=alpha-1", 200); !strings.Contains(after, "No finding was open on this host") {
		t.Error("after the fix the host has nothing open")
	}
	if still := e.get(t, histA, "/history/day?date="+e.day(7)+"&host=alpha-2", 200); !strings.Contains(still, "still open") {
		t.Error("alpha-2 still has it on day 7")
	}
	// a day that the history does not cover is unknown, never clean: alpha-3 was first seen on day 2 and
	// first scanned on day 10; day -3 is before recording began; alpha-2 has a failing scan from day 8 on
	for name, path := range map[string]string{
		"not scanned yet":        "/history/day?date=" + e.day(4) + "&host=alpha-3",
		"before recording began": "/history/day?date=" + e.day(-3) + "&host=alpha-1",
		"before the host":        "/history/day?date=" + e.day(1) + "&host=alpha-3",
	} {
		x := e.get(t, histA, path, 200)
		if strings.Contains(x, "No finding was open on this host") || !strings.Contains(x, "is unknown") || !strings.Contains(x, "This is not a clean state") {
			t.Errorf("%s: an uncovered day is shown as clean", name)
		}
	}
	if x := e.get(t, histA, "/history/day?date="+e.day(9)+"&host=alpha-2", 200); !strings.Contains(x, "is unknown") || !strings.Contains(x, "host scan failing") || !strings.Contains(x, "CVE-2026-5000") {
		t.Error("a host in a scan gap shows its known findings without the gap note")
	}
	if x := e.get(t, histA, "/history/day?date="+e.day(11)+"&host=alpha-3", 200); strings.Contains(x, "is unknown") || !strings.Contains(x, "CVE-2026-5000") {
		t.Error("a covered day carries the unknown note")
	}
	// scope and escaping
	e.get(t, histB, "/history/day?date="+d3+"&host=alpha-1", 404)
	if x := e.get(t, histA, "/history/day?date="+d3+"&host=%3Cscript%3Ealert(1)%3C/script%3E", 404); strings.Contains(x, "<script>alert") {
		t.Error("host name is not escaped")
	}
	e.get(t, histA, "/history/day?date=nope&host=alpha-1", 400)
	e.get(t, histA, "/history/day?date="+d3+"&host=alpha-1&c_sort=duration&c_dir=desc&c_per=25", 200)
	e.get(t, histA, "/history/day?date="+d3+"&c_sort=severity&c_per=25&c_page=2", 200)
	e.get(t, hdr("nobody@x", "unrelated"), "/history/day?date="+d3+"&host=alpha-1", 403)
}

func TestHistoryHostChartAndLinks(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	p := "/hosts/alpha-1/history?from=" + e.day(0) + "&to=" + e.day(12)
	b := e.get(t, histA, p, 200) + e.get(t, histA, p+"&view=pkgs", 200) + e.get(t, histA, p+"&view=findings", 200)
	for _, s := range []string{"Open at the same time, by severity", `class="hchart"`, `/history/day?date=` + e.day(5) + `&amp;host=alpha-1`,
		`/cves/CVE-2026-5000`, `/package/history?kind=os&amp;name=openssl`, "id=\"open-days\""} {
		if !strings.Contains(b, s) {
			t.Errorf("host history lacks %q", s)
		}
	}
	noBadSVG(t, "host", b)
	if n := strings.Count(histSVG(b), `class="hf-hit"`); n != 5 {
		t.Errorf("host hit areas: %d, want 5", n)
	}
	if strings.Contains(b, "bravo") {
		t.Error("leak")
	}
	e.get(t, histB, p, 404)
	e.get(t, histA, p+"&d_sort=total&d_dir=asc&d_per=25", 200)
	// a range with no snapshot says so and draws no chart
	if x := e.get(t, histA, "/hosts/alpha-1/history?from=2020-01-01&to=2020-01-31", 200); !strings.Contains(x, "No daily snapshot of this host") {
		t.Error("empty range")
	}
}

func TestHistoryPackagePage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/package/history?name=openssl", 200)
	for _, s := range []string{"openssl", "CVE-2026-5000", `/cves/CVE-2026-5000`, `/hosts/alpha-1/history`, `/hosts/alpha-2/history`,
		"Open for", "still open", "data-serversort", "<th"} {
		if !strings.Contains(b, s) {
			t.Errorf("package page lacks %q", s)
		}
	}
	if !strings.Contains(b, `/history/day?date=`+e.day(0)+`&amp;host=alpha-`) || !strings.Contains(b, " d ") {
		t.Error("opened day link or duration missing")
	}
	if strings.Contains(b, "bravo") || strings.Contains(b, "CVE-2026-5001") {
		t.Error("tenant a sees tenant b")
	}
	// the other tenant's package
	if a := e.get(t, histA, "/package/history?name=otherpkg", 200); !strings.Contains(a, "No history for otherpkg") || strings.Contains(a, "bravo") {
		t.Error("tenant a must see no history of tenant b's package")
	}
	if bb := e.get(t, histB, "/package/history?name=otherpkg", 200); !strings.Contains(bb, "CVE-2026-5001") || !strings.Contains(bb, "bravo-1") {
		t.Error("tenant b sees its own package")
	}
	if g := e.get(t, histG, "/package/history?name=openssl", 200); !strings.Contains(g, "bravo-1") || !strings.Contains(g, "alpha-1") {
		t.Error("global viewer")
	}
	// the source package name finds the same lives; sorting and paging are server side
	e.get(t, histA, "/package/history?name=openssl&sort=duration&dir=desc&per=25&page=1", 200)
	e.get(t, histA, "/package/history?name=openssl&sort=bogus", 200)
	// the old URL redirects, an empty name goes to the package list
	for from, to := range map[string]string{"/history/package": "/packages", "/history/package?name=": "/packages", "/history/package?name=openssl&sort=duration&per=50": "/package/history?name=openssl&per=50&sort=duration"} {
		if w := do(e.env, "GET", from, histA, nil); w.Code != 302 || w.Header().Get("Location") != to {
			t.Errorf("%s: %d -> %q, want 302 -> %q", from, w.Code, w.Header().Get("Location"), to)
		}
	}
	for _, bad := range []string{"%3Cb%3E", "a%20b", "..%2F..%2Fx%22", "a%22b"} {
		if x := e.get(t, histA, "/package/history?name="+bad, 400); strings.Contains(x, "<b>") {
			t.Errorf("%s not escaped", bad)
		}
	}
	e.get(t, hdr("nobody@x", "unrelated"), "/package/history?name=openssl", 403)
}

func TestHistoryCVEPageLinks(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/cves/CVE-2026-5000/timeline", 200)
	for _, s := range []string{`/hosts/alpha-1/history`, `/package/history?kind=os&amp;name=openssl`, "Open for", `/history/day?date=` + e.day(0) + `&amp;host=alpha-`} {
		if !strings.Contains(b, s) {
			t.Errorf("CVE page lacks %q", s)
		}
	}
	e.get(t, histA, "/cves/CVE-2026-5000/timeline?tbl=hlives&sort=duration&dir=desc", 200)
}

func TestVulnsHistoryChart(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	if !strings.Contains(e.get(t, histA, "/history", 200), "History</a>") {
		t.Skip("history is off in this environment")
	}
	b := e.get(t, histA, "/vulns", 200)
	if strings.Contains(b, "Open at the same time") {
		if !strings.Contains(b, `href="/history"`) || !strings.Contains(b, `/history/day?date=`) {
			t.Error("vulns chart lacks its links")
		}
		noBadSVG(t, "vulns", b)
	}
}

// A life on a host that left the inventory is not shown as "still open".
func TestHistLifeRowsGoneHost(t *testing.T) {
	t.Parallel()
	gone, closed := int64(1_800_000_000), int64(1_790_000_000)
	rows := histLifeRows([]store.HistLife{
		{Host: "h", Vuln: "CVE-1", Pkg: "p", OpenedAt: 1_780_000_000, GoneAt: &gone, Secs: gone - 1_780_000_000},
		{Host: "h", Vuln: "CVE-2", Pkg: "p", OpenedAt: 1_780_000_000, Secs: 60},
		{Host: "h", Vuln: "CVE-3", Pkg: "p", OpenedAt: 1_780_000_000, ClosedAt: &closed, Reason: 1},
	})
	if rows[0].Open || !strings.Contains(rows[0].Closed, "host missing since") {
		t.Errorf("gone host: %+v", rows[0])
	}
	if !rows[1].Open || rows[1].Closed != "" {
		t.Errorf("open life: %+v", rows[1])
	}
	if rows[2].Open || rows[2].Closed != histTS(closed) {
		t.Errorf("closed life: %+v", rows[2])
	}
}

func sevDays(first int64, sev ...[5]int) []store.HistSevDay {
	var days []store.HistSevDay
	for i, s := range sev {
		days = append(days, store.HistSevDay{Day: first + int64(i)*86400, Sev: s})
	}
	return days
}

// The severity chart is a line chart: one line per severity that occurs, each
// at its own count (not stacked), and the y axis ends at the largest count of
// one severity.
func TestSevChartLines(t *testing.T) {
	t.Parallel()
	const day0 = 1_795_046_400 // a UTC midnight
	days := sevDays(day0, [5]int{4, 10, 0, 0, 2}, [5]int{8, 10, 0, 0, 1}, [5]int{20, 5, 0, 0, 0})
	c, legend := buildSevChart(days, "the fleet", func(d string) template.URL { return histDayLink(d, "") })
	if c.Empty {
		t.Fatal("want a chart")
	}
	// critical, high and unrated occur; medium and low do not
	want := []string{"hf-l0", "hf-l1", "hf-l4"}
	if len(c.Lines) != len(want) || len(legend) != len(want) || len(c.Marks) != len(want) {
		t.Fatalf("lines %d, marks %d, legend %d, want %d each", len(c.Lines), len(c.Marks), len(legend), len(want))
	}
	for i, w := range want {
		if c.Lines[i].Class != w || legend[i].Line != w {
			t.Errorf("line %d: class %q, legend %q, want %q", i, c.Lines[i].Class, legend[i].Line, w)
		}
		if legend[i].Mark != c.Marks[i].Class || legend[i].MarkD == "" {
			t.Errorf("legend %d does not show the marker of its line: %+v", i, legend[i])
		}
		if strings.Contains(c.Lines[i].D, "Z") || strings.Count(c.Lines[i].D, "M") != 1 || strings.Count(c.Lines[i].D, "L") != 2 {
			t.Errorf("line %d is not one open path over 3 days: %q", i, c.Lines[i].D)
		}
	}
	// unstacked: the axis is scaled to the largest single count (20: top tick 25,
	// round, with headroom), not to the totals (25 or 16). Critical ends at 20 of
	// 25; high starts at 10 of 25, where a stacked high would not be.
	if got := c.YTicks[len(c.YTicks)-1].Label; got != "25" {
		t.Errorf("y top %s, want 25", got)
	}
	yAt := func(n float64) float64 { return float64(c.PlotB) - n/25*float64(c.PlotB-c.PlotT) }
	end, start := fmt.Sprintf(",%.1f", yAt(20)), fmt.Sprintf("M%.1f,%.1f ", float64(c.PlotL), yAt(10))
	if !strings.HasSuffix(c.Lines[0].D, end) {
		t.Errorf("critical must end at 20 (%s): %q", end, c.Lines[0].D)
	}
	if !strings.HasPrefix(c.Lines[1].D, start) {
		t.Errorf("high must start at 10 (%s): %q", start, c.Lines[1].D)
	}
	// the last unrated value is 0: the line goes to the base line
	if !strings.HasSuffix(c.Lines[2].D, fmt.Sprintf(",%.1f", float64(c.PlotB))) {
		t.Errorf("unrated must end at 0: %q", c.Lines[2].D)
	}
	if len(c.Hits) != 3 || !strings.Contains(c.Hits[0].Tip, "16 open, 4 critical, 10 high, 2 unrated") {
		t.Errorf("hits: %+v", c.Hits)
	}
	for _, s := range []string{"one line per severity", "25 open, 20 critical, 5 high", "largest count of one severity at once is 20"} {
		if !strings.Contains(c.Label, s) {
			t.Errorf("label lacks %q: %s", s, c.Label)
		}
	}
}

// Snapshots more than fcGapSecs apart are not joined, and a lone snapshot is a
// marker for each severity. A long series has markers only there.
func TestSevChartGapsAndMarkers(t *testing.T) {
	t.Parallel()
	const day0 = 1_795_046_400
	days := sevDays(day0, [5]int{1, 2, 0, 0, 0}, [5]int{2, 2, 0, 0, 0})
	days = append(days, store.HistSevDay{Day: day0 + 20*86400, Sev: [5]int{3, 1, 0, 0, 0}})
	days = append(days, sevDays(day0+40*86400, [5]int{3, 1, 0, 0, 0}, [5]int{2, 1, 0, 0, 0})...)
	c, _ := buildSevChart(days, "host x", nil)
	if len(c.Lines) != 2 || len(c.Hits) != 0 {
		t.Fatalf("lines %d hits %d", len(c.Lines), len(c.Hits))
	}
	for _, l := range c.Lines {
		if strings.Count(l.D, "M") != 2 || strings.Count(l.D, "L") != 2 {
			t.Errorf("want two runs of two points: %q", l.D)
		}
	}
	// 5 days are few: every point has a marker; circles (two arcs each) for critical
	if n := strings.Count(c.Marks[0].D, "a"); n != 10 {
		t.Errorf("critical markers: %d arcs, want 10", n)
	}
	// 40 days in a row, a gap, one lone day, a gap, 40 days in a row
	var long []store.HistSevDay
	for i := 0; i < 40; i++ {
		long = append(long, store.HistSevDay{Day: day0 + int64(i)*86400, Sev: [5]int{i, 0, 0, 0, 0}})
	}
	long = append(long, store.HistSevDay{Day: day0 + 60*86400, Sev: [5]int{7, 0, 0, 0, 0}})
	for i := 80; i < 120; i++ {
		long = append(long, store.HistSevDay{Day: day0 + int64(i)*86400, Sev: [5]int{i, 0, 0, 0, 0}})
	}
	c, _ = buildSevChart(long, "the fleet", nil)
	if len(c.Marks) != 1 || strings.Count(c.Marks[0].D, "M") != 1 {
		t.Errorf("long series: only the lone day gets a marker: %+v", c.Marks)
	}
	if len(c.Lines) != 1 || strings.Count(c.Lines[0].D, "M") != 2 {
		t.Errorf("long series: want two runs: %+v", c.Lines)
	}
	if strings.Contains(fmt.Sprint(c), "NaN") {
		t.Error("NaN")
	}
}

// No date is printed twice on the x axis, also when the range has only a few
// days, and the labels do not run over each other or out of the chart.
func TestSevChartXTicksUnique(t *testing.T) {
	t.Parallel()
	const day0 = 1_795_046_400
	for _, n := range []int{2, 3, 4, 7, 12, 90, 400} {
		var sev [][5]int
		for i := 0; i < n; i++ {
			sev = append(sev, [5]int{i + 1, 1, 0, 0, 0})
		}
		// snapshots late in the day, like the daily job writes them
		days := sevDays(day0+86399, sev...)
		c, _ := buildSevChart(days, "the fleet", nil)
		if want := min(n, fcMaxXTickCnt); (n <= 3 && len(c.XTicks) != n) || len(c.XTicks) < 2 || len(c.XTicks) > want {
			t.Errorf("%d days: %d ticks, want 2 to %d (all days up to 3)", n, len(c.XTicks), want)
		}
		seen := map[string]bool{}
		for _, tk := range c.XTicks {
			if seen[tk.Label] {
				t.Errorf("%d days: label %s twice", n, tk.Label)
			}
			seen[tk.Label] = true
		}
		assertChartTextInside(t, c)
		if !seen[shortDay(days[0].Day)] || !seen[shortDay(days[n-1].Day)] {
			t.Errorf("%d days: first and last day must be labelled: %+v", n, c.XTicks)
		}
		if c.XCaption != yearCaption(days[0].Day, days[n-1].Day) || len(c.XCaption) < 4 {
			t.Errorf("%d days: year caption %q", n, c.XCaption)
		}
	}
	// two snapshots on one UTC day: one label
	c, _ := buildSevChart([]store.HistSevDay{{Day: day0 + 100, Sev: [5]int{1}}, {Day: day0 + 80000, Sev: [5]int{2}}}, "the fleet", nil)
	if len(c.XTicks) != 1 {
		t.Errorf("same day twice: %+v", c.XTicks)
	}
}

// assertChartTextInside checks that no axis label leaves the viewBox and that no
// two x labels or two y labels touch, from the label length (the digit width of
// the chart), the font size (13 units) and the text-anchor.
func assertChartTextInside(t *testing.T, c fleetChart) {
	t.Helper()
	const fs = 13.0
	prevHi := -1e9
	for _, tk := range c.XTicks {
		var pos float64
		fmt.Sscan(tk.Pos, &pos)
		w := float64(len(tk.Label)) * fcDigitW
		lo, hi := pos-w/2, pos+w/2
		switch tk.Anchor {
		case "end":
			lo, hi = pos-w, pos
		case "start":
			lo, hi = pos, pos+w
		}
		if lo < 0 || hi > float64(c.W) || lo < float64(c.PlotL)-0.5 || hi > float64(c.PlotR)+0.5 {
			t.Errorf("x label %s at %.0f..%.0f leaves the plot 0..%d", tk.Label, lo, hi, c.W)
		}
		if lo < prevHi+4 {
			t.Errorf("x label %s at %.0f..%.0f touches the previous one (ends at %.0f)", tk.Label, lo, hi, prevHi)
		}
		prevHi = hi
	}
	prevY := 1e9
	for _, tk := range c.YTicks {
		var pos float64
		fmt.Sscan(tk.Pos, &pos)
		// text is right-aligned at PlotL-6
		lo := float64(c.PlotL) - 6 - float64(len(tk.Label))*fcDigitW
		if lo < 0 {
			t.Errorf("y label %s starts at %.1f, left of the viewBox", tk.Label, lo)
		}
		if pos-fs/2 < 0 || pos+fs/2 > float64(c.H) {
			t.Errorf("y label %s at y=%.1f leaves the viewBox", tk.Label, pos)
		}
		if prevY-pos < fs {
			t.Errorf("y label %s at y=%.1f touches the one below (y=%.1f)", tk.Label, pos, prevY)
		}
		prevY = pos
	}
	if c.XCaption != "" && float64(len(c.XCaption))*fcDigitW > float64(c.W) {
		t.Errorf("caption %q too wide", c.XCaption)
	}
}

// The y axis has round ticks (0 and 1, 2 or 5 times a power of ten) that cover
// the largest value with headroom, and room is made on the left for the widest
// label, also when the values are in the tens of thousands.
func TestSevChartYTicksRound(t *testing.T) {
	t.Parallel()
	const day0 = 1_795_046_400
	for _, m := range []int{1, 3, 7, 20, 99, 100, 101, 1288, 5155, 7000, 12345, 99999, 250000} {
		c, _ := buildSevChart(sevDays(day0, [5]int{m, 2, 0, 0, 0}, [5]int{m / 2, 1, 0, 0, 0}), "the fleet", nil)
		var vals []int
		for _, tk := range c.YTicks {
			var v int
			fmt.Sscan(tk.Label, &v)
			vals = append(vals, v)
		}
		if len(vals) < 3 || len(vals) > 6 || vals[0] != 0 {
			t.Fatalf("max %d: ticks %v", m, vals)
		}
		step := vals[1]
		for i, v := range vals {
			if v != i*step {
				t.Errorf("max %d: ticks %v are not evenly spaced from 0", m, vals)
			}
		}
		mag := 1
		for mag*10 <= step {
			mag *= 10
		}
		if r := step / mag; step%mag != 0 || (r != 1 && r != 2 && r != 5) {
			t.Errorf("max %d: step %d is not 1, 2 or 5 times a power of ten", m, step)
		}
		if top := vals[len(vals)-1]; float64(top) < float64(m)*1.02 {
			t.Errorf("max %d: top tick %d leaves no headroom", m, top)
		}
		assertChartTextInside(t, c)
	}
	c, _ := buildSevChart(sevDays(day0, [5]int{5155, 1, 0, 0, 0}, [5]int{1288, 1, 0, 0, 0}), "the fleet", nil)
	if got := fmt.Sprint(c.YTicks[len(c.YTicks)-1].Label); got != "6000" {
		t.Errorf("max 5155: top tick %s, want 6000", got)
	}
}

// With many days the number of date labels follows the plot width, not the
// number of days.
func TestSevChartXTickCountByWidth(t *testing.T) {
	t.Parallel()
	const day0 = 1_795_046_400
	for _, n := range []int{5, 30, 90} {
		var sev [][5]int
		for i := 0; i < n; i++ {
			sev = append(sev, [5]int{i, 1, 0, 0, 0})
		}
		c, _ := buildSevChart(sevDays(day0, sev...), "the fleet", nil)
		if len(c.XTicks) > xTickCount(float64(c.PlotR-c.PlotL)) || len(c.XTicks) > fcMaxXTickCnt {
			t.Errorf("%d days: %d labels", n, len(c.XTicks))
		}
		assertChartTextInside(t, c)
	}
	if xTickCount(300) >= xTickCount(420) || xTickCount(100) < 2 {
		t.Errorf("label count must shrink with the width: %d, %d, %d", xTickCount(100), xTickCount(300), xTickCount(420))
	}
}

// cssTokens reads the colour tokens of the light theme (the first :root block)
// and of the dark theme (the :root[data-theme="dark"] block).
func cssTokens(t *testing.T) (light, dark map[string]string) {
	t.Helper()
	css, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	block := func(start string) map[string]string {
		i := strings.Index(string(css), start)
		if i < 0 {
			t.Fatalf("no %q block", start)
		}
		b := string(css)[i:]
		b = b[:strings.Index(b, "}")]
		m := map[string]string{}
		for _, x := range regexp.MustCompile(`(--[a-z0-9]+): #([0-9a-f]{6}|[0-9a-f]{3});`).FindAllStringSubmatch(b, -1) {
			h := x[2]
			if len(h) == 3 {
				h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
			}
			m[x[1]] = "#" + h
		}
		return m
	}
	return block(":root {"), block(`:root[data-theme="dark"] {`)
}

func relLum(t *testing.T, hex string) float64 {
	t.Helper()
	var r, g, b int
	if _, err := fmt.Sscanf(hex, "#%02x%02x%02x", &r, &g, &b); err != nil {
		t.Fatalf("colour %q: %v", hex, err)
	}
	lin := func(v int) float64 {
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
}

// Every severity line has at least 3:1 contrast against the chart background
// (WCAG 1.4.11) in the light and the dark theme, the rated severities are a
// lightness ramp (each step has clearly less contrast than the one before), and
// each line has its own dash pattern and a marker in its own colour. The dark
// theme of the "auto" setting has the same tokens as the forced dark theme.
func TestSevChartLineContrast(t *testing.T) {
	t.Parallel()
	light, dark := cssTokens(t)
	css, _ := os.ReadFile("static/style.css")
	var tokens []string
	dashes := map[string]bool{}
	for k := 0; k < 5; k++ {
		m := regexp.MustCompile(`\.hf-l` + fmt.Sprint(k) + ` \{ stroke: var\((--[a-z0-9]+)\);([^}]*)\}`).FindStringSubmatch(string(css))
		if m == nil {
			t.Fatalf("no rule for .hf-l%d", k)
		}
		tokens = append(tokens, m[1])
		dash := regexp.MustCompile(`stroke-dasharray: ([0-9. ]+);`).FindStringSubmatch(m[2])
		key := "solid"
		if dash != nil {
			key = dash[1]
		}
		if dashes[key] {
			t.Errorf(".hf-l%d: dash pattern %q is used twice", k, key)
		}
		dashes[key] = true
		if !regexp.MustCompile(`\.hf-m` + fmt.Sprint(k) + ` \{[^}]*var\(` + m[1] + `\)`).Match(css) {
			t.Errorf(".hf-m%d must use the colour of its line (%s)", k, m[1])
		}
		if n := strings.Count(string(css), m[1]+": "+dark[m[1]]+";"); n < 2 {
			t.Errorf("%s: the two dark theme blocks differ", m[1])
		}
	}
	for name, th := range map[string]map[string]string{"light": light, "dark": dark} {
		bg := relLum(t, th["--surf"])
		prev := 0.0
		for k, tok := range tokens {
			if th[tok] == "" {
				t.Fatalf("%s: token %s not defined", name, tok)
			}
			l := relLum(t, th[tok])
			cr := (max(l, bg) + 0.05) / (min(l, bg) + 0.05)
			if cr < 3 {
				t.Errorf("%s: %s (%s) has contrast %.2f against the chart background, want 3 or more", name, tok, th[tok], cr)
			}
			if k > 0 && k < 4 && cr > prev/1.25 {
				t.Errorf("%s: %s contrast %.2f is not a clear step after %.2f", name, tok, cr, prev)
			}
			prev = cr
		}
	}
}

// The overview draws one small panel per severity: its own line, a key with the
// same line and marker, the current value, and no stacked areas.
func TestSevChartOnPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/history", 200)
	if strings.Count(b, `class="hpanel"`) != 5 {
		t.Fatalf("want 5 panels: %s", b)
	}
	svgs := histSVGs(b)
	if len(svgs) != 5 {
		t.Fatalf("want 5 panel charts, got %d (history env has fewer than %d snapshot days?)", len(svgs), histMinPoints)
	}
	for k, svg := range svgs {
		cls := fmt.Sprintf("hf-l%d", k)
		if !regexp.MustCompile(`<path class="hf-l `+cls+`" d="M[^"Z]+"/>`).MatchString(svg) || strings.Contains(svg, `class="hf-a`) {
			t.Errorf("panel %d: want its own line %s: %s", k, cls, svg)
		}
		if !regexp.MustCompile(`<svg class="sw ll"[^>]*><path class="hf-l ` + cls + `" d="M0,5H28"/><path class="hf-m hf-m` + fmt.Sprint(k) + `" d="M`).MatchString(b) {
			t.Errorf("panel %d: key lacks the line and marker", k)
		}
		if strings.Count(svg, `class="hf-l `) != 1 {
			t.Errorf("panel %d must draw one series only", k)
		}
		labels := regexp.MustCompile(`text-anchor="(?:start|middle|end)">(\d\d-\d\d)<`).FindAllStringSubmatch(svg, -1)
		seen := map[string]bool{}
		for _, l := range labels {
			if seen[l[1]] {
				t.Errorf("panel %d: x label %s twice", k, l[1])
			}
			seen[l[1]] = true
		}
		if len(labels) < 2 {
			t.Errorf("panel %d x labels: %v", k, labels)
		}
		if !strings.Contains(svg, `class="hax"`) || !strings.Contains(svg, `>0</text>`) {
			t.Errorf("panel %d: y axis must start at 0", k)
		}
	}
}

// The phone navigation is a drawer: a menu button with the ARIA attributes in
// the top bar, the nav links in the HTML of every page (usable without script),
// and no tab strip.
func TestLayoutNavDrawer(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	b := e.get(t, histA, "/hosts", 200)
	btn := regexp.MustCompile(`<button[^>]*id="navbtn"[^>]*>`).FindString(b)
	for _, s := range []string{`type="button"`, `aria-controls="nav"`, `aria-expanded="false"`, `aria-label="Menu"`} {
		if !strings.Contains(btn, s) {
			t.Errorf("menu button lacks %s: %q", s, btn)
		}
	}
	mast, nav := strings.Index(b, `<header class="mast">`), strings.Index(b, `<nav id="nav" aria-label="Main">`)
	if mast < 0 || nav < 0 || btn == "" {
		t.Fatal("no top bar, nav or menu button")
	}
	if i := strings.Index(b, btn); i < mast || i > strings.Index(b, "</header>") {
		t.Error("the menu button must be in the top bar")
	}
	navHTML := b[nav : nav+strings.Index(b[nav:], "</nav>")]
	for _, s := range []string{`class="on" aria-current="page" href="/hosts">Hosts</a>`, `href="/vulns">Vulnerabilities</a>`, `href="/packages">Packages</a>`,
		`href="/containers">Containers</a>`, `href="/proposals">Proposals</a>`, `id="navclose" aria-label="Close menu"`} {
		if !strings.Contains(navHTML, s) {
			t.Errorf("nav lacks %s", s)
		}
	}
	if !strings.Contains(b, `<div class="scrim" id="navscrim"></div>`) || !strings.Contains(b, `<script src="/static/nav.js"></script>`) {
		t.Error("no overlay element, or nav.js is not loaded before the first paint")
	}
	cssB, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	jsB, err := os.ReadFile("static/nav.js")
	if err != nil {
		t.Fatal(err)
	}
	css, js := string(cssB), string(jsB)
	for _, s := range []string{"nav::after", "nav.end", "nav::-webkit-scrollbar"} {
		if strings.Contains(css, s) {
			t.Errorf("tab strip CSS is still there: %q", s)
		}
	}
	// the drawer exists only below the desktop breakpoint; at desktop width its controls are not shown
	desktop, phone, ok := strings.Cut(css, "@media (max-width: 900px)")
	if !ok || strings.Contains(desktop, ".drawer") || !strings.Contains(phone, ".drawer nav {") || !strings.Contains(desktop, ".navbtn, .navclose, .scrim { display: none; }") {
		t.Error("drawer rules must be inside the phone media query only, and the drawer controls hidden by default")
	}
	for _, s := range []string{`classList.add("drawer")`, `"aria-expanded"`, `"Escape"`, `"inert"`, "close.focus()", "btn.focus()"} {
		if !strings.Contains(js, s) {
			t.Errorf("nav.js lacks %s", s)
		}
	}
}
