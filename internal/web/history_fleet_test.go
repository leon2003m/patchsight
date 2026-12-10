package web

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestHistoryChangesPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	wk := e.base.AddDate(0, 0, 5).Format("2006-01-02") // alpha-1 is fixed on day 5
	a := e.get(t, histA, "/history/changes?week="+wk, 200)
	for _, s := range []string{"Per host", "alpha-1", "Packages changed on most hosts", "CVEs fixed", "Previous week", "data-serversort"} {
		if !strings.Contains(a, s) {
			t.Errorf("tenant a page lacks %q", s)
		}
	}
	if strings.Contains(a, "bravo-1") {
		t.Error("tenant a sees tenant b's host")
	}
	b := e.get(t, histB, "/history/changes?week="+e.base.Format("2006-01-02"), 200)
	if !strings.Contains(b, "bravo-1") || strings.Contains(b, "alpha-") {
		t.Errorf("tenant b page: %s", b)
	}
	g := e.get(t, histG, "/history/changes?week="+e.base.Format("2006-01-02"), 200)
	if !strings.Contains(g, "bravo-1") || !strings.Contains(g, "alpha-1") {
		t.Error("global viewer sees the whole fleet")
	}
	// the numbers equal the store's
	ws := store.HistWeekStart(e.base.Unix())
	w, err := e.st.HistoryWeek(t.Context(), store.TenantScope("a"), ws)
	if err != nil || len(w.Hosts) == 0 {
		t.Fatalf("store week: %+v %v", w, err)
	}
	var opened int
	for _, h := range w.Hosts {
		opened += h.Opened
	}
	a0 := e.get(t, histA, "/history/changes?week="+e.base.Format("2006-01-02"), 200)
	if opened == 0 || !strings.Contains(a0, fmt.Sprintf("%d opened", opened)) {
		t.Errorf("opened %d not on the page", opened)
	}
	// default, future, before recording, bad input, no tenant
	cur := e.get(t, histA, "/history/changes", 200)
	if !strings.Contains(cur, "still running") {
		t.Error("the default week is the current one")
	}
	if f := e.get(t, histA, "/history/changes?week=2300-01-01", 400); f == "" {
		t.Error("year out of range")
	}
	if f := e.get(t, histA, "/history/changes?week="+time.Now().AddDate(0, 0, 40).Format("2006-01-02"), 200); !strings.Contains(f, "has not started yet") {
		t.Error("future week is clamped with a note")
	}
	if o := e.get(t, histA, "/history/changes?week=2020-01-06", 200); !strings.Contains(o, "No history recorded for this week") || strings.Contains(o, "alpha-") {
		t.Error("a week before recording says so")
	}
	for _, p := range []string{"/history/changes?week=nope", "/history/changes?week=2026-13-01"} {
		e.get(t, histA, p, 400)
	}
	if b := e.get(t, hdr("nobody@x", "unrelated"), "/history/changes", 403); strings.Contains(b, "alpha-") {
		t.Error("no-tenant user sees history")
	}
}

// upgradeAll runs one inventory refresh on day n of the history env in which every
// host has openssl 2 and a new package curl: the real capture writes the pkg_changes.
func (e *histEnv) upgradeAll(t *testing.T, n int) {
	t.Helper()
	e.st.SetClock(func() time.Time { return e.base.AddDate(0, 0, n) })
	var hs []store.HostSnapshot
	for i, h := range []struct{ name, tenant string }{{"alpha-1", "a"}, {"alpha-2", "a"}, {"bravo-1", "b"}, {"alpha-3", "a"}} {
		hs = append(hs, store.HostSnapshot{Name: h.name, ZabbixID: fmt.Sprint(map[string]int{"alpha-1": 1, "alpha-2": 2, "bravo-1": 3, "alpha-3": 4}[h.name]), TenantID: h.tenant,
			IPs: []string{fmt.Sprintf("10.0.0.%d", i+1)},
			Packages: []inventory.Package{{Name: "openssl", Version: "2", Arch: "amd64", SourceName: "openssl", SourceVersion: "2"},
				{Name: "curl", Version: "1", Arch: "amd64", SourceName: "curl", SourceVersion: "1"}}})
	}
	if err := e.st.ReplaceSnapshot(t.Context(), hs); err != nil {
		t.Fatal(err)
	}
}

func TestHistoryChangesPackages(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	e.upgradeAll(t, 11)
	wk := e.base.AddDate(0, 0, 11).Format("2006-01-02")
	row := func(b, pkg string) string {
		m := regexp.MustCompile(`<tr><td>` + pkg + `</td><td class="num">(\d+)</td><td class="num">(\d+)</td></tr>`).FindStringSubmatch(b)
		if m == nil {
			return ""
		}
		return m[1] + "/" + m[2]
	}
	g := e.get(t, histG, "/history/changes?week="+wk, 200)
	if row(g, "openssl") != "4/4" || row(g, "curl") != "4/4" {
		t.Errorf("global: openssl %q curl %q", row(g, "openssl"), row(g, "curl"))
	}
	a := e.get(t, histA, "/history/changes?week="+wk, 200)
	if row(a, "openssl") != "3/3" || strings.Contains(a, "bravo-1") {
		t.Errorf("tenant a: openssl %q", row(a, "openssl"))
	}
	b := e.get(t, histB, "/history/changes?week="+wk, 200)
	if row(b, "openssl") != "1/1" || strings.Contains(b, "alpha-") {
		t.Errorf("tenant b: openssl %q", row(b, "openssl"))
	}
	// the package table sorts and pages server-side over all rows
	p1 := e.get(t, histG, "/history/changes?week="+wk+"&k_sort=pkg&k_dir=asc&k_per=25", 200)
	if strings.Index(p1, "<td>curl</td>") > strings.Index(p1, "<td>openssl</td>") {
		t.Error("package name ascending")
	}
}

func TestHistoryChangesSortEveryHeader(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	e.upgradeAll(t, 11)
	wk := e.base.AddDate(0, 0, 11).Format("2006-01-02")
	for _, tb := range []struct {
		pre  string
		spec listSpec
	}{{histPrefWHosts, histWeekHostsSpec()}, {histPrefWPkgs, histWeekPkgsSpec()}} {
		for _, c := range tb.spec.Cols {
			for _, dir := range []string{"asc", "desc"} {
				b := e.get(t, histG, fmt.Sprintf("/history/changes?week=%s&%ssort=%s&%sdir=%s&%sper=25", wk, tb.pre, c.Key, tb.pre, dir, tb.pre), 200)
				if !strings.Contains(b, `aria-sort="`+map[string]string{"asc": "ascending", "desc": "descending"}[dir]+`"`) {
					t.Errorf("%s%s %s: no aria-sort", tb.pre, c.Key, dir)
				}
				if !strings.Contains(b, `name="`+tb.pre+`per"`) {
					t.Errorf("%s: items-per-page selector missing", tb.pre)
				}
			}
		}
	}
	// the sort links keep the week and the other table's state
	b := e.get(t, histG, "/history/changes?week="+wk+"&k_sort=pkg&k_dir=asc", 200)
	if !strings.Contains(b, "h_sort=host") || !strings.Contains(b, "k_sort=pkg") || !strings.Contains(b, "week="+histDayStr(store.HistWeekStart(e.base.AddDate(0, 0, 11).Unix()))) {
		t.Errorf("table links lose state: %s", regexp.MustCompile(`href="/history/changes[^"]*"`).FindAllString(b, -1))
	}
}

func TestHistoryTrendsPage(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	for _, rg := range []string{"", "30d", "90d", "180d", "365d", "all", "bogus"} {
		b := e.get(t, histG, "/history/trends?range="+rg, 200)
		for _, s := range []string{"Open findings by priority tier", "CVEs opened and fixed per week", "Hosts with act-now findings", "Data of the charts", `class="hchart"`, "data-serversort"} {
			if !strings.Contains(b, s) {
				t.Errorf("range %q lacks %q", rg, s)
			}
		}
		for _, svg := range allSVG(b) {
			if strings.Contains(svg, "NaN") || strings.Contains(svg, "Inf") || strings.Contains(svg, "style=") || strings.Contains(svg, "<script") {
				t.Errorf("range %q: chart must be plain svg: %.200s", rg, svg)
			}
		}
	}
	// each scope shows its own numbers (equal to the store's read) and nothing of the other tenant
	last := func(sc store.Scope) [4]int {
		tr, err := e.st.HistoryTrends(t.Context(), sc, 0, time.Now().Add(48*time.Hour).Unix())
		if err != nil || len(tr.Days) == 0 {
			t.Fatalf("store trends: %v %d", err, len(tr.Days))
		}
		return tr.Days[len(tr.Days)-1].Tier
	}
	total := func(a [4]int) int { return a[0] + a[1] + a[2] + a[3] }
	na, nb, ng := last(store.TenantScope("a")), last(store.TenantScope("b")), last(store.AllScope)
	if total(na) == total(ng) || total(nb) == total(ng) || total(na)+total(nb) != total(ng) {
		t.Fatalf("test data: a %v b %v all %v", na, nb, ng)
	}
	for h, want := range map[string][4]int{"a": na, "b": nb, "g": ng} {
		hh := map[string]map[string][]string{"a": histA, "b": histB, "g": histG}[h]
		b := e.get(t, hh, "/history/trends?range=all", 200)
		var got [4]int
		for i, m := range regexp.MustCompile(`<strong class="hpv">(\d+)</strong>`).FindAllStringSubmatch(b, -1) {
			if i < 4 {
				got[i], _ = strconv.Atoi(m[1])
			}
		}
		if got != want {
			t.Errorf("%s: tier panels show %v, want %v (the last snapshot)", h, got, want)
		}
		if h != "g" && (strings.Contains(b, "bravo") || strings.Contains(b, "alpha-")) {
			t.Error("trends page names a host")
		}
	}
	if b := e.get(t, hdr("nobody@x", "unrelated"), "/history/trends", 403); strings.Contains(b, "hchart") {
		t.Error("no-tenant user sees trends")
	}
	// sort every header both ways
	for _, c := range histTrendSpec.Cols {
		for _, dir := range []string{"asc", "desc"} {
			e.get(t, histG, "/history/trends?range=all&sort="+c.Key+"&dir="+dir+"&per=25", 200)
		}
	}
}

func TestHistoryTrendsEmpty(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	b := do(e.env, "GET", "/history/trends", uGAdmin, nil)
	if b.Code != 200 || !strings.Contains(b.Body.String(), "No history recorded yet") {
		t.Errorf("%d %s", b.Code, b.Body)
	}
}

func allSVG(b string) []string {
	var out []string
	for {
		i := strings.Index(b, `<svg class="hchart"`)
		if i < 0 {
			return out
		}
		j := strings.Index(b[i:], "</svg>")
		out = append(out, b[i:i+j])
		b = b[i+j:]
	}
}

func TestFleetChartShapes(t *testing.T) {
	t.Parallel()
	week := func(n int, o, f, snap, hosts int) store.HistTrendWeek {
		w := store.HistTrendWeek{Start: int64(n) * 7 * 86400, Opened: o, Fixed: f, ActNowHosts: hosts}
		if snap > 0 {
			w.Snapshot = w.Start + 86400
		}
		return w
	}
	// fewer than four weeks: no chart, but the numbers and the change
	few := buildOpenedFixedBlock([]store.HistTrendWeek{week(0, 721, 121663, 1, 4), week(1, 447, 228, 1, 5)})
	if few.Draw || len(few.KPIs) != 3 || !strings.Contains(few.KPIs[0].Items[0].Delta, "\u2212274 vs last week") {
		t.Errorf("two weeks: %+v", few)
	}
	if few.KPIs[0].Items[0].Value != "447" || few.KPIs[1].Items[1].Value != "121,663" {
		t.Errorf("kpi values %+v", few.KPIs)
	}
	weeks := []store.HistTrendWeek{week(0, 3, 1, 1, 2), week(1, 0, 0, 0, 0), week(2, 0, 5, 1, 0), week(3, 12, 40, 1, 3), week(4, 7, 6, 1, 3)}
	b := buildOpenedFixedBlock(weeks)
	c := b.Chart
	if !b.Draw || c.Empty || len(c.Lines) != 2 || len(c.Marks) != 2 || len(c.Labels) != 2 || strings.Contains(fmt.Sprint(c), "NaN") {
		t.Fatalf("opened/fixed %+v", b)
	}
	if len(c.TickMarks) != len(weeks) || len(c.XTicks) == 0 || c.YTicks[0].Label != "0" {
		t.Errorf("a tick under every point, y from 0: %+v", c)
	}
	// the value labels at the last point do not touch
	if c.Labels[0].Text != "7" || c.Labels[1].Text != "6" || c.Labels[0].Y == c.Labels[1].Y {
		t.Errorf("end labels %+v", c.Labels)
	}
	h := buildActNowBlock(weeks)
	if !h.Draw || h.NWeeks != 4 || strings.Count(h.Chart.Lines[0].D, "M") != 2 { // the week without a snapshot is a gap
		t.Errorf("act-now %+v", h)
	}
	for _, y := range h.Chart.YTicks {
		if strings.Contains(y.Label, ".") {
			t.Errorf("host counts need integer ticks: %v", h.Chart.YTicks)
		}
	}
	if h := buildActNowBlock(weeks[:3]); h.Draw || len(h.KPIs) == 0 {
		t.Errorf("three weeks: numbers only %+v", h)
	}
	if b := buildOpenedFixedBlock(nil); b.Draw || len(b.KPIs) != 0 {
		t.Error("no weeks")
	}
	// tiers: one panel each with its own scale
	day := func(n int, tiers ...int) store.HistTrendDay {
		d := store.HistTrendDay{Day: int64(n) * 86400}
		copy(d.Tier[:], tiers)
		return d
	}
	tb := buildTierBlock([]store.HistTrendDay{day(10, 3, 2, 1000), day(11, 4, 2, 900), day(12, 1, 0, 800), day(13, 0, 0, 700)})
	if !tb.Draw || len(tb.Panels) != 4 || tb.Panels[0].Now != 0 || tb.Panels[0].Delta != "\u22121 since 1970-01-13" {
		t.Fatalf("tier block %+v", tb)
	}
	top := func(p histPanel) string { return p.Chart.YTicks[len(p.Chart.YTicks)-1].Label }
	if top(tb.Panels[0]) == top(tb.Panels[2]) {
		t.Error("each panel needs its own y scale")
	}
	if tb2 := buildTierBlock([]store.HistTrendDay{day(10, 1), day(11, 2)}); tb2.Draw || tb2.Panels[0].Now != 2 || !tb2.Panels[0].HasDelta {
		t.Errorf("two days: numbers only %+v", tb2)
	}
}

// TestHistoryFleetChartPalette: the fleet charts draw with the ramp tokens only,
// no literal colour, nothing red/orange/green by hue; series differ by pattern.
func TestHistoryFleetChartPalette(t *testing.T) {
	t.Parallel()
	css, err := os.ReadFile("static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	ok := map[string]bool{"--l1": true, "--l2": true, "--l3": true, "--l4": true, "--s1": true, "--s2": true, "--s3": true, "--sun": true, "--sok": true, "--surf": true, "--fg": true, "--line": true, "--mut": true}
	n := 0
	for _, line := range strings.Split(string(css), "\n") {
		if !strings.Contains(line, ".hf-") {
			continue
		}
		n++
		if regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|rgb|hsl`).MatchString(line) {
			t.Errorf("literal colour in %q", line)
		}
		for _, m := range regexp.MustCompile(`var\((--[a-z0-9]+)\)`).FindAllStringSubmatch(line, -1) {
			if !ok[m[1]] {
				t.Errorf("token %s not allowed in the fleet charts: %q", m[1], line)
			}
		}
	}
	if n == 0 {
		t.Fatal("no fleet chart rules")
	}
	// series differ by dash pattern as well as lightness (TestSevChartLineContrast checks the values)
	for _, want := range []string{".hf-l1 { stroke: var(--l2); stroke-dasharray", ".hf-l2 { stroke: var(--l3); stroke-dasharray"} {
		if !strings.Contains(string(css), want) {
			t.Errorf("series must differ by dash pattern: missing %q", want)
		}
	}
}
