package web

import (
	"fmt"
	"html/template"
	"math"
	"sort"
	"strings"
	"time"

	"patchsight/internal/store"
)

// Small multiples and week lines of the history pages. A chart is drawn only with
// at least histMinPoints data points; with fewer, the page shows the numbers and
// their change instead (a line through two points says nothing).

// histMinPoints is the fewest data points a chart is drawn for.
const histMinPoints = 4

// histPanel is one small multiple: one series with its own y axis from 0.
type histPanel struct {
	Name       string
	Line, Mark string // CSS classes of the series line and marker
	MarkD      string // marker path for the key, centred in a 28x10 swatch
	Now        int    // value on the last snapshot day
	Delta      string // "+3 since 2026-11-16", "" without a previous day
	DeltaDir   string // "up", "down" or "same", for the wording only
	Empty      bool   // no snapshot day at all
	Chart      fleetChart
	HasDelta   bool
}

// SetDelta sets the change text against the previous snapshot day.
func (p *histPanel) SetDelta(d int, since string) {
	p.HasDelta = true
	switch {
	case d > 0:
		p.Delta, p.DeltaDir = fmt.Sprintf("+%s since %s", histNum(d), since), "up"
	case d < 0:
		p.Delta, p.DeltaDir = fmt.Sprintf("−%s since %s", histNum(-d), since), "down"
	default:
		p.Delta, p.DeltaDir = "no change since "+since, "same"
	}
}

// histNum writes a count with thousands separators.
func histNum(n int) string {
	s := fmt.Sprint(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

var tierNames = [4]string{store.TierLabel(store.TierNow), store.TierLabel(store.TierSoon), store.TierLabel(store.TierPlan), store.TierLabel(store.TierWatch)}

// buildTierBlock draws the open findings by priority tier: one panel per tier.
func buildTierBlock(days []store.HistTrendDay) *histSevBlock {
	sev := make([]store.HistSevDay, len(days))
	for i, d := range days {
		sev[i] = store.HistSevDay{Day: d.Day}
		copy(sev[i].Sev[:4], d.Tier[:])
	}
	b := &histSevBlock{NDays: len(days), Draw: len(days) >= histMinPoints}
	if n := len(days); n > 0 {
		b.Last, b.LastDay = days[n-1].Total(), histDayStr(days[n-1].Day)
		b.Range = histDayStr(days[0].Day) + " to " + histDayStr(days[n-1].Day)
		if n > 1 {
			b.Prev = histDayStr(days[n-2].Day)
		}
	}
	names := [5]string{tierNames[0], tierNames[1], tierNames[2], tierNames[3], ""}
	href := func(day string) template.URL { return histDayLink(day, "") }
	for k := 0; k < 4; k++ {
		p := histPanel{Name: tierNames[k], Line: histSevLine[k], Mark: histSevMark[k], MarkD: sevMarker(k, 14, 5), Empty: len(days) == 0}
		if n := len(sev); n > 0 {
			p.Now = sev[n-1].Sev[k]
			if n > 1 {
				p.SetDelta(p.Now-sev[n-2].Sev[k], b.Prev)
			}
		}
		if b.Draw {
			p.Chart, _ = buildSevChartIn(newPanelChart(), k, names, sev, "the fleet", href)
		}
		b.Panels = append(b.Panels, p)
	}
	return b
}

// histKPIItem is one number of a key-number card.
type histKPIItem struct {
	Value        string
	Label, Delta string
}

// histKPI is a card of key numbers.
type histKPI struct {
	Title, Sub string
	Items      []histKPIItem
}

// histWeekBlock is a per-week line chart with its legend and key numbers.
type histWeekBlock struct {
	Draw   bool
	NWeeks int
	Chart  fleetChart
	Legend []sevLegend
	KPIs   []histKPI
	Range  string
}

// weekSeries is one line of a week chart.
type weekSeries struct {
	Name string
	K    int // index of the line and marker style (histSevLine, histSevMark)
	Val  func(store.HistTrendWeek) (int, bool)
}

func weekLabel(start int64) (wk, day string) {
	t := time.Unix(start, 0).UTC()
	_, w := t.ISOWeek()
	return fmt.Sprintf("W%02d", w), t.Format("01-02")
}

// buildWeekLines draws one line per series over the weeks: every week has its
// point and a tick under it (a label where there is room), the y axis starts at 0
// with round steps, and the last value of each line is written at its end. A week
// without a value (no snapshot) breaks the line.
func buildWeekLines(weeks []store.HistTrendWeek, series []weekSeries, what string) fleetChart {
	c := newWeekChart()
	n := len(weeks)
	maxN := 1
	for _, w := range weeks {
		for _, sr := range series {
			if v, ok := sr.Val(w); ok {
				maxN = max(maxN, v)
			}
		}
	}
	top := c.fitY(maxN)
	if n < histMinPoints {
		c.Empty = true
		return c
	}
	inL, inR := float64(c.PlotL)+22, float64(c.PlotR)-46
	slot := (inR - inL) / float64(n-1)
	x := func(i int) float64 { return inL + slot*float64(i) }
	y := func(v int) float64 { return float64(c.PlotB) - float64(v)/float64(top)*float64(c.PlotB-c.PlotT) }
	c.yTicks(y)
	for i := range weeks {
		c.TickMarks = append(c.TickMarks, fmt.Sprintf("%.1f", x(i)))
	}
	type endLabel struct {
		k    int
		y    float64
		text string
	}
	var ends []endLabel
	var desc []string
	for _, sr := range series {
		var line, marks strings.Builder
		pen := "M"
		for i, w := range weeks {
			v, ok := sr.Val(w)
			if !ok {
				pen = "M"
				continue
			}
			fmt.Fprintf(&line, "%s%.1f,%.1f ", pen, x(i), y(v))
			pen = "L"
			marks.WriteString(sevMarker(sr.K, x(i), y(v)))
		}
		if line.Len() > 0 {
			c.Lines = append(c.Lines, fleetPath{Class: histSevLine[sr.K], D: strings.TrimSpace(line.String())})
			c.Marks = append(c.Marks, fleetPath{Class: histSevMark[sr.K], D: marks.String()})
		}
		if v, ok := sr.Val(weeks[n-1]); ok {
			ends = append(ends, endLabel{sr.K, y(v), histNum(v)})
			desc = append(desc, fmt.Sprintf("%s %s", histNum(v), strings.ToLower(sr.Name)))
		}
	}
	// value labels at the end of the lines; two that would touch are pushed apart
	sort.SliceStable(ends, func(i, j int) bool { return ends[i].y < ends[j].y })
	if m := len(ends); m > 0 { // keep them above the x labels, pushing the upper ones up
		ends[m-1].y = math.Min(ends[m-1].y, float64(c.PlotB)-4)
		for i := m - 2; i >= 0; i-- {
			ends[i].y = math.Min(ends[i].y, ends[i+1].y-15)
		}
	}
	for _, e := range ends {
		c.Labels = append(c.Labels, fleetText{Class: "hvl", X: fmt.Sprintf("%.1f", inR+9), Y: fmt.Sprintf("%.1f", e.y), Text: e.text, Anchor: "start"})
	}
	// x labels: week number over the date (one line where there is room), as many as
	// fit, counted back from the last week
	oneLine := slot >= 92
	labW := 46.0
	if oneLine {
		labW = 84
	}
	step := max(int(math.Ceil((labW+6)/slot)), 1)
	var ticks []histTick
	for i := n - 1; i >= 0; i -= step {
		wk, day := weekLabel(weeks[i].Start)
		t := histTick{Pos: fmt.Sprintf("%.1f", x(i))}
		if oneLine {
			t.Label = wk + " · " + day
		} else {
			t.Label, t.Sub = wk, day
		}
		ticks = append(ticks, t)
	}
	for i, j := 0, len(ticks)-1; i < j; i, j = i+1, j-1 {
		ticks[i], ticks[j] = ticks[j], ticks[i]
	}
	c.XTicks = ticks
	w0, d0 := weekLabel(weeks[0].Start)
	w1, d1 := weekLabel(weeks[n-1].Start)
	c.Label = fmt.Sprintf("Line chart of %s per week, %s %s to %s %s; in the last week %s; the most in one week is %s",
		what, w0, d0, w1, d1, strings.Join(desc, ", "), histNum(maxN))
	return c
}

// weekDelta is "+3 vs last week" ("" when there is no week to compare with).
func weekDelta(cur, prev int, ok bool) string {
	if !ok {
		return ""
	}
	switch d := cur - prev; {
	case d > 0:
		return "+" + histNum(d) + " vs last week"
	case d < 0:
		return "−" + histNum(-d) + " vs last week"
	}
	return "same as last week"
}

// buildOpenedFixedBlock is the opened and fixed per week block of the ordinary CVEs:
// the kernel CVEs are left out of the lines (a kernel update closes thousands in one
// week and flattens every other week) and have their own block, see buildKernelBlock.
// The key numbers say "of which kernel".
func buildOpenedFixedBlock(weeks []store.HistTrendWeek) histWeekBlock {
	return buildOpenedFixed(weeks, false)
}

// buildKernelBlock is the same block for the kernel CVEs only.
func buildKernelBlock(weeks []store.HistTrendWeek) histWeekBlock {
	return buildOpenedFixed(weeks, true)
}

func buildOpenedFixed(weeks []store.HistTrendWeek, kernel bool) histWeekBlock {
	b := histWeekBlock{NWeeks: len(weeks), Draw: len(weeks) >= histMinPoints}
	if len(weeks) == 0 {
		return b
	}
	op := func(w store.HistTrendWeek) int {
		if kernel {
			return w.KernelOpened
		}
		return w.Opened - w.KernelOpened
	}
	fx := func(w store.HistTrendWeek) int {
		if kernel {
			return w.KernelFixed
		}
		return w.Fixed - w.KernelFixed
	}
	// the key numbers are totals ("of which kernel"); only the lines leave the kernel out
	opT, fxT := op, fx
	if !kernel {
		opT = func(w store.HistTrendWeek) int { return w.Opened }
		fxT = func(w store.HistTrendWeek) int { return w.Fixed }
	}
	val := func(f func(w store.HistTrendWeek) int) func(store.HistTrendWeek) (int, bool) {
		return func(w store.HistTrendWeek) (int, bool) { return f(w), true }
	}
	series := []weekSeries{
		{Name: "Opened", K: 0, Val: val(op)},
		{Name: "Fixed", K: 1, Val: val(fx)},
	}
	for _, sr := range series {
		b.Legend = append(b.Legend, sevLegend{Line: histSevLine[sr.K], Mark: histSevMark[sr.K], MarkD: sevMarker(sr.K, 14, 5), Text: sr.Name})
	}
	b.Legend[0].Text = "Opened (a CVE showed up on a host)"
	b.Legend[1].Text = "Fixed (its last package was updated)"
	what := "CVEs opened and fixed"
	if kernel {
		what = "kernel CVEs opened and fixed"
	}
	if b.Draw {
		b.Chart = buildWeekLines(weeks, series, what)
	}
	// of which kernel (the ordinary block only)
	of := func(k int) string {
		if kernel || k == 0 {
			return ""
		}
		return fmt.Sprintf(" (of which kernel: %s)", histNum(k))
	}
	n := len(weeks)
	cur := weeks[n-1]
	wk, day := weekLabel(cur.Start)
	var prev store.HistTrendWeek
	hasPrev := n > 1
	if hasPrev {
		prev = weeks[n-2]
	}
	b.KPIs = append(b.KPIs, histKPI{Title: "This week", Sub: wk + " · " + day, Items: []histKPIItem{
		{Value: histNum(opT(cur)), Label: "opened" + of(cur.KernelOpened), Delta: weekDelta(opT(cur), opT(prev), hasPrev)},
		{Value: histNum(fxT(cur)), Label: "fixed" + of(cur.KernelFixed), Delta: weekDelta(fxT(cur), fxT(prev), hasPrev)}}})
	if hasPrev {
		pw, pd := weekLabel(prev.Start)
		b.KPIs = append(b.KPIs, histKPI{Title: "Last week", Sub: pw + " · " + pd, Items: []histKPIItem{
			{Value: histNum(opT(prev)), Label: "opened" + of(prev.KernelOpened)}, {Value: histNum(fxT(prev)), Label: "fixed" + of(prev.KernelFixed)}}})
	}
	var to, tf, ko, kf int
	for _, w := range weeks {
		to, tf = to+opT(w), tf+fxT(w)
		ko, kf = ko+w.KernelOpened, kf+w.KernelFixed
	}
	b.KPIs = append(b.KPIs, histKPI{Title: "Whole range", Sub: fmt.Sprintf("%d week(s)", n), Items: []histKPIItem{
		{Value: histNum(to), Label: "opened" + of(ko)}, {Value: histNum(tf), Label: "fixed" + of(kf)}}})
	return b
}

// buildActNowBlock is the block of hosts with act-now findings per week.
func buildActNowBlock(weeks []store.HistTrendWeek) histWeekBlock {
	b := histWeekBlock{}
	var snap []store.HistTrendWeek
	for _, w := range weeks {
		if w.Snapshot > 0 {
			snap = append(snap, w)
		}
	}
	b.NWeeks = len(snap)
	b.Draw = len(snap) >= histMinPoints
	if len(snap) == 0 {
		return b
	}
	series := []weekSeries{{Name: "Hosts with act-now findings", K: 0, Val: func(w store.HistTrendWeek) (int, bool) {
		return w.ActNowHosts, w.Snapshot > 0
	}}}
	b.Legend = []sevLegend{{Line: histSevLine[0], Mark: histSevMark[0], MarkD: sevMarker(0, 14, 5), Text: "Hosts with at least one act-now finding"}}
	if b.Draw {
		b.Chart = buildWeekLines(weeks, series, "hosts with act-now findings")
	}
	cur := snap[len(snap)-1]
	wk, day := weekLabel(cur.Start)
	var prev store.HistTrendWeek
	hasPrev := len(snap) > 1
	if hasPrev {
		prev = snap[len(snap)-2]
	}
	b.KPIs = append(b.KPIs, histKPI{Title: "Latest snapshot", Sub: wk + " · " + day, Items: []histKPIItem{
		{Value: histNum(cur.ActNowHosts), Label: "host(s) with act-now findings", Delta: weekDelta(cur.ActNowHosts, prev.ActNowHosts, hasPrev)}}})
	if hasPrev {
		pw, pd := weekLabel(prev.Start)
		b.KPIs = append(b.KPIs, histKPI{Title: "Week before", Sub: pw + " · " + pd, Items: []histKPIItem{
			{Value: histNum(prev.ActNowHosts), Label: "host(s)"}}})
	}
	peak := 0
	for _, w := range snap {
		peak = max(peak, w.ActNowHosts)
	}
	b.KPIs = append(b.KPIs, histKPI{Title: "Peak in range", Sub: fmt.Sprintf("%d week(s) with a snapshot", len(snap)), Items: []histKPIItem{
		{Value: histNum(peak), Label: "host(s)"}}})
	return b
}
