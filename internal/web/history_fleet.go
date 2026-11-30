package web

import (
	"cmp"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"patchsight/internal/store"
)

// Fleet history pages (docs/HISTORY-DESIGN.md section 4, step H9):
//
//	/history/changes?week=YYYY-MM-DD   per host: packages changed, CVEs fixed and opened, runs, gaps;
//	                                   second table: packages changed on most hosts
//	/history/trends?range=30d|90d|180d|365d|all
//	                                   open findings by tier (stacked area), opened vs fixed per
//	                                   week (bars), hosts with act-now findings (line)
//
// The numbers come from the store reads of history_read_fleet.go, scoped to the
// user's tenants. Weeks are ISO weeks in UTC. Charts are inline SVG with classes
// only (strict CSP); each has a plain data table below it.

// ----- week pages -----

const weekSecs = 7 * 86400

func histDayStr(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02") }

// histFleetNav is the small link bar of the history pages.
type histFleetNav struct {
	Cur string // "changes" or "trends"
}

type histWeekHostRow struct {
	Host, Hist                      string
	Pkgs, Fixed, Opened, Runs, Gaps int
}

type histWeekPkgRow struct {
	Name           string
	Hosts, Changes int
}

type histChangesPage struct {
	Nav                    histFleetNav
	Week, WeekEnd          string
	Label                  string
	Prev, Next             template.URL
	Note                   string
	NoHistory              bool
	Recording              string
	HostsV                 *ListView
	Hosts                  []histWeekHostRow
	NHosts, NScope         int
	TotPkgs, TotFix, TotOp int
	TotRuns, TotGaps       int
	PkgsV                  *ListView
	Pkgs                   []histWeekPkgRow
	Hidden                 []listField
}

const (
	histPrefWHosts = "h_"
	histPrefWPkgs  = "k_"
)

func histWeekHostsSpec() listSpec {
	return listSpec{Path: "/history/changes", DefSort: "pkgs", DefDesc: true, DefPer: 50, Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "pkgs", Label: "Packages changed", Num: true, DescFirst: true},
		{Key: "fixed", Label: "CVEs fixed", Num: true, DescFirst: true},
		{Key: "opened", Label: "CVEs opened", Num: true, DescFirst: true},
		{Key: "runs", Label: "Runs", Num: true, DescFirst: true},
		{Key: "gaps", Label: "Gaps", Num: true, DescFirst: true},
	}}
}

func histWeekPkgsSpec() listSpec {
	return listSpec{Path: "/history/changes", DefSort: store.HistSortHosts, DefDesc: true, DefPer: 50, Cols: []listCol{
		{Key: store.HistSortPkg, Label: "Package"},
		{Key: store.HistSortHosts, Label: "Hosts", Num: true, DescFirst: true},
		{Key: store.HistSortChanges, Label: "Changes", Num: true, DescFirst: true},
	}}
}

func (s *Server) handleHistoryChanges(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	now := time.Now().UTC()
	cur := store.HistWeekStart(now.Unix())
	ws := cur
	p := &histChangesPage{Nav: histFleetNav{Cur: "changes"}}
	if v := strings.TrimSpace(q.Get("week")); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil || t.Year() < 2000 || t.Year() > 2200 {
			s.fail(w, sess, http.StatusBadRequest, "The week must be a date like 2026-03-30 (the week that contains it is shown).")
			return
		}
		ws = store.HistWeekStart(t.Unix())
		if ws > cur {
			ws, p.Note = cur, "That week has not started yet: the current week is shown."
		}
	}
	we := ws + weekSecs
	p.Week, p.WeekEnd = histDayStr(ws), histDayStr(we-1)
	p.Label = fmt.Sprintf("%s to %s (UTC, Monday to Sunday)", p.Week, p.WeekEnd)
	if ws == cur {
		p.Label += ", still running"
	}
	prev := func(t int64) template.URL { // #nosec G203 -- fixed path, value is a formatted date
		return template.URL("/history/changes?week=" + histDayStr(t))
	}
	p.Prev = prev(ws - weekSecs)
	if ws < cur {
		p.Next = prev(we)
	}
	d := s.base(sess, "Weekly changes")
	sc := s.scopeOf(sess.Identity).Store()
	ctx := r.Context()
	hp := parseList(subQuery(q, histPrefWHosts), histWeekHostsSpec())
	kp := parseList(subQuery(q, histPrefWPkgs), histWeekPkgsSpec())
	var (
		wk     *store.HistWeek
		pk     store.HistWeekPkgs
		e1, e2 error
		wg     sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); wk, e1 = s.store.HistoryWeek(ctx, sc, ws) }()
	go func() {
		defer wg.Done()
		pk, e2 = s.store.HistoryWeekPackages(ctx, sc, ws, store.HistList{Sort: kp.Sort, Desc: kp.Desc, Limit: kp.Per, Offset: kp.Offset()})
	}()
	wg.Wait()
	if err := cmp.Or(e1, e2); err != nil {
		s.log.Error("history changes", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Recording = histTS(wk.RecordingSince)
	if wk.RecordingSince == 0 || we <= wk.RecordingSince {
		p.NoHistory = true
		d.HistChanges = p
		s.render(w, http.StatusOK, "history_changes", d)
		return
	}
	if ws < wk.RecordingSince {
		p.Note = strings.TrimSpace(p.Note + " History is recorded since " + p.Recording + ": earlier days of this week have no data.")
	}
	others := func(skip string) url.Values {
		v := url.Values{"week": {p.Week}}
		for _, pre := range []string{histPrefWHosts, histPrefWPkgs} {
			if pre == skip {
				continue
			}
			for _, k := range []string{"sort", "dir", "per", "page"} {
				if x := q.Get(pre + k); x != "" {
					v.Set(pre+k, x)
				}
			}
		}
		return v
	}
	rows := make([]histWeekHostRow, 0, len(wk.Hosts))
	for _, h := range wk.Hosts {
		hist := "/hosts/" + url.PathEscape(h.Host) + "/history?from=" + p.Week + "&to=" + p.WeekEnd
		rows = append(rows, histWeekHostRow{Host: h.Host, Hist: hist, Pkgs: h.Pkgs, Fixed: h.Fixed, Opened: h.Opened, Runs: h.Runs, Gaps: h.Gaps})
		p.TotPkgs += h.Pkgs
		p.TotFix += h.Fixed
		p.TotOp += h.Opened
		p.TotRuns += h.Runs
		p.TotGaps += h.Gaps
	}
	p.NHosts, p.NScope = len(rows), wk.HostsInScope
	byInt := func(f func(r histWeekHostRow) int) func(a, b histWeekHostRow) int {
		return func(a, b histWeekHostRow) int { return cmp.Compare(f(a), f(b)) }
	}
	histSort(rows, hp, map[string]func(a, b histWeekHostRow) int{
		"host":   func(a, b histWeekHostRow) int { return strings.Compare(a.Host, b.Host) },
		"pkgs":   byInt(func(r histWeekHostRow) int { return r.Pkgs }),
		"fixed":  byInt(func(r histWeekHostRow) int { return r.Fixed }),
		"opened": byInt(func(r histWeekHostRow) int { return r.Opened }),
		"runs":   byInt(func(r histWeekHostRow) int { return r.Runs }),
		"gaps":   byInt(func(r histWeekHostRow) int { return r.Gaps }),
	})
	p.HostsV = prefixed(hp.view(others(histPrefWHosts), len(rows)), histPrefWHosts, "hosts")
	p.Hosts = histPage(rows, hp)
	for _, c := range pk.Rows {
		p.Pkgs = append(p.Pkgs, histWeekPkgRow{Name: c.Name, Hosts: c.Hosts, Changes: c.Changes})
	}
	p.PkgsV = prefixed(kp.view(others(histPrefWPkgs), pk.Total), histPrefWPkgs, "packages")
	d.HistChanges = p
	s.render(w, http.StatusOK, "history_changes", d)
}

// ----- trends -----

var histTrendRanges = []struct {
	Key, Label string
	Days       int
}{{"30d", "30 days", 30}, {"90d", "90 days", 90}, {"180d", "180 days", 180}, {"365d", "1 year", 365}, {"all", "All", 0}}

var histTrendSpec = listSpec{Path: "/history/trends", DefSort: "week", DefDesc: true, DefPer: 50, Cols: []listCol{
	{Key: "week", Label: "Week from (UTC)", DescFirst: true},
	{Key: "snapshot", Label: "Snapshot day", DescFirst: true},
	{Key: "now", Label: store.TierLabel(store.TierNow), Num: true, DescFirst: true},
	{Key: "soon", Label: store.TierLabel(store.TierSoon), Num: true, DescFirst: true},
	{Key: "plan", Label: store.TierLabel(store.TierPlan), Num: true, DescFirst: true},
	{Key: "watch", Label: store.TierLabel(store.TierWatch), Num: true, DescFirst: true},
	{Key: "total", Label: "Open findings", Num: true, DescFirst: true},
	{Key: "opened", Label: "Opened in the week", Num: true, DescFirst: true},
	{Key: "fixed", Label: "Fixed in the week", Num: true, DescFirst: true},
	{Key: "actnow", Label: "Hosts with act-now findings", Num: true, DescFirst: true},
}}

type histTrendRow struct {
	Week, Snapshot                string
	WeekKey, SnapKey              int64
	Now, Soon, Plan, Watch, Total int
	Opened, Fixed, ActNow         int
	HasSnap                       bool
}

type histRangeOpt struct {
	Key, Label string
	Sel        bool
	URL        template.URL
}

type histTrendsPage struct {
	Nav           histFleetNav
	Range, Label  string
	Ranges        []histRangeOpt
	NoHistory     bool
	Recording     string
	Tier          *histSevBlock // open findings by tier: one panel each
	Opened, Hosts histWeekBlock
	// Kernel is the opened and fixed block of the kernel CVEs, drawn apart so that a kernel update week does not flatten the other weeks.
	Kernel       histWeekBlock
	HasKernel    bool
	ListV        *ListView
	Rows         []histTrendRow
	Weeks, Snaps int
}

func (s *Server) handleHistoryTrends(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	now := time.Now().UTC()
	p := &histTrendsPage{Nav: histFleetNav{Cur: "trends"}, Range: "90d"}
	days := 90
	for _, o := range histTrendRanges {
		if q.Get("range") == o.Key {
			p.Range, days = o.Key, o.Days
		}
	}
	for _, o := range histTrendRanges {
		p.Ranges = append(p.Ranges, histRangeOpt{Key: o.Key, Label: o.Label, Sel: o.Key == p.Range,
			URL: template.URL("/history/trends?range=" + o.Key)}) // #nosec G203 -- fixed path, whitelisted key
		if o.Key == p.Range {
			p.Label = o.Label
		}
	}
	to := (now.Unix()/86400 + 1) * 86400
	from := int64(0)
	if days > 0 {
		from = to - int64(days)*86400
	}
	d := s.base(sess, "Trends")
	tr, err := s.store.HistoryTrends(r.Context(), s.scopeOf(sess.Identity).Store(), from, to)
	if err != nil {
		s.log.Error("history trends", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Recording = histTS(tr.RecordingSince)
	if tr.RecordingSince == 0 || len(tr.Weeks) == 0 {
		p.NoHistory = true
		d.HistTrends = p
		s.render(w, http.StatusOK, "history_trends", d)
		return
	}
	p.Tier = buildTierBlock(tr.Days)
	if rules, rerr := s.store.HistoryRuleDays(r.Context()); rerr == nil {
		p.Tier.markRules(rules)
	}
	p.Opened = buildOpenedFixedBlock(tr.Weeks)
	p.Kernel = buildKernelBlock(tr.Weeks)
	p.HasKernel = false
	for _, w := range tr.Weeks {
		p.HasKernel = p.HasKernel || w.KernelOpened+w.KernelFixed > 0
	}
	p.Hosts = buildActNowBlock(tr.Weeks)
	rows := make([]histTrendRow, 0, len(tr.Weeks))
	for _, wk := range tr.Weeks {
		row := histTrendRow{Week: histDayStr(wk.Start), WeekKey: wk.Start, Opened: wk.Opened, Fixed: wk.Fixed, HasSnap: wk.Snapshot > 0}
		if wk.Snapshot > 0 {
			row.Snapshot, row.SnapKey = histDayStr(wk.Snapshot), wk.Snapshot
			row.Now, row.Soon, row.Plan, row.Watch = wk.Tier[0], wk.Tier[1], wk.Tier[2], wk.Tier[3]
			row.Total, row.ActNow = row.Now+row.Soon+row.Plan+row.Watch, wk.ActNowHosts
			p.Snaps++
		}
		rows = append(rows, row)
	}
	p.Weeks = len(rows)
	lp := parseList(q, histTrendSpec)
	byInt := func(f func(r histTrendRow) int) func(a, b histTrendRow) int {
		return func(a, b histTrendRow) int { return cmp.Compare(f(a), f(b)) }
	}
	histSort(rows, lp, map[string]func(a, b histTrendRow) int{
		"week":     func(a, b histTrendRow) int { return cmp.Compare(a.WeekKey, b.WeekKey) },
		"snapshot": func(a, b histTrendRow) int { return cmp.Compare(a.SnapKey, b.SnapKey) },
		"now":      byInt(func(r histTrendRow) int { return r.Now }),
		"soon":     byInt(func(r histTrendRow) int { return r.Soon }),
		"plan":     byInt(func(r histTrendRow) int { return r.Plan }),
		"watch":    byInt(func(r histTrendRow) int { return r.Watch }),
		"total":    byInt(func(r histTrendRow) int { return r.Total }),
		"opened":   byInt(func(r histTrendRow) int { return r.Opened }),
		"fixed":    byInt(func(r histTrendRow) int { return r.Fixed }),
		"actnow":   byInt(func(r histTrendRow) int { return r.ActNow }),
	})
	p.ListV = lp.view(url.Values{"range": {p.Range}}, len(rows))
	p.Rows = histPage(rows, lp)
	d.HistTrends = p
	s.render(w, http.StatusOK, "history_trends", d)
}

// ----- charts -----

// fleetChart is a server-rendered line chart of the fleet pages: classed lines
// with markers, value labels and ticks (no inline style).
type fleetChart struct {
	W, H                       int
	PlotL, PlotR, PlotT, PlotB int
	TickB                      int         // bottom end of the short x ticks
	Lines, Marks               []fleetPath // one classed line per series, and its markers
	Labels                     []fleetText // value labels at the end of a line
	TickMarks                  []string    // x positions of the short ticks under the points
	Hits                       []fleetHit
	XTicks, YTicks             []histTick
	XCaption                   string // the year (or years) of the x labels, shown once under the axis
	Label                      string
	Empty                      bool
	Rules                      []string // x positions of the days the counting rule changed
	t0, t1                     float64  // first and last day of the x axis (unix seconds), set by buildSevChartIn
	ticks                      []int    // y tick values, set by fitY
}

type fleetPath struct{ Class, D string }

// fleetText is a value label at the end of a line.
type fleetText struct{ Class, X, Y, Text, Anchor string }

const (
	// The viewBox is close to 3:2, so the chart stays tall enough on a phone; on a
	// desktop the CSS caps its width. Text is 13 units high (see .htx).
	fcW, fcH      = 480, 320
	fcR, fcT, fcB = 16, 16, 46
	fcGapSecs     = 8 * 86400 // snapshots further apart than this are not joined
	fcMaxXTickCnt = 8
	// Width of one digit and of a short date label in chart units, and the free
	// space between two x labels.
	fcDigitW, fcXLabelW, fcXPad = 7.4, 40.0, 12.0
)

func newFleetChart() fleetChart {
	return fleetChart{W: fcW, H: fcH, PlotL: 40, PlotR: fcW - fcR, PlotT: fcT, PlotB: fcH - fcB}
}

// newPanelChart is the canvas of one small multiple: the panel header carries the
// name and the current value, so the plot needs no caption.
func newPanelChart() fleetChart {
	return fleetChart{W: 260, H: 150, PlotL: 32, PlotR: 260 - 12, PlotT: 12, PlotB: 150 - 28}
}

// newWeekChart is the canvas of the per-week line charts: room on the right for the
// value labels of the last points.
func newWeekChart() fleetChart {
	return fleetChart{W: 560, H: 280, PlotL: 40, PlotR: 560 - 10, PlotT: 16, PlotB: 280 - 40, TickB: 280 - 35}
}

// niceAxis returns the top of a y axis and its tick values: 0 and round steps
// (1, 2 or 5 times a power of ten, at most five of them); the top is above the
// largest value, with a little headroom.
func niceAxis(maxN int) (top int, ticks []int) {
	want := float64(max(maxN, 1)) * 1.02
	for mag := 1; ; mag *= 10 {
		for _, m := range []int{1, 2, 5} {
			step := m * mag
			if cnt := int(math.Ceil(want / float64(step))); cnt <= 5 {
				for i := 0; i <= cnt; i++ {
					ticks = append(ticks, i*step)
				}
				return cnt * step, ticks
			}
		}
	}
}

// fitY chooses the y axis for values up to maxN, makes room on the left for the
// widest label, and returns the value at the top of the plot. Call it before
// anything is positioned.
func (c *fleetChart) fitY(maxN int) int {
	top, ticks := niceAxis(maxN)
	c.ticks = ticks
	c.PlotL = max(32, int(math.Ceil(float64(len(fmt.Sprint(top)))*fcDigitW))+14)
	return top
}

// yTicks puts the ticks of fitY on the axis.
func (c *fleetChart) yTicks(y func(int) float64) {
	for _, n := range c.ticks {
		c.YTicks = append(c.YTicks, histTick{Pos: fmt.Sprintf("%.1f", y(n)), Label: fmt.Sprint(n)})
	}
}

// xTickCount is how many date labels fit under a plot of the given width.
func xTickCount(plotW float64) int {
	return max(2, min(fcMaxXTickCnt, int((plotW+fcXPad)/(fcXLabelW+fcXPad))))
}

// shortDay is the date as MM-DD; the year is shown once, see yearCaption.
func shortDay(t int64) string { return histDayStr(t)[5:] }

// yearCaption is "2026", or "2025 to 2026" when the labels span a new year.
func yearCaption(t0, t1 int64) string {
	a, b := histDayStr(t0)[:4], histDayStr(t1)[:4]
	if a == b {
		return a
	}
	return a + " to " + b
}

type xCand struct {
	px    float64
	label string
}

// placeXTicks keeps the candidates (ascending) that fit: the first label starts
// at the left end of the plot, the last one ends at its right end, the others
// are centred, and no two labels touch. The last candidate wins over its
// neighbours, the first one over everything.
func placeXTicks(plotL, plotR float64, cand []xCand) []histTick {
	type tick struct {
		lo, hi float64
		t      histTick
	}
	mk := func(i int) tick {
		px := cand[i].px
		tk := tick{px - fcXLabelW/2, px + fcXLabelW/2, histTick{Pos: fmt.Sprintf("%.1f", px), Label: cand[i].label}}
		switch {
		case i == 0:
			tk.lo, tk.hi, tk.t.Anchor, tk.t.Pos = plotL, plotL+fcXLabelW, "start", fmt.Sprintf("%.1f", plotL)
		case i == len(cand)-1:
			tk.lo, tk.hi, tk.t.Anchor, tk.t.Pos = plotR-fcXLabelW, plotR, "end", fmt.Sprintf("%.1f", plotR)
		default:
			if tk.lo < plotL {
				tk.lo, tk.hi = plotL, plotL+fcXLabelW
			}
			if tk.hi > plotR {
				tk.lo, tk.hi = plotR-fcXLabelW, plotR
			}
		}
		return tk
	}
	var kept []tick
	for i := range cand {
		tk := mk(i)
		if len(kept) > 0 {
			if kept[len(kept)-1].t.Label == tk.t.Label {
				continue
			}
			if tk.lo < kept[len(kept)-1].hi+fcXPad {
				if i != len(cand)-1 {
					continue
				}
				for len(kept) > 1 && tk.lo < kept[len(kept)-1].hi+fcXPad {
					kept = kept[:len(kept)-1]
				}
				if tk.lo < kept[len(kept)-1].hi+fcXPad {
					continue
				}
			}
		}
		kept = append(kept, tk)
	}
	out := make([]histTick, len(kept))
	for i, tk := range kept {
		out[i] = tk.t
	}
	return out
}
