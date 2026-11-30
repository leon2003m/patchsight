package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/store"
)

// History breakdowns: how many findings of each severity were open at the same
// time (from the daily snapshots), and the pages every chart point and every id
// leads to.
//
//	/history                        fleet chart, links to every breakdown, lookup forms
//	/history/day?date=D             CVEs open that day (and the hosts table)
//	/history/day?date=D&host=H      the CVEs open on one host that day, with durations
//	/history/cve?id=CVE-...         hosts, from when to when, how long (history_cve.go)
//	/history/package?name=P         the CVEs of one package, per host, how long each was open
//
// A day always means the end of that UTC day. A chart point is a snapshot day;
// a day without a snapshot stays empty.

var histSevNames = [5]string{"Critical", "High", "Medium", "Low", "Unrated"}

// pkgNameRE is what a package name of this page may look like (deb, pypi and npm names).
var pkgNameRE = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@+._:~/-]{0,199}$`)

// ----- links -----

// cveLink is the page of one CVE (cve_detail.go), the target of every CVE id.
func cveLink(id string) template.URL {
	return template.URL("/cves/" + url.PathEscape(id)) // #nosec G203 -- fixed path, id path-escaped
}

func histPkgLink(name string) template.URL {
	return template.URL("/history/package?" + url.Values{"name": {name}}.Encode()) // #nosec G203 -- fixed path, value query-encoded
}

func histHostLink(host string) template.URL {
	return template.URL("/hosts/" + url.PathEscape(host) + "/history") // #nosec G203 -- fixed path, host path-escaped
}

func histDayLink(date, host string) template.URL {
	v := url.Values{"date": {date}}
	if host != "" {
		v.Set("host", host)
	}
	return template.URL("/history/day?" + v.Encode()) // #nosec G203 -- fixed path, values query-encoded
}

// histDur shows a number of seconds as "3 d 4 h", "5 h 10 min" or "12 min".
func histDur(secs int64) string {
	if secs < 60 {
		return "under 1 min"
	}
	d, h, m := secs/86400, secs%86400/3600, secs%3600/60
	switch {
	case d > 0:
		return fmt.Sprintf("%d d %d h", d, h)
	case h > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	}
	return fmt.Sprintf("%d min", m)
}

// ----- the severity chart -----

type fleetHit struct {
	Href            template.URL
	X, Y, W, H, Tip string
}

// histSevBlock is the open findings by severity: one small panel per severity,
// each with its own y axis from 0, its current value in the header and the same
// x axis (the snapshot days), or, with fewer than histMinPoints snapshot days,
// only the current numbers.
type histSevBlock struct {
	Panels []histPanel
	Draw   bool // enough snapshot days to draw the lines
	NDays  int
	// Total of the last snapshot day in the range.
	Last    int
	LastDay string
	Range   string // "2026-09-01 to 2026-11-24"
	Prev    string // the day the change is measured against
	// RuleNotes say on which day a counting rule changed inside the range: the
	// charts mark the day, so a step there is not read as a change of the fleet.
	RuleNotes []string
}

// markRules puts a marker on the days of the chart range on which the counting
// rule changed, and returns one note line per such day.
func (b *histSevBlock) markRules(rules []store.RuleDay) {
	if b == nil || len(b.Panels) == 0 {
		return
	}
	for _, r := range rules {
		secs := float64(r.Day * 86400)
		noted := false
		for i := range b.Panels {
			c := &b.Panels[i].Chart
			if c.Empty || c.t1 <= c.t0 || secs < c.t0 || secs > c.t1 {
				continue
			}
			c.Rules = append(c.Rules, fmt.Sprintf("%.1f", float64(c.PlotL)+(secs-c.t0)/(c.t1-c.t0)*float64(c.PlotR-c.PlotL)))
			noted = true
		}
		if noted {
			b.RuleNotes = append(b.RuleNotes, fmt.Sprintf("Counting rule changed on %s: %s. Days before it use the old rule.", histDayStr(r.Day*86400), r.Note))
		}
	}
}

// sevLegend is one legend entry of the severity chart: the same line (dash
// pattern) and marker shape as in the plot.
type sevLegend struct {
	Line, Mark string // CSS classes
	MarkD      string // marker path, centred in the 28x10 swatch
	Text       string
}

// histSevLine and histSevMark are the classes of one severity line and of its
// markers. The lines differ by lightness, dash pattern and marker shape, so they
// can be told apart without colour.
var (
	histSevLine = [5]string{"hf-l0", "hf-l1", "hf-l2", "hf-l3", "hf-l4"}
	histSevMark = [5]string{"hf-m0", "hf-m1", "hf-m2", "hf-m3", "hf-m4"}
)

const (
	// With more snapshot days than this, only lone snapshots get markers.
	sevMarkMaxDays = 31
)

// sevMarker is the marker of severity k at (x, y): circle, square, triangle,
// diamond, cross.
func sevMarker(k int, x, y float64) string {
	const r = 3.5
	switch k {
	case 0:
		return fmt.Sprintf("M%.1f,%.1fa%.1f,%.1f 0 1,0 %.1f,0a%.1f,%.1f 0 1,0 %.1f,0Z", x-r, y, r, r, 2*r, r, r, -2*r)
	case 1:
		return fmt.Sprintf("M%.1f,%.1fh%.1fv%.1fh%.1fZ", x-r, y-r, 2*r, 2*r, -2*r)
	case 2:
		return fmt.Sprintf("M%.1f,%.1fL%.1f,%.1fL%.1f,%.1fZ", x, y-r-0.8, x+r+0.5, y+r, x-r-0.5, y+r)
	case 3:
		return fmt.Sprintf("M%.1f,%.1fL%.1f,%.1fL%.1f,%.1fL%.1f,%.1fZ", x, y-r-1, x+r+1, y, x, y+r+1, x-r-1, y)
	}
	return fmt.Sprintf("M%.1f,%.1fL%.1f,%.1fM%.1f,%.1fL%.1f,%.1f", x-r, y-r, x+r, y+r, x-r, y+r, x+r, y-r)
}

// sevXTicks labels snapshot days on the x axis: as many as fit the plot width,
// spread over the time span, each one on a snapshot, no day twice and no two
// labels over each other. The first and the last snapshot are always labelled;
// the first label starts at the left end of the plot, the last one ends at the
// right end, so no label leaves the chart.
func (c *fleetChart) sevXTicks(days []store.HistSevDay, x func(int64) float64) {
	n := len(days)
	cnt := min(xTickCount(float64(c.PlotR-c.PlotL)), n)
	t0, t1 := float64(days[0].Day), float64(days[n-1].Day)
	var pick []int
	j := 0
	for i := 0; i < cnt; i++ {
		t := t0 + (t1-t0)*float64(i)/float64(max(cnt-1, 1))
		for j < n-1 && math.Abs(float64(days[j+1].Day)-t) <= math.Abs(float64(days[j].Day)-t) {
			j++
		}
		if len(pick) == 0 || pick[len(pick)-1] != j {
			pick = append(pick, j)
		}
	}
	if pick[len(pick)-1] != n-1 {
		pick = append(pick, n-1)
	}
	cand := make([]xCand, len(pick))
	for k, i := range pick {
		cand[k] = xCand{x(days[i].Day), shortDay(days[i].Day)}
	}
	c.XTicks = placeXTicks(float64(c.PlotL), float64(c.PlotR), cand)
	c.XCaption = yearCaption(days[0].Day, days[n-1].Day)
}

// buildSevChart draws one line per severity: the findings of that severity that
// were open at the same time (not stacked; the y axis ends at the largest count
// of one severity). Days must be ascending. Snapshots more than a week apart are
// not joined; a lone snapshot between gaps is a marker. Every snapshot day is a
// link (href may be nil): the hit areas are invisible columns over the plot, and
// the data table below the chart holds the same links for keyboard and touch use.
func buildSevChart(days []store.HistSevDay, what string, href func(day string) template.URL) (fleetChart, []sevLegend) {
	return buildSevChartIn(newFleetChart(), -1, histSevNames, days, what, href)
}

// buildSevChartIn is buildSevChart on the given canvas. With only >= 0 it draws
// that severity alone (a small multiple: its own y axis from 0, drawn even when
// every value is 0), without the year caption under the axis.
func buildSevChartIn(c fleetChart, only int, names [5]string, days []store.HistSevDay, what string, href func(day string) template.URL) (fleetChart, []sevLegend) {
	var used [5]bool
	maxN := 1
	for _, d := range days {
		for k, n := range d.Sev {
			if only >= 0 && k != only {
				continue
			}
			used[k] = used[k] || n > 0
			maxN = max(maxN, n)
		}
	}
	if only >= 0 {
		used = [5]bool{}
		used[only] = true
	}
	top := c.fitY(maxN)
	var legend []sevLegend
	for k := range used {
		if used[k] {
			legend = append(legend, sevLegend{Line: histSevLine[k], Mark: histSevMark[k], MarkD: sevMarker(k, 14, 5), Text: histSevNames[k]})
		}
	}
	if len(days) < 2 {
		c.Empty = true
		return c, legend
	}
	t0, t1 := float64(days[0].Day), float64(days[len(days)-1].Day)
	c.t0, c.t1 = t0, t1
	x := func(t int64) float64 { return float64(c.PlotL) + (float64(t)-t0)/(t1-t0)*float64(c.PlotR-c.PlotL) }
	y := func(n int) float64 { return float64(c.PlotB) - float64(n)/float64(top)*float64(c.PlotB-c.PlotT) }
	var runs [][]store.HistSevDay
	start := 0
	for i := 1; i <= len(days); i++ {
		if i == len(days) || days[i].Day-days[i-1].Day > fcGapSecs {
			runs = append(runs, days[start:i])
			start = i
		}
	}
	// The solid critical line is drawn first, so that a dashed line with the
	// same values on top of it leaves it visible through its gaps.
	for k := 0; k < 5; k++ {
		if !used[k] {
			continue
		}
		var line, marks strings.Builder
		for _, run := range runs {
			for i, d := range run {
				px, py := x(d.Day), y(d.Sev[k])
				if len(run) > 1 {
					cmd := "L"
					if i == 0 {
						cmd = "M"
					}
					fmt.Fprintf(&line, "%s%.1f,%.1f ", cmd, px, py)
				}
				if len(run) == 1 || len(days) <= sevMarkMaxDays {
					marks.WriteString(sevMarker(k, px, py))
				}
			}
		}
		if line.Len() > 0 {
			c.Lines = append(c.Lines, fleetPath{Class: histSevLine[k], D: strings.TrimSpace(line.String())})
		}
		if marks.Len() > 0 {
			c.Marks = append(c.Marks, fleetPath{Class: histSevMark[k], D: marks.String()})
		}
	}
	tip := sevSummary
	if only >= 0 {
		tip = func(d store.HistSevDay) string {
			return fmt.Sprintf("%d %s of %d open", d.Sev[only], strings.ToLower(names[only]), d.Total())
		}
	}
	if href != nil {
		for i, d := range days {
			lo, hi := float64(c.PlotL), float64(c.PlotR)
			if i > 0 {
				lo = (x(days[i-1].Day) + x(d.Day)) / 2
			}
			if i < len(days)-1 {
				hi = (x(d.Day) + x(days[i+1].Day)) / 2
			}
			c.Hits = append(c.Hits, fleetHit{Href: href(histDayStr(d.Day)), X: fmt.Sprintf("%.1f", lo), Y: fmt.Sprint(c.PlotT),
				W: fmt.Sprintf("%.1f", max(hi-lo, 1)), H: fmt.Sprint(c.PlotB - c.PlotT), Tip: histDayStr(d.Day) + ": " + tip(d)})
		}
	}
	c.yTicks(y)
	c.sevXTicks(days, x)
	last := days[len(days)-1]
	if only >= 0 {
		c.XCaption = ""
		c.Label = fmt.Sprintf("Line chart of open %s findings of %s, %s to %s; %d on the last snapshot; the most at once is %d",
			strings.ToLower(names[only]), what, histDayStr(days[0].Day), histDayStr(last.Day), last.Sev[only], maxN)
		return c, legend
	}
	c.Label = fmt.Sprintf("Line chart of open findings of %s, one line per severity, %s to %s; on the last snapshot %s; the largest count of one severity at once is %d",
		what, histDayStr(days[0].Day), histDayStr(last.Day), sevSummary(last), maxN)
	return c, legend
}

// sevSummary is "12 open, 3 critical, 9 high" for one snapshot day.
func sevSummary(d store.HistSevDay) string {
	s := fmt.Sprintf("%d open", d.Total())
	for k, n := range d.Sev {
		if n > 0 {
			s += fmt.Sprintf(", %d %s", n, strings.ToLower(histSevNames[k]))
		}
	}
	return s
}

// histSevRow is one row of the data table under a severity chart.
type histSevRow struct {
	Day    string
	DayKey int64
	URL    template.URL
	Sev    [5]int
	Total  int
}

func histSevSpec(path string) listSpec {
	cols := []listCol{{Key: "day", Label: "Day (UTC)", DescFirst: true}}
	for k, n := range histSevNames {
		cols = append(cols, listCol{Key: strings.ToLower(n), Label: n, Num: true, DescFirst: true})
		_ = k
	}
	cols = append(cols, listCol{Key: "total", Label: "Open together", Num: true, DescFirst: true})
	return listSpec{Path: path, DefSort: "day", DefDesc: true, DefPer: 50, Cols: cols}
}

// sevRows turns the series into table rows sorted and paged like the request says.
func sevRows(days []store.HistSevDay, p listParams, host string) []histSevRow {
	rows := make([]histSevRow, 0, len(days))
	for _, d := range days {
		rows = append(rows, histSevRow{Day: histDayStr(d.Day), DayKey: d.Day, URL: histDayLink(histDayStr(d.Day), host), Sev: d.Sev, Total: d.Total()})
	}
	sevCmp := func(k int) func(a, b histSevRow) int {
		return func(a, b histSevRow) int { return cmp.Compare(a.Sev[k], b.Sev[k]) }
	}
	histSort(rows, p, map[string]func(a, b histSevRow) int{
		"day":      func(a, b histSevRow) int { return cmp.Compare(a.DayKey, b.DayKey) },
		"critical": sevCmp(0), "high": sevCmp(1), "medium": sevCmp(2), "low": sevCmp(3), "unrated": sevCmp(4),
		"total": func(a, b histSevRow) int { return cmp.Compare(a.Total, b.Total) },
	})
	return rows
}

// sevBlock reads the series and builds the chart. host is "" for the whole scope.
func (s *Server) sevBlock(ctx context.Context, sc store.Scope, host string, from, to int64) (*histSevBlock, []store.HistSevDay, error) {
	days, err := s.store.HistorySevSeries(ctx, sc, host, from, to)
	if err != nil {
		return nil, nil, err
	}
	what := "the fleet"
	if host != "" {
		what = "host " + host
	}
	b := &histSevBlock{}
	b.NDays = len(days)
	b.Draw = len(days) >= histMinPoints
	href := func(day string) template.URL { return histDayLink(day, host) }
	if n := len(days); n > 0 {
		b.Last, b.LastDay = days[n-1].Total(), histDayStr(days[n-1].Day)
		b.Range = histDayStr(days[0].Day) + " to " + histDayStr(days[n-1].Day)
		if n > 1 {
			b.Prev = histDayStr(days[n-2].Day)
		}
	}
	for k := range histSevNames {
		p := histPanel{Name: histSevNames[k], Line: histSevLine[k], Mark: histSevMark[k], MarkD: sevMarker(k, 14, 5), Empty: len(days) == 0}
		if n := len(days); n > 0 {
			p.Now = days[n-1].Sev[k]
			if n > 1 {
				p.SetDelta(p.Now-days[n-2].Sev[k], b.Prev)
			}
		}
		if b.Draw {
			p.Chart, _ = buildSevChartIn(newPanelChart(), k, histSevNames, days, what, href)
		}
		b.Panels = append(b.Panels, p)
	}
	if rules, rerr := s.store.HistoryRuleDays(ctx); rerr == nil {
		b.markRules(rules)
	}
	return b, days, nil
}

// ----- /history -----

type histOverviewPage struct {
	Range, Label string
	Ranges       []histRangeOpt
	NoHistory    bool
	Recording    string
	Sev          *histSevBlock
	ListV        *ListView
	Rows         []histSevRow
	Days         int
}

func (s *Server) handleHistoryOverview(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	now := time.Now().UTC()
	p := &histOverviewPage{Range: "90d"}
	days := 90
	for _, o := range histTrendRanges {
		if q.Get("range") == o.Key {
			p.Range, days = o.Key, o.Days
		}
	}
	for _, o := range histTrendRanges {
		p.Ranges = append(p.Ranges, histRangeOpt{Key: o.Key, Label: o.Label, Sel: o.Key == p.Range,
			URL: template.URL("/history?range=" + o.Key)}) // #nosec G203 -- fixed path, whitelisted key
	}
	to := (now.Unix()/86400 + 1) * 86400
	from := int64(0)
	if days > 0 {
		from = to - int64(days)*86400
	}
	sc := s.scopeOf(sess.Identity).Store()
	d := s.base(sess, "History")
	blk, series, err := s.sevBlock(r.Context(), sc, "", from, to)
	if err != nil {
		s.log.Error("history overview", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Sev = blk
	p.NoHistory = len(series) == 0
	lp := parseList(q, histSevSpec("/history"))
	rows := sevRows(series, lp, "")
	p.ListV = lp.view(url.Values{"range": {p.Range}}, len(rows))
	p.Rows = histPage(rows, lp)
	d.HistOverview = p
	s.render(w, http.StatusOK, "history_overview", d)
}

// ----- the day page: CVE and life tables -----

type histOpenCVERow struct {
	CVE, Sev, First string
	CVEURL          template.URL
	Hosts, Packages int
}

type histLifeRow struct {
	CVE, Host, Pkg, Installed, Sev, Opened, Closed, Duration, Reason string
	CVEURL, HostURL, PkgURL, OpenedURL                               template.URL
	Open, Backfilled                                                 bool
}

var histDayCVESpec = listSpec{
	Path: "/history/day", DefSort: "hosts", DefDesc: true, DefPer: 50,
	Cols: []listCol{
		{Key: "cve", Label: "CVE"},
		{Key: "severity", Label: "Severity"},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
		{Key: "packages", Label: "Packages", Num: true, DescFirst: true},
		{Key: "opened", Label: "Opened (earliest)", DescFirst: true},
	},
}

func histLifeSpec(path, defSort string, defDesc bool, withHost bool) listSpec {
	cols := []listCol{{Key: "cve", Label: "CVE"}}
	if withHost {
		cols = append(cols, listCol{Key: "host", Label: "Host"})
	}
	cols = append(cols,
		listCol{Key: "severity", Label: "Severity"},
		listCol{Key: "pkg", Label: "Package"},
		listCol{Key: "installed", Label: "Installed"},
		listCol{Key: "opened", Label: "Opened", DescFirst: true},
		listCol{Key: "closed", Label: "Closed", DescFirst: true},
		listCol{Key: "duration", Label: "Open for", DescFirst: true})
	return listSpec{Path: path, DefSort: defSort, DefDesc: defDesc, DefPer: 50, Cols: cols}
}

func histSevName(rank int) string { return histSevNames[min(max(rank, 0), 4)] }

func histLifeRows(ls []store.HistLife) []histLifeRow {
	rows := make([]histLifeRow, 0, len(ls))
	for _, l := range ls {
		r := histLifeRow{CVE: l.Vuln, CVEURL: cveLink(l.Vuln), Host: l.Host, HostURL: histHostLink(l.Host),
			Pkg: l.Pkg, PkgURL: histPkgLink(l.Pkg), Installed: l.Installed, Sev: histSevName(l.SevRank),
			Opened: histTS(l.OpenedAt), OpenedURL: histDayLink(histDayStr(l.OpenedAt), l.Host), Duration: histDur(l.Secs),
			Open: l.ClosedAt == nil && l.GoneAt == nil, Reason: histReasonLabel(l.Reason), Backfilled: l.Backfilled}
		if !r.Open {
			// a life on a host that left the inventory is not "still open": it ends with the host
			r.Closed = histClosed(l.ClosedAt, l.GoneAt)
		}
		rows = append(rows, r)
	}
	return rows
}

// histDayDetail fills the CVE table (fleet) or the lives table (one host) of the day page.
func (s *Server) histDayDetail(r *http.Request, sess Session, p *histDayPage, at time.Time) (notFound bool, err error) {
	q := r.URL.Query()
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity).Store()
	filters := url.Values{"date": {p.DateStr}}
	if p.Host != "" {
		filters.Set("host", p.Host)
		lp := parseList(subQuery(q, "c_"), histLifeSpec("/history/day", "severity", false, false))
		ls, n, err := s.store.HistoryHostOpenOnDay(ctx, sc, p.Host, at.Unix(), time.Now().Unix(), lp.Sort, lp.Desc, lp.Per, lp.Offset())
		if errors.Is(err, store.ErrHostNotVisible) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		p.LivesTotal, p.Lives = n, histLifeRows(ls)
		// an empty or short list is only "nothing more was open" when the host was covered
		state, gap, err := s.store.HistoryHostCoverage(ctx, sc, p.Host, at.Unix())
		if errors.Is(err, store.ErrHostNotVisible) {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		switch state {
		case store.HistNoHistory:
			p.HostUnknown = "no history for this host on that day: it is before the host was first seen, or before history recording began"
		case store.HistUnknown:
			p.HostUnknown = histGapLabel(gap)
		}
		p.LivesV = prefixed(lp.view(filters, n), "c_", "cves")
		p.HostURL = histHostLink(p.Host)
		return false, nil
	}
	lp := parseList(subQuery(q, "c_"), histDayCVESpec)
	cs, n, err := s.store.HistoryOpenCVEsOnDay(ctx, sc, at.Unix(), lp.Sort, lp.Desc, lp.Per, lp.Offset())
	if err != nil {
		return false, err
	}
	for _, c := range cs {
		p.CVEs = append(p.CVEs, histOpenCVERow{CVE: c.Vuln, CVEURL: cveLink(c.Vuln), Sev: histSevName(c.SevRank), Hosts: c.Hosts, Packages: c.Packages, First: histTS(c.FirstOpened)})
	}
	p.CVETotal = n
	p.CVEsV = prefixed(lp.view(filters, n), "c_", "cves")
	return false, nil
}

// ----- /history/package -----

type histPackagePage struct {
	Name           string
	HasName, Found bool
	Total          int
	ListV          *ListView
	Rows           []histLifeRow
}

func (s *Server) handleHistoryPackage(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	p := &histPackagePage{Name: strings.TrimSpace(q.Get("name"))}
	d := s.base(sess, "Package")
	d.HistPackage = p
	if p.Name == "" {
		s.render(w, http.StatusOK, "history_package", d)
		return
	}
	if !pkgNameRE.MatchString(p.Name) {
		s.fail(w, sess, http.StatusBadRequest, "That is not a valid package name.")
		return
	}
	p.HasName = true
	sc := s.scopeOf(sess.Identity).Store()
	lp := parseList(q, histLifeSpec("/history/package", "opened", true, true))
	now := time.Now().Unix()
	ls, n, err := s.store.HistoryPackageLives(r.Context(), sc, p.Name, now, lp.Sort, lp.Desc, lp.Per, lp.Offset())
	if err != nil {
		s.log.Error("history package", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Total, p.Found = n, n > 0
	p.ListV = lp.view(url.Values{"name": {p.Name}}, n)
	p.Rows = histLifeRows(ls)
	s.render(w, http.StatusOK, "history_package", d)
}

// histLifeSecs is how long a host life was open: until it closed, until the host
// went missing, or until now.
func histLifeSecs(l store.HistCVEHostRow) int64 {
	end := time.Now().Unix()
	switch {
	case l.ClosedAt != nil:
		end = *l.ClosedAt
	case l.GoneAt != nil:
		end = *l.GoneAt
	}
	return max(end-l.OpenedAt, 0)
}
