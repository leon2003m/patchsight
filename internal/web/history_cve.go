package web

import (
	"cmp"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"patchsight/internal/store"
)

// CVE timeline and open-on-date-D pages (docs/HISTORY-DESIGN.md section 4):
//
//	/history/cve?id=CVE-...                      the sentence, the step chart, the lives tables
//	/history/cve?id=...&date=D&mode=known|exposed  who had it on D, and who is unknown on D
//	/history/day?date=D                          per-host counts on D, no CVE
//
// All answers come from the store reads of history_read_cve.go / history_read_asof.go,
// scoped to the user's tenants. Date D is the END of that UTC day (the state at
// 23:59:59, or now for today), the page says so.

// vulnIDRE is what an id of this page may look like (CVE, GHSA, distro advisory ids).
var vulnIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$`)

const histTimeFmt = "2006-01-02 15:04"

// histTS shows a unix time as "2006-01-02 15:04 UTC" ("" for 0).
func histTS(t int64) string {
	if t <= 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(histTimeFmt) + " UTC"
}

// histReasonLabel is the fixed text of a finding life close reason.
func histReasonLabel(r int) string {
	switch r {
	case 1:
		return "fixed (package updated)"
	case 2:
		return "package removed"
	case 3:
		return "advisory data changed (not a fix)"
	case 4:
		return "host gone"
	}
	return ""
}

// histGapLabel is the fixed text of a gap reason of the store.
func histGapLabel(g string) string {
	switch g {
	case store.HistGapGone:
		return "host missing from the inventory"
	case store.HistGapScan:
		return "host scan failing, no good scan since"
	case store.HistGapInventory:
		return "package list truncated, missing or outdated"
	case store.HistGapDigest:
		return "image scan failed or limited"
	case store.HistGapUnscanned:
		return "not scanned yet"
	case store.HistGapSnapshot:
		return "host is newer than the snapshot used"
	}
	return g
}

// ----- tables -----

var histDaysSpec = listSpec{
	Path: "/history/cve", DefSort: "day", DefDesc: true, DefPer: 50,
	Cols: []listCol{
		{Key: "day", Label: "Day (UTC)", DescFirst: true},
		{Key: "hosts", Label: "Hosts affected", Num: true, DescFirst: true},
		{Key: "containers", Label: "Containers affected", Num: true, DescFirst: true},
		{Key: "opened", Label: "Host lives opened", Num: true, DescFirst: true},
		{Key: "ended", Label: "Host lives ended", Num: true, DescFirst: true},
	},
}

var histHostLivesSpec = listSpec{
	Path: "/history/cve", DefSort: "opened", DefDesc: true, DefPer: 50,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "pkg", Label: "Package"},
		{Key: "installed", Label: "Installed"},
		{Key: "opened", Label: "First shown by a scan", DescFirst: true},
		{Key: "present", Label: "Installed since", DescFirst: true},
		{Key: "closed", Label: "Closed", DescFirst: true},
		{Key: "duration", Label: "Open for", DescFirst: true},
		{Key: "reason", Label: "Reason"},
	},
}

var histCtrLivesSpec = listSpec{
	Path: "/history/cve", DefSort: "since", DefDesc: true, DefPer: 50,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "container", Label: "Container"},
		{Key: "repo", Label: "Image"},
		{Key: "from", Label: "Deployed", DescFirst: true},
		{Key: "since", Label: "Affected since", DescFirst: true},
		{Key: "until", Label: "Affected until", DescFirst: true},
		{Key: "packages", Label: "Packages", Num: true, DescFirst: true},
	},
}

var histOpenHostsSpec = listSpec{
	Path: "/history/cve", DefSort: "host", DefPer: 50,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "pkg", Label: "Package"},
		{Key: "installed", Label: "Installed"},
		{Key: "opened", Label: "First shown by a scan", DescFirst: true},
		{Key: "present", Label: "Installed since", DescFirst: true},
		{Key: "gap", Label: "Note"},
	},
}

var histOpenCtrsSpec = listSpec{
	Path: "/history/cve", DefSort: "host", DefPer: 50,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "container", Label: "Container"},
		{Key: "repo", Label: "Image"},
		{Key: "pkg", Label: "Package"},
		{Key: "from", Label: "Deployed", DescFirst: true},
		{Key: "gap", Label: "Note"},
	},
}

var histUnknownSpec = listSpec{
	Path: "/history/cve", DefSort: "host", DefPer: 50,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "container", Label: "Container"},
		{Key: "reason", Label: "Why unknown"},
	},
}

var histDaySpec = listSpec{
	Path: "/history/day", DefSort: "total", DefDesc: true, DefPer: 100,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "state", Label: "State"},
		{Key: "now", Label: store.TierLabel(store.TierNow), Num: true, DescFirst: true},
		{Key: "soon", Label: store.TierLabel(store.TierSoon), Num: true, DescFirst: true},
		{Key: "plan", Label: store.TierLabel(store.TierPlan), Num: true, DescFirst: true},
		{Key: "watch", Label: store.TierLabel(store.TierWatch), Num: true, DescFirst: true},
		{Key: "critical", Label: "Critical", Num: true, DescFirst: true},
		{Key: "high", Label: "High", Num: true, DescFirst: true},
		{Key: "medium", Label: "Medium", Num: true, DescFirst: true},
		{Key: "low", Label: "Low", Num: true, DescFirst: true},
		{Key: "unrated", Label: "Unrated", Num: true, DescFirst: true},
		{Key: "total", Label: "Host findings", Num: true, DescFirst: true},
		{Key: "ctr", Label: "Container image findings", Num: true, DescFirst: true},
	},
}

// histCmp compares with a stable tie-break handled by the caller (slices.SortStableFunc).
func histSort[T any](rows []T, p listParams, cmps map[string]func(a, b T) int) {
	f := cmps[p.Sort]
	if f == nil {
		return
	}
	slices.SortStableFunc(rows, func(a, b T) int {
		if p.Desc {
			return f(b, a)
		}
		return f(a, b)
	})
}

// histPage cuts the page of an in-memory slice.
func histPage[T any](rows []T, p listParams) []T {
	lo := min(p.Offset(), len(rows))
	return rows[lo:min(lo+p.Per, len(rows))]
}

type histDayRow struct {
	Day                          string
	DayKey                       int64
	Hosts, Containers, Opn, Endd int
}

type histHostLifeRow struct {
	Host, Pkg, Installed, Opened, Present, Closed, Duration, Reason string
	HostURL, PkgURL, OpenedURL                                      template.URL
	Backfilled                                                      bool
}

type histCtrLifeRow struct {
	Host, Container, Image, Deployed, Since, Until string
	Packages                                       int
}

type histOpenHostRow struct {
	Host, Pkg, Installed, Opened, Present, Note string
	HostURL                                     template.URL
	Backfilled                                  bool
	openedKey, presentKey                       int64
}

type histOpenCtrRow struct {
	Host, Container, Image, Pkg, Deployed, Note string
	fromKey                                     int64
}

type histUnknownRow struct {
	Host, Container, Why string
}

// ----- the chart -----

// histChart is the server-rendered step chart (inline SVG, strict CSP: classes only).
type histChart struct {
	W, H                       int
	XCaption                   string
	HostsArea, HostsLine, Ctr  string
	XTicks, YTicks             []histTick
	PlotL, PlotR, PlotT, PlotB int
	DateX                      string // x of the chosen date ("" = none)
	Label                      string // aria-label
	Empty                      bool
}

type histTick struct {
	Pos    string // x or y coordinate
	Label  string
	Anchor string // text-anchor of an x label; "" is middle
	Sub    string // second line of an x label (the date under a week number)
}

const (
	chW, chH = fcW, fcH
)

// buildHistChart draws the two step series (hosts: striped area plus line;
// containers: dashed line). at marks the chosen date (0 = none).
func buildHistChart(days []store.HistCVEDay, step int, at int64) histChart {
	fc := newFleetChart()
	c := histChart{W: chW, H: chH, PlotL: fc.PlotL, PlotR: fc.PlotR, PlotT: fc.PlotT, PlotB: fc.PlotB}
	if len(days) == 0 {
		c.Empty = true
		return c
	}
	maxN := 1
	for _, d := range days {
		maxN = max(maxN, d.Hosts, d.Containers)
	}
	top := fc.fitY(maxN)
	c.PlotL = fc.PlotL
	t0 := float64(days[0].Day)
	t1 := float64(days[len(days)-1].Day + int64(step)*86400)
	x := func(t int64) float64 {
		return float64(c.PlotL) + (float64(t)-t0)/(t1-t0)*float64(c.PlotR-c.PlotL)
	}
	y := func(n int) float64 {
		return float64(c.PlotB) - float64(n)/float64(top)*float64(c.PlotB-c.PlotT)
	}
	var area, line, ctr strings.Builder
	for i, d := range days {
		lo, hi := x(d.Day), x(d.Day+int64(step)*86400)
		if i == 0 {
			fmt.Fprintf(&area, "M%.1f,%.1f V%.1f H%.1f", lo, float64(c.PlotB), y(d.Hosts), hi)
			fmt.Fprintf(&line, "M%.1f,%.1f H%.1f", lo, y(d.Hosts), hi)
			fmt.Fprintf(&ctr, "M%.1f,%.1f H%.1f", lo, y(d.Containers), hi)
			continue
		}
		fmt.Fprintf(&area, " V%.1f H%.1f", y(d.Hosts), hi)
		fmt.Fprintf(&line, " V%.1f H%.1f", y(d.Hosts), hi)
		fmt.Fprintf(&ctr, " V%.1f H%.1f", y(d.Containers), hi)
	}
	fmt.Fprintf(&area, " V%.1f Z", float64(c.PlotB))
	c.HostsArea, c.HostsLine, c.Ctr = area.String(), line.String(), ctr.String()
	for _, n := range fc.ticks {
		c.YTicks = append(c.YTicks, histTick{Pos: fmt.Sprintf("%.1f", y(n)), Label: fmt.Sprint(n)})
	}
	cnt := xTickCount(float64(c.PlotR - c.PlotL))
	var cand []xCand
	for i := 0; i <= cnt-1; i++ {
		t := int64(t0 + (t1-t0)*float64(i)/float64(cnt-1))
		lbl := t
		if i == cnt-1 {
			lbl = t - 1 // the axis ends at the end of the last day: label that day, not the next one
		}
		cand = append(cand, xCand{x(t), shortDay(lbl)})
	}
	c.XTicks = placeXTicks(float64(c.PlotL), float64(c.PlotR), cand)
	c.XCaption = yearCaption(days[0].Day, int64(t1))
	if at > 0 && float64(at) >= t0 && float64(at) <= t1 {
		c.DateX = fmt.Sprintf("%.1f", x(at))
	}
	last := days[len(days)-1]
	c.Label = fmt.Sprintf("Affected hosts and containers over time, %s to %s; now %d hosts and %d containers, at most %d at once",
		time.Unix(days[0].Day, 0).UTC().Format("2006-01-02"), time.Unix(last.Day, 0).UTC().Format("2006-01-02"), last.Hosts, last.Containers, maxN)
	return c
}

// ----- the CVE page -----

// histCVEPage is the data of templates/history_cve.html.
type histCVEPage struct {
	ID, Mode, DateStr string
	HasID, Found      bool
	// Date D
	HasDate    bool
	AtLabel    string
	DateNote   string // clamped, or no history before
	NoHistory  bool
	Sentence   []string
	Summary    *store.HistCVE
	Chart      histChart
	ModeText   string
	Tbl        string
	DaysV      *ListView
	Days       []histDayRow
	HostLivesV *ListView
	HostLives  []histHostLifeRow
	CtrLivesV  *ListView
	CtrLives   []histCtrLifeRow
	OpenHostsV *ListView
	OpenHosts  []histOpenHostRow
	OpenCtrsV  *ListView
	OpenCtrs   []histOpenCtrRow
	UnknownV   *ListView
	Unknown    []histUnknownRow
	NOpenHosts int
	NOpenCtrs  int
	NUnknownH  int
	NUnknownC  int
	DayURL     template.URL
	Warnings   []string
	ModeURLs   [2]template.URL
	RecLabel   string
}

// parseHistDate reads ?date=YYYY-MM-DD as the end of that UTC day, never later than now.
func parseHistDate(v string, now time.Time) (at time.Time, clamped bool, err error) {
	d, err := time.Parse("2006-01-02", v)
	if err != nil {
		return time.Time{}, false, err
	}
	at = d.Add(24*time.Hour - time.Second)
	if at.After(now) {
		return now, true, nil
	}
	return at, false, nil
}

func (s *Server) handleHistoryCVE(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	p := &histCVEPage{ID: strings.TrimSpace(q.Get("id")), Mode: string(store.HistKnown), Tbl: q.Get("tbl")}
	if q.Get("mode") == string(store.HistExposed) {
		p.Mode = string(store.HistExposed)
	}
	mode := store.HistMode(p.Mode)
	d := s.base(sess, "CVE timeline")
	if p.ID == "" {
		d.HistCVE = p
		s.render(w, http.StatusOK, "history_cve", d)
		return
	}
	if !vulnIDRE.MatchString(p.ID) {
		s.fail(w, sess, http.StatusBadRequest, "That is not a valid CVE or advisory id.")
		return
	}
	p.HasID = true
	sc := s.scopeOf(sess.Identity).Store()
	ctx := r.Context()

	var at time.Time
	if ds := strings.TrimSpace(q.Get("date")); ds != "" {
		t, clamped, err := parseHistDate(ds, time.Now())
		if err != nil {
			s.fail(w, sess, http.StatusBadRequest, "The date must look like 2026-03-31.")
			return
		}
		at, p.HasDate, p.DateStr = t, true, ds
		p.AtLabel = histTS(t.Unix())
		if clamped {
			p.DateNote = "That day is not over yet: the state shown is the one right now."
		}
	}

	// The reads are independent and the read pool has several connections: run them side by side.
	active := func(key string, spec listSpec) listParams {
		if p.Tbl == key {
			return parseList(q, spec)
		}
		return parseList(url.Values{}, spec)
	}
	hp := active("hlives", histHostLivesSpec)
	cp := active("clives", histCtrLivesSpec)
	var (
		tl         *store.HistCVE
		hl         []store.HistCVEHostRow
		hn         int
		cl         []store.HistCVEContainerRow
		cn         int
		as         *store.HistAsOf
		wg         sync.WaitGroup
		e1, e2, e3 error
		e4         error
	)
	wg.Add(3)
	go func() { defer wg.Done(); tl, e1 = s.store.HistoryCVE(ctx, sc, p.ID, mode) }()
	go func() {
		defer wg.Done()
		hl, hn, e2 = s.store.HistoryCVEHostLives(ctx, sc, p.ID, hp.Sort, hp.Desc, hp.Per, hp.Offset())
	}()
	go func() {
		defer wg.Done()
		cl, cn, e3 = s.store.HistoryCVEContainerLives(ctx, sc, p.ID, mode, cp.Sort, cp.Desc, cp.Per, cp.Offset())
	}()
	if p.HasDate {
		wg.Add(1)
		go func() {
			defer wg.Done()
			as, e4 = s.store.HistoryAsOf(ctx, sc, store.HistAsOfQuery{Vuln: p.ID, At: at, Mode: mode})
		}()
	}
	wg.Wait()
	if err := cmp.Or(e1, e2, e3, e4); err != nil {
		s.log.Error("history cve", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.Summary, p.Found, p.RecLabel = tl, tl.Found, histTS(tl.RecordingSince)
	p.ModeText = histModeText(mode)
	filters := func(key string) url.Values {
		v := url.Values{"id": {p.ID}, "tbl": {key}}
		if p.Mode != string(store.HistKnown) {
			v.Set("mode", p.Mode)
		}
		if p.HasDate {
			v.Set("date", p.DateStr)
		}
		return v
	}
	if p.HasDate {
		p.DayURL = template.URL("/history/day?date=" + url.QueryEscape(p.DateStr)) // #nosec G203 -- fixed path, value query-escaped and parsed as a date
	}
	for i, m := range []store.HistMode{store.HistKnown, store.HistExposed} {
		v := url.Values{"id": {p.ID}, "mode": {string(m)}}
		if p.HasDate {
			v.Set("date", p.DateStr)
		}
		p.ModeURLs[i] = template.URL("/history/cve?" + v.Encode()) // #nosec G203 -- fixed path, values query-encoded
	}
	if !tl.Found {
		d.HistCVE = p
		s.render(w, http.StatusOK, "history_cve", d)
		return
	}
	p.Sentence = histSentence(tl)
	p.Chart = buildHistChart(tl.Days, tl.StepEvery, at.Unix())

	// the daily series table (sorted in memory: at most about a thousand rows)
	dp := active("days", histDaysSpec)
	rows := make([]histDayRow, 0, len(tl.Days))
	for _, x := range tl.Days {
		rows = append(rows, histDayRow{Day: time.Unix(x.Day, 0).UTC().Format("2006-01-02"), DayKey: x.Day, Hosts: x.Hosts, Containers: x.Containers, Opn: x.Opened, Endd: x.Ended})
	}
	histSort(rows, dp, map[string]func(a, b histDayRow) int{
		"day":        func(a, b histDayRow) int { return cmp.Compare(a.DayKey, b.DayKey) },
		"hosts":      func(a, b histDayRow) int { return cmp.Compare(a.Hosts, b.Hosts) },
		"containers": func(a, b histDayRow) int { return cmp.Compare(a.Containers, b.Containers) },
		"opened":     func(a, b histDayRow) int { return cmp.Compare(a.Opn, b.Opn) },
		"ended":      func(a, b histDayRow) int { return cmp.Compare(a.Endd, b.Endd) },
	})
	p.DaysV, p.Days = dp.view(filters("days"), len(rows)), histPage(rows, dp)

	// the lives tables (sorted and paged in SQL)
	for _, l := range hl {
		p.HostLives = append(p.HostLives, histHostLifeRow{Host: l.Host, Pkg: histPkg(l.Pkg, l.GS), Installed: l.Installed, Opened: histTS(l.OpenedAt),
			HostURL: histHostLink(l.Host), PkgURL: histPkgLink(l.Pkg), OpenedURL: histDayLink(histDayStr(l.OpenedAt), l.Host), Duration: histDur(histLifeSecs(l)),
			Present: histPresent(l.PresentSince), Closed: histClosed(l.ClosedAt, l.GoneAt), Reason: histReasonLabel(l.Reason), Backfilled: l.Backfilled})
	}
	p.HostLivesV = hp.view(filters("hlives"), hn)

	for _, l := range cl {
		p.CtrLives = append(p.CtrLives, histCtrLifeRow{Host: l.Host, Container: l.Container, Image: l.Repo, Deployed: histTS(l.DeployFrom),
			Since: histTS(l.Since), Until: histClosed(l.Until, l.GoneAt), Packages: l.Packages})
	}
	p.CtrLivesV = cp.view(filters("clives"), cn)

	if p.HasDate {
		if !s.histDateSection(p, as, at, active, filters) {
			return
		}
	}
	d.HistCVE = p
	s.render(w, http.StatusOK, "history_cve", d)
}

// histDateSection fills the open-on-D tables from the answer of HistoryAsOf.
func (s *Server) histDateSection(p *histCVEPage, as *store.HistAsOf, at time.Time,
	active func(string, listSpec) listParams, filters func(string) url.Values) bool {
	if at.Unix() < as.RecordingSince || as.RecordingSince == 0 {
		p.NoHistory = true
		return true
	}
	var oh []histOpenHostRow
	var oc []histOpenCtrRow
	var un []histUnknownRow
	for _, h := range as.Hosts {
		switch h.State {
		case store.HistOpen:
			p.NOpenHosts++
			row := histOpenHostRow{HostURL: histHostLink(h.Host), Host: h.Host, Note: histGapNote(h.Gap)}
			var pk []string
			for _, l := range h.Lives {
				row.Backfilled = row.Backfilled || l.Backfilled
				if !slices.Contains(pk, histPkg(l.Pkg, l.GS)) {
					pk = append(pk, histPkg(l.Pkg, l.GS))
				}
				if row.openedKey == 0 || l.OpenedAt < row.openedKey {
					row.openedKey = l.OpenedAt
				}
				if row.presentKey == 0 || l.PresentSince < row.presentKey {
					row.presentKey = l.PresentSince
				}
				if row.Installed == "" {
					row.Installed = l.Installed
				} else if !strings.Contains(row.Installed, l.Installed) {
					row.Installed += ", " + l.Installed
				}
			}
			row.Pkg, row.Opened, row.Present = strings.Join(pk, ", "), histTS(row.openedKey), histPresent(row.presentKey)
			oh = append(oh, row)
		case store.HistUnknown:
			p.NUnknownH++
			un = append(un, histUnknownRow{Host: h.Host, Why: histGapLabel(h.Gap)})
		}
	}
	for _, c := range as.Containers {
		switch c.State {
		case store.HistOpen:
			p.NOpenCtrs++
			row := histOpenCtrRow{Host: c.Host, Container: c.Container, Image: c.Repo, Deployed: histTS(c.DeployFrom), fromKey: c.DeployFrom, Note: histGapNote(c.Gap)}
			var pk []string
			for _, l := range c.Lives {
				if !slices.Contains(pk, l.Pkg) {
					pk = append(pk, l.Pkg)
				}
			}
			row.Pkg = strings.Join(pk, ", ")
			oc = append(oc, row)
		case store.HistUnknown:
			p.NUnknownC++
			un = append(un, histUnknownRow{Host: c.Host, Container: c.Container, Why: histGapLabel(c.Gap)})
		}
	}
	str := func(f func(a histOpenHostRow) string) func(a, b histOpenHostRow) int {
		return func(a, b histOpenHostRow) int { return strings.Compare(f(a), f(b)) }
	}
	hp := active("dhosts", histOpenHostsSpec)
	histSort(oh, hp, map[string]func(a, b histOpenHostRow) int{
		"host": str(func(a histOpenHostRow) string { return a.Host }), "pkg": str(func(a histOpenHostRow) string { return a.Pkg }),
		"installed": str(func(a histOpenHostRow) string { return a.Installed }), "gap": str(func(a histOpenHostRow) string { return a.Note }),
		"opened":  func(a, b histOpenHostRow) int { return cmp.Compare(a.openedKey, b.openedKey) },
		"present": func(a, b histOpenHostRow) int { return cmp.Compare(a.presentKey, b.presentKey) },
	})
	p.OpenHostsV, p.OpenHosts = hp.view(filters("dhosts"), len(oh)), histPage(oh, hp)
	cs := func(f func(a histOpenCtrRow) string) func(a, b histOpenCtrRow) int {
		return func(a, b histOpenCtrRow) int { return strings.Compare(f(a), f(b)) }
	}
	cpp := active("dctrs", histOpenCtrsSpec)
	histSort(oc, cpp, map[string]func(a, b histOpenCtrRow) int{
		"host": cs(func(a histOpenCtrRow) string { return a.Host }), "container": cs(func(a histOpenCtrRow) string { return a.Container }),
		"repo": cs(func(a histOpenCtrRow) string { return a.Image }), "pkg": cs(func(a histOpenCtrRow) string { return a.Pkg }),
		"gap":  cs(func(a histOpenCtrRow) string { return a.Note }),
		"from": func(a, b histOpenCtrRow) int { return cmp.Compare(a.fromKey, b.fromKey) },
	})
	p.OpenCtrsV, p.OpenCtrs = cpp.view(filters("dctrs"), len(oc)), histPage(oc, cpp)
	us := func(f func(a histUnknownRow) string) func(a, b histUnknownRow) int {
		return func(a, b histUnknownRow) int { return strings.Compare(f(a), f(b)) }
	}
	up := active("dunk", histUnknownSpec)
	histSort(un, up, map[string]func(a, b histUnknownRow) int{
		"host": us(func(a histUnknownRow) string { return a.Host }), "container": us(func(a histUnknownRow) string { return a.Container }),
		"reason": us(func(a histUnknownRow) string { return a.Why }),
	})
	p.UnknownV, p.Unknown = up.view(filters("dunk"), len(un)), histPage(un, up)
	return true
}

func histGapNote(g string) string {
	if g == "" {
		return ""
	}
	return "also in a gap: " + histGapLabel(g)
}

func histPkg(pkg, gs string) string {
	if gs != "" && gs != pkg {
		return pkg + " (source " + gs + ")"
	}
	return pkg
}

func histPresent(t int64) string {
	if t <= 0 {
		return "before recording began"
	}
	return histTS(t)
}

func histClosed(closed, gone *int64) string {
	switch {
	case closed != nil && gone != nil && *gone < *closed:
		return histTS(*gone) + " (host gone)"
	case closed != nil:
		return histTS(*closed)
	case gone != nil:
		return "open, host missing since " + histTS(*gone)
	}
	return "still open"
}

func histModeText(m store.HistMode) string {
	if m == store.HistExposed {
		return "Exposed: the vulnerable package was installed, from the change that installed it until the fix. This is the wide, conservative answer: the scanner only sees a package at its next scan, so exposure starts earlier than the first finding. Use it after an incident."
	}
	return "Known: the scanner showed the finding, from the first scan that showed it until the scan that no longer showed it. Narrower than exposed: it is what PatchSight knew at the time."
}

func histSentence(t *store.HistCVE) []string {
	var s []string
	s = append(s, fmt.Sprintf("First seen %s. Affected so far: %d host(s) and %d container(s).", histTS(t.FirstSeen), t.EverHosts, t.EverContainers))
	if t.PeakHosts > 0 || t.PeakContainers > 0 {
		x := fmt.Sprintf("At most %d host(s) at once (%s)", t.PeakHosts, histTS(t.PeakHostsAt))
		if t.PeakContainers > 0 {
			x += fmt.Sprintf(" and %d container(s) at once (%s)", t.PeakContainers, histTS(t.PeakContainersAt))
		}
		s = append(s, x+".")
	}
	switch {
	case t.OpenHosts+t.OpenContainers > 0 && t.LastEnded > 0:
		s = append(s, fmt.Sprintf("Still open on %d host(s) and %d container(s); the last exposure that ended did so at %s.", t.OpenHosts, t.OpenContainers, histTS(t.LastEnded)))
	case t.OpenHosts+t.OpenContainers > 0:
		s = append(s, fmt.Sprintf("Still open on %d host(s) and %d container(s); nothing has been fixed yet.", t.OpenHosts, t.OpenContainers))
	case t.LastEnded > 0:
		s = append(s, fmt.Sprintf("The last host or container was fixed at %s; no host or container is affected now.", histTS(t.LastEnded)))
	default:
		s = append(s, "No host or container is affected now.")
	}
	return s
}

// ----- the day page -----

type histDayHostRow struct {
	Host, State, Note string
	Tier              [4]int
	Sev               [5]int
	Total, Ctr        int
	DayURL, HistURL   template.URL
}

type histDayPage struct {
	DateStr, AtLabel, DateNote string
	HasSnapshot, NoHistory     bool
	SnapshotLabel              string
	Older                      bool
	List                       *ListView
	Rows                       []histDayHostRow
	NHosts, NUnknown, NFinding int
	Tiers                      [4]int
	Sevs                       [5]int
	BackfilledFixes            int
	// Host is set on the single-host variant (?host=): only its lives are shown.
	Host    string
	HostURL template.URL
	// the CVEs open that day (fleet) or the lives open on Host
	CVEs     []histOpenCVERow
	CVEsV    *ListView
	CVETotal int
	Lives    []histLifeRow
	LivesV   *ListView
	// LivesTotal: number of lives on Host that day
	LivesTotal int
	// HostUnknown is set when the history does not cover Host on that day (the
	// reason): the list is then not complete, and an empty list is not "clean".
	HostUnknown string
}

func (s *Server) handleHistoryDay(w http.ResponseWriter, r *http.Request, sess Session) {
	q := r.URL.Query()
	now := time.Now()
	p := &histDayPage{DateStr: strings.TrimSpace(q.Get("date"))}
	at := now
	if p.DateStr != "" {
		t, clamped, err := parseHistDate(p.DateStr, now)
		if err != nil {
			s.fail(w, sess, http.StatusBadRequest, "The date must look like 2026-03-31.")
			return
		}
		at = t
		if clamped {
			p.DateNote = "That day is not over yet: the numbers are the latest snapshot."
		}
	} else {
		p.DateStr = now.UTC().Format("2006-01-02")
	}
	p.AtLabel = histTS(at.Unix())
	d := s.base(sess, "Open on a day")
	if p.Host = strings.TrimSpace(q.Get("host")); p.Host != "" {
		nf, err := s.histDayDetail(r, sess, p, at)
		if nf {
			s.notFound(w, sess)
			return
		}
		if err != nil {
			s.log.Error("history day host", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		d.HistDay = p
		s.render(w, http.StatusOK, "history_day", d)
		return
	}
	day, err := s.store.HistoryDay(r.Context(), s.scopeOf(sess.Identity).Store(), at)
	if err != nil {
		s.log.Error("history day", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	p.BackfilledFixes = day.BackfilledFixes
	switch {
	case day.RecordingSince == 0 || at.Unix() < day.RecordingSince:
		p.NoHistory = true
	case day.SnapshotDay == 0:
		// no snapshot on or before that day
	default:
		p.HasSnapshot = true
		p.SnapshotLabel = time.Unix(day.SnapshotDay, 0).UTC().Format("2006-01-02")
		p.Older = day.SnapshotDay/86400 < at.Unix()/86400
	}
	lp := parseList(q, histDaySpec)
	rows := make([]histDayHostRow, 0, len(day.Hosts))
	for _, h := range day.Hosts {
		row := histDayHostRow{DayURL: histDayLink(p.DateStr, h.Host), HistURL: histHostLink(h.Host), Host: h.Host, Tier: h.Tier, Sev: h.Sev, Total: h.HostTotal, Ctr: h.CtrTotal}
		switch h.State {
		case store.HistUnknown:
			row.State = "unknown"
			row.Note = histGapLabel(h.Gap)
			p.NUnknown++
		case store.HistOpen:
			row.State = "findings"
			row.Note = histGapNote(h.Gap)
		default:
			row.State = "no findings"
		}
		for i := range row.Tier {
			p.Tiers[i] += row.Tier[i]
		}
		for i := range row.Sev {
			p.Sevs[i] += row.Sev[i]
		}
		p.NFinding += row.Total
		rows = append(rows, row)
	}
	p.NHosts = len(rows)
	byInt := func(f func(r histDayHostRow) int) func(a, b histDayHostRow) int {
		return func(a, b histDayHostRow) int { return cmp.Compare(f(a), f(b)) }
	}
	histSort(rows, lp, map[string]func(a, b histDayHostRow) int{
		"host":     func(a, b histDayHostRow) int { return strings.Compare(a.Host, b.Host) },
		"state":    func(a, b histDayHostRow) int { return strings.Compare(a.State+a.Note, b.State+b.Note) },
		"now":      byInt(func(r histDayHostRow) int { return r.Tier[0] }),
		"soon":     byInt(func(r histDayHostRow) int { return r.Tier[1] }),
		"plan":     byInt(func(r histDayHostRow) int { return r.Tier[2] }),
		"watch":    byInt(func(r histDayHostRow) int { return r.Tier[3] }),
		"critical": byInt(func(r histDayHostRow) int { return r.Sev[0] }),
		"high":     byInt(func(r histDayHostRow) int { return r.Sev[1] }),
		"medium":   byInt(func(r histDayHostRow) int { return r.Sev[2] }),
		"low":      byInt(func(r histDayHostRow) int { return r.Sev[3] }),
		"unrated":  byInt(func(r histDayHostRow) int { return r.Sev[4] }),
		"total":    byInt(func(r histDayHostRow) int { return r.Total }),
		"ctr":      byInt(func(r histDayHostRow) int { return r.Ctr }),
	})
	p.List = lp.view(url.Values{"date": {p.DateStr}}, len(rows))
	p.Rows = histPage(rows, lp)
	if !p.NoHistory {
		if _, err := s.histDayDetail(r, sess, p, at); err != nil {
			s.log.Error("history day cves", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
	}
	d.HistDay = p
	s.render(w, http.StatusOK, "history_day", d)
}
