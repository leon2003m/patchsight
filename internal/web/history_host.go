package web

// Host history (docs/HISTORY-DESIGN.md section 4, step H7): the "History" tab of
// a host (/hosts/{name}/history?from=&to=) with three server-sorted, paged
// tables (package changes, findings opened and closed, containers and events),
// and the Host x CVE answer shown on the host's CVE page (/hosts/{name}/assess).
//
// Precision is part of the display: package times are windows ("between A and
// B"), a finding is opened or closed "between the previous good scan and the
// scan that showed it", backfilled rows are labelled, and a gap is "unknown",
// never "clean". The host is resolved through hist_hosts.tenant_id with the
// user's scope; a host outside it is 404 and no table or count is read.

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/store"
)

const histDay = 24 * time.Hour

// defaultHistDays is the range shown without ?from=&to=.
const defaultHistDays = 30

// Per-table query parameter prefixes: three tables share one page.
const (
	histPrefPkg  = "p_"
	histPrefFind = "f_"
	histPrefEv   = "e_"
	histPrefDay  = "d_"
)

func histSpec(path string, cols ...listCol) listSpec {
	return listSpec{Path: path, Cols: cols, DefSort: store.HistSortWhen, DefDesc: true, DefPer: 25}
}

func histPkgSpec(path string) listSpec {
	return histSpec(path,
		listCol{Key: store.HistSortWhen, Label: "Observed", DescFirst: true},
		listCol{Key: store.HistSortPkg, Label: "Package"},
		listCol{Key: store.HistSortKind, Label: "Kind"},
		listCol{Key: store.HistSortChange, Label: "Change"},
		listCol{Key: store.HistSortWindow, Label: "Window", DescFirst: true},
		listCol{Key: store.HistSortFixed, Label: "Fixed CVEs", Num: true, DescFirst: true},
		listCol{Key: store.HistSortRun, Label: "Run", DescFirst: true},
		listCol{Key: store.HistSortNotes, Label: "Notes", DescFirst: true})
}

func histFindSpec(path string) listSpec {
	return histSpec(path,
		listCol{Key: store.HistSortWhen, Label: "When", DescFirst: true},
		listCol{Key: store.HistSortEvent, Label: "Event"},
		listCol{Key: store.HistSortCVE, Label: "CVE"},
		listCol{Key: store.HistSortPkg, Label: "Package"},
		listCol{Key: store.HistSortInst, Label: "Installed"},
		listCol{Key: store.HistSortFixedIn, Label: "Fixed in"},
		listCol{Key: store.HistSortOutcome, Label: "Outcome"},
		listCol{Key: store.HistSortBy, Label: "By update"})
}

func histEventSpec(path string) listSpec {
	return histSpec(path,
		listCol{Key: store.HistSortWhen, Label: "When", DescFirst: true},
		listCol{Key: store.HistSortKind, Label: "Event"},
		listCol{Key: store.HistSortSubject, Label: "Container / subject"},
		listCol{Key: store.HistSortDetail, Label: "Detail"})
}

// prefixed renames the four paging parameters of the view to the table's
// prefix and adds the anchor to every link. The filters of the view (from, to
// and the other tables' prefixed parameters) never use the plain names.
func prefixed(v *ListView, pre, anchor string) *ListView {
	ren := func(k string) string {
		switch k {
		case "sort", "dir", "per", "page":
			return pre + k
		}
		return k
	}
	fix := func(u template.URL) template.URL {
		if u == "" {
			return ""
		}
		p, err := url.Parse(string(u))
		if err != nil {
			return u
		}
		q := url.Values{}
		for k, vs := range p.Query() {
			for _, x := range vs {
				q.Add(ren(k), x)
			}
		}
		p.RawQuery = q.Encode()
		p.Fragment = anchor
		return template.URL(p.String()) // #nosec G203 -- fixed local path, values query-encoded
	}
	v.PrevURL, v.NextURL, v.firstURL = fix(v.PrevURL), fix(v.NextURL), fix(v.firstURL)
	for i := range v.Heads {
		v.Heads[i].URL = fix(v.Heads[i].URL)
	}
	for i := range v.Hidden {
		v.Hidden[i].Name = ren(v.Hidden[i].Name)
	}
	for i := range v.Sticky {
		v.Sticky[i].Name = ren(v.Sticky[i].Name)
	}
	v.PerName, v.Anchor = pre+"per", anchor
	return v
}

// subQuery picks the parameters of one table out of the request (prefix removed).
func subQuery(q url.Values, pre string) url.Values {
	out := url.Values{}
	for _, k := range []string{"sort", "dir", "per", "page"} {
		if v, ok := q[pre+k]; ok {
			out[k] = v
		}
	}
	if q.Get(phoneParam) == "1" { // a phone: the short default page size applies to every list of the page (phone.go)
		out.Set(phoneParam, "1")
	}
	return out
}

// histRange parses from and to (YYYY-MM-DD, UTC; to is inclusive) and returns
// the half-open interval [from, to). Bad or missing values fall back to the last
// defaultHistDays days; a reversed range is swapped.
func histRange(q url.Values, now time.Time) (from, to time.Time, fromS, toS string) {
	day := func(s string) (time.Time, bool) {
		t, err := time.Parse("2006-01-02", s)
		return t, err == nil && t.Year() >= 2000 && t.Year() < 2200
	}
	today := now.UTC().Truncate(histDay)
	f, okF := day(q.Get("from"))
	t, okT := day(q.Get("to"))
	switch {
	case okF && okT:
	case okT:
		f = t.AddDate(0, 0, -(defaultHistDays - 1))
	case okF:
		t = f.AddDate(0, 0, defaultHistDays-1)
		if t.After(today) {
			t = today
		}
	default:
		t, f = today, today.AddDate(0, 0, -(defaultHistDays-1))
	}
	if t.Before(f) {
		f, t = t, f
	}
	return f, t.Add(histDay), f.Format("2006-01-02"), t.Format("2006-01-02")
}

// histTime is a unix time as "2006-01-02 15:04 UTC".
func histTime(u int64) string {
	return time.Unix(u, 0).UTC().Format("2006-01-02 15:04") + " UTC"
}

// histWindow is a time known only to lie between a and b (or exact).
func histWindow(a, b int64, exact *int64) string {
	if exact != nil {
		return "at " + histTime(*exact)
	}
	if a <= 0 || a >= b {
		return "by " + histTime(b)
	}
	return "between " + histTime(a) + " and " + histTime(b)
}

// histRun is "run #N" (the Semaphore task of the approval), else the approval.
func histRun(approval, task int64) string {
	switch {
	case task > 0:
		return "run #" + strconv.FormatInt(task, 10)
	case approval > 0:
		return "approval #" + strconv.FormatInt(approval, 10)
	}
	return ""
}

func histPkgChangeText(old, nw string) string {
	switch {
	case old == "":
		return "installed " + nw
	case nw == "":
		return "removed " + old
	}
	return old + " → " + nw
}

type histPkgRow struct {
	Observed, Name, Kind, Arch, Change, Window, Run, Notes string
	Fixed                                                  int
	Backfilled                                             bool
	NameURL                                                template.URL
}

type histFindRow struct {
	When, Event, CVE, Pkg, Installed, FixedIn, Outcome, By, Window string
	Backfilled, Reopened                                           bool
	CVEURL, PkgURL                                                 template.URL
}

type histEventRow struct{ When, Kind, Subject, Detail, Window string }

// histHostView is the data of the History page.
type histHostView struct {
	Host, Tenant        string
	Base                string // /hosts/{name}
	From, To            string // inclusive dates for the form
	RangeText           string
	GoneNote, Recording string
	Purge               bool // an admin of the host's tenant can purge it (it left the inventory)
	Pkg, Find, Ev       *ListView
	PkgRows             []histPkgRow
	FindRows            []histFindRow
	EventRows           []histEventRow
	PkgTotal            int
	FindTotal           int
	EventTotal          int
	Hidden              []listField // the other tables' state, kept by a range change
	// the open-at-once chart of this host and its day table
	Sev      *histSevBlock
	DaysV    *ListView
	DayRows  []histSevRow
	DayTotal int
	// View is the section a phone shows (days, pkgs, findings or events); a wide screen shows all sections.
	View string
	Tabs []histViewTab
}

// histViewTab is one section link of the host history page.
type histViewTab struct {
	Label string
	Count int
	URL   template.URL
	On    bool
}

var histViews = []struct{ Key, Label string }{{"days", "Days"}, {"pkgs", "Packages"}, {"findings", "Findings"}, {"events", "Events"}}

func histOutcome(f store.HistFinding) (outcome, by string) {
	switch f.Reason {
	case 1:
		outcome = "fixed by a package update"
	case 2:
		outcome = "package removed"
	case 3:
		outcome = "advisory data changed (not a remediation)"
	case 4:
		outcome = "host went missing (not a fix)"
	default:
		outcome = "closed"
	}
	if f.ChangeID != 0 {
		by = f.ChgName + " " + histPkgChangeText(f.Old, f.New)
		if r := histRun(f.ApprovalID, f.TaskID); r != "" {
			by += ", " + r
		} else {
			by += ", outside PatchSight"
		}
	}
	return
}

func (s *Server) handleHostHistory(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	sc := s.scopeOf(sess.Identity).Store()
	name := r.PathValue("name")
	info, err := s.store.HistoryHostInfo(ctx, sc, name)
	if errors.Is(err, store.ErrHostNotVisible) {
		s.notFound(w, sess)
		return
	}
	if err != nil {
		s.log.Error("history host", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	q := r.URL.Query()
	from, to, fromS, toS := histRange(q, time.Now())
	base := "/hosts/" + url.PathEscape(info.Name)
	path := base + "/history"
	pS := parseList(subQuery(q, histPrefPkg), histPkgSpec(path))
	fS := parseList(subQuery(q, histPrefFind), histFindSpec(path))
	eS := parseList(subQuery(q, histPrefEv), histEventSpec(path))
	dS := parseList(subQuery(q, histPrefDay), histSevSpec(path))
	// the filters of one table's links: the range and the other tables' state
	others := func(skip string) url.Values {
		v := url.Values{}
		for _, pre := range []string{histPrefPkg, histPrefFind, histPrefEv, histPrefDay} {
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
	hv := "days"
	for _, x := range histViews {
		if q.Get("view") == x.Key {
			hv = x.Key
		}
	}
	filters := func(skip string) url.Values {
		v := others(skip)
		v.Set("from", fromS)
		v.Set("to", toS)
		if hv != "days" {
			v.Set("view", hv)
		}
		return v
	}
	view := &histHostView{Host: info.Name, Tenant: info.Tenant, Base: base, From: fromS, To: toS,
		RangeText: histTime(from.Unix()) + " to " + histTime(to.Unix()-1)}
	list := func(p listParams) store.HistList {
		return store.HistList{Sort: p.Sort, Desc: p.Desc, Limit: p.Per, Offset: p.Offset()}
	}
	view.View = hv
	// Every section loads: a wide screen shows them all (folded), a phone shows the chosen one (?view=)
	// and the chips carry the count of each.
	pk, err2 := s.store.HistoryPkgChanges(ctx, sc, name, from, to, list(pS))
	var fd store.HistFindings
	var ev store.HistEvents
	if err2 == nil {
		fd, err2 = s.store.HistoryFindings(ctx, sc, name, from, to, list(fS))
	}
	if err2 == nil {
		ev, err2 = s.store.HistoryEvents(ctx, sc, name, from, to, list(eS))
	}
	if err2 != nil {
		if errors.Is(err2, store.ErrHostNotVisible) {
			s.notFound(w, sess)
			return
		}
		s.log.Error("history host tables", "err", err2)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	view.PkgTotal, view.FindTotal, view.EventTotal = pk.Total, fd.Total, ev.Total
	blk, series, err2 := s.sevBlock(ctx, sc, name, from.Unix(), to.Unix())
	if err2 != nil {
		s.log.Error("history host severity", "err", err2)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	view.Sev = blk
	view.DayTotal = len(series)
	view.DaysV = prefixed(dS.view(filters(histPrefDay), len(series)), histPrefDay, "open-days")
	view.DayRows = histPage(sevRows(series, dS, name), dS)
	view.Pkg = prefixed(pS.view(filters(histPrefPkg), pk.Total), histPrefPkg, "pkg-changes")
	view.Find = prefixed(fS.view(filters(histPrefFind), fd.Total), histPrefFind, "findings")
	view.Ev = prefixed(eS.view(filters(histPrefEv), ev.Total), histPrefEv, "events")
	for k, vs := range others("") {
		view.Hidden = append(view.Hidden, listField{k, vs[0]})
	}
	if hv != "days" {
		view.Hidden = append(view.Hidden, listField{"view", hv})
	}
	counts := map[string]int{"days": view.DayTotal, "pkgs": view.PkgTotal, "findings": view.FindTotal, "events": view.EventTotal}
	for _, x := range histViews {
		v := url.Values{"from": {fromS}, "to": {toS}}
		if x.Key != "days" {
			v.Set("view", x.Key)
		}
		view.Tabs = append(view.Tabs, histViewTab{Label: x.Label, Count: counts[x.Key], URL: template.URL(path + "?" + v.Encode()), On: x.Key == hv}) // #nosec G203 -- fixed local path, values query-encoded
	}
	for _, c := range pk.Rows {
		row := histPkgRow{NameURL: histPkgLink(c.Name), Observed: histTime(c.ObservedAt), Name: c.Name, Kind: c.Kind, Arch: c.Arch, Change: histPkgChangeText(c.Old, c.New),
			Window: histWindow(c.WindowFrom, c.WindowTo, c.ExactAt), Fixed: c.FixedCount, Run: histRun(c.ApprovalID, c.TaskID), Backfilled: c.Backfilled}
		var notes []string
		if c.AfterGap {
			notes = append(notes, "window spans an inventory gap")
		}
		switch {
		case c.ApprovalID == 0:
			notes = append(notes, "outside PatchSight")
		case c.Link == 2:
			notes = append(notes, "package was in the proposal")
		}
		row.Notes = strings.Join(notes, "; ")
		view.PkgRows = append(view.PkgRows, row)
	}
	for _, f := range fd.Rows {
		row := histFindRow{CVEURL: cveLink(f.Vuln), PkgURL: histPkgLink(f.Pkg), CVE: f.Vuln, Pkg: f.Pkg, Installed: f.Installed, FixedIn: f.FixedVersion, Backfilled: f.Backfilled, Reopened: f.Reopened}
		row.Event = "opened"
		row.Window = histWindowScan(f.After, f.At)
		if f.Closed {
			row.Event = "closed"
			row.Outcome, row.By = histOutcome(f)
			if f.ChangeID != 0 {
				row.Window += "; package changed " + histWindow(f.WindowFrom, f.WindowTo, nil)
			}
		}
		row.When = histTime(f.At)
		view.FindRows = append(view.FindRows, row)
	}
	for _, e := range ev.Rows {
		view.EventRows = append(view.EventRows, histEventRowOf(e, sc.All))
	}
	if info.GoneAt != nil {
		view.GoneNote = "This host is missing from the inventory since " + histTime(*info.GoneAt) + "."
	}
	if info.RecordingSince > 0 {
		view.Recording = histTime(info.RecordingSince)
	}
	if info.GoneAt != nil && s.scopeOf(sess.Identity).RoleFor(info.Tenant) == RoleAdmin {
		_, err := s.store.HostPurgeTarget(ctx, sc, info.Name)
		view.Purge = err == nil
	}
	d := s.base(sess, info.Name)
	d.Crumb, d.TabTitle, d.HostTab = info.Name, "History", "history"
	d.HistHost = view
	d.HostPage = &hostPageView{Base: base}
	// the header and tab row of the host pages (a host that left the inventory has none)
	if h, ok, err := s.store.HostHeaderScoped(ctx, sc, info.Name); err == nil && ok {
		d.Host = &h
		if d.HostTabs, err = s.store.HostTabsScoped(ctx, sc, info.Name); err != nil {
			s.log.Error("host tabs", "err", err)
		}
	}
	s.render(w, http.StatusOK, "history_host", d)
}

// histWindowScan is "between the previous scan and this scan" (the previous one
// is unknown for the first scan after recording began).
func histWindowScan(after, at int64) string {
	if after <= 0 {
		return "between the start of recording and the scan at " + histTime(at)
	}
	return "between the scan at " + histTime(after) + " and the scan at " + histTime(at)
}

var histEventNames = map[string]string{
	"baseline": "host first recorded", "gap_inventory": "inventory gap (package list missing or cut)", "gap_scan": "scan gap (scan failed or was limited)",
	"gone": "host went missing", "returned": "host returned", "renamed": "host renamed", "tenant": "tenant changed", "reboot_on": "reboot required",
	"reboot_off": "reboot done", "os": "OS changed", "rollout": "rollout", "deploy": "container started", "update": "container switched image",
	"stop": "container stopped",
}

func histEventRowOf(e store.HistEvent, global bool) histEventRow {
	name := histEventNames[e.Kind]
	if name == "" {
		name = e.Kind
	}
	row := histEventRow{When: histTime(e.At), Kind: name, Subject: e.Subject, Detail: e.Detail}
	switch e.Kind {
	case "gap_inventory", "gap_scan":
		if e.Until != nil {
			row.Window = "until " + histTime(*e.Until)
		} else {
			row.Window = "still open"
		}
		row.Detail = "state unknown, not clean, while the gap lasts"
	case "churn_limit":
		row.Kind = "change limit reached (changes merged)"
		// a = stream (deb, lang) or "state" (reboot and OS events), b = rows of the day
		if e.Subject == "state" {
			row.Detail = e.Detail + " reboot or OS events today; later ones of the day replace the last one"
		} else {
			row.Detail = e.Detail + " package changes today; the inventory gap ends with the net changes of the next day"
		}
	case "deploy", "update", "stop":
		if e.After > 0 && e.After < e.At {
			row.Window = "between " + histTime(e.After) + " and " + histTime(e.At)
		}
	case "rollout":
		if r := histRun(e.ApprovalID, e.TaskID); r != "" {
			row.Detail = strings.TrimSpace(row.Detail + " " + r)
		}
	case "tenant":
		// the ids name tenants that may be outside the viewer's scope
		row.Subject, row.Detail = "", ""
		if global {
			row.Detail = strings.TrimSpace(e.Subject + " → " + e.Detail)
		}
	case "renamed", "os":
		row.Subject, row.Detail = "", strings.TrimSpace(e.Subject+" → "+e.Detail)
	}
	return row
}

// ---------------------------------------------------------------------------
// Host x CVE answer

// histCVEView is the Host x CVE answer as shown on the CVE page of a host.
type histCVEView struct {
	Headline string
	Caveat   string
	Lives    []histCVELifeRow
	Link     string // the History tab
}

type histCVELifeRow struct {
	Package, Installed, Opened, Exposed, Closed, Outcome string
	Backfilled, Reopened                                 bool
	// FixSeen: when a fix first existed; for an inferred fix "inferred <time> from the package version, not yet confirmed by a scan".
	FixSeen string
}

// histHostCVEView builds the answer; nil when the history knows nothing of the host.
func (s *Server) histHostCVEView(ctx context.Context, sc store.Scope, host, cve string) *histCVEView {
	a, err := s.store.HistoryHostCVE(ctx, sc, host, cve)
	if err != nil {
		if !errors.Is(err, store.ErrHostNotVisible) {
			s.log.Error("history host cve", "err", err)
		}
		return nil
	}
	return buildHistCVEView(a)
}

func gapText(g string) string {
	switch g {
	case store.HistGapGone:
		return "the host is missing from the inventory"
	case store.HistGapScan:
		return "the last scan of the host failed or was limited"
	case store.HistGapInventory:
		return "the package list of the host is missing or cut"
	case store.HistGapUnscanned:
		return "the host has not been scanned yet"
	}
	return ""
}

func buildHistCVEView(a *store.HistHostCVE) *histCVEView {
	v := &histCVEView{Link: "/hosts/" + url.PathEscape(a.Host) + "/history"}
	var last *store.HistCVELife
	for i := range a.Lives {
		l := &a.Lives[i]
		row := histCVELifeRow{Package: l.Source, Installed: l.Installed, Backfilled: l.Backfilled, Reopened: l.Reopened}
		if l.Pkg != "" && l.Pkg != l.Source {
			row.Package = l.Source + " (" + l.Pkg + ")"
		}
		row.Opened = histWindowScan(l.OpenedAfter, l.OpenedAt)
		if l.FixAt != nil && l.FixInferred {
			row.FixSeen = "fix inferred " + histTime(*l.FixAt) + " from the package version, not yet confirmed by a scan"
		}
		if l.PresentSince > 0 {
			row.Exposed = "vulnerable version installed since " + histTime(l.PresentSince)
		}
		if l.ClosedAt == nil {
			row.Closed, row.Outcome = "still open", "open"
		} else {
			row.Closed = histWindowScan(closedAfter(l), *l.ClosedAt)
			row.Outcome = histCVEOutcome(l)
			if last == nil || *l.ClosedAt > *last.ClosedAt {
				last = l
			}
		}
		v.Lives = append(v.Lives, row)
	}
	switch a.Verdict {
	case store.HistVerdictOpen:
		v.Headline = "Still open: the scanner shows " + a.Vuln + " on " + a.Host + " now."
		if t := gapText(a.Gap); t != "" {
			v.Caveat = "The state is not fully certain: " + t + "."
		}
	case store.HistVerdictFixed:
		v.Headline = "Fixed " + histCVEFixSentence(last) + "."
	case store.HistVerdictRemoved:
		v.Headline = "Gone because the package was removed, not patched, " + histWindow(closedAfter(last), *last.ClosedAt, nil) + "."
	case store.HistVerdictAdvisory:
		v.Headline = "No longer reported since " + histTime(*last.ClosedAt) + " without a package change (the advisory data changed): not a remediation."
	case store.HistVerdictNotSeen:
		v.Headline = "Never reported on this host since recording began: no scan found " + a.Vuln + " here."
	default:
		v.Headline = "Unknown: the history cannot tell whether " + a.Vuln + " is fixed on " + a.Host + "."
		if t := gapText(a.Gap); t != "" {
			v.Caveat = "Reason: " + t + ". It is not read as clean."
		} else if a.NoHistory {
			v.Caveat = "Reason: nothing is recorded for this host yet."
		}
	}
	if a.Verdict != store.HistVerdictOpen && a.Verdict != store.HistVerdictUnknown {
		if t := gapText(a.Gap); t != "" {
			v.Caveat = "Today the state is not certain: " + t + "; a later change would not show."
		}
	}
	return v
}

func closedAfter(l *store.HistCVELife) int64 {
	if l.ClosedAfter == nil {
		return 0
	}
	return *l.ClosedAfter
}

func histCVEFixSentence(l *store.HistCVELife) string {
	c := l.Change
	if c == nil {
		return histWindowScan(closedAfter(l), *l.ClosedAt) + ", the package change is not identified"
	}
	s := histWindow(c.WindowFrom, c.WindowTo, c.ExactAt) + " by " + c.Name + " " + histPkgChangeText(c.Old, c.New)
	if r := histRun(c.ApprovalID, c.TaskID); r != "" {
		s += ", " + r
	} else {
		s += ", changed outside PatchSight"
	}
	if c.AfterGap {
		s += " (the window spans an inventory gap)"
	}
	return s
}

func histCVEOutcome(l *store.HistCVELife) string {
	switch l.Reason {
	case 1:
		return "fixed " + histCVEFixSentence(l)
	case 2:
		return "package removed"
	case 3:
		return "advisory data changed, not a remediation"
	case 4:
		return "host went missing, not a fix"
	}
	return "closed"
}

// ---------------------------------------------------------------------------
// The read pool side: reads go to the pool, like the other scoped reads.

func (s splitStore) HistoryHostInfo(ctx context.Context, sc store.Scope, name string) (store.HistHostInfo, error) {
	return s.r.HistoryHostInfo(ctx, sc, name)
}

func (s splitStore) HistoryPkgChanges(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistPkgChanges, error) {
	return s.r.HistoryPkgChanges(ctx, sc, host, from, to, l)
}

func (s splitStore) HistoryFindings(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistFindings, error) {
	return s.r.HistoryFindings(ctx, sc, host, from, to, l)
}

func (s splitStore) HistoryEvents(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistEvents, error) {
	return s.r.HistoryEvents(ctx, sc, host, from, to, l)
}

func (s splitStore) HistoryHostCVE(ctx context.Context, sc store.Scope, host, vuln string) (*store.HistHostCVE, error) {
	return s.r.HistoryHostCVE(ctx, sc, host, vuln)
}
