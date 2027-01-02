package web

import (
	"cmp"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/store"
)

// cveRow is one finding of the CVE with the status words of the page.
type cveRow struct {
	store.ListedFinding
	StatusText string
	StatusRank int // sort key of the status column: open first
}

// cveDetail is everything the CVE page shows.
type cveDetail struct {
	// Programs are the places where the NVD product match reports the CVE; ProgramsOpen counts the open ones.
	Programs               []store.ProgramMatch
	ProgramsOpen           int
	PSeverity              string
	ID, Title, Description string
	Severity, Tier         string
	TierText               string
	Why                    []string
	Rows                   []cveRow
	Assessments            []cveRow
	Total                  int // findings in scope (open and assessed)
	Truncated              bool
	Open, Hosts            int
	NVD, DebianTracker     string
	RefURL                 string              // the advisory link of the scanner, when it is safe to show
	Sample                 store.ListedFinding // for the attack path and impact of the header
	HasSample              bool
	History                bool
	State                  string // set when no finding is left in scope: what the history says
	// Base is the path of the page, Tab is "overview" (the page) or "timeline" (its history page);
	// HostsV and HostRows are the paged table "Affected here".
	Base, Tab string
	HostsV    *ListView
	HostRows  []cveRow
	// AffectedTotal is the number of rows of the table (open and assessed); the table is paged in SQL.
	AffectedTotal int
}

// affectedStatusText is the words of the status column of a row of the table.
func affectedStatusText(r store.CVEAffectedRow, parkDays int) string {
	switch {
	case r.Rank == store.AffAssessed:
		return "assessed not affected"
	case r.Assessment != nil && !r.Assessment.Expired && r.Assessment.State == "under_investigation":
		return "open, under investigation"
	case r.Rank == store.AffReboot:
		return "fixed, reboot pending"
	case r.Rank == store.AffParked:
		return "parked (no fix for " + strconv.Itoa(parkDays) + "+ days)"
	case r.WaitingFix != "":
		return "open, waiting for upstream"
	case r.FixedVersion == "":
		return "open, no fix yet"
	}
	return "open, fix available"
}

// withPath is the spec with the path of this request.
func withPath(spec listSpec, path string) listSpec {
	spec.Path = path
	return spec
}

// pastState says in plain words what the history knows of a CVE without any finding left.
func pastState(h *store.HistCVE) string {
	n := strconv.Itoa(h.EverHosts) + " host"
	if h.EverHosts != 1 {
		n += "s"
	}
	if h.EverContainers > 0 {
		n += " and " + strconv.Itoa(h.EverContainers) + " container"
		if h.EverContainers != 1 {
			n += "s"
		}
	}
	switch {
	case h.OpenHosts+h.OpenContainers > 0:
		return "No open finding is listed now, but the history shows it still affecting " + n + "."
	case h.LastEnded > 0:
		return "No open finding. Last fixed on " + time.Unix(h.LastEnded, 0).UTC().Format("2006-01-02") + "; it had affected " + n + "."
	}
	return "No open finding. The history knows it from " + n + "."
}

// The CVE page is one flat page: the overview, the table "Affected here", the assessments and
// a link to the history. The history (timeline) is the only other page of a CVE; it has its own URL.
// The old /hosts and /assessment URLs redirect to the sections of the flat page.
const (
	cveTabOverview = "overview"
	cveTabTimeline = "timeline"
)

// cveHostsSpec is the table "Affected here". The path is set per request.
var cveHostsSpec = listSpec{
	DefSort: "status", DefPer: 10,
	Cols: []listCol{
		{Key: "host", Label: "Host"},
		{Key: "location", Label: "Location"},
		{Key: "pkg", Label: "Package"},
		{Key: "installed", Label: "Installed"},
		{Key: "fixed", Label: "Fixed in"},
		{Key: "status", Label: "Status"},
		{Key: "seen", Label: "First seen", DescFirst: true},
		{Label: "Action", NoSort: true},
	},
}

func (s *Server) handleCVE(w http.ResponseWriter, r *http.Request, sess Session) {
	s.cveTab(w, r, sess, cveTabOverview)
}
func (s *Server) handleCVETimeline(w http.ResponseWriter, r *http.Request, sess Session) {
	s.cveTab(w, r, sess, cveTabTimeline)
}

// cveSectionRedirect sends an old tab URL to its section of the flat page; the query stays.
func (s *Server) cveSectionRedirect(anchor string) func(http.ResponseWriter, *http.Request, Session) {
	return func(w http.ResponseWriter, r *http.Request, sess Session) {
		id := r.PathValue("id")
		if !validVulnID(id) {
			s.fail(w, sess, http.StatusNotFound, "This page does not exist.")
			return
		}
		to := "/cves/" + url.PathEscape(id)
		if r.URL.RawQuery != "" {
			to += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, to+"#"+anchor, http.StatusFound) // #nosec G710 -- id is validated, query re-encoded by the client
	}
}

func (s *Server) cveTab(w http.ResponseWriter, r *http.Request, sess Session, tab string) {
	id := r.PathValue("id")
	if !validVulnID(id) {
		s.notFound(w, sess)
		return
	}
	ctx := r.Context()
	ss := s.scopeOf(sess.Identity).Store()
	h, err := s.store.CVEHeadScoped(ctx, ss, id)
	if err != nil {
		s.log.Error("cve page", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	programs, err := s.store.CVEProgramMatchesScoped(ctx, ss, id)
	if err != nil {
		s.log.Error("cve page: product matches", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	var past *store.HistCVE
	viaProposal := false
	if len(h.Rows) == 0 && len(h.Assessed) == 0 {
		// no finding in scope now: a record of it in scope (history) still gives a page
		// instead of a dead end; with nothing at all in scope the page does not exist
		if h, err := s.store.HistoryCVE(ctx, ss, id, store.HistKnown); err != nil {
			s.log.Error("cve page: history", "err", err)
		} else if h.Found {
			past = h
		}
		if past == nil && len(programs) == 0 {
			// a proposal page links every CVE it lists: that link is not a dead end
			n, err := s.store.ProposalsOfCVEScoped(ctx, ss, id)
			if err != nil {
				s.log.Error("cve page: proposals", "err", err)
			}
			if n == 0 {
				s.notFound(w, sess)
				return
			}
			viaProposal = true
		}
	}
	cd := &cveDetail{ID: id, Total: h.Open + len(h.Assessed), Open: h.Open, History: s.history, Programs: programs}
	for _, p := range programs {
		if p.Open {
			cd.ProgramsOpen++
		}
		if cd.PSeverity == "" || sevRank(p.Severity) < sevRank(cd.PSeverity) {
			cd.PSeverity = p.Severity
		}
	}
	if past != nil {
		cd.State = pastState(past)
	} else if viaProposal {
		cd.State = "No open finding is listed now. A fix proposal of your hosts lists this CVE."
	}
	parkDays := s.store.ParkDays()
	cutoff := ""
	if parkDays > 0 {
		cutoff = time.Now().UTC().Add(-time.Duration(parkDays) * 24 * time.Hour).Format(time.RFC3339Nano)
	}
	grp := store.CVEGroup{VulnID: id, Worst: h.WorstTier, RemoteUnauth: h.RemoteUnauth, WithFix: h.WithFix, NoFix: h.NoFix}
	cd.Title = h.FirstText(func(f *store.ListedFinding) string { return f.Title })
	cd.RefURL = h.FirstText(func(f *store.ListedFinding) string {
		if strings.HasPrefix(f.URL, "https://") && (f.Ecosystem != "github-repo" || strings.HasPrefix(f.URL, "https://github.com/")) {
			return f.URL
		}
		return ""
	})
	hasDeb := h.HasDeb
	if len(h.Rows) > 0 {
		cd.Sample, cd.HasSample = h.Rows[0], true
	}
	for _, f := range h.Rows {
		row := cveRow{ListedFinding: f}
		switch {
		case f.Assessment != nil && !f.Assessment.Expired && f.Assessment.State == "under_investigation":
			row.StatusText = "open, under investigation"
		case f.KernelRebootPending:
			row.StatusText, row.StatusRank = "fixed, reboot pending", 1
		case f.Container == "" && f.FixedVersion == "" && cutoff != "" && f.FirstSeen != "" && f.FirstSeen < cutoff:
			row.StatusText, row.StatusRank = "parked (no fix for "+strconv.Itoa(parkDays)+"+ days)", 2
		case f.WaitingFix != "":
			row.StatusText = "open, waiting for upstream"
		case f.FixedVersion == "":
			row.StatusText = "open, no fix yet"
		default:
			row.StatusText = "open, fix available"
		}
		cd.Rows = append(cd.Rows, row)
		if f.Assessment != nil {
			cd.Assessments = append(cd.Assessments, row)
		}
	}
	for _, f := range h.Assessed {
		row := cveRow{ListedFinding: f, StatusText: "assessed not affected", StatusRank: 3}
		cd.Rows = append(cd.Rows, row)
		cd.Assessments = append(cd.Assessments, row)
	}
	cd.Hosts = h.Hosts
	cd.Severity = cmp.Or(h.WorstSeverity, cd.PSeverity)
	if cd.Open > 0 {
		cd.Tier, cd.TierText = grp.Worst, store.TierLabel(grp.Worst)
	}
	if k, err := s.store.KEVOfScoped(ctx, ss, []string{id}); err != nil {
		s.log.Error("cve page: kev", "err", err)
	} else if row, ok := k[id]; ok {
		grp.KEV, grp.Ransomware = true, row.Ransomware
	}
	if e, err := s.store.EPSSOfScoped(ctx, ss, []string{id}); err != nil {
		s.log.Error("cve page: epss", "err", err)
	} else if row, ok := e[id]; ok {
		grp.EPSS, grp.HasEPSS = row.Score, true
	}
	if cd.Open > 0 {
		cd.Why = whyOfGroup(grp)
	}
	if desc, err := s.store.CVEDescriptionScoped(ctx, ss, id); err != nil {
		s.log.Error("cve page: description", "err", err)
	} else {
		cd.Description = desc
	}
	if strings.HasPrefix(id, "CVE-") {
		cd.NVD = "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(id)
		if hasDeb {
			cd.DebianTracker = "https://security-tracker.debian.org/tracker/" + url.PathEscape(id)
		}
	}
	d := s.base(sess, id)
	cd.Base, cd.Tab = "/cves/"+url.PathEscape(id), tab
	d.CVE, d.Tab = cd, tab
	d.Crumbs = []crumb{{"Vulnerabilities", "/vulns"}, {id, ""}}
	if tab == cveTabTimeline {
		d.Crumbs = []crumb{{"Vulnerabilities", "/vulns"}, {id, cd.Base}, {"Timeline", ""}}
		d.TabTitle = "Timeline"
		if !s.cveTimeline(w, r, sess, id, &d) {
			return
		}
	} else {
		lp := parseList(r.URL.Query(), withPath(cveHostsSpec, cd.Base))
		readRows := func() ([]store.CVEAffectedRow, int, error) {
			return s.store.CVEAffectedPage(ctx, ss, id, store.CVEAffectedSpec{Sort: lp.Sort, Desc: lp.Desc, Offset: lp.Offset(), Limit: lp.Per})
		}
		rows, total, err := readRows()
		if err == nil && len(rows) == 0 && total > 0 { // a page past the end: show the last one
			lp.Page = (total + lp.Per - 1) / lp.Per
			rows, total, err = readRows()
		}
		if err != nil {
			s.log.Error("cve page: affected rows", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		lf := make([]store.ListedFinding, len(rows))
		for i := range rows {
			lf[i] = rows[i].ListedFinding
		}
		if err := s.store.FillHostOSScoped(ctx, ss, lf); err != nil {
			s.log.Error("cve page: host OS", "err", err)
		}
		for i, r := range rows {
			r.ListedFinding = lf[i]
			cd.HostRows = append(cd.HostRows, cveRow{ListedFinding: r.ListedFinding, StatusText: affectedStatusText(r, parkDays), StatusRank: r.Rank})
		}
		cd.AffectedTotal = total
		cd.HostsV = prefixed(lp.view(url.Values{}, total), "", "affected")
	}
	s.render(w, http.StatusOK, "cve", d)
}
