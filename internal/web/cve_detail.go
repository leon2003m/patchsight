package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/store"
)

// maxCVERows bounds the "Affected here" table of one CVE page; the total is shown
// when it is cut.
const maxCVERows = 1000

// cveRow is one finding of the CVE with the status words of the page.
type cveRow struct {
	store.ListedFinding
	StatusText string
	StatusRank int // sort key of the status column: open first
}

// cveDetail is everything the CVE page shows.
type cveDetail struct {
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

// handleCVE is the canonical page of one vulnerability: its description, why it
// matters and every finding of it in the viewer's scope. It is a leaf: the only
// way back into a list is the labelled link to the findings list.
func (s *Server) handleCVE(w http.ResponseWriter, r *http.Request, sess Session) {
	id := r.PathValue("id")
	if !validVulnID(id) {
		s.notFound(w, sess)
		return
	}
	ctx := r.Context()
	ss := s.scopeOf(sess.Identity).Store()
	l, err := s.store.ListCombinedScoped(ctx, ss, store.CombinedFilter{CVE: id}, maxCVERows)
	if err != nil {
		s.log.Error("cve page", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	var past *store.HistCVE
	viaProposal := false
	if len(l.Findings) == 0 && len(l.Assessed) == 0 {
		// no finding in scope now: a record of it in scope (history) still gives a page
		// instead of a dead end; with nothing at all in scope the page does not exist
		if h, err := s.store.HistoryCVE(ctx, ss, id, store.HistKnown); err != nil {
			s.log.Error("cve page: history", "err", err)
		} else if h.Found {
			past = h
		}
		if past == nil {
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
	s.attachVendor(ctx, ss, l.Findings)
	cd := &cveDetail{ID: id, Total: l.Total + len(l.Assessed), Open: l.Total, History: s.history}
	cd.Truncated = len(l.Findings) < l.Total
	if past != nil {
		cd.State = pastState(past)
	} else if viaProposal {
		cd.State = "No open finding is listed now. A fix proposal of your hosts lists this CVE: the fix is installed or the finding was dropped."
	}
	parkDays := s.store.ParkDays()
	cutoff := ""
	if parkDays > 0 {
		cutoff = time.Now().UTC().Add(-time.Duration(parkDays) * 24 * time.Hour).Format(time.RFC3339Nano)
	}
	hosts := map[string]bool{}
	grp := store.CVEGroup{VulnID: id, Worst: store.Tiers[len(store.Tiers)-1]}
	worstSev := len(severityNames)
	hasDeb := false
	note := func(f store.ListedFinding) {
		hosts[f.Host] = true
		if i := slices.Index(severityNames, f.Severity); i >= 0 && i < worstSev {
			worstSev = i
		}
		if cd.Title == "" {
			cd.Title = f.Title
		}
		if cd.RefURL == "" && strings.HasPrefix(f.URL, "https://") && (f.Ecosystem != "github-repo" || strings.HasPrefix(f.URL, "https://github.com/")) {
			cd.RefURL = f.URL
		}
		if f.Container == "" && f.Ecosystem == "deb" {
			hasDeb = true
		}
	}
	for _, f := range l.Findings {
		note(f)
		if !cd.HasSample {
			cd.Sample, cd.HasSample = f, true
		}
		if f.RemoteUnauth {
			grp.RemoteUnauth = true
		}
		if store.TierRank(f.Priority()) < store.TierRank(grp.Worst) {
			grp.Worst = f.Priority()
		}
		if f.FixedVersion != "" {
			grp.WithFix++
		} else {
			grp.NoFix++
		}
		row := cveRow{ListedFinding: f}
		switch {
		case f.Assessment != nil && !f.Assessment.Expired && f.Assessment.State == "under_investigation":
			row.StatusText = "open, under investigation"
		case f.KernelRebootPending:
			row.StatusText, row.StatusRank = "fixed, reboot pending", 1
		case f.Container == "" && f.FixedVersion == "" && cutoff != "" && f.FirstSeen != "" && f.FirstSeen < cutoff:
			row.StatusText, row.StatusRank = "parked (no fix for "+strconv.Itoa(parkDays)+"+ days)", 2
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
	for _, f := range l.Assessed {
		note(f)
		row := cveRow{ListedFinding: f, StatusText: "assessed not affected", StatusRank: 3}
		cd.Rows = append(cd.Rows, row)
		cd.Assessments = append(cd.Assessments, row)
	}
	cd.Hosts = len(hosts)
	if worstSev < len(severityNames) {
		cd.Severity = severityNames[worstSev]
	}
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
	d.CVE = cd
	s.render(w, http.StatusOK, "cve", d)
}
