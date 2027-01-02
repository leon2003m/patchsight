package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"patchsight/internal/store"
)

// The "To fix" page: what to fix, as saved views with a tab each. Every tab has its
// own URL and loads only its own data.
//
//	/fix          Fix now: the package and image updates to install now (the lists of the "Do now" box of /vulns)
//	/fix/overdue  Overdue: findings with a fix that stay open longer than the SLA (overdue.go); only with [sla]
//	/fix/kev      KEV: the open CVEs that are on the CISA known-exploited list
//
// The old /overdue URL redirects to /fix/overdue and keeps every query parameter.

// fixUpdSpec and fixImgSpec are the sort whitelists of the two update tables (parameter prefixes u_ and i_).
var fixUpdSpec = listSpec{
	Path: "/fix", DefSort: "urgent", DefPer: 25,
	Cols: []listCol{
		{Key: "urgent", Label: "Most urgent first", BarOnly: true},
		{Key: "host", Label: "Host"},
		{Key: "package", Label: "Package"},
		{Key: "installed", Label: "Installed"},
		{Key: "fixed", Label: "Fixed in"},
		{Key: "cves", Label: "CVEs fixed", Num: true, DescFirst: true},
		{Key: "worst", Label: "Worst severity"},
		{Label: "Findings", NoSort: true},
	},
}

var fixImgSpec = listSpec{
	Path: "/fix", DefSort: "urgent", DefPer: 25,
	Cols: []listCol{
		{Key: "urgent", Label: "Most urgent first", BarOnly: true},
		{Key: "image", Label: "Image"},
		{Key: "containers", Label: "Containers", DescFirst: true},
		{Key: "cves", Label: "CVEs fixed", Num: true, DescFirst: true},
		{Key: "findings", Label: "Findings", Num: true, DescFirst: true},
		{Key: "worst", Label: "Worst severity"},
	},
}

var fixKEVSpec = listSpec{
	Path: "/fix/kev", DefSort: "urgent", DefPer: 25,
	Cols: []listCol{
		{Key: "urgent", Label: "Most urgent first", BarOnly: true},
		{Key: "cve", Label: "CVE"},
		{Key: "severity", Label: "Severity"},
		{Key: "hosts", Label: "Hosts", Num: true, DescFirst: true},
		{Key: "packages", Label: "Packages"},
		{Key: "fix", Label: "Fix"},
		{Key: "epss", Label: "EPSS", Num: true, DescFirst: true},
	},
}

// kevRow is one CVE of the KEV tab.
type kevRow struct {
	ID, Title, Severity, Packages, Fix, EPSS string
	SevRank, Hosts, FixRank                  int
	EPSSVal                                  float64
	Ransomware, Remote                       bool
}

// fixSevRank orders severities, most severe first.
func fixSevRank(sev string) int {
	if i := slices.Index(severityNames, sev); i >= 0 {
		return i
	}
	return len(severityNames)
}

func (s *Server) handleFix(w http.ResponseWriter, r *http.Request, sess Session) {
	ctx := r.Context()
	ss := s.scopeOf(sess.Identity).Store()
	q := r.URL.Query()
	up := parseList(subQuery(q, "u_"), fixUpdSpec)
	ip := parseList(subQuery(q, "i_"), fixImgSpec)
	// both tables are sorted and cut to their page in the store (SQL for the update table). Only one of them is shown
	// (?show=): the store leaves the other one out when it answers from the stored header (section 38).
	pages := store.FunnelPages{
		Updates: store.FunnelPage{Sort: up.Sort, Desc: up.Desc, Offset: up.Offset(), Limit: up.Per, NoList: q.Get("show") == fixShowImages},
		Images:  store.FunnelPage{Sort: ip.Sort, Desc: ip.Desc, Offset: ip.Offset(), Limit: ip.Per, NoList: q.Get("show") != fixShowImages},
	}
	spec := store.CVESpec{Limit: 1, Funnel: pages, HeaderOnly: true}
	gl, err := s.store.ListCVEPage(ctx, ss, store.CombinedFilter{Park: true}, spec)
	if err == nil && q.Get("show") != fixShowImages && q.Get("show") != fixShowPackages && gl.Funnel.UpdateCount == 0 && gl.Funnel.ImageCount > 0 {
		// the page shows the images when there is no package update: they were left out above
		spec.Funnel.Images.NoList, spec.Funnel.Updates.NoList = false, true
		gl, err = s.store.ListCVEPage(ctx, ss, store.CombinedFilter{Park: true}, spec)
	}
	if err != nil {
		s.log.Error("fix now", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.fixBase(ctx, sess, "fix")
	d.Funnel, d.ActNow, d.EPSSFloor, d.RankData = gl.Funnel, gl.ActNow, gl.EPSSFloor, gl.KEVData || gl.EPSSData
	d.FunnelBase, d.NoFixLink = "/vulns?", "/vulns?fix=none"
	d.FunnelFixCVEs = gl.Funnel.UpdateCVEs + gl.Funnel.ImageCVEs
	d.NotFullHosts, d.NotFullUnknown = s.notFullHosts(ctx, ss)
	// one list at a time: packages (default) or images (?show=images); with no package update the images show
	d.FixShow = fixShowPackages
	if q.Get("show") == fixShowImages || (gl.Funnel.UpdateCount == 0 && gl.Funnel.ImageCount > 0 && q.Get("show") != fixShowPackages) {
		d.FixShow = fixShowImages
	}
	pkgFilter := url.Values{}
	if q.Get("show") == fixShowPackages {
		pkgFilter.Set("show", fixShowPackages)
	}
	d.FixUpdV, d.FixUpdates = prefixed(up.view(pkgFilter, gl.Funnel.UpdateCount), "u_", "do-now-list"), gl.Funnel.Updates
	d.FixImgV, d.FixImages = prefixed(ip.view(url.Values{"show": {fixShowImages}}, gl.Funnel.ImageCount), "i_", "do-now-images"), gl.Funnel.Images
	s.render(w, http.StatusOK, "fix", d)
}

// fixBase is the page data of a To fix tab.
func (s *Server) fixBase(ctx context.Context, sess Session, tab string) pageData {
	d := s.base(sess, "To fix")
	d.Tab = tab
	// the KEV tab is offered only when KEV data is loaded: a tab that always says "no data" is dead
	if ok, err := s.store.KEVLoadedScoped(ctx, s.scopeOf(sess.Identity).Store()); err != nil {
		s.log.Error("fix: kev data", "err", err)
		d.KEVOn = true
	} else {
		d.KEVOn = ok
	}
	return d
}

// The two lists of the Fix now tab (?show=).
const (
	fixShowPackages = "packages"
	fixShowImages   = "images"
)

// kevSortKey maps a column of the KEV tab to the sort of the CVE view (the store pages and sorts in SQL).
var kevSortKey = map[string]string{"urgent": "whynow", "cve": "id", "severity": "severity", "hosts": "hosts", "packages": "pkgs", "fix": "fix", "epss": "epss"}

func (s *Server) handleFixKEV(w http.ResponseWriter, r *http.Request, sess Session) {
	ss := s.scopeOf(sess.Identity).Store()
	lp := parseList(r.URL.Query(), fixKEVSpec)
	read := func() (store.CVEGroupList, error) {
		return s.store.ListCVEPage(r.Context(), ss, store.CombinedFilter{Park: true},
			store.CVESpec{Sort: kevSortKey[lp.Sort], Desc: lp.Desc, Offset: lp.Offset(), Limit: lp.Per, KEVOnly: true, Lean: true})
	}
	gl, err := read()
	gl, err = lastPage(&lp, gl, err, len(gl.Groups), gl.CVEs, read)
	if err != nil {
		s.log.Error("fix kev", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	rows := make([]kevRow, 0, len(gl.Groups))
	for _, g := range gl.Groups {
		pk := g.Packages
		more := ""
		if len(pk) > 3 {
			more = fmt.Sprintf(" +%d", len(pk)-3)
			pk = pk[:3]
		}
		fix := map[string]string{"yes": "all have a fix", "partly": "some have a fix", "no": "no fix yet"}[g.FixState()]
		kr := kevRow{ID: g.VulnID, Title: g.Title, Severity: g.WorstSeverity, SevRank: fixSevRank(g.WorstSeverity), Hosts: g.Hosts,
			Packages: strings.Join(pk, ", ") + more, Fix: fix, FixRank: map[string]int{"yes": 0, "partly": 1, "no": 2}[g.FixState()],
			Ransomware: g.Ransomware, Remote: g.RemoteUnauth}
		if g.HasEPSS {
			kr.EPSSVal, kr.EPSS = g.EPSS, pctOfFloat(g.EPSS)
		}
		rows = append(rows, kr)
	}
	d := s.fixBase(r.Context(), sess, "kev")
	d.KEVTotal, d.KEVRankData = gl.CVEs, gl.KEVData
	d.KEVV, d.KEVRows = lp.view(url.Values{}, gl.CVEs), rows
	s.render(w, http.StatusOK, "fix", d)
}

// handleOverdueOld keeps the old URL working: the overdue list is a tab of To fix.
func handleOverdueOld(w http.ResponseWriter, r *http.Request, _ Session) {
	target := "/fix/overdue"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusFound) // #nosec G710 -- fixed local path, query re-encoded
}
