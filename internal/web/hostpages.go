package web

// The host page is a set of sub-pages under one header and sub-navigation:
//
//	/hosts/{name}             Overview: key numbers, what to do now, kernels, playbooks, automatic update
//	/hosts/{name}/vulns       every finding of the host in one server-sorted, paged table
//	/hosts/{name}/software    the whole inventory in one server-sorted, paged table
//	/hosts/{name}/containers  the containers
//	/hosts/{name}/facts       facts and assessments
//	/hosts/{name}/history     the patch history (history_host.go)
//
// Every sub-page uses hostBase: the same tenant guard as the old single host
// page (a host outside the scope is a 404 on every sub-page).

import (
	"cmp"
	"context"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/fixplan"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/updatecover"
)

// hostPageView is the data of the host sub-pages beyond pageData.
type hostPageView struct {
	Base string // /hosts/{name}, path-escaped

	// Overview
	Sum        store.HostFindSummary
	SevChips   []sevChip
	Plan       *hostPlan
	NotCovered int
	// Programs: open CVEs of the detected programs of the host, not in Sum
	Programs int

	// Findings tab
	Findings []store.HostFinding
	// CtrDigest: container name -> image digest, for the link to the image page.
	CtrDigest map[string]string
	// HostKernel: the kernel findings of a system container, listed apart (the
	// host's kernel is the hypervisor's); HostKernelTotal is their count.
	HostKernel []store.Finding
	// AptUsable: the host delivered current apt data (the Update available column means something).
	AptUsable       bool
	HostKernelTotal int
	HostKernelV     *ListView
	SevSeg          []segLink
	SourceOpts      []selOpt
	FixOpts         []selOpt
	StatusOpts      []selOpt
	FilterSource    string
	FilterFix       string
	FilterStatus    string
	HideStatus      bool // the Open filter is on: every row is open, the Status column is left out
	FilterQuery     string
	FilterPackage   string
	FilterSeverity  string
	Filtered        bool

	// Software tab
	Software []store.SoftwareRow
	Origins  []originChip
	Query    string
	Apps     []store.AppView
	Plugins  []store.PluginView // plugins, themes and modules of web applications; never covered
	OpenApps bool
	// Modules: the software modules (programs found outside the package manager, with their coverage).
	Modules []moduleRow
	// MainConfirmed and MainCandidates: the "Main software" section (confirmed entries, and detected items an admin
	// may confirm). MainOn: the update check is on.
	MainConfirmed, MainCandidates []mainView
	OnUnmanaged                   bool     // the origin filter is "unknown software": link the fleet page
	NotDelivery                   []string // inventory parts the host did not deliver
	// Conf: the confirmations of unmanaged entries of this host by "kind|path"
	// (kind file or proc); ConfStale: the ones whose path is gone from the host.
	Conf      map[string]*store.UnmanagedConfirmation
	ConfStale []store.UnmanagedConfirmation

	// Containers tab
	Containers []store.HostContainer

	// Facts tab
	Assessments []store.HostAssessment
	AssessList  *ListView
}

type sevChip struct {
	Class, Label string
	N            int
	URL          template.URL
}

type segLink struct {
	Label string
	URL   template.URL
	On    bool
}

type selOpt struct {
	Value, Label string
	Sel          bool
}

type originChip struct {
	Label string
	N     int
	URL   template.URL
	On    bool
}

// planRow is one package of the proposed fix.
type planRow struct {
	Pkg, Installed, Target, Action, Note, Severity string
	CVEs                                           int
}

// hostPlan is the "What to do now" card: the open proposal of the host.
type hostPlan struct {
	Proposal               *store.Proposal
	Top, More              []planRow
	CVEs, Pkgs             int
	Critical, High         int
	NoInstall              bool
	CanApprove, Approvable bool
	Command                string
	Hints                  []fixplan.Hint
	Skipped                []string
	ProposalURL            template.URL
	ManualCount            int
}

// hostBase is the guard and the common data of every host page. With full set
// it loads the whole inventory (the overview needs it), else only the header.
func (s *Server) hostBase(w http.ResponseWriter, r *http.Request, sess Session, tab, tabTitle string, full bool) (d pageData, sc store.Scope, host store.HostDetail, ok bool) {
	scope := s.scopeOf(sess.Identity)
	sc = scope.Store()
	var err error
	var found bool
	if full {
		host, found, err = s.store.GetHostScoped(r.Context(), sc, r.PathValue("name"))
	} else {
		host, found, err = s.store.HostHeaderScoped(r.Context(), sc, r.PathValue("name"))
	}
	if err != nil {
		s.log.Error("get host", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return d, sc, host, false
	}
	if !found {
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return d, sc, host, false
	}
	tenant, tok, err := s.store.HostTenantScoped(r.Context(), sc, host.Name)
	if err != nil || !tok {
		if err != nil {
			s.log.Error("host tenant", "err", err)
		}
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return d, sc, host, false
	}
	d = s.base(sess, host.Name)
	d.Crumb, d.TabTitle, d.HostTab = host.Name, tabTitle, tab
	d.Admin = scope.RoleFor(tenant) == RoleAdmin
	d.RepoAdmin = scope.Global == RoleAdmin
	d.RepoDetectOn, d.UpdateCheckOn = s.repoDetect, s.updateCheck
	d.Host = &host
	d.DB = s.dbView()
	if d.HostTabs, err = s.store.HostTabsScoped(r.Context(), sc, host.Name); err != nil {
		s.log.Error("host tabs", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return d, sc, host, false
	}
	d.HostPage = &hostPageView{Base: hostPath(host.Name)}
	if s.sla != nil {
		if hosts, images, err := s.slaTotals(r, sc, host.Name); err != nil {
			s.log.Error("host overdue", "err", err) // the page stays usable without the number
		} else {
			d.SLA = s.newSLAView(hosts, images, host.Name, "")
		}
	}
	return d, sc, host, true
}

// hostPath is the escaped base path of a host's pages.
func hostPath(name string) string { return "/hosts/" + url.PathEscape(name) }

// aiVulnIDs are the CVE ids with an AI hint (not a context question) on host.
func (s *Server) aiVulnIDs(ctx context.Context, sc store.Scope, host string) []string {
	if !s.aiSuggest {
		return nil
	}
	m, err := s.store.SuggestionsScoped(ctx, sc, host)
	if err != nil {
		s.log.Warn("AI hints", "err", err)
		return nil
	}
	var ids []string
	for id, sg := range m {
		if !sg.Context {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// hostInactiveKernels is the set of kernel builds that are installed but not booted.
func (s *Server) hostInactiveKernels(ctx context.Context, sc store.Scope, host string) map[[2]string]bool {
	m, err := s.store.InactiveKernelsScoped(ctx, sc, host)
	if err != nil {
		s.log.Error("inactive kernels", "err", err)
		return nil
	}
	return m
}

// ---- overview ----

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request, sess Session) {
	if s.parkedPage(w, r, sess) {
		return
	}
	d, sc, host, ok := s.hostBase(w, r, sess, "overview", "", true)
	if !ok {
		return
	}
	ctx := r.Context()
	hp := d.HostPage
	var err error
	if s.updateCover != nil {
		d.UpdateOn = true
		d.UpdateVerdict = s.updateCover.Verdict(updatecover.HostID{Name: host.Name, ZabbixName: host.ZabbixName, IPs: host.IPs})
	}
	d.RepoPlaybooks = s.buildRepoView(hostRepoNeeds(&host))
	d.DefaultDays, d.MaxDays = s.assessDays(), int(store.MaxAssessExpiry/(24*time.Hour))
	if hp.Sum, err = s.store.HostFindingSummaryScoped(ctx, sc, host.Name, s.aiVulnIDs(ctx, sc, host.Name), s.hostInactiveKernels(ctx, sc, host.Name)); err != nil {
		s.log.Error("host finding summary", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	hp.NotCovered = host.NotCovered()
	if hp.Programs, err = s.store.ProgramCVEsScoped(ctx, sc, host.Name); err != nil {
		s.log.Error("host program findings", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	for _, c := range []struct {
		class, label string
		rank         int
		sev          string
	}{{"chip-crit", "critical", 0, "CRITICAL"}, {"chip-high", "high", 1, "HIGH"}, {"chip-med", "medium", 2, "MEDIUM"}, {"chip-low", "low", 3, "LOW"}, {"chip-unk", "unknown", 4, "UNKNOWN"}} {
		if n := hp.Sum.Sev[c.rank]; n > 0 {
			hp.SevChips = append(hp.SevChips, sevChip{Class: c.class, Label: c.label, N: n, URL: template.URL(hp.Base + "/vulns?severity=" + c.sev)}) // #nosec G203 -- fixed text, host path-escaped
		}
	}
	// What to do now: the open proposal of the host (the newest one if there are several).
	props, err := s.store.ListOpenProposalsHostScoped(ctx, sc, host.Name)
	if err != nil {
		s.log.Error("host proposals", "err", err)
	}
	if len(props) > 0 {
		p := props[len(props)-1]
		hp.Plan = s.hostPlanOf(ctx, sc, &p, d.Admin)
	}
	d.HostCrypto = s.hostCrypto(ctx, sc, host.Name)
	d.HostFirmware = s.hostFirmware(ctx, sc, host.Name)
	d.DB = s.dbView()
	if d.DB != nil {
		if d.HostContainer, err = s.store.HostContainerScoped(ctx, sc, host.Name); err != nil {
			s.log.Error("host container", "err", err)
		}
		if store.IsSystemContainer(d.HostContainer) { // the count of the block "In the host kernel" (counted apart)
			if hk, herr := s.store.ListFindingsFilteredScoped(ctx, sc, store.FindingFilter{Host: host.Name, InHostKernel: true}, 1); herr == nil {
				hp.HostKernelTotal = hk.Total
			}
		}
		if d.Kernels, err = s.store.HostKernelBuildsScoped(ctx, sc, host.Name); err == nil && len(d.Kernels) > 0 {
			var l store.CombinedList
			l, err = s.store.ListCombinedScoped(ctx, sc, store.CombinedFilter{
				FindingFilter: store.FindingFilter{Host: host.Name, Kernel: store.KernelOnlyInactive}, Location: store.LocHost}, maxFindingRows)
			d.InactiveList, d.InactiveTotal = l.Findings, l.Total
			s.attachVendor(ctx, sc, d.InactiveList)
		}
		if err != nil {
			s.log.Error("kernel builds", "err", err)
		}
	}
	for _, t := range s.approveTemplates() {
		f := templateForm{Name: t.Name}
		for _, v := range t.Vars {
			switch v {
			case semaphore.VarStack:
				f.NeedStack, f.Stacks = true, s.runner.Stacks()
			case semaphore.VarTag:
				f.NeedTag = true
			}
		}
		d.Forms = append(d.Forms, f)
	}
	s.render(w, http.StatusOK, "host", d)
}

// hostPlanOf builds the "What to do now" card from an open proposal.
func (s *Server) hostPlanOf(ctx context.Context, sc store.Scope, p *store.Proposal, admin bool) *hostPlan {
	plan := s.proposalPlan(ctx, sc, *p)
	v := &hostPlan{Proposal: p, Command: plan.Command, Hints: plan.Hints, Skipped: plan.Skipped,
		ProposalURL: template.URL(p.Path()), Approvable: p.Approvable()} // #nosec G203 -- fixed path with a number
	v.CVEs, v.Pkgs, v.NoInstall = planFacts(p.Targets, plan)
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if seen[t.VulnID] {
			continue
		}
		seen[t.VulnID] = true
		switch t.Severity {
		case "CRITICAL":
			v.Critical++
		case "HIGH":
			v.High++
		}
	}
	var rows []planRow
	for _, g := range plan.Groups {
		for _, u := range g.Upgrades {
			rows = append(rows, planRow{Pkg: u.Pkg, Installed: u.Installed, Target: u.Target, Action: u.Action, Note: u.Note, Severity: u.Severity, CVEs: u.CVEs})
		}
	}
	const top = 4
	if len(rows) > top {
		v.Top, v.More = rows[:top], rows[top:]
	} else {
		v.Top = rows
	}
	v.CanApprove = s.approvals && admin && p.Approvable()
	return v
}

// ---- findings ----

var hostVulnCols = []listCol{
	{Key: store.HostFindSortID, Label: "CVE"},
	{Key: store.HostFindSortSeverity, Label: "Severity"},
	{Key: store.HostFindSortPriority, Label: "Priority"},
	{Key: store.HostFindSortSource, Label: "Source"},
	{Key: store.HostFindSortPackage, Label: "Package"},
	{Key: store.HostFindSortInstall, Label: "Installed"},
	{Key: store.HostFindSortFixed, Label: "Fixed in"},
	{Key: store.HostFindSortStatus, Label: "Status"},
	{Key: store.HostFindSortFirst, Label: "First seen", DescFirst: true},
	{Label: "Action", NoSort: true},
}

// hostVulnSpec is the list spec of the findings table. With the Open filter every row is open, so the
// Status column says nothing: hideStatus leaves it out (and its sort key).
func hostVulnSpec(path string, hideStatus bool) listSpec {
	cols := hostVulnCols
	if hideStatus {
		cols = slices.DeleteFunc(slices.Clone(hostVulnCols), func(c listCol) bool { return c.Key == store.HostFindSortStatus })
	}
	return listSpec{Path: path, Cols: cols, DefSort: store.HostFindSortPriority, DefPer: 25}
}

var hostSoftCols = []listCol{
	{Key: store.SoftSortName, Label: "Name"},
	{Key: store.SoftSortVersion, Label: "Version"},
	{Key: store.SoftSortOrigin, Label: "Origin"},
	{Key: store.SoftSortUpdate, Label: "Update available"},
	{Key: store.SoftSortChanged, Label: "Last updated", DescFirst: true},
	{Key: store.SoftSortCVEs, Label: "Open CVEs", DescFirst: true},
	{Key: store.SoftSortPath, Label: "Path / location"},
}

func hostSoftSpec(path string) listSpec {
	return listSpec{Path: path, Cols: hostSoftCols, DefSort: store.SoftSortCVEs, DefDesc: true, DefPer: 25}
}

// validHostSource accepts the values of the Source filter: os, lang, php,
// container or container:<name>.
func validHostSource(v string) bool {
	switch v {
	case "", store.SrcOS, store.SrcLang, store.SrcPHP, store.SrcContainer:
		return true
	}
	n, ok := strings.CutPrefix(v, "container:")
	return ok && n != "" && len(n) <= 128
}

// sourceLabel is the text of a Source value.
func sourceLabel(v string) string {
	switch v {
	case store.SrcOS:
		return "OS package"
	case store.SrcLang:
		return "Language package"
	case store.SrcPHP:
		return "PHP application"
	case store.SrcContainer:
		return "Container"
	}
	if n, ok := strings.CutPrefix(v, "container:"); ok {
		return "Container " + n
	}
	return v
}

func (s *Server) handleHostVulns(w http.ResponseWriter, r *http.Request, sess Session) {
	d, sc, host, ok := s.hostBase(w, r, sess, "vulns", "Vulnerabilities", false)
	if !ok {
		return
	}
	ctx := r.Context()
	hp := d.HostPage
	q := r.URL.Query()
	path := hp.Base + "/vulns"
	hp.HideStatus = q.Get("status") == ""
	lp := parseList(q, hostVulnSpec(path, hp.HideStatus))
	f := store.HostFindFilter{Sort: lp.Sort, Desc: lp.Desc, Query: strings.TrimSpace(q.Get("q")), Package: q.Get("package")}
	if rs := []rune(f.Query); len(rs) > 100 {
		f.Query = string(rs[:100])
	}
	if len(f.Package) > 256 {
		f.Package = ""
	}
	if v := strings.ToUpper(q.Get("severity")); slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}, v) {
		f.Severity = v
	}
	if v := q.Get("source"); validHostSource(v) {
		f.Source = v
	}
	if v := q.Get("fix"); v == store.FixAvailable || v == store.FixNone {
		f.Fix = v
	}
	if v := q.Get("status"); v == store.HostStatusAI || v == store.HostStatusReboot || v == store.HostStatusParked || v == store.HostStatusAssessed || v == store.HostStatusAll {
		f.Status = v
	}
	f.AIVulns = s.aiVulnIDs(ctx, sc, host.Name)
	f.Inactive = s.hostInactiveKernels(ctx, sc, host.Name)
	sum, err := s.store.HostFindingSummaryScoped(ctx, sc, host.Name, f.AIVulns, f.Inactive)
	var pg store.HostFindPage
	if err == nil {
		pg, err = s.store.HostFindingsPageScoped(ctx, sc, host.Name, f, lp.Offset(), lp.Per)
	}
	pg, err = lastPage(&lp, pg, err, len(pg.Rows), pg.Total, func() (store.HostFindPage, error) { // a page past the end: show the last one
		return s.store.HostFindingsPageScoped(ctx, sc, host.Name, f, lp.Offset(), lp.Per)
	})
	if err != nil {
		s.log.Error("host findings", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	hp.Sum, hp.Findings = sum, pg.Rows
	if slices.ContainsFunc(pg.Rows, func(f store.HostFinding) bool { return f.Container != "" }) {
		hp.CtrDigest = s.containerDigests(ctx, sc, host.Name)
	}
	hp.FilterSource, hp.FilterFix, hp.FilterStatus, hp.FilterQuery, hp.FilterPackage, hp.FilterSeverity = f.Source, f.Fix, f.Status, f.Query, f.Package, f.Severity
	hp.Filtered = f.Source != "" || f.Fix != "" || f.Status != "" || f.Query != "" || f.Package != "" || f.Severity != ""
	filters := func(sev string) url.Values {
		v := url.Values{}
		v.Set("source", f.Source)
		v.Set("fix", f.Fix)
		v.Set("status", f.Status)
		v.Set("q", f.Query)
		v.Set("package", f.Package)
		v.Set("severity", sev)
		return v
	}
	if ct, cerr := s.store.HostContainerScoped(ctx, sc, host.Name); cerr == nil && store.IsSystemContainer(ct) {
		// the store reads every group before it cuts, so the whole list is read and sorted here, then paged
		if hk, herr := s.store.ListFindingsFilteredScoped(ctx, sc, store.FindingFilter{Host: host.Name, InHostKernel: true}, math.MaxInt32); herr == nil {
			hp.HostKernel, hp.HostKernelV = hostKernelPage(q, path, hk.Findings, filters(f.Severity))
			hp.HostKernelTotal = hk.Total
		}
	}
	d.List = lp.view(filters(f.Severity), pg.Total)
	// severity segments: the open findings of the host by severity
	all := "All " + strconv.Itoa(sum.Open)
	if !host.Scanned && sum.Open == 0 {
		all = "All" // no scan: unknown, not 0
	}
	hp.SevSeg = append(hp.SevSeg, segLink{Label: all, URL: lp.kindURL(filters("")), On: f.Severity == ""})
	for i, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
		if sum.Sev[i] == 0 && f.Severity != sev {
			continue
		}
		hp.SevSeg = append(hp.SevSeg, segLink{Label: strings.ToUpper(sev[:1]) + strings.ToLower(sev[1:]) + " " + strconv.Itoa(sum.Sev[i]), URL: lp.kindURL(filters(sev)), On: f.Severity == sev})
	}
	hp.SourceOpts = []selOpt{{"", "all sources", f.Source == ""}}
	var contN int
	for _, c := range sum.Sources {
		if c.Container != "" {
			contN += c.Open
		}
	}
	for _, k := range []string{store.SrcOS, store.SrcLang, store.SrcPHP} {
		for _, c := range sum.Sources {
			if c.Source == k {
				hp.SourceOpts = append(hp.SourceOpts, selOpt{k, sourceLabel(k) + " (" + strconv.Itoa(c.Open) + ")", f.Source == k})
			}
		}
	}
	if contN > 0 {
		hp.SourceOpts = append(hp.SourceOpts, selOpt{store.SrcContainer, "All containers (" + strconv.Itoa(contN) + ")", f.Source == store.SrcContainer})
	}
	for _, c := range sum.Sources {
		if c.Container != "" {
			hp.SourceOpts = append(hp.SourceOpts, selOpt{c.Source, sourceLabel(c.Source) + " (" + strconv.Itoa(c.Open) + ")", f.Source == c.Source})
		}
	}
	if f.Source != "" && !slices.ContainsFunc(hp.SourceOpts, func(o selOpt) bool { return o.Sel }) { // a source with no open finding
		hp.SourceOpts = append(hp.SourceOpts, selOpt{f.Source, sourceLabel(f.Source) + " (0)", true})
	}
	hp.FixOpts = []selOpt{{"", "all", f.Fix == ""},
		{store.FixAvailable, "fix available (" + strconv.Itoa(sum.FixAvail) + ")", f.Fix == store.FixAvailable},
		{store.FixNone, "no fix yet (" + strconv.Itoa(sum.FixNone) + ")", f.Fix == store.FixNone}}
	hp.StatusOpts = []selOpt{{"", "Open (" + strconv.Itoa(sum.Open) + ")", f.Status == ""}}
	if s.aiSuggest || sum.AIHints > 0 {
		hp.StatusOpts = append(hp.StatusOpts, selOpt{store.HostStatusAI, "With AI hint (" + strconv.Itoa(sum.AIHints) + ")", f.Status == store.HostStatusAI})
	}
	if sum.Reboot > 0 || f.Status == store.HostStatusReboot {
		hp.StatusOpts = append(hp.StatusOpts, selOpt{store.HostStatusReboot, "Reboot pending (" + strconv.Itoa(sum.Reboot) + ")", f.Status == store.HostStatusReboot})
	}
	if s.store.ParkDays() > 0 || sum.Parked > 0 {
		hp.StatusOpts = append(hp.StatusOpts, selOpt{store.HostStatusParked, "Parked, no fix for a long time (" + strconv.Itoa(sum.Parked) + ")", f.Status == store.HostStatusParked})
	}
	hp.StatusOpts = append(hp.StatusOpts,
		selOpt{store.HostStatusAssessed, "Assessed not affected (" + strconv.Itoa(sum.Assessed) + ")", f.Status == store.HostStatusAssessed},
		selOpt{store.HostStatusAll, "All (" + strconv.Itoa(sum.Open+sum.Parked+sum.Assessed) + ")", f.Status == store.HostStatusAll})
	s.render(w, http.StatusOK, "host_vulns", d)
}

// containerDigests maps the container names of host to the digest of their image, for the links to the image page.
// On an error the names are plain text.
func (s *Server) containerDigests(ctx context.Context, sc store.Scope, host string) map[string]string {
	cs, err := s.store.HostContainersScoped(ctx, sc, host)
	if err != nil {
		s.log.Error("host containers", "err", err)
		return nil
	}
	m := map[string]string{}
	for _, c := range cs {
		if imageDigestRE.MatchString(c.ImageDigest) {
			m[c.Name] = c.ImageDigest
		}
	}
	return m
}

// hostKernelSpec is the sort whitelist of the "In the host kernel" list (parameter prefix k_).
func hostKernelSpec(path string) listSpec {
	return listSpec{Path: path, DefSort: "severity", DefPer: 25, Cols: []listCol{
		{Key: "cve", Label: "CVE"}, {Key: "severity", Label: "Severity"}, {Key: "package", Label: "Package"},
		{Key: "installed", Label: "Installed"}, {Key: "fixed", Label: "Fixed in"},
	}}
}

// hostKernelPage sorts and cuts the host kernel findings. all comes in the default order (severity, worst first);
// keep are the filters of the main list, which the links of this one carry on.
func hostKernelPage(q url.Values, path string, all []store.Finding, keep url.Values) ([]store.Finding, *ListView) {
	p := parseList(subQuery(q, "k_"), hostKernelSpec(path))
	p.Page = min(p.Page, max((len(all)+p.Per-1)/p.Per, 1))
	key := map[string]func(store.Finding) string{
		"cve":       func(f store.Finding) string { return f.VulnID },
		"package":   func(f store.Finding) string { return f.DisplayPkg() },
		"installed": func(f store.Finding) string { return f.Installed },
		"fixed":     func(f store.Finding) string { return f.FixedVersion },
	}[p.Sort]
	if key != nil {
		slices.SortStableFunc(all, func(a, b store.Finding) int {
			c := strings.Compare(key(a), key(b))
			if p.Desc {
				c = -c
			}
			return c
		})
	} else if p.Desc {
		slices.Reverse(all)
	}
	lo := min(p.Offset(), len(all))
	return all[lo:min(lo+p.Per, len(all))], prefixed(p.view(keep, len(all)), "k_", "host-kernel")
}

// ---- software ----

func (s *Server) handleHostSoftware(w http.ResponseWriter, r *http.Request, sess Session) {
	d, sc, host, ok := s.hostBase(w, r, sess, "software", "Software", false)
	if !ok {
		return
	}
	ctx := r.Context()
	hp := d.HostPage
	q := r.URL.Query()
	path := hp.Base + "/software"
	lp := parseList(q, hostSoftSpec(path))
	f := store.HostSoftwareFilter{Sort: lp.Sort, Desc: lp.Desc, Query: strings.TrimSpace(q.Get("q"))}
	if rs := []rune(f.Query); len(rs) > 100 {
		f.Query = string(rs[:100])
	}
	switch v := q.Get("origin"); v {
	case store.OriginUpgradable, store.OriginOutside, store.OriginUnmanaged, store.OriginLanguage, store.OriginPHP, store.OriginSandboxed, store.OriginClassified:
		f.Origin = v
	}
	apps, err := s.store.HostAppsScoped(ctx, sc, host.Name)
	if err != nil {
		s.log.Error("host apps", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	for _, a := range apps {
		if a.Covered {
			f.CoveredApps = append(f.CoveredApps, store.CoveredAppKey(a.Name, a.Version))
		}
	}
	plugins, err := s.store.HostPluginsScoped(ctx, sc, host.Name)
	if err != nil {
		s.log.Error("host plugins", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	var counts []store.OriginCount
	var pg store.HostSoftwarePage
	if counts, err = s.store.HostSoftwareCountsScoped(ctx, sc, host.Name, f.CoveredApps); err == nil {
		pg, err = s.store.HostSoftwarePageScoped(ctx, sc, host.Name, f, lp.Offset(), lp.Per)
	}
	pg, err = lastPage(&lp, pg, err, len(pg.Rows), pg.Total, func() (store.HostSoftwarePage, error) {
		return s.store.HostSoftwarePageScoped(ctx, sc, host.Name, f, lp.Offset(), lp.Per)
	})
	if err != nil {
		s.log.Error("host software", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	hp.Software, hp.Query, hp.Apps, hp.Plugins = pg.Rows, f.Query, apps, plugins
	mods, err := s.store.SoftwareModulesScoped(ctx, sc, host.Name)
	if err != nil {
		s.log.Error("host software modules", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	hp.Modules = moduleRows(mods)
	s.markKnownSoftware(ctx, sc, host.Name, hp.Software)
	if hp.Conf, hp.ConfStale, err = s.hostConfirmations(r, sc, host.Name); err != nil {
		s.log.Error("host confirmations", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if ct, cerr := s.store.HostContainerScoped(ctx, sc, host.Name); cerr == nil && store.IsSystemContainer(ct) {
		d.HostContainer = ct // kernel rows of a system container count in the host kernel
	}
	hp.AptUsable = true
	if apt, aerr := s.store.HostAptScoped(ctx, sc, host.Name); aerr != nil {
		s.log.Error("host apt", "err", aerr)
	} else if apt != nil {
		hp.AptUsable = apt.Usable
	}
	hp.OpenApps = f.Origin == store.OriginPHP
	if mc, mcand, mok, merr := s.store.HostMainSoftware(ctx, sc, host.Name); merr != nil {
		s.log.Warn("host main software", "err", merr) // the page stays usable without the section
	} else if mok {
		hp.MainConfirmed, hp.MainCandidates = newMainViews(mc), newMainViews(mcand)
	}
	hp.OnUnmanaged = f.Origin == store.OriginUnmanaged
	filters := func(origin string) url.Values {
		v := url.Values{}
		v.Set("origin", origin)
		v.Set("q", f.Query)
		return v
	}
	d.List = lp.view(filters(f.Origin), pg.Total)
	labels := map[string]string{store.OriginAll: "All", store.OriginUpgradable: "Upgradable", store.OriginOutside: "Outside distribution",
		store.OriginUnmanaged: "Unknown software", store.OriginLanguage: "Language", store.OriginPHP: "PHP apps", store.OriginSandboxed: "Snap, Flatpak, AppImage", store.OriginClassified: "Own scripts, Compose, data"}
	for _, c := range counts {
		if c.N == 0 && c.Origin != store.OriginAll && f.Origin != c.Origin {
			continue
		}
		label := labels[c.Origin]
		if c.Origin == store.OriginUpgradable && !hp.AptUsable {
			label += " (incomplete)"
		}
		hp.Origins = append(hp.Origins, originChip{Label: label, N: c.N, URL: lp.kindURL(filters(c.Origin)), On: c.Origin == f.Origin})
	}
	// the parts of the inventory the host did not deliver: unknown, never "none"
	switch host.OriginState {
	case store.StateOK:
	case "no-distro":
		hp.NotDelivery = append(hp.NotDelivery, "package origins: no distribution package source (Debian, Ubuntu, Red Hat family or SUSE) is configured (or the package manager metadata is missing), so the origin of the packages cannot be judged")
	default:
		hp.NotDelivery = append(hp.NotDelivery, "package origins (which packages come from outside the distribution)")
	}
	if host.FilesState != store.StateOK {
		hp.NotDelivery = append(hp.NotDelivery, "files outside the package manager")
	}
	if host.ProcsState != store.StateOK {
		hp.NotDelivery = append(hp.NotDelivery, "running programs outside the package manager")
	}
	if host.Lang.State != store.StateOK {
		hp.NotDelivery = append(hp.NotDelivery, "Python, npm, composer, Cargo, Go and Maven packages")
	}
	if host.SandboxedState == store.StateUnknown {
		hp.NotDelivery = append(hp.NotDelivery, "snaps, flatpaks and AppImages")
	}
	s.render(w, http.StatusOK, "host_software", d)
}

// ---- containers ----

var hostCtrCols = []listCol{
	{Key: "name", Label: "Name"}, {Key: "image", Label: "Image"}, {Key: "project", Label: "Compose project"},
	{Key: "state", Label: "State"}, {Key: "scan", Label: "Scan"}, {Key: "cves", Label: "Open CVEs", DescFirst: true},
}

func (s *Server) handleHostContainers(w http.ResponseWriter, r *http.Request, sess Session) {
	d, sc, host, ok := s.hostBase(w, r, sess, "containers", "Containers", false)
	if !ok {
		return
	}
	hp := d.HostPage
	lp := parseList(r.URL.Query(), listSpec{Path: hp.Base + "/containers", Cols: hostCtrCols, DefSort: "name", DefPer: 500})
	cs, err := s.store.HostContainersScoped(r.Context(), sc, host.Name)
	if err != nil {
		s.log.Error("host containers", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	key := func(c store.HostContainer) string {
		switch lp.Sort {
		case "image":
			return strings.ToLower(c.ImageRef)
		case "project":
			return strings.ToLower(c.ComposeProject)
		case "state":
			return c.State
		case "scan":
			return c.Scan
		}
		return strings.ToLower(c.Name)
	}
	slices.SortStableFunc(cs, func(a, b store.HostContainer) int {
		var c int
		if lp.Sort == "cves" {
			c = cmp.Compare(a.Open, b.Open)
		} else {
			c = strings.Compare(key(a), key(b))
		}
		if lp.Desc {
			c = -c
		}
		return cmp.Or(c, strings.Compare(a.Name, b.Name))
	})
	hp.Containers = cs
	d.List = lp.view(nil, len(cs))
	s.render(w, http.StatusOK, "host_containers", d)
}

// ---- facts and assessments ----

var hostFactCols = []listCol{
	{Key: "key", Label: "Key"}, {Key: "value", Label: "Value"}, {Key: "source", Label: "Source"}, {Key: "by", Label: "Confirmed by"},
	{Key: "conf", Label: "Confirmed", DescFirst: true}, {Key: "exp", Label: "Expires", DescFirst: true}, {Label: "Action", NoSort: true},
}

var hostAssessCols = []listCol{
	{Key: "id", Label: "CVE"}, {Key: "sev", Label: "Severity"}, {Key: "pkg", Label: "Package"}, {Key: "why", Label: "Why not affected"},
	{Key: "note", Label: "Note"}, {Key: "by", Label: "By"}, {Key: "when", Label: "When", DescFirst: true}, {Key: "exp", Label: "Expires", DescFirst: true}, {Label: "Action", NoSort: true},
}

// factExpSort is the sort key of the Expires column: "never" after all dates.
func factExpSort(f store.Fact) string {
	if f.ExpiresAt == "" {
		return "9999"
	}
	return f.ExpiresAt
}

func (s *Server) handleHostFacts(w http.ResponseWriter, r *http.Request, sess Session) {
	d, sc, host, ok := s.hostBase(w, r, sess, "facts", "Facts and assessments", false)
	if !ok {
		return
	}
	ctx := r.Context()
	hp := d.HostPage
	q := r.URL.Query()
	path := hp.Base + "/facts"
	fp := parseList(subQuery(q, "f_"), listSpec{Path: path, Cols: hostFactCols, DefSort: "key", DefPer: 500})
	ap := parseList(subQuery(q, "a_"), listSpec{Path: path, Cols: hostAssessCols, DefSort: "when", DefDesc: true, DefPer: 500})
	facts, err := s.store.HostFactsScoped(ctx, sc, host.Name)
	var as []store.HostAssessment
	if err == nil {
		as, err = s.store.HostAssessmentsScoped(ctx, sc, host.Name)
	}
	if err != nil {
		s.log.Error("host facts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	slices.SortStableFunc(facts, func(a, b store.Fact) int {
		var c int
		switch fp.Sort {
		case "value":
			c = strings.Compare(a.Value, b.Value)
		case "source":
			c = strings.Compare(a.Source, b.Source)
		case "by":
			c = strings.Compare(a.ConfirmedBy, b.ConfirmedBy)
		case "conf":
			c = strings.Compare(a.ConfirmedAt, b.ConfirmedAt)
		case "exp": // a fact without an expiry sorts after every date
			c = strings.Compare(factExpSort(a), factExpSort(b))
		default:
			c = strings.Compare(a.Key, b.Key)
		}
		if fp.Desc {
			c = -c
		}
		return cmp.Or(c, strings.Compare(a.Key, b.Key))
	})
	slices.SortStableFunc(as, func(a, b store.HostAssessment) int {
		var c int
		switch ap.Sort {
		case "sev":
			c = cmp.Compare(store.SeverityRank(a.Severity), store.SeverityRank(b.Severity)) // worst first when ascending
		case "pkg":
			c = strings.Compare(a.Pkg, b.Pkg)
		case "why":
			c = strings.Compare(a.Justification, b.Justification)
		case "note":
			c = strings.Compare(a.Note, b.Note)
		case "by":
			c = strings.Compare(a.Actor, b.Actor)
		case "when":
			c = strings.Compare(a.CreatedAt, b.CreatedAt)
		case "exp":
			c = strings.Compare(a.ExpiresAt, b.ExpiresAt)
		default:
			c = strings.Compare(a.VulnID, b.VulnID)
		}
		if ap.Desc {
			c = -c
		}
		return cmp.Or(c, strings.Compare(a.VulnID, b.VulnID), strings.Compare(a.Image, b.Image))
	})
	d.Facts = facts
	d.DefaultDays, d.MaxDays = s.assessDays(), int(store.MaxAssessExpiry/(24*time.Hour))
	d.KnownFacts, d.KnownValues = store.KnownFactGroups(), store.KnownFactValues()
	hp.Assessments = as
	// each table keeps the other one's sort in its links (the parameters are prefixed: f_ and a_)
	pick := func(pre string) url.Values {
		v := url.Values{}
		for _, k := range []string{"sort", "dir"} {
			if x := q.Get(pre + k); x != "" {
				v.Set(pre+k, x)
			}
		}
		return v
	}
	d.List = prefixed(fp.view(pick("a_"), len(facts)), "f_", "facts")
	hp.AssessList = prefixed(ap.view(pick("f_"), len(as)), "a_", "assessed")
	s.render(w, http.StatusOK, "host_facts", d)
}

// planctx returns the rows of the "What to do now" table. With the warning box shown (boxed), a row
// whose note is the long "apt offers no version ..." sentence gets a short marker: the box above
// already says it once. Without the box the full sentence stays.
func planctx(rows []planRow, approvalsOn, noInstall bool) []planRow {
	if !approvalsOn || !noInstall {
		return rows
	}
	out := make([]planRow, len(rows))
	copy(out, rows)
	for i := range out {
		if strings.Contains(out[i].Note, "apt offers no version") {
			out[i].Note = "no candidate"
		}
	}
	return out
}

// lastPage handles a page past the end. If the read of page pg worked (err is
// nil) but came back with no rows although total is above 0, it moves lp to the
// last page (total rows in per-sized pages) and runs fetch again for it.
// Otherwise it returns pg and err unchanged.
func lastPage[P any](lp *listParams, pg P, err error, rows, total int, fetch func() (P, error)) (P, error) {
	if err != nil || rows != 0 || total <= 0 {
		return pg, err
	}
	lp.Page = (total + lp.Per - 1) / lp.Per
	return fetch()
}
