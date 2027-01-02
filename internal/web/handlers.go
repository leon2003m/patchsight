package web

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/fixplan"
	"patchsight/internal/playbook"
	"patchsight/internal/playbookrepo"
	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/updatecover"
)

// pageData is the data for all templates; each page uses the fields it needs.
type pageData struct {
	// Done is the fixed notice of a ?done= key after a state-changing POST.
	Done string
	// Conf and ConfList: the pages of confirmed unmanaged software.
	Conf     *confView
	ConfList []store.UnmanagedConfirmation
	Title    string
	// TabTitle is put before Title in the browser title (host sub-pages); Crumb
	// is the host name of the breadcrumb line above the heading ("" = none).
	TabTitle, Crumb string
	// the To fix page: the update tables (fix.go) and the KEV tab
	FixUpdV, FixImgV, KEVV *ListView
	FixUpdates             []store.FunnelUpdate
	FixImages              []store.FunnelImage
	KEVRows                []kevRow
	KEVTotal               int
	KEVRankData            bool
	KEVOn                  bool           // KEV data is loaded: the KEV tab is offered
	FixShow                string         // the list of the Fix now tab: packages or images
	Unmanaged              *unmanagedView // the Unknown software page (unmanaged.go)
	Modules                *modulesView   // the Software modules page (modules.go)
	Module                 *moduleView    // the page of one software module (modules.go)
	// Tab names the active tab of a page with tabs (the proposals, To fix and object pages).
	Tab string
	// Crumbs are the steps of the breadcrumb line (nil = derived from the page, see crumbs.go).
	Crumbs     []crumb
	CrumbGroup string
	// Theme: "light" (White), "grey", "dark" (Blue) or "auto", set by render.
	Theme string
	// Palette: "classic" or "default", set by render.
	Palette string
	// Skin: "panel" or "default", set by render.
	Skin string
	// Nav names the nav entry shown as active (set by render, display only).
	Nav  string
	User string
	// LogoutURL is the header "Log out" link (config logout_url).
	LogoutURL string
	// Admin: the approve buttons are shown. On list pages it is true only for a
	// global admin; on a host or proposal page it follows the user's role for
	// that object's tenant. AnyAdmin: the user is an admin somewhere (header label).
	Admin, AnyAdmin bool
	// RepoAdmin: the user is a global admin and may confirm or reject repository
	// suggestions (a mapping is global, it changes coverage for every tenant).
	// RepoDetectOn / UpdateCheckOn: the features are configured.
	RepoAdmin, RepoDetectOn, UpdateCheckOn bool
	// global: the user has a global role, so banners that name hosts or reveal
	// other tenants may be shown. Set by base; false (the zero value) hides them.
	global     bool
	CSRF       string
	KillSwitch bool
	// the What's new page; UpdateN > 0 shows the update bar, UpdateNext is the page it returns to
	Versions   []wnVersion
	UpdateN    int
	UpdateNext string
	// AuditUnkeyed: the audit chain has no key (audit_key_file), so a database
	// writer can rewrite it undetected.
	AuditUnkeyed bool
	// AuditFailed: the startup check of the audit chain failed.
	AuditFailed bool
	// CheckProblems: the consistency checks that fail now (history, derived tables, host summaries).
	CheckProblems []CheckProblemView
	// StaleContainerHosts: hosts whose container list is not reported now (their last known containers are
	// shown and counted, marked); StaleContainersSince is when the first list went missing.
	StaleContainerHosts  int
	StaleContainersSince string
	// RefreshProblem: the inventory refresh is failing or too old (fixed
	// banner text). RefreshZeroHosts: it is failing because Zabbix returned no
	// hosts while the inventory has some.
	RefreshProblem, RefreshZeroHosts bool
	// SkippedHosts: hosts left out of the last refresh because their Zabbix name
	// is not a valid host name; SkippedHostIDs are their Zabbix ids (digits).
	SkippedHosts   int
	SkippedHostIDs []string
	// UnassignedHosts / AmbiguousHosts: hosts that match no tenant / several
	// tenants (scanned, but in no tenant).
	UnassignedHosts, AmbiguousHosts int
	// ApprovalsOn: the approve UI exists. SemaphoreURL: link shown instead
	// (analysis-only, may be empty).
	ApprovalsOn     bool
	AssetsOn        bool
	HistoryOn       bool
	CryptoOn        bool
	FirmwareOn      bool
	UpdatesOn       bool
	FirmwareMatchOn bool
	SLAOn           bool
	Assets          []assetfeed.AssetView
	// AssetIDs, AssetTenants and TenantsRequired feed the checks of the add-asset panel
	// (space-separated in data attributes): ids already used by assets the user sees, the
	// tenant names the user may use, and whether the loader demands a tenant.
	AssetIDs, AssetTenants string
	TenantsRequired        bool
	AssetsInfo             assetfeed.Overview
	// External asset page (assetreview.go): one asset, its review history, the
	// verdicts a CVE review may carry. AssetLine is the front page line.
	AssetV         *assetfeed.AssetView
	AssetHistory   []store.AssetReview
	ReviewVerdicts []string
	AssetLine      *assetfeed.Counts
	SemaphoreURL   string

	// HistCVE / HistDay: the patch history pages (history_cve.go).
	HistCVE *histCVEPage
	HistDay *histDayPage
	// HistChanges / HistTrends: the fleet history pages (history_fleet.go).
	HistChanges *histChangesPage
	HistTrends  *histTrendsPage
	// HistOverview / HistPackage: the history landing and package pages (history_break.go);
	// HistSev: the severity chart on the vulnerabilities page.
	HistOverview *histOverviewPage
	HistPackage  *histPackagePage
	HistSev      *histSevBlock

	Hosts []store.HostSummary
	// Uninventoried: Zabbix hosts without PatchSight items (hosts page). Not in Hosts, the charts
	// or any coverage number.
	Uninventoried []store.UninvHost
	// ParkedList are the parked hosts of the host list; Parked is the page of one (hostpark.go).
	ParkedList []store.ParkedHost
	Parked     *parkedView
	// UninvAsset: for a host of Uninventoried (by Zabbix id), the id of the asset that names
	// it in the assets file. Set only when the assets file is on; a host not in it is listed
	// as not covered.
	UninvAsset map[string]string
	// UpdateOn: the update coverage check is configured. UpdateV holds the
	// verdict per host name of the hosts list; UpdateMissing counts the
	// NOT COVERED hosts among the visible ones; FilterUpdate is the active
	// ?update= filter ("missing", "unknown" or "").
	UpdateOn      bool
	UpdateV       map[string]updatecover.Verdict
	UpdateMissing int
	FilterUpdate  string
	// FilterState is the active ?state= fleet filter of the host list (store.StateFilters), "" = none.
	FilterState string
	// RolloutCounts, RolloutStates and FilterRollout: the agent rollout summary above the host list and the active
	// ?rollout= filter (store.RolloutStates), "" = none.
	RolloutCounts store.RolloutCounts
	// Programs: open CVEs of detected programs, on /vulns (they are not in its numbers).
	Programs      int
	RolloutStates []rolloutLink
	FilterRollout string
	// Start is the data of the start page.
	Start *startView
	// Crypto, CryptoEP and HostCrypto are the data of the crypto exposure pages and of the host page card (crypto.go).
	Crypto     *cryptoView
	CryptoEP   *cryptoEPView
	HostCrypto *hostCryptoView
	// Firmware and HostFirmware are the data of /firmware and of the host page card (firmware.go).
	Firmware      *firmwareView
	FirmwareMatch *firmwareMatchView
	HostFirmware  *hostFirmwareView
	// SLA is the overdue data of the pages that show it (nil = [sla] is off: nothing is shown).
	SLA *slaView
	// UpdateVerdict is the host page's answer.
	UpdateVerdict updatecover.Verdict
	Charts        []Chart // pies on the host list
	// ParkDays: findings without a fix for more than this many days are parked (0 = off, see store/park.go).
	ParkDays     int
	OverviewData store.Overview // host list: the numbers behind Charts (parked counts)
	Host         *store.HostDetail
	// Host sub-pages (hostpages.go): HostTab names the active tab, HostTabs are
	// the counts on the tab row.
	HostTab   string
	HostTabs  store.HostTabs
	HostPage  *hostPageView
	Forms     []templateForm
	Approvals []approvalRow
	Proposals []proposalRow
	// RankNote is the state of the ranking data (KEV, EPSS, exposure file) under the list.
	RankNote string
	// RankReason is the one-line ranking of the proposal on its page.
	RankReason string
	// RankChips is RankReason as short phrases (proposal page chips).
	RankChips []string
	// TargetCVEs is the number of distinct CVEs among the targets of a proposal (the page lists one row per CVE and package).
	TargetCVEs int
	// PropCVEs is the number of distinct CVEs the proposal fixes; PropPkgs the
	// packages the plan touches; NoInstall: the plan installs nothing (display only).
	PropCVEs, PropPkgs int
	NoInstall          bool
	Proposal           *store.Proposal
	// Fix is the derived "what do I do" of the shown proposal; Manual lists
	// fixes outside apt (pypi, npm) of the same host.
	Fix    *fixplan.Plan
	Manual []fixplan.Manual
	Events []store.ProposalEvent
	// Feedback: notes on the shown proposal from the infra agent (MCP) or a
	// person, newest first; FeedbackTotal counts all of them. Untrusted text.
	Feedback      []store.Feedback
	FeedbackTotal int
	// Playbook is the playbook check answer for the proposal's fix;
	// PlaybookMitigation the one for the findings without a fixed version
	// (nil = no check wired).
	Playbook           *playbook.View
	PlaybookMitigation *playbook.View
	// RepoPlaybooks are the suggestions from the playbook repository (host
	// page; proposal page: the proposal's fix, and RepoPlaybooksMitigation the
	// findings without a fix). nil = feature off or nothing to suggest for.
	RepoPlaybooks           *repoView
	RepoPlaybooksMitigation *repoView
	// CanApprove: the proposal is open and the user is an admin.
	CanApprove bool
	Message    string
	// DlgTitle, Ask, Back: the error dialog (error.html).
	DlgTitle, Ask, Back, Action string
	// CVE matching (nil DB = disabled).
	DB       *dbView
	Findings []store.Finding
	// NoFix is Findings (the proposal's no-fix list) with the vendor verdict attached.
	NoFix        []store.ListedFinding
	FindingTotal int
	FilterHost   string
	FilterSev    string
	Severities   []string
	// Filters of /vulns and /hosts (see filters.go). Unknown vectors, impacts
	// and hosts without an IP stay in the result unless HideUnknown is set;
	// the counts say how many are included.
	FilterVector, FilterImpact, FilterQuery, FilterSubnet string
	FilterRemote, HideUnknown                             bool
	// Drill is set on /vulns when a narrowing filter is active (see vulnsDrill); the page
	// then leads with the result list under DrillTitle and drops the overview blocks.
	Drill                                        bool
	DrillTitle                                   string
	FilterError                                  string // bad subnet text
	Vectors, Impacts                             []string
	Networks                                     []string // /24 and /64 networks seen among hosts
	UnknownVector, UnknownImpact, UnknownIPHosts int
	// LeftOutUnknownVector counts unknown-vector findings not listed because an
	// exact local/adjacent/physical vector is chosen; NoVectorLink shows them.
	LeftOutUnknownVector int
	NoVectorLink         template.URL
	// /vulns lists host and container findings together (store.ListCombined).
	Listed       []store.ListedFinding
	FilterKernel string
	FilterOrphan string // store.OrphanOnly | store.OrphanNone | ""
	FilterThird  string // store.ThirdOnly | store.ThirdNone | ""
	// Host page: installed kernel builds, and the CVE groups of those not booted.
	Kernels []store.KernelBuild
	// HostContainer is the container type of the host ("" = not a container or not known to be one).
	HostContainer         string
	InactiveList          []store.ListedFinding
	InactiveTotal         int
	FilterLoc, FilterPrio string
	// StoreLoc is the location used for the store query: the user's own ?location=, or the
	// one a type filter implies. FilterLoc stays what the user chose (for the select).
	StoreLoc string
	// FilterType is the machine type filter of /vulns (store.MachineTypes, "" = all);
	// it implies the location. TypeOpts are its select options.
	FilterType           string
	TypeOpts             []typeOpt
	FilterFix            string
	FixCounts            store.FixCounts
	FixBase              template.URL // /vulns link with the active filters, ready for fix=... to be appended
	PrioBars             []prioBar    // the "By priority" bar of /vulns (display only)
	SevBase              template.URL // same with every filter but the severity, ready for severity=... (display only)
	Tiers                []string
	TierCounts           map[string]store.TierCount
	ContainersNotScanned int
	ContainersLimited    int
	ContainersMissing    int // part of ContainersNotScanned: image no longer in the registry
	CountsTotal          store.TierCount
	// /vulns CVE view (the default; view=findings is the per-finding table).
	CVEView      bool
	CVEGroups    []store.CVEGroup
	CVETotal     int        // distinct CVEs in the filtered result
	GroupWhy     [][]string // "Why now" chips per CVE row (vulns_why.go)
	ListedWhy    [][]string // the same per listed finding
	ActNow       store.ActNowCounts
	EPSSFloor    float64
	RankData     bool         // KEV or EPSS data exists for the listed CVEs
	FilterCVE    string       // exact vulnerability id (drill-down)
	FindingsLink template.URL // the per-finding list with the active filters, ready for more parameters
	CVELink      template.URL // the CVE list with the active filters
	// ContainerLink and NoFixLink: the list with the active filters plus
	// location=container / fix=none (act-now breakdown on /vulns).
	ContainerLink, NoFixLink template.URL

	// Contextual assessment (assess.go): findings assessed not affected (host and
	// proposal pages: Assessed, /vulns: AssessedList), the host's facts and the
	// assessment page data.
	Assessed     []store.Finding
	AssessedList []store.ListedFinding
	Facts        []store.Fact
	AView        *store.AssessmentView
	// HistHost: the History tab of a host; HistHostCVE: the Host x CVE answer (history_host.go).
	HistHost       *histHostView
	HistHostCVE    *histCVEView
	AssessStates   []string
	Justifications []string
	DefaultDays    int
	KnownFacts     []store.FactGroup // the key select of the fact form
	KnownValues    []store.FactValue // the value select of the fact form
	MaxDays        int
	FactRows       []int
	// Bulk assessment page (assess.go).
	Bulk       *store.BulkView
	CVE        *cveDetail
	BulkAll    bool
	MaxTargets int
	// AI hint (part 2) of the assessment page.
	AI *aiView

	// /cryptography/libraries and /cryptography/library (crypto.go).
	CryptoLibs *cryptoLibsPage
	CryptoLib  *cryptoLibPage
	// /package (package_detail.go).
	PkgDetail *pkgDetailPage
	// /packages (packages.go).
	Pkgs store.PackageInventory
	// PkgOpenVulns: open finding groups per package name (set with a search only).
	PkgOpenVulns      map[string]int
	PkgQuery, PkgKind string
	// PkgHideVersions: every package of the page has one version, the column is left out.
	PkgHideVersions bool
	// List is the sort/page state of the paged table of the page (listing.go).
	List *ListView
	// Packages page: kind filter segments, sort toggle.
	PkgKindLinks []kindLink
	PkgAllURL    template.URL
	Ctrs         store.ContainerInventory
	// Sources and Source: the package-source list and detail pages (sources.go); SourceTab is hosts or packages.
	// CtrView is "images" or "containers" (/containers); CtrList the flat container list; Image the image detail.
	CtrView    string
	CtrList    store.ContainerList
	Image      store.ImageDetail
	Sources    store.SourceList
	AppUpdates AppUpdatesPage
	Source     store.SourceDetail
	SourceTab  string
	// KnownSources (list, by source name) and KnownSource (detail): known third-party repository labels.
	KnownSources map[string]*knownTag
	KnownSource  *knownTag

	// Funnel is the three-level summary at the top of /vulns; FunnelBase is the
	// per-finding list with the filters of the funnel (host, subnet, type or
	// location), ready for more parameters.
	Funnel                          store.Funnel
	FunnelBase                      template.URL
	FunnelMatters, FunnelBackground []string
	// FunnelFixCVEs is the sum of the CVEs fixed by the listed updates (a CVE that two updates fix counts twice).
	FunnelFixCVEs int
	// NotFullHosts counts the hosts that are not fully covered (note above the fix lists).
	NotFullHosts int
	// NotFullUnknown: that count could not be read; the note then says so.
	NotFullUnknown bool
}

// readFilters reads the shared GET filters of /vulns and /hosts into d and
// returns the hosts that match the subnet filter (nil = no subnet filter).
func (s *Server) readFilters(r *http.Request, d *pageData, hosts []store.HostSummary) []string {
	q := r.URL.Query()
	d.Vectors, d.Impacts = store.AttackVectors, store.Impacts
	d.Networks = seenNetworks(hosts)
	d.HideUnknown = q.Get("hide_unknown") != ""
	d.FilterSubnet = strings.TrimSpace(q.Get("subnet"))
	if d.FilterSubnet == "" {
		return nil
	}
	p, err := parseSubnet(d.FilterSubnet)
	if err != nil {
		d.FilterError = err.Error()
		return nil
	}
	names, unknown := hostsInSubnet(hosts, p, d.HideUnknown)
	d.UnknownIPHosts = unknown
	return names
}

// refreshBanner reads the persisted refresh state for the inventory banner. A
// read error shows the banner: not knowing is not fine.
//
// The skipped hosts (Zabbix ids) and the unassigned/ambiguous counts reveal
// hosts and tenants beyond the user's scope, so only a global user gets them.
func (s *Server) refreshBanner(global bool) (problem, zeroHosts bool, skipped int, skippedIDs []string, unassigned, ambiguous int) {
	rs, err := s.store.RefreshState(context.Background())
	if err != nil {
		s.log.Error("read refresh state", "err", err)
		return true, false, 0, nil, 0, 0
	}
	problem = rs.Failed
	if s.refreshMax > 0 {
		problem = rs.Problem(time.Now(), s.refreshMax, s.started)
	}
	zeroHosts = rs.Failed && rs.Reason == store.ReasonZeroHosts
	if !global {
		return problem, zeroHosts, 0, nil, 0, 0
	}
	return problem, zeroHosts, rs.SkippedCount, rs.SkippedIDs, rs.UnassignedCount, rs.AmbiguousCount
}

// dbView is the state of the Trivy DB for the warning banner.
type dbView struct {
	Missing, Stale bool
	UpdatedAt      string
}

var severityNames = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

// maxFindingRows bounds the /vulns page; the total is shown when it is cut.
const maxFindingRows = 1000

func (s *Server) dbView() *dbView {
	if s.vulnDB == nil {
		return nil
	}
	st := s.vulnDB()
	return &dbView{Missing: !st.Present, Stale: st.Stale, UpdatedAt: st.UpdatedAt.UTC().Format("2006-01-02 15:04 MST")}
}

// approveTemplates are the templates an approval may use; none in
// analysis-only mode.
func (s *Server) approveTemplates() []semaphore.TemplateInfo {
	if !s.approvals {
		return nil
	}
	return s.runner.Templates()
}

// templateForm describes the approve form for one Semaphore template.
type templateForm struct {
	Name      string
	NeedStack bool
	NeedTag   bool
	Stacks    []string
}

func (s *Server) base(sess Session, title string) pageData {
	sc := s.scopeOf(sess.Identity)
	return pageData{Title: title, User: sess.Name, LogoutURL: s.logoutURL, Admin: sc.Global == RoleAdmin, AnyAdmin: sc.Max() == RoleAdmin, global: sc.All(), CSRF: sess.CSRF, ParkDays: s.store.ParkDays()}
}

func (s *Server) fail(w http.ResponseWriter, sess Session, status int, msg string) {
	s.failTitled(w, sess, status, dialogTitle(status), msg)
}

// failTitled renders an error dialog inside the normal layout.
func (s *Server) failTitled(w http.ResponseWriter, sess Session, status int, title, msg string) {
	d := s.base(sess, title)
	d.DlgTitle, d.Message, d.Back = title, msg, "/"
	if p := pageCtxOf(w); p != nil && p.back != "" {
		d.Back = p.back
	}
	if status == http.StatusForbidden {
		d.Ask = askAdmin
	}
	s.render(w, status, "error", d)
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request, _ Session) {
	if strings.HasSuffix(r.URL.Path, "/") {
		s.deny(w, r, http.StatusNotFound, "Not found", "This page does not exist.", "") // no directory listings
		return
	}
	s.static.ServeHTTP(w, r)
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request, sess Session) {
	page, err := s.store.HostsPageScoped(r.Context(), s.scopeOf(sess.Identity).Store())
	if err != nil {
		s.log.Error("list hosts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	hosts := page.Hosts
	d := s.base(sess, "Hosts")
	d.Uninventoried = page.Uninventoried
	if s.assets {
		d.UninvAsset = map[string]string{}
		for _, h := range page.Uninventoried {
			if id := cmp.Or(s.assetHosts[h.ZabbixName], s.assetHosts[h.Name]); id != "" {
				d.UninvAsset[h.ZabbixID] = id
			}
		}
	}
	s.assetLine(r, &d, s.scopeOf(sess.Identity).Store())
	if d.ParkedList, err = s.store.ParkedHostsScoped(r.Context(), s.scopeOf(sess.Identity).Store()); err != nil {
		s.log.Error("parked hosts", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d.Networks = seenNetworks(hosts)
	names := s.readFilters(r, &d, hosts)
	if d.FilterError != "" {
		d.Hosts = s.pageHosts(r.Context(), r, &d, s.scopeOf(sess.Identity).Store(), hosts, false)
		s.render(w, http.StatusBadRequest, "hosts", d)
		return
	}
	filtered := names != nil
	if names != nil {
		hosts = slices.DeleteFunc(slices.Clone(hosts), func(h store.HostSummary) bool { return !slices.Contains(names, h.Name) })
	}
	if r.URL.Query().Get("state") == stateParked { // the parked hosts only: they are not in the table
		filtered = true
		d.FilterState = stateParked
		hosts = nil
	}
	if f := r.URL.Query().Get("state"); slices.Contains(store.StateFilters, f) {
		filtered = true
		d.FilterState = f
		hosts = slices.DeleteFunc(slices.Clone(hosts), func(h store.HostSummary) bool { return !h.MatchesState(f) })
	}
	uncovered := 0
	for _, h := range page.Uninventoried {
		if d.UninvAsset[h.ZabbixID] == "" {
			uncovered++
		}
	}
	d.RolloutCounts = store.CountRollout(page.Hosts, uncovered)
	d.RolloutStates = rolloutLinks(d.RolloutCounts)
	if f := r.URL.Query().Get("rollout"); slices.Contains(store.RolloutStates, f) {
		filtered = true
		d.FilterRollout = f
		hosts = slices.DeleteFunc(slices.Clone(hosts), func(h store.HostSummary) bool { return h.Rollout != f })
	}
	if s.updateCover != nil {
		d.UpdateOn = true
		d.UpdateV = make(map[string]updatecover.Verdict, len(page.Hosts))
		for _, h := range page.Hosts { // all hosts: the link of the number drops the other filters
			v := s.updateCover.Verdict(updatecover.HostID{Name: h.Name, ZabbixName: h.ZabbixName, IPs: h.IPs})
			d.UpdateV[h.Name] = v
			if v.State == updatecover.NotCovered {
				d.UpdateMissing++
			}
		}
		switch f := r.URL.Query().Get("update"); f {
		case "missing", "unknown":
			filtered = true
			d.FilterUpdate = f
			want := updatecover.NotCovered
			if f == "unknown" {
				want = updatecover.Unknown
			}
			hosts = slices.DeleteFunc(slices.Clone(hosts), func(h store.HostSummary) bool { return d.UpdateV[h.Name].State != want })
		}
	}
	// The order and the page are chosen in SQL (hostslist.go). The default is worst first: most open critical, then
	// most open high findings (parked ones do not count), then most upgradable packages, then by name. A host that was
	// never scanned has no findings to rank.
	hosts = s.pageHosts(r.Context(), r, &d, s.scopeOf(sess.Identity).Store(), hosts, filtered)
	d.Hosts = hosts
	if ha, ok := s.store.(interface {
		HostApts(context.Context, []string) (map[string]*store.HostApt, error)
	}); ok && len(hosts) > 0 {
		names := make([]string, len(hosts))
		for i, h := range hosts {
			names[i] = h.Name
		}
		if m, err := ha.HostApts(r.Context(), names); err != nil {
			s.log.Error("host apt data", "err", err)
		} else {
			// no usable apt data: the Data column says "incomplete" (not "no updates")
			for i := range hosts {
				if a := m[hosts[i].Name]; a != nil && !a.Usable {
					hosts[i].AptNotReported = true
				}
			}
		}
	}
	if page.OverviewErr != nil {
		s.log.Error("overview", "err", page.OverviewErr) // the page stays usable without the charts
	} else {
		d.Charts = overviewCharts(page.Overview)
		d.OverviewData = page.Overview
	}
	s.render(w, http.StatusOK, "hosts", d)
}

// stateParked is the /hosts state filter of the parked hosts.
const stateParked = "parked"

// openCritical is the number of open (not parked) critical findings of a host.
func openCritical(h store.HostSummary) int { return h.VulnCritical - h.VulnParkedCritical }

func (s *Server) handleVulns(w http.ResponseWriter, r *http.Request, sess Session) {
	d := s.base(sess, "Vulnerabilities")
	d.DB = s.dbView()
	d.Severities = severityNames
	q := r.URL.Query()
	d.FilterHost = q.Get("host")
	if sev := q.Get("severity"); slices.Contains(severityNames, sev) {
		d.FilterSev = sev
	}
	if v := q.Get("vector"); slices.Contains(store.AttackVectors, v) {
		d.FilterVector = v
	}
	if v := q.Get("impact"); slices.Contains(store.Impacts, v) {
		d.FilterImpact = v
	}
	d.FilterRemote = q.Get("remote") != ""
	// CR and LF would send the search to the unbounded slow path of the store
	// (the group search joins binary names by newline): they count as spaces.
	d.FilterQuery = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ").Replace(q.Get("q")))
	if r := []rune(d.FilterQuery); len(r) > 100 {
		d.FilterQuery = string(r[:100])
	}
	// view=findings is the per-finding table; the default is one row per CVE. cve=ID is the
	// drill-down: the findings of exactly that id (the q search alone would also match
	// longer ids that start with it).
	d.CVEView = q.Get("view") != "findings"
	if c := strings.TrimSpace(q.Get("cve")); validVulnID(c) {
		d.FilterCVE = c
		if d.FilterQuery == "" {
			d.FilterQuery = c
		}
	}
	sc := s.scopeOf(sess.Identity)
	ss := sc.Store()
	var err error
	if d.Hosts, err = s.store.ListHostNamesScoped(r.Context(), ss); err == nil {
		// A host filter naming a host the user cannot see behaves exactly like one
		// that does not exist (an empty result: the query is scoped) and the name
		// is not echoed back into the page.
		echoHost := d.FilterHost
		if !sc.All() && !slices.ContainsFunc(d.Hosts, func(h store.HostSummary) bool { return h.Name == d.FilterHost }) {
			d.FilterHost = ""
		}
		if d.Programs, err = s.store.ProgramCVEsScoped(r.Context(), ss, d.FilterHost); err != nil {
			s.log.Error("vulns: program findings", "err", err)
			s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
			return
		}
		subnetHosts := s.readFilters(r, &d, d.Hosts)
		if d.FilterError != "" {
			s.render(w, http.StatusBadRequest, "vulns", d)
			return
		}
		d.Tiers = store.Tiers
		if v := q.Get("location"); v == store.LocHost || v == store.LocContainer {
			d.FilterLoc = v
		}
		d.StoreLoc = d.FilterLoc
		d.TypeOpts = typeOpts()
		if v := q.Get("type"); slices.Contains(store.MachineTypes, v) {
			// The type implies the location (images or hosts) and narrows the hosts to those of
			// the type, together with a subnet filter. A conflicting ?location= is overridden.
			d.FilterType = v
			var names []string
			names, d.StoreLoc = store.HostsOfMachineType(d.Hosts, v)
			subnetHosts = intersectHosts(subnetHosts, names)
		}
		if v := q.Get("priority"); slices.Contains(store.Tiers, v) {
			d.FilterPrio = v
		}
		if v := q.Get("kernel"); v == store.KernelOnlyInactive || v == store.KernelOnlyActive || v == store.KernelOnlyReboot {
			d.FilterKernel = v
		}
		if v := q.Get("orphan"); v == store.OrphanOnly || v == store.OrphanNone {
			d.FilterOrphan = v
		}
		if v := q.Get("thirdparty"); v == store.ThirdOnly || v == store.ThirdNone {
			d.FilterThird = v
		}
		if v := q.Get("fix"); v == store.FixAvailable || v == store.FixNone || v == store.FixParked {
			d.FilterFix = v
		}
		d.FixBase = fixBase(d)
		{
			dd := d
			dd.CVEView, dd.FilterCVE = false, ""
			d.FindingsLink = template.URL(strings.TrimRight(string(fixBase(dd)), "?&")) // #nosec G203 -- built by fixBase
			dd.CVEView = true
			d.CVELink = template.URL(strings.TrimRight(string(fixBase(dd)), "?&")) // #nosec G203 -- built by fixBase
		}
		{
			dd := d
			dd.FilterSev = ""
			b := string(fixBase(dd))
			if d.FilterFix != "" {
				b += "fix=" + url.QueryEscape(d.FilterFix) + "&"
			}
			d.SevBase = template.URL(b) // #nosec G203 -- built by fixBase, fix value is one of three constants
			dd.FilterLoc, dd.FilterType = store.LocContainer, ""
			d.ContainerLink = template.URL(strings.TrimRight(string(fixBase(dd)), "?&")) // #nosec G203 -- built by fixBase
			d.NoFixLink = template.URL(string(d.FixBase) + "fix=none")                   // #nosec G203 -- built by fixBase
		}
		// cve=ID is an exact match; the search box shows the id but does not also search for it
		searchText := d.FilterQuery
		if d.FilterCVE != "" && searchText == d.FilterCVE {
			searchText = ""
		}
		cf := store.CombinedFilter{
			FindingFilter: store.FindingFilter{
				Host: echoHost, Severity: d.FilterSev, Vector: d.FilterVector, Impact: d.FilterImpact,
				RemoteUnauth: d.FilterRemote, Query: searchText, HideUnknown: d.HideUnknown, Hosts: subnetHosts, Kernel: d.FilterKernel, Orphan: d.FilterOrphan, ThirdParty: d.FilterThird,
			},
			Location: d.StoreLoc, Priority: d.FilterPrio, Fix: d.FilterFix, Park: true, CVE: d.FilterCVE,
		}
		// Both views lead with the same headline (act-on-now and the CVE count); the
		// page of the chosen view is read in the order and at the offset of the
		// sort and page parameters (listing.go), so every row is reachable.
		lp, lview := vulnListParams(&d, q)
		asked := lp.Page // before lastPage moves a page past the end: it stays a drill-down
		var gl store.CVEGroupList
		var l store.CombinedList
		if d.CVEView {
			read := func() (store.CVEGroupList, error) {
				return s.store.ListCVEPage(r.Context(), ss, cf, store.CVESpec{Sort: lp.sortKey(), Desc: lp.Desc, Offset: lp.Offset(), Limit: lp.Per})
			}
			gl, err = read()
			gl, err = lastPage(lp, gl, err, len(gl.Groups), gl.CVEs, read)
			l = gl.Combined
		} else {
			cf.Sort, cf.Desc = lp.sortKey(), lp.Desc
			gl, l, err = s.store.ListFindingsPage(r.Context(), ss, cf, lp.Offset(), lp.Per)
			d.Listed = l.Findings
			if err == nil {
				err = s.store.MarkInferredFixes(r.Context(), ss, d.Listed)
			}
		}
		d.CVEGroups, d.CVETotal, d.ActNow = gl.Groups, gl.CVEs, gl.ActNow
		d.Funnel, d.FunnelBase = gl.Funnel, funnelBase(d)
		for _, u := range gl.Funnel.Updates {
			d.FunnelFixCVEs += u.CVEs
		}
		for _, u := range gl.Funnel.Images {
			d.FunnelFixCVEs += u.CVEs
		}
		d.FunnelMatters, d.FunnelBackground = []string{"CRITICAL", "HIGH", "UNKNOWN"}, []string{"MEDIUM", "LOW"}
		d.EPSSFloor, d.RankData = gl.EPSSFloor, gl.KEVData || gl.EPSSData
		d.FindingTotal, d.UnknownVector, d.UnknownImpact = l.Total, l.UnknownVector, l.UnknownImpact
		d.List = lview(map[bool]int{true: d.CVETotal, false: d.FindingTotal}[d.CVEView])
		if err == nil && d.FilterVector != "" && d.FilterVector != "network" && !d.HideUnknown {
			ff := store.FindingFilter{
				Host: echoHost, Severity: d.FilterSev, Impact: d.FilterImpact,
				RemoteUnauth: d.FilterRemote, Query: d.FilterQuery, Hosts: subnetHosts, Kernel: d.FilterKernel, Orphan: d.FilterOrphan, ThirdParty: d.FilterThird,
			}
			var all store.CombinedList
			all, err = s.store.ListCombinedScoped(r.Context(), ss, store.CombinedFilter{FindingFilter: ff, Location: d.StoreLoc, Priority: d.FilterPrio, Fix: d.FilterFix, Park: true, CVE: d.FilterCVE}, 0)
			d.LeftOutUnknownVector = all.UnknownVector
			dd := d
			dd.FilterVector = ""
			d.NoVectorLink = template.URL(strings.TrimRight(string(fixBase(dd)), "?&")) // #nosec G203 -- built by fixBase
		}
		s.attachVendor(r.Context(), ss, d.Listed)
		for _, rows := range [][]store.ListedFinding{d.Listed, l.Assessed} {
			if err := s.store.FillHostOSScoped(r.Context(), ss, rows); err != nil {
				s.log.Error("vulns: host OS", "err", err)
			}
		}
		if d.CVEView {
			for _, g := range d.CVEGroups {
				d.GroupWhy = append(d.GroupWhy, whyOfGroup(g))
			}
		} else {
			d.ListedWhy = s.whyOfListed(r.Context(), ss, d.Listed)
		}
		d.AssessedList = l.Assessed
		d.FixCounts = l.FixCounts
		d.TierCounts, d.ContainersNotScanned, d.ContainersLimited, d.ContainersMissing = l.Counts, l.ContainersNotScanned, l.ContainersLimited, l.ContainersMissing
		d.PrioBars = prioBars(l.Counts)
		// a list that is sorted or on a page after the first is a list the reader works in: no overview boxes above it
		d.Drill = vulnsDrill(&d, echoHost) || lp.Explicit || asked > 1
		if !d.Drill {
			d.NotFullHosts, d.NotFullUnknown = s.notFullHosts(r.Context(), ss)
		}
		d.DrillTitle = drillTitle(&d, echoHost)
	}
	if err != nil {
		s.log.Error("list findings", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if s.history && !d.Drill {
		// the open-at-once chart of the last 90 days; the page works without it
		to := (time.Now().Unix()/86400 + 1) * 86400
		if blk, _, err := s.sevBlock(r.Context(), s.scopeOf(sess.Identity).Store(), "", to-90*86400, to); err != nil {
			s.log.Error("vulns history chart", "err", err)
		} else if blk.NDays > 0 {
			d.HistSev = blk
		}
	}
	s.render(w, http.StatusOK, "vulns", d)
}

// attachVendor fills the "Vendor says" verdict of the listed host findings. The
// findings come from a scoped query, so a verdict can only appear on a finding
// the user may already see. A failed lookup only leaves the column empty.
func (s *Server) attachVendor(ctx context.Context, ss store.Scope, l []store.ListedFinding) {
	var fs []store.Finding
	for _, f := range l {
		if f.Container == "" && !f.ThirdParty { // the distro verdict is about the distro build
			fs = append(fs, f.Finding)
		}
	}
	vs, err := s.store.VerdictsOfScoped(ctx, ss, fs)
	if err != nil {
		s.log.Error("vendor verdicts", "err", err)
		return
	}
	if len(vs) == 0 {
		return
	}
	for i := range l {
		if l[i].Container != "" || l[i].ThirdParty {
			continue
		}
		if v, ok := vs[store.VerdictKeyOf(l[i].Finding)]; ok {
			l[i].Vendor = &v
		}
	}
}

// approvalRow is one line of the approvals list: the approval and the link to
// its Semaphore task ("" = none).
type approvalRow struct {
	store.Approval
	TaskURL string
	// ParamsText is Params as readable key: value pairs.
	ParamsText string
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request, sess Session) {
	as, err := s.store.ListApprovalsScoped(r.Context(), s.scopeOf(sess.Identity).Store(), 200)
	if err != nil {
		s.log.Error("list approvals", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Approvals")
	d.Tab = "approvals"
	for _, a := range as {
		row := approvalRow{Approval: a, ParamsText: paramsText(a.Params)}
		if a.TaskID > 0 && s.runner != nil {
			row.TaskURL = s.runner.TaskURL(a.Template, a.TaskID)
		}
		d.Approvals = append(d.Approvals, row)
	}
	s.render(w, http.StatusOK, "approvals", d)
}

// handleApprove records an approval and, if rollout is enabled, starts the
// Semaphore task. Only the template name and the values for that template's
// allowed variables are taken from the form; the host comes from the path.
func (s *Server) handleApprove(w http.ResponseWriter, r *http.Request, sess Session) {
	s.approve(w, r, sess, r.PathValue("name"), r.PostFormValue("template"), 0, nil)
}

// approve is the one approval path: host/template checks, validation, audit,
// kill switch and rate limit (inside Runner.Start). proposalID > 0 links the
// approval to that open proposal in the same transaction.
func (s *Server) approve(w http.ResponseWriter, r *http.Request, sess Session, host, tmpl string, proposalID int64, precheck func() (string, bool)) {
	ctx := r.Context()
	// Access first: a host outside the user's scope is 404 (it must not be
	// distinguishable from a missing one), a visible host needs the admin role
	// for ITS tenant (a global admin counts, a tenant viewer does not).
	sc := s.scopeOf(sess.Identity)
	ss := sc.Store()
	tenant, visible, err := s.store.HostTenantScoped(ctx, ss, host)
	if err != nil {
		s.log.Error("host tenant", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !visible {
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return
	}
	if sc.RoleFor(tenant) != RoleAdmin {
		s.log.Warn("forbidden: not an admin for the host's tenant", "user", sess.Name, "host", host, "tenant", tenant)
		s.fail(w, sess, http.StatusForbidden, "You are not an admin for this host's tenant.")
		return
	}
	// The runner is disabled when the audit chain failed verification at startup
	// (or was never enabled). Nothing may be recorded as approved then: it could
	// never be started, and an approved proposal blocks the host.
	if !s.runner.Enabled() {
		s.fail(w, sess, http.StatusServiceUnavailable, "Rollouts are disabled (for example the audit log failed verification at startup): nothing was approved or recorded.")
		return
	}
	var allowed []string
	for _, t := range s.runner.Templates() {
		if t.Name == tmpl {
			allowed = t.Vars
		}
	}
	if allowed == nil {
		s.fail(w, sess, http.StatusBadRequest, "Unknown template.")
		return
	}
	// A template that does not take the host as a variable is not bound to the
	// host (and so to the tenant) the admin was checked for: only a global admin
	// may start it.
	if !slices.Contains(allowed, semaphore.VarHost) && sc.Global != RoleAdmin {
		s.log.Warn("forbidden: template not bound to a host needs a global admin", "user", sess.Name, "host", host, "template", tmpl)
		s.fail(w, sess, http.StatusForbidden, "This template is not bound to a host: only a global admin may start it.")
		return
	}
	if precheck != nil {
		if msg, ok := precheck(); !ok {
			s.fail(w, sess, http.StatusUnprocessableEntity, msg)
			return
		}
	}
	vars := map[string]string{}
	for _, v := range allowed {
		if v == semaphore.VarHost {
			vars[v] = host
		} else {
			vars[v] = r.PostFormValue(v)
		}
	}
	if err := s.runner.Validate(ctx, tmpl, vars); err != nil {
		_ = s.store.Audit(ctx, sess.Name, "approve_rejected", host, "template="+tmpl+" reason="+err.Error())
		s.log.Warn("approval rejected by validation", "user", sess.Name, "host", host, "template", tmpl, "err", err)
		s.failTitled(w, sess, http.StatusBadRequest, "Approval not recorded", capFirst(validateText(err)))
		return
	}
	paramsJSON, err := json.Marshal(vars)
	if err != nil {
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	var id int64
	if proposalID > 0 {
		id, err = s.store.CreateProposalApprovalScoped(ctx, sc.AdminStore(), sess.Name, proposalID, host, tmpl, string(paramsJSON))
		if errors.Is(err, store.ErrProposalNotOpen) {
			s.fail(w, sess, http.StatusConflict, "This proposal is no longer open.")
			return
		}
	} else {
		id, err = s.store.CreateApprovalScoped(ctx, sc.AdminStore(), sess.Name, host, tmpl, string(paramsJSON))
	}
	if errors.Is(err, store.ErrHostNotVisible) {
		s.fail(w, sess, http.StatusNotFound, "Host not found.")
		return
	}
	if err != nil {
		s.log.Error("create approval", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	// The approval row is committed: finish it even if the client went away, or
	// a started task would never be recorded. The start talks to Semaphore (up to
	// its 15 second timeout, one start at a time), so it runs in its own goroutine
	// that records the outcome itself; the request waits for it only a short time
	// (startWait). A slow Semaphore then shows as "approved" on the proposal page
	// until the goroutine has recorded "started" or "failed", and the page loads.
	ctx = context.WithoutCancel(ctx)
	res := make(chan startOutcome, 1)
	go func() { res <- s.startTask(ctx, sess.Name, id, tenant, tmpl, vars) }()
	done := "approved-started"
	select {
	case o := <-res:
		if o.err != nil {
			s.fail(w, sess, o.code, "Approval recorded, but the task was not started: "+startErrText(o.err))
			return
		}
	case <-time.After(s.startWait):
		s.log.Warn("task start is slow: the page does not wait for it", "approval", id, "after", s.startWait.String())
		done = "approved-pending"
	}
	if proposalID > 0 {
		http.Redirect(w, r, doneURL(store.ProposalPath(proposalID), done), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, doneURL("/approvals", done), http.StatusSeeOther)
}

// startOutcome is the result of startTask: err is nil when the task started, else
// code is the HTTP status the failure maps to.
type startOutcome struct {
	err  error
	code int
}

// startTask starts the task of an approved approval and records the outcome
// (started, refused or failed) on the approval and its proposal. It never
// uses the request context.
func (s *Server) startTask(ctx context.Context, actor string, approvalID int64, tenant, tmpl string, vars map[string]string) startOutcome {
	taskID, err := s.runner.StartForTenant(ctx, tenant, tmpl, vars)
	if err != nil {
		status, code := "failed", http.StatusBadGateway
		switch {
		case errors.Is(err, rollout.ErrKillSwitch):
			status, code = "refused", http.StatusServiceUnavailable
		case errors.Is(err, rollout.ErrRateLimit):
			status, code = "refused", http.StatusTooManyRequests
		}
		s.log.Warn("task not started", "approval", approvalID, "err", err)
		if ferr := s.store.FinishApproval(ctx, actor, approvalID, status, 0, startErrText(err)); ferr != nil {
			s.log.Error("finish approval", "err", ferr)
		}
		return startOutcome{err: err, code: code}
	}
	if err := s.store.FinishApproval(ctx, actor, approvalID, "started", taskID, ""); err != nil {
		s.log.Error("finish approval", "err", err)
	}
	return startOutcome{}
}

// maxFeedbackRows bounds the feedback list of a proposal page.
const maxFeedbackRows = 50

// proposalRow is one line of the proposals list: the proposal (its targets are
// not loaded: Count is their number) plus its one-line fix summary.
type proposalRow struct {
	store.Proposal
	Count int
	Fix   string
	// Tier is the most urgent priority among the proposal's CVEs.
	Tier string
	// Rank is the priority rank among the open proposals (0 = not ranked) and
	// Reason the keys that placed it (internal/proprank).
	Rank   int
	Reason string
	// Pending: open, but the background ranking has not computed its rank yet.
	Pending bool
}

// proposalsSpec is the sort whitelist of /proposals. Default: the ranking order
// (open proposals best first, then the others newest first).
func proposalsSpec(approvals bool) listSpec {
	cols := []listCol{
		{Key: store.RankSortState, Label: "State"},
		{Key: store.RankSortHost, Label: "Host"},
		{Key: store.RankSortID, Label: "ID", DescFirst: true},
		{Key: store.RankSortUpdated, Label: "Updated", DescFirst: true},
		{Key: store.RankSortFix, Label: "Fix"},
		{Key: store.RankSortCVEs, Label: "CVEs", Num: true, DescFirst: true},
		{Key: store.RankSortTier, Label: "Priority"},
	}
	if approvals {
		cols = append(cols, listCol{Key: store.RankSortTemplate, Label: "Template"})
	}
	return listSpec{Path: "/proposals", Cols: cols, DefSort: store.RankSortRank, DefPer: 25}
}

func (s *Server) handleProposals(w http.ResponseWriter, r *http.Request, sess Session) {
	// Same order as MCP list_proposals state=all: ranked open ones, then the rest newest first.
	// The ranks are stored and kept current in the background (proprank.Refresher):
	// only the rows of the page are read, the request never ranks.
	lp := parseList(r.URL.Query(), proposalsSpec(s.approvals))
	ss := s.scopeOf(sess.Identity).Store()
	readRows := func() ([]proprank.Row, int, error) {
		return proprank.List(r.Context(), s.store, s.rank, s.rankBG, ss,
			store.RankQuery{IncludeAll: true, Sort: lp.Sort, Desc: lp.Desc, Limit: lp.Per, Offset: lp.Offset()})
	}
	rows, total, err := readRows()
	if err == nil && len(rows) == 0 && total > 0 { // a page past the end: show the last one
		lp.Page = (total + lp.Per - 1) / lp.Per
		rows, total, err = readRows()
	}
	if err != nil {
		s.log.Error("list proposals", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "Proposals")
	d.Tab = "proposals"
	// only the proposals without a stored rank (closed ones, open ones with the
	// ranking pending) need their targets, for the summary
	var closed []int64
	for _, rw := range rows {
		if rw.Keys == nil {
			closed = append(closed, rw.ID)
		}
	}
	full, err := s.store.ProposalsByIDScoped(r.Context(), ss, closed)
	if err != nil {
		s.log.Error("list proposals", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	ps := make([]store.Proposal, 0, len(full))
	for _, p := range full {
		ps = append(ps, p)
	}
	fd := proprank.FixDataOf(r.Context(), s.store, ps) // two queries for the closed rows of the page
	pending := false
	for _, rw := range rows {
		it := rw.Item()
		// the stored count is CVE and package pairs: a kernel CVE on six binary packages
		// counts six times, and the proposal page says CVEs
		row := proposalRow{Proposal: rw.Proposal, Count: rw.TargetCount, Rank: it.Rank}
		if rw.Keys != nil && rw.Rank != nil && rw.Rank.CVECount > 0 {
			row.Count = rw.Rank.CVECount
		} else if p, ok := full[rw.ID]; ok {
			row.Count = distinctTargetCVEs(p.Targets)
		}
		if rw.Keys != nil { // only open proposals are ranked; the rest is listed after them
			row.Fix, row.Tier = rw.Rank.Fix, rw.Rank.Tier // kernel packages of a container do not count
			row.Reason = it.Reason()
		} else if p, ok := full[rw.ID]; ok {
			// a closed proposal has no priority any more: "Now" on a fixed one misleads
			row.Fix = fd.Summary(p)
		}
		if rw.Pending() {
			row.Pending, pending = true, true
		}
		d.Proposals = append(d.Proposals, row)
	}
	d.List = lp.view(nil, total)
	d.RankNote = s.rankNote(r.Context(), pending)
	s.render(w, http.StatusOK, "proposals", d)
}

// distinctTargetCVEs counts the CVE ids of a proposal's targets (one target is a CVE on a package).
func distinctTargetCVEs(ts []store.ProposalTarget) int {
	seen := make(map[string]struct{}, len(ts))
	for _, t := range ts {
		seen[t.VulnID] = struct{}{}
	}
	return len(seen)
}

func (s *Server) handleProposal(w http.ResponseWriter, r *http.Request, sess Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		s.fail(w, sess, http.StatusNotFound, "Proposal not found.")
		return
	}
	sc := s.scopeOf(sess.Identity)
	ss := sc.Store()
	p, events, ok, err := s.store.GetProposalScoped(r.Context(), ss, id)
	if err != nil {
		s.log.Error("get proposal", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	tenant, tok, terr := s.store.HostTenantScoped(r.Context(), ss, p.Host)
	if terr != nil {
		s.log.Error("host tenant", "err", terr)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	// A proposal whose host is gone from the inventory is only for global users
	// (the store scope matched it through the All scope).
	if !ok || (!tok && !sc.All()) {
		s.fail(w, sess, http.StatusNotFound, "Proposal not found.")
		return
	}
	d := s.base(sess, "Proposal "+strconv.FormatInt(p.ID, 10))
	d.Admin = sc.RoleFor(tenant) == RoleAdmin
	d.Proposal, d.Events = &p, events
	d.TargetCVEs = distinctTargetCVEs(p.Targets)
	if it, err := proprank.Of(r.Context(), s.store, s.rank, s.rankBG, ss, p); err == nil {
		d.RankReason = it.Reason()
		d.RankChips = it.Chips()
	} else {
		s.log.Error("rank proposal", "err", err)
	}
	// Proposals made before the attack fields existed carry empty strings: show
	// them as unknown.
	for i := range p.Targets {
		for _, f := range []*string{&p.Targets[i].AttackVector, &p.Targets[i].PrivRequired, &p.Targets[i].UserInteraction, &p.Targets[i].Impact} {
			if *f == "" {
				*f = store.Unknown
			}
		}
	}
	// Findings without a fix are only listed; mitigation is not built yet. One grouping of the
	// host's findings gives both the open ones and the assessed ones (the dominant cost of this page).
	if l, err := s.store.ListFindingsFilteredScoped(r.Context(), ss, store.FindingFilter{Host: p.Host}, maxFindingRows); err == nil {
		fs := l.Findings
		for _, f := range fs {
			if f.FixedVersion == "" {
				d.Findings = append(d.Findings, f)
				d.NoFix = append(d.NoFix, store.ListedFinding{Finding: f})
			}
		}
		s.attachVendor(r.Context(), ss, d.NoFix)
		d.Manual = fixplan.ManualFixes(fs)
		d.Assessed = l.Assessed
	} else {
		s.log.Error("list findings", "err", err)
	}
	plan := s.proposalPlan(r.Context(), ss, p)
	d.Fix = &plan
	d.PropCVEs, d.PropPkgs, d.NoInstall = planFacts(p.Targets, plan)
	if s.playbook != nil {
		now := time.Now()
		v := playbook.NewView(s.playbook.Advise(p.Template), now, false)
		d.Playbook = &v
		if len(d.Findings) > 0 {
			m := playbook.NewView(s.playbook.Advise(playbook.MitigationFixes...), now, true)
			d.PlaybookMitigation = &m
		}
	}
	d.RepoPlaybooks = s.buildRepoView([]repoNeed{{"This proposal's fix", playbookrepo.Need{Fix: p.Template}}})
	if len(d.Findings) > 0 {
		d.RepoPlaybooksMitigation = s.buildRepoView([]repoNeed{
			{"No fix available: disable the service", playbookrepo.Need{Fix: playbook.FixDisableSvc}},
			{"No fix available: limit access", playbookrepo.Need{Fix: playbook.FixIPLimit}}})
	}
	if s.approvals && p.Approvable() {
		d.CanApprove = d.Admin
	}
	if fb, total, err := s.store.ListFeedbackScoped(r.Context(), ss, p.ID, maxFeedbackRows, 0); err == nil {
		d.Feedback, d.FeedbackTotal = fb, total
	} else {
		s.log.Error("list feedback", "err", err)
	}
	s.render(w, http.StatusOK, "proposal", d)
}

// proposalPlan builds the fix plan of a proposal from the current inventory and
// apt data of its host. The proposal page and the approve handler both use it, so
// they agree on whether there is anything to install. Missing data is logged and
// degrades the plan (no source grouping, nothing verified).
func (s *Server) proposalPlan(ctx context.Context, ss store.Scope, p store.Proposal) fixplan.Plan {
	// Without the inventory the plan still works, just without source grouping.
	pkgs, err := s.store.HostPackagesScoped(ctx, ss, p.Host)
	if err != nil {
		s.log.Error("host packages", "err", err)
	}
	opts := fixplan.Opts{}
	if opts.Apt, err = s.store.HostAptScoped(ctx, ss, p.Host); err != nil {
		s.log.Error("host apt data", "err", err) // unreadable: nothing in the plan counts as verified
		opts.Apt = fixplan.UnreadableApt()
	}
	if opts.InactiveKernels, err = s.store.InactiveKernelsScoped(ctx, ss, p.Host); err != nil {
		s.log.Error("inactive kernels", "err", err)
	}
	if opts.Container, err = s.store.HostContainerScoped(ctx, ss, p.Host); err != nil {
		s.log.Error("host container", "err", err) // unknown: today's plan
		opts.Container = ""
	}
	return fixplan.BuildWith(p.Targets, pkgs, opts)
}

// planFacts are the display numbers of the proposal summary: distinct CVEs,
// packages in the plan, and whether the plan installs nothing (only removals
// and container-kernel notes, or only upgrades the verified apt data of the host does not offer: "candidate: none").
// Unverified lines (apt data missing or stale) still count as installable. Display only.
func planFacts(targets []store.ProposalTarget, plan fixplan.Plan) (cves, pkgs int, noInstall bool) {
	seen := map[string]bool{}
	for _, t := range targets {
		seen[t.VulnID] = true
	}
	installs := 0
	for _, g := range plan.Groups {
		for _, u := range g.Upgrades {
			pkgs++
			if u.Action != fixplan.ActionRemove && u.Action != fixplan.ActionContainerKernel && u.Target != "" && !strings.Contains(u.Note, "apt offers no version") {
				installs++
			}
		}
	}
	return len(seen), pkgs, installs == 0
}

func (s *Server) handleProposalApprove(w http.ResponseWriter, r *http.Request, sess Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		s.fail(w, sess, http.StatusNotFound, "Proposal not found.")
		return
	}
	p, _, ok, err := s.store.GetProposalScoped(r.Context(), s.scopeOf(sess.Identity).Store(), id)
	if err != nil {
		s.log.Error("get proposal", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	if !ok {
		s.fail(w, sess, http.StatusNotFound, "Proposal not found.")
		return
	}
	if !p.Approvable() {
		s.fail(w, sess, http.StatusConflict, "This proposal is no longer open.")
		return
	}
	s.approve(w, r, sess, p.Host, p.Template, p.ID, func() (string, bool) {
		// Same rule as the disabled button on the page: a plan that installs nothing is not approved.
		plan := s.proposalPlan(r.Context(), s.scopeOf(sess.Identity).Store(), p)
		if _, _, none := planFacts(p.Targets, plan); none {
			return "Nothing to install: the package manager (apt, or checkupdates on Arch Linux) offers none of the target versions on this host. Nothing was approved or recorded.", false
		}
		return "", true
	})
}

// langAge renders how long ago the host generated its Python/npm list ("" if
// at is empty or unparsable).
func langAge(at string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return ""
	}
	d := now.Sub(t)
	switch {
	case d < 0:
		return "just now"
	case d < time.Hour:
		return "less than an hour ago"
	case d < 48*time.Hour:
		return strconv.Itoa(int(d/time.Hour)) + " h ago"
	}
	return strconv.Itoa(int(d/(24*time.Hour))) + " days ago"
}

// langInventory is the language inventory of a host as the host header shows it.
type langInventory struct {
	Known bool   // the host has a current list
	Age   string // "" = the time of the list is unknown
	Old   bool   // older than store.LangOldAge
}

func langInventoryOf(state, at string, now time.Time) langInventory {
	if state != store.StateOK {
		return langInventory{}
	}
	t, err := time.Parse(time.RFC3339, at)
	return langInventory{Known: true, Age: langAge(at, now), Old: err == nil && now.Sub(t) > store.LangOldAge}
}

// rankNote is the one-line state of the ranking under the proposals list: is
// the shown order current, and the state of the ranking data. It holds only
// fixed words and validated dates; "" = nothing to tell. pending: the page shows
// open proposals whose rank is not computed yet.
func (s *Server) rankNote(ctx context.Context, pending bool) string {
	order := s.rankOrderNote(ctx, pending)
	data := s.rankDataNote(ctx)
	switch {
	case order == "":
		return data
	case data == "":
		return order
	}
	return order + " " + data
}

// rankOrderNote tells when the shown order is older than the data ("" = the
// order is current, or the page ranks itself: no background ranking).
func (s *Server) rankOrderNote(ctx context.Context, pending bool) string {
	if s.rankBG == nil {
		return ""
	}
	st, err := proprank.StatusOf(ctx, s.store)
	if err != nil {
		s.log.Error("ranking status", "err", err)
		return ""
	}
	if !st.Running && !st.Outdated && !pending {
		return ""
	}
	if st.Outdated || pending {
		s.rankBG.Kick()
	}
	what := "Ranking update pending"
	if st.Running {
		what = "Ranking update running"
	}
	if st.RankedAt.IsZero() {
		return what + "; proposals without a rank are listed after the ranked ones."
	}
	at := st.RankedAt.UTC()
	layout := "15:04"
	if at.Format("2006-01-02") != time.Now().UTC().Format("2006-01-02") {
		layout = "2006-01-02 15:04"
	}
	return what + "; order from " + at.Format(layout) + " UTC."
}

// rankDataNote is the state of the ranking data (KEV, EPSS, exposure file); ""
// = no ranking data is set up.
func (s *Server) rankDataNote(ctx context.Context) string {
	if s.rankStatus == nil {
		return ""
	}
	st, err := s.rankStatus(ctx)
	if err != nil {
		s.log.Error("ranking data status", "err", err)
		return ""
	}
	var parts []string
	for _, f := range st.Feeds {
		name := strings.ToUpper(f.Name)
		switch {
		case !f.Enabled:
			parts = append(parts, name+" feed off")
		case f.DataDate != "" && f.LastOK != "":
			parts = append(parts, name+" "+f.State+" (data of "+f.DataDate+")")
		default:
			parts = append(parts, name+" "+f.State)
		}
	}
	switch e := st.Exposure; {
	case !e.Enabled:
		parts = append(parts, "exposure file off (every host ranked as dmz)")
	case e.Loaded && e.Warning == "":
		parts = append(parts, "exposure file of "+e.Generated.Format("2006-01-02"))
	case e.Loaded:
		parts = append(parts, "exposure file rejected, last good one of "+e.Generated.Format("2006-01-02")+" in use")
	default:
		parts = append(parts, "exposure file unusable (every host ranked as dmz)")
	}
	return "Ranking data: " + strings.Join(parts, "; ") + "."
}

// fixBase is the /vulns link with the validated active filters (never the raw
// query: a host the user cannot see must not be echoed), without fix, ending in
// "?" or "&" so fix=... can be appended.
func fixBase(d pageData) template.URL {
	v := url.Values{}
	loc := d.FilterLoc
	if d.FilterType != "" {
		loc = "" // the type implies the location
	}
	for k, x := range map[string]string{"host": d.FilterHost, "type": d.FilterType, "location": loc, "priority": d.FilterPrio,
		"kernel": d.FilterKernel, "orphan": d.FilterOrphan, "thirdparty": d.FilterThird, "severity": d.FilterSev, "vector": d.FilterVector, "impact": d.FilterImpact,
		"q": d.FilterQuery, "subnet": d.FilterSubnet} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if d.FilterRemote {
		v.Set("remote", "1")
	}
	if d.HideUnknown {
		v.Set("hide_unknown", "1")
	}
	if !d.CVEView {
		v.Set("view", "findings")
	}
	if d.FilterCVE != "" {
		v.Set("cve", d.FilterCVE)
	}
	if len(v) == 0 {
		return "/vulns?"
	}
	return template.URL("/vulns?" + v.Encode() + "&") // #nosec G203 -- fixed local path, query values encoded
}

// funnelBase is the per-finding list with the filters that the funnel obeys (host,
// subnet, and the machine type or the location), ending in "&" so that more
// parameters can follow. The type implies its location, so only one of the two
// is set.
func funnelBase(d pageData) template.URL {
	v := url.Values{"view": {"findings"}}
	if d.FilterHost != "" {
		v.Set("host", d.FilterHost)
	}
	if d.FilterSubnet != "" {
		v.Set("subnet", d.FilterSubnet)
	}
	if d.FilterType != "" {
		v.Set("type", d.FilterType)
	} else if d.FilterLoc != "" {
		v.Set("location", d.FilterLoc)
	}
	return template.URL("/vulns?" + v.Encode() + "&") // #nosec G203 -- fixed local path, query values encoded
}

// defaultTenantID is config.DefaultTenantID: the tenant of every asset when no
// [[tenant]] block exists (a test keeps the two equal).
const defaultTenantID = "default"

// handleAssets lists the external assets in the user's scope with their
// findings. An asset is never shown as clean: the best state is "no matching
// advisory known as of <date>", and a stale or missing feed is shown instead.
func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request, sess Session) {
	views, ov, err := s.assetViews(r, s.scopeOf(sess.Identity).Store())
	if err != nil {
		s.log.Error("list assets", "err", err)
		s.fail(w, sess, http.StatusInternalServerError, "Internal error.")
		return
	}
	d := s.base(sess, "External assets")
	d.Assets, d.AssetsInfo = views, ov
	ids := make([]string, 0, len(views))
	for _, v := range views {
		ids = append(ids, v.Asset.ID)
	}
	sc := s.scopeOf(sess.Identity)
	var tn []string
	for _, t := range s.tenants {
		if sc.All() || sc.Tenants[t.ID] != RoleNone {
			tn = append(tn, t.ID)
		}
	}
	if len(s.tenants) == 0 {
		// no [[tenant]] blocks: the loader gives an asset the default tenant, and accepts that name
		tn = []string{defaultTenantID}
	}
	d.AssetIDs, d.AssetTenants, d.TenantsRequired = strings.Join(ids, " "), strings.Join(tn, " "), len(s.tenants) > 0
	s.render(w, http.StatusOK, "assets", d)
}

// prioBar is one segment of the "By priority" bar on /vulns.
type prioBar struct {
	Key, Label, Class string
	Count             int
	Host, Container   int
	Off, Wid          string // percent of the bar, "" when Count is 0
}

// prioBars turns the priority counts (host plus container findings) into bar
// segments, in tier order. Display only.
func prioBars(c map[string]store.TierCount) []prioBar {
	class := map[string]string{store.TierNow: "pie-c1", store.TierSoon: "pie-c3", store.TierPlan: "pie-c4", store.TierWatch: "pie-c2"}
	out := make([]prioBar, 0, len(store.Tiers))
	total := 0
	for _, t := range store.Tiers {
		n := c[t].Host + c[t].Container
		out = append(out, prioBar{Key: t, Label: store.TierLabel(t), Class: class[t], Count: n, Host: c[t].Host, Container: c[t].Container})
		total += n
	}
	cum := 0.0
	for i := range out {
		if total == 0 || out[i].Count == 0 {
			continue
		}
		f := float64(out[i].Count) / float64(total)
		out[i].Off = fmt.Sprintf("%.2f", cum*100)
		out[i].Wid = fmt.Sprintf("%.2f", f*100)
		cum += f
	}
	return out
}
