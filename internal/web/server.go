// Package web is the HTTP UI. Identity comes only from oauth2-proxy headers;
// every route is declared in the table in routes.go.
package web

import (
	"bytes"
	"cmp"
	"context"
	"embed"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/advisory"
	"patchsight/internal/cryptolibs"
	"patchsight/internal/exploit"
	"patchsight/internal/inventory"
	"patchsight/internal/knownrepo"
	"patchsight/internal/playbook"
	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/store"
	"patchsight/internal/updatecover"
	"patchsight/internal/vuln"
)

//go:embed templates/*.html
var templatesFS embed.FS

//go:embed static
var staticFS embed.FS

const maxBodyBytes = 64 << 10

// webStore is the part of the store the UI may use. Every read takes a
// store.Scope, so no unscoped variant is reachable from this package (the
// compiler enforces it; scope_test.go also checks the call sites). The three
// methods without a scope hold no tenant data: the audit chain state, the
// refresh state (counters are masked per scope in refreshBanner) and the audit
// write.
type webStore interface {
	cryptoReads // cryptography exposure pages (crypto.go)
	AuditKeyed() bool
	AuditVerifiedOK() bool
	CheckProblems() []store.CheckProblem
	CheckOverview(ctx context.Context) (failing, notRun int, last time.Time, err error)
	StaleContainerHosts(ctx context.Context) (int, string, error)
	RefreshState(ctx context.Context) (store.RefreshState, error)
	Audit(ctx context.Context, actor, action, target, params string) error
	// FinishApproval acts on an approval id the handler just created with the
	// admin scope; see its doc comment.
	FinishApproval(ctx context.Context, actor string, id int64, status string, taskID int, detail string) error

	KEVOfScoped(ctx context.Context, sc store.Scope, cves []string) (map[string]store.KEVRow, error)
	CVEDescriptionScoped(ctx context.Context, sc store.Scope, vuln string) (string, error)
	EPSSOfScoped(ctx context.Context, sc store.Scope, cves []string) (map[string]store.EPSSRow, error)
	ListHostsScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error)
	OverviewScoped(ctx context.Context, sc store.Scope) (store.Overview, error)
	ListHostNamesScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error)
	HostsPageScoped(ctx context.Context, sc store.Scope) (store.HostsPage, error)
	StartPageScoped(ctx context.Context, sc store.Scope) (store.StartPage, error)
	// The SLA clock (sla.go, sla_image.go, sla_list.go).
	OverdueScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, limit int) (store.Overdue, error)
	OverdueImagesScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int) (store.Overdue, error)
	OverdueListScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, f store.OverdueFilter) ([]store.OverdueRow, error)
	HostOverdue(ctx context.Context, sc store.Scope, host string, days [store.SLATiers]int) (store.Overdue, error)
	HostOverdueImages(ctx context.Context, sc store.Scope, host string, days [store.SLATiers]int) (store.Overdue, error)
	ImageOverdue(ctx context.Context, sc store.Scope, digest string, days [store.SLATiers]int) (store.Overdue, error)
	ListAssetsScoped(ctx context.Context, sc store.Scope) ([]store.AssetRow, error)
	ListAssetFindingsScoped(ctx context.Context, sc store.Scope) ([]store.AssetFinding, error)
	AssetFeedStates(ctx context.Context, sc store.Scope) (map[string]store.FeedState, error)
	GetAssetScoped(ctx context.Context, sc store.Scope, id string) (store.AssetRow, bool, error)
	LatestAssetReviewsScoped(ctx context.Context, sc store.Scope) ([]store.AssetReview, error)
	AssetReviewHistoryScoped(ctx context.Context, sc store.Scope, assetID string, limit int) ([]store.AssetReview, error)
	// AssetReviewScoped appends a review (admin scope) and its audit entry.
	AssetReviewScoped(ctx context.Context, sc store.Scope, actor string, in store.AssetReviewInput) (store.AssetReview, error)
	// Confirmed unmanaged software: reads, and the admin-scope writes (each with its audit entry).
	HostUnmanagedConfirmationsScoped(ctx context.Context, sc store.Scope, host string) ([]store.UnmanagedConfirmation, error)
	ListUnmanagedConfirmationsScoped(ctx context.Context, sc store.Scope) ([]store.UnmanagedConfirmation, error)
	GetUnmanagedConfirmationScoped(ctx context.Context, sc store.Scope, id int64) (store.UnmanagedConfirmation, bool, error)
	ConfirmationCollisionsOfScoped(ctx context.Context, sc store.Scope, c store.UnmanagedConfirmation) ([]string, error)
	FindingsOfAssetScoped(ctx context.Context, sc store.Scope, assetID string) ([]store.AssetFinding, error)
	ConfirmUnmanagedScoped(ctx context.Context, sc store.Scope, actor string, in store.UnmanagedConfirmationInput) (store.UnmanagedConfirmation, error)
	EditUnmanagedConfirmationScoped(ctx context.Context, sc store.Scope, actor string, id int64, in store.UnmanagedConfirmationInput) error
	RemoveUnmanagedConfirmationScoped(ctx context.Context, sc store.Scope, actor string, id int64) error
	GetHostScoped(ctx context.Context, sc store.Scope, name string) (store.HostDetail, bool, error)
	// The host sub-pages (hostpages.go): the light header, the tab counts and the paged lists.
	HostHeaderScoped(ctx context.Context, sc store.Scope, name string) (store.HostDetail, bool, error)
	HostTabsScoped(ctx context.Context, sc store.Scope, host string) (store.HostTabs, error)
	HostFindingsPageScoped(ctx context.Context, sc store.Scope, host string, f store.HostFindFilter, offset, limit int) (store.HostFindPage, error)
	HostFindingSummaryScoped(ctx context.Context, sc store.Scope, host string, aiVulns []string, inactive map[[2]string]bool) (store.HostFindSummary, error)
	HostSoftwarePageScoped(ctx context.Context, sc store.Scope, host string, f store.HostSoftwareFilter, offset, limit int) (store.HostSoftwarePage, error)
	HostSoftwareCountsScoped(ctx context.Context, sc store.Scope, host string, covered []string) ([]store.OriginCount, error)
	HostAppsScoped(ctx context.Context, sc store.Scope, host string) ([]store.AppView, error)
	AppUpdatesScoped(ctx context.Context, sc store.Scope) ([]store.AppView, error)
	HostPluginsScoped(ctx context.Context, sc store.Scope, host string) ([]store.PluginView, error)
	SoftwareModulesScoped(ctx context.Context, sc store.Scope, host string) ([]store.SoftwareModule, error)
	SoftwareModuleScoped(ctx context.Context, sc store.Scope, host, path, source string) (store.ModuleDetail, bool, error)
	LangUnknownHostsScoped(ctx context.Context, sc store.Scope) (unknown, total int, err error)
	HostProgramFindingsScoped(ctx context.Context, sc store.Scope, host string) ([]store.ProgramFinding, error)
	ProgramCVEsScoped(ctx context.Context, sc store.Scope, host string) (int, error)
	CVEProgramMatchesScoped(ctx context.Context, sc store.Scope, id string) ([]store.ProgramMatch, error)
	HostContainersScoped(ctx context.Context, sc store.Scope, host string) ([]store.HostContainer, error)
	HostAssessmentsScoped(ctx context.Context, sc store.Scope, host string) ([]store.HostAssessment, error)
	ListOpenProposalsHostScoped(ctx context.Context, sc store.Scope, host string) ([]store.Proposal, error)
	HostExistsScoped(ctx context.Context, sc store.Scope, name string) (bool, error)
	HostTenantScoped(ctx context.Context, sc store.Scope, host string) (string, bool, error)
	HostKernelBuildsScoped(ctx context.Context, sc store.Scope, host string) ([]store.KernelBuild, error)
	HostPackagesScoped(ctx context.Context, sc store.Scope, host string) ([]inventory.Package, error)
	// Patch history of one host (history_host.go).
	HistoryHostInfo(ctx context.Context, sc store.Scope, name string) (store.HistHostInfo, error)
	// Parked hosts (hostpark.go).
	ParkedHostsScoped(ctx context.Context, sc store.Scope) ([]store.ParkedHost, error)
	ParkedHostScoped(ctx context.Context, sc store.Scope, name string) (store.ParkedHost, bool, error)
	ParkedByIDScoped(ctx context.Context, sc store.Scope, zabbixID string) (store.ParkedHost, bool, error)
	ParkedHistoryScoped(ctx context.Context, sc store.Scope, zabbixID string) ([]store.PurgeTarget, error)
	PurgeParkedHost(ctx context.Context, sc store.Scope, actor, zabbixID string) (map[string]int64, error)
	ParkHost(ctx context.Context, sc store.Scope, actor, name, reason string) error
	UnparkHost(ctx context.Context, sc store.Scope, actor, zabbixID string) error
	// Purge of a retired host (hostpurge.go).
	HostPurgeTarget(ctx context.Context, sc store.Scope, name string) (store.PurgeTarget, error)
	PurgeHost(ctx context.Context, sc store.Scope, actor string, want store.PurgeTarget) (map[string]int64, error)
	HistoryPkgChanges(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistPkgChanges, error)
	HistoryFindings(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistFindings, error)
	HistoryEvents(ctx context.Context, sc store.Scope, host string, from, to time.Time, l store.HistList) (store.HistEvents, error)
	HistoryHostCVE(ctx context.Context, sc store.Scope, host, vuln string) (*store.HistHostCVE, error)
	PackageInventoryScoped(ctx context.Context, sc store.Scope, f store.PackageFilter) (store.PackageInventory, error)
	HostActNowVulnsScoped(ctx context.Context, sc store.Scope, host string) (map[string]bool, error)
	PackageHostsScoped(ctx context.Context, sc store.Scope, kind, name, sortKey string, desc bool, limit, offset int) (store.PackageHostsPage, error)
	KEVLoadedScoped(ctx context.Context, sc store.Scope) (bool, error)
	UnmanagedFleetScoped(ctx context.Context, sc store.Scope, kind, query, sortKey string, desc bool, limit, offset, hostsMax int) (store.UnmanagedPage, error)
	CryptoLibrariesScoped(ctx context.Context, sc store.Scope, set *cryptolibs.Set, f store.CryptoLibFilter) (store.CryptoLibPage, error)
	CryptoLibraryUsersScoped(ctx context.Context, sc store.Scope, set *cryptolibs.Set, lib store.CryptoLibKey, f store.CryptoUsersFilter) (store.CryptoUsersPage, error)
	ListFirmware(ctx context.Context, sc store.Scope, f store.FirmwareFilter, so store.FirmwareSort, pg store.CryptoPage) (store.CryptoRowsPage[store.FirmwareRow], error)
	FirmwareCoverage(ctx context.Context, sc store.Scope) (store.FirmwareCover, error)
	FirmwareNotCovered(ctx context.Context, sc store.Scope, limit int) ([]store.FirmwareGapRow, error)
	FirmwareChanges(ctx context.Context, sc store.Scope, host string, limit int) ([]store.FirmwareChange, error)
	FirmwareHostDetail(ctx context.Context, sc store.Scope, host string) (store.FirmwareHost, []store.FirmwareRow, bool, error)
	FirmwareInUse(ctx context.Context, sc store.Scope) (bool, error)
	// Firmware CVE matching: reads, and the admin-scope writes (each with its audit entry).
	ListFirmwareModelsScoped(ctx context.Context, sc store.Scope) ([]store.FirmwareModel, error)
	FirmwareMatchCoverageScoped(ctx context.Context, sc store.Scope) (store.FirmwareCoverCounts, error)
	FirmwareHostMatchesScoped(ctx context.Context, sc store.Scope, host string) (map[string]store.FirmwareHostMatch, error)
	FirmwareModelFindingsScoped(ctx context.Context, sc store.Scope, tenant, kind, vendor, model string, limit int) ([]store.AssetFinding, error)
	ConfirmFirmwareModelScoped(ctx context.Context, sc store.Scope, actor string, in store.FirmwareModelInput) error
	RemoveFirmwareModelScoped(ctx context.Context, sc store.Scope, actor string, id int64) error
	OpenGroupsByPackageScoped(ctx context.Context, sc store.Scope, query string, names []string) (map[string]int, error)
	ContainerInventoryScoped(ctx context.Context, sc store.Scope, f store.ContainerFilter) (store.ContainerInventory, error)
	ContainerListScoped(ctx context.Context, sc store.Scope, f store.ContainerListFilter) (store.ContainerList, error)
	ImageDetailScoped(ctx context.Context, sc store.Scope, digest, sort string, desc bool, offset, limit int) (store.ImageDetail, error)
	SourcesScoped(ctx context.Context, sc store.Scope, f store.SourceFilter) (store.SourceList, error)
	SourceDetailScoped(ctx context.Context, sc store.Scope, origin, tab, sort string, desc bool, offset, limit int) (store.SourceDetail, error)
	// Patch history reads of the CVE timeline and day pages (history_cve.go).
	HistoryAsOf(ctx context.Context, sc store.Scope, q store.HistAsOfQuery) (*store.HistAsOf, error)
	HistoryCVE(ctx context.Context, sc store.Scope, vuln string, mode store.HistMode) (*store.HistCVE, error)
	ProposalsOfCVEScoped(ctx context.Context, sc store.Scope, vuln string) (int, error)
	HistoryCVEHostLives(ctx context.Context, sc store.Scope, vuln, sortKey string, desc bool, limit, offset int) ([]store.HistCVEHostRow, int, error)
	HistoryCVEContainerLives(ctx context.Context, sc store.Scope, vuln string, mode store.HistMode, sortKey string, desc bool, limit, offset int) ([]store.HistCVEContainerRow, int, error)
	HistoryDay(ctx context.Context, sc store.Scope, at time.Time) (*store.HistDay, error)
	// Fleet history pages (history_fleet.go).
	HistoryWeek(ctx context.Context, sc store.Scope, weekStart int64) (*store.HistWeek, error)
	HistoryWeekPackages(ctx context.Context, sc store.Scope, weekStart int64, l store.HistList) (store.HistWeekPkgs, error)
	HistoryTrends(ctx context.Context, sc store.Scope, from, to int64) (*store.HistTrends, error)
	// Breakdowns (history_break.go).
	HistorySevSeries(ctx context.Context, sc store.Scope, host string, from, to int64) ([]store.HistSevDay, error)
	HistoryRuleDays(ctx context.Context) ([]store.RuleDay, error)
	HistoryOpenCVEsOnDay(ctx context.Context, sc store.Scope, end int64, sortKey string, desc bool, limit, offset int) ([]store.HistOpenCVE, int, error)
	EnsureHistOpen(ctx context.Context, sc store.Scope, end int64) error
	HistoryHostOpenOnDay(ctx context.Context, sc store.Scope, host string, end, now int64, sortKey string, desc bool, limit, offset int) ([]store.HistLife, int, error)
	HistoryPackageLives(ctx context.Context, sc store.Scope, pkg, kind string, now int64, sortKey string, desc bool, limit, offset int) ([]store.HistLife, int, error)
	HistoryHostCoverage(ctx context.Context, sc store.Scope, host string, end int64) (store.HistState, string, error)
	HostAptScoped(ctx context.Context, sc store.Scope, host string) (*store.HostApt, error)
	HostOutOfDistroScoped(ctx context.Context, sc store.Scope, host string) ([]inventory.OutOfDistro, error)
	HostThirdPartyCoverageScoped(ctx context.Context, sc store.Scope, host string) (map[[2]string]store.ThirdPartyCoverage, error)
	InactiveKernelsScoped(ctx context.Context, sc store.Scope, host string) (map[[2]string]bool, error)
	HostContainerScoped(ctx context.Context, sc store.Scope, host string) (string, error)
	VerdictsOfScoped(ctx context.Context, sc store.Scope, fs []store.Finding) (map[store.VerdictKey]store.VendorVerdict, error)
	ListCombinedScoped(ctx context.Context, sc store.Scope, f store.CombinedFilter, limit int) (store.CombinedList, error)
	ListCVEPage(ctx context.Context, sc store.Scope, f store.CombinedFilter, spec store.CVESpec) (store.CVEGroupList, error)
	ListCVEPageStart(ctx context.Context, sc store.Scope, f store.CombinedFilter, spec store.CVESpec) (store.CVEGroupList, error)
	CVEAffectedPage(ctx context.Context, sc store.Scope, id string, spec store.CVEAffectedSpec) ([]store.CVEAffectedRow, int, error)
	CVEHeadScoped(ctx context.Context, sc store.Scope, id string) (store.CVEHead, error)
	ListFindingsPage(ctx context.Context, sc store.Scope, f store.CombinedFilter, offset, limit int) (store.CVEGroupList, store.CombinedList, error)
	MarkInferredFixes(ctx context.Context, sc store.Scope, rows []store.ListedFinding) error
	FillHostOSScoped(ctx context.Context, sc store.Scope, rows []store.ListedFinding) error
	ParkDays() int
	ListFindingsScoped(ctx context.Context, sc store.Scope, host, severity string, limit int) ([]store.Finding, int, error)
	ListApprovalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Approval, error)
	ListOpenProposalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Proposal, error)
	ListNonOpenProposalsPageScoped(ctx context.Context, sc store.Scope, limit, offset int) ([]store.Proposal, int, error)
	GetProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.Proposal, []store.ProposalEvent, bool, error)
	// Stored proposal ranking (proprank.RankStore): reads, except SaveProposalRanks and FinishRanking.
	RankState(ctx context.Context) (store.RankState, error)
	OpenProposalHosts(ctx context.Context) ([]string, error)
	ProposalsToRank(ctx context.Context, all bool, afterID int64, limit int) ([]store.RankInput, error)
	SaveProposalRanks(ctx context.Context, rs []store.ProposalRank, revs []int64) error
	FinishRanking(ctx context.Context, fp string, at time.Time) error
	RankedProposalsPageScoped(ctx context.Context, sc store.Scope, q store.RankQuery) ([]store.RankedProposal, int, error)
	RankedProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.RankedProposal, bool, error)
	ProposalsByIDScoped(ctx context.Context, sc store.Scope, ids []int64) (map[int64]store.Proposal, error)
	// Feedback on a proposal (MCP, docs/MCP.md): read only here, shown escaped.
	ListFeedbackScoped(ctx context.Context, sc store.Scope, proposalID int64, limit, offset int) ([]store.Feedback, int, error)
	CreateApprovalScoped(ctx context.Context, sc store.Scope, actor, host, template, paramsJSON string) (int64, error)
	CreateProposalApprovalScoped(ctx context.Context, sc store.Scope, actor string, proposalID int64, host, template, paramsJSON string) (int64, error)

	// Contextual assessment (assess.go). Writes take the admin scope.
	AssessmentViewImageScoped(ctx context.Context, sc store.Scope, host, image, vuln string) (store.AssessmentView, bool, error)
	BulkViewScoped(ctx context.Context, sc store.Scope, vuln string) (store.BulkView, error)
	AssessBulkScoped(ctx context.Context, sc store.Scope, actor string, in store.AssessInput, targets []store.AssessTarget) ([]store.Assessment, error)
	ListAssessedScoped(ctx context.Context, sc store.Scope, host string) ([]store.Finding, error)
	ListFindingsFilteredScoped(ctx context.Context, sc store.Scope, f store.FindingFilter, limit int) (store.FindingList, error)
	HostFactsScoped(ctx context.Context, sc store.Scope, host string) ([]store.Fact, error)
	AssessScoped(ctx context.Context, sc store.Scope, actor string, in store.AssessInput) (store.Assessment, error)
	// Repository mapping decisions (apprepo.go). The host must be in the scope and run the application.
	ConfirmAppRepo(ctx context.Context, sc store.Scope, actor, host, name, repo string) error
	RejectAppRepo(ctx context.Context, sc store.Scope, actor, host, name, repo string) error
	UnconfirmAppRepo(ctx context.Context, sc store.Scope, actor, host, name string) error
	// Main software (mainsw.go): reads, and the decisions of a global admin.
	HostMainSoftware(ctx context.Context, sc store.Scope, host string) (confirmed, candidates []store.MainSoftware, ok bool, err error)
	MainSoftwareScoped(ctx context.Context, sc store.Scope) ([]store.MainSoftware, error)
	MainSoftwarePending(ctx context.Context, sc store.Scope) ([]store.MainPending, error)
	ConfirmMainSoftware(ctx context.Context, sc store.Scope, actor, host, kind, ref, repo, version string) error
	UnconfirmMainSoftware(ctx context.Context, sc store.Scope, actor, host, kind, ref string) error
	SetFactScoped(ctx context.Context, sc store.Scope, actor, host, key, value string, days int) (bool, error)
	RevokeFactScoped(ctx context.Context, sc store.Scope, actor, host, key string) error
	// AI hints (part 2): read only, display only.
	SuggestionsScoped(ctx context.Context, sc store.Scope, host string) (map[string]*store.Suggestion, error)
}

// Options configures the Server.
type Options struct {
	Store *store.Store
	// ReadStore is an optional query_only read pool on the same database
	// (store.OpenReadPool): every page read uses it, so reads never wait for
	// the writer. nil = reads share Store.
	ReadStore   *store.Store
	Runner      *rollout.Runner
	Log         *slog.Logger
	AdminGroup  string
	ViewerGroup string
	// Tenants are the access groups of the [[tenant]] blocks (none = single
	// tenant: only the global groups count).
	Tenants      []TenantAccess
	PublicURL    string // optional, scheme://host used for the Origin check
	CookieSecure bool
	LogoutURL    string               // header "Log out" link; empty = /oauth2/sign_out
	VulnDB       func() vuln.DBStatus // nil = CVE matching disabled
	// RefreshMaxAge is how old the last successful inventory refresh may be
	// before the UI warns (0 = only a failed refresh warns).
	RefreshMaxAge time.Duration
	// Approvals registers the approve routes and shows the approve UI. False
	// (semaphore.enabled = false) is analysis-only: nothing can be started.
	Approvals bool
	// StartWait is how long an approve request waits for the Semaphore task start before it answers
	// with the redirect (0 = defaultStartWait).
	StartWait time.Duration
	// Assets shows the external assets list (assets_file is set).
	Assets bool
	// History shows the History nav entry (history.enabled). The history pages
	// stay reachable either way; without capture they show what was recorded.
	History bool
	// Crypto shows the cryptography pages, the nav entry and the cards (cryptography.enabled). Off: /cryptography answers 404.
	Crypto bool
	// Firmware shows the firmware page, the nav entry and the host card (firmware.enabled). Off: /firmware answers 404.
	Firmware bool
	// FirmwareMatch matches firmware to CVEs ([firmware] match_cves): the page /firmware/matching, the match on the host card.
	FirmwareMatch bool
	// SLA are the SLA limits in days (act-now, high, rest) of [sla]; nil = the clock is off and the UI
	// shows no overdue part.
	SLA *[store.SLATiers]int
	// CryptoLibs is the cryptography library list of /cryptography/libraries (nil = the built-in list).
	CryptoLibs *cryptolibs.Set
	// KnownRepos is the list of known third-party package repositories (nil = the built-in list).
	KnownRepos *knownrepo.Set
	// AssetsNVD says an NVD feed is configured (nvd.url); without it the NVD
	// part of every non-SaaS asset shows as missing.
	AssetsNVD bool
	// AssetsCSAF are the names of the configured CSAF providers.
	AssetsCSAF []string
	// AssetHosts maps the Zabbix host name named by an asset ([asset.zabbix] host) to the
	// asset id. The host list uses it to tell a Zabbix host without PatchSight items that
	// the assets file covers from one that it does not.
	AssetHosts map[string]string
	// SemaphoreURL is shown as a plain link in analysis-only mode ("" = none).
	SemaphoreURL string
	// Playbook answers "which reviewed Semaphore template fits this fix"
	// (docs/PLAYBOOK-CHECK.md); nil = no playbook lines on the proposal page.
	Playbook PlaybookAdvisor
	// PlaybookRepo suggests playbooks from the playbook repository
	// ([playbook_repo]); nil = feature off, no UI for it.
	PlaybookRepo PlaybookRepoAdvisor
	// UpdateCover answers "does the automatic update job cover this host"
	// (update_coverage); nil = feature off, no UI for it.
	UpdateCover UpdateCoverage
	// RepoDetect and UpdateCheck say that repository suggestions and update
	// notices are configured ([advisories]); the host page then explains them.
	RepoDetect, UpdateCheck bool
	// AssessExpiry is the default expiry shown on the assessment forms (the store
	// applies the same value); 0 = 90 days.
	AssessExpiry time.Duration
	// AISuggest shows the local AI's hints (probably not affected, questions) on
	// the assessment and host pages. False ([llm] disabled): the pages are what
	// they were before part 2.
	AISuggest bool
	// Rank supplies KEV, EPSS and exposure data to the proposal ranking (nil =
	// none: the order uses only the data PatchSight already has).
	Rank proprank.Source
	// RankStatus reports the state of the ranking data for the /proposals page
	// note (nil = no note).
	RankStatus func(context.Context) (exploit.Status, error)
	// RankBackground is the background ranking of the server. With it the pages
	// never compute proposal ranks: they read the stored ranks and wake it. nil =
	// a page brings the stored ranks up to date itself (tests).
	RankBackground *proprank.Refresher
}

// UpdateCoverage is *updatecover.Checker. Verdict never does I/O.
type UpdateCoverage interface {
	Verdict(updatecover.HostID) updatecover.Verdict
}

// PlaybookAdvisor is *playbook.Checker.
type PlaybookAdvisor interface {
	Advise(fixes ...string) playbook.Advice
}

// Server serves the UI.
type Server struct {
	limits       *reqLimits
	histOpen     histOpenBuilds
	store        webStore
	tenants      []TenantAccess
	runner       *rollout.Runner
	log          *slog.Logger
	adminGroup   string
	viewerGroup  string
	publicOrigin string
	cookieSecure bool
	changelog    []wnVersion // CHANGELOG.md of this build, parsed
	logoutURL    string
	vulnDB       func() vuln.DBStatus
	refreshMax   time.Duration
	started      time.Time // process start, for the never-refreshed case
	approvals    bool
	// startWait is how long an approve request waits for the Semaphore task start (see approve).
	startWait     time.Duration
	assets        bool
	history       bool
	crypto        bool
	firmware      bool
	firmwareMatch bool
	sla           *[store.SLATiers]int
	cryptoLibs    *cryptolibs.Set
	knownRepos    *knownrepo.Set
	assetsNVD     bool
	assetsCSAF    map[string]bool
	assetHosts    map[string]string
	semaphoreURL  string
	playbook      PlaybookAdvisor
	playbookRepo  PlaybookRepoAdvisor
	updateCover   UpdateCoverage
	assessExpiry  time.Duration
	repoDetect    bool
	updateCheck   bool
	aiSuggest     bool
	rank          proprank.Source
	rankStatus    func(context.Context) (exploit.Status, error)
	rankBG        *proprank.Refresher
	csrfKey       []byte
	pages         map[string]*template.Template
	static        http.Handler
}

// defaultStartWait is how long an approve request waits for the task start (see approve).
const defaultStartWait = time.Second

// New builds a Server.
func New(o Options) (*Server, error) {
	if o.Store == nil || o.Runner == nil || o.Log == nil || o.AdminGroup == "" || o.ViewerGroup == "" {
		return nil, errors.New("web: missing option")
	}
	s := &Server{
		store: o.Store, tenants: o.Tenants, runner: o.Runner, log: o.Log,
		adminGroup: o.AdminGroup, viewerGroup: o.ViewerGroup,
		cookieSecure: o.CookieSecure, logoutURL: cmp.Or(o.LogoutURL, "/oauth2/sign_out"), vulnDB: o.VulnDB, refreshMax: o.RefreshMaxAge, started: time.Now(), csrfKey: newKey(32), changelog: loadChangelog(),
		assets: o.Assets, history: o.History, crypto: o.Crypto, firmware: o.Firmware, firmwareMatch: o.Firmware && o.FirmwareMatch, sla: o.SLA, cryptoLibs: cmp.Or(o.CryptoLibs, cryptolibs.Default()), knownRepos: cmp.Or(o.KnownRepos, knownrepo.Default()), assetsNVD: o.AssetsNVD, assetsCSAF: nameSet(o.AssetsCSAF), assetHosts: o.AssetHosts, approvals: o.Approvals, startWait: cmp.Or(o.StartWait, defaultStartWait), semaphoreURL: o.SemaphoreURL, playbook: o.Playbook, playbookRepo: o.PlaybookRepo, updateCover: o.UpdateCover, assessExpiry: o.AssessExpiry,
		repoDetect: o.RepoDetect, updateCheck: o.UpdateCheck, aiSuggest: o.AISuggest, rank: o.Rank, rankStatus: o.RankStatus, rankBG: o.RankBackground, pages: map[string]*template.Template{},
	}
	if o.ReadStore != nil {
		s.store = splitStore{webStore: o.Store, r: o.ReadStore}
		s.limits = newReqLimits(o.ReadStore.PoolWait)
	} else {
		s.limits = newReqLimits(o.Store.PoolWait)
	}
	if o.PublicURL != "" {
		u, err := url.Parse(o.PublicURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, errors.New("web: invalid public_url")
		}
		s.publicOrigin = u.Scheme + "://" + u.Host
	}
	for _, name := range []string{"start", "hosts", "host", "host_parked", "approvals", "vulns", "cve", "proposals", "proposal", "assess", "assess_bulk", "assets", "asset", "confirmations", "confirmation", "confirm_unmanaged", "packages", "package", "crypto_libs", "crypto_lib", "crypto", "crypto_endpoint", "firmware", "firmware_matching", "containers", "image", "fix", "overdue", "unmanaged", "modules", "module", "appupdates", "sources", "source", "host_vulns", "host_software", "host_containers", "host_facts", "history_host", "history_day", "history_changes", "history_trends", "history_overview", "whats_new", "error"} {
		t, err := template.New(name).Funcs(template.FuncMap{"lower": strings.ToLower, "planctx": planctx, "pathesc": url.PathEscape, "deref": func(b *bool) bool { return *b }, "rolloutfix": store.RolloutFix, "langinv": func(state, at string) langInventory { return langInventoryOf(state, at, time.Now()) }, "sub": func(a, b int) int { return a - b }, "add": func(a, b int) int { return a + b }, "mul": func(a, b int) int { return a * b }, "ts": tsLabel, "label": uiLabel, "pstate": proposalStateLabel, "shortdigest": shortDigest, "isdigest": imageDigestRE.MatchString, "wbr": wbr, "refsOf": refsOf, "ctrrow": ctrrow, "mod": func(a, b int) int { return a % b }, "min": func(a, b int) int { return min(a, b) },
			"pct": func(f float64) string { return strconv.FormatFloat(f*100, 'f', 1, 64) + "%" },
			// limittext: the fixed sentence for a scan limit code (never text from Trivy)
			"limittext":  store.LimitText,
			"itemname":   itemName,
			"cutreasons": cutTexts,
			"gaptext":    inventory.ContainerGapText,
			"gapstep":    inventory.ContainerGapStep,
			"rootless":   rootlessContainer,
			"thousands":  thousands,
			// impactlabel: the fixed UI text of an impact class
			"impactlabel": store.ImpactLabel,
			// tierlabel: the fixed UI text of a priority tier
			"tierlabel": store.TierLabel,
			"sevname": func(rank int) string {
				if rank >= 0 && rank < 4 {
					return [4]string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}[rank]
				}
				return "UNKNOWN"
			},
			// vendorlabel: the fixed UI text of a vendor verdict
			"vendorlabel": store.VerdictLabel,
			// vexlabel: the fixed UI text of a maintainer VEX status
			"vexlabel": store.VexStatusLabel,
			// ghurl: only https://github.com/ links are rendered as links (advisory URLs are untrusted data)
			"ghurl": func(u string) bool { return strings.HasPrefix(u, "https://github.com/") },
			// ghrepo: only a valid owner/name is rendered as a GitHub link
			"ghrepo": advisory.ValidRepo,
			// appupdate: the update notice of an application (not a finding); suggestsource: fixed label
			"appupdate": appUpdate, "confof": confOf, "confirmurl": confirmURL, "confpath": confPath, "suggestsource": suggestSource,
			"targetvalue": targetValue}).ParseFS(templatesFS, "templates/layout.html", "templates/pager.html", "templates/history_common.html", "templates/host_common.html", "templates/tabs_common.html", "templates/updinfo.html", "templates/dialog.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		s.pages[name] = t
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	s.static = http.StripPrefix("/static/", http.FileServerFS(sub))
	return s, nil
}

// Handler returns the full HTTP handler: security headers around the route table.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, rt := range s.Routes() {
		pattern := rt.Method + " " + rt.Path
		rt.Handler = s.limited(rt.Handler)
		h := s.guard(rt)
		if RouteWrap != nil {
			h = RouteWrap(pattern, h)
		}
		mux.Handle(pattern, h)
	}
	return securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" { // no route: the mux's plain 404/405 becomes a dialog
			w = &notFoundSniffer{ResponseWriter: w, s: s, r: r}
		}
		mux.ServeHTTP(w, r)
	}))
}

// HTTPServer wraps a handler in an http.Server with conservative timeouts.
func HTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", globalCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: with no-referrer a browser sends
		// "Origin: null" on every form POST (Fetch spec), so originOK refused
		// every form. same-origin still sends nothing to other sites.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

const rejectedText = "The form expired or came from another site. Go back, reload the page and try again."

// guard applies, in order: identity (401), role (403), and for non-GET
// requests the Origin check and CSRF token (403). The handler runs last.
func (s *Server) guard(rt Route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := identityFromHeaders(r)
		if !ok {
			s.deny(w, r, http.StatusUnauthorized, "Sign-in required", "You are not signed in, or your sign-in expired. Sign in and try again.", askAdmin)
			return
		}
		// The role check uses the highest role the user has anywhere (global or
		// in any tenant). A handler that touches a host or proposal checks the
		// role for that object's tenant itself.
		sc := s.scopeOf(id)
		if sc.Empty() {
			s.log.Warn("forbidden: no group grants access", "user", id.Name, "method", r.Method, "path", r.URL.Path, "groups", id.Groups, "needs_one_of", s.viewerGroups())
			s.deny(w, r, http.StatusForbidden, "No access", s.noAccessText(), "")
			return
		}
		sess := s.session(w, r, id)
		pc := &pageCtx{ResponseWriter: w, back: s.backLink(r), theme: themeValue(r), palette: paletteValue(r), skin: skinValue(r), get: rt.Method == http.MethodGet, next: r.URL.RequestURI(), done: doneKey(r)}
		if c, err := r.Cookie(wnSeenCookie); err == nil {
			pc.wnSeen, pc.wnHas = c.Value, true
		}
		w = pc
		if sc.Max() < rt.Role || rt.Role == RoleNone {
			s.log.Warn("forbidden", "user", id.Name, "method", r.Method, "path", r.URL.Path)
			msg := "This page needs the " + rt.Role.String() + " role. Your highest role is " + sc.Max().String() + "."
			if rt.Role == RoleNone {
				msg = "This page is not available."
			}
			s.failTitled(w, sess, http.StatusForbidden, "Permission needed", msg)
			return
		}
		if rt.Method == http.MethodGet {
			markPhoneRequest(w, r)
		}
		if rt.Method != http.MethodGet {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
			if !s.originOK(r) {
				s.log.Warn("origin check failed", "user", id.Name, "path", r.URL.Path)
				s.failTitled(w, sess, http.StatusForbidden, "Request rejected", rejectedText)
				return
			}
			if err := r.ParseForm(); err != nil {
				s.failTitled(w, sess, http.StatusBadRequest, "Request rejected", "The form could not be read. Reload the page and try again.")
				return
			}
			if !csrfOK(r.PostFormValue("csrf_token"), sess.CSRF) {
				s.log.Warn("csrf check failed", "user", id.Name, "path", r.URL.Path)
				s.failTitled(w, sess, http.StatusForbidden, "Request rejected", rejectedText)
				return
			}
		}
		s.log.Info("request", "user", id.Name, "method", r.Method, "path", r.URL.Path)
		rt.Handler(w, r, sess)
	})
}

// pageCtxOf finds the pageCtx under any writers that wrap it (the request limit writer, for one).
func pageCtxOf(w http.ResponseWriter) *pageCtx {
	for w != nil {
		if p, ok := w.(*pageCtx); ok {
			return p
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}

// render executes a page into a buffer first so errors never produce half a page.
func (s *Server) render(w http.ResponseWriter, status int, page string, data pageData) {
	data.Nav = navFor(page)
	if data.Crumbs == nil {
		data.Crumbs = autoCrumbs(page, data)
	}
	data.CrumbGroup = crumbGroup(data.Crumbs)
	if p := pageCtxOf(w); p != nil {
		data.Theme = p.theme
		data.Palette = p.palette
		data.Skin = p.skin
		if page != "error" {
			data.Done = doneNotices[p.done]
		}
		if page != "whats_new" && page != "error" {
			s.updateBar(w, p, &data)
		}
	}
	data.KillSwitch = s.approvals && s.runner.KillSwitchActive()
	data.ApprovalsOn = s.approvals
	data.AssetsOn = s.assets
	data.HistoryOn = s.history
	data.CryptoOn = s.crypto
	data.FirmwareOn = s.firmware
	data.UpdatesOn = s.updateCheck
	data.SLAOn = s.sla != nil
	data.FirmwareMatchOn = s.firmwareMatch
	data.AuditUnkeyed = !s.store.AuditKeyed()
	data.AuditFailed = !s.store.AuditVerifiedOK()
	if data.global {
		if n, since, err := s.store.StaleContainerHosts(context.Background()); err == nil && n > 0 {
			data.StaleContainerHosts, data.StaleContainersSince = n, tsLabel(since)
		}
	}
	for _, p := range s.store.CheckProblems() {
		data.CheckProblems = append(data.CheckProblems, checkProblemView(p))
	}
	data.RefreshProblem, data.RefreshZeroHosts, data.SkippedHosts, data.SkippedHostIDs, data.UnassignedHosts, data.AmbiguousHosts = s.refreshBanner(data.global)
	if !s.approvals {
		data.SemaphoreURL = s.semaphoreURL
	}
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, "layout", data); err != nil {
		s.log.Error("render", "page", page, "err", err)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", deniedCSP)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, deniedFallback)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func nameSet(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, n := range l {
		m[n] = true
	}
	return m
}

// navFor maps a page template to the nav entry that is highlighted.
func navFor(page string) string {
	switch page {
	case "hosts", "host", "host_parked", "confirmations", "confirmation", "confirm_unmanaged", "host_vulns", "host_software", "host_containers", "host_facts", "history_host":
		return "hosts"
	case "history_day", "history_changes", "history_trends", "history_overview":
		return "history"
	case "vulns", "cve", "assess", "assess_bulk":
		return "vulns"
	case "proposals", "proposal":
		return "proposals"
	case "asset":
		return "assets"
	case "source":
		return "sources"
	case "image":
		return "containers"
	case "overdue", "fix":
		return "fix"
	case "package":
		return "packages"
	case "crypto", "crypto_endpoint", "crypto_libs", "crypto_lib":
		return "crypto"
	case "approvals":
		return "proposals"
	case "firmware_matching":
		return "firmware"
	case "module":
		return "modules"
	case "start", "packages", "containers", "sources", "assets", "firmware", "unmanaged", "modules", "appupdates":
		return page
	}
	return ""
}

// tsLabel shows an RFC 3339 timestamp as "2006-01-02 15:04 UTC"; anything that
// does not parse is returned unchanged. Display only: sort keys stay raw.
func tsLabel(s string) string {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("2006-01-02 15:04") + " UTC"
		}
	}
	return s
}

var digestRE = regexp.MustCompile(`sha256:[0-9a-fA-F]{16,}`)

// shortDigest shortens every sha256 digest in s to its first 12 hex digits plus
// an ellipsis; the full value belongs in a title attribute.
// wbr escapes s and allows a line break after "/", ":" and "@", so long image
// references wrap instead of widening the page.
func wbr(s string) template.HTML {
	var b strings.Builder
	for _, r := range s {
		b.WriteString(template.HTMLEscapeString(string(r)))
		if r == '/' || r == ':' || r == '@' {
			b.WriteString("<wbr>")
		}
	}
	return template.HTML(b.String()) // #nosec G203 -- every rune is escaped above; only <wbr> is added
}

func shortDigest(s string) string {
	return digestRE.ReplaceAllStringFunc(s, func(d string) string {
		if len(d) <= len("sha256:")+12 {
			return d
		}
		return d[:len("sha256:")+12] + "\u2026"
	})
}

// ctrRow is one image reference row of the /containers table with its image group.
type ctrRow struct {
	Image store.ContainerImage
	Ref   store.ContainerImageRef
	First bool
}

func ctrrow(img store.ContainerImage, i int, r store.ContainerImageRef) ctrRow {
	return ctrRow{Image: img, Ref: r, First: i == 0}
}

// refsOf is refs[from:to] (to <= 0 = to the end), clamped.
func refsOf(refs []store.ContainerImageRef, from, to int) []store.ContainerImageRef {
	if to <= 0 || to > len(refs) {
		to = len(refs)
	}
	if from > to {
		from = to
	}
	return refs[from:to]
}

// proposalStateLabel is the UI text of a proposal state. The stored value
// (API, MCP, status JSON) stays unchanged.
func proposalStateLabel(state string) string {
	switch state {
	case store.StateOpen:
		return "fix needs testing"
	case store.StateVerifiedFixed:
		return "possible fix verified"
	}
	return state
}
