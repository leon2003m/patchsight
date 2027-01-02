package web

import (
	"context"
	"fmt"
	"time"

	"patchsight/internal/cryptolibs"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// splitStore sends every read to the query_only read pool (several connections,
// never blocked by the writer) and every write to the embedded writer store.
// Methods not overridden here are writes and stay on the writer.
type splitStore struct {
	webStore // writer
	r        webStore
}

func (s splitStore) RefreshState(ctx context.Context) (store.RefreshState, error) {
	return s.r.RefreshState(ctx)
}

func (s splitStore) ListHostsScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error) {
	return s.r.ListHostsScoped(ctx, sc)
}

func (s splitStore) OverviewScoped(ctx context.Context, sc store.Scope) (store.Overview, error) {
	return s.r.OverviewScoped(ctx, sc)
}

func (s splitStore) ListHostNamesScoped(ctx context.Context, sc store.Scope) ([]store.HostSummary, error) {
	return s.r.ListHostNamesScoped(ctx, sc)
}

func (s splitStore) HostsPageScoped(ctx context.Context, sc store.Scope) (store.HostsPage, error) {
	return s.r.HostsPageScoped(ctx, sc)
}

func (s splitStore) StartPageScoped(ctx context.Context, sc store.Scope) (store.StartPage, error) {
	return s.r.StartPageScoped(ctx, sc)
}

func (s splitStore) OverdueScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, limit int) (store.Overdue, error) {
	return s.r.OverdueScoped(ctx, sc, days, limit)
}

func (s splitStore) OverdueImagesScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int) (store.Overdue, error) {
	return s.r.OverdueImagesScoped(ctx, sc, days)
}

func (s splitStore) OverdueListScoped(ctx context.Context, sc store.Scope, days [store.SLATiers]int, f store.OverdueFilter) ([]store.OverdueRow, error) {
	return s.r.OverdueListScoped(ctx, sc, days, f)
}

func (s splitStore) HostOverdue(ctx context.Context, sc store.Scope, host string, days [store.SLATiers]int) (store.Overdue, error) {
	return s.r.HostOverdue(ctx, sc, host, days)
}

func (s splitStore) HostOverdueImages(ctx context.Context, sc store.Scope, host string, days [store.SLATiers]int) (store.Overdue, error) {
	return s.r.HostOverdueImages(ctx, sc, host, days)
}

func (s splitStore) ImageOverdue(ctx context.Context, sc store.Scope, digest string, days [store.SLATiers]int) (store.Overdue, error) {
	return s.r.ImageOverdue(ctx, sc, digest, days)
}

func (s splitStore) ListAssetsScoped(ctx context.Context, sc store.Scope) ([]store.AssetRow, error) {
	return s.r.ListAssetsScoped(ctx, sc)
}

func (s splitStore) ListAssetFindingsScoped(ctx context.Context, sc store.Scope) ([]store.AssetFinding, error) {
	return s.r.ListAssetFindingsScoped(ctx, sc)
}

func (s splitStore) AssetFeedStates(ctx context.Context, sc store.Scope) (map[string]store.FeedState, error) {
	return s.r.AssetFeedStates(ctx, sc)
}

func (s splitStore) GetAssetScoped(ctx context.Context, sc store.Scope, id string) (store.AssetRow, bool, error) {
	return s.r.GetAssetScoped(ctx, sc, id)
}

func (s splitStore) LatestAssetReviewsScoped(ctx context.Context, sc store.Scope) ([]store.AssetReview, error) {
	return s.r.LatestAssetReviewsScoped(ctx, sc)
}

func (s splitStore) AssetReviewHistoryScoped(ctx context.Context, sc store.Scope, assetID string, limit int) ([]store.AssetReview, error) {
	return s.r.AssetReviewHistoryScoped(ctx, sc, assetID, limit)
}

func (s splitStore) HostUnmanagedConfirmationsScoped(ctx context.Context, sc store.Scope, host string) ([]store.UnmanagedConfirmation, error) {
	return s.r.HostUnmanagedConfirmationsScoped(ctx, sc, host)
}

func (s splitStore) ListUnmanagedConfirmationsScoped(ctx context.Context, sc store.Scope) ([]store.UnmanagedConfirmation, error) {
	return s.r.ListUnmanagedConfirmationsScoped(ctx, sc)
}

func (s splitStore) GetUnmanagedConfirmationScoped(ctx context.Context, sc store.Scope, id int64) (store.UnmanagedConfirmation, bool, error) {
	return s.r.GetUnmanagedConfirmationScoped(ctx, sc, id)
}

func (s splitStore) ConfirmationCollisionsOfScoped(ctx context.Context, sc store.Scope, c store.UnmanagedConfirmation) ([]string, error) {
	return s.r.ConfirmationCollisionsOfScoped(ctx, sc, c)
}

func (s splitStore) FindingsOfAssetScoped(ctx context.Context, sc store.Scope, assetID string) ([]store.AssetFinding, error) {
	return s.r.FindingsOfAssetScoped(ctx, sc, assetID)
}

func (s splitStore) GetHostScoped(ctx context.Context, sc store.Scope, name string) (store.HostDetail, bool, error) {
	return s.r.GetHostScoped(ctx, sc, name)
}

func (s splitStore) HostExistsScoped(ctx context.Context, sc store.Scope, name string) (bool, error) {
	return s.r.HostExistsScoped(ctx, sc, name)
}

func (s splitStore) HostTenantScoped(ctx context.Context, sc store.Scope, host string) (string, bool, error) {
	return s.r.HostTenantScoped(ctx, sc, host)
}

func (s splitStore) HostKernelBuildsScoped(ctx context.Context, sc store.Scope, host string) ([]store.KernelBuild, error) {
	return s.r.HostKernelBuildsScoped(ctx, sc, host)
}

func (s splitStore) HostPackagesScoped(ctx context.Context, sc store.Scope, host string) ([]inventory.Package, error) {
	return s.r.HostPackagesScoped(ctx, sc, host)
}

func (s splitStore) PackageInventoryScoped(ctx context.Context, sc store.Scope, f store.PackageFilter) (store.PackageInventory, error) {
	return s.r.PackageInventoryScoped(ctx, sc, f)
}

func (s splitStore) HostActNowVulnsScoped(ctx context.Context, sc store.Scope, host string) (map[string]bool, error) {
	return s.r.HostActNowVulnsScoped(ctx, sc, host)
}

func (s splitStore) CryptoLibrariesScoped(ctx context.Context, sc store.Scope, set *cryptolibs.Set, f store.CryptoLibFilter) (store.CryptoLibPage, error) {
	return s.r.CryptoLibrariesScoped(ctx, sc, set, f)
}

func (s splitStore) CryptoLibraryUsersScoped(ctx context.Context, sc store.Scope, set *cryptolibs.Set, lib store.CryptoLibKey, f store.CryptoUsersFilter) (store.CryptoUsersPage, error) {
	return s.r.CryptoLibraryUsersScoped(ctx, sc, set, lib, f)
}

func (s splitStore) KEVLoadedScoped(ctx context.Context, sc store.Scope) (bool, error) {
	return s.r.KEVLoadedScoped(ctx, sc)
}

func (s splitStore) UnmanagedFleetScoped(ctx context.Context, sc store.Scope, kind, query, sortKey string, desc bool, limit, offset, hostsMax int) (store.UnmanagedPage, error) {
	return s.r.UnmanagedFleetScoped(ctx, sc, kind, query, sortKey, desc, limit, offset, hostsMax)
}

func (s splitStore) PackageHostsScoped(ctx context.Context, sc store.Scope, kind, name, sortKey string, desc bool, limit, offset int) (store.PackageHostsPage, error) {
	return s.r.PackageHostsScoped(ctx, sc, kind, name, sortKey, desc, limit, offset)
}

func (s splitStore) OpenGroupsByPackageScoped(ctx context.Context, sc store.Scope, query string, names []string) (map[string]int, error) {
	return s.r.OpenGroupsByPackageScoped(ctx, sc, query, names)
}

func (s splitStore) ContainerInventoryScoped(ctx context.Context, sc store.Scope, f store.ContainerFilter) (store.ContainerInventory, error) {
	return s.r.ContainerInventoryScoped(ctx, sc, f)
}

func (s splitStore) ContainerListScoped(ctx context.Context, sc store.Scope, f store.ContainerListFilter) (store.ContainerList, error) {
	return s.r.ContainerListScoped(ctx, sc, f)
}

func (s splitStore) ImageDetailScoped(ctx context.Context, sc store.Scope, digest, sort string, desc bool, offset, limit int) (store.ImageDetail, error) {
	return s.r.ImageDetailScoped(ctx, sc, digest, sort, desc, offset, limit)
}

func (s splitStore) SourcesScoped(ctx context.Context, sc store.Scope, f store.SourceFilter) (store.SourceList, error) {
	return s.r.SourcesScoped(ctx, sc, f)
}

func (s splitStore) SourceDetailScoped(ctx context.Context, sc store.Scope, origin, tab, sort string, desc bool, offset, limit int) (store.SourceDetail, error) {
	return s.r.SourceDetailScoped(ctx, sc, origin, tab, sort, desc, offset, limit)
}

func (s splitStore) HostAptScoped(ctx context.Context, sc store.Scope, host string) (*store.HostApt, error) {
	return s.r.HostAptScoped(ctx, sc, host)
}

func (s splitStore) InactiveKernelsScoped(ctx context.Context, sc store.Scope, host string) (map[[2]string]bool, error) {
	return s.r.InactiveKernelsScoped(ctx, sc, host)
}

func (s splitStore) HostContainerScoped(ctx context.Context, sc store.Scope, host string) (string, error) {
	return s.r.HostContainerScoped(ctx, sc, host)
}

func (s splitStore) ListCombinedScoped(ctx context.Context, sc store.Scope, f store.CombinedFilter, limit int) (store.CombinedList, error) {
	return s.r.ListCombinedScoped(ctx, sc, f, limit)
}

func (s splitStore) ListCVEPageStart(ctx context.Context, sc store.Scope, f store.CombinedFilter, spec store.CVESpec) (store.CVEGroupList, error) {
	return s.r.ListCVEPageStart(ctx, sc, f, spec)
}

func (s splitStore) CVEHeadScoped(ctx context.Context, sc store.Scope, id string) (store.CVEHead, error) {
	return s.r.CVEHeadScoped(ctx, sc, id)
}

func (s splitStore) CVEAffectedPage(ctx context.Context, sc store.Scope, id string, spec store.CVEAffectedSpec) ([]store.CVEAffectedRow, int, error) {
	return s.r.CVEAffectedPage(ctx, sc, id, spec)
}

func (s splitStore) ListCVEPage(ctx context.Context, sc store.Scope, f store.CombinedFilter, spec store.CVESpec) (store.CVEGroupList, error) {
	return s.r.ListCVEPage(ctx, sc, f, spec)
}

func (s splitStore) FillHostOSScoped(ctx context.Context, sc store.Scope, rows []store.ListedFinding) error {
	return s.r.FillHostOSScoped(ctx, sc, rows)
}

func (s splitStore) MarkInferredFixes(ctx context.Context, sc store.Scope, rows []store.ListedFinding) error {
	return s.r.MarkInferredFixes(ctx, sc, rows)
}

func (s splitStore) ListFindingsPage(ctx context.Context, sc store.Scope, f store.CombinedFilter, offset, limit int) (store.CVEGroupList, store.CombinedList, error) {
	return s.r.ListFindingsPage(ctx, sc, f, offset, limit)
}

func (s splitStore) ListFindingsScoped(ctx context.Context, sc store.Scope, host, severity string, limit int) ([]store.Finding, int, error) {
	return s.r.ListFindingsScoped(ctx, sc, host, severity, limit)
}

func (s splitStore) ListApprovalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Approval, error) {
	return s.r.ListApprovalsScoped(ctx, sc, limit)
}

func (s splitStore) ListOpenProposalsScoped(ctx context.Context, sc store.Scope, limit int) ([]store.Proposal, error) {
	return s.r.ListOpenProposalsScoped(ctx, sc, limit)
}

func (s splitStore) ListNonOpenProposalsPageScoped(ctx context.Context, sc store.Scope, limit, offset int) ([]store.Proposal, int, error) {
	return s.r.ListNonOpenProposalsPageScoped(ctx, sc, limit, offset)
}

func (s splitStore) RankState(ctx context.Context) (store.RankState, error) {
	return s.r.RankState(ctx)
}

func (s splitStore) OpenProposalHosts(ctx context.Context) ([]string, error) {
	return s.r.OpenProposalHosts(ctx)
}

func (s splitStore) ProposalsToRank(ctx context.Context, all bool, afterID int64, limit int) ([]store.RankInput, error) {
	return s.r.ProposalsToRank(ctx, all, afterID, limit)
}

func (s splitStore) RankedProposalsPageScoped(ctx context.Context, sc store.Scope, q store.RankQuery) ([]store.RankedProposal, int, error) {
	return s.r.RankedProposalsPageScoped(ctx, sc, q)
}

func (s splitStore) RankedProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.RankedProposal, bool, error) {
	return s.r.RankedProposalScoped(ctx, sc, id)
}

func (s splitStore) ProposalsByIDScoped(ctx context.Context, sc store.Scope, ids []int64) (map[int64]store.Proposal, error) {
	return s.r.ProposalsByIDScoped(ctx, sc, ids)
}

func (s splitStore) GetProposalScoped(ctx context.Context, sc store.Scope, id int64) (store.Proposal, []store.ProposalEvent, bool, error) {
	return s.r.GetProposalScoped(ctx, sc, id)
}

func (s splitStore) ListFeedbackScoped(ctx context.Context, sc store.Scope, proposalID int64, limit, offset int) ([]store.Feedback, int, error) {
	return s.r.ListFeedbackScoped(ctx, sc, proposalID, limit, offset)
}

func (s splitStore) AssessmentViewImageScoped(ctx context.Context, sc store.Scope, host, image, vuln string) (store.AssessmentView, bool, error) {
	return s.r.AssessmentViewImageScoped(ctx, sc, host, image, vuln)
}

func (s splitStore) BulkViewScoped(ctx context.Context, sc store.Scope, vuln string) (store.BulkView, error) {
	return s.r.BulkViewScoped(ctx, sc, vuln)
}

func (s splitStore) ListFindingsFilteredScoped(ctx context.Context, sc store.Scope, f store.FindingFilter, limit int) (store.FindingList, error) {
	return s.r.ListFindingsFilteredScoped(ctx, sc, f, limit)
}

func (s splitStore) ListAssessedScoped(ctx context.Context, sc store.Scope, host string) ([]store.Finding, error) {
	return s.r.ListAssessedScoped(ctx, sc, host)
}

func (s splitStore) HostFactsScoped(ctx context.Context, sc store.Scope, host string) ([]store.Fact, error) {
	return s.r.HostFactsScoped(ctx, sc, host)
}

func (s splitStore) SuggestionsScoped(ctx context.Context, sc store.Scope, host string) (map[string]*store.Suggestion, error) {
	return s.r.SuggestionsScoped(ctx, sc, host)
}

// HostApts and HostVirtContainers are optional interfaces that proprank
// discovers by type assertion on the store (AptLister, ContainerLister); they
// are reads and must be forwarded or the proposal pages lose their fix details.
func (s splitStore) HostApts(ctx context.Context, hosts []string) (map[string]*store.HostApt, error) {
	reader, ok := s.r.(interface {
		HostApts(context.Context, []string) (map[string]*store.HostApt, error)
	})
	if !ok {
		return nil, fmt.Errorf("split store: read source does not support HostApts")
	}
	return reader.HostApts(ctx, hosts)
}

func (s splitStore) HostVirtContainers(ctx context.Context, hosts []string) (map[string]string, error) {
	reader, ok := s.r.(interface {
		HostVirtContainers(context.Context, []string) (map[string]string, error)
	})
	if !ok {
		return nil, fmt.Errorf("split store: read source does not support HostVirtContainers")
	}
	return reader.HostVirtContainers(ctx, hosts)
}

func (s splitStore) VerdictsOfScoped(ctx context.Context, sc store.Scope, fs []store.Finding) (map[store.VerdictKey]store.VendorVerdict, error) {
	return s.r.VerdictsOfScoped(ctx, sc, fs)
}

func (s splitStore) HistoryAsOf(ctx context.Context, sc store.Scope, q store.HistAsOfQuery) (*store.HistAsOf, error) {
	return s.r.HistoryAsOf(ctx, sc, q)
}

func (s splitStore) HistoryCVE(ctx context.Context, sc store.Scope, vuln string, mode store.HistMode) (*store.HistCVE, error) {
	return s.r.HistoryCVE(ctx, sc, vuln, mode)
}

func (s splitStore) ProposalsOfCVEScoped(ctx context.Context, sc store.Scope, vuln string) (int, error) {
	return s.r.ProposalsOfCVEScoped(ctx, sc, vuln)
}

func (s splitStore) HistoryCVEHostLives(ctx context.Context, sc store.Scope, vuln, sortKey string, desc bool, limit, offset int) ([]store.HistCVEHostRow, int, error) {
	return s.r.HistoryCVEHostLives(ctx, sc, vuln, sortKey, desc, limit, offset)
}

func (s splitStore) HistoryCVEContainerLives(ctx context.Context, sc store.Scope, vuln string, mode store.HistMode, sortKey string, desc bool, limit, offset int) ([]store.HistCVEContainerRow, int, error) {
	return s.r.HistoryCVEContainerLives(ctx, sc, vuln, mode, sortKey, desc, limit, offset)
}

func (s splitStore) HistoryDay(ctx context.Context, sc store.Scope, at time.Time) (*store.HistDay, error) {
	return s.r.HistoryDay(ctx, sc, at)
}

func (s splitStore) HistoryWeek(ctx context.Context, sc store.Scope, weekStart int64) (*store.HistWeek, error) {
	return s.r.HistoryWeek(ctx, sc, weekStart)
}

func (s splitStore) HistoryWeekPackages(ctx context.Context, sc store.Scope, weekStart int64, l store.HistList) (store.HistWeekPkgs, error) {
	return s.r.HistoryWeekPackages(ctx, sc, weekStart, l)
}

func (s splitStore) HistoryTrends(ctx context.Context, sc store.Scope, from, to int64) (*store.HistTrends, error) {
	return s.r.HistoryTrends(ctx, sc, from, to)
}

func (s splitStore) StaleContainerHosts(ctx context.Context) (int, string, error) {
	return s.r.StaleContainerHosts(ctx)
}

func (s splitStore) CheckProblems() []store.CheckProblem { return s.r.CheckProblems() }

func (s splitStore) HistoryRuleDays(ctx context.Context) ([]store.RuleDay, error) {
	return s.r.HistoryRuleDays(ctx)
}

func (s splitStore) HistorySevSeries(ctx context.Context, sc store.Scope, host string, from, to int64) ([]store.HistSevDay, error) {
	return s.r.HistorySevSeries(ctx, sc, host, from, to)
}

func (s splitStore) HistoryOpenCVEsOnDay(ctx context.Context, sc store.Scope, end int64, sortKey string, desc bool, limit, offset int) ([]store.HistOpenCVE, int, error) {
	return s.r.HistoryOpenCVEsOnDay(ctx, sc, end, sortKey, desc, limit, offset)
}

func (s splitStore) HistoryHostOpenOnDay(ctx context.Context, sc store.Scope, host string, end, now int64, sortKey string, desc bool, limit, offset int) ([]store.HistLife, int, error) {
	return s.r.HistoryHostOpenOnDay(ctx, sc, host, end, now, sortKey, desc, limit, offset)
}

func (s splitStore) HistoryPackageLives(ctx context.Context, sc store.Scope, pkg, kind string, now int64, sortKey string, desc bool, limit, offset int) ([]store.HistLife, int, error) {
	return s.r.HistoryPackageLives(ctx, sc, pkg, kind, now, sortKey, desc, limit, offset)
}

func (s splitStore) HistoryHostCoverage(ctx context.Context, sc store.Scope, host string, end int64) (store.HistState, string, error) {
	return s.r.HistoryHostCoverage(ctx, sc, host, end)
}

func (s splitStore) CVEDescriptionScoped(ctx context.Context, sc store.Scope, vuln string) (string, error) {
	return s.r.CVEDescriptionScoped(ctx, sc, vuln)
}

func (s splitStore) HostHeaderScoped(ctx context.Context, sc store.Scope, name string) (store.HostDetail, bool, error) {
	return s.r.HostHeaderScoped(ctx, sc, name)
}

func (s splitStore) HostTabsScoped(ctx context.Context, sc store.Scope, host string) (store.HostTabs, error) {
	return s.r.HostTabsScoped(ctx, sc, host)
}

func (s splitStore) HostFindingsPageScoped(ctx context.Context, sc store.Scope, host string, f store.HostFindFilter, offset, limit int) (store.HostFindPage, error) {
	return s.r.HostFindingsPageScoped(ctx, sc, host, f, offset, limit)
}

func (s splitStore) HostFindingSummaryScoped(ctx context.Context, sc store.Scope, host string, aiVulns []string, inactive map[[2]string]bool) (store.HostFindSummary, error) {
	return s.r.HostFindingSummaryScoped(ctx, sc, host, aiVulns, inactive)
}

func (s splitStore) HostSoftwarePageScoped(ctx context.Context, sc store.Scope, host string, f store.HostSoftwareFilter, offset, limit int) (store.HostSoftwarePage, error) {
	return s.r.HostSoftwarePageScoped(ctx, sc, host, f, offset, limit)
}

func (s splitStore) HostSoftwareCountsScoped(ctx context.Context, sc store.Scope, host string, covered []string) ([]store.OriginCount, error) {
	return s.r.HostSoftwareCountsScoped(ctx, sc, host, covered)
}

func (s splitStore) HostAssessmentsScoped(ctx context.Context, sc store.Scope, host string) ([]store.HostAssessment, error) {
	return s.r.HostAssessmentsScoped(ctx, sc, host)
}

func (s splitStore) ListOpenProposalsHostScoped(ctx context.Context, sc store.Scope, host string) ([]store.Proposal, error) {
	return s.r.ListOpenProposalsHostScoped(ctx, sc, host)
}

func (s splitStore) SoftwareModulesScoped(ctx context.Context, sc store.Scope, host string) ([]store.SoftwareModule, error) {
	return s.r.SoftwareModulesScoped(ctx, sc, host)
}

func (s splitStore) SoftwareModuleScoped(ctx context.Context, sc store.Scope, host, path, source string) (store.ModuleDetail, bool, error) {
	return s.r.SoftwareModuleScoped(ctx, sc, host, path, source)
}

func (s splitStore) LangUnknownHostsScoped(ctx context.Context, sc store.Scope) (unknown, total int, err error) {
	return s.r.LangUnknownHostsScoped(ctx, sc)
}

func (s splitStore) HostPluginsScoped(ctx context.Context, sc store.Scope, host string) ([]store.PluginView, error) {
	return s.r.HostPluginsScoped(ctx, sc, host)
}

func (s splitStore) HostAppsScoped(ctx context.Context, sc store.Scope, host string) ([]store.AppView, error) {
	return s.r.HostAppsScoped(ctx, sc, host)
}

func (s splitStore) AppUpdatesScoped(ctx context.Context, sc store.Scope) ([]store.AppView, error) {
	return s.r.AppUpdatesScoped(ctx, sc)
}

func (s splitStore) HostMainSoftware(ctx context.Context, sc store.Scope, host string) ([]store.MainSoftware, []store.MainSoftware, bool, error) {
	return s.r.HostMainSoftware(ctx, sc, host)
}

func (s splitStore) ParkedHostsScoped(ctx context.Context, sc store.Scope) ([]store.ParkedHost, error) {
	return s.r.ParkedHostsScoped(ctx, sc)
}

func (s splitStore) ParkedByIDScoped(ctx context.Context, sc store.Scope, zabbixID string) (store.ParkedHost, bool, error) {
	return s.r.ParkedByIDScoped(ctx, sc, zabbixID)
}

func (s splitStore) ParkedHistoryScoped(ctx context.Context, sc store.Scope, zabbixID string) ([]store.PurgeTarget, error) {
	return s.r.ParkedHistoryScoped(ctx, sc, zabbixID)
}

func (s splitStore) ParkedHostScoped(ctx context.Context, sc store.Scope, name string) (store.ParkedHost, bool, error) {
	return s.r.ParkedHostScoped(ctx, sc, name)
}

func (s splitStore) MainSoftwarePending(ctx context.Context, sc store.Scope) ([]store.MainPending, error) {
	return s.r.MainSoftwarePending(ctx, sc)
}

func (s splitStore) MainSoftwareScoped(ctx context.Context, sc store.Scope) ([]store.MainSoftware, error) {
	return s.r.MainSoftwareScoped(ctx, sc)
}

func (s splitStore) HostContainersScoped(ctx context.Context, sc store.Scope, host string) ([]store.HostContainer, error) {
	return s.r.HostContainersScoped(ctx, sc, host)
}

func (s splitStore) CryptoFleetCounts(ctx context.Context, sc store.Scope) (store.CryptoFleet, error) {
	return s.r.CryptoFleetCounts(ctx, sc)
}

func (s splitStore) ListCryptoEndpointsKex(ctx context.Context, sc store.Scope, f store.CryptoFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoEndpointKexPage, error) {
	return s.r.ListCryptoEndpointsKex(ctx, sc, f, so, pg)
}

func (s splitStore) CryptoAlgorithmCounts(ctx context.Context, sc store.Scope, f store.CryptoAlgFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoAlgPage, error) {
	return s.r.CryptoAlgorithmCounts(ctx, sc, f, so, pg)
}

func (s splitStore) HostsOffline(ctx context.Context, sc store.Scope, names []string) (map[string]bool, error) {
	return s.r.HostsOffline(ctx, sc, names)
}

func (s splitStore) ListCryptoHosts(ctx context.Context, sc store.Scope, f store.CryptoHostFilter, so store.CryptoSort, pg store.CryptoPage) (store.CryptoHostPage, error) {
	return s.r.ListCryptoHosts(ctx, sc, f, so, pg)
}

func (s splitStore) CryptoHostDetail(ctx context.Context, sc store.Scope, ownerKind, owner string) (store.CryptoHost, []store.CryptoEndpoint, bool, error) {
	return s.r.CryptoHostDetail(ctx, sc, ownerKind, owner)
}

func (s splitStore) CryptoEndpointByID(ctx context.Context, sc store.Scope, id int64) (store.CryptoEndpoint, bool, error) {
	return s.r.CryptoEndpointByID(ctx, sc, id)
}

func (s splitStore) CryptoEndpointObservations(ctx context.Context, sc store.Scope, endpointID int64, includeGone bool) ([]store.CryptoObservation, error) {
	return s.r.CryptoEndpointObservations(ctx, sc, endpointID, includeGone)
}

func (s splitStore) CryptoPlaintextEndpoints(ctx context.Context, sc store.Scope, ownerKind, owner string) (map[int64]bool, error) {
	return s.r.CryptoPlaintextEndpoints(ctx, sc, ownerKind, owner)
}

func (s splitStore) ListFirmware(ctx context.Context, sc store.Scope, f store.FirmwareFilter, so store.FirmwareSort, pg store.CryptoPage) (store.CryptoRowsPage[store.FirmwareRow], error) {
	return s.r.ListFirmware(ctx, sc, f, so, pg)
}

func (s splitStore) FirmwareCoverage(ctx context.Context, sc store.Scope) (store.FirmwareCover, error) {
	return s.r.FirmwareCoverage(ctx, sc)
}

func (s splitStore) FirmwareNotCovered(ctx context.Context, sc store.Scope, limit int) ([]store.FirmwareGapRow, error) {
	return s.r.FirmwareNotCovered(ctx, sc, limit)
}

func (s splitStore) FirmwareChanges(ctx context.Context, sc store.Scope, host string, limit int) ([]store.FirmwareChange, error) {
	return s.r.FirmwareChanges(ctx, sc, host, limit)
}

func (s splitStore) FirmwareHostDetail(ctx context.Context, sc store.Scope, host string) (store.FirmwareHost, []store.FirmwareRow, bool, error) {
	return s.r.FirmwareHostDetail(ctx, sc, host)
}

func (s splitStore) FirmwareInUse(ctx context.Context, sc store.Scope) (bool, error) {
	return s.r.FirmwareInUse(ctx, sc)
}

func (s splitStore) HostOutOfDistroScoped(ctx context.Context, sc store.Scope, host string) ([]inventory.OutOfDistro, error) {
	return s.r.HostOutOfDistroScoped(ctx, sc, host)
}

func (s splitStore) HostThirdPartyCoverageScoped(ctx context.Context, sc store.Scope, host string) (map[[2]string]store.ThirdPartyCoverage, error) {
	return s.r.HostThirdPartyCoverageScoped(ctx, sc, host)
}

func (s splitStore) ListFirmwareModelsScoped(ctx context.Context, sc store.Scope) ([]store.FirmwareModel, error) {
	return s.r.ListFirmwareModelsScoped(ctx, sc)
}

func (s splitStore) FirmwareMatchCoverageScoped(ctx context.Context, sc store.Scope) (store.FirmwareCoverCounts, error) {
	return s.r.FirmwareMatchCoverageScoped(ctx, sc)
}

func (s splitStore) FirmwareHostMatchesScoped(ctx context.Context, sc store.Scope, host string) (map[string]store.FirmwareHostMatch, error) {
	return s.r.FirmwareHostMatchesScoped(ctx, sc, host)
}

func (s splitStore) FirmwareModelFindingsScoped(ctx context.Context, sc store.Scope, tenant, kind, vendor, model string, limit int) ([]store.AssetFinding, error) {
	return s.r.FirmwareModelFindingsScoped(ctx, sc, tenant, kind, vendor, model, limit)
}

// HostsOrderPage is an optional interface of the host list (hostslist.go); a read.
func (s splitStore) HostsOrderPage(ctx context.Context, sc store.Scope, o store.HostOrder) ([]string, int, bool, error) {
	reader, ok := s.r.(interface {
		HostsOrderPage(context.Context, store.Scope, store.HostOrder) ([]string, int, bool, error)
	})
	if !ok {
		return nil, 0, false, fmt.Errorf("split store: read source does not support HostsOrderPage")
	}
	return reader.HostsOrderPage(ctx, sc, o)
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

func (s splitStore) HostProgramFindingsScoped(ctx context.Context, sc store.Scope, host string) ([]store.ProgramFinding, error) {
	return s.r.HostProgramFindingsScoped(ctx, sc, host)
}

func (s splitStore) ProgramCVEsScoped(ctx context.Context, sc store.Scope, host string) (int, error) {
	return s.r.ProgramCVEsScoped(ctx, sc, host)
}

func (s splitStore) CVEProgramMatchesScoped(ctx context.Context, sc store.Scope, id string) ([]store.ProgramMatch, error) {
	return s.r.CVEProgramMatchesScoped(ctx, sc, id)
}

func (s splitStore) CheckOverview(ctx context.Context) (failing, notRun int, last time.Time, err error) {
	return s.r.CheckOverview(ctx)
}
