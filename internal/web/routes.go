package web

import "net/http"

// Handler is a route handler; it only runs after authentication, role check
// and (for non-GET) origin and CSRF checks.
type Handler func(w http.ResponseWriter, r *http.Request, s Session)

// Route is one entry of the central route table.
type Route struct {
	Method  string
	Path    string
	Role    Role
	Handler Handler
}

// Routes is the single place where routes are declared. Every route must have
// a Role; every non-GET route must be admin-only. routes_test.go enforces it.
func (s *Server) Routes() []Route {
	rs := []Route{
		{http.MethodGet, "/{$}", RoleViewer, s.handleRoot},
		{http.MethodGet, "/static/", RoleViewer, s.handleStatic},
		{http.MethodGet, "/hosts", RoleViewer, s.handleHosts},
		{http.MethodGet, "/hosts/{name}", RoleViewer, s.handleHost},
		{http.MethodGet, "/hosts/{name}/vulns", RoleViewer, s.handleHostVulns},
		{http.MethodGet, "/hosts/{name}/software", RoleViewer, s.handleHostSoftware},
		{http.MethodGet, "/hosts/{name}/containers", RoleViewer, s.handleHostContainers},
		{http.MethodGet, "/hosts/{name}/facts", RoleViewer, s.handleHostFacts},
		{http.MethodGet, "/hosts/{name}/history", RoleViewer, s.handleHostHistory},
		{http.MethodGet, "/hosts/{name}/report", RoleViewer, s.handleHostReport},
		{http.MethodGet, "/vulns", RoleViewer, s.handleVulns},
		{http.MethodGet, "/cves/{id}", RoleViewer, s.handleCVE},
		{http.MethodGet, "/packages", RoleViewer, s.handlePackages},
		{http.MethodGet, "/package", RoleViewer, s.handlePackageDetail},
		{http.MethodGet, "/crypto/libraries", RoleViewer, s.handleCryptoLibraries},
		{http.MethodGet, "/crypto/library", RoleViewer, s.handleCryptoLibrary},
		{http.MethodGet, "/containers", RoleViewer, s.handleContainers},
		{http.MethodGet, "/images/{digest}", RoleViewer, s.handleImage},
		{http.MethodGet, "/sources", RoleViewer, s.handleSources},
		{http.MethodGet, "/sources/{origin}", RoleViewer, s.handleSource},
		{http.MethodGet, "/history", RoleViewer, s.handleHistoryOverview},
		{http.MethodGet, "/history/package", RoleViewer, s.handleHistoryPackage},
		{http.MethodGet, "/history/cve", RoleViewer, s.handleHistoryCVE},
		{http.MethodGet, "/history/day", RoleViewer, s.handleHistoryDay},
		{http.MethodGet, "/history/changes", RoleViewer, s.handleHistoryChanges},
		{http.MethodGet, "/history/trends", RoleViewer, s.handleHistoryTrends},
		{http.MethodGet, "/crypto", RoleViewer, s.handleCrypto},
		{http.MethodGet, "/crypto/endpoints/{id}", RoleViewer, s.handleCryptoEndpoint},
		{http.MethodGet, "/firmware", RoleViewer, s.handleFirmware},
		// Display preference only (cookie, no state): a viewer may use it.
		{http.MethodGet, "/theme", RoleViewer, s.handleTheme},
		{http.MethodGet, "/palette", RoleViewer, s.handlePalette},
		{http.MethodGet, "/skin", RoleViewer, s.handleSkin},
		{http.MethodGet, "/proposals", RoleViewer, s.handleProposals},
		{http.MethodGet, "/proposals/{id}", RoleViewer, s.handleProposal},
		// Contextual assessment: independent of the approvals switch (it starts nothing).
		{http.MethodGet, "/hosts/{name}/assess", RoleViewer, s.handleAssess},
		{http.MethodPost, "/hosts/{name}/assess", RoleAdmin, s.handleAssessSave},
		{http.MethodPost, "/hosts/{name}/facts", RoleAdmin, s.handleFact},
		{http.MethodPost, "/hosts/{name}/apps/repo", RoleAdmin, s.handleAppRepo},
		// The same for one CVE on many hosts (and images) in one step.
		{http.MethodGet, "/vulns/assess", RoleViewer, s.handleBulkAssess},
		{http.MethodPost, "/vulns/assess", RoleAdmin, s.handleBulkAssessSave},
	}
	// The overdue list exists only when [sla] is on.
	if s.sla != nil {
		rs = append(rs, Route{http.MethodGet, "/overdue", RoleViewer, s.handleOverdue})
	}
	// External assets exist only when assets_file is set.
	if s.assets {
		rs = append(rs,
			Route{http.MethodGet, "/assets", RoleViewer, s.handleAssets},
			Route{http.MethodGet, "/assets/{asset}", RoleViewer, s.handleAsset},
			// A review is an admin act for the asset's tenant (checked in the handler).
			Route{http.MethodPost, "/assets/{asset}/review", RoleAdmin, s.handleAssetReview})
	}
	// Analysis-only (the default): no approve or start path exists at all.
	if s.approvals {
		rs = append(rs,
			Route{http.MethodGet, "/approvals", RoleViewer, s.handleApprovals},
			Route{http.MethodPost, "/proposals/{id}/approve", RoleAdmin, s.handleProposalApprove},
			Route{http.MethodPost, "/hosts/{name}/approve", RoleAdmin, s.handleApprove},
		)
	}
	return rs
}
