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
		{http.MethodGet, "/fix", RoleViewer, s.handleFix},
		{http.MethodGet, "/fix/kev", RoleViewer, s.handleFixKEV},
		{http.MethodGet, "/vulns", RoleViewer, s.handleVulns},
		{http.MethodGet, "/cves/{id}", RoleViewer, s.handleCVE},
		{http.MethodGet, "/cves/{id}/hosts", RoleViewer, s.cveSectionRedirect("affected")},
		{http.MethodGet, "/cves/{id}/timeline", RoleViewer, s.handleCVETimeline},
		{http.MethodGet, "/cves/{id}/assessment", RoleViewer, s.cveSectionRedirect("assessments")},
		{http.MethodGet, "/packages", RoleViewer, s.handlePackages},
		{http.MethodGet, "/package", RoleViewer, s.handlePackageDetail},
		{http.MethodGet, "/package/history", RoleViewer, s.handlePackageHistory},
		{http.MethodGet, "/containers", RoleViewer, s.handleContainers},
		{http.MethodGet, "/images/{digest}", RoleViewer, s.handleImage},
		{http.MethodGet, "/unmanaged", RoleViewer, s.handleUnmanaged},
		{http.MethodGet, "/modules", RoleViewer, s.handleModules},
		{http.MethodGet, "/module", RoleViewer, s.handleModule},
		{http.MethodGet, "/app-updates", RoleViewer, s.handleAppUpdates},
		{http.MethodGet, "/sources", RoleViewer, s.handleSources},
		{http.MethodGet, "/whats-new", RoleViewer, s.handleWhatsNew},
		// The only POST for viewers: it stores a display preference of the caller's browser (a cookie).
		{http.MethodPost, "/whats-new/seen", RoleViewer, s.handleWhatsNewSeen},
		{http.MethodGet, "/sources/{origin}", RoleViewer, s.handleSource},
		{http.MethodGet, "/history", RoleViewer, s.handleHistoryOverview},
		{http.MethodGet, "/history/package", RoleViewer, s.handleHistoryPackage},
		{http.MethodGet, "/history/cve", RoleViewer, s.handleHistoryCVE},
		{http.MethodGet, "/history/day", RoleViewer, s.handleHistoryDay},
		{http.MethodGet, "/history/changes", RoleViewer, s.handleHistoryChanges},
		{http.MethodGet, "/history/trends", RoleViewer, s.handleHistoryTrends},
		// Display preference only (cookie, no state): a viewer may use it.
		{http.MethodGet, "/theme", RoleViewer, s.handleTheme},
		{http.MethodGet, "/palette", RoleViewer, s.handlePalette},
		{http.MethodGet, "/skin", RoleViewer, s.handleSkin},
		{http.MethodGet, "/proposals", RoleViewer, s.handleProposals},
		{http.MethodGet, "/proposals/{id}", RoleViewer, s.handleProposal},
		// Contextual assessment: independent of the approvals switch (it starts nothing).
		{http.MethodGet, "/hosts/{name}/assess", RoleViewer, s.handleAssess},
		{http.MethodPost, "/hosts/{name}/assess", RoleAdmin, s.handleAssessSave},
		{http.MethodPost, "/hosts/{name}/park", RoleAdmin, s.handleParkHost},
		{http.MethodPost, "/hosts/{name}/unpark", RoleAdmin, s.handleUnparkHost},
		{http.MethodPost, "/hosts/{name}/purge", RoleAdmin, s.handlePurgeHost},
		{http.MethodPost, "/hosts/{name}/facts", RoleAdmin, s.handleFact},
		{http.MethodPost, "/hosts/{name}/apps/repo", RoleAdmin, s.handleAppRepo},
		{http.MethodPost, "/hosts/{name}/main-software", RoleAdmin, s.handleMainSoftware},
		// Confirmed unmanaged software: product and version of a path outside the package manager.
		{http.MethodGet, "/hosts/{name}/confirm", RoleAdmin, s.handleConfirmForm},
		{http.MethodPost, "/hosts/{name}/confirm", RoleAdmin, s.handleConfirmSave},
		{http.MethodGet, "/confirmations", RoleViewer, s.handleConfirmations},
		{http.MethodGet, "/confirmations/{id}", RoleViewer, s.handleConfirmation},
		{http.MethodPost, "/confirmations/{id}/edit", RoleAdmin, s.handleConfirmEdit},
		{http.MethodPost, "/confirmations/{id}/remove", RoleAdmin, s.handleConfirmRemove},
		// The same for one CVE on many hosts (and images) in one step.
		{http.MethodGet, "/vulns/assess", RoleViewer, s.handleBulkAssess},
		{http.MethodPost, "/vulns/assess", RoleAdmin, s.handleBulkAssessSave},
	}
	// The cryptography pages exist only when [cryptography] is on. Off: they answer 404.
	// The old /crypto* paths answer with a permanent redirect (bookmarks, chat links).
	if s.crypto {
		rs = append(rs,
			Route{http.MethodGet, "/crypto/libraries", RoleViewer, redirectCryptography},
			Route{http.MethodGet, "/crypto/library", RoleViewer, redirectCryptography},
			Route{http.MethodGet, "/crypto", RoleViewer, redirectCryptography},
			Route{http.MethodGet, "/crypto/endpoints/{id}", RoleViewer, redirectCryptography},
			Route{http.MethodGet, "/cryptography/libraries", RoleViewer, s.handleCryptoLibraries},
			Route{http.MethodGet, "/cryptography/library", RoleViewer, s.handleCryptoLibrary},
			Route{http.MethodGet, "/cryptography", RoleViewer, s.handleCrypto},
			Route{http.MethodGet, "/cryptography/endpoints/{id}", RoleViewer, s.handleCryptoEndpoint})
	}
	// The firmware page exists only when [firmware] is on.
	if s.firmware {
		rs = append(rs, Route{http.MethodGet, "/firmware", RoleViewer, s.handleFirmware})
		if s.firmwareMatch {
			rs = append(rs,
				Route{http.MethodGet, "/firmware/matching", RoleViewer, s.handleFirmwareMatching},
				Route{http.MethodPost, "/firmware/matching/confirm", RoleAdmin, s.handleFirmwareMatchingConfirm},
				Route{http.MethodPost, "/firmware/matching/remove", RoleAdmin, s.handleFirmwareMatchingRemove})
		}
	}
	// The overdue tab of To fix exists only when [sla] is on; the old /overdue URL redirects to it.
	if s.sla != nil {
		rs = append(rs,
			Route{http.MethodGet, "/fix/overdue", RoleViewer, s.handleOverdue},
			Route{http.MethodGet, "/overdue", RoleViewer, handleOverdueOld})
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
