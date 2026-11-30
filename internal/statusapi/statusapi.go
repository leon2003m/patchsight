// Package statusapi serves the per-host fix status that Zabbix pulls
// (GET /api/v1/status). It exposes numbers and states only: no CVE IDs, no
// package names, no AI text, no links.
//
// SECURITY: this handler contains NO authentication or authorization. It must
// only ever be served behind the separate, authenticated status listener
// (never on the web UI listener and never on an unauthenticated socket).
package statusapi

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/playbook"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

// Version is the schema version of the response.
const Version = 1

// Source provides the host status; *store.Store implements it.
type Source interface {
	HostStatus(ctx context.Context) ([]store.HostStatus, error)
}

// ScopedSource is a Source that can also read the hosts of one tenant,
// filtered in SQL; *store.Store implements it.
type ScopedSource interface {
	Source
	HostStatusScoped(ctx context.Context, sc store.Scope) ([]store.HostStatus, error)
}

// tenantPrefix is the path prefix of the per-tenant endpoint; the rest of the
// path is exactly one tenant id.
const tenantPrefix = "/api/v1/status/tenant/"

var tenantIDRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Health is where the health object of the response comes from.
type Health struct {
	// DB reports the Trivy DB; nil = CVE matching is disabled.
	DB func() vuln.DBStatus
	// Refresh returns the persisted inventory refresh state; nil = never refreshed.
	Refresh func(ctx context.Context) (store.RefreshState, error)
	// MaxAge is how old the last successful inventory refresh may be before
	// inventory.stale is true.
	MaxAge time.Duration
	// Started is when the process started: with no successful refresh ever,
	// inventory.stale turns true MaxAge after it (zero = never).
	Started time.Time
	// Playbook is the result of the Semaphore playbook check (global endpoint
	// only); nil = no check configured, reported as ok with 0 problems.
	Playbook func() playbook.Health
	// Assets counts the external assets in a scope (docs/EXTERNAL-ASSETS.md);
	// nil = no assets file, and the response has no "assets" and "feeds" object.
	// The global endpoint passes store.AllScope, the tenant endpoint the
	// tenant's scope, so a tenant only gets the numbers of its own assets.
	Assets func(ctx context.Context, sc store.Scope, now time.Time) (assetfeed.Counts, error)
	// AuditOK reports whether the audit chain verified (global endpoint only);
	// nil = reported as true.
	AuditOK func() bool
	// Check returns the result of the last consistency check of a family (store.Check*;
	// global endpoint only); nil = reported as ok.
	Check func(family string) store.HistoryCheckResult
}

type response struct {
	Version     int           `json:"version"`
	GeneratedAt string        `json:"generated_at"`
	Health      healthObject  `json:"health"`
	Hosts       []host        `json:"hosts"`
	Assets      *assetsObject `json:"assets,omitempty"`
	Feeds       *feedsObject  `json:"feeds,omitempty"`
}

// assetsObject counts the external assets that need attention: numbers only,
// never an asset name or a CVE id. An asset is never reported as fine; it is
// only absent from these counts. Present only when assets are configured.
type assetsObject struct {
	Affected       int `json:"affected"`        // CVEs in state affected, not silenced by a valid review
	Assess         int `json:"assess"`          // CVEs in state assess, not silenced by a valid review
	ReviewDue      int `json:"review_due"`      // assets with no asset-level review or an older one than review_days
	VersionUnknown int `json:"version_unknown"` // Zabbix assets without a usable current version
}

// feedsObject is the advisory feed health of the external assets.
type feedsObject struct {
	Stale int `json:"stale"` // distinct feeds older than 2 days or never fetched, among the assets' feeds
}

// healthObject says whether PatchSight itself can be trusted right now.
// Only fixed codes, booleans, times and counts: never error text.
type healthObject struct {
	TrivyDB   trivyDB         `json:"trivy_db"`
	Inventory inventoryHealth `json:"inventory"`
	HostCount int             `json:"host_count"`
	// PlaybookCheck is install-wide template config, so the tenant endpoint
	// does not carry it.
	PlaybookCheck playbookCheck `json:"playbook_check"`
	// AuditOK is false when the audit log chain check failed (tampering,
	// corruption, a key not adopted). Install-wide, so not in the tenant endpoint.
	AuditOK bool `json:"audit_ok"`
	// HistoryOK is false while the last history consistency check found a
	// violated invariant; HistoryViolations counts them and HistoryFailingSince
	// is when the check began to fail (RFC3339 UTC, null = ok). No table names.
	HistoryOK           bool    `json:"history_ok"`
	HistoryViolations   int     `json:"history_violations"`
	HistoryFailingSince *string `json:"history_failing_since"`
	// The same three values for the check of the derived tables of /vulns (aggregates) and
	// of the host summaries (rollups).
	AggregatesOK           bool    `json:"aggregates_ok"`
	AggregatesViolations   int     `json:"aggregates_violations"`
	AggregatesFailingSince *string `json:"aggregates_failing_since"`
	RollupsOK              bool    `json:"rollups_ok"`
	RollupsViolations      int     `json:"rollups_violations"`
	RollupsFailingSince    *string `json:"rollups_failing_since"`
}

// playbookCheck says whether the configured Semaphore templates exist and run
// their playbook. Numbers, a boolean and a time only: no names, no paths.
type playbookCheck struct {
	CheckedAt *string `json:"checked_at"` // last successful check, RFC3339 UTC, null = never
	OK        bool    `json:"ok"`         // every configured template checked ok (true when none is configured)
	Problems  int     `json:"problems"`   // templates missing, running another playbook or not checked
}

type trivyDB struct {
	Enabled   bool    `json:"enabled"`    // false = CVE matching is switched off (nothing is scanned)
	Present   bool    `json:"present"`    // false when missing, unreadable or CVE matching is off
	UpdatedAt *string `json:"updated_at"` // RFC3339 UTC, null = unknown
	Stale     bool    `json:"stale"`      // older than 48h, or not present
}

type inventoryHealth struct {
	LastOKAt      *string `json:"last_ok_at"`      // last successful refresh, null = never
	AgeSeconds    *int64  `json:"age_seconds"`     // since last_ok_at, null = never
	LastAttemptAt *string `json:"last_attempt_at"` // null = no attempt yet
	Failed        bool    `json:"failed"`          // the last attempt failed
	Reason        string  `json:"reason"`          // "" | zabbix_error | zero_hosts | store_error
	// SkippedHosts: hosts of the last refresh that could not be taken (no usable
	// Zabbix id or an unresolvable name collision). They are NOT scanned: not covered.
	// Every other Zabbix host is collected, under a safe name derived from its technical name.
	// SkippedHostIDs: their Zabbix host ids (at most 20, digits, never a name).
	SkippedHosts   int      `json:"skipped_hosts"`
	SkippedHostIDs []string `json:"skipped_host_ids"`
	// UnassignedHosts / AmbiguousHosts: hosts that match no tenant / more than
	// one tenant (docs/TENANTS.md). They are scanned but belong to no tenant. 0
	// without [[tenant]] blocks.
	// UninventoriedHosts: Zabbix hosts of the last refresh with none of PatchSight's items (web
	// checks, SNMP devices, or a machine whose PatchSight template is not linked). They are NOT in
	// the hosts list, host_count or any coverage count, and they are not uncovered machines; a
	// non-zero number can still be a coverage gap, so the UI lists them. Global endpoint only.
	UninventoriedHosts int  `json:"uninventoried_hosts"`
	UnassignedHosts    int  `json:"unassigned_hosts"`
	AmbiguousHosts     int  `json:"ambiguous_hosts"`
	Stale              bool `json:"stale"` // failed, last_ok_at older than the limit, or never succeeded for longer than the limit since start
}

// host: null means unknown, never zero.
type host struct {
	Name string `json:"name"`
	// ZabbixName is the Zabbix technical name when the host name was derived from it, else null.
	ZabbixName *string   `json:"zabbix_name"`
	ScanState  string    `json:"scan_state"`   // never | ok | failed
	LastScanOK *string   `json:"last_scan_ok"` // RFC3339 UTC, null = never succeeded
	Findings   *findings `json:"findings"`     // null until a scan succeeded
	// Parked is the part of findings (same shape) that has had no fix for more than
	// the configured days (docs/ZABBIX-KEYS.md); informational, findings is unchanged.
	// null exactly when findings is null.
	Parked *findings `json:"parked"`
	// NotAffected counts findings (one per CVE per source build) that an admin
	// assessed as not affected and that have not expired. They are not in findings.
	NotAffected      int    `json:"not_affected"`
	OpenProposals    int    `json:"open_proposals"`
	AwaitingApproval int    `json:"awaiting_approval"`
	VerifiedFixed7d  int    `json:"verified_fixed_7d"`
	RolloutFailed    bool   `json:"rollout_failed"`
	RebootRequired   *bool  `json:"reboot_required"` // null = unknown
	CoverageState    string `json:"coverage_state"`  // ok | unknown | no-distro
	NotCovered       *int   `json:"not_covered"`     // null unless coverage_state is ok
	// TruncatedItems names the Zabbix items whose value was probably cut off
	// at the 65535 byte text limit, is a damaged compressed value or has no
	// valid header (coverage_state is then unknown).
	TruncatedItems []string `json:"truncated_items"`
	// StaleItems names the checked items whose newest value is older than
	// 24 hours, dated in the future, unsupported or missing (coverage_state
	// is then unknown).
	StaleItems []string `json:"stale_items"`
	// ScanLimits are fixed reason codes why the last OS scan could not judge
	// everything: os-eol, os-unknown, findings-rejected, findings-capped, lang-truncated
	// (coverage_state is then unknown). Always an array, [] = none.
	ScanLimits []string `json:"scan_limits"`
	// StaleContainerList is true when the host does not report a container list now: its last known
	// containers and their findings are still counted in "findings". coverage_state is then unknown.
	StaleContainerList bool `json:"stale_container_list"`
}

type findings struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// Handler serves GET /api/v1/status from src. now is injectable for tests
// (nil = time.Now). It has no per-tenant endpoint (see HandlerTenants).
func Handler(src Source, health Health, now func() time.Time) http.Handler {
	return HandlerTenants(src, health, now, nil)
}

// HandlerTenants is Handler plus GET /api/v1/status/tenant/{id} for each id in
// tenants (the configured tenant ids, or "default" without [[tenant]] blocks).
// The tenant endpoint needs src to be a ScopedSource, else it answers 404.
// Same JSON shape as /api/v1/status, but only the tenant's hosts and a health
// object without anything that reveals other tenants (see tenantHealthObject).
func HandlerTenants(src Source, health Health, now func() time.Time, tenants []string) http.Handler {
	if now == nil {
		now = time.Now
	}
	known := map[string]bool{}
	for _, id := range tenants {
		known[id] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tenant string // "" = the global endpoint
		switch {
		case r.URL.Path == "/api/v1/status" && r.URL.RawPath == "":
		case strings.HasPrefix(r.URL.Path, tenantPrefix):
			tenant = strings.TrimPrefix(r.URL.Path, tenantPrefix)
			// Exact match only: one valid, configured id; no encoded variants.
			if r.URL.RawPath != "" || !tenantIDRe.MatchString(tenant) || !known[tenant] {
				http.NotFound(w, r)
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var hs []store.HostStatus
		var err error
		if tenant == "" {
			hs, err = src.HostStatus(r.Context())
		} else if ss, ok := src.(ScopedSource); ok {
			hs, err = ss.HostStatusScoped(r.Context(), store.TenantScope(tenant))
		} else {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			slog.Error("status api", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		var rs store.RefreshState
		if health.Refresh != nil {
			if rs, err = health.Refresh(r.Context()); err != nil {
				slog.Error("status api refresh state", "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		t := now().UTC()
		hosts := make([]host, 0, len(hs))
		for _, h := range hs {
			hosts = append(hosts, convert(h))
		}
		var ao *assetsObject
		var fo *feedsObject
		if health.Assets != nil {
			sc := store.AllScope
			if tenant != "" {
				sc = store.TenantScope(tenant)
			}
			c, err := health.Assets(r.Context(), sc, t)
			if err != nil {
				slog.Error("status api assets", "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			ao = &assetsObject{Affected: c.Affected, Assess: c.Assess, ReviewDue: c.ReviewDue, VersionUnknown: c.VersionUnknown}
			fo = &feedsObject{Stale: c.FeedsStale}
		}
		var resp any
		if tenant == "" {
			ho := checkHealth(health.Check)
			resp = response{Version: Version, GeneratedAt: t.Format(time.RFC3339), Hosts: hosts,
				Health: healthObject{HistoryOK: ho.HistoryOK, HistoryViolations: ho.HistoryViolations, HistoryFailingSince: ho.HistoryFailingSince,
					AggregatesOK: ho.AggregatesOK, AggregatesViolations: ho.AggregatesViolations, AggregatesFailingSince: ho.AggregatesFailingSince,
					RollupsOK: ho.RollupsOK, RollupsViolations: ho.RollupsViolations, RollupsFailingSince: ho.RollupsFailingSince,
					TrivyDB: convertDB(health.DB), Inventory: convertRefresh(rs, t, health.MaxAge, health.Started), HostCount: len(hs),
					PlaybookCheck: convertPlaybook(health.Playbook), AuditOK: health.AuditOK == nil || health.AuditOK()}, Assets: ao, Feeds: fo}
		} else {
			resp = tenantResponse{Version: Version, GeneratedAt: t.Format(time.RFC3339), Hosts: hosts,
				Health: tenantHealthObject{TrivyDB: convertDB(health.DB), Inventory: tenantInventory(convertRefresh(rs, t, health.MaxAge, health.Started)), HostCount: len(hs)}, Assets: ao, Feeds: fo}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			slog.Error("status api write", "err", err)
		}
	})
}

// tenantResponse is response with the tenant health object.
type tenantResponse struct {
	Version     int                `json:"version"`
	GeneratedAt string             `json:"generated_at"`
	Health      tenantHealthObject `json:"health"`
	Hosts       []host             `json:"hosts"`
	Assets      *assetsObject      `json:"assets,omitempty"`
	Feeds       *feedsObject       `json:"feeds,omitempty"`
}

// tenantHealthObject is the health of the per-tenant endpoint. Per field:
//   - trivy_db: kept (age of the shared vulnerability DB, nothing about tenants).
//   - host_count: this tenant's hosts only.
//   - inventory: refresh state fields kept (last_ok_at, age_seconds,
//     last_attempt_at, failed, reason, stale): they say whether the install
//     itself is current. Removed: skipped_hosts, skipped_host_ids (cannot be
//     attributed to a tenant, so any number would leak or mislead),
//     unassigned_hosts and ambiguous_hosts (reveal the tenant setup).
type tenantHealthObject struct {
	TrivyDB   trivyDB               `json:"trivy_db"`
	Inventory tenantInventoryHealth `json:"inventory"`
	HostCount int                   `json:"host_count"`
}

type tenantInventoryHealth struct {
	LastOKAt      *string `json:"last_ok_at"`
	AgeSeconds    *int64  `json:"age_seconds"`
	LastAttemptAt *string `json:"last_attempt_at"`
	Failed        bool    `json:"failed"`
	Reason        string  `json:"reason"`
	Stale         bool    `json:"stale"`
}

func tenantInventory(i inventoryHealth) tenantInventoryHealth {
	return tenantInventoryHealth{LastOKAt: i.LastOKAt, AgeSeconds: i.AgeSeconds, LastAttemptAt: i.LastAttemptAt,
		Failed: i.Failed, Reason: i.Reason, Stale: i.Stale}
}

func convertPlaybook(f func() playbook.Health) playbookCheck {
	if f == nil {
		return playbookCheck{OK: true}
	}
	h := f()
	out := playbookCheck{OK: h.OK, Problems: h.Problems}
	if !h.CheckedAt.IsZero() {
		s := h.CheckedAt.UTC().Format(time.RFC3339)
		out.CheckedAt = &s
	}
	return out
}

func convertDB(f func() vuln.DBStatus) trivyDB {
	if f == nil {
		return trivyDB{Stale: true}
	}
	st := f()
	out := trivyDB{Enabled: true, Present: st.Present, Stale: st.Stale || !st.Present}
	if st.Present {
		s := st.UpdatedAt.UTC().Format(time.RFC3339)
		out.UpdatedAt = &s
	}
	return out
}

func convertRefresh(rs store.RefreshState, now time.Time, maxAge time.Duration, started time.Time) inventoryHealth {
	out := inventoryHealth{Failed: rs.Failed, Reason: rs.Reason, Stale: rs.Problem(now, maxAge, started),
		SkippedHosts: rs.SkippedCount, SkippedHostIDs: rs.SkippedIDs,
		UnassignedHosts: rs.UnassignedCount, AmbiguousHosts: rs.AmbiguousCount, UninventoriedHosts: rs.UninventoriedCount}
	if out.SkippedHostIDs == nil {
		out.SkippedHostIDs = []string{}
	}
	if !rs.LastOK.IsZero() {
		s := rs.LastOK.UTC().Format(time.RFC3339)
		age := max(int64(now.Sub(rs.LastOK).Seconds()), 0)
		out.LastOKAt, out.AgeSeconds = &s, &age
	}
	if !rs.LastAttempt.IsZero() {
		s := rs.LastAttempt.UTC().Format(time.RFC3339)
		out.LastAttemptAt = &s
	}
	return out
}

func convert(h store.HostStatus) host {
	out := host{
		Name: h.Name, ScanState: h.ScanState, NotAffected: h.NotAffected,
		OpenProposals: h.OpenProposals, AwaitingApproval: h.AwaitingApproval,
		VerifiedFixed7d: h.VerifiedFixed7d, RolloutFailed: h.RolloutFailed,
		RebootRequired: h.RebootRequired, CoverageState: h.CoverageState,
	}
	if h.ZabbixName != "" {
		out.ZabbixName = &h.ZabbixName
	}
	out.TruncatedItems = h.TruncatedItems
	if out.TruncatedItems == nil {
		out.TruncatedItems = []string{}
	}
	out.StaleItems = h.StaleItems
	if out.StaleItems == nil {
		out.StaleItems = []string{}
	}
	out.StaleContainerList = h.StaleContainers > 0
	out.ScanLimits = h.ScanLimits
	if out.ScanLimits == nil {
		out.ScanLimits = []string{}
	}
	if !h.LastScanOK.IsZero() {
		s := h.LastScanOK.UTC().Format(time.RFC3339)
		out.LastScanOK = &s
	}
	if f := h.Findings; f != nil {
		out.Findings = &findings{f.Critical, f.High, f.Medium, f.Low, f.Unknown}
		out.Parked = &findings{}
		if p := h.Parked; p != nil {
			out.Parked = &findings{p.Critical, p.High, p.Medium, p.Low, p.Unknown}
		}
	}
	if h.CoverageState == store.StateOK {
		n := h.NotCovered()
		out.NotCovered = &n
	}
	return out
}

// checkHealth turns the last results of the consistency checks into the health fields.
func checkHealth(check func(family string) store.HistoryCheckResult) healthObject {
	ho := healthObject{HistoryOK: true, AggregatesOK: true, RollupsOK: true}
	if check == nil {
		return ho
	}
	fill := func(family string, ok *bool, n *int, since **string) {
		if r := check(family); len(r.Violations) > 0 {
			t := r.FirstSeen.UTC().Format(time.RFC3339)
			*ok, *n, *since = false, len(r.Violations), &t
		}
	}
	fill(store.CheckHistory, &ho.HistoryOK, &ho.HistoryViolations, &ho.HistoryFailingSince)
	fill(store.CheckAggregates, &ho.AggregatesOK, &ho.AggregatesViolations, &ho.AggregatesFailingSince)
	fill(store.CheckRollups, &ho.RollupsOK, &ho.RollupsViolations, &ho.RollupsFailingSince)
	return ho
}
