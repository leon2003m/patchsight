// Package statusapi serves the per-host fix status that Zabbix pulls
// (GET /api/v1/status). It exposes numbers and states only: no CVE IDs, no
// package names, no AI text, no links.
//
// SECURITY: this handler contains NO authentication or authorization. It must
// only ever be served behind the separate, authenticated status listener
// (never on the web UI listener and never on an unauthenticated socket).
package statusapi

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"patchsight/internal/assetfeed"
	"patchsight/internal/inventory"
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

// FleetSource is a Source that can count the act-now CVEs and images of a scope;
// *store.Store implements it. Without it the act-now fleet numbers are null.
type FleetSource interface {
	ActNowFleetScoped(ctx context.Context, sc store.Scope) (store.ActNowFleet, error)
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
	// Crypto returns the crypto inventory counts of a scope and the last run (docs/CRYPTO-EXPOSURE.md);
	// nil = the crypto inventory is off, and the response has no "crypto" object.
	Crypto func(ctx context.Context, sc store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error)
}

type response struct {
	Version     int           `json:"version"`
	GeneratedAt string        `json:"generated_at"`
	Health      healthObject  `json:"health"`
	Hosts       []host        `json:"hosts"`
	Fleet       fleetObject   `json:"fleet"`
	Assets      *assetsObject `json:"assets,omitempty"`
	Feeds       *feedsObject  `json:"feeds,omitempty"`
	Crypto      *cryptoObject `json:"crypto,omitempty"`
}

// fleetObject holds the numbers an operator acts on, counted once for the whole scope. null is
// unknown, never 0: a number that cannot be known (no host scanned, no usable package data) is
// null, and UnscannedHosts / UpdatesUnknownHosts / ImagesUnscanned say how much is not covered.
// The known numbers are lower bounds while those are above 0.
type fleetObject struct {
	ActNowCVEs                *int `json:"act_now_cves"`                 // distinct CVEs with an act-now finding; null until a host scan succeeded
	ImagesActNow              *int `json:"images_act_now"`               // distinct scanned container images with an act-now finding; null as above
	ImagesUnscanned           int  `json:"images_unscanned"`             // containers whose image has no successful scan (not counted above)
	UnscannedHosts            int  `json:"unscanned_hosts"`              // hosts without a successful newest scan (not counted above)
	HostsUpdatesPending       *int `json:"hosts_updates_pending"`        // hosts with at least one package update; null when no host has usable package data
	PackagesToUpdate          *int `json:"packages_to_update"`           // packages with a pending update, all hosts; null as above
	UpdatesUnknownHosts       int  `json:"updates_unknown_hosts"`        // hosts whose package data is missing, stale or cut off (not counted above)
	AgentTemplateMissingHosts int  `json:"agent_template_missing_hosts"` // inventory hosts without any patchsight.* item (template not linked); hosts outside the inventory are in uninventoried_hosts
	AgentScriptsMissingHosts  int  `json:"agent_scripts_missing_hosts"`  // inventory hosts whose template items never delivered a value (agent scripts not installed)
	AgentOutdatedHosts        int  `json:"agent_outdated_hosts"`         // hosts that do not run this server's agent scripts (old bundle, edited script, or no bundle item)
}

// convertFleet builds the fleet object from the host list and the act-now counts (nil = not available).
func convertFleet(hs []store.HostStatus, af *store.ActNowFleet) fleetObject {
	var fo fleetObject
	var known, hosts, pkgs int
	scanned := false
	for _, h := range hs {
		fo.ImagesUnscanned += h.ContainersNotScanned
		if h.AgentOutdated {
			fo.AgentOutdatedHosts++
		}
		switch h.Rollout {
		case store.RolloutTemplateMissing:
			fo.AgentTemplateMissingHosts++
		case store.RolloutScriptsMissing:
			fo.AgentScriptsMissingHosts++
		}
		if h.ScanState == store.ScanOK && h.Findings != nil {
			scanned = true
		} else {
			fo.UnscannedHosts++
		}
		if h.Upgradable == nil {
			fo.UpdatesUnknownHosts++
			continue
		}
		known++
		pkgs += *h.Upgradable
		if *h.Upgradable > 0 {
			hosts++
		}
	}
	if known > 0 {
		fo.HostsUpdatesPending, fo.PackagesToUpdate = &hosts, &pkgs
	}
	if af != nil && scanned {
		fo.ActNowCVEs, fo.ImagesActNow = &af.CVEs, &af.Images
	}
	return fo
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
	// ProgramFindings is the part of findings that comes from detected programs (covered software modules and confirmed
	// software). It is also set for a host without a scan (findings is then null). null = unknown.
	ProgramFindings *findings `json:"program_findings"`
	// NotAffected counts findings (one per CVE per source build) that an admin
	// assessed as not affected and that have not expired. They are not in findings.
	NotAffected      int    `json:"not_affected"`
	OpenProposals    int    `json:"open_proposals"`
	AwaitingApproval int    `json:"awaiting_approval"`
	VerifiedFixed7d  int    `json:"verified_fixed_7d"`
	RolloutFailed    bool   `json:"rollout_failed"`
	RebootRequired   *bool  `json:"reboot_required"` // null = unknown
	CoverageState    string `json:"coverage_state"`  // ok | unknown | no-distro | os-unsupported
	// AgentOutdated is true when the host does not run this server's agent scripts (another
	// fingerprint, or no fingerprint item). One state per host.
	AgentOutdated bool `json:"agent_outdated"`
	// AgentRollout is the rollout state: ok | template-missing | scripts-missing | scripts-outdated | scripts-waiting.
	AgentRollout string `json:"agent_rollout"`
	NotCovered   *int   `json:"not_covered"` // null unless coverage_state is ok
	// TruncatedItems names the Zabbix items whose value was probably cut off
	// at the 65535 byte text limit, is a damaged compressed value or has no
	// valid header (coverage_state is then unknown).
	TruncatedItems []string `json:"truncated_items"`
	// StaleItems names the checked items whose newest value is older than
	// 24 hours, dated in the future, unsupported or missing (coverage_state
	// is then unknown).
	StaleItems []string `json:"stale_items"`
	// ScanLimits are fixed reason codes why the last OS scan could not judge
	// everything: os-eol, os-unknown, findings-rejected, findings-capped, lang-truncated, scan-outdated, lang-outdated, feed-stale
	// (coverage_state is then unknown). Always an array, [] = none.
	ScanLimits []string `json:"scan_limits"`
	// StaleContainerList is true when the host does not report a container list now: its last known
	// containers and their findings are still counted in "findings". coverage_state is then unknown.
	StaleContainerList bool `json:"stale_container_list"`
	// ContainerGap says why the containers are not covered on purpose: "" | rootless-podman-no-snapshot |
	// podman-not-set-up | mixed-engines. ContainerGapStep is what the operator does about it ("" = no gap).
	ContainerGap     string `json:"container_gap"`
	ContainerGapStep string `json:"container_gap_step"`
}

type findings struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
	// ActNow is set on the host's "findings" object only: the part of the findings that has a
	// fix available and is on CISA KEV, has a high EPSS score or is critical, minus the ones a
	// valid assessment silences. It is the number to alert on. Omitted from "parked".
	ActNow *int `json:"act_now,omitempty"`
}

// HandlerSnapshot serves GET /api/v1/status plus GET /api/v1/status/tenant/{id} for each id in tenants (the configured
// tenant ids, or "default" without [[tenant]] blocks; now is injectable for tests, nil = time.Now). The tenant endpoint
// needs src to be a ScopedSource, else it answers 404. Same JSON shape as /api/v1/status, but only the tenant's hosts and
// a health object without anything that reveals other tenants (see tenantHealthObject). It serves a precomputed snapshot: a background loop builds the answer of every
// endpoint that was asked in the last half hour every `every`, and a request only copies the last built
// bytes. No request waits for the database, whatever else runs on it (an inventory refresh, the ranking, a scan).
// The first request of an endpoint builds it once. If the loop cannot build a snapshot for maxStale, requests
// build it themselves again and a failure is an error again: the endpoint never serves old data for long.
// buildTimeout is the limit of one background build (<= 0 = DefaultBuildTimeout). The loop ends with ctx.
func HandlerSnapshot(ctx context.Context, every, buildTimeout time.Duration, src Source, health Health, now func() time.Time, tenants []string) http.Handler {
	if every <= 0 {
		every = DefaultSnapshotEvery
	}
	if buildTimeout <= 0 {
		buildTimeout = DefaultBuildTimeout
	}
	sn := &snapshots{every: every, buildTimeout: buildTimeout, maxStale: max(10*every, 5*time.Minute), items: map[string]*snapshot{}}
	h := newHandler(src, health, now, tenants, sn)
	go sn.loop(ctx)
	return h
}

// DefaultSnapshotEvery is how often the snapshot loop builds the answers.
const DefaultSnapshotEvery = 15 * time.Second

// DefaultBuildTimeout is the time limit of one background build of an answer.
const DefaultBuildTimeout = 2 * time.Minute

// snapshotKeepAsked is how long an endpoint that nobody asks for stays in the loop.
const snapshotKeepAsked = 30 * time.Minute

type snapshots struct {
	every, maxStale, buildTimeout time.Duration
	mu                            sync.Mutex
	items                         map[string]*snapshot
}

// snapshot is the last built answer of one endpoint. building is held while the answer is built, so
// concurrent first requests wait for one build instead of starting several; mu only guards the fields,
// so a request never waits for a build that is already running when a snapshot exists.
type snapshot struct {
	building sync.Mutex
	builder  func(ctx context.Context) ([]byte, int)
	mu       sync.Mutex
	body     []byte
	at       time.Time // real time of the last good build
	asked    time.Time
}

func (sn *snapshots) get(key string, builder func(ctx context.Context) ([]byte, int)) *snapshot {
	sn.mu.Lock()
	defer sn.mu.Unlock()
	it := sn.items[key]
	if it == nil {
		it = &snapshot{builder: builder}
		sn.items[key] = it
	}
	it.asked = time.Now()
	return it
}

func (it *snapshot) last() ([]byte, time.Time) {
	it.mu.Lock()
	defer it.mu.Unlock()
	return it.body, it.at
}

// rebuild builds the answer again and keeps it when it is a good one (code 200).
// It returns what the build gave, so a caller that needs the failure does not build twice.
func (it *snapshot) rebuild(ctx context.Context) (body []byte, code int) {
	it.building.Lock()
	defer it.building.Unlock()
	body, code = it.builder(ctx)
	if code != http.StatusOK {
		return body, code
	}
	it.mu.Lock()
	it.body, it.at = body, time.Now()
	it.mu.Unlock()
	return body, code
}

func (sn *snapshots) loop(ctx context.Context) {
	t := time.NewTicker(sn.every)
	defer t.Stop()
	for {
		sn.mu.Lock()
		var due []*snapshot
		for k, it := range sn.items {
			if time.Since(it.asked) > snapshotKeepAsked { // asked is guarded by sn.mu
				delete(sn.items, k)
				continue
			}
			due = append(due, it)
		}
		sn.mu.Unlock()
		for _, it := range due {
			bctx, cancel := context.WithTimeout(ctx, sn.buildTimeout)
			it.rebuild(bctx) // a failed build is logged by render; the last good snapshot stays
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve answers from the snapshot of key.
func (sn *snapshots) serve(w http.ResponseWriter, r *http.Request, key string, builder func(ctx context.Context) ([]byte, int)) {
	it := sn.get(key, builder)
	body, at := it.last()
	if body == nil || time.Since(at) > sn.maxStale {
		// No snapshot yet, or the loop could not build one for a long time: build now, for this request.
		b, code := it.rebuild(r.Context())
		if code != http.StatusOK {
			writeAnswer(w, b, code)
			return
		}
		body, _ = it.last()
	}
	writeAnswer(w, body, http.StatusOK)
}

// writeAnswer sends a built answer. An error is a JSON object too ({"error": "<fixed code>"}), so
// a JSON consumer (Zabbix preprocessing) sees the failure and not "invalid JSON".
func writeAnswer(w http.ResponseWriter, body []byte, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if code != http.StatusOK {
		b, err := json.Marshal(map[string]string{"error": string(body)})
		if err != nil {
			b = []byte(`{"error":"internal error"}`)
		}
		w.WriteHeader(code)
		if _, err := w.Write(append(b, '\n')); err != nil {
			slog.Error("status api write", "err", err)
		}
		return
	}
	if _, err := w.Write(body); err != nil {
		slog.Error("status api write", "err", err)
	}
}

func newHandler(src Source, health Health, now func() time.Time, tenants []string, sn *snapshots) http.Handler {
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
		if tenant != "" {
			if _, ok := src.(ScopedSource); !ok {
				http.NotFound(w, r)
				return
			}
		}
		build := func(ctx context.Context) ([]byte, int) { return render(ctx, src, health, now, tenant) }
		if sn != nil {
			sn.serve(w, r, tenant, build)
			return
		}
		body, code := build(r.Context())
		writeAnswer(w, body, code)
	})
}

// render builds the JSON answer of one endpoint ("" = the global one). On an error it returns the
// fixed error text and the status code.
func render(ctx context.Context, src Source, health Health, now func() time.Time, tenant string) ([]byte, int) {
	const internal = "internal error"
	endpoint := "/api/v1/status"
	if tenant != "" {
		endpoint = tenantPrefix + tenant
	}
	log := slog.With("tenant", tenant, "endpoint", endpoint) // tenant "" = the global endpoint
	var hs []store.HostStatus
	var err error
	if tenant == "" {
		hs, err = src.HostStatus(ctx)
	} else {
		scoped, ok := src.(ScopedSource)
		if !ok {
			log.Error("status api source does not support tenant scoping")
			return []byte(internal), http.StatusInternalServerError
		}
		hs, err = scoped.HostStatusScoped(ctx, store.TenantScope(tenant))
	}
	if err != nil {
		log.Error("status api", "err", err)
		return []byte(internal), http.StatusInternalServerError
	}
	var rs store.RefreshState
	if health.Refresh != nil {
		if rs, err = health.Refresh(ctx); err != nil {
			log.Error("status api refresh state", "err", err)
			return []byte(internal), http.StatusInternalServerError
		}
	}
	t := now().UTC()
	hosts := make([]host, 0, len(hs))
	for _, h := range hs {
		hosts = append(hosts, convert(h))
	}
	sc := store.AllScope
	if tenant != "" {
		sc = store.TenantScope(tenant)
	}
	var af *store.ActNowFleet
	if fs, ok := src.(FleetSource); ok {
		c, err := fs.ActNowFleetScoped(ctx, sc)
		if err != nil {
			log.Error("status api fleet", "err", err)
			return []byte(internal), http.StatusInternalServerError
		}
		af = &c
	}
	fleet := convertFleet(hs, af)
	var ao *assetsObject
	var fo *feedsObject
	if health.Assets != nil {
		c, err := health.Assets(ctx, sc, t)
		if err != nil {
			log.Error("status api assets", "err", err)
			return []byte(internal), http.StatusInternalServerError
		}
		ao = &assetsObject{Affected: c.Affected, Assess: c.Assess, ReviewDue: c.ReviewDue, VersionUnknown: c.VersionUnknown}
		fo = &feedsObject{Stale: c.FeedsStale}
	}
	var co *cryptoObject
	if health.Crypto != nil {
		f, run, err := health.Crypto(ctx, sc)
		if err != nil {
			log.Error("status api crypto", "err", err)
			return []byte(internal), http.StatusInternalServerError
		}
		co = convertCrypto(f, run, t)
	}
	var resp any
	if tenant == "" {
		ho := checkHealth(health.Check)
		resp = response{Version: Version, GeneratedAt: t.Format(time.RFC3339), Hosts: hosts, Fleet: fleet,
			Health: healthObject{HistoryOK: ho.HistoryOK, HistoryViolations: ho.HistoryViolations, HistoryFailingSince: ho.HistoryFailingSince,
				AggregatesOK: ho.AggregatesOK, AggregatesViolations: ho.AggregatesViolations, AggregatesFailingSince: ho.AggregatesFailingSince,
				RollupsOK: ho.RollupsOK, RollupsViolations: ho.RollupsViolations, RollupsFailingSince: ho.RollupsFailingSince,
				TrivyDB: convertDB(health.DB), Inventory: convertRefresh(rs, t, health.MaxAge, health.Started), HostCount: len(hs),
				PlaybookCheck: convertPlaybook(health.Playbook), AuditOK: health.AuditOK == nil || health.AuditOK()}, Assets: ao, Feeds: fo, Crypto: co}
	} else {
		resp = tenantResponse{Version: Version, GeneratedAt: t.Format(time.RFC3339), Hosts: hosts, Fleet: fleet,
			Health: tenantHealthObject{TrivyDB: convertDB(health.DB), Inventory: tenantInventory(convertRefresh(rs, t, health.MaxAge, health.Started)), HostCount: len(hs)}, Assets: ao, Feeds: fo, Crypto: co}
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(resp); err != nil {
		log.Error("status api encode", "err", err)
		return []byte(internal), http.StatusInternalServerError
	}
	return buf.Bytes(), http.StatusOK
}

// tenantResponse is response with the tenant health object.
type tenantResponse struct {
	Version     int                `json:"version"`
	GeneratedAt string             `json:"generated_at"`
	Health      tenantHealthObject `json:"health"`
	Hosts       []host             `json:"hosts"`
	Fleet       fleetObject        `json:"fleet"`
	Assets      *assetsObject      `json:"assets,omitempty"`
	Feeds       *feedsObject       `json:"feeds,omitempty"`
	Crypto      *cryptoObject      `json:"crypto,omitempty"`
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
		RebootRequired: h.RebootRequired, CoverageState: h.CoverageState, AgentOutdated: h.AgentOutdated, AgentRollout: cmp.Or(h.Rollout, store.RolloutOK),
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
	out.ContainerGap, out.ContainerGapStep = h.DockerGap, inventory.ContainerGapStep(h.DockerGap, h.DockerGapUsers)
	out.ScanLimits = h.ScanLimits
	if out.ScanLimits == nil {
		out.ScanLimits = []string{}
	}
	if !h.LastScanOK.IsZero() {
		s := h.LastScanOK.UTC().Format(time.RFC3339)
		out.LastScanOK = &s
	}
	if f := h.Findings; f != nil {
		out.Findings = &findings{f.Critical, f.High, f.Medium, f.Low, f.Unknown, h.ActNow}
		out.Parked = &findings{}
		if p := h.Parked; p != nil {
			out.Parked = &findings{p.Critical, p.High, p.Medium, p.Low, p.Unknown, nil}
		}
	}
	if p := h.Programs; p != nil {
		out.ProgramFindings = &findings{p.Critical, p.High, p.Medium, p.Low, p.Unknown, nil}
	}
	if h.CoverageState == store.StateOK {
		n := h.NotCovered()
		out.NotCovered = &n
	}
	return out
}

// checkHealth turns the last results of the consistency checks into the health fields. A family without a
// finished run is not ok (0 violations, no time): unknown is not a passed check.
func checkHealth(check func(family string) store.HistoryCheckResult) healthObject {
	ho := healthObject{HistoryOK: true, AggregatesOK: true, RollupsOK: true}
	if check == nil {
		return ho
	}
	fill := func(family string, ok *bool, n *int, since **string) {
		switch r := check(family); {
		case len(r.Violations) > 0:
			t := r.FirstSeen.UTC().Format(time.RFC3339)
			*ok, *n, *since = false, len(r.Violations), &t
		case r.LastRun.IsZero():
			*ok = false
		}
	}
	fill(store.CheckHistory, &ho.HistoryOK, &ho.HistoryViolations, &ho.HistoryFailingSince)
	fill(store.CheckAggregates, &ho.AggregatesOK, &ho.AggregatesViolations, &ho.AggregatesFailingSince)
	fill(store.CheckRollups, &ho.RollupsOK, &ho.RollupsViolations, &ho.RollupsFailingSince)
	return ho
}
