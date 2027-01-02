package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// Scan states reported by HostStatus.
const (
	ScanNever  = "never"  // no scan has been attempted yet
	ScanOK     = "ok"     // the last attempt succeeded
	ScanFailed = "failed" // the last attempt failed (older findings, if any, are kept)
)

// VerifiedWindow is how far back HostStatus counts verified_fixed proposals.
const VerifiedWindow = 7 * 24 * time.Hour

// Severities holds open finding counts per severity.
type Severities struct{ Critical, High, Medium, Low, Unknown int }

// Add counts n findings of the given severity (unknown names count as Unknown).
func (v *Severities) Add(severity string, n int) {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		v.Critical += n
	case "HIGH":
		v.High += n
	case "MEDIUM":
		v.Medium += n
	case "LOW":
		v.Low += n
	default:
		v.Unknown += n
	}
}

// HostStatus is the numbers-and-states view of one host for the status API.
// It deliberately holds no CVE IDs, package names or free text.
type HostStatus struct {
	Name string
	// ZabbixName is the Zabbix technical name when it differs from Name, else empty.
	ZabbixName string
	// ScanState is ScanNever, ScanOK or ScanFailed. LastScanOK is the time of
	// the last successful scan, zero if there never was one.
	ScanState  string
	LastScanOK time.Time
	// Findings is nil until a scan succeeded at least once: unknown, not zero.
	// It sums the host's OS findings (one per CVE per source build, see
	// groupedSQL) and the findings of its successfully
	// scanned containers (one count per container, so an image used by two
	// containers counts twice).
	Findings *Severities
	// Parked counts, by severity, the host groups of Findings that have had no fix
	// for more than Store.ParkDays days (park.go). They are part of Findings, not
	// in addition to it; container findings are never parked. nil exactly when
	// Findings is nil; all zero when parking is off.
	Parked *Severities
	// Programs counts the open CVEs of detected programs (program_findings.go). They are part of Findings when Findings
	// is not nil. nil = unknown (no known CVEs and incomplete program coverage).
	Programs *Severities
	// ActNow counts the open findings that ask for an update now: a fix exists and the CVE is on
	// KEV, has an EPSS score at the floor, or the severity is critical (status_actnow.go). It is
	// nil exactly when Findings is nil (unknown, not zero).
	ActNow *int
	// OpenProposals counts all active proposals, AwaitingApproval those in
	// state open, VerifiedFixed7d verified_fixed within VerifiedWindow.
	// RolloutFailed: the host's latest proposal ended in state failed.
	OpenProposals    int
	AwaitingApproval int
	// NotAffected counts the host's findings (one per CVE per source build) that
	// are currently assessed not affected; they are not in Findings.
	NotAffected     int
	VerifiedFixed7d int
	RolloutFailed   bool
	RebootRequired  *bool // nil = unknown
	// AgentOutdated: the host does not run this server's agent bundle (another fingerprint, or none) and it delivers fresh data.
	AgentOutdated bool
	// Rollout is the agent rollout state (rollout.go): ok | template-missing | scripts-missing | scripts-outdated | scripts-waiting.
	Rollout string
	// OSPretty is the OS name the host reports. OSUnsupported is true when the host reports an OS
	// name but PatchSight has no package list or advisory data for it (CoverageState os-unsupported).
	OSPretty      string
	OSUnsupported bool
	// Coverage holds the per-source states and counts. CoverageState is the
	// summary: ok | unknown | no-distro | os-unsupported.
	Coverage
	CoverageState string
	// StaleContainers counts the containers from a last known list (the host does not report one now).
	StaleContainers int
	// Upgradable is the number of packages with a pending update. nil = unknown (never
	// inventoried, or the package or upgradable item is missing, stale or cut off): never 0.
	Upgradable *int
	aptUsable  bool
}

// HostStatus returns the status of every host in the inventory, sorted by
// name, using a fixed number of aggregate queries.
func (s *Store) HostStatus(ctx context.Context) ([]HostStatus, error) {
	return s.HostStatusScoped(ctx, AllScope)
}

// HostStatusScoped is HostStatus for the hosts in sc only. The host list is
// filtered in SQL; the per-host aggregates below are joined by host name to that
// list, so rows of hosts outside the scope are dropped. An empty scope returns
// no host.
func (s *Store) HostStatusScoped(ctx context.Context, sc Scope) ([]HostStatus, error) {
	rolls, err := s.rollups(ctx, sc)
	if err != nil {
		return nil, err
	}
	return s.hostStatus(ctx, sc, rolls)
}

// rankNames names the severity ranks of groupCounts.
var rankNames = [5]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

func (s *Store) hostStatus(ctx context.Context, sc Scope, rolls map[string]*hostRollup) ([]HostStatus, error) {
	missing := map[string]bool{}
	var out []HostStatus
	idx := map[string]int{}
	now := s.now()

	changed, err := s.bundleChangedAt(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := s.programsPending(ctx, sc)
	if err != nil {
		return nil, err
	}
	rows, err := s.queryVisibleHosts(ctx, sc, `h.name, h.zabbix_name, h.reboot_required, h.agent_bundle, h.agent_bundle_at, h.no_agent_items, h.origin_state, h.files_state, h.procs_state, h.docker_state, h.docker_gap, h.docker_gap_users, h.lang_state, h.lang_at, h.lang_truncated, h.truncated_items, h.stale_items, h.packages_at, h.updated_at, `+itemClocksSQL+`, `+scanLimitsSQL+`,
  (SELECT COUNT(*) FROM containers c WHERE c.host=h.name AND `+containerNotScanned+`),
  `+notCoveredCount+` + (SELECT COUNT(*) FROM unreadable_paths WHERE host=h.name),
  h.sandboxed_state, (SELECT COUNT(*) FROM sandboxed_apps WHERE host=h.name),
  (SELECT COUNT(*) FROM containers c WHERE c.host=h.name AND c.stale_since<>''),
  COALESCE(sc.ok, -1), COALESCE(sc.last_ok_at, ''), h.os_id, h.os_pretty`, `hosts h LEFT JOIN scan_state sc ON sc.host = h.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h HostStatus
		var reboot sql.NullBool
		var ok int
		var lastOK, trunc, stale, pkgsAt, updAt, clocks, limits, bundle, bundleAt, osID string
		var langAt string
		var noItems, langCut bool
		if err := rows.Scan(&h.Name, &h.ZabbixName, &reboot, &bundle, &bundleAt, &noItems, &h.OriginState, &h.FilesState, &h.ProcsState, &h.DockerState, &h.DockerGap, &h.DockerGapUsers, &h.LangState, &langAt, &langCut, &trunc, &stale, &pkgsAt, &updAt, &clocks, &limits, &h.ContainersNotScanned, &h.Apps, &h.SandboxedState, &h.Sandboxed, &h.StaleContainers, &ok, &lastOK, &osID, &h.OSPretty); err != nil {
			return nil, err
		}
		h.Rollout = rolloutState(noItems, bundle, bundleAt, pkgsAt, clocks, changed, now)
		h.AgentOutdated = h.Rollout == RolloutScriptsOutdated
		h.TruncatedItems = splitItems(trunc)
		h.StaleItems = ageStale(splitItems(stale), pkgsAt, updAt, clocks, now)
		h.ScanLimits = splitItems(limits)
		if langOutdated(h.LangState, langAt, now) {
			h.ScanLimits = append(h.ScanLimits, LimitLangOutdated)
		}
		if langCut || !programInventoryCurrent(h.Coverage, langAt, clocks, now) {
			missing[h.Name] = true
		}
		h.ProgramsPending = pending[h.Name]
		h.aptUsable = aptUsable(h.TruncatedItems, h.StaleItems)
		if reboot.Valid {
			h.RebootRequired = &reboot.Bool
		}
		switch ok {
		case 1:
			h.ScanState = ScanOK
		case 0:
			h.ScanState = ScanFailed
		default:
			h.ScanState = ScanNever
		}
		if t, err := time.Parse(time.RFC3339Nano, lastOK); err == nil {
			h.LastScanOK = t
			h.Findings = &Severities{} // a scan succeeded: zero is a real zero
			h.Parked = &Severities{}
		}
		h.OSUnsupported = osID == "" && h.OSPretty != ""
		switch {
		case h.OSUnsupported: // the OS is known and has no package or advisory support: not covered, whatever else is true
			h.CoverageState = StateOSUnsupported
		case len(h.TruncatedItems) > 0 || len(h.StaleItems) > 0 || len(h.ScanLimits) > 0 || h.ScanState == ScanFailed: // a cut value hides what is installed, a failed newest scan what is vulnerable: unknown beats no-distro
			h.CoverageState = StateUnknown
		case h.DockerState == StateNotCovered: // containers run that are not listed: unknown beats no-distro
			h.CoverageState = StateUnknown
		case h.OriginState == StateNoDistro:
			h.CoverageState = StateNoDistro
		case h.CoverageUnknown():
			h.CoverageState = StateUnknown
		default:
			h.CoverageState = StateOK
		}
		idx[h.Name] = len(out)
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close() // the pool has one connection: release it before more queries
	covered, err := s.coveredApps(ctx)
	if err != nil {
		return nil, err
	}
	gaps, err := s.gitGaps(ctx)
	if err != nil {
		return nil, err
	}
	third, err := s.coveredThirdParty(ctx, sc)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Apps += gaps[out[i].Name] - covered[out[i].Name] // only what is not covered counts
	}

	// each runs one grouped query and hands (host, key, n) rows to fn.
	each := func(q string, args []any, fn func(h *HostStatus, key string, n int)) error {
		rs, err := s.q().QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var host, key string
			var n int
			if err := rs.Scan(&host, &key, &n); err != nil {
				return err
			}
			if i, ok := idx[host]; ok { // rows of hosts that are gone are ignored
				fn(&out[i], key, n)
			}
		}
		return rs.Err()
	}

	// Host OS findings plus the findings of successfully scanned containers, the
	// findings assessed not affected (counted apart, not open: host findings, one
	// per source build, and container image findings, one per container and
	// finding) and the coverage counts, all from the host rollup.
	for i := range out {
		r := rolls[out[i].Name]
		if r == nil {
			continue
		}
		h := &out[i]
		h.NotAffected += r.NAHost + r.NAImg
		h.OutOfDistro, h.UnmanagedFiles, h.UnmanagedProcs = r.OutOfDistro-third[h.Name], r.UnmanagedFiles, r.UnmanagedProcs
		if h.aptUsable {
			n := r.Upgradable
			h.Upgradable = &n
		}
		if h.Findings == nil {
			continue
		}
		for rank, x := range r.GC {
			h.Findings.Add(rankNames[rank], x[0])
			h.Parked.Add(rankNames[rank], x[2])
		}
		h.Findings.Critical += r.ImgSev.Critical
		h.Findings.High += r.ImgSev.High
		h.Findings.Medium += r.ImgSev.Medium
		h.Findings.Low += r.ImgSev.Low
		h.Findings.Unknown += r.ImgSev.Unknown
	}

	// A feed download alone cannot establish a clean result. Require a completed
	// match for each linked program, including confirmations and missing mirrors.
	unmatched, err := queryAllStrings(ctx, s.q(), programLinks+`SELECT DISTINCT k.host FROM links k
WHERE `+sc.cond("k.host", "?1")+` AND NOT `+linkMatchedSQL, sc.with(sc.json())...)
	if err != nil {
		return nil, err
	}
	for _, host := range unmatched {
		missing[host] = true
	}
	programs, err := s.programCounts(ctx, sc)
	if err != nil {
		return nil, err
	}
	for i := range out {
		h := &out[i]
		p, ok := programs[h.Name]
		if !ok && (missing[h.Name] || h.ScanState != ScanOK || now.Sub(h.LastScanOK) > MaxItemAge || h.OSUnsupported || h.Apps != 0 || h.UnmanagedFiles != 0 || h.UnmanagedProcs != 0) {
			continue
		}
		h.Programs = &p
		if f := h.Findings; f != nil {
			f.Critical, f.High, f.Medium, f.Low, f.Unknown = f.Critical+p.Critical, f.High+p.High, f.Medium+p.Medium, f.Low+p.Low, f.Unknown+p.Unknown
		}
	}

	an, err := s.hostActNow(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Findings != nil {
			n := an[out[i].Name]
			out[i].ActNow = &n
		}
	}

	cutoff := s.now().Add(-VerifiedWindow).UTC().Format(time.RFC3339Nano)
	if err := each(`
SELECT host, state, COUNT(*) FROM proposal_list
WHERE (state IN `+activeStates+` OR (state='verified_fixed' AND updated_at >= ?))`+sc.hostEq("host")+`
GROUP BY host, state`, sc.with(cutoff),
		func(h *HostStatus, state string, n int) {
			if state == StateVerifiedFixed {
				h.VerifiedFixed7d += n
				return
			}
			h.OpenProposals += n
			if state == StateOpen {
				h.AwaitingApproval += n
			}
		}); err != nil {
		return nil, err
	}

	if err := each(`
SELECT host, state, 1 FROM proposal_list p
WHERE id = (SELECT MAX(id) FROM proposal_list WHERE host = p.host) AND state = 'failed'`+sc.hostEq("host"), sc.with(),
		func(h *HostStatus, _ string, _ int) { h.RolloutFailed = true }); err != nil {
		return nil, err
	}

	return out, nil
}

// aptUsable says whether the pending updates of a host are known.
func aptUsable(truncated, stale []string) bool {
	return !slices.Contains(truncated, keyUpgradable) && !slices.Contains(stale, keyUpgradable) && !slices.Contains(stale, keyPackages)
}

// UpdatesKnown says whether Upgradable is current: the same rule as the status API.
func (h HostSummary) UpdatesKnown() bool { return aptUsable(h.TruncatedItems, h.StaleItems) }

// programInventoryCurrent checks both the time the list was generated and the
// item clocks. A successful OS scan cannot fill gaps in the program inventory.
func programInventoryCurrent(c Coverage, langAt, clocks string, now time.Time) bool {
	if c.LangState != StateOK || c.FilesState != StateOK || c.ProcsState != StateOK || len(c.ScanLimits) > 0 {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, langAt)
	if err != nil || now.Sub(at) > MaxItemAge || at.Sub(now) > FutureTolerance {
		return false
	}
	for _, key := range []string{"patchsight.lang", "patchsight.unmanaged.files", "patchsight.unmanaged.procs"} {
		if !strings.Contains(","+clocks, ","+key+"=") || slices.Contains(c.StaleItems, key) || slices.Contains(c.TruncatedItems, key) {
			return false
		}
	}
	return true
}
