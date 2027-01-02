package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// LangOldAge marks a language inventory as old: the same age at which it stops proving coverage (MaxItemAge).
// (collector.MaxLangAge, 72 h, is the point where the list is dropped and unknown.)
const LangOldAge = MaxItemAge

// HostLangAge is when a host generated its current language inventory (zero At = it has none).
type HostLangAge struct {
	Host string
	At   time.Time
}

// HostRootHelper is the state of the optional root helper on one host that has it switched on.
type HostRootHelper struct {
	Host, State string
	At          time.Time // Zabbix clock of the report, zero = unknown
}

// DoctorFacts are the numbers `patchsight doctor` reports. They come from plain reads, so a
// store opened with OpenReadOnly can serve them.
type DoctorFacts struct {
	MigrationsApplied  int    // applied migrations (not counting the hold marker)
	MigrationsKnown    int    // migrations this binary knows
	MigrationLast      string // name of the newest applied migration, "" = none
	Hosts              int    // hosts of the inventory
	HostsWithInventory int    // of these, hosts that sent a package list
	NewestInventory    time.Time
	// LangInventories has one entry per host that sent a package list (parked hosts left out), by name.
	LangInventories []HostLangAge
	// RootHelpers are the hosts that report the root helper switched on (parked hosts left out), by name.
	RootHelpers []HostRootHelper
	// Rollout counts the hosts per agent rollout state that needs action (rollout.go).
	Rollout RolloutCounts
	// Uninventoried are the Zabbix hosts without any PatchSight item.
	Uninventoried []UninvHost
	// Parked are the parked hosts (hostpark.go). No other number here counts them.
	Parked []ParkedHost
	// ParkedIDs are all parked Zabbix ids, also those Parked does not show (their name belongs to another host now).
	ParkedIDs map[string]bool
	// HostsOffline counts the hosts that do not report (HostOffline), HostsScanFailed and HostsNeverScanned the hosts
	// whose newest scan attempt failed or that have none (the status API counts both as unscanned).
	HostsOffline, HostsScanFailed, HostsNeverScanned int
	Findings                                         int
	LastScan                                         time.Time // newest successful scan, zero = none
	// Crypto inventory (docs/CRYPTO-EXPOSURE.md): end of the last finished run (zero = none) and the
	// owners per verdict.
	CryptoRunEnd                                                     time.Time
	CryptoRunError                                                   string
	CryptoOwners, CryptoHigh, CryptoMedium, CryptoLow, CryptoUnknown int
	// CryptoUnknown counts only the owners that are not covered and should be: it leaves out
	// CryptoOffline (host owners that do not report, see HostOffline) and CryptoExcluded (owners the
	// config excludes from probing). Both are still listed, never hidden.
	CryptoOffline, CryptoExcluded int
	// CryptoNotCovered names the first not covered owners (at most DoctorNotCoveredMax, by name);
	// CryptoOfflineNames and CryptoExcludedNames name the first offline and excluded ones.
	// Feeds: stored state of the KEV and EPSS feeds and of the vendor sources (a missing key = never
	// tried), and the newest time a host stored usable firmware data (zero = none).
	ExploitFeeds map[string]FeedState
	VendorFeeds  map[string]VendorState
	// VendorWork is what each vendor source has to ask about (keys VendorDebian, VendorRedHat, VendorUbuntu):
	// Debian = hosts of that distro, Red Hat and Ubuntu = distinct finding CVEs on hosts of that distro.
	// 0 = nothing to ask: the refresher fetches nothing and writes no state.
	VendorWork map[string]int
	// VendorCVE is the per-CVE query state of Red Hat and Ubuntu. These sources write vendor_cve_cache and
	// no vendor_feeds row, so the doctor reads their state from here.
	VendorCVE      map[string]VendorCVEStats
	FirmwareNewest time.Time
	ArchFeed       FeedState // Arch Security Tracker; zero value = never tried
	VEXFeed        FeedState // VEX repository download; zero value = never tried
	CoverageGit    FeedState // update coverage read from the Git repository; zero value = never tried
	// ProjectLinks are the repositories of own projects per host ([project_repos]), parked hosts included.
	ProjectLinks []DoctorProjectLink
	// DigestTries is the failed sends of the weekly digest in the current retry week, per channel
	// (email, matrix); DigestLost is the last week that ended with no digest sent, per channel.
	DigestTries map[string]DigestTry
	DigestLost  map[string]int64
	// AggregatesRun is the stored last run of the aggregates consistency check (zero At = none).
	AggregatesRun                           CheckRun
	CryptoNotCovered                        []CryptoNotCovered
	CryptoOfflineNames, CryptoExcludedNames []string
	// Extraction holds only the newest failure, success and offline state of the AI precondition
	// extraction (LastError, LastErrorAt, LastOKAt, OfflineAt, OfflineSince); the counters stay zero.
	Extraction ExtractionStats
}

// CryptoHostExcluded is the crypto_hosts status of an owner that the config excludes from probing
// (the same value as cryptoscan.CryptoHostExcluded).
const CryptoHostExcluded = "excluded"

// HostOffline reports that a host does not report: the package list of its last inventory is
// older than MaxItemAge, missing or unusable. It is the test behind HostSummary.Online (the
// "offline" tile and filter of the host list). Zabbix keeps serving the last values of a host
// that is down, so the clock of the value, not the sync time, tells.
func HostOffline(packagesAt, updatedAt, staleItems string, now time.Time) bool {
	return slices.Contains(ageStale(splitItems(staleItems), packagesAt, updatedAt, "", now), keyPackages)
}

// HostsOffline returns the names (of the given ones) that are inventoried hosts and offline.
func (s *Store) HostsOffline(ctx context.Context, sc Scope, names []string) (map[string]bool, error) {
	out := map[string]bool{}
	now := s.now()
	for _, n := range names {
		var pkgs, upd, stale string
		err := s.q().QueryRowContext(ctx, `SELECT packages_at, updated_at, stale_items FROM hosts WHERE name=?1 AND `+hostScopeSQL("name", "?2"), n, sc.json()).Scan(&pkgs, &upd, &stale)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[n] = HostOffline(pkgs, upd, stale, now)
	}
	return out, nil
}

// DoctorNotCoveredMax caps CryptoNotCovered.
const DoctorNotCoveredMax = 10

// CryptoNotCovered is one UNKNOWN crypto owner with what the store keeps about it: connections
// tried (0 = none were made), the status and the probe note.
type CryptoNotCovered struct {
	OwnerKind, Owner, Status, Note string
	Probed                         int
}

// DoctorFacts reads the numbers for `patchsight doctor`. It never writes.
func (s *Store) DoctorFacts(ctx context.Context) (DoctorFacts, error) {
	var f DoctorFacts
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return f, err
	}
	f.MigrationsKnown = len(entries)
	q := s.q()
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(MAX(name), '') FROM schema_migrations WHERE name NOT LIKE '~%'`).Scan(&f.MigrationsApplied, &f.MigrationLast); err != nil {
		return f, err
	}
	if r, ok, err := s.LastCheckRun(ctx, CheckAggregates); err == nil && ok {
		f.AggregatesRun = r
	}
	var newest, scan string
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(packages_at <> ''), 0), COALESCE(MAX(packages_at), '') FROM hosts h WHERE `+notParkedSQL("h")).Scan(&f.Hosts, &f.HostsWithInventory, &newest); err != nil {
		return f, err
	}
	if f.LangInventories, err = queryAll(ctx, q,
		`SELECT h.name, CASE WHEN h.lang_state='ok' THEN h.lang_at ELSE '' END FROM hosts h WHERE h.packages_at<>'' AND `+notParkedSQL("h")+` ORDER BY h.name`,
		func(r *sql.Rows, v *HostLangAge) error {
			var at string
			if err := r.Scan(&v.Host, &at); err != nil {
				return err
			}
			v.At, _ = time.Parse(time.RFC3339, at) // unparsable = no inventory, never current
			return nil
		}); err != nil {
		return f, err
	}
	if f.RootHelpers, err = queryAll(ctx, q,
		`SELECT h.name, h.root_helper, h.root_helper_at FROM hosts h WHERE h.root_helper<>'' AND `+notParkedSQL("h")+` ORDER BY h.name`,
		func(r *sql.Rows, v *HostRootHelper) error {
			var at string
			if err := r.Scan(&v.Host, &v.State, &at); err != nil {
				return err
			}
			v.At, _ = time.Parse(time.RFC3339, at) // unparsable = unknown, never current
			return nil
		}); err != nil {
		return f, err
	}
	if f.Rollout, err = s.RolloutCountsAll(ctx); err != nil {
		return f, err
	}
	if f.Parked, err = s.ParkedHostsScoped(ctx, AllScope); err != nil {
		return f, err
	}
	if f.ParkedIDs, err = s.ParkedIDs(ctx); err != nil { // the collector's set: also parks hidden by a reused name
		return f, err
	}
	if f.Uninventoried, err = s.ListUninventoriedScoped(ctx, AllScope); err != nil {
		return f, err
	}
	if err := s.doctorHostGaps(ctx, q, &f); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&f.Findings); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(scanned_at), '') FROM scan_state WHERE ok = 1`).Scan(&scan); err != nil {
		return f, err
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(verdict='HIGH'),0), COALESCE(SUM(verdict='MEDIUM'),0), COALESCE(SUM(verdict='LOW'),0) FROM crypto_hosts`).
		Scan(&f.CryptoOwners, &f.CryptoHigh, &f.CryptoMedium, &f.CryptoLow); err != nil {
		return f, err
	}
	type unk struct {
		n                CryptoNotCovered
		pkgs, upd, stale string
		inInventory      bool
	}
	unks, err := queryAll(ctx, q, `SELECT c.owner_kind, c.owner, c.status, c.note, c.probed, COALESCE(h.packages_at,''), COALESCE(h.updated_at,''), COALESCE(h.stale_items,''), h.name IS NOT NULL
FROM crypto_hosts c LEFT JOIN hosts h ON c.owner_kind='host' AND h.name=c.owner WHERE c.verdict='UNKNOWN' ORDER BY c.owner, c.owner_kind`,
		func(r *sql.Rows, u *unk) error {
			return r.Scan(&u.n.OwnerKind, &u.n.Owner, &u.n.Status, &u.n.Note, &u.n.Probed, &u.pkgs, &u.upd, &u.stale, &u.inInventory)
		})
	if err != nil {
		return f, err
	}
	now := s.now()
	parked := map[string]bool{}
	ps, err := s.ParkedHostsScoped(ctx, AllScope)
	if err != nil {
		return f, err
	}
	for _, p := range ps {
		parked[p.Name] = true
	}
	for _, u := range unks {
		if u.n.OwnerKind == CryptoOwnerHost && parked[u.n.Owner] {
			continue
		}
		switch {
		case u.n.Status == CryptoHostExcluded:
			f.CryptoExcluded++
			if len(f.CryptoExcludedNames) < DoctorNotCoveredMax {
				f.CryptoExcludedNames = append(f.CryptoExcludedNames, u.n.Owner)
			}
		case u.inInventory && HostOffline(u.pkgs, u.upd, u.stale, now):
			f.CryptoOffline++
			if len(f.CryptoOfflineNames) < DoctorNotCoveredMax {
				f.CryptoOfflineNames = append(f.CryptoOfflineNames, u.n.Owner)
			}
		default:
			f.CryptoUnknown++
			if len(f.CryptoNotCovered) < DoctorNotCoveredMax {
				f.CryptoNotCovered = append(f.CryptoNotCovered, u.n)
			}
		}
	}
	if f.ExploitFeeds, err = s.FeedStates(ctx); err != nil {
		return f, err
	}
	if f.VendorFeeds, err = s.VendorStates(ctx); err != nil {
		return f, err
	}
	if f.VendorWork, err = s.vendorWork(ctx, q); err != nil {
		return f, err
	}
	if f.VendorCVE, err = s.vendorCVEStats(ctx, q); err != nil {
		return f, err
	}
	if f.ArchFeed, _, err = s.ArchFeedState(ctx); err != nil {
		return f, err
	}
	if f.VEXFeed, _, err = s.VEXFeedState(ctx); err != nil {
		return f, err
	}
	if f.CoverageGit, _, err = s.CoverageGitState(ctx); err != nil {
		return f, err
	}
	if f.ProjectLinks, err = s.doctorProjectLinks(ctx); err != nil {
		return f, err
	}
	f.DigestTries, f.DigestLost = map[string]DigestTry{}, map[string]int64{}
	for _, ch := range []string{"email", "matrix"} {
		if f.DigestTries[ch], err = s.DigestTry(ctx, ch); err != nil {
			return f, err
		}
		if f.DigestLost[ch], err = s.DigestLost(ctx, ch); err != nil {
			return f, err
		}
	}
	if err := lastExtraction(ctx, q, &f.Extraction); err != nil {
		return f, err
	}
	var fw string
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(updated_at), '') FROM firmware_hosts WHERE status IN ('ok','virtual')`).Scan(&fw); err != nil {
		return f, err
	}
	f.FirmwareNewest, _ = time.Parse(time.RFC3339, fw)
	run, err := s.CryptoLastRun(ctx)
	if err != nil {
		return f, err
	}
	f.CryptoRunEnd, _ = time.Parse(time.RFC3339, run.End)
	f.CryptoRunError = run.Error
	f.NewestInventory, _ = time.Parse(time.RFC3339, newest)
	f.LastScan, _ = time.Parse(time.RFC3339, scan)
	return f, nil
}

// doctorHostGaps counts the hosts whose data is not current.
func (s *Store) doctorHostGaps(ctx context.Context, q querier, f *DoctorFacts) error {
	type row struct {
		pkgs, upd, stale string
		ok               int
	}
	rows, err := queryAll(ctx, q, `SELECT h.packages_at, h.updated_at, h.stale_items, COALESCE(sc.ok, -1) FROM hosts h LEFT JOIN scan_state sc ON sc.host=h.name WHERE `+notParkedSQL("h"),
		func(r *sql.Rows, v *row) error { return r.Scan(&v.pkgs, &v.upd, &v.stale, &v.ok) })
	if err != nil {
		return err
	}
	now := s.now()
	for _, r := range rows {
		if HostOffline(r.pkgs, r.upd, r.stale, now) {
			f.HostsOffline++
		}
		switch r.ok {
		case 0:
			f.HostsScanFailed++
		case -1:
			f.HostsNeverScanned++
		}
	}
	return nil
}

// vendorWork counts what each vendor source has to ask about (see DoctorFacts.VendorWork).
func (s *Store) vendorWork(ctx context.Context, q querier) (map[string]int, error) {
	out := map[string]int{}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts WHERE os_id='debian'`).Scan(&n); err != nil {
		return nil, err
	}
	out[VendorDebian] = n
	for _, src := range []struct {
		key string
		ids []string
	}{{VendorRedHat, RedHatFamily}, {VendorUbuntu, []string{"ubuntu"}}} {
		args := make([]any, len(src.ids))
		for i, o := range src.ids {
			args[i] = o
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(src.ids)), ",")
		if err := q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.vuln_id) FROM findings f JOIN hosts h ON h.name=f.host
			WHERE h.os_id IN (`+ph+`) AND f.vuln_id LIKE 'CVE-%'`, args...).Scan(&n); err != nil {
			return nil, err
		}
		out[src.key] = n
	}
	return out, nil
}

// SlowAnswerPrefix starts the stored error of a per-CVE query where the service was connected but answered
// too slowly. The doctor does not count it as a sign of a broken service.
const SlowAnswerPrefix = "slow answer: "

// VendorCVEStats is the state of one per-CVE vendor source, from vendor_cve_cache.
type VendorCVEStats struct {
	OK        int    // CVEs whose last query worked
	NotFound  int    // of these, CVEs whose last answer was HTTP 404
	Known     int    // of these, CVEs where the answer type is recorded (not_found is set); old rows are unknown
	Failed    int    // CVEs whose last query failed
	Slow      int    // of these, CVEs that failed with a slow answer (SlowAnswerPrefix)
	Pending   int    // finding CVEs of the distro never asked yet
	NewestOK  string // RFC3339Nano, "" = none
	NewestTry string
	LastError string // error of the newest failed try, "" = none
	ErrorAt   string // time of that try
	// FailedOldestOK is the oldest last_ok among the failed CVEs that worked once ("" = none; slow answers
	// do not count). A CVE
	// that failed and whose last_ok is old has failed in more than one round: the refresher asks a
	// CVE again, and a success would renew last_ok.
	FailedOldestOK string // RFC3339Nano
	FailedNeverOK  int    // failed CVEs that never worked (a new CVE and a lasting failure look the same)
}

// vendorCVEStats reads the per-CVE query state of Red Hat and Ubuntu.
func (s *Store) vendorCVEStats(ctx context.Context, q querier) (map[string]VendorCVEStats, error) {
	out := map[string]VendorCVEStats{}
	for _, src := range []struct {
		key string
		ids []string
	}{{VendorRedHat, RedHatFamily}, {VendorUbuntu, []string{"ubuntu"}}} {
		var st VendorCVEStats
		if err := q.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(c.last_ok<>''),0),
			COALESCE(SUM(c.not_found=1),0), COALESCE(SUM(c.last_ok<>'' AND c.not_found IS NOT NULL),0),
			COALESCE(SUM(c.error<>''),0), COALESCE(SUM(c.error LIKE ?),0),
			COALESCE(MAX(c.last_ok),''), COALESCE(MAX(c.last_try),'')
			FROM vendor_cve_cache c WHERE c.source=?`, SlowAnswerPrefix+"%", src.key).Scan(&st.OK, &st.NotFound, &st.Known, &st.Failed, &st.Slow, &st.NewestOK, &st.NewestTry); err != nil {
			return nil, err
		}
		if err := q.QueryRowContext(ctx, `SELECT COALESCE(error,''), COALESCE(last_try,'') FROM vendor_cve_cache
			WHERE source=? AND error<>'' ORDER BY last_try DESC LIMIT 1`, src.key).Scan(&st.LastError, &st.ErrorAt); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err := q.QueryRowContext(ctx, `SELECT COALESCE(MIN(CASE WHEN last_ok<>'' AND error NOT LIKE ? THEN last_ok END),''), COALESCE(SUM(last_ok=''),0)
			FROM vendor_cve_cache WHERE source=? AND error<>''`, SlowAnswerPrefix+"%", src.key).Scan(&st.FailedOldestOK, &st.FailedNeverOK); err != nil {
			return nil, err
		}
		args := []any{src.key}
		for _, o := range src.ids {
			args = append(args, o)
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(src.ids)), ",")
		if err := q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT f.vuln_id) FROM findings f JOIN hosts h ON h.name=f.host
			WHERE h.os_id IN (`+ph+`) AND f.vuln_id LIKE 'CVE-%'
			AND NOT EXISTS (SELECT 1 FROM vendor_cve_cache c WHERE c.source=? AND c.cve=f.vuln_id)`, append(args[1:], src.key)...).Scan(&st.Pending); err != nil {
			return nil, err
		}
		out[src.key] = st
	}
	return out, nil
}
