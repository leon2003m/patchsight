package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"patchsight/internal/inventory"
)

// Finding is one CVE matched to one installed package of a host.
type Finding struct {
	Host         string
	Ecosystem    string // os | pypi | npm | ... ("" is stored as os)
	Pkg          string
	Installed    string
	Path         string // pypi/npm: one example location of the package
	VulnID       string
	Severity     string // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
	FixedVersion string // empty = no fix available
	// WaitingFix: a container finding that waits for upstream (upstream_wait.go). The version that fixes the
	// package, which no newer upstream release delivers yet; FixedVersion is then "".
	WaitingFix string
	// FixInferred says where FixedVersion comes from: FixScanner (the scanner), FixInferredSecurity
	// or FixInferredUpdate (the version apt offers; the scanner had none, see inferfix.go).
	FixInferred int
	Status      string // Trivy status, e.g. affected, fixed, will_not_fix, fix_deferred
	Title       string
	// Description is the advisory text from Trivy (untrusted, at most
	// MaxDescriptionBytes). SaveScan keeps it per CVE id in cve_descriptions; it
	// is not a column of findings and reads leave it empty.
	Description string
	URL         string
	FirstSeen   string
	// SeenSinceStart: FirstSeen of a container finding is only the start of recording (the
	// container was already running then); the finding may be older. Never set for host findings.
	SeenSinceStart bool
	LastSeen       string

	// Derived from Trivy's CVSS vectors and CWE ids (see package vuln); "unknown"
	// when Trivy had nothing usable. The attack vector is the most exposed of
	// all sources. RemoteUnauth: attack vector network and no privileges needed.
	AttackVector    string // network | adjacent | local | physical | unknown
	PrivRequired    string // none | low | high | unknown
	UserInteraction string // none | required | unknown
	Impact          string // code-exec | auth-bypass | privesc | memory-corruption | info-leak | dos | other | unknown
	RemoteUnauth    bool
	// KEV: the CVE is on the CISA KEV catalogue (read from the stored group row or
	// looked up; it keeps a finding without a fix out of tier watch).
	KEV bool

	// VexStatus, VexStatement, VexSource and VexURL: the maintainer's VEX statement
	// Trivy applied to an image finding (cleaned, capped), "" = none. Only the image
	// scan sets them; reads fill Vex instead.
	VexStatus, VexStatement, VexSource, VexURL string
	// Vex is the maintainer statement of a container finding as read (nil = none).
	Vex *MaintainerVex

	// SourceName and SourceVersion: the source package of an OS finding, from the
	// SBOM component Trivy matched ("" for language findings and rows of scans
	// from before the source was stored). With them set, the counting unit is
	// (host, VulnID, SourceName, SourceVersion); without, (host, VulnID, Pkg, Installed).
	SourceName, SourceVersion string

	// Derived by the grouped lists (never stored): the binary packages of the
	// group (nil for a row that was not grouped) and whether the group belongs
	// to an installed kernel build that is not booted (see KernelInactive).
	Binaries       []string
	KernelInactive bool
	// KernelContainer: the group is a kernel package of a host that is a
	// container (KernelInactive is set too: tier plan, never hidden).
	KernelContainer bool
	// KernelRebootPending: a kernel group on a host with a pending reboot whose
	// fix is already installed as a newer build; only the reboot is missing. The
	// tier is not changed.
	KernelRebootPending bool
	// Orphaned: an OS group whose binaries are all known only to dpkg's status
	// file on this host (out_of_distro origin "dpkg-status": no configured
	// archive carries the installed version). Derived at read time; the priority is not changed.
	Orphaned bool
	// ThirdParty: an OS group whose binaries are all packages of a third-party apt
	// repository (out_of_distro, origin other than dpkg-status); ThirdPartyOrigin
	// is that origin (untrusted text, escape it). ThirdPartyLowered: the group was
	// moved to the plan tier (see thirdparty.go). Derived at read time.
	ThirdParty        bool
	ThirdPartyOrigin  string
	ThirdPartyLowered bool
	// Assessment is the current assessment of (host, CVE), nil if there is none
	// (see assessment.go). Derived by the grouped lists, never stored here.
	Assessment *Assessment
}

// ScanState records the last scan attempt of a host.
type ScanState struct {
	ScanBase  // the host and inventory of the last successful scan
	InputHash string
	DBVersion string
	ScannedAt string
	OK        bool
	Error     string
	Limits    []string // Limit* of the last successful scan
}

// ScanTarget is a host the scanner should look at.
type ScanTarget struct {
	Name string
	OS   inventory.OS
}

// ScanTargets lists all hosts.
func (s *Store) ScanTargets(ctx context.Context) ([]ScanTarget, error) {
	return queryAll(ctx, s.db, `SELECT name, os_id, os_version, os_pretty FROM hosts ORDER BY name`,
		func(r *sql.Rows, t *ScanTarget) error { return r.Scan(&t.Name, &t.OS.ID, &t.OS.Version, &t.OS.Pretty) })
}

// FillHostOSScoped sets HostOS on the host package rows (Container == "") of rows: one
// batched read of hosts.os_pretty for the distinct hosts of the page, no query per row.
func (s *Store) FillHostOSScoped(ctx context.Context, sc Scope, rows []ListedFinding) error {
	seen := map[string]bool{}
	var names []string
	for i := range rows {
		if rows[i].Container == "" && !seen[rows[i].Host] {
			seen[rows[i].Host] = true
			names = append(names, rows[i].Host)
		}
	}
	if len(names) == 0 {
		return nil
	}
	nj, _ := json.Marshal(names) // []string always marshals
	pretty := map[string]string{}
	rs, err := s.q().QueryContext(ctx, `SELECT h.name, h.os_pretty FROM hosts h WHERE `+sc.cond("h.name", "?1")+` AND h.name IN (SELECT value FROM json_each(?2))`, sc.with(sc.json(), string(nj))...)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		var name, p string
		if err := rs.Scan(&name, &p); err != nil {
			return err
		}
		pretty[name] = p
	}
	if err := rs.Err(); err != nil {
		return err
	}
	for i := range rows {
		if rows[i].Container == "" {
			rows[i].HostOS = pretty[rows[i].Host]
		}
	}
	return nil
}

// GetScanState returns the scan state of a host; ok=false if never scanned.
func (s *Store) GetScanState(ctx context.Context, host string) (st ScanState, ok bool, err error) {
	var okInt int
	var limits string
	err = s.db.QueryRowContext(ctx,
		`SELECT input_hash, db_version, scanned_at, ok, error, limits, zabbix_id, inv_key FROM scan_state WHERE host=?`, host).
		Scan(&st.InputHash, &st.DBVersion, &st.ScannedAt, &okInt, &st.Error, &limits, &st.ZabbixID, &st.InvKey)
	if err == sql.ErrNoRows {
		return st, false, nil
	}
	st.OK = okInt == 1
	st.Limits = splitItems(limits)
	return st, err == nil, err
}

// Scan limits: why a successful host scan could not judge everything. The
// values are fixed strings (status API, UI), never text from Trivy.
const (
	// LimitOSEOL: the OS release is end of life; the DB advisories for it stop.
	LimitOSEOL = "os-eol"
	// LimitOSUnknown: the Trivy DB has no data for the OS release (newer than
	// the DB, or not a release it knows), so zero findings prove nothing.
	LimitOSUnknown = "os-unknown"
	// LimitFindingsRejected: report entries failed validation and were dropped.
	LimitFindingsRejected = "findings-rejected"
	// LimitFindingsCapped: the scan found more findings than PatchSight keeps
	// per host or image; the lowest severities were dropped.
	LimitFindingsCapped = "findings-capped"
	// LimitLangTruncated: the host cut its Python/npm list at the cap.
	LimitLangTruncated = "lang-truncated"
	// LimitFeedStale: the advisory data of the host's distribution (the Arch Linux Security
	// Tracker) is older than three refresh intervals, so a missing finding proves nothing.
	LimitFeedStale = "feed-stale"
	// LimitScanOutdated: the inventory or the Zabbix host of the name changed since the last successful scan.
	LimitScanOutdated = "scan-outdated"
	// LimitLangOutdated: the language inventory is older than MaxItemAge; its last findings are kept.
	LimitLangOutdated = "lang-outdated"
)

// ScanBase is the host and inventory a scan reads: the Zabbix host id and the key of the scan input (inventoryKey).
type ScanBase struct{ ZabbixID, InvKey string }

// ErrScanOutdated: the host or its inventory changed while the scan ran; the result is not stored.
var ErrScanOutdated = errors.New("the host or its inventory changed during the scan")

// ScanBaseOf returns the base of a host. A scanner reads it before it reads the inventory.
func (s *Store) ScanBaseOf(ctx context.Context, host string) (ScanBase, error) {
	var b ScanBase
	err := s.db.QueryRowContext(ctx, `SELECT zabbix_id, inv_key FROM hosts WHERE name=?`, host).Scan(&b.ZabbixID, &b.InvKey)
	if errors.Is(err, sql.ErrNoRows) {
		return b, nil
	}
	return b, err
}

// inventoryKey identifies what a vulnerability scan reads from a snapshot: the OS, the packages and the language
// packages, in any order.
func inventoryKey(h HostSnapshot) string {
	lines := make([]string, 0, len(h.Packages))
	for _, p := range h.Packages {
		lines = append(lines, strings.Join([]string{p.Name, p.Version, p.Arch, p.SourceName, p.SourceVersion}, "\t"))
	}
	lang := "unknown"
	if h.Lang != nil {
		lang = "ok"
		for _, l := range h.Lang.Packages {
			lines = append(lines, strings.Join([]string{"lang", l.Ecosystem, l.Name, l.Version}, "\t"))
		}
	}
	slices.Sort(lines)
	sum := sha256.Sum256([]byte(strings.Join(append([]string{h.OS.ID, h.OS.Version, lang}, lines...), "\n")))
	return hex.EncodeToString(sum[:])
}

// SaveScanAt is SaveScanLimits for a scan of base: it fails with ErrScanOutdated when the host or its inventory is
// not that any more.
func (s *Store) SaveScanAt(ctx context.Context, base ScanBase, host, inputHash, dbVersion string, fs []Finding, replaceLang bool, limits []string) error {
	return s.saveScan(ctx, &base, host, inputHash, dbVersion, fs, replaceLang, limits)
}

// SaveScan replaces all findings of the host in one transaction and records
// the scan state. first_seen is kept for findings that were already present.
func (s *Store) SaveScan(ctx context.Context, host, inputHash, dbVersion string, fs []Finding) error {
	return s.saveScan(ctx, nil, host, inputHash, dbVersion, fs, true, nil)
}

// SaveScanLimits is SaveScan that also records the scan limits (see Limit*) and
// says whether the language-package findings are replaced (false: the host's
// Python/npm inventory is unknown right now, keep the last known ones).
func (s *Store) SaveScanLimits(ctx context.Context, host, inputHash, dbVersion string, fs []Finding, replaceLang bool, limits []string) error {
	return s.saveScan(ctx, nil, host, inputHash, dbVersion, fs, replaceLang, limits)
}

// SaveScanKeepLang is SaveScan for a scan that did not include the host's
// Python/npm packages (their inventory is unknown right now): the earlier
// language-package findings are kept, not replaced by "none".
func (s *Store) SaveScanKeepLang(ctx context.Context, host, inputHash, dbVersion string, fs []Finding) error {
	return s.saveScan(ctx, nil, host, inputHash, dbVersion, fs, false, nil)
}

// loadFirstSeen reads the first_seen of the findings a query returns, by the key its scan fills. A
// row or iteration error fails the call.
func loadFirstSeen[K comparable](ctx context.Context, tx *sql.Tx, q string, scan func(r *sql.Rows, k *K, ts *string) error, args ...any) (map[K]string, error) {
	rows, err := queryAllTx(ctx, tx, q, func(r *sql.Rows, e *struct {
		k  K
		ts string
	}) error {
		return scan(r, &e.k, &e.ts)
	}, args...)
	if err != nil {
		return nil, err
	}
	first := make(map[K]string, len(rows))
	for _, e := range rows {
		first[e.k] = e.ts
	}
	return first, nil
}

func (s *Store) saveScan(ctx context.Context, base *ScanBase, host, inputHash, dbVersion string, fs []Finding, replaceLang bool, limits []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var current ScanBase
	if err := tx.QueryRowContext(ctx, `SELECT zabbix_id, inv_key FROM hosts WHERE name=?`, host).Scan(&current.ZabbixID, &current.InvKey); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if base != nil && *base != current {
		return ErrScanOutdated
	}
	type key struct{ eco, pkg, installed, id string }
	first, err := loadFirstSeen(ctx, tx, `SELECT ecosystem, pkg, installed, vuln_id, first_seen FROM findings WHERE host=?`,
		func(r *sql.Rows, k *key, ts *string) error { return r.Scan(&k.eco, &k.pkg, &k.installed, &k.id, ts) }, host)
	if err != nil {
		return err
	}
	pvBefore, err := hostPkgVulnSet(ctx, tx, host) // package_vuln.go: only the packages that change are counted again
	if err != nil {
		return err
	}
	// Advisory findings (github-repo) belong to the advisory matcher and nvd-cpe findings to the
	// third-party matcher: a Trivy scan neither deletes nor writes them.
	// Language findings of a scan that another machine (or an unknown one) left under this name are dropped
	// even when this scan cannot replace them, so they never pass to this machine as its own.
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(zabbix_id,'') FROM scan_state WHERE host=?`, host).Scan(&owner); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	dropLang := replaceLang || owner != current.ZabbixID
	if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE host=? AND ecosystem NOT IN (?3,?4) AND (?2 OR ecosystem='os')`,
		host, dropLang, EcoGitHubRepo, EcoNVDCPE); err != nil {
		return err
	}
	now := s.ts()
	for _, f := range fs {
		if f.Ecosystem == "" {
			f.Ecosystem = EcoOS
		}
		if (!replaceLang && f.Ecosystem != EcoOS) || f.Ecosystem == EcoGitHubRepo || f.Ecosystem == EcoNVDCPE {
			continue
		}
		f = f.withDefaults()
		fs := first[key{f.Ecosystem, f.Pkg, f.Installed, f.VulnID}]
		if fs == "" {
			fs = now
		}
		if err := saveDescriptionTx(ctx, tx, f.VulnID, f.Description, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version)
			 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			host, f.Ecosystem, f.Pkg, f.Installed, f.Path, f.VulnID, f.Severity, f.FixedVersion, f.Status, f.Title, f.URL, fs, now,
			f.AttackVector, f.PrivRequired, f.UserInteraction, f.Impact, f.RemoteUnauth, f.SourceName, f.SourceVersion); err != nil {
			return err
		}
	}
	if err := s.restoreThirdTx(ctx, tx, host); err != nil { // thirdparty_match.go
		return err
	}
	if s.hist.Enabled { // patch history hook (history_life.go)
		hid, err := histHostID(ctx, tx, host)
		if err != nil {
			return err
		}
		if err := s.histOnScan(ctx, tx, histScanInput{Host: host, HostID: hid, At: s.histNow(), Findings: fs, ReplaceLang: replaceLang, Limits: limits}); err != nil {
			return err
		}
	}
	if _, err := s.applyInferredFixes(ctx, tx, []string{host}); err != nil { // inferfix.go
		return err
	}
	if err := s.suppressThirdTx(ctx, tx, host); err != nil {
		return err
	}
	pvAfter, err := hostPkgVulnSet(ctx, tx, host)
	if err != nil {
		return err
	}
	if err := markPkgVulnChanges(ctx, tx, pvBefore, pvAfter); err != nil {
		return err
	}
	if err := s.refreshGroupsAndSummary(ctx, tx, `host=?`, host); err != nil {
		return err
	}
	if err := refreshHostPkgStats(ctx, tx, host); err != nil {
		return err
	}
	if err := s.refreshRollups(ctx, tx, []string{host}, partFind|partSplit|partPkg); err != nil {
		return err
	}
	if err := s.refreshPackageVuln(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO scan_state(host,input_hash,db_version,scanned_at,last_ok_at,ok,error,limits,zabbix_id,inv_key)
		 VALUES (?1,?2,?3,?4,?5,1,'',?6,?7,?8)
		 ON CONFLICT(host) DO UPDATE SET zabbix_id=excluded.zabbix_id, inv_key=excluded.inv_key, input_hash=excluded.input_hash, db_version=excluded.db_version,
		   scanned_at=excluded.scanned_at, last_ok_at=excluded.last_ok_at, ok=1, error='', limits=excluded.limits`,
		host, inputHash, dbVersion, now, now, strings.Join(limits, ","), current.ZabbixID, current.InvKey); err != nil {
		return err
	}
	return tx.Commit()
}

// SaveScanFailure records a failed attempt. Old findings and the old hash and
// DB version stay, so the UI keeps showing the last good result.
func (s *Store) SaveScanFailure(ctx context.Context, host, msg string) error {
	if len(msg) > 300 {
		msg = strings.ToValidUTF8(msg[:300], "?")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO scan_state(host,input_hash,db_version,scanned_at,ok,error) VALUES (?,'','',?,0,?)
		 ON CONFLICT(host) DO UPDATE SET scanned_at=excluded.scanned_at, ok=0, error=excluded.error`,
		host, s.ts(), msg); err != nil {
		return err
	}
	if err := s.histOnScanFailure(ctx, tx, host, s.histNow(), msg); err != nil { // patch history hook
		return err
	}
	return tx.Commit()
}

// goneHostTables are the per-host tables PruneScans clears; each has an index
// that leads with host, which goneHosts walks one host at a time.
var goneHostTables = []string{"findings", "third_party_suppressed", "finding_groups", "finding_group_counts", "finding_group_status", "funnel_units", "host_pkg_stats", "scan_state"}

// goneHosts lists the hosts that have rows in table but are no longer in hosts.
// It hops from host to host over the host-leading index (a loose index scan), so
// it costs one probe per host and not a pass over every row of the table.
func goneHosts(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `WITH RECURSIVE h(n) AS (
  SELECT min(host) FROM `+table+`
  UNION ALL
  SELECT (SELECT min(host) FROM `+table+` WHERE host > h.n) FROM h WHERE h.n IS NOT NULL
) SELECT n FROM h WHERE n IS NOT NULL AND n NOT IN (SELECT name FROM hosts)`) // #nosec G202 -- constant table names
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// PruneScans removes findings and scan state of hosts that are gone. It runs
// every minute and usually finds nothing, so it first looks the gone hosts up by
// name (cheap, host-leading indexes) and only then deletes per host. The
// description and precondition cache is pruned by PruneCVEText (daily).
func (s *Store) PruneScans(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	seen := map[string]bool{}
	var gone []string
	for _, t := range goneHostTables {
		hs, err := goneHosts(ctx, tx, t)
		if err != nil {
			return err
		}
		for _, h := range hs {
			if !seen[h] {
				seen[h] = true
				gone = append(gone, h)
			}
		}
	}
	if len(gone) == 0 {
		return nil // nothing to do: the deferred rollback ends the read transaction
	}
	var sortKeys []aggKey
	for _, h := range gone {
		ks, err := s.pruneGoneSummary(ctx, tx, h)
		if err != nil {
			return err
		}
		sortKeys = append(sortKeys, ks...)
		for _, t := range goneHostTables {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE host=?`, h); err != nil { // #nosec G202 -- constant table names
				return err
			}
		}
	}
	if err := s.refreshSortKeys(ctx, tx, sortKeys); err != nil { // the rows are gone now
		return err
	}
	return tx.Commit()
}

// PruneCVEText removes the cached description and precondition result of CVEs
// that no finding group names any more (finding_groups_vulnid serves the probe).
func (s *Store) PruneCVEText(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range []string{"cve_descriptions", "cve_preconditions"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE NOT EXISTS (SELECT 1 FROM finding_groups g WHERE g.vuln_id=`+t+`.vuln_id)`); err != nil { // #nosec G202 -- constant table names
			return err
		}
	}
	return tx.Commit()
}

// FindingFilter selects findings. Zero values mean "no filter".
//
// Findings whose attack vector or impact is unknown are NOT hidden by the
// vector, impact and remote filters: they are included (and counted in
// FindingList), unless HideUnknown is set. The same holds for hosts without a
// known IP under the Hosts filter.
//
// Host findings are grouped: one result per (host, CVE, source package,
// source version), see GroupFindings. The package search matches the source
// name and every binary package name of a group.
type FindingFilter struct {
	Host, Severity string
	Vector, Impact string // "" = any
	RemoteUnauth   bool   // only network + no privileges required (plus unknown vectors)
	Query          string // substring of CVE id, package (source or binary) or title
	HideUnknown    bool   // with a vector/impact/remote filter: drop the unknown ones
	// Hosts restricts to these hosts (a subnet filter resolved by the caller);
	// nil = no restriction, empty non-nil = no host matches.
	Hosts []string
	// Kernel: "" (all) | KernelOnlyInactive | KernelOnlyActive (everything that
	// is not an installed kernel build that is not booted).
	Kernel string
	// Orphan: "" (all) | OrphanOnly | OrphanNone (everything that is not orphaned).
	Orphan string
	// ThirdParty: "" (all) | ThirdOnly | ThirdNone (everything that is not third-party).
	ThirdParty string
	// InHostKernel: only the kernel groups of a system-container host (they are
	// left out of every other list, see IsSystemContainer).
	InHostKernel bool
	// scope is set by the Scoped list methods; the zero value matches nothing.
	scope Scope
	// noPrefilter is set for a broad search (broadSearch): the reads leave the dictionary prefilter out.
	noPrefilter bool
}

// Values of FindingFilter.Orphan.
const (
	OrphanOnly = "only"
	OrphanNone = "none"
)

// Values of FindingFilter.ThirdParty.
const (
	ThirdOnly = "only"
	ThirdNone = "none"
)

// Values of FindingFilter.Kernel.
const (
	KernelOnlyInactive = "inactive"
	KernelOnlyActive   = "active"
	KernelOnlyReboot   = "reboot" // fixed build installed, reboot pending
)

// FindingList is the result of ListFindingsFiltered.
type FindingList struct {
	Findings []Finding
	// Assessed are the groups with a current, unexpired not_affected assessment.
	// They are not in Findings, Total or the unknown counts.
	Assessed []Finding
	Total    int // matching groups
	// UnknownVector and UnknownImpact count matching groups whose attack vector
	// or impact is unknown.
	UnknownVector, UnknownImpact int
}

// likeEscape escapes the LIKE wildcards of s (ESCAPE '\').
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

const maxQueryRunes = 100

// where builds the row filter. host=true is for the findings table (the
// package search then also matches the source name and sibling binaries of
// the same source build); host=false for the container query, whose rows have
// no source.
func (f FindingFilter) where(host bool) (string, []any) {
	q := f.Query
	if r := []rune(q); len(r) > maxQueryRunes {
		q = string(r[:maxQueryRunes])
	}
	pat := ""
	if q != "" {
		pat = "%" + likeEscape(q) + "%"
	}
	hostsJSON := ""
	if f.Hosts != nil {
		b, _ := json.Marshal(f.Hosts) // []string always marshals
		hostsJSON = string(b)
	}
	pkgMatch := `pkg LIKE ?7 ESCAPE '\'`
	if host {
		pkgMatch += ` OR (source_name<>'' AND (source_name LIKE ?7 ESCAPE '\' OR EXISTS (SELECT 1 FROM findings g WHERE g.host=findings.host AND g.vuln_id=findings.vuln_id
   AND g.source_name=findings.source_name AND g.source_version=findings.source_version AND g.pkg LIKE ?7 ESCAPE '\')))`
	}
	// A bound parameter inside an OR is no index constraint: with a host set
	// the predicate is a plain equality so the per-host indexes serve it.
	hostSQL := `?1=''`
	if f.Host != "" {
		hostSQL = `host=?1`
	}
	where := ` WHERE ` + hostSQL + ` AND (?2='' OR severity=?2)
 AND (?3='' OR attack_vector=?3 OR (?4=0 AND ?3='network' AND attack_vector='unknown'))
 AND (?5='' OR impact=?5 OR (?4=0 AND impact='unknown'))
 AND (?6=0 OR remote_unauth=1 OR (?4=0 AND attack_vector='unknown'))
 AND (?7='' OR vuln_id LIKE ?7 ESCAPE '\' OR title LIKE ?7 ESCAPE '\' OR ` + pkgMatch + `)
 AND HOSTSSQL
 AND ` + hostScopeSQL("host", "?9")
	where = strings.Replace(where, "HOSTSSQL", hostsSQL("host", f.Hosts != nil), 1)
	return where, []any{f.Host, f.Severity, f.Vector, f.HideUnknown, f.Impact, f.RemoteUnauth, pat, hostsJSON, f.scope.json()}
}

// hostsSQL is the FindingFilter.Hosts clause on column col (bound as ?8). With a
// host set it is a plain IN, which the per-host indexes serve (a bound parameter
// inside an OR is no index constraint); without one it is constant true.
func hostsSQL(col string, set bool) string {
	if set {
		return col + ` IN (SELECT value FROM json_each(?8))`
	}
	return `?8=''`
}

// ListFindingsFiltered returns the matching grouped findings (at most limit)
// ordered by severity, then remote-unauthenticated first, then impact (worst
// first). See GroupFindings for the counting unit.
//
// This variant sees every host: it is for the scanner, notifier and status
// code. The web UI uses ListFindingsFilteredScoped.
func (s *Store) ListFindingsFiltered(ctx context.Context, f FindingFilter, limit int) (FindingList, error) {
	return s.ListFindingsFilteredScoped(ctx, AllScope, f, limit)
}

// ListFindingsFilteredScoped is ListFindingsFiltered restricted to the hosts in sc.
func (s *Store) ListFindingsFilteredScoped(ctx context.Context, sc Scope, f FindingFilter, limit int) (FindingList, error) {
	f.scope = sc
	all, err := s.hostGroups(ctx, f)
	if err != nil {
		return FindingList{}, err
	}
	gs, assessed := splitAssessed(all)
	slices.SortFunc(assessed, compareFinding)
	l := FindingList{Total: len(gs), Assessed: assessed}
	for _, g := range gs {
		if g.AttackVector == Unknown {
			l.UnknownVector++
		}
		if g.Impact == Unknown {
			l.UnknownImpact++
		}
	}
	slices.SortFunc(gs, compareFinding)
	if len(gs) > limit {
		gs = gs[:limit]
	}
	l.Findings = gs
	return l, nil
}

// ListFindings returns the grouped findings ordered by severity (worst first),
// then host, package and id. host and severity are optional filters. It
// returns at most limit groups and the total number of groups matching.
func (s *Store) ListFindings(ctx context.Context, host, severity string, limit int) ([]Finding, int, error) {
	return s.ListFindingsScoped(ctx, AllScope, host, severity, limit)
}

// ListFindingsScoped is ListFindings restricted to the hosts in sc.
func (s *Store) ListFindingsScoped(ctx context.Context, sc Scope, host, severity string, limit int) ([]Finding, int, error) {
	if host == "" {
		return s.listFindingsPage(ctx, sc, severity, limit)
	}
	l, err := s.ListFindingsFilteredScoped(ctx, sc, FindingFilter{Host: host, Severity: severity}, limit)
	return l.Findings, l.Total, err
}

// ListFindingsPageScoped is ListFindingsScoped for the lists that read the stored groups (the MCP tool
// list_vulns): with a host too it walks the index finding_groups_list and stops after the limit. The rows come
// from finding_groups, so they have no FixInferred (ListFindingsScoped with a host fills it).
func (s *Store) ListFindingsPageScoped(ctx context.Context, sc Scope, host, severity string, limit int) ([]Finding, int, error) {
	if useFindingsListSQL {
		return s.listFindingsPageHost(ctx, sc, host, severity, nil, limit)
	}
	return s.ListFindingsScoped(ctx, sc, host, severity, limit)
}

// compareFinding orders findings by severity, remote-unauthenticated first,
// impact (worst first), no fix first, host, package and id.
func compareFinding(a, b Finding) int {
	if c := rankOf(severityRank, a.Severity) - rankOf(severityRank, b.Severity); c != 0 {
		return c
	}
	if a.RemoteUnauth != b.RemoteUnauth {
		if a.RemoteUnauth {
			return -1
		}
		return 1
	}
	if c := impactRank(a.Impact) - impactRank(b.Impact); c != 0 {
		return c
	}
	if (a.FixedVersion == "") != (b.FixedVersion == "") {
		if a.FixedVersion == "" {
			return -1
		}
		return 1
	}
	for _, c := range []int{strings.Compare(a.Host, b.Host), strings.Compare(a.Pkg, b.Pkg), strings.Compare(a.VulnID, b.VulnID)} {
		if c != 0 {
			return c
		}
	}
	return 0
}

const (
	findingCols  = `host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version,fix_inferred`
	findingOrder = ` ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
 remote_unauth DESC, ` + impactRankSQL + `, (fixed_version='') DESC, host, pkg, vuln_id`
)

func scanFinding(r *sql.Rows, f *Finding) error {
	return r.Scan(&f.Host, &f.Ecosystem, &f.Pkg, &f.Installed, &f.Path, &f.VulnID, &f.Severity, &f.FixedVersion,
		&f.Status, &f.Title, &f.URL, &f.FirstSeen, &f.LastSeen, &f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.SourceName, &f.SourceVersion, &f.FixInferred)
}

// HostPackages returns the installed packages of a host (any host: scanner use).
func (s *Store) HostPackages(ctx context.Context, host string) ([]inventory.Package, error) {
	return s.hostPackages(ctx, host)
}

// HostPackagesScoped is HostPackages for a host in sc; a host outside the scope
// has no packages (nil).
func (s *Store) HostPackagesScoped(ctx context.Context, sc Scope, host string) ([]inventory.Package, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		return nil, err
	}
	return s.hostPackages(ctx, host)
}

func (s *Store) hostPackages(ctx context.Context, host string) ([]inventory.Package, error) {
	return queryAll(ctx, s.db, `SELECT name,version,arch,source_name,source_version FROM packages WHERE host=?`,
		func(r *sql.Rows, p *inventory.Package) error {
			return r.Scan(&p.Name, &p.Version, &p.Arch, &p.SourceName, &p.SourceVersion)
		}, host)
}

// PackagesAt returns when Zabbix recorded the host's package list, or "" if
// unknown (RFC3339Nano, UTC).
func (s *Store) PackagesAt(ctx context.Context, host string) (string, error) {
	var at string
	err := s.db.QueryRowContext(ctx, `SELECT packages_at FROM hosts WHERE name=?`, host).Scan(&at)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return at, err
}

// SetClock replaces the time source (tests).
func (s *Store) SetClock(now func() time.Time) { s.now, s.fakeClock = now, true }
