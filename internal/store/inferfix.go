package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"patchsight/internal/inventory"
)

// Values of findings.fix_inferred (Finding.FixInferred).
const (
	// FixScanner: fixed_version is what the scanner reported (or empty).
	FixScanner = 0
	// FixInferredSecurity: the scanner has no fixed version, but apt offers a newer version of the
	// package from a security source (for example noble-security). The security tracker may lag.
	FixInferredSecurity = 1
	// FixInferredUpdate: apt offers a newer version, but its source is unknown or is not a
	// security source. It is not confirmed as a security update.
	FixInferredUpdate = 2
)

// FixInferredText is the plain label of a fix level for the UI and the plan.
func FixInferredText(level int) string {
	switch level {
	case FixInferredSecurity:
		return "security update available, CVE mapping pending"
	case FixInferredUpdate:
		return "update available, not confirmed as security"
	}
	return ""
}

// IsSecuritySuite reports whether the origin suite of an apt candidate is a distro security
// source: "<codename>-security" (Debian and Ubuntu), "<codename>-security/updates" (old Debian),
// or an origin on security.debian.org or security.ubuntu.com.
func IsSecuritySuite(suite string) bool {
	s := strings.ToLower(suite)
	return strings.Contains(s, "-security") || strings.Contains(s, "security.debian.org") || strings.Contains(s, "security.ubuntu.com")
}

// hrow is the part of a host row that tells whether its candidate list is current.
type hrow struct{ name, trunc, stale, pkgsAt, updated, clocks, osID string }

func scanHostRow(r *sql.Rows, h *hrow) error {
	err := r.Scan(&h.name, &h.trunc, &h.stale, &h.pkgsAt, &h.updated, &h.clocks, &h.osID)
	return err
}

// applyInferredFixes keeps the inferred fixes of the OS findings of hosts (nil = all hosts) in
// line with the host's apt candidates, and returns the hosts whose findings changed.
//
// The scanner's data is never overwritten: only an "affected" finding with an empty
// fixed_version gets one, and a row with fix_inferred=0 keeps its own value. The inferred value is
// the highest apt candidate that is newer than the installed version; it assumes that this update
// closes the open CVEs of the package. Hosts whose upgradable item is stale or truncated are left
// as they are (unknown, not "nothing to upgrade").
func (s *Store) applyInferredFixes(ctx context.Context, tx *sql.Tx, hosts []string) ([]string, error) {
	hostScope, findScope, upScope, args := ``, ``, ``, []any{}
	if hosts != nil {
		b, _ := json.Marshal(hosts)
		hostScope = ` AND name IN (SELECT value FROM json_each(?1))`
		findScope = ` AND host IN (SELECT value FROM json_each(?1))`
		upScope = ` AND u.host IN (SELECT value FROM json_each(?1))`
		args = []any{string(b)}
	}
	hrows, err := queryAllTx(ctx, tx, `SELECT name, truncated_items, stale_items, packages_at, updated_at, `+itemClocksSQL+`, os_id FROM hosts h WHERE 1=1`+hostScope,
		scanHostRow, args...)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{} // hosts whose candidate list is current and that use apt
	for _, h := range hrows {
		if managerOf(h.osID) != "" || h.osID == inventory.OSArch {
			continue
		}
		st := ageStale(splitItems(h.stale), h.pkgsAt, h.updated, h.clocks, s.now())
		if !slices.Contains(splitItems(h.trunc), keyUpgradable) && !slices.Contains(st, keyUpgradable) && !slices.Contains(st, keyPackages) {
			known[h.name] = true
		}
	}
	type key struct{ host, pkg, installed, vuln string }
	type val struct {
		fixed string
		level int
	}
	type krow struct {
		k key
		v val
	}
	before := map[key]val{}
	rows, err := queryAllTx(ctx, tx, `SELECT host,pkg,installed,vuln_id,fixed_version,fix_inferred FROM findings WHERE ecosystem='os' AND fix_inferred>0`+findScope,
		func(r *sql.Rows, v *krow) error {
			return r.Scan(&v.k.host, &v.k.pkg, &v.k.installed, &v.k.vuln, &v.v.fixed, &v.v.level)
		}, args...)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		before[r.k] = r.v
	}
	// the highest candidate of each package, and whether it comes from a security source
	type cand struct {
		ver      string
		security bool
	}
	cands := map[[2]string]cand{}
	crows, err := queryAllTx(ctx, tx, `SELECT host,name,candidate,origin_suite FROM upgradable WHERE 1=1`+findScope,
		func(r *sql.Rows, c *[4]string) error { return r.Scan(&c[0], &c[1], &c[2], &c[3]) }, args...)
	if err != nil {
		return nil, err
	}
	for _, c := range crows {
		name, _ := SplitAptName(c[1]) // findings name the package without the architecture
		k := [2]string{c[0], name}
		sec := IsSecuritySuite(c[3])
		old, ok := cands[k]
		switch {
		case !ok || CompareDebVersions(c[2], old.ver) > 0:
			cands[k] = cand{c[2], sec}
		case CompareDebVersions(c[2], old.ver) == 0 && sec:
			cands[k] = cand{old.ver, true}
		}
	}
	after := map[key]val{}
	if len(cands) > 0 {
		// driven by the small upgradable table (CROSS JOIN fixes the loop order), so a full
		// snapshot does not scan every finding; findings_pkg serves the inner lookup
		frows, err := queryAllTx(ctx, tx, `SELECT DISTINCT f.host,f.pkg,f.installed,f.vuln_id FROM upgradable u CROSS JOIN findings f
 WHERE f.host=u.host AND f.ecosystem='os' AND f.pkg=`+upgradableNameSQL+` AND f.status='affected' AND (f.fixed_version='' OR f.fix_inferred>0)`+upScope, // #nosec G202 -- constant SQL fragments, every value is bound
			func(r *sql.Rows, k *key) error { return r.Scan(&k.host, &k.pkg, &k.installed, &k.vuln) }, args...)
		if err != nil {
			return nil, err
		}
		for _, k := range frows {
			if !known[k.host] {
				continue
			}
			c, ok := cands[[2]string{k.host, k.pkg}]
			if !ok || CompareDebVersions(c.ver, k.installed) <= 0 {
				continue
			}
			lvl := FixInferredUpdate
			if c.security {
				lvl = FixInferredSecurity
			}
			after[k] = val{c.ver, lvl}
		}
	}
	changed := map[string]bool{}
	set := func(k key, v val) error {
		changed[k.host] = true
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET fixed_version=?, fix_inferred=? WHERE host=? AND ecosystem='os' AND pkg=? AND installed=? AND vuln_id=?`,
			v.fixed, v.level, k.host, k.pkg, k.installed, k.vuln); err != nil {
			return err
		}
		return s.histInferredFix(ctx, tx, k.host, k.pkg, k.installed, k.vuln, v.fixed)
	}
	for k, old := range before {
		if !known[k.host] {
			continue // the candidate list is unknown now: keep the last result
		}
		if nv, ok := after[k]; !ok {
			if err := set(k, val{}); err != nil {
				return nil, err
			}
		} else if nv != old {
			if err := set(k, nv); err != nil {
				return nil, err
			}
		}
	}
	for k, nv := range after {
		if before[k] != nv {
			if err := set(k, nv); err != nil {
				return nil, err
			}
		}
	}
	out := make([]string, 0, len(changed))
	for h := range changed {
		out = append(out, h)
	}
	slices.Sort(out)
	return out, nil
}

// refreshInferredFixes runs applyInferredFixes for hosts and rewrites the derived data (groups,
// counts, rollups) of the hosts that changed.
func (s *Store) refreshInferredFixes(ctx context.Context, tx *sql.Tx, hosts []string) error {
	changed, err := s.applyInferredFixes(ctx, tx, hosts)
	if err != nil || len(changed) == 0 {
		return err
	}
	b, _ := json.Marshal(changed)
	if err := s.refreshGroupsAndSummary(ctx, tx, `host IN (SELECT value FROM json_each(?1))`, string(b)); err != nil {
		return err
	}
	return s.refreshRollups(ctx, tx, changed, partFind|partSplit|partPkg)
}

// ensureNVDCPEFixFlags withdraws the inferred fixes that an older version wrote into nvd-cpe findings (migration
// 0211), as applyInferredFixes withdraws one: no fixed version and no flag. The next third-party match writes the fix
// of NVD again; until then the finding is open without a fix. It runs once (summary_state nvdcpe_fix_flags).
func (s *Store) ensureNVDCPEFixFlags(ctx context.Context) error {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='nvdcpe_fix_flags'`).Scan(&v); err != nil {
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	}
	if v == "ok" {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	hosts, err := queryAllTx(ctx, tx, `SELECT DISTINCT host FROM findings WHERE fix_inferred>0 AND ecosystem=?1`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, EcoNVDCPE)
	if err != nil {
		return err
	}
	if len(hosts) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET fixed_version='', fix_inferred=0 WHERE fix_inferred>0 AND ecosystem=?1`, EcoNVDCPE); err != nil {
			return err
		}
		b, err := json.Marshal(hosts)
		if err != nil {
			return err
		}
		if err := s.refreshGroupsAndSummary(ctx, tx, `host IN (SELECT value FROM json_each(?1))`, string(b)); err != nil {
			return err
		}
		if err := s.refreshRollups(ctx, tx, hosts, partFind|partSplit|partPkg); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE summary_state SET v='ok' WHERE k='nvdcpe_fix_flags'`); err != nil {
		return err
	}
	return tx.Commit()
}

// histInferredFix records in the open finding life of a finding when its fix was inferred
// (flag lifeFlagFixInferred): fix_at is the time of the inference, kept while the fix stays
// inferred. Without a fixed version any inferred fix_at is withdrawn. A fix_at that a scan set
// (flag clear) is never touched. The life is found by its open-life index (host, ecosystem, CVE,
// source package).
func (s *Store) histInferredFix(ctx context.Context, tx *sql.Tx, host, pkg, installed, vuln, fixed string) error {
	const life = ` FROM finding_life WHERE host_id=(SELECT id FROM hist_hosts WHERE name=?1) AND ecosystem='os' AND vuln_id=?4 AND closed_at IS NULL
 AND gs=(SELECT COALESCE(NULLIF(source_name,''),pkg) FROM findings WHERE host=?1 AND ecosystem='os' AND pkg=?2 AND installed=?3 AND vuln_id=?4)`
	if fixed == "" {
		_, err := tx.ExecContext(ctx, `UPDATE finding_life SET fix_at=NULL, fixed_version='', flags=flags&~?5 WHERE id IN (SELECT id`+life+` AND flags&?5<>0)`,
			host, pkg, installed, vuln, lifeFlagFixInferred)
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE finding_life SET fixed_version=?6, fix_at=COALESCE(fix_at, ?7), flags=flags|?5
 WHERE id IN (SELECT id`+life+` AND (fix_at IS NULL OR flags&?5<>0))`,
		host, pkg, installed, vuln, lifeFlagFixInferred, fixed, s.now().Unix())
	return err
}

// MarkInferredFixes sets FixInferred on the listed host rows whose fixed version is inferred
// (finding_groups does not carry the column). It reads one row per listed finding through the
// findings_pkg index, so the cost follows the page size, not the table size.
func (s *Store) MarkInferredFixes(ctx context.Context, _ Scope, rows []ListedFinding) error {
	for i := range rows {
		r := &rows[i]
		if r.FixedVersion == "" || r.Container != "" || r.Ecosystem != EcoOS {
			continue
		}
		err := s.q().QueryRowContext(ctx, `SELECT COALESCE(MAX(fix_inferred),0) FROM findings WHERE host=? AND ecosystem=? AND pkg=? AND vuln_id=? AND installed=?`,
			r.Host, r.Ecosystem, r.Pkg, r.VulnID, r.Installed).Scan(&r.FixInferred)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
	}
	return nil
}
