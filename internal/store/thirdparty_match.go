package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// Automatic matching of third-party repository packages to NVD (docs/THIRD-PARTY-MATCH.md). The matcher is
// internal/assetfeed; this file keeps its rows and findings.
//
// The findings have their own ecosystem: a Trivy scan neither writes nor deletes them. A package is covered only when
// its upstream version was read, its mapping is complete and the matcher processed fresh NVD data for every product. A missing
// finding of any other package proves nothing.

// EcoNVDCPE is the ecosystem of the findings matched from NVD by CPE for packages of a third-party repository.
const EcoNVDCPE = "nvd-cpe"

// ThirdPartyPackage is an installed package that comes from a third-party repository.
type ThirdPartyPackage struct {
	Host, Tenant, Name, Version string
	SourceName, SourceVersion   string
	Origin, Label, Repo         string
	InventoryKey                string
}

// Include the mapping inputs that can change without a package version change.
const thirdInventoryKey = `json_array(h.zabbix_id,h.tenant_id,o.origin,o.label,o.repo)`

// ThirdPartyPackages lists the installed third-party packages of the hosts whose package origins are known.
func (s *Store) ThirdPartyPackages(ctx context.Context) ([]ThirdPartyPackage, error) {
	return queryAll(ctx, s.q(), `SELECT o.host, COALESCE(h.tenant_id,''), o.name, o.version,
  COALESCE(MIN(p.source_name),''), COALESCE(MIN(p.source_version),''), o.origin, o.label, o.repo, `+thirdInventoryKey+`
FROM out_of_distro o JOIN hosts h ON h.name=o.host AND h.origin_state='ok'
JOIN packages p ON p.host=o.host AND p.name=o.name AND p.version=o.version
WHERE o.origin<>?1 GROUP BY o.host, o.name, o.version ORDER BY o.host, o.name, o.version`,
		func(r *sql.Rows, p *ThirdPartyPackage) error {
			return r.Scan(&p.Host, &p.Tenant, &p.Name, &p.Version, &p.SourceName, &p.SourceVersion, &p.Origin, &p.Label, &p.Repo, &p.InventoryKey)
		}, OriginNoArchive)
}

// ThirdPartyMatch is a third-party package that is mapped to NVD products.
type ThirdPartyMatch struct {
	InventoryKey              string
	Host, Name, Version       string
	SourceName, SourceVersion string
	Repo                      string   // name of the known source
	CPEs                      []string // "a:vendor:product"
	Upstream                  string   // "" = the upstream version could not be read
	Partial                   string   // not "" = the products do not describe the whole package
}

func (m ThirdPartyMatch) equal(o ThirdPartyMatch) bool {
	return m.InventoryKey == o.InventoryKey && m.Host == o.Host && m.Name == o.Name && m.Version == o.Version && m.SourceName == o.SourceName &&
		m.SourceVersion == o.SourceVersion && m.Repo == o.Repo && slices.Equal(m.CPEs, o.CPEs) &&
		m.Upstream == o.Upstream && m.Partial == o.Partial
}

const thirdMatchCols = `host, name, version, source_name, source_version, repo, cpes, upstream, partial, inventory_key`

func scanThirdMatch(r *sql.Rows, m *ThirdPartyMatch) error {
	var cpes string
	if err := r.Scan(&m.Host, &m.Name, &m.Version, &m.SourceName, &m.SourceVersion, &m.Repo, &cpes, &m.Upstream, &m.Partial, &m.InventoryKey); err != nil {
		return err
	}
	return json.Unmarshal([]byte(cpes), &m.CPEs)
}

// ThirdPartyMatches lists the stored rows.
func (s *Store) ThirdPartyMatches(ctx context.Context) ([]ThirdPartyMatch, error) {
	return queryAll(ctx, s.q(), `SELECT `+thirdMatchCols+` FROM third_party_matches ORDER BY host, name, version`, scanThirdMatch)
}

// SaveThirdPartyMatches makes the stored rows equal to ms. The rows of a host whose package origins are unknown now
// stay: unknown is not "no package". enabled=false removes every row. Only changes are written.
func (s *Store) SaveThirdPartyMatches(ctx context.Context, enabled bool, ms []ThirdPartyMatch) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	old, err := queryAllTx(ctx, tx, `SELECT `+thirdMatchCols+` FROM third_party_matches`, scanThirdMatch)
	if err != nil {
		return err
	}
	held := map[string]bool{}
	if enabled {
		hs, err := queryAllTx(ctx, tx, `SELECT name FROM hosts WHERE origin_state<>'ok'`,
			func(r *sql.Rows, v *string) error { return r.Scan(v) })
		if err != nil {
			return err
		}
		for _, h := range hs {
			held[h] = true
		}
	} else {
		ms = nil
	}
	type key struct{ host, name, version string }
	want := make(map[key]ThirdPartyMatch, len(ms))
	for _, m := range ms {
		want[key{m.Host, m.Name, m.Version}] = m
	}
	for _, o := range old {
		k := key{o.Host, o.Name, o.Version}
		if m, ok := want[k]; ok {
			if m.equal(o) {
				delete(want, k)
			}
			continue
		}
		if held[o.Host] {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM third_party_matches WHERE host=?1 AND name=?2 AND version=?3`, o.Host, o.Name, o.Version); err != nil {
			return err
		}
	}
	for _, m := range want {
		cpes, err := json.Marshal(m.CPEs)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO third_party_matches(`+thirdMatchCols+`) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)`,
			m.Host, m.Name, m.Version, m.SourceName, m.SourceVersion, m.Repo, string(cpes), m.Upstream, m.Partial, m.InventoryKey); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// thirdScanSet is what the dedup of SaveThirdPartyFindings read from the scan of a host: the distribution findings
// of its mapped packages and whether each has a fix.
func thirdScanSet(ctx context.Context, tx *sql.Tx, host string) (map[thirdFindingKey]bool, error) {
	type row struct {
		k     thirdFindingKey
		fixed bool
	}
	rows, err := queryAllTx(ctx, tx, `SELECT f.pkg, f.installed, f.vuln_id, f.fixed_version<>'' FROM findings f
JOIN third_party_matches m ON m.host=f.host AND m.name=f.pkg AND m.version=f.installed WHERE f.host=?1 AND f.ecosystem='deb'`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.k.pkg, &v.k.installed, &v.k.vuln, &v.fixed) }, host)
	if err != nil {
		return nil, err
	}
	out := make(map[thirdFindingKey]bool, len(rows))
	for _, r := range rows {
		r.k.host = host
		out[r.k] = r.fixed
	}
	return out, nil
}

// uncertifyThirdTx ends the coverage of the packages for which the scan no longer reports what it did: an NVD finding
// that was left out as a duplicate is then missing until the next match.
func uncertifyThirdTx(ctx context.Context, tx *sql.Tx, host string, before map[thirdFindingKey]bool) error {
	after, err := thirdScanSet(ctx, tx, host)
	if err != nil {
		return err
	}
	for k, fixed := range before {
		if now, ok := after[k]; ok && now == fixed {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE third_party_matches SET matched=0 WHERE host=?1 AND name=?2 AND version=?3`, host, k.pkg, k.installed); err != nil {
			return err
		}
	}
	return nil
}

type thirdFindingKey struct{ host, pkg, installed, vuln string }

// thirdFindingRow is what decides whether a stored finding must be written again.
type thirdFindingRow struct{ severity, fixed, status, title, url, srcName, srcVersion string }

// SaveThirdPartyFindings makes the findings of ecosystem EcoNVDCPE equal to fs. first_seen stays. Only the hosts with
// a change are written. A CVE that the vulnerability scan already reports for the same package is left out, unless fs
// has a fix and the scan has none.
func (s *Store) SaveThirdPartyFindings(ctx context.Context, fs []Finding) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	deb, err := queryAllTx(ctx, tx, `SELECT f.host, f.pkg, f.installed, f.vuln_id, f.fixed_version FROM findings f
JOIN third_party_matches m ON m.host=f.host AND m.name=f.pkg AND m.version=f.installed WHERE f.ecosystem='deb'`,
		func(r *sql.Rows, v *struct {
			k     thirdFindingKey
			fixed string
		}) error {
			return r.Scan(&v.k.host, &v.k.pkg, &v.k.installed, &v.k.vuln, &v.fixed)
		})
	if err != nil {
		return err
	}
	scanFix := make(map[thirdFindingKey]string, len(deb))
	for _, d := range deb {
		scanFix[d.k] = d.fixed
	}
	want := map[string]map[thirdFindingKey]Finding{} // host -> findings
	for _, f := range fs {
		k := thirdFindingKey{f.Host, f.Pkg, f.Installed, f.VulnID}
		if fixed, ok := scanFix[k]; ok && (f.FixedVersion == "" || fixed != "") {
			continue
		}
		if want[f.Host] == nil {
			want[f.Host] = map[thirdFindingKey]Finding{}
		}
		want[f.Host][k] = f
	}
	type stored struct {
		k     thirdFindingKey
		row   thirdFindingRow
		first string
	}
	rows, err := queryAllTx(ctx, tx, `SELECT host, pkg, installed, vuln_id, severity, fixed_version, status, title, url, source_name, source_version, first_seen
FROM findings WHERE ecosystem=?1`, func(r *sql.Rows, v *stored) error {
		return r.Scan(&v.k.host, &v.k.pkg, &v.k.installed, &v.k.vuln, &v.row.severity, &v.row.fixed, &v.row.status, &v.row.title, &v.row.url,
			&v.row.srcName, &v.row.srcVersion, &v.first)
	}, EcoNVDCPE)
	if err != nil {
		return err
	}
	have := map[string]map[thirdFindingKey]stored{}
	for _, r := range rows {
		if have[r.k.host] == nil {
			have[r.k.host] = map[thirdFindingKey]stored{}
		}
		have[r.k.host][r.k] = r
	}
	changed := map[string]bool{}
	for h, w := range want {
		if len(w) != len(have[h]) {
			changed[h] = true
			continue
		}
		for k, f := range w {
			f = f.withDefaults()
			if o, ok := have[h][k]; !ok || o.row != (thirdFindingRow{f.Severity, f.FixedVersion, f.Status, f.Title, f.URL, f.SourceName, f.SourceVersion}) {
				changed[h] = true
				break
			}
		}
	}
	for h := range have {
		if want[h] == nil {
			changed[h] = true
		}
	}
	// The asset runner serialises mapping, NVD writes and recomputation. Publish
	// coverage with the findings, including a pass that found no changes.
	if _, err := tx.ExecContext(ctx, `UPDATE third_party_matches SET matched=1 WHERE matched=0`); err != nil {
		return err
	}
	if len(changed) == 0 {
		return tx.Commit()
	}
	hs := make([]string, 0, len(changed))
	for h := range changed {
		hs = append(hs, h)
	}
	slices.Sort(hs)
	now := s.ts()
	for _, h := range hs {
		before, err := hostPkgVulnSet(ctx, tx, h)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM findings WHERE host=?1 AND ecosystem=?2`, h, EcoNVDCPE); err != nil {
			return err
		}
		for k, f := range want[h] {
			f = f.withDefaults()
			first := have[h][k].first
			if first == "" {
				first = now
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO findings(host,ecosystem,pkg,installed,path,vuln_id,severity,fixed_version,status,title,url,first_seen,last_seen,source_name,source_version)
				 VALUES (?,?,?,?,'',?,?,?,?,?,?,?,?,?,?)`,
				h, EcoNVDCPE, f.Pkg, f.Installed, f.VulnID, f.Severity, f.FixedVersion, f.Status, f.Title, f.URL, first, now, f.SourceName, f.SourceVersion); err != nil {
				return err
			}
		}
		if err := refreshHostPkgStats(ctx, tx, h); err != nil { // vulnerable packages of the host
			return err
		}
		after, err := hostPkgVulnSet(ctx, tx, h)
		if err != nil {
			return err
		}
		if err := markPkgVulnChanges(ctx, tx, before, after); err != nil {
			return err
		}
	}
	if err := s.histOnMatcher(ctx, tx, EcoNVDCPE, hs); err != nil { // patch history hook
		return err
	}
	if err := s.refreshGroupsAndSummary(ctx, tx, `ecosystem=? AND host IN (SELECT value FROM json_each(?))`, EcoNVDCPE, hostsJSON(hs)); err != nil {
		return err
	}
	if err := s.refreshRollups(ctx, tx, hs, partFind|partSplit|partPkg); err != nil {
		return err
	}
	if err := s.refreshPackageVuln(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

const thirdFreshSQL = `json_array_length(m.cpes)>0 AND NOT EXISTS (SELECT 1 FROM json_each(m.cpes) c WHERE NOT EXISTS (SELECT 1 FROM feed_state fs WHERE fs.name='` + FeedPrefixNVD + `'||c.value AND ` + nvdFresh + `))`

// thirdInventoryKeys are the items behind the package list and the package origins of a host, and thirdCurrentSQL
// says that none of them of the host h is cut, stale or older than MaxItemAge.
const thirdInventoryKeys = `('patchsight.dpkg','patchsight.rpm','patchsight.pacman','patchsight.apk','patchsight.dpkg.origin','patchsight.rpm.origin')`

const thirdCurrentSQL = `julianday(h.packages_at) BETWEEN julianday('now','-24 hours') AND julianday('now','+1 hour')
 AND NOT EXISTS (SELECT 1 FROM host_item_clocks c WHERE c.host=h.name AND c.item IN ` + thirdInventoryKeys + `
  AND COALESCE(julianday(c.at) NOT BETWEEN julianday('now','-24 hours') AND julianday('now','+1 hour'), 1))
 AND NOT EXISTS (SELECT 1 FROM (SELECT ','||h.truncated_items||','||h.stale_items||',' AS l) WHERE
  instr(l, ',patchsight.dpkg,') OR instr(l, ',patchsight.rpm,') OR instr(l, ',patchsight.pacman,') OR instr(l, ',patchsight.apk,')
  OR instr(l, ',patchsight.dpkg.origin,') OR instr(l, ',patchsight.rpm.origin,'))`

// thirdCoveredSQL also checks the current inventory, which can change between matcher rounds.
const thirdCoveredSQL = `m.matched=1 AND m.upstream<>'' AND m.partial='' AND ` + thirdFreshSQL + `
 AND EXISTS (SELECT 1 FROM out_of_distro o JOIN hosts h ON h.name=o.host AND h.origin_state='ok' AND ` + thirdCurrentSQL + `
 JOIN packages p ON p.host=o.host AND p.name=o.name AND p.version=o.version
 WHERE o.host=m.host AND o.name=m.name AND o.version=m.version AND ` + thirdInventoryKey + `=m.inventory_key)`

// coveredThirdParty counts, per host of sc, the packages outside the distro archives that NVD by CPE covers. They are
// no uncovered items. Counted at read time, never kept in the rollups: NVD data gets stale without any write.
func (s *Store) coveredThirdParty(ctx context.Context, sc Scope) (map[string]int, error) {
	type row struct {
		host string
		n    int
	}
	rows, err := queryAll(ctx, s.q(), `SELECT m.host, COUNT(*) FROM third_party_matches m
WHERE `+thirdCoveredSQL+sc.hostEq("m.host")+` GROUP BY m.host`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.host, &v.n) }, sc.with()...)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(rows))
	for _, r := range rows {
		out[r.host] = r.n
	}
	return out, nil
}

// ThirdPartyCoverage is the coverage of one mapped third-party package of a host.
type ThirdPartyCoverage struct {
	Covered bool
	// Text says what covers the package and the date of the data, or why it is not covered.
	Text string
}

// HostThirdPartyCoverageScoped returns the coverage of the mapped third-party packages of a host, by (name, version).
func (s *Store) HostThirdPartyCoverageScoped(ctx context.Context, sc Scope, host string) (map[[2]string]ThirdPartyCoverage, error) {
	if ok, err := s.hostVisible(ctx, sc, host); err != nil || !ok {
		if err == nil {
			err = ErrHostNotVisible
		}
		return nil, err
	}
	type row struct {
		m              ThirdPartyMatch
		covered, fresh bool
		oldest         string // the oldest last success of the products, "" = one was never fetched
	}
	rows, err := queryAll(ctx, s.q(), `SELECT `+thirdMatchCols+`, (`+thirdCoveredSQL+`), (`+thirdFreshSQL+`),
 COALESCE((SELECT CASE WHEN COUNT(fs.name)=COUNT(*) THEN MIN(fs.last_ok) ELSE '' END FROM json_each(m.cpes) c LEFT JOIN feed_state fs ON fs.name='`+FeedPrefixNVD+`'||c.value),'')
FROM third_party_matches m WHERE m.host=?1`, func(r *sql.Rows, v *row) error {
		var cpes string
		if err := r.Scan(&v.m.Host, &v.m.Name, &v.m.Version, &v.m.SourceName, &v.m.SourceVersion, &v.m.Repo, &cpes, &v.m.Upstream, &v.m.Partial, &v.m.InventoryKey, &v.covered, &v.fresh, &v.oldest); err != nil {
			return err
		}
		return json.Unmarshal([]byte(cpes), &v.m.CPEs)
	}, host)
	if err != nil {
		return nil, err
	}
	out := make(map[[2]string]ThirdPartyCoverage, len(rows))
	for _, r := range rows {
		names := make([]string, len(r.m.CPEs))
		for i, c := range r.m.CPEs {
			names[i] = strings.TrimPrefix(c, "a:")
		}
		what := "NVD by CPE " + strings.Join(names, ", ")
		day := r.oldest
		if len(day) > 10 {
			day = day[:10]
		}
		c := ThirdPartyCoverage{Covered: r.covered}
		switch {
		case r.m.Upstream == "":
			c.Text = "not covered: no upstream version could be read from the package version"
		case day == "":
			c.Text = "not covered: " + what + " is not fetched yet"
		case r.m.Partial != "":
			c.Text = "not covered: " + what + " (data of " + day + "), but " + r.m.Partial
		case !r.fresh:
			c.Text = "not covered: " + what + " is stale, last success " + day
		case !r.covered:
			c.Text = "not covered: waiting for matching against the current inventory and " + what
		default:
			c.Text = "covered by " + what + " as version " + r.m.Upstream + ", data of " + day
		}
		out[[2]string{r.m.Name, r.m.Version}] = c
	}
	return out, nil
}
