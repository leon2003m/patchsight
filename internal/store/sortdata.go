package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// Sort side data of /vulns (migration 0070).
//
// Three columns of /vulns have no value in the summary rows to sort by: the
// package list and the vendor verdict of a CVE, the vendor and VEX statement of a
// finding. They are kept as small side data, written wherever their source rows are
// written, rebuilt by the migration, and checked by VerifyAggregates:
//
//	finding_groups.vrank  the rank of the vendor verdict of one host group
//	cve_sort              per (scope, CVE): the sorted package names, the first one,
//	                      their number, the most urgent rank of the CVE's findings
//
// Rank order (the order of the "Vendor says" and "Vendor and VEX" columns, most
// urgent first; a lower rank sorts first when ascending):
//
//	0 affected              (vendor: affected; maintainer VEX: affected)
//	1 will not fix          (vendor)
//	2 deferred              (vendor: fix deferred; maintainer VEX: under investigation)
//	3 minor                 (vendor: minor issue)
//	4 no statement          (no verdict, a verdict "unknown", no VEX)
//	5 not affected          (vendor: not affected; maintainer VEX: not affected or fixed)
//
// The rank of a CVE is the lowest rank of its findings in the scope (host groups by
// their verdict, container findings by their VEX status), regardless of the other
// filters of the page. Its package list is the sorted distinct display names (the
// source package of a host group, the package of a container finding) of all its
// findings in the scope, also regardless of the filters.
const (
	rankNoStatement  = 4
	rankNotAffected  = 5
	maxSortRankValue = rankNotAffected
)

// vexRankSQL is the rank of a maintainer VEX status column.
func vexRankSQL(col string) string {
	return `(CASE ` + col + ` WHEN 'affected' THEN 0 WHEN 'under_investigation' THEN 2 WHEN 'not_affected' THEN 5 WHEN 'fixed' THEN 5 ELSE 4 END)`
}

// vendorReleaseSQL is the vendor release of the host h (alias of hosts) as a SQL
// expression, NULL when there is none: vendorOf in SQL (a test keeps them equal).
func vendorReleaseSQL(h string) string {
	var b strings.Builder
	b.WriteString(`(CASE WHEN ` + h + `.os_id='debian' THEN CASE ` + h + `.os_version`)
	for _, v := range []string{"9", "10", "11", "12", "13", "14"} {
		b.WriteString(` WHEN '` + v + `' THEN '` + DebianCodename(v) + `'`)
	}
	b.WriteString(` END WHEN ` + h + `.os_id='ubuntu' THEN CASE ` + h + `.os_version`)
	for _, v := range []string{"14.04", "16.04", "18.04", "20.04", "22.04", "24.04", "24.10", "25.04", "25.10", "26.04"} {
		b.WriteString(` WHEN '` + v + `' THEN '` + UbuntuCodename(v) + `'`)
	}
	major := `(CASE WHEN instr(` + h + `.os_version,'.')>0 THEN substr(` + h + `.os_version,1,instr(` + h + `.os_version,'.')-1) ELSE ` + h + `.os_version END)`
	b.WriteString(` END WHEN ` + h + `.os_id IN ('redhat','centos','rocky','alma','oracle','rhel','almalinux') AND ` + major + `<>'' AND length(` + major + `)<=2 AND ` + major + ` NOT GLOB '*[^0-9]*' THEN ` + major + ` END)`)
	return b.String()
}

// vendorSourceSQL is the verdict source of the host h, NULL when there is none.
func vendorSourceSQL(h string) string {
	return `(CASE WHEN ` + vendorReleaseSQL(h) + ` IS NULL THEN NULL WHEN ` + h + `.os_id='debian' THEN 'debian' WHEN ` + h + `.os_id='ubuntu' THEN 'ubuntu' ELSE 'redhat' END)`
}

// vrankSQL is the rank of the vendor verdict of a finding group: a is the alias of
// a row with the columns host, vuln_id, source_name and pkg ("g.", "x."). The source
// package is tried before the binary package, as VerdictsOf does.
func vrankSQL(a string) string {
	return `COALESCE((SELECT CASE v.verdict WHEN 'affected' THEN 0 WHEN 'will_not_fix' THEN 1 WHEN 'deferred' THEN 2 WHEN 'minor' THEN 3 WHEN 'not_affected' THEN 5 ELSE 4 END
 FROM hosts vh JOIN vendor_verdicts v ON v.source=` + vendorSourceSQL("vh") + ` AND v.release=` + vendorReleaseSQL("vh") + ` AND v.cve=` + a + `vuln_id AND v.pkg IN (` + a + `source_name,` + a + `pkg)
 WHERE vh.name=` + a + `host ORDER BY (v.pkg=` + a + `source_name) DESC LIMIT 1),4)`
}

// sortRowsSQL computes the cve_sort rows of the (scope, CVE) pairs that the query keys
// returns (columns sc, v), from the group rows, the image findings and the containers.
func sortRowsSQL(keys string) string {
	return `WITH k(sc,v) AS (` + keys + `),
u AS MATERIALIZED (
 SELECT k.sc sc, k.v v, COALESCE(NULLIF(g.source_name,''),g.pkg) name, g.vrank r
  FROM k JOIN finding_groups g ON g.vuln_id=k.v LEFT JOIN hosts h ON h.name=g.host WHERE k.sc='*' OR h.tenant_id=k.sc
 UNION ALL
 SELECT k.sc, k.v, i.pkg, ` + vexRankSQL("i.vex_status") + `
  FROM k JOIN image_findings i ON i.vuln_id=k.v JOIN image_scans s ON s.digest=i.digest AND s.ok=1
  WHERE EXISTS (SELECT 1 FROM containers c JOIN hosts ch ON ch.name=c.host WHERE c.image_digest=i.digest AND c.scan_ref<>'' AND (k.sc='*' OR ch.tenant_id=k.sc)))
SELECT a.sc sc, a.v v, a.pkgs pkgs, substr(a.pkgs,1,instr(a.pkgs||char(10),char(10))-1) pkg1, a.n n, b.r r
FROM (SELECT sc,v,group_concat(name,char(10)) pkgs, COUNT(*) n FROM (SELECT DISTINCT sc,v,name FROM u ORDER BY sc,v,name) GROUP BY sc,v) a
JOIN (SELECT sc,v,MIN(r) r FROM u GROUP BY sc,v) b ON b.sc=a.sc AND b.v=a.v`
}

const sortInsert = `INSERT INTO cve_sort(sc,vuln_id,pkgs,pkg1,npk,vrank) `

// refreshSortKeys rewrites the cve_sort rows of the given (scope, CVE) pairs from the
// rows (a pair that has no cve_agg row any more loses its row).
func (s *Store) refreshSortKeys(ctx context.Context, tx *sql.Tx, keys []aggKey) error {
	const chunk = 4000
	for len(keys) > 0 {
		n := min(chunk, len(keys))
		arr := make([][2]string, n)
		for i, k := range keys[:n] {
			arr[i] = [2]string{k.sc, k.vuln}
		}
		keys = keys[n:]
		j, _ := json.Marshal(arr)
		if _, err := tx.ExecContext(ctx, `DELETE FROM cve_sort WHERE sc||char(31)||vuln_id IN (SELECT json_extract(value,'$[0]')||char(31)||json_extract(value,'$[1]') FROM json_each(?1))`, string(j)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, sortInsert+sortRowsSQL(`SELECT a.sc,a.vuln_id FROM cve_agg a WHERE a.sc||char(31)||a.vuln_id IN (SELECT json_extract(value,'$[0]')||char(31)||json_extract(value,'$[1]') FROM json_each(?1))`), string(j)); err != nil { // #nosec G202 -- constant fragments
			return err
		}
	}
	return nil
}

// rebuildSortData rewrites finding_groups.vrank and every cve_sort row from the rows.
func (s *Store) rebuildSortData(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE finding_groups AS g SET vrank=`+vrankSQL("g.")); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	return s.rebuildCVESort(ctx, tx)
}

// rebuildCVESort rewrites every cve_sort row.
func (s *Store) rebuildCVESort(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM cve_sort`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, sortInsert+sortRowsSQL(`SELECT sc,vuln_id FROM cve_agg`)) // #nosec G202 -- constant fragments
	return err
}

// refreshHostRanks rewrites the vendor rank of the groups of the given hosts (their OS
// changed) and the cve_sort rows of their CVEs.
func (s *Store) refreshHostRanks(ctx context.Context, tx *sql.Tx, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	j, _ := json.Marshal(hosts)
	if _, err := tx.ExecContext(ctx, `UPDATE finding_groups AS g SET vrank=`+vrankSQL("g.")+` WHERE g.host IN (SELECT value FROM json_each(?1))`, string(j)); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	rows, err := queryAllTx(ctx, tx, `SELECT DISTINCT a.sc, a.vuln_id FROM finding_groups g JOIN cve_agg a ON a.vuln_id=g.vuln_id LEFT JOIN hosts h ON h.name=g.host
WHERE g.host IN (SELECT value FROM json_each(?1)) AND (a.sc='*' OR a.sc=h.tenant_id)`, func(r *sql.Rows, x *aggKey) error { return r.Scan(&x.sc, &x.vuln) }, string(j))
	if err != nil {
		return err
	}
	return s.refreshSortKeys(ctx, tx, rows)
}

// refreshCVERanks rewrites the vendor rank of the groups of one CVE (its vendor verdicts
// changed) and the cve_sort rows of that CVE in every scope that has a group of it: '*'
// and the tenants of the hosts of those groups. Everything else is untouched, so the
// result equals rebuildSortData while the cost follows the CVE, not the whole fleet.
func (s *Store) refreshCVERanks(ctx context.Context, tx *sql.Tx, cve string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE finding_groups AS g SET vrank=`+vrankSQL("g.")+` WHERE g.vuln_id=?1`, cve); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	scopes, err := queryAllTx(ctx, tx, `SELECT DISTINCT h.tenant_id FROM finding_groups g INDEXED BY finding_groups_vulnid JOIN hosts h ON h.name=g.host
WHERE g.vuln_id=?1 AND h.tenant_id IS NOT NULL AND h.tenant_id<>''`, func(r *sql.Rows, v *string) error { return r.Scan(v) }, cve)
	if err != nil {
		return err
	}
	keys := []aggKey{{"*", cve}}
	for _, sc := range scopes {
		keys = append(keys, aggKey{sc, cve})
	}
	return s.refreshSortKeys(ctx, tx, keys)
}

// verifySortData is the oracle of the sort side data: it recomputes finding_groups.vrank
// and the whole cve_sort from the rows and compares with what is stored.
func (s *Store) verifySortData(ctx context.Context, tx *sql.Tx, bad *[]string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM finding_groups g WHERE g.vrank<>`+vrankSQL("g.")).Scan(&n); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	if n > 0 {
		*bad = append(*bad, fmt.Sprintf("finding_groups.vrank: %d groups differ from the vendor verdicts", n))
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_sort AS `+sortRowsSQL(`SELECT sc,vuln_id FROM cve_agg`)); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	for _, q := range []struct{ what, sql string }{
		{"missing", `SELECT COUNT(*) FROM chk_sort c WHERE NOT EXISTS (SELECT 1 FROM cve_sort s WHERE s.sc=c.sc AND s.vuln_id=c.v)`},
		{"stale", `SELECT COUNT(*) FROM cve_sort s WHERE NOT EXISTS (SELECT 1 FROM chk_sort c WHERE s.sc=c.sc AND s.vuln_id=c.v)`},
		{"different", `SELECT COUNT(*) FROM cve_sort s JOIN chk_sort c ON s.sc=c.sc AND s.vuln_id=c.v WHERE s.pkgs IS NOT c.pkgs OR s.pkg1 IS NOT c.pkg1 OR s.npk IS NOT c.n OR s.vrank IS NOT c.r`},
	} {
		if err := tx.QueryRowContext(ctx, q.sql).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			*bad = append(*bad, fmt.Sprintf("cve_sort: %d rows %s", n, q.what))
		}
	}
	_, err := tx.ExecContext(ctx, `DROP TABLE chk_sort`)
	return err
}
