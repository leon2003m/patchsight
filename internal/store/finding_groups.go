package store

import (
	"context"
	"database/sql"
)

// findingGroupCols lists the columns copied from the representative finding row.
const findingGroupCols = `host,ecosystem,vuln_id,gs,gv,pkg,installed,path,severity,fixed_version,status,title,url,first_seen,last_seen,attack_vector,priv_required,user_interaction,impact,remote_unauth,source_name,source_version`

// refreshFindingGroups rebuilds the finding_groups rows for the findings rows
// matching where (a condition on host or ecosystem only, so a group is never
// split by it). It is called in the transaction of every write to findings; the
// SQL is the same as the backfill of migration 0033. The representative row of
// a group is the one with the highest severity, ties by the smaller package name
// (as in hostGroups).
func refreshFindingGroups(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM finding_groups WHERE `+where, args...) // #nosec G202 -- where is a constant fragment, values are bound
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO finding_groups(`+findingGroupCols+`,sevrank,binaries,maxfix,kev,vrank)
SELECT `+findingGroupCols+`,CAST(substr(rk,1,1) AS INTEGER),bins,mf,EXISTS(SELECT 1 FROM kev WHERE cve=x.vuln_id),`+vrankSQL("x.")+`
FROM (SELECT `+findingGroupCols+`,
  MIN(CASE severity WHEN 'CRITICAL' THEN '0' WHEN 'HIGH' THEN '1' WHEN 'MEDIUM' THEN '2' WHEN 'LOW' THEN '3' ELSE '4' END || pkg) AS rk,
  group_concat(pkg, char(10)) AS bins,
  SUM(fixed_version<>'')>0 AS mf
 FROM findings WHERE `+where+` GROUP BY host, ecosystem, vuln_id, gs, gv HAVING NOT `+hostKernelGroupSQL()+`) x`, args...) // #nosec G202 -- where is a constant fragment, values are bound
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `WITH changed AS MATERIALIZED (SELECT vuln_id,title,binaries,source_name FROM finding_groups WHERE `+where+`)
INSERT OR IGNORE INTO vuln_search_terms(vuln_id,term)
 SELECT vuln_id,vuln_id FROM changed UNION SELECT vuln_id,title FROM changed
 UNION SELECT vuln_id,binaries FROM changed UNION SELECT vuln_id,source_name FROM changed`, args...) // #nosec G202 -- constant fragments
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM finding_group_counts WHERE `+where, args...) // #nosec G202 -- constant fragment
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO finding_group_counts(host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,n,first_seen)
SELECT host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,COUNT(*),first_seen FROM finding_groups WHERE `+where+`
 GROUP BY host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,first_seen`, args...) // #nosec G202 -- constant fragment
	if err != nil {
		return err
	}
	// the statuses in use (migration 0082), for the key classes of the status sort
	if _, err = tx.ExecContext(ctx, `DELETE FROM finding_group_status WHERE `+where, args...); err != nil { // #nosec G202 -- constant fragment
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO finding_group_status(host,ecosystem,status,n) SELECT host,ecosystem,status,COUNT(*) FROM finding_groups WHERE `+where+` GROUP BY host,ecosystem,status`, args...) // #nosec G202 -- constant fragment
	return err
}

// refreshHostPkgStats recomputes host_pkg_stats for the hosts matching where (a
// condition on host, or empty for every host). It must run in the transaction of
// every write to packages or to the deb findings of the host.
func refreshHostPkgStats(ctx context.Context, tx *sql.Tx, host string) error {
	del, inner, outer := `DELETE FROM host_pkg_stats`, ``, ``
	var args, dargs []any
	if host != "" {
		del, dargs = `DELETE FROM host_pkg_stats WHERE host=?`, []any{host}
		inner, outer, args = ` AND host=?`, ` WHERE p.host=?`, []any{host, host} // the findings, then the packages
	}
	if _, err := tx.ExecContext(ctx, del, dargs...); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO host_pkg_stats(host,packages,vuln,vuln_remote)
SELECT p.host, COUNT(*), COUNT(vp.pkg), COALESCE(SUM(vp.remote),0)
FROM packages p LEFT JOIN (SELECT host, pkg, MAX(remote_unauth) AS remote FROM findings WHERE ecosystem='deb'`+inner+` GROUP BY host, pkg) vp ON vp.host=p.host AND vp.pkg=p.name`+outer+`
GROUP BY p.host`, args...) // #nosec G202 -- constant fragments
	return err
}
