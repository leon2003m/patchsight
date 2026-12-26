package store

import (
	"context"
	"database/sql"
	"fmt"
)

// verifyImageFacts is the independent oracle of the image facts: it builds the
// container pairs with the plain three-table join into a temporary table and
// recomputes digest_counts, count_rollup and every cve_agg row (scalars in SQL,
// cells from the decoded stored rows) without any of the delta code. It also
// checks that every host number in a tenant row belongs to that tenant.
func (s *Store) verifyImageFacts(ctx context.Context, tx *sql.Tx, cmp func(name, cols, a, b string) error, bad *[]string) error {
	exec := func(q string, args ...any) error {
		_, err := tx.ExecContext(ctx, q, args...)
		return err
	}
	// finding_group_counts, the host side of the rollup
	if err := exec(`CREATE TEMP TABLE chk_fgc AS SELECT host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,first_seen,COUNT(*) n FROM finding_groups GROUP BY 1,2,3,4,5,6,7,8,9,10,11`); err != nil {
		return err
	}
	if err := cmp("finding_group_counts", "host,ecosystem,severity,sevrank,tier_rank,hasfix,maxfix,attack_vector,impact,remote_unauth,first_seen,n", "finding_group_counts", "chk_fgc"); err != nil {
		return err
	}
	// the key class tables of the keyed sorts (migration 0082)
	if err := exec(`CREATE TEMP TABLE chk_fgs AS SELECT host,ecosystem,status,COUNT(*) n FROM finding_groups GROUP BY 1,2,3`); err != nil {
		return err
	}
	if err := cmp("finding_group_status", "host,ecosystem,status,n", "finding_group_status", "chk_fgs"); err != nil {
		return err
	}
	if err := exec(`CREATE TEMP TABLE chk_icc AS SELECT digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,COUNT(*) n FROM image_findings GROUP BY 1,2,3,4,5,6,7,8`); err != nil {
		return err
	}
	if err := cmp("image_class_cells", "digest,tier_rank,sevrank,remote_unauth,impact_rank,hasfix,status,vex_status,n", "image_class_cells", "chk_icc"); err != nil {
		return err
	}
	// the pairs, from the plain join (the prod gap: a container without scan_ref and
	// a digest whose last scan failed do not count)
	if err := exec(`CREATE TEMP TABLE chk_pair AS SELECT c.host host, COALESCE(h.tenant_id,'') t, i.vuln_id v, ` + tierRankSQL("i.") + ` tier, ` + sevRankSQL("i.severity") + ` sev,
 CASE WHEN i.fixed_version<>'' THEN 2 ELSE 0 END kind, i.remote_unauth rem, i.attack_vector vec, i.impact imp, i.severity severity, i.fixed_version<>'' hf
FROM containers c JOIN hosts h ON h.name=c.host JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
WHERE c.ref_ok=1`); err != nil {
		return err
	}
	// digest_counts
	if err := exec(`CREATE TEMP TABLE chk_dc AS SELECT i.digest,` + tierRankSQL("i.") + ` tier_rank,` + sevRankSQL("i.severity") + ` sevrank,i.severity,i.remote_unauth,i.impact,i.attack_vector,i.fixed_version<>'' hasfix,COUNT(*) n
FROM image_findings i JOIN image_scans s ON s.digest=i.digest AND s.ok=1 GROUP BY 1,2,3,4,5,6,7,8`); err != nil {
		return err
	}
	if err := cmp("digest_counts", "digest,tier_rank,sevrank,severity,remote_unauth,impact,attack_vector,hasfix,n", "digest_counts", "chk_dc"); err != nil {
		return err
	}
	// count_rollup
	if err := exec(`CREATE TEMP TABLE chkf_roll AS
SELECT '*' sc,0 loc,severity,tier_rank,hasfix,ecosystem='deb' isdeb,attack_vector,impact,remote_unauth,COUNT(*) n FROM finding_groups GROUP BY 3,4,5,6,7,8,9
UNION ALL SELECT h.tenant_id,0,g.severity,g.tier_rank,g.hasfix,g.ecosystem='deb',g.attack_vector,g.impact,g.remote_unauth,COUNT(*)
 FROM finding_groups g JOIN hosts h ON h.name=g.host WHERE h.tenant_id IS NOT NULL AND h.tenant_id<>'' GROUP BY 1,3,4,5,6,7,8,9
UNION ALL SELECT '*',1,severity,tier,hf,0,vec,imp,rem,COUNT(*) FROM chk_pair GROUP BY 3,4,5,7,8,9
UNION ALL SELECT t,1,severity,tier,hf,0,vec,imp,rem,COUNT(*) FROM chk_pair WHERE t<>'' GROUP BY 1,3,4,5,7,8,9`); err != nil {
		return err
	}
	if err := cmp("count_rollup", "sc,loc,severity,tier_rank,hasfix,isdeb,attack_vector,impact,remote_unauth,n", "count_rollup", "chkf_roll"); err != nil {
		return err
	}
	// cve_agg: the expected cells per (scope, CVE, host) from groups and pairs ...
	if err := exec(`CREATE TEMP TABLE chk_hc AS
SELECT g.host host, COALESCE(h.tenant_id,'') t, g.vuln_id v, 0 loc, g.tier_rank tier, g.sevrank sev,
  CASE WHEN g.hasfix=0 THEN 0 WHEN g.ecosystem='deb' THEN 1 ELSE 3 END kind, g.remote_unauth rem, g.attack_vector vec, g.impact imp, COUNT(*) n
FROM finding_groups g LEFT JOIN hosts h ON h.name=g.host GROUP BY 1,2,3,5,6,7,8,9,10
UNION ALL SELECT host,t,v,1,tier,sev,kind,rem,vec,imp,COUNT(*) FROM chk_pair GROUP BY 1,2,3,5,6,7,8,9,10`); err != nil {
		return err
	}
	if err := exec(`CREATE TEMP TABLE chk_cells AS SELECT '*' sc, v, host, loc, tier, sev, kind, rem, vec, imp, n FROM chk_hc
UNION ALL SELECT t, v, host, loc, tier, sev, kind, rem, vec, imp, n FROM chk_hc WHERE t<>''`); err != nil {
		return err
	}
	// ... the stored cells decoded
	if err := exec(`CREATE TEMP TABLE chk_stored(sc TEXT, v TEXT, host TEXT, loc INT, tier INT, sev INT, kind INT, rem INT, vec TEXT, imp TEXT, n INT)`); err != nil {
		return err
	}
	names := map[int64]string{}
	hrows, err := tx.QueryContext(ctx, `SELECT hid,name FROM host_ids`)
	if err != nil {
		return err
	}
	defer hrows.Close() // every return path; the early Close frees the single pool connection
	for hrows.Next() {
		var id int64
		var n string
		if err := hrows.Scan(&id, &n); err != nil {
			_ = hrows.Close()
			return err
		}
		names[id] = n
	}
	if err := hrows.Err(); err != nil {
		_ = hrows.Close()
		return err
	}
	_ = hrows.Close()
	ins, err := tx.PrepareContext(ctx, `INSERT INTO chk_stored VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = ins.Close() }() // the transaction reports the outcome
	rows, err := tx.QueryContext(ctx, `SELECT sc,vuln_id,cells FROM cve_agg`)
	if err != nil {
		return err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	var undecodable []string
	for rows.Next() {
		var sc, v string
		var blob []byte
		if err := rows.Scan(&sc, &v, &blob); err != nil {
			_ = rows.Close()
			return err
		}
		cs, err := decodeCells(blob)
		if err != nil {
			undecodable = append(undecodable, fmt.Sprintf("cve_agg %s %s: %v", sc, v, err))
			continue
		}
		for k, h := range cs {
			for hid, n := range h {
				name, ok := names[hid]
				if !ok {
					name = fmt.Sprintf("?hid%d", hid)
				}
				if _, err := ins.ExecContext(ctx, sc, v, name, k.loc, k.tier, k.sev, k.kind, k.rem, k.vec, k.imp, n); err != nil {
					_ = rows.Close()
					return err
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	*bad = append(*bad, undecodable...)
	if err := cmp("cve_agg cells", "sc,v,host,loc,tier,sev,kind,rem,vec,imp,n", "chk_stored", "chk_cells"); err != nil {
		return err
	}
	// every host number in a tenant row belongs to that tenant
	var wrong int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM chk_stored c LEFT JOIN hosts h ON h.name=c.host WHERE c.sc<>'*' AND h.tenant_id IS NOT c.sc`).Scan(&wrong); err != nil {
		return err
	}
	if wrong > 0 {
		*bad = append(*bad, fmt.Sprintf("cve_agg: %d host entries in a tenant row belong to another tenant", wrong))
	}
	// ... and the scalar columns, in SQL
	floor := s.thirdEPSSFloor()
	if err := exec(`CREATE TEMP TABLE chk_agg AS
SELECT a.sc,a.v vuln_id,a.n,a.hosts,a.t0,a.t1,a.t2,a.s0,a.s1,a.s2,a.s3,a.s4,a.sn0,a.sn1,a.sn2,a.sn3,a.sn4,a.f0,a.f1,a.f2,a.f3,a.fn0,a.fn1,a.fn2,a.fn3,a.rem,a.wt,a.ws,
 k.cve IS NOT NULL kev, COALESCE(k.ransomware,0) ransom, COALESCE(e.score,0) epss, CAST(ROUND(COALESCE(e.score,0)*100) AS INTEGER) epss2,
 (k.cve IS NOT NULL OR (COALESCE(e.score,0)>0 AND COALESCE(e.score,0)>=?1)) ka,
 (k.cve IS NOT NULL OR (COALESCE(e.score,0)>0 AND COALESCE(e.score,0)>=?1) OR a.wt=0) act
FROM (SELECT sc, v, SUM(n) n, COUNT(DISTINCT host) hosts,
 SUM(CASE WHEN tier=0 THEN n END) t0, SUM(CASE WHEN tier=1 THEN n END) t1, SUM(CASE WHEN tier=2 THEN n END) t2,
 SUM(CASE WHEN sev=0 THEN n END) s0, SUM(CASE WHEN sev=1 THEN n END) s1, SUM(CASE WHEN sev=2 THEN n END) s2, SUM(CASE WHEN sev=3 THEN n END) s3, SUM(CASE WHEN sev=4 THEN n END) s4,
 SUM(CASE WHEN tier=0 AND sev=0 THEN n END) sn0, SUM(CASE WHEN tier=0 AND sev=1 THEN n END) sn1, SUM(CASE WHEN tier=0 AND sev=2 THEN n END) sn2, SUM(CASE WHEN tier=0 AND sev=3 THEN n END) sn3, SUM(CASE WHEN tier=0 AND sev=4 THEN n END) sn4,
 SUM(CASE WHEN kind=0 THEN n END) f0, SUM(CASE WHEN kind=1 THEN n END) f1, SUM(CASE WHEN kind=2 THEN n END) f2, SUM(CASE WHEN kind=3 THEN n END) f3,
 SUM(CASE WHEN tier=0 AND kind=0 THEN n END) fn0, SUM(CASE WHEN tier=0 AND kind=1 THEN n END) fn1, SUM(CASE WHEN tier=0 AND kind=2 THEN n END) fn2, SUM(CASE WHEN tier=0 AND kind=3 THEN n END) fn3,
 SUM(CASE WHEN rem<>0 THEN n END) rem, MIN(tier) wt, MIN(sev) ws FROM chk_cells GROUP BY sc, v) a
LEFT JOIN kev k ON k.cve=a.v LEFT JOIN epss e ON e.cve=a.v`, floor); err != nil {
		return err
	}
	// SUM over no rows is NULL: the stored columns have 0
	if err := exec(`UPDATE chk_agg SET t0=COALESCE(t0,0),t1=COALESCE(t1,0),t2=COALESCE(t2,0),s0=COALESCE(s0,0),s1=COALESCE(s1,0),s2=COALESCE(s2,0),s3=COALESCE(s3,0),s4=COALESCE(s4,0),
 sn0=COALESCE(sn0,0),sn1=COALESCE(sn1,0),sn2=COALESCE(sn2,0),sn3=COALESCE(sn3,0),sn4=COALESCE(sn4,0),f0=COALESCE(f0,0),f1=COALESCE(f1,0),f2=COALESCE(f2,0),f3=COALESCE(f3,0),
 fn0=COALESCE(fn0,0),fn1=COALESCE(fn1,0),fn2=COALESCE(fn2,0),fn3=COALESCE(fn3,0),rem=COALESCE(rem,0)`); err != nil {
		return err
	}
	return cmp("cve_agg", "sc,vuln_id,n,hosts,t0,t1,t2,s0,s1,s2,s3,s4,sn0,sn1,sn2,sn3,sn4,f0,f1,f2,f3,fn0,fn1,fn2,fn3,rem,wt,ws,kev,ransom,epss,epss2,ka,act", "cve_agg", "chk_agg")
}
