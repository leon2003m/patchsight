package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// Derived tables of /vulns: the image facts (migration 0049, imagefacts.go:
// digest_counts, cve_agg, count_rollup) next to finding_groups and its counts.
// They are rewritten in the transaction of every write to the rows they derive
// from:
//
//	finding_groups   refreshFindingGroups (every write to findings)
//	image findings   SaveImageScanSource, SaveImageScanFailure, PruneImages
//	containers       ReplaceSnapshot (the hosts whose containers changed)
//	hosts.tenant_id  ReplaceSnapshot (the hosts whose tenant changed or that came or went)
//	KEV and EPSS     replaceFeed; the EPSS floor SetVEX
//
// VerifyAggregates recomputes everything from the rows and compares.

// tierRankSQL is store.Priority as a SQL expression over the columns severity,
// attack_vector, priv_required and impact of the row alias p ("" or "i.").
// finding_groups.tier_rank (migration 0033) is the same expression; a test keeps
// all three equal.
func tierRankSQL(p string) string { return tierRankSQLWith(p, p+"kev") }

// tierRankSQLWith is tierRankSQL with its own expression for the KEV flag (a table without a kev column).
func tierRankSQLWith(p, kev string) string {
	av, imp, pr, sev := p+"attack_vector", p+"impact", p+"priv_required", p+"severity"
	base := `(CASE
        WHEN ` + av + ` NOT IN ('network','adjacent','local','physical')
          OR ` + imp + ` NOT IN ('code-exec','auth-bypass','privesc','memory-corruption','info-leak','dos','other') THEN 1
        WHEN ` + av + `='network' THEN CASE WHEN ` + pr + ` NOT IN ('low','high')
          AND (` + imp + ` IN ('code-exec','auth-bypass','memory-corruption') OR (` + imp + `='info-leak' AND ` + sev + `<>'LOW')) THEN 0 ELSE 1 END
        WHEN ` + imp + `='info-leak' THEN 1
        WHEN ` + imp + ` IN ('dos','other') THEN 2
        WHEN ` + sev + `='LOW' THEN 2
        WHEN ` + av + `='local' AND ` + imp + `='privesc' AND ` + sev + `='MEDIUM' THEN 2
        ELSE 1 END)`
	return `(CASE WHEN ` + base + `=0 AND ` + p + `fixed_version='' AND ` + kev + `=0 THEN 3 ELSE ` + base + ` END)`
}

func sevRankSQL(col string) string {
	return `(CASE ` + col + ` WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END)`
}

func impactRankExpr(col string) string {
	return `(CASE ` + col + ` WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2
        WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END)`
}

// refreshGroupsAndSummary is refreshFindingGroups for a write path: it also
// applies the change of the groups to the aggregates (cve_agg, count_rollup).
func (s *Store) refreshGroupsAndSummary(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	b := s.newBatch(tx)
	old, err := loadGroupSnap(ctx, tx, where, args...)
	if err != nil {
		return err
	}
	oldSig, err := loadGroupSigs(ctx, tx, where, args...)
	if err != nil {
		return err
	}
	if err := refreshFindingGroups(ctx, tx, where, args...); err != nil {
		return err
	}
	if err := s.refreshFunnelUnits(ctx, tx, where, args...); err != nil {
		return err
	}
	nw, err := loadGroupSnap(ctx, tx, where, args...)
	if err != nil {
		return err
	}
	newSig, err := loadGroupSigs(ctx, tx, where, args...)
	if err != nil {
		return err
	}
	// a group whose package name or vendor rank changed rewrites the sort row of its CVE
	// even when its cell did not change
	for k, sig := range newSig {
		if oldSig[k] != sig {
			if err := b.touchSortOfHost(ctx, k[0], k[1]); err != nil {
				return err
			}
		}
	}
	for k := range oldSig {
		if _, ok := newSig[k]; !ok {
			if err := b.touchSortOfHost(ctx, k[0], k[1]); err != nil {
				return err
			}
		}
	}
	if err := b.addGroups(ctx, old, -1, "", b.lookupTenant(ctx)); err != nil {
		return err
	}
	if err := b.addGroups(ctx, nw, 1, "", b.lookupTenant(ctx)); err != nil {
		return err
	}
	if err := b.flush(ctx); err != nil {
		return err
	}
	return nil
}

// rebuildVulnSummary rewrites every derived table of /vulns from the rows.
func (s *Store) rebuildVulnSummary(ctx context.Context, tx *sql.Tx) error {
	if err := s.rebuildImageFacts(ctx, tx); err != nil {
		return err
	}
	if err := s.rebuildSortData(ctx, tx); err != nil {
		return err
	}
	if err := s.rebuildContainerSeen(ctx, tx); err != nil {
		return err
	}
	if err := s.rebuildFunnelUnits(ctx, tx); err != nil {
		return err
	}
	return s.setFloorState(ctx, tx)
}

// setFloorState records the EPSS floor the ka and act columns were written with.
func (s *Store) setFloorState(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO summary_state(k,v) VALUES ('epss_floor',?1) ON CONFLICT(k) DO UPDATE SET v=?1`, fmt.Sprint(s.thirdEPSSFloor()))
	return err
}

// ensureVulnSummary rebuilds the derived tables when the migration left them
// stale (a database upgraded from before migration 0044).
func (s *Store) ensureVulnSummary(ctx context.Context) error {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='vulns'`).Scan(&v); err != nil {
		return err
	}
	if v == "ok" {
		return s.ensureFunnelUnits(ctx)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.rebuildVulnSummary(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE summary_state SET v='ok' WHERE k='vulns'`); err != nil {
		return err
	}
	return tx.Commit() // rebuildVulnSummary also rebuilt the funnel units
}

// refreshSummaryFeeds brings the KEV and EPSS columns of cve_agg (and the
// act-now flags) in line with the feed tables, for the CVEs whose entry changed.
func (s *Store) refreshSummaryFeeds(ctx context.Context, tx *sql.Tx) error {
	if err := s.refreshAggFeeds(ctx, tx); err != nil {
		return err
	}
	if err := s.refreshTierKEV(ctx, tx); err != nil {
		return err
	}
	// the act-now set (KEV and EPSS at the floor) decides which groups are in the funnel units:
	// only the hosts of the CVEs that entered or left it are rewritten
	return s.refreshFunnelAct(ctx, tx)
}

// refreshTierKEV corrects the kev flag of the rows without a fix after the KEV
// catalogue changed. The flag decides between the tiers "now" and "watch" (the
// generated tier_rank), so the groups of the hosts and the facts of the digests
// that changed are recomputed through the normal signed-delta paths. Only rows
// without a fix matter: with a fix the tier does not depend on the flag.
func (s *Store) refreshTierKEV(ctx context.Context, tx *sql.Tx) error {
	hosts, err := queryAllTx(ctx, tx, `SELECT host FROM finding_groups WHERE kev=0 AND fixed_version='' AND vuln_id IN (SELECT cve FROM kev)
 UNION SELECT host FROM finding_groups WHERE kev=1 AND fixed_version='' AND vuln_id NOT IN (SELECT cve FROM kev)`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) })
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if err := s.refreshGroupsAndSummary(ctx, tx, `host=?`, h); err != nil {
			return err
		}
	}
	digests, err := queryAllTx(ctx, tx, `SELECT digest FROM image_findings WHERE kev=0 AND fixed_version='' AND vuln_id IN (SELECT cve FROM kev)
 UNION SELECT digest FROM image_findings WHERE kev=1 AND fixed_version='' AND vuln_id NOT IN (SELECT cve FROM kev)`,
		func(r *sql.Rows, d *string) error { return r.Scan(d) })
	if err != nil {
		return err
	}
	for _, d := range digests {
		ok, err := imageScanOK(ctx, tx, d)
		if err != nil {
			return err
		}
		oldFacts, err := readFacts(ctx, tx, d)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE image_findings SET kev=EXISTS(SELECT 1 FROM kev WHERE cve=image_findings.vuln_id) WHERE digest=?1 AND fixed_version=''`, d); err != nil {
			return err
		}
		if err := refreshImageClassCells(ctx, tx, d); err != nil { // the tier of a row follows the flag
			return err
		}
		if ok == 1 {
			nf, err := readFacts(ctx, tx, d)
			if err != nil {
				return err
			}
			if err := s.applyDigestFacts(ctx, tx, d, oldFacts, nf); err != nil {
				return err
			}
		}
		hl, err := rollupHostsOfDigest(ctx, tx, d)
		if err != nil {
			return err
		}
		hosts = append(hosts, hl...)
	}
	if len(hosts) == 0 {
		return nil
	}
	slices.Sort(hosts)
	return s.refreshRollups(ctx, tx, slices.Compact(hosts), partFind|partSplit|partImg)
}

// refreshSummaryFloor rewrites ka and act when the EPSS floor changed since they
// were written (SetVEX at start-up).
func (s *Store) refreshSummaryFloor(ctx context.Context) error {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='epss_floor'`).Scan(&v)
	if err == nil && v == fmt.Sprint(s.thirdEPSSFloor()) {
		return nil
	}
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	f := s.thirdEPSSFloor()
	if _, err := tx.ExecContext(ctx, `UPDATE cve_agg SET ka=(kev=1 OR (epss>0 AND epss>=?1)), act=(kev=1 OR (epss>0 AND epss>=?1) OR wt=0)
WHERE ka<>(kev=1 OR (epss>0 AND epss>=?1)) OR act<>(kev=1 OR (epss>0 AND epss>=?1) OR wt=0)`, f); err != nil {
		return err
	}
	if err := s.rebuildFunnelUnits(ctx, tx); err != nil {
		return err
	}
	if err := s.setFloorState(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// VerifyAggregates recomputes the derived tables of /vulns from the rows they
// derive from and returns one line per table that differs ("" lines: none).
func (s *Store) VerifyAggregates(ctx context.Context) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // nothing is committed: the copies are temporary
	var bad []string
	cmp := func(name, cols, a, b string) error {
		var n, m int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT `+cols+` FROM `+a+` EXCEPT SELECT `+cols+` FROM `+b+`)`).Scan(&n); err != nil { // #nosec G202 -- constants
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT `+cols+` FROM `+b+` EXCEPT SELECT `+cols+` FROM `+a+`)`).Scan(&m); err != nil { // #nosec G202 -- constants
			return err
		}
		if n+m > 0 {
			bad = append(bad, fmt.Sprintf("%s: %d rows stored but not recomputed, %d recomputed but not stored", name, n, m))
		}
		return nil
	}
	if err := s.verifyImageFacts(ctx, tx, cmp, &bad); err != nil {
		return nil, err
	}
	if err := s.verifySortData(ctx, tx, &bad); err != nil {
		return nil, err
	}
	if err := s.verifyFunnelUnits(ctx, tx, cmp); err != nil {
		return nil, err
	}
	if err := s.verifyContainerSeen(ctx, tx, &bad); err != nil {
		return nil, err
	}
	if err := s.verifyRowCols(ctx, tx, &bad); err != nil {
		return nil, err
	}
	if missing, err := verifyVulnSearch(ctx, tx); err != nil {
		return nil, err
	} else if missing {
		bad = append(bad, "vuln_search_terms: missing live search terms")
	}
	return bad, nil
}

// snapshotState is what ReplaceSnapshot compares before and after to find the
// hosts whose derived rows change: the tenant and the containers that can have
// findings (name, digest and scan reference).
type snapshotState struct {
	tenant     map[string]string
	containers map[string][]string
	os         map[string]string // os_id and os_version of a host: its vendor release follows from them
	lxc        map[string]bool   // hosts that report a system container type (their kernel groups are not counted)
}

func loadSnapshotState(ctx context.Context, tx *sql.Tx) (snapshotState, error) {
	st := snapshotState{tenant: map[string]string{}, os: map[string]string{}, containers: map[string][]string{}, lxc: map[string]bool{}}
	hs, err := queryAllTx(ctx, tx, `SELECT name, COALESCE(tenant_id,''), os_id||char(31)||os_version, virt_container FROM hosts`, func(r *sql.Rows, x *[4]string) error { return r.Scan(&x[0], &x[1], &x[2], &x[3]) })
	if err != nil {
		return st, err
	}
	for _, h := range hs {
		st.tenant[h[0]] = h[1]
		st.os[h[0]] = h[2]
		st.lxc[h[0]] = IsSystemContainer(h[3])
	}
	cs, err := queryAllTx(ctx, tx, `SELECT host,name,image_digest,scan_ref FROM containers WHERE scan_ref<>''`, func(r *sql.Rows, x *[4]string) error {
		return r.Scan(&x[0], &x[1], &x[2], &x[3])
	})
	if err != nil {
		return st, err
	}
	for _, c := range cs {
		st.containers[c[0]] = append(st.containers[c[0]], c[1]+"\x00"+c[2]+"\x00"+c[3])
	}
	for _, v := range st.containers {
		slices.Sort(v)
	}
	return st, nil
}

// refreshSnapshotSummary brings the aggregates in line after ReplaceSnapshot
// rewrote hosts and containers (see applySnapshotAggregates).
func (s *Store) refreshSnapshotSummary(ctx context.Context, tx *sql.Tx, before snapshotState) error {
	after, err := loadSnapshotState(ctx, tx)
	if err != nil {
		return err
	}
	if err := s.applySnapshotAggregates(ctx, tx, before, after); err != nil {
		return err
	}
	// a host that became (or stopped being) a system container: its kernel groups
	// enter or leave finding_groups (refreshFindingGroups reads the machine type)
	for h, now := range after.lxc {
		if was, known := before.lxc[h]; known && was != now {
			if err := s.refreshGroupsAndSummary(ctx, tx, `host=?`, h); err != nil {
				return err
			}
		}
	}
	// a host whose OS changed has another vendor release: its verdict ranks follow
	var changed []string
	for h, o := range after.os {
		if b, ok := before.os[h]; !ok || b != o {
			changed = append(changed, h)
		}
	}
	slices.Sort(changed)
	if err := s.refreshHostRanks(ctx, tx, changed); err != nil {
		return err
	}
	// the hosts whose containers changed: their container findings get their dates again
	var seenHosts []string
	for h := range after.containers {
		if !slices.Equal(before.containers[h], after.containers[h]) {
			seenHosts = append(seenHosts, h)
		}
	}
	for h := range before.containers {
		if _, ok := after.containers[h]; !ok {
			seenHosts = append(seenHosts, h)
		}
	}
	slices.Sort(seenHosts)
	return s.refreshSeenHosts(ctx, tx, seenHosts)
}

// rollupScope is the count_rollup scope of a read scope, if it has one.
func rollupScope(sc Scope) (string, bool) {
	switch {
	case sc.All:
		return "*", true
	case len(sc.Tenants) == 1 && sc.Tenants[0] != "" && sc.Tenants[0] != "*":
		return sc.Tenants[0], true
	}
	return "", false
}

// rollupCounts is the count query over count_rollup for a filter without host,
// search or CVE; ok=false when the filter needs the per-host rows. Columns: tier,
// hasfix, isdeb, unknown vector, unknown impact, n.
func rollupCounts(f CombinedFilter, loc int) (q string, args []any, ok bool) {
	if f.scope.Empty() || f.scope.host != "" || f.Query != "" || f.CVE != "" || f.Host != "" || f.Hosts != nil {
		return "", nil, false
	}
	q = `SELECT c.tier_rank, c.hasfix, c.isdeb, c.attack_vector='unknown', c.impact='unknown', SUM(c.n) FROM count_rollup c WHERE c.sc IN (SELECT value FROM json_each(?6)) AND c.loc=` + itoa(loc) + `
 AND (?1='' OR c.severity=?1)
 AND (?2='' OR c.attack_vector=?2 OR (?3=0 AND ?2='network' AND c.attack_vector='unknown'))
 AND (?4='' OR c.impact=?4 OR (?3=0 AND c.impact='unknown'))
 AND (?5=0 OR c.remote_unauth=1 OR (?3=0 AND c.attack_vector='unknown')) GROUP BY 1,2,3,4,5`
	return q, []any{f.Severity, f.Vector, f.HideUnknown, f.Impact, f.RemoteUnauth, rollupScopesJSON(f.scope)}, true
}

// rollupScopesJSON lists the count_rollup scopes of a read scope as a JSON array:
// '*' for an All scope, else its tenants (a host without a tenant is only in '*').
// Hosts have one tenant, so the rows of several tenants add up exactly.
func rollupScopesJSON(sc Scope) string {
	b, _ := json.Marshal(cellScopes(sc))
	return string(b)
}

// pruneGoneSummary takes the finding groups of a host that is gone out of the
// aggregates (the caller deletes the findings and groups afterwards).
func (s *Store) pruneGoneSummary(ctx context.Context, tx *sql.Tx, host string) ([]aggKey, error) {
	// the groups of gone hosts leave the '*' scope (they have no tenant any more)
	b := s.newBatch(tx)
	b.sortDefer = true // the caller deletes the rows after this: it rewrites the sort rows then
	g, err := loadGroupSnap(ctx, tx, `host=?`, host)
	if err != nil {
		return nil, err
	}
	if err := b.addGroups(ctx, g, -1, "", b.lookupTenant(ctx)); err != nil {
		return nil, err
	}
	if err := b.flush(ctx); err != nil {
		return nil, err
	}
	return b.deferred, nil
}

// loadGroupSigs describes, per (host, CVE) of the groups matching where, what the sort
// side data reads from them: the display package names and the vendor ranks.
func loadGroupSigs(ctx context.Context, tx *sql.Tx, where string, args ...any) (map[[2]string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT host,vuln_id,group_concat(sig,char(10)) FROM (
 SELECT host,vuln_id,COALESCE(NULLIF(source_name,''),pkg)||char(31)||vrank sig FROM finding_groups WHERE `+where+` ORDER BY host,vuln_id,gs,gv,ecosystem)
GROUP BY host,vuln_id`, args...) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[2]string]string{}
	for rows.Next() {
		var h, v, sig string
		if err := rows.Scan(&h, &v, &sig); err != nil {
			return nil, err
		}
		out[[2]string{h, v}] = sig
	}
	return out, rows.Err()
}

// touchSortOfHost marks the sort rows of a CVE in every scope the host is in.
func (b *aggBatch) touchSortOfHost(ctx context.Context, host, vuln string) error {
	t, err := b.tenantOf(ctx, host)
	if err != nil {
		return err
	}
	for _, sc := range tenantScopes(t) {
		b.touchSort(sc, vuln)
	}
	return nil
}
