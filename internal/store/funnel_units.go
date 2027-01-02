package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// funnel_units (migration 0081): the update units of level 1 of the /vulns funnel, stored.
//
// A unit is one package update on one host: the groups of the host with a fix whose tier is
// "now" or whose CVE is on KEV or has an EPSS at the floor, grouped by the source package and
// its version (every kernel build of the host is one unit "kernel"). The table is rewritten
// for the hosts whose finding groups are rewritten (refreshGroupsAndSummary) and for all hosts
// when the KEV or EPSS data or the EPSS floor changes; VerifyAggregates recomputes it.
// The exception rows of a request (assessed, kernel, orphaned and third-party groups) are
// not in the units as they are judged at read time: the units that hold such a group are
// recomputed from their members (funnelUpdates).

// funnelUnitRowsSQL selects the unit rows of the groups matching where (a condition on the
// columns host and ecosystem of finding_groups) in the column order of funnel_units. The act
// set is the KEV catalogue and the EPSS scores at or above the floor (Store.actCVEs).
func funnelUnitRowsSQL(where string, floor float64) string {
	kern := kernelFamilySQL("g.pkg")
	unitPkg := `CASE WHEN ` + kern + ` THEN 'kernel' ELSE g.gs END`
	unitVer := `CASE WHEN ` + kern + ` THEN '' ELSE g.gv END`
	fam := `CASE WHEN ` + kern + ` THEN substr(g.pkg, 1, instr(g.pkg, '-') - 1) ELSE '' END`
	fl := strconv.FormatFloat(floor, 'g', -1, 64)
	return `SELECT host,ecosystem,p,v,MAX(k),COUNT(DISTINCT c),MIN(r),
 group_concat(c||char(31)||gs||char(31)||gv||char(31)||r||char(31)||f||char(31)||i||char(31)||m, char(10) ORDER BY c,gs,gv)
FROM (SELECT g.host host,g.ecosystem ecosystem,` + unitPkg + ` p,` + unitVer + ` v,` + kern + ` k,g.vuln_id c,g.gs gs,g.gv gv,g.sevrank r,g.fixed_version f,g.installed i,` + fam + ` m
 FROM finding_groups g WHERE g.hasfix=1 AND (g.tier_rank=0 OR g.vuln_id IN (SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=` + fl + `)) AND ` + where + `)
GROUP BY host,ecosystem,p,v`
}

const funnelUnitCols = `host,ecosystem,pkg,ver,kernel,ncve,worst,members`

// refreshFunnelUnits rewrites the units of the groups matching where (a condition on host
// and ecosystem, the one of refreshFindingGroups). It runs in the transaction that rewrote the groups.
func (s *Store) refreshFunnelUnits(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_units WHERE `+where, args...); err != nil { // #nosec G202 -- constant fragment
		return err
	}
	return s.insertFunnelUnits(ctx, tx, where, s.thirdEPSSFloor(), args...)
}

// funnelRebuilds counts the full rebuilds of funnel_units in this process (tests check that
// a restart with unchanged inputs does not rebuild).
var funnelRebuilds atomic.Int64

// rebuildFunnelUnits rewrites every unit from the groups, with the EPSS floor of the running program.
func (s *Store) rebuildFunnelUnits(ctx context.Context, tx *sql.Tx) error {
	return s.rebuildFunnelUnitsAt(ctx, tx, s.thirdEPSSFloor())
}

func (s *Store) rebuildFunnelUnitsAt(ctx context.Context, tx *sql.Tx, floor float64) error {
	funnelRebuilds.Add(1)
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_units`); err != nil {
		return err
	}
	if err := s.insertFunnelUnits(ctx, tx, "1=1", floor); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_act`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO funnel_act(cve) `+actSetSQL(floor)); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	if err := s.rebuildFunnelImages(ctx, tx, floor); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO summary_state(k,v) VALUES ('feeds_loaded',(SELECT `+feedsLoadedSQL+`)) ON CONFLICT(k) DO UPDATE SET v=excluded.v`); err != nil { // #nosec G202 -- constant SQL
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO summary_state(k,v) VALUES ('funnel','ok') ON CONFLICT(k) DO UPDATE SET v='ok'`)
	return err
}

// actSetSQL selects the act set: the CVEs on KEV and those with an EPSS score at the floor.
func actSetSQL(floor float64) string {
	return `SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=` + strconv.FormatFloat(floor, 'g', -1, 64)
}

// refreshFunnelAct brings funnel_units in line after a feed write. Only the units of hosts that
// have a fix group of a CVE that entered or left the act set change, so only those hosts are
// rewritten (all units when most hosts are hit, which one full pass does cheaper).
func (s *Store) refreshFunnelAct(ctx context.Context, tx *sql.Tx) error {
	floor := s.thirdEPSSFloor()
	// A feed got its first data or lost all of it: that switches the lowering by maintainer VEX, and
	// with it the stored act-now counts of digests whose CVEs did not move in the act set.
	var flipped bool
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT v FROM summary_state WHERE k='feeds_loaded'),'0')<>(SELECT `+feedsLoadedSQL+`)`).Scan(&flipped); err != nil { // #nosec G202 -- constant SQL
		return err
	}
	if flipped {
		return s.rebuildFunnelUnitsAt(ctx, tx, floor)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS act_now(cve TEXT PRIMARY KEY) WITHOUT ROWID`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM act_now`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO act_now(cve) `+actSetSQL(floor)); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	diff, err := queryAllTx(ctx, tx, `SELECT cve FROM act_now WHERE cve NOT IN (SELECT cve FROM funnel_act) UNION ALL SELECT cve FROM funnel_act WHERE cve NOT IN (SELECT cve FROM act_now)`,
		func(r *sql.Rows, c *string) error { return r.Scan(c) })
	if err != nil {
		return err
	}
	if len(diff) == 0 {
		return nil
	}
	dj, _ := json.Marshal(diff)
	hosts, err := queryAllTx(ctx, tx, `SELECT DISTINCT host FROM finding_groups WHERE hasfix=1 AND vuln_id IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, string(dj))
	if err != nil {
		return err
	}
	var nHosts int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts`).Scan(&nHosts); err != nil {
		return err
	}
	if len(hosts)*3 > nHosts {
		return s.rebuildFunnelUnitsAt(ctx, tx, floor)
	}
	for _, h := range hosts {
		if err := s.refreshFunnelUnits(ctx, tx, `host=?`, h); err != nil {
			return err
		}
	}
	if err := s.refreshFunnelImagesOfCVEs(ctx, tx, diff, floor); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM funnel_act WHERE cve NOT IN (SELECT cve FROM act_now)`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO funnel_act(cve) SELECT cve FROM act_now`)
	return err
}

// ensureFunnelUnits builds the units when the migration left them stale. The inputs of the
// units are the groups (kept current by every write path), the KEV and EPSS tables (the feed
// writes rebuild the units in their own transaction) and the EPSS floor. Open does not know the
// configured floor yet (SetVEX comes later), so a stale table is built with the floor that
// cve_agg was written with (summary_state epss_floor): SetVEX then rebuilds only when the
// configured floor really differs. A normal restart finds the stamp "ok" and reads nothing.
func (s *Store) ensureFunnelUnits(ctx context.Context) error {
	if s.lazy {
		stale, err := s.funnelUnitsStale(ctx)
		if stale {
			s.funnelWait.Store(true) // FinishStartup builds them; the pages use the groups until then
		}
		return err
	}
	return s.ensureFunnelUnitsNow(ctx)
}

func (s *Store) funnelUnitsStale(ctx context.Context) (bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='funnel'`).Scan(&v)
	if err == sql.ErrNoRows {
		return true, nil
	}
	return err == nil && v != "ok", err
}

func (s *Store) ensureFunnelUnitsNow(ctx context.Context) error {
	var v string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='funnel'`).Scan(&v); err != nil && err != sql.ErrNoRows {
		return err
	} else if err == nil && v == "ok" {
		return nil
	}
	floor := s.thirdEPSSFloor()
	var stamp string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM summary_state WHERE k='epss_floor'`).Scan(&stamp); err == nil {
		if f, perr := strconv.ParseFloat(stamp, 64); perr == nil && f > 0 && f <= 1 {
			floor = f
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.rebuildFunnelUnitsAt(ctx, tx, floor); err != nil {
		return err
	}
	return tx.Commit()
}

// verifyFunnelUnits recomputes funnel_units from the groups and compares.
func (s *Store) verifyFunnelUnits(ctx context.Context, tx *sql.Tx, cmp func(name, cols, a, b string) error) error {
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_funnel AS SELECT * FROM (SELECT host,ecosystem,pkg,ver,kernel,ncve,worst,members FROM funnel_units WHERE 0) UNION ALL `+funnelUnitRowsSQL("1=1", s.thirdEPSSFloor())); err != nil { // #nosec G202 -- constant SQL fragments, floor is a float, values bound
		return err
	}
	if err := cmp("funnel_units", funnelUnitCols, "funnel_units", "chk_funnel"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE chk_funnel_act AS `+actSetSQL(s.thirdEPSSFloor())); err != nil {
		return err
	}
	if err := cmp("funnel_act", "cve", "funnel_act", "chk_funnel_act"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE chk_funnel_act`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE chk_funnel`); err != nil {
		return err
	}
	return s.verifyFunnelImages(ctx, tx, cmp)
}

// funnelMember is one group of a unit.
type funnelMember struct {
	vuln, gs, gv     string
	sev              int
	fixed, installed string
	fam              string
}

func parseFunnelMembers(blob string) []funnelMember {
	var out []funnelMember
	for _, line := range strings.Split(blob, "\n") {
		p := strings.Split(line, "\x1f")
		if len(p) != 7 {
			continue
		}
		sev, _ := strconv.Atoi(p[3])
		out = append(out, funnelMember{p[0], p[1], p[2], sev, p[4], p[5], p[6]})
	}
	return out
}

// funnelUnitRow is a stored unit.
type funnelUnitRow struct {
	host, eco, pkg, ver string
	kernel              bool
	ncve, worst         int
	members             string
}

const funnelUnitSelect = `SELECT f.host,f.ecosystem,f.pkg,f.ver,f.kernel,f.ncve,f.worst,f.members FROM funnel_units f`

func scanFunnelUnit(r *sql.Rows, x *funnelUnitRow) error {
	var k int
	if err := r.Scan(&x.host, &x.eco, &x.pkg, &x.ver, &k, &x.ncve, &x.worst, &x.members); err != nil {
		return err
	}
	x.kernel = k == 1
	return nil
}

// funnelUnitUpdate turns the members of a unit into the FunnelUpdate of the list.
func funnelUnitUpdate(u funnelUnitRow, cmp VersionOrder) FunnelUpdate {
	acc := unitAcc{kernel: u.kernel}
	for _, m := range parseFunnelMembers(u.members) {
		acc.add(m.vuln, m.sev, m.installed, m.fixed, m.fam)
	}
	return FunnelUpdate{Host: u.host, Ecosystem: u.eco, Package: u.pkg, Kernel: u.kernel, KernelFamily: acc.family(),
		Installed: pickVersion(acc.installed, -1, cmp), FixedIn: pickVersion(acc.fixd, 1, cmp), CVEs: u.ncve, Worst: severityOf(u.worst)}
}

// funnelUnitKey is the identity of a unit.
func funnelUnitKey(host, eco, pkg, ver string) string {
	return host + "\x1f" + eco + "\x1f" + pkg + "\x1f" + ver
}

// readFunnelUnits is the SQL side of funnelUpdates: the units of the filter's hosts and
// scope, with the units that hold an exception group computed from their members and the
// exception rows by their real state. limit > 0 cuts the list (the counts stay exact).
func (s *Store) readFunnelUnits(ctx context.Context, f CombinedFilter, exc []excRow, act map[string]bool, limit int, pg FunnelPage, out *Funnel) (list []FunnelUpdate, err error) {
	ords, err := s.hostOrders(ctx) // one version order per host, resolved once
	if err != nil {
		return nil, err
	}
	hostsJSON := ""
	if f.Hosts != nil {
		b, _ := json.Marshal(f.Hosts)
		hostsJSON = string(b)
	}
	scope := f.scope.json()
	hostCond := ` AND (?1='' OR f.host=?1) AND (?2='' OR f.host IN (SELECT value FROM json_each(?2))) AND ` + hostScopeSQL("f.host", "?3")
	if f.Host != "" {
		hostCond = strings.Replace(hostCond, "(?1='' OR f.host=?1)", "f.host=?1", 1)
	}
	// the exception groups: their keys, and the units that can hold them
	excKeys := map[[4]string]bool{} // host, vuln, gs, gv (the key of a group without its ecosystem, as the exception rows have it)
	triples := map[[3]string]bool{}
	for i := range exc {
		e := &exc[i]
		if e.loc != 0 {
			continue
		}
		excKeys[[4]string{e.key.host, e.key.id, e.key.src, e.key.ver}] = true
		triples[[3]string{e.key.host, e.key.src, e.key.ver}] = true
		triples[[3]string{e.key.host, "kernel", ""}] = true
	}
	var tj [][3]string
	for t := range triples {
		tj = append(tj, t)
	}
	slices.SortFunc(tj, func(a, b [3]string) int { return strings.Compare(a[0]+a[1]+a[2], b[0]+b[1]+b[2]) })
	var exUnits []funnelUnitRow
	excUnit := map[string]bool{}
	if len(tj) > 0 {
		j, _ := json.Marshal(tj)
		// the units of the exception hosts hold long member lists: kept until the next commit
		exQ := `SELECT f.host,f.ecosystem,f.pkg,f.ver,f.kernel,f.ncve,f.worst,f.members FROM json_each(?4) j
 JOIN funnel_units f ON f.host=json_extract(j.value,'$[0]') AND f.pkg=json_extract(j.value,'$[1]') AND f.ver=json_extract(j.value,'$[2]') WHERE 1=1` + hostCond
		exArgs := []any{f.Host, hostsJSON, scope, string(j)}
		// kept by host: a commit that wrote some hosts reads the units of these hosts again
		exUnits, err = memoHostRows(ctx, s, "exunits\x00"+f.Host+"\x00"+hostsJSON+"\x00"+scope+"\x00"+string(j), "funnel_units", []string{exQ},
			func(u *funnelUnitRow) string { return u.host },
			func() ([]funnelUnitRow, error) { return queryAll(ctx, s.q(), exQ, scanFunnelUnit, exArgs...) },
			func(hosts []string) ([]funnelUnitRow, error) {
				hs := hostSetOf(hosts)
				var sub [][3]string // the triples of these hosts drive the read
				for _, t := range tj {
					if hs[t[0]] {
						sub = append(sub, t)
					}
				}
				sj, _ := json.Marshal(sub)
				return queryAll(ctx, s.q(), exQ, scanFunnelUnit, f.Host, hostsJSON, scope, string(sj))
			})
		if err != nil {
			return nil, err
		}
		for _, u := range exUnits {
			excUnit[funnelUnitKey(u.host, u.eco, u.pkg, u.ver)] = true
		}
	}
	var ej string
	if len(excUnit) > 0 {
		keys := make([]string, 0, len(excUnit))
		for k := range excUnit {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b, _ := json.Marshal(keys)
		ej = string(b)
	} else {
		ej = "[]"
	}
	notEx := ` AND (f.host||char(31)||f.ecosystem||char(31)||f.pkg||char(31)||f.ver) NOT IN (SELECT value FROM json_each(?4))`
	// the units without an exception group, as stored
	// the three reads below depend on the stored tables and their arguments only: kept until the next commit
	type hostN struct {
		h    string
		n, c int
	}
	cntQ := `SELECT f.host,COUNT(*),SUM(f.ncve) FROM funnel_units f WHERE 1=1` + hostCond + notEx
	cntRows, err := queryAllMemoHost(ctx, s, cntQ+` GROUP BY f.host`, "funnel_units", func(x *hostN) string { return x.h },
		func(r *sql.Rows, c *hostN) error { return r.Scan(&c.h, &c.n, &c.c) },
		func(hosts []string) (string, []any) {
			hj, _ := json.Marshal(hosts)
			return cntQ + ` AND f.host IN (SELECT value FROM json_each(?40)) GROUP BY f.host`, rowArgs([]any{f.Host, hostsJSON, scope, ej}, changedHostsParam, string(hj))
		}, f.Host, hostsJSON, scope, ej)
	if err != nil {
		return nil, err
	}
	n, hosts, cves := 0, 0, 0
	for _, c := range cntRows {
		n += c.n
		cves += c.c
		hosts++
	}
	haveBase := map[string]bool{} // exception hosts that also have a stored unit without exception
	if len(excUnit) > 0 {
		hs := map[string]bool{}
		for _, u := range exUnits {
			hs[u.host] = true
		}
		names := make([]string, 0, len(hs))
		for h := range hs {
			names = append(names, h)
		}
		slices.Sort(names)
		nj, _ := json.Marshal(names)
		rows, err := queryAllMemo(ctx, s, `SELECT DISTINCT f.host FROM funnel_units f WHERE f.host IN (SELECT value FROM json_each(?5))`+hostCond+notEx,
			func(r *sql.Rows, h *string) error { return r.Scan(h) }, f.Host, hostsJSON, scope, ej, string(nj))
		if err != nil {
			return nil, err
		}
		for _, h := range rows {
			haveBase[h] = true
		}
	}
	// the units that hold an exception group: the members that are not exceptions, then the
	// exception rows by their real state
	units := map[unitKey]*unitAcc{}
	get := func(k unitKey, kernel bool) *unitAcc {
		u := units[k]
		if u == nil {
			u = &unitAcc{kernel: kernel}
			units[k] = u
		}
		return u
	}
	for _, u := range exUnits {
		for _, m := range parseFunnelMembers(u.members) {
			if excKeys[[4]string{u.host, m.vuln, m.gs, m.gv}] {
				continue
			}
			get(unitKey{u.host, u.eco, u.pkg, u.ver}, u.kernel).add(m.vuln, m.sev, m.installed, m.fixed, m.fam)
		}
	}
	cleanup := map[unitKey]bool{}
	rebootCVE, rebootHost := map[string]bool{}, map[string]bool{}
	for i := range exc {
		e := &exc[i]
		if e.loc != 0 || e.fin == nil || !e.hasFix || !e.kept || !(e.tier == TierRank(TierNow) || act[e.vuln]) {
			continue
		}
		fi := e.fin
		kernel := fi.Ecosystem == EcoOS && IsKernelPackage(fi.Pkg)
		pkg, ver := e.key.src, e.key.ver
		if kernel {
			pkg, ver = "kernel", ""
		}
		k := unitKey{e.host, e.key.eco, pkg, ver}
		if fi.KernelRebootPending {
			rebootCVE[e.vuln], rebootHost[e.host] = true, true
		}
		if fi.KernelInactive || fi.Orphaned || fi.KernelRebootPending {
			cleanup[k] = true
			continue
		}
		fam := ""
		if kernel {
			fam = kernelFamilyOf(fi.Pkg)
		}
		get(k, kernel).add(e.vuln, e.sev, fi.Installed, fi.FixedVersion, fam)
	}
	for k := range cleanup {
		if units[k] == nil {
			out.Cleanup++
		}
	}
	out.RebootCVEs, out.RebootHosts = len(rebootCVE), len(rebootHost)
	// The units that are not exception units, as stored. A page of a sort on a stored column is cut in SQL: the exception
	// units (E of them, computed above) move the rows after them by at most E places, so the rows [offset-E, offset+limit)
	// of the stored order hold the page, and the position of the k-th row of the merged list is skip+k.
	order := ` ORDER BY f.worst,f.ncve DESC,f.host,f.pkg,f.ecosystem,f.ver`
	skip := 0
	sqlPage := pg.Limit > 0 && unitSQLSort(pg.Sort)
	if sqlPage {
		skip = max(pg.Offset-len(units), 0)
		order = unitOrderSQL(pg)
		limit = pg.Offset + pg.Limit - skip
	}
	q := funnelUnitSelect + ` WHERE 1=1` + hostCond + notEx + order
	if limit > 0 {
		q += ` LIMIT ` + itoa(limit) + ` OFFSET ` + itoa(skip)
	}
	base, err := queryAllMemo(ctx, s, q, scanFunnelUnit, f.Host, hostsJSON, scope, ej)
	if err != nil {
		return nil, err
	}
	type sortable struct {
		FunnelUpdate
		ver string
	}
	all := make([]sortable, 0, len(base)+len(units))
	for _, u := range base {
		all = append(all, sortable{funnelUnitUpdate(u, ords.of(u.host)), u.ver})
	}
	for k, u := range units {
		all = append(all, sortable{u.update(k, ords.of(k.host)), k.ver})
	}
	slices.SortFunc(all, func(a, b sortable) int {
		if pg.Limit > 0 {
			if c := cmpUpdateKey(pg, &a.FunnelUpdate, &b.FunnelUpdate); c != 0 {
				return c
			}
		}
		if c := rankOf(severityRank, a.Worst) - rankOf(severityRank, b.Worst); c != 0 {
			return c
		}
		if c := b.CVEs - a.CVEs; c != 0 {
			return c
		}
		return strings.Compare(a.Host+"\x1f"+a.Package+"\x1f"+a.Ecosystem+"\x1f"+a.ver, b.Host+"\x1f"+b.Package+"\x1f"+b.Ecosystem+"\x1f"+b.ver)
	})
	out.UpdateCount = n + len(units)
	out.UpdateCVEs = cves
	for _, u := range units {
		out.UpdateCVEs += len(u.cves)
	}
	out.UpdateHosts = hosts
	counted := map[string]bool{}
	for k := range units {
		if !haveBase[k.host] && !counted[k.host] {
			counted[k.host] = true
			out.UpdateHosts++
		}
	}
	list = make([]FunnelUpdate, 0, len(all))
	for _, x := range all {
		list = append(list, x.FunnelUpdate)
	}
	if pg.Limit > 0 {
		if sqlPage {
			from := min(max(pg.Offset-skip, 0), len(list))
			list = list[from:min(from+pg.Limit, len(list))]
		} else {
			list = cutPage(list, pg)
		}
	}
	return list, nil
}

// unitSQLSort: the sorts of the update list that are a stored column of funnel_units.
func unitSQLSort(string) bool { return true } // every key is a stored column; the urgency order (any other key) is the stored order

func unitOrderSQL(pg FunnelPage) string {
	col := map[string]string{"host": "f.host", "package": "f.pkg", "cves": "f.ncve", "worst": "f.worst", "installed": "f.inst", "fixed": "f.fixd"}[pg.Sort]
	if col == "" {
		return ` ORDER BY f.worst,f.ncve DESC,f.host,f.pkg,f.ecosystem,f.ver`
	}
	return ` ORDER BY ` + col + dirSQL(pg.Desc) + `,f.worst,f.ncve DESC,f.host,f.pkg,f.ecosystem,f.ver`
}

// cmpUpdateKey compares two updates by the sort of the page (0 = a tie; the caller then uses the urgency order).
func cmpUpdateKey(pg FunnelPage, a, b *FunnelUpdate) int {
	var c int
	switch pg.Sort {
	case "host":
		c = strings.Compare(a.Host, b.Host)
	case "package":
		c = strings.Compare(a.Package, b.Package)
	case "installed":
		c = strings.Compare(a.Installed, b.Installed)
	case "fixed":
		c = strings.Compare(a.FixedIn, b.FixedIn)
	case "cves":
		c = a.CVEs - b.CVEs
	case "worst":
		c = a.WorstRank() - b.WorstRank()
	}
	if pg.Desc {
		c = -c
	}
	return c
}

func cutPage[T any](list []T, pg FunnelPage) []T {
	lo := min(max(pg.Offset, 0), len(list))
	return list[lo:min(lo+pg.Limit, len(list))]
}

// pageUpdates sorts the whole urgency-ordered list by the page's key (stable: ties keep the urgency order) and cuts it.
func pageUpdates(list []FunnelUpdate, pg FunnelPage) []FunnelUpdate {
	list = slices.Clone(list)
	slices.SortStableFunc(list, func(a, b FunnelUpdate) int { return cmpUpdateKey(pg, &a, &b) })
	return cutPage(list, pg)
}
