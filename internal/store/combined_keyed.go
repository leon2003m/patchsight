package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// Sort keys of the findings view that are a value of the row itself (not of its
// class): "fix", "status" and "whynow". They are read in key order from each side
// (host groups, container pairs) with ORDER BY on the key expression and LIMIT
// offset+limit, merged in Go with the explicit rows (exceptions) and cut to the
// page. A row of equal key keeps the urgency order, so every order is total.
//
//	"fix"     the "Fixed in" column: findings with a fixed version first.
//	"status"  the "Status" column, A to Z as shown (no status reads "unknown").
//	"whynow"  the "Why now" column, the same order as the CVE view: on KEV first, then
//	          the higher EPSS, then remotely exploitable. Ascending is most urgent first.
//
// The read costs one pass over the rows that match the filters (a sorter with a
// limit, no full sort); it needs no extra stored column because every value is on
// the row or in the small kev and epss tables.
const (
	SortFix    = "fix"
	SortStatus = "status"
	SortWhyNow = "whynow"
	SortVex    = "vex"
	// The sorts of the table "Affected here" of the CVE page (cve_affected.go). They are read by one pass over the rows
	// of one CVE (the filter has a CVE), not over the whole list.
	//
	//	"dpkg"  the package as the table shows it: the source package name when the group has one, else the package.
	//	"loc"   the location: the container name and the image reference (a host package reads as empty).
	//	"inst"  the installed version, as text.
	//	"affstatus" the status of the table: open, reboot pending, parked (see affectedRank). The bound ?31 is the parking cutoff.
	SortDispPkg   = "dpkg"
	SortAffStatus = "affstatus"
	SortLoc       = "loc"
	SortInst      = "inst"
)

func (f CombinedFilter) keyed() bool {
	return f.Sort == SortFix || f.Sort == SortStatus || f.Sort == SortWhyNow || f.Sort == SortVex || f.rowKeyed()
}

// rowKeyed: the sorts of the table "Affected here" that have no key classes.
func (f CombinedFilter) rowKeyed() bool {
	return f.Sort == SortDispPkg || f.Sort == SortLoc || f.Sort == SortInst || f.Sort == SortAffStatus
}

// locSep separates the container name and the image reference in the key of the sort "loc".
const locSep = "\x00"

// keyExprs are the SQL expressions of the key of the rows of table alias a
// (finding_groups g or image_findings i: both have fixed_version, status, vuln_id
// and remote_unauth): an integer part and a text part.
func keyExprs(sort, a string) (kn, ks string) { return keyExprsFor(sort, a, false) }

// keyExprsFor is keyExprs for the rows of image_findings (img) or finding_groups.
func keyExprsFor(sort, a string, img bool) (kn, ks string) {
	switch sort {
	case SortAffStatus:
		if img { // a container finding is never parked
			return `(` + a + `.tier_rank*0)`, `substr(` + a + `.vuln_id,1,0)`
		}
		return `(CASE WHEN ` + a + `.fixed_version='' AND ?31<>'' AND ` + a + `.first_seen<>'' AND ` + a + `.first_seen<?31 THEN 2 ELSE 0 END)`, `substr(` + a + `.vuln_id,1,0)`
	case SortDispPkg:
		if img { // a container finding has no source name
			return `(` + a + `.tier_rank*0)`, a + `.pkg`
		}
		return `(` + a + `.tier_rank*0)`, `(CASE WHEN ` + a + `.source_name<>'' THEN ` + a + `.source_name ELSE ` + a + `.pkg END)`
	case SortInst:
		return `(` + a + `.tier_rank*0)`, a + `.installed`
	case SortLoc:
		if img { // the container and its image reference come from the containers join of the query (alias c)
			return `(` + a + `.tier_rank*0)`, `(c.name||char(0)||c.image_ref)`
		}
		return `(` + a + `.tier_rank*0)`, `char(0)`
	case SortVex:
		if img {
			return vexRankSQL(a + ".vex_status"), `substr(` + a + `.vuln_id,1,0)`
		}
		return a + `.vrank`, `substr(` + a + `.vuln_id,1,0)`
	case SortFix:
		return `(CASE WHEN ` + a + `.fixed_version<>'' THEN 0 ELSE 1 END)`, `substr(` + a + `.vuln_id,1,0)`
	case SortStatus:
		return `(` + a + `.tier_rank*0)`, `(CASE WHEN ` + a + `.status='' THEN 'unknown' ELSE ` + a + `.status END)`
	}
	return `((CASE WHEN EXISTS(SELECT 1 FROM kev WHERE cve=` + a + `.vuln_id) THEN 0 ELSE 1 END)*4000000000000` +
		`+(1000000-CAST(COALESCE((SELECT score FROM epss WHERE cve=` + a + `.vuln_id),0)*1000000 AS INTEGER))*2` +
		`+(1-` + a + `.remote_unauth))`, `substr(` + a + `.vuln_id,1,0)`
}

func cmpKeyed(desc bool) func(a, b *pageRow) int {
	return func(a, b *pageRow) int {
		c := cmp.Or(cmp.Compare(a.kn, b.kn), strings.Compare(a.ks, b.ks))
		if desc {
			c = -c
		}
		return cmp.Or(c, cmpUrgency(a, b))
	}
}

// cutoffArgs binds the parking cutoff as ?31 for the sort "affstatus" (the other sorts have no such parameter).
func cutoffArgs(sortKey string, args []any, cutoff string) []any {
	if sortKey != SortAffStatus {
		return args
	}
	return rowArgs(args, 31, cutoff)
}

func dirSQL(desc bool) string {
	if desc {
		return " DESC"
	}
	return ""
}

// fetchKeyed reads the first k stream rows of the host side in key order (class by
// class when classes are given, else one pass over the rows).
func (h *hostStream) fetchKeyed(ctx context.Context, sortKey string, desc bool, k int, classes []keyClass) ([]pageRow, error) {
	if h == nil || h.noRows || k <= 0 {
		return nil, nil
	}
	if classes != nil && !h.memOK {
		return h.fetchKeyedClasses(ctx, sortKey, desc, k, classes)
	}
	if h.memOK {
		rows := slices.Clone(h.mem)
		if err := h.s.keysOfRows(ctx, sortKey, h.f.statusCutoff, rows); err != nil {
			return nil, err
		}
		slices.SortFunc(rows, func(a, b pageRow) int { return cmpKeyed(desc)(&a, &b) })
		return rows[:min(k, len(rows))], nil
	}
	kn, ks := keyExprs(sortKey, "g")
	d := dirSQL(desc)
	q := `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem,` + kn + `,` + ks + ` FROM finding_groups g` + h.where +
		` ORDER BY ` + kn + d + `,` + ks + d + `,g.tier_rank,g.sevrank,g.remote_unauth DESC,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem LIMIT ` + itoa(k) // #nosec G202 -- fixed expressions
	return queryAll(ctx, h.s.q(), q, scanKeyedPageRow, cutoffArgs(sortKey, h.args, h.f.statusCutoff)...)
}

// scanKeyedPageRow scans a stream row with its two sort key columns (kn, ks) after the page columns.
func scanKeyedPageRow(r *sql.Rows, p *pageRow) error {
	var rem int
	if err := r.Scan(&p.id, &p.seen, &p.tier, &p.sev, &rem, &p.imp, &p.host, &p.pkg, &p.vuln, &p.installed, &p.eco, &p.kn, &p.ks); err != nil {
		return err
	}
	p.remote = rem == 1
	return nil
}

// fetchKeyed reads the first k stream rows of the container side in key order
// (the exceptions are dropped; k is raised by their number).
func (cs *contSide) fetchKeyed(ctx context.Context, sortKey string, desc bool, k int, classes []keyClass) ([]pageRow, error) {
	if cs == nil {
		return nil, nil
	}
	if classes != nil {
		return cs.fetchKeyedClasses(ctx, sortKey, desc, k, classes)
	}
	f := cs.f
	if len(cs.edges) == 0 || f.Fix == FixParked || k <= 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	kn, ks := keyExprsFor(sortKey, "i", true)
	d := dirSQL(desc)
	q := `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank,` + kn + `,` + ks + ` FROM image_findings i
CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.ref_ok=1
WHERE (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND ` + hostScopeSQL("c.host", "?9") + cs.rowSQL() +
		` ORDER BY ` + kn + d + `,` + ks + d + `,i.tier_rank,i.sevrank,i.remote_unauth DESC,i.impact_rank,c.host,i.pkg,i.vuln_id,c.name,i.installed LIMIT ` + itoa(k+len(cs.ex)) // #nosec G202 -- fixed expressions
	rs, err := queryAll(ctx, cs.s.q(), q, scanContRowKeyed, cutoffArgs(sortKey, cs.rowArgs(args), f.statusCutoff)...)
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, p := range rs {
		if !cs.excl[pairKey{p.host, p.cont, p.ifid}] {
			out = append(out, p)
		}
	}
	return out[:min(len(out), k)], nil
}

// keysOfRows sets kn and ks of rows that were not read with their key: the
// explicit rows (exceptions, kernel candidates, in-memory rows).
func (s *Store) keysOfRows(ctx context.Context, sortKey, cutoff string, rows []pageRow) error {
	type kv struct {
		id int64
		n  int64
		s  string
	}
	load := func(table string, ids []int64) (map[int64]kv, error) {
		out := map[int64]kv{}
		kn, ks := keyExprsFor(sortKey, "t", table == "image_findings")
		if len(ids) == 0 {
			return out, nil
		}
		j, _ := json.Marshal(ids)
		rs, err := queryAll(ctx, s.q(), `SELECT t.rowid,`+kn+`,`+ks+` FROM `+table+` t WHERE t.rowid IN (SELECT value FROM json_each(?1))`, // #nosec G202 -- fixed names
			func(r *sql.Rows, x *kv) error { return r.Scan(&x.id, &x.n, &x.s) }, cutoffArgs(sortKey, []any{string(j)}, cutoff)...)
		for _, x := range rs {
			out[x.id] = x
		}
		return out, err
	}
	var hostIDs, imgIDs []int64
	var full []int
	for i := range rows {
		switch {
		case rows[i].full != nil:
			full = append(full, i)
		case rows[i].src == 0:
			hostIDs = append(hostIDs, rows[i].id)
		default:
			imgIDs = append(imgIDs, rows[i].ifid)
		}
	}
	hm, err := load("finding_groups", hostIDs)
	if err != nil {
		return err
	}
	im := map[int64]kv{}
	var ctrRef map[[2]string]string // the sort "loc": the image reference of the container of a pair
	if sortKey == SortLoc {
		pairs := map[[2]string]bool{}
		for i := range rows {
			if rows[i].full == nil && rows[i].src != 0 {
				pairs[[2]string{rows[i].host, rows[i].cont}] = true
			}
		}
		ctrRef = map[[2]string]string{}
		if len(pairs) > 0 {
			ps := make([][2]string, 0, len(pairs))
			for p := range pairs {
				ps = append(ps, p)
			}
			if ctrRef, err = s.containerRefs(ctx, ps); err != nil {
				return err
			}
		}
	} else if im, err = load("image_findings", imgIDs); err != nil {
		return err
	}
	for i := range rows {
		if rows[i].full != nil {
			continue
		}
		x := hm[rows[i].id]
		if rows[i].src != 0 {
			x = im[rows[i].ifid]
			if sortKey == SortLoc {
				x.s = rows[i].cont + locSep + ctrRef[[2]string{rows[i].host, rows[i].cont}]
			}
		}
		rows[i].kn, rows[i].ks = x.n, x.s
	}
	if len(full) == 0 {
		return nil
	}
	// rows that carry the finding: the key is computed from it; the feeds are read once
	vulns := map[string]bool{}
	for _, i := range full {
		vulns[rows[i].vuln] = true
	}
	kev, epss := map[string]bool{}, map[string]float64{}
	if sortKey == SortWhyNow && len(vulns) > 0 {
		j, _ := json.Marshal(setKeys(vulns))
		ks, err := queryAll(ctx, s.q(), `SELECT cve FROM kev WHERE cve IN (SELECT value FROM json_each(?1))`, func(r *sql.Rows, x *string) error { return r.Scan(x) }, string(j))
		if err != nil {
			return err
		}
		for _, k := range ks {
			kev[k] = true
		}
		type es struct {
			c string
			v float64
		}
		es2, err := queryAll(ctx, s.q(), `SELECT cve,score FROM epss WHERE cve IN (SELECT value FROM json_each(?1))`, func(r *sql.Rows, x *es) error { return r.Scan(&x.c, &x.v) }, string(j))
		if err != nil {
			return err
		}
		for _, e := range es2 {
			epss[e.c] = e.v
		}
	}
	var vr map[string]int64 // the stored vendor rank of the host groups that were loaded in full
	if sortKey == SortVex {
		var keys [][5]string
		for _, i := range full {
			if rows[i].src == 0 {
				l := rows[i].full
				gs, gv := l.SourceName, l.SourceVersion
				if gs == "" {
					gs, gv = l.Pkg, l.Installed
				}
				keys = append(keys, [5]string{l.Host, l.Ecosystem, l.VulnID, gs, gv})
			}
		}
		vr = map[string]int64{}
		if len(keys) > 0 {
			j, _ := json.Marshal(keys)
			type vk struct {
				k string
				r int64
			}
			// the primary key of the groups, one probe for each key (an expression over the five
			// columns cannot use the index and reads every group)
			rs, err := queryAll(ctx, s.q(), `SELECT g.host||char(31)||g.ecosystem||char(31)||g.vuln_id||char(31)||g.gs||char(31)||g.gv,g.vrank FROM json_each(?1) j
 JOIN finding_groups g ON g.host=json_extract(j.value,'$[0]') AND g.ecosystem=json_extract(j.value,'$[1]') AND g.vuln_id=json_extract(j.value,'$[2]') AND g.gs=json_extract(j.value,'$[3]') AND g.gv=json_extract(j.value,'$[4]')`,
				func(r *sql.Rows, x *vk) error { return r.Scan(&x.k, &x.r) }, string(j))
			if err != nil {
				return err
			}
			for _, x := range rs {
				vr[x.k] = x.r
			}
		}
	}
	for _, i := range full {
		l := rows[i].full
		switch sortKey {
		case SortVex:
			if rows[i].src == 0 {
				gs, gv := l.SourceName, l.SourceVersion
				if gs == "" {
					gs, gv = l.Pkg, l.Installed
				}
				r, ok := vr[strings.Join([]string{l.Host, l.Ecosystem, l.VulnID, gs, gv}, "\x1f")]
				if !ok {
					r = rankNoStatement
				}
				rows[i].kn = r
			} else {
				rows[i].kn = vexRankOf(l.Vex)
			}
		case SortFix:
			rows[i].kn = int64(b2i(l.FixedVersion == ""))
		case SortAffStatus:
			rows[i].kn = int64(affectedRank(l, cutoff))
		case SortDispPkg:
			rows[i].ks = l.DisplayPkg()
		case SortInst:
			rows[i].ks = l.Installed
		case SortLoc:
			rows[i].ks = l.Container + locSep + l.ImageRef
		case SortStatus:
			rows[i].ks = l.Status
			if rows[i].ks == "" {
				rows[i].ks = "unknown"
			}
		default:
			rows[i].kn = int64(1-b2i(kev[l.VulnID]))*4000000000000 + (1000000-int64(epss[l.VulnID]*1000000))*2 + int64(1-b2i(l.RemoteUnauth))
		}
	}
	return nil
}

// vexRankOf is the rank of a maintainer VEX statement (none: no statement).
func vexRankOf(v *MaintainerVex) int64 {
	if v == nil {
		return rankNoStatement
	}
	switch v.Status {
	case VexAffected:
		return 0
	case VexInvestigate:
		return 2
	case VexNotAffected, VexFixed:
		return rankNotAffected
	}
	return rankNoStatement
}

// pickKeyed is pickWindow for the keyed sorts.
func (s *Store) pickKeyed(ctx context.Context, f CombinedFilter, offset, limit int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	k := offset + limit
	classes, ok, err := s.keyClasses(ctx, f, f.Sort, f.Desc)
	if err != nil {
		return nil, err
	}
	if !ok {
		classes = nil
	}
	var rows, cr []pageRow
	if cs != nil && s.canFan(2) {
		// the two sides read different tables: one goroutine each (a transaction has one connection)
		var par goAll
		par.Go(func() (err error) {
			cr, err = cs.fetchKeyed(ctx, f.Sort, f.Desc, k, classes)
			return err
		})
		rows, err = hs.fetchKeyed(ctx, f.Sort, f.Desc, k, classes)
		if werr := par.Wait(); err == nil {
			err = werr
		}
		if err != nil {
			return nil, err
		}
	} else {
		if rows, err = hs.fetchKeyed(ctx, f.Sort, f.Desc, k, classes); err != nil {
			return nil, err
		}
		if cs != nil {
			if cr, err = cs.fetchKeyed(ctx, f.Sort, f.Desc, k, classes); err != nil {
				return nil, err
			}
		}
	}
	rows = append(rows, cr...)
	xs := slices.Clone(x)
	if err := s.keysOfRows(ctx, f.Sort, f.statusCutoff, xs); err != nil {
		return nil, err
	}
	rows = append(rows, xs...)
	cmpf := cmpKeyed(f.Desc)
	slices.SortFunc(rows, func(a, b pageRow) int { return cmpf(&a, &b) })
	return rows[min(offset, len(rows)):min(k, len(rows))], nil
}

// containerRefs reads the image reference of each (host, container name) pair.
func (s *Store) containerRefs(ctx context.Context, pairs [][2]string) (map[[2]string]string, error) {
	j, _ := json.Marshal(pairs)
	type ref struct{ host, name, ref string }
	rs, err := queryAll(ctx, s.q(), `SELECT c.host,c.name,c.image_ref FROM json_each(?1) j JOIN containers c ON c.host=j.value->>'$[0]' AND c.name=j.value->>'$[1]'`,
		func(r *sql.Rows, x *ref) error { return r.Scan(&x.host, &x.name, &x.ref) }, string(j))
	out := make(map[[2]string]string, len(rs))
	for _, r := range rs {
		out[[2]string{r.host, r.name}] = r.ref
	}
	return out, err
}
