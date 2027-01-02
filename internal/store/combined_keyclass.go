package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// Key classes of the keyed sorts of the findings view (combined_keyed.go).
//
// The order of a keyed sort is: the key (fix, status, why now), then the urgency
// order. So the rows are a sequence of key classes, and inside a class they are
// in the urgency order, which the index finding_groups_order already is. A page
// reads the classes one after the other (in the direction of the sort) and stops
// when it holds the first offset+limit rows: no pass over all rows, no sorter over
// them. A class is a SQL condition on the key columns of the rows:
//
//	fix     two classes: a fixed version, none
//	status  one class per status text in use (no status reads "unknown")
//	vex     one class per rank of the vendor verdict (host groups) or of the maintainer VEX
//	        status (container findings): see sortdata.go
//	whynow  the CVEs on KEV or with an EPSS score, in batches that end on a
//	        change of the key (the key is read with the rows and sorted there), then
//	        the rest (no KEV, no score): remote findings, then the others
//
// Container pairs use the same classes. Their urgency order puts the host before
// the package, so a class is read per urgency class (tier, severity, remote,
// impact), each ordered by host, package, CVE, container, version.

// keyClass is one key class. cond is a SQL condition on alias %A with one optional
// parameter ?30 (arg). A simple class has one key (kn, ks); a batch holds rows of
// several keys, which are read with the rows (batch).
type keyClass struct {
	cond  string
	condC string // the condition on the container side, when it differs
	// condCells is the condition on the key class cells (image_class_cells, migration 0082) that lists the
	// urgency classes of the class: exact, or a superset when the key is not a column of the cells ("" = no cells)
	condCells string
	// pred is the class on the copy of the image findings (rowcols.go); nil: the copy cannot read the class
	pred  colPred
	arg   any
	kn    int64
	ks    string
	batch bool
	// ids and keyOf are the CVEs of a batch and the key of each (without the remote bit), for the copy
	ids   []string
	keyOf map[string]int64
	// ranked: a class of the "vex" sort; kn is the rank
	ranked bool
	// rest: a class of the why-now sort without KEV and score; arg is the remote bit
	rest bool
}

const (
	keyArgSlot  = 30
	whyNowRest  = 4000000000000 + 1000000*2 // the key of a CVE without KEV and score, before the remote bit
	whyNowBatch = 1500                      // CVEs per batch of the why-now classes
)

// keyClasses lists the key classes of a keyed sort in the order of the sort. It
// reports false when the classes cannot be listed from the summary tables (a
// request narrowed to one host): the caller then reads all rows.
func (s *Store) keyClasses(ctx context.Context, f CombinedFilter, sortKey string, desc bool) ([]keyClass, bool, error) {
	if f.scope.host != "" || f.scope.Empty() || f.rowKeyed() || f.CVE != "" { // the rows of one CVE are few: one pass over them beats the class by class reads
		return nil, false, nil
	}
	var out []keyClass
	switch sortKey {
	case SortFix:
		out = []keyClass{
			{cond: `%A.fixed_version<>''`, condCells: `%A.hasfix=1`, kn: 0, pred: func(hf bool, _ string, _ int64) bool { return hf }},
			{cond: `%A.fixed_version=''`, condCells: `%A.hasfix=0`, kn: 1, pred: func(hf bool, _ string, _ int64) bool { return !hf }}}
	case SortVex:
		for r := 0; r <= maxSortRankValue; r++ {
			want := int64(r)
			out = append(out, keyClass{cond: `%A.vrank=` + itoa(r), condC: vexRankSQL(`%A.vex_status`) + `=` + itoa(r), condCells: vexRankSQL(`%A.vex_status`) + `=` + itoa(r), kn: int64(r), ranked: true,
				pred: func(_ bool, _ string, vr int64) bool { return vr == want }})
		}
	case SortStatus:
		sts, err := queryAll(ctx, s.q(), `SELECT CASE WHEN status='' THEN 'unknown' ELSE status END FROM finding_group_status GROUP BY 1
UNION SELECT CASE WHEN status='' THEN 'unknown' ELSE status END FROM image_class_cells GROUP BY 1`, func(r *sql.Rows, x *string) error { return r.Scan(x) })
		if err != nil {
			return nil, false, err
		}
		slices.Sort(sts)
		for _, st := range slices.Compact(sts) {
			if st == "unknown" {
				out = append(out, keyClass{cond: `(%A.status='' OR %A.status='unknown')`, condCells: `(%A.status='' OR %A.status='unknown')`, ks: st,
					pred: func(_ bool, s string, _ int64) bool { return s == "" || s == "unknown" }})
			} else {
				want := st
				out = append(out, keyClass{cond: `%A.status=?30`, condCells: `%A.status=?30`, arg: st, ks: st,
					pred: func(_ bool, s string, _ int64) bool { return s == want }})
			}
		}
	default:
		batches, keyOf, err := s.whyNowBatches(ctx, f)
		if err != nil {
			return nil, false, err
		}
		for _, b := range batches {
			j, _ := json.Marshal(b)
			out = append(out, keyClass{cond: `%A.vuln_id IN (SELECT value FROM json_each(?30))`, arg: string(j), batch: true, ids: b, keyOf: keyOf})
		}
		rest := `NOT EXISTS (SELECT 1 FROM kev WHERE cve=%A.vuln_id) AND COALESCE((SELECT CAST(score*1000000 AS INTEGER) FROM epss WHERE cve=%A.vuln_id),0)=0 AND %A.remote_unauth=?30`
		// the cells know the remote bit only: they list a superset of the classes (a class of KEV or
		// scored CVEs only reads no row)
		out = append(out, keyClass{cond: rest, condCells: `%A.remote_unauth=?30`, arg: 1, kn: whyNowRest, rest: true}, keyClass{cond: rest, condCells: `%A.remote_unauth=?30`, arg: 0, kn: whyNowRest + 1, rest: true})
	}
	if desc {
		slices.Reverse(out)
	}
	return out, true, nil
}

// whyNowBatches lists the CVEs of the request's scope that are on KEV or have an
// EPSS score, in the key order (KEV first, then the higher score), cut into
// batches at a change of the key.
func (s *Store) whyNowBatches(ctx context.Context, f CombinedFilter) ([][]string, map[string]int64, error) {
	sj, _ := json.Marshal(cellScopes(f.scope))
	type feed struct {
		cve  string
		kev  int
		e    int64
		sort int64
	}
	fs, err := queryAll(ctx, s.q(), `SELECT x.cve,x.kev,x.e FROM (
 SELECT k.cve cve,1 kev,COALESCE((SELECT CAST(score*1000000 AS INTEGER) FROM epss WHERE cve=k.cve),0) e FROM kev k
 UNION ALL SELECT p.cve,0,CAST(p.score*1000000 AS INTEGER) FROM epss p WHERE CAST(p.score*1000000 AS INTEGER)>0 AND NOT EXISTS (SELECT 1 FROM kev WHERE cve=p.cve)) x
WHERE EXISTS (SELECT 1 FROM cve_agg a WHERE a.sc IN (SELECT value FROM json_each(?1)) AND a.vuln_id=x.cve)`,
		func(r *sql.Rows, x *feed) error { return r.Scan(&x.cve, &x.kev, &x.e) }, string(sj))
	if err != nil {
		return nil, nil, err
	}
	keyOf := make(map[string]int64, len(fs))
	for i := range fs {
		fs[i].sort = int64(1-fs[i].kev)*4000000000000 + (1000000-fs[i].e)*2 // the key without the remote bit
		keyOf[fs[i].cve] = fs[i].sort
	}
	slices.SortFunc(fs, func(a, b feed) int {
		if a.sort != b.sort {
			return int(max(-1, min(1, a.sort-b.sort)))
		}
		return strings.Compare(a.cve, b.cve)
	})
	var out [][]string
	var cur []string
	for i, x := range fs {
		cur = append(cur, x.cve)
		if len(cur) >= whyNowBatch && (i+1 == len(fs) || fs[i+1].sort != x.sort) {
			out, cur = append(out, cur), nil
		}
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out, keyOf, nil
}

// whyNowFeedSQL lists the CVEs that are not in the rest classes of the why-now sort (the negation of
// their condition).
const whyNowFeedSQL = `SELECT cve FROM kev UNION SELECT cve FROM epss WHERE CAST(score*1000000 AS INTEGER)>0`

// whyNowFeed is the set of whyNowFeedSQL, kept until the feeds are written. The caller must not change it.
func (s *Store) whyNowFeed(ctx context.Context) (map[string]bool, error) {
	return memoTables(ctx, s, "whynowfeed", []string{whyNowFeedSQL}, func() (map[string]bool, error) {
		ids, err := queryAll(ctx, s.q(), whyNowFeedSQL, func(r *sql.Rows, x *string) error { return r.Scan(x) })
		out := make(map[string]bool, len(ids))
		for _, id := range ids {
			out[id] = true
		}
		return out, err
	})
}

// classArgs are the arguments of a class read: the request's, with the class
// parameter in its slot.
func (c keyClass) classArgs(args []any) []any {
	if c.arg == nil {
		return args
	}
	return rowArgs(args, keyArgSlot, c.arg)
}

// fetchKeyedClasses reads the first k stream rows of the host side in key order,
// class by class.
func (h *hostStream) fetchKeyedClasses(ctx context.Context, sortKey string, desc bool, k int, classes []keyClass) ([]pageRow, error) {
	var out []pageRow
	var rankN map[int64]int // rows per vendor rank, for the "vex" classes
	if len(classes) > 0 && classes[0].ranked {
		rs, err := queryAll(ctx, h.s.q(), `SELECT vrank,COUNT(*) FROM finding_groups INDEXED BY finding_groups_vrank GROUP BY vrank`,
			func(r *sql.Rows, x *[2]int64) error { return r.Scan(&x[0], &x[1]) })
		if err != nil {
			return nil, err
		}
		rankN = map[int64]int{}
		for _, x := range rs {
			rankN[x[0]] = int(x[1])
		}
	}
	for _, c := range classes {
		n := k - len(out)
		if n <= 0 {
			break
		}
		if c.ranked && rankN[c.kn] == 0 {
			continue
		}
		cond := strings.ReplaceAll(c.cond, "%A", "g")
		const cols = `g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem`
		var rows []pageRow
		var err error
		if c.batch {
			kn, ks := keyExprs(sortKey, "g")
			d := dirSQL(desc)
			rows, err = queryAll(ctx, h.s.q(), `SELECT `+cols+`,`+kn+`,`+ks+` FROM finding_groups g`+h.where+` AND `+cond+
				` ORDER BY `+kn+d+`,`+ks+d+`,g.tier_rank,g.sevrank,g.remote_unauth DESC,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem LIMIT `+itoa(n),
				scanKeyedPageRow, c.classArgs(h.args)...)
		} else {
			// a rare vendor rank is read through its own index and sorted; every other class
			// walks the urgency index and stops at n rows
			idx := "finding_groups_order"
			if c.ranked && rankN[c.kn] <= 20000 {
				idx = "finding_groups_vrank"
			}
			rows, err = h.read(ctx, `SELECT `+cols+` FROM finding_groups g INDEXED BY `+idx+h.where+` AND `+cond+hostUrgencyOrder+` LIMIT `+itoa(n), c.classArgs(h.args))
			for i := range rows {
				rows[i].kn, rows[i].ks = c.kn, c.ks
			}
		}
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// vexRankOfStatus is vexRankSQL for a status text (a test keeps the two equal).
func vexRankOfStatus(st string) int64 {
	switch st {
	case "affected":
		return 0
	case "under_investigation":
		return 2
	case "not_affected", "fixed":
		return rankNotAffected
	}
	return rankNoStatement
}

// fetchKeyedClasses reads the first k stream rows of the container side in key
// order, class by class (see the comment at the top of this file).
func (cs *contSide) fetchKeyedClasses(ctx context.Context, sortKey string, desc bool, k int, classes []keyClass) ([]pageRow, error) {
	f := cs.f
	if cs == nil || len(cs.edges) == 0 || f.Fix == FixParked || k <= 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	digests := digestsOf(cs.edges)
	const cols = `c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank`
	from := ` FROM image_findings i CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.ref_ok=1`
	hostCond := ` AND (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND ` + hostScopeSQL("c.host", "?9")
	digestCol := "i.digest"
	if searchCandidates("i", f.candQuery()) != "" {
		digestCol = "+i.digest"
	}
	scan := scanContRow
	var out []pageRow
	var rankN map[int64]int // image findings per VEX rank, for the "vex" classes
	if len(classes) > 0 && classes[0].ranked {
		// Over all images, not only those of the request: a class is skipped when it is empty, and a
		// class that only other images fill reads no row. The plain status count is 3 times cheaper
		// than one that tests every row against the digests.
		rs, err := queryAll(ctx, cs.s.q(), `SELECT i.vex_status,SUM(i.n) FROM image_class_cells i GROUP BY 1`,
			func(r *sql.Rows, x *struct {
				st string
				n  int64
			}) error {
				return r.Scan(&x.st, &x.n)
			})
		if err != nil {
			return nil, err
		}
		rankN = map[int64]int{}
		for _, x := range rs {
			rankN[vexRankOfStatus(x.st)] += int(x.n)
		}
	}
	for _, c := range classes {
		n := k - len(out)
		if n <= 0 {
			break
		}
		if c.ranked && rankN[c.kn] == 0 {
			continue
		}
		if c.condC != "" {
			c.cond = c.condC
		}
		cond := strings.ReplaceAll(c.cond, "%A", "i")
		var rows []pageRow
		if cc := cs.s.colsForKeyed(ctx, f); cc != nil && c.pred != nil && !c.batch && !cs.pkgBlock {
			// the copy reads the class (a search that matches many findings, or no filter: the tables
			// would sort every row of the class)
			// an error of the copy is no error of the request: the tables answer
			if cr, err := cs.s.keyedClassRows(ctx, cc, f, cs.edges, c.pred, n, cs.excl); err == nil {
				rows = cr
				for i := range rows {
					rows[i].kn, rows[i].ks = c.kn, c.ks
				}
				out = append(out, rows...)
				continue
			}
		}
		if c.rest && !cs.pkgBlock {
			// the rest classes of why-now from the copy: the tables would join and sort the rows of every
			// urgency class on its own
			if cc := cs.s.colsForKeyed(ctx, f); cc != nil {
				feed, err := cs.s.whyNowFeed(ctx)
				if err != nil {
					return nil, err
				}
				if cr, err := cs.s.restClassRows(ctx, cc, f, cs.edges, feed, c.arg == 1, n, cs.excl); err == nil {
					for i := range cr {
						cr[i].kn, cr[i].ks = c.kn, c.ks
					}
					out = append(out, cr...)
					continue
				}
			}
		}
		if c.batch && c.keyOf != nil && !cs.pkgBlock {
			// the rows of the batch from the copy: the tables would join and sort every row of its CVEs
			if cc := cs.s.colsForKeyed(ctx, f); cc != nil {
				if cr, err := cs.s.keyedBatchRows(ctx, cc, f, cs.edges, c, desc, n, cs.excl); err == nil {
					out = append(out, cr...)
					continue
				}
			}
		}
		if c.batch {
			kn, ks := keyExprsFor(sortKey, "i", true)
			d := dirSQL(desc)
			rs, err := queryAll(ctx, cs.s.q(), `SELECT `+cols+`,`+kn+`,`+ks+from+` WHERE `+cond+hostCond+cs.rowSQL()+
				` ORDER BY `+kn+d+`,`+ks+d+`,i.tier_rank,i.sevrank,i.remote_unauth DESC,i.impact_rank,c.host,i.pkg,i.vuln_id,c.name,i.installed LIMIT `+itoa(n+len(cs.ex)),
				scanContRowKeyed, c.classArgs(cs.rowArgs(args))...)
			if err != nil {
				return nil, err
			}
			rows = rs
		} else {
			// the urgency classes of this key class, then each class ordered by host
			type uc struct{ tier, sev, rem, imp int }
			listQ := `SELECT i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM image_findings i WHERE ` + digestCol + ` IN (SELECT value FROM json_each(?12)) AND ` + cond + cs.rowSQL() +
				` GROUP BY 1,2,3,4 ORDER BY 1,2,3 DESC,4`
			if cc := cs.cellsCond(c); cc != "" && useClassCells {
				// the key class cells hold the classes of each digest: no scan of the findings
				listQ = `SELECT i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM image_class_cells i WHERE i.digest IN (SELECT value FROM json_each(?12)) AND ` + cc +
					cellConds(f) + ` GROUP BY 1,2,3,4 ORDER BY 1,2,3 DESC,4`
			}
			ucs, err := queryAll(ctx, cs.s.q(), listQ,
				func(r *sql.Rows, x *uc) error { return r.Scan(&x.tier, &x.sev, &x.rem, &x.imp) }, c.classArgs(cs.rowArgs(rowArgs(args, 12, digests)))...)
			if err != nil {
				return nil, err
			}
			for _, u := range ucs {
				m := n - len(rows)
				if m <= 0 {
					break
				}
				rs, err := queryAll(ctx, cs.s.q(), `SELECT `+cols+from+` WHERE i.tier_rank=?40 AND i.sevrank=?41 AND i.remote_unauth=?42 AND i.impact_rank=?43 AND `+cond+hostCond+cs.rowSQL()+
					` ORDER BY c.host,i.pkg,i.vuln_id,c.name,i.installed LIMIT `+itoa(m+len(cs.ex)), scan,
					c.classArgs(cs.rowArgs(rowArgs(args, 40, u.tier, u.sev, u.rem, u.imp)))...)
				if err != nil {
					return nil, err
				}
				rs = slices.DeleteFunc(rs, func(p pageRow) bool { return cs.excl[pairKey{p.host, p.cont, p.ifid}] })
				for i := range rs {
					rs[i].kn, rs[i].ks = c.kn, c.ks
				}
				rows = append(rows, rs[:min(len(rs), m)]...)
			}
		}
		if c.batch {
			rows = slices.DeleteFunc(rows, func(p pageRow) bool { return cs.excl[pairKey{p.host, p.cont, p.ifid}] })
			rows = rows[:min(len(rows), n)]
		}
		out = append(out, rows...)
	}
	return out, nil
}

// useClassCells lets the keyed sorts list the urgency classes from the key class cells (the tests
// switch it off to compare with the scan of the findings).
var useClassCells = true

// cellsCond is the condition of the class c on the key class cells (alias i), or "" when the cells
// cannot list the classes of the request: they hold no text, CVE, severity, vector or package.
func (cs *contSide) cellsCond(c keyClass) string {
	f := cs.f
	if c.condCells == "" || cs.pkgBlock || f.Query != "" || f.CVE != "" || f.Severity != "" || f.Vector != "" || f.Impact != "" || f.RemoteUnauth {
		return ""
	}
	return strings.ReplaceAll(c.condCells, "%A", "i")
}

// cellConds are the tier and fix conditions of f (imageConds) on the key class cells, alias i.
func cellConds(f CombinedFilter) string {
	c := ""
	if f.Priority != "" {
		c += ` AND i.tier_rank=` + itoa(TierRank(f.Priority))
	}
	switch f.Fix {
	case FixAvailable:
		c += ` AND i.hasfix=1`
	case FixNone:
		c += ` AND i.hasfix=0`
	}
	return c
}
