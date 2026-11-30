package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
)

// The package sort walks the package names in order from the end of the list that
// is nearer to the page, chunk by chunk, counting both sides for the packages of a
// chunk, so a page costs the packages it touches. A narrow filter (host, search,
// CVE) uses the grouped counts of pkgCounts instead: they are small then.

const pkgChunk = 256

// pkgWalkable reports whether the lazy walk applies to the filter.
func (f CombinedFilter) pkgWalkable() bool {
	return f.Host == "" && f.Hosts == nil && f.Query == "" && f.CVE == ""
}

// nextPkgs returns up to n distinct package names after (before, when desc) last,
// from the package indexes of both sides, and whether a side was cut at n.
func (s *Store) nextPkgs(ctx context.Context, last string, haveLast, desc bool, n int) ([]string, bool, error) {
	cmp, dir := ">", "ASC"
	if desc {
		cmp, dir = "<", "DESC"
	}
	var all []string
	cut := false
	var bound string
	haveBound := false
	for _, t := range []string{"finding_groups", "image_findings"} {
		q := `SELECT DISTINCT pkg FROM ` + t
		var args []any
		if haveLast {
			q += ` WHERE pkg ` + cmp + ` ?1`
			args = append(args, last)
		}
		q += ` ORDER BY pkg ` + dir + ` LIMIT ?2`
		args = rowArgs(args, 2, n)
		ps, err := queryAll(ctx, s.q(), q, func(r *sql.Rows, x *string) error { return r.Scan(x) }, args...)
		if err != nil {
			return nil, false, err
		}
		all = append(all, ps...)
		if len(ps) == n { // this side may hold more: names beyond its last are not complete
			end := ps[len(ps)-1]
			if !haveBound || (!desc && end < bound) || (desc && end > bound) {
				bound, haveBound = end, true
			}
			cut = true
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if desc {
		slices.Reverse(all)
	}
	if haveBound {
		all = slices.DeleteFunc(all, func(p string) bool { return (!desc && p > bound) || (desc && p < bound) })
	}
	return all, cut, nil
}

// pkgChunkCounts counts the rows of the packages in names (both sides and the
// explicit rows).
func (s *Store) pkgChunkCounts(ctx context.Context, f CombinedFilter, names []string, hs *hostStream, cs *contSide, x map[string][]pageRow) (map[string]int, error) {
	out := map[string]int{}
	if len(names) == 0 {
		return out, nil
	}
	nj, _ := json.Marshal(names)
	type prow struct {
		pkg, digest string
		n           int
	}
	if hs != nil && !hs.noRows {
		if hs.memOK {
			set := map[string]bool{}
			for _, n := range names {
				set[n] = true
			}
			for i := range hs.mem {
				if set[hs.mem[i].pkg] {
					out[hs.mem[i].pkg]++
				}
			}
		} else {
			rs, err := queryAll(ctx, s.q(), `SELECT g.pkg,'',COUNT(*) FROM json_each(?14) j CROSS JOIN finding_groups g ON g.pkg=j.value`+hs.where+` GROUP BY g.pkg`,
				func(r *sql.Rows, x *prow) error { return r.Scan(&x.pkg, &x.digest, &x.n) }, rowArgs(hs.args, 14, string(nj))...)
			if err != nil {
				return nil, err
			}
			for _, r := range rs {
				out[r.pkg] += r.n
			}
		}
	}
	if cs != nil && len(cs.edges) > 0 && f.Fix != FixParked {
		_, a9 := f.where(false)
		q := `SELECT i.pkg,i.digest,COUNT(*) FROM json_each(?11) j CROSS JOIN image_findings i ON i.pkg=j.value WHERE` + imageWhereFor(f.CVE, f.Query) + imageConds(f) + ` GROUP BY 1,2`
		if f.Severity == "" && f.Vector == "" && f.Impact == "" && !f.RemoteUnauth && f.Priority == "" && f.Fix == "" {
			// no column filter: the index (pkg, digest) answers alone
			q = `SELECT i.pkg,i.digest,COUNT(*) FROM json_each(?11) j CROSS JOIN image_findings i ON i.pkg=j.value GROUP BY 1,2`
		}
		rs, err := queryAll(ctx, s.q(), q,
			func(r *sql.Rows, x *prow) error { return r.Scan(&x.pkg, &x.digest, &x.n) }, searchArgs(append(slices.Clone(a9), f.CVE, string(nj)), f.Query)...)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			out[r.pkg] += r.n * len(cs.edges[r.digest])
		}
		set := map[string]bool{}
		for _, n := range names {
			set[n] = true
		}
		for _, e := range cs.ex {
			if set[e.row.pkg] && cs.passes(e.baseTier, e.hasFix) {
				out[e.row.pkg]--
			}
		}
	}
	for p := range x {
		out[p] += len(x[p])
	}
	return out, nil
}

// pickByPkg is pickWindow for the package sort when the filter is wide.
func (s *Store) pickByPkg(ctx context.Context, f CombinedFilter, offset, limit, total int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	xs := map[string][]pageRow{}
	for i := range x {
		xs[x[i].pkg] = append(xs[x[i].pkg], x[i])
	}
	end := offset + limit
	back := offset+end > total
	desc := f.Desc != back // the walk direction in name order
	type pw struct {
		pkg      string
		start, n int
	}
	var wins []pw
	var last string
	haveLast := false
	pos := 0 // rows passed so far in walk direction
	chunk := 1
	for {
		names, cut, err := s.nextPkgs(ctx, last, haveLast, desc, chunk)
		if err != nil {
			return nil, err
		}
		// the explicit rows of packages no index lists (they are in the lists, but keep the walk exact)
		cnt, err := s.pkgChunkCounts(ctx, f, names, hs, cs, xs)
		if err != nil {
			return nil, err
		}
		done := false
		for _, p := range names {
			n := cnt[p]
			if n <= 0 {
				continue
			}
			var start int
			if !back {
				start = pos
			} else {
				start = total - pos - n
			}
			pos += n
			if !back {
				if start+n <= offset {
					continue
				}
				if start >= end {
					done = true
					break
				}
			} else {
				if start >= end {
					continue
				}
				if start+n <= offset {
					done = true
					break
				}
			}
			wins = append(wins, pw{p, start, n})
		}
		if done || !cut || len(names) == 0 {
			break
		}
		last, haveLast = names[len(names)-1], true
		chunk = min(pkgChunk, chunk*2)
	}
	if back { // the walk ran against the list order
		slices.Reverse(wins)
	}
	// Sparse packages near the end of the catalog would otherwise cost one
	// pair of SQL statements each. Read their bounded union once.
	nrows := 0
	names := make([]string, len(wins))
	for i, w := range wins {
		nrows += w.n
		names[i] = w.pkg
	}
	if len(wins) > 1 && nrows <= 4096 {
		rows, err := s.smallPkgRows(ctx, f, names, hs, cs, xs)
		if err != nil {
			return nil, err
		}
		lo := max(0, offset-wins[0].start)
		hi := min(len(rows), end-wins[0].start)
		return rows[min(lo, len(rows)):hi], nil
	}
	var out []pageRow
	for _, w := range wins {
		var rows []pageRow
		var err error
		lo, hi := max(0, offset-w.start), min(w.n, end-w.start)
		if hi > 512 {
			cf := f
			cf.Sort, cf.Desc = "", false
			var h *hostStream
			if hs != nil {
				clone := *hs
				h = &clone
				h.f, h.byCount, h.pred = cf, false, nil
				h.where += ` AND g.pkg=?21`
				h.args = rowArgs(h.args, 21, w.pkg)
				if h.memOK {
					h.mem = slices.DeleteFunc(slices.Clone(h.mem), func(p pageRow) bool { return p.pkg != w.pkg })
				}
			}
			var c *contSide
			if cs != nil {
				clone := *cs
				c = &clone
				c.f, c.pkg, c.pkgBlock = cf, w.pkg, true
			}
			rows, err = s.pickFine(ctx, cf, lo, hi-lo, w.n, h, c, xs[w.pkg])
		} else {
			rows, err = s.blockWindow(ctx, f, blockKey{kind: blockPkg, lead: w.pkg}, lo, hi, hs, cs, xs[w.pkg])
		}
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// smallPkgRows reads the bounded union of complete package blocks. Its callers
// have already counted both streams and exceptions and enforce a small bound.
func (s *Store) smallPkgRows(ctx context.Context, f CombinedFilter, names []string, hs *hostStream, cs *contSide, xs map[string][]pageRow) ([]pageRow, error) {
	nj, _ := json.Marshal(names)
	var out []pageRow
	if hs != nil && !hs.noRows {
		if hs.memOK {
			set := map[string]bool{}
			for _, n := range names {
				set[n] = true
			}
			for _, r := range hs.mem {
				if set[r.pkg] {
					out = append(out, r)
				}
			}
		} else {
			rows, err := hs.read(ctx, `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem FROM json_each(?14) j CROSS JOIN finding_groups g ON g.pkg=j.value`+hs.where, rowArgs(hs.args, 14, string(nj)))
			if err != nil {
				return nil, err
			}
			out = append(out, rows...)
		}
	}
	if cs != nil && len(cs.edges) > 0 && f.Fix != FixParked {
		_, a9 := f.where(false)
		rows, err := queryAll(ctx, s.q(), `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM json_each(?11) j CROSS JOIN image_findings i ON i.pkg=j.value
CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.scan_ref<>''
WHERE (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND `+hostScopeSQL("c.host", "?9")+cs.rowSQL(), func(r *sql.Rows, p *pageRow) error {
			var rem int
			p.src = 1
			if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp); err != nil {
				return err
			}
			p.remote = rem == 1
			return nil
		}, cs.rowArgs(append(slices.Clone(a9), f.CVE, string(nj)))...)
		if err != nil {
			return nil, err
		}
		for _, p := range rows {
			if !cs.excl[pairKey{p.host, p.cont, p.ifid}] {
				out = append(out, p)
			}
		}
	}
	for _, p := range names {
		out = append(out, xs[p]...)
	}
	slices.SortFunc(out, func(a, b pageRow) int { return f.cmpRows(&a, &b) })
	return out, nil
}
