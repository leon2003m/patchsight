package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
)

// pickWindow returns the rows [offset, offset+limit) of the list: the stream rows
// of both sides and the explicit rows x, in the order of f.
func (s *Store) pickWindow(ctx context.Context, f CombinedFilter, offset, limit int, hs *hostStream, cs *contSide, x []pageRow, acc *combAcc) ([]pageRow, error) {
	if limit <= 0 {
		return nil, nil
	}
	if offset == 0 && limit >= AllRows && f.Sort == "" && !f.Desc {
		return s.pickAll(ctx, f, hs, cs, x)
	}
	if f.keyed() {
		return s.pickKeyed(ctx, f, offset, limit, hs, cs, x)
	}
	if f.Sort == SortSeen {
		return s.pickSeen(ctx, f, offset, limit, hs, cs, x)
	}
	if f.blockKind() == blockFine {
		return s.pickFine(ctx, f, offset, limit, acc.out.Total, hs, cs, x)
	}
	if f.blockKind() == blockPkg && f.pkgWalkable() {
		return s.pickByPkg(ctx, f, offset, limit, acc.out.Total, hs, cs, x)
	}
	// coarse blocks (one CVE or one package): the counts hold the total of a block
	totals, _, err := s.coarseCounts(ctx, f, hs, cs, x, acc)
	if err != nil {
		return nil, err
	}
	xs := map[blockKey][]pageRow{}
	for i := range x {
		b := f.rowBlock(&x[i])
		xs[b] = append(xs[b], x[i])
	}
	blocks := make([]blockKey, 0, len(totals))
	for b := range totals {
		blocks = append(blocks, b)
	}
	slices.SortFunc(blocks, f.cmpBlocks)
	var out []pageRow
	pos, end := 0, offset+limit
	for _, b := range blocks {
		n := totals[b]
		start := pos
		pos += n
		if pos <= offset {
			continue
		}
		if start >= end {
			break
		}
		rows, err := s.blockWindow(ctx, f, b, max(0, offset-start), min(n, end-start), hs, cs, xs[b])
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// AllRows as the limit of ListCombinedPage (with offset 0 and the default sort)
// reads the whole list in one pass per side instead of one read per block.
const AllRows = 1 << 40

// pickAll returns every row of the list in the default order: one stream read per
// side (no per-block counts and reads), merged with the explicit rows.
func (s *Store) pickAll(ctx context.Context, f CombinedFilter, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	rows := slices.Clone(x)
	hr, err := hs.fetchAll(ctx)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		rows = hr // no copy of the large list
	} else {
		rows = append(rows, hr...)
	}
	if cs != nil {
		cr, err := cs.fetchAll(ctx)
		if err != nil {
			return nil, err
		}
		rows = append(rows, cr...)
	}
	slices.SortFunc(rows, func(a, c pageRow) int { return f.cmpRows(&a, &c) })
	return rows, nil
}

// blockWindow returns the rows [lo, hi) of one block: the first hi rows of each
// side and the explicit rows, merged.
func (s *Store) blockWindow(ctx context.Context, f CombinedFilter, b blockKey, lo, hi int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	var rows []pageRow
	hr, err := hs.fetch(ctx, b, hi)
	if err != nil {
		return nil, err
	}
	rows = append(rows, hr...)
	if cs != nil {
		cr, err := cs.fetch(ctx, b, hi)
		if err != nil {
			return nil, err
		}
		rows = append(rows, cr...)
	}
	rows = append(rows, x...)
	slices.SortFunc(rows, func(a, c pageRow) int { return f.cmpRows(&a, &c) })
	return rows[min(lo, len(rows)):min(hi, len(rows))], nil
}

// tally adds the counts of the sides and the explicit rows of one grouping into
// blocks with a total.
type tally struct {
	b      blockKey
	n      int
	x      []pageRow
	hb, cb map[blockKey]int // the counts per block of a host lead, when already read
}

// pickFine is the window of the urgency orders. They are class-major (default,
// priority, severity: the rows of a class, hosts in order inside it) or, for the
// host sort, host-major. The totals per class (or host) of both sides skip
// whole classes (hosts); only the blocks of the classes (hosts) that overlap the
// page are counted per host (class) and read. hs and cs may be nil.
func (s *Store) pickFine(ctx context.Context, f CombinedFilter, offset, limit, total int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	g1 := byClass
	if f.Sort == SortHost {
		return s.pickByHost(ctx, f, offset, limit, total, hs, cs, x)
	}
	leads := map[blockKey]*tally{}
	get := func(m map[blockKey]*tally, b blockKey) *tally {
		t := m[b]
		if t == nil {
			t = &tally{b: b}
			m[b] = t
		}
		return t
	}
	if hs != nil {
		hc, err := hs.counts(ctx, g1, restr{})
		if err != nil {
			return nil, err
		}
		for b, n := range hc {
			get(leads, b).n += n
		}
	}
	if cs != nil {
		cc, err := cs.counts(ctx, g1, restr{})
		if err != nil {
			return nil, err
		}
		for b, n := range cc {
			get(leads, b).n += n
		}
	}
	for i := range x {
		t := get(leads, project(g1, f.rowBlock(&x[i])))
		t.n++
		t.x = append(t.x, x[i])
	}
	order := make([]*tally, 0, len(leads))
	for _, t := range leads {
		if t.n > 0 {
			order = append(order, t)
		}
	}
	slices.SortFunc(order, func(a, b *tally) int { return f.cmpBlocks(a.b, b.b) })
	var out []pageRow
	pos, end := 0, offset+limit
	for _, L := range order {
		start := pos
		pos += L.n
		if pos <= offset {
			continue
		}
		if start >= end {
			break
		}
		rows, err := s.leadRows(ctx, f, L, start, offset, end, g1, hs, cs)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// leadRows reads the rows of the page inside one class or host L that starts at
// position start: its blocks are counted per host (class), skipped and read.
func (s *Store) leadRows(ctx context.Context, f CombinedFilter, L *tally, start, offset, end int, g1 grp, hs *hostStream, cs *contSide) ([]pageRow, error) {
	get := func(m map[blockKey]*tally, b blockKey) *tally {
		t := m[b]
		if t == nil {
			t = &tally{b: b}
			m[b] = t
		}
		return t
	}
	var out []pageRow
	r := restr{cls: true, tier: L.b.tier, sev: L.b.sev, rem: L.b.rem, imp: L.b.imp}
	if g1 == byHost {
		r = restr{hasHost: true, host: L.b.host}
	}
	blocks := map[blockKey]*tally{}
	hc, cc := L.hb, L.cb
	if hs != nil && hc == nil {
		var err error
		if hc, err = hs.counts(ctx, byBlock, r); err != nil {
			return nil, err
		}
	}
	if cs != nil && cc == nil {
		var err error
		if cc, err = cs.counts(ctx, byBlock, r); err != nil {
			return nil, err
		}
	}
	for b, n := range hc {
		get(blocks, b).n += n
	}
	for b, n := range cc {
		get(blocks, b).n += n
	}
	for i := range L.x {
		t := get(blocks, f.rowBlock(&L.x[i]))
		t.n++
		t.x = append(t.x, L.x[i])
	}
	bs := make([]*tally, 0, len(blocks))
	for _, t := range blocks {
		if t.n > 0 {
			bs = append(bs, t)
		}
	}
	slices.SortFunc(bs, func(a, b *tally) int { return f.cmpBlocks(a.b, b.b) })
	p := start
	for _, B := range bs {
		bstart := p
		p += B.n
		if p <= offset {
			continue
		}
		if bstart >= end {
			break
		}
		rows, err := s.blockWindow(ctx, f, B.b, max(0, offset-bstart), min(B.n, end-bstart), hs, cs, B.x)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// hostNames lists the hosts the request may see (the host filters applied), and
// the hosts of the explicit rows.
func (s *Store) hostNames(ctx context.Context, f CombinedFilter, x []pageRow) ([]string, error) {
	_, a9 := f.where(false)
	names, err := queryAll(ctx, s.q(), `SELECT h.name FROM hosts h WHERE (?1='' OR h.name=?1) AND (?2='' OR h.name IN (SELECT value FROM json_each(?2))) AND `+hostScopeSQL("h.name", "?3"),
		func(r *sql.Rows, x *string) error { return r.Scan(x) }, a9[0], a9[7], a9[8])
	if err != nil {
		return nil, err
	}
	for i := range x {
		names = append(names, x[i].host)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// pickByHost is pickFine for the host sort: hosts are counted one by one from
// the end of the list that is nearer to the page, so a page costs the hosts it
// touches and not the fleet.
func (s *Store) pickByHost(ctx context.Context, f CombinedFilter, offset, limit, total int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	names, err := s.hostNames(ctx, f, x)
	if err != nil {
		return nil, err
	}
	if f.Desc {
		slices.Reverse(names)
	}
	xs := map[string][]pageRow{}
	for i := range x {
		xs[x[i].host] = append(xs[x[i].host], x[i])
	}
	count := func(h string) (*tally, error) {
		t := &tally{b: blockKey{host: h}, x: xs[h]}
		t.n = len(t.x)
		r := restr{hasHost: true, host: h}
		if hs != nil {
			c, err := hs.counts(ctx, byBlock, r)
			if err != nil {
				return nil, err
			}
			t.hb = c
			for _, n := range c {
				t.n += n
			}
		}
		if cs != nil {
			c, err := cs.counts(ctx, byBlock, r)
			if err != nil {
				return nil, err
			}
			t.cb = c
			for _, n := range c {
				t.n += n
			}
		}
		return t, nil
	}
	end := offset + limit
	type hw struct {
		t     *tally
		start int
	}
	var wins []hw
	if offset+end <= total { // the page is in the first half: count from the start
		pos := 0
		for _, h := range names {
			t, err := count(h)
			if err != nil {
				return nil, err
			}
			start := pos
			pos += t.n
			if pos <= offset {
				continue
			}
			if start >= end {
				break
			}
			wins = append(wins, hw{t, start})
		}
	} else { // from the end
		fromEnd := 0
		for i := len(names) - 1; i >= 0; i-- {
			t, err := count(names[i])
			if err != nil {
				return nil, err
			}
			start := total - fromEnd - t.n
			fromEnd += t.n
			if start >= end {
				continue
			}
			if start+t.n <= offset {
				break
			}
			wins = append(wins, hw{t, start})
		}
		slices.Reverse(wins)
	}
	var out []pageRow
	for _, w := range wins {
		rows, err := s.leadRows(ctx, f, w.t, w.start, offset, end, byHost, hs, cs)
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// pickSeen is pickWindow for the first-seen sort. Without dates for the container
// findings (history is off) they come first (ascending) or last (descending) and the
// host rows are read in date order; with dates both sides are merged by the date the page
// shows (container_seen.go).
func (s *Store) pickSeen(ctx context.Context, f CombinedFilter, offset, limit int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	if cs != nil {
		dated, err := s.hasContainerSeenDates(ctx)
		if err != nil {
			return nil, err
		}
		if dated { // container findings have dates (history is on): merge by the shown date
			return s.pickSeenMerged(ctx, f, offset, limit, hs, cs, x)
		}
	}
	var xh, xc []pageRow
	for i := range x {
		if x[i].src == 0 {
			xh = append(xh, x[i])
		} else {
			xc = append(xc, x[i])
		}
	}
	hc, err := hs.counts(ctx, byClass, restr{})
	if err != nil {
		return nil, err
	}
	nh := len(xh)
	for _, n := range hc {
		nh += n
	}
	nc := len(xc)
	if cs != nil {
		cc, err := cs.counts(ctx, byClass, restr{})
		if err != nil {
			return nil, err
		}
		for _, n := range cc {
			nc += n
		}
	}
	cf := f
	cf.Sort, cf.Desc = "", false
	hostRows := func(from, to int) ([]pageRow, error) { // rows [from, to) of the host segment
		if to <= from {
			return nil, nil
		}
		if hs != nil && !hs.noRows && hs.byCount {
			return s.pickSeenDates(ctx, f, from, to, hs, xh)
		}
		rows, err := hs.fetchSeen(ctx, f.Desc, to)
		if err != nil {
			return nil, err
		}
		rows = append(rows, xh...)
		slices.SortFunc(rows, func(a, b pageRow) int { return f.cmpRows(&a, &b) })
		return rows[min(from, len(rows)):min(to, len(rows))], nil
	}
	contRows := func(from, to int) ([]pageRow, error) {
		if to <= from {
			return nil, nil
		}
		return s.pickFine(ctx, cf, from, to-from, nc, nil, cs, xc)
	}
	type seg struct {
		n    int
		rows func(from, to int) ([]pageRow, error)
	}
	segs := []seg{{nc, contRows}, {nh, hostRows}}
	if f.Desc {
		segs = []seg{{nh, hostRows}, {nc, contRows}}
	}
	var out []pageRow
	pos, end := 0, offset+limit
	for _, sg := range segs {
		start := pos
		pos += sg.n
		if pos <= offset || start >= end {
			continue
		}
		rows, err := sg.rows(max(0, offset-start), min(sg.n, end-start))
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}

// coarseCounts gives the number of rows per CVE or package block. The totals
// (both sides and the explicit rows) are returned as host counts with the
// container counts empty.
func (s *Store) coarseCounts(ctx context.Context, f CombinedFilter, hs *hostStream, cs *contSide, x []pageRow, acc *combAcc) (map[blockKey]int, map[blockKey]int, error) {
	out := map[blockKey]int{}
	if f.blockKind() == blockVuln {
		src, err := s.sourceFor(ctx, f.scope, f)
		if err != nil {
			return nil, nil, err
		}
		if !src.none && !src.live && !src.mat { // one scope, no filter on the cells: only the counts are read
			ids := excVulns(acc.exc)
			base, err := s.summaryAggs(ctx, src, ids)
			if err != nil {
				return nil, nil, err
			}
			res, err := s.overlay(ctx, f, false, base, acc.exc)
			if err != nil {
				return nil, nil, err
			}
			ij, _ := json.Marshal(ids)
			rs, err := queryAll(ctx, s.q(), `SELECT vuln_id,n FROM cve_agg WHERE sc=?1 AND vuln_id NOT IN (SELECT value FROM json_each(?2))`,
				func(r *sql.Rows, x *struct {
					v string
					n int
				}) error {
					return r.Scan(&x.v, &x.n)
				}, src.scopes[0], string(ij))
			if err != nil {
				return nil, nil, err
			}
			for _, r := range rs {
				out[blockKey{kind: blockVuln, lead: r.v}] = r.n
			}
			for _, a := range res {
				if a.N > 0 {
					out[blockKey{kind: blockVuln, lead: a.ID}] = a.N
				}
			}
			return out, nil, nil
		}
		page, _, _, _, err := s.pageAggs(ctx, f, src, acc.exc, CVESpec{Sort: "id", Desc: f.Desc, Limit: 1 << 30}, nil)
		if err != nil {
			return nil, nil, err
		}
		for _, a := range page {
			if a.N > 0 {
				out[blockKey{kind: blockVuln, lead: a.ID}] = a.N
			}
		}
		return out, nil, nil
	}
	return s.pkgCounts(ctx, f, hs, cs, x)
}

// pkgCounts counts the rows per package: the host stream, the container
// findings of the edges (exceptions out in their base state) and the explicit rows.
func (s *Store) pkgCounts(ctx context.Context, f CombinedFilter, hs *hostStream, cs *contSide, x []pageRow) (map[blockKey]int, map[blockKey]int, error) {
	out := map[blockKey]int{}
	add := func(pkg string, n int) { out[blockKey{kind: blockPkg, lead: pkg}] += n }
	type prow struct {
		pkg, digest string
		n           int
	}
	if hs != nil && !hs.noRows {
		if hs.memOK {
			for i := range hs.mem {
				add(hs.mem[i].pkg, 1)
			}
		} else {
			rs, err := queryAll(ctx, s.q(), `SELECT g.pkg,'',COUNT(*) FROM finding_groups g`+hs.where+` GROUP BY g.pkg`,
				func(r *sql.Rows, x *prow) error { return r.Scan(&x.pkg, &x.digest, &x.n) }, hs.args...)
			if err != nil {
				return nil, nil, err
			}
			for _, r := range rs {
				add(r.pkg, r.n)
			}
		}
	}
	if cs != nil && len(cs.edges) > 0 && f.Fix != FixParked {
		_, a9 := f.where(false)
		rs, err := queryAll(ctx, s.q(), `SELECT i.pkg,i.digest,COUNT(*) FROM image_findings i WHERE`+imageWhereFor(f.CVE, f.candQuery())+imageConds(f)+
			` AND i.digest IN (SELECT value FROM json_each(?12)) GROUP BY 1,2`,
			func(r *sql.Rows, x *prow) error { return r.Scan(&x.pkg, &x.digest, &x.n) },
			searchArgs(append(slices.Clone(a9), f.CVE, "", digestsOf(cs.edges)), f.candQuery())...)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range rs {
			add(r.pkg, r.n*len(cs.edges[r.digest]))
		}
		for _, e := range cs.ex {
			if cs.passes(e.baseTier, e.hasFix) {
				add(e.row.pkg, -1)
			}
		}
	}
	for i := range x {
		add(x[i].pkg, 1)
	}
	for k, n := range out {
		if n <= 0 {
			delete(out, k)
		}
	}
	return out, nil, nil
}
