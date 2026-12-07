package store

import (
	"context"
	"math/bits"
	"slices"
	"sync"
	"sync/atomic"
)

// The kept aggregation of a search (section 24 of docs/SCALE.md). A scan of one host changes the host groups of
// that host only, so the aggregation is kept in two parts:
//
//   - The host side (the groups) is kept with the copy of the rows (rowcols.go) it was built from. After a commit the
//     copy has changed for some hosts (the marks of rowcols_dirty): the rows of these hosts in the old copy are taken
//     away and the rows of these hosts in the new copy are added. All the fields of an aggregate but the number of hosts
//     are sums of rows, and the hosts that changed are a partition of the rows, so the numbers add up exactly. The number
//     of hosts of a CVE is also a sum: each changed host counts once for each CVE it has rows for.
//   - The image side is kept by the write counters of the tables it reads (memoTables). A scan of a host does not
//     write them.
//
// The two are put together for each request: the counters add up, and a container host that has no group row of the
// CVE adds one host to it (a host with both kinds of rows counts once).

// laEntry is the kept host side of one search. mu guards the fields.
type laEntry struct {
	mu   sync.Mutex
	c    *rowCols           // the copy the host side is of
	fp   int64              // the write counters of the tables other than the host groups that the host side reads
	host map[string]*cveAgg // by CVE, the number of hosts is the hosts with a group row
	// the merged result with the image side it was made with (valid while host and the copy are the same; a patch drops it)
	merged    map[string]*cveAgg
	mergedImg *laImage
	have      map[string][]uint64 // the marks of the container hosts that have group rows (haveOf)
}

// laMax bounds the kept host sides (each holds one old copy of the rows alive).
var laMax = 16

// laPatchSlack is the number of changed hosts that a patch always takes; with more than a quarter of the hosts the
// aggregation is read again.
const laPatchSlack = 64

// laPatched and laBuilt count the host sides that were patched and read from the copy.
var laPatched, laBuilt atomic.Int64

// laHostsSQLs name the tables of the host side besides the rows of the copy (the tenant scope).
var laHostsSQLs = []string{`SELECT name FROM hosts WHERE tenant_id IN`}

// laImageSQLs name the tables of the image side.
var laImageSQLs = []string{`SELECT i.vuln_id FROM image_findings i, vuln_search, vuln_search_terms`, `SELECT name FROM hosts WHERE tenant_id IN`, scopedEdgesSQL}

// laImage is the kept image side: the aggregates by CVE (Hosts counts the container hosts), the container hosts of each
// CVE as a set of numbers into names, and the numbers by name.
type laImage struct {
	aggs  map[string]*cveAgg
	sets  map[string][]uint64
	names []string
	idx   map[string]int
}

// hostMaskOf is the set of the named hosts as a mask by host number of c.
func hostMaskOf(c *rowCols, names []string) []bool {
	m := make([]bool, len(c.hosts))
	for _, n := range names {
		if i, ok := c.hostID[n]; ok {
			m[i] = true
		}
	}
	return m
}

// hostSideOf aggregates the rows of c that pass the filter (all hosts, or the hosts of the mask only).
func (s *Store) hostSideOf(ctx context.Context, c *rowCols, f CombinedFilter, only []bool) (map[string]*cveAgg, error) {
	sc, err := s.groupScanColsOf(ctx, c, f, only)
	if err != nil {
		return nil, err
	}
	acc := newAggAcc()
	acc.addGroups(f, sc, nil)
	return acc.finish(), nil
}

// addAgg adds sign times the sums of b to a.
func addAgg(a, b *cveAgg, sign int) {
	a.N += sign * b.N
	a.Hosts += sign * b.Hosts
	a.Rem += sign * b.Rem
	for i := range a.T {
		a.T[i] += sign * b.T[i]
	}
	for i := range a.S {
		a.S[i] += sign * b.S[i]
		a.SN[i] += sign * b.SN[i]
	}
	for i := range a.F {
		a.F[i] += sign * b.F[i]
		a.FN[i] += sign * b.FN[i]
	}
}

// changedHosts lists the hosts whose mark differs between two copies (nil, false: the copies cannot be compared).
func changedHosts(a, b *rowCols) ([]string, bool) {
	if a.dirty == nil || b.dirty == nil {
		return nil, false
	}
	var out []string
	for k, v := range b.dirty {
		if k[0] == "g" && a.dirty[k] != v {
			out = append(out, k[1])
		}
	}
	for k := range a.dirty {
		if _, ok := b.dirty[k]; !ok && k[0] == "g" {
			out = append(out, k[1])
		}
	}
	slices.Sort(out)
	return out, true
}

// hostSideKept returns the host side of the filter for the copy c, kept in e (e.mu is held): the entry as it is when it is of
// this copy, the entry patched by the hosts that differ, else read from the copy. A patch also returns the hosts that
// changed and the CVEs whose aggregate it touched; rebuilt says that the entry was read from the copy (nothing of the
// result that was made from the old entry holds).
func (s *Store) hostSideKept(ctx context.Context, e *laEntry, c *rowCols, f CombinedFilter, fp int64) (host map[string]*cveAgg, changed, touched []string, rebuilt bool, err error) {
	if e.host != nil && e.fp == fp {
		if e.c == c {
			return e.host, nil, nil, false, nil
		}
		if ch, ok := changedHosts(e.c, c); ok && len(ch) <= laPatchSlack+len(c.hosts)/4 {
			if len(ch) > 0 {
				drop, err := s.hostSideOf(ctx, e.c, f, hostMaskOf(e.c, ch))
				if err != nil {
					return nil, nil, nil, false, err
				}
				add, err := s.hostSideOf(ctx, c, f, hostMaskOf(c, ch))
				if err != nil {
					return nil, nil, nil, false, err
				}
				seen := map[string]bool{}
				for v, b := range add {
					a := e.host[v]
					if a == nil {
						a = &cveAgg{ID: v}
						e.host[v] = a
					}
					addAgg(a, b, 1)
					seen[v] = true
				}
				for v, b := range drop {
					a := e.host[v]
					if a == nil {
						a = &cveAgg{ID: v}
						e.host[v] = a
					}
					addAgg(a, b, -1)
					seen[v] = true
				}
				for v := range drop {
					if a := e.host[v]; a.N == 0 {
						delete(e.host, v)
					}
				}
				for v := range seen {
					touched = append(touched, v)
				}
				laPatched.Add(1)
			}
			e.c = c
			return e.host, ch, touched, false, nil
		}
	}
	m, err := s.hostSideOf(ctx, c, f, nil)
	if err != nil {
		return nil, nil, nil, false, err
	}
	laBuilt.Add(1)
	e.c, e.fp, e.host, e.merged, e.have = c, fp, m, nil, nil
	return m, nil, nil, true, nil
}

// laImageOf reads the image side of the filter (kept by the write counters of the tables it reads).
func (s *Store) laImageOf(ctx context.Context, f CombinedFilter, key string) (*laImage, error) {
	return memoTables(ctx, s, "liveimg\x00"+key, laImageSQLs, func() (*laImage, error) {
		rs, mult, err := s.liveImageRows(ctx, f)
		if err != nil {
			return nil, err
		}
		acc := newAggAcc()
		acc.addImages(f, rs, mult, nil)
		out := &laImage{aggs: acc.finish(), sets: make(map[string][]uint64, len(acc.build)), names: acc.hosts, idx: acc.hostIdx}
		for v, b := range acc.build {
			out.sets[v] = b.set
		}
		return out, nil
	})
}

// cloneAggs copies the aggregates (the caller of liveAggs fills the feed fields in its own copy).
func cloneAggs(m map[string]*cveAgg) map[string]*cveAgg {
	out := make(map[string]*cveAgg, len(m))
	cp := make([]cveAgg, len(m))
	i := 0
	for k, a := range m {
		cp[i] = *a
		out[k] = &cp[i]
		i++
	}
	return out
}

// haveOf marks, for each CVE of the image side, the container hosts that have a group row of it (a set like the sets of the
// image side). A host with both kinds of rows counts once.
func (s *Store) haveOf(ctx context.Context, f CombinedFilter, c *rowCols, img *laImage) (map[string][]uint64, bool) {
	have := map[string][]uint64{}
	if !f.hasHostRows() || img == nil || len(img.names) == 0 {
		return have, true
	}
	gs, err := s.groupScanColsOf(ctx, c, f, hostMaskOf(c, img.names))
	if err != nil {
		return nil, false
	}
	local := make([]int, len(gs.hosts)) // the number of a host of the scan in the image side, or -1
	for i, n := range gs.hosts {
		local[i] = -1
		if j, ok := img.idx[n]; ok {
			local[i] = j
		}
	}
	marks := make([][]uint64, len(gs.vulns)) // by CVE of the scan: the set of the image side of that CVE
	for i := range gs.v {
		j := local[gs.h[i]]
		if j < 0 || !f.rowOK(gs.tier(i), gs.hasFix(i), gs.parked(i)) {
			continue
		}
		m := marks[gs.v[i]]
		if m == nil {
			set, ok := img.sets[gs.vulns[gs.v[i]]]
			if !ok {
				marks[gs.v[i]] = []uint64{} // no image rows of this CVE
				continue
			}
			m = make([]uint64, len(set))
			marks[gs.v[i]] = m
			have[gs.vulns[gs.v[i]]] = m
		}
		if j/64 < len(m) {
			m[j/64] |= 1 << (j % 64)
		}
	}
	return have, true
}

// laCompose is the aggregate of CVE v from the two sides (nil: no rows of either): the counters add up, and the container
// hosts without a group row of the CVE add to the hosts of the host side.
func laCompose(v string, host map[string]*cveAgg, img *laImage, have map[string][]uint64) *cveAgg {
	h := host[v]
	var b *cveAgg
	if img != nil {
		b = img.aggs[v]
	}
	switch {
	case h == nil && b == nil:
		return nil
	case b == nil:
		a := *h
		return &a
	}
	a := cveAgg{ID: v}
	if h != nil {
		a = *h
	}
	addAgg(&a, b, 1)
	a.Hosts -= b.Hosts // the hosts are counted again below
	hv := have[v]
	for w, word := range img.sets[v] {
		if w < len(hv) {
			word &^= hv[w]
		}
		a.Hosts += bits.OnesCount64(word)
	}
	return &a
}

// laMerge puts the host side and the image side together. The result is new (host is not changed).
func laMerge(host map[string]*cveAgg, img *laImage, have map[string][]uint64) map[string]*cveAgg {
	if img == nil {
		return cloneAggs(host)
	}
	out := make(map[string]*cveAgg, len(host)+len(img.aggs))
	for v := range host {
		out[v] = laCompose(v, host, img, have)
	}
	for v := range img.aggs {
		if _, ok := out[v]; !ok {
			out[v] = laCompose(v, host, img, have)
		}
	}
	return out
}

// liveAggsKept is liveAggs of all CVEs from the kept parts. ok is false when the parts cannot be used (no copy of the rows
// for this filter, a transaction, kept reads switched off, an untracked table): the caller reads the rows. The merged
// result is kept with the host side while neither side has changed, and the caller gets a copy.
func (s *Store) liveAggsKept(ctx context.Context, f CombinedFilter, key string) (out map[string]*cveAgg, ok bool, err error) {
	if s.txq != nil || !useDVMemo {
		return nil, false, nil
	}
	c := s.colsFor(ctx, f)
	if c == nil {
		return nil, false, nil
	}
	h := s.rowColsHolder()
	_, dv, okv := h.state(ctx, s.path)
	if !okv {
		return nil, false, nil
	}
	sc, sn := h.mvState(ctx, dv)
	if sc == nil {
		return nil, false, nil
	}
	hd, id := sc.mergedDeps(laHostsSQLs), sc.mergedDeps(laImageSQLs)
	if hd == nil || !hd.ok || id == nil || !id.ok {
		return nil, false, nil
	}
	var img *laImage
	if f.hasImageRows() {
		if img, err = s.laImageOf(ctx, f, key); err != nil {
			return nil, false, nil // the read of the rows answers (and reports an error of its own)
		}
	}
	if !f.hasHostRows() {
		have, ok := s.haveOf(ctx, f, c, img)
		if !ok {
			return nil, false, nil
		}
		return laMerge(nil, img, have), true, nil
	}
	h.mu.Lock()
	if h.la == nil {
		h.la = map[string]*laEntry{}
	}
	e := h.la[key]
	if e == nil {
		if len(h.la) >= laMax {
			clear(h.la)
		}
		e = &laEntry{}
		h.la[key] = e
	}
	h.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	host, changed, touched, rebuilt, err := s.hostSideKept(ctx, e, c, f, sn.fp(hd, ""))
	if err != nil {
		return nil, false, nil // the read of the rows answers (and reports an error of its own)
	}
	if rebuilt || e.merged == nil || e.mergedImg != img {
		e.merged, e.have = nil, nil
	} else if len(changed) > 0 && img != nil {
		// the marks of the container hosts hold the rows of these hosts: read them again when one of them changed
		for _, n := range changed {
			if _, ok := img.idx[n]; ok {
				e.merged, e.have = nil, nil
				break
			}
		}
	}
	if e.merged == nil {
		have, ok := s.haveOf(ctx, f, c, img)
		if !ok {
			return nil, false, nil
		}
		e.merged, e.have, e.mergedImg = laMerge(host, img, have), have, img
	} else {
		for _, v := range touched { // only the CVEs of the changed hosts have another aggregate
			if a := laCompose(v, host, img, e.have); a != nil {
				e.merged[v] = a
			} else {
				delete(e.merged, v)
			}
		}
	}
	return cloneAggs(e.merged), true, nil
}
