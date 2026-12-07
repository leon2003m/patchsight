package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
)

// cellKey names one cell of a CVE row of cve_agg: where the finding lives (loc
// 0 host finding group, 1 container finding), its tier, severity rank, fix kind
// (0 none, 1 OS package, 2 image, 3 manual), remote flag, attack vector and
// impact. Findings of one CVE almost always share one or two cells.
type cellKey struct {
	loc, tier, sev, kind, rem uint8
	vec, imp                  string
}

func (a cellKey) compare(b cellKey) int {
	for _, p := range [][2]uint8{{a.loc, b.loc}, {a.tier, b.tier}, {a.sev, b.sev}, {a.kind, b.kind}, {a.rem, b.rem}} {
		if p[0] != p[1] {
			return int(p[0]) - int(p[1])
		}
	}
	if a.vec != b.vec {
		if a.vec < b.vec {
			return -1
		}
		return 1
	}
	if a.imp != b.imp {
		if a.imp < b.imp {
			return -1
		}
		return 1
	}
	return 0
}

// cellSet is the decoded content of a cve_agg row: per cell, the finding count
// of every host (by host number). Counts are positive; a zero entry is removed.
type cellSet map[cellKey]map[int64]int64

// add changes the count of (cell, host) by d. A count that reaches zero removes
// the entry; a count below zero is an error (the delta does not match the rows).
func (cs cellSet) add(k cellKey, hid, d int64) error {
	if d == 0 {
		return nil
	}
	h := cs[k]
	if h == nil {
		h = map[int64]int64{}
		cs[k] = h
	}
	n := h[hid] + d
	switch {
	case n < 0:
		return fmt.Errorf("count of host %d in a cell would be %d", hid, n)
	case n == 0:
		delete(h, hid)
		if len(h) == 0 {
			delete(cs, k)
		}
	default:
		h[hid] = n
	}
	return nil
}

const cellsVersion = 1

// Format (all integers are unsigned varints unless noted):
//
//	version byte (cellsVersion)
//	cell count
//	per cell, ordered by key: loc, tier, sev, kind, rem (one byte each),
//	  vec and imp (length, bytes), host count,
//	  per host ordered by number: number delta to the previous (the first
//	  against 0), finding count.
//
// An empty set encodes to the version byte and a zero.
func encodeCells(cs cellSet) []byte {
	keys := make([]cellKey, 0, len(cs))
	for k := range cs {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, cellKey.compare)
	var ids []int64
	n := 0
	for _, h := range cs {
		n += len(h)
	}
	b := make([]byte, 0, 16+len(cs)*24+n*3)
	b = append(b, cellsVersion)
	b = binary.AppendUvarint(b, uint64(len(keys)))
	for _, k := range keys {
		h := cs[k]
		b = append(b, k.loc, k.tier, k.sev, k.kind, k.rem)
		b = binary.AppendUvarint(b, uint64(len(k.vec)))
		b = append(b, k.vec...)
		b = binary.AppendUvarint(b, uint64(len(k.imp)))
		b = append(b, k.imp...)
		ids = ids[:0]
		for id := range h {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		b = binary.AppendUvarint(b, uint64(len(ids)))
		var prev int64
		for _, id := range ids {
			b = binary.AppendUvarint(b, uint64(id-prev)) // #nosec G115 -- ids are ascending and positive
			b = binary.AppendUvarint(b, uint64(h[id]))   // #nosec G115 -- counts are positive
			prev = id
		}
	}
	return b
}

var errCells = errors.New("cve_agg cells: malformed")

// decodeCells is the inverse of encodeCells. It rejects anything encodeCells
// cannot have written (unknown version, trailing bytes, host numbers that do not
// ascend, zero counts, cells out of order).
func decodeCells(b []byte) (cellSet, error) {
	if len(b) == 0 || b[0] != cellsVersion {
		return nil, fmt.Errorf("%w: version", errCells)
	}
	r := b[1:]
	uv := func() (uint64, bool) {
		v, n := binary.Uvarint(r)
		if n <= 0 {
			return 0, false
		}
		r = r[n:]
		return v, true
	}
	str := func() (string, bool) {
		l, ok := uv()
		if !ok || l > uint64(len(r)) {
			return "", false
		}
		s := string(r[:l])
		r = r[l:]
		return s, true
	}
	nc, ok := uv()
	if !ok || nc > uint64(len(r)) {
		return nil, fmt.Errorf("%w: cell count", errCells)
	}
	out := make(cellSet, nc)
	var last cellKey
	for i := uint64(0); i < nc; i++ {
		if len(r) < 5 {
			return nil, fmt.Errorf("%w: cell header", errCells)
		}
		k := cellKey{loc: r[0], tier: r[1], sev: r[2], kind: r[3], rem: r[4]}
		r = r[5:]
		if k.vec, ok = str(); !ok {
			return nil, fmt.Errorf("%w: vector", errCells)
		}
		if k.imp, ok = str(); !ok {
			return nil, fmt.Errorf("%w: impact", errCells)
		}
		if i > 0 && last.compare(k) >= 0 {
			return nil, fmt.Errorf("%w: cell order", errCells)
		}
		last = k
		nh, ok := uv()
		if !ok || nh == 0 || nh > uint64(len(r)) {
			return nil, fmt.Errorf("%w: host count", errCells)
		}
		h := make(map[int64]int64, nh)
		var id uint64
		for j := uint64(0); j < nh; j++ {
			d, ok1 := uv()
			c, ok2 := uv()
			if !ok1 || !ok2 || c == 0 || c > 1<<62 || (j > 0 && d == 0) || id+d < id || id+d > 1<<62 {
				return nil, fmt.Errorf("%w: host entry", errCells)
			}
			id += d
			h[int64(id)] = int64(c) // #nosec G115 -- bounded above
		}
		out[k] = h
	}
	if len(r) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes", errCells)
	}
	return out, nil
}

// cellStats are the scalar columns of a cve_agg row that follow from its cells.
type cellStats struct {
	n, hosts int64
	t        [3]int64
	s, sn    [5]int64
	f, fn    [4]int64
	rem      int64
	wt, ws   int64
}

// addCell adds one cell of c findings to the histograms and the worst tier and severity; first is
// true for the first cell of the set.
func (st *cellStats) addCell(k cellKey, c int64, first bool) {
	st.n += c
	if int(k.tier) < len(st.t) { // tier watch has no count of its own: it is in n only
		st.t[k.tier] += c
	}
	if int(k.sev) < len(st.s) {
		st.s[k.sev] += c
	}
	if int(k.kind) < len(st.f) {
		st.f[k.kind] += c
	}
	if k.tier == 0 {
		if int(k.sev) < len(st.sn) {
			st.sn[k.sev] += c
		}
		if int(k.kind) < len(st.fn) {
			st.fn[k.kind] += c
		}
	}
	if k.rem != 0 {
		st.rem += c
	}
	if first || int64(k.tier) < st.wt {
		st.wt = int64(k.tier)
	}
	if first || int64(k.sev) < st.ws {
		st.ws = int64(k.sev)
	}
}

// stats computes the scalars of a cell set: the same numbers cve_agg has in
// its scalar columns (counts of findings, distinct hosts, histograms by tier,
// severity rank and fix kind, the worst tier and severity).
func (cs cellSet) stats() cellStats {
	var st cellStats
	st.wt, st.ws = 0, 0
	first := true
	var hosts map[int64]struct{}
	if len(cs) > 1 { // a host can be in several cells: count it once
		hosts = map[int64]struct{}{}
	}
	for k, h := range cs {
		var c int64
		for id, n := range h {
			c += n
			if hosts != nil {
				hosts[id] = struct{}{}
			}
		}
		if hosts == nil {
			st.hosts = int64(len(h))
		}
		st.addCell(k, c, first)
		first = false
	}
	if hosts != nil {
		st.hosts = int64(len(hosts))
	}
	return st
}
