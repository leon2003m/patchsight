package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
)

// The CVE view reads cve_agg (migration 0049): one row per (scope, CVE) with the
// scalar columns of the unfiltered CVE and the packed cells. A filter on
// location, tier, severity, fix, remote, vector or impact, in any combination,
// is applied to the cells of each row, so no row has to be written per filter.
// Several tenants are summed (a host has exactly one tenant, so the host counts
// of the tenants add up exactly).

// cellPred is a filter on the cells of a cve_agg row (nil = every cell).
type cellPred func(k *cellKey) bool

// cellFilter builds the cell predicate of the row filters of f, or nil when no
// filter applies to a cell. The semantics are those of FindingFilter.where and
// rowConds.
func cellFilter(f CombinedFilter) cellPred {
	loc := -1
	switch f.Location {
	case LocHost:
		loc = 0
	case LocContainer:
		loc = 1
	}
	tier := -1
	if f.Priority != "" {
		tier = TierRank(f.Priority)
	}
	sev := -1
	if f.Severity != "" {
		sev = rankOf(severityRank, f.Severity)
	}
	if loc < 0 && tier < 0 && sev < 0 && f.Fix != FixAvailable && f.Fix != FixNone && !f.RemoteUnauth && f.Vector == "" && f.Impact == "" {
		return nil
	}
	return func(k *cellKey) bool {
		if loc >= 0 && int(k.loc) != loc {
			return false
		}
		if tier >= 0 && int(k.tier) != tier {
			return false
		}
		if sev >= 0 && int(k.sev) != sev {
			return false
		}
		if (f.Fix == FixAvailable && k.kind == 0) || (f.Fix == FixNone && k.kind != 0) {
			return false
		}
		unkV := k.vec == Unknown
		if f.Vector != "" && !(k.vec == f.Vector || (!f.HideUnknown && f.Vector == "network" && unkV)) {
			return false
		}
		if f.Impact != "" && !(k.imp == f.Impact || (!f.HideUnknown && k.imp == Unknown)) {
			return false
		}
		if f.RemoteUnauth && !(k.rem != 0 || (!f.HideUnknown && unkV)) {
			return false
		}
		return true
	}
}

// fastStats computes the scalars of the cells of a cve_agg row that pass pred in
// one pass over the bytes (no maps): the host lists of cells that do not pass are
// skipped, and the distinct hosts are only collected when more than one cell
// passes.
func fastStats(b []byte, pred cellPred) (cellStats, error) {
	var st cellStats
	if len(b) == 0 || b[0] != cellsVersion {
		return st, fmt.Errorf("%w: version", errCells)
	}
	r := b[1:]
	bad := false
	uv := func() uint64 {
		v, n := binary.Uvarint(r)
		if n <= 0 {
			bad = true
			r = nil
			return 0
		}
		r = r[n:]
		return v
	}
	nc := uv()
	if bad {
		return st, fmt.Errorf("%w: cell count", errCells)
	}
	var lists [][]byte // host regions of the passing cells
	var counts []uint64
	first := true
	for i := uint64(0); i < nc && !bad; i++ {
		if len(r) < 5 {
			return st, fmt.Errorf("%w: header", errCells)
		}
		k := cellKey{loc: r[0], tier: r[1], sev: r[2], kind: r[3], rem: r[4]}
		r = r[5:]
		l := uv()
		if bad || uint64(len(r)) < l {
			return st, fmt.Errorf("%w: vector", errCells)
		}
		k.vec, r = internAttr(r[:l]), r[l:]
		l = uv()
		if bad || uint64(len(r)) < l {
			return st, fmt.Errorf("%w: impact", errCells)
		}
		k.imp, r = internAttr(r[:l]), r[l:]
		nh := uv()
		if bad {
			return st, fmt.Errorf("%w: host count", errCells)
		}
		start := r
		if pred != nil && !pred(&k) {
			skip, p := 2*nh, 0
			for skip > 0 && p < len(r) {
				if r[p] < 0x80 {
					skip--
				}
				p++
			}
			if skip > 0 {
				return st, fmt.Errorf("%w: host list", errCells)
			}
			r = r[p:]
			continue
		}
		var c uint64
		{ // per host: skip the number delta, add the count (inline varints: this loop is the hot spot)
			p := 0
			short := false
			for j := uint64(0); j < nh && !short; j++ {
				for p < len(r) && r[p] >= 0x80 {
					p++
				}
				if p >= len(r) {
					short = true
					break
				}
				p++ // the last byte of the delta
				var v uint64
				var shift uint
				done := false
				for p < len(r) {
					b := r[p]
					p++
					v |= uint64(b&0x7f) << shift
					if b < 0x80 {
						done = true
						break
					}
					shift += 7
				}
				if !done {
					short = true
				}
				c += v
			}
			if short {
				return st, fmt.Errorf("%w: host entry", errCells)
			}
			r = r[p:]
		}
		lists = append(lists, start[:len(start)-len(r)])
		counts = append(counts, nh)
		cc := int64(c) // #nosec G115 -- bounded counts
		st.n += cc
		if int(k.tier) < len(st.t) { // tier watch is in n only
			st.t[k.tier] += cc
		}
		if int(k.sev) < len(st.s) {
			st.s[k.sev] += cc
		}
		if int(k.kind) < len(st.f) {
			st.f[k.kind] += cc
		}
		if k.tier == 0 {
			if int(k.sev) < len(st.sn) {
				st.sn[k.sev] += cc
			}
			if int(k.kind) < len(st.fn) {
				st.fn[k.kind] += cc
			}
		}
		if k.rem != 0 {
			st.rem += cc
		}
		if first || int64(k.tier) < st.wt {
			st.wt = int64(k.tier)
		}
		if first || int64(k.sev) < st.ws {
			st.ws = int64(k.sev)
		}
		first = false
	}
	switch len(lists) {
	case 0:
	case 1:
		st.hosts = int64(counts[0]) // #nosec G115 -- bounded
	default:
		// the distinct hosts of the passing cells: the lists ascend, so two lists merge
		// in one pass and more are sorted
		ids := make([][]uint64, len(lists))
		for i, l := range lists {
			ids[i] = make([]uint64, 0, counts[i])
			var id uint64
			for j := uint64(0); j < counts[i]; j++ {
				d, n := binary.Uvarint(l)
				l = l[n:]
				_, n = binary.Uvarint(l)
				l = l[n:]
				id += d
				ids[i] = append(ids[i], id)
			}
		}
		if len(ids) == 2 {
			a, c := ids[0], ids[1]
			i, j, n := 0, 0, 0
			for i < len(a) && j < len(c) {
				switch {
				case a[i] < c[j]:
					i++
				case a[i] > c[j]:
					j++
				default:
					i++
					j++
				}
				n++
			}
			st.hosts = int64(n + len(a) - i + len(c) - j) // #nosec G115 -- bounded
		} else {
			var all []uint64
			for _, x := range ids {
				all = append(all, x...)
			}
			slices.Sort(all)
			st.hosts = int64(len(slices.Compact(all))) // #nosec G115 -- bounded
		}
	}
	return st, nil
}

// aggOfStats is a cveAgg from filtered cell stats and the feed columns of the row.
func aggOfStats(id string, st cellStats, kev, ransom, ka int, epss float64) cveAgg {
	a := cveAgg{ID: id, N: int(st.n), Hosts: int(st.hosts), Rem: int(st.rem), KEV: kev == 1, Ransom: ransom == 1, EPSS: epss, KA: ka == 1}
	for i := range st.t {
		a.T[i] = int(st.t[i])
	}
	for i := range st.s {
		a.S[i], a.SN[i] = int(st.s[i]), int(st.sn[i])
	}
	for i := range st.f {
		a.F[i], a.FN[i] = int(st.f[i]), int(st.fn[i])
	}
	return a
}

// addTenant adds the aggregate of the same CVE in another tenant (disjoint hosts).
func (a *cveAgg) addTenant(b *cveAgg) {
	a.N += b.N
	a.Hosts += b.Hosts
	a.Rem += b.Rem
	for i := range a.T {
		a.T[i] += b.T[i]
	}
	for i := range a.S {
		a.S[i] += b.S[i]
		a.SN[i] += b.SN[i]
	}
	for i := range a.F {
		a.F[i] += b.F[i]
		a.FN[i] += b.FN[i]
	}
}

// cellScopes are the cve_agg scopes a request reads: '*' for an All scope, else
// the tenants (a host without a tenant is only in '*'). The zero scope has none.
func cellScopes(sc Scope) []string {
	if sc.All {
		return []string{"*"}
	}
	out := slices.Clone(sc.Tenants)
	slices.Sort(out)
	return slices.Compact(out)
}

// cellRowSQL is what the histograms of a cve_agg row say about the filter: a row
// whose histogram of the filtered tier, severity or fix kind is empty has no
// passing cell, so its cells are not read at all.
func cellRowSQL(f CombinedFilter) string {
	q := ""
	if f.Priority != "" {
		if t := TierRank(f.Priority); t < 3 {
			q += ` AND t` + itoa(t) + `>0`
		}
	}
	if f.Severity != "" {
		if r := rankOf(severityRank, f.Severity); r < 5 {
			q += ` AND s` + itoa(r) + `>0`
		}
	}
	switch f.Fix {
	case FixAvailable:
		q += ` AND f1+f2+f3>0`
	case FixNone:
		q += ` AND f0>0`
	}
	if f.RemoteUnauth && f.HideUnknown {
		q += ` AND rem>0`
	}
	return q
}

// cellAggs aggregates the cve_agg rows of the scopes (all rows, or only ids)
// under pred. The feed columns of the rows are used as they are.
func (s *Store) cellAggs(ctx context.Context, scopes []string, pred cellPred, rowSQL string, ids []string) (map[string]*cveAgg, error) {
	out := map[string]*cveAgg{}
	for _, sc := range scopes {
		q, args := `SELECT vuln_id,kev,ransom,ka,epss,cells FROM cve_agg WHERE sc=?1`+rowSQL, []any{sc}
		if ids != nil {
			j, _ := json.Marshal(ids)
			q += ` AND vuln_id IN (SELECT value FROM json_each(?2))`
			args = append(args, string(j))
		}
		rows, err := s.q().QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			var kev, ransom, ka int
			var epss float64
			var blob []byte
			if err := rows.Scan(&id, &kev, &ransom, &ka, &epss, &blob); err != nil {
				_ = rows.Close()
				return nil, err
			}
			st, err := fastStats(blob, pred)
			if err != nil {
				_ = rows.Close()
				return nil, fmt.Errorf("cve_agg %s %s: %w", sc, id, err)
			}
			if st.n == 0 {
				continue
			}
			a := aggOfStats(id, st, kev, ransom, ka, epss)
			if prev := out[id]; prev != nil {
				prev.addTenant(&a)
			} else {
				out[id] = &a
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

// cellHostIDs adds the host numbers of the cells of a cve_agg row that pass pred
// to set, without building maps.
func cellHostIDs(b []byte, pred cellPred, set map[int64]bool) error {
	if len(b) == 0 || b[0] != cellsVersion {
		return fmt.Errorf("%w: version", errCells)
	}
	r := b[1:]
	bad := false
	uv := func() uint64 {
		v, n := binary.Uvarint(r)
		if n <= 0 {
			bad = true
			r = nil
			return 0
		}
		r = r[n:]
		return v
	}
	nc := uv()
	for i := uint64(0); i < nc && !bad; i++ {
		if len(r) < 5 {
			return fmt.Errorf("%w: header", errCells)
		}
		k := cellKey{loc: r[0], tier: r[1], sev: r[2], kind: r[3], rem: r[4]}
		r = r[5:]
		l := uv()
		if bad || uint64(len(r)) < l {
			return fmt.Errorf("%w: vector", errCells)
		}
		k.vec, r = internAttr(r[:l]), r[l:]
		l = uv()
		if bad || uint64(len(r)) < l {
			return fmt.Errorf("%w: impact", errCells)
		}
		k.imp, r = internAttr(r[:l]), r[l:]
		nh := uv()
		if bad {
			return fmt.Errorf("%w: host count", errCells)
		}
		if pred != nil && !pred(&k) {
			skip, p := 2*nh, 0
			for skip > 0 && p < len(r) {
				if r[p] < 0x80 {
					skip--
				}
				p++
			}
			if skip > 0 {
				return fmt.Errorf("%w: host list", errCells)
			}
			r = r[p:]
			continue
		}
		var id uint64
		for j := uint64(0); j < nh && !bad; j++ {
			id += uv()
			uv()
			set[int64(id)] = true // #nosec G115 -- bounded host numbers
		}
	}
	if bad {
		return fmt.Errorf("%w: host entry", errCells)
	}
	return nil
}

// internAttr is string(b) without an allocation for the values the attack vector
// and impact columns hold.
func internAttr(b []byte) string {
	switch string(b) {
	case "":
		return ""
	case "network":
		return "network"
	case "adjacent":
		return "adjacent"
	case "local":
		return "local"
	case "physical":
		return "physical"
	case "unknown":
		return "unknown"
	case "code-exec":
		return "code-exec"
	case "auth-bypass":
		return "auth-bypass"
	case "privesc":
		return "privesc"
	case "memory-corruption":
		return "memory-corruption"
	case "info-leak":
		return "info-leak"
	case "dos":
		return "dos"
	case "other":
		return "other"
	}
	return string(b)
}
