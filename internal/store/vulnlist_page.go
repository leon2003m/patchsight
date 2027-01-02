package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// feedOf fills the KEV and EPSS fields of the aggregates from the feed tables.
func (s *Store) feedOf(ctx context.Context, aggs map[string]*cveAgg) error {
	ids := make([]string, 0, len(aggs))
	for id := range aggs {
		ids = append(ids, id)
	}
	vals, err := s.feedVals(ctx, ids)
	if err != nil {
		return err
	}
	floor := s.thirdEPSSFloor()
	for id, a := range aggs {
		v := vals[id]
		a.KEV, a.Ransom, a.EPSS = v.kev, v.ransom, v.score
		a.KA = v.kev || (a.EPSS > 0 && a.EPSS >= floor)
	}
	return nil
}

// overlay returns the real aggregate of every CVE that has an exception row:
// the base state of those rows is taken out of base, the real state put in. The
// host count follows from the rows each exception host keeps for the CVE.
func (s *Store) overlay(ctx context.Context, f CombinedFilter, none bool, base map[string]*cveAgg, exc []excRow) (map[string]*cveAgg, error) {
	res := map[string]*cveAgg{}
	m := matcher{f}
	type hv [2]string
	baseE, effE := map[hv]int{}, map[hv]int{}
	for i := range exc {
		e := &exc[i]
		a := res[e.vuln]
		if a == nil {
			a = &cveAgg{ID: e.vuln}
			if b := base[e.vuln]; b != nil {
				*a = *b
			}
			res[e.vuln] = a
		}
		k := hv{e.vuln, e.host}
		if !none && m.ok(e, e.baseTier, true) {
			a.apply(-1, e, e.baseTier)
			baseE[k]++
		}
		if m.ok(e, e.tier, e.kept) {
			a.apply(1, e, e.tier)
			effE[k]++
		}
		if _, ok := baseE[k]; !ok {
			baseE[k] += 0
		}
		if _, ok := effE[k]; !ok {
			effE[k] += 0
		}
	}
	pairs := make([][2]string, 0, len(baseE))
	for k := range baseE {
		pairs = append(pairs, k)
	}
	var cnt map[[2]string]int
	var err error
	if !none {
		if cnt, err = s.baseRowCounts(ctx, f, pairs); err != nil {
			return nil, err
		}
	}
	for _, k := range pairs {
		b := cnt[k]
		eff := b - baseE[k] + effE[k]
		res[k[0]].Hosts += b2i(eff > 0) - b2i(b > 0)
	}
	if err := s.feedOf(ctx, res); err != nil {
		return nil, err
	}
	return res, nil
}

// heroVec is the headline of /vulns: the act-now CVEs and findings.
type heroVec struct {
	CVEs, Findings, OS, Img, Manual, NoFix int
	Sev                                    [5]int
}

// add counts a CVE aggregate in (sign 1) or out (sign -1): its act-now findings
// are all of them when the CVE is on KEV or has a high EPSS, else the tier-now ones.
func (h *heroVec) add(a *cveAgg, sign int) {
	if a == nil || a.N <= 0 || !a.act() {
		return
	}
	h.CVEs += sign
	fk, sv, n := a.FN, a.SN, a.T[0]
	if a.KA {
		fk, sv, n = a.F, a.S, a.N
	}
	h.Findings += sign * n
	h.NoFix += sign * fk[0]
	h.OS += sign * fk[1]
	h.Img += sign * fk[2]
	h.Manual += sign * fk[3]
	b := 4
	for i, c := range sv {
		if c > 0 {
			b = i
			break
		}
	}
	h.Sev[b] += sign
}

// summaryHero sums the headline over the unfiltered cve_agg rows of src's scope
// in SQL (a filtered or multi-scope source is summed from its aggregates).
func (s *Store) summaryHero(ctx context.Context, src baseSource) (heroVec, error) {
	if src.mat {
		all, err := s.cellAggs(ctx, src.scopes, src.pred, src.rowSQL, nil)
		var h heroVec
		for _, a := range all {
			h.add(a, 1)
		}
		return h, err
	}
	type row struct{ b, cves, fnd, nf, os, img, man int }
	var h heroVec
	for _, sc := range src.scopes {
		rs, err := queryAll(ctx, s.q(), `SELECT b, COUNT(*), SUM(fnd), SUM(nf), SUM(os), SUM(img), SUM(man) FROM (
 SELECT CASE WHEN ka=1 THEN ws WHEN sn0>0 THEN 0 WHEN sn1>0 THEN 1 WHEN sn2>0 THEN 2 WHEN sn3>0 THEN 3 ELSE 4 END b,
  CASE WHEN ka=1 THEN n ELSE t0 END fnd, CASE WHEN ka=1 THEN f0 ELSE fn0 END nf, CASE WHEN ka=1 THEN f1 ELSE fn1 END os,
  CASE WHEN ka=1 THEN f2 ELSE fn2 END img, CASE WHEN ka=1 THEN f3 ELSE fn3 END man
 FROM cve_agg s WHERE s.sc=?1 AND s.act=1) GROUP BY b`,
			func(r *sql.Rows, x *row) error { return r.Scan(&x.b, &x.cves, &x.fnd, &x.nf, &x.os, &x.img, &x.man) }, sc)
		if err != nil {
			return h, err
		}
		for _, x := range rs {
			h.CVEs += x.cves
			h.Findings += x.fnd
			h.NoFix += x.nf
			h.OS += x.os
			h.Img += x.img
			h.Manual += x.man
			h.Sev[min(x.b, 4)] += x.cves
		}
	}
	return h, nil
}

// countFilterSQL is the filter of the count tables (finding_group_counts,
// digest_counts) on alias c, with ?1..?9 of FindingFilter.where.
func countFilterSQL() string {
	return `(?1='' OR c.host=?1) AND (?2='' OR c.severity=?2)
 AND (?3='' OR c.attack_vector=?3 OR (?4=0 AND ?3='network' AND c.attack_vector='unknown'))
 AND (?5='' OR c.impact=?5 OR (?4=0 AND c.impact='unknown'))
 AND (?6=0 OR c.remote_unauth=1 OR (?4=0 AND c.attack_vector='unknown'))
 AND (?8='' OR c.host IN (SELECT value FROM json_each(?8)))
 AND ` + hostScopeSQL("c.host", "?9")
}

// actHostsShortcut lets actHosts skip the recount of the hosts that are act-now by their tier-now counts (the tests switch it off).
var actHostsShortcut = true

// actHosts counts the distinct hosts with at least one act-now finding under f:
// the hosts' act-now findings per host from SQL, corrected by the exception rows.
func (s *Store) actHosts(ctx context.Context, f CombinedFilter, none bool, exc []excRow, k map[string]bool) (int, error) {
	cnt := map[string]int{}
	if !none {
		kids := make([]string, 0, len(k))
		for id := range k {
			kids = append(kids, id)
		}
		slices.Sort(kids)
		kj, _ := json.Marshal(kids)
		where, args := f.groupWhere()
		hc := rowConds(f)
		_, a9 := f.where(false)
		// Parking is read from the count table (its first_seen column), so a search
		// text or one CVE is the only thing that needs the group rows.
		simple := f.Query == "" && f.CVE == "" && (f.Fix != FixParked || f.parkCutoff != "")
		fixc := ""
		switch f.Fix {
		case FixAvailable:
			fixc = ` AND c.hasfix=1`
		case FixNone:
			fixc = ` AND c.hasfix=0`
		}
		cnta9 := a9
		if f.parkCutoff != "" {
			switch f.Fix {
			case FixParked:
				fixc += ` AND c.hasfix=0 AND c.first_seen<?22`
			case "":
				fixc += ` AND NOT (c.hasfix=0 AND c.first_seen<?22)`
			}
			cnta9 = rowArgs(a9, 22, f.parkCutoff)
		}
		type hn struct {
			h string
			n int
		}
		scan := func(r *sql.Rows, x *hn) error { return r.Scan(&x.h, &x.n) }
		add := func(rs []hn, err error) error {
			for _, r := range rs {
				cnt[r.h] += r.n
			}
			return err
		}
		if f.Location != LocContainer {
			if simple {
				// the tier-now groups from the count table, then the act-now CVEs' other groups
				cq := `SELECT c.host, SUM(c.n) FROM finding_group_counts c WHERE c.tier_rank=0 AND ` + countFilterSQL() + fixc
				// kept by host: a commit that wrote some hosts reads the counts of these hosts again
				if err := add(queryAllMemoHost(ctx, s, cq+` GROUP BY c.host`, "finding_group_counts", func(x *hn) string { return x.h }, scan,
					func(hosts []string) (string, []any) {
						hj, _ := json.Marshal(hosts)
						return cq + ` AND c.host IN (SELECT value FROM json_each(?40)) GROUP BY c.host`, rowArgs(cnta9, changedHostsParam, string(hj))
					}, cnta9...)); err != nil {
					return 0, err
				}
				tier0 := maps.Clone(cnt) // exact: the tier-now groups of each host
				// the hosts with a group of an act-now CVE outside tier now, from the
				// ka=1 cells of cve_agg (no per-host probe with the full KEV/EPSS list)
				ah, noFix, err := s.actCellHostsAt(ctx, f, 0, true, f.parkCutoff != "" && (f.Fix == "" || f.Fix == FixParked))
				if err != nil {
					return 0, err
				}
				for h := range ah {
					cnt[h]++
				}
				if len(noFix) > 0 { // parking can apply: the groups of these CVEs decide
					hs, ok := s.groupHostsOfCVEs(ctx, f, noFix)
					if !ok {
						nj, _ := json.Marshal(noFix)
						var err error
						hs, err = queryAll(ctx, s.q(), `SELECT DISTINCT g.host FROM finding_groups g`+where+hc+` AND g.tier_rank>0 AND g.vuln_id IN (SELECT value FROM json_each(?11))`,
							func(r *sql.Rows, x *string) error { return r.Scan(x) }, rowArgs(args, 11, string(nj))...)
						if err != nil {
							return 0, err
						}
					}
					for _, h := range hs {
						cnt[h]++
					}
				}
				// exact counts for the hosts the exception rows come from
				var hHosts []string
				for i := range exc {
					if exc[i].loc == 0 {
						hHosts = append(hHosts, exc[i].host)
					}
				}
				slices.Sort(hHosts)
				hHosts = slices.Compact(hHosts)
				// A host whose tier-now groups, less the exception groups the summary counted in
				// tier now, plus the exception groups that count now, are above zero is an act-now
				// host whatever its other groups are: it needs no recount of its groups.
				m0 := matcher{f}
				delta := map[string]int{}
				for i := range exc {
					e := &exc[i]
					if e.loc != 0 {
						continue
					}
					if m0.ok(e, e.baseTier, true) && e.baseTier == 0 {
						delta[e.host]--
					}
					if m0.ok(e, e.tier, e.kept) && (e.tier == 0 || k[e.vuln]) {
						delta[e.host]++
					}
				}
				recount := hHosts[:0:0]
				for _, h := range hHosts {
					if actHostsShortcut && tier0[h]+delta[h] > 0 {
						cnt[h] = 1 << 30
					} else {
						recount = append(recount, h)
					}
				}
				hHosts = recount
				if len(hHosts) > 0 {
					hj, _ := json.Marshal(hHosts)
					ex, err := queryAll(ctx, s.q(), `SELECT g.host, COUNT(*) FROM finding_groups g`+where+hc+` AND g.host IN (SELECT value FROM json_each(?12)) AND (g.tier_rank=0 OR g.vuln_id IN (SELECT value FROM json_each(?11))) GROUP BY g.host`,
						scan, rowArgs(args, 11, string(kj), string(hj))...)
					if err != nil {
						return 0, err
					}
					for _, h := range hHosts {
						delete(cnt, h)
					}
					for _, r := range ex {
						cnt[r.h] = r.n
					}
				}
			} else {
				sc, err := s.groupScan(ctx, f)
				if err != nil {
					return 0, err
				}
				for i := range sc.v {
					if (sc.tier(i) == 0 || k[sc.vulns[sc.v[i]]]) && f.rowOK(sc.tier(i), sc.hasFix(i), sc.parked(i)) {
						cnt[sc.hosts[sc.h[i]]]++
					}
				}
			}
		}
		if f.Location != LocHost && f.Fix != FixParked {
			var cHosts []string
			for i := range exc {
				if exc[i].loc == 1 {
					cHosts = append(cHosts, exc[i].host)
				}
			}
			slices.Sort(cHosts)
			if err := s.actContainerHosts(ctx, f, simple, string(kj), cnt, slices.Compact(cHosts)); err != nil {
				return 0, err
			}
		}
	}
	m := matcher{f}
	for i := range exc {
		e := &exc[i]
		if !none && m.ok(e, e.baseTier, true) && (e.baseTier == 0 || k[e.vuln]) {
			cnt[e.host]--
		}
		if m.ok(e, e.tier, e.kept) && (e.tier == 0 || k[e.vuln]) {
			cnt[e.host]++
		}
	}
	n := 0
	for _, c := range cnt {
		if c > 0 {
			n++
		}
	}
	return n, nil
}

// actCVEs returns the CVEs that are on KEV or have an EPSS at or above the floor.
// The set is kept until a write of the tables kev or epss (feedmemo.go) and is shared: callers only read it.
func (s *Store) actCVEs(ctx context.Context) (map[string]bool, error) {
	floor := s.thirdEPSSFloor()
	memo := s.txq == nil
	var kv, ev int64
	if memo {
		kv, ev, memo = s.feedVersions(ctx)
	}
	h := s.rowColsHolder()
	if memo {
		h.mu.Lock()
		if h.feed != nil && h.feed.kev == kv && h.feed.epss == ev && h.feed.act != nil && h.feed.actFloor == floor {
			a := h.feed.act
			h.mu.Unlock()
			return a, nil
		}
		h.mu.Unlock()
	}
	ids, err := queryAll(ctx, s.q(), `SELECT cve FROM kev UNION SELECT cve FROM epss WHERE score>0 AND score>=?1`,
		func(r *sql.Rows, x *string) error { return r.Scan(x) }, floor)
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	if memo && err == nil {
		h.mu.Lock()
		if h.feed == nil || h.feed.kev != kv || h.feed.epss != ev {
			h.feed = &feedMemo{kev: kv, epss: ev, vals: map[string]feedVal{}}
		}
		h.feed.act, h.feed.actFloor = out, floor
		h.mu.Unlock()
	}
	return out, err
}

// excVulns are the distinct CVE ids of the exception rows, sorted.
func excVulns(exc []excRow) []string {
	set := map[string]bool{}
	for i := range exc {
		set[exc[i].vuln] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// aggsOf reads the base aggregates of a filter: all of them (ids nil) or those of ids.
func (s *Store) aggsOf(ctx context.Context, f CombinedFilter, src baseSource, ids []string) (map[string]*cveAgg, error) {
	switch {
	case src.none:
		return map[string]*cveAgg{}, nil
	case src.live:
		return s.liveAggs(ctx, f, ids)
	}
	return s.summaryAggs(ctx, src, ids)
}

// pageAggs returns the aggregates of the CVEs on the page and the number of CVEs
// of the filter. all is the live aggregation when the source is live (so the
// headline can reuse it). ov is the overlay of the exception CVEs over all (live source only), which the headline
// reuses when it reads the same filter.
func (s *Store) pageAggs(ctx context.Context, f CombinedFilter, src baseSource, exc []excRow, spec CVESpec, hb *hdrBody) (page []*cveAgg, total int, all, ov map[string]*cveAgg, err error) {
	ids := excVulns(exc)
	need := spec.Offset + spec.Limit
	if src.none || src.live || src.mat {
		if all, err = s.aggsOf(ctx, f, src, nil); err != nil {
			return nil, 0, nil, nil, err
		}
		res, err := s.overlay(ctx, f, src.none, all, exc)
		if err != nil {
			return nil, 0, nil, nil, err
		}
		merged := make([]*cveAgg, 0, len(all)+len(res))
		for id, a := range all {
			if _, ok := res[id]; !ok {
				merged = append(merged, a)
			}
		}
		for _, a := range res {
			if a.N > 0 {
				merged = append(merged, a)
			}
		}
		if len(merged) > 0 && src.live { // the rows of the aggregate table carry their feed columns
			if err := s.feedOf(ctx, mapOf(merged)); err != nil {
				return nil, 0, nil, nil, err
			}
		}
		if err := s.fillSortKeys(ctx, f, spec, merged); err != nil {
			return nil, 0, nil, nil, err
		}
		if spec.KEVOnly {
			merged = slices.DeleteFunc(merged, func(a *cveAgg) bool { return !a.KEV })
		}
		total = len(merged)
		merged = topAggs(merged, need, func(a, b *cveAgg) int { return cmpAgg(spec, a, b) })
		return cut(merged, spec.Offset, need), total, all, res, nil
	}
	// the overlay of the exception CVEs does not depend on the sort or the page: the stored header keeps it
	res := hb.ovCopy()
	if res == nil {
		base, err := s.summaryAggs(ctx, src, ids)
		if err != nil {
			return nil, 0, nil, nil, err
		}
		if res, err = s.overlay(ctx, f, false, base, exc); err != nil {
			return nil, 0, nil, nil, err
		}
		hb.ovPut(res)
	}
	ij, _ := json.Marshal(ids)
	var n int
	kevCond := ""
	if spec.KEVOnly {
		kevCond = ` AND s.kev=1`
	}
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_agg s WHERE s.sc=?1 AND s.vuln_id NOT IN (SELECT value FROM json_each(?2))`+kevCond,
		src.scopes[0], string(ij)).Scan(&n); err != nil {
		return nil, 0, nil, nil, err
	}
	// The page is cut from the ordered rows with OFFSET: the exception CVEs (res)
	// shift the rows after them by at most len(res), so the rows [offset-E, need)
	// of the base order hold the page; the position of merged[k] is skip+k (a
	// res row that belongs before the fetched rows is never inside the page).
	e := 0
	for _, a := range res {
		if a.N > 0 && (!spec.KEVOnly || a.KEV) {
			e++
		}
	}
	skip := max(0, spec.Offset-e)
	var rows []cveAgg
	if need > 0 {
		if rows, err = queryAll(ctx, s.q(), `SELECT `+aggCols+` FROM cve_agg s WHERE s.sc=?1 AND s.vuln_id NOT IN (SELECT value FROM json_each(?2))`+kevCond+
			summaryOrderSQL(spec)+` LIMIT `+itoa(need-skip)+` OFFSET `+itoa(skip), scanAgg, src.scopes[0], string(ij)); err != nil {
			return nil, 0, nil, nil, err
		}
	}
	merged := make([]*cveAgg, 0, len(rows)+len(res))
	for i := range rows {
		merged = append(merged, &rows[i])
	}
	for _, a := range res {
		if a.N > 0 && (!spec.KEVOnly || a.KEV) {
			merged = append(merged, a)
			n++
		}
	}
	if err := s.fillSortKeys(ctx, f, spec, merged); err != nil {
		return nil, 0, nil, nil, err
	}
	slices.SortFunc(merged, func(a, b *cveAgg) int { return cmpAgg(spec, a, b) })
	return cut(merged, spec.Offset-skip, need-skip), n, nil, nil, nil
}

// topAggs returns the first n of as in the order of cmpf (all of them when n is not below a quarter of the rows), sorted. The
// page of a list needs a few rows of many thousands; one pass that keeps the best n costs a fraction of a sort. cmpf must be
// a total order (cmpAgg ends with the CVE id), so the rows are the same as the first n of a full sort.
func topAggs(as []*cveAgg, n int, cmpf func(a, b *cveAgg) int) []*cveAgg {
	if n == 0 {
		return nil // no row of the page is wanted (the headline of the findings view)
	}
	if n < 0 || n >= len(as)/4 {
		slices.SortFunc(as, cmpf)
		return as
	}
	best := make([]*cveAgg, 0, n)
	for _, a := range as {
		if len(best) == n {
			if cmpf(a, best[n-1]) >= 0 {
				continue
			}
			best = best[:n-1]
		}
		i, _ := slices.BinarySearchFunc(best, a, cmpf)
		best = slices.Insert(best, i, a)
	}
	return best
}

// fillSortKeys sets the sort side data (cve_sort) of the aggregates for the sorts "pkgs"
// and "vendor": per scope of the request, the union over several tenants.
func (s *Store) fillSortKeys(ctx context.Context, f CombinedFilter, spec CVESpec, as []*cveAgg) error {
	if (spec.Sort != "pkgs" && spec.Sort != "vendor") || len(as) == 0 {
		return nil
	}
	scopes := cellScopes(f.scope)
	sj, _ := json.Marshal(scopes)
	type row struct {
		sc, v, pkgs string
		vrank       int
	}
	byID := make(map[string]*cveAgg, len(as))
	ids := make([]string, 0, len(as))
	for _, a := range as {
		byID[a.ID] = a
		a.pkg1, a.npk, a.vrank = "", 0, rankNoStatement
		ids = append(ids, a.ID)
	}
	q := `SELECT sc,vuln_id,pkgs,vrank FROM cve_sort WHERE sc IN (SELECT value FROM json_each(?1))`
	args := []any{string(sj)}
	if len(as) < 2000 {
		ij, _ := json.Marshal(ids)
		q += ` AND vuln_id IN (SELECT value FROM json_each(?2))`
		args = append(args, string(ij))
	}
	rs, err := queryAll(ctx, s.q(), q, func(r *sql.Rows, x *row) error { return r.Scan(&x.sc, &x.v, &x.pkgs, &x.vrank) }, args...)
	if err != nil {
		return err
	}
	union := map[string]map[string]bool{} // several scopes: the distinct names over all of them
	seen := map[string]bool{}
	for _, r := range rs {
		a := byID[r.v]
		if a == nil {
			continue
		}
		if !seen[r.v] {
			seen[r.v], a.vrank = true, r.vrank
		} else {
			a.vrank = min(a.vrank, r.vrank)
		}
		if len(scopes) == 1 {
			a.pkg1, a.npk = firstLine(r.pkgs), lineCount(r.pkgs)
			continue
		}
		if union[r.v] == nil {
			union[r.v] = map[string]bool{}
		}
		for _, p := range strings.Split(r.pkgs, "\n") {
			if p != "" {
				union[r.v][p] = true
			}
		}
	}
	for v, set := range union {
		names := make([]string, 0, len(set))
		for p := range set {
			names = append(names, p)
		}
		slices.Sort(names)
		byID[v].npk = len(names)
		if len(names) > 0 {
			byID[v].pkg1 = names[0]
		}
	}
	return nil
}

func firstLine(s string) string {
	first, _, _ := strings.Cut(s, "\n")
	return first
}

func lineCount(s string) int {
	if s == "" {
		return 0
	}
	return strings.Count(s, "\n") + 1
}

func mapOf(as []*cveAgg) map[string]*cveAgg {
	m := make(map[string]*cveAgg, len(as))
	for _, a := range as {
		m[a.ID] = a
	}
	return m
}

func cut[T any](s []T, offset, end int) []T {
	offset = min(offset, len(s))
	return s[offset:min(end, len(s))]
}

// ListCVEPage is the CVE view for the page in spec: one row per CVE of the
// filter, the exact number of CVEs and findings, and the act-now headline. The
// act-now counts ignore the priority filter, so that choosing "Soon" does not
// make the headline read zero.
func (s *Store) ListCVEPage(ctx context.Context, sc Scope, f CombinedFilter, spec CVESpec) (CVEGroupList, error) {
	gl, _, err := s.listVulns(ctx, sc, f, true, spec)
	return gl, err
}

// ListFindingsPage is the per-finding view of /vulns: the rows of the page (in
// the order of f.Sort) with their counts, and the headline and CVE count of the
// same filter, computed from one pass over the exception rows. The CVEGroupList
// has no rows.
func (s *Store) ListFindingsPage(ctx context.Context, sc Scope, f CombinedFilter, offset, limit int) (CVEGroupList, CombinedList, error) {
	return s.listVulns(ctx, sc, f, false, CVESpec{Offset: offset, Limit: limit})
}

func (s *Store) listVulns(ctx context.Context, sc Scope, f CombinedFilter, cveView bool, spec CVESpec) (CVEGroupList, CombinedList, error) {
	if strings.ContainsAny(f.Query, "\n\r") { // the group search joins the binary names by newline: no CVE rows for such a text
		l, err := s.ListCombinedPage(ctx, sc, f, spec.Offset, spec.Limit)
		gl := CVEGroupList{Findings: l.Total, EPSSFloor: s.thirdEPSSFloor()}
		gl.Combined = l
		gl.Combined.Findings = nil
		return gl, l, err
	}
	// The stored header (header_store.go) answers the numbers above the tables of the default view.
	var hb *hdrBody
	if !spec.noHdr && !spec.KEVOnly && hdrDefault(f) { // the KEV tab counts KEV CVEs only
		hb = s.loadHeader(ctx, sc)
	}
	if hb != nil && spec.HeaderOnly {
		if fn, ok := hb.funnelFor(spec.Funnel); ok {
			return CVEGroupList{CVEs: hb.CVEs, Findings: hb.Findings, ActNow: hb.ActNow, Funnel: fn, EPSSFloor: s.thirdEPSSFloor(), KEVData: hb.KEV, EPSSData: hb.EPSS}, CombinedList{}, nil
		}
	}
	var comb CombinedList
	var exc []excRow
	var err error
	f.cache = &rowCache{}
	rowSpec := spec
	if !cveView {
		rowSpec = CVESpec{} // no CVE rows in this view
	}
	// The exception rows are known before the page rows are picked. The CVE side of the page (the CVE
	// rows and counts, the headline, the funnel, the host count) needs only them, so it starts then and
	// runs beside the pick of the page rows.
	var hdr *vulnsHeader
	// The funnel ignores the search text and the flag filters, so its exception rows are another read than the
	// rows of the page. It does not wait for the page rows: it starts with the request (section 27).
	fx := s.startFunnelExc(ctx, sc, f, rowSpec.Funnel)
	f.early = func(ef CombinedFilter, ex []excRow) { hdr = s.startHeader(ctx, sc, ef, ex, rowSpec, fx, hb) }
	if cveView {
		// The CVE view reads no rows of the list, only the counts and the exception rows. For the default view they are
		// kept for the row of the stored header (header_store.go): the pass is made once for each state of the inputs.
		var kept *hdrExc
		if hb != nil && s.hdr != nil {
			kept = s.hdr.excFor(hb)
		}
		if kept != nil {
			comb, exc, f = kept.comb, kept.exc, kept.f
			f.cache = &rowCache{}
			f.early = nil
			hb.kept, hb.st = kept, s.hdr
		} else {
			var k *hdrExc
			if hb != nil && s.hdr != nil {
				k = &hdrExc{} // set before the header goroutines start (the early hook); filled and kept below
				hb.kept, hb.st = k, s.hdr
			}
			comb, exc, f, err = s.listCombinedPage(ctx, sc, f, 0, 0)
			if err == nil && k != nil {
				k.comb, k.exc, k.f = comb, exc, f
				k.f.cache, k.f.early = nil, nil
				s.hdr.keepExc(hb, k)
			}
		}
	} else {
		comb, exc, f, err = s.listCombinedPage(ctx, sc, f, spec.Offset, spec.Limit)
	}
	if err != nil {
		if hdr == nil && fx != nil {
			_, _ = fx.wait() // no goroutine may outlive the request; the page error is the one reported
		}
		if hdr != nil {
			// No goroutine may outlive the request. The page error is the one reported; a header
			// error that is a different one is kept next to it.
			if werr := hdr.wait(); werr != nil && !errors.Is(err, werr) {
				err = errors.Join(err, werr)
			}
		}
		return CVEGroupList{}, CombinedList{}, err
	}
	if hdr == nil {
		hdr = s.startHeader(ctx, sc, f, exc, rowSpec, fx, hb)
	}
	rows := comb
	comb.Findings = nil
	out := CVEGroupList{Combined: comb, Findings: comb.Total, EPSSFloor: s.thirdEPSSFloor()}
	if err := hdr.wait(); err != nil {
		return CVEGroupList{}, CombinedList{}, err
	}
	out.CVEs, out.Groups, out.Funnel, out.KEVData, out.EPSSData = hdr.total, hdr.groups, hdr.funnel, hdr.kevData, hdr.epssData
	if hdr.act != nil {
		out.ActNow = *hdr.act
		return out, rows, nil
	}
	hero := &hdr.hero
	out.ActNow = ActNowCounts{CVEs: hero.CVEs, Hosts: hdr.hosts, Severity: map[string]int{}, Findings: hero.Findings,
		OSUpdate: hero.OS, Image: hero.Img, Manual: hero.Manual, NoFix: hero.NoFix}
	for i, n := range hero.Sev {
		if n > 0 {
			out.ActNow.Severity[severityOf(i)] += n
		}
	}
	return out, rows, nil
}

// funnelExcEarly switches the early read of the funnel's exception rows off (the tests compare both ways).
var funnelExcEarly = true

// funnelExcStarted counts the early reads (the tests check that the early path ran).
var funnelExcStarted atomic.Int64

// funnelExc is the read of the exception rows of the funnel filter, started with the request.
type funnelExc struct {
	done chan struct{}
	// the data version and time before the read (keep=false: no funnel may be kept)
	dv   int64
	keep bool
	from time.Time
	exc  []excRow
	err  error
}

func (x *funnelExc) wait() ([]excRow, error) {
	<-x.done
	return x.exc, x.err
}

// startFunnelExc starts the read of the funnel's exception rows when they are not the rows of the page (a search or
// a flag filter changes them) and the read can run beside the others; else it returns nil and the funnel reads them
// itself. The caller must wait for the read (startHeader does, in the funnel goroutine).
func (s *Store) startFunnelExc(ctx context.Context, sc Scope, f CombinedFilter, pg FunnelPages) *funnelExc {
	if !funnelExcEarly || funnelReusesExc(f) || !s.canFan(4) {
		return nil
	}
	funnelExcStarted.Add(1)
	x := &funnelExc{done: make(chan struct{})}
	ff := funnelFilter(f)
	kf := ff
	kf.scope = sc
	kf.setPark(s)
	_, hit, dv, keep := s.keptFunnel(ctx, s.funnelMemoKey(sc, kf, pg))
	if hit {
		return nil // the funnel is kept: its exception rows are not needed
	}
	x.dv, x.keep, x.from = dv, keep, s.now()
	go func() {
		defer close(x.done)
		_, x.exc, _, x.err = s.listCombinedPage(ctx, sc, ff, 0, 0)
	}()
	return x
}

// vulnsHeader is the CVE side of a /vulns page: everything that depends on the filter and the exception
// rows but not on the page rows of the findings view.
type vulnsHeader struct {
	par      goAll
	total    int
	groups   []CVEGroup
	funnel   Funnel
	hero     heroVec
	hosts    int
	kevData  bool
	epssData bool
	// act is the headline from the stored header (nil: hero and hosts hold it)
	act *ActNowCounts
}

func (h *vulnsHeader) wait() error { return h.par.Wait() }

// startHeader reads the CVE side of the page for the filter f (scope set) and the exception rows exc in
// goroutines, and returns at once: the funnel, the act-now host count, and the CVE rows with the
// headline. Inside a transaction (one connection) it reads them one after the other before it returns.
func (s *Store) startHeader(ctx context.Context, sc Scope, f CombinedFilter, exc []excRow, spec CVESpec, fx *funnelExc, hb *hdrBody) *vulnsHeader {
	h := &vulnsHeader{}
	if hb != nil {
		// the stored header: the headline, the counts and the funnel are read, not made; only the CVE rows of the page are
		h.act, h.total, h.kevData, h.epssData = &hb.ActNow, hb.CVEs, hb.KEV, hb.EPSS
		if fn, ok := hb.funnelFor(spec.Funnel); ok {
			h.funnel = fn
			if spec.Limit > 0 {
				h.par.Go(func() error { return s.headerCVEs(ctx, sc, f, f, exc, spec, h, hb) })
			}
			if fx != nil {
				_, _ = fx.wait()
			}
			return h
		}
	}
	fan := s.canFan(3)
	run := func(fn func() error) {
		if fan {
			h.par.Go(fn)
		} else if err := fn(); err != nil {
			h.par.Go(func() error { return err })
		}
	}
	// the headline reads the filter without the priority
	hf := f
	hf.Priority = ""
	if spec.Lean {
		if fx != nil { // the early read of the exception rows of the funnel is not needed: let it end
			run(func() error { _, err := fx.wait(); return err })
		}
		run(func() error { return s.headerCVEs(ctx, sc, f, hf, exc, spec, h, nil) })
		return h
	}
	run(func() (err error) {
		switch {
		case funnelReusesExc(f):
			h.funnel, err = s.funnel(ctx, sc, f, exc, true, spec.Funnel)
		case fx != nil:
			h.funnel, err = s.funnelCached(ctx, sc, f, spec.Funnel, fx)
			_, _ = fx.wait() // a kept funnel: no goroutine may outlive the request
		default:
			h.funnel, err = s.funnelCached(ctx, sc, f, spec.Funnel, nil)
		}
		return err
	})
	run(func() error {
		if hb != nil {
			return nil // the stored headline holds the host count
		}
		src, err := s.sourceFor(ctx, sc, hf)
		if err != nil {
			return err
		}
		k, err := s.actCVEs(ctx)
		if err != nil {
			return err
		}
		h.hosts, err = s.actHosts(ctx, hf, src.none, exc, k)
		return err
	})
	run(func() error {
		if hb != nil && spec.Limit <= 0 {
			return nil // no CVE rows are asked for
		}
		return s.headerCVEs(ctx, sc, f, hf, exc, spec, h, hb)
	})
	return h
}

// headerCVEs reads the CVE rows of the page, the CVE count and the headline.
func (s *Store) headerCVEs(ctx context.Context, sc Scope, f, hf CombinedFilter, exc []excRow, spec CVESpec, h *vulnsHeader, hb *hdrBody) error {
	stored := hb != nil
	src, err := s.sourceFor(ctx, sc, f)
	if err != nil {
		return err
	}
	page, total, all, ov, err := s.pageAggs(ctx, f, src, exc, spec, hb)
	if err != nil {
		return err
	}
	if stored { // the stored header holds the headline and the feed flags: only the CVE rows of the page are made
		var err error
		h.groups, err = s.fillGroups(ctx, f, exc, page)
		return err
	}
	h.total = total
	if spec.Lean {
		var kn, en int
		if err := s.q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kev), EXISTS (SELECT 1 FROM epss)`).Scan(&kn, &en); err != nil {
			return err
		}
		h.kevData, h.epssData = kn == 1, en == 1
		h.groups, err = s.fillGroups(ctx, f, exc, page)
		return err
	}
	hsrc := src
	if f.Priority != "" {
		if hsrc, err = s.sourceFor(ctx, sc, hf); err != nil {
			return err
		}
		all = nil
	}
	ids := excVulns(exc)
	var hero heroVec
	switch {
	case hsrc.none:
	case hsrc.live:
		if all == nil {
			if all, err = s.liveAggs(ctx, hf, nil); err != nil {
				return err
			}
			if err := s.feedOf(ctx, all); err != nil {
				return err
			}
		} else {
			// the aggregates of the page read (all but the exception CVEs) have the feed fields already
			// (pageAggs fills them in the same structs); only the exception CVEs need them here
			sub := make(map[string]*cveAgg, len(ids))
			for _, id := range ids {
				if a := all[id]; a != nil {
					sub[id] = a
				}
			}
			if err := s.feedOf(ctx, sub); err != nil {
				return err
			}
		}
		for _, a := range all {
			hero.add(a, 1)
		}
	case hsrc.mat && all != nil && f.Priority == "":
		for _, a := range all {
			hero.add(a, 1)
		}
	default:
		if hero, err = s.summaryHero(ctx, hsrc); err != nil {
			return err
		}
	}
	if len(ids) > 0 {
		base := all
		if (!hsrc.live && !(hsrc.mat && all != nil && f.Priority == "")) || all == nil {
			if base, err = s.aggsOf(ctx, hf, hsrc, ids); err != nil {
				return err
			}
		}
		res := ov
		if ov == nil || f.Priority != "" || all == nil {
			// Without a priority filter the headline reads the filter of the page, and its base is the aggregation
			// of the page read: that read made this overlay already.
			res, err = s.overlay(ctx, hf, hsrc.none, base, exc)
			if err != nil {
				return err
			}
		}
		for _, id := range ids {
			hero.add(base[id], -1)
			hero.add(res[id], 1)
		}
	}
	h.hero = hero
	var kn, en int
	if err := s.q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM kev), EXISTS (SELECT 1 FROM epss)`).Scan(&kn, &en); err != nil {
		return err
	}
	h.kevData, h.epssData = kn == 1, en == 1
	h.groups, err = s.fillGroups(ctx, f, exc, page)
	return err
}

// fillGroups turns the aggregates of a page into rows: title, packages, feed
// data, vendor verdicts and maintainer VEX statements of the CVEs, from the
// findings of the filter (the exception rows by their real state).
func (s *Store) fillGroups(ctx context.Context, f CombinedFilter, exc []excRow, page []*cveAgg) ([]CVEGroup, error) {
	if len(page) == 0 {
		return nil, nil
	}
	ids := make([]string, len(page))
	inPage := map[string]bool{}
	for i, a := range page {
		ids[i] = a.ID
		inPage[a.ID] = true
	}
	ij, _ := json.Marshal(ids)
	floor := s.thirdEPSSFloor()
	groups := make(map[string]*CVEGroup, len(page))
	out := make([]CVEGroup, len(page))
	for i, a := range page {
		g := &out[i]
		groups[a.ID] = g
		g.VulnID, g.Findings, g.Hosts = a.ID, a.N, a.Hosts
		g.Worst, g.WorstSeverity = tierName(a.worstTier()), severityOf(a.worstSev())
		g.NoFix = a.F[0]
		g.WithFix = a.N - a.F[0]
		g.KEV, g.Ransomware = a.KEV, a.Ransom
		g.EPSS, g.HasEPSS = a.EPSS, a.EPSS > 0
		g.ActNow = ActNowCVE(g.Worst, a.KEV, a.EPSS, floor)
		g.RemoteUnauth = a.Rem > 0
	}
	// the EPSS of a CVE without a score is absent, not zero: HasEPSS needs the row
	epss, err := s.EPSSOf(ctx, ids)
	if err != nil {
		return nil, err
	}
	for id, g := range groups {
		if e, ok := epss[id]; ok {
			g.EPSS, g.HasEPSS = e.Score, true
		}
	}
	// title and URL: the first row that has one
	for _, id := range ids {
		g := groups[id]
		var title, url string
		err := s.q().QueryRowContext(ctx, `SELECT title,url FROM finding_groups WHERE vuln_id=?1 AND title<>'' LIMIT 1`, id).Scan(&title, &url)
		if err == sql.ErrNoRows {
			err = s.q().QueryRowContext(ctx, `SELECT title,url FROM image_findings WHERE vuln_id=?1 AND title<>'' LIMIT 1`, id).Scan(&title, &url)
		}
		if err != nil && err != sql.ErrNoRows {
			return nil, err
		}
		g.Title, g.URL = title, url
	}
	// the findings of the page's CVEs: packages, vendor verdicts, VEX
	pkgs := map[string]map[string]bool{}
	addPkg := func(id, p string) {
		if pkgs[id] == nil {
			pkgs[id] = map[string]bool{}
		}
		pkgs[id][p] = true
	}
	m := matcher{f}
	noKernelRows := f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly
	var vendorFs []Finding
	hostEx := map[groupKey]*excRow{}
	for i := range exc {
		if e := &exc[i]; e.loc == 0 {
			hostEx[e.key] = e
		}
	}
	if f.Location != LocContainer && !noKernelRows {
		where, args := f.groupWhere()
		hc := rowConds(f)
		type hrow struct {
			v, host, eco, gs, gv, pkg, src string
		}
		// Most CVEs have no vendor verdict and no exception on this page. For
		// those, retain only distinct package descriptions in SQLite instead
		// of sending the same description once per host across the driver.
		var hasVendor bool
		if err := s.q().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM vendor_verdicts WHERE cve IN (SELECT value FROM json_each(?1)))`, string(ij)).Scan(&hasVendor); err != nil {
			return nil, err
		}
		slowIDs := map[string]bool{}
		for i := range exc {
			if exc[i].loc == 0 && inPage[exc[i].vuln] {
				slowIDs[exc[i].vuln] = true
			}
		}
		var fast, slow []string
		for _, id := range ids {
			if hasVendor || slowIDs[id] {
				slow = append(slow, id)
			} else {
				fast = append(fast, id)
			}
		}
		var rs []hrow
		for _, batch := range []struct {
			ids  []string
			cols string
			kept bool
		}{
			// The package names of the fast CVEs are read for each host, so the result is kept by host (section 22,
			// 27): a scan reads its own host again. A CVE on many hosts (the sort by hosts) costs most to read.
			{fast, `DISTINCT g.vuln_id,g.host,'','','',COALESCE(NULLIF(g.source_name,''),g.pkg),''`, true},
			{slow, `g.vuln_id,g.host,g.ecosystem,g.gs,g.gv,g.pkg,g.source_name`, false},
		} {
			if len(batch.ids) == 0 {
				continue
			}
			bj, _ := json.Marshal(batch.ids)
			q := `SELECT ` + batch.cols + ` FROM json_each(?11) j CROSS JOIN finding_groups g ON g.vuln_id=j.value` + withoutPrefilter(where, "g", f.candQuery()) + hc
			rows, err := readGroupRows(ctx, s, q, rowArgs(args, 11, string(bj)), batch.kept,
				func(r *sql.Rows, x *hrow) error { return r.Scan(&x.v, &x.host, &x.eco, &x.gs, &x.gv, &x.pkg, &x.src) },
				func(x *hrow) string { return x.host })
			if err != nil {
				return nil, err
			}
			rs = append(rs, rows...)
		}
		for _, r := range rs {
			if hostEx[groupKey{r.host, r.eco, r.v, r.gs, r.gv}] != nil {
				continue // an exception row: by its real state below
			}
			p := r.pkg
			if r.src != "" {
				p = r.src
			}
			addPkg(r.v, p)
			if hasVendor {
				vendorFs = append(vendorFs, Finding{Host: r.host, VulnID: r.v, SourceName: r.src, Pkg: r.pkg})
			}
		}
	}
	if f.Location != LocContainer {
		for i := range exc {
			e := &exc[i]
			if e.loc != 0 || !inPage[e.vuln] || !m.ok(e, e.tier, e.kept) {
				continue
			}
			addPkg(e.vuln, e.fin.DisplayPkg())
			if !e.fin.ThirdParty { // the distro verdict is about the distro build
				vendorFs = append(vendorFs, Finding{Host: e.host, VulnID: e.vuln, SourceName: e.fin.SourceName, Pkg: e.fin.Pkg})
			}
		}
	}
	vexN := map[string]map[string]int{}
	pkgN := map[string]map[string]int{} // container findings per CVE and package, so exception rows can be taken out
	addC := func(v, pkg, status string, n int) {
		if pkgN[v] == nil {
			pkgN[v] = map[string]int{}
		}
		pkgN[v][pkg] += n
		if status != "" {
			if vexN[v] == nil {
				vexN[v] = map[string]int{}
			}
			vexN[v][status] += n
		}
	}
	if f.Location != LocHost && f.Kernel != KernelOnlyInactive && f.Kernel != KernelOnlyReboot && f.Orphan != OrphanOnly && f.ThirdParty != ThirdOnly && f.Fix != FixParked {
		// per image digest, multiplied by the containers that run it; the exception
		// rows (counted in their base state here) are corrected one by one below
		mult, err := s.containerHostsByDigest(ctx, f)
		if err != nil {
			return nil, err
		}
		if len(mult) > 0 {
			_, a9 := f.where(false)
			type crow struct {
				v, pkg, status string
				n              int
			}
			weights := make(map[string]int, len(mult))
			for d, hosts := range mult {
				weights[d] = len(hosts)
			}
			mj, _ := json.Marshal(weights)
			// Grouped materialization lets SQLite index the digest weights. Sum
			// there instead of sending one row per digest across the driver.
			rs, err := queryAllMemo(ctx, s, `WITH mult AS MATERIALIZED (SELECT key digest,MAX(value) n FROM json_each(?12) GROUP BY key)
SELECT i.vuln_id,i.pkg,i.vex_status,SUM(m.n) FROM json_each(?11) j CROSS JOIN image_findings i ON i.vuln_id=j.value
CROSS JOIN mult m ON m.digest=i.digest WHERE`+withoutPrefilter(imageWhereFor(f.CVE, f.candQuery()), "i", f.candQuery())+imageConds(f)+` GROUP BY 1,2,3`,
				func(r *sql.Rows, x *crow) error { return r.Scan(&x.v, &x.pkg, &x.status, &x.n) }, searchArgs(append(a9, f.CVE, string(ij), string(mj)), f.candQuery())...)
			if err != nil {
				return nil, err
			}
			for _, r := range rs {
				addC(r.v, r.pkg, r.status, r.n)
			}
		}
		var eks []pairKey
		for i := range exc {
			if e := &exc[i]; e.loc == 1 && inPage[e.vuln] {
				eks = append(eks, e.pk)
			}
		}
		if len(eks) > 0 {
			ids := make([]int64, len(eks))
			for i, k := range eks {
				ids[i] = k.ifid
			}
			ej, _ := json.Marshal(ids)
			type erow struct {
				id             int64
				v, pkg, status string
			}
			ers, err := queryAll(ctx, s.q(), `SELECT i.rowid,i.vuln_id,i.pkg,i.vex_status FROM image_findings i WHERE i.rowid IN (SELECT value FROM json_each(?1))`,
				func(r *sql.Rows, x *erow) error { return r.Scan(&x.id, &x.v, &x.pkg, &x.status) }, string(ej))
			if err != nil {
				return nil, err
			}
			byID := map[int64]erow{}
			for _, r := range ers {
				byID[r.id] = r
			}
			for i := range exc {
				e := &exc[i]
				if e.loc != 1 || !inPage[e.vuln] {
					continue
				}
				r, ok := byID[e.pk.ifid]
				if !ok {
					continue
				}
				if m.ok(e, e.baseTier, true) {
					addC(r.v, r.pkg, r.status, -1)
				}
				if m.ok(e, e.tier, e.kept) {
					addC(r.v, r.pkg, r.status, 1)
				}
			}
		}
	}
	for v, ps := range pkgN {
		for p, n := range ps {
			if n > 0 {
				addPkg(v, p)
			}
		}
	}
	for v, ss := range vexN {
		for st, n := range ss {
			if n <= 0 {
				delete(ss, st)
			}
		}
		_ = v
	}
	for id, g := range groups {
		for p := range pkgs[id] {
			g.Packages = append(g.Packages, p)
		}
		slices.Sort(g.Packages)
		for st, n := range vexN[id] {
			g.Vex = append(g.Vex, VexSummary{Status: st, Count: n})
		}
		slices.SortFunc(g.Vex, func(a, b VexSummary) int {
			return cmp.Or(b.Count-a.Count, strings.Compare(a.Status, b.Status))
		})
	}
	// the vendor verdicts of the host findings (rows come from scoped queries)
	vs, err := s.VerdictsOf(ctx, vendorFs)
	if err != nil {
		return nil, err
	}
	type vkey struct{ src, verdict, raw string }
	type vcount struct {
		n     map[vkey]int
		first map[vkey]VendorVerdict
		total int
	}
	vc := map[string]*vcount{}
	for _, fnd := range vendorFs {
		v, ok := vs[VerdictKeyOf(fnd)]
		if !ok {
			continue
		}
		c := vc[fnd.VulnID]
		if c == nil {
			c = &vcount{n: map[vkey]int{}, first: map[vkey]VendorVerdict{}}
			vc[fnd.VulnID] = c
		}
		k := vkey{v.Source, v.Verdict, v.RawState}
		if c.n[k] == 0 {
			c.first[k] = v
		}
		c.n[k]++
		c.total++
	}
	for id, g := range groups {
		c := vc[id]
		total := 0
		if c != nil {
			total = c.total
			for k, n := range c.n {
				g.Vendor = append(g.Vendor, VendorSummary{Source: k.src, Verdict: k.verdict, RawState: k.raw, URL: c.first[k].URL, Count: n})
			}
			slices.SortFunc(g.Vendor, func(a, b VendorSummary) int {
				return cmp.Or(b.Count-a.Count, strings.Compare(a.Source, b.Source), strings.Compare(a.Verdict, b.Verdict), strings.Compare(a.RawState, b.RawState))
			})
		}
		g.VendorNone = g.Findings - total
	}
	return out, nil
}

// actContainerHosts adds, per host, the number of its container findings that
// are act-now in their base state: tier now, or a CVE in kj (a JSON array).
// Only the hosts of the exception rows need exact counts (the rows are taken out
// of them one by one); for every other host it is enough to know that the count
// is above zero, which is found by early-exit lookups instead of counting the
// fan-out of every image.
func (s *Store) actContainerHosts(ctx context.Context, f CombinedFilter, simple bool, kj string, cnt map[string]int, excHosts []string) error {
	cnt0 := cnt
	cnt = map[string]int{} // the container side alone; merged into cnt0 at the end
	defer func() {
		for h, n := range cnt {
			cnt0[h] += n
		}
	}()
	if !simple { // a search text, one CVE or parking: from the image rows (read once per request)
		mult, err := s.containerHostsByDigest(ctx, f)
		if err != nil || len(mult) == 0 {
			return err
		}
		rs, err := s.imageRows(ctx, f, mult)
		if err != nil {
			return err
		}
		var kset map[string]bool
		var kids []string
		_ = json.Unmarshal([]byte(kj), &kids)
		kset = make(map[string]bool, len(kids))
		for _, id := range kids {
			kset[id] = true
		}
		for _, r := range rs {
			if (r.tier == 0 || kset[r.v]) && f.rowOK(r.tier, r.hf, 0) {
				for _, h := range mult[r.digest] {
					cnt[h] += r.n
				}
			}
		}
		return nil
	}
	// from the facts: per digest, times the containers of each host on it
	edges, err := s.scopedEdges(ctx, f, nil)
	if err != nil || len(edges) == 0 {
		return err
	}
	_, a9 := f.where(false)
	mult := func(d string, only map[string]bool) map[string]int {
		m := map[string]int{}
		for _, c := range edges[d] {
			if only == nil || only[c.host] {
				m[c.host]++
			}
		}
		return m
	}
	fixt := ""
	switch f.Fix {
	case FixAvailable:
		fixt = ` AND d.hasfix=1`
	case FixNone:
		fixt = ` AND d.hasfix=0`
	}
	// the tier-now pairs per host from the digest counts
	type dn struct {
		d string
		n int
	}
	rs, err := queryAllMemo(ctx, s, `SELECT d.digest, SUM(d.n) FROM digest_counts d WHERE d.tier_rank=0 AND `+digestFilterSQL+fixt+` AND d.digest IN (SELECT value FROM json_each(?12)) GROUP BY d.digest`,
		func(r *sql.Rows, x *dn) error { return r.Scan(&x.d, &x.n) }, append(slices.Clone(a9), f.CVE, "", digestsOf(edges))...)
	if err != nil {
		return err
	}
	for _, r := range rs {
		for h, m := range mult(r.d, nil) {
			cnt[h] += r.n * m
		}
	}
	// hosts with any other act-now pair: a container cell of a CVE on KEV or with a
	// high EPSS (the ka column of cve_agg) that passes the filters
	acts, err := s.actCellHosts(ctx, f)
	if err != nil {
		return err
	}
	for h := range acts {
		cnt[h]++
	}
	// exact counts for the hosts the exception rows come from
	if len(excHosts) > 0 {
		only := map[string]bool{}
		for _, h := range excHosts {
			only[h] = true
			delete(cnt, h)
		}
		var eds []string
		for d, cs := range edges {
			for _, c := range cs {
				if only[c.host] {
					eds = append(eds, d)
					break
				}
			}
		}
		edj, _ := json.Marshal(eds)
		ex, err := queryAll(ctx, s.q(), `SELECT i.digest, COUNT(*) FROM image_findings i WHERE`+imageWhereFor(f.CVE, f.candQuery())+imageConds(f)+
			` AND (i.tier_rank=0 OR i.vuln_id IN (SELECT value FROM json_each(?11))) AND i.digest IN (SELECT value FROM json_each(?12)) GROUP BY i.digest`,
			func(r *sql.Rows, x *dn) error { return r.Scan(&x.d, &x.n) }, searchArgs(append(slices.Clone(a9), f.CVE, kj, string(edj)), f.candQuery())...)
		if err != nil {
			return err
		}
		for _, r := range ex {
			for h, m := range mult(r.d, only) {
				cnt[h] += r.n * m
			}
		}
	}
	return nil
}

// digestFilterSQL is the row filter of the count columns of digest_counts d, with
// the parameters ?2..?6 of FindingFilter.where.
const digestFilterSQL = `(?2='' OR d.severity=?2)
 AND (?3='' OR d.attack_vector=?3 OR (?4=0 AND ?3='network' AND d.attack_vector='unknown'))
 AND (?5='' OR d.impact=?5 OR (?4=0 AND d.impact='unknown'))
 AND (?6=0 OR d.remote_unauth=1 OR (?4=0 AND d.attack_vector='unknown'))`

// actCellHosts lists the hosts that have a container cell passing the filters of
// f in a CVE that is on KEV or at or above the EPSS floor.
func (s *Store) actCellHosts(ctx context.Context, f CombinedFilter) (map[string]bool, error) {
	hs, _, err := s.actCellHostsAt(ctx, f, 1, false, false)
	return hs, err
}

// cellHostsKeyFields names the fields of CombinedFilter (and of FindingFilter) that cellFilter reads, so
// that cellHostsKey holds them all (the guard test checks this list against the code of cellFilter).
var cellHostsKeyFields = []string{"Location", "Priority", "Severity", "Fix", "RemoteUnauth", "Vector", "Impact", "HideUnknown"}

// cellHostsKey is the key of the kept result of actCellHostsAt: the scopes and the arguments, then every
// field of cellHostsKeyFields.
func cellHostsKey(f CombinedFilter, loc uint8, notNow, exactNoFix bool) string {
	return fmt.Sprintf("cellhosts\x00%v\x00%d\x00%v\x00%v\x00%s\x00%s\x00%s\x00%s\x00%v\x00%s\x00%s\x00%v", cellScopes(f.scope), loc, notNow, exactNoFix, f.Location, f.Priority, f.Severity, f.Fix, f.RemoteUnauth, f.Vector, f.Impact, f.HideUnknown)
}

// actCellHostsAt lists the hosts with a passing cell at loc (0 host group, 1
// container) of a KEV/EPSS CVE; notNow keeps only the cells outside tier 0.
//
// With exactNoFix the cells without a fix are not used for the hosts (parking
// depends on the first seen date, which a cell does not hold): the CVEs of the
// passing no-fix cells are returned, for the caller to look at their groups.
func (s *Store) actCellHostsAt(ctx context.Context, f CombinedFilter, loc uint8, notNow, exactNoFix bool) (map[string]bool, []string, error) {
	// the passing cells depend on the stored cells and on these fields of f only: kept until the next commit
	type cellRes struct {
		hids  map[int64]bool
		noFix []string
	}
	scopes := cellScopes(f.scope)
	key := cellHostsKey(f, loc, notNow, exactNoFix)
	res, err := memoAtVersion(ctx, s, key, func() (cellRes, error) {
		pred := cellFilter(f)
		var cur string
		noFixSet := map[string]bool{}
		pass := func(k *cellKey) bool {
			if k.loc != loc || (notNow && k.tier == 0) || (pred != nil && !pred(k)) {
				return false
			}
			if exactNoFix && k.kind == 0 {
				noFixSet[cur] = true
				return false
			}
			return true
		}
		hids := map[int64]bool{}
		for _, sc := range scopes {
			if err := func() error {
				rows, err := s.q().QueryContext(ctx, `SELECT vuln_id,cells FROM cve_agg WHERE sc=?1 AND ka=1`, sc)
				if err != nil {
					return err
				}
				defer rows.Close() // closed at the end of each scope: the single pool connection is free again
				for rows.Next() {
					var blob []byte
					if err := rows.Scan(&cur, &blob); err != nil {
						return err
					}
					if err := cellHostIDs(blob, pass, hids); err != nil {
						return err
					}
				}
				if err := rows.Err(); err != nil {
					return err
				}
				return nil
			}(); err != nil {
				return cellRes{}, err
			}
		}
		noFix := make([]string, 0, len(noFixSet))
		for id := range noFixSet {
			noFix = append(noFix, id)
		}
		slices.Sort(noFix)
		return cellRes{hids, noFix}, nil
	})
	if err != nil {
		return nil, nil, err
	}
	hids, noFix := res.hids, res.noFix
	out := map[string]bool{}
	if len(hids) == 0 {
		return out, noFix, nil
	}
	names, err := queryAllMemo(ctx, s, `SELECT hid,name FROM host_ids`, func(r *sql.Rows, x *struct {
		id int64
		n  string
	}) error {
		return r.Scan(&x.id, &x.n)
	})
	if err != nil {
		return nil, nil, err
	}
	var only map[string]bool
	if f.Hosts != nil {
		only = map[string]bool{}
		for _, h := range f.Hosts {
			only[h] = true
		}
	}
	for _, n := range names {
		if hids[n.id] && (f.Host == "" || f.Host == n.n) && (only == nil || only[n.n]) {
			out[n.n] = true
		}
	}
	return out, noFix, nil
}

// readGroupRows runs the finding_groups read q (the JSON list of CVEs at ?11), as it is or kept by host: after a
// commit that wrote some hosts, only these hosts are read again (their rows come from q and a host condition).
func readGroupRows[T any](ctx context.Context, s *Store, q string, args []any, kept bool, scan func(*sql.Rows, *T) error, hostOf func(*T) string) ([]T, error) {
	if !kept {
		return queryAll(ctx, s.q(), q, scan, args...)
	}
	return queryAllMemoHost(ctx, s, q, "finding_groups", hostOf, scan, func(hosts []string) (string, []any) {
		hj, _ := json.Marshal(hosts)
		return q + ` AND g.host IN (SELECT value FROM json_each(?40))`, rowArgs(args, changedHostsParam, string(hj))
	}, args...)
}
