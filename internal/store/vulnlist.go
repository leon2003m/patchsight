package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"slices"
	"strings"
)

// The paged CVE view of /vulns.
//
// Every CVE has an aggregate row per scope (cve_agg, kept in the transaction
// of every write, see imagefacts.go) holding counts, histograms and the packed
// cells that any filter is applied to. Exception
// rows (assessed, kernel, orphan and third-party candidates, container pairs
// assessed or lowered by VEX) are counted by the summary in their base state, so
// the CVEs they belong to are corrected from the histograms: the base state of
// the exception rows is taken out, the real one put in. Only those CVEs differ
// from the summary; every other CVE is paged by an ordered index read.
// A filter the summary has no row for (search text, host, vector, impact, ...)
// is aggregated live in SQL (one grouped pass, no row is read into Go) and
// paged in memory.

// CVESpec is the page and the order of ListCVEPage. Sort is one of "id",
// "priority", "severity", "hosts", "findings", "kev", "epss", "whynow", "fix"
// ("" = the ranking; an unknown key is the ranking too).
//
// Keys of the columns of the page (ascending; Desc reverses the whole key, the
// ties always continue in the ranking and end at the CVE id, so every order is
// total and stable):
//
//	"id"       CVE id, A to Z.
//	"priority" worst tier of the CVE, most urgent (Now) first.
//	"severity" worst severity, most severe first (Desc: the least severe).
//	"hosts"    number of hosts with the CVE, fewest first.
//	"findings" number of findings of the CVE, fewest first.
//	"whynow"   the "Why now" column: KEV first, then the higher EPSS, then a CVE
//	           with a remotely exploitable finding (network, no login). Ascending is the
//	           most urgent reason first.
//	"fix"      the "Fix available" column: every finding has a fix, then partly,
//	           then no fix (the three states the column shows).
//	"kev"      on the KEV list first (not shown as a header; kept for the API).
//	"epss"     EPSS, lowest first (not shown as a header).
//
//	"pkgs"     the "Packages" column: the first package name (A to Z), then the
//	           number of packages. From cve_sort (sortdata.go): the package names of all
//	           findings of the CVE in the scope, whatever the other filters are.
//	"vendor"   the "Vendor says" column: the most urgent vendor or VEX rank of the
//	           findings of the CVE (affected first, not affected last; see sortdata.go).
type CVESpec struct {
	Sort          string
	Desc          bool
	Offset, Limit int
	// KEVOnly lists the CVEs on the CISA KEV list only (the KEV tab of /fix, docs/SCALE.md, section 39). CVEs and Findings count them only.
	KEVOnly bool
	// Lean skips the headline, the funnel and the act-now host count: a page that shows only the CVE rows and the count.
	Lean bool
	// Funnel asks for sorted pages of the two level 1 lists of the funnel (the "Fix now" page, docs/SCALE.md, section 34).
	Funnel FunnelPages
	// HeaderOnly: the caller reads only the headline, the counts and the funnel (the To fix page): the CVE rows
	// and the page counts are not made when the stored header answers.
	HeaderOnly bool
	// noHdr: the stored header is not read (the build of a row uses the computation).
	noHdr bool
}

// ListCVEGroupsScoped is ListCVEPage for the first limit rows of the ranking.
func (s *Store) ListCVEGroupsScoped(ctx context.Context, sc Scope, f CombinedFilter, limit int) (CVEGroupList, error) {
	return s.ListCVEPage(ctx, sc, f, CVESpec{Limit: limit})
}

// cveAgg is the aggregate of one CVE over the findings of a filter.
type cveAgg struct {
	ID          string
	N, Hosts    int
	T           [3]int // by tier
	S, SN       [5]int // by severity rank, all findings and the tier-now ones
	F, FN       [4]int // by fix kind (0 none, 1 OS package, 2 image, 3 manual), all and tier-now
	Rem         int
	KEV, Ransom bool
	EPSS        float64
	KA          bool // on KEV or EPSS at or above the floor
	// sort side data (cve_sort), set only for the sorts "pkgs" and "vendor"
	pkg1  string
	npk   int
	vrank int
}

const aggCols = `vuln_id,n,hosts,t0,t1,t2,s0,s1,s2,s3,s4,sn0,sn1,sn2,sn3,sn4,f0,f1,f2,f3,fn0,fn1,fn2,fn3,rem,wt,ws,kev,ransom,epss,epss2,ka,act`

func scanAgg(r *sql.Rows, a *cveAgg) error {
	var wt, ws, epss2, act int
	var kev, ransom, ka int
	return func() error {
		if err := r.Scan(&a.ID, &a.N, &a.Hosts, &a.T[0], &a.T[1], &a.T[2], &a.S[0], &a.S[1], &a.S[2], &a.S[3], &a.S[4],
			&a.SN[0], &a.SN[1], &a.SN[2], &a.SN[3], &a.SN[4], &a.F[0], &a.F[1], &a.F[2], &a.F[3], &a.FN[0], &a.FN[1], &a.FN[2], &a.FN[3],
			&a.Rem, &wt, &ws, &kev, &ransom, &a.EPSS, &epss2, &ka, &act); err != nil {
			return err
		}
		a.KEV, a.Ransom, a.KA = kev == 1, ransom == 1, ka == 1
		return nil
	}()
}

func (a *cveAgg) worstTier() int {
	for i, n := range a.T {
		if n > 0 {
			return i
		}
	}
	return len(a.T)
}

func (a *cveAgg) worstSev() int {
	for i, n := range a.S {
		if n > 0 {
			return i
		}
	}
	return len(a.S) - 1
}

func (a *cveAgg) act() bool { return a.KA || a.T[0] > 0 }

func (a *cveAgg) apply(sign int, e *excRow, tier int) {
	a.N += sign
	if tier < len(a.T) { // tier watch is in N only
		a.T[tier] += sign
	}
	a.S[e.sev] += sign
	a.F[e.kind] += sign
	if tier == 0 {
		a.SN[e.sev] += sign
		a.FN[e.kind] += sign
	}
	if e.remote {
		a.Rem += sign
	}
}

// severityOf is the name of a severity rank.
func severityOf(rank int) string {
	switch rank {
	case 0:
		return "CRITICAL"
	case 1:
		return "HIGH"
	case 2:
		return "MEDIUM"
	case 3:
		return "LOW"
	}
	return "UNKNOWN"
}

func cmpAgg(spec CVESpec, a, b *cveAgg) int {
	var c int
	switch spec.Sort {
	case "id":
		c = strings.Compare(a.ID, b.ID)
	case "priority":
		c = a.worstTier() - b.worstTier()
	case "severity":
		c = b.worstSev() - a.worstSev()
	case "hosts":
		c = a.Hosts - b.Hosts
	case "findings":
		c = a.N - b.N
	case "kev":
		c = b2i(a.KEV) - b2i(b.KEV)
	case "epss":
		c = cmp.Compare(int(a.EPSS*1e6), int(b.EPSS*1e6))
	case "whynow":
		c = cmp.Or(b2i(b.KEV)-b2i(a.KEV), cmp.Compare(int(b.EPSS*1e6), int(a.EPSS*1e6)), b2i(b.Rem > 0)-b2i(a.Rem > 0))
	case "fix":
		c = fixRank(a.N, a.F[0]) - fixRank(b.N, b.F[0])
	case "pkgs":
		c = cmp.Or(strings.Compare(a.pkg1, b.pkg1), a.npk-b.npk)
	case "vendor":
		c = a.vrank - b.vrank
	}
	if spec.Desc {
		c = -c
	}
	if c != 0 {
		return c
	}
	if a.act() != b.act() {
		if a.act() {
			return -1
		}
		return 1
	}
	if a.KEV != b.KEV {
		if a.KEV {
			return -1
		}
		return 1
	}
	if c := a.worstTier() - b.worstTier(); c != 0 {
		return c
	}
	if c := int(math.Round(b.EPSS*100)) - int(math.Round(a.EPSS*100)); c != 0 {
		return c
	}
	if c := a.worstSev() - b.worstSev(); c != 0 {
		return c
	}
	if c := b.Hosts - a.Hosts; c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// fixRank orders the fix state of a CVE as the column shows it: 0 every finding
// has a fix, 1 some have, 2 none (n findings, none of them without a fix: noFix).
func fixRank(n, noFix int) int {
	switch {
	case noFix == 0:
		return 0
	case noFix >= n:
		return 2
	}
	return 1
}

// summaryOrderSQL is the ORDER BY of the summary rows s of a page.
func summaryOrderSQL(spec CVESpec) string {
	dir, rev := "ASC", "DESC"
	if spec.Desc {
		dir, rev = "DESC", "ASC"
	}
	lead := ""
	switch spec.Sort {
	case "id":
		lead = "s.vuln_id " + dir + ","
	case "priority":
		lead = "s.wt " + dir + ","
	case "severity":
		lead = "s.ws " + rev + ","
	case "hosts":
		lead = "s.hosts " + dir + ","
	case "findings":
		lead = "s.n " + dir + ","
	case "kev":
		lead = "s.kev " + dir + ","
	case "epss":
		lead = "CAST(s.epss*1000000 AS INTEGER) " + dir + ","
	case "whynow": // see CVESpec: KEV, EPSS, remote findings, most urgent first when ascending
		lead = "s.kev " + rev + ", CAST(s.epss*1000000 AS INTEGER) " + rev + ", (s.rem>0) " + rev + ","
	case "fix":
		lead = "CASE WHEN s.f0=0 THEN 0 WHEN s.f0>=s.n THEN 2 ELSE 1 END " + dir + ","
	case "pkgs": // cve_sort (sortdata.go); a CVE without a row reads as no packages
		lead = "COALESCE((SELECT k.pkg1 FROM cve_sort k WHERE k.sc=s.sc AND k.vuln_id=s.vuln_id),'') " + dir + ", COALESCE((SELECT k.npk FROM cve_sort k WHERE k.sc=s.sc AND k.vuln_id=s.vuln_id),0) " + dir + ","
	case "vendor":
		lead = "COALESCE((SELECT k.vrank FROM cve_sort k WHERE k.sc=s.sc AND k.vuln_id=s.vuln_id)," + itoa(rankNoStatement) + ") " + dir + ","
	}
	return ` ORDER BY ` + lead + ` s.act DESC, s.kev DESC, s.wt, s.epss2 DESC, s.ws, s.hosts DESC, s.vuln_id`
}

// rowConds are the conditions of a filter on the states the summary tables hold
// (tier, fix, parked), as SQL fragments for the host side and the container side
// (each starts with AND, or is empty).
func rowConds(f CombinedFilter) (host, cont string) {
	if f.Priority != "" {
		t := " AND %s.tier_rank=" + itoa(TierRank(f.Priority))
		host += strings.ReplaceAll(t, "%s", "g")
		cont += strings.ReplaceAll(t, "%s", "c")
	}
	switch f.Fix {
	case FixAvailable:
		host += ` AND g.hasfix=1`
		cont += ` AND c.hasfix=1`
	case FixNone:
		host += ` AND g.hasfix=0`
		cont += ` AND c.hasfix=0`
	case FixParked:
		host += ` AND ` + parkedSQL(f.parkCutoff)
		cont += ` AND 0`
	}
	if f.Fix != FixNone && f.Fix != FixParked && f.parkCutoff != "" {
		host += ` AND NOT ` + parkedSQL(f.parkCutoff)
	}
	return
}

// baseSource says where the base aggregates of a filter come from.
type baseSource struct {
	none   bool // no row can match (a flag filter that only exception rows satisfy)
	live   bool // aggregated from the rows: the aggregate table cannot answer the filter
	scopes []string
	pred   cellPred // the filter on the cells (nil = every cell)
	rowSQL string   // conditions on the scalar columns of cve_agg that rows without a passing cell fail (each starts with AND)
	// mat: the aggregates are computed from the cells of every row in Go (a
	// filter or several tenants); otherwise one scope is read as it is stored.
	mat bool
}

// anyParked reports whether any group is parked at the cutoff.
func (s *Store) anyParked(ctx context.Context, cutoff string) (bool, error) {
	return s.queryPositive(ctx, `SELECT EXISTS (SELECT 1 FROM finding_groups g WHERE g.fixed_version='' AND g.first_seen<?1)`, cutoff)
}

// sourceFor picks the cve_agg rows that answer the filter, or none.
func (s *Store) sourceFor(ctx context.Context, sc Scope, f CombinedFilter) (baseSource, error) {
	if f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly {
		return baseSource{none: true}, nil
	}
	live := baseSource{live: true}
	if sc.Empty() {
		return baseSource{none: true}, nil
	}
	if sc.host != "" || f.Query != "" || f.Host != "" || f.Hosts != nil || f.CVE != "" ||
		f.Fix == FixParked || f.Severity == "UNKNOWN" {
		return live, nil
	}
	if f.parkCutoff != "" && f.Fix == "" { // the aggregate counts parked groups
		parked, err := s.anyParked(ctx, f.parkCutoff)
		if err != nil {
			return live, err
		}
		if parked {
			return live, nil
		}
	}
	src := baseSource{scopes: cellScopes(sc), pred: cellFilter(f), rowSQL: cellRowSQL(f)}
	src.mat = src.pred != nil || len(src.scopes) > 1
	return src, nil
}

// summaryAggs reads the aggregates of the given CVEs (all when ids is nil).
func (s *Store) summaryAggs(ctx context.Context, src baseSource, ids []string) (map[string]*cveAgg, error) {
	return s.cellAggs(ctx, src.scopes, src.pred, src.rowSQL, ids)
}

// matcher decides whether an exception row belongs to the result of a filter,
// in its base state (the summary counted it so) or its real one.
type matcher struct{ f CombinedFilter }

func (m matcher) ok(e *excRow, tier int, kept bool) bool {
	if !kept {
		return false
	}
	if m.f.Priority != "" && tier != TierRank(m.f.Priority) {
		return false
	}
	if (m.f.Fix == FixAvailable && !e.hasFix) || (m.f.Fix == FixNone && e.hasFix) {
		return false
	}
	return m.f.keepParked(e.parked)
}

// baseRowCounts counts, per (CVE, host), the rows of the filter in their base
// state, for the given pairs.
func (s *Store) baseRowCounts(ctx context.Context, f CombinedFilter, pairs [][2]string) (out map[[2]string]int, err error) {
	out = map[[2]string]int{}
	if len(pairs) == 0 {
		return out, nil
	}
	type pk struct{ V, H string }
	ps := make([]pk, len(pairs))
	for i, p := range pairs {
		ps[i] = pk{p[0], p[1]}
	}
	slices.SortFunc(ps, func(a, b pk) int {
		if a.V != b.V { // cmp.Or would compare the hosts of every pair too
			return strings.Compare(a.V, b.V)
		}
		return strings.Compare(a.H, b.H)
	})
	pj, _ := json.Marshal(ps)
	// the page rows and the headline ask for the same pairs: once per request
	memo := f.Priority + "\x00" + string(pj)
	if m := f.cache.getPairs(memo); m != nil {
		return m, nil
	}
	defer func() {
		if err == nil {
			f.cache.setPairs(memo, out)
		}
	}()
	where, args := f.groupWhere()
	hc, _ := rowConds(f)
	noKernelRows := f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly
	if noKernelRows {
		return out, nil
	}
	args = rowArgs(args, 11, string(pj))
	scan := func(r *sql.Rows, x *struct {
		v, h string
		n    int
	}) error {
		return r.Scan(&x.v, &x.h, &x.n)
	}
	if f.Location != LocContainer {
		// CROSS JOIN pins the order: the pairs drive and g is looked up by (vuln_id, host). With a plain
		// JOIN the planner can drive from the search subquery and rescan the pairs for every group row.
		pq := `SELECT g.vuln_id,g.host,COUNT(*) FROM json_each(?11) j CROSS JOIN finding_groups g ON g.host=json_extract(j.value,'$.H') AND g.vuln_id=json_extract(j.value,'$.V')` + where + hc
		rs, err := queryAllMemoHost(ctx, s, pq+` GROUP BY 1,2`, "finding_groups",
			func(x *struct {
				v, h string
				n    int
			}) string {
				return x.h
			}, scan, func(hosts []string) (string, []any) {
				hs := hostSetOf(hosts)
				var sub []pk // the pairs of these hosts drive the read
				for _, p := range ps {
					if hs[p.H] {
						sub = append(sub, p)
					}
				}
				sj, _ := json.Marshal(sub)
				return withoutPrefilterAny(pq, "g", f.Query) + ` GROUP BY 1,2`, rowArgs(args, 11, string(sj))
			}, args...)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			out[[2]string{r.v, r.h}] += r.n
		}
	}
	if f.Location != LocHost {
		n, err := s.containerPairCounts(ctx, f, pairs)
		if err != nil {
			return nil, err
		}
		for k, c := range n {
			out[k] += c
		}
	}
	return out, nil
}
