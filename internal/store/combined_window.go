package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
)

// The rows of a /vulns findings page are located by arithmetic, not by reading
// every row before them. The list is a sequence of blocks in the order of the
// sort, and the rows of one block follow each other:
//
//	fine block   (the urgency orders: default, priority, severity, host): the
//	             findings of one host in one class (tier, severity, remote,
//	             impact), ordered by package, CVE, container, version
//	vuln block   (sort by CVE id): all findings of one CVE in urgency order
//	pkg block    (sort by package): all findings of one package in urgency order
//
// Each side (host groups, container pairs) says how many stream rows it has,
// grouped by class (the urgency orders), by host (the host sort) or by block
// inside one class or host. The explicit rows (exceptions in their real state)
// are counted in. Only the blocks that overlap the page are read, the first k
// rows of each side, merged in Go.

const (
	blockFine = iota
	blockVuln
	blockPkg
)

// blockKey names a block; the fields that do not belong to its kind (or to the
// grouping it was counted at) are zero.
type blockKey struct {
	kind                int
	lead                string // vuln id or package
	tier, sev, rem, imp int
	host                string
}

// holdsRow reports whether a row of the exception list belongs to the block.
func (b blockKey) holdsRow(host, vuln, pkg string) bool {
	switch b.kind {
	case blockFine:
		return host == b.host
	case blockVuln:
		return vuln == b.lead
	}
	return pkg == b.lead
}

func (f CombinedFilter) blockKind() int {
	switch f.Sort {
	case SortID:
		return blockVuln
	case SortPackage:
		return blockPkg
	}
	return blockFine
}

// rowBlock is the block of a row.
func (f CombinedFilter) rowBlock(p *pageRow) blockKey {
	switch f.blockKind() {
	case blockVuln:
		return blockKey{kind: blockVuln, lead: p.vuln}
	case blockPkg:
		return blockKey{kind: blockPkg, lead: p.pkg}
	}
	return blockKey{tier: p.tier, sev: p.sev, rem: b2i(p.remote), imp: p.imp, host: p.host}
}

// cmpBlocks orders two blocks as the sort orders their rows.
func (f CombinedFilter) cmpBlocks(a, b blockKey) int {
	ra, rb := pageRow{tier: a.tier, sev: a.sev, remote: a.rem == 1, imp: a.imp, host: a.host, vuln: a.lead, pkg: a.lead},
		pageRow{tier: b.tier, sev: b.sev, remote: b.rem == 1, imp: b.imp, host: b.host, vuln: b.lead, pkg: b.lead}
	switch f.blockKind() {
	case blockVuln:
		ra.pkg, rb.pkg = "", ""
	case blockPkg:
		ra.vuln, rb.vuln = "", ""
	default:
		ra.vuln, ra.pkg, rb.vuln, rb.pkg = "", "", "", ""
	}
	return f.cmpRows(&ra, &rb)
}

// grp is how a side counts its stream rows.
type grp int

const (
	byBlock grp = iota // host and class
	byClass            // class only (host empty)
	byHost             // host only (class zero)
)

// restr limits a count to one class or one host.
type restr struct {
	cls                 bool
	tier, sev, rem, imp int
	host                string
	hasHost             bool
}

func (r restr) match(b blockKey) bool {
	if r.cls && (b.tier != r.tier || b.sev != r.sev || b.rem != r.rem || b.imp != r.imp) {
		return false
	}
	return !r.hasHost || b.host == r.host
}

func project(g grp, b blockKey) blockKey {
	switch g {
	case byClass:
		b.host = ""
	case byHost:
		b.tier, b.sev, b.rem, b.imp = 0, 0, 0, 0
	}
	return b
}

// sqlCols are the five select columns of a grouped count for g: host, tier,
// severity rank, remote, impact rank (a constant for a column the grouping drops).
func sqlCols(g grp, host, tier, sev, rem, imp string) string {
	switch g {
	case byClass:
		return `'',` + tier + `,` + sev + `,` + rem + `,` + imp
	case byHost:
		return host + `,0,0,0,0`
	}
	return host + `,` + tier + `,` + sev + `,` + rem + `,` + imp
}

// sqlRestr is the restriction r on the columns of one table; the host is bound
// as parameter ?n.
func sqlRestr(r restr, n int, host, tier, sev, rem, imp string) (string, []any) {
	q := ""
	var args []any
	if r.cls {
		q += ` AND ` + tier + `=` + itoa(r.tier) + ` AND ` + sev + `=` + itoa(r.sev) + ` AND ` + rem + `=` + itoa(r.rem) + ` AND ` + imp + `=` + itoa(r.imp)
	}
	if r.hasHost {
		q += ` AND ` + host + `=?` + itoa(n)
		args = append(args, r.host)
	}
	return q, args
}

// hostStream is the host side's stream: the groups that are not exceptions.
type hostStream struct {
	s       *Store
	f       CombinedFilter
	noRows  bool
	mem     []pageRow // all stream rows, when the search kept them in memory
	memOK   bool
	byCount bool           // counts come from the count tables (corrected), else from the stream predicate
	excSeen map[string]int // base exception counts by first_seen
	excBase []blockKey
	// the stream predicate on finding_groups g: " WHERE ... AND NOT cand ..." with
	// its arguments (?1..?13), and the filter alone (for the parked groups)
	where       string
	args        []any
	parkedWhere string
	parkedArgs  []any
	pred        map[blockKey]int // the grouped stream predicate, read once
	scan        *grpScan         // a search text: the groups the text matches, read once for the request (see counts)
}

// counts counts the stream rows by grouping g inside the restriction r.
func (h *hostStream) counts(ctx context.Context, g grp, r restr) (map[blockKey]int, error) {
	out := map[blockKey]int{}
	if h == nil || h.noRows {
		return out, nil
	}
	add := func(b blockKey, n int) {
		if r.match(b) {
			out[project(g, b)] += n
		}
	}
	addRows := func(rs []blockRow, sign int) {
		for _, x := range rs {
			out[blockKey{tier: x.tier, sev: x.sev, rem: x.rem, imp: x.imp, host: x.host}] += sign * x.n
		}
	}
	f := h.f
	switch {
	case h.memOK:
		for i := range h.mem {
			p := &h.mem[i]
			add(blockKey{tier: p.tier, sev: p.sev, rem: b2i(p.remote), imp: p.imp, host: p.host}, 1)
		}
		return out, nil
	case h.scan != nil:
		// a search text: the groups it matches are in memory already (read once for the
		// request); count the ones that pass the row filters, take the exceptions out
		sc := h.scan
		for i := range sc.v {
			if f.rowOK(sc.tier(i), sc.hasFix(i), sc.parked(i)) {
				add(blockKey{tier: sc.tier(i), sev: sc.sev(i), rem: sc.remote(i), imp: sc.imp(i), host: sc.hosts[sc.h[i]]}, 1)
			}
		}
		for _, b := range h.excBase {
			if r.match(b) {
				out[project(g, b)]--
			}
		}
		return clean(out), nil
	case h.byCount:
		cond := ""
		if f.Priority != "" {
			cond += ` AND c.tier_rank=` + itoa(TierRank(f.Priority))
		}
		switch f.Fix {
		case FixAvailable:
			cond += ` AND c.hasfix=1`
		case FixNone:
			cond += ` AND c.hasfix=0`
		}
		var rs []blockRow
		var err error
		if rq, ra, ok := rollupGrouped(f, 0, g, r, cond); ok {
			rs, err = h.s.blockRows(ctx, rq, ra...)
		} else {
			_, a := f.where(false)
			rq, ra := sqlRestr(r, 10, "c.host", "c.tier_rank", "c.sevrank", "c.remote_unauth", impactRankExpr("c.impact"))
			rs, err = h.s.blockRows(ctx, `SELECT `+sqlCols(g, "c.host", "c.tier_rank", "c.sevrank", "c.remote_unauth", impactRankExpr("c.impact"))+`,SUM(c.n) FROM finding_group_counts c WHERE `+
				countFilterSQL()+cond+rq+` GROUP BY 1,2,3,4,5`, append(a[:9:9], ra...)...)
		}
		if err != nil {
			return nil, err
		}
		for _, x := range rs {
			out[blockKey{tier: x.tier, sev: x.sev, rem: x.rem, imp: x.imp, host: x.host}] += x.n
		}
		if f.parkCutoff != "" && f.Fix != FixNone && f.Fix != FixAvailable {
			pc := ""
			if f.Priority != "" {
				pc = ` AND g.tier_rank=` + itoa(TierRank(f.Priority))
			}
			rq, ra := sqlRestr(r, len(h.parkedArgs)+1, "g.host", "g.tier_rank", "g.sevrank", "g.remote_unauth", "g.impact_rank")
			ps, err := h.s.blockRows(ctx, `SELECT `+sqlCols(g, "g.host", "g.tier_rank", "g.sevrank", "g.remote_unauth", "g.impact_rank")+`,COUNT(*) FROM finding_groups g`+h.parkedWhere+
				` AND `+parkedSQL(f.parkCutoff)+pc+rq+` GROUP BY 1,2,3,4,5`, append(slices.Clone(h.parkedArgs), ra...)...)
			if err != nil {
				return nil, err
			}
			addRows(ps, -1)
		}
		for _, b := range h.excBase {
			if r.match(b) {
				out[project(g, b)]--
			}
		}
		return clean(out), nil
	default:
		// the stream predicate: one grouped pass per request (it can scan the groups
		// for a search text), the groupings and restrictions are taken from its result
		if h.pred == nil {
			rs, err := h.s.blockRows(ctx, `SELECT `+sqlCols(byBlock, "g.host", "g.tier_rank", "g.sevrank", "g.remote_unauth", "g.impact_rank")+`,COUNT(*) FROM finding_groups g`+h.where+` GROUP BY 1,2,3,4,5`,
				h.args...)
			if err != nil {
				return nil, err
			}
			h.pred = map[blockKey]int{}
			for _, x := range rs {
				h.pred[blockKey{tier: x.tier, sev: x.sev, rem: x.rem, imp: x.imp, host: x.host}] += x.n
			}
		}
		for b, n := range h.pred {
			add(b, n)
		}
	}
	return clean(out), nil
}

func clean(m map[blockKey]int) map[blockKey]int {
	for k, n := range m {
		if n == 0 {
			delete(m, k)
		}
	}
	return m
}

// rollupGrouped is the class-level count over count_rollup (no host column) for
// a filter without host, search or CVE. cond uses alias c.
func rollupGrouped(f CombinedFilter, loc int, g grp, r restr, cond string) (string, []any, bool) {
	if g != byClass || r.hasHost || f.scope.Empty() || f.scope.host != "" || f.Query != "" || f.CVE != "" || f.Host != "" || f.Hosts != nil {
		return "", nil, false
	}
	rq, _ := sqlRestr(restr{cls: r.cls, tier: r.tier, sev: r.sev, rem: r.rem, imp: r.imp}, 0, "", "c.tier_rank", sevRankSQL("c.severity"), "c.remote_unauth", impactRankExpr("c.impact"))
	q := `SELECT '',c.tier_rank,` + sevRankSQL("c.severity") + `,c.remote_unauth,` + impactRankExpr("c.impact") + `,SUM(c.n) FROM count_rollup c WHERE c.sc IN (SELECT value FROM json_each(?6)) AND c.loc=` + itoa(loc) + `
 AND (?1='' OR c.severity=?1)
 AND (?2='' OR c.attack_vector=?2 OR (?3=0 AND ?2='network' AND c.attack_vector='unknown'))
 AND (?4='' OR c.impact=?4 OR (?3=0 AND c.impact='unknown'))
 AND (?5=0 OR c.remote_unauth=1 OR (?3=0 AND c.attack_vector='unknown'))` + cond + rq + ` GROUP BY 1,2,3,4,5`
	return q, []any{f.Severity, f.Vector, f.HideUnknown, f.Impact, f.RemoteUnauth, rollupScopesJSON(f.scope)}, true
}

// fetch reads the first k stream rows of block b in the order of the block.
func (h *hostStream) fetch(ctx context.Context, b blockKey, k int) ([]pageRow, error) {
	if h == nil || h.noRows || k <= 0 {
		return nil, nil
	}
	if h.memOK {
		var rows []pageRow
		for i := range h.mem {
			if h.f.rowBlock(&h.mem[i]) == b {
				rows = append(rows, h.mem[i])
			}
		}
		slices.SortFunc(rows, func(a, c pageRow) int { return h.f.cmpRows(&a, &c) })
		return rows[:min(k, len(rows))], nil
	}
	q := `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem FROM finding_groups g` + withoutPrefilter(h.where, "g", h.f.Query)
	args := append([]any(nil), h.args...)
	switch b.kind {
	case blockFine:
		q += ` AND g.tier_rank=?14 AND g.sevrank=?15 AND g.remote_unauth=?16 AND g.impact_rank=?17 AND g.host=?18 ORDER BY g.pkg,g.vuln_id,g.installed,g.ecosystem`
		args = rowArgs(args, 14, b.tier, b.sev, b.rem, b.imp, b.host)
	case blockVuln:
		q += ` AND g.vuln_id=?14` + hostUrgencyOrder
		args = rowArgs(args, 14, b.lead)
	default:
		q += ` AND g.pkg=?14` + hostUrgencyOrder
		args = rowArgs(args, 14, b.lead)
	}
	return h.read(ctx, q+` LIMIT `+itoa(k), args)
}

// fetchAll reads every stream row (unordered: the caller sorts).
func (h *hostStream) fetchAll(ctx context.Context) ([]pageRow, error) {
	if h == nil || h.noRows {
		return nil, nil
	}
	if h.memOK {
		return slices.Clone(h.mem), nil
	}
	return h.read(ctx, `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem FROM finding_groups g`+h.where, h.args)
}

const hostUrgencyOrder = ` ORDER BY g.tier_rank,g.sevrank,g.remote_unauth DESC,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem`

// fetchSeen reads the first k stream rows in the order of the first-seen sort.
func (h *hostStream) fetchSeen(ctx context.Context, desc bool, k int) ([]pageRow, error) {
	if h == nil || h.noRows || k <= 0 {
		return nil, nil
	}
	if h.memOK {
		rows := slices.Clone(h.mem)
		slices.SortFunc(rows, func(a, c pageRow) int { return h.f.cmpRows(&a, &c) })
		return rows[:min(k, len(rows))], nil
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	q := `SELECT g.rowid,g.first_seen,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem FROM finding_groups g` + h.where +
		` ORDER BY g.first_seen ` + dir + `,g.tier_rank,g.sevrank,g.remote_unauth DESC,g.impact_rank,g.host,g.pkg,g.vuln_id,g.installed,g.ecosystem LIMIT ` + itoa(k)
	return h.read(ctx, q, h.args)
}

// blockRow is a grouped count row: host, class, n.
type blockRow struct {
	host                string
	tier, sev, rem, imp int
	n                   int
}

func (s *Store) blockRows(ctx context.Context, q string, args ...any) ([]blockRow, error) {
	return queryAll(ctx, s.q(), q, func(r *sql.Rows, x *blockRow) error {
		return r.Scan(&x.host, &x.tier, &x.sev, &x.rem, &x.imp, &x.n)
	}, args...)
}

// read runs a stream query of host groups.
func (h *hostStream) read(ctx context.Context, q string, args []any) ([]pageRow, error) {
	return queryAll(ctx, h.s.q(), q, func(r *sql.Rows, p *pageRow) error {
		var rem int
		if err := r.Scan(&p.id, &p.seen, &p.tier, &p.sev, &rem, &p.imp, &p.host, &p.pkg, &p.vuln, &p.installed, &p.eco); err != nil {
			return err
		}
		p.remote = rem == 1
		return nil
	}, args...)
}

var _ = strings.Compare
