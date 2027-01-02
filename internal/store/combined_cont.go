package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// The container side of the paged /vulns findings list, read from the image
// facts (migration 0049) and the scoped edges instead of a table of pairs. A
// container finding is identified by (host, container, image finding rowid).
//
// Counts are sums over the edges of "containers x the digest's count"; the rows
// of a page are read per block (see combined_window.go): the findings of one
// host in one class, or of one CVE or package, from containers x
// image_findings in index order. Exceptions (assessed pairs, pairs lowered by
// maintainer VEX) are loaded explicitly, counted in their real state and left
// out of the block reads.

// pairKey identifies a container finding.
type pairKey struct {
	host, cont string
	ifid       int64
}

// ePair is a container pair whose state differs from the counted base state.
type ePair struct {
	row      pageRow
	hasFix   bool
	baseTier int
	unkVec   bool
	unkImp   bool
	assessed bool
	repo     string
}

func (p *ePair) key() pairKey { return pairKey{p.row.host, p.row.cont, p.row.ifid} }

// contSide is the container side of one request.
type contSide struct {
	s         *Store
	f         CombinedFilter
	pkg       string // optional package block restriction
	pkgBlock  bool
	pkgCounts map[blockKey]int
	imgAgg    []imgAggRow // the image rows of a search, added up by digest and state (counts)
	imgAggOK  bool
	edges     map[string][]ctrRef
	excl      map[pairKey]bool
	ex        []ePair
	// x are the explicit rows: exceptions in their real state that pass the filters
	x []pageRow
}

// pairFromRow builds the pair row of image finding columns and a container.
func pairRow(c ctrRef, ifid int64, pkg, vuln, installed string, tier, sev, rem, imp int) pageRow {
	return pageRow{src: 1, tier: tier, sev: sev, remote: rem == 1, imp: imp, host: c.host, pkg: pkg, vuln: vuln, cont: c.name, installed: installed, ifid: ifid}
}

// containerExceptions loads the pairs matching the row filters whose state is
// not the base one: pairs with a current not_affected assessment (assessed) and
// pairs lowered by maintainer VEX. Their tier is the real one.
func (cs *contSide) exceptions(ctx context.Context, cur map[[3]string]*Assessment) ([]ePair, error) {
	s, f := cs.s, cs.f
	var out []ePair
	seen := map[pairKey]bool{}
	_, a9 := f.where(false)
	const cols = `i.rowid,i.digest,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank,i.fixed_version<>'',i.attack_vector='unknown',i.impact='unknown'`
	type irow struct {
		id                   int64
		digest, pkg, v, inst string
		tier, sev, rem, imp  int
		hf, uv, ui           int
	}
	scan := func(r *sql.Rows, x *irow) error {
		return r.Scan(&x.id, &x.digest, &x.pkg, &x.v, &x.inst, &x.tier, &x.sev, &x.rem, &x.imp, &x.hf, &x.uv, &x.ui)
	}
	mk := func(c ctrRef, x irow) ePair {
		p := ePair{row: pairRow(c, x.id, x.pkg, x.v, x.inst, x.tier, x.sev, x.rem, x.imp), hasFix: x.hf == 1, baseTier: x.tier, unkVec: x.uv == 1, unkImp: x.ui == 1, repo: c.repo}
		return p
	}
	// assessed: the containers of the assessed (host, repo) pairs, then their findings of the CVE
	assessedBy := map[[2]string]map[string]bool{} // (host, repo) -> CVEs
	vulns := map[string]bool{}
	for k, a := range cur {
		if a.Active && k[1] != "" {
			hr := [2]string{k[0], k[1]}
			if assessedBy[hr] == nil {
				assessedBy[hr] = map[string]bool{}
			}
			assessedBy[hr][k[2]] = true
			vulns[k[2]] = true
		}
	}
	if len(assessedBy) > 0 {
		digests := map[string]bool{}
		for d, cts := range cs.edges {
			for _, c := range cts {
				if assessedBy[[2]string{c.host, c.repo}] != nil {
					digests[d] = true
				}
			}
		}
		if len(digests) > 0 {
			vj, _ := json.Marshal(setKeys(vulns))
			dj, _ := json.Marshal(setKeys(digests))
			rs, err := queryAll(ctx, s.q(), `SELECT `+cols+` FROM image_findings i WHERE`+imageWhereFor(f.CVE, f.candQuery())+` AND i.vuln_id IN (SELECT value FROM json_each(?11)) AND i.digest IN (SELECT value FROM json_each(?12))`,
				scan, searchArgs(append(slices.Clone(a9), f.CVE, string(vj), string(dj)), f.candQuery())...)
			if err != nil {
				return nil, err
			}
			for _, x := range rs {
				for _, c := range cs.edges[x.digest] {
					if !assessedBy[[2]string{c.host, c.repo}][x.v] {
						continue
					}
					p := mk(c, x)
					if k := p.key(); !seen[k] {
						seen[k] = true
						p.assessed = true
						out = append(out, p)
					}
				}
			}
		}
	}
	if s.vexOn {
		rs, err := queryAll(ctx, s.q(), `SELECT `+cols+` FROM image_findings i WHERE`+imageWhereFor(f.CVE, f.candQuery())+` AND i.digest IN (SELECT value FROM json_each(?12)) AND `+s.vexLoweredSQL("i."),
			scan, searchArgs(append(slices.Clone(a9), f.CVE, "", digestsOf(cs.edges)), f.candQuery())...)
		if err != nil {
			return nil, err
		}
		for _, x := range rs {
			for _, c := range cs.edges[x.digest] {
				p := mk(c, x)
				k := p.key()
				if seen[k] {
					continue
				}
				if p.repo != "" && cur[[3]string{c.host, p.repo, x.v}] != nil {
					continue // a human assessment of any state wins over the maintainer: not lowered
				}
				seen[k] = true
				p.row.tier = TierRank(TierPlan)
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// containerPrep reads everything of the container side that does not depend on
// the page: the edges, the exceptions, the counts into acc, the assessed pairs
// and the explicit rows.
func (s *Store) containerPrep(ctx context.Context, f CombinedFilter, acc *combAcc, cur map[[3]string]*Assessment) (*contSide, []ListedFinding, error) {
	cs := &contSide{s: s, f: f, excl: map[pairKey]bool{}}
	var err error
	if cs.edges, err = s.scopedEdges(ctx, f, nil); err != nil {
		return nil, nil, err
	}
	// 1. the counts of every pair, then the exceptions moved to their real tier
	buckets := map[cbKey]int{}
	if f.Query == "" && f.CVE == "" {
		if rq, ra, ok := rollupCounts(f, 1); ok {
			bs, err := queryAll(ctx, s.q(), rq, func(r *sql.Rows, b *struct {
				k cbKey
				n int
			}) error {
				var isdeb int
				return r.Scan(&b.k.tier, &b.k.hasFix, &isdeb, &b.k.unkVec, &b.k.unkImp, &b.n)
			}, ra...)
			if err != nil {
				return nil, nil, err
			}
			for _, b := range bs {
				buckets[b.k] += b.n
			}
		} else if buckets, err = cs.digestBuckets(ctx); err != nil {
			return nil, nil, err
		}
	} else if buckets, err = s.imageBuckets(ctx, f); err != nil { // a search text or one CVE: counted per image
		return nil, nil, err
	}
	cs.ex, err = cs.exceptions(ctx, cur)
	if err != nil {
		return nil, nil, err
	}
	var assessedKeys []pairKey
	for _, e := range cs.ex {
		kind := 2
		if !e.hasFix {
			kind = 0
		}
		acc.exc = append(acc.exc, excRow{loc: 1, host: e.row.host, vuln: e.row.vuln, pk: e.key(), baseTier: e.baseTier, sev: e.row.sev, kind: kind,
			hasFix: e.hasFix, remote: e.row.remote, unkVec: e.unkVec, kept: !e.assessed, tier: e.row.tier})
		cs.excl[e.key()] = true
		buckets[cbKey{e.baseTier, b2i(e.hasFix), b2i(e.unkVec), b2i(e.unkImp)}]--
		if e.assessed {
			assessedKeys = append(assessedKeys, e.key())
			continue
		}
		buckets[cbKey{e.row.tier, b2i(e.hasFix), b2i(e.unkVec), b2i(e.unkImp)}]++
	}
	for k, n := range buckets {
		acc.add(n, true, tierName(k.tier), k.hasFix == 1, false, k.unkVec == 1, k.unkImp == 1, false)
	}
	// 2. the exceptions that pass the filters are explicit rows
	for _, e := range cs.ex {
		if !e.assessed && cs.passes(e.row.tier, e.hasFix) {
			cs.x = append(cs.x, e.row)
		}
	}
	// 3. the assessed pairs are listed in full
	var assessed []ListedFinding
	if len(assessedKeys) > 0 {
		ps, err := s.loadPairs(ctx, assessedKeys, cur)
		if err != nil {
			return nil, nil, err
		}
		for _, k := range assessedKeys {
			if l := ps[k]; l != nil {
				assessed = append(assessed, *l)
			}
		}
	}
	return cs, assessed, nil
}

// passes applies the priority, fix and parking filters to a container row.
func (cs *contSide) passes(tier int, hasFix bool) bool {
	f := cs.f
	if f.Priority != "" && tier != TierRank(f.Priority) {
		return false
	}
	return !((f.Fix == FixAvailable && !hasFix) || (f.Fix == FixNone && hasFix) || !f.keepParked(false))
}

// digestBuckets counts the pairs by the buckets of the page counts from the
// digest counts of the edges (the filters of the count tables: not the priority
// and fix filters).
func (cs *contSide) digestBuckets(ctx context.Context) (map[cbKey]int, error) {
	out := map[cbKey]int{}
	if len(cs.edges) == 0 {
		return out, nil
	}
	_, a9 := cs.f.where(false)
	type row struct {
		d                string
		tier, hf, uv, ui int
		n                int
	}
	rs, err := queryAll(ctx, cs.s.q(), `SELECT d.digest,d.tier_rank,d.hasfix,d.attack_vector='unknown',d.impact='unknown',SUM(d.n) FROM digest_counts d
WHERE `+digestFilterSQL+` AND d.digest IN (SELECT value FROM json_each(?12)) GROUP BY 1,2,3,4,5`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.d, &x.tier, &x.hf, &x.uv, &x.ui, &x.n) },
		append(slices.Clone(a9), cs.f.CVE, "", digestsOf(cs.edges))...)
	for _, r := range rs {
		out[cbKey{r.tier, r.hf, r.uv, r.ui}] += r.n * len(cs.edges[r.d])
	}
	return out, err
}

// edgeJSON lists the edges as a JSON array of {d: digest, h: host, m: containers}
// (the hosts of r only, when it names one).
func (cs *contSide) edgeJSON(r restr) string {
	var sb strings.Builder
	sb.WriteByte('[')
	first := true
	for d, cts := range cs.edges {
		m := map[string]int{}
		for _, c := range cts {
			if !r.hasHost || c.host == r.host {
				m[c.host]++
			}
		}
		for h, n := range m {
			if !first {
				sb.WriteByte(',')
			}
			first = false
			dj, _ := json.Marshal(d)
			hj, _ := json.Marshal(h)
			sb.WriteString(`{"d":` + string(dj) + `,"h":` + string(hj) + `,"m":` + itoa(n) + `}`)
		}
	}
	sb.WriteByte(']')
	return sb.String()
}

// hostDigestsOnce returns the digests of the one host r names as a JSON array when
// every container of the host runs another digest (multiplicity one).
func (cs *contSide) hostDigestsOnce(r restr) (string, bool) {
	if !r.hasHost {
		return "", false
	}
	var ds []string
	for d, cts := range cs.edges {
		n := 0
		for _, c := range cts {
			if c.host == r.host {
				n++
			}
		}
		if n > 1 {
			return "", false
		}
		if n == 1 {
			ds = append(ds, d)
		}
	}
	j, _ := json.Marshal(ds)
	return string(j), true
}

// counts counts the stream rows (the pairs that are not exceptions) by grouping g
// inside the restriction r for the filter's rows.
func (cs *contSide) counts(ctx context.Context, g grp, r restr) (map[blockKey]int, error) {
	out := map[blockKey]int{}
	if len(cs.edges) == 0 || cs.f.Fix == FixParked {
		return out, nil
	}
	f := cs.f
	_, a9 := f.where(false)
	const host = `json_extract(e.value,'$.h')`
	var rs []blockRow
	var err error
	if cs.pkgBlock {
		if cs.pkgCounts == nil {
			cs.pkgCounts = map[blockKey]int{}
			args := append(slices.Clone(a9), f.CVE)
			rows, e := cs.s.blockRows(ctx, `SELECT i.digest,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank,COUNT(*) FROM image_findings i WHERE 1=1`+cs.rowSQL()+` GROUP BY 1,2,3,4,5`, cs.rowArgs(args)...)
			if e != nil {
				return nil, e
			}
			for _, row := range rows {
				for _, c := range cs.edges[row.host] {
					cs.pkgCounts[blockKey{host: c.host, tier: row.tier, sev: row.sev, rem: row.rem, imp: row.imp}] += row.n
				}
			}
		}
		for b, n := range cs.pkgCounts {
			if r.match(b) {
				out[project(g, b)] += n
			}
		}
	} else if f.Query == "" && f.CVE == "" {
		fix := ""
		switch f.Fix {
		case FixAvailable:
			fix = ` AND d.hasfix=1`
		case FixNone:
			fix = ` AND d.hasfix=0`
		}
		if f.Priority != "" {
			fix += ` AND d.tier_rank=` + itoa(TierRank(f.Priority))
		}
		if rq, ra, ok := rollupGrouped(f, 1, g, r, strings.ReplaceAll(fix, "d.", "c.")); ok {
			rs, err = cs.s.blockRows(ctx, rq, ra...)
		} else if dj, ok := cs.hostDigestsOnce(r); ok && g == byBlock {
			// one host whose containers each run another digest: the digests alone (no join
			// with a multiplicity, which costs twice as much on the host with hundreds of images)
			imp := `CASE d.impact WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2 WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END`
			rq, _ := sqlRestr(restr{cls: r.cls, tier: r.tier, sev: r.sev, rem: r.rem, imp: r.imp}, 0, "", "d.tier_rank", "d.sevrank", "d.remote_unauth", imp)
			args := append(slices.Clone(a9), f.CVE, "", "", dj, r.host)
			rs, err = cs.s.blockRows(ctx, `SELECT ?14,d.tier_rank,d.sevrank,d.remote_unauth,`+imp+`,SUM(d.n)
FROM digest_counts d WHERE `+digestFilterSQL+fix+` AND d.digest IN (SELECT value FROM json_each(?13))`+rq+` GROUP BY 2,3,4,5`, args...)
		} else {
			imp := `CASE d.impact WHEN 'code-exec' THEN 0 WHEN 'auth-bypass' THEN 1 WHEN 'privesc' THEN 2 WHEN 'memory-corruption' THEN 3 WHEN 'info-leak' THEN 4 WHEN 'dos' THEN 5 WHEN 'other' THEN 6 ELSE 7 END`
			rq, ra := sqlRestr(r, 14, host, "d.tier_rank", "d.sevrank", "d.remote_unauth", imp)
			args := append(slices.Clone(a9), f.CVE, "", "", cs.edgeJSON(r))
			rs, err = cs.s.blockRows(ctx, `SELECT `+sqlCols(g, host, "d.tier_rank", "d.sevrank", "d.remote_unauth", imp)+`,SUM(d.n*json_extract(e.value,'$.m'))
FROM json_each(?13) e JOIN digest_counts d ON d.digest=json_extract(e.value,'$.d') WHERE `+digestFilterSQL+fix+rq+` GROUP BY 1,2,3,4,5`,
				append(args, ra...)...)
		}
	} else {
		// a search text or one CVE: the matching image findings, read once per request
		mult := map[string][]string{}
		for d, cts := range cs.edges {
			for _, c := range cts {
				mult[d] = append(mult[d], c.host)
			}
		}
		if !cs.imgAggOK {
			irs, ierr := cs.s.imageRows(ctx, f, mult)
			if ierr != nil {
				return nil, ierr
			}
			cs.imgAgg, cs.imgAggOK = addImageRows(irs, f), true
		}
		for _, ir := range cs.imgAgg {
			for _, h := range mult[ir.digest] {
				b := blockKey{tier: ir.tier, sev: ir.sev, rem: ir.rem, imp: ir.imp, host: h}
				if r.match(b) {
					p := project(g, b)
					// summed here: rows of equal block and host are many
					out[blockKey{tier: p.tier, sev: p.sev, rem: p.rem, imp: p.imp, host: p.host}] += ir.n
				}
			}
		}
	}
	if err != nil {
		return nil, err
	}
	for _, x := range rs {
		out[blockKey{tier: x.tier, sev: x.sev, rem: x.rem, imp: x.imp, host: x.host}] += x.n
	}
	// the exceptions are in the sums above in their base state
	for _, e := range cs.ex {
		b := blockKey{tier: e.baseTier, sev: e.row.sev, rem: b2i(e.row.remote), imp: e.row.imp, host: e.row.host}
		if (!cs.pkgBlock || e.row.pkg == cs.pkg) && cs.passes(e.baseTier, e.hasFix) && r.match(b) {
			out[project(g, b)]--
		}
	}
	return clean(out), nil
}

// conds are the image row filters of a block read: the filter of the request on
// image_findings i (parameters ?2..?7, ?10 of the filter), tier and fix.
func (cs *contSide) rowSQL() string {
	q := ` AND` + imageWhereFor(cs.f.CVE, cs.f.candQuery()) + imageConds(cs.f)
	if cs.pkgBlock {
		q += ` AND i.pkg=?21`
	}
	return q
}

// rowArgs binds the optional package restriction beyond the block and search slots.
func (cs *contSide) rowArgs(args []any) []any {
	args = searchArgs(args, cs.f.candQuery())
	if cs.pkgBlock {
		args = rowArgs(args, 21, cs.pkg)
	}
	return args
}

// fetch reads the first k stream rows of block b in the order of the block (the
// exceptions are dropped; k is raised by their number so that k rows remain).
func (cs *contSide) fetch(ctx context.Context, b blockKey, k int) ([]pageRow, error) {
	f := cs.f
	rowSQL := withoutPrefilter(cs.rowSQL(), "i", f.candQuery()) // a block is selective already
	if len(cs.edges) == 0 || f.Fix == FixParked || k <= 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	var q string
	switch b.kind {
	case blockFine:
		q = `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM containers c
JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
WHERE c.host=?11 AND c.ref_ok=1 AND i.tier_rank=?12 AND i.sevrank=?13 AND i.remote_unauth=?14 AND i.impact_rank=?15 AND ` + hostScopeSQL("c.host", "?9") + rowSQL +
			` ORDER BY i.pkg,i.vuln_id,c.name,i.installed`
		args = append(args, b.host, b.tier, b.sev, b.rem, b.imp)
	default:
		col := "i.vuln_id"
		if b.kind == blockPkg {
			col = "i.pkg"
		}
		q = `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM image_findings i
CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.ref_ok=1
WHERE ` + col + `=?11 AND (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND ` + hostScopeSQL("c.host", "?9") + rowSQL +
			` ORDER BY i.tier_rank,i.sevrank,i.remote_unauth DESC,i.impact_rank,c.host,i.pkg,i.vuln_id,c.name,i.installed`
		args = append(args, b.lead)
	}
	drop := 0
	for i := range cs.ex {
		if b.holdsRow(cs.ex[i].row.host, cs.ex[i].row.vuln, cs.ex[i].row.pkg) {
			drop++
		}
	}
	q += ` LIMIT ` + itoa(k+drop)
	rs, err := queryAll(ctx, cs.s.q(), q, scanContRow, cs.rowArgs(args)...)
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, p := range rs {
		if cs.excl[pairKey{p.host, p.cont, p.ifid}] {
			continue
		}
		out = append(out, p)
	}
	return out[:min(len(out), k)], nil
}

// fetchAll reads every stream row of the container side (unordered, the
// exceptions dropped).
func (cs *contSide) fetchAll(ctx context.Context) ([]pageRow, error) {
	f := cs.f
	if len(cs.edges) == 0 || f.Fix == FixParked {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	q := `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank FROM containers c
JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
WHERE (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND c.ref_ok=1 AND ` + hostScopeSQL("c.host", "?9") + cs.rowSQL()
	rs, err := queryAll(ctx, cs.s.q(), q, scanContRow, cs.rowArgs(args)...)
	if err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, p := range rs {
		if !cs.excl[pairKey{p.host, p.cont, p.ifid}] {
			out = append(out, p)
		}
	}
	return out, nil
}

// imageFindingCols are the columns of an image finding row of a container pair
// (after the leading ones the caller selects), read by scanImageFinding.
func (s *Store) imageFindingCols() string {
	return `i.pkg,i.installed,i.vuln_id,i.severity,i.fixed_version,i.status,i.title,i.url,i.attack_vector,i.priv_required,i.user_interaction,i.impact,i.remote_unauth,i.vex_status,i.vex_statement,i.vex_source,i.vex_url,i.kev,i.waiting_fix,` + s.vexLoweredSQL("i.")
}

// scanImageFinding scans the columns of imageFindingCols after the leading
// ones in lead.
func scanImageFinding(r *sql.Rows, f *Finding, lead ...any) error {
	var vs, vt, vsrc, vu string
	var low bool
	dst := append(lead, &f.Pkg, &f.Installed, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
		&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &vs, &vt, &vsrc, &vu, &f.KEV, &f.WaitingFix, &low)
	if err := r.Scan(dst...); err != nil {
		return err
	}
	f.Vex = vexOf(vs, vt, vsrc, vu, low)
	return nil
}

// pairListed builds the listed finding of a container pair from the image
// finding f (Host and the container details not set yet).
func pairListed(f Finding, host, cont, repo, ref, project string, cur map[[3]string]*Assessment) ListedFinding {
	f.Host = host
	l := ListedFinding{Finding: f, Container: cont, Image: repo}
	l.ImageRef, l.ComposeProject = ref, project
	if a := cur[[3]string{l.Host, l.Image, l.VulnID}]; a != nil && l.Image != "" {
		l.Assessment = a
		if l.Vex != nil && vexOverridden(a) {
			v := *l.Vex
			v.Lowered = false // a human assessment wins over the maintainer
			l.Vex = &v
		}
	}
	return l
}

// loadPairs reads the full rows of container pairs.
func (s *Store) loadPairs(ctx context.Context, keys []pairKey, cur map[[3]string]*Assessment) (map[pairKey]*ListedFinding, error) {
	out := map[pairKey]*ListedFinding{}
	if len(keys) == 0 {
		return out, nil
	}
	ids := make([]int64, len(keys))
	for i, k := range keys {
		ids[i] = k.ifid
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	ij, _ := json.Marshal(ids)
	type irow struct {
		id int64
		f  Finding
	}
	rs, err := queryAll(ctx, s.q(), `SELECT i.rowid,`+s.imageFindingCols()+`
FROM image_findings i WHERE i.rowid IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *irow) error {
			return scanImageFinding(r, &x.f, &x.id)
		}, string(ij))
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]*irow, len(rs))
	for i := range rs {
		byID[rs[i].id] = &rs[i]
	}
	// the container details (image reference, compose project) by host and name
	var ck []string
	for _, k := range keys {
		ck = append(ck, k.host+"\x1f"+k.cont)
	}
	slices.Sort(ck)
	ck = slices.Compact(ck)
	cj, _ := json.Marshal(ck)
	type cinfo struct{ ref, project, scanRef string }
	infos := map[string]cinfo{}
	cs, err := queryAll(ctx, s.q(), `SELECT host||char(31)||name,image_ref,compose_project,scan_ref FROM containers WHERE host||char(31)||name IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *[4]string) error { return r.Scan(&x[0], &x[1], &x[2], &x[3]) }, string(cj))
	if err != nil {
		return nil, err
	}
	for _, c := range cs {
		infos[c[0]] = cinfo{c[1], c[2], c[3]}
	}
	// first seen: derived from the deployment history (combined_cont_seen.go)
	var sk []ctrSeenKey
	for _, k := range keys {
		if r := byID[k.ifid]; r != nil {
			sk = append(sk, ctrSeenKey{k.host, k.cont, r.f.VulnID, r.f.Pkg})
		}
	}
	seen, err := s.containerFirstSeen(ctx, sk)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		r := byID[k.ifid]
		if r == nil {
			continue
		}
		f := r.f
		if v, ok := seen[ctrSeenKey{k.host, k.cont, f.VulnID, f.Pkg}]; ok {
			f.FirstSeen = seenString(v.At)
			f.SeenSinceStart = v.SinceStart
		}
		in := infos[k.host+"\x1f"+k.cont]
		l := pairListed(f, k.host, k.cont, ImageRepoOfScanRef(in.scanRef), in.ref, in.project, cur)
		out[k] = &l
	}
	return out, nil
}

// imgAggRow is the number of image findings of one digest in one state (tier, severity, remote, impact).
type imgAggRow struct {
	digest              string
	tier, sev, rem, imp int
	n                   int
}

// addImageRows adds up the image rows that pass the tier and fix filters of f by digest and state. A
// search can match 800k findings, but the findings of one digest fall into few states.
func addImageRows(irs []imgRow, f CombinedFilter) []imgAggRow {
	var out []imgAggRow
	var cnt [512]int32 // tier (2 bits), severity (3), remote (1), impact (3)
	var touched []uint16
	var lastD string
	flush := func() {
		for _, k := range touched {
			out = append(out, imgAggRow{digest: lastD, tier: int(k & 3), sev: int(k >> 2 & 7), rem: int(k >> 5 & 1), imp: int(k >> 6 & 7), n: int(cnt[k])})
			cnt[k] = 0
		}
		touched = touched[:0]
	}
	for _, ir := range irs {
		if !f.rowOK(ir.tier, ir.hf, 0) {
			continue
		}
		if ir.digest != lastD {
			flush()
			lastD = ir.digest
		}
		k := uint16(ir.tier&3 | ir.sev&7<<2 | ir.rem&1<<5 | ir.imp&7<<6) // #nosec G115 -- 9 bits
		if cnt[k] == 0 {
			touched = append(touched, k)
		}
		cnt[k] += int32(ir.n) // #nosec G115 -- bounded by the rows of a digest
	}
	flush()
	return out
}

// scanContRow reads one container-side stream row of the combined list (source 1). The Seen and
// Keyed variants read the extra sort columns of the "seen" and keyed orders.
func scanContRow(r *sql.Rows, p *pageRow) error {
	var rem int
	p.src = 1
	if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp); err != nil {
		return err
	}
	p.remote = rem == 1
	return nil
}

func scanContRowSeen(r *sql.Rows, p *pageRow) error {
	var rem int
	p.src = 1
	if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp, &p.seen); err != nil {
		return err
	}
	p.remote = rem == 1
	return nil
}

func scanContRowKeyed(r *sql.Rows, p *pageRow) error {
	var rem int
	p.src = 1
	if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp, &p.kn, &p.ks); err != nil {
		return err
	}
	p.remote = rem == 1
	return nil
}
