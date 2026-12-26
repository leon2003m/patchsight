package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
)

// The paged /vulns findings list. Counts come from the summary tables
// (finding_group_counts, digest_counts and count_rollup) and a few exception rows;
// the rows of a page come from one index-ordered read per side (host groups,
// container pairs), merged in Go and cut to the page. Only the rows of the page
// are read in full.
//
// Exceptions are the rows whose state is not what the summary rows say: groups
// with a current assessment, kernel, orphan and third-party candidates, container
// pairs with an assessment or lowered by maintainer VEX. They are loaded in
// full (they are few), counted by their real state and left out of the SQL
// streams.

// Sort keys of ListCombinedPage (the whitelisted ?sort= values of /vulns).
const (
	SortID       = "id"
	SortPriority = "priority"
	SortSeverity = "severity"
	SortHost     = "host"
	SortPackage  = "package"
	SortSeen     = "seen"
	// SortAttack is the "Attack path" column: remotely exploitable findings
	// (network, no login) first, then by impact (code execution first), ties in
	// the urgency order. It is a function of the class of a row (tier, severity,
	// remote, impact), so it uses the class blocks of the urgency orders and needs
	// no extra index or stored column.
	SortAttack = "attack"
)

// excRow is an exception row with its state in the summary tables (base) and its
// real state. The CVE view corrects its per-CVE aggregates by it.
type excRow struct {
	loc        int // 0 host group, 1 container pair
	host, vuln string
	key        groupKey // host rows
	pk         pairKey  // container pairs
	// base: what the summary rows counted
	baseTier, sev, kind int
	hasFix, remote      bool
	unkVec              bool
	parked              bool
	// real state: kept = counted in the open list (not assessed, passes the flag filters)
	kept bool
	tier int
	fin  *ListedFinding // host rows: the group with its flags
}

// pageRow is one row of the list with what the order needs. full is set for the
// exception rows that were loaded in full.
type pageRow struct {
	src            int // 0 host group, 1 container pair
	id             int64
	ifid           int64 // container pairs: the image finding
	tier, sev, imp int
	remote         bool
	host, pkg      string
	vuln, cont     string
	installed, eco string
	seen           string
	kn             int64  // key of the keyed sorts (combined_keyed.go)
	ks             string //
	full           *ListedFinding
}

func cmpUrgency(a, b *pageRow) int {
	if c := a.tier - b.tier; c != 0 {
		return c
	}
	if c := a.sev - b.sev; c != 0 {
		return c
	}
	if a.remote != b.remote {
		if a.remote {
			return -1
		}
		return 1
	}
	if c := a.imp - b.imp; c != 0 {
		return c
	}
	return cmp.Or(strings.Compare(a.host, b.host), strings.Compare(a.pkg, b.pkg), strings.Compare(a.vuln, b.vuln),
		strings.Compare(a.cont, b.cont), strings.Compare(a.installed, b.installed), strings.Compare(a.eco, b.eco))
}

func (f CombinedFilter) cmpRows(a, b *pageRow) int {
	var c int
	switch f.Sort {
	case SortID:
		c = strings.Compare(a.vuln, b.vuln)
	case SortPriority:
		c = a.tier - b.tier
	case SortSeverity:
		c = b.sev - a.sev // the order of severity is the reverse of its rank (rank 0 is CRITICAL)
	case SortHost:
		c = strings.Compare(a.host, b.host)
	case SortPackage:
		c = strings.Compare(a.pkg, b.pkg)
	case SortSeen:
		c = strings.Compare(a.seen, b.seen)
	case SortFix, SortStatus, SortWhyNow, SortVex, SortDispPkg, SortLoc, SortInst, SortAffStatus:
		// these are read in key order by pickKeyed and sorted there (combined_keyed.go)
		c = 0
	case SortAttack:
		c = b2i(b.remote) - b2i(a.remote)
		if c == 0 {
			c = a.imp - b.imp
		}
	}
	if f.Desc {
		c = -c
	}
	return cmp.Or(c, cmpUrgency(a, b))
}

//nolint:unparam // src and id are the source and key of the row; every caller today builds an unkeyed row (0, 0)
func rowOfListed(src int, id int64, l *ListedFinding) pageRow {
	return pageRow{src: src, id: id, tier: TierRank(l.Priority()), sev: rankOf(severityRank, l.Severity), imp: impactRank(l.Impact), remote: l.RemoteUnauth,
		host: l.Host, pkg: l.Pkg, vuln: l.VulnID, cont: l.Container, installed: l.Installed, eco: l.Ecosystem, seen: l.FirstSeen, full: l}
}

// ListCombinedScoped is ListCombined restricted to the hosts in sc: rows,
// counts and container coverage all come from those hosts only. It returns the
// first limit rows in the urgency order.
func (s *Store) ListCombinedScoped(ctx context.Context, sc Scope, f CombinedFilter, limit int) (CombinedList, error) {
	return s.ListCombinedPage(ctx, sc, f, 0, limit)
}

// ListCombinedPage is ListCombinedScoped for the page that starts at offset, in
// the order of f.Sort. Total and every count describe all matching rows, not the
// page.
func (s *Store) ListCombinedPage(ctx context.Context, sc Scope, f CombinedFilter, offset, limit int) (CombinedList, error) {
	l, _, _, err := s.listCombinedPage(ctx, sc, f, offset, limit)
	return l, err
}

// listCombinedPage is ListCombinedPage that also returns the exception rows and
// the filter as it was prepared (scope and parking cutoff set).
func (s *Store) listCombinedPage(ctx context.Context, sc Scope, f CombinedFilter, offset, limit int) (CombinedList, []excRow, CombinedFilter, error) {
	if strings.ContainsAny(f.Query, "\n\r") { // the group search joins the binary names by newline
		l, err := s.listCombinedSlow(ctx, sc, f, 1<<30)
		if err != nil {
			return l, nil, f, err
		}
		if f.keyed() { // the key of each finding, then the keyed order
			rows := make([]pageRow, len(l.Findings))
			for i := range l.Findings {
				rows[i] = rowOfListed(0, 0, &l.Findings[i])
			}
			if err := s.keysOfRows(ctx, f.Sort, f.statusCutoff, rows); err != nil {
				return l, nil, f, err
			}
			cmpf := cmpKeyed(f.Desc)
			slices.SortStableFunc(rows, func(a, b pageRow) int { return cmpf(&a, &b) })
			for i := range rows {
				l.Findings[i] = *rows[i].full
			}
		} else {
			slices.SortStableFunc(l.Findings, func(a, b ListedFinding) int {
				ra, rb := rowOfListed(0, 0, &a), rowOfListed(0, 0, &b)
				return f.cmpRows(&ra, &rb)
			})
		}
		l.Findings = l.Findings[min(offset, len(l.Findings)):min(offset+limit, len(l.Findings))]
		return l, nil, f, nil
	}
	f.scope = sc
	f.setPark(s)
	f.noPrefilter = s.broadSearch(ctx, f)
	early := f.early
	f.early = nil
	out := CombinedList{Counts: map[string]TierCount{}}
	acc := &combAcc{f: f, out: &out, countsOnly: limit <= 0}
	curHost, err := s.currentAssessments(ctx, sc)
	if err != nil {
		return CombinedList{}, nil, f, err
	}
	curImg, err := s.currentImageAssessments(ctx, sc, f.Host)
	if err != nil {
		return CombinedList{}, nil, f, err
	}
	var x []pageRow
	var assessed []ListedFinding
	var hs *hostStream
	var cs *contSide
	if f.Location != LocContainer {
		hr, ha, h, err := s.hostSide(ctx, f, acc, curHost)
		if err != nil {
			return CombinedList{}, nil, f, err
		}
		x, assessed, hs = hr, ha, h
	}
	if f.Location != LocHost && f.Kernel != KernelOnlyInactive && f.Kernel != KernelOnlyReboot && f.Orphan != OrphanOnly && f.ThirdParty != ThirdOnly {
		c, ca, err := s.containerPrep(ctx, f, acc, curImg)
		if err != nil {
			return CombinedList{}, nil, f, err
		}
		cs = c
		x = append(x, c.x...)
		assessed = append(assessed, ca...)
	}
	slices.SortFunc(assessed, compareListed)
	if early != nil {
		early(f, acc.exc)
	}
	rows, err := s.pickWindow(ctx, f, offset, limit, hs, cs, x, acc)
	if err != nil {
		return CombinedList{}, nil, f, err
	}
	out.Assessed = assessed
	if out.Findings, err = s.hydrateRows(ctx, sc, rows, curHost, curImg); err != nil {
		return CombinedList{}, nil, f, err
	}
	out.ContainersNotScanned, out.ContainersLimited, out.ContainersMissing, err = s.containerCoverage(ctx, sc, f.Host, f.Hosts)
	return out, acc.exc, f, err
}

// hydrateRows reads the full rows of a page (the exception rows are loaded
// already), in the order of rows.
func (s *Store) hydrateRows(ctx context.Context, sc Scope, rows []pageRow, curHost map[[2]string]*Assessment, curImg map[[3]string]*Assessment) ([]ListedFinding, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	// the rows are read in chunks and copied into the result at once: a list of
	// all rows then holds one copy of its findings, not several
	out := make([]ListedFinding, 0, len(rows))
	for i := 0; i < len(rows); i += hydrateChunk {
		var err error
		if out, err = s.hydrateChunk(ctx, sc, rows[i:min(i+hydrateChunk, len(rows))], curHost, curImg, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// hydrateChunk is the number of rows hydrateRows reads at a time.
const hydrateChunk = 2048

// hydrateRow is one finding group row of hydrateChunk.
type hydrateRow struct {
	id   int64
	lf   ListedFinding
	bins string
}

func (s *Store) hydrateChunk(ctx context.Context, sc Scope, rows []pageRow, curHost map[[2]string]*Assessment, curImg map[[3]string]*Assessment, out []ListedFinding) ([]ListedFinding, error) {
	var pairIDs []pairKey
	hostPos := map[int64]int{}  // group row id -> position in rows
	dupPos := map[int64][]int{} // the further positions of an id that rows holds twice
	for i, r := range rows {
		switch {
		case r.full != nil:
		case r.src == 0:
			if _, twice := hostPos[r.id]; twice {
				dupPos[r.id] = append(dupPos[r.id], i)
				continue
			}
			hostPos[r.id] = i
		default:
			pairIDs = append(pairIDs, pairKey{r.host, r.cont, r.ifid})
		}
	}
	// the result of the chunk is filled by position; ok marks the positions that hold a row
	start := len(out)
	out = slices.Grow(out, len(rows))[:start+len(rows)]
	ok := make([]bool, len(rows))
	if len(hostPos) > 0 {
		ids := make([]int64, 0, len(hostPos))
		for id := range hostPos {
			ids = append(ids, id)
		}
		ij, _ := json.Marshal(ids)
		qr, err := s.q().QueryContext(ctx, `SELECT g.rowid,`+groupCols+` FROM finding_groups g WHERE g.rowid IN (SELECT value FROM json_each(?1)) AND `+hostScopeSQL("g.host", "?2"), string(ij), sc.json())
		if err != nil {
			return nil, err
		}
		defer qr.Close()
		var g hydrateRow // one row buffer: each row is copied to its place in out
		for qr.Next() {
			g = hydrateRow{}
			f := &g.lf.Finding
			if err := qr.Scan(&g.id, &f.Host, &f.Ecosystem, &f.Pkg, &f.Installed, &f.Path, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
				&f.FirstSeen, &f.LastSeen, &f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.SourceName, &f.SourceVersion, &g.bins, &f.KEV); err != nil {
				return nil, err
			}
			i, found := hostPos[g.id]
			if !found {
				continue
			}
			f.Binaries = strings.Split(g.bins, "\n")
			slices.Sort(f.Binaries)
			f.Binaries = slices.Compact(f.Binaries)
			g.lf.Assessment = curHost[[2]string{g.lf.Host, g.lf.VulnID}]
			// rowids are reused when the groups are rebuilt between the pick and
			// this read: a row that is not the picked one is dropped
			place := func(i int) {
				if r := &rows[i]; g.lf.Host == r.host && g.lf.VulnID == r.vuln && g.lf.Pkg == r.pkg && g.lf.Installed == r.installed && g.lf.Ecosystem == r.eco {
					out[start+i], ok[i] = g.lf, true
				}
			}
			place(i)
			for _, i := range dupPos[g.id] {
				place(i)
			}
		}
		if err := qr.Err(); err != nil {
			return nil, err
		}
	}
	pairs, err := s.loadPairs(ctx, pairIDs, curImg)
	if err != nil {
		return nil, err
	}
	for i, r := range rows {
		switch {
		case r.full != nil:
			out[start+i], ok[i] = *r.full, true
		case r.src == 0:
		default:
			if l := pairs[pairKey{r.host, r.cont, r.ifid}]; l != nil && l.VulnID == r.vuln && l.Pkg == r.pkg && l.Installed == r.installed {
				out[start+i], ok[i] = *l, true
			}
		}
	}
	// close the holes of dropped rows
	j := start
	for i := range rows {
		if ok[i] {
			out[j] = out[start+i]
			j++
		}
	}
	clear(out[j : start+len(rows)])
	return out[:j], nil
}

func (s *Store) hostSide(ctx context.Context, f CombinedFilter, acc *combAcc, cur map[[2]string]*Assessment) (rows []pageRow, assessed []ListedFinding, hs *hostStream, err error) {
	where, args := f.groupWhere()
	now := s.nowStr()
	ks, err := s.kernelSets(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	orph, err := s.orphanSets(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	tps, err := s.thirdSets(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	// candidate predicate: the kernel groups of the hosts' kernel builds and the
	// groups whose representative package is orphaned, decided in Go
	var names, keys []string
	seenName := map[string]bool{}
	for host, k := range ks {
		for key := range k.m {
			keys = append(keys, host+"\x1f"+key[0]+"\x1f"+key[1])
			if !seenName[key[0]] {
				seenName[key[0]] = true
				names = append(names, key[0])
			}
		}
	}
	for _, k := range orph.keys(nil) {
		keys = append(keys, "O\x1f"+k) // orphan keys: host, name, version behind a marker
	}
	for _, n := range orph.pkgNames(nil) {
		if !seenName[n] {
			seenName[n] = true
			names = append(names, n)
		}
	}
	for _, k := range tps.keys(nil) {
		keys = append(keys, "O\x1f"+k) // third-party keys share the marker (candidates are decided in Go)
	}
	for _, n := range tps.pkgNames(nil) {
		if !seenName[n] {
			seenName[n] = true
			names = append(names, n)
		}
	}
	candSQL, candArgs := `0`, []any{nil, nil}
	if len(keys) > 0 {
		slices.Sort(names) // the lists are sets; a fixed order gives the same query text and arguments, so the kept read below can hit
		slices.Sort(keys)
		nj, _ := json.Marshal(names)
		kj, _ := json.Marshal(keys)
		candSQL = `(g.ecosystem='deb' AND ((g.gs IN (SELECT value FROM json_each(?11)) AND g.host||char(31)||g.gs||char(31)||g.gv IN (SELECT value FROM json_each(?12)))
 OR g.pkg IN (SELECT value FROM json_each(?11)) AND 'O'||char(31)||g.host||char(31)||g.pkg||char(31)||g.installed IN (SELECT value FROM json_each(?12))))`
		candArgs = []any{string(nj), string(kj)}
	}
	isCandidate := func(host, eco, gs, gv, pkg, installed string) bool {
		return candidate(ks, host, eco, gs, gv) || orph.candidate(host, eco, pkg, installed) || tps.candidate(host, eco, pkg, installed)
	}
	// the parameter lists: ?1..?10 the filter, ?11 and ?12 the candidates (only when
	// candSQL uses them), ?13 now
	hasCand := len(keys) > 0
	bind := func(withNow bool) []any {
		a := slices.Clone(args)
		if hasCand || withNow {
			a = rowArgs(a, 11, candArgs...)
		}
		if withNow {
			a = rowArgs(a, 13, now)
		}
		return a
	}
	noKernelRows := f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly // the SQL side holds no such group

	// 1. the counts of all groups (the summary table, or the groups when a search
	// text needs their names); the candidates and assessed ones are taken out below
	buckets := map[bucketKey]int{}
	var compact []compactRow
	if !noKernelRows {
		var q string
		if f.Query == "" {
			q = `SELECT c.tier_rank, c.hasfix, c.ecosystem='deb', c.attack_vector='unknown', c.impact='unknown', SUM(c.n)
FROM finding_group_counts c WHERE (?1='' OR c.host=?1) AND (?2='' OR c.severity=?2)
 AND (?3='' OR c.attack_vector=?3 OR (?4=0 AND ?3='network' AND c.attack_vector='unknown'))
 AND (?5='' OR c.impact=?5 OR (?4=0 AND c.impact='unknown'))
 AND (?6=0 OR c.remote_unauth=1 OR (?4=0 AND c.attack_vector='unknown'))
 AND (?8='' OR c.host IN (SELECT value FROM json_each(?8)))
 AND ` + hostScopeSQL("c.host", "?9") + ` GROUP BY 1,2,3,4,5`
			if f.CVE != "" { // the summary table has no CVE column: count the groups
				q = `SELECT g.tier_rank, g.hasfix, g.ecosystem='deb', g.attack_vector='unknown', g.impact='unknown', COUNT(*) FROM finding_groups g` + where + ` GROUP BY 1,2,3,4,5`
			}
		} else {
			// A search text needs the names of the groups: one pass over them. A small
			// result is kept as compact rows (counts and the page come from it, no second
			// pass); a large one is aggregated in SQL.
			limit, big := compactCap+1, false
			if cc := s.colsFor(ctx, f); cc != nil {
				// the copy knows the number of groups: a large result needs no read of the first rows
				// a read without page rows of a request with a cache needs no compact rows either: the counts
				// come from the scan of the copy, which the CVE side of the page reads anyway
				if n, err := s.groupCountCols(ctx, cc, f); err == nil && (n > compactCap || (acc.countsOnly && f.Fix == "" && f.cache != nil)) {
					limit, big = 0, true
				}
			}
			cr, err := queryAll(ctx, s.q(), `SELECT g.rowid, g.first_seen, g.tier_rank, g.hasfix, g.ecosystem='deb', g.attack_vector='unknown', g.impact='unknown', `+parkedSQL(f.parkCutoff)+`,
 g.sevrank, g.remote_unauth, g.impact_rank, g.host, g.pkg, g.vuln_id, g.installed, g.ecosystem, g.gs, g.gv, g.vrank, g.status FROM finding_groups g`+where+` LIMIT `+itoa(limit),
				func(r *sql.Rows, c *compactRow) error {
					return r.Scan(&c.rowid, &c.seen, &c.k.tier, &c.k.hasFix, &c.k.isDeb, &c.k.unkVec, &c.k.unkImp, &c.k.parked, &c.sev, &c.remote, &c.imp, &c.host, &c.pkg, &c.vuln, &c.installed, &c.eco, &c.gs, &c.gv, &c.vrank, &c.status)
				}, args...)
			if err != nil {
				return nil, nil, nil, err
			}
			if !big && len(cr) <= compactCap {
				compact = cr
				for _, c := range cr {
					buckets[c.k]++
				}
			}
			// one integer key: SQLite sorts a single integer much faster than six expressions
			q = `SELECT g.tier_rank, g.hasfix, g.ecosystem='deb', g.attack_vector='unknown', g.impact='unknown', ` + parkedSQL(f.parkCutoff) + `, COUNT(*) FROM finding_groups g` + where +
				` GROUP BY g.tier_rank*64+g.hasfix*32+(g.ecosystem='deb')*16+(g.attack_vector='unknown')*8+(g.impact='unknown')*4+` + parkedSQL(f.parkCutoff) + `*2`
		}
		var bs []struct {
			k bucketKey
			n int
		}
		cargs := args
		if f.Query == "" && f.CVE == "" {
			cargs = args[:9] // the summary table query has no CVE parameter
			if rq, ra, ok := rollupCounts(f, 0); ok {
				q, cargs = rq, ra
			}
		}
		fromScan := false
		if compact == nil && f.Query != "" && f.cache != nil && f.Fix == "" {
			// a large search result: the CVE aggregation and the act-now count of the
			// same request read the same groups, so one pass serves all of them
			sc, err := s.groupScan(ctx, f)
			if err != nil {
				return nil, nil, nil, err
			}
			// counted in an array by the packed bucket (a map increment for each of up to a million groups is slow)
			var cnt [128]int
			for _, st := range sc.st {
				cnt[st>>stTier&3|(st>>stFix&1)<<2|(st>>stDeb&1)<<3|(st>>stUnkVec&1)<<4|(st>>stUnkImp&1)<<5|(st>>stParked&1)<<6]++
			}
			for k, n := range cnt {
				if n > 0 {
					buckets[bucketKey{k & 3, k >> 2 & 1, k >> 3 & 1, k >> 4 & 1, k >> 5 & 1, k >> 6 & 1}] += n
				}
			}
			fromScan = true
		}
		if compact == nil && !fromScan {
			bs, err = queryAll(ctx, s.q(), q,
				func(r *sql.Rows, b *struct {
					k bucketKey
					n int
				}) error {
					if f.Query == "" && f.CVE == "" { // the summary table has no parked column
						return r.Scan(&b.k.tier, &b.k.hasFix, &b.k.isDeb, &b.k.unkVec, &b.k.unkImp, &b.n)
					}
					if f.Query == "" { // the count of one CVE has no parked column either
						return r.Scan(&b.k.tier, &b.k.hasFix, &b.k.isDeb, &b.k.unkVec, &b.k.unkImp, &b.n)
					}
					return r.Scan(&b.k.tier, &b.k.hasFix, &b.k.isDeb, &b.k.unkVec, &b.k.unkImp, &b.k.parked, &b.n)
				}, cargs...)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		for _, b := range bs {
			buckets[b.k] = b.n
		}
		if f.Query == "" && f.parkCutoff != "" {
			// the parked groups move out of their bucket of the summary table (it has no first_seen)
			ps, err := queryAll(ctx, s.q(), `SELECT g.tier_rank, g.ecosystem='deb', g.attack_vector='unknown', g.impact='unknown', COUNT(*) FROM finding_groups g`+where+` AND `+parkedSQL(f.parkCutoff)+` GROUP BY 1,2,3,4`,
				func(r *sql.Rows, b *struct {
					k bucketKey
					n int
				}) error {
					return r.Scan(&b.k.tier, &b.k.isDeb, &b.k.unkVec, &b.k.unkImp, &b.n)
				}, args...)
			if err != nil {
				return nil, nil, nil, err
			}
			for _, p := range ps {
				from := p.k // hasFix 0, parked 0
				buckets[from] -= p.n
				p.k.parked = 1
				buckets[p.k] += p.n
			}
		}
	}
	// 2. the assessed groups (listed in full) and the kernel candidates, as rows
	byKey := map[groupKey]*groupRow{}
	var order []*groupRow
	load := func(w, extra string, a []any) error {
		// kept by host until a commit writes the groups of a host; the args hold no clock (bind(false))
		gq := `SELECT ` + groupCols + ` FROM finding_groups g` + w + extra
		gr, err := queryAllMemoHost(ctx, s, gq, "finding_groups", func(g *groupRow) string { return g.Host }, scanGroupRow,
			func(hosts []string) (string, []any) {
				hj, _ := json.Marshal(hosts)
				pa := rowArgs(a, changedHostsParam, string(hj))
				if hasCand { // the candidates of these hosts only
					nj, kj := candidatesOfHosts(keys, hostSetOf(hosts))
					pa = rowArgs(pa, 11, nj, kj)
				}
				// the hosts drive the read: the unary plus keeps the name lists from driving it through their indexes
				pq := withoutPrefilterAny(gq, "g", f.candQuery())
				pq = strings.ReplaceAll(pq, " g.gs IN (SELECT value FROM json_each(?11))", " +g.gs IN (SELECT value FROM json_each(?11))")
				pq = strings.ReplaceAll(pq, " g.pkg IN (SELECT value FROM json_each(?11))", " +g.pkg IN (SELECT value FROM json_each(?11))")
				return pq + ` AND g.host IN (SELECT value FROM json_each(?40))`, pa
			}, a...)
		gr = slices.Clone(gr)
		if err != nil {
			return err
		}
		for i := range gr {
			k := groupKey{gr[i].Host, gr[i].Ecosystem, gr[i].VulnID, gr[i].gs, gr[i].gv}
			if byKey[k] == nil {
				byKey[k] = &gr[i]
				order = append(order, &gr[i])
			}
		}
		return nil
	}
	// The assessed groups: the groups of the pairs (host, CVE) that have a current not_affected assessment. cur holds the
	// latest assessment of each pair, judged at the clock of this request (the same rule as currentNotAffected1), so the
	// clock is not in the read: it is kept by host like the candidates, and the pairs are in its key.
	arows, err := s.assessedGroups(ctx, f, where, args, cur)
	if err != nil {
		return nil, nil, nil, err
	}
	for i := range arows {
		k := groupKey{arows[i].Host, arows[i].Ecosystem, arows[i].VulnID, arows[i].gs, arows[i].gv}
		if byKey[k] == nil {
			byKey[k] = &arows[i]
			order = append(order, &arows[i])
		}
	}
	if hasCand {
		// The candidates are few: let their indexes (gs, pkg) drive the read. The
		// search dictionary term would make the planner probe every matching CVE.
		cw := strings.Replace(where, " AND g.vuln_id IN (SELECT t.vuln_id", " AND +g.vuln_id IN (SELECT t.vuln_id", 1)
		if err := load(cw, ` AND `+candSQL, bind(false)); err != nil {
			return nil, nil, nil, err
		}
	}
	// the third-party groups first: their lowering needs one KEV/EPSS lookup
	gp := make([]*Finding, 0, len(order))
	for _, g := range order {
		g.Assessment = cur[[2]string{g.Host, g.VulnID}]
		g.ThirdPartyOrigin, g.ThirdParty = tps.thirdParty(g.Host, g.Ecosystem, g.Pkg, g.Installed, g.Binaries)
		gp = append(gp, &g.Finding)
	}
	var risk map[string]bool
	if ids := s.thirdRiskIDs(gp); len(ids) > 0 {
		if risk, err = s.thirdHighRisk(ctx, ids); err != nil {
			return nil, nil, nil, err
		}
	}
	excSeen := map[string]int{}
	var excBase []blockKey // base blocks of the groups the SQL counts hold but the stream leaves out
	for _, g := range order {
		isCand := isCandidate(g.Host, g.Ecosystem, g.gs, g.gv, g.Pkg, g.Installed)
		a := cur[[2]string{g.Host, g.VulnID}]
		g.Assessment = a
		active := a != nil && a.Active
		if g.Ecosystem == EcoDeb {
			if k := ks[g.Host]; k != nil {
				key := [2]string{g.gs, g.gv}
				g.KernelInactive = isCand && k.inactive[key] && allBinaries(g.Binaries, IsContainerNoEffectPackage)
				g.KernelContainer = k.container && g.KernelInactive
				if newest, ok := k.pending[key]; isCand && ok {
					g.KernelRebootPending = RebootPending(g.FixedVersion, newest) && allBinaries(g.Binaries, IsContainerNoEffectPackage)
				}
			}
		}
		g.Orphaned = orph.orphaned(g.Host, g.Ecosystem, g.Pkg, g.Installed, g.Binaries)
		g.ThirdPartyLowered = s.thirdLowered(&g.Finding, risk)
		// the candidates and the assessed groups are in the SQL counts: take them out
		// (the candidates are counted again below, by their real tier)
		if (active || isCand) && !noKernelRows {
			buckets[bucketKey{g.tierRank(), b2i(g.FixedVersion != ""), b2i(g.Ecosystem == EcoDeb), b2i(g.AttackVector == Unknown), b2i(g.Impact == Unknown), b2i(isParked(f.parkCutoff, g.FixedVersion, g.FirstSeen))}]--
		}
		flagged := (f.ThirdParty == ThirdOnly && !g.ThirdParty) || (f.ThirdParty == ThirdNone && g.ThirdParty) ||
			(f.Orphan == OrphanOnly && !g.Orphaned) || (f.Orphan == OrphanNone && g.Orphaned) ||
			(f.Kernel == KernelOnlyInactive && !g.KernelInactive) || (f.Kernel == KernelOnlyActive && g.KernelInactive) ||
			(f.Kernel == KernelOnlyReboot && !g.KernelRebootPending)
		if active || isCand {
			lf := ListedFinding{Finding: g.Finding}
			kind := 3
			switch {
			case g.FixedVersion == "":
				kind = 0
			case g.Ecosystem == EcoDeb:
				kind = 1
			}
			acc.exc = append(acc.exc, excRow{loc: 0, host: g.Host, vuln: g.VulnID, key: groupKey{g.Host, g.Ecosystem, g.VulnID, g.gs, g.gv},
				baseTier: g.tierRank(), sev: rankOf(severityRank, g.Severity), kind: kind, hasFix: g.FixedVersion != "", remote: g.RemoteUnauth,
				unkVec: g.AttackVector == Unknown, parked: isParked(f.parkCutoff, g.FixedVersion, g.FirstSeen), kept: !flagged && !active, tier: TierRank(lf.Priority()), fin: &lf})
		}
		if active || isCand {
			if m := (matcher{f}); !noKernelRows && m.ok(&excRow{hasFix: g.FixedVersion != "", parked: isParked(f.parkCutoff, g.FixedVersion, g.FirstSeen)}, g.tierRank(), true) {
				excSeen[g.FirstSeen]++
				excBase = append(excBase, blockKey{tier: g.tierRank(), sev: rankOf(severityRank, g.Severity), rem: b2i(g.RemoteUnauth), imp: impactRank(g.Impact), host: g.Host})
			}
		}
		if flagged {
			continue
		}
		if active {
			assessed = append(assessed, ListedFinding{Finding: g.Finding})
			continue
		}
		if !isCand {
			continue // counted and listed by SQL
		}
		lf := ListedFinding{Finding: g.Finding}
		t := lf.Priority()
		parked := isParked(f.parkCutoff, lf.FixedVersion, lf.FirstSeen)
		acc.add(1, false, t, lf.FixedVersion != "", lf.FixNote() == "", lf.AttackVector == Unknown, lf.Impact == Unknown, parked)
		if f.Priority != "" && t != f.Priority {
			continue
		}
		if (f.Fix == FixAvailable && lf.FixedVersion == "") || (f.Fix == FixNone && lf.FixedVersion != "") || !f.keepParked(parked) {
			continue
		}
		rows = append(rows, rowOfListed(0, 0, &lf))
	}
	for k, n := range buckets {
		// FixNote of a plain deb group is empty; of another ecosystem "manual fix needed"
		acc.add(n, false, tierName(k.tier), k.hasFix == 1, k.isDeb == 1, k.unkVec == 1, k.unkImp == 1, k.parked == 1)
	}
	// 3. the visible rows of the non-candidate, non-assessed groups: a stream read per block
	hs = &hostStream{s: s, f: f, noRows: noKernelRows, excBase: excBase, excSeen: excSeen, byCount: f.Query == "" && f.CVE == "" && f.Fix != FixParked}
	if f.Query != "" && compact == nil && f.cache != nil && !noKernelRows {
		if hs.scan, err = s.groupScan(ctx, f); err != nil {
			return nil, nil, nil, err
		}
	}
	if compact != nil {
		for _, c := range compact {
			if isCandidate(c.host, c.eco, c.gs, c.gv, c.pkg, c.installed) {
				continue
			}
			if a := cur[[2]string{c.host, c.vuln}]; a != nil && a.Active {
				continue
			}
			if f.Priority != "" && c.k.tier != TierRank(f.Priority) {
				continue
			}
			if (f.Fix == FixAvailable && c.k.hasFix == 0) || (f.Fix == FixNone && c.k.hasFix == 1) || !f.keepParked(c.k.parked == 1) {
				continue
			}
			hs.mem = append(hs.mem, pageRow{src: 0, id: c.rowid, tier: c.k.tier, sev: c.sev, imp: c.imp, remote: c.remote == 1, host: c.host, pkg: c.pkg, vuln: c.vuln,
				installed: c.installed, eco: c.eco, seen: c.seen})
			// the keys of the sorts "vex" and "status" (keyExprs), so fetchKeyed need not read the rows again
			switch p := &hs.mem[len(hs.mem)-1]; f.Sort {
			case SortVex:
				p.kn = c.vrank
			case SortStatus:
				p.ks = cmp.Or(c.status, "unknown")
			}
		}
		hs.memOK = true
	} else if !noKernelRows {
		q := ` AND NOT ` + candSQL
		if f.Priority != "" {
			q += ` AND g.tier_rank=` + itoa(TierRank(f.Priority))
		}
		switch f.Fix {
		case FixAvailable:
			q += ` AND g.hasfix=1`
		case FixNone:
			q += ` AND g.hasfix=0`
		case FixParked:
			q += ` AND ` + parkedSQL(f.parkCutoff)
		}
		if f.Fix != FixNone && f.Fix != FixParked && f.parkCutoff != "" {
			q += ` AND NOT ` + parkedSQL(f.parkCutoff)
		}
		q += ` AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.image='' AND a.vuln_id=g.vuln_id AND a.state='not_affected' AND a.expires_at>?13
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`
		hs.where, hs.args = where+q, bind(true)
		hs.parkedWhere, hs.parkedArgs = where, args
	}
	return rows, assessed, hs, nil
}

// assessedGroups reads the groups of the pairs (host, CVE) with an active not_affected assessment in cur that pass the
// filter (where, args from groupWhere). The rows are a copy that the caller may change.
func (s *Store) assessedGroups(ctx context.Context, f CombinedFilter, where string, args []any, cur map[[2]string]*Assessment) ([]groupRow, error) {
	type pair struct{ V, H string }
	var ps []pair
	for k, a := range cur {
		if a != nil && a.Active {
			ps = append(ps, pair{k[1], k[0]})
		}
	}
	if len(ps) == 0 {
		return nil, nil
	}
	slices.SortFunc(ps, func(a, b pair) int {
		if a.V != b.V {
			return strings.Compare(a.V, b.V)
		}
		return strings.Compare(a.H, b.H)
	})
	pj, _ := json.Marshal(ps)
	// CROSS JOIN pins the order: the few pairs drive and the groups are looked up by (vuln_id, host)
	q := `SELECT ` + groupCols + ` FROM json_each(?11) j CROSS JOIN finding_groups g ON g.host=json_extract(j.value,'$.H') AND g.vuln_id=json_extract(j.value,'$.V')` + where
	rows, err := queryAllMemoHost(ctx, s, q, "finding_groups", func(g *groupRow) string { return g.Host }, scanGroupRow,
		func(hosts []string) (string, []any) {
			hs := hostSetOf(hosts)
			var sub []pair // the pairs of these hosts drive the read
			for _, p := range ps {
				if hs[p.H] {
					sub = append(sub, p)
				}
			}
			sj, _ := json.Marshal(sub)
			return withoutPrefilterAny(q, "g", f.candQuery()), rowArgs(args, 11, string(sj))
		}, rowArgs(args, 11, string(pj))...)
	return slices.Clone(rows), err
}

// cbKey is a bucket of container counts.
type cbKey struct{ tier, hasFix, unkVec, unkImp int }

// candidatesOfHosts cuts the candidate lists of hostSide (the keys, which start with the host or with the marker
// O and the host) to the given hosts. The names are the names that the kept keys hold: a kernel key holds the
// name of its source (group name), an orphan or third-party key the package name.
func candidatesOfHosts(keys []string, hosts map[string]bool) (names, keysJSON string) {
	var ks, ns []string
	seen := map[string]bool{}
	for _, k := range keys {
		parts := strings.Split(k, "\x1f")
		if parts[0] == "O" {
			parts = parts[1:]
		}
		if len(parts) < 2 || !hosts[parts[0]] {
			continue
		}
		ks = append(ks, k)
		if !seen[parts[1]] {
			seen[parts[1]] = true
			ns = append(ns, parts[1])
		}
	}
	slices.Sort(ns)
	nj, _ := json.Marshal(ns)
	kj, _ := json.Marshal(ks)
	return string(nj), string(kj)
}
