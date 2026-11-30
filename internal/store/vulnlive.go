package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math/bits"
	"slices"
	"strings"
)

// Filters the summary tables have no row for (search text, host, vector, impact,
// several filters at once, ...) are aggregated from the rows. The container side
// is read per image digest (one row per finding of the image) and multiplied by
// the containers that run the digest, so an image that runs on a hundred
// containers costs as much as one that runs on one.

// imageWhereTmpl is the row filter of the container side on image_findings i, with
// the parameters ?2..?7 and ?10 of containerWhere (the host filters apply to the
// containers).
const imageWhereTmpl = ` (?2='' OR i.severity=?2)
 AND (?3='' OR i.attack_vector=?3 OR (?4=0 AND ?3='network' AND i.attack_vector='unknown'))
 AND (?5='' OR i.impact=?5 OR (?4=0 AND i.impact='unknown'))
 AND (?6=0 OR i.remote_unauth=1 OR (?4=0 AND i.attack_vector='unknown'))
 AND (?7='' OR i.vuln_id LIKE ?7 ESCAPE '\' OR i.title LIKE ?7 ESCAPE '\' OR i.pkg LIKE ?7 ESCAPE '\')
 AND (?10='' OR i.vuln_id=?10)`

func digestsOf(m map[string][]string) string {
	ds := make([]string, 0, len(m))
	for d := range m {
		ds = append(ds, d)
	}
	slices.Sort(ds)
	j, _ := json.Marshal(ds)
	return string(j)
}

// imageConds are the tier and fix conditions of a filter on image_findings i
// (each starts with AND, or is empty).
func imageConds(f CombinedFilter) string {
	c := ""
	if f.Priority != "" {
		c += ` AND i.tier_rank=` + itoa(TierRank(f.Priority))
	}
	switch f.Fix {
	case FixAvailable:
		c += ` AND i.fixed_version<>''`
	case FixNone:
		c += ` AND i.fixed_version=''`
	}
	return c
}

// imageBuckets counts the container pairs of the filter by the buckets of the
// page counts (tier, fix, unknown vector, unknown impact), ignoring the priority
// and fix filters, like the count tables do.
func (s *Store) imageBuckets(ctx context.Context, f CombinedFilter) (map[cbKey]int, error) {
	out := map[cbKey]int{}
	mult, err := s.containerHostsByDigest(ctx, f)
	if err != nil || len(mult) == 0 {
		return out, err
	}
	rs, err := s.imageRows(ctx, f, mult)
	// rows of one digest follow each other: the multiplicity is looked up when the digest changes
	var lastD string
	var nHosts int
	var cnt [32]int // by the packed bucket
	for _, r := range rs {
		if r.digest != lastD {
			lastD, nHosts = r.digest, len(mult[r.digest])
		}
		cnt[r.tier&3|(r.hf&1)<<2|(r.uv&1)<<3|(r.ui&1)<<4] += r.n * nHosts
	}
	for k, n := range cnt {
		if n != 0 {
			out[cbKey{k & 3, k >> 2 & 1, k >> 3 & 1, k >> 4 & 1}] += n
		}
	}
	return out, err
}

// aggBuild is a cveAgg under construction with its set of hosts.
type aggBuild struct {
	cveAgg
	set []uint64
}

// liveAggs aggregates the filter's rows by CVE (all, or only ids). The EPSS and
// KEV fields are left to the caller.
func (s *Store) liveAggs(ctx context.Context, f CombinedFilter, ids []string) (map[string]*cveAgg, error) {
	build := map[string]*aggBuild{}
	hostIdx := map[string]int{}
	getBuild := func(v string) *aggBuild {
		b := build[v]
		if b == nil {
			b = &aggBuild{cveAgg: cveAgg{ID: v}}
			build[v] = b
		}
		return b
	}
	hostNum := func(host string) int {
		i, ok := hostIdx[host]
		if !ok {
			i = len(hostIdx)
			hostIdx[host] = i
		}
		return i
	}
	addTo := func(b *aggBuild, i, tier, sev, hf, rem, kind, n int) {
		b.N += n
		if tier < len(b.T) { // tier watch is in N only
			b.T[tier] += n
		}
		b.S[sev] += n
		b.F[kind] += n
		if tier == 0 {
			b.SN[sev] += n
			b.FN[kind] += n
		}
		if rem == 1 {
			b.Rem += n
		}
		for len(b.set) <= i/64 {
			b.set = append(b.set, 0)
		}
		b.set[i/64] |= 1 << (i % 64)
	}
	noKernelRows := f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly
	var idSet map[string]bool
	if ids != nil {
		idSet = make(map[string]bool, len(ids))
		for _, id := range ids {
			idSet[id] = true
		}
	}
	if f.Location != LocContainer && !noKernelRows {
		sc, err := s.groupScan(ctx, f)
		if err != nil {
			return nil, err
		}
		// the dictionaries of the scan give each CVE and host a number: one lookup by name for
		// each of them, not for each of the (up to a million) rows
		builds := make([]*aggBuild, len(sc.vulns))
		hnum := make([]int, len(sc.hosts))
		for i := range hnum {
			hnum[i] = -1
		}
		for i := range sc.v {
			if !f.rowOK(sc.tier(i), sc.hasFix(i), sc.parked(i)) {
				continue
			}
			b := builds[sc.v[i]]
			if b == nil {
				v := sc.vulns[sc.v[i]]
				if idSet != nil && !idSet[v] {
					continue
				}
				b = getBuild(v)
				builds[sc.v[i]] = b
			}
			hi := hnum[sc.h[i]]
			if hi < 0 {
				hi = hostNum(sc.hosts[sc.h[i]])
				hnum[sc.h[i]] = hi
			}
			addTo(b, hi, sc.tier(i), sc.sev(i), sc.hasFix(i), sc.remote(i), sc.kind(i), 1)
		}
	}
	if f.Location != LocHost && !noKernelRows && f.Fix != FixParked {
		mult, err := s.containerHostsByDigest(ctx, f)
		if err != nil {
			return nil, err
		}
		rs, err := s.imageRows(ctx, f, mult)
		if err != nil {
			return nil, err
		}
		digestHosts := make(map[string][]int, len(mult))
		var lastD string
		var his []int
		var ok bool
		for _, r := range rs {
			if (idSet != nil && !idSet[r.v]) || !f.rowOK(r.tier, r.hf, 0) {
				continue
			}
			kind := 2
			if r.hf == 0 {
				kind = 0
			}
			if r.digest != lastD { // rows of one digest follow each other
				his, ok = digestHosts[r.digest]
				if !ok { // the host numbers of a digest's containers, looked up once for the digest
					his = nil
					for _, h := range mult[r.digest] {
						his = append(his, hostNum(h))
					}
					digestHosts[r.digest] = his
				}
				lastD = r.digest
			}
			if len(his) == 0 {
				continue
			}
			b := getBuild(r.v)
			for _, hi := range his {
				addTo(b, hi, r.tier, r.sev, r.hf, r.rem, kind, r.n)
			}
		}
	}
	out := make(map[string]*cveAgg, len(build))
	for v, b := range build {
		for _, w := range b.set {
			b.Hosts += bits.OnesCount64(w)
		}
		a := b.cveAgg
		out[v] = &a
	}
	return out, nil
}

// rowCache holds, for one request, the rows the row filters of a search match, so
// that the several aggregations of the page (CVE rows, counts, headline) read
// them once instead of scanning the tables again for each.
type rowCache struct {
	edges   map[string][]ctrRef
	edgesOK bool
	img     []imgRow
	imgOK   bool
	scan    *grpScan
	scanFix string
	pairs   map[string]map[[2]string]int // baseRowCounts results by priority and pairs
}

// imgRow is a group of image findings of one digest with the same state.
type imgRow struct {
	v, digest                  string
	tier, sev, hf, uv, ui, rem int
	imp                        int // impact rank
	n                          int
}

// imageRows reads the image findings matching the row filters of f, per digest
// of the containers in scope (cached for the request when the filter has a cache).
func (s *Store) imageRows(ctx context.Context, f CombinedFilter, mult map[string][]string) ([]imgRow, error) {
	if f.cache != nil && f.cache.imgOK {
		return f.cache.img, nil
	}
	if len(mult) == 0 {
		return nil, nil
	}
	if c := s.colsFor(ctx, f); c != nil {
		// an error of the copy (the scope read) is no error of the request: the tables answer
		if rs, err := s.imageRowsCols(ctx, c, f, mult); err == nil {
			if f.cache != nil {
				f.cache.img, f.cache.imgOK = rs, true
			}
			return rs, nil
		}
	}
	// With candidate CVEs, use their index ranges and test digest membership as
	// a residual predicate. Otherwise SQLite probes every CVE x digest pair.
	digestCol := "i.digest"
	if f.CVE != "" || searchCandidates("i", f.Query) != "" {
		digestCol = "+i.digest"
	}
	_, a9 := f.where(false)
	// The rows are not grouped in SQL: a GROUP BY over 800k image findings sorts them by nine
	// columns (1.2 s). The state of a finding is packed into one integer and the rows of one
	// CVE and digest with the same state are added up here.
	rows, err := s.q().QueryContext(ctx, `SELECT i.vuln_id,i.digest,i.tier_rank|(i.sevrank<<2)|((i.fixed_version<>'')<<5)|((i.attack_vector='unknown')<<6)|((i.impact='unknown')<<7)|(i.remote_unauth<<8)|(i.impact_rank<<9) FROM image_findings i
WHERE`+imageWhereFor(f.CVE, f.Query)+` AND `+digestCol+` IN (SELECT value FROM json_each(?12))`,
		searchArgs(append(a9, f.CVE, "", digestsOf(mult)), f.Query)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct {
		v, d int32
		st   uint16
	}
	vid, did := map[string]int32{}, map[string]int32{}
	var vs, ds []string
	idx := map[key]int32{}
	var rs []imgRow
	var vb, db sql.RawBytes
	var st int64
	for rows.Next() {
		if err := rows.Scan(&vb, &db, &st); err != nil {
			return nil, err
		}
		v, ok := vid[string(vb)] // no allocation for a known key
		if !ok {
			v = int32(len(vs)) // #nosec G115 -- bounded by the number of CVEs
			vid[string(vb)] = v
			vs = append(vs, string(vb))
		}
		d, ok := did[string(db)]
		if !ok {
			d = int32(len(ds)) // #nosec G115 -- bounded by the number of digests
			did[string(db)] = d
			ds = append(ds, string(db))
		}
		k := key{v, d, uint16(st)} // #nosec G115 -- 12 bits
		if i, ok := idx[k]; ok {
			rs[i].n++
			continue
		}
		idx[k] = int32(len(rs)) // #nosec G115 -- rows are bounded by the findings of the scanned images
		x := uint16(st)         // #nosec G115 -- 12 bits
		rs = append(rs, imgRow{v: vs[v], digest: ds[d], tier: int(x & 3), sev: int(x >> 2 & 7), hf: int(x >> 5 & 1), uv: int(x >> 6 & 1), ui: int(x >> 7 & 1),
			rem: int(x >> 8 & 1), imp: int(x >> 9 & 7), n: 1})
	}
	err = rows.Err()
	if f.cache != nil && err == nil {
		f.cache.img, f.cache.imgOK = rs, true
	}
	return rs, err
}

// grpScan holds the host finding groups matching the row filters of a request as
// three parallel slices (the CVE and host as numbers into small dictionaries, the
// state of the group packed into one integer): a text search can match every
// group, and one row per group of 12 bytes is cheaper to read, keep and loop over
// than a struct with two strings.
type grpScan struct {
	vulns, hosts []string
	v, h         []int32
	st           []uint32
}

// state bits of grpScan.st
const (
	stTier   = 0 // 2 bits
	stSev    = 2 // 3 bits
	stFix    = 5
	stRemote = 6
	stKind   = 7 // 2 bits: 0 no fix, 1 deb fix, 3 other fix
	stUnkVec = 9
	stUnkImp = 10
	stDeb    = 11
	stParked = 12
	stImp    = 13 // 3 bits: impact rank
)

func (g *grpScan) tier(i int) int   { return int(g.st[i] >> stTier & 3) }
func (g *grpScan) sev(i int) int    { return int(g.st[i] >> stSev & 7) }
func (g *grpScan) hasFix(i int) int { return int(g.st[i] >> stFix & 1) }
func (g *grpScan) remote(i int) int { return int(g.st[i] >> stRemote & 1) }
func (g *grpScan) kind(i int) int   { return int(g.st[i] >> stKind & 3) }
func (g *grpScan) parked(i int) int { return int(g.st[i] >> stParked & 1) }
func (g *grpScan) imp(i int) int    { return int(g.st[i] >> stImp & 7) }

// groupScan reads the host finding groups matching the row filters of f. The tier
// and priority conditions are left to the caller (rowOK); the fix and parking
// conditions are pushed into the read only when f names a fix filter, because the
// counts of the page need every group (parked ones too) when it names none. The
// result is cached for the request when the filter has a cache.
func (s *Store) groupScan(ctx context.Context, f CombinedFilter) (*grpScan, error) {
	if f.cache != nil && f.cache.scan != nil && f.cache.scanFix == f.Fix {
		return f.cache.scan, nil
	}
	if c := s.colsFor(ctx, f); c != nil {
		// an error of the copy (the scope read) is no error of the request: the tables answer
		if sc, err := s.groupScanCols(ctx, c, f); err == nil {
			if f.cache != nil {
				f.cache.scan, f.cache.scanFix = sc, f.Fix
			}
			return sc, nil
		}
	}
	where, args := f.groupWhere()
	switch f.Fix {
	case FixAvailable:
		where += ` AND g.hasfix=1`
	case FixNone:
		where += ` AND g.hasfix=0`
	case FixParked:
		where += ` AND ` + parkedSQL(f.parkCutoff)
	}
	rows, err := s.q().QueryContext(ctx, `SELECT g.vuln_id,g.host,g.tier_rank|(g.sevrank<<2)|(g.hasfix<<5)|(g.remote_unauth<<6)|
 ((CASE WHEN g.hasfix=0 THEN 0 WHEN g.ecosystem='deb' THEN 1 ELSE 3 END)<<7)|((g.attack_vector='unknown')<<9)|((g.impact='unknown')<<10)|((g.ecosystem='deb')<<11)|(`+parkedSQL(f.parkCutoff)+`<<12)|(g.impact_rank<<13)
 FROM finding_groups g`+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sc := &grpScan{}
	vid, hid := map[string]int32{}, map[string]int32{}
	var vb, hb sql.RawBytes
	var st int64
	for rows.Next() {
		if err := rows.Scan(&vb, &hb, &st); err != nil {
			return nil, err
		}
		v, ok := vid[string(vb)] // no allocation for a known key
		if !ok {
			v = int32(len(sc.vulns)) // #nosec G115 -- bounded by the number of CVEs
			vid[string(vb)] = v
			sc.vulns = append(sc.vulns, string(vb))
		}
		h, ok := hid[string(hb)]
		if !ok {
			h = int32(len(sc.hosts)) // #nosec G115 -- bounded by the number of hosts
			hid[string(hb)] = h
			sc.hosts = append(sc.hosts, string(hb))
		}
		sc.v, sc.h, sc.st = append(sc.v, v), append(sc.h, h), append(sc.st, uint32(st)) // #nosec G115 -- 13 bits
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if f.cache != nil {
		f.cache.scan, f.cache.scanFix = sc, f.Fix
	}
	return sc, nil
}

// rowOK applies the priority, fix and parking filters of f to a row's base state.
func (f CombinedFilter) rowOK(tier, hf, parked int) bool {
	if f.Priority != "" && tier != TierRank(f.Priority) {
		return false
	}
	if (f.Fix == FixAvailable && hf == 0) || (f.Fix == FixNone && hf == 1) {
		return false
	}
	return f.keepParked(parked == 1)
}

// imageWhereFor is imageWhereTmpl for the CVE filter cve: an exact id is a plain
// equality (so the index on vuln_id serves it), no filter is no condition.
func imageWhereFor(cve, query string) string {
	if cve == "" {
		return strings.Replace(imageWhereTmpl, "(?10='' OR i.vuln_id=?10)", "1", 1) + searchCandidates("i", query)
	}
	return strings.Replace(imageWhereTmpl, "(?10='' OR i.vuln_id=?10)", "i.vuln_id=?10", 1) + searchCandidates("i", query)
}
