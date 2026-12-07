package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"hash/maphash"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// digestsOf is the JSON list of the keys of m in a fixed order (the text is part of the key of a kept read).
func digestsOf[V any](m map[string]V) string {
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

// liveAggsSQLs name the tables liveAggsRead reads (the kept result of liveAggs stays valid while their write counters are the same).
var liveAggsSQLs = []string{
	`SELECT g.vuln_id,g.host FROM finding_groups g, image_findings i, vuln_search, vuln_search_terms`,
	`SELECT name FROM hosts WHERE tenant_id IN`, scopedEdgesSQL,
}

// liveAggsKey is the key of the kept aggregation of the filter f: every field that liveAggsRead reads (the sort
// and the request cache are left out: they change nothing in the rows).
func liveAggsKey(f CombinedFilter) string {
	return fmt.Sprintf("liveaggs\x00%#v\x00%s\x00%s\x00%s\x00%s\x00%s", f.FindingFilter, f.Location, f.Priority, f.Fix, f.CVE, f.parkCutoff)
}

// liveAggs aggregates the filter's rows by CVE (all, or only ids). The EPSS and
// KEV fields are left to the caller. The aggregation of all CVEs is kept while the tables it reads are
// not written; the caller gets its own copy (it fills the feed fields).
func (s *Store) liveAggs(ctx context.Context, f CombinedFilter, ids []string) (map[string]*cveAgg, error) {
	if ids != nil || f.CVE != "" {
		return s.liveAggsRead(ctx, f, ids)
	}
	key := liveAggsKey(f)
	if out, ok, err := s.liveAggsKept(ctx, f, key); ok || err != nil {
		return out, err
	}
	kept, err := memoTables(ctx, s, key, liveAggsSQLs, func() (map[string]*cveAgg, error) { return s.liveAggsRead(ctx, f, nil) })
	if err != nil {
		return nil, err
	}
	out := make(map[string]*cveAgg, len(kept))
	cp := make([]cveAgg, len(kept))
	i := 0
	for k, a := range kept {
		cp[i] = *a
		out[k] = &cp[i]
		i++
	}
	return out, nil
}

// liveAggsReads counts the aggregations that were read from the rows (the tests look at it).
var liveAggsReads atomic.Int64

// aggAcc accumulates the aggregates of rows by CVE; the hosts of the rows get numbers (the bits of the host sets).
type aggAcc struct {
	build   map[string]*aggBuild
	hostIdx map[string]int
	hosts   []string // the names by number
}

func newAggAcc() *aggAcc { return &aggAcc{build: map[string]*aggBuild{}, hostIdx: map[string]int{}} }

func (a *aggAcc) getBuild(v string) *aggBuild {
	b := a.build[v]
	if b == nil {
		b = &aggBuild{cveAgg: cveAgg{ID: v}}
		a.build[v] = b
	}
	return b
}

func (a *aggAcc) hostNum(host string) int {
	i, ok := a.hostIdx[host]
	if !ok {
		i = len(a.hostIdx)
		a.hostIdx[host] = i
		a.hosts = append(a.hosts, host)
	}
	return i
}

func (a *aggAcc) addTo(b *aggBuild, i, tier, sev, hf, rem, kind, n int) {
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

// finish counts the hosts of each CVE and returns the aggregates.
func (a *aggAcc) finish() map[string]*cveAgg {
	out := make(map[string]*cveAgg, len(a.build))
	for v, b := range a.build {
		for _, w := range b.set {
			b.Hosts += bits.OnesCount64(w)
		}
		c := b.cveAgg
		out[v] = &c
	}
	return out
}

// noKernelRows reports whether the filter leaves out the rows of both sides.
func (f CombinedFilter) noKernelRows() bool {
	return f.Kernel == KernelOnlyInactive || f.Kernel == KernelOnlyReboot || f.Orphan == OrphanOnly || f.ThirdParty == ThirdOnly
}

func idSetOf(ids []string) map[string]bool {
	if ids == nil {
		return nil
	}
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// addGroups adds the host groups of a scan that pass the row filters of f.
func (a *aggAcc) addGroups(f CombinedFilter, sc *grpScan, idSet map[string]bool) {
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
			b = a.getBuild(v)
			builds[sc.v[i]] = b
		}
		hi := hnum[sc.h[i]]
		if hi < 0 {
			hi = a.hostNum(sc.hosts[sc.h[i]])
			hnum[sc.h[i]] = hi
		}
		a.addTo(b, hi, sc.tier(i), sc.sev(i), sc.hasFix(i), sc.remote(i), sc.kind(i), 1)
	}
}

// addImages adds the image findings of the containers in mult that pass the row filters of f, once for each container.
func (a *aggAcc) addImages(f CombinedFilter, rs []imgRow, mult map[string][]string, idSet map[string]bool) {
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
					his = append(his, a.hostNum(h))
				}
				digestHosts[r.digest] = his
			}
			lastD = r.digest
		}
		if len(his) == 0 {
			continue
		}
		b := a.getBuild(r.v)
		for _, hi := range his {
			a.addTo(b, hi, r.tier, r.sev, r.hf, r.rem, kind, r.n)
		}
	}
}

// hasHostRows and hasImageRows say which sides of the findings the filter reads.
func (f CombinedFilter) hasHostRows() bool { return f.Location != LocContainer && !f.noKernelRows() }
func (f CombinedFilter) hasImageRows() bool {
	return f.Location != LocHost && !f.noKernelRows() && f.Fix != FixParked
}

// liveImageRows reads the image rows and the containers of the digests for the image side of f.
func (s *Store) liveImageRows(ctx context.Context, f CombinedFilter) ([]imgRow, map[string][]string, error) {
	mult, err := s.containerHostsByDigest(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	rs, err := s.imageRows(ctx, f, mult)
	return rs, mult, err
}

// liveAggsRead is the read of liveAggs.
func (s *Store) liveAggsRead(ctx context.Context, f CombinedFilter, ids []string) (map[string]*cveAgg, error) {
	liveAggsReads.Add(1)
	acc := newAggAcc()
	idSet := idSetOf(ids)
	if f.hasHostRows() {
		sc, err := s.groupScan(ctx, f)
		if err != nil {
			return nil, err
		}
		acc.addGroups(f, sc, idSet)
	}
	if f.hasImageRows() {
		rs, mult, err := s.liveImageRows(ctx, f)
		if err != nil {
			return nil, err
		}
		acc.addImages(f, rs, mult, idSet)
	}
	return acc.finish(), nil
}

// rowCache holds, for one request, the rows the row filters of a search match, so
// that the several aggregations of the page (CVE rows, counts, headline) read
// them once instead of scanning the tables again for each.
//
// The parts of a page that do not depend on each other run in several goroutines (listVulns), so
// every access goes through the methods below, which hold mu.
type rowCache struct {
	mu      sync.Mutex
	loads   map[string]chan struct{} // reads in flight, by "scan"+fix or "img"
	edges   map[string][]ctrRef
	edgesOK bool
	img     []imgRow
	imgOK   bool
	scan    *grpScan
	scanFix string
	pairs   map[string]map[[2]string]int // baseRowCounts results by priority and pairs
}

// load runs a read of fleet-sized rows once per key at a time: a second caller waits for the first and
// then uses its stored result, so two goroutines of one request do not each build a buffer of every
// matching row. A failed read stores nothing: the waiter then reads for itself. cached reports (under
// the lock) whether the result is stored already; read stores it (under the lock) through store.
func (c *rowCache) load(ctx context.Context, key string, cached func() bool, read func() error, store func()) error {
	for {
		c.mu.Lock()
		if cached() {
			c.mu.Unlock()
			return nil
		}
		if ch := c.loads[key]; ch != nil {
			c.mu.Unlock()
			select {
			case <-ch:
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		}
		ch := make(chan struct{})
		if c.loads == nil {
			c.loads = map[string]chan struct{}{}
		}
		c.loads[key] = ch
		c.mu.Unlock()
		err := read()
		c.mu.Lock()
		if err == nil {
			store()
		}
		delete(c.loads, key)
		c.mu.Unlock()
		close(ch)
		return err
	}
}

func (c *rowCache) loadScan(ctx context.Context, fix string, read func() (*grpScan, error)) (*grpScan, error) {
	if c == nil {
		return read()
	}
	var out *grpScan
	err := c.load(ctx, "scan"+fix,
		func() bool {
			if c.scan != nil && c.scanFix == fix {
				out = c.scan
				return true
			}
			return false
		},
		func() (err error) { out, err = read(); return err },
		func() { c.scan, c.scanFix = out, fix })
	return out, err
}

func (c *rowCache) loadImg(ctx context.Context, read func() ([]imgRow, error)) ([]imgRow, error) {
	if c == nil {
		return read()
	}
	var out []imgRow
	err := c.load(ctx, "img",
		func() bool {
			if c.imgOK {
				out = c.img
				return true
			}
			return false
		},
		func() (err error) { out, err = read(); return err },
		func() { c.img, c.imgOK = out, true })
	return out, err
}

func (c *rowCache) getEdges() (map[string][]ctrRef, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.edges, c.edgesOK
}

func (c *rowCache) setEdges(m map[string][]ctrRef) {
	if c != nil {
		c.mu.Lock()
		c.edges, c.edgesOK = m, true
		c.mu.Unlock()
	}
}

func (c *rowCache) getImg() ([]imgRow, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.img, c.imgOK
}

func (c *rowCache) getPairs(memo string) map[[2]string]int {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pairs[memo]
}

func (c *rowCache) setPairs(memo string, out map[[2]string]int) {
	if c != nil {
		c.mu.Lock()
		if c.pairs == nil {
			c.pairs = map[string]map[[2]string]int{}
		}
		c.pairs[memo] = out
		c.mu.Unlock()
	}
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
	if rs, ok := f.cache.getImg(); ok {
		return rs, nil
	}
	if len(mult) == 0 {
		return nil, nil
	}
	return f.cache.loadImg(ctx, func() ([]imgRow, error) { return s.imageRowsKept(ctx, f, mult) })
}

// imageRowsKept is imageRowsRead kept while the tables of the image side are not written (section 22, laImageSQLs; a scan of
// a host does not write them). The rows depend on the filter and on the set of digests, not on the hosts that run them. The
// caller reads the rows only.
func (s *Store) imageRowsKept(ctx context.Context, f CombinedFilter, mult map[string][]string) ([]imgRow, error) {
	digests := make([]string, 0, len(mult))
	for d := range mult {
		digests = append(digests, d)
	}
	key := "imgrows\x00" + liveAggsKey(f) + "\x00" + setDigest(digests)
	return memoTables(ctx, s, key, laImageSQLs, func() ([]imgRow, error) { return s.imageRowsRead(ctx, f, mult) })
}

// setDigest is a digest of a set of strings that does not depend on their order.
func setDigest(set []string) string {
	var h [2]uint64
	for _, x := range set {
		h[0] += maphash.String(pairsSeeds[0], x)
		h[1] += maphash.String(pairsSeeds[1], x)
	}
	return fmt.Sprintf("%d:%x:%x", len(set), h[0], h[1])
}

// imageRowsRead is the read of imageRows (the request's cache holds the result).
func (s *Store) imageRowsRead(ctx context.Context, f CombinedFilter, mult map[string][]string) ([]imgRow, error) {
	if c := s.colsFor(ctx, f); c != nil {
		// an error of the copy (the scope read) is no error of the request: the tables answer
		if rs, err := s.imageRowsCols(ctx, c, f, mult); err == nil {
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
	return f.cache.loadScan(ctx, f.Fix, func() (*grpScan, error) { return s.groupScanRead(ctx, f) })
}

// groupScanRead is the read of groupScan (the request's cache holds the result).
func (s *Store) groupScanRead(ctx context.Context, f CombinedFilter) (*grpScan, error) {
	if c := s.colsFor(ctx, f); c != nil {
		// an error of the copy (the scope read) is no error of the request: the tables answer
		if sc, err := s.groupScanCols(ctx, c, f); err == nil {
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

// imageJSONArgs are the arguments of a read of image_findings with a JSON list as ?11: the nine of the filter,
// the CVE, the list, then the search values.
func imageJSONArgs(a9 []any, f CombinedFilter, list string) []any {
	return searchArgs(append(slices.Clone(a9), f.CVE, list), f.Query)
}
