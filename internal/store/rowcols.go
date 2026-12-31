package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"hash/maphash"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Column copy of the finding rows for broad searches and filters.
//
// A text search that matches most rows (a short word like "lib" matches every package) has to
// look at every host finding group and every image finding: 600k and 800k rows at 1.5M
// findings. Read through SQLite, that is about 1.5 s of row transfer however the query is
// written, and the page needs the rows several times (counts, CVE rows, act-now counts). So
// the rows are kept once in a compact form in memory: three small integers for a group (CVE,
// host, packed state) and for an image finding (CVE, digest, packed state), plus the number
// of its text class and of its severity, vector and impact texts (a profile). A text class is
// the set of texts the search looks at (CVE id, title, binary names and source name for a
// group; CVE id, title and package for an image finding): the search text is matched against
// the classes (about one in eight rows), not against rows.
//
// The copy knows these row filters: the search text, the scope, a host set (the subnet filter),
// severity, vector, impact, the remote filter, and the fix and parking conditions. Everything
// else (one host, one CVE) reads the tables as before: an index finds those rows faster than a
// loop over the copy.
//
// The copy is a snapshot of finding_groups and image_findings. When a commit changed the
// database (PRAGMA data_version of a connection of its own, which reports commits of every other
// connection and process), the next read that needs the copy brings it up to date: triggers
// (migration 0120) count the writes of each host and each image digest in rowcols_dirty, and the
// refresh reads again only the hosts and digests whose number changed. A scan writes one host, so
// the refresh reads one host. A change of more rows than a quarter of the copy builds it from
// nothing. VerifyAggregates and the tests compare the copy with the tables.

// rowColsLimit is the number of rows (groups plus image findings) above which no copy is kept.
const rowColsLimit = 6_000_000

// rowColsBroadHits is the number of search dictionary hits from which a search counts as broad
// and may build the copy. A selective search is faster through the dictionary and the indexes.
var rowColsBroadHits = 2000

// rowColsPatchShare: a refresh may read again at most one in this many rows of the copy.
var rowColsPatchShare = 4

// rowColsPatchSlack is the number of rows that a refresh may read again besides that share.
var rowColsPatchSlack = 64

// rowColsKeyedBuild lets a keyed read without a filter build the copy from nothing (the tests set it).
var rowColsKeyedBuild = false

// rowColsWideHosts is the number of hosts in a host set (subnet filter) from which a filter without a
// search text uses the copy.
var rowColsWideHosts = 20

// useRowCols switches the copy off (the tests compare both paths).
var useRowCols = true

// rowColsReads counts the reads the copy answered (groupScan, imageRows and key classes): the tests check that it was used.
var rowColsReads atomic.Int64

// rowColsPatches and rowColsBuilds count the refreshes that read only changed hosts and digests, and the builds from nothing.
var rowColsPatches, rowColsBuilds atomic.Int64

// rowColsFail makes the build and the scope read of the copy fail (the tests check that the tables answer then).
var rowColsFail atomic.Bool

// rowColsPatchFail makes a refresh of changed hosts fail (the tests check that the tables answer then).
var rowColsPatchFail atomic.Bool

// colsProf is the part of a row that the severity, vector and impact filters read.
type colsProf struct{ sev, vec, imp string }

// colsDirtyKey names a host (kind "g", rows of finding_groups) or an image digest (kind "i", rows of
// image_findings) in rowcols_dirty.
type colsDirtyKey [2]string

type rowCols struct {
	dv    int64                  // data_version the copy was built at
	dirty map[colsDirtyKey]int64 // rowcols_dirty as the copy saw it (nil: no refresh by hosts is possible)

	vulns, ivulns, hosts, digests, seen, gpkgs []string
	hostID                                     map[string]int32
	profs                                      []colsProf // the severity, vector and impact texts of the rows

	gV, gH []int32
	gSt    []uint32 // state as groupScan packs it, without the parked bit
	gSeen  []int32  // first_seen, an index into seen
	gCls   []int32
	gProf  []uint16 // an index into profs
	gPkg   []int32  // package of the representative row, an index into gpkgs
	gText  []string // lowercase texts of a class, separated by NUL

	iV, iD []int32
	iSt    []uint16
	iCls   []int32
	iProf  []uint16
	iText  []string
	// what the keyed sorts read of an image finding: its status (an index into statuses), the rank of its
	// maintainer VEX status, package and installed version (indexes into pkgs and insts), and its row id
	iStat       []uint16
	iVex        []uint8
	iPkg, iInst []int32
	iRowid      []int64
	statuses    []string
	pkgs, insts []string

	bld   *colsDicts // the lookup maps of the dictionaries, used by a refresh only (under the build lock)
	base  int        // dictionary entries at the build
	extra int        // dictionary entries that refreshes added since

	bad bool // the profile dictionary overflowed

	memo *colsMemo
}

// colsMemo is the last match of a search text against the text classes.
type colsMemo struct {
	mu   sync.Mutex
	q    string
	g, i []bool
	ok   bool
}

// colsDicts are the lookup maps of the dictionaries of a copy. A refresh of changed hosts adds its
// new texts to the same dictionaries, so the numbers in the rows that it keeps stay valid.
type colsDicts struct {
	vid, sid, gcid, gpid            map[string]int32
	ivid, did, icid, stid, pid, iid map[string]int32
	prof                            map[string]uint16
}

func newColsDicts() *colsDicts {
	return &colsDicts{vid: map[string]int32{}, sid: map[string]int32{}, gcid: map[string]int32{}, gpid: map[string]int32{}, ivid: map[string]int32{},
		did: map[string]int32{}, icid: map[string]int32{}, stid: map[string]int32{}, pid: map[string]int32{}, iid: map[string]int32{},
		prof: map[string]uint16{}}
}

// rowColsHolder is the shared slot of one database file.
type rowColsHolder struct {
	build  sync.Mutex // serializes the builds
	mu     sync.Mutex // guards the fields below
	dvdb   *sql.DB    // a connection of its own that only reads data_version
	cur    *rowCols
	vm     map[string]*vulnMapMemo // the package vulnerability map by scope (packages.go)
	feed   *feedMemo               // the KEV and EPSS values of the CVEs asked for (feedmemo.go)
	dvm    map[string]dvEntry      // results of reads of stored tables by key, valid at one data version (dvmemo.go)
	dvTick int64                   // the clock of the uses of dvm
	la     map[string]*laEntry     // the host side of the kept aggregations of searches by key (vulnlive_kept.go)
	mvs    *mvSchema               // the tracked tables (memover.go)
	snap   *mvSnap                 // the write counters at one data version (memover.go)
	bad    bool                    // the version probe cannot be opened: no copy
}

var rowColsHolders sync.Map // database path -> *rowColsHolder

func (s *Store) rowColsHolder() *rowColsHolder {
	if v, ok := rowColsHolders.Load(s.path); ok {
		if h, ok := v.(*rowColsHolder); ok {
			return h
		}
	}
	v, _ := rowColsHolders.LoadOrStore(s.path, &rowColsHolder{})
	if h, ok := v.(*rowColsHolder); ok {
		return h
	}
	// the map only ever holds *rowColsHolder; a private holder keeps the caller working if that ever breaks
	return &rowColsHolder{}
}

// state returns the current copy and the data version now (h.mu is taken here).
func (h *rowColsHolder) state(ctx context.Context, path string) (cur *rowCols, dv int64, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	dv, ok = h.dataVersion(ctx, path)
	return h.cur, dv, ok
}

// dataVersion reads PRAGMA data_version on the probe connection (h.mu is held).
func (h *rowColsHolder) dataVersion(ctx context.Context, path string) (int64, bool) {
	if h.bad {
		return 0, false
	}
	if h.dvdb == nil {
		q := url.Values{}
		q.Set("mode", "ro")
		q.Add("_pragma", "busy_timeout(5000)")
		db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
		if err != nil {
			h.bad = true
			return 0, false
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		h.dvdb = db
	}
	var v int64
	if err := h.dvdb.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&v); err != nil {
		return 0, false
	}
	return v, true
}

// closeRowCols drops the copy and the probe of the database file (Close of the store).
func closeRowCols(path string) {
	if v, ok := rowColsHolders.LoadAndDelete(path); ok {
		h, ok := v.(*rowColsHolder)
		if !ok {
			return
		}
		h.build.Lock()
		h.mu.Lock()
		if h.dvdb != nil {
			_ = h.dvdb.Close()
		}
		h.cur, h.vm, h.feed, h.dvm, h.mvs, h.snap, h.la = nil, nil, nil, nil, nil, nil, nil
		h.mu.Unlock()
		h.build.Unlock()
	}
}

// asciiLower folds ASCII letters only, like the LIKE operator of SQLite.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// colsQuery is the search text of f as the LIKE pattern sees it (cut at maxQueryRunes), folded.
// ok is false for a text the copy does not match like LIKE does (a control character, which
// could span two texts of a class, or an invalid UTF-8 text).
func colsQuery(query string) (q string, ok bool) {
	if r := []rune(query); len(r) > maxQueryRunes {
		query = string(r[:maxQueryRunes])
	}
	if query == "" || !utf8.ValidString(query) {
		return "", false
	}
	for i := 0; i < len(query); i++ {
		if query[i] < 0x20 || query[i] == 0x7f {
			return "", false
		}
	}
	return asciiLower(query), true
}

// colsShape reports whether the copy answers the row filters of f: a search text or a host set of
// many hosts (the subnet filter), with a scope, severity, vector, impact, the remote filter and the fix
// and parking conditions besides. A severity, vector or impact filter alone is read faster through the
// stored counts and the indexes, and a few hosts are read by their index.
func colsShape(f CombinedFilter) bool {
	if !useRowCols || f.Host != "" || f.CVE != "" || f.scope.host != "" {
		return false
	}
	return f.Query != "" || (f.Hosts != nil && len(f.Hosts) >= rowColsWideHosts)
}

// colsFor returns the copy for f when it applies: the filter has the shape, and the copy is current,
// or it is brought up to date by reading the changed hosts, or the filter is broad enough to build
// it. nil: read the tables.
func (s *Store) colsFor(ctx context.Context, f CombinedFilter) *rowCols {
	if !colsShape(f) {
		return nil
	}
	return s.colsGet(ctx, f, true)
}

// colsForKeyed is colsFor for the key class reads of the keyed sorts, which also run without a filter. A
// read without a filter does not build the copy from nothing: it uses the copy when that is current or
// can be brought up to date by the changed hosts (the stored class cells answer it well enough).
func (s *Store) colsForKeyed(ctx context.Context, f CombinedFilter) *rowCols {
	if colsShape(f) {
		return s.colsGet(ctx, f, true)
	}
	if !useRowCols || f.Host != "" || f.CVE != "" || f.scope.host != "" {
		return nil
	}
	return s.colsGet(ctx, f, rowColsKeyedBuild)
}

// colsGet is the work of colsFor; build says whether the copy may be built from nothing.
func (s *Store) colsGet(ctx context.Context, f CombinedFilter, build bool) *rowCols {
	if s.txq != nil {
		return nil
	}
	if f.Query != "" {
		if _, ok := colsQuery(f.Query); !ok {
			return nil
		}
	}
	h := s.rowColsHolder()
	cur, dv, ok := h.state(ctx, s.path)
	if !ok {
		return nil
	}
	if cur != nil && cur.dv == dv {
		return cur
	}
	broad := -1 // not asked yet
	wide := func() bool {
		if !build {
			return false
		}
		if broad < 0 {
			broad = 0
			if s.broadFilter(ctx, f) {
				broad = 1
			}
		}
		return broad == 1
	}
	if cur == nil && !wide() {
		return nil
	}
	// The refresh runs on its own context and goroutine: a request that leaves (its deadline passed, or the
	// browser went away) stops waiting, but the refresh goes on and the next request finds the copy. A build
	// on a cold database needs more than a request may take; run under the request, it would be cut off
	// every time and never finish.
	bctx, bcancel := context.WithTimeout(context.WithoutCancel(ctx), rowColsBuildMax)
	resc := make(chan *rowCols, 1)
	go func() {
		defer bcancel()
		resc <- s.colsRefresh(bctx, h, wide)
	}()
	select {
	case c := <-resc:
		return c
	case <-ctx.Done():
		return nil
	}
}

// rowColsBuildMax is the time limit of one refresh of the copy.
const rowColsBuildMax = 10 * time.Minute

// colsRefresh brings the copy up to date (one refresh at a time: the others wait for it and use its copy).
func (s *Store) colsRefresh(ctx context.Context, h *rowColsHolder, wide func() bool) *rowCols {
	h.build.Lock()
	defer h.build.Unlock()
	cur, dv, ok := h.state(ctx, s.path)
	if !ok {
		return nil
	}
	if cur != nil && cur.dv == dv {
		return cur
	}
	dirty, err := readColsDirty(ctx, s.db)
	if err != nil {
		dirty = nil // no table of marks: the copy is built from nothing each time
	}
	if cur != nil && dirty != nil && cur.dirty != nil {
		c, err := s.patchRowCols(ctx, cur, dv, dirty)
		if err != nil { // the copy may be half changed: drop it, the tables answer
			h.mu.Lock()
			h.cur = nil
			h.mu.Unlock()
			return nil
		}
		if c != nil {
			rowColsPatches.Add(1)
			h.mu.Lock()
			h.cur = c
			h.mu.Unlock()
			return c
		}
	}
	if !wide() {
		return nil
	}
	c, err := buildRowCols(ctx, s.db, dv, dirty, true)
	if err != nil || c == nil {
		return nil
	}
	rowColsBuilds.Add(1)
	h.mu.Lock()
	h.cur = c
	h.mu.Unlock()
	return c
}

// broadFilter reports whether a read with the filter may build the copy: the search dictionary has many
// hits for the text (always for a text too short for the dictionary: it is matched by LIKE over all rows),
// or there is no text (a host set of many hosts, see colsShape).
func (s *Store) broadFilter(ctx context.Context, f CombinedFilter) bool {
	if f.Query == "" {
		return true
	}
	phrase := searchPhrase(f.Query)
	if phrase == "" {
		return true
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM vuln_search WHERE vuln_search MATCH ?1 LIMIT `+itoa(rowColsBroadHits)+`)`, phrase).Scan(&n); err != nil {
		return false
	}
	return n >= rowColsBroadHits
}

// WarmRowCols builds the copy of the findings when the database is not too large for it, for the start
// of the server: the first search then finds it ready. An error is not fatal: a search builds it later.
func (s *Store) WarmRowCols(ctx context.Context) error {
	if !useRowCols || s.txq != nil {
		return nil
	}
	h := s.rowColsHolder()
	h.build.Lock()
	defer h.build.Unlock()
	cur, dv, ok := h.state(ctx, s.path)
	if !ok || (cur != nil && cur.dv == dv) {
		return nil
	}
	dirty, err := readColsDirty(ctx, s.db)
	if err != nil {
		dirty = nil
	}
	c, err := buildRowCols(ctx, s.db, dv, dirty, true)
	if err != nil || c == nil {
		return err
	}
	rowColsBuilds.Add(1)
	h.mu.Lock()
	h.cur = c
	h.mu.Unlock()
	return nil
}

// readColsDirty reads the marks of rowcols_dirty.
func readColsDirty(ctx context.Context, q querier) (map[colsDirtyKey]int64, error) {
	rows, err := q.QueryContext(ctx, `SELECT kind,key,ver FROM rowcols_dirty`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[colsDirtyKey]int64{}
	for rows.Next() {
		var k colsDirtyKey
		var v int64
		if err := rows.Scan(&k[0], &k[1], &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// buildRowCols reads the two tables into a copy through q. dv is the data_version and dirty the marks
// of rowcols_dirty, both read before the build.
// With parallel the tables are read at the same time (a transaction serves one query at a time: no).
func buildRowCols(ctx context.Context, q querier, dv int64, dirty map[colsDirtyKey]int64, parallel bool) (*rowCols, error) {
	if rowColsFail.Load() {
		return nil, errors.New("row columns: forced failure")
	}
	var ng, ni int
	if err := q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM finding_groups),(SELECT COUNT(*) FROM image_findings)`).Scan(&ng, &ni); err != nil {
		return nil, err
	}
	if ng+ni > rowColsLimit {
		return nil, nil //nolint:nilnil // too large for a copy: nil means "no copy, read with SQL" (see the callers)
	}
	c := &rowCols{dv: dv, dirty: dirty, hostID: map[string]int32{}, bld: newColsDicts(), memo: &colsMemo{}}
	var gerr error
	if parallel {
		// the two reads share the profile dictionary: the groups are read with their own and the profiles
		// are merged afterwards through a second dictionary of the image side
		done := make(chan struct{})
		var ic rowCols
		ic.bld = newColsDicts()
		go func() {
			defer close(done)
			gerr = c.loadGroups(ctx, q, "", nil, ng)
		}()
		ierr := ic.loadImages(ctx, q, "", nil, ni)
		<-done
		if gerr != nil || ierr != nil {
			return nil, errors.Join(gerr, ierr)
		}
		c.adoptImages(&ic)
	} else {
		if err := c.loadGroups(ctx, q, "", nil, ng); err != nil {
			return nil, err
		}
		if err := c.loadImages(ctx, q, "", nil, ni); err != nil {
			return nil, err
		}
	}
	if c.bad {
		return nil, errors.New("row columns: too many profiles")
	}
	c.base = len(c.vulns) + len(c.ivulns) + len(c.gText) + len(c.iText)
	return c, nil
}

// adoptImages takes the image columns that ic read (with dictionaries of its own for the profiles) into c.
func (c *rowCols) adoptImages(ic *rowCols) {
	// profiles: the image side numbers them from 0; map them into the dictionary of c
	remap := make([]uint16, len(ic.profs))
	for i, p := range ic.profs {
		remap[i] = c.profOf(p.sev, p.vec, p.imp)
	}
	for i, p := range ic.iProf {
		ic.iProf[i] = remap[p]
	}
	c.ivulns, c.digests, c.iV, c.iD, c.iSt, c.iCls, c.iProf, c.iText = ic.ivulns, ic.digests, ic.iV, ic.iD, ic.iSt, ic.iCls, ic.iProf, ic.iText
	c.iStat, c.iVex, c.iPkg, c.iInst, c.iRowid = ic.iStat, ic.iVex, ic.iPkg, ic.iInst, ic.iRowid
	c.statuses, c.pkgs, c.insts = ic.statuses, ic.pkgs, ic.insts
	d, id := c.bld, ic.bld
	d.ivid, d.did, d.icid, d.stid, d.pid, d.iid = id.ivid, id.did, id.icid, id.stid, id.pid, id.iid
}

// profOf returns the number of a severity, vector and impact text triple (adding it).
func (c *rowCols) profOf(sev, vec, imp string) uint16 {
	return c.profKey([]byte(sev + "\x00" + vec + "\x00" + imp))
}

// profKey returns the number of the profile with the key "severity NUL vector NUL impact" (adding it).
func (c *rowCols) profKey(key []byte) uint16 {
	if i, ok := c.bld.prof[string(key)]; ok { // no allocation for a known key
		return i
	}
	parts := strings.SplitN(string(key), "\x00", 3)
	for len(parts) < 3 {
		parts = append(parts, "")
	}
	i := uint16(len(c.profs)) // #nosec G115 -- checked below
	if len(c.profs) >= 65535 {
		c.bad = true
		return 0
	}
	c.profs = append(c.profs, colsProf{parts[0], parts[1], parts[2]})
	c.bld.prof[string(key)] = i
	return i
}

// colsDict returns the index of b in the dictionary (m, list), adding it when it is new. One copy of
// the text serves the map and the list.
func colsDict(m map[string]int32, list *[]string, b []byte) int32 {
	if i, ok := m[string(b)]; ok { // no allocation for a known key
		return i
	}
	i := int32(len(*list)) // #nosec G115 -- bounded by the rows
	str := string(b)
	m[str] = i
	*list = append(*list, str)
	return i
}

// allocGroupCols starts empty group columns with room for hint rows.
func (c *rowCols) allocGroupCols(hint int) {
	c.gV, c.gH, c.gSt, c.gSeen, c.gCls, c.gProf = make([]int32, 0, hint), make([]int32, 0, hint), make([]uint32, 0, hint), make([]int32, 0, hint), make([]int32, 0, hint), make([]uint16, 0, hint)
	c.gPkg = make([]int32, 0, hint)
}

// loadGroups reads finding_groups rows (where: a condition on g, with args) and appends them to the group columns.
func (c *rowCols) loadGroups(ctx context.Context, q querier, where string, args []any, hint int) error {
	if where == "" {
		c.allocGroupCols(hint)
	}
	rows, err := q.QueryContext(ctx, `SELECT g.vuln_id,g.host,g.tier_rank|(g.sevrank<<2)|(g.hasfix<<5)|(g.remote_unauth<<6)|
 ((CASE WHEN g.hasfix=0 THEN 0 WHEN g.ecosystem='deb' THEN 1 ELSE 3 END)<<7)|((g.attack_vector='unknown')<<9)|((g.impact='unknown')<<10)|((g.ecosystem='deb')<<11)|(g.impact_rank<<13),
 g.first_seen,g.title,g.binaries,g.source_name,g.severity,g.attack_vector,g.impact,g.pkg FROM finding_groups g`+where, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	d := c.bld
	var key, pk []byte
	var vb, hb, fb, tb, bb, nb, sb, ab, ib, pb sql.RawBytes
	var st int64
	for rows.Next() {
		if err := rows.Scan(&vb, &hb, &st, &fb, &tb, &bb, &nb, &sb, &ab, &ib, &pb); err != nil {
			return err
		}
		v := colsDict(d.vid, &c.vulns, vb)
		h, ok := c.hostID[string(hb)]
		if !ok {
			h = int32(len(c.hosts)) // #nosec G115 -- bounded by the hosts
			c.hostID[string(hb)] = h
			c.hosts = append(c.hosts, string(hb))
		}
		key = appendLowerClass(key[:0], vb, tb, bb, nb)
		cl := colsDict(d.gcid, &c.gText, key)
		pk = append(append(append(append(append(pk[:0], sb...), 0), ab...), 0), ib...)
		pr := c.profKey(pk)
		c.gV, c.gH, c.gSt = append(c.gV, v), append(c.gH, h), append(c.gSt, uint32(st)) // #nosec G115 -- 16 bits
		c.gSeen, c.gCls, c.gProf = append(c.gSeen, colsDict(d.sid, &c.seen, fb)), append(c.gCls, cl), append(c.gProf, pr)
		c.gPkg = append(c.gPkg, colsDict(d.gpid, &c.gpkgs, pb))
	}
	return rows.Err()
}

// loadImages reads image_findings rows (where: a condition on i, with args) and appends them to the image columns.
func (c *rowCols) loadImages(ctx context.Context, q querier, where string, args []any, hint int) error {
	if where == "" {
		c.iV, c.iD, c.iSt, c.iCls, c.iProf = make([]int32, 0, hint), make([]int32, 0, hint), make([]uint16, 0, hint), make([]int32, 0, hint), make([]uint16, 0, hint)
		c.iStat, c.iVex, c.iPkg, c.iInst, c.iRowid = make([]uint16, 0, hint), make([]uint8, 0, hint), make([]int32, 0, hint), make([]int32, 0, hint), make([]int64, 0, hint)
	}
	rows, err := q.QueryContext(ctx, `SELECT i.vuln_id,i.digest,i.tier_rank|(i.sevrank<<2)|((i.fixed_version<>'')<<5)|((i.attack_vector='unknown')<<6)|((i.impact='unknown')<<7)|(i.remote_unauth<<8)|(i.impact_rank<<9),
 i.title,i.pkg,i.status,i.vex_status,i.installed,i.rowid,i.severity,i.attack_vector,i.impact FROM image_findings i`+where, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	d := c.bld
	var key, pk []byte
	var vb, hb, tb, bb, sb, xb, ib, vsb, ab, imb sql.RawBytes
	var st, rid int64
	for rows.Next() {
		if err := rows.Scan(&vb, &hb, &st, &tb, &bb, &sb, &xb, &ib, &rid, &vsb, &ab, &imb); err != nil {
			return err
		}
		v := colsDict(d.ivid, &c.ivulns, vb)
		dg := colsDict(d.did, &c.digests, hb)
		key = appendLowerClass(key[:0], vb, tb, bb)
		cl := colsDict(d.icid, &c.iText, key)
		pk = append(append(append(append(append(pk[:0], vsb...), 0), ab...), 0), imb...)
		pr := c.profKey(pk)
		c.iV, c.iD, c.iSt, c.iCls, c.iProf = append(c.iV, v), append(c.iD, dg), append(c.iSt, uint16(st)), append(c.iCls, cl), append(c.iProf, pr) // #nosec G115 -- 12 bits
		c.iStat = append(c.iStat, uint16(colsDict(d.stid, &c.statuses, sb)))                                                                       // #nosec G115 -- a few statuses
		c.iVex = append(c.iVex, uint8(vexRankOfStatus(string(xb))))                                                                                // #nosec G115 -- a rank below 8
		c.iPkg, c.iInst, c.iRowid = append(c.iPkg, colsDict(d.pid, &c.pkgs, bb)), append(c.iInst, colsDict(d.iid, &c.insts, ib)), append(c.iRowid, rid)
	}
	return rows.Err()
}

// patchRowCols brings cur up to date with the marks in dirty: it reads again the rows of the hosts and
// digests whose mark changed and keeps all other rows. It returns nil, nil when the change is too large
// (the copy is built from nothing then).
func (s *Store) patchRowCols(ctx context.Context, cur *rowCols, dv int64, dirty map[colsDirtyKey]int64) (*rowCols, error) {
	if rowColsFail.Load() || cur.bld == nil {
		return nil, nil //nolint:nilnil // documented above: nil, nil means "build from nothing instead"
	}
	if cur.extra > 10000+cur.base/2 { // the dictionaries hold many texts that no row uses
		return nil, nil //nolint:nilnil // documented above: nil, nil means "build from nothing instead"
	}
	var hosts, digests []string
	for k, v := range dirty {
		if cur.dirty[k] == v {
			continue
		}
		if k[0] == "g" {
			hosts = append(hosts, k[1])
		} else {
			digests = append(digests, k[1])
		}
	}
	n := *cur
	n.dv, n.dirty, n.memo = dv, dirty, &colsMemo{}
	if len(hosts) == 0 && len(digests) == 0 {
		return &n, nil // a commit of other tables
	}
	if rowColsPatchFail.Load() {
		return nil, errors.New("row columns: forced failure of a refresh")
	}
	before := len(n.vulns) + len(n.ivulns) + len(n.gText) + len(n.iText)
	fail := func(err error) (*rowCols, error) {
		cur.bld = nil // the lookup maps hold texts that cur does not: no refresh builds on cur again
		if errors.Is(err, errTooMany) {
			return nil, nil //nolint:nilnil // documented above: too many changes, nil, nil means "build from nothing instead"
		}
		return nil, err
	}
	if len(hosts) > 0 {
		if err := n.patchGroups(ctx, s.db, hosts, cur); err != nil {
			return fail(err)
		}
	}
	if len(digests) > 0 {
		if err := n.patchImages(ctx, s.db, digests, cur); err != nil {
			return fail(err)
		}
	}
	if n.bad {
		return fail(errors.New("row columns: too many profiles"))
	}
	n.extra = cur.extra + len(n.vulns) + len(n.ivulns) + len(n.gText) + len(n.iText) - before
	return &n, nil
}

func tooMany(removed, total int) bool { return removed > total/rowColsPatchShare+rowColsPatchSlack }

// patchGroups replaces the group rows of the hosts (n is a copy of old; its columns are replaced, not changed).
func (n *rowCols) patchGroups(ctx context.Context, q querier, hosts []string, old *rowCols) error {
	drop := make([]bool, len(old.hosts))
	var known int
	for _, h := range hosts {
		if i, ok := old.hostID[h]; ok {
			drop[i] = true
			known++
		}
	}
	// the host numbers are shared with readers of the old copy: a new map for the new copy
	n.hostID = make(map[string]int32, len(old.hostID)+len(hosts))
	for k, v := range old.hostID {
		n.hostID[k] = v
	}
	kept := 0
	for _, h := range old.gH {
		if !drop[h] {
			kept++
		}
	}
	if tooMany(len(old.gH)-kept, len(old.gH)) {
		return errTooMany
	}
	hint := kept + 2048
	n.allocGroupCols(hint)
	for i, h := range old.gH {
		if !drop[h] {
			n.gV, n.gH, n.gSt = append(n.gV, old.gV[i]), append(n.gH, h), append(n.gSt, old.gSt[i])
			n.gSeen, n.gCls, n.gProf = append(n.gSeen, old.gSeen[i]), append(n.gCls, old.gCls[i]), append(n.gProf, old.gProf[i])
			n.gPkg = append(n.gPkg, old.gPkg[i])
		}
	}
	j, _ := json.Marshal(hosts)
	return n.loadGroups(ctx, q, ` WHERE g.host IN (SELECT value FROM json_each(?1))`, []any{string(j)}, 0)
}

// patchImages replaces the image rows of the digests.
func (n *rowCols) patchImages(ctx context.Context, q querier, digests []string, old *rowCols) error {
	drop := make([]bool, len(old.digests))
	for _, d := range digests {
		if i, ok := n.bld.did[d]; ok {
			drop[i] = true
		}
	}
	kept := 0
	for _, d := range old.iD {
		if !drop[d] {
			kept++
		}
	}
	if tooMany(len(old.iD)-kept, len(old.iD)) {
		return errTooMany
	}
	hint := kept + 4096
	n.iV, n.iD, n.iSt, n.iCls, n.iProf = make([]int32, 0, hint), make([]int32, 0, hint), make([]uint16, 0, hint), make([]int32, 0, hint), make([]uint16, 0, hint)
	n.iStat, n.iVex, n.iPkg, n.iInst, n.iRowid = make([]uint16, 0, hint), make([]uint8, 0, hint), make([]int32, 0, hint), make([]int32, 0, hint), make([]int64, 0, hint)
	for i, d := range old.iD {
		if drop[d] {
			continue
		}
		n.iV, n.iD, n.iSt, n.iCls, n.iProf = append(n.iV, old.iV[i]), append(n.iD, d), append(n.iSt, old.iSt[i]), append(n.iCls, old.iCls[i]), append(n.iProf, old.iProf[i])
		n.iStat, n.iVex, n.iPkg, n.iInst, n.iRowid = append(n.iStat, old.iStat[i]), append(n.iVex, old.iVex[i]), append(n.iPkg, old.iPkg[i]), append(n.iInst, old.iInst[i]), append(n.iRowid, old.iRowid[i])
	}
	j, _ := json.Marshal(digests)
	return n.loadImages(ctx, q, ` WHERE i.digest IN (SELECT value FROM json_each(?1))`, []any{string(j)}, 0)
}

var errTooMany = errors.New("row columns: too many changed rows")

// appendLowerClass appends the texts, folded, separated by NUL.
func appendLowerClass(dst []byte, parts ...[]byte) []byte {
	for i, p := range parts {
		if i > 0 {
			dst = append(dst, 0)
		}
		for _, ch := range p {
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			dst = append(dst, ch)
		}
	}
	return dst
}

// match returns, per text class, whether the folded search text q occurs in it (memoized for
// the last text).
func (c *rowCols) match(q string) (g, i []bool) {
	m := c.memo
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ok && m.q == q {
		return m.g, m.i
	}
	g = make([]bool, len(c.gText))
	for k, t := range c.gText {
		g[k] = strings.Contains(t, q)
	}
	i = make([]bool, len(c.iText))
	for k, t := range c.iText {
		i[k] = strings.Contains(t, q)
	}
	m.q, m.g, m.i, m.ok = q, g, i, true
	return g, i
}

// colsSel is a row filter of a request applied to the copy: nil slices pass every row.
type colsSel struct {
	gMatch, iMatch []bool // by text class: the search text occurs in it
	host           []bool // by host number: in scope and in the host set
	prof           []bool // by profile number*2 + the remote bit: severity, vector, impact and remote filters pass
}

// selFor builds the selection of f. An error is no error of the request: the tables answer then.
func (s *Store) selFor(ctx context.Context, c *rowCols, f CombinedFilter, hosts bool) (*colsSel, error) {
	if rowColsFail.Load() {
		return nil, errors.New("row columns: forced failure")
	}
	sel := &colsSel{}
	if f.Query != "" {
		q, _ := colsQuery(f.Query)
		sel.gMatch, sel.iMatch = c.match(q)
	}
	if hosts {
		var err error
		if sel.host, err = s.hostSelect(ctx, c, f); err != nil {
			return nil, err
		}
	}
	if f.Severity != "" || f.Vector != "" || f.Impact != "" || f.RemoteUnauth {
		sel.prof = make([]bool, 2*len(c.profs))
		for i, p := range c.profs {
			// the conditions of FindingFilter.where on the severity, vector and impact of the row
			ok := (f.Severity == "" || p.sev == f.Severity) &&
				(f.Vector == "" || p.vec == f.Vector || (!f.HideUnknown && f.Vector == "network" && p.vec == "unknown")) &&
				(f.Impact == "" || p.imp == f.Impact || (!f.HideUnknown && p.imp == "unknown"))
			sel.prof[2*i] = ok && (!f.RemoteUnauth || (!f.HideUnknown && p.vec == "unknown"))
			sel.prof[2*i+1] = ok
		}
	}
	return sel, nil
}

func (sel *colsSel) group(c *rowCols, i int) bool {
	return (sel.gMatch == nil || sel.gMatch[c.gCls[i]]) && (sel.host == nil || sel.host[c.gH[i]]) &&
		(sel.prof == nil || sel.prof[int(c.gProf[i])*2+int(c.gSt[i]>>stRemote&1)])
}

func (sel *colsSel) image(c *rowCols, i int) bool {
	return (sel.iMatch == nil || sel.iMatch[c.iCls[i]]) && (sel.prof == nil || sel.prof[int(c.iProf[i])*2+int(c.iSt[i]>>8&1)])
}

// hostSelect is, for a tenant scope and a host set, the set of host numbers in both (nil: every host).
func (s *Store) hostSelect(ctx context.Context, c *rowCols, f CombinedFilter) ([]bool, error) {
	sc := f.scope
	if sc.All && f.Hosts == nil {
		return nil, nil
	}
	set := make([]bool, len(c.hosts))
	if sc.Empty() {
		return set, nil
	}
	if !sc.All {
		hs, err := queryAll(ctx, s.q(), `SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(?1))`,
			func(r *sql.Rows, x *string) error { return r.Scan(x) }, sc.json())
		if err != nil {
			return nil, err
		}
		for _, h := range hs {
			if i, ok := c.hostID[h]; ok {
				set[i] = true
			}
		}
	} else {
		for i := range set {
			set[i] = true
		}
	}
	if f.Hosts != nil {
		in := make([]bool, len(c.hosts))
		for _, h := range f.Hosts {
			if i, ok := c.hostID[h]; ok {
				in[i] = set[i]
			}
		}
		set = in
	}
	return set, nil
}

// groupScanCols is groupScan answered from the copy (see groupScan for the semantics).
func (s *Store) groupScanCols(ctx context.Context, c *rowCols, f CombinedFilter) (*grpScan, error) {
	return s.groupScanColsOf(ctx, c, f, nil)
}

// groupScanColsOf is groupScanCols for the rows of some hosts: only is by host number of c (nil: every host).
func (s *Store) groupScanColsOf(ctx context.Context, c *rowCols, f CombinedFilter, only []bool) (*grpScan, error) {
	sel, err := s.selFor(ctx, c, f, true)
	if err != nil {
		return nil, err
	}
	rowColsReads.Add(1)
	cutoff := f.parkCutoff
	sc := &grpScan{vulns: c.vulns, hosts: c.hosts}
	n := 0
	if only == nil {
		for i := range c.gCls {
			if sel.group(c, i) {
				n++
			}
		}
	}
	sc.v, sc.h, sc.st = make([]int32, 0, n), make([]int32, 0, n), make([]uint32, 0, n)
	for i := range c.gCls {
		if (only != nil && !only[c.gH[i]]) || !sel.group(c, i) {
			continue
		}
		st := c.gSt[i]
		parked := uint32(0)
		if cutoff != "" && st>>stFix&1 == 0 && c.seen[c.gSeen[i]] < cutoff {
			parked = 1
		}
		switch f.Fix {
		case FixAvailable:
			if st>>stFix&1 == 0 {
				continue
			}
		case FixNone:
			if st>>stFix&1 == 1 {
				continue
			}
		case FixParked:
			if parked == 0 {
				continue
			}
		}
		sc.v, sc.h, sc.st = append(sc.v, c.gV[i]), append(sc.h, c.gH[i]), append(sc.st, st|parked<<stParked)
	}
	return sc, nil
}

// groupCountCols is the number of groups the row filters of f match (no fix filter), from the copy.
func (s *Store) groupCountCols(ctx context.Context, c *rowCols, f CombinedFilter) (int, error) {
	sel, err := s.selFor(ctx, c, f, true)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range c.gCls {
		if sel.group(c, i) {
			n++
		}
	}
	return n, nil
}

// imageRowsCols is imageRows answered from the copy (see imageRows for the semantics).
func (s *Store) imageRowsCols(ctx context.Context, c *rowCols, f CombinedFilter, mult map[string][]string) ([]imgRow, error) {
	sel, err := s.selFor(ctx, c, f, true)
	if err != nil {
		return nil, err
	}
	rowColsReads.Add(1)
	inMult := make([]bool, len(c.digests))
	for i, d := range c.digests {
		if _, ok := mult[d]; ok {
			inMult[i] = true
		}
	}
	n := 0
	for i := range c.iCls {
		if inMult[c.iD[i]] && sel.image(c, i) {
			n++
		}
	}
	// one entry for each finding: every reader adds the counts, so equal states of one CVE and
	// digest need not be merged
	rs := make([]imgRow, 0, n)
	for i := range c.iCls {
		if !inMult[c.iD[i]] || !sel.image(c, i) {
			continue
		}
		x := c.iSt[i]
		rs = append(rs, imgRow{v: c.ivulns[c.iV[i]], digest: c.digests[c.iD[i]], tier: int(x & 3), sev: int(x >> 2 & 7), hf: int(x >> 5 & 1), uv: int(x >> 6 & 1), ui: int(x >> 7 & 1),
			rem: int(x >> 8 & 1), imp: int(x >> 9 & 7), n: 1})
	}
	return rs, nil
}

// colsHash is the sum of a hash of every row, by host (groups) or digest (images): equal for two copies
// that hold the same rows in any order and with any dictionary numbers.
type colsHash map[string][2]uint64

func (c *rowCols) hashes(seed maphash.Seed) (g, im colsHash) {
	str := func(h *maphash.Hash, s string) {
		_, _ = h.WriteString(s)
		_ = h.WriteByte(0)
	}
	num := func(h *maphash.Hash, n int64) {
		var b [8]byte
		for i := range b {
			b[i] = byte(n >> (8 * i)) // #nosec G115 -- keeps the low byte on purpose
		}
		_, _ = h.Write(b[:])
	}
	var h maphash.Hash
	h.SetSeed(seed)
	g = colsHash{}
	for i := range c.gV {
		h.Reset()
		str(&h, c.vulns[c.gV[i]])
		num(&h, int64(c.gSt[i]))
		str(&h, c.seen[c.gSeen[i]])
		str(&h, c.gText[c.gCls[i]])
		str(&h, c.gpkgs[c.gPkg[i]])
		p := c.profs[c.gProf[i]]
		str(&h, p.sev)
		str(&h, p.vec)
		str(&h, p.imp)
		e := g[c.hosts[c.gH[i]]]
		g[c.hosts[c.gH[i]]] = [2]uint64{e[0] + 1, e[1] + h.Sum64()}
	}
	im = colsHash{}
	for i := range c.iV {
		h.Reset()
		str(&h, c.ivulns[c.iV[i]])
		num(&h, int64(c.iSt[i]))
		str(&h, c.iText[c.iCls[i]])
		p := c.profs[c.iProf[i]]
		str(&h, p.sev)
		str(&h, p.vec)
		str(&h, p.imp)
		str(&h, c.statuses[c.iStat[i]])
		num(&h, int64(c.iVex[i]))
		str(&h, c.pkgs[c.iPkg[i]])
		str(&h, c.insts[c.iInst[i]])
		num(&h, c.iRowid[i])
		e := im[c.digests[c.iD[i]]]
		im[c.digests[c.iD[i]]] = [2]uint64{e[0] + 1, e[1] + h.Sum64()}
	}
	return g, im
}

// verifyRowCols compares the current copy (when it is up to date) with a fresh read of the tables
// in tx, for VerifyAggregates. A copy that a later commit made stale is not compared: the next
// search brings it up to date.
func (s *Store) verifyRowCols(ctx context.Context, tx *sql.Tx, bad *[]string) error {
	h := s.rowColsHolder()
	cur, dv, ok := h.state(ctx, s.path)
	if !ok || cur == nil || cur.dv != dv {
		return nil
	}
	fresh, err := buildRowCols(ctx, tx, dv, nil, false)
	if err != nil || fresh == nil {
		return err
	}
	seed := maphash.MakeSeed()
	cg, ci := cur.hashes(seed)
	fg, fi := fresh.hashes(seed)
	if !colsHashEqual(cg, fg) || !colsHashEqual(ci, fi) {
		*bad = append(*bad, "row columns: the in-memory copy of the findings differs from the tables")
	}
	return nil
}

func colsHashEqual(a, b colsHash) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// colPred is the key of a key class on an image finding: whether the finding belongs to the class.
type colPred func(hasFix bool, status string, vexRank int64) bool

// keyedClassRows reads the first n rows of a key class on the container side from the copy: the
// findings of the digests in edges that the search text matches and the tier and fix filters pass,
// by urgency class (tier, severity, remote first, impact), each ordered by host, package, CVE,
// container and version like the SQL read, minus the rows in excl.
func (s *Store) keyedClassRows(ctx context.Context, c *rowCols, f CombinedFilter, edges map[string][]ctrRef, pred colPred, n int, excl map[pairKey]bool) ([]pageRow, error) {
	return s.classRowsCols(ctx, c, f, edges, func(i int) bool {
		return pred(c.iSt[i]>>5&1 == 1, c.statuses[c.iStat[i]], int64(c.iVex[i]))
	}, n, excl)
}

// restClassRows is keyedClassRows for a rest class of the why-now sort: the findings with the remote bit
// rem whose CVE is not in feed (on KEV or with an EPSS score).
func (s *Store) restClassRows(ctx context.Context, c *rowCols, f CombinedFilter, edges map[string][]ctrRef, feed map[string]bool, rem bool, n int, excl map[pairKey]bool) ([]pageRow, error) {
	return s.classRowsCols(ctx, c, f, edges, func(i int) bool {
		return (c.iSt[i]>>8&1 == 1) == rem && !feed[c.ivulns[c.iV[i]]]
	}, n, excl)
}

// classRowsCols is the read of keyedClassRows; in says whether row i of the copy belongs to the class.
func (s *Store) classRowsCols(ctx context.Context, c *rowCols, f CombinedFilter, edges map[string][]ctrRef, in func(i int) bool, n int, excl map[pairKey]bool) ([]pageRow, error) {
	sel, err := s.selFor(ctx, c, f, false) // the edges hold the hosts in scope
	if err != nil {
		return nil, err
	}
	rowColsReads.Add(1)
	inEdges := make([]bool, len(c.digests))
	for i, d := range c.digests {
		if _, ok := edges[d]; ok {
			inEdges[i] = true
		}
	}
	tier := -1
	if f.Priority != "" {
		tier = TierRank(f.Priority)
	}
	byClass := map[[4]int][]int32{} // urgency class (tier, severity, 1-remote, impact) -> rows of the copy
	for i := range c.iCls {
		if !inEdges[c.iD[i]] || !sel.image(c, i) {
			continue
		}
		x := c.iSt[i]
		hasFix := x>>5&1 == 1
		if (tier >= 0 && int(x&3) != tier) || (f.Fix == FixAvailable && !hasFix) || (f.Fix == FixNone && hasFix) || !in(i) {
			continue
		}
		u := [4]int{int(x & 3), int(x >> 2 & 7), 1 - int(x>>8&1), int(x >> 9 & 7)}
		byClass[u] = append(byClass[u], int32(i))
	}
	classes := make([][4]int, 0, len(byClass))
	for u := range byClass {
		classes = append(classes, u)
	}
	slices.SortFunc(classes, func(a, b [4]int) int {
		for k := range a {
			if a[k] != b[k] {
				return a[k] - b[k]
			}
		}
		return 0
	})
	var out []pageRow
	for _, u := range classes {
		m := n - len(out)
		if m <= 0 {
			break
		}
		// the first m rows of the class by host, package, CVE, container and version: a bounded heap
		// over all rows of the class (a class can hold hundreds of thousands), not a sort of all of them
		less := func(a, b classCand) bool {
			if r := cmp.Or(strings.Compare(a.host, b.host), strings.Compare(c.pkgs[c.iPkg[a.i]], c.pkgs[c.iPkg[b.i]]), strings.Compare(c.ivulns[c.iV[a.i]], c.ivulns[c.iV[b.i]]),
				strings.Compare(a.cont, b.cont), strings.Compare(c.insts[c.iInst[a.i]], c.insts[c.iInst[b.i]])); r != 0 {
				return r < 0
			}
			return c.iRowid[a.i] < c.iRowid[b.i]
		}
		top := make([]classCand, 0, min(m, len(byClass[u])))
		for _, i := range byClass[u] {
			for _, ct := range edges[c.digests[c.iD[i]]] {
				if excl[pairKey{ct.host, ct.name, c.iRowid[i]}] {
					continue
				}
				x := classCand{host: ct.host, cont: ct.name, i: i}
				switch {
				case len(top) < m:
					top = append(top, x)
					for k := len(top) - 1; k > 0 && less(top[(k-1)/2], top[k]); k = (k - 1) / 2 { // sift up: the largest at the root
						top[(k-1)/2], top[k] = top[k], top[(k-1)/2]
					}
				case less(x, top[0]):
					top[0] = x
					for k := 0; ; {
						l, big := 2*k+1, k
						if l < len(top) && less(top[big], top[l]) {
							big = l
						}
						if l+1 < len(top) && less(top[big], top[l+1]) {
							big = l + 1
						}
						if big == k {
							break
						}
						top[k], top[big] = top[big], top[k]
						k = big
					}
				}
			}
		}
		slices.SortFunc(top, func(a, b classCand) int {
			if less(a, b) {
				return -1
			}
			if less(b, a) {
				return 1
			}
			return 0
		})
		for _, t := range top {
			i := t.i
			x := c.iSt[i]
			out = append(out, pageRow{src: 1, host: t.host, cont: t.cont, ifid: c.iRowid[i], pkg: c.pkgs[c.iPkg[i]], vuln: c.ivulns[c.iV[i]], installed: c.insts[c.iInst[i]],
				tier: int(x & 3), sev: int(x >> 2 & 7), remote: x>>8&1 == 1, imp: int(x >> 9 & 7)})
		}
	}
	return out, nil
}

// openGroupsByPackageCols is the answer of OpenGroupsByPackageScoped from the copy: for each of the
// package names, the number of host finding groups of the scope that the search text matches, that have the
// package as the package of their representative row, and that no current not-affected assessment covers.
func (s *Store) openGroupsByPackageCols(ctx context.Context, c *rowCols, f CombinedFilter, names []string) (map[string]int, error) {
	sel, err := s.selFor(ctx, c, f, true)
	if err != nil {
		return nil, err
	}
	// the assessed (host, CVE) pairs: a small table
	na, err := queryAll(ctx, s.q(), currentNotAffected1, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, s.nowStr())
	if err != nil {
		return nil, err
	}
	assessed := make(map[[2]string]bool, len(na))
	for _, p := range na {
		assessed[p] = true
	}
	want := make([]bool, len(c.gpkgs))
	nameSet := make(map[string]bool, len(names))
	for _, n := range names {
		nameSet[n] = true
	}
	for i, p := range c.gpkgs {
		want[i] = nameSet[p]
	}
	rowColsReads.Add(1)
	cnt := make([]int, len(c.gpkgs))
	for i := range c.gPkg {
		if !want[c.gPkg[i]] || !sel.group(c, i) {
			continue
		}
		if len(assessed) > 0 && assessed[[2]string{c.hosts[c.gH[i]], c.vulns[c.gV[i]]}] {
			continue
		}
		cnt[c.gPkg[i]]++
	}
	out := map[string]int{}
	for i, n := range cnt {
		if n > 0 {
			out[c.gpkgs[i]] = n
		}
	}
	return out, nil
}

// keyedBatchRows reads the first n rows of a batch class of the why-now sort on the container side from the
// copy: the findings of the batch's CVEs on the digests in edges that the row filters of f pass, one row for
// each container, in the order of the sort (the key of the CVE and the remote bit, in the direction of the
// sort; then tier, severity, remote first, impact, host, package, CVE, container, version), minus excl.
func (s *Store) keyedBatchRows(ctx context.Context, c *rowCols, f CombinedFilter, edges map[string][]ctrRef, k keyClass, desc bool, n int, excl map[pairKey]bool) ([]pageRow, error) {
	sel, err := s.selFor(ctx, c, f, false) // the edges hold the hosts in scope
	if err != nil {
		return nil, err
	}
	rowColsReads.Add(1)
	inBatch := make([]bool, len(c.ivulns))
	set := make(map[string]bool, len(k.ids))
	for _, id := range k.ids {
		set[id] = true
	}
	for i, v := range c.ivulns {
		inBatch[i] = set[v]
	}
	inEdges := make([]bool, len(c.digests))
	for i, d := range c.digests {
		if _, ok := edges[d]; ok {
			inEdges[i] = true
		}
	}
	tier := -1
	if f.Priority != "" {
		tier = TierRank(f.Priority)
	}
	// the rows by their numeric order key: (key, tier, severity, remote first, impact)
	type okey [5]int64
	byKey := map[okey][]int32{}
	for i := range c.iV {
		if !inBatch[c.iV[i]] || !inEdges[c.iD[i]] || !sel.image(c, i) {
			continue
		}
		x := c.iSt[i]
		hasFix := x>>5&1 == 1
		if (tier >= 0 && int(x&3) != tier) || (f.Fix == FixAvailable && !hasFix) || (f.Fix == FixNone && hasFix) {
			continue
		}
		rem := int64(x >> 8 & 1)
		kn := k.keyOf[c.ivulns[c.iV[i]]] + 1 - rem
		key := okey{kn, int64(x & 3), int64(x >> 2 & 7), 1 - rem, int64(x >> 9 & 7)}
		byKey[key] = append(byKey[key], int32(i))
	}
	keys := make([]okey, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b okey) int {
		for j := range a {
			if a[j] != b[j] {
				if j == 0 && desc {
					return cmp.Compare(b[j], a[j])
				}
				return cmp.Compare(a[j], b[j])
			}
		}
		return 0
	})
	var out []pageRow
	for _, key := range keys {
		var rows []pageRow
		for _, i := range byKey[key] {
			x := c.iSt[i]
			for _, ct := range edges[c.digests[c.iD[i]]] {
				p := pageRow{src: 1, host: ct.host, cont: ct.name, ifid: c.iRowid[i], pkg: c.pkgs[c.iPkg[i]], vuln: c.ivulns[c.iV[i]], installed: c.insts[c.iInst[i]],
					tier: int(x & 3), sev: int(x >> 2 & 7), remote: x>>8&1 == 1, imp: int(x >> 9 & 7), kn: key[0]}
				if !excl[pairKey{p.host, p.cont, p.ifid}] {
					rows = append(rows, p)
				}
			}
		}
		slices.SortFunc(rows, func(a, b pageRow) int {
			return cmp.Or(strings.Compare(a.host, b.host), strings.Compare(a.pkg, b.pkg), strings.Compare(a.vuln, b.vuln), strings.Compare(a.cont, b.cont), strings.Compare(a.installed, b.installed))
		})
		out = append(out, rows[:min(len(rows), n-len(out))]...)
		if len(out) >= n {
			break
		}
	}
	return out, nil
}
