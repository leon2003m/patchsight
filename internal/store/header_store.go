package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// The stored header of /vulns and /fix (migration 0187, docs/SCALE.md section 38).
//
// The numbers above the tables of the default view (no filter) take 100 to 200 ms to make: the exception
// rows (assessments, kernel builds, orphans, third-party packages), the act-now host count and the funnel.
// They are stored for each scope (all hosts, or one set of tenants) in header_store and read back while they
// are fresh. A row is fresh while
//
//   - the counters of its tenants in header_gen are the same as when it was made. refreshRollups counts the
//     tenant of every host it refreshes in the transaction of the write: that is the dirty flag of the tenant.
//     A write that touches only another tenant does not change the row;
//   - the counters of the host table and of the KEV and EPSS feeds in memo_ver are the same (a host that is new,
//     gone or moved, a feed write);
//   - the configuration (rollupSig and the VEX switch) is the same;
//   - the clock is before until: the first time an assessment expires, a rollup turns by the clock, or (with
//     the real clock) the park cutoff of the views moves by one step.
//
// A page that finds no fresh row computes the numbers as before and asks for a build in the background (once
// for each scope at a time). The build runs the same computation with the store off, and writes the row in a
// transaction of the writer that checks the state again. So the row is never made from two states.
// A request with any filter, a page without the whole scope, or a store that is switched off takes the
// computation as before.

// useHeaderStore switches the read of the stored header off (the tests compare both ways).
var useHeaderStore = true

// hdrBody is what a row holds: the headline, the CVE and finding counts, the feed flags and the funnel with
// its default lists.
type hdrBody struct {
	ActNow    ActNowCounts
	CVEs      int
	Findings  int
	KEV, EPSS bool
	Funnel    Funnel
	// key and stamp name the row it was read from (not stored): the kept exception rows are valid for this row only
	key, stamp string
	// kept is the kept exception pass of the row (nil: none, e.g. the findings view); st holds its lock
	kept *hdrExc
	st   *hdrState
}

// ovCopy returns the kept overlay of the exception CVEs as copies the caller may change (nil: not made yet).
func (hb *hdrBody) ovCopy() map[string]*cveAgg {
	if hb == nil || hb.kept == nil {
		return nil
	}
	hb.st.mu.Lock()
	defer hb.st.mu.Unlock()
	if hb.kept.ov == nil {
		return nil
	}
	out := make(map[string]*cveAgg, len(hb.kept.ov))
	for id, a := range hb.kept.ov {
		c := *a
		out[id] = &c
	}
	return out
}

// ovPut keeps the overlay res of the exception CVEs (a copy: the caller changes its own).
func (hb *hdrBody) ovPut(res map[string]*cveAgg) {
	if hb == nil || hb.kept == nil {
		return
	}
	cp := make(map[string]*cveAgg, len(res))
	for id, a := range res {
		c := *a
		cp[id] = &c
	}
	hb.st.mu.Lock()
	hb.kept.ov = cp
	hb.st.mu.Unlock()
}

// hdrExc is the kept result of the exception pass of the CVE view for one row of header_store: the page counts
// (CombinedList without rows), the exception rows and the filter as listCombinedPage prepared it. It is made by
// the first request that reads the row and is only read afterwards.
type hdrExc struct {
	stamp string
	comb  CombinedList
	exc   []excRow
	f     CombinedFilter
	// ov is the overlay of the exception CVEs over the stored aggregates (pageAggs), made by the first page
	// that needs it; the pages of one state of the inputs differ only in sort and offset, not in the overlay
	ov map[string]*cveAgg
}

// hdrExcKeep bounds the kept exception passes (one for each scope; each holds one row for every exception group).
const hdrExcKeep = 4

// hdrState is shared by a writer store, its read pool and the copies of both.
type hdrState struct {
	mu       sync.Mutex
	building map[string]bool
	wg       sync.WaitGroup
	exc      map[string]*hdrExc
	excOrder []string // the keys in the order of use, the oldest first
}

// excFor returns the kept exception pass of the row hb was read from, if there is one.
func (h *hdrState) excFor(hb *hdrBody) *hdrExc {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.exc[hb.key]; e != nil && e.stamp == hb.stamp {
		return e
	}
	return nil
}

func (h *hdrState) keepExc(hb *hdrBody, e *hdrExc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exc == nil {
		h.exc = map[string]*hdrExc{}
	}
	e.stamp = hb.stamp
	h.exc[hb.key] = e
	h.excOrder = append(slices.DeleteFunc(h.excOrder, func(k string) bool { return k == hb.key }), hb.key)
	for len(h.excOrder) > hdrExcKeep {
		delete(h.exc, h.excOrder[0])
		h.excOrder = h.excOrder[1:]
	}
}

func newHdrState() *hdrState { return &hdrState{building: map[string]bool{}} }

// SetHeaderStore switches the background build of the stored header on (the program does at start). The read
// of a fresh row needs no switch.
func (s *Store) SetHeaderStore(on bool) {
	s.hdrOn = on
	if s.reader != nil {
		s.reader.hdrOn = on
	}
}

// hdrWriter is the store that writes the rows: the writer of a read pool, else the store itself.
func (s *Store) hdrWriter() *Store {
	if s.hdrW != nil {
		return s.hdrW
	}
	return s
}

// hdrScope returns the key of a scope and the names of its counters in header_gen. ok=false: the scope has no
// stored header (it is narrowed to one host, empty, or names the empty tenant).
func hdrScope(sc Scope) (key string, names []string, ok bool) {
	switch {
	case sc.host != "":
		return "", nil, false
	case sc.All:
		return "*", []string{"*"}, true
	case len(sc.Tenants) == 0:
		return "", nil, false
	}
	ts := slices.Clone(sc.Tenants)
	slices.Sort(ts)
	ts = slices.Compact(ts)
	if slices.Contains(ts, "") {
		return "", nil, false
	}
	return "t:" + strings.Join(ts, "\x1f"), ts, true
}

// hdrDefault reports that f is the default view: the numbers above the tables do not depend on the sort.
func hdrDefault(f CombinedFilter) bool {
	return f.Host == "" && f.Severity == "" && f.Vector == "" && f.Impact == "" && !f.RemoteUnauth && f.Query == "" &&
		!f.HideUnknown && f.Hosts == nil && f.Kernel == "" && f.Orphan == "" && f.ThirdParty == "" && !f.InHostKernel &&
		f.Location == "" && f.Priority == "" && f.Fix == "" && f.CVE == "" && f.Park
}

// hdrFP is the state of the inputs of the row of a scope.
func (s *Store) hdrFP(ctx context.Context, names []string) (string, error) {
	nj := jsonNames(names)
	gens, err := queryAll(ctx, s.q(), `SELECT tenant,gen FROM header_gen WHERE tenant IN (SELECT value FROM json_each(?1)) ORDER BY tenant`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, nj)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, g := range gens {
		b.WriteString(g[0] + "=" + g[1] + ";")
	}
	vers, err := queryAll(ctx, s.q(), `SELECT key,ver FROM memo_ver WHERE kind='t' AND key IN ('hosts','kev','epss') ORDER BY key`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		return "", err
	}
	for _, v := range vers {
		b.WriteString(v[0] + "=" + v[1] + ";")
	}
	b.WriteString(s.rollupSig())
	b.WriteString(" vex=")
	if s.vexOn {
		b.WriteString("1")
	}
	return b.String(), nil
}

// hdrUntil is the time at which the clock alone changes the numbers of the scope: the first expiry of an
// assessment, the first rollup that turns, and the next step of the park cutoff of the views (the real clock).
func (s *Store) hdrUntil(ctx context.Context, sc Scope) (time.Time, error) {
	now := s.now().UTC()
	until := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	take := func(t time.Time) {
		if t.Before(until) {
			until = t
		}
	}
	var rv sql.NullString
	if err := s.q().QueryRowContext(ctx, `SELECT MIN(r.valid_until) FROM host_rollup r WHERE r.valid_until<>'' AND `+hostScopeSQL("r.host", "?1"), sc.json()).Scan(&rv); err != nil {
		return until, err
	}
	if rv.Valid && rv.String != "" {
		t, err := time.Parse(time.RFC3339Nano, rv.String)
		if err != nil {
			return until, err
		}
		take(t)
	}
	var av sql.NullString
	if err := s.q().QueryRowContext(ctx, `SELECT MIN(a.expires_at) FROM assessments a WHERE a.expires_at>?1 AND `+hostScopeSQL("a.host", "?2"), s.nowStr(), sc.json()).Scan(&av); err != nil {
		return until, err
	}
	if av.Valid && av.String != "" {
		t, err := time.Parse(expiryLayout, av.String)
		if err != nil {
			return until, err
		}
		take(t)
	}
	if s.parkDays > 0 && !s.fakeClock {
		take(now.Truncate(parkKeepStep).Add(parkKeepStep))
	}
	return until, nil
}

// loadHeader returns the stored header of the scope when the row is fresh, else nil (and asks for a build).
func (s *Store) loadHeader(ctx context.Context, sc Scope) *hdrBody {
	if !useHeaderStore || s.txq != nil || s.hdr == nil {
		return nil
	}
	key, names, ok := hdrScope(sc)
	if !ok {
		return nil
	}
	var fp, until, body, built string
	err := s.db.QueryRowContext(ctx, `SELECT fp,until,body,built_at FROM header_store WHERE scope=?1`, key).Scan(&fp, &until, &body, &built)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.kickHeader(sc)
		}
		return nil
	}
	cur, err := s.hdrFP(ctx, names)
	if err != nil || cur != fp {
		if err == nil {
			s.kickHeader(sc)
		}
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, until); err != nil || !s.now().UTC().Before(t) {
		s.kickHeader(sc)
		return nil
	}
	var hb hdrBody
	if json.Unmarshal([]byte(body), &hb) != nil {
		return nil
	}
	hb.key, hb.stamp = key, built+"|"+fp
	return &hb
}

// HeaderStoreFresh reports whether the scope has a fresh stored header (tests, diagnostics).
func (s *Store) HeaderStoreFresh(ctx context.Context, sc Scope) bool {
	saved := s.hdrOn
	s.hdrOn = false // no build from this check
	defer func() { s.hdrOn = saved }()
	return s.loadHeader(ctx, sc) != nil
}

// kickHeader starts the build of the row of a scope in the background (once at a time for each scope).
func (s *Store) kickHeader(sc Scope) {
	if !s.hdrOn || s.hdr == nil {
		return
	}
	key, _, ok := hdrScope(sc)
	if !ok {
		return
	}
	h := s.hdr
	h.mu.Lock()
	if h.building[key] {
		h.mu.Unlock()
		return
	}
	h.building[key] = true
	h.wg.Add(1)
	h.mu.Unlock()
	go func() {
		defer func() {
			h.mu.Lock()
			delete(h.building, key)
			h.mu.Unlock()
			h.wg.Done()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), DBJobTimeout())
		defer cancel()
		_ = s.BuildHeader(ctx, sc) // a failed or raced build leaves no row: the pages compute the numbers
	}()
}

// WaitHeaderBuilds waits until the background builds of the stored header are done (Close and the tests).
func (s *Store) WaitHeaderBuilds() {
	if s.hdr != nil {
		s.hdr.wg.Wait()
	}
}

// BuildHeader makes the row of the scope with the computation of the page and writes it, unless a write
// changed the inputs meanwhile (then it writes nothing and returns nil).
func (s *Store) BuildHeader(ctx context.Context, sc Scope) error {
	key, names, ok := hdrScope(sc)
	if !ok {
		return nil
	}
	fp, err := s.hdrFP(ctx, names)
	if err != nil {
		return err
	}
	until, err := s.hdrUntil(ctx, sc)
	if err != nil {
		return err
	}
	if !s.now().UTC().Before(until) {
		return nil // a rollup is past its time: it is rewritten first
	}
	gl, _, err := s.listVulns(ctx, sc, CombinedFilter{Park: true}, true, CVESpec{Limit: 1, noHdr: true})
	if err != nil {
		return err
	}
	body, err := json.Marshal(hdrBody{ActNow: gl.ActNow, CVEs: gl.CVEs, Findings: gl.Findings, KEV: gl.KEVData, EPSS: gl.EPSSData, Funnel: gl.Funnel})
	if err != nil {
		return err
	}
	return s.hdrWriter().writeHeader(ctx, key, names, fp, until, string(body), s.hdrSigOf())
}

// hdrSigOf is the configuration of the building store; the writer checks that it is its own.
func (s *Store) hdrSigOf() string { return s.rollupSig() }

func (w *Store) writeHeader(ctx context.Context, key string, names []string, fp string, until time.Time, body, sig string) error {
	if sig != w.rollupSig() {
		return nil
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	st := *w
	st.txq = tx
	cur, err := st.hdrFP(ctx, names)
	if err != nil {
		return err
	}
	if cur != fp {
		return nil // a write came in while the numbers were made
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO header_store(scope,fp,until,body,built_at) VALUES (?1,?2,?3,?4,?5)
ON CONFLICT(scope) DO UPDATE SET fp=?2, until=?3, body=?4, built_at=?5`, key, fp, until.UTC().Format(time.RFC3339Nano), body, w.ts()); err != nil {
		return err
	}
	return tx.Commit()
}

// bumpHeaderGen counts the tenants of hosts (nil = every host) and the all-hosts counter: the dirty flag of
// the stored header. It runs in the transaction that writes the rollups of the hosts.
func bumpHeaderGen(ctx context.Context, tx *sql.Tx, hosts []string) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO header_gen(tenant,gen) VALUES ('*',1) ON CONFLICT(tenant) DO UPDATE SET gen=gen+1`); err != nil {
		return err
	}
	if hosts == nil {
		_, err := tx.ExecContext(ctx, `INSERT INTO header_gen(tenant,gen) SELECT DISTINCT COALESCE(tenant_id,''),1 FROM hosts WHERE true
ON CONFLICT(tenant) DO UPDATE SET gen=gen+1`)
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO header_gen(tenant,gen) SELECT DISTINCT COALESCE(tenant_id,''),1 FROM hosts WHERE name IN (SELECT value FROM json_each(?1))
ON CONFLICT(tenant) DO UPDATE SET gen=gen+1`, jsonNames(hosts))
	return err
}

// funnelFor returns the funnel of the request from the stored one: the counts as they are, the lists as the
// pages ask for them. ok=false: a page the stored lists cannot give (the caller computes the funnel).
func (hb *hdrBody) funnelFor(pg FunnelPages) (Funnel, bool) {
	f := hb.Funnel
	f.units = nil
	switch p := pg.Updates; {
	case p.NoList:
		f.Updates, f.Truncated = nil, false
	case p.Limit <= 0:
	case !f.Truncated:
		f.Updates, f.Truncated = pageUpdates(f.Updates, p), false
	case !unitKeySort(p.Sort) && p.Offset+p.Limit <= len(f.Updates):
		f.Updates, f.Truncated = cutPage(f.Updates, p), false
	default:
		return Funnel{}, false
	}
	switch p := pg.Images; {
	case p.NoList:
		f.Images, f.ImagesTruncated = nil, false
	case p.Limit <= 0:
	case !f.ImagesTruncated:
		f.Images, f.ImagesTruncated = pageImages(f.Images, p), false
	default:
		return Funnel{}, false
	}
	return f, true
}

// unitKeySort: the sort of an update page has a key besides the urgency order.
func unitKeySort(k string) bool {
	switch k {
	case "host", "package", "installed", "fixed", "cves", "worst":
		return true
	}
	return false
}
