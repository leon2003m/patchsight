package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
)

// Image facts (migration 0049). A container finding is "image finding x
// container": the facts of a digest are stored once and every number is
// "sum over the in-scope edges (host, digest) of m x the digest's fact", where m
// is the number of containers of the host on the digest that have a scan
// reference and whose digest has a successful scan (image_scans.ok=1).
//
// Three tables are kept by additive signed deltas in the transaction that
// changes their source:
//
//	digest_counts  per digest, its findings by everything the pages filter on
//	count_rollup   the counts per scope ('*' or a tenant) and location
//	cve_agg        one row per (scope, CVE): scalar columns plus packed cells
//
// Every event builds an aggBatch of deltas (the work is O(changed rows x scopes),
// independent of the fleet) and flushes it once. Deltas commute, so the order of
// events does not matter. VerifyAggregates recomputes all of it from the rows.

// tenantScopes are the scopes a host's rows live in: '*' and its tenant.
func tenantScopes(tenant string) []string {
	if tenant == "" {
		return []string{"*"}
	}
	return []string{"*", tenant}
}

type aggKey struct{ sc, vuln string }

type cellHost struct {
	k   cellKey
	hid int64
}

// rollKey is a count_rollup row (the scope included).
type rollKey struct {
	sc                  string
	loc                 int
	severity            string
	tier, hasfix, isdeb int
	vec, imp            string
	rem                 int
}

// countKey is a digest_counts row without the digest.
type countKey struct {
	tier, sevrank int
	severity      string
	rem           int
	imp, vec      string
	hasfix        int
}

// factKey names one fact of a digest: the findings of one CVE in one cell.
type factKey struct {
	vuln string
	k    cellKey
}

// digestFacts are the findings of a digest counted two ways: per (CVE, cell) for
// cve_agg and per countKey for the rollup. Counts are signed so that the same
// type carries a difference.
type digestFacts struct {
	cells  map[factKey]int64
	counts map[countKey]int64
}

func newFacts() *digestFacts {
	return &digestFacts{cells: map[factKey]int64{}, counts: map[countKey]int64{}}
}

// diffFacts is new - old, without zero entries.
func diffFacts(old, nw *digestFacts) *digestFacts {
	d := newFacts()
	for k, n := range nw.cells {
		if v := n - old.cells[k]; v != 0 {
			d.cells[k] = v
		}
	}
	for k, n := range old.cells {
		if _, ok := nw.cells[k]; !ok {
			d.cells[k] = -n
		}
	}
	for k, n := range nw.counts {
		if v := n - old.counts[k]; v != 0 {
			d.counts[k] = v
		}
	}
	for k, n := range old.counts {
		if _, ok := nw.counts[k]; !ok {
			d.counts[k] = -n
		}
	}
	return d
}

func (f *digestFacts) empty() bool { return len(f.cells) == 0 && len(f.counts) == 0 }

// readFacts counts the image findings of the digest (whatever its scan state).
func readFacts(ctx context.Context, tx *sql.Tx, digest string) (*digestFacts, error) {
	rows, err := tx.QueryContext(ctx, `SELECT vuln_id,tier_rank,sevrank,hasfix,remote_unauth,attack_vector,impact,severity FROM image_findings WHERE digest=?1`, digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	f := newFacts()
	for rows.Next() {
		var vuln, vec, imp, sev string
		var tier, sr, hf, rem int
		if err := rows.Scan(&vuln, &tier, &sr, &hf, &rem, &vec, &imp, &sev); err != nil {
			return nil, err
		}
		f.cells[factKey{vuln, cellKey{loc: 1, tier: uint8(tier), sev: uint8(sr), kind: uint8(hf * 2), rem: uint8(rem), vec: vec, imp: imp}}]++ // #nosec G115 -- small ranks
		f.counts[countKey{tier, sr, sev, rem, imp, vec, hf}]++
	}
	return f, rows.Err()
}

// severityRankOf is the sevrank column of image_findings.
func severityRankOf(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	}
	return 4
}

// addRowFact adds sign x the fact of one image finding row to f, the same fact
// readFacts derives from the stored row (the rank columns are the Go ranks, see
// TestImageFindingsRanksMatchGo).
func addRowFact(f *digestFacts, vuln string, r imageRow, sign int64, kev int) {
	tier := slices.Index(Tiers, PriorityFix(r.severity, r.av, r.pr, r.impact, r.fixed != "", kev != 0))
	sr := severityRankOf(r.severity)
	hf := 0
	if r.fixed != "" {
		hf = 1
	}
	ck := factKey{vuln, cellKey{loc: 1, tier: uint8(tier), sev: uint8(sr), kind: uint8(hf * 2), rem: uint8(r.remote), vec: r.av, imp: r.impact}} // #nosec G115 -- small ranks
	if f.cells[ck] += sign; f.cells[ck] == 0 {
		delete(f.cells, ck)
	}
	nk := countKey{tier, sr, r.severity, r.remote, r.impact, r.av, hf}
	if f.counts[nk] += sign; f.counts[nk] == 0 {
		delete(f.counts, nk)
	}
}

// applyDigestCountsDelta adds the signed counts of d to the digest_counts rows of
// a digest and drops the rows that reach zero.
func applyDigestCountsDelta(ctx context.Context, tx *sql.Tx, digest string, d *digestFacts) error {
	if len(d.counts) == 0 {
		return nil
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO digest_counts(digest,tier_rank,sevrank,severity,remote_unauth,impact,attack_vector,hasfix,n) VALUES (?,?,?,?,?,?,?,?,?)
ON CONFLICT DO UPDATE SET n=n+excluded.n`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for k, n := range d.counts {
		if _, err := st.ExecContext(ctx, digest, k.tier, k.sevrank, k.severity, k.rem, k.imp, k.vec, k.hasfix, n); err != nil {
			return err
		}
	}
	var neg int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM digest_counts WHERE digest=?1 AND n<0`, digest).Scan(&neg); err != nil {
		return err
	}
	if neg > 0 {
		return fmt.Errorf("digest_counts of %s would go negative", digest)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM digest_counts WHERE digest=?1 AND n=0`, digest)
	return err
}

// aggBatch collects the deltas of one write event.
type aggBatch struct {
	searchTerms map[vulnSearchTerm]bool
	s           *Store
	tx          *sql.Tx
	cells       map[aggKey]map[cellHost]int64
	roll        map[rollKey]int64
	hids        map[string]int64
	tenants     map[string]string
	n           int // delta entries held (flushed in chunks by the bulk fill)
	// sort side data (sortdata.go): the (scope, CVE) pairs whose cve_sort row must be
	// rewritten although their cells did not change, the image findings that changed per
	// digest, and the switches of the bulk fill (sortOff: it rebuilds all at the end) and
	// of a caller that removes rows after the flush (sortDefer: it calls refreshSortKeys itself)
	sortTouch map[aggKey]bool
	imgVulns  map[string]map[string]bool
	sortOff   bool
	sortDefer bool
	deferred  []aggKey
}

func (s *Store) newBatch(tx *sql.Tx) *aggBatch {
	return &aggBatch{s: s, tx: tx, cells: map[aggKey]map[cellHost]int64{}, roll: map[rollKey]int64{},
		hids: map[string]int64{}, tenants: map[string]string{}}
}

// hid is the stable number of a host name (allocated on first use).
func (b *aggBatch) hid(ctx context.Context, name string) (int64, error) {
	if id, ok := b.hids[name]; ok {
		return id, nil
	}
	var id int64
	err := b.tx.QueryRowContext(ctx, `SELECT hid FROM host_ids WHERE name=?1`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = b.tx.ExecContext(ctx, `INSERT INTO host_ids(name,hid) SELECT ?1, COALESCE(MAX(hid),0)+1 FROM host_ids`, name); err == nil {
			err = b.tx.QueryRowContext(ctx, `SELECT hid FROM host_ids WHERE name=?1`, name).Scan(&id)
		}
	}
	if err != nil {
		return 0, err
	}
	b.hids[name] = id
	return id, nil
}

// tenantOf is the tenant of a host as the rows have it now ("" = none, also for
// a host that is not in hosts).
func (b *aggBatch) tenantOf(ctx context.Context, host string) (string, error) {
	if t, ok := b.tenants[host]; ok {
		return t, nil
	}
	var t sql.NullString
	err := b.tx.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE name=?1`, host).Scan(&t)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	b.tenants[host] = t.String
	return t.String, nil
}

func (b *aggBatch) addCell(sc, vuln string, k cellKey, hid, d int64) {
	if d == 0 {
		return
	}
	key := aggKey{sc, vuln}
	m := b.cells[key]
	if m == nil {
		m = map[cellHost]int64{}
		b.cells[key] = m
	}
	ch := cellHost{k, hid}
	n := m[ch] + d
	if n == 0 {
		delete(m, ch)
		b.n--
	} else {
		if _, ok := m[ch]; !ok {
			b.n++
		}
		m[ch] = n
	}
}

func (b *aggBatch) addRoll(k rollKey, d int64) {
	if d == 0 {
		return
	}
	if _, ok := b.roll[k]; !ok {
		b.n++
	}
	b.roll[k] += d
}

// addFacts adds sign x m x facts of a digest for one host to the scope sc.
func (b *aggBatch) addFacts(sc string, hid, m, sign int64, f *digestFacts) {
	for fk, c := range f.cells {
		b.addCell(sc, fk.vuln, fk.k, hid, sign*m*c)
	}
	for ck, c := range f.counts {
		b.addRoll(rollKey{sc, 1, ck.severity, ck.tier, ck.hasfix, 0, ck.vec, ck.imp, ck.rem}, sign*m*c)
	}
}

// edge is a host that runs a digest: m scannable containers.
type edge struct {
	host, tenant string
	hid, m       int64
}

// edges lists the hosts that run the digest (scan reference set), with their tenant.
func (b *aggBatch) edges(ctx context.Context, digest string) ([]edge, error) {
	rows, err := b.tx.QueryContext(ctx, `SELECT c.host, COALESCE(h.tenant_id,''), COUNT(*) FROM containers c JOIN hosts h ON h.name=c.host
WHERE c.image_digest=?1 AND c.ref_ok=1 GROUP BY c.host`, digest)
	if err != nil {
		return nil, err
	}
	// every return path; the early Close frees the single pool connection
	defer rows.Close()
	var es []edge
	for rows.Next() {
		var e edge
		if err := rows.Scan(&e.host, &e.tenant, &e.m); err != nil {
			_ = rows.Close()
			return nil, err
		}
		es = append(es, e)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	for i := range es {
		if es[i].hid, err = b.hid(ctx, es[i].host); err != nil {
			return nil, err
		}
	}
	return es, nil
}

// addDigestDelta applies a difference of the facts of a digest to every host that
// runs it, in '*' and the host's tenant. The delta map of a (scope, CVE) is looked
// up once per fact, not once per edge.
func (b *aggBatch) addDigestDelta(ctx context.Context, digest string, d *digestFacts) error {
	if d.empty() {
		return nil
	}
	es, err := b.edges(ctx, digest)
	if err != nil {
		return err
	}
	byTenant := map[string][]edge{}
	for _, e := range es {
		if e.tenant != "" {
			byTenant[e.tenant] = append(byTenant[e.tenant], e)
		}
	}
	for fk, c := range d.cells {
		b.addEdges("*", fk, c, es)
		for t, ts := range byTenant {
			b.addEdges(t, fk, c, ts)
		}
	}
	for ck, c := range d.counts {
		for _, e := range es {
			for _, sc := range tenantScopes(e.tenant) {
				b.addRoll(rollKey{sc, 1, ck.severity, ck.tier, ck.hasfix, 0, ck.vec, ck.imp, ck.rem}, e.m*c)
			}
		}
	}
	return nil
}

// addEdges adds c x m of one fact to the scope sc for every edge.
func (b *aggBatch) addEdges(sc string, fk factKey, c int64, es []edge) {
	key := aggKey{sc, fk.vuln}
	m := b.cells[key]
	if m == nil {
		m = map[cellHost]int64{}
		b.cells[key] = m
	}
	for _, e := range es {
		d := e.m * c
		if d == 0 {
			continue
		}
		ch := cellHost{fk.k, e.hid}
		n, ok := m[ch]
		if n += d; n == 0 {
			delete(m, ch)
			b.n--
		} else {
			if !ok {
				b.n++
			}
			m[ch] = n
		}
	}
}

// groupSnap are the finding groups of a set of rows, counted for the summary:
// per (host, CVE, cell) and per host and count class.
type groupSnap struct {
	cells  map[groupCell]int64
	counts map[groupCount]int64
}

type groupCell struct {
	host, vuln string
	k          cellKey
}

type groupCount struct {
	host                string
	severity            string
	tier, hasfix, isdeb int
	vec, imp            string
	rem                 int
}

// loadGroupSnap reads the groups matching where (a condition on host or
// ecosystem, as in refreshFindingGroups) and their count rows.
func loadGroupSnap(ctx context.Context, tx *sql.Tx, where string, args ...any) (*groupSnap, error) {
	g := &groupSnap{cells: map[groupCell]int64{}, counts: map[groupCount]int64{}}
	rows, err := tx.QueryContext(ctx, `SELECT host,vuln_id,tier_rank,sevrank,CASE WHEN hasfix=0 THEN 0 WHEN ecosystem='deb' THEN 1 ELSE 3 END,remote_unauth,attack_vector,impact,COUNT(*)
FROM finding_groups WHERE `+where+` GROUP BY 1,2,3,4,5,6,7,8`, args...) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	// every return path; the early Close frees the single pool connection
	defer rows.Close()
	for rows.Next() {
		var gc groupCell
		var tier, sev, kind, rem int
		var n int64
		if err := rows.Scan(&gc.host, &gc.vuln, &tier, &sev, &kind, &rem, &gc.k.vec, &gc.k.imp, &n); err != nil {
			_ = rows.Close()
			return nil, err
		}
		gc.k.tier, gc.k.sev, gc.k.kind, gc.k.rem = uint8(tier), uint8(sev), uint8(kind), uint8(rem) // #nosec G115 -- small ranks
		g.cells[gc] = n
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	rows, err = tx.QueryContext(ctx, `SELECT host,severity,tier_rank,hasfix,ecosystem='deb',attack_vector,impact,remote_unauth,SUM(n)
FROM finding_group_counts WHERE `+where+` GROUP BY 1,2,3,4,5,6,7,8`, args...) // #nosec G202 -- constant fragment
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c groupCount
		var n int64
		if err := rows.Scan(&c.host, &c.severity, &c.tier, &c.hasfix, &c.isdeb, &c.vec, &c.imp, &c.rem, &n); err != nil {
			return nil, err
		}
		g.counts[c] = n
	}
	return g, rows.Err()
}

// addGroups adds sign x the groups of g. tenant says where a host's rows live:
// nil = look it up (the hosts rows), else the given tenant for every host of g
// and only the scope scOnly when it is not empty.
func (b *aggBatch) addGroups(ctx context.Context, g *groupSnap, sign int64, scOnly string, tenant func(host string) (string, error)) error {
	scopes := func(host string) ([]string, error) {
		if scOnly != "" {
			return []string{scOnly}, nil
		}
		t, err := tenant(host)
		if err != nil {
			return nil, err
		}
		return tenantScopes(t), nil
	}
	for gc, n := range g.cells {
		scs, err := scopes(gc.host)
		if err != nil {
			return err
		}
		hid, err := b.hid(ctx, gc.host)
		if err != nil {
			return err
		}
		for _, sc := range scs {
			b.addCell(sc, gc.vuln, gc.k, hid, sign*n)
		}
	}
	for c, n := range g.counts {
		scs, err := scopes(c.host)
		if err != nil {
			return err
		}
		for _, sc := range scs {
			b.addRoll(rollKey{sc, 0, c.severity, c.tier, c.hasfix, c.isdeb, c.vec, c.imp, c.rem}, sign*n)
		}
	}
	return nil
}

func (b *aggBatch) lookupTenant(ctx context.Context) func(string) (string, error) {
	return func(h string) (string, error) { return b.tenantOf(ctx, h) }
}

// flush writes the deltas: every touched cve_agg row is read, edited and written
// back (deleted when no cell is left), every count_rollup row is adjusted.
func (b *aggBatch) flush(ctx context.Context) error {
	if err := b.flushSearchTerms(ctx); err != nil {
		return err
	}
	keys, err := b.sortKeys(ctx)
	if err != nil {
		return err
	}
	if err := b.flushCells(ctx); err != nil {
		return err
	}
	if err := b.flushRoll(ctx); err != nil {
		return err
	}
	b.cells, b.roll, b.n = map[aggKey]map[cellHost]int64{}, map[rollKey]int64{}, 0
	b.sortTouch, b.imgVulns = nil, nil
	switch {
	case b.sortOff:
	case b.sortDefer:
		b.deferred = append(b.deferred, keys...)
	default:
		return b.s.refreshSortKeys(ctx, b.tx, keys)
	}
	return nil
}

// sortKeys lists the (scope, CVE) pairs whose cve_sort row this flush must rewrite: the
// cells that change, the pairs touched by hand, and the CVEs of the changed image findings
// in every scope of the hosts that run their digest.
func (b *aggBatch) sortKeys(ctx context.Context) ([]aggKey, error) {
	if b.sortOff {
		return nil, nil
	}
	set := map[aggKey]bool{}
	for k, m := range b.cells {
		if len(m) > 0 {
			set[k] = true
		}
	}
	for k := range b.sortTouch {
		set[k] = true
	}
	for digest, vulns := range b.imgVulns {
		es, err := b.edges(ctx, digest)
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			for _, sc := range tenantScopes(e.tenant) {
				for v := range vulns {
					set[aggKey{sc, v}] = true
				}
			}
		}
	}
	out := make([]aggKey, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out, nil
}

// touchSort marks a (scope, CVE) pair for a rewrite of its cve_sort row.
func (b *aggBatch) touchSort(sc, vuln string) {
	if b.sortTouch == nil {
		b.sortTouch = map[aggKey]bool{}
	}
	b.sortTouch[aggKey{sc, vuln}] = true
}

// touchImageVuln notes that an image finding of the CVE changed in the digest.
func (b *aggBatch) touchImageVuln(digest, vuln string) {
	if b.imgVulns == nil {
		b.imgVulns = map[string]map[string]bool{}
	}
	if b.imgVulns[digest] == nil {
		b.imgVulns[digest] = map[string]bool{}
	}
	b.imgVulns[digest][vuln] = true
}

func (b *aggBatch) flushRoll(ctx context.Context) error {
	if len(b.roll) == 0 {
		return nil
	}
	st, err := b.tx.PrepareContext(ctx, `INSERT INTO count_rollup(sc,loc,severity,tier_rank,hasfix,isdeb,attack_vector,impact,remote_unauth,n) VALUES (?,?,?,?,?,?,?,?,?,?)
ON CONFLICT DO UPDATE SET n=n+excluded.n RETURNING n`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for k, d := range b.roll {
		if d == 0 {
			continue
		}
		var n int64
		if err := st.QueryRowContext(ctx, k.sc, k.loc, k.severity, k.tier, k.hasfix, k.isdeb, k.vec, k.imp, k.rem, d).Scan(&n); err != nil {
			return err
		}
		switch {
		case n < 0:
			return fmt.Errorf("count_rollup %+v would be %d", k, n)
		case n == 0:
			if _, err := b.tx.ExecContext(ctx, `DELETE FROM count_rollup WHERE sc=?1 AND loc=?2 AND severity=?3 AND tier_rank=?4 AND hasfix=?5 AND isdeb=?6 AND attack_vector=?7 AND impact=?8 AND remote_unauth=?9`,
				k.sc, k.loc, k.severity, k.tier, k.hasfix, k.isdeb, k.vec, k.imp, k.rem); err != nil {
				return err
			}
		}
	}
	return nil
}

const cveAggCols = `sc,vuln_id,n,hosts,t0,t1,t2,s0,s1,s2,s3,s4,sn0,sn1,sn2,sn3,sn4,f0,f1,f2,f3,fn0,fn1,fn2,fn3,rem,wt,ws,kev,ransom,epss,epss2,ka,act,cells`

func (b *aggBatch) flushCells(ctx context.Context) error {
	if len(b.cells) == 0 {
		return nil
	}
	keys := make([]aggKey, 0, len(b.cells))
	for k, m := range b.cells {
		if len(m) > 0 {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, c aggKey) int {
		if a.sc != c.sc {
			return strings.Compare(a.sc, c.sc)
		}
		return strings.Compare(a.vuln, c.vuln)
	})
	get, err := b.tx.PrepareContext(ctx, `SELECT (SELECT cells FROM cve_agg WHERE sc=?1 AND vuln_id=?2),
 EXISTS(SELECT 1 FROM kev WHERE cve=?2), COALESCE((SELECT ransomware FROM kev WHERE cve=?2),0), COALESCE((SELECT score FROM epss WHERE cve=?2),0)`)
	if err != nil {
		return err
	}
	// the transaction reports the outcome
	defer func() { _ = get.Close() }()
	put, err := b.tx.PrepareContext(ctx, `INSERT INTO cve_agg(`+cveAggCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = put.Close() }() // the transaction reports the outcome
	// an existing row is updated in place (one b-tree edit instead of delete + insert)
	upd, err := b.tx.PrepareContext(ctx, `UPDATE cve_agg SET n=?3,hosts=?4,t0=?5,t1=?6,t2=?7,s0=?8,s1=?9,s2=?10,s3=?11,s4=?12,sn0=?13,sn1=?14,sn2=?15,sn3=?16,sn4=?17,f0=?18,f1=?19,f2=?20,f3=?21,fn0=?22,fn1=?23,fn2=?24,fn3=?25,rem=?26,wt=?27,ws=?28,kev=?29,ransom=?30,epss=?31,epss2=?32,ka=?33,act=?34,cells=?35 WHERE sc=?1 AND vuln_id=?2`)
	if err != nil {
		return err
	}
	defer func() { _ = upd.Close() }() // the transaction reports the outcome
	del, err := b.tx.PrepareContext(ctx, `DELETE FROM cve_agg WHERE sc=?1 AND vuln_id=?2`)
	if err != nil {
		return err
	}
	defer func() { _ = del.Close() }() // the transaction reports the outcome
	floor := b.s.thirdEPSSFloor()
	args := make([]any, 0, 35)
	for _, key := range keys {
		var blob []byte
		var kev, ransom int64
		var epss float64
		if err := get.QueryRowContext(ctx, key.sc, key.vuln).Scan(&blob, &kev, &ransom, &epss); err != nil {
			return err
		}
		cs := cellSet{}
		if blob != nil {
			if cs, err = decodeCells(blob); err != nil {
				return fmt.Errorf("%s %s: %w", key.sc, key.vuln, err)
			}
		}
		for ch, d := range b.cells[key] {
			if err := cs.add(ch.k, ch.hid, d); err != nil {
				return fmt.Errorf("cve_agg %s %s: %w", key.sc, key.vuln, err)
			}
		}
		if len(cs) == 0 {
			if blob != nil {
				if _, err := del.ExecContext(ctx, key.sc, key.vuln); err != nil {
					return err
				}
			}
			continue
		}
		st := cs.stats()
		ka := kev != 0 || (epss > 0 && epss >= floor)
		act := ka || st.wt == 0
		args = append(args[:0], key.sc, key.vuln, st.n, st.hosts, st.t[0], st.t[1], st.t[2],
			st.s[0], st.s[1], st.s[2], st.s[3], st.s[4], st.sn[0], st.sn[1], st.sn[2], st.sn[3], st.sn[4],
			st.f[0], st.f[1], st.f[2], st.f[3], st.fn[0], st.fn[1], st.fn[2], st.fn[3],
			st.rem, st.wt, st.ws, kev, ransom, epss, int64(math.Round(epss*100)), ka, act, encodeCells(cs))
		w := put
		if blob != nil {
			w = upd
		}
		if _, err := w.ExecContext(ctx, args...); err != nil {
			return err
		}
	}
	return nil
}

// replaceDigestCounts rewrites the digest_counts rows of a digest to the counts
// of f (nil = none).
func replaceDigestCounts(ctx context.Context, tx *sql.Tx, digest string, f *digestFacts) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM digest_counts WHERE digest=?1`, digest); err != nil || f == nil {
		return err
	}
	if len(f.counts) == 0 {
		return nil
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO digest_counts(digest,tier_rank,sevrank,severity,remote_unauth,impact,attack_vector,hasfix,n) VALUES (?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }() // the transaction reports the outcome
	for k, n := range f.counts {
		if _, err := st.ExecContext(ctx, digest, k.tier, k.sevrank, k.severity, k.rem, k.imp, k.vec, k.hasfix, n); err != nil {
			return err
		}
	}
	return nil
}

// imageScanOK is the scan state of a digest: 1 = last scan succeeded, 0 = failed
// or never scanned.
func imageScanOK(ctx context.Context, tx *sql.Tx, digest string) (int, error) {
	return scalarOrZero[int](ctx, tx, `SELECT ok FROM image_scans WHERE digest=?1`, digest)
}

// containerMultiplicity is m per digest for a list of snapshot container entries
// ("name\x00digest\x00ref"): the containers that have a scan reference, on a
// digest whose last scan succeeded (okDigest).
func containerMultiplicity(entries []string, okDigest func(string) (bool, error)) (map[string]int64, error) {
	m := map[string]int64{}
	for _, e := range entries {
		parts := strings.SplitN(e, "\x00", 3)
		ok, err := okDigest(parts[1])
		if err != nil {
			return nil, err
		}
		if ok {
			m[parts[1]]++
		}
	}
	return m, nil
}

// applySnapshotAggregates brings the aggregates in line after ReplaceSnapshot
// replaced hosts and containers: for every host whose multiplicities or tenant
// changed, the edges are added or removed as deltas, and a tenant change moves
// the host's rows (groups and containers) between the tenants' scopes.
func (s *Store) applySnapshotAggregates(ctx context.Context, tx *sql.Tx, before, after snapshotState) error {
	b := s.newBatch(tx)
	oks := map[string]bool{}
	okDigest := func(d string) (bool, error) {
		if v, ok := oks[d]; ok {
			return v, nil
		}
		ok, err := imageScanOK(ctx, tx, d)
		oks[d] = ok == 1
		return ok == 1, err
	}
	facts := map[string]*digestFacts{}
	factsOf := func(d string) (*digestFacts, error) {
		if f, ok := facts[d]; ok {
			return f, nil
		}
		f, err := readFacts(ctx, tx, d)
		facts[d] = f
		return f, err
	}
	seen := map[string]bool{}
	for h := range before.tenant {
		seen[h] = true
	}
	for h := range after.tenant {
		seen[h] = true
	}
	for h := range before.containers {
		seen[h] = true
	}
	for h := range after.containers {
		seen[h] = true
	}
	hosts := make([]string, 0, len(seen))
	for h := range seen {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		tb, ta := before.tenant[h], after.tenant[h]
		sameC := slices.Equal(before.containers[h], after.containers[h])
		if sameC && tb == ta {
			continue
		}
		mb, err := containerMultiplicity(before.containers[h], okDigest)
		if err != nil {
			return err
		}
		ma, err := containerMultiplicity(after.containers[h], okDigest)
		if err != nil {
			return err
		}
		digests := map[string]bool{}
		for d := range mb {
			digests[d] = true
		}
		for d := range ma {
			digests[d] = true
		}
		hid, err := b.hid(ctx, h)
		if err != nil {
			return err
		}
		for d := range digests {
			f, err := factsOf(d)
			if err != nil {
				return err
			}
			if tb == ta {
				for _, sc := range tenantScopes(ta) {
					b.addFacts(sc, hid, ma[d]-mb[d], 1, f)
				}
				continue
			}
			b.addFacts("*", hid, ma[d]-mb[d], 1, f)
			if tb != "" {
				b.addFacts(tb, hid, mb[d], -1, f)
			}
			if ta != "" {
				b.addFacts(ta, hid, ma[d], 1, f)
			}
		}
		if tb != ta { // the host's finding groups move with it
			g, err := loadGroupSnap(ctx, tx, `host=?1`, h)
			if err != nil {
				return err
			}
			if tb != "" {
				if err := b.addGroups(ctx, g, -1, tb, nil); err != nil {
					return err
				}
			}
			if ta != "" {
				if err := b.addGroups(ctx, g, 1, ta, nil); err != nil {
					return err
				}
			}
		}
	}
	return b.flush(ctx)
}

// refreshAggFeeds brings the KEV and EPSS columns of cve_agg (and the act-now
// flags) in line with the feed tables, for the rows whose entry changed.
func (s *Store) refreshAggFeeds(ctx context.Context, tx *sql.Tx) error {
	// one pass over the rows: only those whose stored feed columns differ are written
	f := s.thirdEPSSFloor()
	_, err := tx.ExecContext(ctx, `UPDATE cve_agg SET
 kev=EXISTS(SELECT 1 FROM kev WHERE cve=cve_agg.vuln_id),
 ransom=COALESCE((SELECT ransomware FROM kev WHERE cve=cve_agg.vuln_id),0),
 epss=COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0),
 epss2=CAST(ROUND(COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)*100) AS INTEGER),
 ka=(EXISTS(SELECT 1 FROM kev WHERE cve=cve_agg.vuln_id) OR COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)>=?1 AND COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)>0),
 act=(wt=0 OR EXISTS(SELECT 1 FROM kev WHERE cve=cve_agg.vuln_id) OR COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)>=?1 AND COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)>0)
WHERE kev<>EXISTS(SELECT 1 FROM kev WHERE cve=cve_agg.vuln_id)
   OR ransom<>COALESCE((SELECT ransomware FROM kev WHERE cve=cve_agg.vuln_id),0)
   OR epss<>COALESCE((SELECT score FROM epss WHERE cve=cve_agg.vuln_id),0)`, f)
	return err
}

// rebuildImageFacts refills digest_counts, host_ids, cve_agg and count_rollup
// from the rows (start-up after a migration, and tests).
func (s *Store) rebuildImageFacts(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{`DELETE FROM digest_counts`, `DELETE FROM cve_agg`, `DELETE FROM count_rollup`} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO digest_counts(digest,tier_rank,sevrank,severity,remote_unauth,impact,attack_vector,hasfix,n)
SELECT i.digest,i.tier_rank,i.sevrank,i.severity,i.remote_unauth,i.impact,i.attack_vector,i.hasfix,COUNT(*)
FROM image_findings i JOIN image_scans s ON s.digest=i.digest AND s.ok=1 GROUP BY 1,2,3,4,5,6,7,8`); err != nil {
		return err
	}
	b := s.newBatch(tx)
	b.sortOff = true // rebuildVulnSummary rebuilds the sort side data at the end
	g, err := loadGroupSnap(ctx, tx, `1`)
	if err != nil {
		return err
	}
	if err := b.addGroups(ctx, g, 1, "", b.lookupTenant(ctx)); err != nil {
		return err
	}
	if err := b.flush(ctx); err != nil {
		return err
	}
	type de struct {
		digest string
		e      edge
	}
	rows, err := queryAllTx(ctx, tx, `SELECT c.image_digest, c.host, COALESCE(h.tenant_id,''), COUNT(*) FROM containers c
JOIN hosts h ON h.name=c.host JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
WHERE c.ref_ok=1 GROUP BY c.image_digest, c.host ORDER BY c.image_digest`,
		func(r *sql.Rows, x *de) error { return r.Scan(&x.digest, &x.e.host, &x.e.tenant, &x.e.m) })
	if err != nil {
		return err
	}
	var cur string
	var f *digestFacts
	for _, r := range rows {
		if r.digest != cur {
			cur = r.digest
			if f, err = readFacts(ctx, tx, cur); err != nil {
				return err
			}
		}
		hid, err := b.hid(ctx, r.e.host)
		if err != nil {
			return err
		}
		for _, sc := range tenantScopes(r.e.tenant) {
			b.addFacts(sc, hid, r.e.m, 1, f)
		}
		if b.n > 400000 {
			if err := b.flush(ctx); err != nil {
				return err
			}
		}
	}
	return b.flush(ctx)
}
