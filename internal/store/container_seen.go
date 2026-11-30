package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
)

// container_seen (migration 0071) keeps the derived first seen of every container
// finding (combined_cont_seen.go) next to the finding, so that the "First seen"
// sort can order container findings by the date the page shows. It has one row per
// (host, container name, CVE, package) of a container whose image is scanned and
// whose history gives a date; seen is the text of the date. A finding without a date has no
// row (the page shows it as unknown), and with no history at all the table is empty.
//
// It is written wherever its sources change, in the same transaction:
//
//	ReplaceSnapshot       the containers of a host changed: all rows of the host
//	SaveImageScan(s)      the findings of a digest changed: the rows of the containers that
//	                      run it or ran it (history), for the CVEs that changed
//	SaveImageScanFailure  the digest stops counting: the rows of its containers
//	PruneHistory, HistoryBackfillImages  old lives were removed or added: all rows
//	migration 0071        rebuilt at start (summary_state is stale)
//
// VerifyAggregates derives every date again and compares. Parking does not read it.

const seenChunk = 20000

// containerPairsSQL lists the container findings of the containers and digests that sel
// selects (a condition on the containers c and the image findings i, starting with AND).
func containerPairsSQL(sel string) string {
	return `SELECT DISTINCT c.host,c.name,i.vuln_id,i.pkg FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 JOIN image_findings i ON i.digest=c.image_digest WHERE c.scan_ref<>''` + sel
}

// writeContainerSeen derives the dates of the container findings that pairs lists and
// writes their rows.
func (s *Store) writeContainerSeen(ctx context.Context, tx *sql.Tx, pairs string, args ...any) error {
	var hist int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM container_deploy)`).Scan(&hist); err != nil || hist == 0 {
		return err // no history: no container finding has a date
	}
	keys, err := queryAllTx(ctx, tx, pairs, func(r *sql.Rows, k *ctrSeenKey) error { return r.Scan(&k.host, &k.cont, &k.vuln, &k.pkg) }, args...)
	if err != nil {
		return err
	}
	ins, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO container_seen(host,cont,vuln_id,pkg,seen,since_start) VALUES (?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer ins.Close()
	for len(keys) > 0 {
		n := min(seenChunk, len(keys))
		chunk := keys[:n]
		keys = keys[n:]
		seen, err := containerFirstSeenOn(ctx, tx, chunk)
		if err != nil {
			return err
		}
		for _, k := range chunk {
			v, ok := seen[k]
			if !ok {
				continue // no date: no row (the sort reads such findings as undated)
			}
			if _, err := ins.ExecContext(ctx, k.host, k.cont, k.vuln, k.pkg, seenString(v.At), b2i(v.SinceStart)); err != nil {
				return err
			}
		}
	}
	return nil
}

// rebuildContainerSeen rewrites every row.
func (s *Store) rebuildContainerSeen(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM container_seen`); err != nil {
		return err
	}
	return s.writeContainerSeen(ctx, tx, containerPairsSQL(``))
}

// refreshSeenHosts rewrites the rows of the given hosts (their containers changed).
func (s *Store) refreshSeenHosts(ctx context.Context, tx *sql.Tx, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	j, _ := json.Marshal(hosts)
	if _, err := tx.ExecContext(ctx, `DELETE FROM container_seen WHERE host IN (SELECT value FROM json_each(?1))`, string(j)); err != nil {
		return err
	}
	return s.writeContainerSeen(ctx, tx, containerPairsSQL(` AND c.host IN (SELECT value FROM json_each(?1))`), string(j))
}

// digestContainersSQL selects the containers that run the digest ?1 or ran it: the date of a
// finding follows the chain of the container's earlier deployments.
const digestContainersSQL = `(c.image_digest=?1 OR EXISTS (SELECT 1 FROM container_deploy d JOIN hist_hosts hh ON hh.id=d.host_id JOIN hist_digests hd ON hd.id=d.digest_id
 WHERE hh.name=c.host AND d.container=c.name AND hd.digest=?1))`

// refreshSeenDigest rewrites the rows of the containers that run or ran the digest, for the
// CVEs in vulns (all when vulns is nil), after the findings of the digest changed.
func (s *Store) refreshSeenDigest(ctx context.Context, tx *sql.Tx, digest string, vulns []string) error {
	vdel, vpair, vargs := "", "", []any{digest}
	if vulns != nil {
		if len(vulns) == 0 {
			return nil
		}
		j, _ := json.Marshal(vulns)
		vdel, vpair, vargs = ` AND vuln_id IN (SELECT value FROM json_each(?2))`, ` AND i.vuln_id IN (SELECT value FROM json_each(?2))`, append(vargs, string(j))
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM container_seen WHERE EXISTS (SELECT 1 FROM containers c WHERE c.host=container_seen.host AND c.name=container_seen.cont AND `+digestContainersSQL+`)`+vdel, vargs...); err != nil { // #nosec G202 -- constant fragments
		return err
	}
	return s.writeContainerSeen(ctx, tx, containerPairsSQL(` AND `+digestContainersSQL+vpair), vargs...)
}

// verifyContainerSeen derives the first seen of every container finding again and
// compares it with the stored rows.
func (s *Store) verifyContainerSeen(ctx context.Context, tx *sql.Tx, bad *[]string) error {
	keys, err := queryAllTx(ctx, tx, containerPairsSQL(``), func(r *sql.Rows, k *ctrSeenKey) error { return r.Scan(&k.host, &k.cont, &k.vuln, &k.pkg) })
	if err != nil {
		return err
	}
	type stored struct {
		seen  string
		since int
	}
	have := map[ctrSeenKey]stored{}
	rows, err := queryAllTx(ctx, tx, `SELECT host,cont,vuln_id,pkg,seen,since_start FROM container_seen`, func(r *sql.Rows, x *struct {
		k ctrSeenKey
		v stored
	}) error {
		return r.Scan(&x.k.host, &x.k.cont, &x.k.vuln, &x.k.pkg, &x.v.seen, &x.v.since)
	})
	if err != nil {
		return err
	}
	for _, r := range rows {
		have[r.k] = r.v
	}
	missing, differ := 0, 0
	want := map[ctrSeenKey]bool{}
	for len(keys) > 0 {
		n := min(seenChunk, len(keys))
		chunk := keys[:n]
		keys = keys[n:]
		seen, err := containerFirstSeenOn(ctx, tx, chunk)
		if err != nil {
			return err
		}
		for _, k := range chunk {
			v, dated := seen[k]
			h, ok := have[k]
			switch {
			case !dated:
				if ok {
					differ++
				}
				continue
			case !ok:
				missing++
			case h.seen != seenString(v.At) || h.since != b2i(v.SinceStart):
				differ++
			}
			want[k] = true
		}
	}
	stale := 0
	for k := range have {
		if !want[k] {
			stale++
		}
	}
	if missing+differ+stale > 0 {
		*bad = append(*bad, fmt.Sprintf("container_seen: %d rows missing, %d different, %d stale", missing, differ, stale))
	}
	return nil
}

// hasContainerSeenDates reports whether any container finding has a date.
func (s *Store) hasContainerSeenDates(ctx context.Context) (bool, error) {
	var n int
	err := s.q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM container_seen WHERE seen<>'')`).Scan(&n)
	return n == 1, err
}

// fetchSeen reads the first k stream rows of the container side in the order of the
// first-seen sort: the stored date as the page shows it (” first), then the urgency
// order. The date index gives the order of the dates; only the rows of one date are sorted.
func (cs *contSide) fetchSeen(ctx context.Context, desc bool, k int) ([]pageRow, error) {
	f := cs.f
	if cs == nil || len(cs.edges) == 0 || f.Fix == FixParked || k <= 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	d := dirSQL(desc)
	q := `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank,cs.seen
FROM container_seen cs INDEXED BY container_seen_seen
JOIN containers c ON c.host=cs.host AND c.name=cs.cont AND c.scan_ref<>''
JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
JOIN image_findings i ON i.digest=c.image_digest AND i.vuln_id=cs.vuln_id AND i.pkg=cs.pkg
WHERE (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND ` + hostScopeSQL("c.host", "?9") + cs.rowSQL() +
		` ORDER BY cs.seen` + d + `,i.tier_rank,i.sevrank,i.remote_unauth DESC,i.impact_rank,c.host,i.pkg,i.vuln_id,c.name,i.installed LIMIT ` + itoa(k+len(cs.ex)) // #nosec G202 -- fixed expressions
	rs, err := queryAll(ctx, cs.s.q(), q, func(r *sql.Rows, p *pageRow) error {
		var rem int
		p.src = 1
		if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp, &p.seen); err != nil {
			return err
		}
		p.remote = rem == 1
		return nil
	}, cs.rowArgs(args)...)
	if err != nil {
		return nil, err
	}
	rs = slices.DeleteFunc(rs, func(p pageRow) bool { return cs.excl[pairKey{p.host, p.cont, p.ifid}] })
	return rs[:min(len(rs), k)], nil
}

// fetchSeenUndated reads the first k container findings that have no date, in the urgency order.
func (cs *contSide) fetchSeenUndated(ctx context.Context, k int) ([]pageRow, error) {
	f := cs.f
	if cs == nil || len(cs.edges) == 0 || f.Fix == FixParked || k <= 0 {
		return nil, nil
	}
	_, a9 := f.where(false)
	args := append(slices.Clone(a9), f.CVE)
	q := `SELECT c.host,c.name,i.rowid,i.pkg,i.vuln_id,i.installed,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank
FROM image_findings i CROSS JOIN image_scans s ON s.digest=i.digest AND s.ok=1 CROSS JOIN containers c ON c.image_digest=i.digest AND c.scan_ref<>''
WHERE (?1='' OR c.host=?1) AND (?8='' OR c.host IN (SELECT value FROM json_each(?8))) AND ` + hostScopeSQL("c.host", "?9") + cs.rowSQL() +
		` AND NOT EXISTS (SELECT 1 FROM container_seen cs WHERE cs.host=c.host AND cs.cont=c.name AND cs.vuln_id=i.vuln_id AND cs.pkg=i.pkg)
ORDER BY i.tier_rank,i.sevrank,i.remote_unauth DESC,i.impact_rank,c.host,i.pkg,i.vuln_id,c.name,i.installed LIMIT ` + itoa(k+len(cs.ex)) // #nosec G202 -- fixed expressions
	rs, err := queryAll(ctx, cs.s.q(), q, func(r *sql.Rows, p *pageRow) error {
		var rem int
		p.src = 1
		if err := r.Scan(&p.host, &p.cont, &p.ifid, &p.pkg, &p.vuln, &p.installed, &p.tier, &p.sev, &rem, &p.imp); err != nil {
			return err
		}
		p.remote = rem == 1
		return nil
	}, cs.rowArgs(args)...)
	if err != nil {
		return nil, err
	}
	rs = slices.DeleteFunc(rs, func(p pageRow) bool { return cs.excl[pairKey{p.host, p.cont, p.ifid}] })
	return rs[:min(len(rs), k)], nil
}

// seenOfRows sets the stored date of the explicit container rows (the exceptions).
func (s *Store) seenOfRows(ctx context.Context, rows []pageRow) error {
	var keys []string
	for i := range rows {
		if rows[i].src == 1 {
			keys = append(keys, rows[i].host+"\x1f"+rows[i].cont+"\x1f"+rows[i].vuln+"\x1f"+rows[i].pkg)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	j, _ := json.Marshal(keys)
	type kv struct{ k, v string }
	rs, err := queryAll(ctx, s.q(), `SELECT host||char(31)||cont||char(31)||vuln_id||char(31)||pkg,seen FROM container_seen WHERE host||char(31)||cont||char(31)||vuln_id||char(31)||pkg IN (SELECT value FROM json_each(?1))`,
		func(r *sql.Rows, x *kv) error { return r.Scan(&x.k, &x.v) }, string(j))
	if err != nil {
		return err
	}
	m := make(map[string]string, len(rs))
	for _, x := range rs {
		m[x.k] = x.v
	}
	for i := range rows {
		if rows[i].src == 1 {
			rows[i].seen = m[rows[i].host+"\x1f"+rows[i].cont+"\x1f"+rows[i].vuln+"\x1f"+rows[i].pkg]
		}
	}
	return nil
}

// pickSeenMerged is pickSeen when the container findings have dates: the first
// offset+limit rows of the host side, the container side and the explicit rows, merged in the
// order of the page (the shown date, then the urgency order).
func (s *Store) pickSeenMerged(ctx context.Context, f CombinedFilter, offset, limit int, hs *hostStream, cs *contSide, x []pageRow) ([]pageRow, error) {
	k := offset + limit
	rows := slices.Clone(x)
	if err := s.seenOfRows(ctx, rows); err != nil {
		return nil, err
	}
	hr, err := hs.fetchSeen(ctx, f.Desc, k)
	if err != nil {
		return nil, err
	}
	rows = append(rows, hr...)
	cr, err := cs.fetchSeen(ctx, f.Desc, k)
	if err != nil {
		return nil, err
	}
	rows = append(rows, cr...)
	ur, err := cs.fetchSeenUndated(ctx, k)
	if err != nil {
		return nil, err
	}
	rows = append(rows, ur...)
	slices.SortFunc(rows, func(a, b pageRow) int { return f.cmpRows(&a, &b) })
	return rows[min(offset, len(rows)):min(k, len(rows))], nil
}

// rebuildContainerSeenTx rewrites every row in a transaction of its own (after a
// maintenance run changed the history it is derived from).
func (s *Store) rebuildContainerSeenTx(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.rebuildContainerSeen(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
