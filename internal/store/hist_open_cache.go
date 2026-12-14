package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
)

// Counters of the two kinds of work, for tests and the scale test.
var histOpenFullBuilds, histOpenRepairs atomic.Int64

// histOpenValid is true for a meta row m that no mark after its applied_seq makes wrong.
const histOpenValid = `NOT EXISTS (SELECT 1 FROM hist_open_dirty d WHERE d.seq>m.applied_seq AND (m.end_key=-1 OR d.t<=m.end_key))`

// histOpenDirtyCap is the number of marked CVEs after which every entry is dropped (an entry nobody
// reads again holds the marks back).
const histOpenDirtyCap = 100000

// The list "open CVEs on a day" of a scope (the whole fleet or the tenants of a user) is kept in
// hist_open_cache (migration 0141). An entry is built by EnsureHistOpen (a write) and read by
// HistoryOpenCVEsOnDay (a read, on the read pool). An entry is named by the scope (Scope.json) and the end_key.
//
// Upkeep is per CVE (migration 0189). A change of a life marks its CVE in hist_open_dirty (the triggers do it
// only while an entry exists). An entry is valid while no CVE was marked after the entry was built or repaired
// (applied_seq) for a time that the entry covers. EnsureHistOpen repairs a stale entry for the marked CVEs
// alone: it deletes their rows, counts them again from the lives and writes them back. It builds the whole
// entry again only when there is none, when many CVEs are marked, or when a host moved, left or came back
// (the triggers of 0141 delete the meta rows then).

// histOpenLatest is the end_key of "the latest state": every end at or after the store clock.
// For such an end no life has closed and no host has left yet (the times are never ahead of the
// clock), so the open lives are the ones with closed_at NULL on hosts with gone_at NULL.
const histOpenLatest = -1

// histOpenKeep is the number of entries that stay cached (the most recently built ones).
const histOpenKeep = 24

// histOpenKey maps the end of a read to its entry and to the time to compute it at.
func (s *Store) histOpenKey(end int64) (key, at int64) {
	if now := s.now().Unix(); end >= now {
		return histOpenLatest, now
	}
	return end, end
}

// histOpenCacheable reports whether the list of the scope is kept (a scope of tenants or all, not one host).
func histOpenCacheable(sc Scope) bool { return !sc.Empty() && sc.host == "" }

// histOpenCached reads one page from the entry of the scope and end. ok is false when there is no valid entry.
func (s *Store) histOpenCached(ctx context.Context, sc Scope, end int64, sortKey string, desc bool, limit, offset int) (rows []HistOpenCVE, total int, ok bool, err error) {
	key, _ := s.histOpenKey(end)
	scope := sc.json()
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	col := map[string]string{"cve": "vuln_id", "severity": "sevrank", "hosts": "hosts", "packages": "pkgs", "opened": "first_opened"}[sortKey]
	// one transaction: a change between the meta row and the rows must not mix two states
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, `SELECT n FROM hist_open_meta m WHERE scope=? AND end_key=? AND `+histOpenValid, scope, key).Scan(&total); err != nil {
		if err == sql.ErrNoRows {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	rows, err = queryAllTx(ctx, tx, `SELECT vuln_id, sevrank, hosts, pkgs, first_opened FROM hist_open_cache WHERE scope=?1 AND end_key=?2
 ORDER BY `+col+` `+dir+`, vuln_id LIMIT ?3 OFFSET ?4`, // #nosec G202 -- col and dir come from fixed whitelists
		func(r *sql.Rows, v *HistOpenCVE) error {
			return r.Scan(&v.Vuln, &v.SevRank, &v.Hosts, &v.Packages, &v.FirstOpened)
		}, scope, key, limit, offset)
	if err != nil {
		return nil, 0, false, err
	}
	return rows, total, true, nil
}

// EnsureHistOpen builds the cached list of the scope for the end of a read when it has none, in
// one write transaction (no change can come between the lives it reads and the meta row it
// writes). It is cheap when the entry is valid. The pages call it before they read.
func (s *Store) EnsureHistOpen(ctx context.Context, sc Scope, end int64) error {
	if !histOpenCacheable(sc) {
		return nil
	}
	key, at := s.histOpenKey(end)
	scope := sc.json()
	var one int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM hist_open_meta m WHERE scope=? AND end_key=? AND `+histOpenValid, scope, key).Scan(&one); err == nil {
		return nil
	} else if err != sql.ErrNoRows {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n, applied int64
	err = tx.QueryRowContext(ctx, `SELECT n, applied_seq FROM hist_open_meta WHERE scope=? AND end_key=?`, scope, key).Scan(&n, &applied)
	switch {
	case err == sql.ErrNoRows:
		err = buildHistOpen(ctx, tx, scope, key, at)
	case err != nil:
		return err
	default:
		err = repairHistOpen(ctx, tx, scope, key, at, n, applied)
	}
	if err != nil {
		return err
	}
	if err := pruneHistOpenDirty(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// repairHistOpen brings a stale entry up to date for the CVEs marked since applied. It builds the entry
// again when more than a quarter of its CVEs (at least 300) are marked: then the single seeks cost more.
func repairHistOpen(ctx context.Context, tx *sql.Tx, scope string, key, at, n, applied int64) error {
	ids, err := queryAllTx(ctx, tx, `SELECT vuln_id FROM hist_open_dirty WHERE seq>?1 AND (?2=-1 OR t<=?2)`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, applied, key)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if int64(len(ids)) > max(300, n/4) {
		return buildHistOpen(ctx, tx, scope, key, at)
	}
	histOpenRepairs.Add(1)
	js, _ := json.Marshal(ids) // never fails
	del, err := tx.ExecContext(ctx, `DELETE FROM hist_open_cache WHERE scope=?1 AND end_key=?2 AND vuln_id IN (SELECT value FROM json_each(?3))`, scope, key, string(js))
	if err != nil {
		return err
	}
	dn, err := del.RowsAffected()
	if err != nil {
		return err
	}
	ins, err := tx.ExecContext(ctx, histOpenGroupCVE+`INSERT INTO hist_open_cache(scope, end_key, vuln_id, sevrank, hosts, pkgs, first_opened)
 SELECT ?3, ?5, vuln_id, sv, hc, pc, fo FROM g`, at, 0, scope, string(js), key)
	if err != nil {
		return err
	}
	in, err := ins.RowsAffected()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE hist_open_meta SET n=n-?1+?2, applied_seq=(SELECT seq FROM hist_open_state) WHERE scope=?3 AND end_key=?4`, dn, in, scope, key)
	return err
}

// pruneHistOpenDirty drops the marks that every entry has seen. Too many marks drop all entries.
func pruneHistOpenDirty(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM hist_open_dirty WHERE seq <= COALESCE((SELECT MIN(applied_seq) FROM hist_open_meta), (SELECT seq FROM hist_open_state))`); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hist_open_dirty`).Scan(&n); err != nil {
		return err
	}
	if n > histOpenDirtyCap {
		if _, err := tx.ExecContext(ctx, `DELETE FROM hist_open_meta`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM hist_open_dirty`)
		return err
	}
	return nil
}

// histOpenGroupCVE is histOpenGroup for the CVEs of the JSON array ?4 only. It seeks the lives of each CVE
// by index (fl_open_cover for the open ones, fl_vuln for the closed ones); the other columns are as above.
const histOpenGroupCVE = `WITH ok AS MATERIALIZED (SELECT h.id FROM hist_hosts h WHERE ` + histScopeCond + ` AND (h.gone_at IS NULL OR h.gone_at>?1)),
 d AS (
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_open_cover
  WHERE l.vuln_id IN (SELECT value FROM json_each(?4)) AND l.closed_at IS NULL AND l.opened_at<=?1 AND ?2>=0 AND l.host_id IN (SELECT id FROM ok)
 UNION ALL
 SELECT l.vuln_id, l.sevrank, l.host_id, l.gs, l.opened_at FROM finding_life l INDEXED BY fl_vuln
  WHERE l.vuln_id IN (SELECT value FROM json_each(?4)) AND l.closed_at>?1 AND l.opened_at<=?1 AND ?2>=0 AND l.host_id IN (SELECT id FROM ok)),
 g AS (SELECT vuln_id, MIN(sevrank) sv, COUNT(DISTINCT host_id) hc, COUNT(DISTINCT gs) pc, MIN(opened_at) fo FROM d GROUP BY vuln_id)
`

// buildHistOpen replaces the entry (scope, key) by the list computed at time at, drops the entries
// beyond histOpenKeep (the oldest built) and the rows of entries that have no meta row.
func buildHistOpen(ctx context.Context, tx *sql.Tx, scope string, key, at int64) error {
	histOpenFullBuilds.Add(1)
	if _, err := tx.ExecContext(ctx, `DELETE FROM hist_open_meta WHERE scope=? AND end_key=?`, scope, key); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hist_open_meta WHERE (scope, end_key) NOT IN (SELECT scope, end_key FROM hist_open_meta ORDER BY built_seq DESC LIMIT ?)`, histOpenKeep-1); err != nil {
		return err
	}
	// the rows of entries without a meta row (a trigger or the cap dropped it): one seek for each entry
	scopeCur, keyCur := "", int64(-1<<62)
	for {
		var sc string
		var k int64
		err := tx.QueryRowContext(ctx, `SELECT scope, end_key FROM hist_open_cache WHERE (scope, end_key) > (?, ?) ORDER BY scope, end_key LIMIT 1`, scopeCur, keyCur).Scan(&sc, &k)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			return err
		}
		scopeCur, keyCur = sc, k
		var one int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM hist_open_meta WHERE scope=? AND end_key=?`, sc, k).Scan(&one); err == sql.ErrNoRows {
			if _, err := tx.ExecContext(ctx, `DELETE FROM hist_open_cache WHERE scope=? AND end_key=?`, sc, k); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
	}
	res, err := tx.ExecContext(ctx, histOpenGroup+`INSERT INTO hist_open_cache(scope, end_key, vuln_id, sevrank, hosts, pkgs, first_opened)
 SELECT ?3, ?4, vuln_id, sv, hc, pc, fo FROM g`, at, 0, scope, key)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO hist_open_meta(scope, end_key, n, built_seq, applied_seq) VALUES (?,?,?,(SELECT COALESCE(MAX(built_seq),0)+1 FROM hist_open_meta),(SELECT seq FROM hist_open_state))`, scope, key, n)
	return err
}

// verifyHistOpen recomputes every valid entry from the lives and reports each one that differs.
func (s *Store) verifyHistOpen(ctx context.Context, tx *sql.Tx, cmp func(name, cols, a, b string) error) error {
	keys, err := queryAllTx(ctx, tx, `SELECT scope, end_key FROM hist_open_meta m WHERE `+histOpenValid, func(r *sql.Rows, v *histOpenKeyRow) error { return r.Scan(&v.scope, &v.key) })
	if err != nil {
		return err
	}
	for _, k := range keys {
		at := k.key
		if k.key == histOpenLatest {
			at = s.now().Unix()
		}
		stored := fmt.Sprintf(`(SELECT vuln_id, sevrank, hosts, pkgs, first_opened FROM hist_open_cache WHERE scope=%s AND end_key=%d)`, sqlQuote(k.scope), k.key)
		fresh := fmt.Sprintf(`(%s SELECT vuln_id, sv, hc, pc, fo FROM g)`, histOpenGroupLit(at, k.scope))
		if err := cmp(fmt.Sprintf("hist_open_cache[%s,%d]", k.scope, k.key), "*", stored, fresh); err != nil {
			return err
		}
	}
	return nil
}

type histOpenKeyRow struct {
	scope string
	key   int64
}

func sqlQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }

// histOpenGroupLit is histOpenGroup with its parameters written in: the scope at time at.
func histOpenGroupLit(at int64, scope string) string {
	return strings.NewReplacer("?1", strconv.FormatInt(at, 10), "?2", "0", "?3", sqlQuote(scope)).Replace(histOpenGroup)
}
