package store

// Patch history, daily part (docs/HISTORY-DESIGN.md 2.4, section 1 retention):
// the daily count snapshot, the retention prune and VerifyHistory, the
// independent consistency check of every history table. All of it does nothing
// while history is disabled, except VerifyHistory, whose dimension checks hold
// either way.

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

// History state keys (history_state).
const (
	histKeyLastSnapshotDay = "last_snapshot_day"
	histKeyRecordingSince  = "recording_since"
	// histKeyThinnedThrough is the day below which daily_host_counts is already
	// thinned to Mondays (the prune's lower bound, so a run does not walk the
	// kept Monday rows of the whole history again).
	histKeyThinnedThrough = "daily_thinned_through"
)

// SnapshotDaily writes the daily count snapshot (daily_counts from count_rollup,
// daily_host_counts from finding_group_counts and, for containers, digest_counts x the host's containers per digest) when the UTC day of the
// store clock is past last_snapshot_day, in one transaction with the state
// mark. It reports whether it wrote. Safe to call at any rate and after a
// restart: one snapshot per day, never a duplicate. A day on which it did not
// run stays empty (no fill, the charts show the gap).
func (s *Store) SnapshotDaily(ctx context.Context) (bool, error) {
	if !s.hist.Enabled {
		return false, nil
	}
	now := s.histNow()
	today := histDay(now)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	last, err := histStateInt(ctx, tx, histKeyLastSnapshotDay, -1)
	if err != nil {
		return false, err
	}
	if last >= today {
		return false, nil
	}
	for _, q := range []string{
		`INSERT INTO daily_counts(day, sc, loc, tier_rank, sevrank, hasfix, n)
		 SELECT ?1, sc, loc, tier_rank, ` + sevRankSQL("severity") + `, hasfix, SUM(n) FROM count_rollup
		 GROUP BY sc, loc, tier_rank, 5, hasfix HAVING SUM(n) > 0`,
		`INSERT INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n)
		 SELECT ?1, h.id, 0, c.tier_rank, c.sevrank, c.hasfix, SUM(c.n)
		 FROM finding_group_counts c JOIN hist_hosts h ON h.name = c.host
		 GROUP BY h.id, c.tier_rank, c.sevrank, c.hasfix HAVING SUM(c.n) > 0`,
		`INSERT INTO daily_host_counts(day, host_id, loc, tier_rank, sevrank, hasfix, n)
		 SELECT ?1, h.id, 1, d.tier_rank, d.sevrank, d.hasfix, SUM(d.n * e.m)
		 FROM (SELECT image_digest AS dg, host, COUNT(*) AS m FROM containers WHERE scan_ref <> '' GROUP BY image_digest, host) e
		 JOIN digest_counts d ON d.digest = e.dg JOIN hist_hosts h ON h.name = e.host
		 GROUP BY h.id, d.tier_rank, d.sevrank, d.hasfix HAVING SUM(d.n * e.m) > 0`,
	} {
		if _, err := tx.ExecContext(ctx, q, today); err != nil { // #nosec G202 -- sevRankSQL is a constant fragment
			return false, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO history_state(k, v) VALUES (?, ?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v`, histKeyLastSnapshotDay, strconv.FormatInt(today, 10)); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO history_state(k, v) VALUES (?, ?)`,
		histKeyRecordingSince, strconv.FormatInt(now, 10)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// histStateInt reads an integer from history_state (def when absent).
func histStateInt(ctx context.Context, tx *sql.Tx, k string, def int64) (int64, error) {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k = ?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		return def, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("history_state %s: %w", k, err)
	}
	return n, nil
}

// histStateIntDB is histStateInt on the pool.
func (s *Store) histStateIntDB(ctx context.Context, k string, def int64) (int64, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k = ?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		return def, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("history_state %s: %w", k, err)
	}
	return n, nil
}

// HistoryPruned is what one PruneHistory run deleted.
type HistoryPruned struct {
	FindingLives  int64
	ImageLives    int64
	DailyHostRows int64
}

// PruneHistory applies the retention of docs/HISTORY-DESIGN.md:
//   - closed finding_life rows with closed_at older than RetainFindings (open
//     lives are never touched);
//   - image_life rows of digests retired for longer than RetainFindings;
//   - daily_host_counts rows older than RetainDailyHostCounts that are not on a
//     Monday (older weeks keep one day).
//
// Every other history table is kept forever. Rows go in batches of at most
// PruneBatch per transaction, so the writer is never held for long.
func (s *Store) PruneHistory(ctx context.Context) (HistoryPruned, error) {
	var out HistoryPruned
	if !s.hist.Enabled {
		return out, nil
	}
	now := s.histNow()
	cut := now - int64(s.hist.RetainFindings.Seconds())
	cutDay := histDay(now - int64(s.hist.RetainDailyHostCounts.Seconds()))
	var err error
	if out.FindingLives, err = s.pruneBatches(ctx,
		`DELETE FROM finding_life WHERE id IN (SELECT id FROM finding_life WHERE closed_at IS NOT NULL AND closed_at < ?1 LIMIT ?2)`, cut); err != nil {
		return out, err
	}
	if out.ImageLives, err = s.pruneBatches(ctx,
		`DELETE FROM image_life WHERE id IN (SELECT l.id FROM image_life l JOIN hist_digests d ON d.id = l.digest_id
		   WHERE d.retired_at IS NOT NULL AND d.retired_at < ?1 LIMIT ?2)`, cut); err != nil {
		return out, err
	}
	if out.ImageLives > 0 { // the dates of the container findings follow the lives of the images
		if err := s.rebuildContainerSeenTx(ctx); err != nil {
			return out, err
		}
	}
	// Day 4 (1970-01-05) was a Monday: keep the days with (day+3) % 7 = 0. Rows are
	// only ever written for the current day, so everything below the day the last
	// completed run thinned through is already thinned: start there.
	lower, err := s.histStateIntDB(ctx, histKeyThinnedThrough, 0)
	if err != nil {
		return out, err
	}
	if lower > cutDay {
		lower = 0 // the clock or the retention went back: do not trust the mark
	}
	if out.DailyHostRows, err = s.pruneBatches(ctx,
		`DELETE FROM daily_host_counts WHERE (day, host_id, loc, tier_rank, sevrank, hasfix) IN (
		   SELECT day, host_id, loc, tier_rank, sevrank, hasfix FROM daily_host_counts
		   WHERE day >= ?3 AND day < ?1 AND (day + 3) % 7 <> 0 LIMIT ?2)`, cutDay, lower); err != nil {
		return out, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO history_state(k, v) VALUES (?, ?)
		ON CONFLICT(k) DO UPDATE SET v = excluded.v`, histKeyThinnedThrough, strconv.FormatInt(cutDay, 10)); err != nil {
		return out, err
	}
	return out, nil
}

// pruneBatches runs a DELETE with the parameters (?1 = cut, ?2 = batch size)
// in separate transactions until a batch deletes fewer rows than the limit.
func (s *Store) pruneBatches(ctx context.Context, q string, cut int64, extra ...any) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		res, err := s.db.ExecContext(ctx, q, append([]any{cut, s.hist.PruneBatch}, extra...)...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < int64(s.hist.PruneBatch) {
			return total, nil
		}
	}
}

// histInvariant is one check of VerifyHistory: a query that counts the
// violating rows (0 = consistent).
type histInvariant struct {
	name, query string
	// onlyEnabled: the check compares history with the current-state tables and
	// only holds while the hooks run.
	onlyEnabled bool
	// needs: the check runs only when this history table has rows (recording
	// has started for that import path; the backfill is resumable).
	needs string
	args  func(s *Store) []any
}

// histRetainDay is the first day the activity recount covers: pruned lives take
// their counters' sources with them, the older counters stay.
func histRetainDay(s *Store) []any {
	return []any{histDay(s.histNow() - int64(s.hist.RetainFindings.Seconds()))}
}

// histThinDay is the first day of the daily resolution of daily_host_counts.
func histThinDay(s *Store) []any {
	return []any{histDay(s.histNow() - int64(s.hist.RetainDailyHostCounts.Seconds()))}
}

// histEpisodeCTE is the CTE fl_ep over finding_life with, per row, pmax (the latest
// close of the rows of the same host and CVE that opened before it, a never-closed
// row counts as infinitely late) and nmin (the earliest open of the rows that close
// strictly after it; rows that close in the same second end the episode together,
// and rn = 1 picks one of them, a row closed as fixed first: when a package update
// and a removal end a CVE at the same second, the episode is fixed). A CVE on a host is open as long as any of its rows is open; a row
// starts such an episode when pmax is NULL or before its own open, and ends it
// when nmin is NULL or after its own close. Rows touching (one closes at the time
// the next opens) are one episode. opened and fixed count episodes, one per
// (host, CVE), not one per finding row (one kernel update closes every kernel CVE
// once per binary package). The restriction is the WHERE of the CTE source.
const histEpisodeCTE = `fl_ep AS (` + histEpisodeSel + ` FROM finding_life)`

const histEpisodeSel = `SELECT host_id, vuln_id, opened_at, closed_at, reason, flags,
  MAX(COALESCE(closed_at, 4611686018427387904)) OVER (PARTITION BY host_id, vuln_id ORDER BY opened_at, id
    ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS pmax,
  MIN(opened_at) OVER (PARTITION BY host_id, vuln_id ORDER BY COALESCE(closed_at, 4611686018427387904)
    RANGE BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING) AS nmin,
  ROW_NUMBER() OVER (PARTITION BY host_id, vuln_id, closed_at ORDER BY (reason = 1) DESC, id) AS rn`

// histActivitySrc recomputes daily_host_activity from the source tables. Lives
// flagged backfilled (flags & 1) are not counted as opened (their close is a real event and is counted); baseline deployments (from_after = 0) are
// not events and are not counted. The statement ends in the CTEs src and act.
const histActivitySrc = `
WITH ` + histEpisodeCTE + `,
src(day, host_id, pkg_changed, opened, fixed, removed, db_closed, deploys) AS (
 SELECT day, host_id, SUM(a), SUM(b), SUM(c), SUM(d), SUM(e), SUM(f) FROM (
  SELECT observed_at / 86400 AS day, host_id, 1 AS a, 0 AS b, 0 AS c, 0 AS d, 0 AS e, 0 AS f FROM pkg_changes
  UNION ALL SELECT opened_at / 86400, host_id, 0, 1, 0, 0, 0, 0 FROM fl_ep WHERE flags & 1 = 0 AND (pmax IS NULL OR pmax < opened_at)
  UNION ALL SELECT closed_at / 86400, host_id, 0, 0, 1, 0, 0, 0 FROM fl_ep
            WHERE closed_at IS NOT NULL AND reason = 1 AND rn = 1 AND (nmin IS NULL OR nmin > closed_at)
  UNION ALL SELECT closed_at / 86400, host_id, 0, 0, 0, reason = 2, reason = 3, 0 FROM finding_life
            WHERE closed_at IS NOT NULL AND reason IN (2, 3)
  UNION ALL SELECT from_at / 86400, host_id, 0, 0, 0, 0, 0, 1 FROM container_deploy WHERE from_after > 0
 ) WHERE day >= ?1 GROUP BY day, host_id),
act(day, host_id, pkg_changed, opened, fixed, removed, db_closed, deploys) AS (
 SELECT day, host_id, pkg_changed, opened, fixed, removed, db_closed, deploys FROM daily_host_activity
  WHERE day >= ?1 AND (pkg_changed <> 0 OR opened <> 0 OR fixed <> 0 OR removed <> 0 OR db_closed <> 0 OR deploys <> 0))
`

var histInvariants = []histInvariant{
	// Dimensions (hold with history on or off).
	{name: "hosts without a matching live hist_hosts row", query: `SELECT COUNT(*) FROM hosts h LEFT JOIN hist_hosts d ON d.name = h.name
		WHERE d.id IS NULL OR d.gone_at IS NOT NULL OR d.tenant_id <> COALESCE(h.tenant_id, '') OR d.zabbix_id <> h.zabbix_id`},
	{name: "hist_hosts rows of missing hosts not marked gone", query: `SELECT COUNT(*) FROM hist_hosts WHERE gone_at IS NULL AND name NOT IN (SELECT name FROM hosts)`},
	{name: "digests without a hist_digests row", query: `SELECT COUNT(*) FROM (SELECT digest FROM image_scans UNION SELECT image_digest FROM containers WHERE image_digest <> '')
		WHERE digest NOT IN (SELECT digest FROM hist_digests)`},
	{name: "hist_digests: scan times out of order", query: `SELECT COUNT(*) FROM hist_digests
		WHERE (first_scan_at IS NOT NULL AND scan_ok_at IS NOT NULL AND scan_ok_at < first_scan_at) OR (scan_ok_at IS NOT NULL AND first_scan_at IS NULL)`},

	// Dangling keys.
	{name: "finding_life with an unknown host_id", query: `SELECT COUNT(*) FROM finding_life WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "pkg_changes with an unknown host_id", query: `SELECT COUNT(*) FROM pkg_changes WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "pkg_last_good with an unknown host_id", query: `SELECT COUNT(*) FROM pkg_last_good WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "host_events with an unknown host_id", query: `SELECT COUNT(*) FROM host_events WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "container_deploy with an unknown host_id", query: `SELECT COUNT(*) FROM container_deploy WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "container_deploy with an unknown digest_id", query: `SELECT COUNT(*) FROM container_deploy
		WHERE digest_id NOT IN (SELECT id FROM hist_digests) OR (COALESCE(prev_digest_id, 0) <> 0 AND prev_digest_id NOT IN (SELECT id FROM hist_digests))`},
	{name: "image_life with an unknown digest_id", query: `SELECT COUNT(*) FROM image_life WHERE digest_id NOT IN (SELECT id FROM hist_digests)`},
	{name: "image_transitions with an unknown digest_id", query: `SELECT COUNT(*) FROM image_transitions
		WHERE from_digest_id NOT IN (SELECT id FROM hist_digests) OR to_digest_id NOT IN (SELECT id FROM hist_digests)`},
	{name: "daily_host_counts with an unknown host_id", query: `SELECT COUNT(*) FROM daily_host_counts WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},
	{name: "daily_host_activity with an unknown host_id", query: `SELECT COUNT(*) FROM daily_host_activity WHERE host_id NOT IN (SELECT id FROM hist_hosts)`},

	// finding_life: interval and state shape.
	{name: "finding_life: duplicate open life of one key", query: `SELECT COUNT(*) FROM (SELECT 1 FROM finding_life WHERE closed_at IS NULL
		GROUP BY host_id, ecosystem, vuln_id, gs HAVING COUNT(*) > 1)`},
	{name: "finding_life: open life with closing fields", query: `SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL
		AND (reason IS NOT NULL OR closed_after IS NOT NULL OR fixed_to IS NOT NULL OR pkg_change_id IS NOT NULL)`},
	{name: "finding_life: closed life without a valid reason", query: `SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL
		AND (reason IS NULL OR reason NOT IN (1, 2, 3, 4))`},
	{name: "finding_life: closed before opened", query: `SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL AND closed_at < opened_at`},
	{name: "finding_life: opened_after later than opened_at", query: `SELECT COUNT(*) FROM finding_life WHERE opened_after > opened_at`},
	{name: "finding_life: closed_after later than closed_at", query: `SELECT COUNT(*) FROM finding_life WHERE closed_at IS NOT NULL AND closed_after IS NOT NULL AND closed_after > closed_at`},
	{name: "finding_life: invalid severity or tier rank", query: `SELECT COUNT(*) FROM finding_life WHERE sevrank NOT BETWEEN 0 AND 4 OR tier_rank < 0`},
	{name: "finding_life: fixed without a package change of that host", query: `SELECT COUNT(*) FROM finding_life l WHERE l.reason = 1
		AND (l.pkg_change_id IS NULL OR NOT EXISTS (SELECT 1 FROM pkg_changes c WHERE c.id = l.pkg_change_id AND c.host_id = l.host_id))`},
	{name: "finding_life: package change on a life that was not fixed or removed", query: `SELECT COUNT(*) FROM finding_life WHERE pkg_change_id IS NOT NULL AND reason IS NOT NULL AND reason NOT IN (1, 2)`},
	{name: "pkg_changes: fixed_count below the CVEs it closed", query: `SELECT COUNT(*) FROM pkg_changes c
		WHERE c.fixed_count < (SELECT COUNT(DISTINCT l.vuln_id) FROM finding_life l WHERE l.pkg_change_id = c.id AND l.reason = 1)`},
	// Current state against the open lives: every finding group has an open life;
	// an open life of a live host without a group is a missed close unless the
	// last scan failed or had a limit (nothing may be closed then).
	{name: "finding_groups without an open finding_life", onlyEnabled: true, needs: "finding_life",
		query: `SELECT COUNT(*) FROM finding_groups g JOIN hist_hosts h ON h.name = g.host AND h.gone_at IS NULL
		WHERE NOT EXISTS (SELECT 1 FROM finding_life l WHERE l.closed_at IS NULL AND l.host_id = h.id AND l.ecosystem = g.ecosystem AND l.vuln_id = g.vuln_id AND l.gs = g.gs)
		  AND NOT EXISTS (SELECT 1 FROM host_events e WHERE e.host_id = h.id AND e.kind = 'returned' AND e.at > h.scan_ok_at)`}, // a host back after the sweeper closed its lives: the next scan reopens them
	{name: "open finding_life without a finding group (missed close)", onlyEnabled: true, needs: "finding_life",
		query: `SELECT COUNT(*) FROM finding_life l JOIN hist_hosts h ON h.id = l.host_id AND h.gone_at IS NULL
		WHERE l.closed_at IS NULL AND h.name IN (SELECT name FROM hosts)
		  AND h.name NOT IN (SELECT host FROM scan_state WHERE limits <> '' OR ok = 0)
		  AND NOT EXISTS (SELECT 1 FROM finding_groups g WHERE g.host = h.name AND g.ecosystem = l.ecosystem AND g.vuln_id = l.vuln_id AND g.gs = l.gs)`},

	// Host events, gaps, package changes.
	{name: "host_events: until_at before at", query: `SELECT COUNT(*) FROM host_events WHERE until_at IS NOT NULL AND until_at < at`},
	{name: "host_events: more than one open gap of a kind (and stream) per host", query: `SELECT COUNT(*) FROM (SELECT 1 FROM host_events WHERE until_at IS NULL AND kind LIKE 'gap\_%' ESCAPE '\'
		GROUP BY host_id, kind, CASE WHEN kind = 'gap_inventory' THEN a ELSE '' END HAVING COUNT(*) > 1)`}, // gap_inventory: one per stream (a)
	{name: "hist_hosts: pkg_gap_since without an open gap_inventory event", query: `SELECT COUNT(*) FROM hist_hosts h WHERE h.pkg_gap_since IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM host_events e WHERE e.host_id = h.id AND e.kind = 'gap_inventory' AND e.until_at IS NULL)`},
	{name: "host_events: open gap_inventory event without pkg_gap_since", query: `SELECT COUNT(*) FROM host_events e JOIN hist_hosts h ON h.id = e.host_id
		WHERE e.kind = 'gap_inventory' AND e.until_at IS NULL AND h.pkg_gap_since IS NULL`},
	{name: "pkg_last_good rows of a host without a package gap", query: `SELECT COUNT(*) FROM pkg_last_good g JOIN hist_hosts h ON h.id = g.host_id WHERE h.pkg_gap_since IS NULL`},
	{name: "pkg_changes: window or version shape", query: `SELECT COUNT(*) FROM pkg_changes WHERE window_from > window_to OR old_version = new_version
		OR (exact_at IS NOT NULL AND (exact_at < window_from OR exact_at > window_to))`},
	{name: "pkg_changes: link without an approval", query: `SELECT COUNT(*) FROM pkg_changes WHERE (link > 0 AND approval_id = 0) OR link NOT IN (0, 1, 2)`},

	// Containers and images.
	{name: "container_deploy: duplicate open deployment of a container", query: `SELECT COUNT(*) FROM (SELECT 1 FROM container_deploy WHERE to_at IS NULL
		GROUP BY host_id, container HAVING COUNT(*) > 1)`},
	{name: "container_deploy: closed before opened or half closed", query: `SELECT COUNT(*) FROM container_deploy
		WHERE (to_at IS NOT NULL AND to_at < from_at) OR (to_at IS NULL AND to_after IS NOT NULL) OR from_after > from_at`},
	// A name listed twice by one host has several digests and one open deployment:
	// the group is right when the open deployment matches any of its digests.
	{name: "containers of live hosts without an open container_deploy of that digest", onlyEnabled: true, needs: "container_deploy",
		query: `SELECT COUNT(*) FROM (SELECT c.host, c.name, h.id AS hid FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
		WHERE c.image_digest <> '' GROUP BY c.host, c.name) g
		WHERE NOT EXISTS (SELECT 1 FROM container_deploy x JOIN hist_digests d ON d.id = x.digest_id
		  WHERE x.to_at IS NULL AND x.host_id = g.hid AND x.container = g.name
		    AND d.digest IN (SELECT k.image_digest FROM containers k WHERE k.host = g.host AND k.name = g.name AND k.image_digest <> ''))`},
	{name: "image_life: duplicate open life of one key", query: `SELECT COUNT(*) FROM (SELECT 1 FROM image_life WHERE closed_at IS NULL
		GROUP BY digest_id, vuln_id, pkg HAVING COUNT(*) > 1)`},
	{name: "image_life: closed life without reason 3, closed before opened, or open life with a reason", query: `SELECT COUNT(*) FROM image_life
		WHERE (closed_at IS NOT NULL AND (reason IS NOT 3 OR closed_at < opened_at)) OR (closed_at IS NULL AND reason IS NOT NULL)`},
	{name: "image_life: invalid severity, tier or initial flag", query: `SELECT COUNT(*) FROM image_life WHERE sevrank NOT BETWEEN 0 AND 4 OR tier_rank < 0 OR initial NOT IN (0, 1)`},
	{name: "image_findings without an open image_life", onlyEnabled: true, needs: "image_life",
		query: `SELECT COUNT(*) FROM image_findings f JOIN hist_digests d ON d.digest = f.digest
		WHERE NOT EXISTS (SELECT 1 FROM image_life l WHERE l.closed_at IS NULL AND l.digest_id = d.id AND l.vuln_id = f.vuln_id AND l.pkg = f.pkg)`},
	{name: "open image_life without an image finding (missed close)", onlyEnabled: true, needs: "image_life",
		query: `SELECT COUNT(*) FROM image_life l JOIN hist_digests d ON d.id = l.digest_id
		WHERE l.closed_at IS NULL AND d.retired_at IS NULL AND d.digest IN (SELECT digest FROM image_scans WHERE ok = 1 AND limits = '')
		  AND NOT EXISTS (SELECT 1 FROM image_findings f WHERE f.digest = d.digest AND f.vuln_id = l.vuln_id AND f.pkg = l.pkg)`},

	{name: "container_deploy: prev digest equals the digest, or a baseline row with a prev digest", query: `SELECT COUNT(*) FROM container_deploy
		WHERE prev_digest_id = digest_id OR (from_after = 0 AND COALESCE(prev_digest_id, 0) <> 0)`},
	{name: "open container_deploy of a live host with a known docker list but no such container", onlyEnabled: true, needs: "container_deploy",
		query: `SELECT COUNT(*) FROM container_deploy x JOIN hist_hosts h ON h.id = x.host_id AND h.gone_at IS NULL
		JOIN hosts o ON o.name = h.name AND o.docker_state = 'ok'
		WHERE x.to_at IS NULL AND NOT EXISTS (SELECT 1 FROM containers c WHERE c.host = h.name AND c.name = x.container)`},
	{name: "hist_digests marked retired while a container deployment is open", query: `SELECT COUNT(*) FROM hist_digests d WHERE d.retired_at IS NOT NULL
		AND EXISTS (SELECT 1 FROM container_deploy x WHERE x.digest_id = d.id AND x.to_at IS NULL)`},
	{name: "image_life.run differs from the open container deployments of its digest", needs: "image_life",
		query: `SELECT (SELECT COUNT(*) FROM image_life l INDEXED BY il_run WHERE l.run = 1
		AND NOT EXISTS (SELECT 1 FROM container_deploy x WHERE x.digest_id = l.digest_id AND x.to_at IS NULL))
		+ (SELECT COUNT(*) FROM image_life l WHERE l.run = 0 AND l.digest_id IN (SELECT digest_id FROM container_deploy WHERE to_at IS NULL))`},
	{name: "image_transitions: negative counts or same digest", query: `SELECT COUNT(*) FROM image_transitions WHERE fixed < 0 OR introduced < 0 OR from_digest_id = to_digest_id`},
	{name: "digest_gaps: unknown digest, until before from, or two open gaps", query: `SELECT
		(SELECT COUNT(*) FROM digest_gaps WHERE digest_id NOT IN (SELECT id FROM hist_digests) OR (until_at IS NOT NULL AND until_at < from_at) OR kind NOT IN ('failed', 'limits'))
		+ (SELECT COUNT(*) FROM (SELECT 1 FROM digest_gaps WHERE until_at IS NULL GROUP BY digest_id HAVING COUNT(*) > 1))`},
	{name: "digest_gaps: open gap of a digest whose last scan was clean", onlyEnabled: true, needs: "image_life",
		query: `SELECT COUNT(*) FROM digest_gaps g JOIN hist_digests d ON d.id = g.digest_id
		WHERE g.until_at IS NULL AND d.digest IN (SELECT digest FROM image_scans WHERE ok = 1 AND limits = '')`},

	// KEV flag history.
	{name: "cve_flag_history: to_at before from_at", query: `SELECT COUNT(*) FROM cve_flag_history WHERE to_at IS NOT NULL AND to_at < from_at`},
	{name: "cve_flag_history: overlapping intervals or two open intervals", query: `SELECT
		(SELECT COUNT(*) FROM (SELECT 1 FROM cve_flag_history WHERE to_at IS NULL GROUP BY vuln_id, flag HAVING COUNT(*) > 1))
		+ (SELECT COUNT(*) FROM cve_flag_history a JOIN cve_flag_history b ON a.vuln_id = b.vuln_id AND a.flag = b.flag AND a.from_at < b.from_at
		   WHERE a.to_at IS NULL OR a.to_at > b.from_at)`},
	{name: "KEV catalogue differs from the open kev flag intervals", onlyEnabled: true, needs: "cve_flag_history",
		query: `SELECT (SELECT COUNT(*) FROM kev WHERE cve NOT IN (SELECT vuln_id FROM cve_flag_history WHERE flag = 'kev' AND to_at IS NULL))
		+ (SELECT COUNT(*) FROM cve_flag_history WHERE flag = 'kev' AND to_at IS NULL AND vuln_id NOT IN (SELECT cve FROM kev))`},

	// Daily snapshots.
	{name: "daily tables: empty or negative counts", query: `SELECT (SELECT COUNT(*) FROM daily_counts WHERE n <= 0) + (SELECT COUNT(*) FROM daily_host_counts WHERE n <= 0)`},
	{name: "daily_counts: a day after last_snapshot_day", query: `SELECT COUNT(*) FROM daily_counts WHERE day > COALESCE((SELECT CAST(v AS INTEGER) FROM history_state WHERE k = 'last_snapshot_day'), -1)`},
	{name: "daily_counts and daily_host_counts totals differ on a day", args: histThinDay,
		query: `SELECT (SELECT COUNT(*) FROM (
		  SELECT day, loc, SUM(n) FROM daily_counts WHERE sc = '*' AND day >= ?1 GROUP BY day, loc
		  EXCEPT SELECT day, loc, SUM(n) FROM daily_host_counts WHERE day >= ?1 GROUP BY day, loc))
		+ (SELECT COUNT(*) FROM (
		  SELECT day, loc, SUM(n) FROM daily_host_counts WHERE day >= ?1 GROUP BY day, loc
		  EXCEPT SELECT day, loc, SUM(n) FROM daily_counts WHERE sc = '*' AND day >= ?1 GROUP BY day, loc))`},
	{name: "daily_host_counts: non-Monday rows older than the daily window", args: histThinDay,
		query: `SELECT COUNT(*) FROM daily_host_counts WHERE day < ?1 AND (day + 3) % 7 <> 0`},

	{name: "weekly_host_activity differs from the sums of daily_host_activity", query: `SELECT (SELECT COUNT(*) FROM (
		  SELECT (day + 3) / 7, host_id, SUM(opened), SUM(fixed) FROM daily_host_activity GROUP BY 1, host_id HAVING SUM(opened) <> 0 OR SUM(fixed) <> 0
		  EXCEPT SELECT week, host_id, opened, fixed FROM weekly_host_activity))
		+ (SELECT COUNT(*) FROM (
		  SELECT week, host_id, opened, fixed FROM weekly_host_activity WHERE opened <> 0 OR fixed <> 0
		  EXCEPT SELECT (day + 3) / 7, host_id, SUM(opened), SUM(fixed) FROM daily_host_activity GROUP BY 1, host_id))`},

	// Activity recount from the source tables.
	{name: "daily_host_activity differs from the recount of its source tables", args: histRetainDay,
		query: histActivitySrc + `SELECT (SELECT COUNT(*) FROM (SELECT * FROM src EXCEPT SELECT * FROM act))
		 + (SELECT COUNT(*) FROM (SELECT * FROM act EXCEPT SELECT * FROM src))`},
}

// histNeedsSQL answers, per history table, whether recording has started.
var histNeedsSQL = map[string]string{
	"finding_life":     `SELECT EXISTS (SELECT 1 FROM finding_life)`,
	"image_life":       `SELECT EXISTS (SELECT 1 FROM image_life)`,
	"container_deploy": `SELECT EXISTS (SELECT 1 FROM container_deploy)`,
	"cve_flag_history": `SELECT EXISTS (SELECT 1 FROM cve_flag_history)`,
}

// VerifyHistory checks every invariant of the history tables from the rows
// themselves (docs/HISTORY-DESIGN.md) and returns one line per violated
// invariant with the number of rows that break it; empty means consistent. The
// checks that compare history with the current-state tables run only while
// history is enabled and the history table of that import path has rows.
// Nothing is written.
func (s *Store) VerifyHistory(ctx context.Context) ([]string, error) {
	var bad []string
	started := map[string]bool{}
	for _, inv := range histInvariants {
		if inv.onlyEnabled && !s.hist.Enabled {
			continue
		}
		if inv.needs != "" {
			on, ok := started[inv.needs]
			if !ok {
				if err := s.db.QueryRowContext(ctx, histNeedsSQL[inv.needs]).Scan(&on); err != nil {
					return nil, fmt.Errorf("history verify %s: %w", inv.needs, err)
				}
				started[inv.needs] = on
			}
			if !on {
				continue
			}
		}
		var args []any
		if inv.args != nil {
			args = inv.args(s)
		}
		var n int64
		if err := s.db.QueryRowContext(ctx, inv.query, args...).Scan(&n); err != nil {
			return nil, fmt.Errorf("history verify %q: %w", inv.name, err)
		}
		if n > 0 {
			bad = append(bad, fmt.Sprintf("%s: %d", inv.name, n))
		}
	}
	return bad, nil
}
