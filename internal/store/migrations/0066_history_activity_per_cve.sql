-- Patch history: opened and fixed count one per (host, CVE), not one per finding
-- row. One kernel update closes each kernel CVE once per binary package, so the
-- old counters were inflated many times over. A CVE on a host is open while any of
-- its rows is open: it is "opened" when its first row opens while none is open and
-- "fixed" when its last open row closes as fixed (rows that touch, one closing as
-- the next opens, are one episode). This recomputes the two counters of
-- daily_host_activity (the weekly table follows by its triggers) for every day
-- the finding_life rows still cover, and fixed_count of the package changes
-- (CVEs, not rows). Older days keep their counters: their rows are pruned.
-- Idempotent: it derives both counters from finding_life only, in one pass with
-- window functions over the (host, CVE) partitions, no per-row probes.
CREATE TEMP TABLE _ep_events AS
WITH fl_ep AS (
  SELECT host_id, vuln_id, opened_at, closed_at, reason, flags,
    MAX(COALESCE(closed_at, 4611686018427387904)) OVER (PARTITION BY host_id, vuln_id ORDER BY opened_at, id
      ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING) AS pmax,
    MIN(opened_at) OVER (PARTITION BY host_id, vuln_id ORDER BY COALESCE(closed_at, 4611686018427387904), id
      ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING) AS nmin
  FROM finding_life)
SELECT day, host_id, SUM(o) AS opened, SUM(f) AS fixed FROM (
  SELECT opened_at / 86400 AS day, host_id, 1 AS o, 0 AS f FROM fl_ep WHERE flags & 1 = 0 AND (pmax IS NULL OR pmax < opened_at)
  UNION ALL SELECT closed_at / 86400, host_id, 0, 1 FROM fl_ep
   WHERE closed_at IS NOT NULL AND reason = 1 AND (nmin IS NULL OR nmin > closed_at)
) GROUP BY day, host_id;

UPDATE daily_host_activity SET opened = 0, fixed = 0
 WHERE (opened <> 0 OR fixed <> 0)
   AND day >= (SELECT MIN(MIN(opened_at), MIN(COALESCE(closed_at, opened_at))) / 86400 FROM finding_life);

INSERT INTO daily_host_activity(day, host_id, opened, fixed)
 SELECT day, host_id, opened, fixed FROM _ep_events WHERE true
 ON CONFLICT(day, host_id) DO UPDATE SET opened = excluded.opened, fixed = excluded.fixed;

DELETE FROM daily_host_activity WHERE pkg_changed = 0 AND opened = 0 AND fixed = 0 AND removed = 0 AND db_closed = 0 AND deploys = 0;

UPDATE pkg_changes SET fixed_count = (SELECT COUNT(DISTINCT l.vuln_id) FROM finding_life l WHERE l.pkg_change_id = pkg_changes.id AND l.reason = 1)
 WHERE fixed_count > 0
   AND fixed_count = (SELECT COUNT(*) FROM finding_life l WHERE l.pkg_change_id = pkg_changes.id AND l.reason = 1);

DROP TABLE _ep_events;
