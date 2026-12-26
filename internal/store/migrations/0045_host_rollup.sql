-- Per-host summary of everything the host list, the overview charts and the
-- status API count (open finding groups per severity, the critical split, code
-- execution, vulnerable packages, container image counts, inventory counts).
-- It is kept equal to the rows it derives from by the store, in the transaction
-- of every write that changes them (see rollup.go), so a page no longer
-- recomputes fleet-wide aggregates to show one host. body is JSON.
--
-- valid_until is when the summary stops being true by itself (an assessment
-- expires, a no-fix finding becomes parked); sig names the configuration it was
-- computed under. A missing, stale or foreign-sig row is recomputed at read time
-- and rewritten by the periodic sweep, so the table may start empty: the rows
-- are filled at start-up, not here.
--
-- No foreign key to hosts: the snapshot replaces every host row.
CREATE TABLE host_rollup (
    host        TEXT NOT NULL PRIMARY KEY,
    body        TEXT NOT NULL,
    valid_until TEXT NOT NULL DEFAULT '',
    sig         TEXT NOT NULL DEFAULT '',
    -- fingerprint of the snapshot inputs of the inventory-derived parts: an
    -- unchanged host is not recomputed by the 5-minute inventory refresh
    inv_hash    TEXT NOT NULL DEFAULT '',
    computed_at TEXT NOT NULL DEFAULT ''
) STRICT;

-- Per image digest: its findings counted by severity and the code-execution
-- level (0 none, 1 code-exec, 2 one of them remote_unauth), kept by the image
-- scan save, so a host's container counts do not group the image findings again.
CREATE TABLE image_summary (
    digest TEXT NOT NULL PRIMARY KEY,
    crit   INTEGER NOT NULL,
    high   INTEGER NOT NULL,
    med    INTEGER NOT NULL,
    low    INTEGER NOT NULL,
    unk    INTEGER NOT NULL,
    ce     INTEGER NOT NULL
) STRICT;
INSERT INTO image_summary(digest, crit, high, med, low, unk, ce)
SELECT digest, SUM(upper(severity)='CRITICAL'), SUM(upper(severity)='HIGH'), SUM(upper(severity)='MEDIUM'), SUM(upper(severity)='LOW'),
  SUM(upper(severity) NOT IN ('CRITICAL','HIGH','MEDIUM','LOW')),
  COALESCE(MAX(CASE WHEN impact='code-exec' THEN 1+(remote_unauth<>0) END),0)
FROM image_findings GROUP BY digest;
