-- SLA clock (internal/store/sla.go). No new data is stored: fix_at, tier_at and the KEV intervals are
-- written by the history hooks. This migration only adds what the overdue query needs to count at
-- 1.5M findings without a row-by-row join:
--   sla_at: the base start of the SLA clock of a life = the later of the fix time and the time the tier
--           was entered (NULL while no fix was seen). A virtual generated column, so nothing is rewritten.
--   fl_sla: the open lives with a fix, by tier and clock start (host_id for the scope test), index-only.
--   fl_open_vuln: an open life by host and CVE (the assessment exceptions of the query look it up).
ALTER TABLE finding_life ADD COLUMN sla_at INTEGER GENERATED ALWAYS AS (MAX(fix_at, tier_at)) VIRTUAL;
CREATE INDEX fl_sla ON finding_life(tier_rank, sla_at, host_id) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX fl_open_vuln ON finding_life(host_id, vuln_id) WHERE closed_at IS NULL;
