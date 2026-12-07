-- SLA clock for container image findings (internal/store/sla_image.go). image_life already has
-- fix_at and tier_at (written by the history hooks), so no new data is stored. Like 0133 for hosts:
--   sla_at: the base start of the clock of an image life = the later of the fix time and the time the
--           tier was entered (NULL while no fix was seen). A virtual generated column.
--   il_sla: the open image lives with a fix, by tier and clock start, index-only (digest_id for the scope).
--   il_open_vuln: the open image lives with a fix by CVE and digest, index-only (the KEV exceptions of the query look
--           up the lives of each KEV CVE and need no table row to test them).
--   hd_repo: digests by image repository (the assessment exceptions of the query look them up).
ALTER TABLE image_life ADD COLUMN sla_at INTEGER GENERATED ALWAYS AS (MAX(fix_at, tier_at)) VIRTUAL;
CREATE INDEX il_sla ON image_life(tier_rank, sla_at, digest_id) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX il_open_vuln ON image_life(vuln_id, digest_id) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
CREATE INDEX hd_repo ON hist_digests(repo);
