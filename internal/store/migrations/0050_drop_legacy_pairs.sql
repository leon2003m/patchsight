-- Image facts, step 3 (docs/SCALE.md): the pair tables of migration 0044 are
-- gone. Every read uses the image facts of 0049 (digest_counts, cve_agg,
-- count_rollup) and the scoped edges (containers x image_findings), and no write
-- maintains the pairs any more. Dropping a table drops its indexes with it.
-- Forward-only: a rollback means the old image and the database backup.
DROP TABLE IF EXISTS container_findings;
DROP TABLE IF EXISTS container_finding_counts;
DROP TABLE IF EXISTS cve_summary;
