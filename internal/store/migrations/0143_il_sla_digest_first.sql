-- il_sla of the image SLA reads (internal/store/sla_image.go), digest first. The lives of a digest that no
-- container runs any more stay open (the digest is only retired in hist_digests), so with history they are most
-- of the open lives (10M of 10M at 1.5M findings and 12 months, 0.8M of them in a running digest). The old order (tier,
-- clock start, digest) read every overdue life of every digest and tested the digest of each one. With the digest
-- first, a read seeks the few digests that run (the set dd) and counts or reads only their lives.
DROP INDEX il_sla;
CREATE INDEX il_sla ON image_life(digest_id, tier_rank, sla_at) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'';
