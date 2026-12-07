-- image_life.run: 1 while an open container deployment runs the digest of the life, else 0. The lives of a digest
-- that no container runs any more stay open (the digest is only retired in hist_digests; the history views and
-- VerifyHistory need them open), so with history they are most of the open lives (10.0M of 10.3M at 1.5M findings
-- and 12 months). The SLA views count only the lives of running digests (internal/store/sla_image.go). The
-- SLA indexes now hold only the lives with run=1, so a walk in the order of the CVE, the package or the fixed
-- version reads no life of a retired digest. run is a copy: VerifyHistory checks it against container_deploy.
-- The triggers keep it right for every writer:
--   a new life of a running digest gets run=1,
--   the first open deployment of a digest sets run=1 on its lives,
--   the close of the last open deployment of a digest sets run=0 on its lives.
ALTER TABLE image_life ADD COLUMN run INTEGER NOT NULL DEFAULT 0;
UPDATE image_life SET run=1 WHERE digest_id IN (SELECT digest_id FROM container_deploy WHERE to_at IS NULL);

DROP INDEX il_sla;
DROP INDEX il_open_vuln;
DROP INDEX il_k_pkg;
DROP INDEX il_k_fixed;
CREATE INDEX il_sla       ON image_life(digest_id, tier_rank, sla_at) WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'' AND run=1;
CREATE INDEX il_open_vuln ON image_life(vuln_id, digest_id)           WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'' AND run=1;
CREATE INDEX il_k_pkg     ON image_life(pkg)                          WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'' AND run=1;
CREATE INDEX il_k_fixed   ON image_life(fixed_version)                WHERE closed_at IS NULL AND fix_at IS NOT NULL AND fixed_version<>'' AND run=1;
-- the lives of the running digests: the triggers below and VerifyHistory find them here
CREATE INDEX il_run       ON image_life(digest_id)                    WHERE run=1;

CREATE TRIGGER il_run_ins AFTER INSERT ON image_life
WHEN NEW.run=0 AND EXISTS (SELECT 1 FROM container_deploy WHERE digest_id=NEW.digest_id AND to_at IS NULL) BEGIN
    UPDATE image_life SET run=1 WHERE id=NEW.id;
END;

CREATE TRIGGER il_run_deploy_ins AFTER INSERT ON container_deploy
WHEN NEW.to_at IS NULL AND NOT EXISTS (SELECT 1 FROM container_deploy WHERE digest_id=NEW.digest_id AND to_at IS NULL AND id<>NEW.id) BEGIN
    UPDATE image_life SET run=1 WHERE digest_id=NEW.digest_id AND run=0;
END;

CREATE TRIGGER il_run_deploy_close AFTER UPDATE OF to_at ON container_deploy
WHEN OLD.to_at IS NULL AND NEW.to_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM container_deploy WHERE digest_id=NEW.digest_id AND to_at IS NULL) BEGIN
    UPDATE image_life SET run=0 WHERE digest_id=NEW.digest_id AND run=1;
END;

CREATE TRIGGER il_run_deploy_reopen AFTER UPDATE OF to_at ON container_deploy
WHEN OLD.to_at IS NOT NULL AND NEW.to_at IS NULL AND NOT EXISTS (SELECT 1 FROM container_deploy WHERE digest_id=NEW.digest_id AND to_at IS NULL AND id<>NEW.id) BEGIN
    UPDATE image_life SET run=1 WHERE digest_id=NEW.digest_id AND run=0;
END;
