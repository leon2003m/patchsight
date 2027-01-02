-- Patch history: repair the open container deployments of hosts that were
-- recorded before the container hook existed. A build that stored the container
-- hash of a host without writing its deployment rows left those hosts without
-- container_deploy rows for ever (the hook only wrote on a hash change). The
-- CVE timeline then showed "0 containers" and the first sight of a container
-- was unknown. This writes one baseline row (from_after = 0, not an event) for
-- every container of a live host that has a digest and no open deployment.
-- The hook heals new cases itself (histPkgHook.missingDeploys).
-- Idempotent: it only inserts what is missing.
INSERT INTO hist_digests(digest, repo, first_seen)
SELECT c.image_digest, '', CAST(strftime('%s','now') AS INTEGER)
FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
WHERE c.image_digest <> '' AND NOT EXISTS (SELECT 1 FROM hist_digests d WHERE d.digest = c.image_digest)
GROUP BY c.image_digest;

INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after, prev_digest_id)
SELECT h.id, c.name, d.id, c.image_ref, CAST(strftime('%s','now') AS INTEGER), 0, 0
FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
JOIN hist_digests d ON d.digest = c.image_digest
WHERE c.image_digest <> ''
  AND NOT EXISTS (SELECT 1 FROM container_deploy x WHERE x.to_at IS NULL AND x.host_id = h.id AND x.container = c.name);

UPDATE hist_digests SET retired_at = NULL WHERE retired_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM container_deploy x WHERE x.digest_id = hist_digests.id AND x.to_at IS NULL);
