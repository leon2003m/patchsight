-- Patch history: bring container_deploy in line with the containers of live
-- hosts. The check "containers of live hosts without an open container_deploy
-- of that digest" found rows that migration 0072 does not repair: a container
-- whose open deployment is of another digest, and a container name reported
-- twice by one host (two rows, two digests, one open deployment at most; the
-- check now accepts any digest of such a name). This repair
--   1. never changes containers (they feed the image scan and coverage),
--   2. closes the open deployment of a live host whose digest is not among the
--      digests of that container now, or whose container is gone from a docker
--      list that is known,
--   3. opens a baseline row (from_after = 0, no previous digest, not an event)
--      for every container with a digest that has no open deployment; a name
--      with several digests gets the smallest digest (as the sync does).
-- It writes no event, no transition and no activity count: what happened
-- between the old and the new row is not known. A closed row gets to_at = now
-- and to_after = from_at, the only bound that is certain (it was open at from_at).
-- Rows that already match are not touched. Idempotent. The daily history job
-- runs this same text (Store.HistoryHealDeploys); the token for "now" is
-- replaced there by the store clock.
INSERT INTO hist_digests(digest, repo, first_seen)
SELECT c.image_digest, '', CAST(strftime('%s','now') AS INTEGER)
FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
WHERE c.image_digest <> '' AND NOT EXISTS (SELECT 1 FROM hist_digests d WHERE d.digest = c.image_digest)
GROUP BY c.image_digest;

UPDATE container_deploy SET to_at = MAX(CAST(strftime('%s','now') AS INTEGER), from_at), to_after = from_at
WHERE to_at IS NULL
  AND host_id IN (SELECT id FROM hist_hosts WHERE gone_at IS NULL)
  AND (
    EXISTS (SELECT 1 FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.id = container_deploy.host_id
            WHERE c.name = container_deploy.container AND c.image_digest <> ''
              AND NOT EXISTS (SELECT 1 FROM containers k WHERE k.host = c.host AND k.name = c.name
                              AND k.image_digest = (SELECT d.digest FROM hist_digests d WHERE d.id = container_deploy.digest_id)))
    OR (NOT EXISTS (SELECT 1 FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.id = container_deploy.host_id
                    WHERE c.name = container_deploy.container)
        AND EXISTS (SELECT 1 FROM hist_hosts h JOIN hosts o ON o.name = h.name AND o.docker_state = 'ok' WHERE h.id = container_deploy.host_id))
  );

INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after, prev_digest_id)
SELECT h.id, c.name, d.id, c.image_ref, CAST(strftime('%s','now') AS INTEGER), 0, 0
FROM containers c JOIN hist_hosts h ON h.name = c.host AND h.gone_at IS NULL
JOIN hist_digests d ON d.digest = c.image_digest
WHERE c.image_digest <> ''
  AND c.image_digest = (SELECT MIN(k.image_digest) FROM containers k WHERE k.host = c.host AND k.name = c.name AND k.image_digest <> '')
  AND NOT EXISTS (SELECT 1 FROM container_deploy x WHERE x.to_at IS NULL AND x.host_id = h.id AND x.container = c.name);

UPDATE hist_digests SET retired_at = NULL WHERE retired_at IS NOT NULL
  AND EXISTS (SELECT 1 FROM container_deploy x WHERE x.digest_id = hist_digests.id AND x.to_at IS NULL);
