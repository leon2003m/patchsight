-- Image scan results are stored once per digest, but the scan reference of a container
-- (registry/repo@digest) is chosen by the host that reports it. A host must see the results of a
-- digest only when one of its own references of that digest has a successful scan
-- (image_ref_scans.ok=1). Otherwise the image is not covered on that host.
--
--   containers.ref_ok      1 = the container counts: it has a scan reference, and the host has a
--                          proven reference of the digest (or the reference is a package-list scan
--                          of the host itself, 'local-image/...'). Set by ReplaceSnapshot and when a
--                          scan proves a reference.
--   container_deploy.proven 1 = the deployment counts in the patch history: its container had
--                          ref_ok=1 while the deployment was open, or a scan through its scan_ref
--                          succeeded (also after it ended). It stays 1 after that.
--   container_deploy.scan_ref the scan reference of the container when the deployment opened.
ALTER TABLE containers ADD COLUMN ref_ok INTEGER NOT NULL DEFAULT 0;
ALTER TABLE container_deploy ADD COLUMN proven INTEGER NOT NULL DEFAULT 0;
ALTER TABLE container_deploy ADD COLUMN scan_ref TEXT NOT NULL DEFAULT '';

-- An existing successful scan went through the reference it stored (as in 0174, again for safety).
INSERT INTO image_ref_scans(digest, ref, ok, error, scanned_at, retry_at)
SELECT digest, ref, 1, '', scanned_at, 0 FROM image_scans WHERE ok=1 AND ref<>''
ON CONFLICT(digest, ref) DO UPDATE SET ok=1, error='', retry_at=0;

UPDATE containers SET ref_ok=1 WHERE scan_ref<>'' AND (scan_ref LIKE 'local-image/%'
 OR EXISTS(SELECT 1 FROM containers o JOIN image_ref_scans r ON r.digest=o.image_digest AND r.ref=o.scan_ref AND r.ok=1
           WHERE o.image_digest=containers.image_digest AND o.host=containers.host)
 OR EXISTS(SELECT 1 FROM containers o JOIN image_ref_scans r ON r.digest=o.registry_digest AND r.ref=o.registry_ref AND r.ok=1
           WHERE o.registry_digest=containers.image_digest AND o.host=containers.host));

UPDATE container_deploy SET scan_ref=COALESCE((SELECT c.scan_ref FROM containers c JOIN hist_hosts h ON h.name=c.host
  JOIN hist_digests g ON g.digest=c.image_digest
  WHERE h.id=container_deploy.host_id AND c.name=container_deploy.container AND g.id=container_deploy.digest_id LIMIT 1), '')
WHERE to_at IS NULL;

-- Open deployments follow their container. Closed deployments are from before this check: the
-- references they used are not known, so they keep counting.
UPDATE container_deploy SET proven=1 WHERE to_at IS NOT NULL OR EXISTS (
  SELECT 1 FROM containers c JOIN hist_hosts h ON h.name=c.host JOIN hist_digests g ON g.digest=c.image_digest
  WHERE h.id=container_deploy.host_id AND c.name=container_deploy.container AND g.id=container_deploy.digest_id AND c.ref_ok=1);

-- The aggregates and the stored host summaries counted every container with a scan reference.
UPDATE summary_state SET v='stale' WHERE k IN ('vulns', 'funnel');
DELETE FROM host_rollup;
