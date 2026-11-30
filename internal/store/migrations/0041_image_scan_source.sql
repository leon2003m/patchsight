-- Where the findings of an image scan came from: '' = PatchSight's own Trivy run,
-- 'Harbor report' = the registry's own vulnerability report for the digest (used
-- when Trivy cannot pull the image because the project policy blocks it).
ALTER TABLE image_scans ADD COLUMN source TEXT NOT NULL DEFAULT '';
