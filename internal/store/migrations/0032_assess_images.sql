-- Contextual assessment for container images and bulk assessment
-- (docs/ASSESSMENT.md, part 3).
--
-- image: '' = the host's package findings (every row so far). Otherwise the image
-- repository (registry/repo, no tag, no digest) taken from containers.scan_ref: the
-- assessment covers that CVE in every digest of that repository on that host.
-- The current assessment is now the newest row per (host, image, vuln_id).
-- batch: id of a bulk save (assessment_events only), '' for single saves; the chat
-- delivery coalesces the events of one batch into one message.
ALTER TABLE assessments ADD COLUMN image TEXT NOT NULL DEFAULT '';
ALTER TABLE assessment_events ADD COLUMN image TEXT NOT NULL DEFAULT '';
ALTER TABLE assessment_events ADD COLUMN batch TEXT NOT NULL DEFAULT '';
DROP INDEX assessments_current;
CREATE INDEX assessments_current ON assessments(host, image, vuln_id, id);
