-- Container image findings now say which package ecosystem they come from and where in
-- the image the package lives. Trivy reports OS packages (deb) and language packages
-- (pypi, npm, composer, maven, golang, cargo ...). All of them stay in image_findings, so
-- every count, ranking, SLA clock, history entry and image-update action sees them.
-- The ecosystem and the path are NOT part of the primary key (digest, vuln_id, pkg,
-- installed): the same package at the same version with the same CVE in two places of one
-- image is one finding to triage, and the fix (a new image) is the same. The first row
-- wins. Rows that exist already get 'deb' and an empty path until the next scan of the
-- image rewrites them. No table rebuild is needed.
ALTER TABLE image_findings ADD COLUMN ecosystem TEXT NOT NULL DEFAULT 'deb';
ALTER TABLE image_findings ADD COLUMN path      TEXT NOT NULL DEFAULT '';
