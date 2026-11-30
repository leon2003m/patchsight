-- Source package (and its version) of a deb finding: the SBOM component Trivy matched.
-- Kernel CVEs repeat once per binary package of one source build; the counting unit is
-- (host, vuln_id, source_name, source_version). Rows of earlier scans keep '' until the
-- next scan; an empty source is its own group per package.
ALTER TABLE findings ADD COLUMN source_name    TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN source_version TEXT NOT NULL DEFAULT '';
CREATE INDEX findings_source ON findings(host, vuln_id, source_name, source_version);
