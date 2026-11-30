-- Keep CVE group expansion on the index for the widest pages. Replaces the
-- existing CVE index instead of retaining two fleet-sized indexes.
DROP INDEX image_findings_vuln;
CREATE INDEX image_findings_vuln ON image_findings(vuln_id,pkg,vex_status,digest);
