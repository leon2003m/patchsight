-- External assets (step 2): feed data, findings and feed state.
-- The KEV catalogue now keeps vendor and product (KEV has no CPE field), so an
-- asset can be matched by name. Rows downloaded before this have empty
-- columns; the KEV feed is made due at once to fill them.
ALTER TABLE kev ADD COLUMN vendor_project TEXT NOT NULL DEFAULT '';
ALTER TABLE kev ADD COLUMN product TEXT NOT NULL DEFAULT '';
UPDATE exploit_feeds SET last_try = '1970-01-01T00:00:00Z' WHERE feed = 'kev';

-- What the matcher needs from the config: the CPE part and the optional KEV
-- name override.
ALTER TABLE assets ADD COLUMN cpe_part TEXT NOT NULL DEFAULT 'a';
ALTER TABLE assets ADD COLUMN kev_vendor TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN kev_product TEXT NOT NULL DEFAULT '';

-- One row per asset, CVE and source. state: affected | assess | info.
-- Findings go with the asset (cascade); reviews come in a later step.
CREATE TABLE asset_findings (
  asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL, source TEXT NOT NULL,  -- nvd | kev
  state TEXT NOT NULL, severity TEXT NOT NULL, kev INTEGER NOT NULL,
  reason TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  PRIMARY KEY (asset_id, vuln_id, source)
) STRICT;

-- State of the asset feeds that PatchSight fetches for assets (NVD, one row
-- per CPE). The KEV state stays in exploit_feeds: one home for that download.
CREATE TABLE feed_state (
  name TEXT PRIMARY KEY,
  last_try TEXT NOT NULL DEFAULT '', last_ok TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT ''
) STRICT;

-- NVD cache per CPE key (part:vendor:product). configs is a JSON list of the
-- vulnerable version ranges for that product; cvss is -1 when NVD has no score.
CREATE TABLE nvd_cves (
  cpe_key TEXT NOT NULL, cve TEXT NOT NULL,
  cvss REAL NOT NULL, configs TEXT NOT NULL, modified TEXT NOT NULL,
  PRIMARY KEY (cpe_key, cve)
) STRICT;
