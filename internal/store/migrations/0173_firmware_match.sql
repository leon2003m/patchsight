-- Firmware CVE matching (docs/FIRMWARE.md, "Matching to CVEs").
--   firmware_cpe_overrides  an admin's statement: firmware components of this kind, vendor and model (in this tenant)
--                           have this CPE. The admin's CPE wins over PatchSight's guess. Dated.
--   firmware_matches        derived: one row for every current firmware component, with the CPE it is matched to
--                           ('' = not matched, so not covered) and the mirror asset that carries its findings.
--                           PatchSight rewrites it from firmware_items and the overrides; it is never edited by hand.
-- The findings live in asset_findings under assets of kind 'firmware' (one asset for each tenant, CPE and version).

CREATE TABLE firmware_cpe_overrides (
  id           INTEGER PRIMARY KEY,
  tenant_id    TEXT NOT NULL,
  kind         TEXT NOT NULL,                 -- bios | bmc | nic | disk | fwupd
  vendor       TEXT NOT NULL COLLATE NOCASE,  -- the match vendor (system maker for a BIOS, else the component vendor)
  model        TEXT NOT NULL COLLATE NOCASE,
  cpe_part     TEXT NOT NULL,                 -- o | h | a
  cpe_vendor   TEXT NOT NULL,
  cpe_product  TEXT NOT NULL,
  confirmed_by TEXT NOT NULL,
  confirmed_at TEXT NOT NULL,
  created_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  UNIQUE (tenant_id, kind, vendor, model)
);

CREATE TABLE firmware_matches (
  host         TEXT NOT NULL,
  kind         TEXT NOT NULL,
  item_id      TEXT NOT NULL,
  tenant_id    TEXT NOT NULL,
  mvendor      TEXT NOT NULL,
  mmodel       TEXT NOT NULL,
  version      TEXT NOT NULL,
  cpe_part     TEXT NOT NULL DEFAULT '',
  cpe_vendor   TEXT NOT NULL DEFAULT '',      -- '' = no CPE: not matched, not covered
  cpe_product  TEXT NOT NULL DEFAULT '',
  origin       TEXT NOT NULL DEFAULT '',      -- auto | confirmed | ''
  confidence   TEXT NOT NULL DEFAULT '',
  asset_id     TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (host, kind, item_id)
) WITHOUT ROWID;
CREATE INDEX firmware_matches_model ON firmware_matches(tenant_id, kind, mvendor COLLATE NOCASE, mmodel COLLATE NOCASE);
CREATE INDEX firmware_matches_asset ON firmware_matches(asset_id);
