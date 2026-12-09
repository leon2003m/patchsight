-- Admin confirmations of software outside the package manager: "this path on
-- this host (host = '': on every host of the tenant) is product X version Y".
-- Each row is mirrored as an external asset with id 'unmanaged:<id>' (kind
-- 'unmanaged'), so the CPE match against NVD and KEV is the one of the assets.
CREATE TABLE unmanaged_confirmations (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id    TEXT NOT NULL,
  host         TEXT NOT NULL DEFAULT '',   -- '' = every host of the tenant
  kind         TEXT NOT NULL,              -- file | process
  path         TEXT NOT NULL,
  product      TEXT NOT NULL,              -- display name
  cpe_part     TEXT NOT NULL DEFAULT 'a',
  cpe_vendor   TEXT NOT NULL,
  cpe_product  TEXT NOT NULL,
  version      TEXT NOT NULL,
  confirmed_by TEXT NOT NULL,
  confirmed_at TEXT NOT NULL,              -- RFC3339: the last confirmation or edit
  created_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  UNIQUE (tenant_id, host, kind, path)
) STRICT;
