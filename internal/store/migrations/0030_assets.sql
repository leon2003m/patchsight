-- External assets (step 1): a mirror of the assets file, rewritten on start.
-- Findings and reviews come with later steps.
CREATE TABLE assets (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
  name TEXT NOT NULL, cpe_vendor TEXT NOT NULL, cpe_product TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '', version_source TEXT NOT NULL,  -- config | zabbix | none
  version_seen TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL, review_days INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_assets_tenant ON assets(tenant_id);
