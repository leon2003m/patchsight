-- Parked hosts (hostpark.go): hosts that an admin took out of the inventory on purpose.
CREATE TABLE host_parks (
  name      TEXT PRIMARY KEY,
  zabbix_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL DEFAULT '',
  reason    TEXT NOT NULL,
  actor     TEXT NOT NULL,
  parked_at TEXT NOT NULL
);
