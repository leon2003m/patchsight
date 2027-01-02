-- The name can change or move to another host. Keep one park per Zabbix ID.
ALTER TABLE host_parks RENAME TO old_host_parks;
CREATE TABLE host_parks (
  name      TEXT NOT NULL,
  zabbix_id TEXT NOT NULL PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT '',
  reason    TEXT NOT NULL,
  actor     TEXT NOT NULL,
  parked_at TEXT NOT NULL
);
INSERT OR IGNORE INTO host_parks
 SELECT name, zabbix_id, tenant_id, reason, actor, parked_at FROM old_host_parks
 ORDER BY parked_at DESC, name;
DROP TABLE old_host_parks;
