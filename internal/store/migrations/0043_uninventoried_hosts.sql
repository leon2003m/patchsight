-- Zabbix hosts that have none of PatchSight's agent items (neither patchsight.* nor the old
-- patchwarden.* keys): web-check hosts, SNMP devices, or a machine whose PatchSight template is
-- not linked. They are not part of the inventory (the hosts table, fleet KPIs, coverage counts)
-- but stay visible on /hosts so a missing template is not hidden. Replaced on every refresh.
CREATE TABLE uninventoried_hosts (
  name        TEXT PRIMARY KEY,
  zabbix_id   TEXT NOT NULL,
  zabbix_name TEXT NOT NULL DEFAULT '',
  tenant_id   TEXT,
  ips         TEXT NOT NULL DEFAULT ''
);
ALTER TABLE refresh_state ADD COLUMN uninventoried_count INTEGER NOT NULL DEFAULT 0;
