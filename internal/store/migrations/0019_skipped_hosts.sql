-- Hosts the collector skipped in the last refresh because their Zabbix name is not a
-- valid host name (e.g. the default "Zabbix server": a space). Their packages are
-- not collected, so the owner must see them. Only the count and the Zabbix ids
-- (digits) are stored, never the raw name.
ALTER TABLE refresh_state ADD COLUMN skipped_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE refresh_state ADD COLUMN skipped_ids   TEXT    NOT NULL DEFAULT '';
