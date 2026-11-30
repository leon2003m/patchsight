-- Item keys whose Zabbix value was probably cut by the 65535 byte text limit
-- (comma separated, empty = none). The part of the inventory behind such an
-- item is unknown, not clean.
ALTER TABLE hosts ADD COLUMN truncated_items TEXT NOT NULL DEFAULT '';
