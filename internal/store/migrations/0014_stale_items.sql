-- Checked item keys whose newest Zabbix value is older than 24 hours, dated in
-- the future, unsupported or missing (comma separated, empty = none). The part
-- of the inventory behind such an item is not covered, never current.
ALTER TABLE hosts ADD COLUMN stale_items TEXT NOT NULL DEFAULT '';
