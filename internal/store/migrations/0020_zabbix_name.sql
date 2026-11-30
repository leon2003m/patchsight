-- The Zabbix technical name of a host whose patchsight name was derived from it
-- (e.g. "Zabbix server" is the host "Zabbix-server"). Empty when both are equal.
ALTER TABLE hosts ADD COLUMN zabbix_name TEXT NOT NULL DEFAULT '';
