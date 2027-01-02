-- 1 = Zabbix delivered no PatchSight item (patchsight.*) for this host in the last refresh: the PatchSight
-- template is not linked (rollout state template-missing). 0 = items exist, or not known (rows from before this
-- migration, test fixtures). Written by ReplaceSnapshot.
ALTER TABLE hosts ADD COLUMN no_agent_items INTEGER NOT NULL DEFAULT 0;
