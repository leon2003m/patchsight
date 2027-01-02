-- root_helper: the state of the optional root helper of the agent as the item patchsight.unmanaged.files reports it
-- ("ok <age>", "stale <age>", "missing", "failed <reason>"); '' = switched off or not reported. patchsight doctor shows it.
ALTER TABLE hosts ADD COLUMN root_helper TEXT NOT NULL DEFAULT '';
-- root_helper_at: the Zabbix clock of the value that reported root_helper ('' = unknown).
ALTER TABLE hosts ADD COLUMN root_helper_at TEXT NOT NULL DEFAULT '';
