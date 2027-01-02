-- When a host last reported its agent script fingerprint (Zabbix clock of patchsight.agent.bundle), '' = no report.
ALTER TABLE hosts ADD COLUMN agent_bundle_at TEXT NOT NULL DEFAULT '';
-- The fingerprint this server expects and when it first saw it (one row). A host that reported before that time
-- is "waiting for its next report", not "outdated", for a short time.
CREATE TABLE agent_bundle_expected (
  id          INTEGER PRIMARY KEY CHECK (id = 1),
  fingerprint TEXT NOT NULL,
  since       TEXT NOT NULL
);
