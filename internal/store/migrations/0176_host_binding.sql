-- Decisions about a host are keyed by the host name. A Zabbix host that is deleted and created
-- again under the same name (or a name that another tenant uses later) is a different machine.
-- It must not inherit a not_affected assessment, a host fact, a fix proposal or a confirmation of
-- the old host. Each such row now records the Zabbix host id of the host it was written for:
--
--   zabbix_id   the Zabbix host id of the host when the row was written ('' = not known).
--
-- When a snapshot brings a host name with another Zabbix host id, ReplaceSnapshot moves the rows
-- with a different zabbix_id to a retired name (name#z<old id>). They stay for the audit trail, and
-- no read of the new host finds them.
ALTER TABLE assessments ADD COLUMN zabbix_id TEXT NOT NULL DEFAULT '';
ALTER TABLE host_facts ADD COLUMN zabbix_id TEXT NOT NULL DEFAULT '';
ALTER TABLE proposals ADD COLUMN zabbix_id TEXT NOT NULL DEFAULT '';
ALTER TABLE unmanaged_confirmations ADD COLUMN zabbix_id TEXT NOT NULL DEFAULT '';

-- Backfill from the current host, else from the patch history of the name.
UPDATE assessments SET zabbix_id = COALESCE((SELECT h.zabbix_id FROM hosts h WHERE h.name=assessments.host),
  (SELECT hh.zabbix_id FROM hist_hosts hh WHERE hh.name=assessments.host), '');
UPDATE host_facts SET zabbix_id = COALESCE((SELECT h.zabbix_id FROM hosts h WHERE h.name=host_facts.host),
  (SELECT hh.zabbix_id FROM hist_hosts hh WHERE hh.name=host_facts.host), '');
UPDATE proposals SET zabbix_id = COALESCE((SELECT h.zabbix_id FROM hosts h WHERE h.name=proposals.host),
  (SELECT hh.zabbix_id FROM hist_hosts hh WHERE hh.name=proposals.host), '');
UPDATE unmanaged_confirmations SET zabbix_id = COALESCE((SELECT h.zabbix_id FROM hosts h WHERE h.name=unmanaged_confirmations.host),
  (SELECT hh.zabbix_id FROM hist_hosts hh WHERE hh.name=unmanaged_confirmations.host), '')
 WHERE host<>'';

-- The snapshot finds the rows of one host name (assessments and host_facts have an index that
-- starts with host).
CREATE INDEX IF NOT EXISTS proposals_host ON proposals(host);
CREATE INDEX IF NOT EXISTS unmanaged_confirmations_host ON unmanaged_confirmations(host) WHERE host<>'';
