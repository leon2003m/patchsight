-- State of the inventory refresh (collector), one row. Persisted so a restart
-- does not reset a failing refresh to "fine". reason holds a fixed code only
-- (zabbix_error, zero_hosts, store_error), never error text.
CREATE TABLE refresh_state (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  last_ok_at      TEXT NOT NULL DEFAULT '',
  last_attempt_at TEXT NOT NULL DEFAULT '',
  failed          INTEGER NOT NULL DEFAULT 0,
  reason          TEXT NOT NULL DEFAULT ''
);
