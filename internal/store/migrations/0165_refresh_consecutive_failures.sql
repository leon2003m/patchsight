-- Number of failed inventory refreshes in a row (0 after a success). One
-- failed refresh (for example one Zabbix API timeout) does not make the
-- inventory stale; two in a row do (RefreshState.Problem).
ALTER TABLE refresh_state ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;
UPDATE refresh_state SET consecutive_failures = failed;
