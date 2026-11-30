-- Time of the last successful scan. scan_state.scanned_at is overwritten by
-- failed attempts, so the status API needs its own column.
ALTER TABLE scan_state ADD COLUMN last_ok_at TEXT NOT NULL DEFAULT '';
UPDATE scan_state SET last_ok_at = scanned_at WHERE ok = 1;
