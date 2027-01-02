-- Patch history H6: what the date-D reads need (docs/HISTORY-DESIGN.md 2.5).
-- first_scan_at: the first scan of the host that judged (no limit). A date
-- before it is "state unknown", never "clean". Hosts that were scanned before
-- history existed count as scanned since first_seen.
ALTER TABLE hist_hosts ADD COLUMN first_scan_at INTEGER;
UPDATE hist_hosts SET first_scan_at = first_seen
 WHERE scan_ok_at > 0 OR EXISTS (SELECT 1 FROM scan_state s WHERE s.host = hist_hosts.name AND s.last_ok_at <> '');
