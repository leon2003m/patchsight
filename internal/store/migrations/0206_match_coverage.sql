-- New and changed mappings have no proof of a successful pass, including on upgrade.
ALTER TABLE third_party_matches ADD COLUMN inventory_key TEXT NOT NULL DEFAULT '';
ALTER TABLE third_party_matches ADD COLUMN matched INTEGER NOT NULL DEFAULT 0;
-- Program mirror assets also need a successful pass, including when it found no CVEs.
ALTER TABLE assets ADD COLUMN nvd_matched INTEGER NOT NULL DEFAULT 0;
-- NVD data cached before this version may come from an incomplete response. It covers nothing until a full fetch:
-- an old last success makes the feed stale, and an age over the incremental window makes the next fetch a full one.
UPDATE feed_state SET last_ok='1970-01-01T00:00:00Z', last_try='' WHERE name LIKE 'nvd:%' AND last_ok<>'';
-- The package of the vulnerability scan for the same program, to count a CVE once while the lang list is unknown.
ALTER TABLE module_asset_hosts ADD COLUMN ecosystem TEXT NOT NULL DEFAULT '';
ALTER TABLE module_asset_hosts ADD COLUMN pkg TEXT NOT NULL DEFAULT '';
ALTER TABLE module_asset_hosts ADD COLUMN installed TEXT NOT NULL DEFAULT '';
-- The Zabbix host id and the inventory a scan was made for. A name that another host takes does not keep the scan.
ALTER TABLE scan_state ADD COLUMN zabbix_id TEXT NOT NULL DEFAULT '';
ALTER TABLE scan_state ADD COLUMN inv_key TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN inv_key TEXT NOT NULL DEFAULT '';
-- Only a scan that certainly belongs to the current host gets its id: the history of the name knows this Zabbix host
-- since before the scan. Every other scan keeps an empty owner, which the cleanup treats as unknown.
UPDATE scan_state SET zabbix_id=COALESCE((SELECT h.zabbix_id FROM hosts h JOIN hist_hosts d ON d.name=h.name AND d.zabbix_id=h.zabbix_id
  WHERE h.name=scan_state.host AND d.first_seen<=CAST(strftime('%s', scan_state.last_ok_at) AS INTEGER)), '');
-- Stored host summaries counted confirmations as covered that are not matched yet: compute them again.
UPDATE host_rollup SET sig='', inv_hash='';
