-- Crypto inventory: where the data of an endpoint and of a host row comes from.
--   zabbix-agent  the host reported it itself (Zabbix item patchsight.crypto.host, docs/ZABBIX-KEYS.md)
--   network       the optional network probe of PatchSight (crypto.network_probe, off by default)
-- Existing rows come from the network probe.
ALTER TABLE crypto_endpoints ADD COLUMN source TEXT NOT NULL DEFAULT 'network';
ALTER TABLE crypto_hosts ADD COLUMN source TEXT NOT NULL DEFAULT 'network';
