-- Which software module mirror assets (assets of kind 'swmodule') the programs of each host want. A host whose lang list
-- becomes unknown (agent outage, old item) has no lang_packages rows; without this record its assets and their findings
-- would be deleted and announced again when the list returns. Written by SyncModuleAssets. No foreign key on hosts:
-- every snapshot replaces the hosts rows.
CREATE TABLE module_asset_hosts (
    host     TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    PRIMARY KEY (host, asset_id)
) STRICT, WITHOUT ROWID;
