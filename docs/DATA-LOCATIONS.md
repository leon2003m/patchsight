# Where PatchSight keeps its data

This page tells you where each feature of PatchSight stores its data.
It tells you what you must back up and what PatchSight can build again.
Use it before you plan a backup, a restore, a disk cleanup or a move to new hardware.

The page lists:

- the SQLite database and its tables,
- files and directories,
- Docker volumes,
- environment variables of the deploy files.

For the backup commands, see [INSTALL.md](INSTALL.md), section 11.
For the restore steps, see [RUNBOOK.md](RUNBOOK.md).
For the config keys, see [CONFIG.md](CONFIG.md).

## Rules in short

1. PatchSight keeps almost all of its state in one SQLite file. The default name is `patchsight.db`.
2. The Docker image keeps this file in the volume `pw-data`, in the folder `/data`.
3. Do not copy a live `.db` file with `cp` or `tar`. Use the backup function of SQLite or stop PatchSight first.
4. PatchSight reads all host data from Zabbix. It never scans or changes a host. A lost inventory comes back with the next refresh.
5. Do not delete a table by hand. PatchSight rebuilds its derived tables itself. A hand edit can make the numbers wrong.
6. Secrets are not in the database. They are in files that the config names. Back them up separately and keep them encrypted.

## Backup classes

| Class | Meaning | What you do |
|---|---|---|
| **Yes** | PatchSight cannot get this data again from any other source. | Back it up. |
| **Rebuildable (Zabbix)** | The next inventory refresh from Zabbix writes it again. | No backup needed. |
| **Rebuildable (scan)** | The next scan of the host or image writes it again. | No backup needed. |
| **Rebuildable (feed)** | A download from a public feed writes it again. | No backup needed. |
| **Rebuildable (derived)** | PatchSight calculates it from other tables. It rebuilds it at start-up or when the inputs change. | No backup needed. |
| **Yes (config)** | An operator writes this file. | Back it up with the config. |

If you restore only a partial set of tables, the result is not supported.
Restore the whole database file.
A database file that you back up always includes the derived and cached tables. This is fine. It only costs disk space.

## 1. Database file

| Item | Value |
|---|---|
| Config key | `db_path` |
| Code default | `data/patchsight.db` (relative to the working directory) |
| Deploy value | `/data/patchsight.db` (in the volume `pw-data`) |
| Side files | `patchsight.db-wal` and `patchsight.db-shm` (SQLite write-ahead log). They exist while PatchSight runs. |
| Old name | `data/patchwarden.db`. PatchSight refuses to start if only this old file exists and `db_path` is not set. Rename it or set `db_path`. |
| Written by | `internal/store`. Only the PatchSight process writes it. |
| Read by | The PatchSight process, and the chat bot (read-only). |
| Schema | The files `internal/store/migrations/*.sql` create it. PatchSight applies each migration once and records it in `schema_migrations`. |
| Backup | **Yes.** Use the SQLite backup function or an offline copy. |

A check of the derived tables (`VerifyAggregatesOnCopy`) makes a temporary copy of the database.
The copy is the file `copy.db` in a new folder `pw-verify-*` with mode 0700. The file has mode 0600. PatchSight puts the folder in the folder of the database file and removes it before the check ends.
You can delete a `pw-verify-*` folder that stays behind after a crash. Make sure PatchSight does not run first.
`patchsight -verify` makes its copy in a folder `pw-cliverify-*`. The service removes such a folder after 24 hours.
The copy is about as big as the database. Keep enough free space.

## 2. Tables by feature

Columns:

- **Tables**: the SQLite tables of the feature.
- **Written by**: the Go package that writes the rows. The SQL is in `internal/store` in all cases.
- **Retention**: when PatchSight deletes rows.
- **Backup**: see "Backup classes".

### 2.1 Core and audit

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Schema version | `schema_migrations` | `store` (at start-up) | Kept. One row for each applied migration. | Yes |
| Audit log (hash chain of every change) | `audit_log` | `store`, in the same transaction as each audited change. The callers are `web`, `rollout` and `cmd/patchsight`. | Append-only. PatchSight never prunes it. | **Yes** (see section 3 for the key) |

### 2.2 Inventory from Zabbix

PatchSight replaces these tables as a whole in each inventory refresh.

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Hosts (also the reported state of the agent root helper and its report time, `hosts.root_helper` and `hosts.root_helper_at`) and OS packages | `hosts`, `packages`, `upgradable` | `collector` (`ReplaceSnapshot`) | Replaced at each refresh. | Rebuildable (Zabbix) |
| Language packages and software modules (`role = 'app'`, see `docs/SOFTWARE-MODULES.md`) | `lang_packages` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Which mirror assets the software modules of each host want, with the scanner package of each (kept while the language list of the host is unknown) | `module_asset_hosts` | `assetfeed` (`SyncModuleAssets`) | A current list replaces the rows of its host. Rows of hosts that left the inventory, and of a name that another Zabbix host takes, are removed. | Rebuildable (Zabbix), except while a list is unknown |
| Third-party package mappings and the result of the last matching pass (see `docs/THIRD-PARTY-MATCH.md`) | `third_party_matches` | `assetfeed` (`SaveThirdPartyMatches`) | Changed rows only. Rows of a host with unknown package origins stay. Empty while `[inventory] third_party_match` is off. | Rebuildable (Zabbix), except while origins are unknown |
| NVD matches of third-party packages that are left out because the vulnerability scan reports the same CVE | `third_party_suppressed` | `assetfeed` (`SaveThirdPartyFindings`), a vulnerability scan (moves rows from and to `findings`) | Changed rows only. Removed with the findings of the host. | Rebuildable (NVD cache, next match) |
| Snaps, flatpaks and AppImages | `sandboxed_apps` | `collector` | Replaced at each refresh. Empty while `[sandboxed]` is off. | Rebuildable (Zabbix) |
| Plugins, themes and modules of web applications (only with `[app_plugins]`) | `app_plugins` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Containers of a host | `containers` | `collector` | Replaced at each refresh. The column `ref_ok` (1 = a scan through a reference of this host for the digest succeeded) is set again after each refresh and after each successful scan. | Rebuildable (Zabbix) |
| Host IP addresses (subnet filter) | `host_ips` | `collector` | Replaced with the snapshot. | Rebuildable (Zabbix) |
| Packages from outside the distribution | `out_of_distro` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Software outside the package manager | `unmanaged` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Paths the agent could not read (no permission) | `unreadable_paths` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Why an inventory item is incomplete (reason code and count per item) | `item_cut_reasons` | `collector` | Replaced at each refresh. | Rebuildable (Zabbix) |
| Age of each Zabbix item (stale check) | `host_item_clocks` | `collector` | Replaced with the snapshot. | Rebuildable (Zabbix) |
| Expected agent script fingerprint and when this database first saw it | `agent_bundle_expected` | `store` (at start-up) | One row. Changed when a new version has other agent scripts. | No (a lost row starts one new 2 hour wait) |
| Zabbix hosts without PatchSight items | `uninventoried_hosts` | `collector` (`ReplaceInventory`, in the transaction of the host snapshot) | Replaced at each refresh. | Rebuildable (Zabbix) |
| State of the last refresh (also skipped hosts) | `refresh_state` | `collector` | One row. Changed at each refresh. | Rebuildable (Zabbix) |
| Parked hosts by Zabbix ID (last name, reason, admin, time) | `host_parks` | `store` | Until an admin unparks the host. A purge keeps it. | No |
| Stable host numbers | `host_ids` | `store` | A number is never reused. | Yes (small) |

### 2.3 Host findings (OS and language packages)

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Findings of a host | `findings`, `scan_state` | `vuln` (scanner) | Replaced at each scan of the host. The scanner prunes rows of hosts that no longer exist (`PruneScans`). The findings, scan state and third-party mappings of a name that another Zabbix host takes are removed at once. The scan state holds the Zabbix host id and a hash of the scanned inventory. | Rebuildable (scan) |
| CVE text from Trivy | `cve_descriptions` | `vuln`, `cmd/patchsight` | Text of at most 4 KB for each CVE. Pruned when no finding names the CVE (`PruneCVEText`). | Rebuildable (scan) |
| Grouped findings (the counting unit of the lists) | `finding_groups`, `finding_group_counts`, `finding_group_status`, `host_pkg_stats` | `store` | Kept equal to `findings` in the same transaction. | Rebuildable (derived) |

The column `ecosystem` of `findings` and the grouped tables is `os` for every operating-system package, whatever the package format of the host. The same value is in `image_findings.ecosystem`, `finding_life.ecosystem`, `pkg_changes.kind`, `pkg_last_good.kind`, `host_events.a` (name of the list) and the `kind` of `package_stats`, `package_scope_stats` and `package_vuln`. The format follows from `hosts.os_id`.

### 2.4 Container images

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Image scans and findings | `image_scans`, `image_findings` | `vuln` | Pruned when no container uses the digest any more (`PruneImages`). | Rebuildable (scan) |
| Scan tries of each image reference | `image_ref_scans` | `vuln` | Pruned with the digest, and a failed try when no container names the reference any more (`PruneImages`). | Rebuildable (scan) |
| Images that may wait for upstream (release, or digests of newer images) | `upstream_wait` | `store` (after each collection and release check) | Rewritten when the set changes. | Rebuildable (next collection) |
| Image of a local build (package list) | `local_image_pkgs` | `store`, written only by older versions. PatchSight does not write or read this table now. | Pruned when no container uses the digest any more (`PruneImages`). | No |
| Counts of image findings | `image_summary`, `digest_counts`, `image_class_cells` | `store` | Kept with the image scan. | Rebuildable (derived) |
| First time a container finding was seen | `container_seen` | `store` | Rows go with the container. | Rebuildable (derived) |

### 2.5 Lists, counts and search (derived)

PatchSight builds these tables from the rows above.
They make the pages fast.
They hold no data that exists nowhere else.
`summary_state` tells PatchSight which of them are stale. PatchSight rebuilds a stale table at start-up.

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| CVE summary and sort data | `cve_summary`, `cve_agg`, `cve_sort`, `count_rollup`, `summary_state` | `store` | Rebuilt when findings change. | Rebuildable (derived) |
| Host and image roll-ups | `host_rollup` | `store` | Rebuilt when findings change. | Rebuildable (derived) |
| Package overview | `package_stats`, `package_stats_meta`, `package_search` | `store` (at the end of each snapshot) | Rebuilt with the snapshot. | Rebuildable (derived) |
| Open CVEs per package | `package_vuln`, `package_vuln_dirty` | `store` (in the write transaction of a scan, an assessment or a snapshot) | Only the changed package names are counted again. `package_vuln_dirty` lists the names that wait. | Rebuildable (derived) |
| Packages per tenant | `package_scope_stats`, `package_scope_meta`, `package_scope_host` | `store` (in the write transaction of an inventory snapshot) | One set of rows per tenant (the key empty = hosts without a tenant). Only a tenant with a changed host is counted again. `package_scope_meta` holds the host lists a tenant was built from; `package_scope_host` holds a digest of the package lists of each host. | Rebuildable (derived) |
| Packages per set of tenants | `package_combo` (and rows in `package_scope_stats`, `package_scope_meta`, `package_vuln` under the key of the set) | `store` (the write transaction of a snapshot, a scan or an assessment) | A viewer of two or more tenants asked for the set once; the writer then keeps its rows like those of a tenant. | Rebuildable (derived) |
| Header of /vulns and /fix | `header_store`, `header_gen` | `store` (`header_gen` in the write transaction of every rollup refresh; `header_store` by a background build) | One row for each scope (all hosts, or one set of tenants): the headline, the counts and the funnel of the default view. `header_gen` holds a counter for each tenant (and for all hosts) that a write counts: the dirty flag. A row is read only while its counters, the host and feed counters and the clock allow it (section 38 of `docs/SCALE.md`). | Rebuildable (derived) |
| Vulnerability search | `vuln_search`, `vuln_search_terms` | `store` | Old terms stay. They only add candidates, never results. | Rebuildable (derived) |
| Act-now funnel (`/vulns` top view) | `funnel_units`, `funnel_act`, `funnel_images` | `store` | Rebuilt when a feed or a finding changes. | Rebuildable (derived) |
| Act-now counts of images | `digest_act`, `digest_act_cve` | `store` | Rebuilt with the image scan and the feeds. | Rebuildable (derived) |
| Cache counters | `rowcols_dirty`, `memo_ver` | SQL triggers and `store` | Counters only. | Rebuildable (derived) |

`package_search` and `vuln_search` are FTS5 index tables.
SQLite also creates the helper tables `package_search_data`, `package_search_idx`, `package_search_content`, `package_search_docsize`, `package_search_config` and the same set for `vuln_search`.
They belong to the index. They are not separate features.

### 2.6 Exploit feeds and vendor data

PatchSight replaces each feed as a whole in one transaction.
A failed download keeps the old rows.

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| CISA KEV and EPSS | `kev`, `epss`, `exploit_feeds` | `exploit` | Replaced at each download. | Rebuildable (feed) |
| Vendor verdicts (will not fix, deferred, ...) | `vendor_verdicts`, `vendor_feeds`, `vendor_cve_cache` | `vendor` | Replaced for each source. `vendor_cve_cache` is pruned to the CVEs that still have findings (`PruneVendorCVE`). | Rebuildable (feed) |
| Arch Linux Security Tracker | `arch_tracker`, `arch_feed` | `archsec` | Replaced at each download. | Rebuildable (feed) |
| State of the VEX repository download | `vex_feed` | `vexrefresh` | One row. | Rebuildable (feed) |
| Maintainer VEX | No table. See section 4 (`vex/`). | `vexrefresh` | Replaced as a whole. | Rebuildable (feed) |

### 2.7 Fix proposals, approvals and chat delivery

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Fix proposals and their events | `proposals`, `proposal_events` | `vuln`, `archsec`, `proposalnotify` | Kept. Open proposals have no expiry. | **Yes** |
| Approvals and their run state | `approvals` | `web`, `rollout` | Kept. | **Yes** |
| Slim copy of proposals for lists | `proposal_list` | SQL triggers | Follows `proposals`. | Rebuildable (derived) |
| Ranking of proposals | `proposal_rank`, `proposal_rank_state` | `proprank` | Recalculated by a background job in `serve`: after an inventory refresh that changes ranking data, after a feed refresh, when the exposure file changes, and every 10 minutes. Requests only read it. | Rebuildable (derived) |
| Feedback on proposals (MCP or person) | `proposal_feedback` | `mcpapi` | Kept. | **Yes** |
| Chat delivery cursor and retry state | `notify_cursor`, `notify_backoff` | `proposalnotify` | One row for each chat target. | Yes (small). Without it a new target starts at the newest event. No old messages are sent again. |

### 2.8 Assessments and host facts

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Assessments (affected, not affected, ...) | `assessments` | `web` | Append-only history. | **Yes** |
| Host facts (for example "no public repository") | `host_facts` | `web` | Current value only. The audit log keeps the changes. | **Yes** |
| Assessment chat events and cursor | `assessment_events`, `assessment_cursor` | `web`, `proposalnotify` | Events older than 90 days are deleted. | Yes (small) |
| AI extraction of CVE preconditions | `cve_preconditions` | `cmd/patchsight` (AI step) | Cache. A new CVE text makes PatchSight extract again. | Rebuildable (derived) |

### 2.9 Applications, advisories and repositories

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| GitHub advisories of mapped applications | `advisories`, `advisory_sources`, `advisory_review` | `advisory` | Replaced for each mapped repository. Pruned when the mapping goes (`PruneAdvisories`). A failed fetch keeps the old rows. | Rebuildable (feed) |
| Repository mappings confirmed by an admin | `app_repo_mappings` | `web` | Kept. | **Yes** |
| Repository suggestions and checks | `app_repo_suggestions`, `app_repo_checks` | `advisory` | Replaced at each check. | Rebuildable (feed) |
| Own projects in private repositories (`[project_repos]`): links to hosts and the dependencies of their lock files | `project_links` | `projectrepo`, `vuln` (scan mark) | Replaced when the links change. Removed when the feature is off. Rows of hosts that are gone are purged with the host. | Rebuildable (read again from the repositories) |
| Git checkouts of a host (main software candidates) | `git_checkouts` | `collector` | A new list replaces the old one. Checkouts of hosts that are gone are pruned (`PruneGitCheckouts`). | Rebuildable (Zabbix). |
| Main software confirmed by an admin | `main_software` | `web` | Kept until an admin removes it. The purge of a host deletes it. | **Yes** |
| Detected main software rejected by an admin | `main_software_rejected` | `web` | Kept until an admin confirms the item. The purge of a host deletes it. | **Yes** |
| Release notes analysis (AI flags and quotes per release) | `release_notes` | `advisory` | One row for each repository and release tag. Analysed again only when the notes change. Display data only. | Rebuildable (the local AI reads the notes again). |
| Release state and update notices | `app_release_state`, `app_update_notified` | `advisory` | One row for each application. | Rebuildable (feed). Losing `app_update_notified` can repeat one notice. |

### 2.10 External assets and software outside the package manager

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| External assets | `assets` | `cmd/patchsight` (`SyncAssets`) and `assetfeed` | A mirror of the assets file and detected products. For program mirrors, `nvd_matched` records a completed match and resets on feed or product changes. | Rebuildable. The source is the assets file (section 3). |
| Asset findings | `asset_findings` | `assetfeed` | Replaced at each feed run. Rows go with the asset. | Rebuildable (feed) |
| Reviews of assets | `asset_reviews` | `web` | Kept. | **Yes** |
| Asset chat events, cursor and announced pairs | `asset_events`, `asset_cursor`, `asset_notified` | `assetfeed`, `web`, `proposalnotify` | `asset_events` older than 7 days are deleted. | Yes (small). Without `asset_notified` PatchSight can announce a pair again. |
| NVD cache, CSAF documents, feed state | `nvd_cves`, `csaf_docs`, `feed_state` | `assetfeed` | Replaced for each CPE key or provider. | Rebuildable (feed) |
| Admin confirmation of software outside the package manager | `unmanaged_confirmations` | `web` | Kept. Each row is also an external asset with the id `unmanaged:<id>`. | **Yes** |

### 2.11 Patch history

PatchSight writes these tables only when `[history] enabled = true`.
The two dimension tables are always on.
See [HISTORY-DESIGN.md](HISTORY-DESIGN.md) and the `[history]` section in [CONFIG.md](CONFIG.md).

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Names behind the history numbers | `hist_hosts`, `hist_digests` | `store` | Kept. | **Yes** |
| Package change log | `pkg_changes`, `pkg_last_good` | `collector`, through `store` | `pkg_changes`: kept. `pkg_last_good`: only for a host in a package gap. | **Yes** |
| Host events | `host_events` | `collector`, through `store` | Kept. | **Yes** |
| Life of a host finding (when it opened and closed) | `finding_life` | `store`, `cmd/patchsight` | Closed lives older than `retain_findings` (default 24 months). | **Yes** |
| Life of an image finding and its deployments | `image_life`, `container_deploy`, `image_transitions`, `digest_gaps` | `vuln`, `collector`, through `store` | `image_life` of retired digests older than `retain_findings`. The others are kept. `container_deploy` keeps the scan reference of the deployment (`scan_ref`) and whether a scan proved it (`proven`). Only proven deployments show image findings in the history. | **Yes** |
| KEV flag history | `cve_flag_history` | `exploit` | Kept. | **Yes** |
| Daily and weekly counts | `daily_counts`, `daily_host_counts`, `daily_host_activity`, `weekly_host_activity` | `store` (`SnapshotDaily`) | `daily_host_counts`: daily detail for `retain_daily_host_counts` (default 395 days), then Mondays only. The others are kept. | **Yes** |
| History job state and counting-rule days | `history_state`, `history_rule_days` | `store`, migrations | Kept. | **Yes** |
| Cache of "open CVEs on a day" | `hist_open_cache`, `hist_open_meta`, `hist_open_dirty`, `hist_open_state` | `store` | A cache. | Rebuildable (derived) |

`weekly_host_activity` is a roll-up of `daily_host_activity`. SQL triggers keep it exact.
You cannot rebuild the history tables from Zabbix.
Past events are lost if you lose them. Back them up.
The nightly prune deletes at most `prune_batch` rows in one transaction.

### 2.12 Weekly digest mail

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Last week sent, act-now total in it, failed tries of the week, last lost week | `digest_state` | `digest` | A few rows. | Yes (small). Without it a digest can go out twice in one week. |
| Start and newest time of an "AI offline" state (keys `llm_offline_*`) | `digest_state` | precondition extraction | 2 rows. | No. The next pass writes them again. |

### 2.13 Crypto exposure

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Probed endpoints, observations, host verdicts | `crypto_endpoints`, `crypto_obs`, `crypto_hosts`, `crypto_meta` | `cryptoscan`, `collector` | Closed endpoints that were not probed for 180 days are deleted with their observations. Owners that are gone are pruned. | Rebuildable (the next probe). Old observations are lost. |
| Counts by algorithm | `crypto_alg_counts` | `store` | Rebuilt after each run and after a policy change. | Rebuildable (derived) |

### 2.14 Firmware

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Firmware items, hosts and changes | `firmware_items`, `firmware_hosts`, `firmware_changes` | `collector` | Hosts that are gone are pruned (`PruneFirmwareHosts`). | Rebuildable (Zabbix). The change log is lost. |
| Firmware CPE matches and admin CPE statements | `firmware_matches`, `firmware_cpe_overrides` | `store` (firmware match sync, admin page) | `firmware_matches` is rewritten from the firmware items and the statements. | `firmware_matches`: Rebuildable (derived). `firmware_cpe_overrides`: **Yes** (an admin's statements). |

### 2.14a Kernel modules and NIC drivers

| Feature | Tables | Written by | Retention | Backup |
|---|---|---|---|---|
| Kernel modules, DKMS builds, NIC drivers, hosts | `kmod_modules`, `kmod_dkms`, `kmod_nics`, `kmod_hosts` | `collector` | A new list replaces the old one. Hosts that are gone are pruned (`PruneKmodHosts`). | Rebuildable (Zabbix). |

The view `unmanaged_all` is not a table. It joins the unmanaged files and programs with the out-of-tree modules, for the
confirmations of unmanaged software.

### 2.15 Features without a table

| Feature | Where the data is |
|---|---|
| SLA clock | No own table. PatchSight calculates it from `finding_life` and `image_life`. See `[sla]` in [CONFIG.md](CONFIG.md). |
| Tenants | No own table. The `[[tenant]]` blocks of the config define them. The column `tenant_id` in `hosts` carries the link. |
| Status API for Zabbix | No own storage. It reads the tables above. |
| MCP interface | No own storage. It writes `proposal_feedback` and reads other tables. |
| Playbook suggestions | No own storage. PatchSight reads the playbook repository over HTTP. |
| Exposure policy and known repositories | Files. See section 3. |

## 3. Files that an operator provides

PatchSight reads these files. It never writes them.
All of them need a backup.
Secret files are secret. Keep them out of git and out of unencrypted backups.

| Feature | Config key | Deploy path | Notes | Backup |
|---|---|---|---|---|
| Main config | (`-config` argument; default `/etc/patchsight/config.toml`) | The deploy file `.env` sets `PW_CONFIG_FILE`. Compose mounts it read-only. | | Yes (config) |
| Kill switch | `kill_switch_path` | `/data/KILL` in `pw-data` | A rollout stops when this file exists. PatchSight only checks that it exists. The operator creates and removes it. | Yes. The file is empty. Note if it exists. |
| Audit log key | `audit_key_file` | A file in `PW_SECRETS_DIR`, mounted as a Docker secret | The HMAC key of the audit chain. At least 32 bytes. **You cannot change or remove it after you set it.** A restored database needs the key that was in use when the rows were written. | **Yes** (keep with the database backup) |
| External assets | `assets_file` | Operator path | `[[asset]]` blocks. PatchSight mirrors them into `assets`. | Yes (config) |
| Known repositories | `[known_repos] file` | Operator path | A TOML file. | Yes (config) |
| Exposure policy | `[exposure] file` | Operator path | Name is `exposure.toml`. Empty key = off. | Yes (config) |
| Secret files | `token_file`, `password_file`, `webhook_file`, `api_key_file`, `hmac_secret_file`, `status_token_file`, `file_token_file`, `ca_file` | `PW_SECRETS_DIR` and the CA file `PW_CA_ROOT_FILE` | They appear in the sections `[zabbix]`, `[semaphore]`, `[notify]`, `[llm]`, `[nvd]`, `[advisories]`, `[images]`, `[playbook_repo]` and `[update_coverage]`. | Yes (secret) |

## 4. Files and folders that PatchSight writes

| Feature | Path | Written by | Retention and cleanup | Backup |
|---|---|---|---|---|
| Trivy vulnerability DB | `<cache_dir>/db/` (files `trivy.db`, `metadata.json`) | `dbrefresh` (command `trivy-db-refresh`) | Replaced as a whole. PatchSight swaps in the new folder and removes the old copy. You can delete the folder. Run the refresh to load it again. | Rebuildable (feed) |
| Trivy Java DB | `<cache_dir>/java-db/` (files `trivy-java.db`, `metadata.json`) | `dbrefresh` | Same as above. | Rebuildable (feed) |
| Maintainer VEX documents | `<cache_dir>/vex/` | `vexrefresh` | Replaced as a whole. You can delete it. | Rebuildable (feed) |
| Refresh lock | `<cache_dir>/.db-refresh.lock` | `dbrefresh` | PatchSight never removes it on purpose. The lock is on the open file, not on its existence. | No |
| Refresh work folders | `<cache_dir>/.db-refresh-*` and `<cache_dir>/.vex-refresh-*` | `dbrefresh`, `vexrefresh` | PatchSight removes stale ones at the next run. | No |
| Chat bot state | `<state_dir>/chatbot-state.json` | `chatbot` | Keeps at most 2000 CVE answers and 200 article extractions. The oldest go first. It also holds the Matrix sync position. Without it the bot syncs again. | No (cache). It is small. |
| Scanner debug files | The folder in the environment variable `PATCHSIGHT_SCAN_DEBUG_DIR`. Off when empty. | `vuln` | Files `<hash>.<n>.cdx.json` and `<hash>.summary.json`. PatchSight replaces the files of a host at each scan. Delete the folder when you finish debugging. The files contain the hosts of all tenants. PatchSight writes a warning to the log at start when the variable is set. | No |
| Scan work files | A temporary folder `patchsight-trivy-*` in the system temp folder (`/tmp` in the image) | `vuln` | Removed at the end of each scan. | No |
| Zabbix setup token | The path of the option `TokenOut` of the setup command | `zabbixsetup` | Written once through a temporary file and a rename. It is a secret. | Yes (secret) |
| Sockets | `/run/pw/web.sock`, `/run/pwstatus/status.sock`, and the MCP socket when `[mcp] listen` names one | `web`, `statusapi`, `mcpapi` | PatchSight removes a stale socket at start-up. | No |

`<cache_dir>` is the key `[trivy] cache_dir`. Its code default and deploy value is `/data/trivy-cache`.
`<state_dir>` is the key `[chatbot] state_dir`. The deploy value is `/state`.

PatchSight starts the vulnerability DB download itself only through the command `trivy-db-refresh`.
Scans never use the network. Without `db/trivy.db` the scan does not run and `doctor` reports a failure.

## 5. Docker volumes and mounts

Names are from `deploy/compose.yaml`, `deploy/compose.chatbot.yaml` and `deploy/compose.notify.yaml`.
Docker adds the compose project name in front of a volume name.

| Volume or mount | Mounted in | Holds | Backup |
|---|---|---|---|
| `pw-data` | `patchsight` (`/data`), `trivy-db-init` and `trivy-db` (`/data`), `chatbot` (`/data`, read-only) | The database and its side files, the kill switch file, and the Trivy cache in `trivy-cache/` | **Yes**, but leave out `trivy-cache/`. The command in [INSTALL.md](INSTALL.md) does this. |
| `pw-sock` | `patchsight`, `oauth2-proxy` (`/run/pw`) | The UI socket | No |
| `pw-status` | `patchsight`, `status-bridge` (`/run/pwstatus`) | The status API socket | No |
| `traefik-acme` | `traefik` (`/acme`) | The ACME account and the issued certificates (`acme.json`) | No. Traefik requests them again. |
| `chatbot-state` | `chatbot` (`/state`) | `chatbot-state.json` | No |
| Bind mount `PW_CONFIG_FILE` | `patchsight`, `chatbot` (`/etc/patchsight/config.toml`, read-only) | The main config | Yes (config) |
| Bind mount `PW_CA_ROOT_FILE` | Most services (`/run/ca/root.crt`, read-only) | The CA certificate of the operator | Yes |
| Docker secrets from `PW_SECRETS_DIR` | `patchsight`, `oauth2-proxy`, `traefik`, `chatbot` | `zabbix_token`, `audit_key`, `oauth2_client_secret`, `oauth2_cookie_secret`, `status_htpasswd`, and with the notify files `rocketchat_webhook` and `matrix_token` | Yes (secret) |
| `./traefik-dynamic.yaml` | `traefik` | Traefik routes (from the repo) | In git |

The image itself keeps no data. The folders `/data`, `/run` and `/tmp` in the image are empty mount points.

## 6. Environment variables of the deploy files

Set these in `deploy/.env`. The file `deploy/.env.example` lists them.
They name locations and ports. They do not hold data.
Back up `deploy/.env`.

| Variable | Meaning for data locations |
|---|---|
| `PW_CONFIG_FILE` | The host path of the main config file. |
| `PW_SECRETS_DIR` | The host folder with the secret files. |
| `PW_CA_ROOT_FILE` | The host path of the CA certificate file. |
| `PW_IMAGE` | The image that runs PatchSight. It holds no data. |
| `PW_HOST`, `PW_BIND_IP` | The name and the address of the listener. |
| `PW_OIDC_ISSUER`, `PW_OIDC_CLIENT_ID`, `PW_OIDC_USE_SYSTEM_TRUST` | Login settings. |
| `PW_ACME_CA_SERVER`, `PW_ACME_CERT_HOURS` | Certificate settings for the `traefik-acme` volume. |
| `PW_EDGE_SUBNET`, `PW_BACKEND_SUBNET` | Docker networks. |
| `PW_BYO_BIND_IP`, `PW_BYO_UI_PORT` | The UI port of the compose file for your own reverse proxy. |
| `PW_BYO_STATUS_GID`, `PW_BYO_STATUS_SOCK_DIR` | The group and the host directory of the status socket for your own reverse proxy. |

The process also reads one variable that is not in `.env`: `PATCHSIGHT_SCAN_DEBUG_DIR` (see section 4).

## 7. What you can delete

| You can delete | Effect |
|---|---|
| `<cache_dir>/db/`, `<cache_dir>/java-db/`, `<cache_dir>/vex/` | Scans stop until you run `trivy-db-refresh`. No data is lost. |
| `<cache_dir>/.db-refresh-*`, `<cache_dir>/.vex-refresh-*` (when no refresh runs) | None. |
| `<state_dir>/chatbot-state.json` | The bot loses its caches and syncs again. |
| The volume `traefik-acme` | Traefik requests new certificates. |
| A leftover `pw-verify-*` folder (when PatchSight is stopped) | None. |
| All data of one retired host: use "Purge this host" on its history page, not SQL (docs/REFERENCE.md, "Retiring and purging hosts") | The host rows go in all tables. The audit log, shared image digests and CVE data stay. The fleet totals of past days lose the counts of the host. |
| The scanner debug folder | None. |

| You must not delete | Why |
|---|---|
| `patchsight.db`, `-wal` or `-shm` while PatchSight runs | You can lose committed changes or damage the file. |
| The audit key | You cannot verify the audit chain without it. |
| The history tables | Past events cannot be built again. |
| The config and secret files | PatchSight does not start, or loses its links to Zabbix and chat. |

## 8. Restore order

1. Restore the config, `.env`, the secrets, the CA file and the audit key.
2. Restore the database file from an online backup or an offline archive. Do not restore `-wal` or `-shm` files from another time.
3. Start PatchSight. It applies new migrations.
4. Run `trivy-db-refresh` (service `trivy-db`) to load the Trivy DB.
5. Wait for one inventory refresh and one scan cycle. The derived and Zabbix-based tables fill again.
