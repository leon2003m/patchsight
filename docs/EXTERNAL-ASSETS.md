# External assets design

Status: built for V1. Built: the assets file, the NVD and KEV feeds, the matcher, the `/assets` page, the version from a Zabbix item, vendor CSAF providers and SaaS handling, reviews, chat messages, status counters and the front page line. The sections below describe what the code does.

Some third-party software has no agent and no Zabbix packages to read. Examples are appliances, firewalls, NAS boxes, vendor VMs and SaaS products. PatchSight still has to raise an alert when a known, exploited or critical vulnerability hits one of them.

Guiding lines:

- **Never clean.** An external asset is never shown as clean. The best possible state is "no matching advisory known as of <feed date>, last reviewed <date> by <user>".
- **When in doubt, alert.** A false alarm beats a missed vulnerability, unless the noise gets absurd. A case that cannot be decided becomes **assess**, never "not affected".
- **Tenants from the start.** Every asset belongs to a tenant and is filtered by the same `Scope` as hosts (docs/TENANTS.md).
- **Chat and status as today.** Alerts go only to Rocket.Chat and Matrix; Zabbix pulls the status.

## Three kinds

| Kind | Version from | Matched against |
|---|---|---|
| `manual` | config (optional) | NVD, CISA KEV, vendor CSAF |
| `zabbix` | a Zabbix item (SNMP/HTTP agent), parsed by a regex, read at most every `zabbix.poll_interval` | NVD, CISA KEV, vendor CSAF |
| `saas` | none (the vendor patches it) | CISA KEV and vendor CSAF/advisories only |

## Assets live in a config file, reviews in the UI

Assets are defined in a separate TOML file, `assets_file` in the main config, for the same reasons tenants are config. Edits are rare, belong in review and git, and are security relevant. A separate file lets infra keep a long list without touching the main config.

```toml
[[asset]]
id         = "fw-core"                 # [a-z0-9-]{1,48}, stable
name       = "Core firewall"
tenant     = "acme"                     # required when [[tenant]] blocks exist, else "default"
kind       = "zabbix"                   # manual | zabbix | saas
cpe        = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"   # vendor + product; version part ignored
version    = ""                         # manual only; "" = unknown
owner      = "netops"                   # free text, shown and sent in alerts
review_days = 90                        # a review older than this is "review due"
csaf       = ["fortinet"]               # optional: names of configured CSAF providers
csaf_products = ["CSAFPID-0001"]        # optional: CSAF product ids that mean this asset
[asset.zabbix]
host       = "fw-core"                  # Zabbix technical host name
item_key   = "system.descr[sysDescr.0]"
version_re = 'v(\d+\.\d+\.\d+)'         # first capture group = version
max_age    = "24h"                      # optional, 5m..720h: an older item value no longer counts
```

Validation at load time:

- `id` must be unique.
- `tenant` must exist.
- `cpe` must parse, with a vendor and product that are not `*`.
- `kind = zabbix` requires the `[asset.zabbix]` block and a `version_re` that compiles and has exactly one capture group.
- `kind = saas` must not set a version.

A config error stops startup, the same as other config errors.

**Reviews** are done in the UI by an admin for the asset's tenant (or a global admin), on `/assets/{id}`. A chat link leads to that page. A review stores the user, the time, a verdict and a note (the note is required), and is written to the audit log with the tenant. The AI may suggest or ask, but never downgrades on its own. Reviews are append-only: the newest row per asset and CVE counts, and the database refuses updates and deletes.

The review verdicts are:

- `not_affected`: the user states a reason. This silences that one CVE on that asset until the feed entry changes, for example a new version range or a new KEV listing.
- `mitigated`: the same, with a reason.
- `affected`: stays an alert. It only records that a person saw it.
- `ack`: seen, review done. It is the asset-level review (empty CVE id). It resets the review timer only and silences nothing.

A CVE review must name a current finding of the asset. A verdict other than `ack` needs a CVE id.

## How to add an asset

An asset is one `[[asset]]` block in the assets file. The assets file is the TOML file that `assets_file` names in the main config. Infra owns this file and keeps it in git. You cannot add an asset in the web UI.

1. Open `/assets`. Find the panel "Add an asset".
2. Choose the kind. Use `manual` when you know the version. Use `zabbix` when a Zabbix item holds the version. Use `saas` for a hosted service.
3. Enter the name, the tenant and the owner. The tenant is required when the main config has `[[tenant]]` blocks.
4. Enter the CPE vendor and product. The CPE is the standard name of a product, for example `cpe:2.3:a:synology:dsm:*:*:*:*:*:*:*:*`. Look the names up in the NVD CPE search.
5. For `manual`, enter the version. For `zabbix`, enter the Zabbix host, the item key and a regular expression with exactly one capture group.
6. Select "Copy to clipboard". The button works only when the form passes its checks. The checks cover most rules of the loader. The loader has the final word.
7. Send the text to Infra, or paste it at the end of the assets file.
8. Review the change in git. Restart PatchSight. The loader reads the file at every start and stops the start when a block is wrong.
9. Open `/assets` again. The new asset shows "not checked yet" until the first feed fetch ends.

Example of one block that the loader accepts:

<!-- example:add-asset -->
```toml
[[asset]]
id     = "nas-office"
name   = "Office NAS"
tenant = "acme"
kind   = "manual"
cpe    = "cpe:2.3:a:synology:dsm:*:*:*:*:*:*:*:*"
version = "7.2.1"
owner  = "it"
```

Example of a Zabbix asset:

<!-- example:add-asset-zabbix -->
```toml
[[asset]]
id     = "fw-core"
name   = "Core firewall"
tenant = "acme"
kind   = "zabbix"
cpe    = "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"
owner  = "netops"
[asset.zabbix]
host       = "fw-core"
item_key   = "system.descr[sysDescr.0]"
version_re = 'v(\d+\.\d+\.\d+)'
```

The page `/assets` shows each asset as a group. The asset row comes first. Its CVEs follow, indented, under a label "CVEs of <asset name>". The control "Show N more" sits inside that group and names the asset.

## Devices without an agent

A Zabbix host that has none of the PatchSight items (an SNMP-only or ICMP-only device) is not in the inventory. It is listed on `/hosts` under "Zabbix hosts without PatchSight items" and counted in `inventory.uninventoried_hosts` of the status API. When the assets file is on, the list has a column "Assets file". A host that an asset names in `[asset.zabbix] host` links to that asset. Any other host shows **not covered**, with the hint to add it to the assets file. Such a host is never counted as clean.

## Feeds

All feeds are fetched by one background loop, in the style of `internal/advisory`:

- cached in SQLite;
- a failed fetch keeps the last good data;
- the last success time is shown.

The feed URLs are configurable, so they can point at an internal mirror (see open point 3). A feed whose last success is older than 2 days makes every asset that uses it show **feed stale**. A stale feed is a banner and a status counter, and the asset is never shown as current.

- **CISA KEV:** the single JSON catalogue, fetched daily. It is matched by vendor and product to CPE through a mapping table, because KEV has no CPE field. Each asset can override the mapping with `kev_vendor` and `kev_product`. An unmapped KEV vendor that looks similar to an asset's vendor goes to an admin review list. This follows "when in doubt, alert".
- **NVD CVE API 2.0:** queried per distinct `cpe` (vendor:product) with `virtualMatchString`, and incrementally by `lastModStartDate`. An NVD API key file is optional and raises the rate limit; without one the loop paces itself. One round waits at most one minute in total between its NVD requests (about 11 requests without a key, 86 with one). The loop serves the tenants in turn and starts with the keys that were never fetched or tried longest ago. Keys that are left over stay due for the next round, and an asset with no NVD data yet is shown as not checked, never as clean. Only CVE ids, CVSS, the configurations (version ranges) and the reference URLs are stored. A full fetch with no CVE does not replace cached CVEs: it counts as a failed fetch. An entry without any configuration (and not rejected) keeps the known ranges, or gives `assess` when none are known. Description texts are untrusted text and are rendered escaped, as with advisories today.
- **Vendor CSAF 2.0:** many PSIRTs publish CSAF, for example Cisco, Siemens and Red Hat. It is configured as `[[csaf_provider]]` with a `name` and the `url` of the vendor's `provider-metadata.json` (optional `mirror_url`, `max_age_days`; `[csaf]` has `refresh` and `allow_http`). Nothing is fetched unless a provider is configured, and a provider that no asset names in its `csaf` list is never contacted.
  - Fetch: `provider-metadata.json` (1 MiB), the first `directory_url` of its distributions, then `changes.csv` of that directory (16 MiB) and the documents it lists, newest first (16 MiB each). Only documents changed within `max_age_days` are read, at most 400 new or changed documents per round, 200 ms apart; a provider with more due catches up over several rounds and counts as not current until it has.
  - Mirror: with `mirror_url` the metadata is fetched from the mirror instead of the vendor, and every URL it names is re-based onto the mirror's host, keeping the path. Without a mirror, a metadata file that names another host than the one it was fetched from is refused, and so is a redirect to another host or to http.
  - Cache: one row per document in `csaf_docs`, reduced to the matches for the configured assets (CVE id, highest CVSS score, version ranges). Text such as titles is never stored. A document is read again when its timestamp or the set of assets using the provider changes. A document that cannot be read as CSAF 2.0 keeps the feed from counting as current; it never reads as "affects nothing". A failed round keeps the cached data.
  - Matching: a product matches an asset by the CPE `vendor:product` in the product tree (CPE 2.3 or 2.2), or by a product id listed in the asset's `csaf_products`. A product counts as affected when its id (or the id of a relationship product that refers to it) is in `known_affected`, `first_affected` or `last_affected`; `under_investigation` is listed without a range. `fixed` and `known_not_affected` list nothing, and a fixed version in a CPE never becomes a vulnerable range.
  - Ranges: from a `product_version` branch, a `product_version_range` branch named with comparators (`<2.5`, `>=1.0 <2.0`, `vers:semver/>=1.0|<2.0`), or the version in the CPE. Any other form is a range that cannot be compared, which gives **assess**. An affected product without version data next to ranges adds the same undecidable range.
  - A CVE with a CSAF entry for the asset replaces the name-based KEV entry for that CVE (the CSAF entry still carries the KEV flag). The finding source is `csaf:<name>`.

A non-CSAF vendor (RSS or HTML) is out of scope for V1; the asset still gets NVD and KEV.

## Matching and states

For each asset and CVE the matcher sets exactly one state:

| State | When |
|---|---|
| `affected` | The version is known and inside an NVD/CSAF affected range, or the version is known and the CVE is in KEV with no range data. |
| `assess` | The version is unknown, and the CVE is CRITICAL (CVSS ≥ 9.0) or in KEV. Also: the version is known but the range cannot be compared, for example an unparseable version or a vendor-specific scheme. |
| `info` | The version is unknown and the CVE is HIGH or below and not in KEV. It is listed on the asset page but raises no alert. |
| `not_affected` / `mitigated` | Set by a user review only. Never set automatically. |

A version outside every range is not a state. The CVE is simply not listed.

**Version comparison** reuses `internal/advisory/version.go`. When it cannot compare, the result is `assess`, not "not affected".

Asset-level flags are shown next to the CVE states:

- `review_due`: the last review is older than `review_days`, or there has never been a review.
- `version_unknown`: any asset that is not `saas` and has no version that PatchSight can compare. For a `manual` asset this means an empty `version`, or a `version` that cannot be parsed (the page shows the reason). For a `zabbix` asset this means one whose item value is older than `max_age` (default 24h), whose host or item is missing or not supported, that has no value, or whose value does not match `version_re` or yields no usable version. The asset then falls back to the versionless rules (`assess` for critical and KEV) and the reason, with the item's age, is shown on the asset page and appended to every finding's reason. A dropped item never makes the asset quieter. Freshness is judged when the findings are computed, not when the item is read, so an unreachable Zabbix ages the value out by itself. `zabbix.url` empty means "Zabbix is not configured" is the reason. The status counter is `assets.version_unknown`.
- `feed_stale`: see above.

**SaaS assets** only get KEV and CSAF entries (no NVD request). Every finding of a SaaS asset is `assess`, whatever its severity, because the vendor, not us, applies the fix. A SaaS finding stays `assess` until the vendor's advisory no longer lists the asset, or until a review (`not_affected` or `mitigated`) states that the vendor has confirmed the fix. Nothing automatic ever sets those verdicts, for SaaS and version-less assets alike.

## Hardware assets

NVD stores a hardware product as a configuration with the operator AND. One node holds the vulnerable firmware, for example `cpe:2.3:o:acme:gw_firmware` with version ranges. A second node holds the hardware, for example `cpe:2.3:h:acme:gw-200`, with `vulnerable` set to false. NVD calls this "running on".

An asset with a `cpe` of part `h` matches as follows:

- PatchSight sends the `h` CPE as `virtualMatchString`. NVD returns the CVEs that name this CPE in any node, also in a node with `vulnerable` false. (The NVD parameter `isVulnerable` would remove them. PatchSight does not set it.) The recorded test fixture is `internal/assetfeed/testdata/nvd_hardware.json`.
- For each configuration that holds the hardware in a "running on" node, the vulnerable entries of the same configuration give the version ranges. The finding names the firmware entry (for example `o:acme:gw_firmware`) in its reason.
- The asset `version` is the firmware version. The matcher compares it with these ranges, as for any other asset.
- If the firmware version is unknown, the state follows the normal rules for a missing version (assess for KEV or CRITICAL, else info), and the reason says that the match is not verified.
- If a vulnerable entry of the configuration cannot be read, the result is assess, never "not affected".
- A CVE whose configurations hold the hardware only in nodes without a vulnerable entry gives no finding.
- A CVE that lists the `h` CPE itself as vulnerable keeps the old rule: its own version ranges apply.

An asset with a `cpe` of part `o` or `a` keeps matching every configuration, also those that need other hardware. This can give a false alarm. It is accepted, because a missed vulnerability is worse. To narrow this, set the optional `hardware_cpe` (part `h`) to the model of the device. A configuration that names hardware models and does not name this model then does not count for this asset (only that configuration). A configuration with a wildcard hardware entry, or without hardware, always counts.

A device with no agent keeps its firmware in the assets file. The firmware of a host that has an agent goes through this matcher too (see [FIRMWARE.md](FIRMWARE.md), "Matching to CVEs"). It appears as an asset of kind `firmware`, and the assets file does not own it.

<!-- example:hardware-cpe -->
```toml
[[asset]]
id           = "gw-office"
name         = "Office gateway"
tenant       = "acme"
kind         = "manual"
cpe          = "cpe:2.3:o:acme:gw_firmware:*:*:*:*:*:*:*:*"
hardware_cpe = "cpe:2.3:h:acme:gw-200:-:*:*:*:*:*:*:*"
version      = "3.2.0"
owner        = "it"
```

## Data model

A new migration, with the next free number:

```sql
CREATE TABLE assets (            -- mirror of the config; rewritten on load
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL,
  name TEXT NOT NULL, cpe_vendor TEXT NOT NULL, cpe_product TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '', version_source TEXT NOT NULL,  -- config | zabbix | none
  version_seen TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL, review_days INTEGER NOT NULL
) STRICT;
CREATE TABLE asset_findings (
  asset_id TEXT NOT NULL, vuln_id TEXT NOT NULL, source TEXT NOT NULL,  -- nvd | kev | csaf:<name>
  state TEXT NOT NULL, severity TEXT NOT NULL, kev INTEGER NOT NULL,
  reason TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  PRIMARY KEY (asset_id, vuln_id, source)
) STRICT;
CREATE TABLE asset_reviews (     -- append-only; latest row per (asset, vuln) wins
  asset_id TEXT NOT NULL, vuln_id TEXT NOT NULL DEFAULT '',   -- '' = asset-level ack
  verdict TEXT NOT NULL, note TEXT NOT NULL, user TEXT NOT NULL,
  feed_hash TEXT NOT NULL, at TEXT NOT NULL
) STRICT;
CREATE TABLE feed_state (name TEXT PRIMARY KEY, last_try TEXT, last_ok TEXT, ok INTEGER, error TEXT) STRICT;
-- plus cache tables kev (in the exploit feed), nvd_cves (cpe_key, cve, cvss, configs JSON, modified) and
-- csaf_docs (provider, path, modified, scope, data JSON)
```

As built, `asset_reviews` also has an `id` (the order of rows, and the "latest wins" key) and two triggers that refuse update and delete. `asset_findings` has a `feed_hash` column. `assets` also keeps `version_clock`, `version_problem`, `version_checked` and `version_max_age` for the Zabbix version, and `csaf` and `csaf_products` (JSON lists). `version_seen` is the last version parsed from the item.

- **Separate tables, not `findings`.** Assets have no packages or host, and the host scan must never rewrite asset rows, nor the asset matcher host rows.
- **Review invalidation.** `feed_hash` is a hash of the feed entry at review time. If it changes, the review no longer silences the CVE and the state is recomputed. As built, the hash of a finding covers the source, the KEV flag, the score, the version ranges, the fuzzy flag and the asset's version. A review stores the combined hash of all source rows of that CVE. The page shows "the feed entry changed since this review". A review never makes an asset quiet for good: a later feed change brings the CVE back, and a finding is only ever hidden while its review is valid. A version change also invalidates reviews on purpose (the reasoning may no longer hold; a false alarm beats a missed vulnerability). Findings from before the migration have an empty hash.
- **Asset removed from the config.** Its findings are dropped at load. Its reviews and audit entries stay.

## Tenancy, UI, notify, status

- **Scope.** Every store read for assets takes `store.Scope` and filters `assets.tenant_id` in SQL. The AST guard test and the route leak test (TENANTS.md) cover the new routes automatically. Another tenant's asset id returns 404.
- **UI.** `/assets` is the list: state counts, flags, owner, last review. `/assets/{id}` shows the CVEs by state, the version and where it came from, the feed dates, the review history and the review forms (admins only). The front page (`/hosts`) gets an "External assets" line with the affected, assess and review-due counts (and stale feeds and unknown versions when there are any); it counts only the user's own assets. Every table is sortable. The page has no chart; the counts are text.
- **Notify.** One message per new `affected` or `assess` asset-CVE pair, and one per asset whose review falls due. Messages go to the asset tenant's targets, plus the global targets as for hosts. The message carries the same link policy as host messages (`/assets/{id}` below `public_url`), and an AI summary only if enabled.
  - As built, the store queues the events (`asset_events`, own cursor `asset_cursor` per target) when a finding first appears as affected or assess, or flips from info to one of them. `asset_notified` keeps one row per asset-CVE pair, so a recompute, a changed feed entry, a finding that goes away and returns, or an affected-to-assess flip never sends a second message. A review that is un-silenced by a feed change does not send a message either: the status counters and the page show it.
  - A review-due event is queued once per review: the mark is the time of the last review, so the next review that falls due is announced again. The check runs in the feed loop, once per round.
  - Delivery is the loop of `internal/proposalnotify`: a cursor and a backoff per target, at-least-once, events older than the max age (24h) are skipped, a new target starts at the end of the queue. Events are dropped after 7 days. A tenant target gets only the events of its tenant; global targets get all.
  - The AI summary uses the existing summarizer. At most 3 requests per tick; a failure, a disabled summarizer or an exhausted budget sends the message without a summary. A message is never held back for it.
- **Status API.** New counters `assets.affected`, `assets.assess`, `assets.review_due`, `assets.version_unknown` and `feeds.stale` in `/api/v1/status`, and filtered in `/api/v1/status/tenant/{id}`. A stale feed counts as a problem in the Zabbix template.
  - As built, the `assets` and `feeds` objects exist only when `assets_file` is set (see `docs/DATA-CONTRACT.md`). `affected` and `assess` count CVEs (a CVE with several source rows counts once, at its worst state) that no valid review silences. `feeds.stale` counts the distinct stale or never-fetched feeds of the counted assets. The tenant endpoint counts through the tenant scope in SQL.
  - `lab/zabbix/patchsight-status-template.yaml` have one dependent item per counter (a missing object gives no value, not an unsupported item) and five triggers: affected (HIGH), assess (AVERAGE), review due (WARNING), version unknown (WARNING) and feed stale (HIGH).

## Build order

1. Config file, validation, migration and the `assets` mirror. UI list. Built.
2. Feed loop: KEV, then NVD. Matcher states, with tests for every state and for each undecidable case resolving to `assess`. Built.
3. Reviews: UI and audit, review_due, and review invalidation by `feed_hash`. Built.
4. Notify and status counters, the front page line, plus the per-tenant leak tests for the asset routes. Built. The route walk of the leak tests covers `/assets/{asset}` (404 for another tenant's asset, also for the review POST), and the store reads take a `store.Scope` (the web AST guard checks the interface).
5. Version from a Zabbix item, with the stale-item fallback. Built.
6. CSAF providers and SaaS assets. Built.
7. Lab check:
   - a manual asset with a known vulnerable version;
   - a versionless asset with a KEV entry;
   - a Zabbix item on the lab target;
   - a broken feed, which must show stale.

## Egress

PatchSight needs no internet access of its own when the feeds are mirrored: every feed URL is configurable. Without a mirror the hosts are: the KEV JSON host (`exploit.kev_url`), the NVD API host (`nvd.url`), and the host of every `[[csaf_provider]]` `url`. With `mirror_url` only the mirror host is contacted for that provider. The Zabbix API (`zabbix.url`) is read for the item versions.

## Open points for approval

1. **Asset definition.** A config file (decided).
2. **Versionless alert threshold.** CRITICAL or KEV raises `assess`; HIGH is info only. Should HIGH also alert?
3. **Feed source.** Feeds are fetched from configurable URLs and can be pointed at an internal mirror, for example a small fetcher host with a narrow allowlist that republishes the feeds internally.
4. **NVD API key.** Optional, read from a file like the other token files.
