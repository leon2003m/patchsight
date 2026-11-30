# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/).

Features marked **EXPERIMENTAL** are off by default, have seen less real-world use and may change
in a minor release.

## [Unreleased]

## [0.1.0] - 2026-12-01

This is the first public release. Earlier internal versions (including an internal 1.0.0) were not
published. This section lists everything from the internal history, so it is long.

Summary:

- PatchSight is a self-hosted patch-management and vulnerability analysis web app (Go, SQLite).
- It reads host inventory from the Zabbix API and matches it against vulnerability data offline (Trivy).
- It ranks fixes with CISA KEV, EPSS and distribution tracker data and shows what to patch first.
- It scans running container images and detects applications (for example PHP and GLPI).
- It never shows software it cannot judge as clean: such software is "not covered".
- It keeps a per-host patch history and a finding lifecycle.
- Assessments and VEX statements can lower or keep a finding, with a clear audit trail.
- Notifications go to Matrix and Rocket.Chat; a status API feeds Zabbix.
- The default is analysis only: it starts no changes on hosts. Optional features are off by default.
- It is built for about 1.5M findings (see docs/SCALE.md). The license is AGPL-3.0-only.

### Added

- An image whose digest Harbor no longer has (404 for the artifact, typically an old digest that left the proxy cache) shows as "not in registry" with the hint "Image no longer in the registry: redeploy the container on a current image". Before, it was a generic scan error. The state is stored apart (`image_scans.error` starts with `image not in registry`), the container stays not covered, and the coverage note on `/vulns` and the `images_not_in_registry` diagnostic counter count it separately. The status API and MCP expose only container counts, not scan errors, so they are unchanged. See docs/REFERENCE.md.
- Faster host pages and start-up at 1.5M findings (docs/SCALE.md section 14): `/hosts` 0.33 s to 0.03 s, the host findings tab 0.64 s to 0.17 s. A KEV or EPSS feed write no longer rebuilds all update units when the act set did not change (migration 0090, table `funnel_act`). The program builds stale derived tables, refreshes the host summaries and runs the first history job in the background after it listens; the pages stay correct meanwhile.
- Faster searches and filters at 1.5M findings (docs/SCALE.md section 16): `/vulns?q=src00&severity=HIGH` 0.9 s to 0.14 s, `/packages?q=lib&kind=dpkg` 0.76 s to 0.13 s, `/vulns?subnet=...` 0.93 s to 0.36 s, the why-now sort 0.67 s to 0.26 s. The in-memory copy of the findings is no longer dropped by a commit: triggers (migration 0120, table `rowcols_dirty`) mark the hosts and image digests that a scan wrote, and the next search reads only those again. The first broad search after a scan takes 0.4 s, before 2.9 s. The copy also answers the subnet filter and the severity, vector, impact and remote filters together with a search text, and the program builds it at start in the background. The KEV and EPSS values of the CVEs of a page are kept in memory until the feed tables change.

### Changed

- CI: the GitHub check job runs `make check RACE=` (tests without the race detector, which needs cgo); `make test` keeps `-race` locally. `make sec-tools` clears GOFLAGS so `go install` works with `-mod=vendor`.
- The Do now box of `/vulns` counts actions, not findings: next to the package updates it lists image updates, one per container image (digest), with the containers that run it and the act-now CVEs that a new image fixes. Before, the act-now findings of images (about 2,100 on a real fleet) had no unit and were counted one by one. An image update follows the same act-now rule as a package update (tier Now, KEV or high EPSS, and a fixed version exists). A finding that a person assessed as not affected is not in it. `list_fix_actions` marks a container row `do_now` when its container is in an image update. Every finding stays reachable: image update, container, findings. The numbers of an image update are stored per digest (table `funnel_images`, migration 0110, built at start). A scan, a change of the KEV or EPSS data or of the EPSS floor rewrites them. Assessments, VEX statements and container changes are applied when the page is read. See docs/QUICKSTART.md and docs/MCP.md.

- Faster text searches and keyed sorts of `/vulns` and faster package searches at 1.5M findings (docs/SCALE.md section 14): a search for a short word such as `lib` 3.5 to 5.7 s to 0.5 to 0.9 s, the sorts fix, status, vex and why now 1.0 to 1.5 s to 0.2 to 0.7 s. A search that matches most rows reads a copy of the findings that the first broad search after a commit builds in memory (tens of megabytes at 1.5M findings, dropped at the next commit). New tables `image_class_cells` and `finding_group_status` (migration 0082, filled at start in a few seconds) list the key classes of the sorts. `patchsight -verify` checks them and the copy. Output and counts are unchanged.
- Faster `/vulns` and `/packages` at 1.5M findings (docs/SCALE.md section 13): plain `/vulns` 1.2 s to 0.18 s. The update units of the Do now box are stored (`funnel_units`, migration 0081, rebuilt at start). `image_findings.tier_rank` is stored (migration 0080: the table is rebuilt at start, about 20 s at 1.5M findings). Searches, the package overview and the packages hint read less. Output and counts are unchanged.
- A host whose container list is not reported no longer loses its container findings from every number. The containers of the last list stay, marked "last known, container list not reported since ..." (migration 0075, column `containers.stale_since`), until the host reports a list again or leaves the inventory. The Data column, the host page, `/containers`, the configuration warnings and the status API (`stale_container_list`) say so. `list_fix_actions` offers no action for them and counts them in `skipped.stale_container_list`. A missing list closes no deployment and no finding life. See docs/REFERENCE.md.
- `/packages` counts the kernel CVEs of system containers apart ("+ N in the host kernel"). `/vulns` with a sort or a page after the first has no overview boxes above the list. The warning about containers that are not scanned is one folded line. The history lists have the phone page size of 25. `patchsight -verify -db FILE` checks a database without a config file.
- Migration 0074: open proposals of system containers that hold only kernel packages without effect are superseded at start (the event says why); mixed ones lose the kernel targets. New table `history_rule_days`: the history charts mark the days a counting rule changed and say so under the chart.
- `patchsight -verify` opens the database read-only, runs the three consistency checks (history, derived tables of `/vulns`, host summaries) and exits with 1 on a violation. The host-summary check now runs every day and the derived-tables check every week on a private copy of the database; their result is in the configuration warnings and in the status API (`aggregates_ok`, `rollups_ok`).
- Phone: the default page size of lists is 25 (client hint or user agent); the update list follows the Do now box on `/vulns`; What to do now comes first on the host overview; the host list comes before the charts. The host overview and `/vulns` name a pending reboot ("Reboot to activate N fixed CVEs").
- `/hosts` shows the findings in images next to the host count ("545 + 4,438 in images"). The Status column of the host findings and the Versions column of `/packages` are left out when they say nothing. Stale and incomplete inventory items are one folded line with plain names.
- A failed daily history consistency check is shown in the "configuration warnings" banner and in the status API (`health.history_ok`, `history_violations`, `history_failing_since`). A store that was opened without history options (a tool, an export opened for a look) uses the default retention windows, so it no longer reports every older non-Monday daily row as a violation.
- `/hosts`: the CVE count of a host counts the findings of its packages and links to the list with the same number (location host). The Software badge equals the number of rows of the Software tab. Kernel rows of a system container say "in the host kernel" and link to that block. `/vulns` explains the tier Watch and no longer repeats the vendor verdict in the Fix available cell.
- New priority tier **Watch**: a finding that would be Now but has no fixed version and is not on the CISA KEV list. Only Now with a fix, or Now on KEV, stays Now. A fix (or KEV) turns Watch into Now at once. Watch findings stay listed, filterable (`/vulns?priority=watch`) and counted by severity. Migration 0073 stores the tier on `finding_groups` and `image_findings` with a KEV flag and recomputes the counts and the history tiers.
- The kernel findings of a system container (lxc, lxc-libvirt, systemd-nspawn, openvz) are no longer counted in any number, tier or proposal. The host page lists them in a collapsed block "In the host kernel". See docs/KERNEL-NOISE.md.
- `/packages` shows the open CVE count and the worst severity of each package, sortable; the default order is worst severity first.
- The host Software tab shows one row per kernel build (all binary packages of the build share the CVEs). It says "not reported by the host" when the apt update data is missing or stale.
- `list_fix_actions` no longer holds the findings of the fleet in memory. It reads the host findings for 8 hosts at a time and the image findings for 8 images at a time, folds them into actions, and keeps only a count per host. A page is built again for the hosts it reaches. On a generated fleet of 1.5M findings a cold call for all hosts peaks at 80 MiB of live heap and takes 1.7 to 3.4 s, a call for one host takes about 45 ms. The limit of 300,000 host findings is gone; the new safety limits are 20 million host findings and 5 million image findings. See docs/SCALE.md, section 13.
- `list_fix_actions` uses much less memory: a cold call for all hosts of the 200-host test fleet now allocates 373 MiB (before: 1.9 GiB) and peaks at 110 MiB of live heap (before: 334 MiB). The findings of a container image are read once per image, not once per container. The cache holds finished rows only and is bounded (4 entries, about 128 MiB). A fleet that is too large for one answer gets a clear error; ask for one host then. See docs/SCALE.md, section 13.
- The host page is split in tabs with their own addresses: Overview, Vulnerabilities, Software, Containers, Facts & assessments and History. The findings of all sources are one sorted, paged table; the whole inventory is another. See "The host page" in docs/REFERENCE.md.
- Tables sort on the server over all rows and show "1-25 of N, Page x of y". The CVE list and the findings list have more sort keys. Every table header sorts, on the host tabs too.
- A container shows when it was first seen (host tab Containers, `/containers`).
- `/vulns`: the headers Packages and Vendor says (CVE list) and Vendor and VEX (findings list) sort now. The rank order is: affected, will not fix, deferred or under investigation, minor, no statement, not affected. See "Sorting by the vendor verdict" in docs/VENDOR-VERDICTS.md.
- `/vulns`: the First seen sort puts container findings among the host findings by the date the page shows (before, they were sorted as if they had no date). The date is stored for the sort (table `container_seen`, migration 0071). Parking does not use it.
- `/vulns` is faster on a big fleet. The act-now host count reads parking from the count table, a text search reads the finding groups once for all parts of the page, and the sorts Fix, Status, Why now and Vendor and VEX of the findings list read only the first rows they need. Migration 0070 adds `finding_groups.vrank` and the table `cve_sort`. Both migrations rebuild the derived tables at the next start.
- The host list shows "not reported by the host" in the Data column (state incomplete) when the apt update data is missing or stale. The Host column keeps a host name on one line; the OS column wraps first.

### Fixed

- A host whose container hash was stored by an older build but that has no container deployment rows now gets them at the next snapshot, and migration 0072 repairs existing databases. The CVE timeline counted such containers as 0.
- Approving a proposal is refused on the server when apt offers none of the target versions on the host. This is the same rule as the disabled button on the proposal page and on the host Overview.
- A host that has no scan yet shows "not scanned", never "n/a".
- A CVE page exists for every CVE that a proposal of the viewer lists, so a CVE link is never a dead end.
- History: an episode that ends in one second counts as fixed if any row closed as fixed, in any order. Migration 0069 recounts the stored numbers.
- `patchsight trivy-db-refresh`: the Java DB is no longer downloaded (about 1 GB) when the registry
  still has the artifact that is installed. The run reads the manifest digest first and logs
  `remote unchanged, no download`. Before a real download it checks the free space of the cache
  dir and fails early with the needed and the available bytes; the old Java DB stays.

### Changed

- Host list, host page, overview charts and the status API read per-host summaries (table
  `host_rollup`, migration 0045) that are rewritten in the same transaction as the scan, image
  scan, inventory, assessment or KEV/EPSS change they derive from, instead of aggregating the whole
  fleet on every request. Output is unchanged.

### Initial feature set

PatchSight is a self-hosted patch-management and vulnerability analysis web app.
It reads host inventory from the Zabbix API, matches it against vulnerability data offline, ranks the
fixes and tells you what to patch first. V1 is analysis only: it starts nothing by default.

### Added

Inventory and collection

- Read-only Zabbix client (`host.get`, `item.get`, `history.get`), https only, no redirects. Hosts are collected
  by polling; a failed refresh keeps the last good snapshot.
- Zabbix agent 2 scripts (UserParameters, active checks) and two Zabbix templates: one for the inventory,
  one for the PatchSight status. Large lists are compressed so hosts with thousands of packages fit
  into Zabbix text items. Values that are cut, damaged or older than 24 hours mark a host as not covered.
- Strict parsers for untrusted inventory text, with fuzz tests.
- Hosts with a technical Zabbix name that is not a safe name are collected under a derived name.
- Package and container inventory across the fleet (`/packages`, `/containers`), including Python, npm and
  composer packages (metadata only) and PHP application detection.

Scanning and vulnerability data

- CVE matching of Debian and Ubuntu host packages with Trivy, offline (`--skip-db-update --offline-scan`).
  Big hosts are scanned in batches with a streamed report.
- `patchsight trivy-db-refresh`: fetches the newest Trivy DB (and the Java DB) into a temp dir, validates it
  and swaps it in atomically. Mirrors are supported.
- CVE scanning of running container images by digest from allowlisted registries. A Harbor report fallback is used
  when a project policy blocks the pull.
- Kernel noise handling: one finding per CVE per source build, old unbooted kernels marked, kernel packages in
  containers marked as having no effect.
- Parked findings: findings without a fix for more than 30 days (`park_no_fix_days`) leave the default list but are not hidden.
- Honest coverage: software the scan cannot judge (packages from outside the distribution, files and programs
  outside dpkg, applications, unscanned images, stale data) is shown as "not covered", never as clean.
- GitHub repository advisories for applications that Trivy does not know (for example GLPI), with a repository
  mapping that an admin confirms. Optional repository detection and update notices.
- Exploitability feeds for ranking: CISA KEV and EPSS (`[exploit]`).
- Vendor verdicts shown as "Vendor says": Debian security tracker, Ubuntu and Red Hat (`[vendor]`). Display only.
- Maintainer VEX for image findings (`[vex]`): `not_affected` and `fixed` lower a finding to the lowest tier
  but never hide it. KEV, a high EPSS score or a human assessment override it.
- Third-party apt repository packages are labelled and can be moved to the plan tier when they have no fix.

Ranking and proposals

- Fix proposals per host with the fix spelled out (upgrade table, apt command, hints), closed automatically as
  `verified_fixed` when a newer scan no longer shows the CVEs.
- Ranking by exposure, known exploitation, tier, EPSS, severity and fix certainty, with the reason shown on each row.
- Priority tiers and filters on `/vulns` (location, attack vector, impact, remote without authentication, text, subnet).
- Contextual assessment: an admin records in the UI whether a CVE really affects a host. Decisions expire.
  The local AI can suggest preconditions and hints but never lowers a finding on its own.
- Optional playbook suggestions from a read-only playbook repository, and an optional check whether the
  automatic update job covers each host.

Interfaces

- Web UI with viewer and admin roles from oauth2-proxy groups, CSRF protection, a strict CSP and no JavaScript.
  Sortable tables, colour-blind-safe charts, a mobile layout and a WCAG 2.2 AA pass.
- Status API for Zabbix (`GET /api/v1/status`) on its own listener, with health items and triggers
  (stale Trivy DB, failing inventory, no data, host count drops).
- Notifications with a link into the UI (Rocket.Chat incoming webhook, Matrix). Notifications never approve anything.
- Optional local AI (OpenAI-compatible endpoint) for summaries and preconditions, with a request budget and quiet hours.
- Keyed audit log (HMAC chain) verified at start.
- Forward-only database migrations. The binary refuses to start on a database that a newer version has migrated,
  so a rollback without restoring the backup fails loudly instead of corrupting data (`docs/RUNBOOK.md` section 13).
- Image digests that the registry no longer has are marked "not scanned" and retried only once a day.
- The chat bot waits for the database at start instead of failing when it starts before the web app.
- Optional diagnostics log snapshot for development and evaluation installs.
- Docker image (distroless, non-root, pinned Trivy with a checked sha256) and a hardened Docker Compose stack in
  `deploy/` (Traefik, oauth2-proxy, status bridge).
- A local lab (`lab/`) with Zabbix, test targets, Keycloak and oauth2-proxy, including an end-to-end check of
  multi-tenancy and external assets through the real login (`make -C lab/auth tenants-assets-e2e`), and an update and rollback check with real binaries
  (`make -C lab upgrade-e2e`).
- AGPL-3.0-only license, security policy, contributing guide, and the install, configuration, quickstart and
  architecture documents.

Experimental

- **EXPERIMENTAL** Rocket.Chat notifications (`[notify.rocketchat]`). Matrix is the better tested chat target.
- **EXPERIMENTAL** Multi-tenancy (`[[tenant]]`): tenants as sets of Zabbix host groups, scoped reads,
  per-tenant status endpoints and notification targets. Tenants and external assets are described in
  `docs/TENANTS.md` and `docs/EXTERNAL-ASSETS.md`.
- **EXPERIMENTAL** MCP agent API (`[mcp]`): lets an AI agent read proposals, hosts and findings and leave feedback.
  Read only, behind a bearer-only oauth2-proxy. Its tenant scoping is covered by unit tests only; it has not been
  run through the lab login yet.
- **EXPERIMENTAL** Approvals and rollout start via Semaphore (`[semaphore] enabled = true`): starts fixed
  Ansible templates through HMAC-signed Semaphore integrations. Off by default; V1 is analysis only.
- **EXPERIMENTAL** Chat CVE-lookup bot (`patchsight chatbot`, `[chatbot]`): answers CVE ids and allowlisted article
  links in Matrix rooms. Runs as its own read-only process.
- External assets (`assets_file`, `[nvd]`, `[[csaf_provider]]`): third-party software that cannot be inventoried
  (appliances, NAS, vendor VMs, SaaS). Treat as experimental as well; assets are never shown as clean.

### Changed

- The project was renamed from **patchwarden** to **PatchSight**. The binary, module, image, default groups
  (`patchsight-admin`, `patchsight-viewer`), Zabbix keys (`patchsight.*`), templates and the compose service use
  the new name.

### Compatibility with the old name

For installations that ran under the name patchwarden, these old names are still accepted:

- old Zabbix item keys (`patchwarden.*`) are read when the new keys (`patchsight.*`) are missing on a host;
- the old config path (`/etc/patchwarden/config.toml`);
- the old database file name (`patchwarden.db`).

These fallbacks are meant for the migration. Plan to move to the new names. See `docs/RUNBOOK.md` for the migration steps.
