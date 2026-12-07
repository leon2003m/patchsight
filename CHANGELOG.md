# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project uses [Semantic Versioning](https://semver.org/).

Features marked **EXPERIMENTAL** are off by default, have seen less real-world use and may change
in a minor release.

## [Unreleased]

## [0.2.0] - 2026-12-07

### Added
- Readable package sources on `/sources`: repositories built with aptly, reprepro or freight have placeholder apt origins (`._noble`, `Freight`, `debs`, empty), so the page showed names that did not say which repository it was. The agent script `pw-dpkg-origin.sh` now also reports the Release label and the repository (`host/path suite`, without user name and password) as two new fields in `patchsight.dpkg.origin`. Old agents (3 fields) still work and show their origin as before. Update the server before the agent script: older servers reject the 5-field rows. PatchSight shows the origin when it is a real name, else the label, else the repository, and keeps the raw origin as small text. `dpkg-status` is shown as "Local .deb / no archive". The source list and its detail pages sort case-insensitively on the server. Migration `0154_out_of_distro_source.sql`. docs/ZABBIX-KEYS.md.
- External assets with a hardware CPE (part `h`) now get findings. NVD lists hardware as a "running on" entry (`vulnerable` false) next to the vulnerable firmware. PatchSight reads the vulnerable firmware entries of those configurations, compares the asset version (the firmware version) with their ranges, and names the firmware entry in the finding. A missing firmware version or an unreadable entry gives assess, never "not affected". New optional asset key `hardware_cpe` (part `h`) for firmware assets: a configuration that names only other hardware models no longer counts for the asset. Without it, matching is as before. Migration `0153_asset_hardware.sql`. docs/EXTERNAL-ASSETS.md, "Hardware assets".
- Bring your own proxy: `deploy/compose.byo-proxy.yaml` stops the bundled Traefik and publishes oauth2-proxy (UI, default `127.0.0.1:4180`) and the status bridge (`127.0.0.1:8081`, no login, your proxy adds Basic Auth) for nginx, Caddy, HAProxy or your own Traefik. `PW_BYO_BIND_IP`, `PW_BYO_UI_PORT` and `PW_BYO_STATUS_PORT` set the address. `sh deploy/init.sh --tls proxy` now prints the compose command with this file (before it bound Traefik to `127.0.0.1`). Tested example configs: `deploy/byo-proxy/nginx.conf` and `deploy/byo-proxy/Caddyfile`. The default install is unchanged. docs/INSTALL.md, section 6.5.
- Crypto inventory from the hosts, through Zabbix: each host tests itself and sends the result in the new item `patchsight.crypto.host` (JSON with `"format":1`, delivered like `patchsight.lang`). A root job on the host (`pw-crypto-scan.service`, daily timer) reads the effective SSH settings (`sshd -T`: key exchange, ciphers, MACs, host key and public key algorithms) and the SSH host key types and sizes, tests every listening TCP port with the openssl of the host (protocol versions, cipher suites, key exchange groups, certificate chain; DHE and ffdhe groups too, which the Go probe could not test), reads certificate files named in nginx and Apache configs and in `/etc/letsencrypt`, and reads `openssl.cnf` (`MinProtocol`, `@SECLEVEL`) and the crypto policy name. The test is bounded (40 ports, 800 handshakes, time limits) and read-only. PatchSight stores the same observations as the network probe, so the policy, the re-rating after a rule change, the verdicts, the Zabbix trigger on HIGH and the UI work with this data. Endpoints and host rows have a source (`zabbix-agent` or `network`; migration `0151_crypto_source.sql`). A host without a current scan (no item, item unsupported or unreadable, older than the new `[crypto] agent_max_age`, default 72h) is UNKNOWN (status `no-agent-data`), never clean. New default rules for the OpenSSL security level (`openssl-seclevel-0` is HIGH, `-1` is LOW). Install with `install.sh --crypto-scan` or `pw_crypto_scan=true`. docs/ZABBIX-KEYS.md, docs/CRYPTO-EXPOSURE.md.
- Crypto exposure pages: `/crypto` (verdict tiles, algorithms in use, filterable and sortable endpoint list, hosts not covered), the endpoint page `/crypto/endpoints/{id}` with all observations, a Crypto card on the host page and a Crypto exposure tile on the start page. UNKNOWN is shown as not covered, never as clean. docs/CRYPTO-EXPOSURE.md, "Web pages".
- Crypto inventory (optional, off by default; `[crypto]`, [docs/CRYPTO-EXPOSURE.md](docs/CRYPTO-EXPOSURE.md)): PatchSight probes the hosts, external assets and listed targets with read-only handshakes (TLS, STARTTLS, RDP, SSH) and records every algorithm they offer: protocol versions, cipher suites, key exchange groups (post-quantum hybrids too), certificate and SSH host keys with their sizes, signatures, MACs. A configurable policy turns each into HIGH, MEDIUM, LOW or INFO (RSA, DSA, SHA-1, static RSA key exchange and old protocols are HIGH or MEDIUM; every classical key is tagged quantum-vulnerable). A changed rule re-rates the stored data without a new scan. History per key, status API counts, Zabbix items and a HIGH trigger, a `doctor` check. A host that cannot be probed is UNKNOWN, never clean.
- Crypto library inventory: which hosts and container images run which cryptographic library (OpenSSL, GnuTLS, libgcrypt, NSS, OpenSSH, wolfSSL, Bouncy Castle, Python `cryptography`, Go `x/crypto` and more) in which version, with a name and version search (`openssl < 3.0.13`) and a list of the hosts and images behind each version. It reads the package lists that PatchSight already has, so it works before a CVE exists. The package-name list is built in and can be changed in `[crypto_libs]`. Page `/crypto/libraries`; migration `0150_crypto_libs_image_pkg_idx.sql` adds one index. docs/CRYPTO-LIBRARIES.md.
- Crypto exposure scanning covers services that start TLS after a plaintext step: the new package `internal/cryptoscan/starttls` does STARTTLS for SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL and XMPP, and the RDP security negotiation. It sends no credentials and only the negotiation bytes, reads at most 64 KiB, and follows the context deadline. A server that refuses TLS is reported as plaintext only.
- A second look for the web UI, called "Panel": a fixed sidebar, a slim top bar, and white rounded cards on a light grey page, in light and dark. Choose it with the "Look" switch next to the colour switch (cookie `pw_skin`, `/skin?set=default|panel`). The default look does not change. Both colour palettes work in Panel.
- `patchsight doctor` checks a new install in one command: config, read-only database and migration level, Zabbix API and token, hosts with a package inventory, first scan, Trivy database age, status listener and the optional parts (LLM, chat, mail). Each line is OK, WARN or FAIL, with the next step and the docs section. Exit code 0 / 1 / 2; `-json` for machine output. It writes nothing and sends no message. docs/INSTALL.md, "Check the install: patchsight doctor".
- A new install needs fewer steps: `sh deploy/init.sh` asks for the host name, the Zabbix and OIDC addresses and the two secrets, makes the folders, the audit key, the cookie secret and the status password hash, and writes `deploy/.env` and `config.toml` (it never overwrites a file, so it is safe to run again). `docker compose up -d` pulls the release image when `PW_IMAGE` names a registry image (`pull_policy: missing`; `patchsight:local` still works with a build), and the new one-shot service `trivy-db-init` (`trivy-db-refresh -if-missing`) loads the Trivy database on the first start; a failed download does not block the start. The manual `run --rm trivy-db` is unchanged. README and docs/INSTALL.md show the script as the main path.
- `patchsight setup-zabbix` sets up the Zabbix side with one command (Zabbix 7.0 and 8.0 API): it imports both templates, links the inventory template to the hosts of the chosen host groups, makes the read-only role (API allow list host.get, item.get, history.get; no UI), the user group, the user and the API token, and the status host with its four macros. It finds objects by name, so a second run changes nothing. `-dry-run` prints the planned API calls. It never prints a token or a password. docs/INSTALL.md sections 2.1 to 2.3.
- One command sets up the agent on a whole fleet: `playbooks/agent-install.yml` (ansible.builtin only; Debian, Ubuntu and RHEL family; idempotent, `--check` works) installs the scripts and `patchsight.conf`, deletes the old `patchwarden.conf`, sets `ServerActive` and `Timeout=30`, keeps an existing active `Hostname=` (sets the inventory name only when none exists, or when `pw_zabbix_hostname` is given), keeps `Server=` unless `pw_active_only=true`, optionally enables the language scan timer (`pw_lang_scan=true`) and restarts `zabbix-agent2` only on a change. `lab/agent/install.sh` does the same on one host without Ansible (`--hostname`, `--active-only`). docs/INSTALL.md section 2.1 describes both; the manual steps stay.
- The text search sorted by hosts (`/vulns?q=lib&sort=hosts&dir=desc`) is under 200 ms after a commit at 1.5M findings: 246 to 156 ms (p95 258 to 178; median; docs/SCALE.md section 27). The package names of the CVEs on the page are a kept read by host, and the funnel reads its exception rows beside the page rows.
- The text search on the CVE view (`/vulns?q=lib`) is under 200 ms at 1.5M findings: 197 to 117 ms steady and 241 to 163 ms after a commit (median; docs/SCALE.md section 26). The slow request that came about once in 20 (250 ms longer) was a kept read that was built again every minute, because the park cutoff in its key moved once a minute; it moves once an hour now (a no-fix finding is parked up to one hour later). The assessed groups, the image rows and the container pair counts of a search are kept reads, and the page of the CVE list is picked, not sorted.

- The image SLA lists sorted by CVE, package or fixed version are fast at 1.5M findings with history (deep page 386 to 409 ms down to 78 to 108 ms, p50; docs/SCALE.md section 25). The migration `0145_image_life_run.sql` adds `image_life.run` (the digest is run by an open container, kept by triggers) and the SLA indexes hold only these lives. History rows do not change; `VerifyHistory` checks the new column.

- The SLA views are fast at 1.5M findings with patch history (`/` 694 to 81 ms, `/overdue` 694 to 89 ms, image list at a deep page 3254 to 82 ms, median; docs/SCALE.md section 23). The migration `0143_il_sla_digest_first.sql` orders the image SLA index by digest first, and the totals are kept until the next commit. The scale generator writes fix ages, tier changes and reopened lives for the SLA, and `pw-scalegen -history` builds the 1.5M fleet in about 35 minutes (it took more than 2 hours: `refreshSeenDigest` scanned `container_seen` for every image scan).

- The "OVERDUE" part of the weekly digest now also lists overdue container image findings (only when `[sla]` is on). It has two sub-parts, host findings and image findings, each with its own count per tier and its most overdue findings. The image findings are counted once per image digest, CVE and package, like on the `/overdue` page. The "more findings" links point to `/overdue`.

- A start page at `/` with the overview of the fleet. It shows tiles for the hosts, the online and offline hosts, the hosts that are not scanned yet and the hosts with patch-now findings. A host is offline when its package list is older than 24 hours or missing. Each tile links to the host list with the same number. The page also has a "Patch now" card, one chart of the hosts by operating system, and small cards for proposals, pending updates and the checks. Overview is the first entry of the menu. The host list stays at `/hosts` and has a new `state` filter (`online`, `offline`, `notscanned`, `actnow`, `updates`).

- The status API has a new object `fleet` with the numbers an operator acts on: `act_now_cves` (distinct CVEs, each counted once for the whole install, not per host), `images_act_now`, `hosts_updates_pending` and `packages_to_update`. Unknown data is `null`, never 0, and `unscanned_hosts`, `images_unscanned` and `updates_unknown_hosts` say how much is not covered. The Zabbix template has one item for each field and one trigger, container images to patch now (Average), that uses `min()` over 1 hour so it does not flap. The tenant endpoint has the same object for its own hosts. See docs/ZABBIX-KEYS.md.

- An SLA clock (`[sla]`, off by default, needs `[history]`). It measures how long findings that have a fix stay open. It only measures and never blocks or changes anything. A finding with no fix is never overdue. The clock starts when the fix first became available on the host (from the patch history), not at first sight. A current `not_affected` assessment exempts a finding, and the clock starts again at its expiry. A tier change or a new KEV entry restarts the clock. The limits per tier are `act_now_days = 7`, `high_days = 30` and `rest_days = 90`. The weekly digest gets an "OVERDUE" part with the counts and the most overdue findings. The migration `0133_sla_clock.sql` adds one generated column and two indexes. See docs/CONFIG.md.

- The SLA clock shows in the web UI when `[sla]` is on (it is hidden when `[sla]` is off). The start page has a card "Overdue" with the number of overdue findings and their tiers. The new page `/overdue` lists them. Its columns sort the whole list in SQL, it has the "Items per page" selector, and the tier, host and image filters. The host page shows the overdue count of the host. Container image findings now follow the SLA rules too (one finding per image digest, CVE and package, counted apart from host findings). The image page and `/containers` show them. The migrations `0134_sla_images.sql` and `0135_sla_sort_indexes.sql` add one generated column and several indexes (the sort by CVE, host or package of `/overdue` reads an index in order). See docs/CONFIG.md.

- A weekly digest mail (`[notify.digest]`, off by default). It is one short plain text summary: the act-now count and its change, the top act-now CVEs with links, new critical or KEV CVEs, findings fixed in the week, hosts that are not scanned and proposals that wait for approval. It uses `[notify.email]` and so keeps its verified TLS. It sends once per UTC week at the set weekday and hour, survives restarts (the last sent week is in the new table `digest_state`) and sends one digest after a long downtime. See docs/CONFIG.md.

- Images and containers are easier to read. `/containers` shows the images with two new columns, act-now findings and the time of the last scan, and each digest opens a new image page (`/images/{digest}`). The image page shows where the image runs, how it was scanned and its findings, sorted and paged. The new view `/containers?view=containers` lists one row per container: container, image and host. Everything is read-only. Sorting and paging run on the server.

- A package-source overview. The new page `/sources` lists the package sources that the agents report (apt `Origin` names of third-party repositories, and packages that no archive carries) with the number of hosts and packages. `/sources/{origin}` lists the hosts and the packages of one source. The agents do not report the distro archives, apt URLs or dnf repositories, so packages from those are not listed per source. Hosts that did not report origins are counted on the page.

- A package page, `/package?kind=&name=`: every host that has the package, with the installed version and the day of its last change on that host (from the patch history). It is sorted and paged on the server. The "Software" tab of a host has a sortable column "Last updated". An empty cell means no change was seen yet.

- A report download on every host page: `GET /hosts/{name}/report?format=json|csv`. The JSON has the facts, packages, findings (with tier and `act_now`), assessments and the recent package changes. The CSV has the findings. It is an attachment, has no secrets, and needs the same role as the host page.

- Email as a third notification target (`[notify.email]`, and kind `email` for `[[notify.target]]`). It sends the same events and text as Rocket.Chat and Matrix. It is off until `host`, `from` and `to` are set. The connection is always encrypted (STARTTLS or implicit TLS), the server certificate is always checked against the system roots and an optional `ca_file`, and PatchSight refuses to send when STARTTLS is missing. SMTP login is optional and uses a password file. Sender and recipients are fixed in the config. See docs/CONFIG.md.

- The status API has a new count `findings.act_now`: the open findings with a fix available that are critical, on CISA KEV or have a high EPSS score, without the ones that a valid assessment silences. The Zabbix trigger "has N findings to patch now" (High) uses it. The trigger "has critical findings" is now Information, because its count includes findings without a fix. The template has a new macro `{$PW.URL}` for the host page link.

- A reviewed playbook library in `playbooks/` for the fix kinds `os_update`, `reboot` and `package_remove`. It supports Debian, Ubuntu, RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream, Fedora, Amazon Linux 2023, SLES, openSUSE Leap and Tumbleweed, and Alpine. An unsupported system fails with a clear message. `os-update.yml` has an optional `security_only` (RedHat family and SUSE Leap/SLES; refused elsewhere, never a silent full upgrade). `reboot.yml` reboots only when needed and checks the boot id. `package-remove.yml` validates every name and refuses protected packages, also when they would go as dependencies. The blocking `make playbook-ci` gate now covers `playbooks/` (community.general is baked into the CI image). The new `make playbook-distro-test` runs the playbooks on 13 distro containers (not part of `make check`). See docs/PLAYBOOKS.md.

- Windows playbooks in `playbooks/`: `windows-os-update.yml`, `windows-reboot.yml` and `windows-package-remove.yml` for Windows Server 2016 to 2025 and Windows 10/11 (older systems are refused). They have the same safety model as the Linux playbooks (localhost validation play, host re-check, `serial: 1`) and need a WinRM, PSRP or SSH connection, with no `become`. `os-update` installs security, critical, rollup and definition updates (never drivers, feature packs or upgrades), reports the KBs and reboots only with `reboot_after`. `reboot` reboots only when a pending-reboot marker is set and checks the boot time changed. `package-remove` removes machine-wide MSI programs by exact name and refuses Windows, Microsoft, .NET, Visual C++, OpenSSH, WinRM, PowerShell and Defender. The policy script now forbids `win_shell`, `win_command`, `win_powershell` and `win_psexec`, except one sha256-pinned read-only script. `make playbook-ci` bakes in `ansible.windows` (pinned), syntax-checks the Windows playbooks and runs logic and refusal tests with fake facts. The Windows playbooks have not run on a real Windows host yet. See docs/PLAYBOOKS.md.

### Changed
- `/api/v1/status` is fast at scale. The act-now CVE and image counts took 5 s at 1.5M findings. Now they take 0.2 s after a data change and a few ms when nothing changed (the result is kept for each scope until the next data change or until an assessment expires). The counts do not change. A new table, `digest_act_cve`, lists the act-now CVEs of each scanned image. The first start after the update rebuilds it (about 15 s at 1.5M findings).
- The "Do now" count of `/vulns` and the do_now rows of MCP `list_fix_actions` now agree. The tool left out language packages (pypi, npm, composer) and the containers of a stale container list, but the page counted them. Both are now rows. A language package has location `host_language_package`, action `manual_update` and the new field `ecosystem`; it is never `fix_clear`. Every row has the new field `stale_data`: it is true when the last scan of the host failed (the host can be down) or the container list is old. The row is still real, so check the host before you act. The counters `skipped.language_packages` and `skipped.stale_container_list` are gone. The "Images" line of the Do now card says how many containers the images are in ("85 in 104 containers"): it counts images, not containers.
- Colour theme choices are now Auto, White, Grey and Blue. White is a fully light look (in the Panel look the sidebar is light too, it was dark blue before). Grey is a neutral graphite dark look with no blue tint. Blue is the dark navy look and replaces "Dark". Old "Light" and "Dark" choices keep working: they are now White and Blue. Severity, tier and status colours do not change.
- MCP tool `list_hosts` shows container image counts for each host: `image_vuln_total`, `image_vuln_critical`, `image_vuln_high` and `image_vuln_fixable` (findings in the images of the containers on the host, one per container and finding, without not_affected ones; fixable = has a fixed version). The `vuln_*` fields count the OS packages of the host only, and their descriptions now say so: on a patched host with fixes only in images, `vuln_no_fix` equals `vuln_total`, and that looked like a broken field.
- The time a host last reported. The host list column "Updated" is now "Last report", and the host page shows "Last report" (was "Last inventory"). Both show the newest Zabbix clock of the host data, not the time PatchSight synced it: Zabbix keeps serving the last values of a host that is down, so a down host showed a fresh time. No clock gives "unknown". Renamed fields: `last_inventory` is `last_report` in the host report JSON; `updated_at` is `last_report_at` in the MCP tool `list_hosts`; `inventory_updated_at` is `last_report_at` in the MCP fix-action host info.
- The subnet filter on `/hosts` and `/vulns` is a dropdown ("All subnets" and the networks PatchSight has seen), not a text box with browser suggestions. A subnet from a link that is not in the list stays selected. Checkboxes keep their size when the label wraps.
- Compact lists. A row of the findings table (`/vulns?view=findings`) is about 60 px, not 145 px: the CVE title, the host location, the installed version and the status are small second lines, and the why-now chips, attack path, vendor and VEX text, image and path are in one closed "details" per row (works without JavaScript). The sort keys of these detail fields are in the new "Also sort by" bar; every column header still sorts on the server. "Image updates to install now" shows the image and its digest on one line. On `/packages?q=`, a version on more than 8 hosts shows the first 6 host names and the others in a closed "+N more".
- Shorter pages. The five history charts are in one card with tabs; one chart shows at a time (without JavaScript all five show). Tables show 25 rows by default (was 100 or 50); the "Items per page" selector and the sort over all rows are unchanged. Legends on the hosts page and the list "Assessed not affected" on the vulnerabilities page are closed by default. The columns of the findings table have new widths.
- **Crypto network probe has its own switch, `[crypto] network_probe`.** Not set: nothing changes, the probe runs as before, PatchSight logs a warning at start and `patchsight doctor` shows a WARN until you set `network_probe = false` after the Zabbix agent rollout (hosts then deliver their own crypto data in the item `patchsight.crypto.host`). `true` keeps it on without the warning. `false` turns it off; `targets` with `network_probe = false` is a config error. The probe will be removed in a later version, because PatchSight does not connect to hosts (all host data comes from Zabbix).

- The list "open CVEs on a day" on `/history/day` is stored for each scope (the fleet or the tenants of a user) and is no longer computed from all open finding lives for each page. The migration `0141_hist_open_cache.sql` adds two tables and triggers that drop an entry when a change can make it wrong. The first view of a day builds the entry. `VerifyAggregates` checks the entries.
- The text search on the CVE view is faster at 1.5M findings (`/vulns?q=lib` 285 to 201 ms in steady state and 310 to 250 ms after a scan commit, median; docs/SCALE.md section 24). The aggregation of the matching rows is kept, patched for the hosts that a scan changed, and the memory of the kept reads drops its least recently used entries instead of all of them.
- The first request after a scan commit is about four times faster at 1.5M findings (`/` 713 to 177 ms, `/vulns` 679 to 177 ms, `/vulns?q=lib` 788 to 317 ms, median; docs/SCALE.md section 22). The migration `0142_memo_versions.sql` adds write counters (triggers) for the tables and hosts that the kept reads depend on. A commit now drops only the kept reads of the tables and hosts it wrote, and the results stay exact.

- `/` and `/vulns` at 1.5M findings are about twice as fast in steady state (`/` 465 to 167 ms, `/vulns` 445 to 152 ms, median, `[sla]` on), with the same numbers, and the slow request that came every few requests is gone (docs/SCALE.md section 21). The kept reads of section 19 missed on every request: a list in a random order, a clock value that the query does not read and the park cutoff in nanoseconds were part of their key. The park cutoff of the CVE and findings views is now cut to the minute, so a finding is parked up to one minute later than before.

- `/vulns` and the start page `/` are about three times faster at 1.5M findings, with the same numbers (docs/SCALE.md section 19). A host that has exception rows is no longer counted again group by group when its tier-now counts already make it an act-now host. The reads of stored tables that every request repeats are kept until the next commit of the database. There is no new table and no migration.

- `/vulns` at 1.5M findings is faster again, with the same answers: the funnel, the host count of the headline and the CVE rows are read in parallel and while the page rows are picked, the act-now CVE set is kept until a feed write, the host count and the keyed sorts of the findings view read the in-memory copy when it is current, and the CVE rows of a search no longer build the search candidate list. See docs/SCALE.md section 17.
- The host list `/hosts`, the start page `/` and the Zabbix status poll are fast again at 1.5M findings, with the same numbers (docs/SCALE.md section 18). The act-now count of each host (added with the status counts) was computed over every finding of every container at read time: `/hosts` took 3.6 s and `/` 4.4 s. The count of each image is now stored in the new table `digest_act` (migration 0140, rewritten with `funnel_images`, checked by `VerifyAggregates`), and the host part reads the small count tables. `/hosts` takes 0.06 s now. The first start after the upgrade rebuilds the stored funnel tables once (13 s at 1.5M findings). The CVE view and the start page also read the container finding counts of the exception pairs through the primary key of the findings: `/vulns` 0.89 s to 0.40 s, `/` 4.4 s to 0.45 s on a fleet with third-party packages on every host.
- The scale generator `pw-scalegen` adds a dozen third-party packages with a source to each host, so `/sources` and the exception rows are measured. The scale benchmark and the perf paths test cover `/`, `/images/{digest}`, `/sources` and the short searches `q=lib`, `q=linux`, `q=python` and `q=CVE-2024`.

### Fixed
- A Harbor report older than 7 days is used when Harbor blocks the pull, and no longer makes "image scan failed" log at ERROR. The image shows as "scanned, not fully covered" with the report date, the findings are kept, and the log level is WARN. This also covers a stale report of the platform child or of the index of a digest that Harbor answers 404 for. A stale report with no finding gives the "not in registry" state, never clean. PatchSight asks Harbor to scan the artifact again (a refused request is one INFO line). A real failure (network, HTTP 5xx, access refused) still logs ERROR. When Harbor's own scan of the artifact (or of a child or index hop) ended with status Error, the image stays not scanned (never clean, not "not in registry"), the log says WARN, not ERROR, and PatchSight asks Harbor to scan the artifact again (one INFO line). The start now logs one INFO line for each applied database migration and one summary line.

- The history check no longer fails with "pkg_last_good rows of a host without a package gap". A gap of the language package list now keeps and removes the saved copy of every ecosystem, composer included. Before, composer rows stayed after the gap and the next gap logged false changes. Migration 0147 removes the rows that are left.
- Image scan: when Harbor has no artifact for a container's platform digest, PatchSight looks for the index that lists it. It uses the report of that index. If the index has more platforms, the source text says that the report can include findings of other platforms. It never uses a stale report. If Harbor has no usable index, the image shows as not in the registry (not covered, never clean) and the log says WARN, not ERROR.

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

- Firmware inventory from the hosts, through Zabbix: each physical host reports its firmware versions in the new item `patchsight.firmware` (JSON with `"format":1`, delivered like `patchsight.crypto.host`). A root job on the host (`pw-firmware-scan.service`, daily timer, only the capabilities that `ipmitool`, `smartctl -i` and `dmidecode` need, no network packet allowed) reads the system BIOS/UEFI and the model from `/sys/class/dmi/id`, the BMC (iDRAC, iLO, IPMI) from `ipmitool mc info`, the devices of fwupd (`fwupdmgr get-devices --json`, no refresh), the driver and firmware version of physical NICs (`ethtool -i`), and NVMe and SATA/SAS disk firmware. A virtual machine reports only its type and is not flagged. A tool that is missing is listed in the item and that part is shown as not covered. PatchSight stores the components per host with the history of every new component, version change and removal (migration `0152_firmware.sql`), so "when was the firmware of host X updated" has an answer. Page `/firmware` (filter by host, component, vendor, model and version; server-side sort on every column; items per page; hosts not covered; recent changes) and a Firmware card on the host page. A host without a current scan (no item, item unsupported, older than the new `[firmware] agent_max_age`, default 72h) is not covered, never up to date. Off by default (`[firmware] enabled`); the host part is opt-in: `install.sh --firmware-scan` or `pw_firmware_scan=true`. This is the base for matching hardware CPEs to CVEs, which is not in this change. docs/FIRMWARE.md, docs/ZABBIX-KEYS.md.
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
