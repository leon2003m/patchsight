# Feature inventory

PatchSight shows you which computers need patches, and which patch to install first.
It reads the list of installed software from your monitoring system (Zabbix).
It compares the list with public lists of security holes.
By default it changes nothing on any computer.
An admin can turn on [approvals](#approvals-and-rollout). Then PatchSight can start one fixed, reviewed job.

This page lists every feature for review. It shows the state of the `main` branch on 2026-12-24.
Features that are not on `main` yet are in [Coming](#coming). Features that no longer exist are in [Removed](#removed).

## How to read this page

Words you need first. The [glossary](GLOSSARY.md) explains more words.

| Word | Meaning |
|---|---|
| Host | A computer or virtual machine that PatchSight watches. |
| Agent | The Zabbix program on a host. PatchSight adds small scripts to it. |
| Item | One value that the agent sends to Zabbix, for example the package list. |
| CVE | The public id of one security hole. |
| Finding | One CVE in one package or image on one host. |
| Covered / not covered | Covered: PatchSight can check this software. Not covered: it cannot. Not covered never means safe. |
| Image | The packed software that a container starts from. |
| Feed | A public list that PatchSight downloads, for example a list of attacked CVEs. |
| Admin / viewer | An admin can change things. A viewer can only read. |
| Tier | The urgency group of a finding. From most to least urgent: Now, Soon, Plan, Watch. |
| Zabbix | An open-source monitoring system. Its agent runs on your hosts. |
| Docker | A common program that runs containers. |
| Compose | Docker Compose: a tool that starts several containers from one file. |
| Trivy | A free scanner that finds CVEs. It uses a local database. |
| VEX | A statement by a software maker that a CVE does or does not affect the product. A maintainer is such a maker. VEX is not AI. |
| CSAF | A standard file format in which vendors publish security notices. |
| LLM | Large language model: the AI. Here it means the model server that you set in `[llm]`. |
| Developer switch | A setting for tests and fault search. Normal operation does not need it. |
| Registry | A server that stores images. |
| Token, key | A secret text that gives a program access to a service. |
| Config file | The text file with the settings of PatchSight. The "shipped config" is the example that the install uses. |
| Host switch | A setting that you must make on each host, not in the config file. |
| Git checkout | A folder on a host with program code from a git server. |

Each feature has these lines:

- **Does:** what the feature does.
- **Why:** the problem that it solves.
- **Config:** the keys in the config file. `[zabbix] url` means the key `url` in the section `[zabbix]`. "none" means that no key exists.
- **Where:** the web page, API or command. `{name}` stands for a host name.
- **Default:** the state with no config for the feature. The shipped deploy config (`deploy/patchsight.toml.template`) can turn more on.
- **Prod:** the state in the production install (2026-12-24). First, the code shows which switch each feature has. Then, read-only copies of the production config and of the `patchsight doctor` output show the state of that switch.
  - **on in prod:** the production config turns the feature on, or `patchsight doctor` in production shows that it runs. A feature with no switch that is always part of PatchSight is also on. "(required)" means that PatchSight cannot work without it.
  - **off in prod:** the config does not turn the feature on. The line gives the reason.
  - **unknown:** the two copies do not show the state. Check it on the real install.

## Contents

- **[Inventory and coverage](#inventory-and-coverage)**: [Zabbix inventory collection](#zabbix-inventory-collection), [Zabbix templates and agent scripts](#zabbix-templates-and-agent-scripts), [Agent scripts outdated check](#agent-scripts-outdated-check), [Host list](#host-list), [Zabbix hosts without PatchSight items](#zabbix-hosts-without-patchsight-items), [Host pages](#host-pages), [Host report download](#host-report-download), [Purge a retired host](#purge-a-retired-host), [Park a host](#park-a-host), [Reboot needed](#reboot-needed), [Fleet package list](#fleet-package-list), [Package sources](#package-sources), [Known third-party repositories](#known-third-party-repositories), [Third-party package matching](#third-party-package-matching), [Operating system package matching](#operating-system-package-matching), [Arch Linux matching](#arch-linux-matching), [Not covered, never clean](#not-covered-never-clean), [Unknown software](#unknown-software), [Root jobs to find more software](#root-jobs-to-find-more-software), [Classes of known paths](#classes-of-known-paths), [Confirm unknown software](#confirm-unknown-software), [Software modules](#software-modules), [Language packages](#language-packages), [Plugins of web applications](#plugins-of-web-applications), [Snaps, Flatpaks and AppImages](#snaps-flatpaks-and-appimages), [Kernel modules and network drivers](#kernel-modules-and-network-drivers), [Containers and images](#containers-and-images), [Rootless Podman](#rootless-podman), [Safe Docker data collection](#safe-docker-data-collection), [Container image scanning](#container-image-scanning), [One account per registry](#one-account-per-registry), [Image pull-through proxies](#image-pull-through-proxies), [Application advisories from GitHub](#application-advisories-from-github), [Application updates](#application-updates), [Automatic application detection](#automatic-application-detection), [External assets](#external-assets), [CVE data for assets (NVD and vendor notices)](#cve-data-for-assets-nvd-and-vendor-notices), [Cryptography inventory](#cryptography-inventory), [Cryptography library inventory](#cryptography-library-inventory), [Firmware inventory](#firmware-inventory), [Firmware CVE matching](#firmware-cve-matching), [Update job coverage](#update-job-coverage), [Tenants](#tenants)
- **[Findings and prioritisation](#findings-and-prioritisation)**: [Vulnerability list](#vulnerability-list), ["To fix" page and Do now box](#to-fix-page-and-do-now-box), [Priority ranking and tiers](#priority-ranking-and-tiers), [Attack feeds (KEV and EPSS)](#attack-feeds-kev-and-epss), [Host exposure](#host-exposure), [CVE page](#cve-page), [Kernel noise handling](#kernel-noise-handling), [Parked findings](#parked-findings), [Third-party packages with no fix](#third-party-packages-with-no-fix), [Inferred fixes](#inferred-fixes), [Contextual assessment](#contextual-assessment), [Host facts](#host-facts), [Maintainer statements (VEX)](#maintainer-statements-vex), [Vendor verdicts](#vendor-verdicts), [Slow Ubuntu answers](#slow-ubuntu-answers), [SLA clock and overdue list](#sla-clock-and-overdue-list), [Waiting for upstream](#waiting-for-upstream)
- **[Fix proposals and playbooks](#fix-proposals-and-playbooks)**: [Fix proposals](#fix-proposals), [Approvals and rollout](#approvals-and-rollout), [Playbook check](#playbook-check), [Playbook suggestions from a repository](#playbook-suggestions-from-a-repository), [Playbook library](#playbook-library)
- **[History](#history)**: [Patch history](#patch-history), [History pages](#history-pages), [Host history](#host-history), [Consistency checks](#consistency-checks)
- **[Notifications and chat](#notifications-and-chat)**: [Chat notifications](#chat-notifications), [Email notifications](#email-notifications), [Extra targets per tenant](#extra-targets-per-tenant), [Weekly digest](#weekly-digest), [Chat CVE bot](#chat-cve-bot)
- **[AI](#ai)**: [AI connection and limits](#ai-connection-and-limits), [AI summaries](#ai-summaries), [AI help for assessments](#ai-help-for-assessments), [Release labels from release notes](#release-labels-from-release-notes), [AI fallback for matching](#ai-fallback-for-matching)
- **[APIs](#apis)**: [Status API](#status-api), [Status per tenant](#status-per-tenant), [MCP agent API](#mcp-agent-api), [MCP login discovery](#mcp-login-discovery)
- **[Operations and doctor](#operations-and-doctor)**: [patchsight doctor](#patchsight-doctor), [Vulnerability database refresh](#vulnerability-database-refresh), [Zabbix setup command](#zabbix-setup-command), [Install script and compose files](#install-script-and-compose-files), [Agent install playbook](#agent-install-playbook), [Protection against overload](#protection-against-overload), [Safe start, stop and upgrade](#safe-start-stop-and-upgrade), [Database check commands](#database-check-commands), [Diagnostics log snapshot](#diagnostics-log-snapshot), [Test lab and scale tools](#test-lab-and-scale-tools), [Old name support](#old-name-support)
- **[Security and login](#security-and-login)**: [Login and roles](#login-and-roles), [Web protections](#web-protections), [Closed network ports](#closed-network-ports), [Audit log](#audit-log), [Kill switch and start limits](#kill-switch-and-start-limits)
- **[User interface](#user-interface)**: [Start page](#start-page), [Navigation and breadcrumbs](#navigation-and-breadcrumbs), [Sortable lists and pages](#sortable-lists-and-pages), [Phone view and accessibility](#phone-view-and-accessibility), [Colour themes, palettes and look](#colour-themes-palettes-and-look), [Calm link style](#calm-link-style), [What's new page](#whats-new-page)
- **[Coming](#coming)**: [Image version from the image label (branch `feat/image-version`)](#image-version-from-the-image-label-branch-featimage-version)
- **[Removed](#removed)**

## Inventory and coverage

### Zabbix inventory collection

- **Does:** Reads hosts and items from the Zabbix API. It only reads. A failed read keeps the last good data. A host that is off in Zabbix leaves the list.
- **Why:** All host data comes through Zabbix. PatchSight never logs in to a host.
- **Config:** `[zabbix] url`, `token_file`, `timeout`, `poll_interval`, `host_groups`, `exclude_host_groups`, `allow_http`
- **Where:** no page. The footer shows if the last refresh worked.
- **Default:** off (empty `url`)
- **Prod:** on in prod (required)

### Zabbix templates and agent scripts

- **Does:** Ships two Zabbix templates (host items, and PatchSight status) for Zabbix 7.0 and 8.0, and the scripts that fill the items.
- **Why:** This is the data source.
- **Config:** none
- **Where:** files in `lab/zabbix/` and `lab/agent/`
- **Default:** none (no config key). An admin imports the templates in Zabbix and installs the scripts on the hosts
- **Prod:** on in prod (required)

### Agent scripts outdated check

- **Does:** Each host sends a fingerprint of its scripts. PatchSight marks hosts with old or edited scripts.
- **Why:** An old script sends incomplete data.
- **Config:** none (item `patchsight.agent.bundle`)
- **Where:** `/hosts`, host pages, status API
- **Default:** on
- **Prod:** on in prod

### Host list

- **Does:** Lists hosts with operating system, state, age of the data, counts and coverage. Filters by state and network.
- **Why:** This is the main view of all computers.
- **Config:** none
- **Where:** `/hosts`
- **Default:** on
- **Prod:** on in prod

### Zabbix hosts without PatchSight items

- **Does:** Lists hosts that Zabbix knows but that send no PatchSight data.
- **Why:** These are gaps that you can easily miss.
- **Config:** none
- **Where:** `/hosts`, folded block
- **Default:** on
- **Prod:** on in prod

### Host pages

- **Does:** Shows one host in tabs: Overview, Vulnerabilities, Software, Containers, Facts and assessments, History.
- **Why:** All data of one host is in one place.
- **Config:** none
- **Where:** `/hosts/{name}`, `/vulns`, `/software`, `/containers`, `/facts`, `/history` below it
- **Default:** on
- **Prod:** on in prod

### Host report download

- **Does:** Downloads one host as a data file (JSON) or a table file (CSV).
- **Why:** You can give the data to another person or tool.
- **Config:** none
- **Where:** `/hosts/{name}/report?format=json` or `csv`
- **Default:** on
- **Prod:** on in prod

### Purge a retired host

- **Does:** Deletes all data of a host that is no longer in Zabbix, or of a [parked host](#park-a-host). The admin types the host name. The audit log keeps a record.
- **Why:** You can clean up without database commands.
- **Config:** none
- **Where:** `/hosts/{name}/history`, section "Purge this host"
- **Default:** on (admin only)
- **Prod:** on in prod

### Park a host

- **Does:** An admin parks a host that is off on purpose but is still on in Zabbix. PatchSight stops collecting it and gives no warnings for it. The host stays visible as parked. An admin can unpark it.
- **Why:** A machine that you switched off must not raise warnings.
- **What stays:** the stored history (package changes and finding history), assessments, host facts and confirmations. The current packages, findings and containers leave the lists. Open plans are closed. A [purge](#purge-a-retired-host) deletes the stored data of the host. The audit log stays, and so does data that other hosts share.
- **Park or switch off in Zabbix:** If you switch the host off in Zabbix, the host leaves the host list; its history stays. If you want the host to stay visible as parked, keep it on in Zabbix and park it.
- **Config:** none
- **Where:** host page, `/hosts?state=parked`; MCP `list_hosts` names parked hosts
- **Default:** on (admin action)
- **Prod:** on in prod

### Reboot needed

- **Does:** Each host says if it must restart. PatchSight shows it, and marks kernels that are installed but not running.
- **Why:** A patch of the kernel works only after a restart.
- **Config:** none (item `patchsight.reboot.required`)
- **Where:** host pages, `/fix`, `/vulns?kernel=reboot`, status API
- **Default:** on
- **Prod:** on in prod

### Fleet package list

- **Does:** Lists all packages of all hosts with open CVEs and worst severity. One page per package lists the hosts and versions.
- **Why:** It answers "which host has package X?".
- **Config:** none
- **Where:** `/packages`, `/package`, `/package/history`
- **Default:** on
- **Prod:** on in prod

### Package sources

- **Does:** Lists the third-party package repositories that the hosts use, with their hosts and packages.
- **Why:** It shows where software comes from.
- **Config:** none
- **Where:** `/sources`, `/sources/{origin}`
- **Default:** on
- **Prod:** on in prod

### Known third-party repositories

- **Does:** Labels packages from well-known repositories (Docker, Grafana, PostgreSQL, Zabbix) as "known source, tracked". The label does not make them covered. See [Third-party package matching](#third-party-package-matching).
- **Why:** "Unknown source" alone does not help an admin.
- **Config:** `[known_repos] file` (adds, replaces or removes entries)
- **Where:** `/sources`, host Software tab
- **Default:** on (built-in list)
- **Prod:** on in prod

### Third-party package matching

- **Does:** Matches mapped packages of known vendor repositories (Docker, Grafana, PostgreSQL, Zabbix) with NVD by CPE. A package is covered only with fresh NVD data and a readable version. All other packages stay not covered.
- **Why:** The vulnerability scan gives no CVEs for vendor packages.
- **Config:** `[inventory] third_party_match`, `[nvd] url`
- **Where:** `/vulns`, host Software tab
- **Default:** off
- **Prod:** not yet on

### Operating system package matching

- **Does:** Matches packages of Debian, Ubuntu, Red Hat family, SUSE and Alpine hosts with a local vulnerability database (the database of Trivy, a free scanner). No data about your hosts leaves your network.
- **Why:** This is how PatchSight finds CVEs.
- **Config:** `[trivy] enabled`, `binary`, `cache_dir`, `scan_interval`, `timeout`, `scan_start_delay`
- **Where:** `/vulns`, host pages
- **Default:** off
- **Prod:** on in prod (required)

### Arch Linux matching

- **Does:** Matches Arch hosts with the Arch Linux security list.
- **Why:** Trivy has no Arch data.
- **Config:** `[arch] url`, `refresh`, `allow_http`
- **Where:** `/vulns`, host pages
- **Default:** off (empty `url`)
- **Prod:** on in prod

### Not covered, never clean

- **Does:** Marks software, hosts and images that PatchSight cannot check. It never counts them as zero or safe. An unknown number shows as unknown.
- **Why:** A false "all safe" is worse than no answer.
- **Config:** none
- **Where:** all pages, `/hosts?state=notfull`, status API
- **Default:** on
- **Prod:** on in prod

### Unknown software

- **Does:** Lists files and running programs that no package owns.
- **Why:** Software that was copied to a host by hand gets no normal updates.
- **Config:** none (agent items `patchsight.unmanaged.files` and `patchsight.unmanaged.procs`)
- **Where:** `/unmanaged`, host Software tab
- **Default:** on
- **Prod:** on in prod

### Root jobs to find more software

- **Does:** Two optional jobs on the host that run with root rights. They only read and report. One finds programs in home folders and programs that system services and timed jobs start. The other reads folders that the agent has no right to read.
- **Why:** Without them, PatchSight shows these places as "not scanned".
- **Config:** none. Host switches: `install.sh --discover-scan`, `install.sh --root-helper` (`patchsight doctor` shows if it works)
- **Where:** `/unmanaged`, host Software tab
- **Default:** off
- **Prod:** unknown (switch on each host)

### Classes of known paths

- **Does:** Recognises your own small scripts, folders with a Compose file and data folders. It does not count them as unknown software.
- **Why:** These entries only make noise.
- **Config:** none
- **Where:** `/unmanaged`, host Software tab
- **Default:** on
- **Prod:** on in prod

### Confirm unknown software

- **Does:** An admin states "this path is product X, version Y". PatchSight then looks up CVEs for that product.
- **Why:** A person often knows what a program is.
- **Config:** `[nvd] url` (needed for the CVE match)
- **Where:** `/hosts/{name}/confirm`, `/confirmations`, `/confirmations/{id}`
- **Default:** the form is on; the match is off without `[nvd]`
- **Prod:** on in prod

### Software modules

- **Does:** Finds programs outside the package manager by itself: Go programs, Ruby gems, Perl packages, PHP applications, git checkouts and some programs with a version file. It shows product, version and path.
- **Why:** These programs can have CVEs too.
- **Config:** `[nvd] url` (CVE match), `[advisories] enabled` (git checkouts). Host switch: `PW_LANG_BINARIES=1` (Go and Rust build data)
- **Where:** `/modules`, one page per module
- **Default:** the list is on; some matches need the keys above. See [SOFTWARE-MODULES.md](SOFTWARE-MODULES.md)
- **Prod:** on in prod. The config files do not show the host switch `PW_LANG_BINARIES=1`.

### Own projects in private repositories

- **Does:** Reads the lock files of your Forgejo or Gitea repositories (read only) and matches the dependencies for the hosts that run the project.
- **Why:** Own software has no advisory feed of its own, but its libraries do.
- **Config:** `[project_repos] enabled`; `[[project_repos.project]]` names each repository; `[mainsoftware] git_checkouts` takes the running version from checkouts
- **Where:** `/modules`, host Software tab
- **Default:** off
- **Prod:** off (new)

### Language packages

- **Does:** Lists and checks Python, npm, PHP (composer), Java, Go, Rust and Ruby libraries.
- **Why:** The system package manager does not know them.
- **Config:** none. Host switch: the language scan job (`install.sh --lang-scan`)
- **Where:** host Software tab, `/packages`
- **Default:** off on the host until the job is installed
- **Prod:** unknown (switch on each host)

### Plugins of web applications

- **Does:** Lists plugins and themes of these web applications: WordPress and Drupal (web sites), Nextcloud (file sharing), GLPI (IT asset management), Joomla (web sites) and Moodle (online courses). All show "not scanned".
- **Why:** Most holes of web applications are in plugins.
- **Config:** `[app_plugins] enabled`. Host switch: `PW_PLUGINS=1`
- **Where:** host page
- **Default:** off
- **Prod:** on in prod (server side). The config files do not show the host switch `PW_PLUGINS=1`.

### Snaps, Flatpaks and AppImages

- **Does:** Lists these applications and counts them as not covered.
- **Why:** They are not in the package list, so a host could look safe.
- **Config:** `[sandboxed] enabled`
- **Where:** host Software tab
- **Default:** off
- **Prod:** off in prod: the config has no `[sandboxed]` section

### Kernel modules and network drivers

- **Does:** Shows kernel modules that no package owns as not covered.
- **Why:** No CVE list checks a hand-built module.
- **Config:** `[kmod] enabled`, `agent_max_age`
- **Where:** host page
- **Default:** off
- **Prod:** on in prod

### Containers and images

- **Does:** Lists images and containers, where they run, when they were scanned and their findings. A container of a host that stops reporting stays, marked "last known".
- **Why:** Containers hold much of the software.
- **Config:** none (agent item `patchsight.docker.containers`)
- **Where:** `/containers`, `/containers?view=containers`, `/images/{digest}`
- **Default:** on
- **Prod:** on in prod

### Rootless Podman

- **Does:** A timer per user lists the containers and images of a user who runs Podman without `root`. PatchSight scans them, also images without a container. If it cannot list containers, it shows the reason and the next step.
- **Why:** A CI runner often uses Podman in this way. Its images are on the host all the time.
- **Config:** playbook variable `pw_podman_rootless_users`
- **Where:** host page, tab "Containers"; status API fields `container_gap` and `container_gap_step`
- **Default:** off (set per host)
- **Prod:** not deployed

### Safe Docker data collection

- **Does:** The agent reads the container list through a filter program that allows only two read requests. As an option, a timed job writes the list to a file instead.
- **Why:** Direct Docker access lets the agent read secrets and control the host.
- **Config:** none. Install switches: `pw_docker_proxy`, `pw_docker_mode` (`proxy`, `timer` or `cron`)
- **Where:** agent install playbook
- **Default:** filter program on Docker hosts
- **Prod:** unknown (switch on each host)

### Container image scanning

- **Does:** Scans running images from the registries that you allow. If the registry blocks the download, it uses the scan report of the registry (only Harbor, a registry product, has this). Locally built images are not covered.
- **Why:** Old images have CVEs.
- **Config:** `[images] registries`, `allow_http` (also needs `[trivy] enabled`)
- **Where:** `/containers`, `/images/{digest}`, `/vulns`
- **Default:** off (empty list)
- **Prod:** on in prod

### One account per registry

- **Does:** Sends each registry only its own login and certificate file.
- **Why:** A password must not go to another server.
- **Config:** `[[images.credentials]] registry`, `username`, `password_file`, `ca_file`. Short form: `[images] username`, `password_file`, `credential_registry`
- **Where:** no page
- **Default:** off (no login)
- **Prod:** unknown (the config copy does not show logins)

### Image pull-through proxies

- **Does:** Scans images of other registries through your own copy server.
- **Why:** The install may not reach public registries.
- **Config:** `[images] proxies`
- **Where:** no page
- **Default:** off
- **Prod:** on in prod

### Application advisories from GitHub

- **Does:** For an application from a GitHub project (for example GLPI, an IT asset management web application), reads the security notices of that project. A global admin can confirm a suggested project. With the key `packagist`, it also asks Packagist (the public list of PHP packages) for the project address.
- **Why:** The vulnerability database does not know such applications.
- **Config:** `[advisories] enabled`, `interval`, `token_file`, `detect_repos`, `packagist`, `repo_interval`, `detect_batch`, `[[advisories.app]] name`, `repo`
- **Where:** host Software tab
- **Default:** off
- **Prod:** on in prod

### Application updates

- **Does:** Reports new feature and security releases of the main software of each host. An admin confirms what the main software is, or PatchSight [detects it](#automatic-application-detection). Sources: PHP applications, git checkouts, containers, vendor packages, manual entries.
- **Why:** A host can have all system patches and still run an old application.
- **Config:** `[advisories] enabled`, `update_check`; `[mainsoftware] git_checkouts`
- **Where:** `/app-updates` (menu only with `update_check`), host Software tab
- **Default:** off
- **Prod:** on in prod

### Automatic application detection

- **Does:** Some software counts for application updates without a confirmation, if it has a version: a git checkout with a public GitHub address, and a container image that names its GitHub project (label `org.opencontainers.image.source`). The web pages show and count these entries at once, marked "detected automatically". PatchSight sends no chat message about them until an admin confirms. An admin can also change or reject them.
- **Why:** Admins do not have to confirm every application first.
- **Config:** `[advisories] enabled`, `update_check`
- **Where:** `/app-updates`, host Software tab
- **Default:** off (follows `update_check`)
- **Prod:** on in prod

### External assets

- **Does:** Watches things that cannot run an agent: appliances, network storage, vendor virtual machines and online services. You list them in a file. An admin records regular reviews.
- **Why:** Such things also have holes that attackers use.
- **Config:** `assets_file`, `[[asset]]` blocks in that file. See [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md)
- **Where:** `/assets`, `/assets/{asset}`
- **Default:** off (experimental)
- **Prod:** on in prod

### CVE data for assets (NVD and vendor notices)

- **Does:** Reads the public NVD database (the US list of CVEs by product) and machine-readable vendor notices (CSAF files).
- **Why:** Assets, firmware and confirmed software have no scanner.
- **Config:** `[nvd] url`, `api_key_file`, `refresh`, `allow_http`; `[csaf] refresh`, `allow_http`; `[[csaf_provider]] name`, `url`, `mirror_url`, `max_age_days`
- **Where:** `/assets`
- **Default:** off
- **Prod:** on in prod

### Cryptography inventory

- **Does:** Each host tests which encryption methods, certificates and keys its services offer. This host test is the main source. A rule set rates each result HIGH (most serious), MEDIUM, LOW or INFO (for information only). A host with no current test is UNKNOWN, which never means safe. A second, older source is a network test from the PatchSight server. It runs when `network_probe` is not set; set it to `false` to turn it off. A later version will remove it.
- **Why:** Any method can break later. You must know where you use it.
- **Config:** `[cryptography] enabled`, `agent_max_age`, `network_probe`, `replace_default_rules`, `[[cryptography.rule]]`; more network test keys in [CONFIG.md](CONFIG.md)
- **Where:** `/cryptography`, `/cryptography/endpoints/{id}`, host page, start page. Host switch: `install.sh --crypto-scan`
- **Default:** off
- **Prod:** on in prod

### Cryptography library inventory

- **Does:** Shows which hosts and images run which encryption library and version. You can search, for example `openssl < 3.0.13`.
- **Why:** You find affected systems before a CVE exists.
- **Config:** `[cryptography_libs] disable`, `[[cryptography_libs.family]]`; the pages need `[cryptography] enabled`
- **Where:** `/cryptography/libraries`, `/cryptography/library`
- **Default:** off with the inventory
- **Prod:** on in prod

### Firmware inventory

- **Does:** Lists the firmware versions of physical hosts (mainboard, management chip, network cards, disks) and their changes.
- **Why:** Firmware has holes too.
- **Config:** `[firmware] enabled`, `agent_max_age`. Host switch: `install.sh --firmware-scan`
- **Where:** `/firmware`, host page
- **Default:** off
- **Prod:** on in prod

### Firmware CVE matching

- **Does:** Matches firmware with the NVD. PatchSight guesses the product name only for some mainboard firmware. An admin confirms or corrects the names.
- **Why:** A version list alone does not show the holes.
- **Config:** `[firmware] match_cves`, `[nvd] url`
- **Where:** `/firmware/matching`, column "CVE check" on the host page
- **Default:** off
- **Prod:** off in prod: `[firmware] match_cves` is not set

### Update job coverage

- **Does:** Checks if your automatic update job includes each host. It reads the job system (Semaphore) or the host lists in a git repository.
- **Why:** A patch only helps if the job reaches the host.
- **Config:** `[update_coverage] enabled`, `template_id`, `git_inventories`, `git_limit`, `file_url`, `file_token_file`, `ignore`, `refresh`, `allow_http`
- **Where:** host page ("Automatic update"), `/hosts`
- **Default:** off
- **Prod:** on in prod for the job system. The git repository host lists are not configured.

### Tenants

- **Does:** Separates hosts, users and chat targets into groups. A user of one group sees only that group.
- **Why:** One install can serve several customers. A customer is called a tenant.
- **Config:** `[[tenant]] id`, `name`, `source`, `host_groups`, `viewer_group`, `admin_group`, `notify`; `max_tasks_per_hour_per_tenant`
- **Where:** all pages, status API, MCP
- **Default:** off (experimental)
- **Prod:** off in prod: no tenant is configured

## Findings and prioritisation

### Vulnerability list

- **Does:** Lists CVEs or findings. Filters by severity, fix, tier, place, host, network, text, machine type and attack path. Every column sorts.
- **Why:** You search and narrow the full list here.
- **Config:** none
- **Where:** `/vulns`, `/vulns?view=findings`
- **Default:** on
- **Prod:** on in prod

### "To fix" page and Do now box

- **Does:** Groups findings into real actions: update a package, replace an image, restart the host. A separate tab lists the CVEs that attackers already use.
- **Why:** Thousands of findings are often only a few actions.
- **Config:** none
- **Where:** `/fix`, `/fix?show=packages`, `/fix?show=images`, `/fix/kev`
- **Default:** on
- **Prod:** on in prod

### Priority ranking and tiers

- **Does:** Orders findings by host exposure, known attacks, tier, attack probability, severity and fix certainty. Each row shows the reason. A finding that would be Now, but has no fix and is not on the KEV list of attacked CVEs, is Watch.
- **Why:** You must patch the most dangerous problem first.
- **Config:** none for the basic order. See the next two features.
- **Where:** `/vulns`, `/fix`, `/proposals`
- **Default:** on
- **Prod:** on in prod

### Attack feeds (KEV and EPSS)

- **Does:** Downloads the US list of CVEs that attackers use (KEV) and a daily attack probability score (EPSS).
- **Why:** Severity alone does not show real danger.
- **Config:** `[exploit] kev_url`, `epss_url`, `refresh`, `allow_http`
- **Where:** `/vulns`, `/fix/kev`
- **Default:** off
- **Prod:** on in prod

### Host exposure

- **Does:** Reads a file that says how far each host can be reached (for example from the internet).
- **Why:** A host on the internet is more at risk.
- **Config:** `[exposure] file`. See [EXPOSURE.md](EXPOSURE.md)
- **Where:** ranking reasons
- **Default:** off (every host is "unknown")
- **Prod:** on in prod

### CVE page

- **Does:** One page per CVE: overview, affected places, assessments and a timeline. It also shows matches by product name.
- **Why:** Every CVE link must lead somewhere useful.
- **Config:** none
- **Where:** `/cves/{id}`, `/cves/{id}/timeline`
- **Default:** on
- **Prod:** on in prod

### Kernel noise handling

- **Does:** Shows one finding per CVE per kernel build. It marks kernels that are not running. It does not count the kernel findings of system containers.
- **Why:** One kernel can give thousands of rows.
- **Config:** none. See [KERNEL-NOISE.md](KERNEL-NOISE.md)
- **Where:** host pages, `/packages`, `/vulns`
- **Default:** on
- **Prod:** on in prod

### Parked findings

- **Does:** A finding with no fix for more than 30 days leaves the default list. It stays visible and returns when a fix exists. ([Park a host](#park-a-host) is a different thing.)
- **Why:** It reduces noise.
- **Config:** `[trivy] park_no_fix_days` (30; 0 = off)
- **Where:** `/vulns?fix=parked`
- **Default:** on
- **Prod:** on in prod

### Third-party packages with no fix

- **Does:** Moves a finding with no fix in a third-party package to tier Plan (less urgent than Now and Soon). It does not move a finding if the CVE is on KEV, has a high EPSS score (see [attack feeds](#attack-feeds-kev-and-epss)) or has a human assessment. Such a finding keeps its normal tier. Nothing moves while KEV or EPSS has no data.
- **Why:** The system vendor's CVE data often does not fit such packages.
- **Config:** `[inventory] third_party_repos`
- **Where:** `/vulns`
- **Default:** off (label and filter only)
- **Prod:** on in prod

### Inferred fixes

- **Does:** If the system offers a newer security package but the CVE database has no fixed version, PatchSight treats it as a fix and labels it "inferred".
- **Why:** Such updates were missed before.
- **Config:** none
- **Where:** `/vulns`, host and CVE pages, proposals
- **Default:** on
- **Prod:** on in prod

### Contextual assessment

- **Does:** An admin records that a CVE does not apply to a host or image. The decision expires. Then the finding counts again, and the [SLA clock](#sla-clock-and-overdue-list) starts again at the expiry time. It can cover many hosts at once.
- **Why:** It stops false alarms and keeps a record of who decided.
- **Config:** `[assessment] default_expiry` (90 days)
- **Where:** `/hosts/{name}/assess`, `/vulns/assess`
- **Default:** on (admin only)
- **Prod:** on in prod

### Host facts

- **Does:** An admin stores answers about a host, for example "reachable from the internet: no".
- **Why:** The facts help to judge if a CVE applies.
- **Config:** none
- **Where:** `/hosts/{name}/facts`
- **Default:** on (admin only to add)
- **Prod:** on in prod

### Maintainer statements (VEX)

- **Does:** Reads VEX statements of image makers that a CVE does not affect their image, or that it is fixed. Such findings move to tier Plan. They stay visible. PatchSight does not move a finding if the CVE is on KEV, if its EPSS score is at or above `epss_floor` (0.10), or if a human assessment exists. These three win over the VEX statement. Nothing moves while KEV or EPSS has no data.
- **Why:** It avoids work on false alarms.
- **Config:** `[vex] enabled`, `sources`, `repo_urls`, `refresh`, `epss_floor`, `allow_http`
- **Where:** `/vulns`, image pages
- **Default:** off
- **Prod:** on in prod

### Vendor verdicts

- **Does:** Shows what the security list of Debian, Ubuntu or Red Hat says about a CVE (column "Vendor says"). It changes no count and no order.
- **Why:** It explains findings that are severe but have no fix.
- **Config:** `[vendor] debian_url`, `debian_releases`, `ubuntu_url`, `ubuntu_per_minute`, `redhat_url`, `redhat_per_minute`, `refresh`, `allow_http`
- **Where:** `/vulns`, host pages
- **Default:** off
- **Prod:** on in prod

### Slow Ubuntu answers

- **Does:** A slow answer for one CVE no longer stops the download round. New CVEs come first. `patchsight doctor` names slow answers.
- **Why:** One slow CVE blocked all other vendor verdicts.
- **Config:** none
- **Where:** `patchsight doctor`
- **Default:** on with `[vendor]`
- **Prod:** on in prod

### SLA clock and overdue list

SLA means service level agreement: a time limit for a fix.

- **Does:** Measures how long a finding with a fix stays open. The limit depends on the tier: 7 days for Now (and for every CVE on KEV), 30 days for Soon, 90 days for Plan. Watch findings have no fix, so they are never late. The web pages and the digest use the tier names Now, Soon and Plan. A current "not affected" assessment stops the clock. When it expires, the clock starts again from zero at the expiry time. A new tier or a new KEV entry also starts it again.
- **Why:** It shows work that takes too long. A finding with no fix is never late.
- **Config:** `[sla] enabled`, `act_now_days`, `high_days`, `rest_days` (needs `[history] enabled`)
- **Where:** `/fix/overdue`, start page, host and image pages, weekly digest
- **Default:** off
- **Prod:** on in prod

### Waiting for upstream

- **Does:** A container finding with a fixed package version "waits for upstream" when the operator has no step, because no newer image has the fix. Such a finding is not in "To fix", "Do now", the image updates or the "fix available" filter. It is never overdue. It stays open and in all totals and severity counts, and it is listed as "waiting for upstream" with the fixed package version. Its tier follows the rules for a finding without a fix (Watch instead of Now, except for a CVE on KEV). It is in the "no fix" filter.
- **Why:** There is nothing to pull that fixes it.
- **Rule:** PatchSight does not read registry tags. There are two ways to wait:
  - **Release:** every container of the image already runs the newest release of its upstream repository (release check of the main software, read in the last 7 days). Needs `[advisories] update_check`.
  - **Newer image:** a scanned image of the same repository with a newer version (from the tag, else from the image label) still has the finding, and no newer scanned image is without it. An image read through a proxy cache (`[images] proxies`) belongs to the repository of the upstream. For packages of the distribution and for language packages (for example Go modules in the binary of the image): each finding waits on its own. Needs no release check.
- **Only for images that you cannot rebuild (both ways):** Docker Official Images, named directly or through a proxy cache of Docker Hub. Every reference that runs the image must be one of these and must have a successful scan of its own. Every other image can be your own, so it stays fixable, also one of a public registry with a proxy cache. A reference below two proxy prefixes that overlap is ambiguous and stays fixable.
- **Stays fixable:** if anything is unknown. Examples: no newer image is known (and the release way does not apply), a newer image has no digest or no successful scan through its own reference, a container list of a host that runs the image is no longer reported, another image with the same reference has no successful scan or does not have the finding, or the release check knows a release that no scanned image has. When a newer image without the finding is scanned, or (release way) a newer release appears, the finding is fixable again, and the SLA clock starts then.
- **Limit:** An upstream project can rebuild an image under the same version tag. PatchSight sees this only when a host runs the rebuilt image. Every other image of somebody else (for example `grafana/grafana` or `ghcr.io/org/app`) also stays fixable, because PatchSight cannot prove who builds it.
- **Config:** `[advisories] enabled`, `update_check`, `[images] proxies`
- **Where:** image page, CVE page, findings list, host page
- **Default:** the newer-image way is always on; the release way follows `update_check` (off)

## Fix proposals and playbooks

A playbook is a script of the tool Ansible that changes a host. Semaphore is a web tool that runs playbooks (the "job system"). A reviewed job is a job that an admin wrote or checked in Semaphore.

### Fix proposals

- **Does:** Writes one plan per host: the packages, versions and commands. It closes the plan when a later scan shows the CVEs gone.
- **Why:** A CVE list does not say what to do.
- **Config:** none
- **Where:** `/proposals`, `/proposals/{id}`
- **Default:** on. It starts nothing.
- **Prod:** on in prod

### Approvals and rollout

- **Does:** An admin approves a plan. PatchSight starts one fixed, reviewed job in Semaphore and waits for proof by a new scan.
- **Why:** It closes the loop from finding to fix.
- **Config:** `[semaphore] enabled`, `url`, `status_token_file`, `project_id`, `stacks`, `[semaphore.templates.*] alias`, `hmac_secret_file`, `allowed_vars`; `kill_switch_path`, `max_tasks_per_hour`
- **Where:** `/approvals` (tab of Proposals), approve buttons on proposal and host pages
- **Default:** off (experimental). Then no approve path exists.
- **Prod:** Approvals and rollout: available in prod, never used so far. The production config turns on `[semaphore]` with one template.

### Playbook check

- **Does:** Says for each plan if a reviewed job fits it. It starts nothing.
- **Why:** PatchSight must never run unknown code.
- **Config:** `[semaphore.templates.*] fixes`, `semaphore_template_id`, `playbook`
- **Where:** `/proposals/{id}`
- **Default:** off (no templates)
- **Prod:** on in prod

### Playbook suggestions from a repository

- **Does:** Reads your playbook repository and suggests the matching playbook. The AI can help and is marked as AI.
- **Why:** You find the right script faster.
- **Config:** `[playbook_repo] enabled`, `api_url`, `repo`, `branch`, `dir`, `token_file`, `refresh`, `allow_http`
- **Where:** host page, `/proposals/{id}`
- **Default:** off
- **Prod:** on in prod

### Playbook library

- **Does:** Ships reviewed playbooks for system update, restart and package removal, on Linux and Windows.
- **Why:** You need no own scripts to start. PatchSight never runs them by itself.
- **Config:** none
- **Where:** folder `playbooks/`
- **Default:** files only
- **Prod:** unknown (the files do not show if your job system uses these playbooks)

## History

History needs `[history] enabled`. The code default is off. The shipped config turns it on.

### Patch history

- **Does:** Records package changes and the life of each finding (first seen to fixed).
- **Why:** It answers "when was CVE X fixed on host Y?".
- **Config:** `[history] enabled`, `retain_findings` (24 months), `gone_grace`, `retain_daily_host_counts`, `prune_batch`, `max_pkg_changes_per_host_day`, `max_state_events_per_host_day`
- **Where:** stored data for the pages below
- **Default:** off
- **Prod:** on in prod

### History pages

- **Does:** Shows an overview, weekly changes, trends, one day, one CVE and one package over time.
- **Why:** You see if the situation gets better or worse.
- **Config:** `[history] enabled`
- **Where:** `/history`, `/history/changes`, `/history/trends`, `/history/day`, `/history/cve`, `/history/package`
- **Default:** off (no menu entry)
- **Prod:** on in prod

### Host history

- **Does:** Shows the changes of one host, including agent gaps and restarts.
- **Why:** You see what changed on this computer.
- **Config:** `[history] enabled`
- **Where:** `/hosts/{name}/history`
- **Default:** off
- **Prod:** on in prod

### Consistency checks

- **Does:** Checks history and stored counts every day or week. A failure or a missing check shows on the pages and in the status API.
- **Why:** Wrong numbers must not look right.
- **Config:** none
- **Where:** warning banner, start page ("Checks"), status API, `patchsight -verify`
- **Default:** on
- **Prod:** on in prod

## Notifications and chat

Messages hold a short text and a link to the web page. No message approves anything.

### Chat notifications

- **Does:** Sends messages about new plans, assessments and releases to Matrix or Rocket.Chat (two chat systems: Matrix is an open chat network, Rocket.Chat is a chat server).
- **Why:** The team sees events without opening the web page.
- **Config:** `[notify] enabled`, `timeout`, `allow_http`; `[notify.matrix] homeserver`, `room_id`, `token_file`; `[notify.rocketchat] webhook_file`; `public_url`
- **Where:** your chat
- **Default:** off. Rocket.Chat is experimental.
- **Prod:** on in prod (Matrix)

### Email notifications

- **Does:** Sends the same events by email. The connection is always encrypted. The key `tls` selects how: `starttls` (default, port 587) or `implicit` (encrypted from the start, port 465). There is no unencrypted option.
- **Why:** Not everyone uses the chat.
- **Config:** `[notify.email] host`, `port`, `tls`, `ca_file`, `username`, `password_file`, `from`, `to`
- **Where:** your mailbox
- **Default:** off
- **Prod:** off in prod: mail is not configured

### Extra targets per tenant

- **Does:** Sends the messages of one tenant to its own room or mail address.
- **Why:** One customer must not see the data of another.
- **Config:** `[[notify.target]] name`, `kind`, `webhook_file`, `homeserver`, `room_id`, `token_file`; `[[tenant]] notify`
- **Where:** chat or mail
- **Default:** off (experimental)
- **Prod:** off in prod: no tenant and no extra target are configured

### Weekly digest

- **Does:** Sends one summary per week: urgent count, top CVEs, fixed findings, unscanned hosts, late findings. It tries again after a failure.
- **Why:** It gives a short review without the web page.
- **Config:** `[notify.digest] enabled`, `matrix`, `email`, `weekday`, `hour`, `top`
- **Where:** mail or Matrix
- **Default:** off (Monday, 08 UTC)
- **Prod:** on in prod (Matrix)

### Chat CVE bot

- **Does:** Answers a CVE id, or a link to a news article from an allowed site, in a Matrix room. It is a separate process that only reads.
- **Why:** People ask "does this affect us?" in chat.
- **Config:** `[chatbot] enabled`, `allowed_senders`, `rooms`, `state_dir`, `article_domains`, `redirect_domains`
- **Where:** Matrix room, command `patchsight chatbot`
- **Default:** off (experimental)
- **Prod:** on in prod

## AI

All AI features need an LLM server that you run or choose. The AI never decides and never lowers a finding. ([VEX](#maintainer-statements-vex) can lower a finding. VEX is a maintainer statement, not AI.)

### AI connection and limits

- **Does:** Connects to the model server. It limits requests per hour and can pause at quiet hours. If the server is down, the work waits and runs later.
- **Why:** The other AI features need it, without overload.
- **Config:** `[llm] enabled`, `url`, `model`, `api_key_file`, `timeout`, `max_requests_per_hour`, `quiet_hours`, `time_zone`
- **Where:** `patchsight doctor` (line `llm`)
- **Default:** off
- **Prod:** on in prod

### AI summaries

- **Does:** Writes short summaries of plans and hosts.
- **Why:** They are faster to read.
- **Config:** `[llm] enabled`
- **Where:** proposal and host pages
- **Default:** off
- **Prod:** on in prod

### AI help for assessments

- **Does:** Reads what a CVE needs to be exploitable. It compares this with the host facts, suggests an assessment or asks a question.
- **Why:** It saves research time.
- **Config:** `[llm] enabled`
- **Where:** `/hosts/{name}/assess`
- **Default:** off
- **Prod:** on in prod

### Release labels from release notes

- **Does:** Reads the release notes of new versions and labels them: security, feature, bug fix, breaking. Each label needs a quote from the notes.
- **Why:** You know if an update is urgent or risky.
- **Config:** `[llm] enabled`, `[advisories] update_check`
- **Where:** host Software tab, `/app-updates`, chat notices
- **Default:** off
- **Prod:** on in prod

### AI fallback for matching

- **Does:** Suggests a playbook or a project address when the fixed rules find none. The result is marked as AI.
- **Why:** It helps with names that the rules do not know.
- **Config:** `[llm] enabled`
- **Where:** proposal and host pages
- **Default:** off
- **Prod:** on in prod

## APIs

### Status API

- **Does:** Gives health and counts as data (JSON) for Zabbix, which can then raise alarms. It answers from a stored result. Unknown values are empty, not zero.
- **Why:** Your monitoring watches PatchSight and the fleet.
- **Config:** `status_listen`, `status_allow_nonloopback`; `[timeouts] status_snapshot_build`
- **Where:** `GET /api/v1/status`. It has no login; a proxy in front must ask for a password.
- **Default:** off (empty `status_listen`)
- **Prod:** on in prod (`patchsight doctor` shows the status listener). The shipped config also sets it.

### Status per tenant

- **Does:** Gives the same data for one tenant.
- **Why:** Each customer can watch only its own hosts.
- **Config:** `[[tenant]]`, `status_listen`
- **Where:** `GET /api/v1/status/tenant/{id}`
- **Default:** off
- **Prod:** off in prod: no tenant is configured

### MCP agent API

- **Does:** Lets an AI agent read plans, hosts and findings, and leave feedback. MCP (Model Context Protocol) is a standard way for AI agents to call tools. Feedback changes nothing.
- **Why:** An agent can help to plan patches.
- **Config:** `[mcp] enabled`, `listen`, `allow_tcp_listen`, `allow_nonloopback`, `allowed_origins`
- **Where:** MCP tools `list_proposals`, `get_proposal`, `list_hosts`, `list_vulns`, `list_fix_actions`, `check_vuln`, `submit_feedback`, `list_feedback`
- **Default:** off (experimental)
- **Prod:** on in prod

### MCP login discovery

- **Does:** Tells an MCP client which login server to use.
- **Why:** The client needs no manual setup of the login server.
- **Config:** `[mcp.resource_metadata] resource`, `authorization_servers`, `scopes_supported`
- **Where:** `/.well-known/oauth-protected-resource`
- **Default:** off
- **Prod:** on in prod

## Operations and doctor

### patchsight doctor

- **Does:** Checks the install and prints OK, WARN or FAIL for each part: `config`, `database`, `zabbix`, `hosts`, `lang-inventory`, `scan`, `trivy-db`, `status-api`, `consistency`, `cryptography`, `feed-exploit`, `feed-vendor`, `feed-arch`, `feed-vex`, `feed-coverage-git`, `feed-firmware`, `feed-projects`, `digest`, `llm`, `chat`, `mail`. It changes nothing.
- **Why:** One command finds setup errors.
- **Config:** none (reads the config file)
- **Where:** `patchsight doctor`, `-json` for machines
- **Default:** command
- **Prod:** on in prod

### Vulnerability database refresh

- **Does:** Downloads the newest Trivy database, checks it and swaps it in.
- **Why:** An old database misses new CVEs. Pages warn after 48 hours.
- **Config:** `[trivy] cache_dir`
- **Where:** `patchsight trivy-db-refresh`
- **Default:** command (run it from a timer)
- **Prod:** on in prod (required)

### Zabbix setup command

- **Does:** Imports the templates and creates the Zabbix user, token and status host.
- **Why:** Manual setup has many steps.
- **Config:** none (command flags)
- **Where:** `patchsight setup-zabbix`
- **Default:** command
- **Prod:** unknown (one-time action)

### Install script and compose files

- **Does:** `deploy/init.sh` asks a few questions and writes the config, keys and container files. You can use your own web proxy.
- **Why:** A new install takes few steps.
- **Config:** writes all of them
- **Where:** `deploy/`
- **Default:** script
- **Prod:** unknown

### Agent install playbook

- **Does:** Installs the agent scripts on many hosts at once (Debian, Red Hat family, SUSE, Arch, Alpine).
- **Why:** Installing by hand does not scale.
- **Config:** none (playbook variables)
- **Where:** `playbooks/agent-install.yml`
- **Default:** script
- **Prod:** unknown

### Protection against overload

- **Does:** Stops a page request after 25 seconds. Only 3 large pages run at once. The front page always has room.
- **Why:** One slow page once stopped the whole program.
- **Config:** none. Environment variables `PW_REQUEST_TIMEOUT` (default 25 s), `PW_HEAVY_SLOTS` (default 3)
- **Where:** error page "busy" or "took too long"
- **Default:** on
- **Prod:** on in prod

### Safe start, stop and upgrade

- **Does:** Updates the database at start. Refuses a database from a newer version. Waits for jobs at stop. Restarts a crashed job.
- **Why:** An upgrade or rollback must not damage data.
- **Config:** `db_path`; `[timeouts] db_job`
- **Where:** logs
- **Default:** on
- **Prod:** on in prod

### Database check commands

- **Does:** Two commands for developers and admins. `patchsight -verify` checks a database file without changing it. `patchsight diag cve-agg` explains the stored counts per CVE.
- **Why:** For fault search and safe restore.
- **Config:** none
- **Where:** `patchsight -verify`, `patchsight diag cve-agg`
- **Default:** command
- **Prod:** on in prod

### Diagnostics log snapshot

- **Does:** Writes host names and findings to the log at intervals. This is a developer switch: `[diagnostics] log_snapshot`. A second developer switch, the environment variable `PATCHSIGHT_SCAN_DEBUG_DIR`, writes the scan data of every host to a folder. With either switch on, PatchSight writes a warning at start.
- **Why:** For evaluation and fault search.
- **Config:** `[diagnostics] log_snapshot`, `interval`, `max_findings_per_host`
- **Where:** log
- **Default:** off
- **Prod:** on in prod (owner rule: every feature on in prod). It writes host names and findings to the log.

### Test lab and scale tools

- **Does:** Developer tools, not part of the product: a local test setup (`lab/`), `pw-scalegen` (makes a large fake database), `pw-fakezabbix` (pretends to be Zabbix) and speed tests.
- **Why:** Changes need tests without production data.
- **Config:** none
- **Where:** `lab/`, `cmd/pw-scalegen`, `cmd/pw-fakezabbix`, `scripts/`
- **Default:** not installed
- **Prod:** not applicable

### Old name support

- **Does:** Stops with an error that names the new place when it finds only an old `patchwarden` config path, database file or playbook header. It does not read old item keys.
- **Why:** An old install never starts silently with an empty database.
- **Config:** none
- **Where:** none
- **Default:** on
- **Prod:** on in prod

## Security and login

### Login and roles

- **Does:** A login proxy (oauth2-proxy, a separate program in front of PatchSight) signs users in. Login groups decide the role: viewer or admin.
- **Why:** PatchSight stores no passwords.
- **Config:** `admin_group`, `viewer_group`, `logout_url`
- **Where:** all pages
- **Default:** on
- **Prod:** on in prod (required)

### Web protections

- **Does:** Every change needs an admin, a secret form token and a same-site check. Browser rules block foreign code.
- **Why:** Other web sites must not act as you.
- **Config:** `public_url`, `cookie_secure`
- **Where:** all pages
- **Default:** on
- **Prod:** on in prod

### Closed network ports

- **Does:** Listens on a local socket file (not on the network) by default. It refuses a network port unless you allow it.
- **Why:** A local user could fake the login data on a port.
- **Config:** `listen`, `allow_tcp_listen`, `allow_nonloopback`
- **Where:** none
- **Default:** on
- **Prod:** on in prod

### Audit log

- **Does:** Records all actions in a chain that shows later changes. It is checked at start.
- **Why:** You can prove who did what.
- **Config:** `audit_key_file`. On an old database, start once with the option `-adopt-audit-key`: it ties the existing log to the key.
- **Where:** warning banner, status API
- **Default:** on; without a key it is weaker and a banner says so
- **Prod:** unknown (the config copy does not show the key)

### Kill switch and start limits

- **Does:** A file on disk, at the path `kill_switch_path`, stops all job starts while it exists. A limit caps starts per hour.
- **Why:** An emergency stop.
- **Config:** `kill_switch_path` (required, no default: without it PatchSight does not start), `max_tasks_per_hour` (5)
- **Where:** warning banner
- **Default:** on, with no file present (matters only with approvals on)
- **Prod:** on in prod

## User interface

### Start page

- **Does:** Shows the fleet, what to patch now, pending updates, plans, checks, operating systems, and cryptography and overdue cards when on.
- **Why:** One view of the state.
- **Config:** none
- **Where:** `/`
- **Default:** on
- **Prod:** on in prod

### Navigation and breadcrumbs

- **Does:** The menu has groups: Act now, Inventory, Coverage, History. The group "Act now" is not the tier Now: it holds the start page, "To fix" and "Proposals". Each page below a list shows its position at the top (breadcrumbs: menu group, list, page); a phone leaves the group out. Pages with their own section bar, such as History, have none. A link with a number opens a list with that number.
- **Why:** You always know where you are.
- **Config:** none. Menu entries of features that are off are hidden.
- **Where:** all pages
- **Default:** on
- **Prod:** on in prod

### Sortable lists and pages

- **Does:** Sorts large lists over all rows, not only the visible page. You choose the rows per page.
- **Why:** The worst row must not hide on page 40.
- **Config:** none
- **Where:** all lists
- **Default:** on
- **Prod:** on in prod

### Phone view and accessibility

- **Does:** Lists become compact cards on a phone. Most pages work without JavaScript.
- **Why:** You can check the state anywhere.
- **Config:** none
- **Where:** all pages
- **Default:** on
- **Prod:** on in prod

### Colour themes, palettes and look

- **Does:** Themes Auto, White, Grey, Blue. A colour-blind safe palette (default) or classic colours. Two layouts: Default, and Panel (a side bar and cards).
- **Why:** Readable for every user.
- **Config:** none (stored in the browser)
- **Where:** menu bar
- **Default:** on
- **Prod:** on in prod

### Calm link style

- **Does:** Links are underlined only under the mouse pointer. Names in tables are bolder.
- **Why:** Pages with many links are hard to read.
- **Config:** none
- **Where:** all pages
- **Default:** on
- **Prod:** on in prod

### What's new page

- **Does:** Shows the change log of the running version. A bar tells you about new changes after an update.
- **Why:** Users learn about changes.
- **Config:** none
- **Where:** `/whats-new`, link in the footer
- **Default:** on
- **Prod:** on in prod

## Coming

This feature is on a branch that is not merged into `main`. No install has it yet. Names and paths can change.

### Image version from the image label (branch `feat/image-version`)

- **Does:** Takes the version from the label `org.opencontainers.image.version` when the image tag is not a version.
- **Why:** Many containers use tags like `latest`.
- **Config:** none. The agent script must be installed again.
- **Where:** application updates
- **Default:** follows application updates
- **Prod:** not yet. The work is committed on the branch, but not merged.

## Removed

| Removed | Replaced by |
|---|---|
| The Docker info service (`pw-docker-info`), added after 0.2.0 and removed in 0.3.1 | [Safe Docker data collection](#safe-docker-data-collection) |
| Scanning of locally built images from their package list (item `patchsight.docker.image.pkgs`) | Nothing. Such images are "not covered". Push them to a scanned registry. |
| The `/overdue` page | `/fix/overdue`. The old address redirects. |
| The name "Crypto" and the `/crypto` addresses (renamed, not removed) | [Cryptography inventory](#cryptography-inventory) at `/cryptography`. The old addresses redirect. The old config name `[crypto]` still works. |
| `/cves/{id}/hosts` and `/cves/{id}/assessment` | Sections of the CVE page. The old addresses redirect. |
| Tabs on the CVE and package pages | One flat CVE page, and links on the package page. |
