# Architecture

This document explains how PatchSight is built: the parts, the data flow, and who may talk to whom.
It is a map, not a spec. Details live in the other documents, linked at the end.

PatchSight is one Go program with an embedded SQLite database. It reads host inventory from Zabbix,
scans it offline for known vulnerabilities, ranks the fixes and shows the result. In V1 it is analysis only:
it starts nothing and writes nothing to the monitored systems.

## Components

```
                 +-----------------------------+
 Zabbix API <--- | collector                   |
 (read only)     |  host.get / item.get /      |
                 |  history.get, strict parsers|
                 +--------------+--------------+
                                |
                                v
 external feeds          +--------------+
 (optional, HTTPS)       |    store     |  SQLite: inventory, findings, proposals,
 KEV, EPSS, Debian,  --> |  (SQLite)    |  assessments, feeds, audit log
 Ubuntu, Red Hat,        +------+-------+
 NVD, CSAF, VEX,                ^
 GitHub advisories              |
                 +--------------+--------------+
 Trivy DB ---->  | scanners                    |
 (local files)   |  Trivy (host SBOM, images), |
                 |  advisory and feed jobs     |
                 +--------------+--------------+
                                |
                                v
                         +-------------+
                         |   ranking   |  KEV, EPSS, exposure, tier, vendor and VEX hints
                         +------+------+
                                |
        +-----------+-----------+-----------+-----------+
        v           v           v           v           v
     web UI      notify      status API    MCP API    chat bot
   (HTTP, roles) (Matrix,    (for Zabbix)  (agents)   (separate
                  Rocket.Chat)                         process)
```

### Collector

Polls the Zabbix API every `poll_interval` with a read-only token. It calls only `host.get`, `item.get` and
`history.get`. The values are text items that the agent scripts on the hosts produce: package lists, upgradable
packages, reboot flag, running containers, package origins, files and programs outside the package manager, and
language packages. The text is untrusted. Strict parsers (with fuzz tests) turn it into rows. A value that is cut,
damaged or stale marks the host as not covered. It is never treated as empty or clean. A value that Zabbix cannot
read for one item marks only that host as not covered, and the refresh continues with the other hosts. A failure of
the connection to Zabbix, or a refresh where no value can be read, fails the refresh. A failed refresh keeps the
last good snapshot. A host that is disabled in Zabbix is retired, the same as a deleted host. Hosts can be limited to some Zabbix host groups, and grouped into tenants.

### Store

One SQLite database, opened with a write connection for the background jobs and a separate read pool for the web
pages. Schema changes are forward-only migrations. The store holds the inventory, findings, fix proposals,
human assessments, feed data and an append-only audit log that is hash-chained (HMAC with an optional key).

### Scanners

- **Trivy** matches the packages of Debian, Ubuntu, the Red Hat family and SUSE (see "Supported distributions" below).
  PatchSight builds a CycloneDX SBOM per host from the inventory and runs
  `trivy sbom` offline. For running containers it runs `trivy image` against the image digest, pulled directly from an
  allowlisted registry. Both use a local vulnerability DB that a separate job refreshes. A scan runs again when the
  package set or the DB changes, and at least every `scan_interval`.
- **Inferred fixes (Debian and Ubuntu)**: the Trivy DB can lag. A package may be "affected" without a fixed version,
  while apt already offers a newer version. PatchSight then uses the apt candidate (`patchsight.apt.upgradable`) as the
  fixed version and marks the finding as inferred (`findings.fix_inferred`). The mark is 1 when the origin of the
  candidate is a security source (`<codename>-security`). It is 2 when the origin is not a security source or is
  unknown (an old agent). A label tells the admin: "security update available, CVE mapping pending" or "update available,
  not confirmed as security". The scanner's own fixed version is never changed, and only findings with status `affected`
  get an inferred fix. The inferred fix goes away when the candidate goes away (the update is installed) or when the list
  of candidates is stale. Inferred fixes count as fixable: they are not in `vuln_no_fix`, and they are in proposals and in
  the fix plan. There is no switch. The assumption is that the update closes all open CVEs of the package.
- **Arch Linux hosts**: Trivy has no data for Arch Linux. PatchSight downloads the Arch Linux Security Tracker
  (`[arch]`) and matches its advisory groups with the packages of each Arch Linux host. The version order is the one of
  `pacman`. A group with no fixed version is a finding with no fix available. The findings go to the same store as all
  other findings. Without tracker data the host is not covered.
- **Applications Trivy does not know** (for example PHP applications from composer metadata) are matched with GitHub
  repository advisories that an admin has mapped to the application.
- **Exploit feeds**: CISA KEV and EPSS scores feed the ranking.
- **Vendor verdicts**: what the Debian security tracker, Ubuntu and Red Hat say about a CVE. Display only.
- **Vendor VEX and CSAF**: maintainer VEX statements lower image findings (never hide them). Vendor CSAF 2.0 advisories,
  NVD data and KEV match the external assets that have no inventory.
- **Coverage**: everything a scan cannot judge is recorded as "not covered". Zero findings never means clean.

### Supported distributions

PatchSight matches a host only when it knows the package format and the Trivy advisories of its distribution. The
operating system comes from the Zabbix item `system.sw.os.get`. The agent items for the packages are in
[ZABBIX-KEYS.md](ZABBIX-KEYS.md).

| Distribution | Packages | Trivy family | Advisories |
|---|---|---|---|
| Debian, Ubuntu | dpkg (`pkg:deb`) | `debian`, `ubuntu` | Debian and Ubuntu security trackers |
| Red Hat Enterprise Linux | rpm (`pkg:rpm`) | `redhat` | Red Hat security data |
| CentOS Stream and CentOS Linux | rpm | `centos` | Red Hat security data |
| Rocky Linux | rpm | `rocky` | Rocky errata |
| AlmaLinux | rpm | `alma` | AlmaLinux errata |
| Oracle Linux | rpm | `oracle` | Oracle OVAL |
| Fedora | rpm | `fedora` | no data in the Trivy database (see below) |
| SUSE Linux Enterprise Server | rpm | `sles` | SUSE OVAL |
| openSUSE Leap | rpm | `opensuse-leap` | SUSE OVAL |

How an RPM host is matched:

- PatchSight builds the same kind of SBOM as for Debian, with `pkg:rpm` purls. The namespace of the purl is part of the
  match in Trivy. PatchSight uses `redhat`, `centos`, `rocky`, `alma`, `oracle`, `fedora`, `suse` (SLES) and `opensuse`
  (Leap). A wrong namespace gives zero findings and no error. The operating-system component carries the Trivy family
  name. The epoch and the architecture are purl qualifiers, and the version has no epoch. The source RPM is sent as the
  properties `SrcName`, `SrcVersion`, `SrcRelease` and `SrcEpoch`.
- The release is the major version for the Red Hat family and Fedora. For SUSE it is `15.5` for "15 SP5" and `15` for a
  Service Pack 0 system.
- Versions are compared by the RPM rules (epoch, then version, then release; `~` and `^` as in `rpmvercmp`). The fix
  plan of a proposal uses them for RPM hosts, and its command is `dnf upgrade --refresh` (Red Hat family) or
  `zypper refresh && zypper update` (SUSE).
- A release that the Trivy database does not know is "not covered", never clean. PatchSight asks a canary scan (a
  package at version `0-0`) once per release and database version. Fedora has no advisories in the database, so a Fedora
  host is always shown as not covered. End-of-life releases are marked too.
- The Red Hat verdicts (see Scanners) also apply to Rocky Linux, AlmaLinux, CentOS and Oracle Linux.

What is not the same as on Debian:

- SUSE advisories have the ID of the SUSE advisory (`SUSE-SU-2025:1234-1`), not a CVE number. Pages and data that look
  up a CVE ID (KEV, EPSS, vendor verdicts) have no match for them.
- Red Hat data lists many findings without a fix (`affected`). PatchSight shows them like the findings without a fix of
  Debian.
- The kernel rules of PatchSight (old kernels that never booted, container kernels) are written for the Debian package
  names. An RPM host keeps several kernel packages side by side, and the old ones are listed as normal packages until
  the host removes them. The reboot flag of an RPM host does compare the running kernel with the installed ones.
- Alpine Linux hosts (`Alpine Linux v<major>.<minor>`) are matched with Trivy through the apk items, like Alpine
  images. Arch Linux hosts are matched with the Arch Linux Security Tracker.
- Amazon Linux, openSUSE Tumbleweed, Alpine edge, Gentoo, FreeBSD and other systems are not matched. They show as
  "not covered: OS not supported", never as clean (see "Supported operating systems" in INSTALL.md).

### Ranking and proposals

After every scan PatchSight keeps one fix proposal per host that has fixable findings. The order is shared by the UI and
the MCP API: exposed hosts with known exploitation first, then KEV, tier, host exposure, EPSS, severity and fix certainty.
Each row shows why it ranks where it does. A proposal closes as `verified_fixed` when a newer scan no longer shows its CVEs.
An admin records contextual assessments ("this CVE does not affect this host"). They expire, and KEV or a high EPSS
score override a lowering.

### Outputs

- **Web UI**: server-rendered HTML, no JavaScript. Every route has a role. Roles come from proxy headers.
- **Notify**: a short message with a link into the UI, sent to Matrix and Rocket.Chat. Notifications never approve anything.
- **Status API**: `GET /api/v1/status` on its own listener. Numbers and states per host, no CVE ids. Zabbix pulls it and
  alarms on findings, stale scans and on PatchSight's own health.
- **MCP API** (experimental): `POST /mcp` on its own listener. Lets an agent read proposals, hosts and findings and leave
  feedback. Read only apart from the feedback write.
- **Chat bot** (experimental): a separate process that opens the database read-only and answers CVE questions in Matrix rooms.
- **Optional local AI**: an OpenAI-compatible endpoint that writes summaries and suggests CVE preconditions. It has a request
  budget and quiet hours. It can never approve something or lower a finding on its own.
- **Rollout via Semaphore** (experimental, off by default): with it enabled an admin approves a proposal and PatchSight
  starts a fixed Semaphore template through an HMAC-signed integration. It has no SSH keys and no task-creating token.

## Data flow

1. The agent scripts on each host run as Zabbix active checks and send their text values to Zabbix.
2. The collector reads the latest values through the Zabbix API and parses them into the store.
3. The scan loop notices changed packages or a new DB, builds the SBOM and runs Trivy. Findings go to the store.
4. Feed jobs download KEV, EPSS, vendor data, the Arch Linux tracker and VEX on their own schedule. A failed download keeps the last good data.
5. The ranking reads findings, feeds, host exposure and assessments and produces the ordered proposals.
6. The UI, the status API and the MCP API read the store. The notifier sends new proposals to chat.
7. A person opens the link, logs in through the proxy, reviews, assesses if needed, and patches by their own means
   (for example a Semaphore job). The next scan closes the proposal.

## Trust boundaries

| Boundary | What crosses it | Rule |
|---|---|---|
| Browser to reverse proxy | HTTPS, OIDC login cookie | The proxy and oauth2-proxy authenticate. The login has MFA at the OIDC provider. |
| oauth2-proxy to PatchSight | `X-Forwarded-Email`, `-User`, `-Groups` | PatchSight trusts these headers and nothing else. It must be reachable only from the proxy (unix socket in a shared volume). |
| Zabbix to the status API | HTTPS with Basic Auth at the proxy | The status listener has no auth code. Only `GET /api/v1/status` is routed to it. |
| Agent to Zabbix to PatchSight | Text values | Untrusted. Strict parsers, size and age checks, fail to "not covered". |
| PatchSight to Zabbix | Read-only API token | Three methods only. https, no redirects. |
| PatchSight to Trivy | argv, SBOM file, local DB | No shell, private temp dir, cleared environment, timeout, capped output. Trivy runs offline. |
| PatchSight to feeds, registries, chat | Outbound HTTPS | Off until configured. Allowlists for registries and bot links. Secrets only from files. |
| PatchSight to the AI endpoint | Prompts with CVE text | Untrusted both ways. Output is checked and cannot change state. |
| Agents to the MCP API | Bearer token | Validated by a bearer-only oauth2-proxy, not by PatchSight. |

Residual trust: anyone who is root on the Docker host, or who can start a container that mounts the socket volume,
can talk to PatchSight with any identity. Keep that group small.

## Who talks to what

| From | To | Why |
|---|---|---|
| PatchSight | Zabbix API | read inventory |
| PatchSight | Trivy DB files, registries of your allowlist | offline scan, image pull by digest |
| PatchSight | feed hosts you configure | KEV, EPSS, vendor verdicts, Arch Linux Security Tracker, NVD, CSAF, VEX, GitHub advisories |
| PatchSight | Matrix, Rocket.Chat | notifications |
| PatchSight | AI endpoint (optional) | summaries, preconditions |
| PatchSight | Semaphore (optional) | read status, read templates, start fixed templates when enabled |
| Zabbix | PatchSight status API | pull status and health |
| oauth2-proxy | OIDC provider | login and group claims |
| Chat bot | Matrix homeserver, NVD, allowlisted sites | answer CVE questions |
| Nothing | the monitored hosts | PatchSight never connects to them |

## Deployment shape

The compose stack in `deploy/` runs a reverse proxy, oauth2-proxy, PatchSight and a small bridge that lets the proxy
reach the status socket. Only the proxy publishes ports. PatchSight sits on a backend network with outbound access only.
All containers run as a non-root user with a read-only root filesystem and no capabilities.
See [INSTALL.md](INSTALL.md).

## Related documents

- [INSTALL.md](INSTALL.md), [QUICKSTART.md](QUICKSTART.md), [CONFIG.md](CONFIG.md), [RUNBOOK.md](RUNBOOK.md)
- [ZABBIX-KEYS.md](ZABBIX-KEYS.md): item formats and the status API
- [MCP.md](MCP.md), [TENANTS.md](TENANTS.md), [ASSESSMENT.md](ASSESSMENT.md), [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md)
- [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md), [MAINTAINER-VEX.md](MAINTAINER-VEX.md), [KERNEL-NOISE.md](KERNEL-NOISE.md)
- [../SECURITY.md](../SECURITY.md): security model and rollout design
