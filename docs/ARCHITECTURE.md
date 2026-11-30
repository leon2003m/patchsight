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
damaged or stale marks the host as not covered. It is never treated as empty or clean. A failed refresh keeps the
last good snapshot. Hosts can be limited to some Zabbix host groups, and grouped into tenants.

### Store

One SQLite database, opened with a write connection for the background jobs and a separate read pool for the web
pages. Schema changes are forward-only migrations. The store holds the inventory, findings, fix proposals,
human assessments, feed data and an append-only audit log that is hash-chained (HMAC with an optional key).

### Scanners

- **Trivy** matches Debian and Ubuntu packages. PatchSight builds a CycloneDX SBOM per host from the inventory and runs
  `trivy sbom` offline. For running containers it runs `trivy image` against the image digest, pulled directly from an
  allowlisted registry. Both use a local vulnerability DB that a separate job refreshes. A scan runs again when the
  package set or the DB changes, and at least every `scan_interval`.
- **Applications Trivy does not know** (for example PHP applications from composer metadata) are matched with GitHub
  repository advisories that an admin has mapped to the application.
- **Exploit feeds**: CISA KEV and EPSS scores feed the ranking.
- **Vendor verdicts**: what the Debian security tracker, Ubuntu and Red Hat say about a CVE. Display only.
- **Vendor VEX and CSAF**: maintainer VEX statements lower image findings (never hide them). Vendor CSAF 2.0 advisories,
  NVD data and KEV match the external assets that have no inventory.
- **Coverage**: everything a scan cannot judge is recorded as "not covered". Zero findings never means clean.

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
4. Feed jobs download KEV, EPSS, vendor data and VEX on their own schedule. A failed download keeps the last good data.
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
| PatchSight | feed hosts you configure | KEV, EPSS, vendor verdicts, NVD, CSAF, VEX, GitHub advisories |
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
