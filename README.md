# PatchSight

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
[![Go 1.27](https://img.shields.io/badge/go-1.27-00ADD8)](go.mod)
[![Release v0.3.1](https://img.shields.io/badge/release-v0.3.1-informational)](CHANGELOG.md)
[![CI](https://img.shields.io/github/actions/workflow/status/leon2003m/patchsight/ci.yml?label=ci)](https://github.com/leon2003m/patchsight/actions/workflows/ci.yml)

This page introduces PatchSight and shows how to start. It is for admins of Linux hosts who must decide which
security fixes to install first. If a word is new to you, look it up in the [glossary](docs/GLOSSARY.md).

## What PatchSight does

PatchSight is a web app that you run yourself. It tells you which software fixes to install first, and why.

| Step | What happens |
|---|---|
| 1 | PatchSight reads the list of installed software on your hosts from [Zabbix](docs/GLOSSARY.md#zabbix) (a monitoring system). |
| 2 | It compares that list with a list of known security holes ([CVEs](docs/GLOSSARY.md#cve)). The tool [Trivy](docs/GLOSSARY.md#trivy) does this offline. |
| 3 | It ranks the fixes. A host that outsiders can reach ([exposure](docs/GLOSSARY.md#exposure)) and a hole that attackers already use come first. |
| 4 | It shows you what to fix first. |

Some parts of a host PatchSight cannot check. It shows these parts as "not covered". It never shows them as "clean".
"Clean" means: no known open hole and a full check.

PatchSight is written in Go. It stores data in an embedded [SQLite](docs/GLOSSARY.md#sqlite) database. It has no
JavaScript and no cgo (C code in Go programs). It runs behind [oauth2-proxy](docs/GLOSSARY.md#oauth2-proxy), a login program.

The V1 release is analysis only. "Analysis only" means:

- PatchSight starts no fix by default.
- PatchSight holds no [SSH](docs/GLOSSARY.md#ssh) keys.
- PatchSight never writes to your hosts or to Zabbix.

A rollout through Semaphore exists, but it is experimental and off by default. See "Experimental" below.

![Hosts overview with severity summary and per-host coverage](docs/images/screenshot-hosts.png)

The screenshot shows the [lab](docs/GLOSSARY.md#lab) from this repository. The lab has test hosts and throwaway data.

## Features

**Inventory and coverage**

- Host inventory from Zabbix. PatchSight only reads. It has no agent of its own.
  Scripts and templates for Zabbix agent 2 are included.
- The inventory includes Python, npm and composer packages. PatchSight also detects PHP applications.
- PatchSight lists these things as "not covered":
  - packages from outside the distribution,
  - files and programs that [dpkg](docs/GLOSSARY.md#dpkg) does not manage,
  - applications,
  - unscanned container images,
  - stale data.

**Vulnerability matching**

- Trivy matches the packages of Debian, Ubuntu, Red Hat family (RHEL, Rocky Linux, AlmaLinux, CentOS Stream, Oracle
  Linux) and SUSE (SLES, openSUSE Leap) hosts against CVEs. It works offline. Fedora and other distributions show as not
  covered. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#supported-distributions).
- Arch Linux hosts are matched with the [Arch Linux Security Tracker](https://security.archlinux.org), because Trivy has
  no data for Arch Linux. PatchSight compares the versions with the rules of `pacman`. Packages from the AUR or built by
  hand are listed as not covered. The update is `pacman -Syu` (Arch does not support partial upgrades).
- Trivy also scans running [container images](docs/GLOSSARY.md#container-image) for CVEs. It selects each image by
  [digest](docs/GLOSSARY.md#digest). It uses only [registries](docs/GLOSSARY.md#registry) that you put on an allowlist.
- GitHub repository advisories cover applications that Trivy does not know. GLPI is an example.
- Kernel noise handling gives one finding per CVE per source build. It marks old kernels that were never booted.
- Parked findings are findings with no fix for 30 days or more.

**Ranking and proposals**

- A [proposal](docs/GLOSSARY.md#proposal) is a fix for one host, with the fix spelled out. PatchSight closes it as
  `verified_fixed` when a newer scan shows the fix works.
- PatchSight ranks proposals by these factors, and shows the reason on each row:
  - [host exposure](docs/EXPOSURE.md),
  - [CISA KEV](docs/GLOSSARY.md#kev) (a list of holes that attackers already use),
  - [EPSS](docs/GLOSSARY.md#epss) (a score for how likely an attack is),
  - [tier](docs/GLOSSARY.md#tier) (how urgent the finding is),
  - severity,
  - fix certainty (how sure PatchSight is that the fix works).
- Vendor verdicts (Debian, Ubuntu, Red Hat) and maintainer [VEX](docs/GLOSSARY.md#vex) statements appear as hints.
  A VEX statement is a vendor note that says whether a hole affects a product.
- An admin can add a contextual assessment. These decisions expire.

**Operations and integration**

- A [status API](docs/GLOSSARY.md#status-api) and templates for Zabbix give counts, health and coverage.
- Notifications contain a link into the UI. [Matrix](docs/GLOSSARY.md#matrix) (a chat network) is the main target.
- The web UI has viewer and admin roles. The roles come from oauth2-proxy groups.
  The UI has sortable tables and colour-blind-safe charts.
- A theme switch (Auto, Light, Dark) in the masthead works without JavaScript. Every role can use it.
- A colour switch (Safe, Classic) next to it (in the menu on phones) changes the severity colours. Safe is the default colour-blind-safe palette; Classic uses familiar monitoring-tool colours (red, orange, yellow, blue, green for fixed), and shapes and text labels stay the same in both.
- A Look switch (Default, Panel) next to it (in the menu on phones) changes the layout. Panel shows a fixed dark sidebar, a slim top bar, a light grey page and white cards with soft shadows. Default is the standard look. The choice is saved in a cookie for your browser. It works with the light and dark theme and with both colour palettes. It does not change the severity colours, the shapes or the text labels.
- An optional local AI can write summaries. It uses an OpenAI-compatible endpoint (a standard AI web address).
  The AI only adds display text. It can never approve a finding or lower its urgency by itself.
- The audit log is a record that nobody can change without detection. Each entry holds a hash (a fingerprint) of the
  entry before it. An optional [HMAC](docs/GLOSSARY.md#hmac) key adds a secret to the fingerprint.
  PatchSight checks the log at start.

### Experimental (off by default)

These parts have had less real-world use. They can change in a minor release (for example from 0.1 to 0.2).

- Rocket.Chat notifications (`[notify.rocketchat]`). Matrix has had more tests.
- Multi-tenancy (`[[tenant]]`, [docs/TENANTS.md](docs/TENANTS.md)). A [tenant](docs/GLOSSARY.md#tenant) is a separate team with its own hosts.
- An [MCP](docs/GLOSSARY.md#mcp) server for AI agents (`[mcp]`, [docs/MCP.md](docs/MCP.md)).
- Approvals and rollout start through [Semaphore](docs/GLOSSARY.md#semaphore) (`[semaphore] enabled = true`).
- A chat bot that answers CVE questions (`patchsight chatbot`, `[chatbot]`).
- External assets (`assets_file`, [docs/EXTERNAL-ASSETS.md](docs/EXTERNAL-ASSETS.md)). These are things that have no Zabbix inventory.

## Architecture

PatchSight is built from a few parts. This diagram shows how data moves between them.
Arrows show the direction of the data.

```mermaid
flowchart LR
    agents[Zabbix agents] --> zbx[Zabbix server]
    zbx -->|API, read only| col
    subgraph ps[PatchSight]
        col[Collector] --> db[(SQLite)]
        trivy[Trivy with offline DB] --> db
        feeds[KEV, EPSS and vendor feeds] --> db
        db --> rank[Ranking]
        rank --> ui[Web UI]
        rank --> st[Status API]
        rank --> nt[Notifier]
    end
    user[Browser] --> tr[Traefik]
    tr --> op[oauth2-proxy]
    op <--> idp[OIDC provider]
    op --> ui
    st -->|Basic Auth at Traefik| zbx
    nt --> chat[Matrix or Rocket.Chat]
    rank -.-> llm[Optional local LLM]
```

| Name in the diagram | Meaning |
|---|---|
| Traefik | A [reverse proxy](docs/GLOSSARY.md#proxy-reverse-proxy). It accepts all web requests first and adds TLS (encryption). |
| oauth2-proxy | The login program in front of the UI. |
| OIDC provider | The login server (for example [Keycloak](docs/GLOSSARY.md#keycloak)). It checks user names and passwords. |
| Basic Auth | A simple login with a user name and a password. Zabbix uses it for the status API. |
| Feeds | Data that PatchSight downloads, for example the KEV list. |
| LLM | The optional local AI. |

PatchSight never connects to the monitored hosts. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the parts,
the data flow and the trust boundaries.

## Requirements

You need these things before a real install:

- Zabbix with agent 2 on the hosts to analyse. The developers tested Zabbix 8.0 LTS. The agent side works with
  Zabbix 6 and 7. Nobody verified the template import there.
- Docker Engine with the compose plugin. The developers tested Docker 29 and Compose 5.
- An OIDC provider, for example Keycloak. It must put the groups of the user into the `groups` claim (a field in the
  login answer). If you have no OIDC provider, set one up first. The [lab](docs/QUICKSTART.md) shows an example.
- A DNS name for PatchSight (for example `patchsight.example.com`) and TLS. The stack includes Traefik with ACME
  (automatic certificates).
- Outbound access for these targets:
  - your Zabbix API,
  - your OIDC provider,
  - the Trivy database registries (`mirror.gcr.io` and `ghcr.io`), or a mirror of them,
  - every feed that you turn on.
- The scan itself is offline.
- The lab needs about 2.5 GB of disk and 1.5 GB of RAM (see the quickstart).
  The documents give no sizing for a production install.

## Quick start

This section shows a production install with Docker Compose. Traefik, oauth2-proxy and PatchSight run from the
`deploy/` folder. Do these things first. They are described in [docs/INSTALL.md](docs/INSTALL.md):

1. Prepare the Zabbix template and a read-only API token.
2. Create the OIDC client.

Then type these commands in a terminal on the Docker host. Replace `<repository url>` with the address of the
PatchSight repository that you got the code from.

    git clone <repository url> /opt/patchsight/src && cd /opt/patchsight/src
    git checkout v0.3.1
    sudo sh deploy/init.sh      # asks a few questions, makes the secrets and the config files
    docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

The script `deploy/init.sh` asks for your DNS name, your Zabbix address, your OIDC issuer, the Zabbix token and the
OIDC client secret. It prints the status password once. Put it into the Zabbix macro.
The script is safe to run again. It never overwrites a file that exists.
`up` pulls the release image and loads the Trivy vulnerability database on the first start.
To build the image on the host instead, use `sh deploy/init.sh --build`. See [docs/INSTALL.md](docs/INSTALL.md), section 3.

Or do all steps by hand. The manual steps are in [docs/INSTALL.md](docs/INSTALL.md), sections 3 to 7.
The list of values in `deploy/.env` is in section 6 of that page.
Certificates, token rotation and troubleshooting are in [docs/RUNBOOK.md](docs/RUNBOOK.md).

To try PatchSight first, use the lab. The lab is a test environment in this repository. It has a real Zabbix, three
Linux test hosts, Keycloak, oauth2-proxy and PatchSight. Everything runs on your own computer and cannot be reached
from other computers (this is called "loopback"). Type these commands in the top folder of the repository:

    make -C lab up
    make -C lab/auth up

See [docs/QUICKSTART.md](docs/QUICKSTART.md). The lab is for testing only.

## Configuration

PatchSight reads one [TOML](docs/GLOSSARY.md#toml) file (a text file with `key = "value"` lines).
Inside the container image its path is `/etc/patchsight/config.toml`.
On the Docker host the install guide keeps it at `/opt/patchsight/config.toml`.
A key that PatchSight does not know is an error. Secrets are files. They are never config values or
environment variables. See the commented [config.example.toml](config.example.toml) and
[docs/CONFIG.md](docs/CONFIG.md).

## Security model

PatchSight works with data that you cannot trust. The rules below keep a bad input from doing harm.

- PatchSight has no login of its own. It trusts only `X-Forwarded-Email`, `X-Forwarded-User` and
  `X-Forwarded-Groups`. oauth2-proxy sets these headers (identity headers).
- PatchSight is reachable only through oauth2-proxy, over a [unix socket](docs/GLOSSARY.md#unix-socket).
  Other computers cannot reach a unix socket.
- Group `patchsight-viewer` may read. Group `patchsight-admin` may also change assessments.
- A request with no identity header gets HTTP status 401 (not logged in). A user in no matching group gets 403 (not allowed).
- The UI has no JavaScript. It uses a strict [CSP](docs/GLOSSARY.md#csp) (a browser rule for allowed content) and
  [CSRF](docs/GLOSSARY.md#csrf) protection (a secret token) on every form.
- The Zabbix API token is read-only. It can call only `host.get`, `item.get` and `history.get`.
  PatchSight uses https only and follows no redirects.
- Inventory text from hosts is untrusted. PatchSight uses strict parsers and checks size and age.
  If a check fails, PatchSight marks the data "not covered".
- The audit log is a hash chain with an optional HMAC key. PatchSight verifies it at start.
- The image is "distroless" (it holds only the program). It runs as a non-root user.
  The root file system is read-only. The container has no extra Linux capabilities.
- The AI makes no decisions. The optional LLM only writes display text.
- "Not covered" is never "clean".

To report a vulnerability, write to the maintainers in private. See [SECURITY.md](SECURITY.md).
That page also describes the full security model.

## Upgrading and rollback

Updates are manual. Do these steps:

1. Read [CHANGELOG.md](CHANGELOG.md).
2. Make a backup. Include the database, the config, `.env`, the secrets and the audit key.
3. Update.

Example of a database backup. `<volume path>` is the folder of the Docker data volume. Find it with
`docker volume inspect`.

    sqlite3 <volume path>/patchsight.db ".backup /backup/patchsight.db"

Migrations are forward-only. A [migration](docs/GLOSSARY.md#migration) is a script that changes the database layout.
The program refuses to start on a database that a newer version migrated.
To roll back, restore the backup and start the previous image. Details are in
[docs/RUNBOOK.md](docs/RUNBOOK.md), section 13 (update and rollback), and in
[docs/INSTALL.md](docs/INSTALL.md), section 11 (backup).

## Build and test

This section is for developers. You need Go 1.27. You need no cgo and no Node.
The dependencies are vendored (copied into the `vendor/` folder).

| Command | Effect |
|---|---|
| `make build` | Builds `bin/patchsight`, a static program. |
| `make test` | Runs `go test -race ./...`. |
| `make check` | Runs vet, test, lint and sec. These are code-quality and security checks. |
| `make fuzz-short` | Runs every fuzz target for 10 seconds. A fuzz test feeds random input to a parser. |

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Documentation

| Document | Content |
|---|---|
| [docs/GLOSSARY.md](docs/GLOSSARY.md) | Plain explanation of every term |
| [docs/INSTALL.md](docs/INSTALL.md) | Production install with Docker Compose, Zabbix side, upgrade, backup |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | Try it locally with the lab |
| [docs/CONFIG.md](docs/CONFIG.md) | Configuration reference |
| [docs/DATA-LOCATIONS.md](docs/DATA-LOCATIONS.md) | Where each feature keeps its data: tables, files, volumes, backup and cleanup |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Operations: certificates, rotation, backup and restore, update and rollback, troubleshooting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Parts, data flow, trust boundaries |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Operator reference: CVE matching, container scanning, coverage, AI, notifications, proposals |
| [docs/ZABBIX-KEYS.md](docs/ZABBIX-KEYS.md) | Zabbix item keys, value formats, limits and the status API |
| [docs/ASSESSMENT.md](docs/ASSESSMENT.md) | Contextual assessment |
| [docs/KERNEL-NOISE.md](docs/KERNEL-NOISE.md) | Kernel findings, unbooted kernels, containers |
| [docs/VENDOR-VERDICTS.md](docs/VENDOR-VERDICTS.md), [docs/MAINTAINER-VEX.md](docs/MAINTAINER-VEX.md) | Vendor verdicts and VEX |
| [docs/PLAYBOOK-CHECK.md](docs/PLAYBOOK-CHECK.md) | Optional check of Semaphore playbooks |
| [docs/PLAYBOOKS.md](docs/PLAYBOOKS.md) | Reviewed playbook library for all major distributions: os_update, reboot, package_remove |
| [SECURITY.md](SECURITY.md) | Security model and reporting |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

PatchSight uses the AGPL-3.0-only license. See [LICENSE](LICENSE).
You may run, study and modify PatchSight freely.
If you run a modified version as a network service, the AGPL requires you to offer the source of your modified
version to its users.
