# Glossary

This page explains the words and short names that the PatchSight documents use. Read it if a term is new to you.
Every entry has a link target, so other pages can link to it, for example `GLOSSARY.md#cve`.

Jump to: [ACME](#acme) · [Ansible](#ansible) · [Approval](#approval) · [Assessment](#assessment) · [Asset (external)](#asset-external) · [Attestation](#attestation) · [Audit log](#audit-log) · [Base64](#base64) · [Basic Auth](#basic-auth) · [Bind](#bind) · [Canary](#canary) · [Chat bot](#chat-bot) · [Clean](#clean) · [Collector](#collector) · [Compose](#compose) · [Container](#container) · [Container image](#container-image) · [Coverage](#coverage) · [CPE](#cpe) · [CSAF](#csaf) · [CSP](#csp) · [CSRF](#csrf) · [CVE](#cve) · [CVSS](#cvss) · [CWE](#cwe) · [Debian security tracker](#debian-security-tracker) · [Digest](#digest) · [Distribution](#distribution) · [Distroless](#distroless) · [dmz](#dmz) · [dpkg](#dpkg) · [Egress allowlist](#egress-allowlist) · [EPSS](#epss) · [Exposure](#exposure) · [Feed](#feed) · [Finding](#finding) · [First seen](#first-seen) · [Forgejo](#forgejo) · [GHSA](#ghsa) · [Graylog](#graylog) · [gzip](#gzip) · [Harbor](#harbor) · [Healthcheck](#healthcheck) · [HMAC](#hmac) · [Host](#host) · [Host group](#host-group) · [htpasswd](#htpasswd) · [Immediate (tier)](#immediate-tier) · [JWT](#jwt) · [Kernel](#kernel) · [KEV](#kev) · [Keycloak](#keycloak) · [Kill switch](#kill-switch) · [Lab](#lab) · [LAN](#lan) · [LLM](#llm) · [Loopback](#loopback) · [Maintainer](#maintainer) · [Matrix](#matrix) · [MCP](#mcp) · [MFA](#mfa) · [Mgmt](#mgmt) · [Migration](#migration) · [Mirror](#mirror) · [netstat](#netstat) · [no-dsa](#no-dsa) · [Not covered](#not-covered) · [NVD](#nvd) · [oauth2-proxy](#oauth2-proxy) · [OIDC](#oidc) · [Open WebUI](#open-webui) · [Opened and fixed (history)](#opened-and-fixed-history) · [p95](#p95) · [Package](#package) · [pacman](#pacman) · [Parked](#parked) · [PKCE](#pkce) · [Playbook](#playbook) · [Poll interval](#poll-interval) · [Proposal](#proposal) · [Proxy (reverse proxy)](#proxy-reverse-proxy) · [purl](#purl) · [Registry](#registry) · [Rocket.Chat](#rocket-chat) · [Rollout](#rollout) · [SBOM](#sbom) · [Scan](#scan) · [Semaphore](#semaphore) · [Severity](#severity) · [SQLite](#sqlite) · [SSH](#ssh) · [Status API](#status-api) · [step-ca](#step-ca) · [systemd](#systemd) · [Tenant](#tenant) · [Tier](#tier) · [TLS](#tls) · [tmpfs](#tmpfs) · [TOML](#toml) · [Traefik](#traefik) · [Trivy](#trivy) · [Trivy database](#trivy-database) · [Unix socket](#unix-socket) · [UserParameter](#userparameter) · [V1](#v1) · [VEX](#vex) · [Vulnerability](#vulnerability) · [WAL](#wal) · [Webhook](#webhook) · [Zabbix](#zabbix) · [Zabbix agent 2](#zabbix-agent-2) · [Zabbix item](#zabbix-item)

<a id="acme"></a>
### ACME

A standard way for a program to ask a certificate authority for a TLS certificate. Traefik uses it to get its https certificate.

<a id="ansible"></a>
### Ansible

A tool that runs scripts (playbooks) on many hosts. Semaphore uses it to roll out fixes. PatchSight does not run Ansible itself.

<a id="approval"></a>
### Approval

An admin decision to start a fix. The default install has no approval path, because PatchSight only analyses.

<a id="assessment"></a>
### Assessment

A person's written decision about one CVE on one host, for example "not affected". It can lower the tier of a finding. See [ASSESSMENT.md](ASSESSMENT.md).

<a id="asset-external"></a>
### Asset (external)

A thing that has no inventory in Zabbix, for example a firewall, a NAS box or a SaaS product. An admin lists it by hand. See [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md).

<a id="attestation"></a>
### Attestation

A signed statement that is attached to a container image in a registry. A VEX statement can be one.

<a id="audit-log"></a>
### Audit log

A record of changes that nobody can alter later without detection. Each entry contains a hash of the entry before it, so edits break the chain. PatchSight checks the chain at start.

<a id="base64"></a>
### Base64

A way to write binary data as plain letters and digits, so it fits in a text field. Zabbix items use it for compressed package lists.

<a id="basic-auth"></a>
### Basic Auth

A simple login where the client sends a user name and password with each request. Zabbix uses it to read the status API through the proxy.

<a id="bind"></a>
### Bind

To make a program listen on an address and port. `127.0.0.1` means only this computer can connect.

<a id="canary"></a>
### Canary

A first small test group. A rollout fixes one or few hosts first and continues only if they work.

<a id="chat-bot"></a>
### Chat bot

An optional PatchSight process that answers questions about a CVE in a chat room. It reads only links from an allowlist.

<a id="clean"></a>
### Clean

A host or package with no known open finding **and** full coverage. PatchSight never calls something clean when it could not check it. See [not covered](#not-covered).

<a id="collector"></a>
### Collector

The PatchSight part that reads host inventory from the Zabbix API and stores it in the database.

<a id="compose"></a>
### Compose

Docker Compose. A tool that starts several containers together from one file (`compose.yaml`). PatchSight ships such a file in `deploy/`.

<a id="container"></a>
### Container

A packaged program that runs in isolation on a host, started from an image. PatchSight scans the containers that run on your hosts.

<a id="container-image"></a>
### Container image

The package from which a container starts. It holds a program and its libraries. Trivy scans it for CVEs.

<a id="coverage"></a>
### Coverage

How much of a host PatchSight could check. Packages outside the distribution, unscanned images and old data lower coverage. See [not covered](#not-covered).

<a id="cpe"></a>
### CPE

Common Platform Enumeration. A standard text name for a product and version, for example `cpe:2.3:a:vendor:product:1.2`. PatchSight uses it to match advisories to external assets.

<a id="csaf"></a>
### CSAF

Common Security Advisory Framework. A standard file format in which vendors publish advisories. PatchSight reads CSAF 2.0 for external assets.

<a id="csp"></a>
### CSP

Content Security Policy. A browser rule that lets a page load only the content the server allows. PatchSight sets a strict one.

<a id="csrf"></a>
### CSRF

Cross-site request forgery. An attack in which another web site makes your browser send a change request. PatchSight puts a secret token in every form to block it.

<a id="cve"></a>
### CVE

Common Vulnerabilities and Exposures. A public ID, for example `CVE-2024-12345`, for one known security hole in software. PatchSight lists which CVEs affect which host.

<a id="cvss"></a>
### CVSS

Common Vulnerability Scoring System. A score from 0 to 10 for how bad a CVE is. 9.0 and higher is CRITICAL.

<a id="cwe"></a>
### CWE

Common Weakness Enumeration. A public list of types of software errors, for example "CWE-79: cross-site scripting". A CVE can name the CWE it belongs to.

<a id="debian-security-tracker"></a>
### Debian security tracker

The Debian project's public list of CVEs and what Debian decided for each one (fixed, open, no-dsa, ignored). PatchSight shows its verdict as a hint. See [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md).

<a id="digest"></a>
### Digest

A fingerprint (`sha256:...`) of one exact container image. A tag such as `latest` can change, a digest cannot. PatchSight scans and deploys images by digest.

<a id="distribution"></a>
### Distribution

A Linux system with its own packages and security fixes, for example Debian. Its maker is the vendor.

<a id="distroless"></a>
### Distroless

A container image that holds the program and nothing else. It has no shell and no tools.

<a id="dmz"></a>
### dmz

An exposure level. The host sits in a DMZ (a network zone between the internet and your inside network) and outsiders can reach it through filters. See [exposure](#exposure).

<a id="dpkg"></a>
### dpkg

The package manager of Debian and Ubuntu. It keeps the list of installed packages. PatchSight lists files and programs that dpkg does not own as [not covered](#not-covered).

<a id="egress-allowlist"></a>
### Egress allowlist

A firewall rule that lets a program connect only to a short list of outside addresses. It limits the damage if the program is attacked.

<a id="epss"></a>
### EPSS

Exploit Prediction Scoring System. A number from 0 to 1 that estimates how likely it is that a CVE is attacked in the next 30 days. PatchSight uses it to rank fixes.

<a id="exposure"></a>
### Exposure

How easy it is to reach a host from outside. The levels are `internet`, `dmz`, `unknown`, `lan` and `mgmt`. A person sets the level; PatchSight does not scan. See [EXPOSURE.md](EXPOSURE.md).

<a id="feed"></a>
### Feed

A data source that PatchSight downloads, for example the KEV list or EPSS scores. All feeds are off until you configure them.

<a id="finding"></a>
### Finding

One match of a CVE to one package on one host or container. The same CVE on two hosts is two findings.

<a id="first-seen"></a>
### First seen

The date from which PatchSight has known a finding. A host finding has the date of the scan that first showed it. A container finding has no date of its own: it is worked out from the deployment history of the container (host, container name, package, CVE). When the image of a container changes to a new digest that has the same CVE, the date stays. The finding did not just appear for the admin. If the new digest has no such finding, the date is lost, and a later return starts a new date. A container that is removed and added again after more than one day starts a new date. A container that was already running when recording started shows "since recording started": the date is only the start of recording, and the finding may be older. Without history the date is "unknown".

<a id="forgejo"></a>
### Forgejo

A server that hosts git repositories. Gitea is a close relative. PatchSight can read playbooks from one.

<a id="ghsa"></a>
### GHSA

GitHub Security Advisory. An advisory ID from GitHub, for example `GHSA-xxxx-xxxx-xxxx`. It often names the same problem as a CVE.

<a id="graylog"></a>
### Graylog

A log collection system. It is a possible source of host data, but PatchSight uses Zabbix. It is optional.

<a id="gzip"></a>
### gzip

A common compression format. It makes long package lists small enough for one Zabbix item.

<a id="harbor"></a>
### Harbor

A container registry. It stores container images and can scan them. PatchSight can use its vulnerability report when Trivy cannot pull an image.

<a id="healthcheck"></a>
### Healthcheck

A command that Docker runs to test if a container works. The PatchSight image has none, because it has no shell.

<a id="hmac"></a>
### HMAC

Hash-based Message Authentication Code. A fingerprint made with a secret key. Only a holder of the key can make a correct one. PatchSight uses it for the audit log.

<a id="host"></a>
### Host

A computer (physical or virtual) that PatchSight analyses. It is a host in Zabbix.

<a id="host-group"></a>
### Host group

A named set of hosts in Zabbix, for example "Linux servers". PatchSight can include or skip hosts by host group.

<a id="htpasswd"></a>
### htpasswd

A file format that holds a user name and a hashed password. Traefik uses it to check the Status API login.

<a id="immediate-tier"></a>
### Immediate (tier)

The most urgent [tier](#tier). The CVE can be attacked over the network without a login and can run code, bypass login, corrupt memory or leak data. The UI shows it as `Now`.

<a id="jwt"></a>
### JWT

JSON Web Token. A signed text string that proves who a caller is. oauth2-proxy checks it. PatchSight does not check it itself.

<a id="kernel"></a>
### Kernel

The core of the operating system. A new kernel works only after a reboot. See [KERNEL-NOISE.md](KERNEL-NOISE.md).

<a id="kev"></a>
### KEV

Known Exploited Vulnerabilities. A list from the US agency CISA of CVEs that attackers already use. A CVE on KEV ranks high.

<a id="keycloak"></a>
### Keycloak

An open-source login server (OIDC provider). The lab uses it. In production you can use another one.

<a id="kill-switch"></a>
### Kill switch

A file (`/data/KILL` in the container) whose presence stops all rollouts. An admin can create it without the UI.

<a id="lab"></a>
### Lab

The test environment in `lab/`. It runs a real Zabbix, three test hosts, Keycloak, oauth2-proxy and PatchSight on your own computer with throwaway secrets. Use it for tests only.

<a id="lan"></a>
### LAN

Local area network. Your internal network. The exposure level `lan` means a host is reachable from inside only.

<a id="llm"></a>
### LLM

Large language model. The AI model that writes text. PatchSight uses only a local LLM, and only as an optional helper.

<a id="loopback"></a>
### Loopback

The address `127.0.0.1` (also `localhost`). It always means this computer. Other computers cannot reach it.

<a id="maintainer"></a>
### Maintainer

The person or team that makes and updates a software package.

<a id="matrix"></a>
### Matrix

An open chat network. PatchSight can post notifications to a Matrix room. It is not a person.

<a id="mcp"></a>
### MCP

Model Context Protocol. A standard way for an AI agent to call tools. PatchSight has an optional MCP server. See [MCP.md](MCP.md).

<a id="mfa"></a>
### MFA

Multi-factor authentication. The login asks for a second proof, such as a code from a phone app.

<a id="mgmt"></a>
### Mgmt

An exposure level. The host sits in a management network only. It ranks last. See [exposure](#exposure).

<a id="migration"></a>
### Migration

A script that changes the database layout when you update PatchSight. Migrations only go forward. To go back, restore a backup.

<a id="mirror"></a>
### Mirror

A copy of an outside server (for example of a package repository or a vulnerability database) inside your network.

<a id="netstat"></a>
### netstat

A command that lists the open network ports of a system.

<a id="no-dsa"></a>
### no-dsa

A Debian security tracker marker. It means Debian decided not to publish a security advisory for the CVE. PatchSight shows it as a vendor hint. See [VENDOR-VERDICTS.md](VENDOR-VERDICTS.md).

<a id="not-covered"></a>
### Not covered

A part of a host that PatchSight could not check, for example packages from outside the distribution or stale data. PatchSight lists it and never treats it as clean.

<a id="nvd"></a>
### NVD

National Vulnerability Database. A public list of CVEs run by NIST in the USA. It gives CVSS scores and CPE product names.

<a id="oauth2-proxy"></a>
### oauth2-proxy

A program in front of PatchSight that logs users in through OIDC and passes their name and groups in headers. PatchSight has no login of its own.

<a id="oidc"></a>
### OIDC

OpenID Connect. A standard for login through one central server (the OIDC provider, for example Keycloak). oauth2-proxy uses it.

<a id="open-webui"></a>
### Open WebUI

A web chat front end for AI models. The local AI server is reached through it. Agents get API keys for Open WebUI, not for the AI server.

<a id="p95"></a>
### p95

95th percentile. 95 of 100 requests are faster than this time. The PatchSight target is a p95 below 200 ms.

<a id="opened-and-fixed-history"></a>
### Opened and fixed (history)

The two weekly numbers on the History pages. They count one per CVE on a host, not one per package. A CVE is "opened" the first time it shows up on a host while none of its packages was already open there. It is "fixed" on the day the last open package of that CVE on that host is updated. One kernel update that closes a CVE in six kernel packages counts as one fixed CVE. A CVE that is closed because the advisory changed or the package was removed is not counted as fixed.

<a id="package"></a>
### Package

One installed piece of software on a host, with a name and a version, for example `openssl 3.0.15-1`. Zabbix sends the package list to PatchSight.

<a id="pacman"></a>
### pacman

The package manager of Arch Linux. Arch Linux is a rolling release: it has no version numbers of the system, and it does not support partial upgrades. So the fix for an Arch Linux host is a full upgrade (`pacman -Syu`). The versions look like `1:2.14.4-1` (epoch, version, release). PatchSight compares them with the rules of pacman. Trivy has no data for Arch Linux. PatchSight uses the Arch Linux Security Tracker instead (`[arch]`, see [CONFIG.md](CONFIG.md)).

<a id="parked"></a>
### Parked

A finding for which no fix exists for 30 days or more (default). PatchSight counts it apart so that the list shows what you can act on.

<a id="pkce"></a>
### PKCE

An extra protection for the login code in an OIDC login. It stops another program from using a stolen code.

<a id="playbook"></a>
### Playbook

An Ansible script that describes the steps of one fix. It lives in a reviewed git repository.

<a id="poll-interval"></a>
### Poll interval

The time between two inventory reads from Zabbix. The default is 5 minutes (`poll_interval`).

<a id="proposal"></a>
### Proposal

A suggestion to fix one host, with the fix spelled out. It is closed as `verified_fixed` when a later scan shows the CVEs are gone. The UI shows the state `open` as "fix needs testing" and `verified_fixed` as "possible fix verified". The API and MCP keep the state names.

<a id="proxy-reverse-proxy"></a>
### Proxy (reverse proxy)

A server that stands in front of an application and accepts all requests first. PatchSight uses Traefik. It adds TLS and Basic Auth.

<a id="purl"></a>
### purl

A standard name for a package (package URL), for example `pkg:deb/debian/openssl`. VEX repositories match packages by it.

<a id="registry"></a>
### Registry

A server that stores container images, for example `ghcr.io`.

<a id="rocket-chat"></a>
### Rocket.Chat

A chat server. PatchSight can post notifications to it. This is an experimental feature.

<a id="rollout"></a>
### Rollout

Starting a fix on hosts. In the default install PatchSight does not do this. An admin starts it in Semaphore.

<a id="sbom"></a>
### SBOM

Software Bill of Materials. A list of all packages inside a host or image. Trivy reads or makes one for scanning.

<a id="scan"></a>
### Scan

A Trivy run that matches the installed packages against the vulnerability database. The scan is offline.

<a id="semaphore"></a>
### Semaphore

A web tool that runs Ansible playbooks. PatchSight can optionally start a rollout there (experimental).

<a id="severity"></a>
### Severity

A label for how bad a CVE is: LOW, MEDIUM, HIGH or CRITICAL. It comes from the [CVSS](#cvss) score.

<a id="sqlite"></a>
### SQLite

A small database that stores its data in one file. PatchSight keeps all its data in `patchsight.db`.

<a id="ssh"></a>
### SSH

Secure Shell. A way to log in to another computer. PatchSight holds no SSH keys.

<a id="status-api"></a>
### Status API

A web address (`/api/v1/status`) that returns counts and health states. Zabbix reads it to raise alerts. It has no CVE IDs or package names.

<a id="step-ca"></a>
### step-ca

An internal certificate authority. It gives Traefik the https certificate over ACME.

<a id="systemd"></a>
### systemd

The Linux service manager. A systemd timer starts a job on a schedule.

<a id="tenant"></a>
### Tenant

A separate customer or team inside one PatchSight. Each tenant sees only its own hosts. This is an experimental feature. See [TENANTS.md](TENANTS.md).

<a id="tier"></a>
### Tier

How urgent a finding is: `now` (shown as Now), `soon` (Soon), `plan` (Plan) or `watch` (Watch). PatchSight works it out from the attack path and the impact of the CVE. `watch` is a finding that would be `now`, but it has no fixed version and the CVE is not on the [KEV](#kev) list. There is nothing to install, so it is not a task for today. It becomes `now` at once when a fix appears. A KEV finding stays `now` without a fix.

<a id="tls"></a>
### TLS

Transport Layer Security. The encryption behind `https`. It needs a certificate.

<a id="tmpfs"></a>
### tmpfs

A folder that lives in memory. Its files are gone after a restart.

<a id="toml"></a>
### TOML

A simple text format for config files with `key = "value"` lines. PatchSight reads `config.toml`.

<a id="traefik"></a>
### Traefik

A reverse proxy. In the PatchSight stack it terminates TLS, enforces Basic Auth for the status API and forwards the UI to oauth2-proxy.

<a id="trivy"></a>
### Trivy

An open-source scanner that finds CVEs in packages and container images. PatchSight runs it offline with a local database.

<a id="trivy-database"></a>
### Trivy database

The local list of known CVEs that Trivy uses. PatchSight does not download it during a scan. A separate job refreshes it; the UI warns after 48 hours.

<a id="unix-socket"></a>
### Unix socket

A way for two programs on one computer to talk through a file instead of a network port. No other computer can reach it.

<a id="userparameter"></a>
### UserParameter

A Zabbix agent setting that maps an item key to a script. The PatchSight agent scripts use it to report packages.

<a id="v1"></a>
### V1

The first PatchSight version line. It is analysis only: it starts no fix and never writes to your hosts or to Zabbix.

<a id="vex"></a>
### VEX

Vulnerability Exploitability eXchange. A statement by a vendor or maintainer that a CVE does or does not affect their product. PatchSight shows it as a hint and trusts a maintainer's `not_affected` unless KEV or EPSS override it.

<a id="vulnerability"></a>
### Vulnerability

A weakness in software that an attacker can use. A CVE names one.

<a id="wal"></a>
### WAL

The write-ahead log of SQLite. It is a side file of the database. Other programs can read the database through it.

<a id="webhook"></a>
### Webhook

A web address that accepts messages from another program. Rocket.Chat uses one for incoming notifications.

<a id="zabbix"></a>
### Zabbix

An open-source monitoring system. PatchSight reads host inventory from its API and Zabbix reads PatchSight's status API.

<a id="zabbix-agent-2"></a>
### Zabbix agent 2

The program on each host that sends data to Zabbix. PatchSight ships scripts for it.

<a id="zabbix-item"></a>
### Zabbix item

One data point that Zabbix collects from a host, named by a key, for example the list of installed packages. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md).
