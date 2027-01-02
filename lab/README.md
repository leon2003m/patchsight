# PatchSight local lab

Reproducible, **local-only** test environment (it never touches real hosts).
Nothing here touches production; every published port binds to `127.0.0.1`.
Docker compose project name: `pwlab`.

```
make -C lab up       # build, start everything, bootstrap Zabbix + Semaphore (idempotent)
make -C lab status   # docker compose ps
make -C lab verify   # acceptance + attack checks (scripts/verify.sh)
make -C lab down     # stop and remove containers/network (volumes are kept)
make -C lab reset    # down -v (destroys DB, registry, Semaphore data, tokens) and up again
make -C lab clean    # reset + delete .secrets and locally built images
```

Needs: Docker + compose v2, the `sysbox-runc` runtime, python3 (stdlib only),
openssl, ssh-keygen, internet access (image pulls, `repo.zabbix.com`, Debian mirrors
at build time). Footprint: about 2.5 GB of images, about 1.5 GB RAM.

## Components and ports

| Service | Image (pinned) | Host port | Purpose |
|---|---|---|---|
| `zabbix-web` | `zabbix/zabbix-web-nginx-pgsql:ubuntu-8.0.0` | `127.0.0.1:18180` | Zabbix UI + API (`/api_jsonrpc.php`) |
| `zabbix-server` | `zabbix/zabbix-server-pgsql:ubuntu-8.0.0` | `127.0.0.1:18151` (trapper) | receives the agents' active checks (port 10051); never connects to an agent |
| `postgres` | `postgres:16.15-alpine` | none | Zabbix DB |
| `pw-debian13` | built from `debian:13.7-slim` | ssh `127.0.0.1:18122` | target, **with Docker inside** (DinD) |
| `pw-debian12` | built from `debian:12.15-slim` | ssh `127.0.0.1:18123` | target |
| `pw-ubuntu2404` | built from `ubuntu:24.04` | ssh `127.0.0.1:18124` | target |
| `aptrepo` | built on `nginx:1.31.2-alpine` | `127.0.0.1:18182` | fake apt repo: `pw-demo` 1.0 and 1.1 |
| `registry` | `registry:2.8.3` | `127.0.0.1:18150` | image `demo` tags 1.0, 1.1 |
| `registry-auth` | `registry:2.8.3` | none (reachable as `registry-auth:5000` on pwlab) | htpasswd (bcrypt, user `pwpull`) + TLS from the throwaway lab CA; for `scripts/verify-registry-auth.sh` |
| `semaphore` | `semaphoreui/semaphore:v2.19.17` | `127.0.0.1:18130` | runs the playbooks in `playbooks/` |
| `matrix` (profile `matrix`, opt-in) | `forgejo.ellis.link/continuwuation/continuwuity:v26.7.2` | `127.0.0.1:18448` | Matrix homeserver for `scripts/notify-integration.sh`; not started by `make up` |
| `rocketchat`, `rocketchat-mongo` (profile `rocketchat`, opt-in) | `rocketchat/rocket.chat:8.7.2`, `mongo:8.0.34` (single-node replica set) | `127.0.0.1:18449` | Rocket.Chat for `scripts/notify-rocketchat.sh` and `verify-notify-e2e.sh`; cloud registration, statistics, public registration and the setup wizard are off (the server still fetches the supported-versions list from Rocket.Chat's cloud; no data about the lab is sent); not started by `make up` |
| `pw-notify-e2e` (profile `notify-e2e`, opt-in) | `patchsight:lab` | none | throwaway PatchSight for `scripts/verify-notify-e2e.sh`: fresh tmpfs DB, config rendered to `.secrets/notify-e2e.toml`; the running `pwauth` app is not touched |
| `pw-notify-tenants` (profile `notify-tenants`, opt-in) | `patchsight:lab` | none | throwaway PatchSight for `scripts/verify-notify-tenants.sh` (two tenants with their own rooms plus the global ones); config in `.secrets/notify-tenants.toml` |
| Trivy | `aquasec/trivy:0.76.2` | n/a | on demand, `scripts/trivy-db-update.sh` |
| oauth2-proxy | not built | n/a | **TODO**, see below |

Zabbix 8.0 (LTS, exact tag 8.0.0) was chosen on purpose: it is what a production install is expected to run.
To move to a newer 8.0.x, bump the two image tags in `compose.yaml` (the three
`ZBX_RELEASE_URL`s track `8.0/release/` and pick the latest 8.0.x on their own).

The targets are systemd containers under **sysbox-runc** (no `--privileged`). They run
`sshd` (key only, user `pwops`, passwordless sudo, lab key in `.secrets/`), Zabbix
Agent 2 (from `repo.zabbix.com/zabbix/8.0/release`, **active checks only**: `ServerActive=zabbix-server`,
no `Server=` line, so the agent does not listen on 10050; `Timeout=30`, and `ForceActiveChecksOnStart=1`, which only the lab sets) and the
PatchSight UserParameters. (Agent 2 has no `StartAgents`; an empty `Server` is what turns passive checks off.
The hostname is the container name, which is the Zabbix host name.) Their apt sources contain **only** the fake repo, so the
"upgradable" result is offline and deterministic. At first boot each target installs
`pw-demo=1.0`; the repo also offers 1.1.

`pw-debian13` additionally runs Docker (Debian `docker.io` + compose v2) with two
stack under `/opt/docker`: `demo` (image `registry:5000/demo:${DEMO_VERSION}`,
`.env` has `DEMO_VERSION=1.0`). The agent's docker script reads the Docker socket proxy
(`pw-docker-proxy.service`, container `wollomatic/socket-proxy`, unix socket `/run/patchsight-docker/docker.sock`, only
the `zabbix` group can connect), the same as in production. The proxy lets only GET of the two list calls through. The
lab is offline, so `scripts/push-demo-images.sh` copies the pinned proxy image into the lab registry. The `zabbix` user is
not in the docker group.

## Layout

| Path | What |
|---|---|
| `compose.yaml` | the one compose file |
| `agent/` | UserParameter scripts + `patchsight.conf` (reusable for production, see below) |
| `targets/` | Dockerfile + provisioning for the three targets, `stacks/` for the DinD host |
| `aptrepo/`, `demo-image/` | fake apt repo build, busybox demo image |
| `zabbix/patchsight-template.yaml` | the Zabbix template (import this in production too) |
| `playbooks/` | `system-update.yml`, `stack-update.yml` (mounted read-only into Semaphore) |
| `scripts/bootstrap.py` | Zabbix + Semaphore bootstrap (stdlib python, idempotent) |
| `scripts/verify.sh` | acceptance and attack checks |
| `scripts/verify-images.sh` | container image scanning end to end (called by `verify.sh`): real PatchSight + Trivy in a throwaway container on the lab network scan `registry:5000/vulndemo:1.0` by digest; a foreign-registry and a locally built container must show as not scanned; `/vulns?location=container` must list the vulndemo CVEs located in their container and count the not-scanned ones |
| `scripts/verify-vulns.py` | `/vulns` as `pw-viewer` through Keycloak and oauth2-proxy (needs `make -C lab/auth up`, run as `python3 -I`): host and container rows with location, priority, attack vector and impact, default order Sofort > Bald > Planen, and the location, priority, vector, search and subnet filters. Container rows are skipped when the auth lab has no `[images] registries` (then `verify-images.sh` covers them) |
| `scripts/verify-proposals.sh` | the whole chain with the lab's real data, read-only (needs `make -C lab/auth up`): Zabbix dpkg history of the three hosts -> PatchSight -> real trivy (enabled in `auth/patchsight.toml`, DB from the `pwlab_trivy-cache` volume mounted read-only) -> proposals in the SQLite store -> `pw-viewer` logs in through Keycloak and oauth2-proxy and reads `/proposals` and every proposal page. Fails on no proposal, a proposal without CVE rows / package / installed and fixed version / CVE id and link / title, an installed version that Zabbix did not deliver for that host, or a UI that disagrees with the store. Proposals only exist for hosts with a CVE that has a fixed version (currently pw-debian13 `zlib1g`, pw-ubuntu2404 `libpcre2-8-0`; pw-debian12 has none, which is correct); the content follows the Trivy DB. |
| `scripts/zabbix-import-templates.sh` | repeatable template import as an admin would do it (needs `make -C lab/auth up`): deletes the status host and both templates, asserts they are gone, imports `zabbix/patchsight-template.yaml` and `zabbix/patchsight-status-template.yaml` through `configuration.import`, links `patchsight` to the three hosts, creates host `patchsight-app` (group `patchsight-status`, no interface) with the status template and macros (URL `http://pw-status:8080/api/v1/status`, user `pw-status`, secret macro with the password). Proves: all 27 inventory items got values; the HTTP-agent item received the status JSON through Traefik; LLD created the per-host items; their values equal a direct read of the status API; with a wrong password the item turns unsupported with HTTP 401 (checked by Traefik), then the right one is restored. Takes about 1 to 2 minutes; the lab hosts briefly lose their items (the template is deleted first). |
| `scripts/verify-registry-auth.sh` | registry login and https with the real PatchSight + trivy against `registry-auth` (see below): right password scans the image and finds CVEs; wrong password fails cleanly with an authentication error; a certificate from a CA the client does not trust fails with an x509 error; neither password appears in any log, host page or process command line (the command-line check runs after the scan, so it only proves the password is not left on a command line, not that it never was one: the code passes it by environment, unit tested) |
| `scripts/trivy-limits.sh` | opt-in proof against the REAL Trivy 0.76.2 and its DB (`--network none`): end-of-life releases carry `EOSL` and still report findings, a release the DB does not know (debian 15, ubuntu 27.10) reports nothing and says nothing, and the release canary (`ReleaseKnown`) tells known (debian 11/12/13, ubuntu 22.04/24.04) from unknown. Run `bash lab/scripts/trivy-limits.sh` |
| `scripts/verify-stale.py` | outdated inventory end to end (needs `make -C lab up` and `make -C lab/auth up`): throwaway host `pw-probe-stale` with trapper items under the `patchsight.*` keys, values pushed with Zabbix `history.push` and an explicit `clock`. A newest value 25 h old gives `stale_items` with that key and `coverage_state` `unknown` (`not_covered` null), a fresh value clears it, an item without any value is listed. It also pushes an OS item and checks the scan limits of the real trivy in the lab's PatchSight (Debian 15 `os-unknown`, Debian 10 `os-eol`, Debian 12 none), an unparsable or empty dpkg list (`truncated_items`) and a cut language list (`lang-truncated`), and that the real lab hosts have no `scan_limits`. Host deleted afterwards. Run `python3 -I lab/scripts/verify-stale.py` |
| `scripts/verify-host-names.py` | Zabbix hosts with an invalid technical name end to end (needs `make -C lab up` and `make -C lab/auth up`): two throwaway hosts `pw probe name` and `pw probe-name` (Zabbix only allows `[A-Za-z0-9 ._-]`, so `/` or `!` cannot be tested here) with trapper items and a minimal OS + dpkg inventory via `history.push`. Both derive `pw-probe-name`, so both must be collected as `pw-probe-name-z<zabbixid>` with `zabbix_name` set to the technical name, scanned successfully, `skipped_hosts` 0, valid lab hosts keep `zabbix_name` null, and after deletion they leave the status API again. Expected names are computed from the `SafeHostName`/`assignNames` rules. Run `python3 -I lab/scripts/verify-host-names.py` |
| `scripts/notify-integration.sh` | opt-in, real Matrix homeserver (continuwuity): registers bot `pwbot` and a private room, runs `TestIntegrationMatrix` (hostile message, read back via `/messages`, escaping and link checked). `make -C lab verify-notify` runs this and the next one |
| `scripts/notify-rocketchat.sh` | opt-in, real Rocket.Chat: creates bot `pwbot`, private channel `patchsight-lab` and an incoming webhook (`.secrets/rocketchat.webhook`, 0600), runs `TestIntegrationRocketChat` (same hostile message through the webhook, read back via `groups.history`: bot user, no server-side mentions or channels, one code span and one fence, one link). Needs `ROCKETCHAT_ADMIN_PASSWORD` in `lab.env` (added by `gen-secrets.sh`) |
| `scripts/verify-notify-e2e.sh` | opt-in, `make -C lab verify-notify-e2e` (needs `make -C lab up`, the Trivy DB and the `patchsight:lab` image from `make -C lab/auth up`): starts both chat servers, renders `.secrets/notify-e2e.toml` (both chats, `public_url = http://pw-e2e.lab.test`) and starts the throwaway app `pw-notify-e2e`. It reads the lab's Zabbix, scans with the real Trivy DB, opens proposals and notifies. `verify-notify-e2e.py` waits (`PW_E2E_TIMEOUT`, default 900 s) for the "Fix proposal" message in the Matrix room and the Rocket.Chat channel (only messages newer than the start count) and checks lab host, CVE ids, exactly one URL = `public_url/proposals/<id>`, no live mention. The app container is removed afterwards, the chat servers keep running |
| `scripts/verify-notify-tenants.sh` | opt-in, `make -C lab verify-notify-tenants` (needs the above plus `make -C lab/auth tenants` for the tenant Zabbix groups): creates a private Rocket.Chat channel and Matrix room per tenant (`pw-tenant-acme`, `pw-tenant-beta`), starts `pw-notify-tenants` with `[[notify.target]]` per tenant, and `verify-notify-tenants.py` asserts that each tenant room gets only its own host (`pw-debian13` / `pw-debian12`) and the global room gets them too (the lab only yields proposals for pw-debian13 and the unassigned pw-ubuntu2404, none for pw-debian12, so beta is checked negatively only). It waits for all messages, then `PW_E2E_SETTLE` (90 s) more so a misrouted message would show up |
| `scripts/verify-apps.sh` | composer application detection end to end (called by `verify.sh`): GLPI tarball + seeded apps on pw-debian12, lang item rows, real scanner + trivy findings, no proposal, version-less app counted as not covered |
| `.secrets/` | gitignored: `lab_ed25519(.pub)`, `lab.env` (random passwords), `zabbix.token`, `semaphore-status.token` (guest role), `semaphore-hmac-<template>` + `semaphore-alias-<template>` (integrations) |

## Update and rollback check

`make -C lab upgrade-e2e` (script `upgrade-e2e.sh`; needs the running lab Zabbix and `lab/.secrets/zabbix.token`, plus
Go and sqlite3 on the host; no Docker container is started or touched). It builds an old commit (`OLD_REF`, default
`8ad4a52`) in a temporary worktree and the current checkout, and runs both binaries directly with temp configs and a
temp DB (work dir under `$TMPDIR`, removed at the end, `KEEP=1` keeps it). Each check prints PASS or FAIL; exit 1 on any FAIL:

1. the old build runs a real collect from the lab Zabbix (hosts, packages and audit entries exist);
2. online backup as in INSTALL.md section 11 (`sqlite3 .backup`, `PRAGMA integrity_check` = ok on the copy);
3. update: HEAD starts on the same DB, the audit chain verifies, the host list and the row count of every table are
   unchanged, the new migrations are recorded in `schema_migrations`, the integrity check is ok, HEAD collects again;
4. guard: HEAD on a copy with a fake `9999_future.sql` row refuses to start ("migrated by a newer version");
5. rollback: the backup is restored, the old build starts on it, the chain verifies, the data equals the pre-update snapshot.

Trivy is not used (not on the host), so there are no findings, proposals or assessments; those tables are covered by the
row-count comparison (all zero). The token file is only referenced from the temp config, never printed.

## Updating pinned images

Every image is pinned to a version tag in `compose.yaml`, `targets/`, `aptrepo/Dockerfile`,
`demo-image/Dockerfile` and `scripts/trivy-db-update.sh`. The Go image of the build stage in `targets/Dockerfile`
follows the root `Dockerfile`. To update: look up the new tag on Docker Hub, change it
in those files (`grep -rn ':[0-9v]' compose.yaml targets aptrepo demo-image scripts`),
then `make -C lab reset`. Never use `latest`. The Zabbix agent version follows the
`zabbix-release` package of the 8.0 repo (latest 8.0.x at build time).

## Zabbix side

`scripts/bootstrap.py` (run by `make up`, safe to re-run) creates:

* host group `patchsight-lab`, template `PatchSight` (imported from
  `zabbix/patchsight-template.yaml`, Text items with the ZABBIX-KEYS intervals:
  dpkg 1h, apt.upgradable 1h, reboot.required 10m, system.sw.os.get 1h,
  docker.containers 10m) and the three hosts (no agent interface, the items are active; host name = container name);
* a **read-only API user** `patchsight-ro`: role `patchsight-readonly` (UI access off,
  API allow-list `host.get hostgroup.get item.get history.get template.get problem.get
  trigger.get`; `apiinfo.version` is always allowed) plus user group `patchsight-ro`
  with permission *read* on host group `patchsight-lab` only. API token in
  `.secrets/zabbix.token` (use as `Authorization: Bearer ...`);
* the well-known `Admin/zabbix` password is rotated to a random one (`ZBX_ADMIN_PASSWORD` in
  `.secrets/lab.env`); then the agents are restarted so that every item reports at once instead of after up to 1h.

To import the template in production: Zabbix UI, Data collection, Templates, Import
`zabbix/patchsight-template.yaml` (or `configuration.import`). Zabbix needs
`Timeout=30` on server (`ZBX_TIMEOUT=30` in the lab) and agent 2.

Notes for the PatchSight parser:

* Zabbix **strips trailing whitespace of the whole value**. A last data line with an
  empty final field loses its trailing tab: `pw-demo\t1.0\t1.1` instead of
  `pw-demo\t1.0\t1.1\t`. Accept 3 or 4 fields in `apt-upgradable` (and generally treat a
  missing trailing empty field as empty).
* `origin_suite` for Debian is the part after `/` of apt's `Origin:Version/Suite`
  (security pocket preferred when a package is in several). The lab repo has no
  Version, apt prints `pw-lab:pw-lab`, the script then emits `pw-lab`.
* A host without Docker yields only the header `#pw-v1 docker` (empty inventory).

## UserParameter scripts (`agent/`)

Reusable for production: install root-owned into `/usr/local/lib/patchsight/`, put
`patchsight.conf` into `/etc/zabbix/zabbix_agent2.d/`, set `Timeout=30`.
All are `bash`, `set -euo pipefail`, read-only, run as the unprivileged `zabbix` user.

* `pw-compress.sh <pw-script.sh>`: the wrapper the `UserParameter` lines of all list items use (dpkg, apt.upgradable,
  docker.containers, dpkg.origin, unmanaged.files, unmanaged.procs, lang; `reboot.required` stays plain). It runs the
  script, and prints `#pw-gz1 <base64 of the gzip of its output>` (`gzip -n -9`: no timestamp or name in the header,
  so equal input gives equal output). The `pw-*.sh` scripts themselves keep printing plain text, so you can still run
  them by hand. If the script fails or prints nothing, the wrapper exits non-zero and prints no value on stdout, only a short error text on stderr. Measured with Agent 2
  (`scripts/verify-big-host.py`): the agent does **not** turn a non-zero exit into an unsupported item, it stores
  whatever the command printed (stdout and stderr) as the value; so that text is the item value, PatchSight finds no
  `#pw-v1` header in it and marks the item not covered. A plain `script | gzip` would turn the failure into a valid
  empty stream, which is the trap the wrapper avoids. The stderr of a script that succeeded is dropped, because Agent 2 would otherwise glue it in front of
  the value. Self-test: `bash scripts/test-pw-compress.sh`. Format: `docs/ZABBIX-KEYS.md`.
* `pw-dpkg.sh`: `dpkg-query` with `${source:Package}`/`${source:Version}`.
* `pw-apt-upgradable.sh`: `apt-get -s dist-upgrade` **as non-root without any write**:
  simulation never changes the system, `-o Debug::NoLocking=1` avoids the lock files
  (root-only), and `-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=` keeps the binary
  caches in memory instead of writing `/var/cache/apt/*.bin`. It never runs
  `apt-get update`, so results are as fresh as the host's own `apt-daily.timer`. In
  production make sure lists are refreshed regularly. Only genuine upgrades are
  emitted (`Inst pkg [old] (new ...)`); new installs/removals pulled in by dist-upgrade
  are ignored. Output is re-filtered with the contract regexes.
* `pw-reboot-required.sh`: `0`/`1` from `/var/run/reboot-required` and the kernel check. In a container
  (positive report of `pw-virt-container.sh`) the kernel part is skipped and a reboot-required file caused only
  by kernel packages is ignored.
* `pw-virt-container.sh`: `patchsight.virt.container`, the container type from `systemd-detect-virt -c`
  (`lxc`, `docker`, ... or `none`; exit 1 = cannot tell). Must be installed next to `pw-reboot-required.sh`.
  Self-test: `bash scripts/test-pw-virt-container.sh`. **Production rollout:** install `pw-virt-container.sh` and the
  new `pw-reboot-required.sh` together into `/usr/local/lib/patchsight/`, add the `UserParameter=patchsight.virt.container`
  line of `patchsight.conf`, restart the agent, and add the Zabbix item `patchsight.virt.container` (text, active,
  1h; in `zabbix/patchsight-template.yaml`) to the hosts.
* `pw-virt-machine.sh`: `patchsight.virt.machine`, the virtual machine type from `systemd-detect-virt -v`
  (`kvm`, `vmware`, ... = VM, `none` = physical; exit 1 = cannot tell, never a guess). Self-test:
  `bash scripts/test-pw-virt-machine.sh`. **Production rollout:** install `pw-virt-machine.sh` into
  `/usr/local/lib/patchsight/`, add the `UserParameter=patchsight.virt.machine` line of `patchsight.conf`, restart the
  agent, and add the Zabbix item `patchsight.virt.machine` (text, active, 1h; in `zabbix/patchsight-template.yaml`) to
  the hosts. Until then VM and physical hosts show as "unknown" in the machine type filter.
* `pw-docker-containers.sh`: container list, compose labels and RepoDigests, read-only. The
  `zabbix` user must **not** be in the `docker` group. The secure source is the Docker socket proxy
  (`agent/pw-docker-proxy.service`, socket `/run/patchsight-docker/docker.sock`). The proxy allows only
  `GET /containers/json` and `GET /images/json`; the script keeps only the needed fields (never Command, Env, Labels
  other than the 3 compose labels, or Mounts). The legacy source `/etc/patchsight/docker-host` (a generic Docker
  socket proxy) is **insecure**: it can leak container secrets. The script warns on stderr when it uses it. The lab
  target `pw-debian13` uses the proxy, not the legacy path. Self-tests: `bash scripts/test-pw-docker-runtimes.sh`
  and `bash scripts/test-pw-agent-failures.sh`.
  A daemon that is unreachable makes the item *unsupported* instead of reporting an
  empty list. `image_digest` is the RepoDigest of the running image whose repository
  matches the image reference.
* `pw-lang.sh`, `pw-lang-scan.sh` (+ `pw-lang-scan.service`/`.timer`): Python and npm packages.
  The scanner runs as a hardened **root** oneshot (home directories are 0700) and writes
  `/var/lib/patchsight/lang.txt`; `pw-lang.sh` only cats it (stale or missing means
  *unsupported*). The target image installs the timer and seeds fake-but-realistic metadata
  of known-vulnerable versions (no pip/npm involved): `requests` 2.25.1 in
  `/home/pwops/venv/lib/python3.X/site-packages` and `lodash` 4.17.20 in
  `/opt/app/node_modules`. `verify.sh` asserts both are found, the dpkg-owned python-apt
  metadata is not, and that the real PatchSight scanner plus the real trivy produce CVE
  findings with ecosystem and path but no proposal (`TestIntegrationLang`, `PW_ITEST_LANG_DIR`).
  The scan also finds composer applications. `pw-debian12` is built with `WITH_APPS=1`: the
  real GLPI 10.0.10 release tarball (sha256 pinned in `targets/Dockerfile`) in `/var/www/glpi`,
  seeded metadata for `dolibarr/dolibarr` 18.0.0 (`/var/www/erp`) and an application at
  `dev-main` (`/var/www/intranet`, detected but not matchable, counted as not covered).
  `scripts/verify-apps.sh` (called by `verify.sh`) asserts all of that plus composer findings
  through the real scanner and trivy (`TestIntegrationComposer`, `PW_ITEST_COMPOSER_DIR`).

### Status template (PatchSight status API pulled by Zabbix)

`zabbix/patchsight-status-template.yaml` goes on ONE host that represents PatchSight (not in a host group the
read-only `patchsight-ro` user can see). In the lab that is `patchsight-app`, created by
`scripts/zabbix-import-templates.sh`. The Zabbix server reaches the status API at `http://pw-status:8080/api/v1/status`:
the Traefik of `lab/auth` carries the network alias `pw-status` in `pwlab` for this (its only route is
`GET /api/v1/status` behind Basic Auth; every other path is Traefik's own 404). The password is only in the secret
macro `{$PW.STATUS.PASSWORD}` of that host. Importing the file for the first time found two errors in it that Zabbix
rejects (macros were outside the template; `STR_REPLACE` parameters `true`/`false` were not strings), both fixed.

## Semaphore side

Project `patchsight-lab` with key store entries (`lab-ssh` = lab key, login `pwops`;
`none`), repository `playbooks` (the read-only mounted directory `/playbooks`,
no git), inventory `lab` (static YAML: all three hosts; group `docker`: pw-debian13),
environment (`ANSIBLE_HOST_KEY_CHECKING=False`, lab only because host keys change per
container) and two templates:

| Template | Playbook | Variables |
|---|---|---|
| `system-update` (id 1) | `system-update.yml`: apt update + dist-upgrade, `serial: 1` | `target_hosts` |
| `stack-update` (id 2) | `stack-update.yml`: pin `<tag>@<digest>` in `.env`, `compose up`, health wait, automatic rollback (see below) | `target_hosts`, `stack`, `tag` |

Both playbooks (and the declared survey variables, which are cosmetic) start with a **local play that asserts every variable before any host is
contacted** (host: `^[a-z0-9][a-z0-9-]{0,62}$` and in the inventory, in group `docker` for
stacks; stack in allowlist; tag `^[A-Za-z0-9._-]{1,128}$`) and assert again inside the host
play. Example: `target_hosts: "all\n- hosts: localhost"` is refused.

**PatchSight holds no Task Runner token** (see the finding below). It starts tasks through
one Semaphore **Integration** per template (`pw-system-update`: extract-values `target_hosts`;
`pw-stack-update`: `target_hosts`, `stack`, `tag`), HMAC auth, header `X-Hub-Signature-256`
carrying the bare hex HMAC-SHA256 of the raw JSON body (Semaphore 2.19.17 does not accept a
`sha256=` prefix). Secret and alias per template: `.secrets/semaphore-hmac-<template>`,
`.secrets/semaphore-alias-<template>`. Status polling uses user `pw-status` (project role
**guest**): `.secrets/semaphore-status.token` can read tasks but gets 403 on `POST /tasks`.
`bootstrap.py` creates all of this idempotently; `verify.sh` checks the extract-values and the 403.
Admin password: `SEMAPHORE_ADMIN_PASSWORD` in `.secrets/lab.env`. A signed call (204; no
`X-Semaphore-Task-Id` header means the signature was wrong):

```
curl -si -H 'Content-Type: application/json' -H "X-Hub-Signature-256: $(printf %s "$BODY" | openssl dgst -sha256 -hmac "$(cat lab/.secrets/semaphore-hmac-system-update)" -r | cut -d' ' -f1)" \
  -d "$BODY" http://127.0.0.1:18130/api/integrations/$(cat lab/.secrets/semaphore-alias-system-update)   # BODY='{"target_hosts":"pw-debian12"}'
```

`verify.sh` still demonstrates the Task Runner vulnerability below with a **throwaway**
task-runner user (`gap-runner`, created via `bootstrap.py gap-runner create`, deleted on exit).

### What the Task Runner role can and cannot do (Semaphore v2.19.17, measured)

Allowed: read projects, templates, keys (private keys are **not** returned), inventories,
repositories, environments, project users, tasks and their output, schedules, integrations;
create tasks (start templates; tested). Denied with HTTP 403 (tested by
`scripts/verify.sh`): create/update/delete templates, keys, inventories, repositories,
environments, schedules, integrations, project users, project settings.

**Gotchas found (important for SECURITY.md):**

1. **OPEN FINDING (high): extra-var injection.** A task's `environment` becomes
   `ansible --extra-vars`, which outrank everything in the playbook, and Semaphore accepts
   **any key** from a Task Runner token. Reproduced: `{"target_hosts":"pw-ubuntu2404",
   "ansible_ssh_common_args":"-o \"ProxyCommand=touch /tmp/x\""}` ran the command inside the
   Semaphore container (as user `semaphore`, which can use the SSH key store and reach all
   hosts). Declaring `survey_vars` on the template does **not** filter undeclared keys
   (tested; the lab templates declare them for the UI only). The playbook asserts cannot help
   because the variables act before/around them. Consequence: the SECURITY.md premise
   "Task Runner can only start fixed templates" is **not true** for Semaphore 2.19; a
   compromised PatchSight token equals code execution on the Semaphore host. Fixed
   templates without variables do not help either (the task body still carries
   `environment`). Mitigation (built): Integrations, see above. Older candidate: an allow-list
   gateway between PatchSight and Semaphore that only forwards
   `POST /project/N/tasks` with `template_id` in a fixed set and an `environment` whose keys
   are exactly the declared ones (so the Task Runner token never reaches Semaphore
   directly); and/or running Semaphore with the SSH key only reachable via a restricted
   runner. `scripts/verify.sh` prints this as `GAP`.
   (Testing note: ansible keeps an ssh ControlMaster for 60s and a `ProxyCommand` only runs
   when a new connection is opened, so repeated probes within a minute give false negatives.)
2. The task-level `arguments` override is ignored (template has
   `allow_override_args_in_task: false`). `limit` and `git_branch` in the task body are
   accepted (limit can only narrow the hosts).
3. A task may carry its own `playbook` field and it is honoured: a Task Runner can run
   **any playbook in the template's repository**, not just the template's. Therefore the
   Semaphore repository used by PatchSight must contain only reviewed PatchSight
   playbooks (dedicated project and repo), as the strategy already proposes.

## Stack update with automatic rollback

`playbooks/stack-update.yml` (settings per stack in `playbooks/stacks.yml`, never extra-vars): records the
running image refs + digests, pulls the tag and resolves it **once** to a digest, no-ops (`changed=0`) if that
digest already runs and is pinned in `.env`, else backs up `.env`/compose files + `state.json` to
`/var/lib/patchsight/rollback/<stack>/<UTC ts>/` (newest 5 kept; old images are never pruned), writes
`<VAR>=<tag>@sha256:...` to `.env`, `compose up -d --pull never`, then waits: HEALTHCHECK `healthy` within
`health_timeout`, or (no HEALTHCHECK) running with RestartCount 0 after `soak_seconds`. On any failure after the change
began it restores the recorded digest + `.env`, brings the stack up, waits for health, then **fails** the task with
`... rolled back to sha256:...` (task status `error`). If the rollback fails: `ROLLBACK FAILED ...`.
Stacks with `migrates_data: true` are refused (`refusing: ... migrates data and no data snapshot step exists`);
no snapshot step is implemented. Demo images: `1.0` plain, `1.1` healthy, `1.2` failing HEALTHCHECK, `1.3` exits at once.
Limits: needs at least one running container (no first deploy); only the service using the version variable is
digest-pinned; an actor who can inject extra-vars (open finding above) could override `stacks`.

## Trivy

`scripts/trivy-db-update.sh` downloads the vulnerability DB and the Java DB (for jars) into the docker volume
`pwlab_trivy-cache` using the pinned `aquasec/trivy` image. Other trivy arguments are
passed through, e.g. `scripts/trivy-db-update.sh image --skip-db-update 127.0.0.1:18150/demo:1.0`
(run the registry image with `--insecure` if needed).

`scripts/trivy-integration.sh` is the opt-in integration test for PatchSight's host CVE matching: it
scans SBOMs built from the three lab hosts' inventory with the real trivy and compares the CVE IDs
with `trivy rootfs` on the same hosts (>= 95% required; currently 100%). Needs the lab up and a DB
in the volume.

### Active checks only

The server never connects to an agent (nothing listens on 10050 in the targets; check with
`docker exec pwlab-pw-debian12-1 bash -c 'echo > /dev/tcp/pw-debian13/10050'`, "Connection refused"). Consequences for scripts:

* "Execute now" (`task.create`) does nothing for active items. `bootstrap.py refresh` therefore restarts the three
  agents; with `ForceActiveChecksOnStart=1` an agent then runs every item once as soon as it has its list. Without
  that setting a 1h item first reports at a point spread over the hour (seen: nothing for 4+ minutes after a restart).
* A new or re-linked item reaches the agent after the server's configuration sync (up to 60 s) plus the agent's
  `RefreshActiveChecks` (5 s). The status template (HTTP agent on host `patchsight-app`) is not affected.
* In Zabbix 8.0 the per-item timeout in the template (`timeout: 30s`) is what limits an active item; with the default 3 s
  `patchsight.docker.containers` ran into "Timeout occurred while gathering data".

### Size limit of a text value: 65535 bytes

Measured with `scripts/large-values.py` (synthetic, contract-valid `#pw-v1 dpkg` lists through agent, server, DB and
`history.get`; it removes everything it created): **Zabbix keeps at most 65535 bytes of a text item. A longer value is
cut to exactly 65535 bytes without any error: the item stays supported, no log line on the agent, none on the server.**
Active and passive behave the same. The real lab `patchsight.dpkg` is 9.3 to 10.7 kB (175 to 184 packages, about 52
bytes per package). 65535 bytes are about 1100 to 1300 packages, so a host with more than that gets an incomplete list
without notice by Zabbix. PatchSight itself treats any value of 65530 bytes or more as probably cut: the host is shown as
not covered ("incomplete" in the UI, `coverage_state` `unknown` and `truncated_items` in the status API) instead of being
parsed as a complete list. Details and the consequences are in `docs/RUNBOOK.md` 9.1.

**Compressed list items.** The agent therefore delivers the list items as `#pw-gz1 <base64 of gzip>` (`pw-compress.sh`,
`docs/ZABBIX-KEYS.md`). The 65530 byte check applies to the stored (wire) value, plain or compressed; the decoded
value may be larger (bound: 4 MiB). Measured on the lab hosts (`gzip -n -9`, base64, 8 byte prefix):

| host | packages | plain | on the wire | per package |
|---|---|---|---|---|
| pw-debian13 | 183 | 9 296 B | 3 352 B | 18.3 B |
| pw-debian12 | 181 | 9 424 B | 3 248 B | 17.9 B |
| pw-ubuntu2404 | 174 | 10 688 B | 3 404 B | 19.6 B |

Real package lists from local Debian/Ubuntu images (dpkg-query, same format): a 1502-package desktop is 84 720 B plain and
25 952 B on the wire (17.3 B per package), the union of 2451 distinct packages of 8 images 139 440 B and 37 596 B
(15.3 B per package). The factor is about 3 to 3.7, not more: the lines are short and mostly unique. Extrapolated,
**65 529 wire bytes hold about 3500 to 4300 real packages** (against 1100 to 1300 plain). A host with more than that is
still flagged "incomplete" (the safety net), it is not silently incomplete. `scripts/verify-big-host.py` runs a synthetic
5500-package list (binary packages in families sharing a version and only 60 distinct versions: 9.8 B per package, 53 876
wire bytes, so it compresses much better than real data), an oversize list (20000 random names; Zabbix cuts it at 65535
bytes) and a failing wrapped script through a second Agent 2 (host `pw-probe-big`, deleted afterwards), Zabbix, collector and
status API. `scripts/large-values.py --gz` repeats the size experiment above with `#pw-gz1` values (N is the plain size;
a 300 KiB plain list of 5158 repetitive packages arrives complete as 45 204 wire bytes).

### Zabbix keeps failing after the lab hosts were recreated

If `make up` recreates the agent containers while the Zabbix server is already running, the server can stay on
`Cannot resolve address: DNS server returned answer with no data` for those hosts although the name resolves inside
its container (seen for over 30 minutes). `verify.sh`, `verify-proposals.sh`, `zabbix-import-templates.sh` and
`verify-apps.sh` then fail with empty items. `docker restart pwlab-zabbix-server-1` clears it.

## Registry with login and TLS

`scripts/gen-secrets.sh` (run by `make up`, idempotent: nothing that exists is regenerated) creates in `.secrets/`
a throwaway lab CA (`lab-ca/`), the server certificate for `registry-auth` (SAN `registry-auth`, `localhost`,
`127.0.0.1`), the pull account `pwpull` with its password in `registry-pull.password` and the bcrypt `registry-auth/htpasswd`.
PatchSight configuration for such a registry (this is what `verify-registry-auth.sh` runs):

```
[images]
registries = ["registry-auth:5000"]
username = "pwpull"
password_file = "/run/secrets/registry_password"
allow_http = false
```

Trust: trivy runs with a minimal environment, so the registry CA must be in the system trust store of the
PatchSight container (`/etc/ssl/certs/ca-certificates.crt`); the script mounts system roots plus the lab CA there.
Without it the scan fails with an x509 error (scenario C).

## oauth2-proxy (TODO)

Placeholder only. Auth (oauth2-proxy in front of PatchSight, OIDC against Keycloak or
Dex) is deliberately **not built** until the Keycloak details are known; per the
no-hand-written-auth rule it will be a stock oauth2-proxy image plus tests. Add the
service to `compose.yaml` bound to `127.0.0.1` when the time comes.

## Known limits of the lab

* Unsigned apt repo with `[trusted=yes]`: **lab only**, never in production.
* Host key checking is off in Semaphore (targets get new host keys on recreation).
* `make down` keeps volumes (Zabbix DB, registry, Semaphore); `make reset` wipes them.
* `make up` always runs `docker compose build` (cached); a changed Dockerfile or `agent/` needs `make reset` (or `docker compose up -d --force-recreate <target>`) to reach the running targets.
  `make verify` upgrades `pw-demo` on pw-debian12 and the demo stack on pw-debian13 and
  restores both at the end.
