# Install PatchSight with Docker Compose

This page shows how to install PatchSight on one Docker host for production use. It is for admins who run Linux
hosts and Zabbix. If a word is new to you, see the [glossary](GLOSSARY.md). For a quick local try, use the
[quickstart](QUICKSTART.md). For operations detail (certificates, rotation, troubleshooting, backup tests), see the
[runbook](RUNBOOK.md).

## Which path is yours?

Answer each question. Open the section in the last column. Skip the rest of the page where it does not apply.

| Question | Choices | What to do | Section |
|---|---|---|---|
| Which Zabbix version do you run? | 8.0 | Import `lab/zabbix/patchsight-template.yaml` and `lab/zabbix/patchsight-status-template.yaml`. | [2.1](#21-inventory-template-and-agent-scripts) |
| | 7.0, 7.2 or 7.4 | Import the files in `lab/zabbix/7.0/`. The 8.0 files fail with "unsupported version number". A Zabbix 6 server cannot import them. `patchsight setup-zabbix` picks the format for you. | [2.1](#21-inventory-template-and-agent-scripts) |
| Who owns `zabbix_agent2.conf`? | The playbook | Run `playbooks/agent-install.yml` in normal mode. It edits the main config. | [2.1](#21-inventory-template-and-agent-scripts) |
| | Your own config management | Add `-e pw_integration_mode=true`. The playbook writes only drop-in files. Your config needs the lines that the "Integration mode" paragraph lists. | [2.1](#21-inventory-template-and-agent-scripts) |
| Do your hosts report to per-network Zabbix proxies? | Yes | Do nothing. The playbook keeps an existing `ServerActive=`. Set `pw_force_server_active=true` only to replace it. | [2.1](#21-inventory-template-and-agent-scripts) |
| How do your users log in? | Keycloak | Import `deploy/keycloak/patchsight-client.json`. | [5](#5-oidc-client) |
| | Other OIDC provider | Set the client by hand. oauth2-proxy talks to it. It must fill the `groups` claim. | [5](#5-oidc-client) |
| Which CA signs your certificates? | Internal CA | Give the root certificate with `--ca-root-file`. The path goes into `PW_CA_ROOT_FILE`. | [3](#3-get-the-source-and-run-the-setup-script), [6.1](#61-the-settings-file-deployenv) |
| | Public CA | Use `letsencrypt`. The script copies the CA bundle of the host. | [3](#3-get-the-source-and-run-the-setup-script) |
| Which feature profile do you want? | `recommended` (default) | Turns on history, exploit feeds, vendor verdicts and the Arch Linux tracker. Open the egress hosts that the script prints. | [3](#3-get-the-source-and-run-the-setup-script) |
| | `minimal` | Leaves those four sections out. | [3](#3-get-the-source-and-run-the-setup-script) |
| Is your outbound network restricted? | Yes | Open the egress list for your profile. Use a mirror for the Trivy database. | [3](#3-get-the-source-and-run-the-setup-script), [1](#1-prerequisites) |
| Do you run your own reverse proxy? | Yes | Run `init.sh --tls proxy`. | [6.5](#65-bring-your-own-proxy) |

Agent 7.0 and newer needs no `Timeout=` line from the playbook. Supported agent hosts: Debian, RHEL, SUSE, Arch and Alpine families (see "Supported operating systems" below).

This diagram shows how data flows. The arrows show the direction of the requests.

```
Browser -> reverse proxy (TLS) -> oauth2-proxy (OIDC login) -> PatchSight
Zabbix  -> reverse proxy (TLS, HTTP Basic Auth, GET /api/v1/status only) -> PatchSight status API
```

PatchSight has no login of its own. It trusts the identity headers that [oauth2-proxy](GLOSSARY.md#oauth2-proxy) sets.
An identity header is a web header that carries the user name and groups. Anyone who reaches PatchSight directly can
claim any identity. **PatchSight must never be reachable except through the proxy.**

V1 is analysis only. It starts nothing and never writes to Zabbix.

Type all commands in a terminal on the Docker host. A line that starts with `#` is a comment. Do not type it.

## 1. Prerequisites

Check each item before you start. Each item has a reason.

- **A Linux host with Docker Engine and the compose plugin.**
  - The developers tested Docker 29 and Compose 5. They did not test older Compose versions.
    If your Compose is older, upgrade it first.
  - `deploy/compose.yaml` uses these Compose keys: `cpus`, `mem_limit`, `pids_limit`, `sysctls`, `pull_policy`
    and `profiles`. A Compose version that does not know them fails with an error.
  - Check your version: `docker compose version`.
- **[Zabbix](GLOSSARY.md#zabbix) with agent 2 on the hosts that you want to analyse.**
  - The templates and agent scripts were developed and tested against Zabbix 8.0 LTS.
    The template files use the 8.0 export format.
  - The agent side supports Zabbix 6 and 7 (agent 2, active checks, [UserParameter](GLOSSARY.md#userparameter)).
    Nobody verified the template import on 6 or 7.
  - Agent 2 is the program on each host that sends data to Zabbix. An active check is a check that the agent starts
    itself. Hosts need no agent interface, because all items are active checks. An item is one data point (see the
    [Zabbix item](GLOSSARY.md#zabbix-item) entry).
- **An OIDC provider** such as [Keycloak](GLOSSARY.md#keycloak), with a realm (login area) that you control.
  oauth2-proxy talks to it. The provider must put the groups of the user into the `groups` claim.
- **A reverse proxy with TLS in front.**
  - The compose stack in `deploy/` includes [Traefik](GLOSSARY.md#traefik) with ACME certificates.
    ACME is a standard for automatic certificates. Point Traefik at your own ACME CA (certificate authority) or at a public one.
  - If you use another proxy (nginx, Caddy, HAProxy), use the mode "bring your own proxy" (section 6.5).
    The bundled Traefik does not run in this mode. Give your proxy the same rules as `deploy/traefik-dynamic.yaml`:
    1. Send the UI to oauth2-proxy.
    2. Put `GET /api/v1/status` behind Basic Auth.
    3. Allow nothing else.
- **The Trivy vulnerability database.**
  - PatchSight scans offline. It never downloads the database during a scan.
  - A separate refresh job downloads it. The host needs internet access to the Trivy database registries
    (`mirror.gcr.io` and `ghcr.io`) for that job. You can use an internal [mirror](GLOSSARY.md#mirror) of them instead.
- **A DNS name for PatchSight**, for example `patchsight.example.com`.
  - Open inbound TCP port 443 from your users and from the Zabbix server.
  - Open port 80 for the redirect from http to https.
  - Open port 443 from your ACME CA if it uses the `tls-alpn-01` challenge (a way to prove that you own the name).
- **Outbound access from the containers** to your Zabbix API, your OIDC provider and, if configured, your chat server.
  The shipped config also turns on two [feeds](GLOSSARY.md#feed): the exploit feeds (the KEV list and EPSS scores)
  and the vendor verdicts (Debian, Ubuntu and Red Hat). A feed is a data source. Each one needs outbound HTTPS to its
  host (see the egress table in [RUNBOOK.md](RUNBOOK.md), section 2.2). To turn a feed off, delete its section
  in the config file.

## 2. Zabbix side

PatchSight gets all host data from Zabbix. This section prepares Zabbix.

### Supported operating systems

PatchSight reads the OS of each host from the Zabbix item `system.sw.os.get` (the `PRETTY_NAME` of
`/etc/os-release`). The name decides which package items PatchSight reads and where the CVE data comes from.
"Full" means: package list, CVE matching, pending upgrades (so a fix is "clear" or "not verified"), and fix proposals.

| OS family | `PRETTY_NAME` PatchSight accepts | Package items | CVE data | Support |
|---|---|---|---|---|
| Debian | `Debian GNU/Linux <major>` | `patchsight.dpkg`, `.apt.upgradable`, `.dpkg.origin` | Trivy (Debian tracker) | Full |
| Ubuntu | `Ubuntu <YY.MM>[.n] ...` | same as Debian | Trivy | Full |
| RHEL, CentOS (Stream and Linux), Rocky, AlmaLinux, Oracle Linux, Fedora | `<name> <major>[.minor] ...` | `patchsight.rpm`, `.rpm.updates` (dnf or yum), `.rpm.origin` | Trivy | Full |
| SUSE Linux Enterprise Server, openSUSE Leap | `SUSE Linux Enterprise Server 15 SP5`, `openSUSE Leap 15.6` | `patchsight.rpm`, `.rpm.updates` (zypper), `.rpm.origin` | Trivy | Full |
| Alpine Linux | `Alpine Linux v<major>.<minor>` | `patchsight.apk`, `.apk.upgradable` | Trivy (Alpine secdb) | Full for packages and fixes. No "outside the distribution" list. The reboot, unmanaged-files and unmanaged-programs items read the apk database. |
| Arch Linux | `Arch Linux` (exactly) | `patchsight.pacman`, `.pacman.upgradable` | Arch Linux Security Tracker (`[arch]` feed) | Full (curated data, see ZABBIX-KEYS.md) |
| openSUSE Tumbleweed | | none read | none | Not supported: no release number to match, so **not covered** |
| Alpine edge | `Alpine Linux edge` | none read | none | Not supported: no release, **not covered** |
| Amazon Linux 1, 2, 2023 | | none read | none | Not supported yet: **not covered** (Trivy has Amazon data, PatchSight does not read it) |
| Arch derivatives (Manjaro, EndeavourOS, Arch Linux ARM) | | none read | none | Not supported: own repositories, **not covered** |
| Gentoo, NixOS, Void, Slackware, and any other Linux | | none read | none | Not supported: **not covered** |
| FreeBSD and any other kernel | | none read | none | Not supported: **not covered** |

PatchSight compares package versions with the rules of the package manager of the host: dpkg for Debian and Ubuntu,
rpm for the RPM families, apk for Alpine and pacman for Arch Linux. A host with an unknown OS uses the dpkg rules.

A host in a "Not supported" row is **not covered: OS not supported**. It is never shown as clean. PatchSight shows it
in the host list (Data column "unsupported OS"), on the host page (banner), in the scan state, in the status API
(`coverage_state` `os-unsupported`), in `check_vuln` and `coverage` of MCP and chat (reason "not covered: OS not
supported"), and the Zabbix trigger on `coverage_state` fires. The details are in
[ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Operating systems that are not supported".

A supported OS can still be not covered in part: a release that Trivy has no data for (or that is end of life) gets
the scan limit `os-unknown` or `os-eol`, and the host is "unknown", not clean.

Alpine hosts: install `bash` (`apk add bash`; the agent scripts use it) and run `apk update` from cron (the upgradable
item fails, and is unknown, when the newest index in `/var/cache/apk` is older than 7 days).

<a id="suse-16"></a>**SUSE 16 (agent config in `/usr/etc`).** The `zabbix-agent2` package from `repo.zabbix.com` puts its config in
`/usr/etc/zabbix/zabbix_agent2.conf`. There is no `/etc/zabbix/zabbix_agent2.conf`. The playbook and `install.sh`
find this by themselves. They do not edit the package files. They write `Server`, `ServerActive`, `Hostname` and
`Timeout` into one drop-in, `/etc/zabbix/zabbix_agent2.d/zz-patchsight-agent.conf`, as far as they would set them in
the main config. Passive checks off (`--active-only`, `pw_active_only`) is an empty `Server=` line there.

- A value that the package file already has stays, as on other systems. To replace `ServerActive` with the
  playbook, set `pw_force_server_active=true`.
- The run stops before any change when `/etc/sysconfig/zabbix-agent2` sets another `CONFFILE`, when the package
  file does not include `/etc/zabbix/zabbix_agent2.d/`, or when a drop-in that is read after the PatchSight one sets
  one of these lines.
- A `CONFFILE` set in a systemd override of your own is not checked.

### 2.1 Inventory template and agent scripts

The template tells Zabbix which data to collect. The agent scripts collect the data on each host.

The command `patchsight setup-zabbix` (section 2.2) does steps 1 and 2. You can also do them by hand. Step 3 is always necessary.

1. In the Zabbix web UI, open Data collection, Templates, Import.
   Import `lab/zabbix/patchsight-template.yaml` on Zabbix 8.0. On Zabbix 7.0, 7.2 or 7.4 import `lab/zabbix/7.0/patchsight-template.yaml`. The 8.0 file fails on a 7.0 server with "unsupported
   version number". The two files have the same items. Only the format line differs.
2. Link the template to every host that you want to analyse.
3. Install the agent scripts and set up the agent on each of those hosts. The hosts must have `zabbix-agent2`
   installed. Use one of the three ways below.

**Way 1, the Ansible playbook (the main way).** One command sets up the whole fleet.
Arch Linux hosts: install the package `pacman-contrib` on them (for `checkupdates`). The agent scripts and the template
items for Arch Linux are part of the same files, and the Zabbix OS item must report `Arch Linux`. The advisory source
is the `[arch]` feed in the PatchSight config (on in `deploy/patchsight.toml.template`; it needs outbound HTTPS to
`security.archlinux.org`). See [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Arch Linux hosts".

The playbook is `playbooks/agent-install.yml`. It uses only `ansible.builtin` modules. It works on the Debian family,
the RHEL family (including Fedora), SUSE, Arch Linux and Alpine. It skips a host with any other OS (for example
Gentoo), prints a message and changes nothing there. On Alpine the playbook installs `bash` when it is missing (the
agent scripts need it) and restarts the agent with OpenRC (`rc-service`). It does not run `apk update` or
`apk upgrade`: run `apk update` from cron on the host. Alpine has no systemd, so the playbook skips the language,
crypto, firmware and discovery scan timers and the Docker socket proxy there and prints a warning. Those items stay not covered
on an Alpine host. `lab/agent/install.sh` (Way 2) also works on Alpine and refuses the scan options there.
PatchSight shows a host with an OS that it cannot match as "unsupported OS".
The host is not covered, and it is not clean. Run it from a PatchSight checkout, with your own inventory:

    ansible-playbook -i inventory.ini playbooks/agent-install.yml -e pw_zabbix_server=proxy.example.com

The playbook does these steps on each host:

- It copies the scripts to `/usr/local/lib/patchsight/` as root-owned files (mode 0755) and `patchsight.conf` to
  `/etc/zabbix/zabbix_agent2.d/` (mode 0644).
- It deletes the old `patchwarden.conf`.
- It sets `ServerActive=` only when the host has no active `ServerActive=` line, or when you set
  `pw_force_server_active=true`. It keeps an existing value, so a host that reports to a proxy keeps its proxy.
  It prints a note when the kept value differs from `pw_zabbix_server`.
- It sets `Timeout=30` only when the agent is older than 7.0 (or the version is unknown). See "Agent Timeout" below.
- It does not change an existing `Server=` line. Existing passive checks keep working. The PatchSight items are
  active items, so they do not need a change there.
- On a Docker host (`/var/run/docker.sock` exists, not Alpine) it stops before any change when `Server=` admits a
  local address: `127.0.0.0/8`, `::1`, `localhost`, an address or name of the host, or a range that contains one.
  The passive agent port checks only the source address, not the user. Every local user could then read the
  `patchsight.docker.*` items (containers, images, compose paths). This includes the upstream default
  `Server=127.0.0.1`. Do one of these: set `pw_active_only=true` (recommended), remove the local entries from
  `Server=`, set `pw_docker_proxy=false`, or accept the exposure with `pw_docker_proxy_local_passive=true`.
  The playbook checks only the main agent config, not included files. A host with the root helper gets the same check
  (see "Root helper").
- On a Docker host (not Alpine) it installs the Docker socket proxy. See "Docker hosts" below.
- It does not change an existing active `Hostname=` line, so the host keeps its name in Zabbix.
  A host with no active `Hostname=` line gets the inventory host name.
- It restarts `zabbix-agent2` only when it changed something.
- It handles 5 hosts at a time, so that a fleet rollout does not load one hypervisor at once. Change it with
  `-e pw_serial=10` (a number or a percentage).

After a restart, the items do not run all at once. Each item starts at its own point inside its interval. A new
host can take up to 1 hour for most values (12 hours for the crypto and firmware inventory). PatchSight shows
the data as not covered until then. The list scripts run at the lowest CPU and IO priority. Do not set
`ForceActiveChecksOnStart=1` on the hosts.

A second run changes nothing. Add `--check` to see what would change, without a change.
These variables change the behavior:

| Variable | Default | Meaning |
|---|---|---|
| `pw_zabbix_server` | none | The Zabbix server or proxy for `ServerActive=`. Required only for a host that has no `ServerActive=` line, or when `pw_force_server_active` is `true`. |
| `pw_force_server_active` | `false` | `true` replaces an existing `ServerActive=` with `pw_zabbix_server`. |
| `pw_integration_mode` | `false` | `true` writes only drop-in files and never changes the main config. See "Integration mode" below. |
| `pw_zabbix_hostname` | not set | The host name in Zabbix (`Hostname=`). When set, it replaces an existing `Hostname=` line. When not set, an existing active line stays, and a host with none gets the inventory host name. |
| `pw_active_only` | `false` | `true` deletes the `Server=` line. This turns passive checks off. Use it only when no other check on the host is passive. |
| `pw_docker_proxy` | `true` | `false` does not install the Docker socket proxy. The Docker items then stay not covered. The older name `pw_docker_info` still works. |
| `pw_docker_mode` | `proxy` | `timer` or `cron` installs the Docker snapshot job instead of the socket proxy. See "Docker snapshot" below. `proxy` removes the snapshot job. |
| `pw_docker_proxy_image` | `ghcr.io/leon2003m/patchsight-socket-proxy:1.14.0-go1.27.5@sha256:9577…b442` | The proxy image (wollomatic/socket-proxy 1.14.0, rebuilt with Go 1.27.5). It must have a digest (`name[:tag]@sha256:<64 hex>`). Use it for a registry mirror. |
| `pw_podman_proxy` | `false` | `true` installs the socket proxy on hosts with rootful Podman. See "Podman hosts" below. |
| `pw_podman_rootless_users` | `[]` | The users that run rootless Podman. See "Rootless Podman" below. |
| `pw_docker_proxy_local_passive` | `false` | `true` accepts that every local user can read the Docker items and the root helper listings through a local `Server=` entry (see above). The playbook then prints a warning. The older name `pw_docker_info_local_passive` still works. |
| `pw_lang_scan` | `false` | `true` also installs and enables the language scan timer (step 4 below). |
| `pw_lang_scan_times` | unset | Run times of the language scan timer, a list of systemd `OnCalendar` values in the local time of the host, for example `["04:00", "16:00"]`. Written as the drop-in `/etc/systemd/system/pw-lang-scan.timer.d/times.conf`; unset removes it and keeps 03:00 and 23:00. Keep two runs about 12 hours apart, the language list is stale after 24 hours. Pick times outside heavy jobs such as backups. The timer has `Persistent=true`: a new time that already passed today counts as missed and runs once right after the change. |
| `pw_discover_scan` | `false` | `true` also installs and enables the nightly root discovery of programs outside the package manager: `/root`, home folders, programs that systemd units and cron jobs start (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), `patchsight.unmanaged.files`). |
| `pw_crypto_scan` | `false` | `true` also installs and enables the daily cryptography scan timer (for the cryptography inventory; see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), step 3b). |
| `pw_hosts` | `all` | An inventory host or group. Use it to start with a few hosts. |
| `pw_agent_src` | `lab/agent` of the checkout | The folder with the agent files. |

Set `pw_zabbix_hostname` per host in the inventory only when you must change the Zabbix name of a host.

#### Docker hosts

A Docker host is a host with `/var/run/docker.sock`. On a Docker host (not Alpine) the playbook installs the Docker
socket proxy. The proxy is the maintained container `wollomatic/socket-proxy`. PatchSight runs no own daemon on the host.

- The image is pinned by tag and digest. Set `pw_docker_proxy_image` to use a mirror. The playbook pulls the image
  only when it is not on the host.
- The systemd unit `pw-docker-proxy.service` starts the container with `docker run`.
- The proxy listens only on the unix socket `/run/patchsight-docker/docker.sock` (mode 0660). It has no TCP port and
  no network (`--network none`).
- The container runs as the system user `pw-docker-proxy`, with the group `zabbix` and the extra group of
  `docker.sock`. Only `root`, `pw-docker-proxy` and the `zabbix` group can open the socket.
- The container has a read-only root file system, no Linux capabilities (`--cap-drop ALL`), `no-new-privileges`,
  a memory limit of 32 MB and a process limit. `docker.sock` is mounted read-only.
- The proxy allows only `GET /containers/json` and `GET /images/json` (with or without an API version prefix).
  It refuses all other paths with 403 and all other methods with 405.
- The agent script `pw-docker-containers.sh` reads the two lists with `curl` and keeps only the fields that
  PatchSight needs. The playbook installs `curl` and `jq`.
- The playbook deletes the old Docker info service (`pw-docker-info.socket`, `pw-docker-info.service` and the binary)
  and the old script `pw-docker-image-pkgs.sh`. A second run changes nothing.

#### Podman hosts

PatchSight supports rootful Podman. "Rootful" means that the user `root` runs the containers.
To support it, set `pw_podman_proxy=true`.

The playbook does this only on a host that has all of these:

- the program `/usr/bin/podman`,
- no Docker engine (`/var/run/docker.sock` is missing, or it is a link to the Podman socket),
- systemd (not Alpine).

On such a host the playbook does these steps:

1. It enables `podman.socket`. This opens the Podman API on `/run/podman/podman.sock`.
2. It installs `curl` and `jq`.
3. It makes the system user `pw-docker-proxy`.
4. It pulls the same proxy image as for Docker, with `podman`.
5. It starts the unit `pw-podman-proxy.service`.

The proxy makes the same socket as on a Docker host, and allows the same two list calls.
The container has the same limits as on a Docker host. Note these differences:

- The proxy process is in the group of the Podman socket. This is the group `root`. The Podman API gives full
  control of the host. So a defect in the proxy can give an attacker full control of the host.
- SELinux separation is off for this one container (`label=disable`). Without this, SELinux blocks the connection.
- `pw_docker_mode` has no effect. The snapshot job does not support Podman.

One limit applies. The host is "not covered", and never "clean":

- A host has Docker, and the user `root` also runs Podman containers. The Docker proxy cannot list the Podman
  containers.

Accepted gap: only running Podman containers of `root` are seen there. Stopped containers and images of `root`'s
Podman on a Docker host are not detected and not listed, and the host can be covered. The `zabbix` user cannot read
the Podman storage of `root`. The signals that it can see (the `podman` program, `podman.socket`, which some
distributions enable on install) would make every Docker host with an unused Podman "not covered" and drop all its
Docker containers. A stopped container is seen as soon as it runs.

`pw_podman_proxy=false` does not remove an earlier setup. To remove it, run
`systemctl disable --now pw-podman-proxy.service`. Disable `podman.socket` only if nothing else uses it.
`install.sh` does not install the Podman proxy. Use the playbook.

#### Rootless Podman

"Rootless" means that a normal user runs the containers. A CI runner is a typical example. Only that user can read
the Podman data. So each such user writes a list, and the agent reads the list.

To set it up, give the playbook the user names. Set this per host, for example in `host_vars`:

```yaml
pw_podman_rootless_users:
  - ci-runner
```

For each user, the playbook does these steps:

1. It enables "linger". Linger lets the services of a user run without a login.
2. It enables the Podman socket of the user (`podman.socket`).
3. It makes the folder `/var/lib/patchsight/podman/<user ID>` (owner: the user, group `zabbix`, mode `2750`).
4. It enables `pw-podman-user-snapshot@<user>.timer`.

The timer runs every 5 minutes, as that user. It writes `snapshot.txt` into the folder. The file holds:

- each container of the user (running or stopped),
- each image of the user that has no container. Its state is `image`.

It does not hold environment variables, commands or mounts. PatchSight never connects to the host.

How PatchSight shows these rows:

- The name is `rootless.<user>.<container name>`. For an image without a container it is
  `rootless.<user>.image-<first 12 characters of the image ID>`. A dot in the user name becomes `_`,
  and then `-u<user ID>` follows (user `ci.a`: `ci_a-u1001`). So two users never get the same name.
- The host page shows "rootless, user <user>".
- The compose fields are empty. So PatchSight never starts a compose update for these containers.
- These rows count as containers in lists and numbers.

PatchSight scans images without a container in the same way as images with a container. An image that is in no
registry (built on the host) cannot be scanned. It shows "not scanned" and counts as not covered. An image
without a name and without a registry digest is a build layer. The list leaves it out.

A container can start and stop between two runs. This is not a gap. Its image stays on the host, so the image is
in the list. An image that was deleted between two runs is in the list again when the host gets it again.

The host is "not covered" in these cases:

- A user needs a list, and there is none, or it is older than 20 minutes, or its time is more than 60 seconds
  in the future (the clock was set back), or it is larger than 4 MiB, or the lists of all users are together larger
  than 4 MiB.
- A user needs a list when one of these is true: the snapshot folder of the user exists, a container of the user
  runs, or Podman is installed and the user has linger and a range in `/etc/subuid`.

One limit: the `zabbix` user cannot see images that `root` keeps in Podman while no container of `root` runs. If
`root` also uses Podman, set `pw_podman_proxy=true`.

Containers that Podman or Docker runs inside a Docker container (for example on a CI host) are not listed. The
Docker container itself is listed. Such an inner Podman needs no list.

If the list fails, read the log: `journalctl -u pw-podman-user-snapshot@<user>.service`. The job uses the Podman
socket of the user. Without the socket it uses the `podman` program. This second way can fail, because the job may
write only into the snapshot folder. Enable `podman.socket` for the user in that case.

To remove the setup of a user, take the name out of `pw_podman_rootless_users` and run the playbook again. It stops
the timer of the user and deletes the folder. Keep the variable set, as `[]` when no user is left: without the
variable the playbook removes only the setups of users that do not exist any more, and only when it can prove
that: the `passwd` line of `/etc/nsswitch.conf` names no source besides `files` and `systemd`. With another source
(`sss`, `ldap`, `winbind`, `nis`, `compat`), a user that is not found can be a user whose server is down. The
playbook then keeps the timer and the folder and prints their names. This is also the default on many RHEL hosts
(`sss files systemd`): set the variable there. A folder carries only a user ID,
and another user can have that ID by now. So, when the playbook removes the timer of a user that does not exist, it
also deletes every folder whose ID belongs to no user with a remaining timer. Linger stays. So a user that
still runs Podman is found again, and the host is "not covered". If the user does not use Podman, run
`loginctl disable-linger <user>`.

By hand, the steps are:

1. Run `systemctl disable --now pw-podman-user-snapshot@<user>.timer`.
2. Delete the folder `/var/lib/patchsight/podman/<user ID>`.
3. If the user does not use Podman, run `loginctl disable-linger <user>`.

`install.sh` does not set up rootless Podman. Use the playbook.

#### Docker snapshot

The Docker snapshot job is an alternative to the socket proxy. It needs no proxy container. Set `pw_docker_mode` to
`timer` or `cron` in the playbook, or use `--docker-mode timer` or `--docker-mode cron` with `install.sh`.

- The system user `pw-docker` (no login shell, no home) is a member of the group of `docker.sock`. Only this user
  opens `docker.sock`. Do not put the user `zabbix` in that group: that group gives root access.
- Every 5 minutes, `pw-docker-snapshot.sh` runs as `pw-docker`. It sends the same two list calls as the proxy path
  and keeps the same fields. It writes the result to `/var/lib/patchsight/docker/containers.txt` (mode 0640). It
  writes a temporary file first and then moves it, so the agent never reads a partial file.
- The folder `/var/lib/patchsight/docker` has the owner `pw-docker`, the group `zabbix` and the mode 2750. So the
  user `zabbix` can read the file but cannot change it.
- `timer` installs `pw-docker-snapshot.service` and `pw-docker-snapshot.timer` (systemd, with a hardened service).
  `cron` installs `/etc/cron.d/pw-docker-snapshot`. Errors go to syslog with the tag `pw-docker-snapshot`.
- The file `/etc/patchsight/docker-snapshot` switches the agent script to the snapshot file. Its first line is the
  path of the file.
- When the file is missing, cannot be read, is older than 20 minutes or has a time more than 60 seconds in the future, the item fails. The host is then "not
  covered", not "no containers". Check the job with `systemctl status pw-docker-snapshot.service` or in syslog.
- Both installers stop and disable `pw-docker-proxy.service`. They do not delete the proxy image. `proxy` mode
  removes the switch file, the timer and the cron file again. A second run changes nothing.

PatchSight does not copy package files out of containers. It scans the images in your registry. A container whose
image is not in a registry (for example an image built on the host) is "not covered". It is not clean.

The playbook checks the inputs first, on every host of a batch (`pw_serial`), before it changes a host of that
batch. Host variables can differ per host. A wrong value stops the whole run.
This also works under Semaphore and AWX, where the inventory has no `localhost`.

**Integration mode.** Use it when your own configuration management (for example a role that templates
`zabbix_agent2.conf`) owns the main agent config. Add `-e pw_integration_mode=true`. The playbook then writes only
the scripts, `patchsight.conf` in the include folder and the timer unit files. It never edits
`zabbix_agent2.conf`. The scripts need no sudo, so there is no sudoers file. Your main config must contain:

| Line | Why |
|---|---|
| `Include=/etc/zabbix/zabbix_agent2.d/*.conf` | The agent reads `patchsight.conf` from this folder. |
| `ServerActive=<server or proxy>` | The PatchSight items are active items. |
| `Hostname=<name>` (or `HostnameItem=`) | The host name that Zabbix knows. |
| `Timeout=30` | Only for Zabbix agent 6.x or older. See below. |

The playbook prints a warning when the `Include=` line or the `ServerActive=` line is missing. A `Server=` line is not needed.
The playbook restarts `zabbix-agent2` after it changes a script or `patchsight.conf`. Set `-e pw_restart_agent=false`
when your own tooling restarts the agent.

**Agent Timeout.** Zabbix 7.0 and newer use the timeout of each item. The PatchSight template sets 30 seconds on
the items, and 120 seconds on the update and origin items. So the global agent `Timeout=30` is not needed on 7.0 and
newer, and the playbook does not set it there. On Zabbix agent 6.x or older, the agent `Timeout` limits the item
runtime. Set `Timeout=30` there.

**Way 2, the install script (no Ansible).** Copy the `lab/agent/` folder to the host. Run the script there as root:

    sh install.sh --server proxy.example.com [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--discover-scan] [--root-helper] [--allow-local-passive] [--docker-mode proxy|timer|cron]

The script does the same steps as the playbook for this one host. `--hostname` replaces an existing `Hostname=` line. Without it, an existing active `Hostname=` line stays,
and a host with none gets the output of `hostname`. `--active-only` deletes the `Server=` line (passive checks off).
Without it, `Server=` stays. On a Docker host, or with the root helper, the script stops before any change when `Server=` admits a local
address, the same check as the playbook. `--allow-local-passive` accepts the exposure and prints a warning.
The script does not install the Docker socket proxy. On a Docker host, use the playbook, do step 4b by hand, or use
`--docker-mode timer` or `--docker-mode cron` (see "Docker snapshot" above). Without `--docker-mode`, the script
changes nothing for Docker.
`--lang-scan` installs the language scan timer. `--crypto-scan` installs the daily cryptography scan timer. `--discover-scan` installs the nightly root discovery of programs outside the package manager (home folders, systemd units, cron jobs; see docs/ZABBIX-KEYS.md, `patchsight.unmanaged.files`). `--root-helper` turns on the optional root helper, `--no-root-helper` removes it (see "Root helper" above). `--no-restart` stops the agent restart. A second run changes nothing.
Run the script again after each PatchSight update: a host keeps its old scripts until you do. The item `patchsight.agent.bundle` reports a fingerprint of the installed scripts. PatchSight shows a host with another fingerprint, or without the item, as "agent scripts outdated" (docs/ZABBIX-KEYS.md). For up to 2 hours after a PatchSight update with new scripts, a host can show "agent scripts: waiting for the next report" instead.
Two other states are shown on `/hosts` and in `patchsight doctor`:
- "template not linked": Zabbix has no `patchsight.*` item for the host. Link the PatchSight template, or run `patchsight setup-zabbix -host-group ...` again. It links the template to every host of the group.
- "agent scripts missing": the template items exist, but no value arrived. Run this script or the agent playbook on the host.
Do not pipe the script from the network into a shell. Copy the folder and read the script first.

**Way 3, by hand.** Use this way to see what the other ways do.
Do these steps as the root user on each host. Replace `<repo>` with the path of your PatchSight checkout.

        install -d -m 0755 -o root -g root /usr/local/lib/patchsight
        install -m 0755 -o root -g root <repo>/lab/agent/pw-*.sh /usr/local/lib/patchsight/
        install -m 0644 -o root -g root <repo>/lab/agent/patchsight.conf /etc/zabbix/zabbix_agent2.d/patchsight.conf

   The first command makes the folder. The second command copies the scripts (including the compression wrapper
   `pw-compress.sh`) as root-owned files that nobody else can write.
   The third command copies the UserParameter file. A UserParameter file tells the agent which script runs for which item key.
   If you have the old `patchwarden.conf` on the host, delete it now. A key that is defined twice stops the agent.
4. Optional, on hosts with Python, npm or composer packages: enable the language scan timer.
   A systemd timer runs the scan on a schedule.
   The playbook (`pw_lang_scan=true`) and the install script (`--lang-scan`) do this step for you.
   By hand: the unit files `pw-lang-scan.service` and `pw-lang-scan.timer` are in `lab/agent/`.
   Copy both to `/etc/systemd/system/` first, then run:

        systemctl daemon-reload
        systemctl enable --now pw-lang-scan.timer

4b. Optional, on Docker hosts: install the Docker socket proxy. The playbook does this step for you (see "Docker
   hosts" above). By hand: make the system user `pw-docker-proxy`. Write `/etc/patchsight/docker-proxy.env` with
   `PW_DOCKER_PROXY_IMAGE` (the pinned image), `PW_DOCKER_PROXY_USER` (`<uid of pw-docker-proxy>:<gid of zabbix>`)
   and `PW_DOCKER_PROXY_DOCKER_GID` (the group of `/var/run/docker.sock`). Install `curl` and `jq`. Copy
   `lab/agent/pw-docker-proxy.service` to `/etc/systemd/system/`, then run:

        systemctl daemon-reload
        systemctl enable --now pw-docker-proxy.service

5. By hand only: open `zabbix_agent2.conf` on each host. Its usual path is `/etc/zabbix/zabbix_agent2.conf`.
   On SUSE 16, do not edit the package file. Put the lines below into a file in `/etc/zabbix/zabbix_agent2.d/`
   (see "SUSE 16" above). An empty `Server=` line turns passive checks off.
   Use active checks only:
   - Set `ServerActive=` to your Zabbix server or proxy.
   - Optional: delete the `Server=` line, or comment it out with `#`. A `Server=` line turns on passive checks.
     Do this only when no other check on the host is passive.
   - Check that `Hostname` is the host name in Zabbix. Do not change a name that Zabbix already uses.
   - Set `Timeout=30`.
6. By hand only: restart the agent: `systemctl restart zabbix-agent2`.

A missing item shows as "unknown" in PatchSight. It never shows as "clean".
Item formats are in [ZABBIX-KEYS.md](ZABBIX-KEYS.md).

**Red Hat family and SUSE hosts.** The same scripts and the same `patchsight.conf` work on these hosts. No second
configuration is needed. The template has the items `patchsight.rpm`, `patchsight.rpm.updates` and
`patchsight.rpm.origin` next to the dpkg items. On each host the script of the other package manager answers
`@absent`. Check these points on an RPM host:

- The agent runs as the user `zabbix`. It must read the RPM database. This is normal on Red Hat family and SUSE
  distributions. On a host with SELinux in enforcing mode, run `ausearch -m avc -c zabbix_agent2` if an item is
  "not supported", and allow what it shows.
- `patchsight.rpm.updates` reads the cache of the package manager. It does not refresh it. On the Red Hat family, enable
  `dnf-makecache.timer`. It is on by default. Without a cache the item is "not supported" and the host shows as not
  covered. On SUSE, `zypper refresh` must run on the host from time to time (for example through the update tooling).
- `pw-rpm-updates.sh` needs `dnf` (Red Hat 8 and newer, Fedora), `yum` (Red Hat 7) or `zypper`. Item timeout is 120 s
  like the apt item.
- A host that already has the PatchSight template needs the new template and the new agent files: import
  `lab/zabbix/patchsight-template.yaml` again (`patchsight setup-zabbix -update-templates`, or Import with "Update
  existing") and run the agent install again. Update the PatchSight server first. An older server does not know the
  `@absent` line of the new dpkg scripts.
Zabbix limits plain text items to 65535 bytes. The agent therefore compresses the lists.
PatchSight marks a host as "not covered" when a value is cut, damaged or older than 24 hours.

### Root helper (optional, off by default)

Why: the Zabbix agent runs as the user `zabbix`. This user cannot read some paths, for example `/root`, a
folder with mode 700, or the home folder of another user. A path that the agent cannot read is not scanned.

PatchSight always makes this gap visible. It needs no helper for that:

- Each script that reads paths reports the paths it could not read, as `@unreadable <path>` lines (see
  [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).
- PatchSight shows them on the host page as "not scanned (no read permission)". They count as not covered and appear in
  the coverage lists of the vulnerability check and the MCP tools. They never count as clean.
- The language scan (`patchsight.lang`) already runs as root, through a systemd job (see "Python, npm, composer, Cargo, Go and
  Maven packages" in [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).

The root helper closes the rest of the gap for the item `patchsight.unmanaged.files`. It is optional.

**What it is.** A systemd timer, `pw-root-read.timer`, runs the script `pw-root-read.sh` as root every 15 minutes
(service `pw-root-read.service`). The script writes its result to `/var/lib/patchsight/root-read.txt` (`root:zabbix`,
mode 0640). The group must be a dedicated agent group: the primary group of the user `zabbix`, named `zabbix`, with no
other account in it. Else the script fails and the folders stay "not scanned". The agent only reads this file. There is no sudo rule, so it also works when the agent unit has
`NoNewPrivileges=yes`. It needs systemd (not Alpine). The script has these limits:

- It takes no argument and no environment value. It reads the list of folders from the file
  `/etc/patchsight/root-read.paths`. That file and its folder must belong to root and must not be writable by
  other users. If not, the script stops.
- It lists a folder only when no user other than `root` can swap a part of its path: every folder above it must belong
  to `root` and must not be writable by group or others (a sticky folder like `/tmp` is fine when the entry below it
  belongs to `root`). A folder below an application user's folder (for example `/srv/app/data` when `/srv/app` belongs
  to `app`) is not listed and stays "not scanned".
- It only lists the entries directly below each listed folder (`find`, no `-exec`, no `-delete`). It never reads
  the content of a file. It writes its result file, first to a temporary file that it then renames over the old one, and
  the run state (below). The last line of the result is `#pw-v1 root-read-end`.
- The run state `/run/patchsight-root-read/state` says which run is the last one and how it ended. The agent takes a
  result only from the last run: a run that failed, was killed or could not write its result leaves no usable old
  success. While a run works (at most 2 minutes) the result of the run before still counts.
- A bad line in the list stops the script (a relative path, a `..` part, a symlink, a character outside letters, digits and
  `. _ + / @ -`). It handles at most 50 folders and 2000 entries, and stops at about 60 seconds (the limit is checked before each folder, and one folder may take up to 15 seconds). On any error it replaces
  the result with a failure marker and the reason.
- It refuses a result folder `/var/lib/patchsight` with an ACL (a default ACL would let other accounts read the
  result). Remove it with `setfacl -b -k /var/lib/patchsight`.
- The service is sandboxed: capabilities `CAP_DAC_READ_SEARCH` and `CAP_CHOWN` only, `NoNewPrivileges`,
  `ProtectSystem=strict` with `/var/lib/patchsight` as the one writable folder, no network.
- The script `pw-unmanaged-files.sh` reads the result only when the file `/etc/patchsight/root-helper.enabled` exists.
  A switch file that exists and cannot be read counts as a failed helper, not as "off". It takes the result only when
  the file belongs to root, is not writable by group or others, has the right header and end line, is from the last run
  and that run started at most 1 hour of uptime ago. Else the folders stay "not scanned".
- A folder is treated as empty only when the result says so, the folder had not changed for 2 seconds before the run
  started, and it still has the same device, inode and change time. A folder that is not in the result, or changed since, stays "not scanned" until the next run.
- While the helper is on and has no usable result, PatchSight marks the list of unmanaged files as incomplete.

**Known limits.**

- The service runs once at every boot, before the Zabbix agent starts (`Before=zabbix-agent2.service`; it is enabled
  by the installer), so the agent finds a run state at its first collection. If that run fails, the host shows a
  failed helper until the next timer run (15 minutes after boot). The boot run can delay the agent start by the run time (up to about a minute).
- Only the four folders the agent scans for unmanaged software count: `/opt`, `/srv`, `/var/www` and `/var/opt`. Another
  folder in `root-read.paths` is listed and given to the group `zabbix`, but has no effect on coverage. Add no other folder.
- The helper needs `setpriv` (util-linux 2.24 or newer) and systemd as the init system. RHEL/CentOS 7 has no `setpriv`: the
  installer refuses the helper there (see "Upgrade from the sudo version").
- A folder that changed in the last 2 seconds before a run is not claimed as empty (the file system clock is coarse):
  it stays "not scanned" until the next run.
- A listed folder that is a symlink, or is reached through one, is not listed by the helper. A scanned folder that is a
  symlink (for example `/var/www`) shows as "not scanned"; add its target to your own checks. The helper checks for
  symlinks before it lists a folder, not during the listing: add no folder to the list whose parent folders another
  user can change.
- A confirmed program stays open while a list that covers it is incomplete (or a host of a confirmation for all hosts
  delivers no list). Programs in home folders and temporary folders that the agent cannot read are not reported as
  unreadable (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).

**Security trade-off.** The helper gives the user `zabbix` a read-only view of folder listings as root. An
attacker who controls the user `zabbix` can then see which entries exist in the listed folders (the names, and
whether a directory is empty). The attacker can not read file content, can not write, can not start the script as
root, and can not choose which folders are listed, if the list file is root-owned. The risk grows with each folder
you add to the list. It also grows if you make the script or its folder writable by others. In that case a user who
can write there gets root. Keep `/usr/local/lib/patchsight` root-owned (the install steps above do this). Add only
folders that hold software, never `/` or `/etc`. If you do not accept this trade-off, leave the helper off. The paths
then stay "not scanned" and you check them by hand.

**Passive agent port.** The helper is refused on a host where `Server=` lets local users connect to the agent (they
could read what the agent user can read). Use `--active-only` (playbook: `pw_active_only=true`), remove the local entries
from `Server=`, or accept it with `--allow-local-passive` (playbook: `pw_docker_proxy_local_passive=true`).

**Switch it on.**

- Playbook: `-e pw_root_helper=true`.
- Install script: `sh install.sh --server <server> --root-helper`.
- By hand, as root: copy `lab/agent/pw-root-read.service` and `lab/agent/pw-root-read.timer` to
  `/etc/systemd/system/` (the scripts must be in `/usr/local/lib/patchsight/`). Write the folders (one per line, for example `/opt`, `/srv`, `/var/www`, `/var/opt`) into
  `/etc/patchsight/root-read.paths` with mode 0644. Create the empty file `/etc/patchsight/root-helper.enabled`. Then
  run `systemctl daemon-reload`, `systemctl enable --now pw-root-read.timer` and `systemctl start pw-root-read.service`.

Playbook and install script check the result as the user `zabbix` under `NoNewPrivileges` and fail when it does not work.

**SELinux (RHEL family and others in enforcing mode).** That check does not run in the SELinux domain of the agent, so
it cannot show that `zabbix-agent2` may read the file. Check it after the install. The value of the item in Zabbix is
compressed (`#pw-gz1`), so do not search it there. Wait for the next refresh of PatchSight, then check: `patchsight
doctor`, line `root-helper`, does not name the host and counts it, and the host page in PatchSight shows no root helper
reason. `ausearch -m avc -ts recent` must show no denial for the agent. PatchSight ships no SELinux policy and changes
no file label. A denial shows as `missing` or `failed` in `patchsight doctor`.

**Hosts without systemd** (for example Alpine with OpenRC) have no helper. An upgrade switches an old sudo helper off:
it deletes the switch file and the folders show as "not scanned".

**Upgrade from the sudo version.** A host with the switch file gets the timer on the next run of the playbook or of
`install.sh`. Both delete `/etc/sudoers.d/patchsight-root-read`. Before they change anything they check what the helper
needs, and they refuse the whole run (nothing is changed, the old scripts and the old sudo rule stay) when:
the upstream default `Server=127.0.0.1` (or another local address, also in an included file) is still set and you
gave neither `--active-only` / `pw_active_only=true`, nor `--allow-local-passive` / `pw_docker_proxy_local_passive=true`; `setpriv`
is missing (install `util-linux`, or switch the helper off with `--no-root-helper` / `pw_root_helper=false`). On a host where
systemd is not the init system (some containers, Alpine) the upgrade switches the helper off with a warning instead (see above).
Pick the way out first, then run again. Update the PatchSight server first: an older server
counts the new `@root-helper` line as a bad line.

**Switch it off.** Run the playbook with `-e pw_root_helper=false`, or `sh install.sh --server <server> --no-root-helper`.
Both remove the timer, the service, the result file and the switch file. The list `/etc/patchsight/root-read.paths` stays.

**Check.** `patchsight doctor` shows the line `root-helper`. On the host run `systemctl start pw-root-read.service`, then
`setpriv --reuid=zabbix --regid=zabbix --init-groups --no-new-privs /usr/local/lib/patchsight/pw-unmanaged-files.sh`.
The second line must start with `@root-helper ok`. Look for `@unreadable` lines.

### 2.2 Read-only API user and token

PatchSight calls exactly three API methods: `host.get`, `item.get` and `history.get`.
The API is the web interface that programs use. A token is a secret key that proves who the caller is.

The command `patchsight setup-zabbix` does sections 2.2 and 2.3 and steps 1 and 2 of section 2.1 in one run.
It uses the API of Zabbix 7.0 or 8.0. It needs a one-time admin token and the status password.

1. In Zabbix, make a temporary API token for a user with the Super admin role.
   Save it to a file in a private folder, and delete the folder and the token after the run.
   Set `umask 077` and make the folder before you write a secret. Then each file is private from the first byte.
   Do not write a secret to a fixed name in `/tmp` and use `chmod` afterwards: another local user can open the file before the `chmod`.

       umask 077
       PW_SETUP_DIR=$(mktemp -d)
       printf '%s' 'PASTE-THE-ADMIN-TOKEN-HERE' > "$PW_SETUP_DIR/zabbix_admin_token"

2. Make the status password file (clear text) in the same shell. Section 4 explains the password. Use the same value there:

       openssl rand -hex 24 | tr -d '\n' > "$PW_SETUP_DIR/status_password"

3. Run the command. Add `-dry-run` first: it prints the planned API calls and changes nothing.
   The command reads the template files from `lab/zabbix/` of the checkout that holds the binary (`bin/patchsight` after `make build`).
   It does not use the files in the working directory. With a binary in another place, give the files with `-inventory-template` and `-status-template`.
   If a file is not found, the command stops with an error that names the folders it examined. The summary shows the file that it imported.
   Replace the values in `< >`:

       patchsight setup-zabbix \
         -url https://<zabbix host>/api_jsonrpc.php \
         -admin-token-file "$PW_SETUP_DIR/zabbix_admin_token" \
         -host-group "<host group 1>,<host group 2>" \
         -patchsight-url https://<patchsight host> \
         -status-password-file "$PW_SETUP_DIR/status_password" \
         -token-out secrets/zabbix_token

   After the run, delete the folder (`rm -r "$PW_SETUP_DIR"`) and the admin token in Zabbix.

The command does these things. It finds each object by name, so you can run it again. A second run changes nothing.

- It imports the two templates, unless they exist. The flag `-update-templates` imports them again.
  On a Zabbix 7.0 server it changes the format line of the file from 8.0 to 7.0 first.
- It makes the role "PatchSight read-only" (API allow list with exactly the three methods; every action and module denied; Zabbix demands one UI element, so only the dashboard stays allowed, and the user group switches the frontend off),
  the user group "PatchSight read-only" (read permission on your host groups), the user `patchsight-ro` and one API token.
  The group switches the web interface off for the user, so the user has no password.
- It writes the token to `-token-out` (mode 0640). It never prints a token or a password.
  Zabbix shows a token only once. If the token exists and the file is lost, add `-rotate-token` to make a new token.
- It links the inventory template to every host in the host groups. Add `-no-template-link` to skip this.
- It makes the host `patchsight-app` (a host cannot have the name of a template, so not `PatchSight`) with the status template and the four macros of section 2.3.
  An existing secret macro stays as it is. Add `-update-password` to write it again.

A host group that does not exist is an error, and nothing changes. An admin token without rights is an error too.
An `http://` Zabbix URL is an error: the Super admin token would go over the network in clear text. Use `https://`.
For a lab only, add `-allow-http` to accept an `http://` URL.
Use `-status-host`, `-status-user`, `-inventory-template` and `-status-template` to change the defaults.

By hand:

1. In Zabbix, create a user role. Switch UI access off. Allow only those three API methods (the API allowlist).
2. Create a user group with read permission on the host groups that PatchSight must see.
   Create a user in that group with the role.
3. Create an API token for that user.
4. Save the token to a file. Section 4 shows where.

### 2.3 Status template

The status template lets Zabbix read the health of PatchSight and raise alerts.
The command in section 2.2 does steps 1 to 3. To do them by hand:

1. In Zabbix, import `lab/zabbix/patchsight-status-template.yaml` (Zabbix 8.0) or
   `lab/zabbix/7.0/patchsight-status-template.yaml` (Zabbix 7.0).
2. Link it to one host that represents PatchSight. A host without agent items is enough. The items are HTTP agent
   items (Zabbix calls a web address itself).
3. On that host, set these macros (Zabbix variables):
   - `{$PW.STATUS.URL}` = `https://patchsight.example.com/api/v1/status`
   - `{$PW.STATUS.USER}` = `pw-status` (default)
   - `{$PW.URL}` = `https://patchsight.example.com` (the web address of PatchSight, used for the host page link in alerts)
   - `{$PW.STATUS.PASSWORD}` as type "Secret text": the password that you create in section 4.
4. Make sure the Zabbix server (or proxy) trusts the certificate of your PatchSight host.
   If a private CA made the certificate, add the root certificate of that CA to the trust store of the Zabbix server
   (the list of certificates that it accepts).

The template delivers triggers (alert rules) for these events:

- findings to patch now (a fix is available and the finding is critical, on the CISA KEV list or has a high EPSS score; priority High),
- critical findings (information only: the count includes findings without a fix),
- failed or stale scans,
- coverage unknown,
- PatchSight health problems: a stale Trivy database, a failing inventory refresh, no data, or a drop in the host count.

## 3. Get the source and run the setup script

The setup script `deploy/init.sh` prepares everything that the stack needs. Section 4 and section 6 describe what it
makes. You can skip the manual steps in sections 3 to 6 when you use the script.

1. Get the source. Replace `<repository url>` with the address of the PatchSight repository.

        git clone <repository url> /opt/patchsight/src
        cd /opt/patchsight/src
        git checkout v0.3.1                        # use a release tag

2. Get your Zabbix API token (section 2.2) and your OIDC client secret (section 5). Have them ready.
3. Run the script as the root user. The script needs `docker` and `openssl`.

        sudo sh deploy/init.sh

   The script asks for these values:
   - the public DNS name of PatchSight,
   - the Zabbix address,
   - the OIDC issuer address and the client ID,
   - how you get certificates: `letsencrypt` (default), `acme` (your own ACME CA) or `proxy` (your own reverse proxy),
   - the feature profile: `recommended` (default) or `minimal`,
   - the base folder (default `/opt/patchsight`),
   - the Zabbix token and the OIDC client secret. The script does not show what you type.

   The script does these things:
   - It makes the folders with the correct modes.
   - It makes the audit key, the cookie secret and the status password hash.
   - It writes `deploy/.env` and `/opt/patchsight/config.toml` from the templates.
   - It sets the owner and the modes of the secret files (section 4) and tests that user 65532 can read them.
   - It makes one test call to the Zabbix API (`apiinfo.version`, no login) before it writes `config.toml`.
   - It prints the status password **once**. Put it into the Zabbix macro `{$PW.STATUS.PASSWORD}` (section 2.3).
   - It prints the command for the next step.

4. To run the script without questions, give each value as a flag. `sh deploy/init.sh --help` lists all flags.
   Each flag has an environment variable with the prefix `PW_INIT_`.

        sudo sh deploy/init.sh --host patchsight.example.com \
          --zabbix-url https://zabbix.example.com/api_jsonrpc.php \
          --oidc-issuer https://keycloak.example.com/realms/main \
          --zabbix-token-file /root/zabbix.token --oidc-secret-file /root/oidc.secret

   The Zabbix address can be a host name, `host:port` or a full URL, with or without `https://`, with or without a
   trailing `/` or `/api_jsonrpc.php`. The script changes it to `https://host/api_jsonrpc.php`. If the test call
   fails, the script prints the reason and stops before it writes `config.toml`. Fix the address, or use
   `--skip-zabbix-check` (variable `PW_INIT_SKIP_ZABBIX_CHECK=yes`) to skip the test call.
   For an own CA (`--ca-root-file`), the test call uses that CA file.

   More options:
   - `--base-dir DIR` sets the folder for the secrets, the CA file and `config.toml` (default `/opt/patchsight`).
   - `--oidc-client-id ID` sets the OIDC client id (default `patchsight`).
   - `--oidc-public-ca yes|no` tells the script if the OIDC provider has a certificate from a public CA (default `no`).
   - `--acme-url URL` is the ACME directory address of your own CA (`--tls acme`).
   - `--acme-cert-hours N` is the certificate lifetime in hours (`--tls acme`, default 24).
   - `--ca-root-file FILE` is a PEM file with the root certificate of your CA (`--tls acme`).

   The profile decides which feeds the new `config.toml` turns on (`--profile`, variable `PW_INIT_PROFILE`):
   - `recommended` (default) turns on the patch history, the exploit feeds (KEV, EPSS), the vendor verdicts and the
     Arch Linux tracker. Open outbound HTTPS (port 443) from the PatchSight host to `www.cisa.gov`,
     `epss.empiricalsecurity.com`, `security-tracker.debian.org`, `ubuntu.com`, `access.redhat.com`,
     `security.archlinux.org` and `ghcr.io` (Trivy database). The script prints this list at the end.
   - `minimal` leaves these four sections out. The code default for each is off.

   The profile applies to a new `config.toml` only. A file that exists is never changed.

   The app container, the Trivy job and the chat bot trust the system roots of the image plus the CA file of
   `PW_CA_ROOT_FILE` (variable `SSL_CERT_DIR=/etc/ssl/certs:/run/ca` in the compose files). So the Zabbix API check
   works with a certificate from your own CA. No change is needed in the compose files.

   The script is safe to run again. It never overwrites a secret, `deploy/.env` or `config.toml`.
   It prints `kept` for each file that it does not change.
   To change a value, edit the file, or delete the file and run the script again.

5. Check the CA file.
   - The script puts a CA file at `/opt/patchsight/ca/root_ca.crt`.
   - With `letsencrypt` it copies the CA bundle of the host.
   - With `acme` it copies the file that you give with `--ca-root-file`.
   - If your OIDC provider uses a private CA, add the root certificate of that CA to this file.

With the mode `proxy` the bundled Traefik does not run. The script prints a compose command with the extra file
`deploy/compose.byo-proxy.yaml`. Use that command. Section 6.5 shows how to connect your own reverse proxy.

### The image

By default, `deploy/.env` names the release image `ghcr.io/<owner>/patchsight:latest`. `docker compose up` pulls it.
Use `--image` to set a fixed tag, for example `ghcr.io/<owner>/patchsight:0.3.1`. A fixed tag is better for production.
A release tag `vX.Y.Z` publishes the image tags `X.Y.Z` (no `v`) and `latest` (linux/amd64). The `main` branch publishes no image.

To build the image on the host instead, run the script with `--build`. It sets `PW_IMAGE` to `patchsight:local`.
Then run this command once before the first start:

    docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight

The build needs network access only for the Trivy download. The build checks the sha256 fingerprint of the
download. The Go modules are vendored (copied into the repository).

### Or by hand

If you do not use the script, do these steps instead of step 3 to step 5 above.

1. Get the image. Choose option A or option B.
   - **Option A (recommended): build.** `deploy/compose.yaml` names the image `patchsight:local` and has a build
     entry. This command builds it:

         docker compose -f deploy/compose.yaml --env-file deploy/.env build patchsight

     Run this command after you create `deploy/.env` (the step "Prepare the host files" below).
     The build needs network access only for the Trivy download. The build checks the sha256 fingerprint of the
     download. The Go modules are vendored (copied into the repository).
   - **Option B: pull.** A release tag `vX.Y.Z` publishes the image tags `X.Y.Z` (no `v`) and `latest` (linux/amd64). The `main` branch publishes no image.
     Replace `<owner>` with the name of the GitHub account that owns the repository.

         docker pull ghcr.io/<owner>/patchsight:0.3.1

     Then set `PW_IMAGE` in `deploy/.env` to `ghcr.io/<owner>/patchsight:0.3.1`.

   The compose file pulls a registry image when it is not on the host. It never pulls `patchsight:local`. Build that image first.
   If you build, you do not need to change `PW_IMAGE`. Its default is `patchsight:local`.

Then prepare the host files. This table explains each command first.

| Command | Effect |
|---|---|
| `install -d -m 0750 -o root -g 65532 /opt/patchsight/secrets` | Makes the secrets folder. Mode 0750: the owner (root) has full access, group 65532 can read, others have no access. 65532 is the group ID that the containers use. |
| `install -d -m 0755 /opt/patchsight/ca` | Makes the folder for the CA root certificate. |
| `cp deploy/.env.example deploy/.env` | Copies the settings file. Git ignores `deploy/.env`. |
| `cp deploy/patchsight.toml.template /opt/patchsight/config.toml` | Copies the config template. |

Type the commands:

    install -d -m 0750 -o root -g 65532 /opt/patchsight/secrets
    install -d -m 0755 /opt/patchsight/ca
    cp deploy/.env.example deploy/.env
    cp deploy/patchsight.toml.template /opt/patchsight/config.toml

Then edit `deploy/.env`. Section 6 lists every value.

A CA is a certificate authority. If your ACME CA or your OIDC provider uses a private CA, put its root certificate
at the path in `PW_CA_ROOT_FILE`. The file format is PEM (a text file that starts with `-----BEGIN CERTIFICATE-----`).

If both use public CAs, you still need a PEM file at that path. The file must exist. Any valid PEM certificate is
accepted. Set `PW_OIDC_USE_SYSTEM_TRUST=true` in `deploy/.env`.

## 4. Secrets

A secret is a password or key. All secrets are files.
The script `deploy/init.sh` (section 3) makes all of them.
The rest of this section is for a manual install. It shows what the script does.
The containers run as user ID 65532 and group ID 65532. The secret files must be readable by this user and group.
Run `umask 077` before you write a secret file, so that each new file is private from the first byte.
Then give the files to group 65532 (`chown root:65532` and `chmod 0640`). Do not write a secret with the default umask and fix the modes afterwards.
Keep them out of git and out of unencrypted backups.

### Or by hand

Go to the secrets folder first. The commands below write into the current folder.

    cd /opt/patchsight/secrets

`PW_SECRETS_DIR` in `deploy/.env` is the path of this folder. Its default is `/opt/patchsight/secrets`.

| File in `PW_SECRETS_DIR` | Content | How to create |
|---|---|---|
| `zabbix_token` | Zabbix API token of the read-only user | Copy it from Zabbix (section 2.2). |
| `audit_key` | Key of the HMAC chain of the audit log, at least 32 bytes | `openssl rand -hex 32 \| tr -d '\n' > audit_key` |
| `oauth2_client_secret` | Client secret of the OIDC client | Copy it from the client page of your OIDC provider (section 5). |
| `oauth2_cookie_secret` | 16, 24 or 32 bytes for the session cookie | `openssl rand -hex 16 \| tr -d '\n' > oauth2_cookie_secret` |
| `status_htpasswd` | A bcrypt `htpasswd` line for the user `pw-status` | See below. |

To save a token in a file, use this form. Replace the text in quotes with the real token:

    umask 077
    printf '%s' 'PASTE-THE-TOKEN-HERE' > zabbix_token

The audit key cannot be rotated or removed later. If you lose it, PatchSight cannot verify the audit log of the
database. Back it up with the database.

### Status API password

The Zabbix macro needs the clear-text password once. The file needs only the bcrypt hash (a one-way scrambled form).
The command below does these things:

- `openssl rand -hex 24` makes a random password.
- `docker run ... htpasswd -niB pw-status` reads the password and prints one line, `pw-status:<hash>`.
- `--network none` gives the container no network. `--rm` removes the container afterwards.

Type:

    STATUS_PASS="$(openssl rand -hex 24)"
    printf '%s' "$STATUS_PASS" | docker run --rm -i --network none --entrypoint htpasswd httpd:2.4-alpine -niB pw-status \
      > /opt/patchsight/secrets/status_htpasswd
    echo "$STATUS_PASS"      # paste into the Zabbix secret macro, then clear your scrollback
    unset STATUS_PASS

"Clear your scrollback" means: remove the printed password from your terminal window. In many terminals the command
`clear` does this. Close the window if it does not.

Check that the file holds one line: `cat /opt/patchsight/secrets/status_htpasswd`.

Then set the owner and the modes. All containers (oauth2-proxy, patchsight, Traefik) run as user and group 65532.
The folder needs mode 0750 and every file needs mode 0640, owner `root`, group 65532. Without this, oauth2-proxy and
PatchSight stop with "could not read secret file".

    chown root:65532 /opt/patchsight/secrets /opt/patchsight/secrets/*
    chmod 0750 /opt/patchsight/secrets
    chmod 0640 /opt/patchsight/secrets/*

`deploy/init.sh` does this for every secret file, also for files that it kept. Then it starts a small container
as user 65532 and reads each file. If a file is not readable, it stops and prints the fix.

## 5. OIDC client

The OIDC client is the entry for PatchSight in your login server. Create it in the admin UI of your OIDC provider.
The names of the settings differ between providers. The values below are what PatchSight needs.

Quick way for Keycloak: import `deploy/keycloak/patchsight-client.json`.

1. In the admin console choose the realm, then **Clients**, then **Import client**. Select the file.
2. Replace `REPLACE-ME-PW-HOST` in **Valid redirect URIs** with the public name of PatchSight.
3. Open **Credentials** and copy the client secret. The file has no secret.
4. Create the two groups (step 5 below) and add your users.

The file makes a confidential client, standard flow only, PKCE S256, and a group membership mapper for the `groups`
claim with the option "Full group path" off. If you do not use Keycloak, or you want to set it by hand, use these steps:

1. Create a confidential client. This means the client has a secret.
2. Allow only the standard flow (the normal browser login). Turn on PKCE with method S256 (an extra protection for the login code).
3. Set the redirect URI (the address where the provider sends the user after login) to
   `https://patchsight.example.com/oauth2/callback`.
4. Add a group membership mapper. It writes the group names into the `groups` claim.
   Write the names without a path.
5. Create two groups: `patchsight-admin` and `patchsight-viewer`. Add your users to them.
6. Copy the client secret into the file `oauth2_client_secret` (section 4).

Use MFA (a second login step, for example a code from an app) at the provider, at least for the admin group.

The stack configures oauth2-proxy for you. You do not need to change it. It accepts only the two groups.
It limits a login to 8 hours and checks the groups again every 15 minutes.

## 6. Configuration

This section sets the values that make the stack fit your network.
The script `deploy/init.sh` (section 3) fills `deploy/.env` and `config.toml` from your answers.
Read sections 6.1 and 6.2 to change a value later, or when you install by hand.
Sections 6.3 and 6.4 apply in both cases.

### 6.1 The settings file `deploy/.env`

Edit `deploy/.env`. This table gives the meaning of each value and an example.

| Variable | Meaning | Example |
|---|---|---|
| `PW_HOST` | The DNS name of PatchSight. | `patchsight.example.com` |
| `PW_BIND_IP` | The address that the host uses for ports 443 and 80. `0.0.0.0` means all addresses. | `0.0.0.0` |
| `PW_BYO_BIND_IP` | Only with `compose.byo-proxy.yaml` (section 6.5). The address for the UI port. | `127.0.0.1` |
| `PW_BYO_UI_PORT` | Only with `compose.byo-proxy.yaml`. The port of oauth2-proxy. | `4180` |
| `PW_BYO_STATUS_GID` | Only with `compose.byo-proxy.yaml`. Required. The numeric group ID of your proxy. Only this group can open the status socket. | `990` |
| `PW_BYO_STATUS_SOCK_DIR` | Only with `compose.byo-proxy.yaml`. The host directory of the status socket. | `/opt/patchsight/status-sock` |
| `PW_OIDC_ISSUER` | The issuer address of your OIDC realm. It must equal the `issuer` field at `<issuer>/.well-known/openid-configuration`. | `https://keycloak.example.com/realms/main` |
| `PW_OIDC_CLIENT_ID` | The client ID from section 5. | `patchsight` |
| `PW_ACME_CA_SERVER` | The ACME directory address of your CA. | `https://ca.example.com/acme/acme/directory` |
| `PW_ACME_CERT_HOURS` | The lifetime of the certificates in hours. Traefik plans the renewal from it. | `24` |
| `PW_CA_ROOT_FILE` | The PEM file with the CA root certificate (section 3). | `/opt/patchsight/ca/root_ca.crt` |
| `PW_OIDC_USE_SYSTEM_TRUST` | `true` if your OIDC provider uses a public CA. | `false` |
| `PW_SECRETS_DIR` | The secrets folder (section 4). | `/opt/patchsight/secrets` |
| `PW_CONFIG_FILE` | The config file (section 6.2). | `/opt/patchsight/config.toml` |
| `PW_IMAGE` | The image name (section 3). | `patchsight:local` |
| `PW_EDGE_SUBNET` | The address range of the Docker network for the proxy. It must not overlap your LAN (local network). | `10.77.44.0/24` |
| `PW_BACKEND_SUBNET` | The address range of the Docker network for PatchSight. It must not overlap your LAN. | `10.77.45.0/24` |

The example values are placeholders. Replace each of them.
`deploy/.env.example` ends in `.invalid`. A name that ends in `.invalid` never exists.

### 6.2 The config file `/opt/patchsight/config.toml`

Edit `/opt/patchsight/config.toml` and replace every `REPLACE-ME`. Then check that no `REPLACE-ME` is left:

    grep -n REPLACE-ME /opt/patchsight/config.toml            # must print nothing

The essential keys:

```toml
listen = "unix:/run/pw/web.sock"                # fixed by the compose file: no TCP port
status_listen = "unix:/run/pwstatus/status.sock"
public_url = "https://patchsight.example.com"   # exactly https://<PW_HOST>
admin_group  = "patchsight-admin"
viewer_group = "patchsight-viewer"
db_path = "/data/patchsight.db"
kill_switch_path = "/data/KILL"
audit_key_file = "/run/secrets/audit_key"

[zabbix]
url = "https://zabbix.example.invalid/api_jsonrpc.php"   # replace with your real Zabbix address
token_file = "/run/secrets/zabbix_token"
host_groups = []                                # empty = every host the token can read

[trivy]
enabled = true
cache_dir = "/data/trivy-cache"

[semaphore]
enabled = false                                 # V1: analysis only
```

Do not change `listen` to a TCP address. PatchSight refuses a TCP address at startup, loopback too,
unless you set `allow_tcp_listen = true`. Use that option for a lab only.
The reason: the UI trusts the identity headers of oauth2-proxy, and every local user can connect to a TCP port and set them.
If you update a host install that used a TCP address (for example `127.0.0.1:8080`), PatchSight does not start until you
use a unix socket or set the option.

Notes on the keys:

- Paths that start with `/data` or `/run` are paths **inside the container**.
  For example, `/run/secrets/audit_key` inside the container is the file `/opt/patchsight/secrets/audit_key` on the
  host. The compose file maps one to the other.
- `kill_switch_path` is the path of the kill switch. A [kill switch](GLOSSARY.md#kill-switch) is a file. When it
  exists, PatchSight stops all rollouts. In V1 nothing starts, so it stops nothing. An admin can create the file
  without the UI.
- `public_url` must be exactly `https://` plus your `PW_HOST`.

Unknown keys stop the start. Every key is in [CONFIG.md](CONFIG.md).
The shipped config turns on the patch history (`[history]`), the KEV and EPSS feeds (`[exploit]`) and the vendor verdicts (`[vendor]`).
The code default of these parts is off, so they are off when their section is absent.
The other optional parts are off until you configure them. These are container image scanning (`[images]`),
notifications and the local AI.

### 6.3 Host exposure

Exposure is how easy it is to reach a host from outside. The levels are `internet`, `dmz`, `lan` and `mgmt`.
PatchSight uses it to rank fixes. A person must set it. You must do this step, or the ranking is less precise.

1. Make a file `exposure.toml`. [EXPOSURE.md](EXPOSURE.md) shows the format and how to generate it.
2. Mount it into the container and set `[exposure] file` in `config.toml`.

Without the file every host is "unknown". "Unknown" ranks like `dmz`.

### 6.4 Optional parts

Optional chat notifications and the chat bot have their own override files:
`deploy/compose.notify.yaml` and `deploy/compose.chatbot.yaml`. An override file adds to the main compose file.
To use one, add `-f deploy/compose.notify.yaml` after `-f deploy/compose.yaml` in every compose command.
Rocket.Chat notifications, the bot and multi-tenancy are experimental.

### 6.5 Bring your own proxy

Use this mode when you already run a reverse proxy (nginx, Caddy, HAProxy or your own Traefik).
The bundled Traefik does not run in this mode. Your proxy does the TLS and the routing.

Auth stays the same. oauth2-proxy does the OIDC login. PatchSight trusts the headers of oauth2-proxy.
**Point your proxy at oauth2-proxy. Never point it at PatchSight.** PatchSight has no TCP port. It listens on a
unix socket that only oauth2-proxy and the status bridge can reach. The status bridge has no TCP port.

1. Run `sh deploy/init.sh --tls proxy`. Or add the extra file to every compose command yourself:

        docker compose -f deploy/compose.yaml -f deploy/compose.byo-proxy.yaml --env-file deploy/.env up -d

   This mode needs Docker Compose 2.24 or newer.

2. The extra file publishes one port: the UI port of `oauth2-proxy`. The default bind address is `127.0.0.1`.
   To change it, set `PW_BYO_BIND_IP` and `PW_BYO_UI_PORT` in `deploy/.env`.
   Use another bind address only when your proxy runs on another host. Then protect the port with a firewall.

   The status API has **no TCP port**. The status API has no login, and a local port is no access control:
   any local user or container could read it. The `status-bridge` has no network. It makes a unix socket
   `status.sock` in a host directory. Only the group of your proxy can open it.

   1. Find the numeric group ID of your proxy user (for example `id -g www-data`). Set it as `PW_BYO_STATUS_GID`
      in `deploy/.env`. Set `PW_BYO_STATUS_SOCK_DIR` to the host directory (default `/opt/patchsight/status-sock`).
   2. Make the directory once. Use mode `0750`. The bridge user (65532) owns it, and the group of your proxy
      can enter it:

          install -d -o 65532 -g <gid> -m 0750 /opt/patchsight/status-sock

   3. Add the proxy user to that group. The socket has mode `0660` and the same group.

   | Service | Where it listens | What your proxy sends to it |
   |---|---|---|
   | `oauth2-proxy` | `127.0.0.1:4180` | Everything, except the status path. |
   | `status-bridge` | `<PW_BYO_STATUS_SOCK_DIR>/status.sock` | Only `GET /api/v1/status`, after Basic Auth. |

3. Configure your proxy with these rules:
   - Send `GET /api/v1/status` to the status socket. Require HTTP Basic Auth. Use the user `pw-status` and the
     password hash from `status_htpasswd` (section 4). The status socket has **no login of its own**.
     Your proxy must support a unix socket as upstream (nginx, Caddy and HAProxy do).
   - Send all other requests to the UI port.
   - Keep the `Host` header. PatchSight checks the `Origin` of every form against `public_url` in `config.toml`.
   - Set `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`.
     oauth2-proxy ignores them (`--reverse-proxy=false`), so a client cannot fake them. They help your own logs.
   - Use TLS. The login cookie has the `Secure` flag. Redirect port 80 to port 443.
   - You do not need websocket settings. PatchSight does not use websockets.
   - Set `PW_HOST` to the public name. oauth2-proxy builds the redirect address `https://<PW_HOST>/oauth2/callback` from it.
     Register this address in the OIDC client (section 5).

4. Use an example file. Replace the name `patchsight.example.com` in it.
   - nginx: `deploy/byo-proxy/nginx.conf`
   - Caddy: `deploy/byo-proxy/Caddyfile`

   Both files use the socket path `/opt/patchsight/status-sock/status.sock`. Change it if you chose another directory.
   Test it: a request to `/` must redirect to the OIDC login. `GET /api/v1/status` without a password must return 401.
   A `POST` to the status path must return 403.

5. Check that only your proxy can reach the UI port and the socket. Run `docker ps --format '{{.Names}} {{.Ports}}'`.
   Only `oauth2-proxy` may show a port. The bind address must be the one that you chose.
   Run `ls -ld` on the socket directory and the socket. The group must be `PW_BYO_STATUS_GID`, and others must have no access.

For HAProxy or another proxy, copy the rules in step 3. They are the same as in `deploy/traefik-dynamic.yaml`.

## 7. Start

Type the command in `/opt/patchsight/src`. If you built the image (`--build`), run the build command from section 3 first.

    docker compose -f deploy/compose.yaml --env-file deploy/.env up -d

This one command does all of these things:

- It pulls the image, if `PW_IMAGE` names a registry image and the image is not on the host.
- It gives the volumes to the container user.
- It loads the Trivy database when the data volume has none (the job `trivy-db-init`). The first download is large
  (the vulnerability database and the Java database, about 1 GB). Wait until the job ends.
- It starts PatchSight, oauth2-proxy and Traefik. (With your own proxy, Traefik does not start. See section 6.5.)

If the download fails, the stack still starts. The UI shows a banner that the database is missing.
The log of the job shows the reason. Fix the network, then run the manual refresh below.
The job does nothing when a database exists. PatchSight itself never downloads a database. The scans stay offline.

List all containers, also stopped ones (`ps -a`). `volume-init` and `trivy-db-init` exit with code 0. This is normal.

    docker compose -f deploy/compose.yaml --env-file deploy/.env ps -a

### Refresh the Trivy database

The database gets old. Run the refresh job by hand, or every 6 hours:

    docker compose -f deploy/compose.yaml --env-file deploy/.env run --rm trivy-db

The job runs `patchsight trivy-db-refresh`. It does these things:

- It downloads the database into a temporary folder.
- It checks the database.
- It swaps the database in as one step (atomically), so a scan never sees a half-written database.
- It also refreshes the Java database (the list of known holes in Java libraries).

Behind a mirror, pass `-java-db-repository` and `-- --db-repository`. The comments in `deploy/compose.yaml` show how.
Use the same arguments in the service `trivy-db-init` if the first start also needs the mirror.

Set up the 6 hour run like any systemd timer: write a `.service` file with the command and a `.timer` file with
`OnCalendar=*-*-* 00/6:00:00`.
The UI warns when the database is older than 48 hours.

### Or by hand: check the compose file first

Exit code 0 means that the files are consistent. Check with `echo $?`.

    docker compose -f deploy/compose.yaml --env-file deploy/.env config --quiet

## 8. First login

1. Open `https://patchsight.example.com/`. You go to your OIDC provider.
2. Log in as a member of the group `patchsight-viewer` or `patchsight-admin`.
   To become a member, ask the admin of your OIDC provider to add you to the group.
   A user in neither group gets HTTP status 403 (not allowed).
3. Wait one poll interval. It is the time between two inventory reads from Zabbix. The default is 5 minutes.
   Then the hosts appear.
4. After the first scan, the page `/vulns` lists findings. A finding is one CVE on one package on one host.

### Check the install: patchsight doctor

After the first start, run the doctor. It tells you if the install works and what to do next.

    docker compose -f deploy/compose.yaml --env-file deploy/.env exec patchsight /patchsight doctor

The doctor prints one line for each check. Each line starts with OK, WARN or FAIL, then the fact.
A WARN or FAIL line also names the next step and the section of this guide that explains it.

The doctor makes these checks:

- The config file loads.
- The database opens (read-only). The line shows the migration level.
- The Zabbix API answers and the token can read hosts.
- Zabbix shows hosts in scope (`host_groups`, `exclude_host_groups`), and some of them sent a package inventory. The line shows the time of the newest inventory.
- A scan finished. In the first minutes after the first start, a WARN here is normal.
- The Trivy database exists. A WARN means that it is older than 12 hours.
- The status listener is set.
- The cryptography inventory (when on): a host that runs but has no usable result is a WARN. Hosts that are offline or excluded are listed, but give no WARN.
- The exploit, vendor and firmware feeds (when on): the last fetch worked and is not older than 2 times `refresh`. A WARN names the host to open for egress. See RUNBOOK.md, section 14.1.
- The Arch Linux feed (when on): the last fetch worked and is not older than 2 times `refresh`.
- The age of the language inventory per host (`lang-inventory`): a WARN names the hosts with a list older than 24 hours or without a current list.
- The root helper (`root-helper`), as the agent sees it: a WARN names the hosts that have it switched on but get no usable result, with the reason. A report older than 24 hours counts as not working.
- The weekly check of the derived tables (`consistency`): the doctor shows the result of the last weekly aggregates check.
- The optional parts (LLM, chat, mail) are configured or not. The LLM line is a WARN when the stored precondition extraction shows a recent error. See RUNBOOK.md, section 14.1. The doctor sends no message and makes no LLM call.

The exit code is 0 when all checks are OK, 1 when there is a WARN, and 2 when there is a FAIL.
Add `-json` for machine output. Use `-config FILE` to read another config file. Use `-timeout D` to change the time limit of each check (default 15s). The doctor writes nothing to the database or to Zabbix.
It never prints a secret. It prints only "token set".

## 9. Health and status endpoints

PatchSight has no separate health endpoint. The status API is also the liveness check (a check that PatchSight runs).
These two commands test it. The second command asks for the password. Type the password that you made in section 4.

    curl -sS -o /dev/null -w '%{http_code}\n' https://patchsight.example.com/api/v1/status                 # 401
    curl -sS -u pw-status https://patchsight.example.com/api/v1/status                                      # 200, {"version":1,...}

The first command prints only the HTTP status code. Expect 401 (not logged in). The second command logs in with
user `pw-status`. Expect a JSON text that starts with `{"version":1`.

- `GET /api/v1/status` returns numbers and states per host. It contains no CVE IDs, package names or links.
  It has no authentication of its own. The proxy enforces Basic Auth. Zabbix pulls it and raises the health triggers.
- `GET /api/v1/status/tenant/<id>` serves one tenant (multi-tenancy, experimental). It needs its own credentials at the proxy.
- Read the container logs: `docker compose -f deploy/compose.yaml --env-file deploy/.env logs patchsight`.
  Look for these things:
  - You see `status api listening`.
  - You do not see `inventory refresh failed`.
  - You do not see `AUDIT LOG VERIFICATION FAILED`.
  - After you load the database, you do not see `trivy DB missing`.
- Only the proxy publishes ports. Check this: `docker ps --format '{{.Names}} {{.Ports}}'`.
  Only the proxy container may show ports.

The full post-install checklist is in [RUNBOOK.md](RUNBOOK.md), section 14.

## 10. Upgrade

Updates are manual. Read the [changelog](../CHANGELOG.md) first.

Update the server first and the agent scripts second. An older server rejects new lines of the agent items.

1. Back up (section 11). Note the running image tag.
2. Check out the new release tag. Then build the image or pull `ghcr.io/<owner>/patchsight:X.Y.Z`.
3. Set `PW_IMAGE` in `deploy/.env` to the new tag. Run `docker compose ... up -d` (with the same `-f` and `--env-file` options as above).
4. Check the logs and the status endpoint.

Database migrations only go forward. A migration is a script that changes the database layout.
PatchSight does not support an older program on a migrated database.
To roll back, restore the backup from step 1 together with the old image.

The other images in the stack are pinned in `deploy/compose.yaml`. Pinned means that each image has a fixed version.
Change them only on purpose. Then test the login and the status pull again.

## 11. Backup

You must back up this state:

- the data volume (the SQLite database and the kill-switch file),
- `/opt/patchsight/config.toml`,
- `deploy/.env`,
- the secrets folder (above all `audit_key`),
- the CA file.

You do not need a backup of these:

- The Trivy database in the data volume. You can download it again.
- The ACME volume.

### Offline backup

An offline backup stops PatchSight for a few seconds. It makes the database file complete, because the WAL
(the write-ahead log, a side file of recent changes) is merged into it.

1. Stop PatchSight.

        docker compose -f deploy/compose.yaml --env-file deploy/.env stop patchsight

2. Copy the data volume into an archive. `<project>` is the compose project name. Find it with `docker volume ls`.
   The volume name ends in `_pw-data`. The command mounts the volume read-only (`:ro`) in a small `busybox`
   container, and `tar` writes a compressed archive to `/opt/patchsight/backup`.

        docker run --rm -v <project>_pw-data:/data:ro -v /opt/patchsight/backup:/backup busybox:1.38.0 \
          tar -C /data --exclude=./trivy-cache -czf /backup/pw-data-$(date +%Y%m%d-%H%M).tgz .

3. Start PatchSight again. Do this even if step 2 failed.

        docker compose -f deploy/compose.yaml --env-file deploy/.env start patchsight

4. Encrypt the archive and copy it off the host. For example, use `age` (see "Rules for every backup" below):

        age -r <public key> -o /opt/patchsight/backup/pw-data.tgz.age /opt/patchsight/backup/pw-data-<date>.tgz

### Online backup (no stop)

Take a consistent copy of each database with the backup function of SQLite. `<volume path>` is the folder of the
Docker volume. Find it with `docker volume inspect <project>_pw-data` (field `Mountpoint`).
Run the command as a user that may read the volume.

    sqlite3 <volume path>/patchsight.db ".backup /backup/patchsight.db"

Then archive that copy together with the config, `.env`, secrets and CA file.
Do not copy a live `.db` file with `tar` or `cp`. Without its `-wal` file the copy can be inconsistent.

### Rules for every backup

- Run it nightly.
- Keep at least 14 days.
- Encrypt to a key that is not stored on the host. For example, use `age` with the private key kept elsewhere.
- Test a restore regularly:
  1. Decrypt into a scratch directory (an empty temporary folder).
  2. Run `sqlite3 <restored db> "PRAGMA integrity_check"`. Expect the answer `ok`.

A restored database needs the `audit_key` that was in use when it was written.
The restore procedure is in [RUNBOOK.md](RUNBOOK.md), section 12.

## Migrating from patchwarden

PatchSight was called "patchwarden" before. This section is for you only if you ran it under the old name.
Do not just replace the files. The compose project, volumes, Zabbix keys, groups and config path carry the old name.
PatchSight does not fall back to the old names. It does not read the old Zabbix keys.
The steps are in [RUNBOOK.md](RUNBOOK.md), section 18.
