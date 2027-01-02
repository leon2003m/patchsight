# Zabbix item keys, formats and status API (v1)

This page is the full reference for the data between Zabbix and PatchSight. It has three parts: what each host sends to
Zabbix, what PatchSight reads from Zabbix, and what Zabbix reads back from the status API. Read it if you set up Zabbix
for PatchSight, or if you must explain why a host shows as "not covered".

Why this matters: PatchSight only knows what Zabbix tells it. Bad or missing data must never look like a clean host.
So PatchSight checks every value strictly and marks a host "unknown" when it is not sure.

Terms used on this page (full list: [GLOSSARY.md](GLOSSARY.md)):

| Term | Meaning here |
|---|---|
| host | A Linux computer that Zabbix watches. PatchSight checks it for known security holes. |
| item | One piece of data that Zabbix collects from a host. Each item has a name, called its **key**. |
| value | The text that an item holds at one point in time. |
| [Zabbix Agent 2](GLOSSARY.md#zabbix-agent-2) | The small program on a host that collects items and sends them to Zabbix. |
| [UserParameter](GLOSSARY.md#userparameter) | A line in the agent configuration that connects an item key to a shell command. |
| [Trivy](GLOSSARY.md#trivy) | The scanner that PatchSight uses to match package lists against known security holes. |
| [CVE](GLOSSARY.md#cve) | The public ID of one known security hole, for example `CVE-2026-12345`. |
| [finding](GLOSSARY.md#finding) | One CVE that affects one package on one host. |
| [not covered](GLOSSARY.md#not-covered) | PatchSight could not check something. This is **not** the same as "clean". |
| [tenant](GLOSSARY.md#tenant) | A group of hosts that belongs to one customer or team. |

All inventory values arrive as Zabbix items of type Text from Zabbix Agent 2. PatchSight reads them read-only through
the Zabbix API (`item.get` and `history.get`). The content is **untrusted data**. PatchSight does these things with it:

- It parses the value strictly.
- It enforces size limits.
- It drops invalid lines and counts them.
- It never runs anything from a value.

## Set it up (copy and paste)

Why: each step below puts one piece in place. Do the steps in this order. The lab files named here are in the
PatchSight repository. The full install guide is in [RUNBOOK.md](RUNBOOK.md), section 9.

### Step 1. Put the agent scripts on each host

The agent side is in the repository folder `lab/agent/`. Copy it to each host that PatchSight must check. Run these
commands as root on the host:

```sh
install -d -m 0755 -o root -g root /usr/local/lib/patchsight
install -m 0755 -o root -g root lab/agent/pw-*.sh /usr/local/lib/patchsight/
install -m 0644 -o root -g root lab/agent/patchsight.conf /etc/zabbix/zabbix_agent2.d/patchsight.conf
```

The scripts must belong to root, and no other user may write to them. `pw-virt-container.sh` must sit next to
`pw-reboot-required.sh`.

### Step 2. Check the UserParameter lines

The file `/etc/zabbix/zabbix_agent2.d/patchsight.conf` holds one `UserParameter` line per item. These are the main lines:

```
UserParameter=patchsight.dpkg,/usr/local/lib/patchsight/pw-compress.sh pw-dpkg.sh
UserParameter=patchsight.apt.upgradable,/usr/local/lib/patchsight/pw-compress.sh pw-apt-upgradable.sh
UserParameter=patchsight.rpm,/usr/local/lib/patchsight/pw-compress.sh pw-rpm.sh
UserParameter=patchsight.rpm.updates,/usr/local/lib/patchsight/pw-compress.sh pw-rpm-updates.sh
UserParameter=patchsight.rpm.origin,/usr/local/lib/patchsight/pw-compress.sh pw-rpm-origin.sh
UserParameter=patchsight.reboot.required,/usr/local/lib/patchsight/pw-reboot-required.sh
UserParameter=patchsight.virt.container,/usr/local/lib/patchsight/pw-virt-container.sh
UserParameter=patchsight.virt.machine,/usr/local/lib/patchsight/pw-virt-machine.sh
UserParameter=patchsight.docker.containers,/usr/local/lib/patchsight/pw-compress.sh pw-docker-containers.sh
UserParameter=patchsight.dpkg.origin,/usr/local/lib/patchsight/pw-compress.sh pw-dpkg-origin.sh
UserParameter=patchsight.unmanaged.files,/usr/local/lib/patchsight/pw-compress.sh pw-unmanaged-files.sh
UserParameter=patchsight.unmanaged.procs,/usr/local/lib/patchsight/pw-compress.sh pw-unmanaged-procs.sh
UserParameter=patchsight.lang,/usr/local/lib/patchsight/pw-compress.sh pw-lang.sh
UserParameter=patchsight.pacman,/usr/local/lib/patchsight/pw-compress.sh pw-pacman.sh
UserParameter=patchsight.pacman.upgradable,/usr/local/lib/patchsight/pw-compress.sh pw-pacman-upgradable.sh
UserParameter=patchsight.apk,/usr/local/lib/patchsight/pw-compress.sh pw-apk.sh
UserParameter=patchsight.apk.upgradable,/usr/local/lib/patchsight/pw-compress.sh pw-apk-upgradable.sh
```

The two `pacman` lines are for Arch Linux hosts. The `dpkg` and `rpm` scripts print `@absent` on an Arch Linux host. The
`pacman` scripts print `@absent` on a host without `pacman`. That is normal: the template links all items to all hosts, and PatchSight reads
only the items that fit the OS of the host (dpkg, rpm, pacman or apk; see "Arch Linux hosts" and "Alpine Linux hosts" below). `patchsight.pacman.upgradable` needs the package `pacman-contrib` on
the host. The two `apk` lines are for Alpine Linux hosts (the scripts need `bash`: `apk add bash`).

Also set these lines in `/etc/zabbix/zabbix_agent2.conf`:

```
ServerActive=zabbix.example.invalid
Hostname=web1
Timeout=30
```

- `ServerActive` is your Zabbix server or proxy. Do **not** add a `Server=` line.
- `Hostname` must be the host name in Zabbix.
- Do not keep the old file `patchwarden.conf` next to the new file. Both define keys, and a key defined twice stops the
  agent.

### Step 3. Turn on the nightly job for Python, npm, composer, Cargo, Go and Maven packages

Why: package folders in home directories are not readable for the `zabbix` user. A nightly job that runs as root reads
them and writes one file. The item `patchsight.lang` only reads that file.

```sh
install -m 0644 lab/agent/pw-lang-scan.service lab/agent/pw-lang-scan.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pw-lang-scan.timer
systemctl restart zabbix-agent2
```

The timer runs the job every night at 23:00 and 03:00, with a random delay of up to one hour that is fixed per host. Zabbix reads the result file every
hour. Both facts are normal: the file is new twice per night, and Zabbix reads it once per hour. On systemd older than 247 (EL8),
`FixedRandomDelay` is ignored and the delay changes daily; the two runs still keep the list under 24 hours.

### Step 3b. Turn on the daily cryptography scan (optional)

Why: the cryptography inventory (see [CRYPTO-EXPOSURE.md](CRYPTO-EXPOSURE.md)) needs the data from the host itself. The job
reads the SSH server settings and tests the TLS ports of the host with the openssl of the host. It needs root for
`sshd -T`, the SSH host keys and `/etc/letsencrypt`. The item `patchsight.crypto.host` only reads the result file.

```sh
install -m 0644 lab/agent/pw-crypto-scan.service lab/agent/pw-crypto-scan.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pw-crypto-scan.timer
systemctl restart zabbix-agent2
```

Or run `install.sh --crypto-scan` (Ansible: `pw_crypto_scan=true`). The timer runs the job every day at 02:00 with a random
delay of up to two hours. The host needs `openssl`. For SSH it also needs `sshd` and `ssh-keygen`. Without them,
that part is reported as not covered, never as clean.

### Step 3c. Turn on the daily firmware scan (optional)

Why: the firmware inventory (see [FIRMWARE.md](FIRMWARE.md)) needs the firmware versions from the host itself. The job
reads the BIOS/UEFI version, the BMC version, NIC and disk firmware and the devices of fwupd. It needs root for
`ipmitool`, `smartctl -i` and `dmidecode`. The item `patchsight.firmware` only reads the result file. With `[firmware] match_cves = true` PatchSight uses the vendor, model and version of each component to find CVEs by CPE ([FIRMWARE.md](FIRMWARE.md), "Matching to CVEs"). The item and the agent scripts do not change for this.

```sh
install -m 0644 lab/agent/pw-firmware-scan.service lab/agent/pw-firmware-scan.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pw-firmware-scan.timer
systemctl restart zabbix-agent2
```

Or run `install.sh --firmware-scan` (Ansible: `pw_firmware_scan=true`). The timer runs the job every day at 03:00 with a
random delay of up to two hours. A virtual machine reports only its type. A tool that is not installed (`ipmitool`,
`ethtool`, `smartctl`, `fwupdmgr`, `jq` for fwupd) is listed in `errors`, and that part is then not covered.

### Step 4. Import the Zabbix templates and link them

1. In Zabbix, import `lab/zabbix/patchsight-template.yaml` (template `PatchSight`). Use `lab/zabbix/7.0/patchsight-template.yaml` on Zabbix 7.0. Hosts with a Zabbix agent 6 or 7 need the 7.0 file when the server is 7.0.
2. Link the template `PatchSight` to every host that PatchSight must check.
3. Import `lab/zabbix/patchsight-status-template.yaml` (template `PatchSight status`). Use `lab/zabbix/7.0/patchsight-status-template.yaml` on Zabbix 7.0.
4. Link the template `PatchSight status` to **one** host that stands for PatchSight itself.
5. Set the macros on that one host (see Step 6).

### Step 5. Tell PatchSight how to read Zabbix

Put this block in the PatchSight configuration file. The token file holds a read-only Zabbix API token.

```toml
[zabbix]
url = "https://zabbix.example.invalid/api_jsonrpc.php"
token_file = "/run/secrets/zabbix_token"
poll_interval = "5m"
host_groups = []
```

PatchSight sends the token as `Authorization: Bearer`. All keys are in [CONFIG.md](CONFIG.md).

Add these optional blocks for container images, and for applications that Trivy does not know (for example GLPI, a PHP
application):

```toml
[images]
registries = ["registry.example.invalid"]

[advisories]
enabled = true
interval = "6h"

[[advisories.app]]
name = "glpi/glpi"
repo = "glpi-project/glpi"
```

- `[images] registries` is the allowlist for the container scan. An empty list turns the container scan off.
- `[[advisories.app]]` links one application name to its GitHub repository (`owner/name`).
- More keys are in [CONFIG.md](CONFIG.md), sections `[advisories]` and `[images]`.

### Step 6. Let Zabbix read the PatchSight status

Why: Zabbix can raise an alarm when PatchSight finds critical holes, or when PatchSight itself breaks.

1. Create a password hash for the user `pw-status`. The command asks for a password and prints one line:

   ```sh
   htpasswd -nB pw-status
   ```

2. Put that line into the file that Traefik reads as `status_htpasswd`. In the example deployment, this is
   `secrets/status_htpasswd`.
3. Set the status listener in the PatchSight configuration:

   ```toml
   status_listen = "unix:/run/pwstatus/status.sock"
   ```

4. On the Zabbix host that has the template `PatchSight status`, set these macros:

   | Macro | Value |
   |---|---|
   | `{$PW.STATUS.URL}` | `https://<PatchSight host name>/api/v1/status` |
   | `{$PW.STATUS.USER}` | `pw-status` |
   | `{$PW.STATUS.PASSWORD}` | the password from step 1 (type: secret text) |

5. Test the endpoint from any computer that may reach it:

   ```sh
   curl -u pw-status https://<PatchSight host name>/api/v1/status
   ```

   The answer is JSON that starts with `{"version":1,`.

The Traefik part is in `deploy/traefik-dynamic.yaml` (router `pw-status`, middleware `pw-status-auth`).

## Item keys

Why: every item has one key. This table shows which key carries which data, and how often it updates.

The old `patchwarden.*` names (from before the rename) are not read. See [RUNBOOK.md](RUNBOOK.md), section 18. The lists
`stale_items` and `truncated_items` (see "Limits") name the key that the host uses.

The status API items (`patchsight.status.*` and `patchsight.health[...]`) are in the template `PatchSight status`.

| Key | Source | Interval |
|---|---|---|
| `patchsight.dpkg` | UserParameter, `dpkg-query` | 1h |
| `patchsight.apt.upgradable` | UserParameter, `apt-get -s dist-upgrade` (changes nothing on the system) | 1h |
| `patchsight.rpm` | UserParameter, `rpm -qa` (Red Hat family and SUSE, see "RPM hosts") | 1h |
| `patchsight.rpm.updates` | UserParameter, `dnf repoquery --upgrades` or `zypper list-updates` (cached metadata only, changes nothing) | 1h |
| `patchsight.rpm.origin` | UserParameter, `rpm -qa` vendor tag (additive, see "Coverage") | 1h |
| `patchsight.reboot.required` | UserParameter `pw-reboot-required.sh`, `0` or `1` (file `/var/run/reboot-required` or running kernel outdated, see below) | 10m |
| `patchsight.virt.container` | UserParameter `pw-virt-container.sh`, container type (`lxc`, `docker`, ... or `none`), exit 1 = unknown | 1h |
| `patchsight.virt.machine` | UserParameter `pw-virt-machine.sh`, virtual machine type (`kvm`, `vmware`, ... or `none` = physical), exit 1 = unknown | 1h |
| `patchsight.agent.bundle` | UserParameter `pw-bundle.sh`, fingerprint of the installed agent scripts (see "Agent bundle fingerprint") | 1h |
| `system.sw.os.get` | Built into Zabbix, JSON | 1h |
| `patchsight.docker.containers` | UserParameter `pw-docker-containers.sh`, through the Docker socket proxy or the Docker snapshot file, see below | 10m |
| `patchsight.pacman` | UserParameter, `pacman -Qi` and `pacman -Qm` (Arch Linux only, see "Arch Linux hosts") | 1h |
| `patchsight.pacman.upgradable` | UserParameter, `checkupdates` from `pacman-contrib` (Arch Linux only, changes nothing on the system) | 6h |
| `patchsight.apk` | UserParameter, reads `/lib/apk/db/installed` (Alpine Linux only, see "Alpine Linux hosts") | 1h |
| `patchsight.apk.upgradable` | UserParameter, `apk list -u` from the index of the last `apk update` (Alpine Linux only, changes nothing on the system) | 6h |
| `patchsight.dpkg.origin` | UserParameter, `apt-cache policy` (additive, see "Coverage") | 1h |
| `patchsight.unmanaged.files` | UserParameter, `dpkg-query -S`, `rpm -qf`, `pacman -Qo` or the apk database (additive) | 1h |
| `patchsight.unmanaged.procs` | UserParameter, `/proc` + `dpkg-query -S`, `rpm -qf`, `pacman -Qo` or the apk database (additive) | 1h |
| `patchsight.lang` | UserParameter (`cat` of a file that a root systemd service writes nightly), Python, npm, composer, Cargo, Go and Maven packages | 1h |
| `patchsight.crypto.host` | UserParameter (`cat` of a file that a root systemd service writes daily), cryptography inventory of the host, JSON | 12h |
| `patchsight.firmware` | UserParameter (`cat` of a file that a root systemd service writes daily), firmware inventory of the host, JSON | 12h |
| `patchsight.sandboxed` | UserParameter `pw-sandboxed.sh` (runs as the `zabbix` user), snaps, flatpaks and AppImage files, see "Sandboxed software" | 1h |
| `patchsight.kmod` | UserParameter `pw-kmod.sh` (read-only, no root), kernel modules, DKMS builds and NIC drivers of the host, JSON | 6h |
| `patchsight.git.checkouts` | UserParameter `pw-git-checkouts.sh` (read-only, no root), git checkouts in admin-set directories, see "Git checkouts" | 6h |

"Additive" means that the item adds information. PatchSight works without it, but it then reports "unknown" for that
part.

Zabbix runs `patchsight.lang` every hour. The root job writes the file once per night. You only need to care about the
nightly job. If it stops, the file gets old (see "Python, npm, composer, Cargo, Go and Maven packages", rule "State").

The agent side is in `lab/agent/` (`patchsight.conf` and the `pw-*.sh` scripts). The matching Zabbix template is
`lab/zabbix/patchsight-template.yaml`. Import the template into Zabbix. Copy the agent files to the hosts (see "Set it
up").

## Compressed values (`#pw-gz1`)

Why: Zabbix cuts a Text item at 65535 bytes (see "Limits"). A big host has a longer package list. So the agent
compresses the **list items**.

List items are `patchsight.dpkg`, `.apt.upgradable`, `.pacman`, `.pacman.upgradable`, `.docker.containers`, `.dpkg.origin`, `.unmanaged.files`,
`.unmanaged.procs` and `.lang`. The value looks like this:

```
#pw-gz1 <base64>
```

A real value looks like this (the compressed form of a one-package list):

```
#pw-gz1 H4sIAAAAAAACA1MuKNctM1RIKchO50pKLM7gNNUz0jM01TXiTMxNMTPhRBHjAgAZ2+4rLgAAAA==
```

The parts are:

- The prefix `#pw-gz1 ` with exactly one space.
- The [Base64](GLOSSARY.md#base64) text (standard alphabet, no line breaks) of the [gzip](GLOSSARY.md#gzip) stream.
- The gzip stream holds the unchanged plain value. The plain value still starts with its header `#pw-v1 <key>`.

`patchsight.reboot.required`, `patchsight.virt.container`, `patchsight.virt.machine` and `system.sw.os.get` stay
plain text.

Rules:

- **Plain text stays valid.** Rollouts are mixed, and items can arrive by another route (for example the Docker
  plugin). PatchSight decides by the prefix. Trailing spaces and newlines after the Base64 text are fine.
- **Only one level.** If the unpacked value itself starts with `#pw-gz1`, it is invalid.
- **The size on the wire counts.** What Zabbix stored decides. A value of **65530 bytes or more** counts as cut, plain or
  compressed. The 5 spare bytes below 65535 cover a cut inside a multi-byte character. The unpacked value may be larger
  than 65530 bytes. For it, the limits of 4 MiB and 20 000 lines still apply.
- **Unpacking has a limit.** PatchSight reads at most 4 MiB plus 1 byte from the unpacked data. A hacked host could send
  a tiny file that unpacks to something huge. The limit stops this. More data is an error. Data after the gzip stream is
  invalid.
- **A broken value means not covered.** These cases count as a cut value:
  - invalid Base64;
  - a damaged or incomplete gzip stream, or a wrong checksum (CRC);
  - data after the stream;
  - a nested or empty value;
  - a value without a valid `#pw-v1` header.

  For such a value, the item is listed in `truncated_items`. The `coverage_state` is `unknown`. The UI shows
  "incomplete" and a banner. The collector (the part of PatchSight that reads Zabbix) logs the host and the key, never
  the value. An empty value or a value without a header never becomes an empty "clean" list.

### What the wrapper does

The script `lab/agent/pw-compress.sh <pw-script.sh>` is the wrapper. It runs one `pw-*.sh` script and prints its output
in the `#pw-gz1` form. It uses `gzip -n -9`, so the result is always the same for the same input (no timestamp in the
header).

| Case | What the wrapper does | What Zabbix Agent 2 does | What PatchSight shows |
|---|---|---|---|
| The script works | Prints the `#pw-gz1` line on stdout. It drops any stderr text of the script. | Stores the stdout text as the value. | The list, as normal. |
| The script fails, or prints nothing | Prints **no value** on stdout. It prints a short error text on stderr. It exits with a non-zero status. | Does **not** mark the item "unsupported". It stores the error text as the value. | The item is not covered, because the error text has no `#pw-v1` header. |

Why the wrapper does not use a pipe like `script | gzip`: a pipe would hide the failure behind a valid, empty gzip
stream. The lab measured the Agent 2 behavior in the table. Agent 2 also mixes stderr into the value. So the wrapper
drops the stderr text of a script that works.

The `pw-*.sh` scripts themselves still print plain text. Run one directly to debug it. Test the wrapper with
`bash lab/scripts/test-pw-compress.sh`.

## RPM hosts (Red Hat family and SUSE)

Why: a host that uses RPM packages (Red Hat, Rocky Linux, AlmaLinux, CentOS Stream, Oracle Linux, Fedora, SUSE Linux
Enterprise Server, openSUSE Leap) has no dpkg. Three more items carry the same data as the dpkg items for such a host.

| dpkg item | RPM item | Same data |
|---|---|---|
| `patchsight.dpkg` | `patchsight.rpm` | the installed packages |
| `patchsight.apt.upgradable` | `patchsight.rpm.updates` | the packages with a pending upgrade |
| `patchsight.dpkg.origin` | `patchsight.rpm.origin` | the packages from outside the distribution |

How it works:

- The Zabbix template links all six items to every host. One agent configuration fits every host.
- The script of the other package manager prints the header and one line `@absent`. This is a valid value, not an error.
  So a Debian host does not show an unsupported `patchsight.rpm` item, and an RPM host does not show an unsupported
  `patchsight.dpkg` item.
- PatchSight reads the set that fits the operating system of the host (see `system.sw.os.get`). It does not read the
  other set. If the operating system is not known, it reads the dpkg set. The host is then "not covered".
- PatchSight records the RPM items under the dpkg keys. In `stale_items`, `truncated_items` and the item age it names
  `patchsight.dpkg`, `patchsight.apt.upgradable` and `patchsight.dpkg.origin` for an RPM host too. So the pages and the
  status API need no second set of names.
- An `@absent` value on the set that was chosen for the host counts as a failed item: the host is "not covered", never
  clean.
- The scripts `pw-unmanaged-files.sh`, `pw-unmanaged-procs.sh` and `pw-reboot-required.sh` work on both kinds of host.

The CVE match for RPM hosts uses the Trivy advisories of each distribution (see [ARCHITECTURE.md](ARCHITECTURE.md),
"Supported distributions"). Advisories of SUSE have an own ID (`SUSE-SU-2025:1234-1`), not a CVE number.

## Formats (text, UTF-8, lines separated by `\n`, fields by `\t`)

Why: PatchSight parses each value with a fixed format. A line that does not fit the format is dropped.

The formats below describe the **plain value** (after unpacking). The first line is always a header `#pw-v1 <key>`.
Without the header, PatchSight drops the item and counts it as not covered (see above).

### `patchsight.dpkg`

[dpkg](GLOSSARY.md#dpkg) is the package manager of Debian and Ubuntu. This item has one line per package whose files are
on disk. That means every dpkg state except `not-installed` and `config-files`. So it also lists the states `hold`,
`deinstall`, `purge`, `half-installed`, `unpacked`, `half-configured` and `triggers-*`. Leftover `rc` packages do not
count.

```
#pw-v1 dpkg
<name>\t<version>\t<arch>\t<source_name>\t<source_version>
```

- `source_name` and `source_version` are the dpkg values `${source:Package}` and `${source:Version}`. The CVE match
  needs them, because Debian advisories refer to the source package.
- The dpkg state (`${db:Status-Status}`) decides, not the wanted state.
- A package on `hold` (`hi`) misses exactly the security updates. So it must stay in the list.
- The rule is an exclusion list, not an inclusion list. A new, unknown state in the future is then listed. That gives a
  false alarm and never a gap.
- `patchsight.dpkg.origin` uses the same package set.
- A host without dpkg (an RPM host) prints `#pw-v1 dpkg` and the line `@absent`. See "RPM hosts".

### `patchsight.reboot.required`

Why: [Trivy](GLOSSARY.md#trivy) only sees the installed package. A fixed kernel that is installed but not running would
make the host look clean. So the host reports when it must reboot.

The value is exactly `0` or `1`, with exit status 0. A `1` means: reboot the host to finish the security update. The value
is `1` in these cases:

- The file `/var/run/reboot-required` exists.
- The running kernel is not the installed one.

The script finds an outdated kernel from dpkg and from `uname -r` (the running kernel release). The kernel is outdated
if one of these holds:

1. No kernel image package is installed for the running release.
2. An image of the same flavour has a higher package version. The flavour is a name such as `amd64`, `cloud-amd64`,
   `generic` or `aws`.
3. The package of the running release was updated after the boot. Debian keeps the ABI name (the kernel interface
   version) and changes only the package version. The script compares the package with the text
   `Debian <ver> (<date>)` at the end of `/proc/version`, or with `/proc/version_signature` on Ubuntu. An unreadable
   file means outdated.

Special cases:

- **Proxmox** kernels (`proxmox-kernel-` or `pve-kernel-<release>`, also with `-signed`): every update brings a new ABI
  name, for example `6.8.12-4-pve`. A package is never updated under the running release, so check 3 does not apply.
  Series meta packages without an ABI number do not count. A running kernel that has a package, and no newer `pve`
  image, gives `0`.
- **No kernel image packages** (LXC and Docker guests): only the file counts. This is never an error.
- **Inside a container:** this means the script `pw-virt-container.sh` reports a positive container type (see below).
  Then the kernel part is skipped and the result is `0`. The file only counts when it does not come from kernel packages
  alone (`/var/run/reboot-required.pkgs`).
- **RPM hosts** (Red Hat family, SUSE): the script reads the installed kernel packages from `rpm -qa` (`kernel`,
  `kernel-core`, `kernel-default`, `kernel-rt`, `kernel-uek` and similar) and compares them with `uname -r`. The kernel
  is outdated if no installed package matches the running release, or if a package of the same kind has a higher
  `version-release`. For SUSE the release is compared without the build counter and with the flavour
  (`5.14.21-150500.55.39-default`). A non-empty `/var/lib/zypp/needreboot` file also gives `1`.
- **When in doubt, the value is `1`.**

Limits: live patching, self-built kernels and kernels without a dpkg package are not visible, or they give `1`. A guest
with installed but unused kernel packages gives `1` all the time. The host then shows "reboot needed" for ever, and a
reboot does not clear it. Deploy `patchsight.virt.container` to fix this for containers. Test:
`lab/scripts/test-pw-reboot-required.sh`.

### `patchsight.virt.container`

Why: the kernel packages of a container never run as the kernel of the host. PatchSight must know that a host is a
container, so that it does not warn about those kernels. A container is a light, isolated environment that shares the
kernel of its parent host. A virtual machine (VM) is not a container, because a VM has its own kernel.

The value is one lower-case word, with exit status 0. It is the container type from `systemd-detect-virt -c`. The words
are `lxc`, `lxc-libvirt`, `systemd-nspawn`, `docker`, `podman`, `openvz`, `wsl`, `rkt`, `proot`, `pouch`, or
`container-other` (a container program that the tool does not know, for example sysbox). The word `none` means: not a
container.

- Without `systemd-detect-virt`, the script uses these files: `/run/systemd/container`, `/.dockerenv`,
  `/run/.containerenv`.
- If the script does not know, it ends with exit status 1 and a short text without that word. Zabbix then marks the item
  "unsupported". PatchSight reads this as unknown.
- PatchSight accepts only `none` or a type from the list above. Anything else is unknown, and the value counts as
  rejected. The host then behaves as it did before this item existed.
- Only a positive container type has an effect. Its kernel packages never run as the kernel of the host (see
  [KERNEL-NOISE.md](KERNEL-NOISE.md), "Containers").
- The script must sit next to `pw-reboot-required.sh`.

Test: `lab/scripts/test-pw-virt-container.sh`.

### `patchsight.agent.bundle`

The value is one line: `pwb1:` and 64 hex digits (exit status 0). It is the sha256 of a list. The list has one line
`<sha256 of the file>  <file name>` for each `pw-*.sh` file in the script folder (byte order of the names, `pw-bundle.sh`
too) and for `patchsight.conf` in the Agent 2 include folder.

- The server knows the value of the bundle it was built with (`internal/agentbundle/expected.go`, made by
  `make agentbundle`; a Go test fails when `lab/agent` changed and the file is old).
- A host is "agent scripts outdated" when its value is different (old bundle, a script edited by hand, a missing
  script, an extra `pw-*.sh` file), when the item does not exist (a bundle from before this item), or when the item is
  unsupported or its value is old. Not reported is never "current". This applies only to a host that delivers data now:
  it must have at least one item that is newer than 24 hours. A host that is switched off or unreachable has no fresh
  item. It is not counted as outdated. The host list shows it as stale or not scanned. A host with a fresh package list
  and no bundle item is outdated. Fix: run `install.sh` or the agent playbook again.
  Remove a `pw-*.sh` file that is not in the bundle any more by hand.
- After an update that changes the agent scripts, the item (delay 1h) has not reported again yet. PatchSight records
  when its database first saw the new fingerprint. For 2 hours from then, a host whose last bundle report is older
  than this time is "agent scripts: waiting for the next report" and is not counted as outdated. A newer report with
  an old value, or no matching report after 2 hours, means outdated. A host without a current bundle value does not
  wait. A restart without new scripts does not start a new wait.
- One rollout state for each host, read only from Zabbix data. The first rule that matches wins:

  | State | Meaning | Fix |
  |---|---|---|
  | `template-missing` | Zabbix knows the host but it has no `patchsight.*` item. The template is not linked. | Link the template, or run `patchsight setup-zabbix -host-group ...` again. |
  | `scripts-missing` | Template items exist, but no script item ever delivered a value and there is no bundle value. | Run `playbooks/agent-install.yml` or `lab/agent/install.sh`. |
  | `scripts-outdated` | A `patchsight.*` item delivers fresh data, but the bundle value is different or missing. | Run `install.sh` or the agent playbook again. |
  | `scripts-waiting` | Like `scripts-outdated`, but the server got new agent scripts at most 2 hours ago and the last bundle report of the host is older than that change. | Wait for the next report. |
  | `ok` | The bundle value is the one of this server. | None. |

  The built-in item `system.sw.os.get` works without the scripts. Its value does not count as a sign that the
  scripts run. Hosts that Zabbix lists but that have no `patchsight.*` item while other hosts have some are shown in
  the list "Zabbix hosts without PatchSight items" on `/hosts`. They count as `template-missing`.
- The status API counts the hosts: `agent_outdated_hosts`, `agent_scripts_missing_hosts` and
  `agent_template_missing_hosts` (hosts in the inventory only; `uninventoried_hosts` counts the others). Each host
  has `agent_rollout`. The MCP tool `list_hosts` has the same state in `agent_rollout`. `patchsight doctor` and the
  summary above the `/hosts` table show the counts.
- A file that cannot be read gives exit status 1 and a short text, and PatchSight reads it as outdated.

Test: `internal/agentbundle` (runs the script against `lab/agent`).

### `patchsight.virt.machine`

The value is one lower-case word with exit status 0. The script gets it from `systemd-detect-virt -v`. The word is a
virtual machine type: `kvm`, `qemu`, `vmware`, `microsoft`, `oracle`, `xen`, `bochs`, `uml`, `parallels`, `bhyve`,
`qnx`, `acrn`, `powervm`, `apple`, `sre`, `google`, `amazon`, `zvm` or `vm-other` (a type that systemd does not know).
The word `none` means: physical hardware.

- The script has no file fallback. Without `systemd-detect-virt`, or for any other answer, it ends with exit status 1
  and a short text. Zabbix then marks the item "unsupported". PatchSight reads this as unknown.
- PatchSight accepts only `none` or a type from the list above. Anything else is unknown, and the value counts as
  rejected.
- The value sets the machine type filter on `/vulns` (container image, container host or system container, virtual
  machine, physical, unknown) and the type column of the host lists.
- If `patchsight.virt.container` reports a container type, the host is a container. This item then has no effect.

Test: `lab/scripts/test-pw-virt-machine.sh`.

### `patchsight.apt.upgradable`

```
#pw-v1 apt-upgradable
<name>\t<current_version>\t<candidate_version>\t<origin_suite>
```

`origin_suite` is the software source of the update (the suite). Example: `trixie-security` (the security updates of
the Debian release "trixie"). It is empty if unknown.

For all package managers, a rejected update row makes the update count unknown. A valid list with no rows means zero updates.

A host without apt prints the header and `@absent`. See "RPM hosts".

- A package of a foreign architecture (`libfoo:i386`) with the same upgrade as the native package is sent once, as
  `libfoo`. If either row comes from a security source, that source is sent. A foreign package without the native
  package, or with another candidate version than the native one, is sent with its architecture as `libfoo:i386`.
  PatchSight accepts this form in this item only and uses it in the fix command, so the command names the right
  package. Update the server before the agent scripts: an older server rejects these rows (the count is then unknown).
- A row that fails the character checks is sent as `@invalid`. PatchSight rejects that row, so the list counts as
  incomplete and the update count is not shown as complete. The rpm (`yum`, `dnf`, `zypper`), pacman and apk items
  do the same: a row that cannot be read or fails the name and version checks is sent as `@invalid`, never skipped.
  A package of architecture `all` (also one that apt names `libfoo:all`) is sent by its plain name.
- `yum check-update` prints a long package name alone on one line and the version and repository on the next line.
  The agent joins these two lines.

Test: `lab/scripts/test-pw-apt-upgradable.sh`, `lab/scripts/test-pw-update-rows.sh`.

### `patchsight.rpm`

```
#pw-v1 rpm
<name>\t<epoch>\t<version>\t<release>\t<arch>\t<source_rpm>
```

This item has one line per installed RPM package. The agent script `pw-rpm.sh` runs `rpm -qa --queryformat`. It reads
only the RPM database, which every user can read.

- `epoch` is empty when the package has no epoch. PatchSight also accepts `(none)` and `0` for "no epoch".
- `source_rpm` is the file name of the source package, for example `openssl-3.0.7-24.el9.src.rpm`. The CVE match needs
  it, because some advisories name the source package. `(none)` or an empty field means that the package is its own
  source. The last field may be missing (Zabbix removes a tab at the end of the value).
- PatchSight stores the version as `[epoch:]version-release`, for example `1:3.0.7-24.el9`. This is the form that Trivy
  reports.
- The public key pseudo packages (`gpg-pubkey`) are not packages. The script leaves them out. PatchSight drops them
  without a count if they arrive anyway.
- The script sorts the lines. A host without `rpm`, or with an empty RPM database, prints `@absent`.
- Field rules: `name` matches `^[A-Za-z0-9][A-Za-z0-9+._-]*$`. `version` and `release` match `^[A-Za-z0-9.+_~^]+$`
  (they have no `-` and no `:`). `epoch` is 1 to 9 digits. `arch` matches `^[A-Za-z0-9_]+$`. Each field has at most 256
  bytes. PatchSight drops a line that breaks a rule and counts it. A dropped line makes the item "not covered".
- On a host with SELinux the Zabbix agent must be able to read the RPM database (`/var/lib/rpm` or
  `/usr/lib/sysimage/rpm`). The agent policy of Red Hat family distributions allows this.

### `patchsight.rpm.updates`

```
#pw-v1 rpm-updates
<name>\t<current_version>\t<candidate_version>\t<repository_id>
```

The script `pw-rpm-updates.sh` lists the packages that the package manager would upgrade. It uses only the metadata
that the host already has. It never refreshes, installs or locks anything.

- Red Hat family: `dnf -q -C repoquery --upgrades` with the system cache `/var/cache/dnf`. The timer
  `dnf-makecache.timer` of the host keeps this cache fresh. Red Hat 7 uses `yum -C check-update`.
- SUSE: `zypper --no-refresh list-updates`.
- If the package manager cannot read its cache, the script fails and the item is "not supported". PatchSight then marks
  the host "not covered". An empty list is only sent when the package manager says that nothing needs an upgrade.
- `current_version` is the highest installed version (several kernel versions can be installed together). Both versions
  have the form `[epoch:]version-release`. The epoch is only there when it is not 0.
- `repository_id` is the id of the repository (for example `baseos`). The script replaces characters outside
  `[A-Za-z0-9._:/@+-]` with `_` and cuts it at 64 characters. It can be empty.
- A host without dnf, yum and zypper prints `@absent`.
- PatchSight uses the list like the apt list: the upgrade command of a fix proposal for an RPM host is
  `dnf upgrade --refresh <packages>` or `zypper refresh && zypper update <packages>`.

### `system.sw.os.get`

This item is a JSON object from Zabbix. PatchSight uses two fields and ignores the others:

- `os_type`: a value other than `linux` (for example FreeBSD or Windows) is kept as a display name only. The host is
  "not covered: OS not supported".
- `product_name` must match `^[A-Za-z0-9 ._/()+-]{1,128}$`. The whole value may be at most 64 KiB.

PatchSight maps the name to the OS release that Trivy needs. For the Red Hat family and Fedora it keeps the major
version, because Trivy matches these by major version. For SUSE it keeps `<major>.<service pack>`:

| `product_name` | Stored as |
|---|---|
| `Debian GNU/Linux 12 (bookworm)` | debian 12 |
| `Ubuntu 24.04.5 LTS` | ubuntu 24.04 |
| `Red Hat Enterprise Linux 9.3 (Plow)` | redhat 9 |
| `Rocky Linux 9.3 (Blue Onyx)` | rocky 9 |
| `AlmaLinux 9.3 (Shamrock Pampas Cat)` | alma 9 |
| `CentOS Stream 9`, `CentOS Linux 7 (Core)` | centos 9, centos 7 |
| `Oracle Linux Server 9.3` | oracle 9 |
| `Fedora Linux 39 (Server Edition)` | fedora 39 |
| `SUSE Linux Enterprise Server 15 SP5` | sles 15.5 |
| `SUSE Linux Enterprise Server 15` | sles 15 |
| `openSUSE Leap 15.6` | opensuse-leap 15.6 |
| `Arch Linux` (exactly this text) | arch rolling |
| `Alpine Linux v3.21` | alpine 3.21 (release `major.minor`, see "Alpine Linux hosts") |
| anything else (for example `openSUSE Tumbleweed`, `Amazon Linux 2023`, `Gentoo Linux`, `Alpine Linux edge`, `FreeBSD 14.1-RELEASE`) | a display name only. PatchSight does not match it against CVEs. The host is "not covered: OS not supported" (see "Operating systems that are not supported"). |

### Arch Linux hosts (`patchsight.pacman`, `patchsight.pacman.upgradable`)

Why: [Trivy](GLOSSARY.md#trivy) has no vulnerability data for Arch Linux. PatchSight matches the packages of an Arch
Linux host with the [Arch Linux Security Tracker](https://security.archlinux.org) instead (see
[ARCHITECTURE.md](ARCHITECTURE.md) and the `[arch]` section in [CONFIG.md](CONFIG.md)).

**How PatchSight knows the host is an Arch Linux host.** The OS item `system.sw.os.get` must report the product name
`Arch Linux` (exactly). Derivatives such as Manjaro, EndeavourOS and Arch Linux ARM use their own repositories and
package versions, so the tracker does not describe them: they are not covered. On a host that is not an Arch Linux host,
PatchSight does not read the two `pacman` items. On an Arch Linux host it does not read `patchsight.dpkg`,
`patchsight.apt.upgradable` and `patchsight.dpkg.origin` (their scripts cannot run on Arch Linux). The two `pacman`
items take their place. All later rules (stale values, incomplete lists, `stale_items`, `truncated_items`) use the names
`patchsight.dpkg` and `patchsight.apt.upgradable` for them. So a failed `pacman` item shows as one of these names.

```
#pw-v1 pacman
<name>\t<version>\t<arch>\t<origin>
```

- `name` matches `^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$`. `version` is the pacman version `[epoch:]pkgver-pkgrel`, for
  example `1:2.14.4-1`, and matches `^[A-Za-z0-9.+:~_-]+$`. `arch` matches `^[a-z0-9_]+$` (`x86_64`, `any`).
- `origin` is `repo` or `foreign`. `foreign` is a package from `pacman -Qm`: AUR, built by hand, or from a repository
  that the host no longer has. The tracker has no data for these packages. PatchSight lists them as "outside the
  distribution" (the same list as `patchsight.dpkg.origin`) and counts them as not covered. The script cannot mark a
  package as `foreign` when the sync databases of the host are empty.
- The script reads only the local pacman database. It needs no root, takes no lock and never syncs.
- A row that does not fit the format makes the list incomplete (the same rule as for `patchsight.dpkg`). A list with only
  a header counts as incomplete too. The script fails (no value) when a package does not fit the format. The item is
  then "not covered", never a partial list.
- A host without `pacman` prints the header and one line `@absent`, and exits 0. This is a valid answer, not an
  unsupported item. On an Arch Linux host, `@absent` means "not covered", never "no packages" and never clean.

```
#pw-v1 pacman-upgradable
<name>\t<current_version>\t<candidate_version>
```

- The script runs `checkupdates` (package `pacman-contrib`). `checkupdates` synchronises a **copy** of the pacman
  database in a private temporary directory. So it needs no root and does not change the databases of the host. It does
  contact the mirrors of the host, so the item runs every 6 hours. PatchSight uses the list to check that the fixed
  version is on offer ("fix clear").
- The script does **not** use `pacman -Qu`. Without a sync it only shows what the last sync of the host saw. On a rolling
  release that is almost always nothing, which would be wrong.
- Without `checkupdates` (or when it fails) the item is unsupported. PatchSight reads this as unknown: the fix of a
  proposal is then "not verified". It is never read as "nothing to upgrade". An empty list (only the header) is a valid
  answer: the host is up to date.
- A host without `pacman` prints the header and one line `@absent`, and exits 0. On an Arch Linux host this is read as
  "not covered", not as "nothing to upgrade". If `pacman` exists and `checkupdates` is missing, the item stays
  unsupported.
- Arch Linux does **not** support partial upgrades. So the proposal for an Arch Linux host shows `pacman -Syu` (a full
  system upgrade), not a list of single packages. See [PLAYBOOKS.md](PLAYBOOKS.md).

These items also work on an Arch Linux host: `patchsight.reboot.required` (the answer is `1` when `/usr/lib/modules` has a
kernel directory but none for the running kernel: the kernel package removed the old one), `patchsight.unmanaged.files`
and `patchsight.unmanaged.procs` (the owner of a path comes from `pacman -Qo`), `patchsight.docker.containers`,
`patchsight.virt.container` and `patchsight.virt.machine`. `patchsight.dpkg.origin` is replaced by the `foreign` rows of
`patchsight.pacman`.

What the tracker covers, and what it does not:

- The tracker lists the advisory groups (AVG) that the Arch Linux security team has judged. It is a curated list, not
  every CVE of every package. A package with no entry has no known advisory. That is not a proof that it is free of
  vulnerabilities.
- A group with the status `Not affected` never matches. A group with the status `Unknown` (not judged yet) matches only
  when it names a fixed version. Every other status matches (`Vulnerable`, `Fixed`, and a status that PatchSight does not
  know yet). A false alarm is better than a missed vulnerability.
- A group with a fixed version matches when the installed version is older. The comparison follows `vercmp` of pacman
  (epoch, then version, then release). There is no lower limit: Arch ships one version, so an older one is as
  vulnerable. A group `Vulnerable` with no fixed version matches every installed version. The finding has no fixed
  version ("no fix available"), and it still counts.
- A finding links to `https://security.archlinux.org/AVG-<number>`. Its severity is the severity of the group. The
  tracker gives no CVSS vector, so the attack path of the finding stays "unknown".
- Without tracker data (the `[arch]` feed is off, or no download worked yet) an Arch Linux host is **not covered**. The scan
  is recorded as failed. When the data is older than three refresh intervals the scan gets the limit `feed-stale` (see
  `scan_limits`): the findings stay, but the host is not fully covered, and proposals are not closed as fixed.

### Alpine Linux hosts (`patchsight.apk`, `patchsight.apk.upgradable`)

Why: [Trivy](GLOSSARY.md#trivy) has the Alpine secdb advisories, but a host had no way to send its apk packages. These
two items close the gap. PatchSight matches the packages with Trivy offline, with an apk SBOM that names the origin package of each row.

**How PatchSight knows the host is an Alpine Linux host.** The OS item `system.sw.os.get` must report
`Alpine Linux v<major>.<minor>` (for example `Alpine Linux v3.21`; this is `PRETTY_NAME` of `/etc/os-release`). The
release is `major.minor`, as Trivy keys the Alpine advisories. `Alpine Linux edge` has no release and is **not
covered**. On a host that is not an Alpine host, PatchSight does not read the two `apk` items. On an Alpine host it
does not read `patchsight.dpkg` and `patchsight.apt.upgradable`. The two `apk` items take their place, and all later
rules (stale values, incomplete lists, `stale_items`, `truncated_items`) use the names `patchsight.dpkg` and
`patchsight.apt.upgradable` for them.

```
#pw-v1 apk
<name>\t<version>\t<arch>\t<origin>
```

- `name` and `origin` match `^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$`. `version` is the apk version with the build number
  (`3.3.2-r1`, `1.0_p1-r0`) and matches `^[A-Za-z0-9.+:~_-]+$`. `arch` matches `^[A-Za-z0-9_]+$`.
- `origin` is the source package that the Alpine advisories name (`libcrypto3` has the origin `openssl`). It is the
  package itself when the database has no origin.
- The script reads only the database file `/lib/apk/db/installed`. It never starts `apk`, needs no root and takes no
  lock. It fails (no value) when a package does not fit the format or the database has no package. The item is then
  "not covered", never a partial list. A row that does not fit the format makes the list incomplete, as for
  `patchsight.dpkg`.
- A host without the database prints the header and one line `@absent`, and exits 0. On an Alpine host this is read as
  "not covered", never "no packages" and never clean.
- The apk database has no report of packages from outside the Alpine repositories (built with `abuild`, added with
  `--allow-untrusted`). PatchSight does not list "outside the distribution" packages on an Alpine host. Such a package
  is matched by its name, like the others.

```
#pw-v1 apk-upgradable
<name>\t<current_version>\t<candidate_version>
```

- The script runs `apk list -u`: what `apk upgrade` would install, from the package indexes the host already has.
  Nothing is refreshed, installed or locked. PatchSight uses the list to check that the fixed version is on offer
  ("fix clear").
- The answer is only as fresh as the last `apk update` on the host (run it from cron). When the newest
  `APKINDEX*.tar.gz` in `/var/cache/apk` is older than 7 days, or there is none, the script fails. The item is then
  unsupported: PatchSight reads this as unknown, and the fix of a proposal is "not verified". It is never read as
  "nothing to upgrade". An empty list (only the header) is a valid answer: the host is up to date.
- A host without `apk` prints the header and one line `@absent`, and exits 0.
- The proposal for an Alpine host shows `apk update && apk upgrade <packages>`. Versions compare with the apk rules
  (`_rc` before the release, `_p` after it, then the build number).

`patchsight.reboot.required`, `patchsight.unmanaged.files` and `patchsight.unmanaged.procs` also work on an Alpine
host. They read the apk database `/lib/apk/db/installed` in one pass, never start `apk` and need no root. The output
format is the same as on other hosts.

- `unmanaged.files` and `unmanaged.procs`: a path is owned when a package lists it (`F:` directory line and `R:` file
  line), or lists a directory below it. The paths on Alpine are not merged-usr: `/bin/busybox` stays `/bin/busybox`.
- `reboot.required`: the kernel packages (`linux-lts`, `linux-virt`, `linux-edge` ...) own `/lib/modules/<release>`.
  The running release is `uname -r`, in the form `<version>-<pkgrel>-<flavour>` (`6.6.62-0-lts` for `linux-lts`
  6.6.62-r0). An upgrade changes the name and apk removes the old directory. The value is `1` when the database has such
  a directory and none is the running release. A host with no kernel package (a container) gives `0`. A database that
  cannot be read gives `1`. `/var/run/reboot-required` still counts.
- On a database that cannot be read, the two unmanaged items fail (unsupported, unknown), never an empty list.

`patchsight.docker.containers`, `patchsight.virt.container` and
`patchsight.virt.machine` work. `patchsight.dpkg.origin` has no replacement: an Alpine host has no origin report.

### Operating systems that are not supported

A host whose OS item reports a name that PatchSight cannot match to advisories (any name that is not in the table of
`system.sw.os.get`) is **not covered: OS not supported**. This is true for every other Linux and for a host of another
kernel (FreeBSD, Windows). PatchSight shows it in all of these places, and never as clean:

- the host list: the Data column says "unsupported OS" (it sorts last);
- the host page: a banner "Not covered: OS not supported";
- the scan state of the host: "OS not supported (name): ..." (the host is not scanned, no engine call);
- the status API: `coverage_state` is `os-unsupported` and `not_covered` is `null`;
- `check_vuln`, `coverage` and the chat caveat (MCP and chat): the host is in the list of hosts with incomplete
  coverage, with the reason "not covered: OS not supported (name)". A "not found" answer is never "safe" for it.

The list of supported systems is in [INSTALL.md](INSTALL.md), "Supported operating systems".

### `patchsight.docker.containers`

```
#pw-v1 docker
<container_name>\t<image_ref>\t<image_digest>\t<compose_project>\t<state>\t<compose_working_dir>\t<compose_config_files>\t<image_id>\t<image_source>\t<image_version>
```

An *image* is the template that a container starts from. A *registry* is the server that stores images. A *compose
project* is a group of containers that one Docker Compose file starts.

- `compose_working_dir` and `compose_config_files` are the Docker labels `com.docker.compose.project.working_dir` and
  `com.docker.compose.project.config_files`. They are empty for a container that has no such label.
- `image_id` is the local image ID (`sha256:` and 64 hex characters), or empty. A value of another shape makes the line
  invalid.
- `image_source` is the label `org.opencontainers.image.source` of the image (from `GET /images/json`). It is empty if the image has no such label. PatchSight keeps it only if it is a plain `https://` URL of at most 200 bytes without user name, query or fragment. PatchSight uses it for the main software of a host. A GitHub repository from this label counts automatically for the release check. An admin can change or reject it.
- `image_version` is the label `org.opencontainers.image.version` of the image. It is empty if the image has no such label. PatchSight keeps it only if it has at most 64 characters: letters, digits, dots, dashes and plus signs, with a letter or a digit first. PatchSight uses it for the main software of a host only when the image tag is not a version.
- Older agents send only the first five, seven, eight or nine fields. PatchSight accepts that: the missing fields are then empty. A
  Update PatchSight before the agent scripts: a
  PatchSight that is too old rejects each line with ten fields. Then it does not show the containers of these lines.
- The two compose labels are host input and are not trusted. `compose_working_dir` must be an absolute path of at most 512
  bytes. `compose_config_files` is a comma separated list of such paths, at most 2048 bytes in all. A path must have
  no control character, no backslash and no `..` element. A value that breaks a rule is dropped (empty). The
  container line stays valid.
- Only the MCP tool `list_fix_actions` shows the two labels. No other page shows them.

- `image_digest` is `sha256:...` of the running image (the RepoDigest). It is empty if the image was built on the host.
- A missing, unsupported or invalid item is **unknown**. It does not mean "no containers".
- Only the header without any line means: no containers.
- The item counts like the coverage items below. An "unsupported" item with an old history value is unknown.
- The script reads only two calls: `GET /containers/json?all=1` and `GET /images/json`. It sends them with `curl` to
  the Docker socket proxy (`/run/patchsight-docker/docker.sock`, see [INSTALL.md](INSTALL.md), "Docker hosts"). The
  proxy refuses all other calls. `jq` keeps only the fields of the line above and the RepoDigests. The script never
  prints the command, the environment, the other labels or the mounts of a container. It needs `curl` and `jq`.
- Supported container programs: Docker, and rootful Podman (the user `root` runs the containers). For Podman,
  the unit `pw-podman-proxy.service` makes the same proxy socket (see [INSTALL.md](INSTALL.md), "Podman hosts").
  The script writes the same line format for both.
- For Podman, the script adds `sha256:` to an image ID that has none. It reports the state `stopped` as `exited`,
  and `configured` as `created`. It also reads the label `io.podman.compose.project`. It ignores a digest of the
  form `localhost/...`, because that image is in no registry.
- Rootless Podman (a normal user runs the containers): the unit `pw-podman-user-snapshot@<user>.timer` writes
  `/var/lib/patchsight/podman/<user ID>/snapshot.txt` (same format). The script adds these lines to the lines of the
  host. It sets the name to `rootless.<user>.<name>` and empties `compose_project`, `compose_working_dir` and
  `compose_config_files`. A line with the state `image` is an image without a container. See
  [INSTALL.md](INSTALL.md), "Rootless Podman".
- Not supported: nerdctl, containerd, CRI-O, LXD and incus. k3s is not supported: PatchSight scans these images
  when you import them. An LXC guest needs its own agent.
- The script fails, so the host is not covered, when a rootless user has no list that is at most 20 minutes old.
  It also fails while Docker and Podman containers of `root` both run. With the snapshot file (below) it fails
  while a container of Podman of `root` runs, also when Docker is stopped. Stopped containers and images of
  `root`'s Podman next to Docker are not detected (see [INSTALL.md](INSTALL.md), "Podman hosts").
- Processes of a Podman inside a Docker container (cgroup of a container of the Docker engine of `root`) are no
  Podman of the host. The containers that it runs are not listed.
- Snapshot source (first choice when it is set up): when `/etc/patchsight/docker-snapshot` exists, the script only
  prints the file that `pw-docker-snapshot.sh` writes as the user `pw-docker` (default
  `/var/lib/patchsight/docker/containers.txt`, see [INSTALL.md](INSTALL.md), "Docker snapshot"). The file has the
  same format. The script fails, so the host is not covered, when the file is missing, cannot be read, has no
  `#pw-v1 docker` header, is older than 20 minutes or has a time more than
  60 seconds in the future.
- Legacy source: when the proxy socket is missing, the script uses the address in `/etc/patchsight/docker-host` (only
  `tcp://` or `unix://`). It sends the same two calls and prints a warning on stderr. Treat this path as insecure.
- The script does not use the `docker` command. As the user `zabbix` it never opens `docker.sock`. Only the snapshot
  job, as the user `pw-docker`, opens it.
- If the host has a container program but no proxy socket and no legacy source, the host is shown as not covered. The
  container programs are docker (command, daemon or socket), podman, nerdctl or containerd, CRI-O, k3s or crictl, and
  LXD or incus. In this case the script ends without a header and with an exit status that is not 0.
- The same applies to a host with Docker (or Podman of `root`) that also has k3s, k0s, MicroK8s, CRI-O, LXD or
  incus (binary, socket or process): one list holds one engine only. The `containerd` of Docker is no signal.
- A proxy that cannot be reached, or an error answer, also makes the script fail. The host is then not covered.
- One signal is enough to detect a container program: a program file in the usual bin directories or on `PATH`, a
  runtime socket, or a running runtime process.
- Only a host without any container program gives the bare header, which means "no containers".

Tests: `lab/scripts/test-pw-docker-runtimes.sh` and `lab/scripts/test-pw-agent-failures.sh` (a fake `curl`, no daemon needed).

### Images built on the host (no item)

Older versions had the item `patchsight.docker.image.pkgs`. It copied the package database files out of the containers.
This item is removed. The agent does not copy files out of containers.

An image that was built on the host is in no registry, so PatchSight cannot scan it. Its container is **not covered**.
It is never clean:

- A container without a registry digest has the state `skipped` with the reason "no registry digest: image not in a
  registry, so it is not scanned".
- Docker with the containerd image store gives a local image a digest. The registry then answers "not found". The
  container shows "not in registry" with the hint "Image not in the registry: push it to a scanned registry or
  redeploy the container on a registry image".

To cover such a container, push its image to a registry that PatchSight scans.

### Container scan (visibility only, no fix proposals)

Why: PatchSight can scan the images of running containers with Trivy. A fix proposal for a container makes no sense,
because you must update the image yourself.

PatchSight derives, for each container, whether Trivy scans its image. The fields come from the host, so PatchSight does
**not** trust them. Trivy never gets a string from the inventory. It gets only `<registry>/<repo>@sha256:<64 hex>`.
PatchSight builds that string from these checked parts:

- **Registry:** the host part (`host[:port]`, lower case) must be in the allowlist `[images] registries`. An empty
  allowlist turns the container scan off. A reference without a registry uses `docker.io`.
- **Repo path:** components must match `^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`. At most 10 components and 255 bytes.
  PatchSight drops the tag, because only the digest identifies what runs.
- **Digest:** must match `^sha256:[0-9a-f]{64}$`. If the `image_ref` contains `@sha256:...`, both must be equal.

Set the allowlist in the PatchSight configuration (see "Set it up", Step 5):

```toml
[images]
registries = ["registry.example.invalid", "ghcr.io"]
```

Cache rules:

- The same digest and the same Trivy database version give no new scan.
- PatchSight retries a failed scan after 15 minutes.
- The results belong to the digest, not to the host. They survive every inventory refresh.

The state of each container is one of these:

| State | Meaning |
|---|---|
| `scanned` | The scan worked. The counts are real, also when they are 0. |
| `pending` | PatchSight can scan the image. There is no result yet. |
| `failed` | The last attempt failed. |
| `skipped` | PatchSight cannot scan the image. Reasons: no digest because the image was built on the host or never pulled (see "Images built on the host"), the registry is not in the allowlist, the reference is invalid, or the container scan is off. |
| `limited` | The scan worked, and the findings are shown, but PatchSight could not judge the image completely (end-of-life OS, no OS found, rejected entries). It counts as not covered. |

**Every state except `scanned` means "not scanned". It never means "clean".** Such a container counts in `not_covered`
(status API). The "Containers" tab of the host page lists it with the reason. `not_covered` counts containers, not images. Two containers of
the same image count twice. If the docker item is unknown, `coverage_state` is `unknown` and `not_covered` is `null`.

Findings of successfully scanned images are added to the `findings` of the host:

- They count per container. The same digest in two containers counts twice.
- They come in addition to the OS package findings of the host.
- `findings` stays `null` until the OS scan of the host has worked once.
- The host list and `/vulns` still show only the OS package findings by default. The container CVEs are on the "Vulnerabilities" tab of the host page (source "Container NAME").
- Container findings create no fix proposals and no rollouts. Update the image by hand.

## Attack path, impact and host IPs of findings

Why: PatchSight ranks findings by how an attacker can reach the hole and what the hole allows. This section lists the
fields that PatchSight derives for this.

Trivy delivers two things for each finding:

- `CVSS`: scores for each source, with the vectors `V2Vector`, `V3Vector` and `V40Vector`. A [CVSS](GLOSSARY.md#cvss)
  vector is a short code that describes how an attack works.
- `CweIDs`: the type of weakness. A [CWE](GLOSSARY.md#cwe) ID is the public number of a kind of software weakness.

PatchSight checks both strictly, like the other fields (pattern and length limit). It drops an invalid value. It never
takes it over. PatchSight derives the fields below and stores them in `findings`. Old rows read `unknown` until the next
scan rewrites them.

| Field | Values | Plain meaning |
|---|---|---|
| `attack_vector` | `network`, `adjacent`, `local`, `physical`, `unknown` | Where must the attacker be? `network` = anywhere on the network. `adjacent` = in the same local network segment. `local` = logged in on the host. `physical` = at the keyboard. |
| `priv_required` | `none`, `low`, `high`, `unknown` | How many rights does the attacker need first? |
| `user_interaction` | `none`, `required`, `unknown` | Must a user do something, for example click a link? |
| `remote_unauth` | true or false | True when `attack_vector` is `network` and `priv_required` is `none`. That means: anyone on the network can attack without a login. |
| `impact` | `code-exec`, `auth-bypass`, `privesc`, `memory-corruption`, `info-leak`, `dos`, `other`, `unknown` | What the attacker gets. `privesc` = more rights. `info-leak` = reads secret data. `dos` = stops the service. |

How PatchSight derives them:

- `attack_vector`, `priv_required` and `user_interaction` come from the **most exposed** valid vector over all sources.
  The order is network, then adjacent, then local, then physical. On a tie, fewer privileges win, then no user
  interaction. With no valid vector, all three are `unknown`.
- `impact` comes from the CWE IDs and from keywords in the title. With several hits, the worst wins: code-exec, then
  auth-bypass, privesc, memory-corruption, info-leak, dos, other. A CWE without an entry gives `other`. Neither a CWE nor
  a keyword gives `unknown`.
- `unknown` means "not known". It never means "harmless". The filters on `/vulns` do not hide these findings, unless you
  set "Hide unknown".
- Fix proposals (`targets`) carry the same fields. The `target_hash` still comes from CVE, package and versions.

**Host IPs.** Why: the subnet filter in the UI needs the IP address of each host. The collector reads `ip`, `useip` and
`main` through `host.get` with `selectInterfaces`. PatchSight stores only valid addresses of interfaces with `useip=1`
(Zabbix uses the IP address, not the DNS name). It stores them per host in `host_ips`. An address is not valid when it
is empty, `0.0.0.0`, a loopback or multicast address, or a macro. A host without a known IP appears in the subnet
filter as "IP unknown". It stays in the list unless you set "Hide unknown".

## Coverage (additive): what the CVE scan does not see

Why: Trivy only knows packages from the Linux distribution (the Debian or Ubuntu archive). Software that you install in
another way is invisible to it. The items in this section report such software, so that PatchSight can say "not
covered" instead of "clean".

Three more items report software outside the distribution. They have these properties:

- They run as the unprivileged `zabbix` user, read-only, once per hour.
- A missing, unsupported (Zabbix state "not supported") or invalid item means **unknown** in PatchSight.
- An empty list means **nothing found**.
- PatchSight never mixes "unknown" and "nothing found".

### `patchsight.dpkg.origin`

Why: a package that did not come from the Debian or Ubuntu archive (for example from the Docker repository) gets no
distribution security advisories. An admin must know this.

```
#pw-v1 dpkg-origin
@distro\tknown|unknown
<name>\t<version>\t<origin>\t<label>\t<repo>
```

This item lists packages whose **installed version** comes from no Debian or Ubuntu archive.

- The decision uses apt metadata: the `o=` field of the Release file of the package source (`apt-cache policy`). It
  does not use mirror URLs.
- `o=Debian` and `o=Ubuntu` count as distribution. This includes the security archive.
- `origin` is the `o=` value of the first other source, for example `Docker`.
- `origin` is `unlabeled` if the source has no `o=`.
- `origin` is `dpkg-status` if the version is only in `/var/lib/dpkg/status` (no configured archive carries it).
- The line `@distro unknown` means: no Debian or Ubuntu archive is configured, or the apt lists are missing. No package
  lines follow, because PatchSight cannot judge the origin.
- The field `origin` must match `^[A-Za-z0-9._+-]{1,64}$`.
- The fields `label` and `repo` are new. Repositories made with aptly, reprepro or freight often have a placeholder
  `o=` such as `. noble`, `Freight` or `debs`. These values do not say which repository it is.
  - `label` is the `l=` value of the Release file. It can be empty. It must match the same pattern as `origin`.
  - `repo` is `host/path suite` of the apt source. The agent takes it from the `apt-cache policy` line of the package
    file: the host (with port) and the path of the URL, then the suite (`n=`, else `a=`). It has no scheme, no query and
    **no user name or password**: the agent removes `user:password@`. It is empty for `file:` and `cdrom:` sources and for
    `dpkg-status`. It must match `^[A-Za-z0-9._+/:~ -]{1,200}$`.
  - A row with 3 fields (old agent) is valid. PatchSight shows the `origin` for it. A row with 4 fields is rejected.
- The page `/sources` shows the `origin` when it is a real name (for example `Docker`). When the `origin` is empty,
  `unlabeled`, starts with `.`, or is a tool default (`Freight`, `debs`, `aptly`, `reprepro`, `Artifactory`, `Nexus`),
  it shows the `label` if there is one, else the `repo`. The raw `origin` stays visible as small text.
  `dpkg-status` is shown as "Local .deb / no archive".

### `patchsight.rpm.origin`

Why: an RPM package that does not come from the distribution (for example from the Docker repository, or from EPEL)
gets no advisory of the distribution. An admin must know this. This is the item of RPM hosts for what
`patchsight.dpkg.origin` does on Debian and Ubuntu.

```
#pw-v1 rpm-origin
@distro\tknown|unknown
<name>\t<version>\t<origin>\t<label>\t<repo>
```

The format is the one of `patchsight.dpkg.origin`. These rules are different:

- RPM does not record the repository. The decision uses the **vendor** tag of the package (`rpm -qa --queryformat
  '%{VENDOR}'`). A Red Hat family host accepts its own vendor and `Red Hat, Inc.` (the clones rebuild Red Hat sources).
  A SUSE host accepts `SUSE LLC` and `openSUSE`. EPEL packages (vendor `Fedora Project`) are reported on a Red Hat family
  host.
- `origin` is the vendor with every character outside `A-Za-z0-9._+-` replaced by `-`. Example: `Docker, Inc.` becomes
  `Docker-Inc.`. It is `unknown-vendor` if the package has no vendor tag.
- `label` and `repo` are empty.
- The line `@distro unknown` means that `/etc/os-release` does not name a distribution that the script knows. No
  package lines follow.
- A host without `rpm` prints `@absent`.

### `patchsight.unmanaged.files`

Why: a program in `/opt`, `/srv`, `/var/www`, `/var/opt`, `/usr/local`, a home folder or a temporary folder was not installed by a package manager. So no distribution advisory covers it.

```
#pw-v1 unmanaged-files
<path>
```

The item lists what the package manager does not manage (dpkg on Debian and Ubuntu, rpm on RPM hosts; the script asks
`rpm -qf` for each path):

- top-level entries in `/opt`, `/srv`, `/var/www` and `/var/opt` (an empty directory and `lost+found` are skipped);
- files in `/usr/local/bin` and `/usr/local/sbin`;
- non-empty directories directly below `/usr/local/lib` and `/usr/local/share`, except `/usr/local/lib/patchsight`
  (that folder holds the PatchSight scripts).

- executable files in the home folders, `/root`, `/tmp`, `/var/tmp` and `/dev/shm`, up to 4 levels deep. In a `bin` folder
  (for example `~/.local/bin`, `~/bin`, `~/go/bin`, `~/.cargo/bin`) symlinks are listed too.

The scan of these user and temporary folders follows these rules:

- It is read-only. It never runs or opens a found file.
- It never follows a symlink and never leaves the file system of the folder.
- It skips trees that hold no user programs: `node_modules`, `.cache`, `.git`, `.npm`, `.rustup`, `snap`,
  `.cargo/registry`, `.local/share` and `go/pkg`.
- All these scans together get at most 15 seconds (the item timeout is 30 seconds). If the time runs out, the list ends with `@truncated time <n>`.
- These entries have their own cap of 100. A longer list is not cut: the script merges the entries into their folders (see below).
- The `zabbix` user cannot read the home folders of other users or `/root`. The script stays silent for such a
  folder. The programs there are then not scanned. To cover them, turn on the root discovery (next section).

**Root discovery (optional, `pw-discover-scan.service`).** A root job finds what the `zabbix` user cannot see. The job
runs every night, writes `/var/lib/patchsight/discover.txt` (mode 0640, `root` and the group of the agent user) and reads
only. It never runs or opens a program. `pw-unmanaged-files.sh` reads this file. The job finds:

- executable files and symlinks in a `bin` folder of `/root` and of each home folder (same rules and same 4 levels as above);
- the programs that systemd units start: the absolute path after `ExecStart=`, `ExecStartPre=`, `ExecStartPost=`,
  `ExecStop=` and `ExecReload=` in `/etc/systemd/system`, `/usr/local/lib/systemd/system` and `/etc/systemd/user` (unit files,
  drop-ins, and the target of a linked unit that is not a distribution unit). When the program is an interpreter (`sh`,
  `bash`, `python`, `perl`, `ruby`, `node`, `php`, `env`), the first absolute path in its arguments is the script.
  A path with `%` or `$` is skipped;
- the programs that cron jobs start: each word that is the absolute path of an executable file in `/etc/crontab`,
  `/etc/cron.d/*`, `/var/spool/cron/crontabs/*` and `/var/spool/cron/*`.

Paths below `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/libexec`, `/lib` and `/usr/share` are skipped: the
package manager owns them. A home folder (or a folder below it) that the job cannot read, for example an NFS export with
`root_squash`, is an `@unreadable <path>` line; the item takes it over. The job lists at most 300 paths; a longer list ends with `@truncated cap <n>` and a search that
runs out of its 100 seconds ends with `@truncated time <n>`. The format of the file:

```
#pw-v1 discover
@generated\t<UTC time>
<path>
@class <class> <path>
@unreadable <path>
@truncated <cap|time> <n>
```

`pw-unmanaged-files.sh` uses the file only when it has this header and is not older than 3 days. Then it adds the paths to
its candidates (they pass the same package check), and it no longer scans `/home` and `/root` as the `zabbix` user. These
paths are one group with a cap of 100, merged into folders when over the cap. A path below a folder that is listed anyway is
dropped. Without the file, with an old or a wrong file, nothing changes. A cut mark of the file ends the item list with
`@truncated`, too.

Turn it on with `sh install.sh --discover-scan`, or copy `pw-discover-scan.service` and `pw-discover-scan.timer` to
`/etc/systemd/system/` and run `systemctl enable --now pw-discover-scan.timer`. The service is hardened like the language scan (only
`CAP_DAC_READ_SEARCH` and `CAP_CHOWN`, no network, writes only to `/var/lib/patchsight`).

**Classes.** A listed path may be followed by a line that says what the path is:

```
@class <own-script|compose-stack|data-dir> <path>
```

The class comes from file properties on the host (`pw-classify.sh`), never from a list of names:

| Class | Rule |
|---|---|
| `own-script` | A regular file directly in `/usr/local/bin` or `/usr/local/sbin` (no symlink) of at most 64 KiB, with no NUL byte in the first 4 KiB, that starts with `#!` and names a shell (`sh`, `bash`, `dash`, `ash`, `ksh`, `zsh`) or Python as its interpreter (also through `env`). A script that has a marker of a package ecosystem (`RubyGems`, `pkg_resources`, `__requires__`, `console_scripts`, `importlib.metadata`, `node_modules`) came from other software and has no class. |
| `compose-stack` | A folder that holds `compose.yaml`, `compose.yml`, `docker-compose.yaml` or `docker-compose.yml` (a regular file) and no program (the same test as for `data-dir`). The containers of the stack are scanned by the Docker items. |
| `data-dir` | A folder directly below `/srv`, or `/var/www/html`, or `/usr/local/share/ca-certificates`, `/usr/local/share/sgml`, `/usr/local/share/xml`, `/usr/local/share/man`, with no program: no file that has an execute bit, no file of a program language (`.php`, `.phtml`, `.phar`, `.cgi`, `.fcgi`, `.pl`, `.pm`, `.py`, `.pyc`, `.rb`, `.sh`, `.jsp`, `.asp`, `.aspx`, `.js`, `.mjs`, `.cjs`, `.class`, `.jar`, `.war`, `.ear`) and no compiled program (`.so`, `.dll`, `.exe`, `.node`, `.wasm`) up to 4 levels deep. A folder deeper than that gives no class. |

The path stays in the list. A class is no finding and no proof of safety: it says that the path is not third-party
software that needs a vulnerability feed. PatchSight shows the class and does not count the path as unknown software. A path that the
script cannot look at (no read permission, time out, any doubt) has no class and stays unknown. At most 200 class lines are
sent (the script classifies for 8 seconds at most); PatchSight keeps 200 and ignores a class it does not know. A class of the
programs item (`patchsight.unmanaged.procs`) is ignored. An old agent sends no class line.

PatchSight shows these entries as "Not scanned". A file under `/tmp`, `/var/tmp` or `/dev/shm` has the origin
"File in a temporary folder - check it".

The script does not scan `/var/lib`. That folder holds mostly program state (databases, caches, container storage), so
a scan would add much noise and find few programs.

The item holds at most 200 entries (100 for the home folders and temporary folders). A longer list is **not cut**. The
script merges the entries into their folders, level by level, until the list fits. For example 300 programs in
`/home/u/proj1/bin` ... `/home/u/proj30/bin` become 30 folder entries. A folder entry stands for everything below it, so
no program is lost. Only when the list does not fit even at the top folder, or when the search runs out of time, the list
ends with this line, and the item is then also in `truncated_items`:

```
@truncated <cap|time|unreadable> <n>
```

- `cap`: the cap was hit. `time`: the search of the home folders ran out of time. `unreadable`: there are more
  `@unreadable` lines than the script prints.
- `<n>` is the number of paths (or `@unreadable` lines) that were listed.
- An old agent script prints only `@truncated`. PatchSight reads it as `cap` with an unknown count. A PatchSight
  version that does not know the new line counts it as a line that cannot be read: the item is incomplete too.
- PatchSight stores the reason of each incomplete item (table `item_cut_reasons`). The host page shows one sentence per
  item with the action that fixes it. A host row stored before this change has no reason and shows the general text.

**Paths without read permission.** The script runs as the user `zabbix`. A directory that this user cannot read
(for example a root-only `/opt/containerd`, or a scanned folder with mode 700) is reported with a line after the
entries:

```
@unreadable <path>
```

- The path is the entry or the scanned folder that could not be opened. A root-only entry below `/opt` is also
  listed as a normal entry (unreadable counts as not empty).
- The line is no entry and no rejected line. At most 200 such lines are sent. More lines are cut and the list ends with
  `@truncated unreadable 200`.
- PatchSight stores the paths (table `unreadable_paths`), shows them on the host page as "not scanned (no read
  permission)", puts the item in `truncated_items` and counts each path as not covered. They are listed in the coverage
  gaps of the vulnerability check and of the MCP tools as `path-not-readable`. A path without read permission is never
  clean.
- Optional root helper (off by default): see docs/INSTALL.md, "Root helper". While it is switched on, one line after
  the header gives its state: `@root-helper ok <age in seconds>`, `@root-helper stale <age in seconds>`,
  `@root-helper missing` or `@root-helper failed <reason>`. No line means switched off. PatchSight stores it
  (`hosts.root_helper`) and `patchsight doctor` shows it. Every state other than `ok` puts the item in
  `truncated_items`. A second state line, a state line that cannot be read or an `ok` with an age above 3600 counts as a
  bad line, and the state is then `failed`. The age is the uptime since the helper run started. With the helper, an entry directly
  below `/opt`, `/srv`, `/var/www` or `/var/opt` that the script could not open is no `@unreadable` line any more when
  the helper listed that folder and the entry is in its result: non-empty, or empty with the same device, inode and change time. The
  `@unreadable` line stays when the helper is off, has no usable result, or cannot vouch for the entry. With the helper
  switched on, the plain `/opt/containerd` exception does not apply.
- A scanned folder that is a symlink (for example `/var/www`) is not followed. It is reported as `@unreadable`.
- A home folder, `/root` or a temporary folder (or a folder below one) that the `zabbix` user cannot open is reported as
  `@unreadable` too. A confirmed program in it is then unknown, not gone: its findings stay open.
- Exception without the helper: `/opt/containerd`. Docker (containerd) creates this folder at run time. No package
  owns it. It has mode 711 (the `zabbix` user can enter it but cannot list it), belongs to `root` and holds only the
  empty folders `bin` and `lib`: containerd runs plugin programs only from them. The script does not report it as
  unreadable when it has this plain layout (owner `root`, mode 711, the folders `bin` and `lib`, no other subfolder).
  Any other mode, owner or an extra subfolder keeps the `@unreadable` line. A file that someone puts into `bin` or
  `lib` is only seen with the root helper.
- The `patchsight.unmanaged.procs` item has no such line: it reads only `/proc/<pid>/cmdline`, and a process that
  this user cannot read does not show up as a path.

### `patchsight.unmanaged.procs`

Why: a running program that belongs to no package is outside the scan. This holds even when the program is not in the folders above.

```
#pw-v1 unmanaged-procs
<path>
```

A *process* is a program that runs right now. The item lists the executables of running processes that belong to no
package.

- For interpreters (perl, python*, php*, ruby*, node, java, sh, bash, dash, zsh) it lists the script path from the
  command line. Example: `/usr/bin/perl /usr/local/bin/x` becomes `/usr/local/bin/x`. The interpreter is also listed
  if it is itself unmanaged.
- It lists only the path, never the command line.
- It always lists a program that runs from `/home`, `/root`, `/tmp`, `/var/tmp` or `/dev/shm`, also when the path
  looks owned. A program from `/tmp`, `/var/tmp` or `/dev/shm` is also a security signal. The software tab shows it
  as "Program from a temporary folder - security signal".
- A program whose file is deleted, but that still runs, ends with ` (deleted)`. Example: `/tmp/x (deleted)`. The
  software tab shows it as "Deleted program that still runs - security signal". A deleted file of an owned package
  (the package was updated, the process runs the old file) is not listed.
- It skips container processes (cgroup names docker, kubepods, libpod, lxc, crio).
- It holds at most 200 paths. A shortened list ends with `@truncated`.

Limits of the method:

- The `zabbix` user can read `/proc/<pid>/exe` only for its own processes (or with the ptrace capability). For
  other processes the path comes from `argv[0]` (the first word of the command line). Then a deleted file is not
  visible, and a relative `argv[0]` is not captured.
- Processes that rewrite their title are not captured.
- Relative script paths are not captured.

Path field for both items: `^/[A-Za-z0-9._+/@-]{0,254}( \(deleted\))?$`. The agent scripts replace other characters with `_`. An item
holds at most 1000 lines.

## Python, npm, composer, Cargo, Go and Maven packages (`patchsight.lang`)

Why: Trivy also knows advisories for the package systems `pypi` (Python), `npm` (JavaScript), `composer`
(PHP), `cargo` (Rust), `golang` (Go) and `maven` (Java). These packages live outside the package manager of the operating system: pip, virtual environments, `~/.local` and `node_modules`. This item reports
them. Trivy finds them through an [SBOM](GLOSSARY.md#sbom) (a list of all software parts of a host).

These packages are often in home directories (mode 0700) that the unprivileged `zabbix` user cannot read. So a **root
systemd job** does the work:

1. The job `pw-lang-scan.service` runs every night. The timer has a random delay.
2. The job writes its result atomically to `/var/lib/patchsight/lang.txt` (mode 0640, owner root, group of the Zabbix agent user).
   The file lists paths below private home directories. Other users must not read it.
   The script finds the group with `id -gn zabbix`. Set `PW_AGENT_GROUP` (or `PW_AGENT_USER`) in
   `/etc/patchsight/lang-scan.env` when the agent runs as another user.
   When no group is found, the file stays mode 0600 and the item becomes unsupported.
   The crypto and firmware scans write their files the same way.
3. The UserParameter `pw-lang.sh` only reads that file.

The job is hardened. These are the settings (for developers; you do not need to change them): `ProtectSystem=strict`,
`ProtectHome=read-only`, only `/var/lib/patchsight` is writable, `PrivateNetwork`, `NoNewPrivileges`,
`CapabilityBoundingSet=CAP_DAC_READ_SEARCH`, Nice and IO idle priority, and a start timeout (`TimeoutStartSec`). Setup commands are in "Set it
up", Step 3.

```
#pw-v1 lang
@generated\t<UTC, RFC 3339, e.g. 2026-11-08T03:12:45Z>
@truncated\t0|1
<ecosystem>\t<name>\t<version>\t<example_path>\t<count>
```

- `ecosystem` is `pypi`, `npm`, `composer`, `cargo`, `golang`, `maven`, `gem`, `cpan`, `gomain`, `gemmain`, `probe` or `plugin`. The row type `plugin` is described in "Plugins of web applications" below. The row type `gomain` is the program itself: see "Compiled Go and Rust programs".
- After the rows, the file can hold lines `@unreadable <path>`: a folder that the job could not open, even as root
  (for example an NFS export with root squash). The job does not fail for such a folder. It lists at most 200
  of them. PatchSight shows each as "not scanned (no read permission)" on the host page, counts it as not covered and
  lists it in the coverage gaps. A line that is invalid or beyond the cap puts the item in `truncated_items`.
- There is one line per `(ecosystem, name, version, role)`.
- `example_path` is the first location found (sorted).
- `count` is the number of locations.
- `@truncated\t1` means the list is partial. The job sets it when it cut the list at a limit, and when a file or
  folder vanished during the scan (a local user can delete or replace its own files while the job runs).
  PatchSight then shows the host as not fully covered.
- The job reads at most 5000 plain `pom.properties` files and at most 2 MiB of them in total. These files also use
  the time budget of the jar scan. A hardlink farm makes thousands of paths of one file, so the job needs a cap.
  A file beyond a cap is not read, and the list is marked `@truncated 1`.
- A file that blocks a read (a FIFO in place of a file) fails the run. Each call that reads files has a time limit.
  A failed run writes no result. The old file ages out and the item becomes unsupported (unknown).
  The reason is in the journal of `pw-lang-scan.service`.

**Sources.** The job reads metadata only and never runs anything:

- `*.dist-info/METADATA` and `*.egg-info/PKG-INFO` (`Name:` and `Version:`) in `site-packages` and `dist-packages`.
- `node_modules/<name>/package.json` and `node_modules/@scope/<name>/package.json`. The `name` must match the
  directory. Nested folders are also read.
- Roots: `/home /root /opt /srv /var/www /var/opt /usr/local /usr/lib/node_modules`, and the system Python folders
  `python3` and `python3.*` in `/usr/lib` and `/usr/lib64` (rpm and Arch hosts use versioned names). A folder of
  these that cannot be read or entered is an `@unreadable` line.
- The job never searches container storage: `/var/lib/docker`, `/var/lib/containers`, `/var/lib/lxc`, `/var/lib/lxd`,
  `/var/lib/incus`, and rootless `~/.local/share/containers`, `~/.local/share/docker`, `~/.local/share/incus`.

**composer** covers PHP applications from release tarballs, such as GLPI (an IT asset management program), and their
bundled libraries. *Vendor* is the folder `vendor/`, where PHP applications keep their libraries. The job reads these
files:

- `vendor/composer/installed.json` (Composer 1 and 2). It gives the `name` and `version` of each package. A leading `v`
  is dropped. Development and branch versions such as `dev-main` and `1.x-dev` cannot be matched. The job skips them.
- `vendor/composer/installed.php`. It gives the root package, which is the application itself (`'name'` and
  `'pretty_version'`).

How the job finds the version of an application:

1. If the root version is a placeholder or a branch (`dev-main`, `1.0.0+no-version-set`), look for one file
   `version/<x.y.z>` next to `vendor/`. GLPI ships this way, and its root is only `glpi/glpi` with a placeholder. That
   file name is then the version.
2. If there is no such file, the application is listed with the version `unknown`. This means: detected, but not
   matchable. It is **not covered**, and never "clean". The version `unknown` is allowed only for `composer` and for the marker row of the lockfile systems (see "Cargo, Go and Maven").

**Role.** The path in the line decides the role, never the name:

| Path ends with | Role |
|---|---|
| `.../vendor/composer/installed.php` | application (root package) |
| `.../installed.json` | bundled library |

Take the same name and version as an application at one path and as a library at another path. They are two lines. The
role is part of the key that removes duplicates.

**A found application is not covered, unless you map it to a GitHub repository.** This is true even when it
has a version. It is also true when Trivy reports findings. Trivy's database only has GitHub advisories for packages from a
registry. So "0 findings" and "unknown" look the same. The exception: you mapped the application to a GitHub repository
in `[advisories]`, and the conditions in "GitHub repository advisories" below hold. Libraries are matched, and they do not
count as not covered. The findings of the application stay visible.

More rules for composer:

- Roots: `/var/www /srv /opt /usr/local /usr/share /home /root`.
- The composer name is lower case `vendor/name` and matches `^[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$`.
- The version starts with a digit and contains neither `dev` nor `no-version-set`.
- The file, the item and the unit are the same as for pypi and npm.

**Plugins of web applications** (row type `plugin`). A *plugin* is an add-on of a web application. The most vulnerabilities
of web applications are in plugins, and no package manager knows them. This part is **off by default**. It has two
switches, and both must be on:

- On the host, set `PW_PLUGINS=1` for `pw-lang-scan.service`. Put the line in `/etc/patchsight/lang-scan.env` (the service
  reads this file if it exists). The agent install does not make the directory `/etc/patchsight` on every host. Make
  it first if it does not exist (`install -d -m 0755 /etc/patchsight`).
- On the PatchSight server, set `enabled = true` in `[app_plugins]`. If it is off, PatchSight drops the plugin rows.

The line has the same five fields. The name is `<app>/<kind>/<slug>`, for example `wordpress/plugin/akismet`. The version is
`unknown` if the metadata has no usable version. The file is read, never run, and never included.

| Application | File that the job reads | What it reads |
|---|---|---|
| WordPress plugin | `wp-content/plugins/<slug>/*.php` and `wp-content/plugins/<slug>.php` | The header lines `Plugin Name:` and `Version:` in the first 60 lines |
| WordPress theme | `wp-content/themes/<slug>/style.css` | `Theme Name:` and `Version:` |
| Drupal 8 and later | `*.info.yml` below `modules`, `themes` or `profiles` | `type:` (`module`, `theme` or `profile`) and `version:`. The job skips `core` and test folders, and the placeholder `VERSION` |
| Nextcloud and ownCloud | `apps/<id>/appinfo/info.xml` and `custom_apps/<id>/appinfo/info.xml` | `<id>` and `<version>`. Both are listed as `nextcloud` |
| GLPI plugin | `plugins/<dir>/setup.php` | `define('PLUGIN_<NAME>_VERSION', '...')` |
| Joomla | The manifest of a component, module, plugin or template | `<extension type="...">` and `<version>`. The slug is `com_x`, `mod_x`, `plg_<group>_<name>` or `tpl_<name>` |
| Moodle | `<type>/<name>/version.php` | `$plugin->component` and `$plugin->release` (or `$plugin->version`). The job lists it only below a folder that has `lib/moodlelib.php` |

Not covered: Drupal 7 `*.info` files, WordPress `mu-plugins`, plugins that have no metadata file in these places and the
plugins of other applications. A plugin that is not on the list can still be installed.

Limits: at most 2000 plugin rows (more are cut and the line `@truncated 1` is set) and at most 20000 metadata files are read.
The job uses the same roots and the same dpkg filter as composer. The names are validated: `<app>` is lower case,
`<kind>` is 3 to 16 lower-case letters and `<slug>` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`. A row that fails is counted
as rejected.

**Coverage.** No advisory source exists for plugins in PatchSight yet. So every plugin is **not scanned**, never clean. The
host page lists them in the section "PHP applications and their advisory coverage" and in the software list. The table
`app_plugins` keeps them (docs/DATA-LOCATIONS.md).
- An older PatchSight version drops the line with the unknown ecosystem and counts it as a rejected line. The rest stays
  valid. You need to do nothing, but update PatchSight to see the composer lines.

### Ruby gems, Perl distributions and version-file probes

The job also finds software that a package manager of the system does not know. It only reads files and never runs them.
Files that belong to a dpkg package are skipped.

| Row | Name | Version | Source |
|---|---|---|---|
| `gem` | gem name | `2.3.1` | `specifications/*.gemspec` below the search roots, `/var/lib/gems` and the directories in `PW_GEM_HOMES` (space separated, for the `GEM_HOME` of a service user). The job reads `s.name` and `s.version` from the spec. The file name must be `<name>-<version>[-<platform>].gemspec`. If the spec and the file name disagree, the job writes no row. The path is the gemspec. |
| `gemmain` | gem name | version of the installed gem, or `unknown` | A RubyGems wrapper script (a small executable below a `bin` directory with a `#!...ruby` line and `Gem.activate_bin_path('<gem>', ...)` or `Gem.bin_path('<gem>', ...)`). The version is the one of the gemspec. If several versions are installed, it is the highest one: that is the one the wrapper starts. A wrapper that pins `version = "= x.y.z"` gets this version if a gemspec for it exists. Without a gemspec the version is `unknown`. The path is the wrapper. PatchSight stores it as a `gem` package with the role "program". |
| `cpan` | distribution name (`libwww-perl`) | `6.72` or `unknown` | `MYMETA.json`, `META.json`, `MYMETA.yml` and `META.yml` below a directory named `perl`, `perl5` or `perl<version>`: the keys `name` and `version` of the top level. `.packlist` files below `auto/` give the name from the directory (`auto/Foo/Bar/.packlist` is `Foo-Bar`) with the version `unknown`. A `.packlist` row is dropped when a META file names the same distribution. |
| `probe` | probe id (`glpi-agent`, `glpi`, `apache-httpd`, `webdavcgi`) or `file-<directory name>` | dotted number (`1.7.2`) or `unknown` | See the table below. The path is the install directory. |

The job does not read a gemspec, a `META` or `.packlist` file or a probe file of 256 KiB or more. Such a file marks the result
as partial (`@truncated 1`), and so does a program of 256 MiB or more when programs are read.

The probes read one fixed place each. A version that is not a dotted number (up to four parts) is written as `unknown`.

| Probe id | File (below the install directory) | What is read |
|---|---|---|
| `glpi-agent` | `lib/GLPI/Agent/Version.pm` | `our $VERSION = "..."` |
| `glpi` | `inc/define.php` (GLPI 10) or `src/autoload/constants.php` (GLPI 11) | `define('GLPI_VERSION', '...')` |
| `apache-httpd` | `include/ap_release.h` or `include/apache2/ap_release.h` | `AP_SERVER_MAJORVERSION_NUMBER`, `AP_SERVER_MINORVERSION_NUMBER` and `AP_SERVER_PATCHLEVEL_NUMBER` |
| `webdavcgi` | `webdavcgi/sources/CHANGELOG`, `webdavcgi/CHANGELOG` or `webdavcgi/VERSION` | the first non-empty line, which must start with the version |
| `file-<name>` | `VERSION` or `version.txt` | one line with a dotted version, only when the directory also holds an executable file with the name of the directory (or in `bin/`) |

The directories `node_modules`, `vendor`, `site-packages` and `dist-packages` are not searched for probes. The probe id is
the only link to a product: PatchSight maps it to a name and an NVD product with the shipped list
`internal/knownmod/known_probes.toml`. A generic `file-` row never gets an NVD product.

Python packages in `/usr/local/lib/python3*/` (`site-packages` and `dist-packages`) are read as for any other Python
directory: `*.dist-info/METADATA`, `*.egg-info/PKG-INFO` and the single file `*.egg-info` of distutils installs.

Trivy matches `gem` rows (purl `pkg:gem/<name>@<version>`). Trivy has no advisory source for Perl, so PatchSight does not send
`cpan` rows to it: they are inventory only and count as **not covered**.

### Cargo, Go and Maven (lockfiles)

The job also reads the files that pin dependency versions. The names of the ecosystems are the names of the purl
types. They map to the OSV ecosystems crates.io (`cargo`), Go (`golang`) and Maven (`maven`).

| Ecosystem | Name | Version | Source |
|---|---|---|---|
| `cargo` | crate name | `1.0.150` | `Cargo.lock`: each `[[package]]` that has a `source` (registry or git). The crates of the workspace have no `source` and are skipped. |
| `golang` | module path, case kept (`github.com/gin-gonic/gin`) | with `v` (`v1.9.0`, `v2.0.0+incompatible`) | `go.mod`: each `require` entry, single line or block, `// indirect` included. |
| `gomain` | module path of a compiled Go program | with `v`, a pseudo version, or `unknown` | The build info of a Go binary (needs `PW_LANG_BINARIES=1`). The path is the binary. PatchSight stores it as a `golang` package with the role "program". |
| `maven` | `group:artifact` | `31.0-jre` | `gradle.lockfile` and `*-gradle.lockfile` (`group:artifact:version=configurations`). |
| `maven` | `group:artifact` | `2.14.1` | `pom.xml`: each `<dependency>` of the project (also in profiles) with a literal version, a version from the `<properties>` of the same file, or a version from the `<dependencyManagement>` of the same file. |
| `maven` | `group:artifact` | `1.2.3` | `META-INF/maven/<group>/<artifact>/pom.properties`, inside `*.jar` and `*.war` files (read with `unzip -p`, never extracted) or as a plain file (unpacked archive). A jar that holds many artifacts (shaded jar) gives many rows. |

`go.sum` is not read. It lists hashes of modules that the build may not use, so it is not a list of what runs.

**Not scanned is never clean.** If the job cannot read a file, or the file is not a complete list, it writes one marker
row for the ecosystem: `<ecosystem>\tunparsed-lockfile\tunknown\t<example_path>\t<count>`. `count` is the number of such
files. PatchSight never sends this row to Trivy. It counts as **not covered** on the host (like an application), and the
"Software" tab shows it. These cases make a marker row:

- The file is bigger than its limit (`Cargo.lock` and `gradle.lockfile` 8 MiB, `go.mod` 1 MiB, `pom.xml` 2 MiB), or the
  job cannot read it, or it is empty.
- `Cargo.lock` has no `[[package]]` entry, or a package with a `source` has no valid name or version.
- `go.mod` has no `module` line, has a line that the job does not know, or a `require` entry that is not
  `module version`. A `go.mod` with a `go` directive older than 1.17 (or none) is not a full list: older Go versions leave
  out the indirect modules. A `replace` directive changes what is built. In these two cases the job reports the modules it
  found and also the marker row.
- `gradle.lockfile` has a line in another form than `group:artifact:version=...`.
- `pom.xml` is not well-formed (for example unbalanced tags or CDATA), or a dependency has a version that the job cannot
  resolve: the version comes from a parent POM or an imported BOM, uses a range such as `[1.0,2.0)`, or uses a
  property that the file does not define. Dependencies that a parent POM adds are read only if the pom.xml of the parent
  is on the host too. Transitive dependencies are not in a `pom.xml`.
- A jar has no `pom.properties` (not built by Maven, or the metadata was removed), cannot be opened, is bigger than
  512 MiB, or holds nested jars (`BOOT-INF/lib`, `WEB-INF/lib`, `APP-INF/lib`, `lib/`). The nested jars are not read.
  If `unzip` is not installed, the job reads no jar and reports each jar as not scanned.

Limits of the job: at most 2000 jars (the rest is reported as not scanned), 240 seconds for all jars together, 10 seconds
for one jar, 120 seconds for all lockfiles together. The search uses the roots and the depth of Python and npm. It
does not enter `node_modules`, `vendor`, `pkg/mod`, `.m2`, `.gradle` and `.cargo/registry`. These folders are dependency
caches that hold files of other projects. The jar search also enters `vendor`.

### Compiled Go and Rust programs (switch, off by default)

A program that was built and copied to a host has no lockfile next to it. The job can read the dependency list that the
build put inside the program. This is **off by default**. To switch it on, put `PW_LANG_BINARIES=1` in
`/etc/patchsight/lang-scan.env` on the host (the unit file reads this file; the dash in `EnvironmentFile=-` means that the
file is optional). Make the directory `/etc/patchsight` first if it does not exist. Without the switch the job does not
open any program.

What the job does (it only reads, it never runs a program):

- It looks for executable regular files from 100 KiB to 256 MiB below the roots of Python and npm (`/opt` included, down to 14 levels, so
  `/opt/<product>/bin/<program>` is found). A program that a dpkg package owns is not read, because the package list covers it. Files that belong to a
  dpkg package are skipped. `node_modules` is searched, because tools such as `esbuild` ship Go programs. `.m2`, `.gradle`,
  `.cargo/registry` and `pkg/mod` are not searched.
- One `grep` pass keeps ELF files that hold the Go build info marker, a Rust toolchain path (`/rustc/`) or the section
  name `.dep-v0`.
- **Go** (Go 1.18 and later). The job reads the build info block of the program: the Go version and the module list.
  Rows: `golang stdlib <go version without "go">` (for example `1.22.3`; `go1.21` becomes `1.21.0`) so that Go standard
  library CVEs match, and one `golang <module> <version>` row for each `dep` entry. For a replaced module (`=>`) the
  replacement is listed. The program's own module (the `mod` line) is listed as the row
  `gomain <module path> <version> <path of the program>`. PatchSight calls it a software module
  (see `docs/SOFTWARE-MODULES.md`). The version comes from these sources, in this order:
  1. The `mod` version, if it is a release (`v1.4.2`).
  2. The version is `(devel)` or empty (a build from a source tree): the value of a linker flag `-X <name>=<value>` in the
     build settings. The name must end in `version` or `Version`. A name that is exactly `version` (any case) wins.
     The value must be a version number such as `0.107.52` (a leading `v` is added).
  3. The VCS revision as a pseudo version: `v0.0.0-<UTC time of the commit as yyyymmddhhmmss>-<first 12 characters of the revision>`.
     Without a commit time the time part is `00010101000000`.
  4. Nothing usable: the version is `unknown`.

  A program without a module path that a site can serve (the path has no dot in its first element, for example
  `command-line-arguments`) gets no `gomain` row: it has no identity. A pseudo version names a source tree and not a release,
  so PatchSight shows the module but does not match it to a vulnerability feed.
- **Rust** with [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable). The job reads the section
  `.dep-v0` (zlib compressed JSON) and writes one `cargo <crate> <version>` row for each package whose source is not
  `local`. Build dependencies are listed too (a false alarm is better than a missed vulnerability). Only ELF64 files
  with little endian byte order are read.

**Not scanned is never clean.** These cases write the marker row `golang unparsed-lockfile unknown <path>` or
`cargo unparsed-lockfile unknown <path>`:

- A Go program with an older build info format (before Go 1.18), a damaged block, a version string that the job does not
  know, or a module with a version that is not usable (for example a replacement by a local path).
- A Rust program (it holds a `/rustc/` path) without a readable `.dep-v0` section. Most Rust programs are built with
  plain `cargo build`, so they show as "not scanned" until someone builds them with cargo-auditable.

The limits are 3000 programs and 240 seconds for all programs together, 20 seconds for one `grep`. If the job reaches a
limit, it sets `@truncated 1`. Programs written in other languages, and Go or Rust programs that are not ELF files, are
not found. Jars and wars were already read (see above); a jar without `pom.properties` stays a marker row, because the
`MANIFEST.MF` file does not name a Maven coordinate.

Rules for the new rows:

- cargo name `^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`.
- golang name `^[A-Za-z0-9][A-Za-z0-9._~/-]{0,213}$`.
- maven name `^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}:[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`.
- The name `unparsed-lockfile` is only valid with the version `unknown`, and only for these three ecosystems.
- The key that removes duplicates is `(ecosystem, name, version, role)`. Go and Maven names keep their case. The other
  names are compared in lower case.
- An older PatchSight version drops the rows of these ecosystems and counts them as rejected lines. The rest stays valid.

**More rules for the whole item:**

- Files that belong to a dpkg package are skipped (`/var/lib/dpkg/info/*.list`, read once). They are already covered as
  deb packages.
- The item holds at most 5000 lines. If the job cuts the list, it sets `@truncated 1`. There is no silent cut.
- PatchSight checks these patterns: pypi name `^[A-Za-z0-9][A-Za-z0-9._-]{0,213}$`; npm name `^(@scope/)?name$` with the
  characters `[A-Za-z0-9._~-]`; version `^[A-Za-z0-9][A-Za-z0-9.+_~!-]{0,63}$`; path as above; count `1..9999999`.
  PatchSight drops duplicate keys.

**State.** The state is **unknown**, and never "0 packages", in these cases:

- The file is missing, unreadable, or older than 3 days. Zabbix then marks the item "not supported".
- The header or `@generated` is invalid.
- `@generated` is older than 72 hours, or in the future.

A fresh list without lines means: nothing found. While the state is unknown, PatchSight repeats the scan without
language packages. The last known language findings stay, and the UI marks them "last known".

**CVE match.** For each package, PatchSight puts one component in the SBOM:

| System | Component |
|---|---|
| pypi | `pkg:pypi/<name>@<version>` (name in lower case, each of `-_.` becomes `-`) |
| npm | `pkg:npm/<name>@<version>` (a scope is written as `%40scope/name`) |
| composer | `pkg:composer/<vendor>/<name>@<version>` (applications with version `unknown` do not go in) |
| cargo | `pkg:cargo/<name>@<version>` |
| golang | `pkg:golang/<module path>@<version>` (each path segment is escaped, `+` becomes `%2B`) |
| maven | `pkg:maven/<group>/<artifact>@<version>` |

The marker row `unparsed-lockfile` does not go in. Findings of these systems have the ecosystem `cargo`, `golang` or
`maven` and the path of the file or jar.

When the package set changes, the SBOM hash changes, and a new scan runs. Findings carry the ecosystem and an example
path.

Limit: the GitHub advisory database (and so Trivy) only knows packages that someone published in a registry. GLPI itself
is not on Packagist (the main composer registry), so it has no advisories there. Its bundled libraries (twig, symfony and
others) are matched. The application itself is not, and the UI says so. Language findings **never** create an
apt or Semaphore fix proposal. The proposal text is "manual fix needed". (Semaphore is the tool that runs the fix
playbooks.)

## Cryptography inventory (`patchsight.crypto.host`)

Why: PatchSight shows which cryptography algorithms each host offers (SSH, TLS, certificates, OpenSSL settings) and flags
the weak ones. PatchSight does not connect to the hosts. Each host tests itself, and this item carries the result.
The item is read only when `[cryptography] enabled = true` (see [CRYPTO-EXPOSURE.md](CRYPTO-EXPOSURE.md)).

The key `patchsight.crypto.host` is not the same as the status keys `patchsight.crypto[...]` of the `PatchSight status`
template. Those are on the PatchSight host.

How it works: the root job `pw-crypto-scan.sh` (timer `pw-crypto-scan.timer`, daily) writes
`/var/lib/patchsight/crypto.json` in one step. The script `pw-crypto.sh` (UserParameter) only prints that file, and
`pw-compress.sh` wraps it as `#pw-gz1`. A missing file, an unreadable file or a file older than 3 days makes the script exit
with an error, and PatchSight shows the host as not covered.

Format:

```
#pw-v1 crypto
<one line of JSON>
```

The JSON has the field `"format":1`. A newer format makes PatchSight reject the whole value (the host is not covered)
until PatchSight is updated. This is the JSON (text values are ASCII only):

```
{"format":1,"generated":"<UTC, RFC 3339>",
 "openssl":{"present":true,"version":"OpenSSL 3.0.11 ...","config_found":true,"seclevel":2,
   "settings":[{"k":"MinProtocol","v":"TLSv1.2"},{"k":"CipherString","v":"DEFAULT:@SECLEVEL=2"}],"crypto_policy":""},
 "ssh":{"present":true,"ports":[22],"kex":[...],"ciphers":[...],"macs":[...],"hostkeyalgorithms":[...],
   "pubkeyacceptedalgorithms":[...],"hostkeys":[{"type":"rsa","bits":3072,"fp":"<sha256 hex>"}]},
 "tls":{"ports_total":3,"ports_tested":2,"handshakes":97,"untested_versions":["ssl3.0"],"plain_ports":[3306],
   "endpoints":[{"port":443,"addr":"*","starttls":"","status":"ok","reason":"",
     "versions":["tls1.3","tls1.2"],
     "suites":[{"v":"tls1.2","s":"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384","t":"DH, 2048 bits"}],
     "groups":["X25519","P-256","ffdhe2048"],
     "chain":[{"alg":"rsa","bits":2048,"curve":"","sigalg":"sha256WithRSAEncryption","fp":"<sha256 hex>",
       "subject":"CN=...","issuer":"CN=...","sans":["DNS:..."],"not_after":"..."}],"notes":[]}]},
 "certfiles":[{"path":"/etc/letsencrypt/live/x/cert.pem","cert":{...}}],
 "errors":["tls: ss not found or failed: listening ports unknown"]}
```

Rules:

- `ssh.present = false` means that the host has no `sshd`. This is not an error. `sshd` found but `sshd -T` failed is an
  entry in `errors`.
- An endpoint is one listening address and port. The script tests each distinct address and port pair. Two listeners
  on one port (for example `127.0.0.1:8443` and `10.0.0.5:8443`) are two endpoints. `ports_total` counts the endpoints
  (the name is kept for compatibility), and `ports_tested` counts the tested ones. The sshd port is not tested here.
  An endpoint that the limits skip adds an entry to `errors` (the first 10 are named), so the host is not shown as
  fully covered.
- `tls.endpoints[].status` is `ok`, or `error` (the port answers but no handshake gave data; `reason` says why).
  A port that does not speak TLS is only in `plain_ports`.
- A suite name is the IANA name when the host openssl knows it (`openssl ciphers -stdname`). `t` is the temporary key
  that the server used (`DH, 2048 bits`, `ECDH, prime256v1, 256 bits`, `X25519, 253 bits`). It is how DHE and the
  group size are measured. A suite of TLS 1.3 has no meaningful `t`.
- `groups` are the groups that the server accepted, with the names of openssl. PatchSight turns them into the same
  observations as for a network probe (`ecdhe-x25519`, `dh-2048`, `x25519-mlkem768-hybrid`, and so on).
- `errors` lists every part that could not be read. PatchSight makes an endpoint of the type `agent-scan` with the status
  `error` from it. The host is then at least UNKNOWN.
- Limits of the script: at most 40 endpoints, 800 handshakes in all and 200 for one port, 80 suites for each version, 30
  certificate files and 5 seconds for each handshake. Limits of the parser: at most 200 ports, 100 certificate files, 8
  certificates for each chain, 300 entries in a list and 512 bytes for a text. A value beyond them is rejected.
- Rules that PatchSight applies: a scan older than `[cryptography] agent_max_age` (default 72 hours) or dated more than 1 hour
  in the future makes the host not covered. An item with state 1 (unsupported) is not used, because Zabbix keeps its old
  value. A scan that PatchSight stored already is not stored again.
- The status of the item does not go to `stale_items`. The cryptography pages show the reason (status `no-agent-data`).

The script `pw-crypto-scan.sh` has these environment variables for tests in the lab: `PW_CRYPTO_OPENSSL`,
`PW_CRYPTO_SSHD`, `PW_CRYPTO_SSHKEYGEN`, `PW_CRYPTO_OPENSSL_CNF`, `PW_CRYPTO_PORTS`, `PW_CRYPTO_NO_CERTFILES`,
`PW_CRYPTO_MAX_PORTS`, `PW_CRYPTO_MAX_HS`, `PW_CRYPTO_HS_PORT` and `PW_CRYPTO_TIMEOUT`. Do not set them in production.

## Sandboxed software (`patchsight.sandboxed`)

Why: software in a snap, a flatpak or an AppImage file is not in the package list of the host. Without this item, a
host with such applications can look clean. PatchSight does not connect to the hosts. Each host lists its own
applications, and this item carries the result.
The item is read only when `[sandboxed] enabled = true` (see [CONFIG.md](CONFIG.md), `[sandboxed]`).

How it works: the script `pw-sandboxed.sh` (UserParameter, wrapped by `pw-compress.sh`) runs as the `zabbix` user. It
changes nothing, opens no network connection and needs no root rights. It reads:

- the snaps from `snap list`,
- the flatpak applications from `flatpak list --app --columns=application,version,origin,installation`,
- the AppImage files (`*.AppImage`, any letter case) in `/opt` (3 levels deep), `/usr/local/bin`, and the `Applications`
  and `.local/bin` folders in every home folder.

A tool that is not installed adds no rows. This is not an error. A tool that is installed but fails (for example
`snapd` does not run) makes the script exit with an error. PatchSight then shows the host as not covered, never as
clean.

Format:

```
#pw-v1 sandboxed
@truncated<TAB>0
@unreadable<TAB>2
snap<TAB>firefox<TAB>128.0.3<TAB>latest/stable<TAB>/snap/firefox/current
flatpak<TAB>org.gimp.GIMP<TAB>2.10.38<TAB>flathub<TAB>/var/lib/flatpak/app/org.gimp.GIMP
appimage<TAB>Tabby<TAB><TAB><TAB>/opt/Tabby.AppImage
```

- The second line is `@truncated<TAB>0` or `@truncated<TAB>1`. `1` means the list can be incomplete: the script
  reached its row limit (2000 rows) or a search timed out (5 seconds for each command).
- The optional third line is `@unreadable<TAB><count>`. The script writes it only when the count is above 0. It is the
  number of directories that the `zabbix` user could not read (a home folder, or the `Applications` or `.local/bin`
  folder in it, or a folder below `/opt`). The home folders of most Linux installations are mode 0700 (Debian 12 and
  later), so this is the normal case and not a fault. AppImage files in those folders are not checked. PatchSight
  does not make the host "unknown" for this. It shows one entry in the software list of the host (filter "Snap,
  Flatpak, AppImage"): "N directories not readable: AppImage files there are not checked", state "not scanned". The
  entry counts as 1 in "not covered" (host list and `not_covered` of the status API). The host is not clean for it
  and not unknown. To check those folders, give the `zabbix` user the right to enter them (for example
  `setfacl -m u:zabbix:x` on the home folder, and `r-x` on the `Applications` and `.local/bin` folders). The format
  stays `#pw-v1`: a PatchSight version that does not know the `@unreadable` line treats the item as incomplete
  (`truncated_items`, host unknown). An older agent script that sends `@truncated<TAB>1` for a folder that it cannot
  read keeps the same result. Update PatchSight first, then the agent scripts.
- A row has 5 fields: kind (`snap`, `flatpak` or `appimage`), name, version, origin and path. Version, origin and
  path can be empty. A snap has its channel as origin. A flatpak has its remote as origin. An AppImage has no version and
  no origin. A flatpak in the user installation of the `zabbix` user has no path.
- A header with no rows means that none was found.
- Rules that PatchSight applies: the item must be newer than 24 hours (as for the other items). An item with state 1
  (unsupported), a damaged value, a value without the header and a missing item make the source of the host **unknown**.
  A row that cannot be read, or `@truncated 1`, puts the item in `truncated_items` of the host.
- Matching: there is no reliable product identity for a snap name, a flatpak ID or an AppImage file name. PatchSight does
  not guess. Each application is shown in the software list of the host (filter "Snap, Flatpak, AppImage") as "not
  scanned" and counts in "not covered". The status API counts it in `not_covered`.
- The script has these environment variables for tests in the lab: `PW_SB_SNAP`, `PW_SB_FLATPAK`, `PW_SB_HOMES`,
  `PW_SB_MAX_ROWS` and `PW_SB_TIMEOUT`. Do not set them in production.

## Firmware inventory (`patchsight.firmware`)

Why: PatchSight shows which firmware versions the physical hosts run (BIOS/UEFI, BMC, NICs, disks, fwupd devices), so
that you can search by vendor, model and version before a CVE exists. PatchSight does not connect to the hosts and
does not use IPMI or Redfish. Each host reads its own firmware, and this item carries the result.
The item is read only when `[firmware] enabled = true` (see [FIRMWARE.md](FIRMWARE.md)).

How it works: the root job `pw-firmware-scan.sh` (timer `pw-firmware-scan.timer`, daily) writes
`/var/lib/patchsight/firmware.json` in one step. The script `pw-firmware.sh` (UserParameter) only prints that file, and
`pw-compress.sh` wraps it as `#pw-gz1`. A missing file, an unreadable file or a file older than 3 days makes the script exit
with an error, and PatchSight shows the host as not covered.

Format:

```
#pw-v1 firmware
<one line of JSON>
```

The JSON has the field `"format":1`. A newer format makes PatchSight reject the whole value (the host is not covered)
until PatchSight is updated. This is the JSON (text values are ASCII only, at most 128 characters):

```
{"format":1,"generated":"<UTC, RFC 3339>","virtual":"",
 "system":{"vendor":"Dell Inc.","product":"PowerEdge R740","board_vendor":"Dell Inc.","board_name":"0JM6W7"},
 "items":[{"kind":"bios","id":"bios","name":"System BIOS/UEFI","vendor":"Dell Inc.","model":"PowerEdge R740",
   "version":"2.18.1","date":"2023-04-12","source":"dmi","guids":[]}],
 "errors":["disk: smartctl not installed, SATA/SAS disk firmware not read"]}
```

Rules:

- `virtual` is empty for a physical host, or the type that `systemd-detect-virt --vm` gives (`kvm`, `vmware`, ...). A
  virtual host has no `items`. PatchSight shows it as "virtual", not as a gap. If `systemd-detect-virt` is
  missing, `virtual` is empty and `errors` says so.
- `items[].kind` is `bios`, `bmc`, `nic`, `disk` or `fwupd`. `id` is unique for a host and kind (`bios`, `bmc`, the
  interface name, `nvme0`, `sda`, the fwupd device id) and is the key of the history. `version` is required: a component
  without a version is not listed. Any other kind, a bad `id`, a duplicate or a missing version makes PatchSight reject
  the whole value.
- Sources: `bios` from `/sys/class/dmi/id` (`dmidecode -s` if the files are empty), `bmc` from `ipmitool mc info` (only
  if `/dev/ipmi0` exists), `nic` from `ethtool -i` for physical interfaces (a NIC with no firmware version is not listed),
  `disk` from `/sys/class/nvme` and `smartctl -i` for SATA and SAS disks (not removable), `fwupd` from
  `fwupdmgr get-devices --json` (needs `jq`; no refresh, no network).
- `vendor`, `model` and `version` are kept as the host reports them. For `nic` and NVMe, `vendor` can be `pci:<id>`
  (the PCI vendor id), and `model` for a NIC is the driver. `guids` are the first fwupd GUIDs of a device.
- Serial numbers, MAC addresses and UUIDs are never read.
- `errors` lists every part that could not be read, with the kind as prefix (`bmc:`, `nic:`, `disk:`, `fwupd:`, `bios:`,
  `virt:`, `items:`). PatchSight keeps the stored components of a kind that has an error: a tool that failed is not a
  removal.
- Limits of the script: 200 items, 100 fwupd devices, 64 interfaces, 64 NVMe controllers, 64 SATA/SAS disks and 10
  seconds for each command. Limits of the parser: at most 500 items, 8 GUIDs for each item. A value beyond them is rejected.
- Rules that PatchSight applies: a scan older than `[firmware] agent_max_age` (default 72 hours) or dated more than 1 hour
  in the future makes the host not covered. An item with state 1 (unsupported) is not used, because Zabbix keeps its old
  value. A scan that PatchSight stored already is not stored again. A new component, a changed version and a removed
  component each make one history entry, dated with the time of the scan.
- The status of the item does not go to `stale_items`. The firmware page shows the reason.

The script `pw-firmware-scan.sh` has these environment variables for tests in the lab: `PW_FW_DETECT_VIRT`,
`PW_FW_DMI_DIR`, `PW_FW_DMIDECODE`, `PW_FW_IPMITOOL`, `PW_FW_IPMI_DEV`, `PW_FW_FWUPDMGR`, `PW_FW_ETHTOOL`, `PW_FW_NET_DIR`,
`PW_FW_NVME_DIR`, `PW_FW_BLOCK_DIR`, `PW_FW_SMARTCTL`, `PW_FW_MAX_ITEMS` and `PW_FW_TIMEOUT`. Do not set them in production.

## Git checkouts (`patchsight.git.checkouts`)

Why: some software is installed as a git checkout (for example mailcow in `/opt/mailcow-dockerized`). PatchSight finds the checkout, reads the tag at HEAD, and compares it with the releases of the GitHub repository. It is one of the cases of the main software of a host, see [REFERENCE.md](REFERENCE.md), "Main software of a host".

The item is read only when `[mainsoftware] git_checkouts = true`.

How it works: the script `pw-git-checkouts.sh` (UserParameter) runs as the `zabbix` user. It needs no root. It does not use the network. It does not run any code of the checkout.

```
#pw-v1 git
<path>\t<remote_url>\t<head_commit>\t<describe>\t<commit_date>
```

- `path` is the absolute path of the checkout.
- `remote_url` is the URL of the remote `origin`. The script removes a user name, a password and any query. In an `https` URL a removed user name or password leaves the text `redacted@`: such a repository is likely private. PatchSight removes this part again when it reads the item. A remote that is not an `http`, `https`, `ssh` or `git` URL, or an address such as `git@host:path`, is empty. PatchSight turns `git@github.com:o/r.git` into `ssh://github.com/o/r.git`.
- `head_commit` is the commit ID of HEAD (7 to 64 hex characters).
- `describe` is the output of `git describe --tags`. It is empty if no tag is reachable.
- `commit_date` is the date of the HEAD commit, `YYYY-MM-DD`. It is empty when git cannot read it. An old agent sends only
  the first four columns; PatchSight reads both, but it never names the repository of a four column row to GitHub (that agent
  removes a password without the mark). A row with another form of date is dropped.
- `@absent` is the only line after the header if `git` is not installed.
- `@truncated` is the last line when the list is not complete: more checkouts than the row limit, or a search or a
  checkout ran out of time. PatchSight then keeps the stored checkouts that the list does not name (they age out after
  7 days). An older PatchSight counts the line as rejected.
- A line that does not fit these rules is dropped and counted as rejected.

The script searches only these directories: the environment variable `PW_GIT_DIRS` (separated by `:`), or else the file `/etc/patchsight/git-dirs` (one absolute directory in each line, `#` starts a comment), or else `/opt` and `/srv`. A checkout is at most 3 levels below a search directory. The script reports at most 50 checkouts (`PW_GIT_MAX`). Each command has a time limit of 5 seconds (`PW_GIT_TIMEOUT`). A checkout where a command fails is skipped. Do not set the `PW_GIT_*` variables in production.

PatchSight stores the last good list of a host. A value older than 7 days, an unsupported item or an unreadable list does not replace it. A stored list older than 7 days stays, but it covers no software module and explains no path. With `git_checkouts = false` no checkout is a software module. A checkout of a host that left the inventory is removed. A checkout with a public GitHub origin and a tag is checked automatically. An admin can reject it. Nothing is checked for another checkout until an admin confirms it.

A checkout whose origin is a GitHub repository (`https`, `ssh` or `git` URL of `github.com/<owner>/<repo>`) and that has a tag or a
commit date is also a software module, without a confirmation: see [SOFTWARE-MODULES.md](SOFTWARE-MODULES.md), "Git checkouts".

## Kernel modules and NIC drivers (`patchsight.kmod`)

Why: a kernel module that comes with the kernel package is covered by the CVEs of that package. A module that is built
outside the kernel tree (a DKMS build, a vendor `.ko` file such as NVIDIA, ZFS, VirtualBox or a vendor NIC driver) is
not. Without this item such a module is invisible, and the host can look clean. With this item PatchSight shows the
module on the host as "not scanned". PatchSight does not connect to the host. NIC firmware is a different item (see
[FIRMWARE.md](FIRMWARE.md)); this item only lists the driver module of each interface.
The item is read only when `[kmod] enabled = true` (see [KMOD.md](KMOD.md)).

How it works: the script `pw-kmod.sh` (UserParameter) runs live on each poll, as the `zabbix` user. It needs no root.
`pw-compress.sh` wraps the output as `#pw-gz1`. If `/proc/modules` is not readable, the script exits with an error and
PatchSight shows the host as not covered.

Format:

```
#pw-v1 kmod
<one line of JSON>
```

The JSON has the field `"format":1`. A newer format makes PatchSight reject the whole value (the host is not covered).
Text values are ASCII only and at most 200 characters:

```
{"format":1,"generated":"<UTC, RFC 3339>","container":"",
 "modules":[{"name":"nvidia","version":"535.54.03","srcversion":"B2...","vermagic":"6.1.0-18-amd64 SMP mod_unload",
   "path":"/lib/modules/6.1.0-18-amd64/updates/dkms/nvidia.ko","taint":"POE","owner":""}],
 "dkms":["nvidia/535.54.03, 6.1.0-18-amd64, x86_64: installed"],
 "nics":[{"iface":"eno1","driver":"igc","version":""}],
 "errors":["modinfo not found: file paths of the modules are not known, origin by taint flags only"]}
```

Rules:

- `modules` lists every module of `/proc/modules`. `taint` is the flag list of `/proc/modules` (`O` = built outside the
  kernel tree, `E` = unsigned, `P` = proprietary). `version`, `srcversion`, `vermagic` and `path` come from `modinfo`.
  Without `modinfo` the script reads `version` and `srcversion` from `/sys/module`, and `path` stays empty.
- `modinfo` runs once for all modules, not once for each module. This keeps the item fast on hosts that load many
  modules and are under load.
- `owner` is the package that owns the module file (`dpkg -S` or `rpm -qf`). The script asks only for a module that
  can be out-of-tree (taint `O` or `E`, or a file that is not below `kernel/`), for at most 40 files, in one call. If
  `dpkg` and `rpm` are missing, or a command is too slow, `owner` is empty.
- `container` is the container type of the host (`systemd-detect-virt -c`, or the file `/run/systemd/container`), or
  an empty string: not a container, or not known. An agent without this field is the same as an empty string. In a
  system container (`lxc`, `lxc-libvirt`, `systemd-nspawn`, `openvz`) the modules are the modules of the kernel of the
  hypervisor. The script then does not run `modinfo`, `dpkg` or `rpm`. PatchSight stores the list, but does not mark
  any of its modules as out-of-tree for the container: the hypervisor host reports them and stays not covered for
  them. Any other or unknown container type, and a host that is not a container, keep the strict rule.
- PatchSight decides "out-of-tree": taint `O` or `E`, or a file path that is not below `kernel/` (`updates/`, `extra/`,
  `dkms/`, `misc/`), and no `owner`. An owning package takes a module out of this group: the package, with its CVEs,
  covers it. In case of doubt PatchSight flags the module: a false alarm is better than a missed vulnerability.
- `dkms` has the lines of `dkms status`. PatchSight reads the formats `name/version, kernel, arch: state`,
  `name, version, kernel, arch: state` and `name/version: state`. A line in another format is ignored.
- `nics` has the driver of each interface that has a device (`/sys/class/net/*/device/driver`). Virtual interfaces are
  not listed.
- `errors` lists every part that could not be read. A tool that is not installed (`modinfo`, `dkms`, `dpkg`, `rpm`) is
  not an error of the item: the part is left out and `errors` says so.
- Limits of the script: 400 modules, 40 owner look-ups, 200 DKMS lines, 100 interfaces, 8 seconds for each command and
  15 seconds in total (each command gets at most the time that is left). When the limit is reached, `errors` says so. Limits of the parser: at most 500
  modules, 300 DKMS lines, 200 interfaces. A module name with other characters than letters, digits, `_`, `.`, `-`, a
  duplicate name or a bad taint makes PatchSight reject the whole value.
- Rules that PatchSight applies: a list older than `[kmod] agent_max_age` (default 48 hours) or dated more than 1 hour
  in the future makes the host not covered. An item with state 1 (unsupported) is not used. A list that PatchSight stored
  already is not stored again. A host that is not covered shows no module as current.
- The status of the item does not go to `stale_items`.

The script `pw-kmod.sh` has these environment variables for tests in the lab: `PW_KMOD_PROC`, `PW_KMOD_SYS_DIR`,
`PW_KMOD_MODINFO`, `PW_KMOD_DKMS`, `PW_KMOD_DPKG`, `PW_KMOD_RPM`, `PW_KMOD_NET_DIR`, `PW_KMOD_DETECT`, `PW_KMOD_CONTAINER_FILE`, `PW_KMOD_MAX`, `PW_KMOD_TIMEOUT`
and `PW_KMOD_TOTAL`. Do not set them in production.

## GitHub repository advisories (applications)

Why: for an application that is not in a package registry, the only source of advisories is its GitHub repository.
PatchSight can read them, if you tell it which repository belongs to which application.

There is no agent item for this. The source is the GitHub REST API. You set the mapping in the PatchSight
configuration, in `[advisories]` and `[[advisories.app]]`:

```toml
[advisories]
enabled = true
interval = "6h"
token_file = "/run/secrets/github_token"   # optional, raises the rate limit

[[advisories.app]]
name = "glpi/glpi"
repo = "glpi-project/glpi"
```

- `name` is the composer root package, written as in the name pattern above.
- `repo` is `owner/name` and matches `^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`. It is not `.`, `..` or
  `*.git`.
- The list is your own confirmation that the repository belongs to the application.
- `token_file` is optional. It holds a read-only GitHub token. The token goes only to the GitHub API host.

Two more ways to get a mapping:

- With `detect_repos = true` (default off), PatchSight makes a **verified suggestion**, and you confirm it in the UI (see
  "Repository detection" below).
- **Only a confirmed mapping counts for coverage.** A confirmed mapping is a configuration entry or a UI confirmation. A
  suggestion never counts.

These are configuration errors, and PatchSight refuses the configuration: duplicate application names, invalid names or repos, `enabled` without any
entry (when `detect_repos` is off), and unknown keys.

### Fetch

PatchSight fetches advisories with these rules:

- URL: `GET https://api.github.com/repos/{owner}/{repo}/security-advisories?state=published&per_page=100`.
- It follows the `Link` header (`rel="next"`, same host only) for more pages.
- It reads each repository once per `interval` (1h to 168h), one after the other.
- It uses https, a timeout of 30 s and **no redirects**. So the token never leaves the API host.
- It reads at most 4 MiB per page and at most 20 pages.
- A limit that is exceeded is a **fetch failure**. It is never a silent cut.
- It ignores withdrawn advisories (`withdrawn_at`) and unpublished advisories.
- On an error or on a rate limit (HTTP 403 or 429), the last known advisories stay. PatchSight stores the error and the
  time. The next try is at the next interval.
- All text is untrusted. PatchSight stores it as data (control characters removed, text shortened). It shows only
  `https://github.com/` URLs as links.

### Match

Why: PatchSight must decide for each advisory if it applies to the installed version.

An advisory applies to the application if **any** `vulnerable_version_range` contains the installed version. PatchSight
does not check the package name or the ecosystem of the advisory.

- **Range grammar:** comparisons separated by commas. The comparisons are `>=`, `>`, `<=`, `<`, `=`, or a bare version.
  All of them must hold.
- **Versions:** numeric dot segments. An optional `-pre-release` part sorts before the release. Example: `10.0.9` is
  older than `10.0.11`.
- **Needs review:** an advisory is "needs review" when the range or the installed version is unreadable, or when the
  advisory has no range. It is neither a finding nor "not affected". The UI label is "needs review".
- **Unknown version:** the version `unknown` never matches.

There is one exception. It applies when all of these hold:

- the advisory has exactly one range;
- the advisory has exactly one patched version;
- the installed version is at least as new as the patched version.

Then PatchSight ignores the advisory in two cases:

1. The range is unreadable.
2. The installed version is on the same major.minor branch as the fix.

On another branch, a matching range stays a finding.

### Findings

A match gives a finding with these fields:

| Field | Value |
|---|---|
| ecosystem | `github-repo` |
| `pkg` | the application name |
| vulnerability ID | the CVE, otherwise the GHSA ID ([GHSA](GLOSSARY.md#ghsa) = GitHub advisory ID) |
| title | `summary` |
| URL | `html_url` |
| severity | `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`. `null` or unknown becomes `UNKNOWN`. |
| fixed version | `patched_versions` of the matching range |

These findings count in `findings` and in the status API like all other findings.

- A Trivy scan never replaces them, and it does not create them a second time.
- Only a new match result replaces them. The causes are: the advisory is withdrawn, the version is outside the range,
  the application is no longer on the host, or the mapping is removed.
- If the language inventory of a host is unknown, the last known findings stay.
- They **never** create a fix proposal. Only `deb` findings do.

### Coverage

Why: "no advisory found" is only safe if PatchSight really asked and got an answer.

The status API field `not_covered` counts applications that are **not** covered. An application is covered only if all of
these hold:

1. It is mapped.
2. `enabled = true`.
3. Its version is known.
4. The last successful fetch of its repository is younger than 2 x `interval`, and there was one.
5. No advisory is "needs review".

Zero matching advisories under these conditions is "covered". Otherwise the application stays not covered. The host page
gives a short phrase for each reason:

| Phrase | Meaning |
|---|---|
| `not configured` | No mapping for this application. |
| `version unknown` | The agent found the application but not its version. |
| `advisories not fetched yet` | No successful fetch yet. |
| `advisories stale, last success <time>` | The last successful fetch is too old. |
| `needs review` | At least one advisory needs a human look. |

The shape of the status API does not change.

Limits:

- The result is only as good as the advisories that the project published.
- A project without published advisories gives "covered, no findings". The "Software" tab of the host page says so.
- PatchSight uses the ranges as GitHub published them. A range that reaches further than the patched version also hits
  that version. Example: range `<= 10.0.11` with patched version `10.0.11`.

### Repository detection (optional, default off)

Why: typing every mapping by hand is slow. PatchSight can look for the repository and suggest one. A human confirms it.

The agent only delivers a name, a version and a path, never a URL. Put these keys under `[advisories]`. All of them need
`enabled = true`:

```toml
[advisories]
enabled = true
detect_repos = true      # make suggestions
packagist = false        # true: also ask repo.packagist.org (the composer name leaves your network)
update_check = false     # true: show "update available" hints
repo_interval = "24h"    # 1h to 720h
detect_batch = 3         # 1 to 20 applications per minute round
```

| Key | Meaning |
|---|---|
| `detect_repos` | Make suggestions. |
| `packagist` | Also ask the outside service Packagist. It needs `detect_repos`. |
| `update_check` | Make update hints. |
| `repo_interval` | 1h to 720h, default 24h. Per application it is the time between detections. Per repository it is the time between release checks. |
| `detect_batch` | 1 to 20, default 3. The number of applications per minute round. |

`enabled` may stand without any `[[advisories.app]]` entry if `detect_repos = true`.

**Candidates.** PatchSight looks only at applications without a mapping. It tries these stages in order. The first stage
with a verified hit ends the search:

1. Packagist p2 (`https://repo.packagist.org/p2/<vendor>/<name>.json`). It uses `source.url` only if that URL is on
   GitHub, and only with `packagist = true`. The composer name is then sent to an outside service.
2. `<vendor>/<name>` directly on GitHub.
3. A GitHub repository search for the package name (`<name> in:name`). Only the first 5 hits count.

An AI fallback runs only with `[llm] enabled`, and only if nothing was verified. The local AI model names at most 3
`owner/name` values as strict JSON. PatchSight drops unknown fields and extra text. Every name goes through **the same**
verification. The source is called `ai`. The UI marks it as an unverified AI guess.

**Verification.** PatchSight shows a candidate only if all of these hold:

- The repository exists. It has no redirect and is not a fork.
- The file `composer.json` has a `name` that is **exactly equal** to the detected composer name. PatchSight reads it at
  the tag of the installed version (`<v>` or `v<v>`). If there is no such tag, it reads the default branch.

Special cases:

- An archived repository is allowed, but marked.
- A known version with no matching tag is allowed, and marked "version tag not found".
- The version `unknown` gets no tag test.
- PatchSight only counts unverified candidates (in the log). It never shows them.
- All answers (GitHub, Packagist, AI) are untrusted. PatchSight checks repo names against the pattern above, caps sizes,
  and shows texts only through the safe HTML template.

**Rate limit.** A new check runs at most once per `repo_interval`. A round handles at most `detect_batch` applications.
The GitHub rate limit (403 or 429) ends the round and pauses it for 15 minutes.

**Confirmation.** Why: a mapping is global. It changes the coverage of all tenants. So **only a global admin** may decide.
A tenant admin is rejected.

1. Open the host page of a host that runs the application, then the "Software" tab.
2. Find the suggestion for the application.
3. Click the button "Confirm repo" or "Reject". To undo a confirmed mapping, click "Remove this mapping".

Rules for a decision:

- The host must be in the scope of the admin, and it must run the application.
- Only an existing suggestion can be confirmed. There is no free text.
- A mapping from the configuration cannot be overwritten.
- Every decision writes an audit entry (`app_repo_confirm`, `app_repo_reject` or `app_repo_unconfirm`). The target is the
  host, with the tenant tag.
- PatchSight does not suggest a rejected application and repository combination again.

**Effective mapping.** The effective mapping is the configuration plus the confirmed entries. On the same name, the
configuration wins. At most 100 entries are allowed in total. The advisory fetch reads them again each round. Coverage
treats a confirmed mapping **exactly like** a configuration entry (same reasons, same conditions). Suggestions never
change coverage, findings or counts.

**Update hints** (`update_check`). Why: an admin should hear that a newer version of an application exists. This is not a
security finding.

- For each effective repository, PatchSight reads `GET /repos/{r}/releases`.
- The highest version among the releases that are neither draft nor prerelease decides. The tag of such a release must
  be a version without a pre-release part.
- Without a usable release, the highest stable tag that looks like a version decides (`/tags`).
- PatchSight compares versions with the logic in "Match".
- The "Software" tab of the host page shows "Update available: X (installed Y)", with a link to the release page. With the version `unknown`,
  it shows only "latest: X".
- **Update hints are not security findings.** They have their own column. They have no influence on `findings`,
  coverage, the status API or "needs review".
- The chat gets one line per application and new version, for each chat target. The line names the number of affected
  hosts. Hosts with a version that cannot be compared do not count.
- A global target counts all hosts. A tenant target counts only the hosts of its tenant. A host without a tenant goes only
  to global targets.
- A restart sends nothing again. A failed send is retried.

## Limits (enforced by PatchSight)

Why: PatchSight must be safe against huge or broken values. These limits protect it, and they also say when PatchSight
shows "unknown".

- **Size.** An unpacked item value is at most 4 MiB and at most 20 000 lines. Before that, the limit of Zabbix applies. A
  Text item keeps at most 65535 bytes. A longer value is cut to exactly 65535 bytes **without an error**. The lab measured
  this, for active and passive checks (see [RUNBOOK.md](RUNBOOK.md), section 9.1). Passive means that the Zabbix server
  asks the agent. Active means that the agent sends the data. In plain text, 65535 bytes are about 1100 to 1300 dpkg
  packages. Compressed (`#pw-gz1`), the item holds about three times as many: roughly 3500 to 4300 real packages. The
  measurements are in RUNBOOK section 9.1 and in `lab/README.md`.
- **Truncated values** (`ErrTruncated`). PatchSight presumes that every item value of **65530 bytes or more**, as Zabbix
  stored it (plain or compressed), is cut. It does not accept it. This holds for every item that PatchSight parses. A value
  just below the limit is accepted as a false alarm. A cut compressed value below the limit is an incomplete gzip
  stream (`ErrBadEncoding`). It counts as not covered for the same reason. The host is then not covered:
  - the collector logs one line per host and item, with the length;
  - the UI shows "incomplete" and the item key;
  - the status API shows `coverage_state` `unknown` and the key in `truncated_items`.

  Unknown does not mean clean.
- **Stale values** (`stale_items`). "Stale" means "too old". PatchSight checks `patchsight.dpkg`,
  `patchsight.apt.upgradable` and all coverage items (origin, unmanaged files and processes, docker, lang). It does not
  check `system.sw.os.get` and `patchsight.reboot.required`. An item is stale in these cases:
  - Its newest Zabbix value is older than **24 hours**. This limit is `MaxItemAge`, and you cannot change it.
  - Its newest value is dated more than 1 hour in the future.
  - It has no usable date.
  - The Zabbix item is unsupported (state 1). This happens when an agent run failed. The old history value stays in
    Zabbix.
  - `patchsight.dpkg` or `patchsight.apt.upgradable` is missing, or has no value, on a host that is otherwise collected.
    On an Arch Linux host this means `patchsight.pacman` or `patchsight.pacman.upgradable`.

  More rules for stale values:
  - If a coverage item is missing, its source state is already `unknown`. There is no second entry in `stale_items`.
  - A host without any values is also already `unknown`.
  - A stale `patchsight.dpkg` list is still applied. Known findings stay visible, but coverage is unknown.
  - Stale values of the other items never count as current. Their source state is `unknown`.
  - A non-empty `stale_items` makes `coverage_state` `unknown`. The same is true for `truncated_items`. This comes before
    the state `no-distro` (see "Status API", `coverage_state`). `not_covered` stays `null`.
  - The UI shows "outdated" and a banner. The collector logs a warning for each host and item key.
  - The next fresh value clears the entry.
- **Incomplete package lists.** These cases also go to `truncated_items`. The UI mark is "incomplete", and the same banner
  covers them.
  - For `patchsight.dpkg`, each line that the parser drops counts as incomplete (that package was never scanned). Each
    rejection of the whole value counts too, also when there are too many lines. A list with only a header and no lines
    counts too (it is not a real Debian or Ubuntu host). PatchSight still scans the valid lines.
  - For `patchsight.docker.containers`, each unreadable line counts as incomplete (that container was never scanned).
  - For `patchsight.unmanaged.files`, `patchsight.unmanaged.procs`, `patchsight.dpkg.origin` and `patchsight.rpm.origin`,
    each unreadable line counts as incomplete (that program or package origin was never shown). An origin line counts
    as `patchsight.dpkg.origin`. A path longer than the field limit is such a line.
  - For `patchsight.apt.upgradable`, each parse error counts. An empty list is normal there.
  - The same rules apply to `patchsight.pacman` (as `patchsight.dpkg`) and `patchsight.pacman.upgradable` (as
    `patchsight.apt.upgradable`) on an Arch Linux host.
  - An error in a coverage item (origin, unmanaged, docker, lang) leaves its source state `unknown`.
- **Scan limits** (`scan_limits`). They do not come from Zabbix but from the scan. See "Status API" below.
- **Field size.** A field is at most 256 bytes. Each field has an allowed character pattern: package name
  `^[a-z0-9][a-z0-9+.-]*$`, version `^[A-Za-z0-9.+:~_-]+$`, arch `^[a-z0-9-]+$`.
- PatchSight drops lines that do not fit. It counts them as a metric and writes a warning to the log.

## Status API v1 (PatchSight to Zabbix, pull)

Why: Zabbix needs numbers to raise alarms. PatchSight gives them through one HTTP address that Zabbix reads. "Pull" means
that Zabbix asks PatchSight. PatchSight never writes to Zabbix.

`GET /api/v1/status` returns the fix status of each host. It gives numbers and states only. It never gives CVE IDs,
package names, AI text or links.

**Security rules for the endpoint:**

- The handler has no password check of its own. Serve it only behind a listener that checks a password.
- The lab template `lab/zabbix/patchsight-status-template.yaml` uses HTTP Basic Auth. The reverse proxy enforces it.
- Other HTTP methods give 405. Other paths give 404. The header `Cache-Control: no-store` is set.
- PatchSight serves it only on the separate `status_listen` listener. An empty value means off. It never serves it on the
  UI listener. The configuration refuses `status_listen == listen`.
- The listener is loopback or `unix:` only, unless `status_allow_nonloopback = true`.

In production, do these steps (the copy-paste version is in "Set it up", Step 6):

1. Put Traefik (the reverse proxy) in front of the listener.
2. Add a `basicAuth` middleware with a bcrypt htpasswd entry. Create it with `htpasswd -nB pw-status`.
3. Route only `GET /api/v1/status` to the listener.
4. Use a firewall so that only the proxy reaches the listener.
5. Keep the password in the Zabbix secret macro `{$PW.STATUS.PASSWORD}`.

**Per tenant:** `GET /api/v1/status/tenant/{id}` returns the same shape for the hosts of one tenant (see
[TENANTS.md](TENANTS.md), "Per-tenant status endpoint, as built").

- Its `health` has no `skipped_hosts`, `skipped_host_ids`, `unassigned_hosts`, `ambiguous_hosts` and
  `uninventoried_hosts`.
- `host_count` counts only the hosts of that tenant.
- Route each tenant path in Traefik with its own router and its own basic-auth users file. The handler has no password
  check.

**Fleet numbers.** Why: the per-host values tell you where to act. The `fleet` object tells you how much there is to do in the whole install. Both endpoints carry it. On the tenant endpoint, it counts only the hosts of that tenant. It holds numbers only, never CVE IDs or names:

```json
"fleet":{"act_now_cves":12,"images_act_now":2,"images_unscanned":1,"unscanned_hosts":3,"hosts_updates_pending":40,"packages_to_update":513,"updates_unknown_hosts":4,"agent_outdated_hosts":2}
```

| Field | Meaning |
|---|---|
| `act_now_cves` | The distinct CVEs with an act-now finding, on a host OS or a container image. Each CVE counts once for the whole scope, not once per host or package. It uses the same rule as `findings.act_now`. A valid `not_affected` assessment takes a finding out. A planned update does not. |
| `images_act_now` | The distinct scanned container images with an act-now finding. An image counts once, however many containers run it. |
| `images_unscanned` | The containers whose image has no successful scan. Their findings are unknown. |
| `unscanned_hosts` | The hosts without a successful newest scan. Their findings are unknown. |
| `hosts_updates_pending` | The hosts that have at least one package update waiting. |
| `packages_to_update` | The number of packages with a pending update, added up over all hosts. |
| `updates_unknown_hosts` | The hosts whose package data is missing, old or cut off. |
| `agent_outdated_hosts` | The hosts that do not run the agent scripts of this server (`agent_outdated` of the host). It is a number, never `null`. |

`act_now_cves` and `images_act_now` are `null` until one host scan succeeded. `hosts_updates_pending` and `packages_to_update` are `null` while no host has current package data. `null` means unknown, never 0. While one of the three "unknown" counts is above 0, the other numbers are lower bounds. The template discards `null`, so the item has no value. The item does not go unsupported.

The template has one item for each field (`patchsight.fleet[...]`) and two triggers. It uses `min()` over a time window, so one scan cannot make it flap:

| Trigger | Priority | Rule |
|---|---|---|
| Container images have findings to patch now | Average | `images_act_now` stays above 0 for 1 hour. A planned update does not clear it. A `not_affected` assessment does. |

| Hosts run outdated agent scripts | Warning | `agent_outdated_hosts` stays above 0 for 1 day. A rollout in progress does not raise it. |

There is no trigger for the other numbers. The per-host High trigger already asks for action on act-now CVEs. Some host always has updates pending, so a trigger on them would never clear. Hosts that are not agent hosts always count as unknown, so a trigger on the unknown counts would never clear.

**External assets (optional).** Why: an external asset is a device that has no agent, such as a router. You list it by
hand, and PatchSight tracks its CVEs (see [EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md)). With `assets_file` set, both endpoints
also carry two more objects. Without `assets_file`, the objects are absent, and the answer stays unchanged. On the tenant
endpoint, they count only the assets of that tenant. They hold numbers only, never asset names or CVE IDs:

```json
"assets":{"affected":1,"assess":2,"review_due":3,"version_unknown":0},"feeds":{"stale":1}
```

| Field | Meaning |
|---|---|
| `assets.affected`, `assets.assess` | CVEs that no valid review silences. A CVE with several source rows counts once, at its worst state. |
| `assets.review_due` | The number of assets (not CVEs) whose review is due. |
| `assets.version_unknown` | The number of assets (not SaaS) with no version that can be compared: no version set, a version that cannot be parsed, or a Zabbix item without a usable value. |
| `feeds.stale` | The number of distinct advisory feeds of the counted assets that are older than 2 days, or were never fetched. |

The Zabbix template has one item for each counter, and triggers for them. A stale feed has the priority HIGH.

**Cryptography inventory (optional).** With `[cryptography] enabled = true`, both endpoints carry a `crypto` object (the JSON key does not change)
(see [CRYPTO-EXPOSURE.md](CRYPTO-EXPOSURE.md)). Without it, the object is absent. On the tenant endpoint it counts only
the hosts of that tenant. It holds numbers only:

```json
"crypto":{"high_hosts":2,"medium_hosts":30,"low_hosts":1,"unknown_hosts":7,"quantum_no_pq_endpoints":55,"last_run_at":"2026-11-08T08:00:00Z","age_seconds":7200,"run_failed":false,"rsa_endpoints":9}
```

| Field | Meaning |
|---|---|
| `crypto.high_hosts`, `medium_hosts`, `low_hosts` | Hosts, assets and targets by their worst cryptography finding. Each is counted once. |
| `crypto.unknown_hosts` | Hosts that are not covered: no current scan from the host (`no-agent-data`), no port answered, no address, public and not opted in, excluded, or not probed yet. They are not clean. |
| `crypto.quantum_no_pq_endpoints` | Endpoints with a quantum-vulnerable key, signature or key exchange and no post-quantum hybrid key exchange. |
| `crypto.last_run_at`, `age_seconds` | End of the last finished run. `null` = no run yet. |
| `crypto.run_failed` | The last run could not store all results. |
| `crypto.rsa_endpoints` | Endpoints that still offer an RSA key. |

The Zabbix template has the items `patchsight.crypto[high_hosts]`, `[medium_hosts]`, `[low_hosts]`, `[unknown_hosts]`,
`[quantum_no_pq_endpoints]`, `[age_seconds]`, `[run_failed]` and `[rsa_endpoints]`. The trigger `patchsight.crypto[high_hosts]>0`
(priority HIGH) fires on the count, not per scan. There is no trigger on MEDIUM, because nearly every host is MEDIUM by design.
Two triggers with priority AVERAGE watch the scanner: `[age_seconds]` above the macro `{$PW.CRYPTO.MAXAGE}` (default 259200 s =
72 h), and `[run_failed]=1`.

`null` means unknown. PatchSight never reports it as 0. This is an example answer:

```json
{"version":1,"generated_at":"2026-11-08T10:00:00Z",
 "health":{"trivy_db":{"enabled":true,"present":true,"updated_at":"2026-11-08T03:00:00Z","stale":false},
  "inventory":{"last_ok_at":"2026-11-08T09:58:00Z","age_seconds":120,"last_attempt_at":"2026-11-08T09:58:00Z",
   "failed":false,"reason":"","stale":false},"host_count":2},
 "hosts":[
 {"name":"web1","scan_state":"ok","last_scan_ok":"2026-11-08T09:00:00Z",
  "findings":{"critical":2,"high":1,"medium":0,"low":0,"unknown":0,"act_now":2},
  "program_findings":{"critical":0,"high":0,"medium":0,"low":0,"unknown":0},
  "not_affected":0,"open_proposals":1,"awaiting_approval":1,"verified_fixed_7d":3,"rollout_failed":false,
  "reboot_required":true,"coverage_state":"ok","not_covered":4,"zabbix_name":null},
 {"name":"new","scan_state":"never","last_scan_ok":null,"findings":null,"program_findings":null,
  "not_affected":0,"open_proposals":0,"awaiting_approval":0,"verified_fixed_7d":0,"rollout_failed":false,
  "reboot_required":null,"coverage_state":"unknown","not_covered":null}]}
```

### Fields of each host

- `findings.act_now`: the open findings that ask for an update now. A finding counts when a fix is available and at least
  one of these is true: the CVE is on the CISA KEV list, its EPSS score is at or above the floor of the act-now tier of
  `/vulns`, or its severity is critical. A finding with a valid not-affected assessment does not count. A planned update
  that nobody installed still counts. The unit is the same as for the other counts. The whole `findings` object is `null` before the first
  successful scan, so `act_now` is unknown then, not 0. The `parked` object has no `act_now`.

- `program_findings`: the open CVEs of detected programs on the host (covered software modules and confirmed software),
  counted by severity. One CVE counts once for each program version. A CVE that the vulnerability scan also reports for
  the same program counts only in `findings`. These CVEs are part of `findings`. They are not in `act_now` or `parked`,
  because the product match names no fixed version. A host without a scan has `findings: null` and can still have
  `program_findings`. Known findings remain visible even with partial data. With no known findings, the value is
  `null` until the host has a successful scan of the last 24 hours, complete language, file and process inventories
  (the language list at most 24 hours old), and successful matches against fresh NVD data for all mapped programs.
  Uncovered programs also prevent a zero. A program with a pending match counts in `not_covered`.
- `agent_outdated`: `true` when the host does not run the agent scripts of this server: its `patchsight.agent.bundle`
  fingerprint is different, or missing, unsupported or old (see "`patchsight.agent.bundle`"). It is always a boolean, never
  `null`. It is `false` while `agent_rollout` is `scripts-waiting`. A host without the item counts as outdated, not as current, but only if it has an item newer than 24 hours (a host that is switched off is never outdated). It does not change `coverage_state`.
- `zabbix_name`: the Zabbix technical name, when `name` was derived from it. Example: `"Zabbix server"` for the host
  `Zabbix-server`. Otherwise it is `null`. It is free text. Do not trust it as HTML. Escape it where you show it.
- **Host names.** `name` is the PatchSight host name. PatchSight uses it in URLs, store keys and logs. PatchSight builds it
  from the Zabbix technical name:
  1. A name that matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` is used unchanged.
  2. Otherwise, each character outside `[A-Za-z0-9._-]` becomes `-`.
  3. Runs of `-` collapse into one.
  4. Leading characters that are not a letter or digit are dropped.
  5. The result is cut to 128 characters.
  6. An empty result becomes `zabbix-<hostid>`. The `hostid` is the number that Zabbix gives to the host.
  7. If a derived name equals the name of another host in the same refresh, the derived host gets `-z<hostid>` added.

  Renaming a host in Zabbix makes it a new host.
- `truncated_items`, `stale_items` and `scan_limits` are always arrays. They are empty, never `null`.
- `container_gap`: why the containers of the host are not covered: `""` (no such gap),
  `rootless-podman-no-snapshot`, `podman-not-set-up` or `mixed-engines`. The docker item of such a host is not in
  `truncated_items`. A gap gives `coverage_state` `unknown`.
- `container_gap_step`: what to do about the gap, as text. It is `""` without a gap. See "Container gap codes" in
  [REFERENCE.md](REFERENCE.md).
- `truncated_items` also names `patchsight.dpkg` or `patchsight.apt.upgradable` in three cases:
  - PatchSight rejected the item.
  - The item had a line that PatchSight could not parse. That package is never scanned.
  - For dpkg, the item had a header and no rows.
- `stale_items` names the checked items whose newest Zabbix value is older than 24 hours, dated in the future,
  unsupported or missing. `coverage_state` is then `unknown`.
- `scan_state`: `never`, `ok` or `failed` (the last attempt). `last_scan_ok` is the last successful scan. A failed attempt
  keeps it, and it keeps the older `findings`.
- `reboot_required`: `true` or `false` from `patchsight.reboot.required`. It is `null` when the host did not deliver it.

### `scan_limits`

Why: a scan can work and still be unable to judge everything. These fixed codes say why. They are never text from Trivy.

A non-empty list makes `coverage_state` `unknown` and `not_covered` `null`. The findings that were found still count.

| Code | Meaning |
|---|---|
| `os-eol` | Trivy flags the OS release as end of life. Its advisory data stopped. |
| `os-unknown` | The Trivy database has no data for the release, for example a release newer than the database. PatchSight finds this with a small canary scan (a test scan with one fake package) per release and database version. |
| `findings-rejected` | Report entries failed the checks and were dropped. |
| `findings-capped` | There were more than 250000 findings. PatchSight dropped the lowest severities. |
| `lang-truncated` | The host cut its Python and npm list at 5000 rows. |
| `scan-outdated` | The inventory changed since the last successful scan. The findings are from the earlier inventory until the next scan. |
| `lang-outdated` | The Python and npm list of the host is older than 24 hours. Its findings stay. |
| `feed-stale` | The advisory data for the distribution of the host (the Arch Linux Security Tracker) is older than three refresh intervals. A finding that is missing proves nothing. |

The list is the result of the newest successful scan and of the age and state of the inventory. It clears when the cause is gone. You need no new
Zabbix item or trigger. The trigger `coverage_state <> "ok"` in the template already fires.

**Images.** A scan of an image can also work and still not judge it. The codes are `os-eol`, `os-unknown`,
`findings-rejected` and `no-os-no-packages` (Trivy found neither an OS nor any result section). Then the container counts
in `not_covered`, like an unscanned one. The host page shows the reason. The findings stay listed and counted in
`findings`. An image without an OS but with language or binary results stays covered. Example: a scratch image with a Go
binary.

### Findings and counters

- `findings`: the open counts for each severity. It is `null` until one scan has worked.
  - The unit is **one CVE per source package build per host**. That is the key `(host, CVE, source package, source
    version)`. It is not one per binary package. Reason: Trivy repeats every kernel CVE for each binary package of the
    source `linux` (image, modules, headers, tools and more). That gave about 45000 findings on one Ubuntu host.
  - A *source package* is the package that holds the program code. A *binary package* is what you install from it. One
    source package builds many binary packages.
  - A finding without a known source counts once per package, as before. This covers language packages and rows of scans
    from before PatchSight stored the source.
  - The severity of a group is the highest severity of its rows.
  - Installed kernel builds that are not booted are still counted. Nothing is hidden. In the UI they only get the tier
    "plan".
  - The field names are unchanged, and the numbers are smaller. So triggers such as `critical > 0` still work.
  - Release note for admins: counts and graphs drop on the first scan after an update that introduced this unit.
  - `findings` also include the CVEs of successfully scanned container images, one count per container (see "Container
    scan" above).
- `not_affected`: always present, `0` without assessments. It counts findings (same unit as `findings`) that an admin
  assessed as not affected, and whose assessment has not expired.
  - These findings are **not** in `findings`. A finding that is assessed not affected stops counting as open.
  - It counts as open again in three cases: the assessment expires, a fact it relies on changes, or an admin assesses it
    again.
  - The tenant endpoint counts only the hosts of the tenant.
  - A trigger on `findings` needs no change. Add an item on `not_affected` if you want to graph what was explained away.
- `parked`: always present. It is an object with the same shape as `findings`. It is `null` exactly when `findings` is
  `null`. It is all zero when parking is off.
  - It counts the part of `findings` (same unit, host findings only) that has had no fix for more than
    `[trivy] park_no_fix_days` days. The default is 30. The value `0` turns it off.
  - It is **informational**. Those findings are still in `findings`. So totals, triggers and graphs on `findings` do not
    change.
  - The UI leaves parked findings out of its default lists and open counts. It shows them as a separate bucket
    (`/vulns?fix=parked`).
  - Add an item on `parked` if you want to graph that bucket.
  - Container image findings are never parked.
  - The tenant endpoint counts only the hosts of the tenant.
- `open_proposals`: active proposals. The states are open, approved, started, awaiting_rescan and rescan_stale. A
  *proposal* is a suggested fix for a finding.
- `awaiting_approval`: proposals in the state open. In analysis-only mode it counts the recommendations that are not yet
  verified fixed.
- `verified_fixed_7d`: proposals that were verified fixed within the last 7 days.
- `rollout_failed`: `true` when the latest proposal of the host is `failed`. (A rollout is the run of a fix on the host.)
- `coverage_state`: `ok`, `unknown`, `no-distro` or `os-unsupported`.
  - `os-unsupported` means that the OS of the host has no package list or advisory support in PatchSight (see
    "Operating systems that are not supported"). It comes before `unknown`. `not_covered` is `null`. The Zabbix
    trigger on `coverage_state<>"ok"` fires for it. That is the intended alarm: the host is not covered.
  - `unknown` means that a source is missing or unsupported.
  - `no-distro` means that the host has no Debian or Ubuntu archive that PatchSight can judge (see
    `patchsight.dpkg.origin`, line `@distro unknown`).
  - `not_covered` is the count of uncovered items. It is `null` unless the state is `ok`.
  - The sources are origin, unmanaged files, unmanaged processes and the docker item. A host that did not deliver the
    docker item is `unknown`.
  - Containers without a successful image scan count in `not_covered`, one per container. The reasons are: no digest,
    registry not in the allowlist, pending, failed, or scanning off.

### `health`: can PatchSight itself be trusted right now?

Why: every host can look green while PatchSight is blind. These fields tell Zabbix about the state of PatchSight itself.

PatchSight only added fields, so `version` stays `1`. **Clients must ignore fields that they do not know.** That means:
do not fail when a new field appears. The version check in the template rejects only `"version":` followed by something
other than `1`. Never add a field with that name. The fields hold booleans, RFC 3339 UTC times, counts and fixed codes.
They never hold error text.

| Field | Meaning |
|---|---|
| `trivy_db.enabled` | `false` means that CVE matching is off (`trivy.enabled = false`). Nothing is scanned. |
| `trivy_db.present` | A readable Trivy database exists. It is `false` when the database is missing, unreadable, or CVE matching is off. |
| `trivy_db.updated_at` | When the database was built. `null` when it is not present. |
| `trivy_db.stale` | The database is older than 48 hours, **or it is not present**. So `stale` alone is the alarm. |
| `inventory.last_ok_at`, `inventory.age_seconds` | The last successful refresh of the host inventory from Zabbix. `null` means never. |
| `inventory.last_attempt_at` | The last attempt. `null` means no attempt yet. |
| `inventory.failed` | The last attempt failed. PatchSight keeps the previous inventory, and `last_ok_at` does not move. |
| `inventory.reason` | `""`, `zabbix_error` (the API call or item read failed), `zero_hosts` or `store_error`. |
| `inventory.stale` | See below. The server computes it. The Zabbix template only reads the flag. |
| `host_count` | The hosts in the inventory. It equals the length of `hosts`. |
| `audit_ok` | See below. |
| `history_ok`, `history_violations`, `history_failing_since` | The result of the daily history consistency check. See below. |
| `aggregates_ok`, `aggregates_violations`, `aggregates_failing_since` | The same three values for the check of the derived tables of `/vulns`. See below. |
| `rollups_ok`, `rollups_violations`, `rollups_failing_since` | The same three values for the check of the host summaries. See below. |

`inventory.stale` is `true` in these cases:

- `failed` is `true`.
- `last_ok_at` is older than `max(3 x zabbix.poll_interval, 30m)`.
- No refresh ever succeeded (`last_ok_at` is `null`), and the process has run longer than that limit. This also holds
  when there was no attempt at all.

PatchSight keeps the state in the database. A restart does not reset a failing refresh to "fine".

**Fields about hosts that PatchSight cannot or does not scan.** These fields are in `inventory`:

| Field | Meaning | What to do |
|---|---|---|
| `skipped_hosts` | Hosts of the last refresh that PatchSight could not take at all (no usable Zabbix id, or a name collision that it could not resolve). PatchSight does **not** collect their packages and does **not** scan them. They are not covered. | Alert on `> 0`. The value should stay 0: every other in-scope Zabbix host is collected, also one whose technical name is not a valid host name (see "Host names"). |
| `skipped_host_ids` | The Zabbix host ids of the skipped hosts. Digits only, at most 20, never a name. | Use them to find the hosts in Zabbix. |
| `unassigned_hosts`, `ambiguous_hosts` | Hosts of the last stored snapshot that match no `[[tenant]]` block, or more than one (see [TENANTS.md](TENANTS.md)). PatchSight collects and scans them, but they belong to no tenant. Always present. It is 0 without `[[tenant]]` blocks, because every host is then in the implicit tenant `default`. | Fix the tenant `host_groups` in the configuration. |
| `uninventoried_hosts` | Zabbix hosts of the last refresh that have none of the PatchSight items (neither `patchsight.*` nor the old `patchwarden.*`). Examples: hosts with web checks, SNMP devices, or a host whose template is not linked. Hosts in `zabbix.exclude_host_groups` are not counted. Global endpoint only. Always present. | See the rule below. |

**What to do about `uninventoried_hosts`.** Read this rule with care:

- These hosts are **not** in `hosts`, `host_count` or any coverage count. PatchSight does not call them "uncovered
  machines". So no coverage trigger in the template fires for them. The template has no item and no trigger for this
  field.
- A value above 0 **can still be a coverage gap**. Example: a Linux host where nobody linked the template `PatchSight`.
  PatchSight does not check that host at all.
- So PatchSight reports the number on its own. The UI lists these hosts at the bottom of `/hosts`.
- Recommendation: add a Zabbix item and a trigger on `uninventoried_hosts` if you want an alarm. Open the list in the UI
  when the value is above 0. Link the template to each host that needs a check. Leave the rest, such as web check hosts
  and SNMP devices.

**`audit_ok`.** The value is `false` when the check of the audit log chain failed at startup. The causes are:

- rows were rewritten or removed;
- the chain is corrupt;
- an `audit_key_file` was never adopted with `-adopt-audit-key`;
- an adoption failed.

The value is `true` otherwise. It is also `true` when no key is configured. That case only gives a UI banner and a log
warning. It is in the global endpoint only. Alert on `false`. The check runs at start, so the flag changes at a restart.

**`history_ok`.** The value is `false` while the last daily consistency check of the history tables found a problem.
`history_violations` is the number of checks that failed. `history_failing_since` is the time (UTC) the check began to
fail, or `null`. The check runs at start and once per day, so the flag changes at that rhythm. The UI shows the same
result in the "configuration warnings" banner. The PatchSight log has the names of the failed checks (message
`HISTORY CONSISTENCY CHECK FAILED`). It is in the global endpoint only. Alert on `false`.

**`aggregates_ok` and `rollups_ok`.** Two more checks of the same kind. `aggregates_*` recomputes the derived tables
that the `/vulns` lists read (counts, sort data, first-seen dates) from the rows they come from. `rollups_*` recomputes
the host summaries of the host list. A value of `false` means that a number or the sort order of those pages may be
wrong. The fields work like the three `history_*` fields: a count of failed checks and the time they began to fail.
Both are in the global endpoint only. The checks run at start and then every day or every week (see the RUNBOOK).
`patchsight -verify` runs all three on demand and prints what differs.

**Zero hosts is never accepted.** Why: an empty answer from Zabbix is far more likely a lost permission than a real
change. A refresh that returns no hosts (after the `zabbix.host_groups` filter) does **not** delete anything, however
long it lasts. It is a failed refresh with the reason `zero_hosts`. Likely causes: the token lost its permissions, or
the host group is wrong. This also holds on the first start with an empty database. Then `last_ok_at` stays `null`.

- PatchSight keeps the inventory and the proposals.
- `inventory.failed` and `inventory.stale` stay `true` until a refresh returns hosts again.
- There is no timer and no automatic acceptance.
- An operator who really removed every host must reset the database on purpose.

**Read-time staleness (per host).** Why: a refresh that keeps working must not hide data that stopped updating. When the
status API and the UI read a host, they check `packages_at`. That is the time Zabbix recorded the package list. If it is
missing, the time the snapshot was stored counts. If it is older than **24 hours** (`MaxItemAge`):

- `coverage_state` becomes `unknown`;
- `not_covered` becomes `null`;
- `patchsight.dpkg` is added to `stale_items`.

This holds whatever the refresh state says. A stale Trivy DB or a short refresh failure do **not** change the state of a
host. They are global signals only. The global signals never change `coverage_state` of a host. The health triggers
and what to do when they fire are in [RUNBOOK.md](RUNBOOK.md), section 9.3.

## Priority and location of findings

Why: an admin must know what to fix first. PatchSight derives a priority from severity, attack vector, privileges and
impact.

- Container image findings (`image_findings`) carry the same derived fields as `findings`: `attack_vector`,
  `priv_required`, `user_interaction`, `impact` and `remote_unauth`. Old rows read `unknown` until the image is scanned
  again.
- PatchSight never stores the **priority**. It derives it each time. The UI shows these labels, in this order of urgency. The labels are display text only: the API and the Zabbix items keep `now`, `soon`, `plan` and `watch`.

| Priority | Label in the UI | When it applies |
|---|---|---|
| `now` | `Now` | The vector is `network`, AND `priv_required` is none or unknown, AND the impact is `code-exec`, `auth-bypass`, `memory-corruption` or `info-leak` with a severity above LOW. A data leak counts like code execution. It has a fixed version, or the CVE is on CISA KEV. Without a fix (KEV only): switch the service off or isolate it. |
| `watch` | `Watch` | The finding would be `now`, but it has no fixed version and the CVE is not on CISA KEV. Nothing to install yet. It is listed and counted, and it becomes `now` at once when a fix appears or the CVE enters KEV. |
| `plan` | `Plan` | The vector is local, physical or adjacent, AND there is no `info-leak`, AND one of these holds: the impact is `dos` or `other`; the severity is LOW; or it is a local privilege escalation with severity MEDIUM. |
| `soon` | `Soon` | Everything else. In particular: a network hole that needs a login or user interaction, every local data leak, a network data leak with severity LOW, a local privilege escalation with HIGH or CRITICAL, and **every** finding with an unknown vector or unknown impact. A false alarm is better than a missed vulnerability. |

**Parked findings.** Why: a finding that has no fix for a long time hides the findings that an admin can act on. The
setting is `[trivy] park_no_fix_days` (default 30, `0` = off). A host finding without a fix, whose `first_seen` is older
than that, is "parked":

- It is no longer in the default list of `/vulns`.
- It is no longer in the counters of `/vulns`.
- It is no longer in the CVE numbers of the host list and the host page.
- It is no longer in "Hosts by worst open severity".
- It is in the filter `fix=parked` (`/vulns?fix=parked`). Each of these pages shows the number.
- `fix=none` still shows all findings without a fix.
- PatchSight stores nothing for this. When a fix exists, the finding is back in the main list.
- The status API, the chat and the proposals count unchanged.

**The `/vulns` page.**

- It shows one row per CVE by default. Use `?view=findings` in the address for the per-finding table.
- The per-finding table lists host package findings and container findings together. It has one row per (host,
  container, finding).
- Only containers with a successful image scan deliver rows.
- The page names the number of unscanned containers on the filtered hosts (failed, pending, skipped). No container row
  does not mean "clean".

## For developers

This section is for people who change the code. Admins do not need it.

| Topic | Where |
|---|---|
| Decode step for `#pw-gz1` (exactly one, before any item is parsed) | `internal/inventory/decode.go` |
| Error names: `ErrTooLarge` (unpacking read more than `MaxValueBytes`, 4 MiB), `ErrBadEncoding`, `ErrBadHeader`, `ErrTruncated` | `internal/inventory/` |
| Impact table (CWE to impact) | `internal/vuln/classify.go` |
| Priority function `Priority` | `internal/store/tier.go` |
| Status API package | `internal/statusapi` |
| Attack path columns in `findings` | migration 0017 |
| Derived fields in `image_findings` | migration 0018 |
| Repository detection tables | `app_repo_suggestions` (name, repo, source, archived, tag state, checked version, ref, state `pending`, `rejected`, `confirmed` or `superseded`, `checked_at`), `app_repo_checks` (last check per name, number of unverified candidates), `app_repo_mappings` (confirmed mappings) |
| Update hint tables | `app_release_state` (own table, so no influence on `findings`), `app_update_notified` (send state per target, application and version) |
| GitHub advisory fields that PatchSight reads | `ghsa_id`, `cve_id`, `html_url`, `summary`, `severity` (`null` = unknown), `state`, `withdrawn_at`, `vulnerabilities[].vulnerable_version_range`, `vulnerabilities[].patched_versions` |
| Output of GitHub text | only through Go `html/template` |
| Confirmation endpoint | `POST /hosts/{name}/apps/repo`, fields `action` (`confirm`, `reject` or `unconfirm`), `app`, `repo`. It needs the admin role. Origin and CSRF checks apply, like for every write path. |
| Lab proofs | `lab/scripts/` (`test-pw-compress.sh`, `test-pw-reboot-required.sh`, `test-pw-virt-container.sh`, `test-pw-virt-machine.sh`, `test-pw-docker-runtimes.sh`, `verify-stale.py`) |

