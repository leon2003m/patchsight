# Kernel CVE noise: counting per source build, marking kernels that are not booted

This page explains why Linux hosts showed far too many kernel findings, and how PatchSight now counts and marks them.
Read it if you wonder why a host has fewer findings than before, or why some kernel findings have the tier "Plan". It
also covers containers, where kernel findings have no effect. Developer details are at the end.

Words in this page have short meanings:

| Word | Meaning |
|---|---|
| [CVE](GLOSSARY.md#cve) | A public ID for one known security hole. |
| [finding](GLOSSARY.md#finding) | One CVE that PatchSight found on one host. A finding row is one line in the findings table. |
| kernel | The core of Linux. It starts first and controls the hardware. |
| kernel build | One exact version of the kernel, for example `6.8.0-87.88`. |
| booted kernel | The kernel build that runs now. Other installed builds are "not booted". |
| binary package | One installable file of the system, for example `linux-image-...`. |
| source package | The one source code that makes many binary packages. For the kernel, it is `linux`. |
| [tier](GLOSSARY.md#tier) | A priority level for a finding. The lowest tier is "Plan". |
| exposure | The chance that an attacker can reach a hole. A kernel that does not run is not exposed. |
| [Trivy](GLOSSARY.md#trivy) | The scanner that PatchSight uses to find CVEs in packages. |
| [SBOM](GLOSSARY.md#sbom) | A list of all software parts of a host. |

Status: built, 2026-11-11.

## Problem (measured)

Why: one real kernel produced about 7,400 CVEs. Hosts showed about 45,000 findings. This hid real work.

- Ubuntu hosts on a real install show about 45,000 findings each. Debian hosts show far fewer.
- We reproduced this on a lab setup. The lab used a copy of the Trivy vulnerability database (Trivy 0.76.2, database of
  2026-11-07). The test input was an SBOM with two Ubuntu 24.04 kernel builds, `6.8.0-85.85` and `6.8.0-87.88`, and
  their usual binary packages.

| What | Rows (finding lines) |
|---|---|
| each binary package of one kernel build | about 7,433 to 7,497 each |
| all rows | 119,412 |
| unique CVE ids (over both builds) | 7,533 |
| rows with status `affected` (Ubuntu has no fix yet) | 51,344 |

The binary packages of one build are: image, modules, modules-extra, headers, headers-generic, tools, tools-generic,
libc-dev and tools-common. This makes nine packages for one build.

Trivy reports every kernel CVE once per binary package. The reason: all of them come from the one source package
`linux`. Six to nine binary packages per build, plus old builds that stay installed, give the 45,000 rows.

The CVEs are real, but the number misleads:

- One kernel build has about 7,400 CVEs, not 45,000. The 7,533 above is the number over both builds together.
- An old build that is installed but not booted is a cleanup task. It is not an exposure.

## Decisions

### 1. The counting unit is one CVE per source build per host

Why: counting once per source build shows the real size of the problem.

- The unit is `(host, vuln_id, source_name, source_version)`.
- The findings table keeps one row per binary package, as before this change. PatchSight drops nothing.
- Findings get `source_name` and `source_version`. A migration adds them. PatchSight fills them from the SBOM component
  that Trivy matched.
- These places all use the grouped unit:
  - lists and counts;
  - tiers;
  - the `findings` counts of the [status API](GLOSSARY.md#status-api), the small read-only web interface that Zabbix
    polls;
  - the Zabbix items that are fed from those counts;
  - the diagnostics, a debug view of internal state;
  - notifications.
- A grouped row shows how many binary packages carry it. It lists them on demand.
- Language packages (for example Python or npm packages) have no source package. They count one row per package, as
  before.
- The status API keeps its field names. The counts get smaller, because the unit is bigger.
  - Zabbix triggers of the form `critical > 0` are unaffected. A trigger is a rule that raises an alarm.
  - Tell the infra team in the release notes. A graph of counts will drop, and nothing is wrong.

### 2. Kernel builds that are not booted are marked, never hidden

Why: an installed kernel that does not run cannot be attacked. But PatchSight can only be sure which kernel runs when
the host reports it clearly.

PatchSight marks an old kernel build as `kernel_inactive` only when both of these are true:

- The host's `reboot_required` flag is known.
- The flag is `false`. The agent script sets it from the host. `false` means that the running kernel is current. So the
  booted kernel is the newest installed image.

"Agent script" here means a small script on the monitored host that Zabbix runs. See `lab/agent/pw-reboot-required.sh`.

PatchSight then marks every older installed kernel build. This covers these package names and their sibling binaries of
the same source build:

- `linux-image-*`, which is Ubuntu and Debian;
- `proxmox-kernel-*` and `pve-kernel-*`, which are Proxmox (a virtualisation platform).

A mark has these effects:

- The tier is "Plan" instead of what the CVEs would give.
- The fix text says: "old kernel, not booted: remove it (`apt autoremove --purge`)". PatchSight only shows this text.
  PatchSight does not run the command.
- The "Overview" of the host page shows these findings in their own collapsed group (a group that is closed until you open it), with the
  count. You can filter by it.

If `reboot_required` is true or unknown, PatchSight marks nothing. Any installed build might be the booted one. When in
doubt, a false alarm is better than a missed vulnerability. See [the doubt rule](../SECURITY.md#when-in-doubt-raise-the-alarm).

### 3. Host page kernel summary

The "Overview" of the host page shows one line per installed kernel build. Example: "linux 6.8.0-87.88 (booted / not booted / unknown): N
CVEs, M fixed in a newer build". The CVE rows stay in the normal list under the grouped unit.

### 4. Out of scope

CVEs with status `affected` (no fix yet) stay visible. The existing tier rules rank them. PatchSight never lowers a
severity because a fix is missing. Reason: a missing fix does not make the hole smaller.

## Containers (LXC, Docker, ...): the kernel packages have no effect

Why: a container does not run its own kernel. Kernel findings inside a container cannot be used by an attacker, and a
reboot of the container cannot fix them.

Status: built, 2026-11-12.

A container is an isolated space on a host that shares the kernel of that host. LXC (used by Proxmox) and Docker are two
kinds of container. Many hosts on the real install are Proxmox LXC containers.

A container runs the kernel of its host. So the kernel packages inside it can never be the running kernel. These are
`linux-image-*`, `linux-modules-*`, `linux-headers-*`, `proxmox-kernel-*`, `pve-kernel-*` and the rest of the kernel ABI
family. The ABI family is the set of packages that belong to one kernel version, as defined in `internal/fixplan`.

- Their CVEs cannot be used from inside the container.
- A reboot of the container changes nothing.
- Before this change, these findings dominated the tier, the rank and the CVE counts of such hosts. The plans suggested
  a reboot.

### Detection

Why: PatchSight must know for sure that a host is a container before it marks anything.

The agent item `patchsight.virt.container` runs the script `lab/agent/pw-virt-container.sh` on the host. An agent item
is one value that Zabbix reads from the host.

1. The script runs `systemd-detect-virt -c`. This command prints the container type.
2. The script prints one of these types: `lxc`, `lxc-libvirt`, `systemd-nspawn`, `docker`, `podman`, `openvz`, `wsl`,
   `rkt`, `proot`, `pouch`, `container-other`. These are names of container systems. It prints `none` if the host is no
   container.
3. Without `systemd-detect-virt`, the script checks the files `/run/systemd/container`, `/.dockerenv` and
   `/run/.containerenv`. It prints `none` there only when systemd runs the host and no container file exists.
4. If the script cannot tell, it exits with code 1 and a short text. An exit code is the number that a program returns
   when it ends. 0 means success.

The collector (the part of PatchSight that reads Zabbix data) accepts exactly `none` or one type from the fixed list
(`inventory.ParseVirtContainer`). Anything else is **unknown**. A missing or unsupported item is also unknown. An
unknown host behaves as before. PatchSight stores the value per host in `hosts.virt_container` (migration 0027).

**Only a positive container type has an effect.** The reason: a false alarm is better than a missed vulnerability. The
project owner decided this.

### System containers: the kernel findings are not counted

A system container (the types `lxc`, `lxc-libvirt`, `systemd-nspawn` and `openvz` of `patchsight.virt.container`) shares the
kernel of the host that runs it. Its kernel packages never run, and an update inside the container changes nothing. So
PatchSight does **not count** the kernel findings of such a host. A group is left out when **every** binary of it is a
`store.IsHostKernelPackage` package: the kernel image, modules, headers, buildinfo and source packages, the tools packages (`linux-tools-*`, `linux-cloud-tools-*`), `linux-libc-dev` and the Proxmox equivalents. The CVEs of one build are the same for all its binaries. The rule holds in every number: the headline counts, the severity tiles,
the tiers, the host list, the status API and the proposals. The rows stay in the findings table, so nothing is deleted.

- The host page has a collapsed block "In the host kernel". It lists these findings with their fix.
- PatchSight does not know which host runs the container, so the block says: "Patch the host that runs this container".
  (A link to that host needs an inventory source for it. There is none yet.)
- An open proposal that only targets such packages is superseded by the normal proposal rules at the next
  scan or sync ("no fixable findings remain"). A mixed proposal loses these targets.
- The store applies the rule when it groups the findings (`refreshFindingGroups`, `HAVING NOT hostKernelGroupSQL`). When a
  host starts or stops reporting a system container type, its groups are rebuilt at the next snapshot.
- Application containers (`docker`, `podman` and the others) keep the rule below: tier Plan, still counted.

### Effect on a container host

A finding group is one CVE of one source build. PatchSight marks a group only if **every** affected binary package of
the group is one of these:

- a kernel image;
- modules;
- headers;
- buildinfo;
- a source package;
- the Proxmox equivalent.

The code is `store.IsContainerNoEffectPackage`. This rule applies whatever the reboot flag says. It is a second rule
that is separate from the rule in Decision 2. Both rules use the same mark `kernel_inactive`.

| Rule | When it marks | Needs `reboot_required = false`? |
|---|---|---|
| Not booted kernel (Decision 2) | Old kernel builds on a normal host. | Yes. |
| Container kernel (this section) | Kernel packages on a host that is a container. | No. |

A marked group has these effects:

- The mark is `Finding.KernelInactive`, plus `Finding.KernelContainer`. It is the same mark as for an old kernel.
- The tier is **Plan**.
- The fix text says: "no effect in a container: it runs the host's kernel; patch the host kernel".
- PatchSight never hides or deletes these findings. Lists, counts and the status API still count them.
- The `/vulns` filter `kernel=inactive` includes them. Its label says "old, not booted, or kernel of a container".
- The "Overview" of the host page has a banner. The kernel builds show the state "container, no effect". The collapsed section lists
  their CVEs.

The proposal's **rank keys** leave these findings out. A rank key is one value that PatchSight uses to sort proposals.
PatchSight computes these keys from the other targets only:

- the worst tier;
- the tier targets;
- the remote-unauthenticated targets (holes that an attacker can use over the network without a login);
- KEV, and with it the priority bucket (KEV is a list of holes that attackers use now);
- EPSS (a score for the chance of an attack);
- the worst severity;
- the CVE count;
- `fix_clear` and disruption.

Further effects:

- `rank_keys.container_kernel_targets` says how many targets were left out. `rank_keys.container_type` says the type.
  `rank_reason` says so too.
- A container whose proposal has only kernel targets has no tier (`worst_tier` is empty). Its bucket is `other`. It ranks
  last.
- The **plan** is the list of steps of a proposal. It lists the kernel lines with the action `container_kernel` and the
  note. These lines are not in the apt command and not in the reboot hint.
- MCP `get_proposal` (MCP is the interface that lets an AI assistant read PatchSight data): the targets carry
  `no_effect_in_container` and a `note`. Their tier is `plan`. They come last. They are not counted in
  `kev_targets_total` or `kev_targets_returned`.
- Diagnostics: `diag.summary` has `hosts_container`.

PatchSight derives the mark when it reads the data. It never stores the mark with the findings. So a host that stops
reporting a container is judged normally at the next inventory refresh. The inventory refresh is the next time PatchSight
reads the host report.

### What the container rule does not cover

User-space packages that come from the kernel source keep their tier. User-space means programs that run inside the
container. These packages are:

- `linux-libc-dev`;
- `linux-tools-*`;
- `linux-cloud-tools-*`. Tools such as `perf` and `bpftool` run inside the container;
- `linux-tools-common`;
- metapackages.

The counting unit is the finding group. If a CVE appears on kernel binaries and on at least one user-space binary of
the same build, the group keeps its normal tier. PatchSight does not mark it. A false alarm is better than a hidden
finding. A group of only user-space binaries is not marked either. It stays under the filter `kernel=active`.

Store, fixplan and proposal ranking all use the same test, `IsContainerNoEffectPackage`. It is narrower than
`IsKernelPackage`, which still names the whole kernel ABI family. So the layers agree.

A VM (kvm, vmware, ...) is not a container. A VM runs its own kernel.

### `pw-reboot-required.sh` in a container

Why: inside a container, the reboot flag was always wrong. PatchSight would suggest a reboot that fixes nothing.

Inside a container, no installed kernel image matches `uname -r`. This command prints the running kernel version, which
is the version of the host. So the script answered 1 forever. The answer meant "the booted kernel has no installed
package".

Decision: the script now checks the container type first.

1. If `pw-virt-container.sh` (in the same directory) positively reports a container, the script skips the kernel part.
   The kernel part then gives 0.
2. The file `/var/run/reboot-required` counts only if kernel packages alone did not cause it.
3. This means one of these is true: the list `/var/run/reboot-required.pkgs` is missing, it is empty, or it names a
   package outside the kernel family. For example, `libc6` or `systemd` still give 1.
4. An unknown type and the type `none` change nothing.

The tests are in `lab/scripts/test-pw-virt-container.sh`.

## Expected effect

- A typical Ubuntu host with one kernel build goes from about 45,000 rows to about 7,500 grouped findings.
- A host with an old build left over and `reboot_required=false`: the old build's 7,400 findings move to "Plan / not
  booted".

## How to check your own host

1. Open the host page in the PatchSight web UI.
2. Look at the kernel summary line. It says "booted", "not booted" or "unknown" for each kernel build.
3. If the line says "unknown", check the item `patchsight.reboot.required` of that host in Zabbix. PatchSight marks
   nothing without a value of `0`.
4. To remove an old kernel, run `apt autoremove --purge` on the host. Then wait for the next scan.

## For developers: tests

- Unit tests:
  - grouping of the repro SBOM output (testdata from the run above, trimmed);
  - `kernel_inactive` only with `reboot_required=false`;
  - Proxmox kernel names;
  - a host with `reboot_required` unknown marks nothing.
- Lab test: a Debian target host with two kernel image packages and reboot flag 0 shows the old build as not booted.
  With flag 1, nothing is marked. The status API counts equal the grouped UI counts.
