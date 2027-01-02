# Playbook library

Why: PatchSight only recommends reviewed Ansible playbooks. This directory of the repository, `playbooks/`, holds three
ready playbooks that work on all major Linux distributions, and three more for Windows (see "Windows"; untested on
real Windows hosts). You can point Semaphore templates at them.

This document uses simple technical English on purpose.

## Words

| Word | Meaning |
|---|---|
| playbook | A file that tells Ansible what to do on a host. |
| Semaphore | The web tool that runs Ansible playbooks. An admin starts a template there. |
| template | A Semaphore entry. It names one playbook and its variables. |
| fix kind | The type of a fix: `os_update`, `reboot` or `package_remove`. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md). |
| family | A group of distributions that use the same package manager. |

## What PatchSight does with them

Why: you must know where the trust boundary is.

- PatchSight never runs these playbooks. It only names them in a proposal.
- The admin starts the Semaphore template.
- The playbooks run as root on the host. Review them before you use them.
- You can copy them into your own playbook repository. Keep the file layout. The playbooks include files from
  `tasks/` and `vars/` next to them.

## Supported distributions

Why: a playbook must never guess. An unknown system makes it stop with a clear message.

| Family | Distributions | Package manager |
|---|---|---|
| Debian | Debian, Ubuntu, and derivatives with `ansible_os_family` Debian (Mint, Raspberry Pi OS) | apt |
| RedHat | RHEL, Rocky Linux, AlmaLinux, Oracle Linux, CentOS Stream (all version 8 and newer), Fedora, Amazon Linux 2023 | dnf |
| SUSE | SLES, openSUSE Leap, openSUSE Tumbleweed | zypper |
| Alpine | Alpine Linux | apk |
| Arch | Arch Linux (not its derivatives such as Manjaro or Arch Linux ARM) | pacman |

Not supported, and refused with a message:

- Gentoo, and the Arch Linux derivatives (Manjaro, EndeavourOS, Arch Linux ARM).
- CentOS 7, RHEL 7 and Amazon Linux 2. They use yum and are end of life.
- Any other system.

## Fix proposals for RPM hosts

Why: PatchSight matches Red Hat family and SUSE hosts too (see [ARCHITECTURE.md](ARCHITECTURE.md#supported-distributions)).
The playbooks above already work on them. They take the package manager of the host from the Ansible facts.

- The fix plan of a proposal shows the copyable command for the package manager of the host. For the Red Hat family it
  is `dnf upgrade --refresh <packages>`. For SUSE it is `zypper refresh && zypper update <packages>`. Both only upgrade
  packages that are installed.
- PatchSight checks with the update list of the host (`patchsight.rpm.updates`) that the fixed version is offered. If
  it is not, the line says so and is not marked as clear.
- A kernel package of an RPM host is a normal upgrade with a reboot hint. The host keeps the old kernel until you
  remove it.
- The playbook `os-update.yml` works as before. It updates all packages of the host.

## Safety rules in every playbook

Why: one wrong variable must never change more than one host.

1. A first play runs on `localhost`. It checks all variables before any host is contacted.
2. `target_hosts` must be exactly one plain inventory host name. The pattern is `^[a-z0-9][a-z0-9-]{0,62}$`.
   The name must be in the inventory. `localhost`, `all`, lists and wildcards are refused.
3. The host play checks again that `inventory_hostname == target_hosts` and that the play has exactly one host.
4. The host play uses `serial: 1` and `become: true`.
5. Every other variable has a strict type check.
6. The playbooks use real Ansible modules. They never use `shell` or `raw`. The CI gate checks this.
7. An unsupported distribution makes the play fail. It never does "something".

## os-update.yml

Why: this is the fix kind `os_update`. It installs all pending OS updates.

| Variable | Required | Meaning |
|---|---|---|
| `target_hosts` | yes | One inventory host name. |
| `security_only` | no, default `false` | `true` installs security updates only. |

What it does for each family:

| Family | Full update | `security_only=true` |
|---|---|---|
| Debian | `apt dist-upgrade` | Refused. |
| RedHat | `dnf upgrade` | `dnf upgrade --security` |
| SUSE Leap and SLES | `zypper update` | `zypper patch --category security` |
| openSUSE Tumbleweed | `zypper dup` | Refused. |
| Alpine | `apk upgrade` | Refused. |
| Arch Linux | `pacman -Syu` | Refused. |

- "Refused" means the play fails with a message. It never does a full upgrade by mistake.
- Arch Linux is a rolling release. Arch does not support partial upgrades (new packages on old libraries can break the
  system). So the play always upgrades the **whole** system with `pacman -Syu`, never single packages. A proposal for an
  Arch Linux host shows the command `pacman -Syu` and a hint about this. A full upgrade can also move other packages
  than the ones in the proposal: read the change list in the output of the play. Reboot after a kernel upgrade.
- The play takes a list of installed packages before and after. It prints the changed packages in the last task.
- On a RedHat host the security list depends on the repository. CentOS Stream has no security metadata.
  `security_only=true` can then install nothing.

## reboot.yml

Why: this is the fix kind `reboot`. It restarts a host only when the host needs it.

| Variable | Required | Meaning |
|---|---|---|
| `target_hosts` | yes | One inventory host name. |
| `force_reboot` | no, default `false` | `true` reboots even when no reboot is needed. |
| `reboot_timeout` | no, default `600` | Seconds to wait for the host. Allowed: 60 to 3600. |
| `test_skip_reboot` | no, default `false` | For tests only. `true` detects and reports but never reboots. |

How the play detects that a reboot is needed:

| Family | Test |
|---|---|
| Debian | The file `/var/run/reboot-required` exists. |
| RedHat | `dnf needs-restarting -r` exits with 1. The play installs `dnf-plugins-core` (or `dnf5-plugins`) when needed. |
| SUSE | `zypper needs-rebooting` exits with 102. |
| Alpine | The newest kernel in `/lib/modules` is not the running kernel. |
| Arch Linux | `/usr/lib/modules` has a kernel directory, but none for the running kernel (the kernel package removes the old one). |

After the reboot, the play waits for the host. Then it compares the boot id (`/proc/sys/kernel/random/boot_id`) from
before and after. If the boot id is the same, the play fails.

Do not set `test_skip_reboot` in a production template.

## package-remove.yml

Why: this is the fix kind `package_remove`. It removes packages that you name. A wrong name can break a host, so the
play is strict.

| Variable | Required | Meaning |
|---|---|---|
| `target_hosts` | yes | One inventory host name. |
| `remove_packages` | yes | A list of 1 to 20 unique package names. |

Rules:

1. Each name must match `^[a-z0-9][a-z0-9+._-]{0,63}$`. A name cannot start with `-`. It cannot hold spaces or `;`.
2. The play refuses a protected name. The list is in `playbooks/vars/package-remove.yml`. A name is protected when it
   starts with one of the entries. This covers: the kernel (`linux`, `kernel`), the C library (`libc6`, `glibc`,
   `musl`), systemd and udev, the SSH server (`openssh`, `ssh`), the package managers (`apt`, `dpkg`, `dnf`, `rpm`,
   `zypper`, `apk-tools`, `pacman`), `sudo`, `python3`, and base system packages (`bash`, `coreutils`, `util-linux`,
   `busybox`, `base`).
3. The play simulates the removal first. It reads the list of packages that the package manager would remove, with
   their dependents. If a protected package is in the list, the play refuses.
4. A package that is not installed is skipped and reported. The play does not fail.
5. The play never runs `autoremove`.

Why the prefix match: a false alarm is better than a broken host. If you really need to remove a protected
package, do it by hand or write your own reviewed playbook.

## Windows

Why: Windows hosts need other modules, other connections and no `become`. The library has three extra playbooks for them.

Status: **the Windows playbooks have never run on a real Windows host.** Windows cannot run in containers. The CI checks
syntax, policy and pure logic only. Test them on a lab host before you use them in production.

### Why separate files

Why: a clear structure helps reviewers.

- Each Windows fix kind has its own file: `windows-os-update.yml`, `windows-reboot.yml`, `windows-package-remove.yml`.
- The Linux playbooks use `become: true` on the play. Windows has no `become` here. A shared file would need a switch
  on every task. A switch makes review harder.
- The modules are different (`ansible.windows.*`). The connection is different (WinRM, PSRP or SSH).
- Each Windows file has the same `# patchsight:` header and the same `fixes=` as its Linux twin. Two files can name the
  same fix kind. Make one Semaphore template for each file. In the catalog use a different entry name.
  Both entries say `fixes = "os_update"`. PatchSight offers the playbook that fits the host.
- The Linux files stay unchanged. The Windows files use their own `tasks/windows/` and `vars/windows-package-remove.yml`.

### Supported Windows versions

| System | Build |
|---|---|
| Windows Server 2016, 2019, 2022, 2025 | 14393, 17763, 20348, 26100 |
| Windows 10 and Windows 11 | 14393 or newer |

- The check is in `playbooks/tasks/windows/support.yml`. It reads the caption and the build number.
- Windows Server 2012 R2, Windows 7, Windows 8 and older are refused with a message.
- Windows 10 builds before 14393 are refused.
- Semi-annual channel Server builds have no year in the caption. They are refused.

### Connection prerequisites

Why: the playbooks cannot work without a secure connection that you set up first.

1. Use WinRM over HTTPS (port 5986, `ansible_connection=winrm`, `ansible_winrm_transport=kerberos` or `certificate`),
   or PSRP, or OpenSSH (`ansible_connection=ssh`, `ansible_shell_type=powershell`).
2. The inventory must set `ansible_connection` to `winrm`, `psrp` or `ssh`. Any other value makes the play refuse.
   Why: this stops a Windows play from running on a Linux host or on the Semaphore runner.
3. The connection user must be a local administrator. There is no `become`.
4. Keep credentials out of the repository. Use Semaphore keys, variable groups or a vault.
5. Do not use `ansible_winrm_server_cert_validation=ignore` in production.
6. `win_updates` needs the Windows Update service. On a host that uses WSUS, the WSUS policy applies.

### Variables

| Playbook | Variable | Required | Meaning |
|---|---|---|---|
| all | `target_hosts` | yes | One inventory host name. Same rules as Linux. |
| `windows-os-update.yml` | `security_only` | no, default `false` | `true` installs `SecurityUpdates` and `CriticalUpdates` only. |
| `windows-os-update.yml` | `reboot_after` | no, default `false` | `true` lets `win_updates` reboot the host when needed. |
| `windows-os-update.yml` | `reboot_timeout` | no, default `1200` | Seconds to wait after a reboot. Allowed: 60 to 3600. |
| `windows-reboot.yml` | `force_reboot` | no, default `false` | `true` reboots even when no reboot is needed. |
| `windows-reboot.yml` | `reboot_timeout` | no, default `600` | Seconds to wait for the host. Allowed: 60 to 3600. |
| `windows-package-remove.yml` | `remove_packages` | yes | A list of 1 to 20 unique exact program names. |

### windows-os-update.yml

- Full mode installs the categories `SecurityUpdates`, `CriticalUpdates`, `UpdateRollups`, `ServicePacks`,
  `DefinitionUpdates` and `Updates`.
- The play never installs `Drivers`, `FeaturePacks` or `Upgrades` (feature updates). Why: they change the host too much
  for an unattended fix.
- `security_only=true` installs `SecurityUpdates` and `CriticalUpdates` only.
- The play reports the installed KB numbers, the count, `reboot_required` and `rebooted`.
- By default it never reboots. If a reboot is needed, it says so. Start `windows-reboot.yml` next, or set
  `reboot_after=true`.
- The play fails when one update failed to install.

### windows-reboot.yml

- It reads the pending-reboot markers with `win_reg_stat` and the setup fact `reboot_pending`.
  The markers are `RebootPending` (component servicing), `RebootRequired` (Windows Update),
  `PendingFileRenameOperations` and `UpdateExeVolatile`.
- It reboots with `ansible.windows.win_reboot` only when one marker is set, or when `force_reboot=true`.
- It reads `lastboot` before and after. If it did not change, the play fails.
- It never runs a free-form command. Why: no variable may reach a shell.

### windows-package-remove.yml

Why: a Windows host has no package manager with a dependency plan. So the play is stricter than the Linux one.

- A name is the exact `DisplayName` of the program (as in "Apps and features"). It must match
  `^[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,127}$`.
- The play refuses a protected name. The list is in `playbooks/vars/windows-package-remove.yml`.
  It covers every name that starts with Microsoft or Windows, update and hotfix entries, .NET, Visual C++ and any
  "redistributable", OpenSSH, PowerShell, WinRM and remote management, Defender, Ansible, VMware Tools, Hyper-V, guest
  agents, Zabbix and Semaphore.
- The play also refuses a program whose publisher contains Microsoft, VMware or Zabbix.
- Only machine-wide MSI programs are removed. The play uses `ansible.windows.win_package` with the product code.
  Why: an MSI has a standard silent uninstall. An exe installer does not. A wrong guess would hang the play or
  leave the program half removed. A program that is not an MSI is refused with a message.
- A name must match exactly one installed program. Two programs with the same name make the play refuse.
- A program that is not installed is skipped and reported.
- After the removal the play reads the list again and fails if a program is still there.
- The play does not use Chocolatey or winget. Why: they manage only what they installed, they must be present on the
  host, and a package id is not the name that a scanner reports. PatchSight finds programs by their registry name.
- The program list comes from the registry. The registry has no PowerShell-free listing, and a loop of
  `win_reg_stat` over hundreds of keys is too slow. So the play uses `ansible.windows.win_powershell` **once**, with a
  fixed script in `playbooks/tasks/windows/package-list.yml`. The script has no variables and no parameters. It only
  reads. The policy script pins its sha256. Any change to the script fails the CI gate until a reviewer changes the
  pin in `ci/playbook-lint/policy.py`. This is the only allowed use of `win_powershell`.
- The play cannot see per-user installs (HKCU) and store apps.

### Windows safety rules

- The safety rules above apply: localhost validation play, host play re-check, `serial: 1`, strict variable types.
- The host play adds one check: `ansible_connection` must be `winrm`, `psrp` or `ssh`.
- The policy script forbids `win_shell`, `win_command`, `win_powershell` and `win_psexec` in every namespace
  (`ansible.windows.`, `community.windows.`, none). The one pinned script is the only exception.

### What is tested for Windows

| Check | What it covers |
|---|---|
| `make playbook-ci` | `yamllint`, `ansible-lint` (production profile) and `--syntax-check` of the three Windows playbooks. The `ansible.windows` collection is baked into the image, pinned by sha256. |
| Policy script | Forbids the Windows exec modules. Self-test fixtures prove that `win_shell`, `win_command`, `win_psexec`, a templated script, an unpinned script, a script with parameters and the pinned script in the wrong file are rejected. |
| Logic tests | `ci/playbook-lint/tests/windows-logic.yml` runs on `localhost` with fake facts. It checks the version support (13 cases), the name matching, the protected names, and the ambiguity and MSI rules (8 cases). |
| Refusal tests | The gate runs each Windows playbook with bad `target_hosts` and bad variables. Each run must stop with "refusing" before a host is contacted. |

Not tested:

- Any run on a real Windows host. This includes `win_updates`, `win_reboot`, `win_package`, `win_reg_stat`,
  `win_powershell` and the setup facts (`lastboot`, `reboot_pending`, the caption format).
- The pending-reboot detection and the boot time check.
- The PowerShell script on Windows PowerShell 5.1 and on PowerShell 7.
- WinRM, PSRP and SSH connection setup.
- WSUS and Windows Update for Business policies.

## Use with Semaphore

Why: PatchSight checks that a template exists and runs the right playbook. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).

1. Put the `playbooks/` directory in the git repository of your Semaphore project.
2. Create one Semaphore template for each playbook. Use the path of the file, for example `playbooks/os-update.yml`.
3. Set the extra variables in the template. `target_hosts` is the host name. The other variables are in the tables
   above.
4. Tell PatchSight about the template in the config file:

```toml
[semaphore.templates.os_update]
fixes                 = "os_update"
semaphore_template_id = 12
playbook              = "playbooks/os-update.yml"

[semaphore.templates.reboot]
fixes                 = "reboot"
semaphore_template_id = 13
playbook              = "playbooks/reboot.yml"

[semaphore.templates.package_remove]
fixes                 = "package_remove"
semaphore_template_id = 14
playbook              = "playbooks/package-remove.yml"

# Windows (see the Windows section). Same fix kinds, own template entries.
[semaphore.templates.os_update_windows]
fixes                 = "os_update"
semaphore_template_id = 15
playbook              = "playbooks/windows-os-update.yml"

[semaphore.templates.reboot_windows]
fixes                 = "reboot"
semaphore_template_id = 16
playbook              = "playbooks/windows-reboot.yml"

[semaphore.templates.package_remove_windows]
fixes                 = "package_remove"
semaphore_template_id = 17
playbook              = "playbooks/windows-package-remove.yml"
```

- The `playbook` path must be the path that the Semaphore template runs.
- Each playbook has a `# patchsight:` header line. With `[playbook_repo]` on, PatchSight reads it and suggests the
  playbook. See [PLAYBOOK-CHECK.md](PLAYBOOK-CHECK.md).
- The inventory host name must match the pattern in "Safety rules". Rename hosts that do not match.

## How it is tested

Why: a playbook that was never run on a distribution does not work on it.

| Check | Command | What it does |
|---|---|---|
| Lint gate | `make playbook-ci` | `yamllint --strict`, `ansible-lint` (production profile), `ansible-playbook --syntax-check` and a policy script. The policy script forbids `shell`, `raw`, `command` without `argv`, `:latest`, `ignore_errors`, and a variable without an early `assert`. It runs with no network. CI runs it on every push (job `playbooks`). |
| Distro test | `make playbook-distro-test` | Starts a container for each distribution below. Runs the playbooks with the Ansible docker connection. |

The distro test is not part of `make check`. It is heavy, it needs network and it needs docker.
You can run one distribution: `make playbook-distro-test DISTROS="debian-trixie alpine-324"`.

**Warning:** the distro test gives its runner container the Docker socket of the host. Access to the Docker socket is root access on the host. Run the distro test only by hand, on your own workstation or on a dedicated or rootless Docker daemon. Do not run it on a shared CI runner.

Tested images (all with a pinned tag or digest):

| Host name | Image |
|---|---|
| debian-trixie | `debian:trixie` |
| debian-bookworm | `debian:bookworm` |
| ubuntu-2404 | `ubuntu:24.04` |
| ubuntu-2204 | `ubuntu:22.04` |
| rocky-9 | `rockylinux/rockylinux:9` |
| alma-9 | `almalinux:9` |
| oracle-9 | `oraclelinux:9` |
| centos-stream9 | `quay.io/centos/centos:stream9` |
| fedora-44 | `fedora:44` |
| amazon-2023 | `amazonlinux:2023.12.20261120.0` |
| leap-156 | `opensuse/leap:15.6` |
| tumbleweed | `opensuse/tumbleweed` pinned by digest |
| alpine-324 | `alpine:3.24.4` |

For each distribution the test checks:

- `os-update.yml` runs, runs again, and `security_only` either works or is refused with a message.
- `package-remove.yml` removes a test package, and skips it when it is gone.
- A protected name, a bad name, and a removal that would take a protected package with it are refused.
- A bad `target_hosts` (`localhost`, `all`, a list, a wildcard, an empty value, an unknown host) is refused.
- The reboot test detects "no reboot needed". On Debian and Alpine it also makes a fake "reboot needed" state and
  detects it.
- A system that looks like an unsupported distribution is refused.

What the test does not cover:

- A real reboot. Containers cannot reboot. The test runs `reboot.yml` with `test_skip_reboot=true`.
  The reboot step itself and the boot id check run only in production.
- The reboot need detection of the RedHat and SUSE family in a real state. The tools need a real kernel update.
- RHEL and SLES themselves. They need a subscription. The RedHat and SUSE tests use the free rebuilds and openSUSE.
- Real security updates. The lab repositories may have none.

The test harness installs `python3`, `sudo` and a test package in the container. The playbooks never do this.
Ansible needs Python on every target host.
