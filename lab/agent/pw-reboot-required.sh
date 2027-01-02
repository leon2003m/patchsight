#!/bin/bash
# patchsight.reboot.required  -- ZABBIX-KEYS: "0" / "1" (always exactly one of them, exit 0)
#
# 1 = the running kernel is not what the package database says is current. Trivy
# only sees the INSTALLED kernel package, so a fixed kernel that is installed
# but not booted would make a vulnerable host look clean. It is 1 when
#   a) /var/run/reboot-required exists (update-notifier / needrestart style hooks), or
#   b) kernel image packages are installed and
#        - no installed image package belongs to the running release (uname -r),
#          e.g. the booted kernel was removed or is a custom build, or
#        - an installed image of the SAME flavour has a higher package version
#          (6.1.0-28-amd64 running, 6.1.0-30-amd64 installed), or
#        - the package of the running release was upgraded in place since boot:
#          Debian keeps the ABI name (6.1.0-28-amd64) and bumps the package
#          version (6.1.115-1 -> 6.1.119-1). The running version is read from
#          /proc/version ("... #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (date)") or
#          Ubuntu's /proc/version_signature ("Ubuntu 6.8.0-45.45-generic 6.8.12").
#          If the running version cannot be determined it counts as changed.
# Flavour = what follows the version and ABI number in the release (amd64,
# cloud-amd64, generic, aws), so kernels of different series (Ubuntu generic vs
# aws, Debian amd64 vs rt-amd64) are never compared with each other.
# Proxmox VE: images are proxmox-kernel-<release>-signed / -<release> (older: pve-kernel-),
# <release> = 6.8.12-4-pve, package version 6.8.12-4. The "-signed" suffix is dropped
# to get the release. Series metapackages (proxmox-kernel-6.8, pve-kernel-6.2: no ABI
# number) are not images. /proc/version reads "... PMX 6.8.12-4 (date)", but Proxmox
# puts every update into a NEW ABI name (the version is the ABI), so a package is never
# upgraded in place under a running release. The in-place check is therefore skipped for
# Proxmox kernels: a running release that has an installed package and no newer image of
# its flavour (pve) is current, and /proc/version is not needed (so no permanent 1).
# Hosts without kernel image packages (LXC, Docker, other container guests use the
# host kernel) give 0 from this part. Package names: linux-image-<release> and
# linux-image-unsigned-<release> (metapackages such as linux-image-amd64, -dbg
# and the like do not count), plus proxmox-kernel-/pve-kernel-<release>.
# When unsure the answer is 1 (a false alarm beats a missed vulnerability).
#
# Containers (LXC, Docker, ...): the container runs the kernel of its host, so no installed kernel
# image matches `uname -r` and part b) would answer 1 for ever ("booted kernel has no installed
# package"), and PatchSight would suggest a reboot that cannot fix anything. When
# pw-virt-container.sh (same directory) positively reports a container type, part b) is skipped
# (0), and /var/run/reboot-required counts only if it is not caused by kernel packages alone: the
# list /var/run/reboot-required.pkgs (written next to it) must be missing, empty or name at least
# one package that is not of the kernel family (linux-image-*, linux-headers-*, linux-modules-*,
# linux-tools-*, proxmox-kernel-*, pve-kernel-* ...); libc6 or systemd still give 1. Unknown or "none"
# changes nothing. The virt script missing or failing = unknown. Test: lab/scripts/test-pw-virt-container.sh.
#
# Arch Linux (no dpkg-query, pacman present): the kernel package removes the module directory of its
# old version. So the answer is 1 when /usr/lib/modules has at least one kernel directory and none is
# named like the running release (uname -r). A host with no module directory (a container) gives 0.
#
# Alpine Linux (no dpkg-query, rpm or pacman, the apk database /lib/apk/db/installed present): the
# kernel package `linux-<flavour>` (linux-lts, linux-virt, linux-edge, linux-rpi ...) puts its modules
# in /lib/modules/<release> (or /usr/lib/modules/<release> with a merged /usr), and `uname -r` is <pkgver>-<pkgrel>-<flavour> (the APKBUILDs of the aports
# kernel packages build with LOCALVERSION "-$pkgrel-$_flavor"; package version 6.6.62-r0 of
# linux-lts is the release 6.6.62-0-lts). A kernel upgrade changes the release name, and apk removes the
# old module directory with the old package. So the script reads the database once (no apk call) and
# answers 1 when some installed package owns a /lib/modules/<release> directory and none of them is
# the running release (uname -r): a newer kernel is installed but not booted, or the booted kernel
# has no package. A host with no such package (a container, or a kernel from outside apk) gives 0.
#
# Read-only, no root needed. Inputs are overridable for the test
# (lab/scripts/test-pw-reboot-required.sh):
#   PW_KERNEL_RELEASE            instead of `uname -r`
#   PW_KERNEL_PROC_VERSION       file instead of /proc/version
#   PW_KERNEL_VERSION_SIGNATURE  file instead of /proc/version_signature
#   PW_KERNEL_PACKAGES           file with lines "<status> <package> <version>"
#                                (dpkg Status-Status) instead of dpkg-query
#   PW_ARCH_MODULES              module directory of the Arch check (/usr/lib/modules); setting it selects that check
#   PW_APK_DB                    apk database instead of /lib/apk/db/installed; setting it selects the Alpine check
#   PW_REBOOT_REQUIRED_FILE      instead of /var/run/reboot-required
#   PW_REBOOT_REQUIRED_PKGS      instead of /var/run/reboot-required.pkgs
#   PW_VIRT_CONTAINER            container type instead of running pw-virt-container.sh ("" = unknown)
export LC_ALL=C

# container: prints the container type if this host is positively a container, else nothing.
container() {
  local v
  if [ -n "${PW_VIRT_CONTAINER+x}" ]; then
    v=$PW_VIRT_CONTAINER
  else
    local dir
    dir=$(dirname -- "$(readlink -f -- "$0" 2>/dev/null)") || return 0
    [ -x "$dir/pw-virt-container.sh" ] || return 0
    v=$("$dir/pw-virt-container.sh" 2>/dev/null) || return 0
  fi
  case " lxc lxc-libvirt systemd-nspawn docker podman openvz wsl rkt proot pouch container-other " in
    *" $v "*) [ -n "$v" ] && printf '%s' "$v" ;;
  esac
  return 0
}

# kernel_only_pkgs FILE: true if FILE lists packages and every one is of the kernel family
kernel_only_pkgs() {
  [ -r "$1" ] || return 1
  local n=0 l
  # "|| [ -n "$l" ]": the last line may lack the final newline (read fails but fills l)
  while IFS= read -r l || [ -n "$l" ]; do
    [ -n "$l" ] || continue
    n=$((n + 1))
    [[ "$l" =~ ^(linux-(image|image-unsigned|headers|modules|modules-extra|modules-iwlwifi|tools|cloud-tools|buildinfo|source)|proxmox-kernel|proxmox-headers|pve-kernel|pve-headers)- ]] || return 1
  done <"$1"
  [ "$n" -gt 0 ]
}

# vgt A B: is version A higher than B? dpkg --compare-versions exits 0/1; any other
# status (no dpkg, bad version) counts as "higher": unsure means stale.
vgt() {
  local rc=0
  dpkg --compare-versions "$1" gt "$2" 2>/dev/null || rc=$?
  [ "$rc" -eq 0 ] || [ "$rc" -gt 1 ]
}

# arch_kernel_stale RELEASE: prints 1 or 0 (see the header)
arch_kernel_stale() {
  local dir=${PW_ARCH_MODULES:-/usr/lib/modules} d n=0 found=0
  [ -d "$dir" ] || { echo 0; return 0; }
  for d in "$dir"/*/; do
    [ -d "$d" ] || continue
    n=$((n + 1))
    [ "${d%/}" = "$dir/$1" ] && found=1
  done
  if [ "$n" -eq 0 ] || [ "$found" -eq 1 ]; then echo 0; else echo 1; fi
}

# apk_kernel_stale RELEASE: prints 1 or 0 (see the header)
apk_kernel_stale() {
  local db=${PW_APK_DB:-/lib/apk/db/installed}
  [ -r "$db" ] || return 1
  awk -v rel="$1" '
    /^F:(usr\/)?lib\/modules\/[^\/]+$/ { n++; r = $0; sub(/.*\//, "", r); if (r == rel) found = 1 }
    END { if (n == 0 || found) print 0; else print 1 }' "$db"
}

# kernel_stale_rpm RELEASE: the same question on an RPM host (Red Hat family, SUSE): prints 1 or 0.
# Installed kernel packages are kernel, kernel-core, kernel-default (SUSE), kernel-rt, kernel-uek ...
# (several versions side by side). Each one is turned into the form `uname -r` has for it:
#   Red Hat family  <version>-<release>.<arch>        5.14.0-362.8.1.el9_3.x86_64
#   SUSE            <version>-<release without the build counter>-<flavour>   5.14.21-150500.55.39-default
# The host is current when the running release is one of them and no installed package of the same
# name has a higher <version>-<release> (sort -V). A running release that no package matches counts
# as stale (a custom or removed kernel). zypper writes /var/lib/zypp/needreboot when an update asks for
# a reboot; a non-empty file means 1 (the test moves it with PW_ZYPP_NEEDREBOOT).
# Inputs for the test (lab/scripts/test-pw-rpm.sh): the rpm tool in PATH.
kernel_stale_rpm() {
  local rel=$1
  if [ -s "${PW_ZYPP_NEEDREBOOT:-/var/lib/zypp/needreboot}" ]; then echo 1; return 0; fi
  local pkgs
  pkgs=$(rpm -qa --queryformat '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' 2>/dev/null) || return 1
  local name vr arch runvr="" runname="" flav
  while read -r name vr arch; do
    [[ "$name" =~ ^kernel(-(core|default|rt|rt-core|uek|uek-core|64k|64k-core|debug|debug-core|azure|64kb))?$ ]] || continue
    flav=${name#kernel-}
    # the Red Hat form, and for a flavoured package the SUSE form
    if [ "$vr.$arch" = "$rel" ] || { [ "$flav" != "$name" ] && [ "${vr%.*}-$flav" = "$rel" ]; }; then
      runvr=$vr
      runname=$name
    fi
  done <<<"$pkgs"
  [ -n "$runvr" ] || { echo 1; return 0; }       # the booted kernel has no installed package
  local n v fam=${runname%-core}
  while read -r n v _; do
    [ "${n%-core}" = "$fam" ] || continue
    if [ "$v" != "$runvr" ] && [ "$(printf '%s\n%s\n' "$v" "$runvr" | sort -V | tail -n1)" = "$v" ]; then echo 1; return 0; fi
  done <<<"$pkgs"
  echo 0
}

# kernel_stale: prints 1 or 0
kernel_stale() {
  local rel=${PW_KERNEL_RELEASE:-}
  [ -n "$rel" ] || rel=$(uname -r 2>/dev/null) || return 1
  [ -n "$rel" ] || return 1
  if [ -n "${PW_APK_DB:-}" ] || { [ -z "${PW_KERNEL_PACKAGES:-}" ] && [ -z "${PW_ARCH_MODULES:-}" ] && ! command -v dpkg-query >/dev/null 2>&1 && ! command -v rpm >/dev/null 2>&1 && ! command -v pacman >/dev/null 2>&1 && [ -e /lib/apk/db/installed ]; }; then
    apk_kernel_stale "$rel"
    return
  fi
  if [ -n "${PW_ARCH_MODULES:-}" ] || { [ -z "${PW_KERNEL_PACKAGES:-}" ] && ! command -v dpkg-query >/dev/null 2>&1 && ! command -v rpm >/dev/null 2>&1 && command -v pacman >/dev/null 2>&1; }; then
    arch_kernel_stale "$rel"
    return 0
  fi
  if [ -z "${PW_KERNEL_PACKAGES:-}" ] && ! command -v dpkg-query >/dev/null 2>&1 && command -v rpm >/dev/null 2>&1; then
    kernel_stale_rpm "$rel"
    return
  fi

  local pkgs
  if [ -n "${PW_KERNEL_PACKAGES:-}" ]; then
    pkgs=$(cat -- "$PW_KERNEL_PACKAGES" 2>/dev/null) || return 1
  else
    command -v dpkg-query >/dev/null 2>&1 || { echo 0; return 0; }   # not a dpkg system
    pkgs=$(dpkg-query -W -f='${db:Status-Status} ${Package} ${Version}\n' 2>/dev/null) || return 1
  fi
  # installed (files on disk) kernel images: "<release> <version>"
  local imgs
  imgs=$(printf '%s\n' "$pkgs" | awk '
    $1 == "not-installed" || $1 == "config-files" { next }
    $2 ~ /-dbg$/ || $2 ~ /-template$/ { next }
    $2 ~ /^(proxmox-kernel|pve-kernel)-[0-9]/ {
      # Proxmox: <series>-<abi>-<flavour>[-signed]; a series metapackage has no ABI number
      r = $2; sub(/^(proxmox-kernel|pve-kernel)-/, "", r); sub(/-signed$/, "", r)
      if (r ~ /^[0-9][0-9.]*-[0-9]+-/) print r, $3, "pmx"
      next
    }
    match($2, /^linux-image-(unsigned-)?[0-9]/) {
      r = $2; sub(/^linux-image-(unsigned-)?/, "", r)
      print r, $3, "deb"
    }')
  [ -n "$imgs" ] || { echo 0; return 0; }

  # flavour of a release: drop "<version>" and an optional "-<abi number>"
  flavour() { printf '%s\n' "$1" | sed -E 's/^[0-9][^-]*//; s/^-[0-9]+//; s/^-//'; }
  local runflav
  runflav=$(flavour "$rel")

  local r v k runver="" r2 runpmx=0
  while read -r r v k; do
    [ -n "$r" ] || continue
    if [ "$r" = "$rel" ]; then
      # unsigned and signed packages of one release have the same version; keep the highest
      if [ -z "$runver" ] || vgt "$v" "$runver"; then runver=$v; fi
      [ "$k" = pmx ] && runpmx=1
    fi
  done <<<"$imgs"
  [ -n "$runver" ] || { echo 1; return 0; }          # booted kernel has no installed package

  while read -r r v k; do
    [ -n "$r" ] || continue
    r2=$(flavour "$r")
    [ "$r2" = "$runflav" ] || continue
    if vgt "$v" "$runver"; then echo 1; return 0; fi
  done <<<"$imgs"

  # Proxmox: new version = new ABI name, nothing can be upgraded in place (see header)
  [ "$runpmx" -eq 1 ] && { echo 0; return 0; }
  # same release name, package upgraded in place since boot?
  local procv=${PW_KERNEL_PROC_VERSION:-/proc/version} sigf=${PW_KERNEL_VERSION_SIGNATURE:-/proc/version_signature}
  local running=""
  if [ -r "$sigf" ]; then
    # "Ubuntu 6.8.0-45.45-generic 6.8.12": the second field is <package version>-<flavour>
    running=$(awk 'NR == 1 { print $2 }' "$sigf" 2>/dev/null)
    running=${running%"-$runflav"}
  fi
  if [ -z "$running" ] && [ -r "$procv" ]; then
    running=$(head -n1 "$procv" 2>/dev/null | sed -nE 's/.* Debian ([^ ]+) \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$/\1/p')
  fi
  [ -n "$running" ] || { echo 1; return 0; }          # unknown: assume stale
  if [ "$running" = "$runver" ]; then echo 0; return 0; fi
  # Ubuntu HWE/cloud kernels: version_signature may omit the "~22.04.1" style suffix
  case "$runver" in "$running"~* | "$running"+*) echo 0; return 0 ;; esac
  echo 1
}

req=${PW_REBOOT_REQUIRED_FILE:-/var/run/reboot-required}
virt=$(container)
if [ -e "$req" ]; then
  if [ -z "$virt" ] || ! kernel_only_pkgs "${PW_REBOOT_REQUIRED_PKGS:-/var/run/reboot-required.pkgs}"; then echo 1; exit 0; fi
fi
if [ -n "$virt" ]; then echo 0; exit 0; fi   # the kernel is the host's: no kernel reboot here
res=$(kernel_stale 2>/dev/null) || res=1
case "$res" in 0) echo 0 ;; *) echo 1 ;; esac
exit 0
