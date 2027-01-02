#!/bin/bash
# Self-test of the kernel logic in lab/agent/pw-reboot-required.sh, no real kernel needed
# (inputs are overridden by env vars, see the script header). Needs bash, dpkg, awk, sed:
#   bash lab/scripts/test-pw-reboot-required.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-reboot-required.sh
# The script needs `dpkg --compare-versions`. Without dpkg on this machine (Arch, macOS ...) the
# test re-runs itself inside a lab target container (also exercises mawk, Debian's awk).
if ! command -v dpkg >/dev/null 2>&1; then
  c=${PW_TEST_CONTAINER:-pwlab-pw-debian12-1}
  echo "no dpkg here: running the test inside $c"
  tar -c -C "$here/.." scripts/test-pw-reboot-required.sh agent/pw-reboot-required.sh |
    docker exec -i "$c" sh -c 'd=$(mktemp -d) && tar -x -C "$d" && bash "$d/scripts/test-pw-reboot-required.sh"; rc=$?; rm -rf "$d"; exit $rc'
  exit $?
fi
# The test may itself run in a container (CI): pin the container type to "unknown", else the kernel
# comparison is skipped. The container cases are in test-pw-virt-container.sh.
export PW_VIRT_CONTAINER=
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0

# run <name> <expected> <release> <proc-version-line|-> <version-signature|-> <packages (newline separated)|->
run() {
  local name=$1 want=$2 rel=$3 pv=$4 sig=$5 pk=$6 got
  : >"$d/pv"; : >"$d/sig"
  [ "$pv" = "-" ] || printf '%s\n' "$pv" >"$d/pv"
  [ "$sig" = "-" ] || printf '%s\n' "$sig" >"$d/sig"
  if [ "$pk" = "-" ]; then : >"$d/pk"; else printf '%s\n' "$pk" >"$d/pk"; fi
  [ -s "$d/pv" ]  || rm -f "$d/pv"
  [ -s "$d/sig" ] || rm -f "$d/sig"
  got=$(PW_KERNEL_RELEASE=$rel PW_KERNEL_PROC_VERSION=$d/pv PW_KERNEL_VERSION_SIGNATURE=$d/sig \
        PW_KERNEL_PACKAGES=$d/pk PW_REBOOT_REQUIRED_FILE=$d/none bash "$script"; echo "rc=$?")
  if [ "$got" = "$(printf '%s\nrc=0' "$want")" ]; then echo "PASS  $name"; else echo "FAIL  $name: want $want, got: $got"; fail=1; fi
}

deb() { printf 'Linux version %s (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian %s (2024-11-22)' "$1" "$2"; }

P_NONE='installed bash 5.2
installed linux-image-amd64 6.1.119-1
installed linux-libc-dev 6.1.119-1'
echo "== Debian"
run "no kernel packages (container guest)" 0 6.18.60-1-lts - - "$P_NONE"
run "no packages at all" 0 6.1.0-28-amd64 - - -
run "only metapackage, no image" 0 6.1.0-28-amd64 - - 'installed linux-image-amd64 6.1.119-1'
run "running = newest" 0 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-27-amd64 6.1.115-1
installed linux-image-6.1.0-28-amd64 6.1.119-1
installed linux-image-amd64 6.1.119-1'
run "newer kernel installed" 1 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
installed linux-image-6.1.0-30-amd64 6.1.123-1'
run "same ABI, package upgraded in place" 1 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.115-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1'
run "same ABI, version not readable from /proc/version" 1 6.1.0-28-amd64 - - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1'
run "newer kernel only half-configured counts" 1 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
half-configured linux-image-6.1.0-30-amd64 6.1.123-1'
run "removed (rc) newer kernel is ignored" 0 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
config-files linux-image-6.1.0-30-amd64 6.1.123-1'
run "dbg package is ignored" 0 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
installed linux-image-6.1.0-30-amd64-dbg 6.1.123-1'
run "other flavour newer is not compared" 0 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
installed linux-image-6.1.0-30-rt-amd64 6.1.123-1'
run "booted kernel not installed any more" 1 6.1.0-26-amd64 - - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1'
run "backports kernel newer than running stable" 1 6.1.0-28-amd64 "$(deb 6.1.0-28-amd64 6.1.119-1)" - \
  'installed linux-image-6.1.0-28-amd64 6.1.119-1
installed linux-image-6.12.5+bpo-amd64 6.12.5-1~bpo12+1'

echo "== Ubuntu"
run "ubuntu running = newest" 0 6.8.0-45-generic - "Ubuntu 6.8.0-45.45-generic 6.8.12" \
  'installed linux-image-6.8.0-40-generic 6.8.0-40.40
installed linux-image-6.8.0-45-generic 6.8.0-45.45
installed linux-image-generic 6.8.0.45.47'
run "ubuntu newer kernel installed" 1 6.8.0-45-generic - "Ubuntu 6.8.0-45.45-generic 6.8.12" \
  'installed linux-image-6.8.0-45-generic 6.8.0-45.45
installed linux-image-6.8.0-48-generic 6.8.0-48.48'
run "ubuntu same ABI, upgraded package" 1 6.8.0-45-generic - "Ubuntu 6.8.0-45.45-generic 6.8.12" \
  'installed linux-image-6.8.0-45-generic 6.8.0-45.46'
run "ubuntu unsigned package name" 0 6.8.0-45-generic - "Ubuntu 6.8.0-45.45-generic 6.8.12" \
  'installed linux-image-unsigned-6.8.0-45-generic 6.8.0-45.45'
run "ubuntu aws newer generic is not compared" 0 6.8.0-1015-aws - "Ubuntu 6.8.0-1015.16-aws 6.8.12" \
  'installed linux-image-6.8.0-1015-aws 6.8.0-1015.16
installed linux-image-6.8.0-48-generic 6.8.0-48.48'
run "ubuntu hwe suffix in package version" 0 6.8.0-1015-aws - "Ubuntu 6.8.0-1015.16-aws 6.8.12" \
  'installed linux-image-6.8.0-1015-aws 6.8.0-1015.16~22.04.1'
run "ubuntu, no version signature" 1 6.8.0-45-generic - - \
  'installed linux-image-6.8.0-45-generic 6.8.0-45.45'

echo "== Proxmox"
pmx() { printf 'Linux version %s (build@pve) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC PMX %s (2024-11-06T15:04Z)' "$1" "$2"; }
run "proxmox running = newest (signed)" 0 6.8.12-4-pve "$(pmx 6.8.12-4-pve 6.8.12-4)" - \
  'installed proxmox-kernel-6.8.12-2-pve-signed 6.8.12-2
installed proxmox-kernel-6.8.12-4-pve-signed 6.8.12-4
installed proxmox-kernel-6.8 6.8.12-4'
run "proxmox running = newest (unsigned name)" 0 6.8.12-4-pve "$(pmx 6.8.12-4-pve 6.8.12-4)" - \
  'installed proxmox-kernel-6.8.12-4-pve 6.8.12-4'
run "proxmox running = newest (pve-kernel name)" 0 6.2.16-20-pve - - \
  'installed pve-kernel-6.2.16-19-pve 6.2.16-19
installed pve-kernel-6.2.16-20-pve 6.2.16-20
installed pve-kernel-6.2 8.0.5'
run "proxmox newer kernel installed (signed)" 1 6.8.12-4-pve "$(pmx 6.8.12-4-pve 6.8.12-4)" - \
  'installed proxmox-kernel-6.8.12-4-pve-signed 6.8.12-4
installed proxmox-kernel-6.8.12-9-pve-signed 6.8.12-9'
run "proxmox newer kernel installed (unsigned)" 1 6.8.12-4-pve - - \
  'installed proxmox-kernel-6.8.12-4-pve 6.8.12-4
installed proxmox-kernel-6.8.12-9-pve 6.8.12-9'
run "proxmox newer kernel installed (pve-kernel)" 1 6.2.16-19-pve - - \
  'installed pve-kernel-6.2.16-19-pve 6.2.16-19
installed pve-kernel-6.2.16-20-pve 6.2.16-20'
run "proxmox metapackage alone is no image" 0 6.8.12-4-pve - - \
  'installed proxmox-kernel-6.8 6.8.12-4
installed pve-kernel-6.2 8.0.5'
run "proxmox booted kernel not installed" 1 6.8.12-2-pve - - \
  'installed proxmox-kernel-6.8.12-4-pve-signed 6.8.12-4
installed proxmox-kernel-6.8 6.8.12-4'
run "proxmox newer series metapackage does not count" 0 6.8.12-4-pve - - \
  'installed proxmox-kernel-6.8.12-4-pve-signed 6.8.12-4
installed proxmox-kernel-6.11 6.11.0-1'

echo "== Arch Linux (module directories of /usr/lib/modules)"
arch() { # <name> <expected> <release> <module dirs...>
  local name=$1 want=$2 rel=$3 got x
  shift 3
  rm -rf "$d/mods"; mkdir "$d/mods"
  for x in "$@"; do mkdir "$d/mods/$x"; done
  got=$(PW_ARCH_MODULES=$d/mods PW_KERNEL_RELEASE=$rel PW_REBOOT_REQUIRED_FILE=$d/none bash "$script"; echo "rc=$?")
  if [ "$got" = "$(printf '%s\nrc=0' "$want")" ]; then echo "PASS  $name"; else echo "FAIL  $name: want $want, got: $got"; fail=1; fi
}
arch "running kernel has its module directory" 0 6.12.1-arch1-1 6.12.1-arch1-1
arch "kernel upgraded since boot (old directory gone)" 1 6.12.1-arch1-1 6.12.2-arch1-1
arch "several kernels, running one among them" 0 6.6.63-1-lts 6.6.63-1-lts 6.12.1-arch1-1
arch "no kernel directory at all (container)" 0 6.12.1-arch1-1
rm -rf "$d/mods"
got=$(PW_ARCH_MODULES=$d/no-such-dir PW_KERNEL_RELEASE=6.12.1-arch1-1 PW_REBOOT_REQUIRED_FILE=$d/none bash "$script")
if [ "$got" = 0 ]; then echo "PASS  Arch: no /usr/lib/modules -> 0"; else echo "FAIL  Arch without modules directory: $got"; fail=1; fi

echo "== reboot-required file and failure behaviour"
: >"$d/rr"
got=$(PW_REBOOT_REQUIRED_FILE=$d/rr PW_KERNEL_PACKAGES=$d/none bash "$script")
if [ "$got" = 1 ]; then echo "PASS  reboot-required file -> 1"; else echo "FAIL  reboot-required file: $got"; fail=1; fi
got=$(PW_KERNEL_RELEASE=6.1.0-28-amd64 PW_KERNEL_PACKAGES=$d/does-not-exist PW_REBOOT_REQUIRED_FILE=$d/none bash "$script"; echo "rc=$?")
if [ "$got" = "$(printf '1\nrc=0')" ]; then echo "PASS  unreadable package list -> 1, exit 0"; else echo "FAIL  unreadable package list: $got"; fail=1; fi
# the real thing, whatever this machine is: exactly 0 or 1, exit 0
got=$(env -u PW_KERNEL_RELEASE -u PW_KERNEL_PACKAGES bash "$script"; echo "rc=$?")
case "$got" in "0"$'\n'"rc=0" | "1"$'\n'"rc=0") echo "PASS  real host: output '${got%%$'\n'*}', exit 0" ;; *) echo "FAIL  real host: $got"; fail=1 ;; esac
exit "$fail"
