#!/bin/bash
# Self-test of lab/agent/pw-virt-container.sh and of the container rule in
# lab/agent/pw-reboot-required.sh, no real container needed (inputs are overridden by
# env vars, see the script headers). Needs bash, awk, sed, and for the reboot part dpkg:
#   bash lab/scripts/test-pw-virt-container.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
virt=$here/../agent/pw-virt-container.sh
reboot=$here/../agent/pw-reboot-required.sh
if ! command -v dpkg >/dev/null 2>&1; then
  c=${PW_TEST_CONTAINER:-pwlab-pw-debian12-1}
  echo "no dpkg here: running the test inside $c"
  tar -c -C "$here/.." scripts/test-pw-virt-container.sh agent/pw-virt-container.sh agent/pw-reboot-required.sh |
    docker exec -i "$c" sh -c 'd=$(mktemp -d) && tar -x -C "$d" && bash "$d/scripts/test-pw-virt-container.sh"; rc=$?; rm -rf "$d"; exit $rc'
  exit $?
fi
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: $2"; fail=1; }

# fake systemd-detect-virt: prints $1, exits $2
fake() { printf '#!/bin/sh\n[ "$1" = "-c" ] || exit 2\necho "%s"\nexit %s\n' "$1" "$2" >"$d/sdv"; chmod +x "$d/sdv"; }

# vrun <name> <expected stdout> <expected rc>   (env of the case is set by the caller)
vrun() {
  local name=$1 want=$2 wrc=$3 got rc
  got=$(bash "$virt" 2>/dev/null); rc=$?
  if [ "$got" = "$want" ] && [ "$rc" = "$wrc" ]; then ok "$name"; else bad "$name" "want '$want' rc=$wrc, got '$got' rc=$rc"; fi
}

rm -rf "$d/run"; mkdir -p "$d/run"
export PW_VIRT_RUN_SYSTEMD=$d/run PW_VIRT_DOCKERENV=$d/no-dockerenv PW_VIRT_CONTAINERENV=$d/no-containerenv

echo "== systemd-detect-virt"
for t in lxc lxc-libvirt systemd-nspawn docker podman openvz wsl; do
  fake "$t" 0; PW_VIRT_DETECT=$d/sdv vrun "systemd-detect-virt says $t" "$t" 0
done
fake none 1; PW_VIRT_DETECT=$d/sdv vrun "systemd-detect-virt says none" none 0
fake "container-other" 0; PW_VIRT_DETECT=$d/sdv vrun "container-other (systemd: unknown runtime) is a container" container-other 0
fake "weird-container" 0; PW_VIRT_DETECT=$d/sdv vrun "unlisted type is unknown, never a container" "pw-virt-container: cannot tell" 1
fake "LXC" 0; PW_VIRT_DETECT=$d/sdv vrun "upper case is not trusted" "pw-virt-container: cannot tell" 1
fake "lxc;rm -rf /" 0; PW_VIRT_DETECT=$d/sdv vrun "garbage is not trusted" "pw-virt-container: cannot tell" 1
fake "" 1; PW_VIRT_DETECT=$d/sdv vrun "empty answer is unknown" "pw-virt-container: cannot tell" 1

echo "== without systemd-detect-virt (fallbacks)"
export PW_VIRT_DETECT=none
vrun "nothing known: unknown" "pw-virt-container: cannot tell" 1
mkdir -p "$d/run/system"
vrun "systemd runs the host, no container file: none" none 0
echo lxc >"$d/run/container"
vrun "/run/systemd/container = lxc" lxc 0
echo systemd-nspawn >"$d/run/container"
vrun "/run/systemd/container = systemd-nspawn" systemd-nspawn 0
echo oci >"$d/run/container"
vrun "/run/systemd/container = oci: not ours, unknown (not none)" "pw-virt-container: cannot tell" 1
echo none >"$d/run/container"
vrun "/run/systemd/container = none is not a container report: unknown" "pw-virt-container: cannot tell" 1
rm -f "$d/run/container"; rm -rf "$d/run/system"
: >"$d/dockerenv"; PW_VIRT_DOCKERENV=$d/dockerenv vrun "/.dockerenv: docker" docker 0
: >"$d/containerenv"; PW_VIRT_CONTAINERENV=$d/containerenv vrun "/run/.containerenv: podman" podman 0

echo "== pw-reboot-required.sh in a container"
# Ubuntu container: the host kernel is not an installed image of the container
P='installed linux-image-6.8.0-45-generic 6.8.0-45.45
installed linux-image-generic 6.8.0.45.47'
printf '%s\n' "$P" >"$d/pk"
rrun() {
  local name=$1 want=$2 virtv=$3 got
  got=$(PW_VIRT_CONTAINER=$virtv PW_KERNEL_RELEASE=6.17.13-2-pve PW_KERNEL_PACKAGES=$d/pk PW_KERNEL_PROC_VERSION=$d/nopv \
        PW_KERNEL_VERSION_SIGNATURE=$d/nosig PW_REBOOT_REQUIRED_FILE=${PW_REBOOT_REQUIRED_FILE:-$d/none} \
        PW_REBOOT_REQUIRED_PKGS=${PW_REBOOT_REQUIRED_PKGS:-$d/nopkgs} bash "$reboot"; echo "rc=$?")
  if [ "$got" = "$(printf '%s\nrc=0' "$want")" ]; then ok "$name"; else bad "$name" "want $want, got: $got"; fi
}
rrun "container: the kernel package is not the host kernel, no reboot" 0 lxc
rrun "not a container (none): host kernel not installed = reboot (unchanged)" 1 none
rrun "unknown virt: unchanged" 1 ""
rrun "garbage virt value is not a container" 1 "lxc;x"
: >"$d/reqfile"
PW_REBOOT_REQUIRED_FILE=$d/reqfile rrun "container, reboot-required file without package list: kept (1)" 1 lxc
printf 'linux-image-6.8.0-45-generic\nlinux-base\n' >"$d/reqpkgs"
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "container, reboot-required by a kernel package and linux-base (not kernel): kept (1)" 1 lxc
printf 'linux-image-6.8.0-45-generic\nlinux-headers-6.8.0-45\nlinux-modules-6.8.0-45-generic\n' >"$d/reqpkgs"
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "container, reboot-required by kernel packages only: 0" 0 lxc
printf 'linux-image-6.8.0-45-generic\nlibc6\n' >"$d/reqpkgs"
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "container, reboot-required also by libc6: kept (1)" 1 lxc
printf 'linux-image-6.8.0-45-generic\nlibc6' >"$d/reqpkgs"   # no final newline
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "container, unterminated last line libc6: kept (1)" 1 lxc
printf 'linux-image-6.8.0-45-generic\nlinux-headers-6.8.0-45' >"$d/reqpkgs"   # no final newline
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "container, kernel packages only, unterminated last line: 0" 0 lxc
printf 'linux-image-6.8.0-45-generic\n' >"$d/reqpkgs"
PW_REBOOT_REQUIRED_FILE=$d/reqfile PW_REBOOT_REQUIRED_PKGS=$d/reqpkgs rrun "not a container, kernel-only reboot-required: kept (1)" 1 none

exit $fail
