#!/bin/bash
# patchsight.virt.container  -- ZABBIX-KEYS: the container type of this host, one lower-case token
#
#   lxc | lxc-libvirt | systemd-nspawn | docker | podman | openvz | wsl | rkt | proot | pouch | container-other
#         this host is a container: it runs the kernel of its host (hypervisor), so its installed
#         kernel packages are never the running kernel. PatchSight then marks their CVEs "no effect
#         in a container" (priority Plan) and leaves them out of the proposal ranking.
#   none  this host is not a container (a VM or bare metal; a virtual MACHINE is not a container)
#   exit 1 with a short text and no token: cannot tell. PatchSight treats that as unknown, which
#         is today's behaviour (kernel packages count). Never guess "container".
#
# Only a positive answer has an effect, so the script answers a container type only when it is sure.
# Detection order:
#   1. systemd-detect-virt -c   (prints the type, or "none" with exit 1; "container-other" is a container of a type systemd does not know, e.g. sysbox, and counts; any
#      other word that is not in the list above is not trusted: unknown)
#   2. systemd-detect-virt missing or failing: /run/systemd/container (written by systemd as PID 1
#      inside a container, contains the type), /.dockerenv (docker), /run/.containerenv (podman).
#      "none" only when systemd runs this host (/run/systemd/system exists) and none of the files
#      exists: systemd would have written /run/systemd/container.
#      Reading /proc/1/environ needs root and the agent runs as zabbix: not used.
#
# Read-only, no root needed. Inputs are overridable for the test
# (lab/scripts/test-pw-virt-container.sh):
#   PW_VIRT_DETECT        command instead of systemd-detect-virt (path; "none" = behave as missing)
#   PW_VIRT_RUN_SYSTEMD   directory instead of /run/systemd
#   PW_VIRT_DOCKERENV     path instead of /.dockerenv
#   PW_VIRT_CONTAINERENV  path instead of /run/.containerenv
export LC_ALL=C

types=" lxc lxc-libvirt systemd-nspawn docker podman openvz wsl rkt proot pouch container-other "

# known TOKEN: prints the token if it is a container type of the list or "none", else fails.
known() {
  local t=$1
  [[ "$t" =~ ^[a-z][a-z0-9-]{0,31}$ ]] || return 1
  [ "$t" = none ] && { echo none; return 0; }
  case "$types" in *" $t "*) echo "$t"; return 0 ;; esac
  return 1
}

detect=${PW_VIRT_DETECT-systemd-detect-virt}
if [ "$detect" != none ] && command -v "$detect" >/dev/null 2>&1; then
  out=$("$detect" -c 2>/dev/null) || rc=$?
  out=${out//[$'\r\n\t ']/}
  if [ -n "$out" ] && known "$out"; then exit 0; fi
  # empty or an unlisted word: fall through to the files, never a guess
fi

sysd=${PW_VIRT_RUN_SYSTEMD:-/run/systemd}
if [ -r "$sysd/container" ]; then
  t=$(head -c 64 "$sysd/container" 2>/dev/null | head -n1 | tr -d '[:space:]')
  # systemd writes e.g. "lxc", "docker", "podman", "systemd-nspawn"; "oci" is what some
  # runtimes put there: a container, but not one of ours: unknown
  if [ -n "$t" ] && r=$(known "$t") && [ "$r" != none ]; then echo "$r"; exit 0; fi
fi
if [ -e "${PW_VIRT_DOCKERENV:-/.dockerenv}" ]; then echo docker; exit 0; fi
if [ -e "${PW_VIRT_CONTAINERENV:-/run/.containerenv}" ]; then echo podman; exit 0; fi
if [ -d "$sysd/system" ] && [ ! -e "$sysd/container" ]; then echo none; exit 0; fi
echo "pw-virt-container: cannot tell"
exit 1
