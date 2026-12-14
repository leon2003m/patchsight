#!/bin/bash
# patchsight.docker.containers  -- ZABBIX-KEYS "docker" v1
#   <container_name>\t<image_ref>\t<image_digest>\t<compose_project>\t<state>\t<compose_working_dir>\t<compose_config_files>\t<image_id>\t<image_source>
# compose_working_dir and compose_config_files are the Docker labels
# com.docker.compose.project.working_dir and com.docker.compose.project.config_files
# (empty for a container without them). image_id is the local image ID (sha256:...). image_source is the
# OCI label org.opencontainers.image.source of the IMAGE (from GET /images/json; empty without the label or
# when it is not a plain https URL of at most 200 bytes). It is only a hint for a repository suggestion.
# PatchSight also accepts the older five-, six-, seven- and eight-field lines.
#
# Where the data comes from (first match wins). Only two read-only list calls reach Docker:
# GET /containers/json?all=1 and GET /images/json. The script needs curl and jq for paths 1 and 2.
#   0. the snapshot file: when /etc/patchsight/docker-snapshot exists (its first line is the path of
#      the file, empty = /var/lib/patchsight/docker/containers.txt) or PW_DOCKER_SNAPSHOT is set.
#      pw-docker-snapshot.sh writes the file (timer or cron job, as the system user pw-docker, the only
#      user that opens docker.sock). It runs THIS script with PW_DOCKER_SNAPSHOT=off and
#      PW_DOCKER_SOCK=/var/run/docker.sock, so the file holds the same output. This script then only
#      prints the file. A missing or unreadable file, a file without the header, or a file older than
#      20 minutes (4 missed runs of the 5-minute job) makes the script fail: "not covered".
#   1. the Docker socket proxy: the unix socket /run/patchsight-docker/docker.sock. The playbook
#      runs the maintained container wollomatic/socket-proxy there (unit pw-docker-proxy.service).
#      The proxy lets only GET of the two list endpoints through; every other call gets 403 or 405
#      (no container inspect, no archive, no exec, no POST). Only the group of the zabbix user can
#      open the socket. PW_DOCKER_SOCK moves the socket path (for tests).
#   2. legacy: a Docker API proxy in /etc/patchsight/docker-host (one line, tcp://host:port or
#      unix:///path) or the PW_DOCKER_HOST env var. The script sends the same two list calls. A
#      generic proxy that allows container inspect lets every local user read the environment
#      variables of all containers (secrets), so the script prints a warning on stderr.
# The list answers hold more than the script needs (Command, Labels, Mounts, network settings). jq
# keeps only these fields and drops the rest at once: container name, image reference, image ID,
# state, the three compose labels below, the RepoDigests of the image and its one label
# org.opencontainers.image.source. Nothing else is printed.
# No source: a host with a container runtime (also the docker CLI or docker.sock alone) fails,
# so it is "not covered" (see below). The script never reads docker.sock directly, except as
# the user pw-docker inside pw-docker-snapshot.sh.
# Do NOT give the zabbix user docker-group membership (= root).
#
# Hosts without any container runtime get just the header (empty inventory). A
# proxy or daemon that cannot be reached makes the script fail rather than
# report an empty list, which would hide drift. So does a host WITHOUT a proxy
# that has a container runtime (docker CLI, docker daemon or socket, podman,
# containerd/nerdctl, CRI-O, k3s/crictl, LXD/incus):
# this script cannot list those containers, and an empty list would read as
# "no containers". Failing prints no "#pw-v1" header, so PatchSight marks the
# host as not covered. Signals (any one is enough): a binary in the usual bin
# directories or on PATH, a runtime socket, a running runtime process (/proc
# comm). Installed but idle runtimes count too: when unsure, not covered.
# Exception: plain LXC (binaries lxc, lxc-ls, process lxc-start; the Proxmox VE case) is NOT
# a signal. Proxmox LXC guests are separate hosts with their own agent, so the Proxmox host
# itself has no containers of its own to inventory: header with an empty list. LXD and incus
# (lxd/incus binary, socket, lxd/incusd process) still count, except Ubuntu's lxd-installer
# stub (a shell script that only installs the snap on first use; the snap itself counts).
# A runtime process inside an LXC/LXD guest (cgroup /lxc/..., /lxc.payload...) is visible in the
# host's /proc but belongs to that guest, which runs its own agent: not a signal for the host.
# PW_ROOT / PW_PROC_DIR move the filesystem and /proc for the test
# (lab/scripts/test-pw-docker-runtimes.sh).
#
# image_digest = the RepoDigest (sha256:...) of the *running* image, preferring
# the digest whose repository matches the image_ref; empty if built locally (then PatchSight
# shows the container as not covered: the image is in no registry, so it is not scanned).
# When the tag of a container has moved to a newer image, Docker lists the image ID as the
# image of the container. The script then takes the repository of a RepoDigest of the
# running image as image_ref, so the scan still checks what runs.
set -euo pipefail
export LC_ALL=C

# other_runtime: prints what was found and returns 0 if a container runtime other than
# the docker CLI is present
# lxd_stub <file>: true for Ubuntu's lxd-installer placeholder (a script, owned by or naming
# lxd-installer). Anything else (ELF binary, snap symlink, unknown) is a real lxd.
lxd_stub() {
  local f=$1 txt=""
  [ -f "$f" ] && [ ! -L "$f" ] || return 1
  # bash builtins only (no head/grep): the first 4 KiB are enough for the stub
  IFS= read -r -d '' -n 4096 txt <"$f" 2>/dev/null || true
  [[ $txt == '#!'* ]] || return 1
  if [ -z "${PW_ROOT:-}" ] && command -v dpkg-query >/dev/null 2>&1; then
    case "$(dpkg-query -S -- "$f" 2>/dev/null)" in lxd-installer:*) return 0 ;; esac
  fi
  [[ $txt == *lxd-installer* ]]
}

# guest_proc <pid dir>: true if the process sits in an LXC/LXD guest's cgroup
guest_proc() {
  local l
  [ -r "$1/cgroup" ] || return 1
  while IFS= read -r l; do
    [[ ${l#*:*:} =~ ^/lxc(\.payload)?[./] ]] && return 0
  done <"$1/cgroup"
  return 1
}

other_runtime() {
  local root=${PW_ROOT:-} proc=${PW_PROC_DIR:-/proc} b d s c p
  for b in docker podman nerdctl ctr crictl k3s k0s microk8s lxd incus runc crun dockerd docker-containerd; do
    if p=$(command -v "$b" 2>/dev/null) && ! { [ "$b" = lxd ] && lxd_stub "$p"; }; then echo "binary $b"; return 0; fi
    for d in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin /snap/bin /opt/bin; do
      if [ -x "$root$d/$b" ] && ! { [ "$b" = lxd ] && lxd_stub "$root$d/$b"; }; then echo "binary $d/$b"; return 0; fi
    done
  done
  for s in /run/docker.sock /var/run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock \
           /run/crio/crio.sock /var/run/crio/crio.sock /run/k3s/containerd/containerd.sock \
           /var/lib/lxd/unix.socket /var/snap/lxd/common/lxd/unix.socket /var/lib/incus/unix.socket \
           /run/incus/unix.socket /run/lxd.socket; do
    if [ -S "$root$s" ] || [ -e "$root$s" ]; then echo "socket $s"; return 0; fi
  done
  for c in "$proc"/[0-9]*/comm; do
    [ -r "$c" ] || continue
    read -r b <"$c" 2>/dev/null || continue
    case "$b" in
      dockerd | containerd | containerd-shim* | crio | conmon | podman | k3s* | lxd | incusd | nerdctl)
        # a process of an LXC/LXD guest (own agent) is not the host's runtime
        if guest_proc "${c%/comm}"; then continue; fi
        echo "process $b"; return 0 ;;
    esac
  done
  return 1
}


proxy_sock=${PW_DOCKER_SOCK:-/run/patchsight-docker/docker.sock}
clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }   # strip control chars (incl. tab/newline)

# emit <name> <ref> <imgid> <project> <state> <workdir> <cfgfiles> <repodigests> <source>: one output row.
# repodigests: the RepoDigests of the image, separated by spaces. source: the image label
# org.opencontainers.image.source (only a plain https URL is kept).
emit() {
  local name=$1 ref=$2 imgid=$3 project=$4 state=$5 workdir=$6 cfgfiles=$7 imgid2 repo digest rd rds=() src
  src=$(clean "${9:-}")
  case "$src" in https://*[\ \"\'?#@]* | https://) src="" ;; https://*) [ "${#src}" -le 200 ] || src="" ;; *) src="" ;; esac
  read -r -a rds <<<"$8"   # no glob expansion, unlike an unquoted $8
  name=$(clean "${name#/}"); ref=$(clean "$ref"); project=$(clean "$project"); state=$(clean "$state")
  workdir=$(clean "$workdir"); cfgfiles=$(clean "$cfgfiles"); imgid2=$(clean "$imgid")
  case "$imgid2" in sha256:[0-9a-f]*) ;; *) imgid2="" ;; esac
  # The tag moved to a newer image: Docker lists the image ID. Use the repository of a RepoDigest.
  if [[ $ref =~ ^(sha256:)?[0-9a-f]{64}$ ]]; then
    for rd in "${rds[@]}"; do
      case "$rd" in *@sha256:*) ref=${rd%@*}; break ;; esac
    done
  fi
  # repository part of the reference: drop @digest, then a :tag after the last '/'
  repo=${ref%%@*}
  case "${repo##*/}" in *:*) repo=${repo%:*} ;; esac
  digest=""
  for rd in "${rds[@]}"; do
    [ -n "$digest" ] || digest=${rd#*@}            # fallback: first digest
    case "$rd" in "$repo"@*) digest=${rd#*@}; break ;; esac
  done
  case "$digest" in sha256:[0-9a-f]*) ;; *) digest="" ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$ref" "$digest" "$project" "$state" "$workdir" "$cfgfiles" "$imgid2" "$src"
}

# The jq filter keeps only the needed fields of the two list answers (input 1: images, input 2:
# containers) and drops everything else (Command, Labels except compose, Mounts, ...). Output: one
# line per container, fields separated by US (0x1f): name image image_id state project working_dir
# config_files repodigests (space separated) image_source. Tab is IFS whitespace, so `read` would collapse an
# empty compose project. An answer that is not a list stops jq with an error.
# shellcheck disable=SC2016 # $imgs, $cs and $rd are jq variables
filter='[inputs] as [$imgs, $cs]
| if ($imgs | type) != "array" or ($cs | type) != "array" then error("Docker answer is not a list") else . end
| ($imgs | map({key: (.Id // "" | tostring),
                value: ((.RepoDigests // []) | map(select(type == "string" and test("^[^\\s@]{1,255}@sha256:[0-9a-f]{64}$"))) | join(" "))})
         | from_entries) as $rd
| ($imgs | map({key: (.Id // "" | tostring), value: ((.Labels // {})["org.opencontainers.image.source"] // "")}) | from_entries) as $src
| $cs[]
| (.Labels // {}) as $l
| [((.Names // [])[0] // "" | tostring | ltrimstr("/")), .Image, .ImageID, .State,
   $l["com.docker.compose.project"], $l["com.docker.compose.project.working_dir"],
   $l["com.docker.compose.project.config_files"], $rd[.ImageID // "" | tostring], $src[.ImageID // "" | tostring]]
| map(. // "" | tostring | explode | map(select(. >= 32 and . != 127)) | implode) | join("\u001f")'

# Pick the source. Decide before anything is printed: a failure must not carry the header.
snap=${PW_DOCKER_SNAPSHOT:-}
if [ -z "$snap" ] && [ -e /etc/patchsight/docker-snapshot ]; then
  snap=$(head -n1 /etc/patchsight/docker-snapshot) || { echo "cannot read /etc/patchsight/docker-snapshot" >&2; exit 1; }
  snap=${snap:-/var/lib/patchsight/docker/containers.txt}
fi
if [ -n "$snap" ] && [ "$snap" != off ]; then
  if [ ! -f "$snap" ] || [ ! -r "$snap" ]; then echo "snapshot $snap is missing or not readable" >&2; exit 1; fi
  age=$(( $(date +%s) - $(stat -c %Y -- "$snap") ))
  [ "$age" -le 1200 ] || { echo "snapshot $snap is $age s old (more than 1200 s): is pw-docker-snapshot running?" >&2; exit 1; }
  data=$(cat -- "$snap")
  [ "${data%%$'\n'*}" = '#pw-v1 docker' ] || { echo "snapshot $snap has no #pw-v1 docker header" >&2; exit 1; }
  printf '%s\n' "$data"
  exit 0
fi
base="" sock=""
if [ -S "$proxy_sock" ]; then
  sock=$proxy_sock base=http://docker
else
  legacy="" from=""
  if [ -n "${PW_DOCKER_HOST:-}" ]; then
    legacy=$PW_DOCKER_HOST from=PW_DOCKER_HOST
  elif [ -r /etc/patchsight/docker-host ]; then
    legacy=$(head -n1 /etc/patchsight/docker-host) from=/etc/patchsight/docker-host
  elif [ -r /etc/patchwarden/docker-host ]; then
    echo "/etc/patchwarden/docker-host is no longer read: move it to /etc/patchsight/docker-host" >&2
    exit 1
  fi
  if [ -n "$from" ]; then
    echo "WARNING: legacy Docker access through $from: a generic Docker API proxy can let its users read container environment variables. Use the PatchSight Docker socket proxy (playbooks/agent-install.yml) instead." >&2
    case "$legacy" in
      tcp://?*) base=http://${legacy#tcp://} ;;
      unix:///?*) sock=${legacy#unix://} base=http://docker ;;
      *) echo "$from: only tcp://host:port and unix:///path are supported" >&2; exit 1 ;;
    esac
  fi
fi

if [ -z "$base" ]; then
  if found=$(other_runtime); then
    echo "container runtime present ($found) but no PatchSight Docker socket proxy at $proxy_sock: containers cannot be inventoried" >&2
    exit 3
  fi
  printf '#pw-v1 docker\n'
  exit 0
fi

for t in curl jq; do
  command -v "$t" >/dev/null 2>&1 || { echo "$t is needed to read the container list" >&2; exit 1; }
done
api() {
  if [ -n "$sock" ]; then
    curl --silent --show-error --fail --max-time 60 --unix-socket "$sock" "$base$1"
  else
    curl --silent --show-error --fail --max-time 60 "$base$1"
  fi
}

# Plain assignments so a failing call aborts the script (set -e). The container list must work.
# The image list only adds the digests: without it every container has no digest and is shown as
# not covered (never clean), so a failure there is a warning only.
containers=$(api "/containers/json?all=1")
images=$(api "/images/json") || { echo "WARNING: image list failed: no image digests" >&2; images='[]'; }
rows=$(printf '%s\n%s\n' "$images" "$containers" | jq -n -r "$filter")
unset containers images

body=""
while IFS=$'\x1f' read -r name ref imgid state project workdir cfgfiles rds imgsrc; do
  [ -n "$name" ] || continue
  body+=$(emit "$name" "$ref" "$imgid" "$project" "$state" "$workdir" "$cfgfiles" "$rds" "$imgsrc")$'\n'
done <<<"$rows"
printf '#pw-v1 docker\n'
[ -z "$body" ] || printf '%s' "$body"
