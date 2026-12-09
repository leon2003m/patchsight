#!/bin/bash
# patchsight.docker.containers  -- ZABBIX-KEYS "docker" v1
#   <container_name>\t<image_ref>\t<image_digest>\t<compose_project>\t<state>\t<compose_working_dir>\t<compose_config_files>\t<image_id>
# compose_working_dir and compose_config_files are the Docker labels
# com.docker.compose.project.working_dir and com.docker.compose.project.config_files
# (empty for a container without them). image_id is the local image ID (sha256:...):
# it links a container to its block in patchsight.docker.image.pkgs.
# PatchSight also accepts the older five-, six- and seven-field lines.
#
# Where the data comes from (first match wins):
#   1. the PatchSight Docker info service: the unix socket /run/patchsight/docker.sock (units
#      pw-docker-info.socket and pw-docker-info.service, binary cmd/pw-docker-info). It answers with
#      fixed fields only (container list, compose labels, RepoDigests). It never returns container
#      environment variables, mounts or other inspect data. This is the secure way.
#      PW_DOCKER_INFO_SOCK moves the socket path (for tests). The script needs curl for it.
#   2. INSECURE, legacy: a Docker API proxy in /etc/patchsight/docker-host (one line, e.g.
#      tcp://127.0.0.1:2375) or the PW_DOCKER_HOST env var. A generic proxy lets every local user
#      read the environment variables of all containers (secrets) with container inspect. The
#      script prints a warning on stderr. Move to the info service.
#   3. the docker CLI default (the zabbix user then needs docker access = root: do not do that).
# Do NOT give the zabbix user docker-group membership (= root).
#
# Hosts without any container runtime get just the header (empty inventory). A
# docker host whose daemon cannot be reached makes the script fail rather than
# report an empty list, which would hide drift. So does a host WITHOUT the
# docker CLI that has another container runtime (podman, containerd/nerdctl,
# CRI-O, k3s/crictl, LXD/incus, or a docker daemon or socket without the CLI):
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
# the digest whose repository matches the image_ref; empty if built locally.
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
  for b in podman nerdctl ctr crictl k3s k0s microk8s lxd incus runc crun dockerd docker-containerd; do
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


info_sock=${PW_DOCKER_INFO_SOCK:-/run/patchsight/docker.sock}
clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }   # strip control chars (incl. tab/newline)

# emit <name> <ref> <imgid> <project> <state> <workdir> <cfgfiles> <repodigests>: one output row.
# repodigests: the RepoDigests of the image, one per line.
emit() {
  local name=$1 ref=$2 imgid=$3 project=$4 state=$5 workdir=$6 cfgfiles=$7 rds=$8 imgid2 repo digest rd
  name=$(clean "${name#/}"); ref=$(clean "$ref"); project=$(clean "$project"); state=$(clean "$state")
  workdir=$(clean "$workdir"); cfgfiles=$(clean "$cfgfiles"); imgid2=$(clean "$imgid")
  case "$imgid2" in sha256:[0-9a-f]*) ;; *) imgid2="" ;; esac
  # repository part of the reference: drop @digest, then a :tag after the last '/'
  repo=${ref%%@*}
  case "${repo##*/}" in *:*) repo=${repo%:*} ;; esac
  digest=""
  while IFS= read -r rd; do
    [ -n "$rd" ] || continue
    [ -n "$digest" ] || digest=${rd#*@}            # fallback: first digest
    case "$rd" in "$repo"@*) digest=${rd#*@}; break ;; esac
  done <<<"$rds"
  case "$digest" in sha256:[0-9a-f]*) ;; *) digest="" ;; esac
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$ref" "$digest" "$project" "$state" "$workdir" "$cfgfiles" "$imgid2"
}

# The info service: a unix socket with fixed answers (see the header). The list is read before
# anything is printed, so a failed call gives no header and never an empty list.
if [ -S "$info_sock" ]; then
  command -v curl >/dev/null 2>&1 || { echo "curl is needed for the PatchSight Docker info service" >&2; exit 1; }
  info() { curl --silent --show-error --fail --max-time 60 --unix-socket "$info_sock" "http://pw$1"; }
  list=$(info "/v1/containers?format=tsv")
  body=""
  # service fields: id name image image_id state project working_dir config_files (US separated)
  while IFS=$'\x1f' read -r _ name ref imgid state project workdir cfgfiles; do
    [ -n "$name" ] || continue
    rds=""
    case "$imgid" in sha256:[0-9a-f]*) rds=$(info "/v1/images/$imgid/repodigests?format=text" 2>/dev/null || true) ;; esac
    body+=$(emit "$name" "$ref" "$imgid" "$project" "$state" "$workdir" "$cfgfiles" "$rds")$'\n'
  done <<<"$list"
  printf '#pw-v1 docker\n'
  [ -z "$body" ] || printf '%s' "$body"
  exit 0
fi

# Decide before anything is printed: a failure must not carry the header.
if ! command -v docker >/dev/null 2>&1; then
  if found=$(other_runtime); then
    echo "container runtime present but no docker CLI ($found): containers cannot be inventoried" >&2
    exit 3
  fi
  printf '#pw-v1 docker\n'
  exit 0
fi

if [ -n "${PW_DOCKER_HOST:-}" ]; then
  export DOCKER_HOST="$PW_DOCKER_HOST"
  echo "WARNING: insecure Docker access: PW_DOCKER_HOST lets its users read container environment variables. Install pw-docker-info instead." >&2
elif [ -r /etc/patchsight/docker-host ]; then
  DOCKER_HOST=$(head -n1 /etc/patchsight/docker-host)
  export DOCKER_HOST
  echo "WARNING: insecure Docker access: /etc/patchsight/docker-host lets its users read container environment variables. Install pw-docker-info instead." >&2
elif [ -r /etc/patchwarden/docker-host ]; then
  echo "/etc/patchwarden/docker-host is no longer read: move it to /etc/patchsight/docker-host" >&2
  exit 1
fi

# Plain assignment so a failing docker call aborts the script (set -e); a
# process substitution would swallow the error.
list=$(docker container ls -a -q --no-trunc)
[ -n "$list" ] || { printf '#pw-v1 docker\n'; exit 0; }
mapfile -t ids <<<"$list"

# Fields are separated by US (0x1f), not tab: tab is IFS whitespace, so `read` would collapse
# an empty compose project (containers started with plain `docker run`) and shift the state.
# The header comes after the last call that can fail: the list is captured
# first, so a failed run never delivers a header with a partial list.
body=$(docker container inspect \
  --format '{{.Name}}{{"\x1f"}}{{.Config.Image}}{{"\x1f"}}{{.Image}}{{"\x1f"}}{{index .Config.Labels "com.docker.compose.project"}}{{"\x1f"}}{{.State.Status}}{{"\x1f"}}{{index .Config.Labels "com.docker.compose.project.working_dir"}}{{"\x1f"}}{{index .Config.Labels "com.docker.compose.project.config_files"}}' \
  "${ids[@]}" |
while IFS=$'\x1f' read -r name ref imgid project state workdir cfgfiles; do
  rds=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$imgid" 2>/dev/null || true)
  emit "$name" "$ref" "$imgid" "$project" "$state" "$workdir" "$cfgfiles" "$rds"
done)
printf '#pw-v1 docker\n'
[ -z "$body" ] || printf '%s\n' "$body"
