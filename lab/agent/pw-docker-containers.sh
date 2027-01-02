#!/bin/bash
# patchsight.docker.containers  -- ZABBIX-KEYS "docker" v1
#   <container_name>\t<image_ref>\t<image_digest>\t<compose_project>\t<state>\t<compose_working_dir>\t<compose_config_files>\t<image_id>\t<image_source>\t<image_version>
# compose_working_dir and compose_config_files are the Docker labels
# com.docker.compose.project.working_dir and com.docker.compose.project.config_files
# (empty for a container without them). image_id is the local image ID (sha256:...). image_source is the
# OCI label org.opencontainers.image.source of the IMAGE (from GET /images/json; empty without the label or
# when it is not a plain https URL of at most 200 bytes). It is only a hint for a repository suggestion.
# image_version is the OCI label org.opencontainers.image.version of the IMAGE (empty without the label or
# when it is not at most 64 letters, digits, dots, dashes and plus signs with a letter or digit first).
# PatchSight uses it when the image tag is no version.
# PatchSight also accepts the older five-, six-, seven-, eight- and nine-field lines. A PatchSight that
# knows only nine fields rejects a line with ten: update PatchSight first.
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
# state, the three compose labels below, the RepoDigests of the image and its two labels
# org.opencontainers.image.source and org.opencontainers.image.version. Nothing else is printed.
# Rootless Podman: the unit pw-podman-user-snapshot@<user>.timer runs THIS script as that user (through
# pw-podman-user-snapshot.sh, PW_PODMAN_USER_LIST=1). It lists the containers of the user and every image
# without a container (state "image", name image-<12 hex of the image ID>), from the Podman API socket
# of the user, else from the podman CLI, and writes /var/lib/patchsight/podman/<uid>/snapshot.txt
# (directory <user>:zabbix 2750, file 0640). The run as zabbix adds the rows of each such file to the
# rows of the host. It never needs /run/user/<uid>. It prefixes the name with "rootless.<user>." and
# empties the three compose fields (the file is written by an unprivileged user: nothing may act on its
# paths). A user that needs a snapshot (see rootless_users) and has none that is at most 20 minutes old
# makes the whole list fail: "not covered", with the step in the message.
# Rootful Podman: the unit pw-podman-proxy.service runs the same proxy in front of
# /run/podman/podman.sock, on the same socket path, so path 1 covers it (Docker-compatible API).
# jq evens out the Podman answers: an image ID without "sha256:", the states "stopped" and
# "configured", the label io.podman.compose.project, and the RepoDigests "localhost/...@sha256:..."
# of images built on the host (they are in no registry: dropped).
# One proxy lists one engine. So the script fails (not covered) when containers run that the
# list cannot hold: rootful Podman containers next to Docker. Only running ones are seen (the zabbix user cannot
# read the storage of root): stopped containers of root's Podman next to Docker are not detected. Containers that an
# engine inside a Docker container runs (Podman in Docker, Docker in Docker) are not listed and do not count.
# With a source, a second engine (k3s, k0s, MicroK8s, CRI-O, LXD, incus) also makes the script fail: its containers
# are not in the list (no_other_engine).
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

# podman_wrapper <file>: true for the /usr/bin/docker script of the package podman-docker
podman_wrapper() {
  local txt=""
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  IFS= read -r -d '' -n 4096 txt <"$1" 2>/dev/null || true
  [[ $txt == '#!'* ]] && [[ $txt == *podman* ]]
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

# nested_proc <pid dir>: true if the process belongs to an LXC/LXD guest or runs inside a container of the Docker
# engine of root (cgroup /docker/<id> or /system.slice/docker-<id>.scope: Podman in Docker, a CI host). The path
# counts only from the start: a container of a rootless Docker (below /user.slice) is not in the list of the host.
nested_proc() {
  local l re='^/(docker/[0-9a-f]{64}|system\.slice/docker-[0-9a-f]{64}\.scope)(/|$)'
  guest_proc "$1" && return 0
  [ -r "$1/cgroup" ] || return 1
  while IFS= read -r l; do
    [[ ${l#*:*:} =~ $re ]] && return 0
  done <"$1/cgroup"
  return 1
}

# name_of_uid <uid>: the user name (the uid when unknown)
name_of_uid() {
  local n _x id rest
  if [ -r "${PW_ROOT:-}/etc/passwd" ]; then
    while IFS=: read -r n _x id rest; do
      if [ "$id" = "$1" ]; then echo "$n"; return; fi
    done <"${PW_ROOT:-}/etc/passwd"
  fi
  if [ -z "${PW_ROOT:-}" ] && n=$(getent passwd "$1" 2>/dev/null); then echo "${n%%:*}"; return; fi
  echo "$1"
}

# uid_of_name <name>: the user ID, nothing when unknown
uid_of_name() {
  local n _x id rest
  if [ -r "${PW_ROOT:-}/etc/passwd" ]; then
    while IFS=: read -r n _x id rest; do
      if [ "$n" = "$1" ]; then echo "$id"; return; fi
    done <"${PW_ROOT:-}/etc/passwd"
  fi
  if [ -z "${PW_ROOT:-}" ]; then id -u -- "$1" 2>/dev/null || true; fi
}

# has_subuid <name> <uid>: true if /etc/subuid gives the user a range (rootless Podman needs one)
has_subuid() {
  local n rest
  [ -r "${PW_ROOT:-}/etc/subuid" ] || return 1
  while IFS=: read -r n rest; do
    if [ "$n" = "$1" ] || [ "$n" = "$2" ]; then return 0; fi
  done <"${PW_ROOT:-}/etc/subuid"
  return 1
}

podman_installed() {
  local d
  for d in /usr/bin /usr/local/bin /bin /opt/bin; do
    [ ! -x "${PW_ROOT:-}$d/podman" ] || return 0
  done
  if [ -z "${PW_ROOT:-}" ] && command -v podman >/dev/null 2>&1; then return 0; fi
  return 1
}

# conmon_uids: the user ID of each running conmon (the monitor process of a Podman or CRI-O
# container), one per line. Processes of an LXC/LXD guest and inside a Docker container are left out.
conmon_uids() {
  local proc=${PW_PROC_DIR:-/proc} c b key uid
  for c in "$proc"/[0-9]*/comm; do
    [ -r "$c" ] || continue
    read -r b <"$c" 2>/dev/null || continue
    [ "$b" = conmon ] || continue
    if nested_proc "${c%/comm}"; then continue; fi
    while read -r key uid b; do
      if [ "$key" = Uid: ]; then echo "$uid"; break; fi
    done 2>/dev/null <"${c%/comm}/status"
  done
}

# rootless_users: the user IDs (one per line, may repeat, never 0) that run rootless Podman or look like it.
# Each of them needs a current snapshot. Sources, all but the third readable by the zabbix user:
#   - a snapshot directory (the unit was set up for the user)
#   - a running container (conmon) of the user
#   - the Podman socket of the user (only readable as root or that user; only its existence is checked)
#   - with Podman installed: a lingering user with a subordinate ID range. This finds an idle CI runner.
rootless_users() {
  local root=${PW_ROOT:-} p uid n
  for p in "$root"/var/lib/patchsight/podman/*; do
    uid=${p##*/}
    if [[ $uid =~ ^[1-9][0-9]*$ ]] && [ -d "$p" ]; then echo "$uid"; fi
  done
  for uid in $(conmon_uids); do
    [ "$uid" = 0 ] || echo "$uid"
  done
  for p in "$root"/run/user/*/podman/podman.sock; do
    [ -e "$p" ] || continue
    uid=${p%/podman/podman.sock}
    uid=${uid##*/}
    [ "$uid" = 0 ] || echo "$uid"
  done
  podman_installed || return 0
  for p in "$root"/var/lib/systemd/linger/*; do
    [ -e "$p" ] || continue
    n=${p##*/}
    uid=$(uid_of_name "$n")
    if [ -n "$uid" ] && [ "$uid" != 0 ] && has_subuid "$n" "$uid"; then echo "$uid"; fi
  done
}

# rootful_podman: true if a sign of Podman run by root is visible
rootful_podman() {
  local c b key uid
  if [ -e "${PW_ROOT:-}/run/podman/podman.sock" ]; then return 0; fi
  for uid in $(conmon_uids); do
    if [ "$uid" = 0 ]; then return 0; fi
  done
  for c in "${PW_PROC_DIR:-/proc}"/[0-9]*/comm; do
    [ -r "$c" ] || continue
    read -r b <"$c" 2>/dev/null || continue
    if [ "$b" = podman ] && ! nested_proc "${c%/comm}"; then
      while read -r key uid b; do
        if [ "$key" = Uid: ]; then
          if [ "$uid" = 0 ]; then return 0; fi
          break
        fi
      done 2>/dev/null <"${c%/comm}/status"
    fi
  done
  return 1
}

# current <age in seconds>: true for a snapshot of the last 20 minutes. A time in the future (the clock was set
# back) is not current: an old list would otherwise count until the clock catches up. 60 s for coarse time stamps.
current() { [ "$1" -le 1200 ] && [ "$1" -ge -60 ]; }

# read_user_file <file>: prints a file that its owner (an unprivileged user) can replace at any time, so the
# checks of the caller may no longer hold: no link is followed, a FIFO does not block, and at most 4 MiB are
# read. Fails for anything else. NUL bytes become \001 so that they count against the limit.
read_user_file() {
  local d
  d=$(timeout 10 dd if="$1" iflag=nofollow,nonblock,fullblock bs=65536 count=65 2>/dev/null | tr '\000' '\001' && printf x) ||
    return 1
  d=${d%x}
  [ "${#d}" -le 4194304 ] || return 1
  printf '%s' "$d"
}

# read_rootless: sets rootless_n (users with a current snapshot), rootless_rows (their rows) and
# rootless_missing (names of the users without one).
rootless_n=0 rootless_rows="" rootless_missing=""
read_rootless() {
  local uid user tag f now mtime data line first f_ seen=" "
  printf -v now '%(%s)T' -1
  for uid in $(rootless_users); do
    case "$seen" in *" $uid "*) continue ;; esac
    seen+="$uid "
    user=$(name_of_uid "$uid")
    user=${user//[!A-Za-z0-9_.-]/_}
    f=${PW_ROOT:-}/var/lib/patchsight/podman/$uid/snapshot.txt
    data=""
    # A link could point at a file that only zabbix may read: never follow one. The content counts only with the header.
    if [ -f "$f" ] && [ ! -L "$f" ] && [ -r "$f" ] && mtime=$(stat -c %Y -- "$f") && current $((now - mtime)); then
      data=$(read_user_file "$f") || data=""
    fi
    if [ "${data%%$'\n'*}" != '#pw-v1 docker' ]; then
      rootless_missing+="${rootless_missing:+,}$user"
      continue
    fi
    rootless_n=$((rootless_n + 1))
    # The part of the container name that stands for the user holds no dot. Two users must never get the same one
    # ("ci.a" and "ci_a"): a changed name gets the user ID, and so does a name that looks like that form.
    tag=${user//[!A-Za-z0-9_-]/_}
    if [ "$tag" != "$(name_of_uid "$uid")" ] || [[ $tag =~ -u[0-9]+$ ]]; then tag+=-u$uid; fi
    first=1
    while IFS= read -r line; do
      if [ "$first" = 1 ]; then first=0; continue; fi
      # The user writes this file: no control characters in the output (the tabs separate the fields).
      line=${line//[$'\001'-$'\010'$'\012'-$'\037'$'\177']/}
      IFS=$'\x1f' read -r -a f_ <<<"${line//$'\t'/$'\x1f'}"$'\x1f'"end"
      if [ "${#f_[@]}" != 11 ]; then
        echo "snapshot $f has a line that is not a container row" >&2
        exit 1
      fi
      rootless_rows+="rootless.$tag.${f_[0]}"$'\t'"${f_[1]}"$'\t'"${f_[2]}"$'\t\t'"${f_[4]}"$'\t\t\t'"${f_[7]}"$'\t'"${f_[8]}"$'\t'"${f_[9]}"$'\n'
    done <<<"$data"
    # PatchSight takes at most 4 MiB. Fail as a whole: a cut list would look complete.
    if [ "${#rootless_rows}" -gt 4194304 ]; then
      echo "the lists of the rootless users are together larger than 4 MiB: containers cannot be inventoried" >&2
      exit 1
    fi
  done
}

# dockerd_running: true if a Docker daemon of this host (not of an LXC/LXD guest) runs
dockerd_running() {
  local c b
  for c in "${PW_PROC_DIR:-/proc}"/[0-9]*/comm; do
    [ -r "$c" ] || continue
    read -r b <"$c" 2>/dev/null || continue
    if [ "$b" = dockerd ] && ! guest_proc "${c%/comm}"; then return 0; fi
  done
  return 1
}

# no_root_containers: fails (not covered) when a container of root's Podman runs
no_root_containers() {
  local uid
  for uid in $(conmon_uids); do
    if [ "$uid" = 0 ]; then
      echo "Docker and Podman containers both run: one proxy lists only one of them, containers cannot be inventoried" >&2
      exit 3
    fi
  done
}

# With the argument "rootless" (rootless users are listed) the parts of rootless Podman are no signal:
# the binaries podman, crun, runc and the podman-docker wrapper, and the podman and conmon processes
# (rootful_podman checks the ones of root).
other_runtime() {
  local root=${PW_ROOT:-} proc=${PW_PROC_DIR:-/proc} b d s c p rootless=${1:-}
  local bins="docker podman nerdctl ctr crictl k3s k0s microk8s lxd incus runc crun dockerd docker-containerd"
  [ -z "$rootless" ] || bins="docker nerdctl ctr crictl k3s k0s microk8s lxd incus dockerd docker-containerd"
  for b in $bins; do
    if p=$(command -v "$b" 2>/dev/null) && ! { [ "$b" = lxd ] && lxd_stub "$p"; } &&
      ! { [ -n "$rootless" ] && [ "$b" = docker ] && podman_wrapper "$p"; }; then echo "binary $b"; return 0; fi
    for d in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin /snap/bin /opt/bin; do
      if [ -x "$root$d/$b" ] && ! { [ "$b" = lxd ] && lxd_stub "$root$d/$b"; } &&
        ! { [ -n "$rootless" ] && [ "$b" = docker ] && podman_wrapper "$root$d/$b"; }; then echo "binary $d/$b"; return 0; fi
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
        if [ -n "$rootless" ] && { [ "$b" = podman ] || [ "$b" = conmon ]; }; then continue; fi
        echo "process $b"; return 0 ;;
    esac
  done
  return 1
}


# no_other_engine: with a Docker (or rootful Podman) list, the containers of another engine are not in it: fails (not
# covered) when one is there. Docker brings containerd, ctr and runc itself, so these are no signal. A process of an
# LXC/LXD guest or inside a Docker container (k3d) belongs to that container.
no_other_engine() {
  local root=${PW_ROOT:-} b d s c p found=""
  for b in k3s k0s microk8s crio lxd incus; do
    if p=$(command -v "$b" 2>/dev/null) && ! { [ "$b" = lxd ] && lxd_stub "$p"; }; then found="binary $b"; fi
    for d in /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /bin /sbin /snap/bin /opt/bin; do
      if [ -x "$root$d/$b" ] && ! { [ "$b" = lxd ] && lxd_stub "$root$d/$b"; }; then found="binary $d/$b"; fi
    done
  done
  for s in /run/crio/crio.sock /var/run/crio/crio.sock /run/k3s/containerd/containerd.sock /var/lib/lxd/unix.socket \
           /var/snap/lxd/common/lxd/unix.socket /var/lib/incus/unix.socket /run/incus/unix.socket /run/lxd.socket; do
    if [ -S "$root$s" ] || [ -e "$root$s" ]; then found="socket $s"; fi
  done
  for c in "${PW_PROC_DIR:-/proc}"/[0-9]*/comm; do
    [ -r "$c" ] || continue
    read -r b <"$c" 2>/dev/null || continue
    case "$b" in
      crio | k3s* | k0s | lxd | incusd) if ! nested_proc "${c%/comm}"; then found="process $b"; fi ;;
    esac
  done
  [ -n "$found" ] || return 0
  echo "another container engine is present ($found): one list holds one engine only, containers cannot be inventoried" >&2
  exit 3
}

proxy_sock=${PW_DOCKER_SOCK:-/run/patchsight-docker/docker.sock}
clean() { printf '%s' "$1" | tr -d '\000-\037\177'; }   # strip control chars (incl. tab/newline)

# emit <name> <ref> <imgid> <project> <state> <workdir> <cfgfiles> <repodigests> <source> <version>: one output row.
# repodigests: the RepoDigests of the image, separated by spaces. source: the image label
# org.opencontainers.image.source (only a plain https URL is kept). version: the image label
# org.opencontainers.image.version (only a version-like text is kept).
emit() {
  local name=$1 ref=$2 imgid=$3 project=$4 state=$5 workdir=$6 cfgfiles=$7 imgid2 repo digest rd rds=() src ver
  src=$(clean "${9:-}")
  case "$src" in https://*[\ \"\'?#@]* | https://) src="" ;; https://*) [ "${#src}" -le 200 ] || src="" ;; *) src="" ;; esac
  ver=${10:-}
  [[ $ver =~ ^[A-Za-z0-9][A-Za-z0-9.+-]{0,63}$ ]] || ver=""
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
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$ref" "$digest" "$project" "$state" "$workdir" "$cfgfiles" "$imgid2" "$src" "$ver"
}

# The jq filter keeps only the needed fields of the two list answers (input 1: images, input 2:
# containers) and drops everything else (Command, Labels except compose, Mounts, ...). Output: one
# line per container, fields separated by US (0x1f): name image image_id state project working_dir
# config_files repodigests (space separated) image_source image_version. Tab is IFS whitespace, so `read` would collapse an
# empty compose project. An answer that is not a list stops jq with an error.
# shellcheck disable=SC2016 # $imgs, $cs, $rd, $src and $ver are jq variables
filter='def nid: tostring | if test("^[0-9a-f]{64}$") then "sha256:" + . else . end;
[inputs] as [$imgs, $cs]
| if ($imgs | type) != "array" or ($cs | type) != "array" then error("Docker answer is not a list") else . end
| ($imgs | map({key: (.Id // "" | nid),
                value: ((.RepoDigests // []) | map(select(type == "string" and test("^[^\\s@]{1,255}@sha256:[0-9a-f]{64}$") and (startswith("localhost/") | not))) | join(" "))})
         | from_entries) as $rd
| ($imgs | map({key: (.Id // "" | nid), value: ((.Labels // {})["org.opencontainers.image.source"] // "")}) | from_entries) as $src
| ($imgs | map({key: (.Id // "" | nid), value: ((.Labels // {})["org.opencontainers.image.version"] // "")}) | from_entries) as $ver
| ($cs | map({key: (.ImageID // "" | nid), value: true}) | from_entries) as $used
| (($cs[]
| (.Labels // {}) as $l
| (.ImageID // "" | nid) as $id
| [((.Names // [])[0] // "" | tostring | ltrimstr("/")), .Image, $id,
   (.State | if . == "stopped" then "exited" elif . == "configured" then "created" else . end),
   ($l["com.docker.compose.project"] // $l["io.podman.compose.project"]), $l["com.docker.compose.project.working_dir"],
   $l["com.docker.compose.project.config_files"], $rd[$id], $src[$id], $ver[$id]]),
   (select(env.PW_PODMAN_USER_LIST == "1") | $imgs[]
    | (.Id // "" | nid) as $id
    | select($id != "" and ($used[$id] | not))
    | ((.RepoTags // .Names // []) | map(select(type == "string" and (startswith("<none>") | not)))) as $tags
    # an image without tag and without registry digest is a build layer: nothing names it
    | select(($tags | length) > 0 or ($rd[$id] // "") != "")
    | ["image-" + ($id | ltrimstr("sha256:") | .[0:12]), ($tags[0] // $id), $id, "image", "", "", "",
       $rd[$id], $src[$id], $ver[$id]]))
| map(. // "" | tostring | explode | map(select(. >= 32 and . != 127)) | implode) | join("\u001f")'

# Pick the source. Decide before anything is printed: a failure must not carry the header.
# PW_PODMAN_USER_LIST=1: list the containers and images of this user (pw-podman-user-snapshot.sh).
# PW_PODMAN_ROOTFUL_ONLY=1: list the host engine only (pw-docker-snapshot.sh); the reader adds the users.
user_list=${PW_PODMAN_USER_LIST:-}
export PW_PODMAN_USER_LIST=$user_list
if [ -z "$user_list" ] && [ -z "${PW_PODMAN_ROOTFUL_ONLY:-}" ]; then
  read_rootless
  if [ -n "$rootless_missing" ]; then
    echo "rootless Podman without a current snapshot (users: $rootless_missing): enable pw-podman-user-snapshot@<user>.timer (playbook variable pw_podman_rootless_users)" >&2
    if rootful_podman && [ ! -S "$proxy_sock" ]; then
      echo "root also runs Podman: set pw_podman_proxy=true (playbooks/agent-install.yml)" >&2
    fi
    exit 3
  fi
fi
# Containers of Docker and of root's Podman both run: one list cannot hold them. Checked before every source.
# Containers of users come from their snapshots.
if [ -z "$user_list" ] && dockerd_running; then no_root_containers; fi
snap=${PW_DOCKER_SNAPSHOT:-}
if [ -z "$snap" ] && [ -e /etc/patchsight/docker-snapshot ]; then
  snap=$(head -n1 /etc/patchsight/docker-snapshot) || { echo "cannot read /etc/patchsight/docker-snapshot" >&2; exit 1; }
  snap=${snap:-/var/lib/patchsight/docker/containers.txt}
fi
if [ -n "$snap" ] && [ "$snap" != off ]; then
  # The file is a list of Docker, also while Docker is stopped: it never holds a container of root's Podman.
  no_root_containers
  no_other_engine
  if [ ! -f "$snap" ] || [ ! -r "$snap" ]; then echo "snapshot $snap is missing or not readable" >&2; exit 1; fi
  age=$(( $(date +%s) - $(stat -c %Y -- "$snap") ))
  current "$age" || { echo "snapshot $snap is $age s old (not -60 to 1200 s): is pw-docker-snapshot running, is the clock right?" >&2; exit 1; }
  data=$(cat -- "$snap")
  [ "${data%%$'\n'*}" = '#pw-v1 docker' ] || { echo "snapshot $snap has no #pw-v1 docker header" >&2; exit 1; }
  printf '%s\n' "$data"
  [ -z "$rootless_rows" ] || printf '%s' "$rootless_rows"
  exit 0
fi
base="" sock="" cli=""
if [ -n "$user_list" ]; then
  if [ -S "$proxy_sock" ]; then
    sock=$proxy_sock base=http://d
  elif command -v podman >/dev/null 2>&1; then
    cli=1 base=cli
  else
    echo "neither the Podman API socket $proxy_sock nor podman" >&2
    exit 1
  fi
elif [ -S "$proxy_sock" ]; then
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
  if [ "$rootless_n" -gt 0 ]; then
    # Only rootless Podman, all users listed: complete, unless another engine shows itself.
    if rootful_podman; then
      echo "Podman run by root has no PatchSight Docker socket proxy at $proxy_sock: set pw_podman_proxy=true (playbooks/agent-install.yml)" >&2
      exit 3
    fi
    if found=$(other_runtime rootless); then
      echo "container runtime present ($found) but no PatchSight Docker socket proxy at $proxy_sock: containers cannot be inventoried" >&2
      exit 3
    fi
  elif found=$(other_runtime); then
    case "$found" in
      *podman* | *conmon*)
        echo "Podman without a PatchSight list ($found): if a user runs rootless Podman, enable pw-podman-user-snapshot@<user>.timer (playbook variable pw_podman_rootless_users); if root runs Podman, set pw_podman_proxy=true" >&2 ;;
      *)
        echo "container runtime present ($found) but no PatchSight Docker socket proxy at $proxy_sock: containers cannot be inventoried" >&2 ;;
    esac
    exit 3
  fi
  printf '#pw-v1 docker\n'
  [ -z "$rootless_rows" ] || printf '%s' "$rootless_rows"
  exit 0
fi

[ -n "$user_list" ] || no_other_engine
tools="curl jq"
[ -z "$cli" ] || tools=jq
for t in $tools; do
  command -v "$t" >/dev/null 2>&1 || { echo "$t is needed to read the container list" >&2; exit 1; }
done
api() {
  if [ -n "$cli" ]; then
    case "$1" in
      /containers/*) podman ps -a --format json ;;
      *) podman images --format json ;;
    esac
  elif [ -n "$sock" ]; then
    curl --silent --show-error --fail --max-time 60 --unix-socket "$sock" "$base$1"
  else
    curl --silent --show-error --fail --max-time 60 "$base$1"
  fi
}

# Plain assignments so a failing call aborts the script (set -e). The container list must work.
# The image list only adds the digests: without it every container has no digest and is shown as
# not covered (never clean), so a failure there is a warning only.
containers=$(api "/containers/json?all=1")
# For a user the images are part of the list: without them the run fails.
images=$(api "/images/json") || {
  [ -z "$user_list" ] || { echo "image list failed" >&2; exit 1; }
  echo "WARNING: image list failed: no image digests" >&2
  images='[]'
}
# The calls can start a stopped Docker (socket activation): then the list holds Docker only.
if [ -z "$user_list" ] && dockerd_running; then no_root_containers; fi
rows=$(printf '%s\n%s\n' "$images" "$containers" | jq -n -r "$filter")
unset containers images

body=""
while IFS=$'\x1f' read -r name ref imgid state project workdir cfgfiles rds imgsrc imgver; do
  [ -n "$name" ] || continue
  body+=$(emit "$name" "$ref" "$imgid" "$project" "$state" "$workdir" "$cfgfiles" "$rds" "$imgsrc" "$imgver")$'\n'
done <<<"$rows"
printf '#pw-v1 docker\n'
[ -z "$body$rootless_rows" ] || printf '%s' "$body$rootless_rows"
