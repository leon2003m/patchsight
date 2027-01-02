#!/bin/bash
# Rootless Podman snapshot of ONE user (docs/INSTALL.md, "Rootless Podman").
#
#   pw-podman-user-snapshot.sh [FILE]     (default /var/lib/patchsight/podman/<uid>/snapshot.txt)
#
# Runs as that user from pw-podman-user-snapshot@<user>.timer, every 5 minutes. It calls
# pw-docker-containers.sh for the containers and images of the user: two read-only list calls to the
# Podman API socket of the user (Podman starts its service for them), else "podman ps -a" and
# "podman images". The same jq field selection as for Docker: no environment variables, no commands, no
# mounts. The directory is <user>:zabbix 2750, the file mode 0640, replaced atomically. On an error the
# old file stays; when it is older than 20 minutes the host is "not covered".
set -euo pipefail
uid=$(id -u)
[ "$uid" != 0 ] || { echo "run as the user that runs the containers, not as root" >&2; exit 1; }
out=${1:-/var/lib/patchsight/podman/$uid/snapshot.txt}
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$uid}
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
PW_PODMAN_USER_LIST=1 PW_DOCKER_SNAPSHOT=off PW_DOCKER_SOCK=${PW_PODMAN_SOCK:-$XDG_RUNTIME_DIR/podman/podman.sock} \
  "$here/pw-docker-containers.sh" >"$tmp"
chmod 0640 "$tmp"
mv -f -- "$tmp" "$out"
trap - EXIT
