#!/bin/bash
# Docker snapshot job: writes the output of pw-docker-containers.sh to a file, so the zabbix user
# needs no Docker access and no socket proxy runs (docs/INSTALL.md, "Docker snapshot").
#
#   pw-docker-snapshot.sh [FILE]     (default /var/lib/patchsight/docker/containers.txt)
#
# Runs as the system user pw-docker (member of the group of docker.sock; the zabbix user is never in
# that group) from pw-docker-snapshot.timer or /etc/cron.d/pw-docker-snapshot, every 5 minutes.
# It calls pw-docker-containers.sh against /var/run/docker.sock: the same two read-only list calls
# (containers incl. stopped, images) and the same jq field selection. The new file replaces the old
# one atomically (temporary file + mv), mode 0640. The directory is pw-docker:zabbix, mode 2750, so
# the file gets the group zabbix. On an error the old file stays; when it is older than 20 minutes,
# pw-docker-containers.sh fails and the host is "not covered".
set -euo pipefail
out=${1:-/var/lib/patchsight/docker/containers.txt}
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp "$out.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
PW_PODMAN_ROOTFUL_ONLY=1 PW_DOCKER_SNAPSHOT=off PW_DOCKER_SOCK=${PW_DOCKER_SOCK:-/var/run/docker.sock} \
  "$here/pw-docker-containers.sh" >"$tmp"
chmod 0640 "$tmp"
mv -f -- "$tmp" "$out"
trap - EXIT
