#!/bin/sh
# Job install-distros, host side: build the image of one distro, start it (with systemd as init where the distro
# shellcheck disable=SC2016,SC2154,SC1091 # sh -c scripts take their arguments; variables come from lib.sh
# has it), run ci/agent-real/in-distro.sh inside. Usage: distro.sh <name> <image@sha256:digest> <debian|rpm|alpine>
# systemd in a container: --privileged, --cgroupns=host and the host cgroup tree. Alpine has no systemd (OpenRC), so
# it runs without an init and only the no-systemd path is tested there.
set -eu
name=$1 base=$2 family=$3
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
c=pwreal-$name
cleanup() { docker rm -f "$c" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker build --quiet --build-arg "BASE=$base" -t "$c" -f "$repo/ci/agent-real/distro.Dockerfile" "$repo/ci/agent-real" >/dev/null
if [ "$family" = alpine ]; then
  docker run -d --name "$c" -v "$repo:/src:ro" "$c" sleep 3600 >/dev/null
else
  docker run -d --name "$c" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /run/lock -v "$repo:/src:ro" "$c" >/dev/null
  i=0
  while :; do
    state=$(docker exec "$c" systemctl is-system-running 2>/dev/null || true)
    case $state in running | degraded) break ;; esac
    i=$((i + 1))
    if [ "$i" -gt 60 ]; then echo "systemd did not come up in $name (state: $state)" >&2; docker logs "$c" | tail -n 30 >&2; exit 1; fi
    sleep 1
  done
fi
docker exec "$c" sh /src/ci/agent-real/in-distro.sh "$family"
