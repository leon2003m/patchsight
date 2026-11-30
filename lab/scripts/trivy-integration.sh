#!/bin/bash
# Opt-in integration test: runs the REAL trivy against SBOMs built by PatchSight
# from the lab hosts' inventory and compares the CVE IDs with `trivy rootfs` on the
# same hosts (same DB). Needs the running lab (make -C lab up) and a Trivy DB in the
# docker volume pwlab_trivy-cache (refresh: lab/scripts/trivy-db-update.sh, needs
# internet). The scans themselves run offline.
# Usage: trivy-integration.sh [workdir]     default: ${TMPDIR:-/tmp}/pw-trivy-itest
set -euo pipefail
cd "$(dirname "$0")/../.."
IMG=aquasec/trivy:0.76.2
DIR=$(realpath -m "${1:-${TMPDIR:-/tmp}/pw-trivy-itest}")
HOSTS=(${PW_ITEST_HOSTS:-pw-debian12 pw-ubuntu2404 pw-debian13})
mkdir -p "$DIR/cache"

# trivy binary from the pinned image
if [ ! -x "$DIR/trivy" ]; then
  c=$(docker create "$IMG")
  docker cp "$c:/usr/local/bin/trivy" "$DIR/trivy"
  docker rm "$c" >/dev/null
fi
# DB copy from the volume (only when it changed)
vol_meta=$(docker run --rm -v pwlab_trivy-cache:/c:ro --entrypoint cat "$IMG" /c/trivy/db/metadata.json)
if [ "$vol_meta" != "$(cat "$DIR/cache/db/metadata.json" 2>/dev/null || true)" ]; then
  rm -rf "$DIR/cache"; mkdir -p "$DIR/cache"
  docker run --rm -v pwlab_trivy-cache:/c:ro -v "$DIR/cache:/dst" --entrypoint sh "$IMG" \
    -c "cp -a /c/trivy/. /dst/ && chown -R $(id -u):$(id -g) /dst"
fi

for h in "${HOSTS[@]}"; do
  c=pwlab-$h-1
  docker exec "$c" bash -c "$(cat lab/agent/pw-dpkg.sh)" > "$DIR/$h.dpkg"
  docker exec "$c" zabbix_agent2 -t system.sw.os.get | sed -E 's/^[^[]*\[s\|//; s/\]$//' > "$DIR/$h.os"
  rm -rf "$DIR/rootfs-$h"; mkdir "$DIR/rootfs-$h"
  docker export "$c" | tar -x -C "$DIR/rootfs-$h" --exclude='dev/*'
  "$DIR/trivy" rootfs --config "" --cache-dir "$DIR/cache" --skip-db-update --offline-scan --skip-version-check \
    --scanners vuln --pkg-types os --format json -q -o "$DIR/$h.rootfs.json" "$DIR/rootfs-$h"
  rm -rf "$DIR/rootfs-$h"
done

PW_ITEST_DIR="$DIR" go test -count=1 -v -run TestIntegrationAgainstRootfs ./internal/vuln
