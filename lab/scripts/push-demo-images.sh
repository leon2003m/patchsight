#!/bin/bash
# Build the tiny busybox demo image and push it to the lab registry (127.0.0.1:18150; Docker
# treats loopback registries as insecure). Tags:
#   1.0  plain, no HEALTHCHECK (rollback target / soak-window path)
#   1.1  with a passing HEALTHCHECK (good update)
#   1.2  HEALTHCHECK that always fails (must trigger rollback)
#   1.3  exits immediately, restart loop (must trigger rollback)
# and vulndemo:1.0 (outdated alpine with known CVEs, for the container image scan check),
# and a copy of the pinned Docker socket proxy image (socket-proxy:1.14.0).
set -euo pipefail
cd "$(dirname "$0")/../demo-image"
REG=127.0.0.1:18150
# No provenance attestation: it carries a build timestamp, so every rebuild would get a new digest
# and the lab targets would end up with several digests for one image.
build() {   # build <tag> <dockerfile> [build-arg ...]
  local v=$1 f=$2; shift 2
  local args=(); for a in "$@"; do args+=(--build-arg "$a"); done
  docker build -q --provenance=false -f "$f" --build-arg "VERSION=$v" "${args[@]}" -t "$REG/demo:$v" . >/dev/null
  docker push -q "$REG/demo:$v" >/dev/null
}
build 1.0 Dockerfile
build 1.1 Dockerfile.health
build 1.2 Dockerfile.health HC_PORT=9
build 1.3 Dockerfile MODE=crash
# vulndemo: deliberately outdated alpine with known CVEs, the target of the image-scan check
# (scripts/verify-images.sh); never deployed by a stack.
docker build -q --provenance=false -f Dockerfile.vuln --build-arg VERSION=1.0 -t "$REG/vulndemo:1.0" . >/dev/null
docker push -q "$REG/vulndemo:1.0" >/dev/null
# socket-proxy: the Docker socket proxy of the Docker targets (lab/targets/Dockerfile). The lab targets are offline,
# so the pinned image (the same pin as playbooks/agent-install.yml) is copied into the lab registry.
SP=wollomatic/socket-proxy:1.14.0@sha256:fead157c4de4092461267092be49c993c2e6dd296a54c89ed04b8c870016b045
docker pull -q "$SP" >/dev/null
docker tag "$SP" "$REG/socket-proxy:1.14.0"
docker push -q "$REG/socket-proxy:1.14.0" >/dev/null
curl -fsS "http://$REG/v2/demo/tags/list"; echo
