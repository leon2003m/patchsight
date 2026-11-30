#!/bin/bash
# Opt-in proof against the REAL Trivy and its DB that a successful scan can still be "could not
# judge": end-of-life releases carry the EOSL flag, a release the DB does not know (debian 15,
# ubuntu 27.10) reports nothing and says nothing, and the release canary tells it from a clean
# host. Runs TestIntegrationScanLimits (internal/vuln) with the Trivy binary of the pinned image
# and a copy of the DB from the docker volume pwlab_trivy-cache (refresh the DB with
# lab/scripts/trivy-db-update.sh, needs internet). The scans themselves run offline; the run is
# shown to need no network by running the test binary in a container with --network none.
# It also runs TestIntegrationBigHost: a Debian 12 host (the lab's pw-debian12 package list) with 4
# kept kernel generations, 12 kernel packages that match ~95000 CVEs. One SBOM of it makes trivy write
# ~530 MB of JSON and take ~4 GB of RSS; PatchSight scans it in batches, stream-decoded, and the test
# runs in a container with a 2 GB memory limit (no swap), the production limit, and asserts the trivy
# peak RSS stays below 1 GB.
# Usage: trivy-limits.sh [workdir]     default: ${TMPDIR:-/tmp}/pw-trivy-itest
set -euo pipefail
cd "$(dirname "$0")/../.."
IMG=aquasec/trivy:0.76.2
DIR=$(realpath -m "${1:-${TMPDIR:-/tmp}/pw-trivy-itest}")
mkdir -p "$DIR/cache"

if [ ! -x "$DIR/trivy" ]; then
  c=$(docker create "$IMG")
  docker cp "$c:/usr/local/bin/trivy" "$DIR/trivy"
  docker rm "$c" >/dev/null
fi
vol_meta=$(docker run --rm -v pwlab_trivy-cache:/c:ro --entrypoint cat "$IMG" /c/trivy/db/metadata.json)
if [ "$vol_meta" != "$(cat "$DIR/cache/db/metadata.json" 2>/dev/null || true)" ]; then
  rm -rf "$DIR/cache"; mkdir -p "$DIR/cache"
  docker run --rm -v pwlab_trivy-cache:/c:ro -v "$DIR/cache:/dst" --entrypoint sh "$IMG" \
    -c "cp -a /c/trivy/. /dst/ && chown -R $(id -u):$(id -g) /dst"
fi

# Compile the test once, run it without network: SBOM scans must not need any.
CGO_ENABLED=0 go test -mod=vendor -c -o "$DIR/vuln.test" ./internal/vuln
docker run --rm --network none -v "$DIR:/w" -w /w -e PW_ITEST_DIR=/w --entrypoint /w/vuln.test \
  "$IMG" -test.run TestIntegrationScanLimits -test.v -test.count=1

# Big host: kernel-heavy Debian 12 under the 2 GB container memory limit.
docker exec pwlab-pw-debian12-1 bash -c "$(cat lab/agent/pw-dpkg.sh)" > "$DIR/bighost-base.dpkg"
docker run --rm --network none --memory 2g --memory-swap 2g -v "$DIR:/w" -w /w -e PW_ITEST_DIR=/w \
  -e PW_ITEST_BASE=/w/bighost-base.dpkg --entrypoint /w/vuln.test \
  "$IMG" -test.run TestIntegrationBigHost -test.v -test.count=1
