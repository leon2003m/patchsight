#!/bin/bash
# Download/refresh the Trivy vulnerability DB into a named docker volume
# (pwlab_trivy-cache). Not wired into anything else yet. Needs internet.
# Usage: trivy-db-update.sh            (update DB)
#        trivy-db-update.sh image X    (any other trivy args are passed through)
set -euo pipefail
TRIVY_IMAGE=aquasec/trivy:0.76.2
# Default: vulnerability DB and Java DB (the latter is needed to scan jars offline).
run() { docker run --rm -v pwlab_trivy-cache:/root/.cache/ "$TRIVY_IMAGE" "$@"; }
if [ "$#" -gt 0 ]; then run "$@"; exit; fi
run image --download-db-only --no-progress
run image --download-java-db-only --no-progress
