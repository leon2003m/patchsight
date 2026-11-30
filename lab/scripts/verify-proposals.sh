#!/bin/bash
# Proves the whole chain with the data the running lab produced: Zabbix inventory -> PatchSight ->
# real trivy -> proposals in the store -> visible to an authenticated user through Keycloak +
# oauth2-proxy. Read-only; fails on an empty or content-free result. See verify-proposals.py.
# Needs: make -C lab up, make -C lab/auth up (PatchSight with [trivy] enabled, DB in pwlab_trivy-cache).
set -uo pipefail
exec python3 -I "$(dirname "$0")/verify-proposals.py" "$@"
