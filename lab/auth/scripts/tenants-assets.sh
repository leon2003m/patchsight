#!/bin/bash
# Lab check: multi-tenancy (docs/TENANTS.md) and external assets (docs/EXTERNAL-ASSETS.md, step 7) through the real
# login, with fixture NVD/KEV feeds (feedfix/, no internet) and the REAL Rocket.Chat and Matrix. Rebuilds the pwauth
# patchsight image, recreates ONLY the patchsight container with a generated config (tenants + assets + notify), starts
# the feedfix container, runs scripts/tenants-assets.py, and ALWAYS (trap) removes feedfix and puts the normal
# tenants-on config back. Needs `make -C lab up`, `make -C lab/auth up` and `make -C lab/auth tenants`.
# Takes about 6 minutes (feeds are paced, TOTP logins wait for a new 30 s step). Repeatable: fresh asset ids per run.
# A lab that is still on the pre-rename realm is detected (PW_LAB_LEGACY=1: its group and database names); a leftover
# container pwauth-patchwarden-1 is replaced by the new one.
# Usage: make -C lab/auth tenants-assets-e2e
set -euo pipefail
cd "$(dirname "$0")/.."
S=.secrets
COMPOSE="docker compose -f compose.yaml --env-file $S/auth.env"
COMPOSE_A="docker compose -f compose.yaml -f compose.assets.yaml --env-file $S/auth.env"
# a lab whose Keycloak still has the pre-rename realm "patchwarden" (no realm "patchsight"): old group and db names
if [ "$(curl -s -o /dev/null -w '%{http_code}' http://keycloak.localhost:18110/realms/patchsight/.well-known/openid-configuration)" = 404 ]; then
  export PW_LAB_LEGACY=1
  echo "legacy lab (pre-rename realm) detected: using the patchwarden-* groups and /data/patchwarden.db"
fi
if docker inspect pwauth-patchwarden-1 >/dev/null 2>&1; then
  echo "replacing the legacy container pwauth-patchwarden-1 by the current build"
  docker rm -f pwauth-patchwarden-1 >/dev/null
fi
export PW_ASSET_RUN="${PW_ASSET_RUN:-$(date +%d%H%M%S)}"
python3 -I ../scripts/verify-notify-tenants.py setup
python3 -I scripts/tenants-assets.py gen
restore() {
  $COMPOSE_A rm -sf feedfix >/dev/null 2>&1 || true
  PW_CONFIG=./$S/patchsight-with-tenants.toml $COMPOSE up -d --force-recreate --no-deps patchsight >/dev/null 2>&1 \
    && echo "restored: pwauth patchsight is back on the tenants-on config, feedfix is removed" \
    || echo "WARNING: restoring the tenants-on config failed: run make -C lab/auth tenants-on" >&2
}
trap restore EXIT
$COMPOSE build patchsight
$COMPOSE_A up -d --no-deps --force-recreate feedfix
export PW_RUN_START_MS=$(( $(date +%s) * 1000 - 2000 ))
PW_CONFIG=./$S/patchsight-tenants-assets.toml $COMPOSE_A up -d --force-recreate --no-deps patchsight >/dev/null
rc=0
python3 -I scripts/tenants-assets.py check || rc=$?
if [ "$rc" != 0 ]; then
  echo "--- app log (tail) ---" >&2
  $COMPOSE logs --no-color --tail 40 patchsight 2>&1 | sed 's#/hooks/[^ "]*#/hooks/<redacted>#g' >&2
fi
exit "$rc"
