#!/bin/bash
# Lab check: assessment chat confirmations in the REAL Rocket.Chat and Matrix rooms, through the real login.
# Recreates only the pwauth patchsight container with a generated config (tenants + tenant rooms + global rooms),
# runs scripts/assess-notify.py, and ALWAYS (trap) puts the normal tenants-on config back. Needs `make -C lab up`,
# `make -C lab/auth up` and `make -C lab/auth tenants`. Usage: make -C lab/auth assess-notify
set -euo pipefail
cd "$(dirname "$0")/.."
S=.secrets
COMPOSE="docker compose -f compose.yaml --env-file $S/auth.env"
python3 -I ../scripts/verify-notify-tenants.py setup
python3 -I scripts/assess-notify.py gen
restore() {
  cat patchsight.toml patchsight-tenants.toml > "$S/patchsight-with-tenants.toml"
  PW_CONFIG=./$S/patchsight-with-tenants.toml $COMPOSE up -d --force-recreate --no-deps patchsight >/dev/null 2>&1 \
    && echo "restored: pwauth patchsight is back on the tenants-on config" \
    || echo "WARNING: restoring the tenants-on config failed: run make -C lab/auth tenants-on" >&2
}
trap restore EXIT
START_MS=$(( $(date +%s) * 1000 - 2000 ))
PW_CONFIG=./$S/patchsight-assess-notify.toml docker compose -f compose.yaml -f compose.notify.yaml --env-file $S/auth.env \
  up -d --force-recreate --no-deps patchsight >/dev/null
rc=0
PW_ASSESS_START_MS=$START_MS python3 -I scripts/assess-notify.py check || rc=$?
if [ "$rc" != 0 ]; then
  echo "--- app log (tail) ---" >&2
  $COMPOSE logs --no-color --tail 30 patchsight 2>&1 | sed 's#/hooks/[^ "]*#/hooks/<redacted>#g' >&2
fi
exit "$rc"
