#!/bin/bash
# Lab check: the MCP agent API (docs/MCP.md) through the real chain: Keycloak client-credentials token ->
# bearer-only oauth2-proxy-mcp -> PatchSight's mcp.sock. Converges the MCP clients in the running Keycloak,
# rebuilds the app image, recreates ONLY the pwauth patchsight container with the [mcp] overlay and starts the
# opt-in oauth2-proxy-mcp, runs scripts/mcp-e2e.py, and ALWAYS (trap) removes the MCP proxy and puts the normal
# tenants-on config back. Needs `make -C lab up`, `make -C lab/auth up` and `make -C lab/auth tenants`.
# Usage: make -C lab/auth mcp-e2e
set -euo pipefail
cd "$(dirname "$0")/.."
S=.secrets
COMPOSE="docker compose -f compose.yaml --env-file $S/auth.env"
python3 -I scripts/init.py
python3 -I scripts/tenants.py
python3 -I scripts/mcp.py
cat patchsight.toml patchsight-tenants.toml patchsight-mcp.toml > "$S/patchsight-with-mcp.toml"
restore() {
  $COMPOSE --profile mcp rm -sf oauth2-proxy-mcp >/dev/null 2>&1 || true
  cat patchsight.toml patchsight-tenants.toml > "$S/patchsight-with-tenants.toml"
  PW_CONFIG=./$S/patchsight-with-tenants.toml $COMPOSE up -d --force-recreate --no-deps patchsight >/dev/null 2>&1 \
    && echo "restored: pwauth patchsight is back on the tenants-on config, the MCP proxy is removed" \
    || echo "WARNING: restoring the tenants-on config failed: run make -C lab/auth tenants-on" >&2
}
trap restore EXIT
$COMPOSE build patchsight
PW_CONFIG=./$S/patchsight-with-mcp.toml $COMPOSE --profile mcp up -d --force-recreate --no-deps patchsight
$COMPOSE --profile mcp up -d --no-deps --wait --wait-timeout 120 oauth2-proxy-mcp
# the app needs a moment to open its sockets and the web side to be reachable again
for _ in $(seq 1 60); do
  curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18115/ping 2>/dev/null | grep -q 200 && break
  sleep 1
done
rc=0
python3 -I scripts/mcp-e2e.py || rc=$?
if [ "$rc" != 0 ]; then
  echo "--- app log (tail) ---" >&2
  $COMPOSE logs --no-color --tail 30 patchsight 2>&1 >&2 || true
  echo "--- MCP proxy log (tail) ---" >&2
  $COMPOSE --profile mcp logs --no-color --tail 30 oauth2-proxy-mcp 2>&1 >&2 || true
fi
exit "$rc"
