#!/bin/bash
# Opt-in integration test for internal/notify against a REAL Matrix homeserver
# (continuwuity, compose profile "matrix", 127.0.0.1:18448, federation off).
# Starts it, registers the bot user "pwbot" and a private room (both idempotent),
# writes the bot token to lab/.secrets/matrix.token (mode 0600) and the room ID to
# lab/.secrets/matrix.room, then runs TestIntegrationMatrix, which sends a hostile
# message and reads it back via /messages. Needs docker + compose v2, curl, python3,
# and internet for the first image pull. Rocket.Chat has its own script,
# notify-rocketchat.sh (needs MongoDB).
set -euo pipefail
cd "$(dirname "$0")/.."
HS=http://127.0.0.1:18448
S=.secrets
scripts/gen-secrets.sh
COMPOSE="docker compose -f compose.yaml --env-file $S/lab.env --profile matrix"
$COMPOSE up -d matrix

for i in $(seq 1 60); do
  curl -fsS -m 3 "$HS/_matrix/client/versions" >/dev/null 2>&1 && break
  [ "$i" = 60 ] && { echo "homeserver did not come up" >&2; exit 1; }
  sleep 1
done

umask 077
REG_TOKEN=$(sed -n 's/^MATRIX_REG_TOKEN=//p' "$S/lab.env")
# the bot password is only needed to log in again if the token file is lost
[ -f "$S/matrix-bot.password" ] || openssl rand -hex 16 > "$S/matrix-bot.password"
PASS=$(cat "$S/matrix-bot.password")

# api METHOD PATH [JSON] -> prints the body, fails on non-2xx without leaking auth
api() {
  local m=$1 p=$2 d=${3:-}
  local args=(-sS -m 20 -X "$m" -H 'Content-Type: application/json')
  [ -f "$S/matrix.token" ] && args+=(-H "Authorization: Bearer $(cat "$S/matrix.token")")
  [ -n "$d" ] && args+=(-d "$d")
  curl "${args[@]}" -w '\n%{http_code}' "$HS$p"
}
jget() { python3 -c 'import sys,json; print(json.load(sys.stdin).get(sys.argv[1],""))' "$1"; }

valid_token() {
  [ -s "$S/matrix.token" ] || return 1
  local out
  out=$(api GET /_matrix/client/v3/account/whoami) || return 1
  [ "$(tail -n1 <<<"$out")" = 200 ]
}

if ! valid_token; then
  rm -f "$S/matrix.token" "$S/matrix.room"
  # login first (user may exist from a previous run)
  out=$(api POST /_matrix/client/v3/login "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"pwbot\"},\"password\":\"$PASS\"}" || true)
  if [ "$(tail -n1 <<<"$out")" != 200 ]; then
    # Register with a registration token (two-step UIAA). The very first account
    # needs the one-time token the server prints in its log at first start; the
    # configured token only works after that.
    first=$($COMPOSE logs --no-color matrix 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/.*using the registration token \([A-Za-z0-9]*\).*/\1/p' | tail -n1 || true)
    ok=
    for tok in "$first" "$REG_TOKEN"; do
      [ -n "$tok" ] || continue
      out=$(api POST /_matrix/client/v3/register '{}' || true)
      session=$(sed '$d' <<<"$out" | jget session)
      out=$(api POST /_matrix/client/v3/register "{\"username\":\"pwbot\",\"password\":\"$PASS\",\"auth\":{\"type\":\"m.login.registration_token\",\"token\":\"$tok\",\"session\":\"$session\"}}" || true)
      [ "$(tail -n1 <<<"$out")" = 200 ] && { ok=1; break; }
    done
    if [ -z "$ok" ]; then
      echo "bot registration failed: $(sed '$d' <<<"$out")" >&2
      exit 1
    fi
  fi
  sed '$d' <<<"$out" | jget access_token > "$S/matrix.token"
  [ -s "$S/matrix.token" ] || { echo "no access token received" >&2; exit 1; }
fi
chmod 600 "$S/matrix.token" "$S/matrix.room" "$S/matrix-bot.password" 2>/dev/null || true

if [ ! -s "$S/matrix.room" ]; then
  out=$(api POST /_matrix/client/v3/createRoom '{"name":"patchsight-lab","preset":"private_chat","visibility":"private"}')
  [ "$(tail -n1 <<<"$out")" = 200 ] || { echo "createRoom failed: $(sed '$d' <<<"$out")" >&2; exit 1; }
  sed '$d' <<<"$out" | jget room_id > "$S/matrix.room"
  chmod 600 "$S/matrix.room"
fi

[ -n "${PW_SKIP_GO_TEST:-}" ] && { echo "server ready, credentials in lab/$S (Go test skipped)"; exit 0; }
ROOT=$(cd .. && pwd); cd "$ROOT"
PW_ITEST_MATRIX_URL=$HS \
PW_ITEST_MATRIX_ROOM=$(cat "$ROOT/lab/$S/matrix.room") \
PW_ITEST_MATRIX_TOKEN_FILE=$ROOT/lab/$S/matrix.token \
  go test -count=1 -v -run TestIntegrationMatrix ./internal/notify
echo "notify integration: OK (stop the homeserver: docker compose -f lab/compose.yaml --env-file lab/$S/lab.env --profile matrix stop matrix)"
