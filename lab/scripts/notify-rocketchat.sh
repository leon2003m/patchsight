#!/bin/bash
# Opt-in integration test for internal/notify against a REAL Rocket.Chat server
# (official image + MongoDB, compose profile "rocketchat", 127.0.0.1:18449; cloud
# registration, statistics and public registration are off). Starts it, then
# idempotently: logs in as the admin (password: ROCKETCHAT_ADMIN_PASSWORD in
# lab/.secrets/lab.env), creates the bot user "pwbot", the private channel
# "patchsight-lab" and an incoming webhook that posts as pwbot. Writes
#   lab/.secrets/rocketchat.webhook           webhook URL for the host (127.0.0.1:18449)
#   lab/.secrets/rocketchat.webhook.lab  same webhook as seen from the pwlab network
#   lab/.secrets/rocketchat.token / .userid   fresh admin API token (reads messages back)
# all mode 0600, and runs TestIntegrationRocketChat, which sends the hostile message
# of the Matrix test and reads it back through the REST API. Needs docker +
# compose v2, curl, python3 and internet for the first image pull.
set -euo pipefail
cd "$(dirname "$0")/.."
RC=http://127.0.0.1:18449
S=.secrets
CHANNEL=patchsight-lab
scripts/gen-secrets.sh
COMPOSE="docker compose -f compose.yaml --env-file $S/lab.env --profile rocketchat"
$COMPOSE up -d rocketchat

for i in $(seq 1 120); do
  curl -fsS -m 3 "$RC/api/info" >/dev/null 2>&1 && break
  [ "$i" = 120 ] && { echo "Rocket.Chat did not come up" >&2; exit 1; }
  sleep 2
done

umask 077
ADMIN_PASS=$(sed -n 's/^ROCKETCHAT_ADMIN_PASSWORD=//p' "$S/lab.env")
[ -f "$S/rocketchat-bot.password" ] || openssl rand -hex 16 > "$S/rocketchat-bot.password"
BOT_PASS=$(cat "$S/rocketchat-bot.password")

jget() { python3 -I -c 'import sys,json
try: d=json.load(sys.stdin)
except ValueError: d={}
for k in sys.argv[1].split("."): d=d.get(k,"") if isinstance(d,dict) else ""
print(d)' "$1"; }

# the admin may not be created yet right after the first start: retry the login
LOGIN=
for i in $(seq 1 60); do
  LOGIN=$(python3 -I -c 'import json,sys; print(json.dumps({"user":"pwadmin","password":sys.argv[1]}))' "$ADMIN_PASS" |
    curl -sS -m 10 -X POST -H 'Content-Type: application/json' -d @- "$RC/api/v1/login" || true)
  [ "$(jget status <<<"$LOGIN")" = success ] && break
  [ "$i" = 60 ] && { echo "admin login failed" >&2; exit 1; }
  sleep 2
done
jget data.authToken <<<"$LOGIN" > "$S/rocketchat.token"
jget data.userId <<<"$LOGIN" > "$S/rocketchat.userid"
chmod 600 "$S/rocketchat.token" "$S/rocketchat.userid"

# api METHOD PATH [JSON] -> body on stdout; non-2xx fails (message without credentials)
api() {
  local m=$1 p=$2 d=${3:-} args out
  args=(-sS -m 20 -X "$m" -H 'Content-Type: application/json' -H "X-Auth-Token: $(cat "$S/rocketchat.token")" -H "X-User-Id: $(cat "$S/rocketchat.userid")" -w '\n%{http_code}')
  [ -n "$d" ] && args+=(-d "$d")
  out=$(curl "${args[@]}" "$RC$p") || return 1
  [ "$(tail -n1 <<<"$out")" -lt 300 ] || { echo "$m $p: HTTP $(tail -n1 <<<"$out"): $(sed '$d' <<<"$out")" >&2; return 1; }
  sed '$d' <<<"$out"
}

# bot user (an existing one is fine)
if [ "$(api GET "/api/v1/users.info?username=pwbot" 2>/dev/null | jget success)" != True ]; then
  api POST /api/v1/users.create "$(python3 -I -c 'import json,sys; print(json.dumps({"name":"PatchSight bot","email":"pwbot@pwlab.test","password":sys.argv[1],"username":"pwbot","verified":True,"roles":["bot"],"requirePasswordChange":False,"sendWelcomeEmail":False}))' "$BOT_PASS")" >/dev/null
fi
# private channel with the bot as a member (an existing one is fine)
if [ "$(api GET "/api/v1/groups.info?roomName=$CHANNEL" 2>/dev/null | jget success)" != True ]; then
  api POST /api/v1/groups.create "{\"name\":\"$CHANNEL\",\"members\":[\"pwbot\"]}" >/dev/null
fi
api POST /api/v1/groups.invite "{\"roomName\":\"$CHANNEL\",\"username\":\"pwbot\"}" >/dev/null 2>&1 || true

# incoming webhook (reuse it if the stored one still exists)
want=
if [ -s "$S/rocketchat.webhook" ]; then
  id=$(sed -n 's#.*/hooks/\([^/]*\)/.*#\1#p' "$S/rocketchat.webhook")
  [ "$(api GET "/api/v1/integrations.get?integrationId=$id" 2>/dev/null | jget success)" = True ] && want=ok
fi
if [ -z "$want" ]; then
  out=$(api POST /api/v1/integrations.create "{\"type\":\"webhook-incoming\",\"name\":\"patchsight-lab\",\"enabled\":true,\"username\":\"pwbot\",\"channel\":\"#$CHANNEL\",\"scriptEnabled\":false,\"overrideDestinationChannelEnabled\":false}")
  id=$(jget integration._id <<<"$out"); tok=$(jget integration.token <<<"$out")
  [ -n "$id" ] && [ -n "$tok" ] || { echo "webhook creation failed" >&2; exit 1; }
  echo "$RC/hooks/$id/$tok" > "$S/rocketchat.webhook"
  echo "http://rocketchat:3000/hooks/$id/$tok" > "$S/rocketchat.webhook.lab"
fi
chmod 600 "$S"/rocketchat.webhook "$S"/rocketchat.webhook.lab "$S/rocketchat-bot.password"

[ -n "${PW_SKIP_GO_TEST:-}" ] && { echo "server ready, credentials in lab/$S (Go test skipped)"; exit 0; }
ROOT=$(cd .. && pwd); cd "$ROOT"
PW_ITEST_ROCKETCHAT_URL=$RC \
PW_ITEST_ROCKETCHAT_CHANNEL=$CHANNEL \
PW_ITEST_ROCKETCHAT_WEBHOOK_FILE=$ROOT/lab/$S/rocketchat.webhook \
PW_ITEST_ROCKETCHAT_TOKEN_FILE=$ROOT/lab/$S/rocketchat.token \
PW_ITEST_ROCKETCHAT_USERID_FILE=$ROOT/lab/$S/rocketchat.userid \
  go test -count=1 -v -run TestIntegrationRocketChat ./internal/notify
echo "rocketchat integration: OK (stop it: docker compose -f lab/compose.yaml --env-file lab/$S/lab.env --profile rocketchat stop rocketchat rocketchat-mongo)"
