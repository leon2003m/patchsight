#!/usr/bin/env bash
# Update / backup / rollback / schema-guard check with real binaries (no Docker for the app).
#   make -C lab upgrade-e2e
# Old build: OLD_REF (default 8ad4a52) in a temporary git worktree. New build: the current checkout.
# Data comes from a real collect against the lab Zabbix (read-only API token file, never printed).
# Env: OLD_REF, ZABBIX_URL, ZABBIX_TOKEN_FILE, KEEP=1 (keep the work dir), WAIT (seconds, default 120).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OLD_REF="${OLD_REF:-8ad4a52}"
ZABBIX_URL="${ZABBIX_URL:-http://127.0.0.1:18180/api_jsonrpc.php}"
WAIT="${WAIT:-120}"
KEEP="${KEEP:-0}"

# the token file lives in the main checkout when this is a linked worktree
if [ -z "${ZABBIX_TOKEN_FILE:-}" ]; then
  ZABBIX_TOKEN_FILE="$ROOT/lab/.secrets/zabbix.token"
  if [ ! -r "$ZABBIX_TOKEN_FILE" ]; then
    common="$(git -C "$ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
    [ -n "$common" ] && ZABBIX_TOKEN_FILE="$(dirname "$common")/lab/.secrets/zabbix.token"
  fi
fi

for t in sqlite3 go git; do command -v "$t" >/dev/null || { echo "FAIL: $t not found"; exit 2; }; done
[ -r "$ZABBIX_TOKEN_FILE" ] || { echo "FAIL: Zabbix token file not readable (set ZABBIX_TOKEN_FILE; run make -C lab up)"; exit 2; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/pw-upgrade-e2e.XXXXXX")"
OLD_SRC="$WORK/old-src"
APP_PID=""
FAILS=0
PASSES=0

cleanup() {
  [ -n "$APP_PID" ] && kill -KILL "$APP_PID" 2>/dev/null
  git -C "$ROOT" worktree remove --force "$OLD_SRC" >/dev/null 2>&1
  git -C "$ROOT" worktree prune >/dev/null 2>&1
  if [ "$KEEP" = 1 ]; then echo "work dir kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

pass() { PASSES=$((PASSES + 1)); echo "PASS: $*"; }
fail() { FAILS=$((FAILS + 1)); echo "FAIL: $*"; }
check() { # check "description" command...
  local d="$1"; shift
  if "$@"; then pass "$d"; else fail "$d"; fi
}
# no_match <pattern> <file>: true when the pattern does not occur
no_match() { ! grep -q -- "$1" "$2"; }

head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/audit_key"
chmod 600 "$WORK/audit_key"

# write_config <file> <db> <zabbix: on|off>
write_config() {
  {
    echo "listen = \"unix:$WORK/web.sock\""
    echo "public_url = \"http://127.0.0.1:18391\""
    echo "cookie_secure = false"
    echo "db_path = \"$2\""
    echo "kill_switch_path = \"$WORK/KILL\""
    echo "audit_key_file = \"$WORK/audit_key\""
    echo "[zabbix]"
    if [ "$3" = on ]; then
      echo "url = \"$ZABBIX_URL\""
      echo "allow_http = true"
      echo "token_file = \"$ZABBIX_TOKEN_FILE\""
      echo "poll_interval = \"1m\""
    else
      echo "url = \"\""
    fi
  } > "$1"
}

# run_app <binary> <config> <log> <db> <wait-for: chain|refresh>
# Starts the app, waits until the audit chain check (and, for refresh, the first good collect)
# is done, stops it with SIGTERM. Returns 1 if it exited early or timed out.
run_app() {
  local bin="$1" cfg="$2" log="$3" db="$4" until="$5" i=0
  "$bin" -config "$cfg" > "$log" 2>&1 &
  APP_PID=$!
  while [ "$i" -lt $((WAIT * 4)) ]; do
    if ! kill -0 "$APP_PID" 2>/dev/null; then wait "$APP_PID" 2>/dev/null; APP_PID=""; return 1; fi
    if grep -q 'audit log chain verified\|AUDIT LOG VERIFICATION FAILED' "$log"; then
      if [ "$until" = chain ]; then break; fi
      if [ "$(sqlite3 "file:$db?mode=ro" "SELECT COUNT(*) FROM refresh_state WHERE last_ok_at <> ''" 2>/dev/null)" = 1 ]; then break; fi
    fi
    sleep 0.25; i=$((i + 1))
  done
  local ok=0
  [ "$i" -lt $((WAIT * 4)) ] || ok=1
  sleep 1 # let in-flight writes finish
  kill -TERM "$APP_PID" 2>/dev/null
  wait "$APP_PID" 2>/dev/null
  APP_PID=""
  return "$ok"
}

# snapshot <db> <outfile>: "table<TAB>rowcount" for every table except schema_migrations
snapshot() {
  local t
  for t in $(sqlite3 "file:$1?mode=ro" "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name<>'schema_migrations' ORDER BY name"); do
    printf '%s\t%s\n' "$t" "$(sqlite3 "file:$1?mode=ro" "SELECT COUNT(*) FROM \"$t\"")"
  done > "$2"
}
count() { awk -F'\t' -v t="$2" '$1==t{print $2}' "$1"; }
host_list() { sqlite3 "file:$1?mode=ro" "SELECT name FROM hosts ORDER BY name" | tr '\n' ' '; }

echo "== build"
echo "old: $OLD_REF  new: $(git -C "$ROOT" rev-parse --short HEAD)"
git -C "$ROOT" worktree add --detach "$OLD_SRC" "$OLD_REF" >/dev/null 2>&1 || { echo "FAIL: cannot check out $OLD_REF"; exit 2; }
( cd "$OLD_SRC" && go build -o "$WORK/patchsight-old" ./cmd/patchsight ) || { echo "FAIL: build of $OLD_REF"; exit 2; }
( cd "$ROOT" && go build -o "$WORK/patchsight-new" ./cmd/patchsight ) || { echo "FAIL: build of HEAD"; exit 2; }

DB="$WORK/data/patchsight.db"
mkdir -p "$WORK/data"

echo "== 1. old build fills a database from the lab Zabbix"
write_config "$WORK/old-zbx.toml" "$DB" on
write_config "$WORK/old-nozbx.toml" "$DB" off
if run_app "$WORK/patchsight-old" "$WORK/old-zbx.toml" "$WORK/old1.log" "$DB" refresh; then
  pass "old build started and completed a collect"
else
  fail "old build did not finish a collect (log: $(tail -n 3 "$WORK/old1.log" | tr '\n' ' '))"
  exit 1
fi
snapshot "$DB" "$WORK/snap-old.tsv"
OLD_HOSTS="$(host_list "$DB")"
OLD_MIG="$(sqlite3 "file:$DB?mode=ro" "SELECT COUNT(*) FROM schema_migrations")"
OLD_AUDIT="$(count "$WORK/snap-old.tsv" audit_log)"
echo "old data: hosts=[${OLD_HOSTS% }] packages=$(count "$WORK/snap-old.tsv" packages) upgradable=$(count "$WORK/snap-old.tsv" upgradable) host_facts=$(count "$WORK/snap-old.tsv" host_facts) audit_log=$OLD_AUDIT migrations=$OLD_MIG"
check "old DB has hosts" test -n "$OLD_HOSTS"
check "old DB has packages" test "$(count "$WORK/snap-old.tsv" packages)" -gt 0
check "old DB has audit entries" test "${OLD_AUDIT:-0}" -gt 0

echo "== 2. online backup (INSTALL.md section 11)"
BK="$WORK/backup.db"
if sqlite3 "$DB" ".backup $BK"; then pass "sqlite3 .backup"; else fail "sqlite3 .backup"; fi
check "backup PRAGMA integrity_check = ok" test "$(sqlite3 "$BK" 'PRAGMA integrity_check' 2>/dev/null)" = ok
snapshot "$BK" "$WORK/snap-bk.tsv"
check "backup has the same table counts as the live DB" cmp -s "$WORK/snap-old.tsv" "$WORK/snap-bk.tsv"

echo "== 3. update: HEAD build on the same database"
write_config "$WORK/new-nozbx.toml" "$DB" off
write_config "$WORK/new-zbx.toml" "$DB" on
run_app "$WORK/patchsight-new" "$WORK/new-nozbx.toml" "$WORK/new1.log" "$DB" chain || true
check "HEAD started (audit chain check ran)" grep -q 'audit log chain verified' "$WORK/new1.log"
check "no audit verification failure in the HEAD log" no_match "VERIFICATION FAILED" "$WORK/new1.log"
check "no fatal error in the HEAD log" no_match "fatal" "$WORK/new1.log"
snapshot "$DB" "$WORK/snap-new.tsv"
check "hosts unchanged after the update" test "$(host_list "$DB")" = "$OLD_HOSTS"
lost=""
while IFS=$'\t' read -r t n; do
  m="$(count "$WORK/snap-new.tsv" "$t")"
  [ "$m" = "$n" ] || lost="$lost $t($n->${m:-missing})"
done < "$WORK/snap-old.tsv"
check "every table keeps its row count (differences:${lost:- none})" test -z "$lost"
NEW_MIG="$(sqlite3 "file:$DB?mode=ro" "SELECT COUNT(*) FROM schema_migrations")"
check "new migrations applied ($OLD_MIG -> $NEW_MIG)" test "$NEW_MIG" -gt "$OLD_MIG"
check "PRAGMA integrity_check = ok after the update" test "$(sqlite3 "$DB" 'PRAGMA integrity_check')" = ok
# HEAD collects again on the migrated database
if run_app "$WORK/patchsight-new" "$WORK/new-zbx.toml" "$WORK/new2.log" "$DB" refresh; then
  pass "HEAD completed a collect on the migrated database"
else
  fail "HEAD collect on the migrated database (log: $(tail -n 3 "$WORK/new2.log" | tr '\n' ' '))"
fi
check "hosts still the same after HEAD collected" test "$(host_list "$DB")" = "$OLD_HOSTS"
check "no verification failure at the second HEAD start" no_match "VERIFICATION FAILED" "$WORK/new2.log"
echo "warn/error log lines: old collect $(grep -c 'level=WARN\|level=ERROR' "$WORK/old1.log"), HEAD collect $(grep -c 'level=WARN\|level=ERROR' "$WORK/new2.log") (stale lab items are expected)"

echo "== 4. schema guard: HEAD on a copy with a future migration"
GDB="$WORK/data/guard.db"
sqlite3 "$DB" ".backup $GDB"
sqlite3 "$GDB" "INSERT INTO schema_migrations(name, applied_at) VALUES ('9999_future.sql', '2099-01-01T00:00:00Z')"
write_config "$WORK/guard.toml" "$GDB" off
run_app "$WORK/patchsight-new" "$WORK/guard.toml" "$WORK/guard.log" "$GDB" chain
rc=$?
check "HEAD refused to start" test "$rc" -ne 0
check "error says 'migrated by a newer version'" grep -q "migrated by a newer version" "$WORK/guard.log"
check "error names 9999_future.sql" grep -q "9999_future.sql" "$WORK/guard.log"

echo "== 5. rollback: restore the backup, start the old build"
rm -f "$DB" "$DB-wal" "$DB-shm"
cp "$BK" "$DB"
run_app "$WORK/patchsight-old" "$WORK/old-nozbx.toml" "$WORK/old2.log" "$DB" chain || true
check "old build started on the restored backup (audit chain verified)" grep -q 'audit log chain verified' "$WORK/old2.log"
check "no fatal error in the old build's log" no_match "fatal" "$WORK/old2.log"
snapshot "$DB" "$WORK/snap-rb.tsv"
check "restored DB has the old data (same table counts as before the update)" cmp -s "$WORK/snap-old.tsv" "$WORK/snap-rb.tsv"
check "restored DB has the old hosts" test "$(host_list "$DB")" = "$OLD_HOSTS"

echo
echo "passed: $PASSES  failed: $FAILS"
[ "$FAILS" -eq 0 ]
