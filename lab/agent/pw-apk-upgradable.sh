#!/bin/bash
# patchsight.apk.upgradable  -- ZABBIX-KEYS "apk-upgradable" v1 (Alpine Linux)
#   <name>\t<current_version>\t<candidate_version>
#
# What `apk upgrade` would install, from the package indexes the host already has (`apk list -u`,
# nothing is refreshed, installed or locked). The indexes are only as fresh as the last `apk update`
# on the host (run it from cron, see docs/INSTALL.md). If the newest index file is older than 7 days
# (or there is none), the script fails: the item is then unsupported (= unknown, never "nothing to
# upgrade"). PW_APK_CACHE overrides the index folder, PW_APK_MAX_DAYS the age limit (self-test).
set -euo pipefail
export LC_ALL=C LANG=C

# A host without apk is no Alpine host: "@absent" (valid answer, no unsupported item).
if ! command -v apk >/dev/null 2>&1; then
  printf '#pw-v1 apk-upgradable\n@absent\n'
  exit 0
fi
cache=${PW_APK_CACHE:-/var/cache/apk}
days=${PW_APK_MAX_DAYS:-7}
fresh=$(find "$cache" -maxdepth 1 -name 'APKINDEX*.tar.gz' -mtime "-$days" 2>/dev/null | head -n 1 || true)
[ -n "$fresh" ] || { echo "pw-apk-upgradable.sh: no apk index newer than $days days in $cache (run apk update on the host)" >&2; exit 1; }

out=$(apk list -u </dev/null 2>/dev/null) || { echo "pw-apk-upgradable.sh: apk list -u failed" >&2; exit 1; }
printf '#pw-v1 apk-upgradable\n'
# "name-newver arch {origin} (license) [upgradable from: name-oldver]". The version is what follows
# the last but one "-" of the "name-version-rN" token (Alpine versions contain no other "-").
# A line that does not fit the contract (the server's name rule: starts with a letter or digit) is
# sent as "@invalid", which the server rejects, so the list counts as incomplete.
printf '%s\n' "$out" | awk '
  BEGIN { OFS = "\t" }
  function split_nv(tok, r,    i, n, parts) {
    n = split(tok, parts, "-")
    if (n < 3) return 0
    r["ver"] = parts[n - 1] "-" parts[n]
    r["name"] = parts[1]
    for (i = 2; i <= n - 2; i++) r["name"] = r["name"] "-" parts[i]
    return 1
  }
  NF == 0 || /\[installed\]$/ { next }   # an installed (not upgradable) line is no update row
  /\[upgradable from: [^]]+\]/ {
    old = $0; sub(/.*\[upgradable from: /, "", old); sub(/\]$/, "", old)
    if (!split_nv($1, nw) || !split_nv(old, od)) { print "@invalid"; next }
    if (nw["name"] != od["name"]) { print "@invalid"; next }
    if (nw["name"] !~ /^[A-Za-z0-9][A-Za-z0-9+._-]*$/ || nw["ver"] !~ /^[A-Za-z0-9.+_~-]+$/ || od["ver"] !~ /^[A-Za-z0-9.+_~-]+$/) { print "@invalid"; next }
    print nw["name"], od["ver"], nw["ver"]; next
  }
  { print "@invalid" }' | sort
