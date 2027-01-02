#!/bin/bash
# patchsight.pacman.upgradable  -- ZABBIX-KEYS "pacman-upgradable" v1 (Arch Linux)
#   <name>\t<current_version>\t<candidate_version>
#
# Uses checkupdates from the package pacman-contrib. checkupdates copies the local package
# database to a private temporary directory and syncs only that copy. So it needs no root,
# never changes the pacman databases of the host and never starts an upgrade. It does contact
# the mirrors of the host (like a pacman -Sy would), so the item runs every 6 hours.
# Plain "pacman -Qu" is NOT used: without a sync it only shows what the last sync of the
# host saw, and on a rolling release that is almost always "nothing", which would be wrong.
# Without checkupdates the script fails and the item is unsupported (= unknown, never "none").
# checkupdates exit status: 0 = updates, 2 = no update, 1 = error.
set -euo pipefail
export LC_ALL=C LANG=C

# A host without pacman is no Arch Linux host: "@absent" (valid answer, no unsupported item).
if ! command -v pacman >/dev/null 2>&1; then
  printf '#pw-v1 pacman-upgradable\n@absent\n'
  exit 0
fi
command -v checkupdates >/dev/null 2>&1 || { echo "pw-pacman-upgradable.sh: checkupdates not found (install pacman-contrib)" >&2; exit 1; }
rc=0
out=$(checkupdates </dev/null 2>/dev/null) || rc=$?
case $rc in 0 | 2) ;; *) echo "pw-pacman-upgradable.sh: checkupdates failed (exit $rc)" >&2; exit 1 ;; esac

printf '#pw-v1 pacman-upgradable\n'
# "name oldver -> newver". A line that does not fit the contract is sent as "@invalid", which the
# server rejects, so the list counts as incomplete instead of silently missing an upgrade.
printf '%s\n' "$out" | awk '
  BEGIN { OFS = "\t" }
  NF == 0 { next }
  NF == 4 && $3 == "->" &&
  $1 ~ /^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$/ && $2 ~ /^[A-Za-z0-9.+:~_-]+$/ && $4 ~ /^[A-Za-z0-9.+:~_-]+$/ {
    print $1, $2, $4; next
  }
  { print "@invalid" }'
