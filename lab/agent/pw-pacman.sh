#!/bin/bash
# patchsight.pacman  -- ZABBIX-KEYS "pacman" v1 (Arch Linux)
# One line per installed package:
#   <name>\t<version>\t<arch>\t<origin>
# origin is "repo" (the package is in a sync database of the host) or "foreign"
# (pacman -Qm: AUR, self built, or from a repository that is no longer configured).
# PatchSight does not cover foreign packages with the Arch Linux Security Tracker.
#
# Read-only: it only queries the local pacman database (pacman -Qi, pacman -Qm), needs no
# root and takes no database lock. It never syncs. Any failure exits non-zero so the item
# does not deliver a partial list.
set -euo pipefail
export LC_ALL=C LANG=C

# A host without pacman (Debian, Ubuntu, Red Hat family, SUSE: the template is linked to all hosts)
# answers "@absent": the item does not apply there, and that is no error.
if ! command -v pacman >/dev/null 2>&1; then
  printf '#pw-v1 pacman\n@absent\n'
  exit 0
fi

info=$(pacman -Qi </dev/null)
# pacman -Qm exits with 1 and prints nothing when no package is foreign.
foreign=$(pacman -Qmq </dev/null 2>/dev/null || true)

rows=$(printf '%s\n' "$info" | awk -v foreign="$foreign" '
  BEGIN {
    OFS = "\t"
    n = split(foreign, f, "\n")
    for (i = 1; i <= n; i++) if (f[i] != "") fo[f[i]] = 1
  }
  function flush() {
    if (name != "") {
      if (name !~ /^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$/ || ver !~ /^[A-Za-z0-9.+:~_-]+$/ || arch !~ /^[a-z0-9_]+$/) bad++
      else print name, ver, arch, ((name in fo) ? "foreign" : "repo")
    }
    name = ver = arch = ""
  }
  /^Name +: /         { flush(); name = $0; sub(/^Name +: /, "", name) }
  /^Version +: /      { ver = $0; sub(/^Version +: /, "", ver) }
  /^Architecture +: / { arch = $0; sub(/^Architecture +: /, "", arch) }
  END {
    flush()
    # A package that does not fit the contract would be a hidden, unscanned package: fail.
    if (bad > 0) exit 3
  }')
[ -n "$rows" ] || { echo "pw-pacman.sh: pacman lists no package" >&2; exit 1; }
printf '#pw-v1 pacman\n%s\n' "$rows"
