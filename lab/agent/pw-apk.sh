#!/bin/bash
# patchsight.apk  -- ZABBIX-KEYS "apk" v1 (Alpine Linux)
# One line per installed package:
#   <name>\t<version>\t<arch>\t<origin>
# origin is the source package the Alpine security advisories name (libcrypto3 has the origin
# openssl); it is the package itself when the database has no origin.
#
# Read-only: it reads the apk database file (/lib/apk/db/installed, readable for every user) and
# never starts apk. It needs no root. Any failure exits non-zero so the item does not deliver a
# partial list. PW_APK_DB overrides the path for the self-test.
set -euo pipefail
export LC_ALL=C LANG=C

db=${PW_APK_DB:-/lib/apk/db/installed}
# A host without the apk database (Debian, Ubuntu, Red Hat family, SUSE, Arch: the template is linked
# to all hosts) answers "@absent": the item does not apply there, and that is no error.
if [ ! -e "$db" ]; then
  printf '#pw-v1 apk\n@absent\n'
  exit 0
fi

rows=$(tr -d '\r' <"$db" | awk '
  BEGIN { OFS = "\t" }
  function flush() {
    if (name != "") {
      if (origin == "") origin = name
      if (name !~ /^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$/ || ver !~ /^[A-Za-z0-9.+_~-]+$/ || arch !~ /^[A-Za-z0-9_]+$/ || origin !~ /^[A-Za-z0-9@._+][A-Za-z0-9@._+-]*$/) bad++
      else print name, ver, arch, origin
    }
    name = ver = arch = origin = ""
  }
  /^$/  { flush(); next }
  /^P:/ { name = substr($0, 3) }
  /^V:/ { ver = substr($0, 3) }
  /^A:/ { arch = substr($0, 3) }
  /^o:/ { origin = substr($0, 3) }
  END {
    flush()
    # A package that does not fit the contract would be a hidden, unscanned package: fail.
    if (bad > 0) exit 3
  }' | sort)
[ -n "$rows" ] || { echo "pw-apk.sh: the apk database lists no package" >&2; exit 1; }
printf '#pw-v1 apk\n%s\n' "$rows"
