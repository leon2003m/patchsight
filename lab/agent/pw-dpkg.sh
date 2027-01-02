#!/bin/bash
# patchsight.dpkg  -- ZABBIX-KEYS "dpkg" v1
# One line per package whose files are on disk (any dpkg want flag, see rule below):
#   <name>\t<version>\t<arch>\t<source_name>\t<source_version>
# Read-only: only queries the dpkg database. Runs fine as the unprivileged
# zabbix user. Any failure exits non-zero so the item turns "unsupported"
# instead of delivering a truncated inventory.
set -euo pipefail
export LC_ALL=C

# A host without dpkg (Red Hat family, SUSE: the template is linked to all hosts) answers "@absent":
# the dpkg items do not apply there, and that is no error. See pw-rpm.sh for the RPM hosts.
if ! command -v dpkg-query >/dev/null 2>&1; then
  printf '#pw-v1 dpkg\n@absent\n'
  exit 0
fi

# Rule: list every package whose files are (or may be) on disk. dpkg status has
# three parts: want (install/hold/deinstall/purge), error flag, and the state
# db:Status-Status. Only the STATE says whether files exist; "want" is what an
# admin intends and is irrelevant for vulnerability: a held package ("hi")
# misses security updates, a package marked for removal still runs until the
# next dpkg run. States without files are exactly "not-installed" and
# "config-files" (the "rc" leftovers: only conffiles remain). Everything else
# is listed: installed, half-installed, unpacked, half-configured,
# triggers-awaited, triggers-pending. Deny-list on purpose: an unknown future
# state is listed (false alarm) instead of dropped (missed vulnerability).
# ${source:Package}/${source:Version} fall back to the binary values if the
# package has no explicit Source field.
rows=$(dpkg-query -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' |
  awk -F'\t' 'BEGIN { OFS = "\t" } $1 != "not-installed" && $1 != "config-files" { print $2, $3, $4, $5, $6 }')
# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 dpkg\n'
if [ -n "$rows" ]; then printf '%s\n' "$rows"; fi
