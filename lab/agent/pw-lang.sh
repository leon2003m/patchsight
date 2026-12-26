#!/bin/bash
# patchsight.lang  -- ZABBIX-KEYS "lang" v1
# Delivers the result of pw-lang-scan.service (Python and npm packages, found
# as root because home directories are not readable for the zabbix user).
# This script only cats the file. Missing, unreadable or older than 3 days
# exits non-zero (item "unsupported" = state unknown), never an empty list.
set -euo pipefail
F=/var/lib/patchsight/lang.txt
[ -r "$F" ] || { echo "$F missing or unreadable" >&2; exit 1; }
[ -n "$(find "$F" -mmin -4320 2>/dev/null)" ] || { echo "$F is older than 3 days" >&2; exit 1; }
cat -- "$F"
