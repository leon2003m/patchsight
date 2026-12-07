#!/bin/bash
# patchsight.firmware  -- ZABBIX-KEYS "firmware" v1
# Delivers the result of pw-firmware-scan.service (firmware inventory of this host, JSON). The scan
# needs root (ipmitool, smartctl, dmidecode); this script only cats the file, so it runs as the zabbix
# user. Missing, unreadable or older than 3 days exits non-zero (item "unsupported" = state unknown),
# never an empty list.
set -euo pipefail
F=${PW_FIRMWARE_FILE:-/var/lib/patchsight/firmware.json}
[ -r "$F" ] || { echo "$F missing or unreadable" >&2; exit 1; }
[ -n "$(find "$F" -mmin -4320 2>/dev/null)" ] || { echo "$F is older than 3 days" >&2; exit 1; }
cat -- "$F"
