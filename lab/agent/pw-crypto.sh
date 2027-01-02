#!/bin/bash
# patchsight.crypto.host  -- ZABBIX-KEYS "crypto" v1
# Delivers the result of pw-crypto-scan.service (crypto inventory of this host, JSON). The scan needs
# root (sshd -T, host keys, /etc/letsencrypt); this script only cats the file, so it runs as the
# zabbix user. Missing, unreadable or older than 3 days exits non-zero (item "unsupported" = state
# unknown), never an empty list.
set -euo pipefail
F=${PW_CRYPTO_FILE:-/var/lib/patchsight/crypto.json}
[ -r "$F" ] || { echo "$F missing or unreadable" >&2; exit 1; }
[ -n "$(find "$F" -mmin -4320 2>/dev/null)" ] || { echo "$F is older than 3 days" >&2; exit 1; }
cat -- "$F"
