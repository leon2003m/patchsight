#!/bin/bash
# Deletes the PatchSight Zabbix templates, imports both from lab/zabbix/*.yaml through the real Zabbix
# API (configuration.import) and proves items receive data, including the status template pulling through
# Traefik with Basic Auth checked by the reverse proxy. Repeatable. See zabbix-import-templates.py.
# Needs: make -C lab up, make -C lab/auth up (the pwauth Traefik carries the alias pw-status in pwlab).
set -uo pipefail
exec python3 -I "$(dirname "$0")/zabbix-import-templates.py" "$@"
