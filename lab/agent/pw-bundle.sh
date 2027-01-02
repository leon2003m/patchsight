#!/bin/bash
# patchsight.agent.bundle  -- ZABBIX-KEYS: fingerprint of the installed PatchSight agent bundle
#
# Prints one line: "pwb1:" and 64 hex digits. The value is the sha256 of a list. The list has one
# line "<sha256 of the file>  <file name>" for each pw-*.sh file in the folder of this script (in
# byte order of the names, this file too) and for patchsight.conf in the Agent 2 include folder.
# PatchSight compares the value with the one of the bundle it was built with. A host with an old
# bundle, a hand-edited script, a missing script or a stale extra pw-*.sh file gives another value.
# Exit 1 with a short text and no value when a file cannot be read: the value is then unknown.
#
# Read-only, no root needed. Inputs are overridable for the test (internal/agentbundle):
#   PW_BUNDLE_LIB_DIR   folder with the pw-*.sh files (default: the folder of this script)
#   PW_BUNDLE_CONF      path of patchsight.conf (default /etc/zabbix/zabbix_agent2.d/patchsight.conf)
export LC_ALL=C
lib=${PW_BUNDLE_LIB_DIR:-$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)}
conf=${PW_BUNDLE_CONF:-/etc/zabbix/zabbix_agent2.d/patchsight.conf}
list=
for f in "$lib"/pw-*.sh "$conf"; do
  if [ ! -r "$f" ] || [ ! -f "$f" ]; then
    echo "pw-bundle: cannot read $f"
    exit 1
  fi
  h=$(sha256sum < "$f") || { echo "pw-bundle: sha256sum failed"; exit 1; }
  list="$list${h%% *}  $(basename -- "$f")
"
done
h=$(printf '%s' "$list" | sha256sum) || { echo "pw-bundle: sha256sum failed"; exit 1; }
echo "pwb1:${h%% *}"
