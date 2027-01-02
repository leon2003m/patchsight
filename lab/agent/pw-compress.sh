#!/bin/bash
# pw-compress.sh <pw-script.sh>  -- ZABBIX-KEYS "compressed values" (#pw-gz1)
# Runs one of the pw-*.sh scripts next to this file and prints its output as
#   #pw-gz1 <base64 of the gzip of the plain output>
# so that a list of several thousand packages fits into the 65535 byte limit of
# a Zabbix text item. The plain script keeps printing plain text (debugging).
#
# Failure is never hidden: the script's output goes to a file first. If the
# script exits non-zero (or prints nothing), or gzip/base64 fail, this wrapper
# exits non-zero and prints NO value on stdout. A plain pipe "script | gzip"
# would hide the failure behind a valid empty stream.
#
# Measured with Zabbix Agent 2 (lab, 8.0): the agent does NOT turn a non-zero
# exit status into "unsupported"; it sends whatever the command printed (stdout
# and stderr) as the value. So on failure this wrapper prints one short
# diagnostic on stderr (never a "#pw-gz1" or "#pw-v1" line). That text is what
# Zabbix stores, PatchSight finds no header in it and marks the item as not
# covered. Never a valid list, never an empty clean one.
#
# Deterministic: gzip -n (no name, no timestamp in the header), fixed level,
# base64 without line wraps. Only Debian/Ubuntu base tools (bash, gzip,
# coreutils).
set -euo pipefail
export LC_ALL=C

name=${1:-}
case "$name" in
  pw-compress.sh | "") name= ;;
  pw-[a-z0-9-]*.sh) ;;
  *) name= ;;
esac
[ -n "$name" ] || { echo "usage: pw-compress.sh pw-<name>.sh" >&2; exit 2; }
case "$name" in */*) echo "usage: pw-compress.sh pw-<name>.sh" >&2; exit 2 ;; esac
script=$(dirname -- "$(readlink -f -- "$0")")/$name
[ -x "$script" ] || { echo "$script is not executable" >&2; exit 2; }

# Lowest CPU priority and the lowest best-effort IO priority for this shell (the script below and gzip inherit
# it). Not the idle IO class: on a host with a disk that is always busy it can starve the item into its timeout. Many guests of one
# hypervisor run these items; they must not compete with the real work of the host. Never a failure: a host
# without renice or ionice (or one that refuses the call) runs at normal priority.
renice -n 19 -p $$ >/dev/null 2>&1 || :
ionice -c 2 -n 7 -p $$ >/dev/null 2>&1 || :

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

# Agent 2 puts stderr into the value too, so noise of a script that succeeded
# (e.g. a /proc entry that vanished) must not reach it: stderr is kept for the
# failure case only, where the message is the (invalid) value described above.
rc=0
"$script" > "$tmp/plain" 2> "$tmp/err" || rc=$?
if [ "$rc" -ne 0 ]; then
  head -c 2000 "$tmp/err" >&2
  echo "$name failed with exit status $rc" >&2
  exit "$rc"
fi
[ -s "$tmp/plain" ] || { echo "$name printed nothing" >&2; exit 1; }
gzip -n -9 -c < "$tmp/plain" > "$tmp/gz"
b64=$(base64 -w0 < "$tmp/gz")
printf '#pw-gz1 %s\n' "$b64"
