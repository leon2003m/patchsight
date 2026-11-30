#!/bin/bash
# patchsight.unmanaged.files  -- ZABBIX-KEYS "unmanaged-files" v1
#   <path>        one per line
#
# Software that sits outside dpkg and therefore outside the CVE scan:
#   /opt/*                            top-level entries
#   /usr/local/bin, /usr/local/sbin   files and symlinks
#   /usr/local/lib, /usr/local/share  top-level directories (non-empty ones)
# Only entries no dpkg package owns are listed. /usr/local/lib/patchsight
# (this tool) is excluded. Output is capped at 200 entries; a cut list ends
# with the line "@truncated".
#
# A directory entry the unprivileged user cannot read (root-only /opt/containerd) is
# listed as a candidate (unreadable = treat as non-empty); an unreadable scanned directory
# itself fails the run.
# Read-only, runs as the unprivileged zabbix user. One dpkg-query -S call for
# all candidates. Failure exits non-zero (item "unsupported"); an empty list
# means "nothing found", never "could not check".
set -euo pipefail
export LC_ALL=C
MAX=200

cand=()
tmp=$(mktemp)
errf=$(mktemp)
trap 'rm -f -- "$tmp" "$errf"' EXIT
# PW_ROOT moves the scanned directories for the test (lab/scripts/test-pw-unmanaged-files.sh);
# candidates are recorded without it.
root=${PW_ROOT:-}
# A find that fails fails the run: a process substitution would swallow the error and the
# candidate would be left out. One exception: `! -empty` has to open each directory entry
# to look inside, and that fails for an entry the zabbix user must not read (root-only
# /opt/containerd). Such an entry is listed anyway (unreadable = treat as non-empty), so it
# goes through the dpkg ownership check and is reported if unowned. That is only accepted
# when the scanned directory itself could be read (checked first) and every stderr line is
# a "Permission denied" (depth-1 entries are all find can fail on then).
add() {
  local p rc=0 line
  ls -A -- "$1" >/dev/null 2>"$errf" || { echo "cannot read $1" >&2; exit 1; }
  find "$@" -print0 >"$tmp" 2>"$errf" || rc=$?
  if [ "$rc" -ne 0 ]; then
    while IFS= read -r line; do
      case "$line" in *": Permission denied") ;; *) echo "find failed ($1): $line" >&2; exit 1 ;; esac
    done <"$errf"
    [ "$rc" -eq 1 ] && [ -s "$errf" ] || { echo "find failed ($1)" >&2; exit 1; }
  fi
  while IFS= read -r -d '' p; do cand+=("${p#"$root"}"); done <"$tmp"
}
if [ -d "$root/opt" ]; then add "$root/opt" -mindepth 1 -maxdepth 1 \( ! -type d -o ! -empty \); fi
for d in /usr/local/bin /usr/local/sbin; do
  if [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 \( -type f -o -type l \); fi
done
for d in /usr/local/lib /usr/local/share; do
  if [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 -type d ! -empty; fi
done
if [ "${#cand[@]}" -eq 0 ]; then printf '#pw-v1 unmanaged-files\n'; exit 0; fi

# dpkg-query -S: exit 0 = all owned, 1 = some not found (normal), else a real error.
rc=0
out=$(dpkg-query -S -- "${cand[@]}" 2>/dev/null) || rc=$?
[ "$rc" -le 1 ] || { echo "dpkg-query -S failed ($rc)" >&2; exit 1; }
declare -A owned=()
while IFS= read -r line; do
  case "$line" in *": /"*) owned["${line#*: }"]=1 ;; esac
done <<<"$out"

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 unmanaged-files\n'
n=0
for p in "${cand[@]}"; do
  [ -z "${owned[$p]:-}" ] || continue
  case "$p" in /usr/local/lib/patchsight|/usr/local/lib/patchsight/*) continue ;; esac
  case "$p" in /usr/local/lib/patchwarden|/usr/local/lib/patchwarden/*) continue ;; esac # legacy name, remove after migration
  n=$((n + 1))
  if [ "$n" -gt "$MAX" ]; then printf '@truncated\n'; break; fi
  # newline/tab/odd bytes in a file name must not break the line format
  printf '%s\n' "${p//[^A-Za-z0-9._+\/@-]/_}"
done
