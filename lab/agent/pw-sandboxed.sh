#!/bin/bash
# patchsight.sandboxed  -- ZABBIX-KEYS "sandboxed" v1
# Lists software that lives outside the package manager in a sandbox format: snaps (snap list), flatpak
# applications (flatpak list --app) and AppImage files in the usual places. Read-only, runs as the zabbix user
# (no root needed), never changes anything, never opens a network connection.
#
# Output: "#pw-v1 sandboxed", "@truncated<TAB>0|1", optionally "@unreadable<TAB><count>", then one row per
# application, tab separated:
#   kind (snap|flatpak|appimage)  name  version  origin (channel, remote or "")  path ("" = unknown)
# "@truncated 1" means the list may be incomplete: the row cap was reached or a search timed out.
# "@unreadable N" (only when N > 0) says that N directories searched for AppImage files could not be read as the
# zabbix user (on Debian 12+ a home directory is mode 0700). The list is not marked truncated for that:
# PatchSight shows those directories as "not covered" instead. A tool that is not installed adds no rows (it is not
# an error). A tool that is installed but fails makes the script exit non-zero: the item is "unsupported" (state
# unknown), never an empty list that looks clean.
# Bounds: at most PW_SB_MAX_ROWS rows (default 2000); every external command runs under timeout (5 s).
set -uo pipefail
export LC_ALL=C

MAX=${PW_SB_MAX_ROWS:-2000}
SNAP=${PW_SB_SNAP:-snap}
FLATPAK=${PW_SB_FLATPAK:-flatpak}
HOMES=${PW_SB_HOMES:-/home"/"*}
TMO=${PW_SB_TIMEOUT:-5}

rows=0
trunc=0
unreadable=0
out=$(mktemp) || exit 1
trap 'rm -f "$out"' EXIT

# clean: one field, no control characters (tab, newline), at most 200 bytes.
clean() { printf '%s' "$1" | tr -d '\000-\037\177' | cut -c1-200; }

# emit kind name version origin path
emit() {
  if [ "$rows" -ge "$MAX" ]; then trunc=1; return 1; fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$(clean "$2")" "$(clean "$3")" "$(clean "$4")" "$(clean "$5")" >>"$out"
  rows=$((rows + 1))
}

# --- snaps: "Name Version Rev Tracking Publisher Notes", one header line
if command -v "$SNAP" >/dev/null 2>&1; then
  if lst=$(timeout "$TMO" "$SNAP" list 2>/dev/null); then
    while read -r name version _rev tracking _rest; do
      [ -n "$name" ] || continue
      [ "$name" = "Name" ] && continue
      emit snap "$name" "$version" "${tracking:-}" "/snap/$name/current" || break
    done <<<"$lst"
  else
    echo "snap list failed" >&2
    exit 1
  fi
fi

# --- flatpak applications: tab separated columns application, version, origin, installation
if command -v "$FLATPAK" >/dev/null 2>&1; then
  if lst=$(timeout "$TMO" "$FLATPAK" list --app --columns=application,version,origin,installation 2>/dev/null); then
    # tab is a blank for read, which would swallow empty fields: use another separator
    while IFS=$'\037' read -r app version origin inst; do
      [ -n "$app" ] || continue
      [ "$app" = "Application ID" ] && continue
      path=""
      [ "${inst:-}" = "system" ] && path="/var/lib/flatpak/app/$app"
      emit flatpak "$app" "${version:-}" "${origin:-}" "$path" || break
    done < <(printf '%s\n' "$lst" | tr '\t' '\037')
  else
    echo "flatpak list failed" >&2
    exit 1
  fi
fi

# --- AppImage files: "dir depth" pairs, first the fixed places, then those under each home directory
find_appimages() { # dir depth
  local d=$1 depth=$2 f base rc tmp
  [ -d "$d" ] || return 0
  if [ ! -r "$d" ] || [ ! -x "$d" ]; then unreadable=$((unreadable + 1)); return 0; fi
  tmp=$(mktemp) || return 0
  timeout "$TMO" find "$d" -maxdepth "$depth" -type f -iname '*.appimage' -print0 >"$tmp" 2>/dev/null
  rc=$?
  # timeout (124 or more): the result may be incomplete. A subdirectory that could not be read (1): not checked.
  if [ "$rc" -eq 1 ]; then unreadable=$((unreadable + 1)); elif [ "$rc" -ne 0 ]; then trunc=1; fi
  while IFS= read -r -d '' f; do
    base=${f##*/}
    emit appimage "${base%.[Aa]pp[Ii]mage}" "" "" "$f" || break
  done <"$tmp"
  rm -f "$tmp"
  return 0
}
find_appimages /opt 3
find_appimages /usr/local/bin 1
# shellcheck disable=SC2086 -- HOMES is a glob on purpose
for h in $HOMES; do
  [ -d "$h" ] || continue
  # a home the zabbix user cannot enter may hold AppImage files: they are not checked (reported, not truncated)
  if [ ! -x "$h" ]; then unreadable=$((unreadable + 1)); continue; fi
  find_appimages "$h/Applications" 1
  find_appimages "$h/.local/bin" 1
done

printf '#pw-v1 sandboxed\n@truncated\t%s\n' "$trunc"
[ "$unreadable" -eq 0 ] || printf '@unreadable\t%s\n' "$unreadable"
cat -- "$out"
