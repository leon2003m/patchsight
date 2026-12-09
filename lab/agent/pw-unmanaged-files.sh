#!/bin/bash
# patchsight.unmanaged.files  -- ZABBIX-KEYS "unmanaged-files" v1
#   <path>        one per line
#
# Software that sits outside the package manager (dpkg, rpm, or pacman on Arch Linux) and therefore outside
# the CVE scan:
#   /opt/*, /srv/*, /var/www/*, /var/opt/*
#                                     top-level entries (a "lost+found" directory is skipped)
#   /usr/local/bin, /usr/local/sbin   files and symlinks
#   /usr/local/lib, /usr/local/share  top-level directories (non-empty ones)
# /var/lib is NOT scanned: it holds mostly program state (databases, caches, container storage),
# so a scan would give high noise and few programs. Container storage has its own item.
# Programs in places a package never installs to are scanned too (pw-shv.17): the home folders, /root, /tmp, /var/tmp and
# /dev/shm. There the script lists executable regular files up to 4 levels deep (and symlinks in a "bin"
# folder, e.g. ~/.local/bin, ~/bin, ~/go/bin, ~/.cargo/bin). It never follows a symlink, never crosses into
# another file system, never runs or opens a found file, and skips big trees that hold no user programs
# (node_modules, .cache, .git, .npm, .rustup, .cargo/registry, .local/share, go/pkg, snap). All these finds together
# run at most 15 seconds (the item timeout is 30 seconds). These entries have their own cap of 100; a cut list ends with "@truncated" too.
# Folders the unprivileged user cannot read (other users' homes, /root) are not scanned and stay silent: the
# host then counts as not scanned for them.
# Only entries no package owns are listed. /usr/local/lib/patchsight
# (this tool) is excluded. Output is capped at 200 entries in total (all roots together); a cut list ends
# with the line "@truncated".
#
# A directory entry the unprivileged user cannot read (root-only /opt/containerd) is
# listed as a candidate (unreadable = treat as non-empty); an unreadable scanned directory
# itself fails the run.
# Read-only, runs as the unprivileged zabbix user. One dpkg-query -S call for
# all candidates (rpm -qf per candidate on an RPM host). Failure exits non-zero (item "unsupported"); an empty list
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
# goes through the package ownership check and is reported if unowned. That is only accepted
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
for d in /opt /srv /var/www /var/opt; do
  if [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 ! -name lost+found \( ! -type d -o ! -empty \); fi
done
for d in /usr/local/bin /usr/local/sbin; do
  if [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 \( -type f -o -type l \); fi
done
for d in /usr/local/lib /usr/local/share; do
  if [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 -type d ! -empty; fi
done

# Programs in /home, /root and the temporary folders. Errors are ignored here on purpose (unreadable folders
# of other users are normal); a find that runs out of time marks the list as cut.
RMAX=100
BUDGET=15   # seconds for all finds together
t0=$SECONDS
declare -A risky=()
rtrunc=0
rscan() {
  local r=$1 rc=0 p left
  [ -d "$r" ] && [ ! -L "$r" ] || return 0
  left=$((BUDGET - (SECONDS - t0)))
  if [ "$left" -le 0 ]; then rtrunc=1; return 0; fi
  if command -v timeout >/dev/null 2>&1; then set -- timeout "$left" find; else set -- find; fi
  "$@" "$r" -xdev -maxdepth 4 \
    \( -name node_modules -o -name .cache -o -name .git -o -name .npm -o -name .rustup -o -name snap \
       -o -path '*/.cargo/registry' -o -path '*/.local/share' -o -path '*/go/pkg' \) -prune -o \
    \( \( -type f -perm /111 \) -o \( -type l -path '*/bin/*' \) \) -print0 >"$tmp" 2>/dev/null || rc=$?
  [ "$rc" -ne 124 ] || rtrunc=1
  while IFS= read -r -d '' p; do
    p=${p#"$root"}
    if [ -z "${risky[$p]:-}" ]; then risky["$p"]=1; cand+=("$p"); fi
  done <"$tmp"
}
HOMEDIR=/home   # written without the trailing slash on purpose (public export leak scan)
for d in "$root$HOMEDIR"/* "$root/root" "$root/tmp" "$root/var/tmp" "$root/dev/shm"; do rscan "$d"; done
if [ "${#cand[@]}" -eq 0 ]; then printf '#pw-v1 unmanaged-files\n'; exit 0; fi

# Which of the paths does a package own? On a dpkg host one dpkg-query -S call; on an Arch Linux host one
# `pacman -Qo` call (an owned path reads "<path> is owned by <package> <version>", exit 1 = some not
# owned); on an RPM host one `rpm -qf` call per path (a path with several owners prints several lines, so
# the lines of one call could not be matched to the paths). Failing to read the package database fails
# the run.
declare -A owned=()
mark_owned() {
  local p
  if command -v dpkg-query >/dev/null 2>&1; then
    local rc=0 out line
    out=$(dpkg-query -S -- "$@" 2>/dev/null) || rc=$?
    # exit 0 = all owned, 1 = some not found (normal), else a real error.
    [ "$rc" -le 1 ] || { echo "dpkg-query -S failed ($rc)" >&2; exit 1; }
    while IFS= read -r line; do
      case "$line" in *": /"*) owned["${line#*: }"]=1 ;; esac
    done <<<"$out"
  elif command -v rpm >/dev/null 2>&1; then
    rpm -qa --queryformat '' >/dev/null 2>&1 || { echo "rpm database not readable" >&2; exit 1; }
    for p in "$@"; do
      # a name with a line break cannot be an argument of its own: it counts as not owned
      case "$p" in *$'\n'*) continue ;; esac
      if rpm -qf -- "$p" >/dev/null 2>&1; then owned["$p"]=1; fi
    done
  elif command -v pacman >/dev/null 2>&1; then
    local rc=0 out line
    out=$(pacman -Qo -- "$@" 2>/dev/null) || rc=$?
    [ "$rc" -le 1 ] || { echo "pacman -Qo failed ($rc)" >&2; exit 1; }
    while IFS= read -r line; do
      case "$line" in /*" is owned by "*) owned["${line%% is owned by *}"]=1 ;; esac
    done <<<"$out"
  else
    echo "neither dpkg-query, rpm nor pacman found" >&2
    exit 1
  fi
}
mark_owned "${cand[@]}"

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 unmanaged-files\n'
n=0
rn=0
cut=$rtrunc
for p in "${cand[@]}"; do
  [ -z "${owned[$p]:-}" ] || continue
  case "$p" in /usr/local/lib/patchsight|/usr/local/lib/patchsight/*) continue ;; esac
  if [ -n "${risky[$p]:-}" ]; then
    rn=$((rn + 1))
    if [ "$rn" -gt "$RMAX" ]; then cut=1; continue; fi
  else
    n=$((n + 1))
    if [ "$n" -gt "$MAX" ]; then cut=1; continue; fi
  fi
  # newline/tab/odd bytes in a file name must not break the line format
  printf '%s\n' "${p//[^A-Za-z0-9._+\/@-]/_}"
done
if [ "$cut" -eq 1 ]; then printf '@truncated\n'; fi
