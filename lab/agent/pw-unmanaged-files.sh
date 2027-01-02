#!/bin/bash
# patchsight.unmanaged.files  -- ZABBIX-KEYS "unmanaged-files" v1
#   <path>        one per line
#
# Software that sits outside the package manager (dpkg, rpm, pacman on Arch Linux, or apk on Alpine Linux) and therefore outside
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
# run at most 15 seconds (the item timeout is 30 seconds). These entries have their own cap of 100; a list over the cap is merged into folders.
# Folders the unprivileged user cannot read (other users' homes, /root) are not scanned and stay silent: the
# host then counts as not scanned for them.
# Only entries no package owns are listed. /usr/local/lib/patchsight
# (this tool) is excluded. Output is capped at 200 entries (100 for the home folders and temporary folders). A list
# over its cap is not cut: its entries are merged into their folders until it fits (a folder stands for all below it).
# Only when that is not enough, or when the search ran out of time, the list ends with "@truncated <cap|time> <n>"
# (n = number of paths listed; "@unreadable" overflow: "@truncated unreadable <n>"). Old agents print a bare "@truncated".
#
# A directory entry the unprivileged user cannot read (root-only /opt/containerd) is
# listed as a candidate (unreadable = treat as non-empty) and also reported as
# "@unreadable <path>" (no read permission, so its content was not looked at). A scanned
# directory that is unreadable itself is reported the same way and its part of the list is
# missing. These lines come after the header and the paths. PatchSight shows them as "not
# scanned (no read permission)": never as clean. At most 200 of them are printed.
# Optional root helper (off by default): when the file /etc/patchsight/root-helper.enabled
# exists, the entries of /opt, /srv, /var/www and /var/opt that the zabbix user cannot read
# are looked up in /var/lib/patchsight/root-read.txt, which pw-root-read.timer writes as root
# (see pw-root-read.sh and docs/INSTALL.md, "Root helper"). The file counts only when it belongs
# to root, is not writable by group or others, has the right header and end line, is from the last
# run (run state /run/patchsight-root-read/state) and that run started at most 1 hour of uptime ago
# (the timer runs every 15 minutes). An entry that the helper could check is no "@unreadable" line
# any more: a non-empty one is a candidate, an empty one ("@empty") is dropped only when the folder
# still has the device, inode and change time the helper saw. Every other entry (not in the result,
# changed, stale or bad result) keeps the "@unreadable" line. While the helper is switched on (also
# when the switch file exists and cannot be read), one line after the header tells its state:
#   @root-helper ok <age in seconds> | stale <age in seconds> | missing | failed <reason>
# Switched off: no line.
# Root discovery (optional): when pw-discover-scan.service (root, see pw-discover-scan.sh) has written
# /var/lib/patchsight/discover.txt and the file is not older than 3 days, its paths are added to the candidates: programs
# in /root and the home folders, programs that systemd units and cron jobs start, wherever they sit. The scan of /home and /root
# above is then skipped (root saw more). The package check below applies to them too. They are listed as a group of their
# own, capped at 100 like the home folders and merged into folders when over the cap. Without the file, or with an old or
# unreadable one, nothing changes (the host has no root service, or it did not run: not an error).
# Classes: a listed path that is a small own script in /usr/local/bin|sbin, a Compose project folder, or a data folder
# (/srv/*, /var/www/html, FHS data folders of /usr/local/share) is followed by a line "@class <class> <path>" (see
# pw-classify.sh; class = own-script | compose-stack | data-dir). The path stays in the list. PatchSight shows the class
# and does not count the path as unknown. At most 200 class lines. A path that cannot be classified has none (unknown).
# Read-only, runs as the unprivileged zabbix user. One dpkg-query -S call for
# all candidates (one pass over the rpm file list on an RPM host). Failure exits non-zero (item "unsupported"); an empty list
# means "nothing found", never "could not check".
set -euo pipefail
export LC_ALL=C
MAX=200
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=pw-classify.sh
. "$here/pw-classify.sh"

cand=()
unread=()
declare -A skip=() hdirs=() hents=() hempty=()
helper_line=   # the "@root-helper" line without its first word; "" = switched off
ROOT_MAXAGE=3600
RUN_MAXTIME=120   # TimeoutStartSec of pw-root-read.service: a run that takes longer did not finish
tmp=$(mktemp)
errf=$(mktemp)
trap 'rm -f -- "$tmp" "$errf"' EXIT
# PW_ROOT moves the scanned directories for the test (lab/scripts/test-pw-unmanaged-files.sh);
# candidates are recorded without it.
root=${PW_ROOT:-}
# A find that fails fails the run, except for "Permission denied": a process substitution would
# swallow the error and the candidate would be left out. `! -empty` has to open each directory
# entry to look inside, and that fails for an entry the zabbix user must not read (root-only
# /opt/containerd). Such an entry is listed anyway (unreadable = treat as non-empty), so it
# goes through the package ownership check and is reported if unowned, and its path is noted
# as unreadable (unread). A scanned directory that cannot be read at all is noted the same way.
# Every other stderr line of find is an error and fails the run.
note_unread() { unread+=("${1#"$root"}"); }
# Read the result of the root helper (only when the owner switched it on). It has "@dir <dir>" for each
# directory it listed, the non-empty or non-directory entries below it and "@empty" lines.
# root_file <file> <name>: a regular file of root that only root can write and this user can read; else
# helper_line says why. The test has no root: PW_ROOT_NOOWNER=1 accepts its own files.
root_file() {
  local st owner mode
  if [ -L "$1" ] || [ ! -f "$1" ]; then helper_line="failed the $2 is not a regular file"; return 1; fi
  st=$(stat -c '%u %a' -- "$1" 2>/dev/null) || { helper_line="failed cannot stat the $2"; return 1; }
  read -r owner mode <<<"$st"
  if [ "$owner" != 0 ] && [ "${PW_ROOT_NOOWNER:-}" != 1 ]; then helper_line="failed the $2 is not owned by root"; return 1; fi
  if [ $((8#$mode & 8#022)) -ne 0 ]; then helper_line="failed the $2 is writable by group or others"; return 1; fi
  if [ ! -r "$1" ]; then helper_line="failed the agent user cannot read the $2"; return 1; fi
}
# helper_current <run id> <uptime at its start>: is the result from the last run and fresh enough?
helper_current() {
  local f=${PW_ROOT_RUN_STATE:-/run/patchsight-root-read/state} kind last since prev now age
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then helper_line='failed no run since the last boot'; return 1; fi
  root_file "$f" 'run state' || return 1
  IFS=' ' read -r kind last since prev <"$f" || { helper_line='failed cannot read the run state'; return 1; }
  IFS=' ' read -r now _ <"${PW_UPTIME_FILE:-/proc/uptime}" || { helper_line='failed cannot read the uptime'; return 1; }
  now=${now%.*}
  case $kind in
    done) [ "$1" = "$last" ] || { helper_line='failed the result is not from the last run'; return 1; } ;;
    running)
      [[ "$since" =~ ^[0-9]+$ ]] || { helper_line='failed bad run state'; return 1; }
      [ $((now - since)) -le "$RUN_MAXTIME" ] || { helper_line='failed the last run did not finish'; return 1; }
      [ "$1" = "$prev" ] || [ "$1" = "$last" ] || { helper_line='failed no finished run yet'; return 1; } ;;
    failed) helper_line='failed the last run failed'; return 1 ;;
    *) helper_line='failed bad run state'; return 1 ;;
  esac
  age=$((now - $2))
  [ "$age" -ge 0 ] || { helper_line='failed bad run time'; return 1; }
  [ "$age" -le "$ROOT_MAXAGE" ] || { helper_line="stale $age"; return 1; }
  helper_age=$age
}
helper_load() {
  local flag=${PW_ROOT_HELPER_FLAG:-/etc/patchsight/root-helper.enabled} err
  local f=${PW_ROOT_RESULT:-/var/lib/patchsight/root-read.txt} line n=0 end=0 why content id='' up='' rest
  # Only "there is no such file" means switched off. A switch that exists and cannot be read (SELinux, rights)
  # is a broken helper, never a disabled one.
  if ! err=$(stat -c x -- "$flag" 2>&1 >/dev/null); then
    case $err in *'No such file or directory'*) return 0 ;; esac
    helper_line='failed cannot access the switch file'; return 0
  fi
  cat -- "$flag" >/dev/null 2>&1 || { helper_line='failed cannot read the switch file'; return 0; }
  if [ ! -e "$f" ] && [ ! -L "$f" ]; then helper_line=missing; return 0; fi
  root_file "$f" result || return 0
  content=$(cat -- "$f" 2>/dev/null) || { helper_line='failed cannot read the result'; return 0; }
  while IFS= read -r line; do
    n=$((n + 1))
    if [ "$n" -eq 1 ]; then
      case "$line" in
        '#pw-v1 root-read') continue ;;
        '#pw-v1 root-read-failed')
          why=$(sed -n 2p <<<"$content") || :
          why=${why//[^A-Za-z0-9 ._+\/@-]/_}
          why=${why:0:120}; why=${why% }
          helper_line="failed ${why:-no reason given}"; return 0 ;;
        *) helper_line='failed bad header'; return 0 ;;
      esac
    fi
    if [ "$n" -eq 2 ]; then
      [[ "$line" =~ ^'#run '([A-Za-z0-9-]+)' '([0-9]+)$ ]] || { helper_line='failed bad record'; return 0; }
      id=${BASH_REMATCH[1]} up=${BASH_REMATCH[2]}; continue
    fi
    if [ "$end" -eq 1 ]; then helper_line='failed bad record after the end line'; return 0; fi
    case "$line" in
      '#pw-v1 root-read-end') end=1 ;;
      "@dir "/*) hdirs["${line#@dir }"]=1 ;;
      "@empty "[0-9]*" /"*) rest=${line#@empty }; hempty["${rest#* }"]=${rest%% *} ;;
      /*) hents["$line"]=1 ;;
      *) helper_line='failed bad record'; return 0 ;;
    esac
  done <<<"$content"
  if [ -z "$content" ]; then helper_line='failed bad header'
  elif [ "$end" -eq 0 ]; then helper_line='failed the result is incomplete'
  elif helper_current "$id" "$up"; then helper_line="ok $helper_age"
  fi
  return 0
}
# helper_resolves <path on disk>: 0 = the helper result vouches for it (non-empty: it stays a candidate;
# still the same empty folder the helper saw: skipped); 1 = nobody can tell, keep "@unreadable".
# A change of the folder content changes its ctime, which its owner cannot set back; another folder mounted
# or moved there has another device or inode. No clock is compared.
helper_resolves() {
  local p=$1 e dir now
  e=${p#"$root"}
  dir=${e%/*}
  case "$dir" in /opt|/srv|/var/www|/var/opt) ;; *) return 1 ;; esac
  [[ "$helper_line" == 'ok '* ]] && [ -n "${hdirs[$dir]:-}" ] || return 1
  [ -z "${hents[$e]:-}" ] || return 0
  [ -n "${hempty[$e]:-}" ] || return 1
  now=$(stat -c '%d:%i:%.9Z' -- "$p" 2>/dev/null) || return 1
  [ "$now" = "${hempty[$e]}" ] || return 1
  skip["$e"]=1
}
# containerd creates /opt/containerd itself (mode 711, root, no package owns it) with the empty folders
# bin and lib: its "opt" plugin runs programs only from there. The zabbix user can enter it (x) but not
# list it. It is NOT reported as unreadable when it has the plain layout: root-owned, mode 711, the folders
# bin and lib, and no other subfolder (link count 4; a file system without link counts shows 1). Anything
# else (other mode, owner or a third folder) stays "@unreadable". A file put into bin or lib cannot be seen
# without the root helper: add /opt to the helper (docs/INSTALL.md, "Root helper") to cover that too.
# With the helper switched on this exception does not apply: only the helper result counts.
containerd_plugin_dir() {
  local d=$1 st
  [ "${d#"$root"}" = /opt/containerd ] && [ ! -L "$d" ] && [ -d "$d/bin" ] && [ -d "$d/lib" ] || return 1
  st=$(stat -c '%u %a %h' -- "$d" 2>/dev/null) || return 1
  case "$st" in
    "0 711 4"|"0 711 1") return 0 ;;
  esac
  # the test has no root (and its owner could always read the folder): PW_ROOT_NOOWNER=1 lets it use owner root and mode 311
  if [ "${PW_ROOT_NOOWNER:-}" = 1 ]; then case "${st#* }" in "711 4"|"711 1"|"311 4"|"311 1") return 0 ;; esac; fi
  return 1
}
add() {
  local p rc=0 line
  ls -A -- "$1" >/dev/null 2>"$errf" || {
    case "$(cat "$errf")" in *": Permission denied") note_unread "$1"; return 0 ;; esac
    echo "cannot read $1" >&2; exit 1
  }
  find "$@" -print0 >"$tmp" 2>"$errf" || rc=$?
  # The lines are read also when find ends with 0: busybox find does that when "! -empty" cannot open a folder.
  while IFS= read -r line; do
    if pw_denied_path "$line"; then
      p=$REPLY
      if [ -n "$helper_line" ]; then
        helper_resolves "$p" || note_unread "$p"
      elif containerd_plugin_dir "$p"; then
        skip["${p#"$root"}"]=1   # containerd's own empty plugin folder: nothing to scan
      else
        note_unread "$p"
      fi
    elif [ "$rc" -ne 0 ]; then
      echo "find failed ($1): $line" >&2; exit 1
    fi
  done <"$errf"
  if [ "$rc" -ne 0 ] && { [ "$rc" -ne 1 ] || [ ! -s "$errf" ]; }; then echo "find failed ($1)" >&2; exit 1; fi
  while IFS= read -r -d '' p; do cand+=("${p#"$root"}"); done <"$tmp"
}
helper_load
for d in /opt /srv /var/www /var/opt; do
  # a symlinked folder is not followed by find: it is "not scanned", never empty
  if [ -L "$root$d" ]; then note_unread "$root$d"
  elif [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 ! -name lost+found \( ! -type d -o ! -empty \); fi
done
for d in /usr/local/bin /usr/local/sbin; do
  if [ -L "$root$d" ]; then note_unread "$root$d"
  elif [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 \( -type f -o -type l \); fi
done
for d in /usr/local/lib /usr/local/share; do
  if [ -L "$root$d" ]; then note_unread "$root$d"
  elif [ -d "$root$d" ]; then add "$root$d" -mindepth 1 -maxdepth 1 -type d ! -empty; fi
done
# The header, then the state of the root helper (when it is switched on).
print_header() {
  printf '#pw-v1 unmanaged-files\n'
  [ -z "$helper_line" ] || printf '@root-helper %s\n' "$helper_line"
}
# The "@unreadable" lines of the host (sanitised, at most 200, sorted), printed after the header.
print_unread() {
  local u n=0
  [ "${#unread[@]}" -gt 0 ] || return 0
  while IFS= read -r u; do
    n=$((n + 1))
    if [ "$n" -gt "$MAX" ]; then printf '@truncated unreadable %s\n' "$MAX"; break; fi
    printf '@unreadable %s\n' "${u//[^A-Za-z0-9._+\/@-]/_}"
  done < <(printf '%s\n' "${unread[@]}" | sort -u)
}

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
  PW_FIND_ERR=$errf pw_find_programs "$left" "$r" >"$tmp" || rc=$?
  case $rc in 124 | 143) rtrunc=1 ;; esac   # busybox timeout ends with 143
  # A folder of another user that this user cannot open is not scanned: report it as "@unreadable", so a
  # confirmed program in it is unknown (not gone) and its findings stay open. Other errors are ignored.
  while IFS= read -r p; do
    if pw_denied_path "$p"; then note_unread "$REPLY"; fi
  done <"$errf"
  while IFS= read -r -d '' p; do
    p=${p#"$root"}
    if [ -z "${risky[$p]:-}" ]; then risky["$p"]=1; cand+=("$p"); fi
  done <"$tmp"
}
# The root discovery file (see the header): sets disc_ok=1 and fills extra (paths), preclass and disc_cut.
declare -A extra=() preclass=()
nextra=0   # counted apart: old bash (4.2) rejects an empty array under set -u
disc_ok=0 disc_cut=
discover_load() {
  local f=${PW_DISCOVER_FILE:-/var/lib/patchsight/discover.txt} line hdr=0 c p
  [ -f "$f" ] && [ -r "$f" ] && [ -n "$(find "$f" -mmin -4320 2>/dev/null)" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$hdr" -eq 0 ]; then [ "$line" = '#pw-v1 discover' ] || return 0; hdr=1; continue; fi
    case "$line" in
      "@class "*) c=${line#@class }; p=${c#* }; c=${c%% *}; case "$p" in /*) preclass["$p"]=$c ;; esac ;;
      "@unreadable /"*) note_unread "$root${line#@unreadable }" ;;   # a folder root could not open (NFS root_squash)
      "@truncated "*) disc_cut=${line#@truncated }; disc_cut=${disc_cut%% *} ;;
      /*) if [ -z "${extra[$line]:-}" ]; then extra["$line"]=1; nextra=$((nextra + 1)); fi ;;
    esac
  done <"$f"
  [ "$hdr" -eq 1 ] && disc_ok=1
  return 0
}
HOMEDIR=/home   # written without the trailing slash on purpose (public export leak scan)
discover_load
if [ "$disc_ok" -eq 1 ]; then
  if [ "$nextra" -gt 0 ]; then
    for p in "${!extra[@]}"; do
      # a path the unprivileged scan lists too is not added twice
      if [ -z "${risky[$p]:-}" ]; then cand+=("$p"); fi
    done
  fi
  homes=()
else
  homes=("$root$HOMEDIR"/* "$root/root")
fi
for d in ${homes[@]+"${homes[@]}"} "$root/tmp" "$root/var/tmp" "$root/dev/shm"; do rscan "$d"; done
if [ "${#cand[@]}" -eq 0 ]; then
  # nothing to list is not "nothing there" when a search was cut
  print_header
  if [ "$rtrunc" -eq 1 ] || [ "$disc_cut" = time ]; then printf '@truncated time 0\n'
  elif [ -n "$disc_cut" ]; then printf '@truncated cap 0\n'; fi
  print_unread
  exit 0
fi

# Which of the paths does a package own? On a dpkg host one dpkg-query -S call; on an Arch Linux host one
# `pacman -Qo` call (an owned path reads "<path> is owned by <package> <version>", exit 1 = some not
# owned); on an Alpine host one pass over /lib/apk/db/installed; on an RPM host one pass over the file list of `rpm -qa`. Failing to read the package database fails
# the run.
declare -A owned=()
mark_owned() {
  if command -v dpkg-query >/dev/null 2>&1; then
    local rc=0 out line q esc=()
    # dpkg-query -S reads a path with * ? [ as a glob pattern; a backslash makes each one literal
    for q in "$@"; do
      q=${q//\\/\\\\}; q=${q//\*/\\*}; q=${q//\?/\\?}; q=${q//\[/\\[}
      esc+=("$q")
    done
    out=$(dpkg-query -S -- "${esc[@]}" 2>/dev/null) || rc=$?
    # exit 0 = all owned, 1 = some not found (normal), else a real error.
    [ "$rc" -le 1 ] || { echo "dpkg-query -S failed ($rc)" >&2; exit 1; }
    while IFS= read -r line; do
      case "$line" in *": /"*) owned["${line#*: }"]=1 ;; esac
    done <<<"$out"
  elif command -v rpm >/dev/null 2>&1; then
    # One pass over the file list of the database: one "rpm -qf" per path can pass the item timeout. A path is
    # owned when a package lists it. In the system folders a package can list a path through another name of
    # the folder (merged /usr: /usr/sbin is a link): the same folder (-ef) and the same name count too.
    local out w l
    out=$(rpm -qa --queryformat '[%{FILENAMES}\n]' 2>/dev/null | awk '
      BEGIN { sys = "^/(usr/)?(s?bin|lib(64)?)/" }
      FNR == NR { want[$0] = 1; if ($0 ~ sys) { b = $0; sub(/.*\//, "", b); byname[b] = byname[b] $0 "\001" }; next }
      $0 in want { print; next }
      $0 ~ sys {
        b = $0; sub(/.*\//, "", b)
        if (b in byname) { n = split(byname[b], w, "\001"); for (i = 1; i < n; i++) print w[i] "\001" $0 }
      }
    ' <(printf '%s\n' "$@") -) || { echo "rpm database not readable" >&2; exit 1; }
    while IFS=$'\001' read -r w l; do
      [ -n "$w" ] || continue
      if [ -z "$l" ] || [ "${l%/*}" -ef "${w%/*}" ]; then owned["$w"]=1; fi
    done <<<"$out"
  elif command -v pacman >/dev/null 2>&1; then
    local rc=0 out line
    out=$(pacman -Qo -- "$@" 2>/dev/null) || rc=$?
    [ "$rc" -le 1 ] || { echo "pacman -Qo failed ($rc)" >&2; exit 1; }
    while IFS= read -r line; do
      case "$line" in /*" is owned by "*) owned["${line%% is owned by *}"]=1 ;; esac
    done <<<"$out"
  elif [ -e "${PW_APK_DB:-/lib/apk/db/installed}" ]; then
    # Alpine Linux: one pass over the apk database (stanzas of "F:<dir>" and "R:<file>" lines; the
    # paths have no leading slash). A directory entry owns the directory and its parents, a file entry
    # the file. apk is never started. Needs no root: the database is readable for every user.
    local out line
    out=$(awk '
      FNR == NR { want[$0] = 1; next }
      /^F:/ {
        dir = substr($0, 3); d = dir
        while (d != "") {
          if (("/" d) in want) print "/" d
          if (match(d, /\/[^\/]*$/)) d = substr(d, 1, RSTART - 1); else d = ""
        }
        next
      }
      /^R:/ {
        f = (dir == "") ? substr($0, 3) : dir "/" substr($0, 3)
        if (("/" f) in want) print "/" f
      }
      /^$/ { dir = "" }
    ' <(printf '%s\n' "$@") "${PW_APK_DB:-/lib/apk/db/installed}" 2>/dev/null) || { echo "apk database not readable" >&2; exit 1; }
    while IFS= read -r line; do [ -z "$line" ] || owned["$line"]=1; done <<<"$out"
  else
    echo "neither dpkg-query, rpm, pacman nor the apk database found" >&2
    exit 1
  fi
}
mark_owned "${cand[@]}"

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
# A list over its cap is NOT cut: its entries are merged into their folders (an application root) until
# it fits. A folder stands for everything below it, so the coverage stays complete (a false alarm is better
# than a missed program). prefix sets REPLY to the first K parts of a path.
prefix() {
  local IFS=/ c k=$2
  read -ra c <<<"${1#/}"
  if [ "${#c[@]}" -le "$k" ]; then REPLY=$1; else REPLY="/${c[*]:0:k}"; fi
}
# collapse <cap> <path>...: fills "merged" with the paths, merged until at most <cap> remain; sets
# mcut=1 only when even the top folders are too many (the first <cap> are kept).
collapse() {
  local cap=$1 k p maxc=0
  local -a c uniq
  local -A seen
  shift
  merged=("$@"); mcut=0
  [ "${#merged[@]}" -gt "$cap" ] || return 0
  for p in "$@"; do IFS=/ read -ra c <<<"${p#/}"; [ "${#c[@]}" -le "$maxc" ] || maxc=${#c[@]}; done
  for ((k = maxc - 1; k >= 1; k--)); do
    seen=(); uniq=()
    for p in "$@"; do
      prefix "$p" "$k"
      [ -z "${seen[$REPLY]:-}" ] || continue
      seen["$REPLY"]=1; uniq+=("$REPLY")
    done
    merged=("${uniq[@]}")
    [ "${#merged[@]}" -gt "$cap" ] || return 0
  done
  mcut=1
  merged=("${merged[@]:0:cap}")
}
declare -a plain=() risk=() more=()
declare -A emitted=()
for p in "${cand[@]}"; do
  [ -z "${owned[$p]:-}" ] || continue
  [ -z "${skip[$p]:-}" ] || continue
  [ -z "${emitted[$p]:-}" ] || continue
  emitted["$p"]=1
  case "$p" in /usr/local/lib/patchsight|/usr/local/lib/patchsight/*) continue ;; esac
  # newline/tab/odd bytes in a file name must not break the line format
  q=${p//[^A-Za-z0-9._+\/@-]/_}
  if [ -n "${risky[$p]:-}" ]; then risk+=("$q"); elif [ -n "${extra[$p]:-}" ]; then more+=("$q"); else plain+=("$q"); fi
done
# A path found by the root discovery below a folder that is listed anyway adds nothing.
if [ "${#more[@]}" -gt 0 ] && [ "${#plain[@]}" -gt 0 ]; then
  keep=()
  for p in "${more[@]}"; do
    under=0
    for q in "${plain[@]}"; do case "$p" in "$q"/*) under=1; break ;; esac; done
    [ "$under" -eq 1 ] || keep+=("$p")
  done
  more=(${keep[@]+"${keep[@]}"})
fi
print_header
reason=
total=0
listed=()
for g in plain:"$MAX" risk:"$RMAX" more:"$RMAX"; do
  # a copy by name, not "declare -n": that needs bash 4.3
  case "${g%%:*}" in
    plain) grp=(${plain[@]+"${plain[@]}"}) ;;
    risk) grp=(${risk[@]+"${risk[@]}"}) ;;
    more) grp=(${more[@]+"${more[@]}"}) ;;
  esac
  if [ "${#grp[@]}" -gt 0 ]; then
    collapse "${g##*:}" "${grp[@]}"
    printf '%s\n' "${merged[@]}"
    listed+=("${merged[@]}")
    total=$((total + ${#merged[@]}))
    [ "$mcut" -eq 0 ] || reason=cap
  fi
done
if [ "$rtrunc" -eq 1 ] && [ -z "$reason" ]; then reason=time; fi
if [ "$disc_cut" = cap ] && [ -z "$reason" ]; then reason=cap; fi
if [ "$disc_cut" = time ] && [ -z "$reason" ]; then reason=time; fi
# Classes of the listed paths (see pw-classify.sh): what the root discovery knows, else a look at the path now.
# The look has its own budget; a path not reached stays without a class (unknown).
ct0=$SECONDS
nclass=0
for p in ${listed[@]+"${listed[@]}"}; do
  [ "$nclass" -lt "$MAX" ] || break
  cls=${preclass[$p]:-}
  if [ -z "$cls" ] && [ $((SECONDS - ct0)) -lt 8 ]; then pw_class "$p" "$root$p"; cls=$REPLY; fi
  if [ -n "$cls" ]; then printf '@class %s %s\n' "$cls" "$p"; nclass=$((nclass + 1)); fi
done
if [ -n "$reason" ]; then printf '@truncated %s %s\n' "$reason" "$total"; fi
print_unread
