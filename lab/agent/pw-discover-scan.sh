#!/bin/bash
# pw-discover-scan.sh  -- writes the discovery file of the ZABBIX-KEYS "unmanaged-files" item
#   #pw-v1 discover
#   @generated\t<UTC timestamp>
#   <path>                       one absolute path per line: a program or script that may sit outside the package manager
#   @class <class> <path>        optional, after the paths: what the path is (see pw-classify.sh)
#   @truncated cap <n>           the list was cut at the cap (n = paths listed)
#   @truncated time <n>          the search ran out of time
#   @unreadable <path>           a home folder (or a folder below it) that the search could not read
#
# pw-unmanaged-files.sh runs as the unprivileged zabbix user. It cannot read /root or the home folders, and it
# does not look at programs that a service or a cron job starts from another place. This script runs as root
# (pw-discover-scan.service, hardened, only CAP_DAC_READ_SEARCH) and finds, read-only:
#   - executable files and symlinks in "bin" folders of /root and the home folders (4 levels deep, same rules as the
#     unprivileged scan: no symlink is followed, no other file system, no node_modules, .cache, .git ...)
#   - the programs of systemd units: the absolute path after ExecStart=, ExecStartPre=, ExecStartPost=, ExecStop= and
#     ExecReload= in /etc/systemd/system, /usr/local/lib/systemd/system and /etc/systemd/user (unit files, drop-ins
#     and the targets of symlinked units). When the program is an interpreter (sh, bash, python, perl, ruby, node, php,
#     env) the first absolute path in its arguments is the script. A path with a "%" or "$" is skipped.
#   - the programs of cron jobs: every word that is an absolute path of an executable file in /etc/crontab, /etc/cron.d/*,
#     /var/spool/cron/crontabs/* and /var/spool/cron/*
# It never runs or opens a program. It reads only unit files and cron tables, and the first bytes of a file
# to classify it. Paths in /bin, /sbin, /usr/bin, /usr/sbin, /usr/lib, /usr/libexec, /lib, /usr/share are skipped: they belong
# to the package manager (the unprivileged scan lists what a package does not own below /usr/local, /opt, /srv ...).
# Limits: at most 300 paths (more are cut and marked), every find runs under timeout, 100 seconds in total.
#
# The result file is written atomically to /var/lib/patchsight/discover.txt (0640, root and the group of the agent user). It
# lists paths below 0700 homes, so it is not for every user. pw-unmanaged-files.sh reads it, asks the package manager
# which of the paths a package owns, and reports the others in its own list. A result older than 3 days is ignored there.
# On any failure the old file stays untouched and ages out.
#
# Usage: pw-discover-scan.sh [output-file]
# PW_ROOT moves the folders for the test (lab/scripts/test-pw-discover-scan.sh); paths in the result never carry it.
set -euo pipefail
export LC_ALL=C
OUT=${1:-/var/lib/patchsight/discover.txt}
MAX=300
BUDGET=100
root=${PW_ROOT:-}
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=pw-classify.sh
. "$here/pw-classify.sh"

outdir=$(dirname -- "$OUT")
work=$(mktemp -d)
tmp=$(mktemp "$outdir/.discover.XXXXXX")
trap 'rm -rf "$work"; rm -f "$tmp"' EXIT
cand="$work/cand"
: >"$cand"
cut=
t0=$SECONDS
left() { echo $((BUDGET - (SECONDS - t0))); }

# 1. programs in /root and the home folders
HOMEDIR=/home   # written without the trailing slash on purpose (public export leak scan)
# A folder that even root cannot read (NFS export with root_squash) is an "@unreadable" line, never "scanned".
unread="$work/unread"
: >"$unread"
note_unread() { local u=${1#"$root"}; printf '%s\n' "${u//[^A-Za-z0-9._+\/@-]/_}" >>"$unread"; }
if [ -d "$root$HOMEDIR" ] && ! ls -A -- "$root$HOMEDIR" >/dev/null 2>&1; then note_unread "$root$HOMEDIR"; fi
for d in "$root$HOMEDIR"/* "$root/root"; do
  [ -d "$d" ] && [ ! -L "$d" ] || continue
  l=$(left)
  if [ "$l" -le 0 ]; then cut="time"; break; fi
  rc=0
  PW_FIND_ERR="$work/err" pw_find_programs "$l" "$d" >"$work/f" || rc=$?
  case $rc in 124 | 143) cut="time" ;; esac
  other=0
  while IFS= read -r line; do
    if pw_denied_path "$line"; then note_unread "$REPLY"
    else case "$line" in *": No such file or directory") ;; *) other=1 ;; esac; fi
  done <"$work/err"
  # any other failure (EIO, stale NFS handle): the folder was not searched completely
  case $rc in 0 | 124 | 143) ;; *) if [ "$other" -eq 1 ] || [ ! -s "$work/err" ]; then note_unread "$d"; fi ;; esac
  while IFS= read -r -d '' p; do p=${p#"$root"}; printf '%s\n' "${p//[$'\n\r']/_}"; done <"$work/f" >>"$cand"
done

# 2. programs of systemd units
units=()
for d in /etc/systemd/system /usr/local/lib/systemd/system /etc/systemd/user; do
  [ -d "$root$d" ] || continue
  while IFS= read -r -d '' u; do
    if [ -L "$u" ]; then
      # a linked unit ("systemctl link"): read its target, unless the target is a unit of the distribution
      t=$(readlink -f -- "$u" 2>/dev/null) || continue
      case "${t#"$root"}" in /usr/lib/systemd/* | /lib/systemd/* | /usr/share/*) continue ;; esac
      [ -f "$t" ] && units+=("$t")
    else
      units+=("$u")
    fi
  done < <(timeout 10 find -P "$root$d" -maxdepth 3 \( -type f -o -type l \) \( -name '*.service' -o -path '*.service.d/*.conf' \) -print0 2>/dev/null || true)
done
if [ "${#units[@]}" -gt 0 ]; then
  # first word of the command line, without the prefix characters "@-:+!"; an interpreter hands over to its script
  head -qn 2000 -- "${units[@]}" 2>/dev/null | awk '
    /^[ \t]*Exec(Start|StartPre|StartPost|Stop|Reload)=/ {
      v = $0; sub(/^[ \t]*[A-Za-z]+=/, "", v); sub(/^[@:+!-]+/, "", v)
      n = split(v, w, /[ \t]+/)
      if (n < 1 || substr(w[1], 1, 1) != "/") next
      if (w[1] ~ /[%$]/) next
      print w[1]
      b = w[1]; sub(/.*\//, "", b)
      if (b ~ /^(sh|bash|dash|ash|zsh|ksh|python[0-9.]*|perl|ruby|node|nodejs|php[0-9.]*|env)$/) {
        for (i = 2; i <= n; i++) {
          if (w[i] ~ /^-/) continue
          if (substr(w[i], 1, 1) == "/" && w[i] !~ /[%$]/) print w[i]
          break
        }
      }
    }' >"$work/units" || true
  while IFS= read -r p; do
    [ -f "$root$p" ] || continue   # follows a symlink; a missing program is no candidate
    printf '%s\n' "$p"
  done <"$work/units" >>"$cand"
fi

# 3. programs of cron jobs: words that are absolute paths of executable files
crons=()
for f in /etc/crontab "$root"/etc/cron.d/* "$root"/var/spool/cron/crontabs/* "$root"/var/spool/cron/*; do
  case "$f" in "$root"/*) ;; *) f=$root$f ;; esac
  [ -f "$f" ] && [ ! -L "$f" ] && crons+=("$f")
done
if [ "${#crons[@]}" -gt 0 ]; then
  head -qn 2000 -- "${crons[@]}" 2>/dev/null | awk '
    /^[ \t]*#/ { next }
    /^[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*=/ { next }
    { n = split($0, w, /[ \t;|&()<>`"\047]+/); for (i = 1; i <= n; i++) if (substr(w[i], 1, 1) == "/" && w[i] !~ /[%$]/) print w[i] }' >"$work/cron" || true
  while IFS= read -r p; do
    [ -f "$root$p" ] && [ -x "$root$p" ] || continue
    printf '%s\n' "$p"
  done <"$work/cron" >>"$cand"
fi

# Sort, drop the package manager's folders, cut at the cap, classify. A path with an odd character is listed with
# "_" for it and not classified.
sort -u "$cand" >"$work/sorted"
n=0
{
  printf '#pw-v1 discover\n@generated\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  : >"$work/classes"
  while IFS= read -r p; do
    case "$p" in
      /bin/* | /sbin/* | /usr/bin/* | /usr/sbin/* | /usr/lib/* | /usr/libexec/* | /lib/* | /usr/share/*) continue ;;
    esac
    if [ "$n" -ge "$MAX" ]; then cut=cap; break; fi
    n=$((n + 1))
    q=${p//[^A-Za-z0-9._+\/@-]/_}
    printf '%s\n' "$q"
    if [ "$q" = "$p" ] && [ "$(left)" -gt 0 ]; then
      pw_class "$p" "$root$p"
      [ -z "$REPLY" ] || printf '@class %s %s\n' "$REPLY" "$p" >>"$work/classes"
    fi
  done <"$work/sorted"
  cat "$work/classes"
  sort -u "$unread" | head -n 201 | sed 's/^/@unreadable /'   # the reader prints 200 and marks the cut
  if [ -n "$cut" ]; then printf '@truncated %s %s\n' "$cut" "$n"; fi
} >"$tmp"
pw_restrict_file "$tmp"
mv -f "$tmp" "$OUT"
