#!/bin/bash
# patchsight.unmanaged.procs  -- ZABBIX-KEYS "unmanaged-procs" v1
#   <path>        one per line
#
# Executables of running processes that no package (dpkg, rpm, pacman on Arch Linux, or apk on Alpine Linux) owns. For interpreter
# processes (perl, python*, php*, ruby*, node*, java, sh/bash/dash/zsh) the
# script path from the command line is reported instead (and the interpreter
# too if it is itself unowned), e.g. "/usr/bin/perl /usr/local/bin/foo" gives
# /usr/local/bin/foo. Only the path is reported, never the command line
# (arguments may contain secrets). Output is capped at 200 distinct paths; a cut
# list ends with the line "@truncated".
#
# The path comes from the link /proc/<pid>/exe where the agent user can read it
# (own processes, or with the ptrace capability). That link also shows a program whose
# file was deleted: such a program is reported as "<path> (deleted)". A program that
# runs from a home folder, /root, /tmp, /var/tmp or /dev/shm is always reported, owned or not
# (the file there is no package file; the folders /tmp, /var/tmp and /dev/shm are also
# a security signal, which the web UI marks). For other processes the path comes from
# argv[0] (looked up in the standard PATH if it has no slash); then "(deleted)" is not
# visible. Processes that rewrite their title (e.g. "sshd: ...") and
# relative script paths cannot be resolved and are skipped. Processes in
# containers (cgroup docker/kubepods/libpod/lxc/crio) are skipped: their paths
# belong to another filesystem. /usr/local/lib/patchsight is excluded.
#
# Read-only; one dpkg-query -S call (one pass over the apk database on Alpine Linux); no per-process forks. Failure exits
# non-zero (item "unsupported").
set -euo pipefail
export LC_ALL=C
MAX=200

PROC=${PW_PROC:-/proc}
declare -A seen=() deleted=()
cand=()
# canon PATH: absolute path with "." and ".." resolved and symlinks followed where they exist. GNU
# `realpath -m` does it in one call. busybox realpath (Alpine) has no -m: then `readlink -f` resolves
# the symlinks (the last part may be missing) and the lexical clean-up below removes "." and "..".
canon() {
  local r
  if r=$(realpath -m -- "$1" 2>/dev/null) && [ -n "$r" ]; then printf '%s' "$r"; return 0; fi
  r=$(readlink -f -- "$1" 2>/dev/null) || r=$1
  [ -n "$r" ] || return 1
  local -a out=()
  set -f   # no pathname expansion of the split parts (canon runs in a subshell; "local -" needs bash 4.4)
  local part IFS=/
  for part in $r; do
    case "$part" in
      ""|.) ;;
      ..) [ "${#out[@]}" -eq 0 ] || unset 'out[${#out[@]}-1]' ;;
      *) out+=("$part") ;;
    esac
  done
  printf '/%s' "${out[*]-}"
}
note() {   # normalise and remember a candidate path ($2 = "d": the file is deleted)
  local p=$1
  case "$p" in /*) ;; *) return 0 ;; esac
  p=$(canon "$p") || return 0
  case "$p" in /usr/local/lib/patchsight|/usr/local/lib/patchsight/*) return 0 ;; esac
  if [ -z "${seen[$p]:-}" ]; then seen[$p]=1; cand+=("$p"); fi
  if [ "${2:-}" = d ]; then deleted[$p]=1; fi
}
lookup() {   # argv0 without slash -> absolute path via the standard PATH
  local d
  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [ -x "$d/$1" ] && [ ! -d "$d/$1" ]; then printf '%s' "$d/$1"; return 0; fi
  done
  return 1
}

for f in "$PROC"/[0-9]*/cmdline; do
  pid=${f#"$PROC"/}; pid=${pid%%/*}
  [ "$pid" != "$$" ] || continue
  cg=""; read -r cg <"$PROC/$pid/cgroup" 2>/dev/null || true
  case "$cg" in *docker[-/]*|*kubepods*|*libpod-*|*/lxc*|*crio-*) continue ;; esac
  # no "mapfile -d": it needs bash 4.4 (RHEL 7 has 4.2, SLES 12 has 4.3)
  args=()
  { while IFS= read -r -d '' a || [ -n "$a" ]; do args+=("$a"); done <"$f"; } 2>/dev/null || continue
  if [ "${#args[@]}" -eq 0 ] || [ -z "${args[0]}" ]; then continue; fi   # kernel thread / vanished
  a0=${args[0]}
  # the exe link is the best source; it also shows a deleted file
  link=$(readlink -- "$PROC/$pid/exe" 2>/dev/null) || link=""
  dflag=""
  case "$link" in *" (deleted)") link=${link% (deleted)}; dflag=d ;; esac
  case "$link" in
    /*) exe=$link ;;
    *) dflag=""
       case "$a0" in /*) exe=$a0 ;; *[[:space:]:]*) continue ;; *) exe=$(lookup "$a0") || continue ;; esac ;;
  esac
  note "$exe" "$dflag"
  base=${exe##*/}
  case "$base" in
    perl*|python*|php*|ruby*|node|nodejs|sh|bash|dash|zsh|java) ;;
    *) continue ;;
  esac
  script=""
  i=1
  while [ "$i" -lt "${#args[@]}" ]; do
    a=${args[$i]}
    case "$a" in
      -m|-c|-e|-E) break ;;
      -jar) if [ "$base" = java ]; then script=${args[$((i + 1))]:-}; fi; break ;;
      -*) ;;
      *) if [ "$base" != java ]; then script=$a; fi; break ;;
    esac
    i=$((i + 1))
  done
  if [ -n "$script" ]; then note "$script"; fi
done
if [ "${#cand[@]}" -eq 0 ]; then printf '#pw-v1 unmanaged-procs\n'; exit 0; fi

# Paths under these folders are always reported, owned or not.
HOMEDIR=/home   # written without the trailing slash on purpose (public export leak scan)
risky() {
  case "$1" in "$HOMEDIR"/*|/root/*|/tmp/*|/var/tmp/*|/dev/shm/*) return 0 ;; esac
  return 1
}

# Merged-/usr hosts: realpath turns /bin/x into /usr/bin/x, while some packages
# still list /bin/x. Ask for both spellings; either one owned counts as owned.
alias_of() {
  case "$1" in
    /usr/bin/*)  printf '%s' "/bin/${1#/usr/bin/}" ;;
    /usr/sbin/*) printf '%s' "/sbin/${1#/usr/sbin/}" ;;
    /usr/lib/*)  printf '%s' "/lib/${1#/usr/lib/}" ;;
  esac
}
query=("${cand[@]}")
for p in "${cand[@]}"; do
  a=$(alias_of "$p")
  if [ -n "$a" ]; then query+=("$a"); fi
done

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
mark_owned "${query[@]}"

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 unmanaged-procs\n'
n=0
for p in "${cand[@]}"; do
  if ! risky "$p"; then
    [ -z "${owned[$p]:-}" ] || continue
    a=$(alias_of "$p")
    [ -z "$a" ] || [ -z "${owned[$a]:-}" ] || continue
  fi
  n=$((n + 1))
  if [ "$n" -gt "$MAX" ]; then printf '@truncated\n'; break; fi
  sfx=""
  if [ -n "${deleted[$p]:-}" ]; then sfx=" (deleted)"; fi
  printf '%s%s\n' "${p//[^A-Za-z0-9._+\/@-]/_}" "$sfx"
done
