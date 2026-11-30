#!/bin/bash
# patchsight.unmanaged.procs  -- ZABBIX-KEYS "unmanaged-procs" v1
#   <path>        one per line
#
# Executables of running processes that no dpkg package owns. For interpreter
# processes (perl, python*, php*, ruby*, node*, java, sh/bash/dash/zsh) the
# script path from the command line is reported instead (and the interpreter
# too if it is itself unowned), e.g. "/usr/bin/perl /usr/local/bin/foo" gives
# /usr/local/bin/foo. Only the path is reported, never the command line
# (arguments may contain secrets). Output is capped at 200 distinct paths; a cut
# list ends with the line "@truncated".
#
# As the unprivileged zabbix user /proc/<pid>/exe is only readable for own
# processes, so the path comes from argv[0] (looked up in the standard PATH if
# it has no slash). Processes that rewrite their title (e.g. "sshd: ...") and
# relative script paths cannot be resolved and are skipped. Processes in
# containers (cgroup docker/kubepods/libpod/lxc/crio) are skipped: their paths
# belong to another filesystem. /usr/local/lib/patchsight is excluded.
#
# Read-only; one dpkg-query -S call; no per-process forks. Failure exits
# non-zero (item "unsupported").
set -euo pipefail
export LC_ALL=C
MAX=200

declare -A seen=()
cand=()
note() {   # normalise and remember a candidate path
  local p=$1
  case "$p" in /*) ;; *) return 0 ;; esac
  p=$(realpath -m -- "$p" 2>/dev/null) || return 0
  case "$p" in /usr/local/lib/patchsight|/usr/local/lib/patchsight/*) return 0 ;; esac
  case "$p" in /usr/local/lib/patchwarden|/usr/local/lib/patchwarden/*) return 0 ;; esac # legacy name, remove after migration
  if [ -z "${seen[$p]:-}" ]; then seen[$p]=1; cand+=("$p"); fi
}
lookup() {   # argv0 without slash -> absolute path via the standard PATH
  local d
  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    if [ -x "$d/$1" ] && [ ! -d "$d/$1" ]; then printf '%s' "$d/$1"; return 0; fi
  done
  return 1
}

for f in /proc/[0-9]*/cmdline; do
  pid=${f#/proc/}; pid=${pid%%/*}
  [ "$pid" != "$$" ] || continue
  cg=""; read -r cg <"/proc/$pid/cgroup" 2>/dev/null || true
  case "$cg" in *docker[-/]*|*kubepods*|*libpod-*|*/lxc*|*crio-*) continue ;; esac
  args=(); mapfile -d '' -t args <"$f" 2>/dev/null || continue
  if [ "${#args[@]}" -eq 0 ] || [ -z "${args[0]}" ]; then continue; fi   # kernel thread / vanished
  a0=${args[0]}
  case "$a0" in /*) exe=$a0 ;; *[[:space:]:]*) continue ;; *) exe=$(lookup "$a0") || continue ;; esac
  note "$exe"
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

rc=0
out=$(dpkg-query -S -- "${query[@]}" 2>/dev/null) || rc=$?
[ "$rc" -le 1 ] || { echo "dpkg-query -S failed ($rc)" >&2; exit 1; }
declare -A owned=()
while IFS= read -r line; do
  case "$line" in *": /"*) owned["${line#*: }"]=1 ;; esac
done <<<"$out"

# The header comes after the last call that can fail: a failed run never
# delivers a header with a partial list.
printf '#pw-v1 unmanaged-procs\n'
n=0
for p in "${cand[@]}"; do
  [ -z "${owned[$p]:-}" ] || continue
  a=$(alias_of "$p")
  [ -z "$a" ] || [ -z "${owned[$a]:-}" ] || continue
  n=$((n + 1))
  if [ "$n" -gt "$MAX" ]; then printf '@truncated\n'; break; fi
  printf '%s\n' "${p//[^A-Za-z0-9._+\/@-]/_}"
done
