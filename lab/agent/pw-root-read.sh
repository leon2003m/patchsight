#!/bin/bash
# pw-root-read.sh  -- optional root helper of the PatchSight agent (off by default)
#
# The Zabbix agent runs as the user zabbix. It cannot open some directories (root-only /opt/containerd,
# a mode-700 application directory). This script lets pw-unmanaged-files.sh look inside them. It runs
# as root through ONE sudoers rule (lab/agent/patchsight-root-read.sudoers, or the .sudo-rs.sudoers file
# on hosts with sudo-rs) that allows this exact path
# and no arguments. See docs/INSTALL.md, "Root helper".
#
# What it does, and nothing else:
#   - It takes no argument and reads no environment value: the list of directories comes only from the
#     root-owned file /etc/patchsight/root-read.paths (one absolute directory per line, "#" starts a
#     comment). The file and its folder must belong to root and must not be writable by group or others,
#     else the script stops. A relative path, a ".." part, a symlink or a character outside
#     A-Z a-z 0-9 . _ + / @ - stops it too.
#   - For each directory it lists the entries directly below it that are not an empty directory
#     (find -mindepth 1 -maxdepth 1, no -exec, no -delete). It never reads file content.
#   - It writes only to standard output. It creates no file, changes no file and starts no other program
#     than find and stat.
#   - Limits: at most 50 directories, 2000 entries in total, 45 seconds in total. When a limit is hit,
#     or anything fails, it prints nothing but an error text on standard error and exits non-zero:
#     a partial list is never printed.
# Output (only when all is well; a configured directory that does not exist is skipped):
#   #pw-v1 root-read
#   @dir <directory>      the directory was listed completely
#   <path>                an entry below it that is not an empty directory
# A directory with an entry whose name has an odd character gets no "@dir" line: the caller then keeps
# the path as "not scanned".
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
unset BASH_ENV ENV IFS CDPATH
[ "$#" -eq 0 ] || { echo "pw-root-read: no arguments allowed" >&2; exit 2; }
# As root the list is always the fixed file: no environment value may move it (defence in depth;
# sudo resets the environment). Only the test, which runs without root, sets PW_ROOT_READ_CONF.
conf=/etc/patchsight/root-read.paths
if [ "$(id -u)" -ne 0 ]; then conf=${PW_ROOT_READ_CONF:-$conf}; fi
# The test sets PW_ROOT_READ_NOOWNER=1 (it has no root); sudo never passes it (env_reset).
owner_ok() {   # file or folder: owned by root, no write for group or others
  local o m
  if [ "${PW_ROOT_READ_NOOWNER:-}" = 1 ] && [ "$(id -u)" -ne 0 ]; then o=0; else o=$(stat -c %u -- "$1"); fi
  m=$(stat -c %a -- "$1")
  [ "$o" = 0 ] && [ $(( 8#$m & 8#022 )) -eq 0 ]
}
if [ ! -f "$conf" ] || [ -L "$conf" ]; then echo "pw-root-read: $conf missing" >&2; exit 1; fi
if ! owner_ok "$conf" || ! owner_ok "$(dirname -- "$conf")"; then
  echo "pw-root-read: $conf or its folder is not root-owned or is writable" >&2; exit 1
fi

out='#pw-v1 root-read'$'\n'
dirs=0 total=0
re='^/[A-Za-z0-9._+/@-]{1,254}$'
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  [[ "$line" =~ $re ]] || { echo "pw-root-read: bad path in the list" >&2; exit 1; }
  case "$line" in */|*/../*|*/..|*/./*|*/.) echo "pw-root-read: bad path in the list" >&2; exit 1 ;; esac
  if [ ! -d "$line" ] || [ -L "$line" ]; then continue; fi   # a missing directory is not an error
  dirs=$((dirs + 1))
  [ "$dirs" -le 50 ] || { echo "pw-root-read: more than 50 directories" >&2; exit 1; }
  [ "$SECONDS" -lt 45 ] || { echo "pw-root-read: time limit" >&2; exit 1; }
  odd=0
  entries=
  # The command substitution fails (and set -e stops the script) when find fails or times out.
  list=$(timeout 15 find -P "$line" -mindepth 1 -maxdepth 1 \( ! -type d -o ! -empty \) -print0 | tr '\0' '\n')
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    total=$((total + 1))
    [ "$total" -le 2000 ] || { echo "pw-root-read: more than 2000 entries" >&2; exit 1; }
    if [[ "$e" =~ ^/[A-Za-z0-9._+/@-]{1,254}$ ]] && [ "${e#"$line"/}" != "$e" ]; then entries+="$e"$'\n'; else odd=1; fi
  done <<<"$list"
  if [ "$odd" -eq 0 ]; then out+="@dir $line"$'\n'"$entries"; fi
done <"$conf"
printf '%s' "$out"
