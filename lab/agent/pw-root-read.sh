#!/bin/bash
# pw-root-read.sh  -- optional root helper of the PatchSight agent (off by default)
#
# The Zabbix agent runs as the user zabbix. It cannot open some directories (root-only /opt/containerd,
# a mode-700 application directory). This script runs as root from pw-root-read.service (started by
# pw-root-read.timer, every 15 minutes) and writes what is in them to a file that pw-unmanaged-files.sh
# reads. There is no sudo rule: the agent may run with NoNewPrivileges. See docs/INSTALL.md, "Root helper".
#
# What it does, and nothing else:
#   - It takes one optional argument, "begin" (see "Run state"), and reads no environment value: the list of
#     directories comes only from the root-owned file /etc/patchsight/root-read.paths (one absolute directory per
#     line, "#" starts a comment). The file and its folder must belong to root and must not be writable by group or
#     others, else the script stops. A relative path, a ".." part or a character outside A-Z a-z 0-9 . _ + / @ -
#     stops it too. A directory that is a symlink, or is reached through one, is not listed (the agent then keeps
#     it as "not scanned"). The same holds for a directory below a folder that a user other than root can change
#     (every folder above it must be root-owned and not writable by group or others; a sticky folder like /tmp
#     is fine when the entry below it is root-owned).
#   - For each directory it lists the entries directly below it that are not an empty directory
#     (find -mindepth 1 -maxdepth 1, no -exec, no -delete). It never reads file content.
#   - It writes one file only, /var/lib/patchsight/root-read.txt (root and the group zabbix, mode 0640),
#     to a temporary file first and then renamed over the old one. The file is given to the group only when it
#     is the dedicated agent group: the primary group of the user zabbix, named zabbix, with no other account in
#     it and no other group with the same id. The folder of the result must have no ACL. Else the script fails.
#   - Limits: at most 50 directories, 2000 entries in total, about 60 seconds in total (the limit is checked before each folder, and one folder may take 15 seconds). When a limit is hit,
#     or anything fails, the result is replaced by the failure marker "#pw-v1 root-read-failed" and the
#     reason. The script then exits non-zero.
# Run state: /run/patchsight-root-read/state (one line, written by rename) tells the reader if the result is from
# the last run. The old result is not deleted, so that the agent has a result while a new run works. Instead
# "begin" (ExecStartPre of the service, outside its sandbox) writes "running <run> <uptime> <last good run|->",
# and the run ends with "done <run>" or "failed <run>". The reader trusts a result only when its run id fits this
# line: a run that could not write, was killed or could not even start leaves no old success behind. /run is empty
# after a boot, and times are the uptime in seconds, so a change of the clock does not matter.
# Result file (a configured directory that does not exist is skipped):
#   #pw-v1 root-read
#   #run <run> <uptime>   the id of the run and the uptime when it started
#   @dir <directory>      the directory was listed completely
#   <path>                an entry below it that is not an empty directory
#   @empty <dev>:<inode>:<ctime> <path>
#                         an empty directory below it. The reader trusts the line only while the folder still has
#                         the same device, inode and change time (its owner cannot set the change time back). A
#                         folder changed less than 2 seconds before the run starts gets no line (racy timestamp).
#   #pw-v1 root-read-end  always the last line: without it the file is not complete
# A directory with an entry whose name has an odd character gets no "@dir" line: the caller then keeps
# the path as "not scanned".
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
unset BASH_ENV ENV IFS CDPATH
mode=${1:-}
[ "$#" -eq 0 ] || { [ "$#" -eq 1 ] && [ "$mode" = begin ]; } || { echo "pw-root-read: only the argument begin is allowed" >&2; exit 2; }
# As root the list and the result are always the fixed files: no environment value may move them. Without
# root (the test) the list can be moved with PW_ROOT_READ_CONF, and the result goes to standard output or,
# with PW_ROOT_READ_OUT, to that file (the run state then only with PW_ROOT_READ_STATE).
conf=/etc/patchsight/root-read.paths
result=/var/lib/patchsight/root-read.txt
state=/run/patchsight-root-read/state
uptime_file=/proc/uptime
getent=getent
ls='ls'
if [ "$(id -u)" -ne 0 ]; then
  conf=${PW_ROOT_READ_CONF:-$conf}; result=${PW_ROOT_READ_OUT:-}; state=${PW_ROOT_READ_STATE:-}
  uptime_file=${PW_UPTIME_FILE:-$uptime_file}; getent=${PW_ROOT_READ_GETENT:-getent}; ls=${PW_ROOT_READ_LS:-ls}
fi
IFS=' ' read -r up _ <"$uptime_file"
up=${up%.*}
run=
start=$(printf '%(%s)T' -1)
[ "$(id -u)" -eq 0 ] || start=${PW_ROOT_READ_START:-$start}   # the test moves the start time

tmp=
# agent_gid: print the id of the dedicated agent group, fail when the user zabbix has none.
agent_gid() {
  local gid name members
  IFS=: read -r _ _ _ gid _ < <($getent passwd zabbix) || return 1
  IFS=: read -r name _ _ members < <($getent group "$gid") || return 1
  [ "$name" = zabbix ] || return 1
  case "$members" in ''|zabbix) ;; *) return 1 ;; esac
  # no other group record may share the id, and no other account may have it as its primary group
  $getent group | awk -F: -v g="$gid" '$3 == g && $1 != "zabbix" { bad = 1 } END { exit bad }' || return 1
  $getent passwd | awk -F: -v g="$gid" '$4 == g && $1 != "zabbix" { bad = 1 } END { exit bad }' || return 1
  printf '%s' "$gid"
}
# write_result <text> <need group: 0|1>: atomic, root and the agent group only. A success result must get the
# group (else the agent cannot read it: an error). A failure marker stays root-only without it.
write_result() {
  local g
  tmp=$(mktemp "$(dirname -- "$result")/.root-read.XXXXXX") || return 1
  printf '%s' "$1" >"$tmp" || return 1
  if g=$(agent_gid) && chgrp -- "$g" "$tmp" 2>/dev/null; then
    chmod 0640 -- "$tmp" || return 1
  elif [ "$2" -eq 1 ]; then
    return 1
  fi
  mv -f -- "$tmp" "$result" || return 1
  tmp=
}
# write_state <line>: atomic, readable by everybody (it holds only run ids and the uptime).
write_state() {
  [ -n "$state" ] || return 0
  local t
  (umask 022 && mkdir -p -- "$(dirname -- "$state")") || return 1
  t=$(mktemp "$state.XXXXXX") || return 1
  { printf '%s\n' "$1" >"$t" && chmod 0644 -- "$t" && mv -f -- "$t" "$state"; } || { rm -f -- "$t"; return 1; }
}
# read_state: kind and run id of the state line ("" when there is none).
read_state() {
  skind='' srun=''
  if [ -n "$state" ] && [ -f "$state" ]; then IFS=' ' read -r skind srun _ <"$state" || :; fi
}
# begin: a new run. The last good result stays usable while it works, but only when the last run ended well.
begin() {
  local prev=-
  read_state
  [ "$skind" != 'done' ] || prev=$srun
  read -r run </proc/sys/kernel/random/uuid
  write_state "running $run $up $prev"
}
if [ "$mode" = begin ]; then begin; exit 0; fi
reason=
die() { reason=$1; echo "pw-root-read: $1" >&2; exit 1; }
finish() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ] && [ -n "$result" ]; then
    write_state "failed $run" || :
    [ -z "$tmp" ] || rm -f -- "$tmp"
    # a marker that cannot be written (full disk) must not keep the old result
    write_result "#pw-v1 root-read-failed"$'\n'"${reason:-a command failed with exit status $rc}"$'\n' 0 || rm -f -- "$result"
  fi
  [ -z "$tmp" ] || rm -f -- "$tmp"
  exit "$rc"
}
trap finish EXIT
trap 'reason="stopped by a signal"; exit 143' TERM INT
# The service has run "begin" before; a run by hand does it here.
read_state
if [ "$skind" = running ]; then run=$srun; else begin; fi
[ -n "$run" ] || read -r run </proc/sys/kernel/random/uuid
# Temporary files that a killed run left behind (this run is the only one: the service is a oneshot).
if [ -n "$result" ]; then rm -f -- "$(dirname -- "$result")"/.root-read.?????? 2>/dev/null || :; fi
if [ -n "$state" ]; then rm -f -- "$state".?????? 2>/dev/null || :; fi

# The test sets PW_ROOT_READ_NOOWNER=1 (it has no root); it never counts for root.
root_owned() {
  local o
  if [ "${PW_ROOT_READ_NOOWNER:-}" = 1 ] && [ "$(id -u)" -ne 0 ]; then return 0; fi
  o=$(stat -c %u -- "$1") && [ "$o" = 0 ]
}
owner_ok() {   # file or folder: owned by root, no write for group or others
  local m
  m=$(stat -c %a -- "$1") && root_owned "$1" && [ $(( 8#$m & 8#022 )) -eq 0 ]
}
if [ ! -f "$conf" ] || [ -L "$conf" ]; then die "$conf missing"; fi
if ! owner_ok "$conf" || ! owner_ok "$(dirname -- "$conf")"; then
  die "$conf or its folder is not root-owned or is writable"
fi
if [ -n "$result" ]; then
  # an ACL (also a default one, which a new file inherits) would let other accounts read the result
  acl=$($ls -ld -- "$(dirname -- "$result")") || die "cannot check the result folder"
  case "${acl%% *}" in *+) die "the result folder has an ACL: remove it with setfacl -b -k" ;; esac
  agent_gid >/dev/null || die "the user zabbix has no dedicated group (primary group zabbix without other accounts)"
fi

# fixed_path <path>: no other user than root can swap a part of it for a symlink, so a check of the path still
# holds at its use: every folder above is root-owned and not writable by group or others (in a sticky folder such
# as /tmp the entry below it must be root-owned instead).
fixed_path() {
  local p=$1 up m
  while [ "$p" != / ]; do
    up=${p%/*}; up=${up:-/}
    if ! owner_ok "$up"; then
      m=$(stat -c %a -- "$up") || return 1
      [ $((8#$m & 8#1000)) -ne 0 ] && root_owned "$up" && root_owned "$p" || return 1
    fi
    p=$up
  done
}

out='#pw-v1 root-read'$'\n'"#run $run $up"$'\n'
dirs=0 total=0
re='^/[A-Za-z0-9._+/@-]{1,254}$'
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in ''|'#'*) continue ;; esac
  [[ "$line" =~ $re ]] || die "bad path in the list"
  case "$line" in */|*/../*|*/..|*/./*|*/.) die "bad path in the list" ;; esac
  # A missing directory is not an error. A symlink, or a path through one, is never listed: the listing as root
  # must not be redirected, and the agent keeps the path as "not scanned".
  # The path is resolved once; find gets that path, and fixed_path keeps it from changing in between.
  real=$(readlink -f -- "$line") || continue
  if [ ! -d "$real" ] || [ "$real" != "$line" ]; then continue; fi
  if ! fixed_path "$real"; then echo "pw-root-read: skipped $real: a folder above it is not root-owned or is writable" >&2; continue; fi
  dirs=$((dirs + 1))
  [ "$dirs" -le 50 ] || die "more than 50 directories"
  [ "$SECONDS" -lt 45 ] || die "time limit"
  odd=0
  entries=
  # The command substitution fails when find fails or times out. At most 1 MB is kept (the rest is read and
  # dropped, so that find can finish): the memory use stays bounded. A new line inside a name becomes the
  # character \001, which is not allowed in a path, so a name cannot make a second record.
  list=$(timeout 15 find -P "$real" -mindepth 1 -maxdepth 1 \( -type d -empty -printf 'e%D:%i:%C@ %p\0' -o -printf 'n%p\0' \) |
    { rc=0; head -c 1000000 || rc=$?; cat >/dev/null; exit "$rc"; } | tr '\0\n' '\n\001') || die "cannot list $line"
  [ "${#list}" -lt 1000000 ] || die "more than 2000 entries"
  while IFS= read -r e; do
    [ -n "$e" ] || continue
    kind=${e:0:1} e=${e:1}
    mark=
    # find prints the change time with ten decimals, stat (the reader) with nine
    if [ "$kind" = e ]; then
      id=${e%% *} e=${e#* }; mark="@empty ${id%?} "
      # A folder changed in the last two seconds before the run may change again within the same clock tick of
      # the file system (a "racy timestamp"): it gets no claim, so the agent keeps it as "not scanned".
      ct=${id##*:}; ct=${ct%%.*}
      if ! [[ "$ct" =~ ^[0-9]+$ ]] || [ "$ct" -ge $((start - 2)) ]; then continue; fi
    fi
    total=$((total + 1))
    [ "$total" -le 2000 ] || die "more than 2000 entries"
    if [[ "$e" =~ ^/[A-Za-z0-9._+/@-]{1,254}$ ]] && [ "${e#"$line"/}" != "$e" ]; then entries+="$mark$e"$'\n'; else odd=1; fi
  done <<<"$list"
  if [ "$odd" -eq 0 ]; then out+="@dir $line"$'\n'"$entries"; fi
done <"$conf"
out+='#pw-v1 root-read-end'$'\n'
if [ -z "$result" ]; then printf '%s' "$out"; exit 0; fi
write_result "$out" 1 || die "cannot write $result"
write_state "done $run" || die "cannot write $state"
