#!/bin/bash
# Self-test of lab/agent/pw-root-read.sh (the optional root helper) without root:
#   bash lab/scripts/test-pw-root-read.sh
# The helper normally insists on root-owned files. The test sets PW_ROOT_READ_NOOWNER=1 (the helper honours it
# only for a user who is not root) and PW_ROOT_READ_CONF to a file in a temporary folder. A fake getent
# (PW_ROOT_READ_GETENT) stands for the agent account. As root the script ignores these, so the test is skipped:
# it would write the real result file of this host.
set -uo pipefail
umask 022   # the helper refuses group-writable folders
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-root-read.sh
if [ "$(id -u)" -eq 0 ]; then echo "SKIP  running as root (the script would use the real files of this host)"; exit 0; fi
d=$(mktemp -d)
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: rc=$rc out='$out' err='$err'"; fail=1; }
# fake getent: the user zabbix with a group of its own (our gid, so that chgrp works without root).
# FAKE_GROUP / FAKE_MEMBERS / FAKE_EXTRA make the group a shared one. FAKE_SLEEP delays the answer.
cat >"$d/getent" <<'EOT'
#!/bin/sh
[ -z "${FAKE_SLEEP:-}" ] || sleep "$FAKE_SLEEP"
gid=$(id -g)
case "$1 ${2:-}" in
  "passwd zabbix") echo "zabbix:x:998:$gid::/:/usr/sbin/nologin" ;;
  "group "*) echo "${FAKE_GROUP:-zabbix}:x:$gid:${FAKE_MEMBERS:-}"; [ -z "${FAKE_ALIAS:-}" ] || [ -n "${2:-}" ] || echo "$FAKE_ALIAS:x:$gid:alice" ;;
  "passwd ") echo "zabbix:x:998:$gid::/:/usr/sbin/nologin"; [ -z "${FAKE_EXTRA:-}" ] || echo "$FAKE_EXTRA:x:1001:$gid::/:/bin/sh" ;;
esac
EOT
chmod +x "$d/getent"
export PW_ROOT_READ_GETENT="$d/getent"
# norm: drop the run id and the identity of empty folders
norm() { sed -E 's/^#run .*/#run/; s/^@empty [0-9]+:[0-9]+:[0-9.]+ /@empty /'; }
# START is the start time of the run (epoch seconds). The default is in the future, so that the folders of this test,
# made a moment ago, count as old enough for an @empty claim.
run() { rc=0; out=$(env PW_ROOT_READ_START="${START:-$(( $(date +%s) + 100 ))}" PW_ROOT_READ_NOOWNER=1 PW_ROOT_READ_CONF="$d/etc/root-read.paths" bash "$script" "$@" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
mkdir -p "$d/etc" "$d/opt/app" "$d/opt/emptyd" "$d/opt/odd" "$d/srv"
chmod 755 "$d/etc"
touch "$d/opt/app/f" "$d/opt/file.txt"
ln -s "$d/opt/app" "$d/opt/link"

# 1. listing: non-empty dirs, files and links; an empty directory is left out
printf '# test\n%s\n%s\n/does/not/exist\n' "$d/opt" "$d/srv" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
want=$'#pw-v1 root-read\n#run\n@dir '"$d"$'/opt\n'"$d/opt/app"$'\n'"$d/opt/file.txt"$'\n'"$d/opt/link"$'\n@empty '"$d/opt/emptyd"$'\n@empty '"$d/opt/odd"$'\n@dir '"$d/srv"$'\n#pw-v1 root-read-end'
if [ "$rc" -eq 0 ] && [ "$(norm <<<"$out" | sort | tr '\n' ' ')" = "$(sort <<<"$want" | tr '\n' ' ')" ]; then ok "lists non-empty entries, marks empty dirs, skips the missing dir, ends with the end line"; else bad "listing"; fi

# an @empty line carries device, inode and change time as stat prints them
if grep -qxF "@empty $(stat -c '%d:%i:%.9Z' "$d/opt/emptyd") $d/opt/emptyd" <<<"$out"; then ok "@empty carries the identity of the folder"; else bad "empty identity"; fi

# a folder that changed in the last 2 seconds before the run start gets no @empty claim (racy timestamp): the agent
# keeps it as "not scanned". Exactly at the margin it is dropped, one second older it is claimed.
ct=$(stat -c %Z "$d/opt/emptyd")
START=$((ct + 2)) run
if [ "$rc" -eq 0 ] && ! grep -qF "$d/opt/emptyd" <<<"$out" && grep -qxF "@dir $d/opt" <<<"$out" && grep -qxF "$d/opt/app" <<<"$out"; then ok "racy empty folder: no claim, the rest is still listed"; else bad "racy empty folder"; fi
START=$((ct + 3)) run
if [ "$rc" -eq 0 ] && grep -qF "@empty $(stat -c '%d:%i:%.9Z' "$d/opt/emptyd") $d/opt/emptyd" <<<"$out"; then ok "empty folder older than the margin: claimed"; else bad "old empty folder"; fi

# 2. an argument is refused
run /etc
if [ "$rc" -eq 2 ] && [ -z "$out" ]; then ok "argument refused"; else bad "argument"; fi

# 3. bad lines in the list stop the run with no output
# shellcheck disable=SC2016  # a literal "$(id)" is the test input
for badline in 'relative/path' '/opt/../etc' '/opt/a b' '/opt/$(id)' '/opt/x;y'; do
  printf '%s\n' "$badline" >"$d/etc/root-read.paths"
  chmod 644 "$d/etc/root-read.paths"
  run
  if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "refused: $badline"; else bad "refused $badline"; fi
done

# 4. the list must not be writable by group or others
printf '%s\n' "$d/opt" >"$d/etc/root-read.paths"
chmod 664 "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "group-writable list refused"; else bad "writable list"; fi
chmod 644 "$d/etc/root-read.paths"
chmod 777 "$d/etc"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "world-writable folder refused"; else bad "writable folder"; fi
chmod 755 "$d/etc"

# 5. the result file: written by rename, mode 0640 for the agent group, time = start of the run; a failure leaves only the marker
printf '%s\n' "$d/opt" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
res="$d/result.txt"
export PW_ROOT_READ_OUT="$res" PW_ROOT_READ_STATE="$d/run/state"
read_state() { IFS=' ' read -r skind srun _ sprev <"$d/run/state"; }
run
m=$(stat -c '%a %g' "$res" 2>/dev/null)
if [ "$rc" -eq 0 ] && [ -z "$out" ] && [ "$(head -1 "$res")" = '#pw-v1 root-read' ] && [ "$(tail -1 "$res")" = '#pw-v1 root-read-end' ] && [ "$m" = "640 $(id -g)" ]; then ok "result file written, readable by the agent group"; else bad "result file (mode $m)"; fi
read_state
first=$(sed -n '2s/^#run \([^ ]*\) .*/\1/p' "$res")
if [ "$skind" = 'done' ] && [ "$srun" = "$first" ] && [ "$(stat -c %a "$d/run/state")" = 644 ]; then ok "run state: done, with the run id of the result"; else bad "run state ($skind $srun $first)"; fi
# "begin" (ExecStartPre) marks a running run and keeps the last good one; the result stays
run begin
read_state
if [ "$rc" -eq 0 ] && [ "$skind" = running ] && [ "$sprev" = "$first" ] && [ "$srun" != "$first" ] && grep -q "^#run $first " "$res"; then ok "begin: running, last good run kept, result untouched"; else bad "begin ($skind $srun $sprev)"; fi
next=$srun
run
read_state
if [ "$rc" -eq 0 ] && [ "$skind" = 'done' ] && [ "$srun" = "$next" ] && grep -q "^#run $next " "$res"; then ok "the run takes the id of begin"; else bad "run id ($skind $srun $next)"; fi
# a shared group (other name, another member, another user's primary group) is never given the file
for bad_group in FAKE_GROUP=users FAKE_MEMBERS=alice FAKE_EXTRA=alice FAKE_ALIAS=shared; do
  export "${bad_group?}"
  run
  m=$(stat -c %a "$res" 2>/dev/null)
  if [ "$rc" -ne 0 ] && [ "$m" = 600 ] && [ "$(head -1 "$res")" = '#pw-v1 root-read-failed' ]; then ok "shared group ($bad_group): failed, root only"; else bad "shared group $bad_group (mode $m)"; fi
  unset "${bad_group%%=*}"
done
# a result folder with an ACL is refused (a default ACL would give other accounts read access)
printf '#!/bin/sh\necho "drwxr-xr-x+ 2 root root 4096 Jan 1 00:00 x"\n' >"$d/ls-acl"
chmod +x "$d/ls-acl"
export PW_ROOT_READ_LS="$d/ls-acl"
run
if [ "$rc" -ne 0 ] && [ "$(head -1 "$res")" = '#pw-v1 root-read-failed' ] && grep -q ACL "$res"; then ok "result folder with an ACL: refused"; else bad "ACL folder"; fi
unset PW_ROOT_READ_LS
# the group cannot be given at publication: a failed run, not a success the agent cannot read
cat >"$d/getent2" <<EOT
#!/bin/sh
# the first lookup works, every later one fails
[ "\$1 \$2" != "passwd zabbix" ] || { [ ! -e "$d/seen" ] || exit 2; : >"$d/seen"; }
exec "$d/getent" "\$@"
EOT
chmod +x "$d/getent2"
PW_ROOT_READ_GETENT="$d/getent2" run
read_state
if [ "$rc" -ne 0 ] && [ "$skind" = failed ] && [ "$(head -1 "$res")" = '#pw-v1 root-read-failed' ]; then ok "no group at publication: failed"; else bad "publication without group ($skind)"; fi
# temporary files that a killed run left behind are removed by the next run
: >"$d/.root-read.AbCdEf"; : >"$d/run/state.AbCdEf"
run
if [ ! -e "$d/.root-read.AbCdEf" ] && [ ! -e "$d/run/state.AbCdEf" ]; then ok "old temporary files removed by the next run"; else bad "old temporary files"; fi
# a broken head must not publish a short list
mkdir -p "$d/badbin"
printf '#!/bin/sh\nexit 1\n' >"$d/badbin/head"
chmod +x "$d/badbin/head"
sed "s|PATH=/usr/bin:/bin|PATH=$d/badbin:/usr/bin:/bin|" "$script" >"$d/nohead.sh"
rc=0; out=$(env PW_ROOT_READ_NOOWNER=1 PW_ROOT_READ_CONF="$d/etc/root-read.paths" bash "$d/nohead.sh" 2>"$d/err") || rc=$?; err=$(cat "$d/err")
if [ "$rc" -ne 0 ] && [ "$(head -1 "$res")" = '#pw-v1 root-read-failed' ]; then ok "failing head: no success"; else bad "failing head"; fi
# the result cannot be replaced (read-only state folder): the run state says failed, so the old success is not used
run
good=$(sed -n '2p' "$res")
mkdir "$d/ro"; cp "$res" "$d/ro/result.txt"; chmod 555 "$d/ro"
PW_ROOT_READ_OUT="$d/ro/result.txt" run
read_state
if [ "$rc" -ne 0 ] && [ "$skind" = failed ] && [ "$(sed -n 2p "$d/ro/result.txt")" = "$good" ]; then ok "read-only result folder: run state failed"; else bad "read-only folder ($skind)"; fi
chmod 755 "$d/ro"
# killed while it works: the run state stays "running", the reader gives up on it after 2 minutes
run
PW_ROOT_READ_NOOWNER=1 PW_ROOT_READ_CONF="$d/etc/root-read.paths" FAKE_SLEEP=5 bash "$script" >/dev/null 2>&1 &
pid=$!
sleep 1
kill -9 "$pid"
wait "$pid" 2>/dev/null
read_state
if [ "$skind" = running ] && [ -e "$res" ]; then ok "killed run: state running, the result is not deleted"; else bad "state after kill ($skind)"; fi
run begin
read_state
if [ "$sprev" = - ]; then ok "after a killed run nothing is kept as good"; else bad "kept after kill ($sprev)"; fi
run
chmod 664 "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ "$(head -1 "$res")" = '#pw-v1 root-read-failed' ] && [ "$(wc -l <"$res")" -eq 2 ] && grep -q 'writable' "$res"; then ok "failure: old result replaced by the marker and reason"; else bad "failure marker"; fi
if [ -z "$(find "$d" -maxdepth 1 -name '.root-read.*')" ]; then ok "no temporary file left"; else bad "temporary file"; fi
unset PW_ROOT_READ_OUT PW_ROOT_READ_STATE
chmod 644 "$d/etc/root-read.paths"

# 6. missing list
rm -f "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "missing list refused"; else bad "missing list"; fi

# 7. an entry with an odd name: the directory gets no @dir line (the caller keeps its marker)
touch "$d/opt/odd/f" "$d/opt/odd/we ird"
printf '%s\n' "$d/opt/odd" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
if [ "$rc" -eq 0 ] && [ "$(norm <<<"$out")" = $'#pw-v1 root-read\n#run\n#pw-v1 root-read-end' ]; then ok "odd entry name: no @dir line"; else bad "odd name"; fi

# a symlinked directory, or one behind a symlink, is never listed
mkdir -p "$d/real/sub"; touch "$d/real/sub/f"; ln -s "$d/real" "$d/via"
printf '%s\n' "$d/via" "$d/via/sub" >"$d/etc/root-read.paths"
run
if [ "$rc" -eq 0 ] && ! grep -q '^@dir' <<<"$out"; then ok "symlinked directories are not listed"; else bad "symlink dir"; fi

# a folder above that others can write lets them swap in a symlink between the check and the use: not listed.
# A sticky folder is fine (the entry below it is root-owned; the test fakes the owner).
mkdir -p "$d/open/sub"; touch "$d/open/sub/f"
printf '%s\n' "$d/open/sub" >"$d/etc/root-read.paths"
for mode in 777 775; do
  chmod "$mode" "$d/open"
  run
  if [ "$rc" -eq 0 ] && ! grep -q '^@dir' <<<"$out"; then ok "below a folder with mode $mode: not listed"; else bad "writable parent $mode"; fi
done
chmod 1777 "$d/open"
run
if [ "$rc" -eq 0 ] && grep -qxF "@dir $d/open/sub" <<<"$out"; then ok "below a sticky folder: listed"; else bad "sticky parent"; fi

# a new line inside a name must not make a second record
mkdir -p "$d/nl"
touch "$d/nl/$(printf 'x\nn_evil')"
printf '%s\n' "$d/nl" >"$d/etc/root-read.paths"
run
if [ "$rc" -eq 0 ] && ! grep -q '^@dir' <<<"$out" && ! grep -q 'evil' <<<"$out"; then ok "new line in a name: no record, no @dir"; else bad "new line in a name"; fi

# 8. more than 2000 entries: no partial output
mkdir "$d/big"
for i in $(seq 1 2001); do : >"$d/big/f$i"; done
printf '%s\n' "$d/big" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "entry cap: error, no partial list"; else bad "entry cap"; fi
exit "$fail"
