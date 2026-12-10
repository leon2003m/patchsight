#!/bin/bash
# Self-test of lab/agent/pw-root-read.sh (the optional root helper) without root:
#   bash lab/scripts/test-pw-root-read.sh
# The helper normally insists on root-owned files. The test sets PW_ROOT_READ_NOOWNER=1 (the helper honours it
# only for a user who is not root) and PW_ROOT_READ_CONF to a file in a temporary folder.
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-root-read.sh
d=$(mktemp -d)
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: rc=$rc out='$out' err='$err'"; fail=1; }
run() { rc=0; out=$(env PW_ROOT_READ_NOOWNER=1 PW_ROOT_READ_CONF="$d/etc/root-read.paths" bash "$script" "$@" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
mkdir -p "$d/etc" "$d/opt/app" "$d/opt/emptyd" "$d/opt/odd" "$d/srv"
chmod 755 "$d/etc"
touch "$d/opt/app/f" "$d/opt/file.txt"
ln -s "$d/opt/app" "$d/opt/link"

# 1. listing: non-empty dirs, files and links; an empty directory is left out
printf '# test\n%s\n%s\n/does/not/exist\n' "$d/opt" "$d/srv" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
want=$'#pw-v1 root-read\n@dir '"$d"$'/opt\n'"$d/opt/app"$'\n'"$d/opt/file.txt"$'\n'"$d/opt/link"$'\n@dir '"$d/srv"
if [ "$rc" -eq 0 ] && [ "$(sort <<<"$out" | tr '\n' ' ')" = "$(sort <<<"$want" | tr '\n' ' ')" ]; then ok "lists non-empty entries, skips empty dir and missing dir"; else bad "listing"; fi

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

# 5. missing list
rm -f "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "missing list refused"; else bad "missing list"; fi

# 6. an entry with an odd name: the directory gets no @dir line (the caller keeps its marker)
touch "$d/opt/odd/f" "$d/opt/odd/we ird"
printf '%s\n' "$d/opt/odd" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
if [ "$rc" -eq 0 ] && [ "$out" = '#pw-v1 root-read' ]; then ok "odd entry name: no @dir line"; else bad "odd name"; fi

# 7. more than 2000 entries: no partial output
mkdir "$d/big"
for i in $(seq 1 2001); do : >"$d/big/f$i"; done
printf '%s\n' "$d/big" >"$d/etc/root-read.paths"
chmod 644 "$d/etc/root-read.paths"
run
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then ok "entry cap: error, no partial list"; else bad "entry cap"; fi
exit "$fail"
