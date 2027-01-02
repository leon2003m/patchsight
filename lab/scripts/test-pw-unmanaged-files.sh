#!/bin/bash
# Self-test of lab/agent/pw-unmanaged-files.sh with a fake root (PW_ROOT) and a fake dpkg-query:
#   bash lab/scripts/test-pw-unmanaged-files.sh
# An unreadable entry directly under /opt (root-only /opt/containerd) is listed as a candidate
# (unreadable = non-empty) and reported as "@unreadable <path>"; an unreadable scanned directory
# itself is reported the same way, not clean. The optional root helper (its result file PW_ROOT_RESULT, flag file
# PW_ROOT_HELPER_FLAG) resolves unreadable entries. Needs a non-root user (root reads everything): skipped as root.
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-unmanaged-files.sh
d=$(mktemp -d)
cleanup() { chmod -R u+rwx "$d" 2>/dev/null; rm -rf -- "$d"; }
trap cleanup EXIT
fail=0
bash=$(command -v bash)
if [ "$(id -u)" -eq 0 ]; then echo "SKIP  running as root (permission checks need an unprivileged user)"; exit 0; fi

# fake dpkg-query -S: "owns" /opt/owned-app only (exit 1 = some not found)
mkdir -p "$d/bin"
cat >"$d/bin/dpkg-query" <<'EOT'
#!/bin/sh
shift   # -S
shift   # --
rc=1
for p; do case "$p" in /opt/owned-app|/srv/owned-site|/var/www/owned-html) echo "owner: $p"; rc=0 ;; esac; done
exit "$rc"
EOT
chmod +x "$d/bin/dpkg-query"

run() { rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
reset() { chmod -R u+rwx "$d/root" 2>/dev/null; rm -rf "$d/root"; mkdir -p "$d/root/opt" "$d/root/usr/local/bin"; }
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: rc=$rc out='$out' err='$err'"; fail=1; }

# 1. unreadable entry under /opt is reported, run succeeds, readable entries still handled
reset
mkdir "$d/root/opt/containerd" "$d/root/opt/owned-app" "$d/root/opt/readable" "$d/root/opt/emptydir"
touch "$d/root/opt/owned-app/f" "$d/root/opt/readable/f"
chmod 000 "$d/root/opt/containerd"
run
want=$'#pw-v1 unmanaged-files\n/opt/containerd\n/opt/readable'
if [ "$rc" -eq 0 ] && [ "$(sort <<<"$out" | grep -v '^#' | tr '\n' ' ')" = "/opt/containerd /opt/readable @unreadable /opt/containerd " ] && [ "${out%%$'\n'*}" = '#pw-v1 unmanaged-files' ]; then ok "unreadable /opt/containerd listed and marked @unreadable, owned and empty entries not"; else bad "unreadable entry (want $want)"; fi

# 2. the scanned directory itself unreadable: reported as @unreadable, the run does not fail, not clean
reset
chmod 000 "$d/root/opt"
run
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n@unreadable /opt' ]; then ok "unreadable /opt itself: @unreadable /opt"; else bad "unreadable /opt"; fi
chmod 755 "$d/root/opt"

# 3. unreadable /usr/local/bin: the same
reset
touch "$d/root/usr/local/bin/tool"
chmod 000 "$d/root/usr/local/bin"
run
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n@unreadable /usr/local/bin' ]; then ok "unreadable /usr/local/bin: @unreadable"; else bad "unreadable /usr/local/bin"; fi
chmod 755 "$d/root/usr/local/bin"

# 4. nothing found: header only
reset
run
if [ "$rc" -eq 0 ] && [ "$out" = '#pw-v1 unmanaged-files' ]; then ok "empty host: header only"; else bad "empty host"; fi

# 5. Arch Linux: no dpkg-query, a fake pacman -Qo ("<path> is owned by <package> <version>", exit 1 when a path is unowned).
# The PATH holds only the tools of the script and the fake pacman, so dpkg-query is not found.
mkdir -p "$d/arch-bin"
for t in ls find mktemp rm cat dirname readlink realpath head sort tr sed awk stat; do
  [ -e "$d/arch-bin/$t" ] || ln -s "$(command -v "$t")" "$d/arch-bin/$t"
done
cat >"$d/arch-bin/pacman" <<'EOT'
#!/bin/sh
shift   # -Qo
shift   # --
rc=0
for p; do
  if [ "$p" = /opt/owned-app ]; then echo "$p is owned by owned-app 1.0-1"; else echo "error: No package owns $p" >&2; rc=1; fi
done
exit "$rc"
EOT
chmod +x "$d/arch-bin/pacman"
reset
mkdir "$d/root/opt/owned-app" "$d/root/opt/yay-build"
touch "$d/root/opt/owned-app/f" "$d/root/opt/yay-build/f"
rc=0; out=$(PATH="$d/arch-bin" PW_ROOT="$d/root" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err")
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n/opt/yay-build' ]; then ok "Arch: pacman -Qo decides, the owned entry is not listed"; else bad "Arch pacman -Qo"; fi

# 6. new roots /srv, /var/www, /var/opt: listed when unowned and non-empty; owned, empty and lost+found skipped
reset
mkdir -p "$d/root/srv/site" "$d/root/srv/owned-site" "$d/root/srv/empty" "$d/root/srv/lost+found" \
  "$d/root/var/www/app" "$d/root/var/www/owned-html" "$d/root/var/opt/vendor" "$d/root/var/lib/myapp"
touch "$d/root/srv/site/f" "$d/root/srv/owned-site/f" "$d/root/srv/lost+found/f" "$d/root/var/www/app/f" \
  "$d/root/var/www/owned-html/f" "$d/root/var/opt/vendor/f" "$d/root/var/lib/myapp/f" "$d/root/srv/file.txt"
mkdir -p "$d/root/srv/site/deep"; touch "$d/root/srv/site/deep/g"
run
got=$(grep -v '^#\|^@class' <<<"$out" | sort | tr '\n' ' ')
if [ "$rc" -eq 0 ] && [ "$got" = "/srv/file.txt /srv/site /var/opt/vendor /var/www/app " ]; then ok "/srv, /var/www, /var/opt: top level only, owned/empty/lost+found/var/lib skipped"; else bad "new roots (got '$got')"; fi

# 7. cap: a list over 200 entries is not cut. Its entries are merged into folders until it fits (no marker).
reset
mkdir -p "$d/root/srv" "$d/root/var/www"
for i in $(seq 1 150); do touch "$d/root/srv/f$i"; done
for i in $(seq 1 100); do touch "$d/root/var/www/g$i"; done
run
lines=$(grep -vc '^#' <<<"$out")
if [ "$rc" -eq 0 ] && [ "$lines" -le 200 ] && ! grep -q '^@truncated' <<<"$out" && grep -qx '/var/www' <<<"$out" && ! grep -q '/var/www/g1' <<<"$out"; then ok "cap: 250 entries merged to $lines, no marker, no coverage lost"; else bad "cap (lines=$lines)"; fi
reset
mkdir -p "$d/root/srv"
for i in $(seq 1 200); do touch "$d/root/srv/f$i"; done
run
if [ "$rc" -eq 0 ] && [ "$(grep -vc '^#' <<<"$out")" -eq 200 ] && ! grep -q '^@truncated' <<<"$out"; then ok "exactly 200 entries: no marker"; else bad "cap boundary"; fi

# 8. /usr/local/lib/patchsight stays excluded
reset
mkdir -p "$d/root/usr/local/lib/patchsight" "$d/root/usr/local/lib/other"
touch "$d/root/usr/local/lib/patchsight/f" "$d/root/usr/local/lib/other/f"
run
if [ "$rc" -eq 0 ] && [ "$(grep -v '^#' <<<"$out")" = "/usr/local/lib/other" ]; then ok "/usr/local/lib/patchsight excluded"; else bad "patchsight exclude"; fi

# 9. odd file names in an unreadable path are sanitised, the marker lines are capped at 200
reset
mkdir "$d/root/opt/sp ace"
chmod 000 "$d/root/opt/sp ace"
run
if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/sp_ace' <<<"$out"; then ok "marker path sanitised"; else bad "marker sanitising"; fi
reset
for i in $(seq 1 205); do mkdir "$d/root/opt/p$i"; chmod 000 "$d/root/opt/p$i"; done
run
if [ "$rc" -eq 0 ] && [ "$(grep -c '^@unreadable ' <<<"$out")" -eq 200 ] && grep -qx '@truncated unreadable 200' <<<"$out" && ! grep -q '^@truncated cap' <<<"$out"; then ok "200 markers at most, then @truncated unreadable 200"; else bad "marker cap"; fi
chmod -R u+rwx "$d/root"

# 9b. many programs in a home folder (a Docker host with projects): 300 executables, merged into folders, within the cap of 100
reset
mkdir -p "$d/root/home/u"
for a in $(seq 1 30); do mkdir -p "$d/root/home/u/proj$a/bin"; for i in $(seq 1 10); do : >"$d/root/home/u/proj$a/bin/t$i"; chmod +x "$d/root/home/u/proj$a/bin/t$i"; done; done
run
lines=$(grep -vc '^#' <<<"$out")
if [ "$rc" -eq 0 ] && [ "$lines" -le 100 ] && [ "$lines" -ge 1 ] && ! grep -q '^@truncated' <<<"$out" && grep -qx '/home/u/proj1/bin' <<<"$out"; then ok "300 home executables: $lines folder entries, no marker"; else bad "home merge (lines=$lines)"; fi
# 150 projects: one level up is still over 100, so the entries go up to /home/u (never lost)
reset
mkdir -p "$d/root/home/u"
for a in $(seq 1 150); do mkdir -p "$d/root/home/u/p$a"; : >"$d/root/home/u/p$a/t"; chmod +x "$d/root/home/u/p$a/t"; done
run
if [ "$rc" -eq 0 ] && [ "$(grep -v '^#' <<<"$out")" = "/home/u" ]; then ok "150 programs in 150 folders: merged to /home/u, no marker"; else bad "home merge deep (out=$out)"; fi

# 9d. a home folder (or a folder below it) that the agent user cannot open is reported as @unreadable: a confirmed
# program in it is unknown, never gone. The readable folder still lists its program.
reset
mkdir -p "$d/root/home/u/bin" "$d/root/home/u/other/bin" "$d/root/home/u/priv/bin" "$d/root/tmp"
: >"$d/root/home/u/bin/seen"; chmod +x "$d/root/home/u/bin/seen"
: >"$d/root/home/u/other/bin/hidden"; chmod +x "$d/root/home/u/other/bin/hidden"
: >"$d/root/home/u/priv/bin/hidden2"; chmod +x "$d/root/home/u/priv/bin/hidden2"
chmod 000 "$d/root/home/u/other" "$d/root/home/u/priv"
run
if [ "$rc" -eq 0 ] && grep -qx '/home/u/bin/seen' <<<"$out" && grep -qx '@unreadable /home/u/other' <<<"$out" && grep -qx '@unreadable /home/u/priv' <<<"$out"; then ok "unreadable home folders: @unreadable, readable program still listed"; else bad "unreadable home folder"; fi
chmod -R u+rwx "$d/root"

# 9c. /opt/containerd with the plain layout of containerd (x-only mode, folders bin and lib; the test uses 311): not unreadable, not listed.
# Other modes stay unreadable. (PW_ROOT_NOOWNER: the test is no root; the script then accepts any owner.)
reset
mkdir -p "$d/root/opt/containerd/bin" "$d/root/opt/containerd/lib" "$d/root/opt/readable"
touch "$d/root/opt/readable/f"
chmod 311 "$d/root/opt/containerd"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_ROOT_NOOWNER=1 "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err")
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n/opt/readable' ]; then ok "/opt/containerd (x-only, bin, lib): no @unreadable, not listed"; else bad "containerd plain layout"; fi
chmod 300 "$d/root/opt/containerd"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_ROOT_NOOWNER=1 "$bash" "$script" 2>"$d/err") || rc=$?
if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/containerd' <<<"$out"; then ok "/opt/containerd with mode 300 stays unreadable"; else bad "containerd mode 300 (out=$out)"; fi
chmod 311 "$d/root/opt/containerd"
mv "$d/root/opt/containerd/lib" "$d/root/opt/containerd/lib2"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_ROOT_NOOWNER=1 "$bash" "$script" 2>"$d/err") || rc=$?
if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/containerd' <<<"$out"; then ok "/opt/containerd without lib stays unreadable"; else bad "containerd no lib (out=$out)"; fi
# without PW_ROOT_NOOWNER and not owned by root the rule does not apply (this user is no root)
mv "$d/root/opt/containerd/lib2" "$d/root/opt/containerd/lib"
run
if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/containerd' <<<"$out"; then ok "/opt/containerd owned by a non-root user stays unreadable"; else bad "containerd owner (out=$out)"; fi
chmod -R u+rwx "$d/root"

# 10. root helper: a fake helper tells what it saw. /opt/containerd is non-empty, /opt/emptyroot is empty.
: >"$d/flag"
reset
mkdir "$d/root/opt/containerd" "$d/root/opt/emptyroot"
chmod 000 "$d/root/opt/containerd" "$d/root/opt/emptyroot"
# ident <folder>: what the helper records for an empty folder
ident() { stat -c '%d:%i:%.9Z' "$1"; }
body() { printf '#pw-v1 root-read\n#run r1 1000\n@dir /opt\n/opt/containerd\n@empty %s /opt/emptyroot\n#pw-v1 root-read-end' "$(ident "$d/root/opt/emptyroot")"; }
mkresult() { printf '%s\n' "$1" >"$d/result"; chmod 640 "$d/result"; }
mkstate() { printf '%s\n' "$1" >"$d/state"; chmod 644 "$d/state"; }
mkup() { echo "$1.50 99.00" >"$d/uptime"; }
good=$(body)
mkresult "$good"; mkstate 'done r1'; mkup 1060
# helperrun <result> <flag> [noowner]
helperrun() { rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_ROOT_RESULT="$1" PW_ROOT_HELPER_FLAG="$2" PW_ROOT_NOOWNER="${3-1}" PW_ROOT_RUN_STATE="$d/state" PW_UPTIME_FILE="$d/uptime" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
# state <name> <regex of the @root-helper line>: the helper does not count, both markers stay
state() {
  if [ "$rc" -eq 0 ] && grep -qxE "@root-helper $2" <<<"$out" && [ "$(grep -c '^@unreadable ' <<<"$out")" -eq 2 ]; then ok "helper $1: state shown, markers stay"; else bad "helper $1"; fi
}
# works <name>: the helper counts
works() {
  if [ "$rc" -eq 0 ] && [ "$(sed -E 's/^(@root-helper ok) [0-9]+$/\1/' <<<"$out")" = $'#pw-v1 unmanaged-files\n@root-helper ok\n/opt/containerd' ]; then ok "helper $1: non-empty entry listed without marker, empty one dropped"; else bad "helper $1"; fi
}
helperrun "$d/result" "$d/flag"
works ok
# the age is uptime since the run started, the clock of the result file does not matter
touch -d '2 days ago' "$d/result"
helperrun "$d/result" "$d/flag"
works "with an old file time"
if grep -qx '@root-helper ok 60' <<<"$out"; then ok "age from the uptime"; else bad "age"; fi
mkup 4700
helperrun "$d/result" "$d/flag"
state stale 'stale 3700'
mkup 1060
helperrun "$d/no-result" "$d/flag"
state missing missing
helperrun "$d/result" "$d/flag" 0
state "file of another owner" 'failed the result is not owned by root'
chmod 660 "$d/result"
helperrun "$d/result" "$d/flag"
state "writable file" 'failed the result is writable by group or others'
chmod 640 "$d/result"
ln -s "$d/result" "$d/link"
helperrun "$d/link" "$d/flag"
state symlink 'failed the result is not a regular file'
# run state: only a result of the last run counts
rm -f "$d/state"
helperrun "$d/result" "$d/flag"
state "no run state (boot)" 'failed no run since the last boot'
mkstate 'done r2'
helperrun "$d/result" "$d/flag"
state "result of an older run (not replaced)" 'failed the result is not from the last run'
mkstate 'failed r2'
helperrun "$d/result" "$d/flag"
state "failed last run" 'failed the last run failed'
mkstate 'running r2 1050 r1'
helperrun "$d/result" "$d/flag"
works "while a new run works"
mkstate 'running r1 1050 r0'
helperrun "$d/result" "$d/flag"
works "published, not yet marked done"
mkstate 'running r2 900 r1'
helperrun "$d/result" "$d/flag"
state "run that did not finish" 'failed the last run did not finish'
mkstate 'running r2 1050 -'
helperrun "$d/result" "$d/flag"
state "running after a failed run" 'failed no finished run yet'
mkstate 'done r1'
# a switch file that exists and cannot be read is a broken helper, never a disabled one
chmod 000 "$d/flag"
helperrun "$d/result" "$d/flag"
state "unreadable switch" 'failed cannot read the switch file'
chmod 644 "$d/flag"
mkdir "$d/locked"; : >"$d/locked/flag"; chmod 000 "$d/locked"
helperrun "$d/result" "$d/locked/flag"
state "switch in a locked folder" 'failed cannot access the switch file'
chmod 755 "$d/locked"
# a result that cannot vouch: path not in it, folder changed after the run, incomplete or odd content
mkresult $'#pw-v1 root-read\n#run r1 1000\n@dir /opt\n#pw-v1 root-read-end'
helperrun "$d/result" "$d/flag"
state "path not in the result" 'ok [0-9]+'
kept() {
  if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/emptyroot' <<<"$out" && ! grep -qx '@unreadable /opt/containerd' <<<"$out"; then ok "helper: $1 stays unreadable"; else bad "$1"; fi
}
# another folder at the same path (moved or mounted there), with whatever change time
mkresult "${good/@empty [0-9]*:/@empty 1:1:}"
helperrun "$d/result" "$d/flag"
kept "another device"
mkresult "$(body)"
chmod 700 "$d/root/opt/emptyroot"; touch "$d/root/opt/emptyroot/new"; chmod 000 "$d/root/opt/emptyroot"
helperrun "$d/result" "$d/flag"
kept "empty folder changed since the run"
chmod 700 "$d/root/opt/emptyroot"; rm "$d/root/opt/emptyroot/new"; chmod 000 "$d/root/opt/emptyroot"
mkresult $'#pw-v1 root-read\n#run r1 1000\n@dir /opt'
helperrun "$d/result" "$d/flag"
state "no end line" 'failed the result is incomplete'
mkresult $'#pw-v1 root-read\n#run r1 1000\n@dir /opt\n#pw-v1 root-read-e'
helperrun "$d/result" "$d/flag"
state "cut end line" 'failed bad record'
mkresult $'#pw-v1 root-read\n@dir /opt\n#pw-v1 root-read-end'
helperrun "$d/result" "$d/flag"
state "no run line" 'failed bad record'
mkresult "$(body)"$'\n/opt/containerd'
helperrun "$d/result" "$d/flag"
state "line after the end" 'failed bad record after the end line'
mkresult $'#pw-v1 root-read-failed\nmore than 2000 entries'
helperrun "$d/result" "$d/flag"
state failed 'failed more than 2000 entries'
mkresult '#pw-v1 root-read-failed'
helperrun "$d/result" "$d/flag"
state "failure without a reason" 'failed no reason given'
mkresult '/opt/containerd'
helperrun "$d/result" "$d/flag"
state "bad header" 'failed bad header'
helperrun "$d/result" "$d/no-such-flag"
if [ "$rc" -eq 0 ] && ! grep -q '^@root-helper' <<<"$out" && [ "$(grep -c '^@unreadable ' <<<"$out")" -eq 2 ]; then ok "helper switched off (no flag file): no state line, the markers stay"; else bad "helper off"; fi
# the state is shown when there is nothing to list, too
reset
helperrun "$d/no-result" "$d/flag"
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n@root-helper missing' ]; then ok "helper state with an empty list"; else bad "helper empty list"; fi
# a symlinked scan folder is not followed: "not scanned", never empty
reset
mkdir -p "$d/root/data/site" "$d/root/var"; touch "$d/root/data/site/f"; ln -s "$d/root/data" "$d/root/var/www"
run
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n@unreadable /var/www' ]; then ok "symlinked /var/www: @unreadable"; else bad "symlinked root"; fi
# 11. dpkg-query -S reads * ? [ as a glob pattern. The script escapes them, so a path with such a
# character is looked up literally. The fake matches its argument as a shell pattern, like dpkg does.
mkdir -p "$d/globbin"
cat >"$d/globbin/dpkg-query" <<'EOT'
#!/bin/bash
shift; shift
rc=1
for p; do for real in '/opt/owned[x]' /opt/ownedx; do case "$real" in $p) echo "owner: $real"; rc=0 ;; esac; done; done
exit "$rc"
EOT
chmod +x "$d/globbin/dpkg-query"
reset
mkdir -p "$d/root/opt/owned[x]" "$d/root/opt/readable"
touch "$d/root/opt/owned[x]/f" "$d/root/opt/readable/f"
rc=0; out=$(PATH="$d/globbin:$PATH" PW_ROOT="$d/root" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err")
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n/opt/readable' ]; then ok "glob characters in a path are looked up literally"; else bad "glob path"; fi
chmod -R u+rwx "$d/root"
# containerd: with the helper switched on and not working, the plain layout does not hide the folder
reset
mkdir -p "$d/root/opt/containerd/bin" "$d/root/opt/containerd/lib"
chmod 311 "$d/root/opt/containerd"
helperrun "$d/no-result" "$d/flag"
if [ "$rc" -eq 0 ] && grep -qx '@unreadable /opt/containerd' <<<"$out"; then ok "helper missing: /opt/containerd stays unreadable"; else bad "containerd with a broken helper"; fi
chmod -R u+rwx "$d/root"

# 12. classes: own script, compose stack, data dir. A class line follows the paths; the paths stay listed.
reset
mkdir -p "$d/root/usr/local/sbin" "$d/root/opt/stack" "$d/root/opt/app" "$d/root/srv/media" "$d/root/srv/webapp" \
  "$d/root/var/www/html" "$d/root/usr/local/share/man/man1" "$d/root/usr/local/share/other"
printf '#!/bin/bash\necho mine\n' >"$d/root/usr/local/bin/mine"
printf '#!/usr/bin/env python3\nprint(1)\n' >"$d/root/usr/local/sbin/pytool"
printf '#!/usr/bin/ruby\n# This file was generated by RubyGems.\n' >"$d/root/usr/local/bin/gemwrap"
printf '#!/usr/bin/python3\n# -*- coding: utf-8 -*-\nimport re\nfrom pip._internal.cli.main import main\nconsole_scripts\n' >"$d/root/usr/local/bin/pipwrap"
printf '#!/usr/bin/env perl\nprint 1;\n' >"$d/root/usr/local/bin/perltool"
printf '\177ELF\0\0binary' >"$d/root/usr/local/bin/blob"
{ printf '#!/bin/sh\n'; head -c 70000 /dev/zero | tr '\0' '#'; } >"$d/root/usr/local/bin/big"
ln -s /opt/app/run "$d/root/usr/local/bin/link"
touch "$d/root/opt/stack/compose.yaml" "$d/root/opt/stack/data" "$d/root/opt/app/run"
chmod +x "$d/root/opt/app/run"
touch "$d/root/srv/media/a.jpg" "$d/root/var/www/html/index.html" "$d/root/usr/local/share/man/man1/x.1" "$d/root/usr/local/share/other/f"
touch "$d/root/srv/webapp/index.php"
run
cls=$(grep '^@class ' <<<"$out" | sort | tr '\n' ';')
want='@class compose-stack /opt/stack;@class data-dir /srv/media;@class data-dir /usr/local/share/man;@class data-dir /var/www/html;@class own-script /usr/local/bin/mine;@class own-script /usr/local/sbin/pytool;'
if [ "$rc" -eq 0 ] && [ "$cls" = "$want" ]; then ok "classes: own script, compose stack, data dir (/srv/media, /var/www/html, man); wrappers, ELF, big file, symlink, php dir, program dir have none"; else bad "classes (got '$cls')"; fi
if grep -qx '/usr/local/bin/mine' <<<"$out" && grep -qx '/srv/webapp' <<<"$out" && grep -qx '/usr/local/share/other' <<<"$out" && grep -qx '/opt/app' <<<"$out"; then ok "classified and unclassified paths stay listed"; else bad "class paths listed"; fi
# /var/www/html is a data dir by content: with a php file it is not
touch "$d/root/var/www/html/x.php"
run
if ! grep -qx '@class data-dir /var/www/html' <<<"$out" && grep -qx '/var/www/html' <<<"$out"; then ok "/var/www/html with a php file is no data dir"; else bad "html with php"; fi

# 13. root discovery file: its paths are added, owned ones dropped, /home and /root are not scanned any more
mkdisc() { # <header> <age-days>
  printf '%s\n@generated\t2026-12-20T00:00:00Z\n/root/tool\n/home/u/bin/x\n/opt/owned-app/bin/y\n/srv/site/deep/z\n/usr/local/bin/mine\n@class own-script /usr/local/bin/mine\n@class own-script /root/tool\n' "$1" >"$d/discover.txt"
  touch -d "$2 days ago" "$d/discover.txt"
}
drun() { rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_DISCOVER_FILE="$d/discover.txt" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
reset
mkdir -p "$d/root/home/u/bin" "$d/root/root" "$d/root/srv/site" "$d/root/opt/owned-app"
touch "$d/root/home/u/bin/seen-by-scan" "$d/root/srv/site/f"; chmod +x "$d/root/home/u/bin/seen-by-scan"
printf '#!/bin/sh\n' >"$d/root/usr/local/bin/mine"
mkdisc '#pw-v1 discover' 0
drun
got=$(grep -v '^#' <<<"$out" | LC_ALL=C sort | tr '\n' ' ')
want='/home/u/bin/x /opt/owned-app/bin/y /root/tool /srv/site /usr/local/bin/mine @class data-dir /srv/site @class own-script /root/tool @class own-script /usr/local/bin/mine '
# /opt/owned-app/bin/y is owned only when the package check says so: the fake owns /opt/owned-app, not its children
if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then ok "discovery: extra paths listed, /home scan skipped, path below a listed folder dropped, classes kept"; else bad "discovery (got '$got')"; fi
mkdisc '#pw-v1 discover' 5
drun
if grep -qx '/home/u/bin/seen-by-scan' <<<"$out" && ! grep -qx '/root/tool' <<<"$out"; then ok "discovery file older than 3 days is ignored, the unprivileged scan runs"; else bad "old discovery (out=$out)"; fi
mkdisc '#pw-v1 other' 0
drun
if grep -qx '/home/u/bin/seen-by-scan' <<<"$out" && ! grep -qx '/root/tool' <<<"$out"; then ok "discovery file with another header is ignored"; else bad "bad header discovery"; fi
rm -f "$d/discover.txt"
drun
if [ "$rc" -eq 0 ] && grep -qx '/home/u/bin/seen-by-scan' <<<"$out"; then ok "no discovery file: nothing changes"; else bad "no discovery file"; fi
# the cut mark of the discovery file reaches the item
mkdisc '#pw-v1 discover' 0
printf '@truncated cap 300\n' >>"$d/discover.txt"
drun
if grep -qx '@truncated cap [0-9]*' <<<"$out"; then ok "discovery cut mark: @truncated cap"; else bad "discovery cut mark (out=$out)"; fi
chmod -R u+rwx "$d/root"
exit "$fail"
