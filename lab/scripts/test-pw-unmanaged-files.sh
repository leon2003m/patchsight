#!/bin/bash
# Self-test of lab/agent/pw-unmanaged-files.sh with a fake root (PW_ROOT) and a fake dpkg-query:
#   bash lab/scripts/test-pw-unmanaged-files.sh
# An unreadable entry directly under /opt (root-only /opt/containerd) is listed as a candidate
# (unreadable = non-empty) and reported as "@unreadable <path>"; an unreadable scanned directory
# itself is reported the same way, not clean. The optional root helper (PW_ROOT_HELPER, flag file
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
for t in ls find mktemp rm cat dirname readlink realpath head sort tr sed awk; do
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

# 10. root helper: a fake helper tells what it saw. /opt/containerd is non-empty, /opt/emptyroot is empty,
# /opt/other is under a directory the helper did not list.
cat >"$d/helper-ok" <<'EOT'
#!/bin/sh
printf '#pw-v1 root-read\n@dir /opt\n/opt/containerd\n'
EOT
cat >"$d/helper-bad" <<'EOT'
#!/bin/sh
echo "boom" >&2
exit 1
EOT
chmod +x "$d/helper-ok" "$d/helper-bad"
: >"$d/flag"
reset
mkdir "$d/root/opt/containerd" "$d/root/opt/emptyroot"
chmod 000 "$d/root/opt/containerd" "$d/root/opt/emptyroot"
helperrun() { rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/root" PW_ROOT_HELPER="$1" PW_ROOT_HELPER_FLAG="$2" "$bash" "$script" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
helperrun "$d/helper-ok" "$d/flag"
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n/opt/containerd' ]; then ok "helper: non-empty entry listed without marker, empty one dropped"; else bad "helper ok"; fi
helperrun "$d/helper-bad" "$d/flag"
if [ "$rc" -eq 0 ] && [ "$(grep -c '^@unreadable ' <<<"$out")" -eq 2 ]; then ok "helper fails: the markers stay"; else bad "helper failing"; fi
helperrun "$d/helper-ok" "$d/no-such-flag"
if [ "$rc" -eq 0 ] && [ "$(grep -c '^@unreadable ' <<<"$out")" -eq 2 ]; then ok "helper switched off (no flag file): the markers stay"; else bad "helper off"; fi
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
