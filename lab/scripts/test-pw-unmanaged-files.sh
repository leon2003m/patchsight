#!/bin/bash
# Self-test of lab/agent/pw-unmanaged-files.sh with a fake root (PW_ROOT) and a fake dpkg-query:
#   bash lab/scripts/test-pw-unmanaged-files.sh
# An unreadable entry directly under /opt (root-only /opt/containerd) is listed as a candidate
# (unreadable = non-empty); an unreadable scanned directory itself still fails the run, without
# a "#pw-v1" header. Needs a non-root user (root reads everything): skipped as root.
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
if [ "$rc" -eq 0 ] && [ "$(sort <<<"$out" | grep -v '^#' | tr '\n' ' ')" = "/opt/containerd /opt/readable " ] && [ "${out%%$'\n'*}" = '#pw-v1 unmanaged-files' ]; then ok "unreadable /opt/containerd listed, owned and empty entries not"; else bad "unreadable entry (want $want)"; fi

# 2. the scanned directory itself unreadable: fails, no header
reset
chmod 000 "$d/root/opt"
run
if [ "$rc" -ne 0 ] && ! grep -q '#pw-v1' <<<"$out" && [ -n "$err" ]; then ok "unreadable /opt itself fails the run: $err"; else bad "unreadable /opt"; fi
chmod 755 "$d/root/opt"

# 3. unreadable /usr/local/bin fails too
reset
touch "$d/root/usr/local/bin/tool"
chmod 000 "$d/root/usr/local/bin"
run
if [ "$rc" -ne 0 ] && ! grep -q '#pw-v1' <<<"$out"; then ok "unreadable /usr/local/bin fails the run"; else bad "unreadable /usr/local/bin"; fi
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
got=$(grep -v '^#' <<<"$out" | sort | tr '\n' ' ')
if [ "$rc" -eq 0 ] && [ "$got" = "/srv/file.txt /srv/site /var/opt/vendor /var/www/app " ]; then ok "/srv, /var/www, /var/opt: top level only, owned/empty/lost+found/var/lib skipped"; else bad "new roots (got '$got')"; fi

# 7. cap: 200 entries in total over several roots, then "@truncated"
reset
mkdir -p "$d/root/srv" "$d/root/var/www"
for i in $(seq 1 150); do touch "$d/root/srv/f$i"; done
for i in $(seq 1 100); do touch "$d/root/var/www/g$i"; done
run
lines=$(grep -vc '^#' <<<"$out")
if [ "$rc" -eq 0 ] && [ "$lines" -eq 201 ] && [ "$(tail -n1 <<<"$out")" = '@truncated' ]; then ok "cap: 200 entries plus @truncated"; else bad "cap (lines=$lines)"; fi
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
exit "$fail"
