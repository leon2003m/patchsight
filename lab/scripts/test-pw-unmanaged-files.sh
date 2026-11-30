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
for p; do [ "$p" = /opt/owned-app ] && { echo "owner: $p"; rc=0; }; done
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
exit "$fail"
