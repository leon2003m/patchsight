#!/bin/bash
# Self-test of pw-compress.sh (run anywhere with bash, gzip, coreutils):
#   bash lab/scripts/test-pw-compress.sh
# Proves: output round-trips, is deterministic, and a failing or silent script
# makes the wrapper fail with NO value (a plain pipe into gzip would not).
set -euo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cp "$here/../agent/pw-compress.sh" "$d/"
printf '#!/bin/bash\nprintf "#pw-v1 x\\nline\\n"\n' > "$d/pw-ok.sh"
printf '#!/bin/bash\nprintf "#pw-v1 x\\npartial\\n"\nexit 3\n' > "$d/pw-fail.sh"
printf '#!/bin/bash\nexit 0\n' > "$d/pw-empty.sh"
printf '#!/bin/bash\necho "noise on stderr" >&2\nprintf "#pw-v1 x\\nline\\n"\n' > "$d/pw-noise.sh"
chmod +x "$d"/*.sh
fail() { echo "FAIL: $*" >&2; exit 1; }

out=$("$d/pw-compress.sh" pw-ok.sh)
case "$out" in '#pw-gz1 '*) ;; *) fail "no prefix: $out" ;; esac
back=$(printf '%s' "${out#'#pw-gz1 '}" | base64 -d | gzip -dc)
[ "$back" = $'#pw-v1 x\nline' ] || fail "round trip: $back"
[ "$("$d/pw-compress.sh" pw-ok.sh)" = "$out" ] || fail "not deterministic"
case "$out" in *' '*' '*) fail "more than one space" ;; esac

# stderr of a script that succeeded must not end up in the value (Agent 2 merges stderr into it)
n=$("$d/pw-compress.sh" pw-noise.sh 2>&1)
[ "$n" = "$out" ] || fail "stderr noise leaked into the value: $n"
err=$("$d/pw-compress.sh" pw-fail.sh 2>&1 >/dev/null) || true
case "$err" in *partial*|*"exit status 3"*|*"failed"*) ;; *) fail "failure reason missing on stderr: $err" ;; esac
for s in pw-fail.sh pw-empty.sh pw-missing.sh ../pw-ok.sh pw-compress.sh ""; do
  rc=0
  v=$("$d/pw-compress.sh" "$s" 2>/dev/null) || rc=$?
  [ "$rc" -ne 0 ] || fail "'$s' exited 0"
  [ -z "$v" ] || fail "'$s' printed a value: $v"
done
# For contrast: the naive pipe hides the failure behind a valid stream.
naive=$("$d/pw-fail.sh" 2>/dev/null | gzip -n | base64 -w0) || true
[ -n "$naive" ] || fail "contrast case broken"
# lowest priority for the script, and never a failure without (working) renice and ionice
printf '#!/bin/bash\necho "#pw-v1 x"\nnice\nionice -p $$ 2>/dev/null || :\n' > "$d/pw-prio.sh"
chmod +x "$d/pw-prio.sh"
plain() { local v; v=$("$d/pw-compress.sh" "$1"); printf '%s' "${v#'#pw-gz1 '}" | base64 -d | gzip -dc; }
p=$(plain pw-prio.sh)
[ "$(sed -n 2p <<<"$p")" = 19 ] || fail "script does not run at nice 19: $p"
if command -v ionice >/dev/null 2>&1; then [ "$(sed -n 3p <<<"$p")" = "best-effort: prio 7" ] || fail "script does not run at best-effort IO priority 7: $p"; fi
mkdir "$d/bin"
printf '#!/bin/sh\nexit 1\n' > "$d/bin/renice"
cp "$d/bin/renice" "$d/bin/ionice"
chmod +x "$d/bin/renice" "$d/bin/ionice"
[ "$(PATH="$d/bin:$PATH" "$d/pw-compress.sh" pw-ok.sh)" = "$out" ] || fail "failing renice/ionice changed the result"

echo "ok: low priority, round trip, deterministic, failing/silent scripts give exit != 0 and no value"
