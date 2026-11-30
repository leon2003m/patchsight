#!/bin/bash
# Proof that held packages (dpkg "hi") stay in the dpkg inventory (finding: they used to vanish).
#   bash lab/scripts/verify-dpkg-hold.sh
# 1. Offline: a fake dpkg-query prints one package per dpkg state; pw-dpkg.sh must keep every
#    state with files on disk and drop only not-installed and config-files (rc).
# 2. Real: in each lab target the CURRENT lab/agent scripts are docker-cp'ed to a temp dir,
#    `apt-mark hold tar` is set, tar must be listed by pw-dpkg.sh, then the hold is removed
#    again (also on error/Ctrl-C). Nothing is installed in the target.
# Needs docker and the pwlab targets for step 2 (missing targets are reported as SKIP).
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
agent=$here/../agent
fail=0
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }

d=$(mktemp -d)
held=()
# shellcheck disable=SC2329  # called by the EXIT trap
cleanup() {
  for c in "${held[@]}"; do
    docker exec "$c" apt-mark unhold tar >/dev/null 2>&1
    docker exec "$c" rm -rf /tmp/pwhold >/dev/null 2>&1
  done
  rm -rf -- "$d"
}
trap cleanup EXIT

echo "== every dpkg state with files on disk is listed"
mkdir "$d/bin"
cat >"$d/bin/dpkg-query" <<'FAKE'
#!/bin/bash
# stands in for: dpkg-query -W -f='${db:Status-Status}\t${Package}\t...'
while IFS=' ' read -r st name; do
  printf '%s\t%s\t1.0\tamd64\t%s\t1.0\n' "$st" "$name" "$name"
done <<'LIST'
installed p-installed
installed p-held
installed p-deinstall
installed p-purge-want
half-installed p-half-installed
unpacked p-unpacked
half-configured p-half-configured
triggers-awaited p-trig-awaited
triggers-pending p-trig-pending
config-files p-rc
not-installed p-notinstalled
LIST
FAKE
chmod +x "$d/bin/dpkg-query"
out=$(PATH="$d/bin:$PATH" bash "$agent/pw-dpkg.sh")
for p in installed held deinstall purge-want half-installed unpacked half-configured trig-awaited trig-pending; do
  if grep -qP "^p-$p\t" <<<"$out"; then ok "state $p listed"; else bad "state $p missing"; fi
done
for p in rc notinstalled; do
  if grep -qP "^p-$p\t" <<<"$out"; then bad "p-$p must not be listed"; else ok "p-$p (no files on disk) not listed"; fi
done
if [ "$(head -1 <<<"$out")" = '#pw-v1 dpkg' ]; then ok "header"; else bad "header"; fi

echo "== real hold in the lab targets"
for t in pw-debian12 pw-debian13 pw-ubuntu2404; do
  c=pwlab-$t-1
  if ! docker inspect "$c" >/dev/null 2>&1; then echo "SKIP  $c not running"; continue; fi
  docker exec "$c" mkdir -p /tmp/pwhold
  held+=("$c")
  # streamed through stdin: `docker cp` fails on some targets (mkdirat etc/pw-lab)
  for f in pw-dpkg.sh pw-dpkg-origin.sh; do
    docker exec -i "$c" sh -c "cat >/tmp/pwhold/$f && chmod 755 /tmp/pwhold/$f" <"$agent/$f" || { bad "$t copy $f"; continue 2; }
  done
  docker exec "$c" apt-mark hold tar >/dev/null || { bad "$t apt-mark hold"; continue; }
  st=$(docker exec "$c" dpkg-query -W -f='${db:Status-Abbrev}' tar)
  if [ "$st" = "hi " ]; then ok "$t tar is on hold (dpkg status '$st')"; else bad "$t tar status '$st', expected 'hi '"; fi
  if docker exec -u zabbix "$c" bash /tmp/pwhold/pw-dpkg.sh | grep -qP '^tar\t'; then
    ok "$t held tar is listed by pw-dpkg.sh"
  else bad "$t held tar missing from pw-dpkg.sh"; fi
  if docker exec -u zabbix "$c" bash /tmp/pwhold/pw-dpkg-origin.sh >/dev/null 2>&1; then
    ok "$t pw-dpkg-origin.sh runs with a held package"
  else bad "$t pw-dpkg-origin.sh failed"; fi
  docker exec "$c" apt-mark unhold tar >/dev/null
  st=$(docker exec "$c" dpkg-query -W -f='${db:Status-Abbrev}' tar)
  if [ "$st" = "ii " ]; then ok "$t hold removed again (status '$st')"; else bad "$t tar status after unhold '$st'"; fi
  docker exec "$c" rm -rf /tmp/pwhold
done
exit "$fail"
