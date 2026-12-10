#!/bin/bash
# Registry login and HTTPS, end to end: the lab registry `registry-auth` (htpasswd/bcrypt + TLS from the
# throwaway lab CA, see gen-secrets.sh) with the REAL PatchSight binary and the REAL trivy.
# Needs the lab up (`make -C lab up`, which starts registry-auth) and the Trivy DB in pwlab_trivy-cache.
#
# A container on pw-debian13 runs registry-auth:5000/vulndemo (image pushed there with docker login by this
# script; the login is removed again). Zabbix delivers it, three throwaway PatchSight containers (same
# image as verify-images.sh: aquasec/trivy + the binary built from this checkout) with
# [images] registries = ["registry-auth:5000"], username, password_file, allow_http = false try to scan it:
#   A  right password, lab CA trusted      -> scanned, CVE findings (vulndemo is alpine 3.12, end of life: shown as
#                                             not covered, reason os-eol, its findings listed)
#   B  wrong password, lab CA trusted      -> scan failed (unauthorized), no findings
#   C  right password, lab CA NOT trusted  -> scan failed (x509), no findings
# The password must appear in no log, no page and no process command line. Not covered: a registry that
# needs a token service other than htpasswd basic auth.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT=$(cd .. && pwd)
TRIVY_IMAGE=aquasec/trivy:0.76.2
T=pwlab-pw-debian13-1
REG=registry-auth:5000
fail=0
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
dock() { docker exec "$T" "$@"; }

[ -s .secrets/registry-pull.password ] && [ -s .secrets/lab-ca/ca.crt ] || { bad "registry secrets missing (scripts/gen-secrets.sh)"; exit 1; }
W=$(mktemp -d)
CS=()
cleanup() {
  for c in "${CS[@]}"; do docker rm -f "$c" >/dev/null 2>&1; done
  dock docker rm -f pw-auth-demo >/dev/null 2>&1
  dock docker rmi "$REG/vulndemo:1.0" >/dev/null 2>&1
  dock docker logout "$REG" >/dev/null 2>&1
  dock rm -rf "/etc/docker/certs.d/$REG" >/dev/null 2>&1
  rm -rf "$W"
}
trap cleanup EXIT

echo "== registry login and https: PatchSight + trivy against registry-auth"
(cd "$ROOT" && CGO_ENABLED=0 go build -mod=vendor -trimpath -o "$W/patchsight" ./cmd/patchsight) \
  && ok "PatchSight built" || { bad "go build failed"; exit 1; }
docker run --rm -v pwlab_trivy-cache:/c:ro --entrypoint test "$TRIVY_IMAGE" -s /c/trivy/db/trivy.db \
  && ok "Trivy DB present" || { bad "Trivy DB missing (scripts/trivy-db-update.sh)"; exit 1; }
[ "$(docker inspect -f '{{.State.Health.Status}}' pwlab-registry-auth-1 2>/dev/null)" = healthy ] \
  && ok "registry-auth is running and healthy" || { bad "registry-auth is not up (make -C lab up)"; exit 1; }

# Put the demo image into registry-auth from pw-debian13 (docker login with the pull account, CA trusted for that registry only).
dock docker image inspect registry:5000/vulndemo:1.0 >/dev/null 2>&1 || dock docker pull -q registry:5000/vulndemo:1.0 >/dev/null 2>&1
dock mkdir -p "/etc/docker/certs.d/$REG"
docker exec -i "$T" sh -c "cat >/etc/docker/certs.d/$REG/ca.crt" <.secrets/lab-ca/ca.crt
docker exec -i "$T" docker login -u pwpull --password-stdin "$REG" <.secrets/registry-pull.password >/dev/null 2>&1 \
  && ok "docker login to $REG with the pull account works (https, lab CA)" || { bad "docker login failed"; exit 1; }
dock docker tag registry:5000/vulndemo:1.0 "$REG/vulndemo:1.0"
dock docker push -q "$REG/vulndemo:1.0" >/dev/null 2>&1 && ok "vulndemo:1.0 pushed to $REG" || { bad "push failed"; exit 1; }
dock docker logout "$REG" >/dev/null 2>&1
dock docker run -d --name pw-auth-demo "$REG/vulndemo:1.0" >/dev/null 2>&1 && ok "container pw-auth-demo runs $REG/vulndemo:1.0 on pw-debian13" || { bad "cannot start pw-auth-demo"; exit 1; }

# Trust bundle: the image's system roots + the lab CA (mounted over the system bundle in scenarios A and B).
docker run --rm --entrypoint cat "$TRIVY_IMAGE" /etc/ssl/certs/ca-certificates.crt >"$W/bundle.crt"
cat .secrets/lab-ca/ca.crt >>"$W/bundle.crt"
install -m 600 .secrets/zabbix.token "$W/zabbix.token"
install -m 600 .secrets/registry-pull.password "$W/pw.right"
printf 'wrong-%s\n' "$(openssl rand -hex 8)" >"$W/pw.wrong"; chmod 600 "$W/pw.wrong"
RIGHT=$(tr -d '\n' <.secrets/registry-pull.password)
WRONG=$(tr -d '\n' <"$W/pw.wrong")

# scenario <name> <password file> <trust lab CA: yes|no>; leaves PAGE, LOGS, and CVEs set
scenario() {
  local n=$1 pwf=$2 ca=$3 d="$W/$1" c="pwlab-pw-regauth-$1" mount=()
  mkdir -p "$d"; cp "$W/zabbix.token" "$d/"; cp "$W/$pwf" "$d/pw.pass"
  [ "$ca" = yes ] && mount=(-v "$W/bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro")
  cat >"$d/config.toml" <<EOF
# Lab only: the throwaway app needs TCP for curl. TCP is refused unless this opt-in is set.
allow_tcp_listen = true
listen = "127.0.0.1:8080"
status_listen = "127.0.0.1:8081"
cookie_secure = false
db_path = "/w/pw.db"
kill_switch_path = "/w/KILL"
[zabbix]
url = "http://zabbix-web:8080/api_jsonrpc.php"
allow_http = true
token_file = "/w/zabbix.token"
poll_interval = "20s"
[trivy]
enabled = true
binary = "/usr/local/bin/trivy"
cache_dir = "/root/.cache/trivy"
[images]
registries = ["$REG"]
username = "pwpull"
password_file = "/w/pw.pass"
allow_http = false
EOF
  cp "$W/patchsight" "$d/patchsight"
  CS+=("$c")
  python3 scripts/bootstrap.py refresh >/dev/null
  docker run -d --rm --name "$c" --network pwlab_pwlab -v "$d:/w" -v pwlab_trivy-cache:/root/.cache "${mount[@]}" \
    --entrypoint /w/patchsight "$TRIVY_IMAGE" -config /w/config.toml >/dev/null \
    || { bad "scenario $n: cannot start PatchSight"; PAGE=""; return 1; }
  PAGE=""
  for _ in $(seq 40); do
    PAGE=$(docker exec "$c" wget -qO- --header 'X-Forwarded-User: lab' --header 'X-Forwarded-Groups: patchsight-viewer' \
             "http://127.0.0.1:8080/hosts/pw-debian13" 2>/dev/null)
    r=$(rowof pw-auth-demo)
    grep -qE '<td>scanned</td>|not covered</span>:|scan failed' <<<"$r" && break
    sleep 10
  done
  LOGS=$(docker logs "$c" 2>&1)
  ROW=$(rowof pw-auth-demo)
  CVES=$(grep -oE '[0-9]+ CVE\(s\) in pw-auth-demo' <<<"$PAGE" | head -1 | cut -d' ' -f1)
  # the password must not be on any process command line while/after trivy ran
  if docker exec "$c" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "' 2>/dev/null | grep -qF -e "$RIGHT" -e "$WRONG"; then
    bad "scenario $n: password found on a process command line"; fi
  docker rm -f "$c" >/dev/null 2>&1
}
rowof() { awk -v n="<tr><td>$1</td>" 'index($0, n) == 1 {p=1} p {print} p && /<\/tr>/ {exit}' <<<"$PAGE"; }
nopw() {   # nopw <scenario>: neither password in logs nor in the rendered host page
  if grep -qF -e "$RIGHT" -e "$WRONG" <<<"$LOGS"$'\n'"$PAGE"; then bad "scenario $1: a password appears in the logs or the page"
  else ok "scenario $1: neither the right nor the wrong password appears in logs or page"; fi
}

echo "-- A: right password, lab CA trusted"
scenario A pw.right yes
# The scan succeeded (findings below); the image is alpine 3.12, end of life, so it is not covered (os-eol).
grep -qF 'not covered</span>:' <<<"$ROW" && grep -qF '<code>os-eol</code>' <<<"$ROW" && ! grep -qF 'scan failed' <<<"$ROW" \
  && ok "A: pw-auth-demo ($REG, by digest, basic auth over https) was scanned (os-eol: not covered)" \
  || { bad "A: not scanned: $ROW"; echo "$LOGS" | grep -v '^$' | tail -4; }
[ "${CVES:-0}" -gt 0 ] && ok "A: $CVES CVEs found in the image pulled with credentials" || bad "A: no CVEs"
nopw A

echo "-- B: wrong password, lab CA trusted"
scenario B pw.wrong yes
if grep -qF 'scan failed' <<<"$ROW" && ! grep -qF '<td>scanned</td>' <<<"$ROW" && [ -z "${CVES:-}" ]; then ok "B: wrong password: scan failed, no findings, shown as not scanned"; else bad "B: unexpected row: $ROW"; fi
grep -qiE 'unauthorized|authentication required|denied' <<<"$LOGS$ROW" && ok "B: the failure is an authentication error" || bad "B: failure reason is not an auth error: $(grep 'image scan failed' <<<"$LOGS" | cut -c1-300)"
grep -qF 'image scan failed' <<<"$LOGS" && ok "B: PatchSight logged the failed scan" || bad "B: no failed-scan log line"
nopw B

echo "-- C: right password, lab CA not trusted"
scenario C pw.right no
if grep -qF 'scan failed' <<<"$ROW" && ! grep -qF '<td>scanned</td>' <<<"$ROW" && [ -z "${CVES:-}" ]; then ok "C: untrusted certificate: scan failed, no findings"; else bad "C: unexpected row: $ROW"; fi
grep -qiE 'x509|certificate' <<<"$LOGS$ROW" && ok "C: the failure is a certificate error (x509)" || bad "C: failure reason is not a certificate error: $(grep 'image scan failed' <<<"$LOGS" | cut -c1-300)"
nopw C

[ $fail = 0 ] && echo "REGISTRY AUTH CHECKS PASSED" || echo "REGISTRY AUTH CHECKS FAILED"
exit $fail
