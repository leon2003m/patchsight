#!/bin/bash
# End-to-end check of container image scanning (visibility only). Needs the lab up and the
# Trivy DB in the docker volume pwlab_trivy-cache (scripts/trivy-db-update.sh), and the demo
# images pushed (scripts/push-demo-images.sh: vulndemo:1.0 is a deliberately outdated alpine).
#
# What runs for real: Zabbix Agent 2 + the agent script on pw-debian13 deliver the docker item;
# the REAL PatchSight binary (built from this checkout) polls Zabbix with the read-only token,
# classifies the containers against [images] registries = ["registry:5000"], scans the
# allowlisted image by digest with the real `trivy image` (remote source, plain http, offline DB)
# and serves the host page and the status API. It runs in a throwaway container based on
# aquasec/trivy (binary + the Trivy DB volume) on the lab network, because the image reference
# the target reports (registry:5000/...) only resolves there.
# Three extra containers are started on pw-debian13 and removed again:
#   pw-vuln-demo     registry:5000/vulndemo:1.0   from the allowlisted registry, by digest -> CVE findings, and NOT covered:
#                    it is alpine 3.12, end of life (Trivy: Metadata.OS.EOSL), reason os-eol
#   demo-demo-1      registry:5000/demo:1.0       busybox, Trivy finds no OS and no packages -> NOT covered (no-os-no-packages),
#                    never "scanned, 0 CVEs"
#   pw-foreign-demo  foreign.example/vuln/app:1   same image, foreign registry                 -> not scanned
#   pw-local-demo    pw-local/app:1               docker commit of the alpine image, no RepoDigest -> scanned from the package list of the host
#                    (item patchsight.docker.image.pkgs, Alpine apk); without that item: not scanned (no registry digest)
#   pw-localdeb-demo pw-local/deb:1               built on the host from debian:11, no RepoDigest  -> scanned from the package list of the
#                    host (patchsight.docker.image.pkgs): findings shown, NOT covered (limit local-os-packages-only), source "from package
#                    list (locally built)". Needs the new template item in the lab Zabbix (zabbix-import-templates.sh) and internet for the
#                    base image; without the base image this part is skipped and says so.
# Not covered here: registry credentials and https registries, see verify-registry-auth.sh.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT=$(cd .. && pwd)
TRIVY_IMAGE=aquasec/trivy:0.76.2
T=pwlab-pw-debian13-1
C=pwlab-pw-images-check
fail=0
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
dock() { docker exec "$T" "$@"; }

W=$(mktemp -d)
cleanup() {
  docker rm -f "$C" >/dev/null 2>&1
  for n in pw-vuln-demo pw-foreign-demo pw-local-demo pw-localdeb-demo; do dock docker rm -f "$n" >/dev/null 2>&1; done
  dock docker rmi pw-local/app:1 pw-local/deb:1 foreign.example/vuln/app:1 >/dev/null 2>&1
  rm -rf "$W"
}
trap cleanup EXIT

echo "== container image scanning: PatchSight + trivy against the lab registry"
(cd "$ROOT" && CGO_ENABLED=0 go build -mod=vendor -trimpath -o "$W/patchsight" ./cmd/patchsight) \
  && ok "PatchSight built" || { bad "go build failed"; exit 1; }
docker run --rm -v pwlab_trivy-cache:/c:ro --entrypoint test "$TRIVY_IMAGE" -s /c/trivy/db/trivy.db \
  && ok "Trivy DB present in volume pwlab_trivy-cache" || { bad "Trivy DB missing (scripts/trivy-db-update.sh)"; exit 1; }

# The agent script is baked into the target image; use the current one without a rebuild.
docker exec -i "$T" sh -c 'cat >/usr/local/lib/patchsight/pw-docker-containers.sh' <agent/pw-docker-containers.sh \
  || { bad "cannot install the current agent script on $T"; exit 1; }

# The item of the locally built images: the script, the UserParameter and the agent restart (the template item
# comes with zabbix-import-templates.sh).
docker exec -i "$T" sh -c 'cat >/usr/local/lib/patchsight/pw-docker-image-pkgs.sh && chmod 755 /usr/local/lib/patchsight/pw-docker-image-pkgs.sh' <agent/pw-docker-image-pkgs.sh \
  || { bad "cannot install pw-docker-image-pkgs.sh on $T"; exit 1; }
dock sh -c 'grep -qs "patchsight.docker.image.pkgs" /etc/zabbix/zabbix_agent2.d/*.conf || { echo "UserParameter=patchsight.docker.image.pkgs,/usr/local/lib/patchsight/pw-compress.sh pw-docker-image-pkgs.sh" >> /etc/zabbix/zabbix_agent2.d/patchsight-image-pkgs.conf; systemctl restart zabbix-agent2; }' \
  && ok "agent item patchsight.docker.image.pkgs installed on pw-debian13" || bad "cannot configure the image package item"

# Three containers: allowlisted by digest, foreign registry, locally built.
dock docker run -d --name pw-vuln-demo registry:5000/vulndemo:1.0 >/dev/null 2>&1 \
  && ok "started pw-vuln-demo from registry:5000/vulndemo:1.0 on pw-debian13" || bad "cannot start pw-vuln-demo (run scripts/push-demo-images.sh)"
dock docker tag registry:5000/vulndemo:1.0 foreign.example/vuln/app:1
dock docker run -d --name pw-foreign-demo foreign.example/vuln/app:1 >/dev/null 2>&1 || bad "cannot start pw-foreign-demo"
dock docker commit pw-vuln-demo pw-local/app:1 >/dev/null 2>&1
dock docker run -d --name pw-local-demo pw-local/app:1 >/dev/null 2>&1 || bad "cannot start pw-local-demo"
LOCALDEB=0
if printf 'FROM debian:11\nRUN echo built-on-the-host > /marker\n' | docker exec -i "$T" docker build -q -t pw-local/deb:1 - >/dev/null 2>&1 \
   && dock docker run -d --name pw-localdeb-demo pw-local/deb:1 sleep 3600 >/dev/null 2>&1; then
  LOCALDEB=1; ok "started pw-localdeb-demo (built on pw-debian13 from debian:11)"
else echo "SKIP  pw-localdeb-demo: cannot build pw-local/deb:1 (no debian:11 base image / no internet): the package list scan is not checked"; fi

install -m 600 .secrets/zabbix.token "$W/zabbix.token"
cat >"$W/config.toml" <<EOF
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
registries = ["registry:5000"]
allow_http = true
EOF

python3 scripts/bootstrap.py refresh >/dev/null; sleep 20
docker run -d --rm --name "$C" --network pwlab_pwlab -v "$W:/w" -v pwlab_trivy-cache:/root/.cache \
  --entrypoint /w/patchsight "$TRIVY_IMAGE" -config /w/config.toml >/dev/null \
  && ok "PatchSight started (zabbix poll 20s, images.registries = registry:5000)" || { bad "cannot start PatchSight"; exit 1; }

page() { docker exec "$C" wget -qO- --header 'X-Forwarded-User: lab' --header 'X-Forwarded-Groups: patchsight-viewer' \
           "http://127.0.0.1:8080/hosts/pw-debian13" 2>/dev/null; }
row() { awk -v n="<tr><td>$1</td>" 'index($0, n) == 1 {p=1} p {print} p && /<\/tr>/ {exit}' <<<"$PAGE"; }

# Wait until the allowlisted images (vulndemo and the stack's own demo container) have a result - Zabbix poll + trivy image run.
# A scan that succeeded but could not judge the image shows "not covered" (with its reason), not "scanned".
done_row() { grep -qF '<td>scanned</td>' <<<"$1" || grep -qF 'not covered</span>:' <<<"$1"; }
PAGE=""
for _ in $(seq 40); do
  PAGE=$(page)
  done_row "$(row pw-vuln-demo)" && done_row "$(row demo-demo-1)" && break
  sleep 10
done

r=$(row pw-vuln-demo)
if grep -qF 'not covered</span>:' <<<"$r" && grep -qF '<code>os-eol</code>' <<<"$r" && ! grep -qF '<td>scanned</td>' <<<"$r"; then
  ok "pw-vuln-demo (registry:5000, by digest, alpine 3.12) was scanned but is NOT covered: reason os-eol"
else bad "pw-vuln-demo: expected not covered with os-eol: $r"; docker logs "$C" 2>&1 | grep -v "^$" | tail -5; fi
n=$(grep -oE '[0-9]+ CVE\(s\) in pw-vuln-demo' <<<"$PAGE" | head -1 | cut -d' ' -f1)
[ "${n:-0}" -gt 0 ] && ok "pw-vuln-demo shows $n CVEs" || bad "pw-vuln-demo shows no CVEs"
grep -qE '<td class="num">[1-9][0-9]*</td>' <<<"$r" && ok "severity counts of pw-vuln-demo are non-zero" || bad "no severity counts in: $r"
sec=$(sed -n '/<h2 id="containers">/,/<h2>Installed packages/p' <<<"$PAGE" | awk '/CVE\(s\) in pw-vuln-demo/{p=1} p')
grep -qE 'CVE-[0-9]{4}-[0-9]+' <<<"$sec" && ok "CVE ids listed for pw-vuln-demo" || bad "no CVE ids for pw-vuln-demo"

# Both images are alpine (same as vulndemo). With the package list item they are scanned from that list, and NOT covered
# (only OS packages, limit local-os-packages-only): the foreign registry is not allowed, the local build has no digest. Without
# the item they are not scanned, with no counts. Never "scanned" and never clean.
for spec in "pw-foreign-demo:allowlist" "pw-local-demo:no registry digest"; do
  name=${spec%%:*}; why=${spec#*:}; r=$(row "$name")
  if grep -qF 'not scanned' <<<"$r" && grep -qE "$why" <<<"$r" && ! grep -qF '<td class="num">' <<<"$r"; then
    ok "$name: shown as not scanned ($why), no counts"
  elif grep -qF 'not covered</span>:' <<<"$r" && grep -qF '<code>local-os-packages-only</code>' <<<"$r" && ! grep -qF '<td>scanned</td>' <<<"$r"; then
    ok "$name: scanned from the package list of the host and NOT covered (local-os-packages-only)"
  else bad "$name row: $r"; fi
done

# A locally built Debian image: no registry digest, scanned from the OS package list the host reported. Its findings are shown,
# and it is NOT covered (only OS packages are matched), so it is never "scanned" without the limit.
if [ "$LOCALDEB" = 1 ]; then
  for _ in $(seq 40); do PAGE=$(page); done_row "$(row pw-localdeb-demo)" && break; sleep 10; done
  r=$(row pw-localdeb-demo)
  if grep -qF 'not covered</span>:' <<<"$r" && grep -qF '<code>local-os-packages-only</code>' <<<"$r" && grep -qF 'from package list (locally built)' <<<"$r" && ! grep -qF '<td>scanned</td>' <<<"$r"; then
    ok "pw-localdeb-demo (built on the host) was scanned from its package list and is NOT covered: limit local-os-packages-only"
  else bad "pw-localdeb-demo: expected not covered with local-os-packages-only: $r"; fi
  grep -qE '[0-9]+ CVE\(s\) in pw-localdeb-demo' <<<"$PAGE" && ok "pw-localdeb-demo lists CVEs from the package list" || bad "no CVEs for pw-localdeb-demo (debian:11 packages are old: findings are expected)"
fi

# The stack's own demo container (busybox) is from the same registry. Trivy lists no OS and no result section
# for it: nothing was judged, so it is NOT covered (never "scanned, 0 CVEs").
r=$(row demo-demo-1)
if grep -qF 'not covered</span>:' <<<"$r" && grep -qF '<code>no-os-no-packages</code>' <<<"$r" && ! grep -qF '<td>scanned</td>' <<<"$r"; then
  ok "demo-demo-1 (registry:5000/demo, busybox) is NOT covered: reason no-os-no-packages"
else bad "demo-demo-1: expected not covered with no-os-no-packages: $r"; fi

# /vulns lists the container CVEs next to the host packages, with the container as location.
vulns() { docker exec "$C" wget -qO- --header 'X-Forwarded-User: lab' --header 'X-Forwarded-Groups: patchsight-viewer' \
            "http://127.0.0.1:8080/vulns?host=pw-debian13$1" 2>/dev/null; }
V=$(vulns "&location=container")
grep -qF '<td>container pw-vuln-demo<br>' <<<"$V" && ok "/vulns?location=container lists rows located in container pw-vuln-demo" || bad "/vulns: no container pw-vuln-demo rows"
! grep -qF '<td>host package</td>' <<<"$V" && ok "/vulns?location=container shows no host package rows" || bad "/vulns?location=container shows host rows"
grep -qE '<strong>[1-9][0-9]* container\(s\)</strong> on the selected hosts are <strong>not scanned' <<<"$V" \
  && ok "/vulns says how many containers are not scanned" || bad "/vulns: no not-scanned count"

# Status API: container findings count in the host's severities; the host is not "clean".
# The host (deb) scan runs right after the image scans: wait until the host has findings at all.
for _ in $(seq 60); do
  S=$(docker exec "$C" wget -qO- http://127.0.0.1:8081/api/v1/status 2>/dev/null)
  [ "$(jq -r '[.hosts[] | select(.name | test("^pw-(debian|ubuntu)")) | .findings] | map(select(. == null)) | length' <<<"$S" 2>/dev/null)" = 0 ] && break
  sleep 5
done
total=$(jq -r '.hosts[] | select(.name=="pw-debian13") | .findings | if . == null then -1 else (.critical+.high+.medium+.low+.unknown) end' <<<"$S")
[ "${total:--1}" -ge "${n:-1}" ] && ok "status API: pw-debian13 findings ($total) include the container CVEs ($n)" || bad "status API findings=$total, container CVEs=$n"
[ "$(jq -r '.hosts[] | select(.name=="pw-debian12") | .coverage_state' <<<"$S")" != "" ] && ok "status API lists the other hosts" || bad "status API incomplete"

# The two containers above are not covered: they count in not_covered (whenever the host's coverage is known) and
# the host is not shown as clean. The healthy lab hosts (Debian 12/13, Ubuntu 24.04) must not get any scan limit.
nc=$(jq -r '.hosts[] | select(.name=="pw-debian13") | if .not_covered == null then "null" else .not_covered end' <<<"$S")
cs=$(jq -r '.hosts[] | select(.name=="pw-debian13") | .coverage_state' <<<"$S")
# The lab targets have no Debian/Ubuntu archive configured, so their state is usually no-distro: also not "ok".
if { [ -n "$cs" ] && [ "$cs" != ok ]; } || { [ "$nc" != null ] && [ "$nc" -ge 2 ]; }; then ok "status API: pw-debian13 not_covered=$nc coverage_state=$cs (limited containers are not clean)"
else bad "status API: pw-debian13 not_covered=$nc coverage_state=$cs, want not_covered >= 2 or a state other than ok"; fi
for h in pw-debian12 pw-debian13 pw-ubuntu2404; do
  l=$(jq -c --arg h "$h" '.hosts[] | select(.name==$h) | .scan_limits' <<<"$S")
  [ "$l" = "[]" ] && ok "status API: $h has no scan limit" || bad "status API: $h scan_limits=$l (a healthy lab host must have none)"
done

[ $fail = 0 ] && echo "IMAGE SCANNING CHECKS PASSED" || echo "IMAGE SCANNING CHECKS FAILED"
exit $fail
