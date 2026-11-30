#!/bin/bash
# End-to-end check of generic application detection (composer apps from release tarballs),
# called by verify.sh; needs the lab up and the Trivy DB in the volume pwlab_trivy-cache
# (scripts/trivy-db-update.sh). Runs on pw-debian12, which is built with WITH_APPS=1:
#   /var/www/glpi       the real GLPI 10.0.10 release tarball (sha256 pinned in targets/Dockerfile)
#   /var/www/erp        seeded composer metadata, root dolibarr/dolibarr 18.0.0
#   /var/www/intranet   seeded composer metadata, root acme/intranet at "dev-main"
# Checks: the root scanner finds the applications and their bundled libraries from metadata
# (GLPI's composer root is only a placeholder; the version comes from its version/ marker),
# an application without a usable version is listed as such, the real PatchSight scanner plus
# the real trivy produce composer findings with ecosystem and path, none for the version-less
# application, no proposal, and every application (glpi, dolibarr, the version-less one) counts as
# not covered and is listed on the host page; libraries (twig) are not.
# Known limit (reported, not asserted): GLPI itself is not a Packagist package, so neither
# GitHub's advisory DB nor Trivy's has an entry for glpi/glpi; only its bundled libraries
# get findings.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT=$(cd .. && pwd)
ZT=$(cat .secrets/zabbix.token)
ZURL=http://127.0.0.1:18180/api_jsonrpc.php
TIMG=aquasec/trivy:0.76.2
H=pw-debian12; HC=pwlab-$H-1
GLPI_VERSION=10.0.10
fail=0
ok()  { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; fail=1; }
# List items arrive as "#pw-gz1 <base64 of gzip>" (docs/ZABBIX-KEYS.md): decode, plain values pass through.
pwdec() {
  local v; v=$(cat)
  if [[ $v == '#pw-gz1 '* ]]; then printf '%s\n' "$(printf '%s' "${v#'#pw-gz1 '}" | base64 -d | gzip -dc)"; else printf '%s\n' "$v"; fi
}
item() {
  curl -s -H "Authorization: Bearer $ZT" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"item.get\",\"params\":{\"output\":[\"lastvalue\"],\"host\":\"$1\",\"filter\":{\"key_\":\"$2\"}}}" "$ZURL" | jq -r '.result[0].lastvalue' | pwdec
}
LD=$(mktemp -d)
trap 'rm -rf "$LD"' EXIT

echo "== generic application detection: composer apps from release tarballs (GLPI)"
docker exec "$HC" test -f /var/www/glpi/version/$GLPI_VERSION \
  && ok "$H: GLPI $GLPI_VERSION is unpacked in /var/www/glpi (not a package)" || { bad "$H: /var/www/glpi missing (target built without WITH_APPS=1?)"; exit 1; }
docker exec "$HC" sh -c "! dpkg -S /var/www/glpi/version/$GLPI_VERSION" >/dev/null 2>&1 \
  && ok "$H: GLPI files are not owned by any dpkg package (invisible to the deb inventory)" || bad "$H: GLPI is owned by dpkg"
docker exec "$HC" systemctl start pw-lang-scan.service >/dev/null 2>&1 && ok "$H pw-lang-scan.service ran" || bad "$H pw-lang-scan.service failed"
python3 scripts/bootstrap.py refresh >/dev/null; sleep 20
l=$(item $H patchsight.lang)
printf '%s\n' "$l" >"$LD/lang.item"
chk() { local d=$1 re=$2; grep -qP "$re" <<<"$l" && ok "$H lang: $d" || bad "$H lang: $d: $(grep -P '^composer' <<<"$l" | head -3)"; }
chk "GLPI root package glpi/glpi $GLPI_VERSION (version from its version/ marker)" \
  "^composer\tglpi/glpi\t${GLPI_VERSION//./\\.}\t/var/www/glpi/vendor/composer/installed\.php\t1\$"
chk "GLPI bundled library twig/twig 3.7.0 (installed.json, Composer 2 layout)" \
  '^composer\ttwig/twig\t3\.7\.0\t/var/www/glpi/vendor/composer/installed\.json\t1$'
chk "seeded application dolibarr/dolibarr 18.0.0 (installed.php root)" \
  '^composer\tdolibarr/dolibarr\t18\.0\.0\t/var/www/erp/vendor/composer/installed\.php\t1$'
chk "application with a branch version is listed as unknown (acme/intranet)" \
  '^composer\tacme/intranet\tunknown\t/var/www/intranet/vendor/composer/installed\.php\t1$'
! grep -qP '^composer\t[^\t]+\t[^\t]*(dev|no-version)' <<<"$l" && ok "$H lang: no dev/placeholder version leaks into the list" || bad "$H lang: dev version listed"
[ -z "$(tail -n +4 <<<"$l" | grep -vP '^(pypi|npm|composer)\t[^\t]+\t[^\t]+\t/[^\t]*\t[1-9][0-9]*$')" ] \
  && ok "$H lang: all rows match the contract" || bad "$H lang has invalid rows"

# Real scanner + real trivy (pinned image, offline DB from the lab volume).
tc=$(docker create "$TIMG") && docker cp "$tc:/usr/local/bin/trivy" "$LD/trivy" && docker rm "$tc" >/dev/null
mkdir -p "$LD/cache"
docker run --rm -v pwlab_trivy-cache:/c:ro -v "$LD/cache:/dst" --entrypoint sh "$TIMG" -c "cp -a /c/trivy/. /dst/ && chown -R $(id -u):$(id -g) /dst"
item $H patchsight.dpkg >"$LD/host.dpkg"; item $H system.sw.os.get >"$LD/host.os"
(cd "$ROOT" && PW_ITEST_COMPOSER_DIR="$LD" PW_ITEST_GLPI_VERSION=$GLPI_VERSION go test -count=1 -v -run TestIntegrationComposer ./internal/vuln) >"$LD/go.out" 2>&1 \
  && ok "$H scanner: composer findings with ecosystem+path for the bundled libraries and the seeded application, none for the version-less one, no proposal, not covered counted" \
  || { bad "composer CVE matching"; tail -20 "$LD/go.out"; }
grep -E 'COMPOSER FINDINGS|proposals:|NOT COVERED' "$LD/go.out" | sed 's/^ *//'

# Applications count as not covered (always, findings or not), libraries do not; they are listed on the host page.
echo "== applications are not covered by the CVE scan"
NC_APPS=$(grep -cP '^composer\t[^\t]+\t[^\t]+\t/[^\t]*/vendor/composer/installed\.php\t' <<<"$l")
[ "$NC_APPS" -ge 3 ] && ok "$H lang: $NC_APPS composer applications (installed.php roots)" || bad "$H lang: expected >= 3 applications, got $NC_APPS"
grep -E 'NOT COVERED' "$LD/go.out" | grep -q ': 3 application' \
  && ok "$H scanner: glpi, dolibarr and acme/intranet count as not covered although dolibarr has findings" || bad "$H applications not counted as not covered"
grep -qE 'COMPOSER FINDINGS dolibarr/dolibarr' "$LD/go.out" && ! grep -qE 'COMPOSER FINDINGS dolibarr/dolibarr[^:]*: 0$' "$LD/go.out" \
  && ok "$H dolibarr findings are still present" || bad "$H dolibarr findings missing"
# The host page (real lang item of the lab host, real template)
(cd "$ROOT" && PW_ITEST_COMPOSER_DIR="$LD" go test -count=1 -v -run TestIntegrationAppsNotCovered ./internal/web) >"$LD/web.out" 2>&1 \
  && ok "$H host page: glpi and dolibarr are listed under 'Not covered by the CVE scan', twig is not" \
  || { bad "host page not-covered listing"; tail -20 "$LD/web.out"; }

[ $fail = 0 ] && echo "APPLICATION DETECTION CHECKS PASSED" || echo "APPLICATION DETECTION CHECKS FAILED"
exit $fail
