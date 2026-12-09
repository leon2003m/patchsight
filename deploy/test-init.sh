#!/bin/sh
# Self-test of deploy/init.sh: Zabbix URL normalisation and test call, profiles, the permission test and the
# CA wiring in the compose files. It uses a fake curl and a fake docker (no network, no containers).
#
#   sh deploy/test-init.sh        # exit 0 = all checks passed
set -eu

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pwinit-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM
FAILS=0
ok() { printf 'ok    %s\n' "$1"; }
bad() {
	printf 'FAIL  %s\n' "$1"
	FAILS=$((FAILS + 1))
}
check() { # check NAME COMMAND...
	_n=$1
	shift
	if "$@" >/dev/null 2>&1; then ok "$_n"; else bad "$_n"; fi
}

# Lint with shellcheck when it is installed
if command -v shellcheck >/dev/null 2>&1; then
	check "shellcheck init.sh and test-init.sh" shellcheck "$HERE/init.sh" "$HERE/test-init.sh"
fi

# A copy of the deploy folder files that init.sh reads and writes (it writes deploy/.env next to itself).
mkdeploy() { # mkdeploy DIR
	mkdir -p "$1/deploy"
	cp "$HERE/init.sh" "$HERE/patchsight.toml.template" "$HERE/.env.example" "$1/deploy/"
}

# Fake curl: records the last URL in $FAKE_LOG; FAKE_CURL=ok|fail|html. Fake docker: htpasswd and the permission test.
BIN="$WORK/bin"
mkdir -p "$BIN"
cat >"$BIN/curl" <<'EOF'
#!/bin/sh
for a; do last=$a; done
printf '%s\n' "$last" >>"$FAKE_LOG"
case ${FAKE_CURL:-ok} in
ok) printf '{"jsonrpc":"2.0","result":"7.0.3","id":1}' ;;
html) printf '<html>not found</html>' ;;
*) echo 'curl: (60) SSL certificate problem: unable to get local issuer certificate' >&2; exit 60 ;;
esac
EOF
cat >"$BIN/docker" <<'EOF'
#!/bin/sh
case " $* " in
*" -niB "*) cat >/dev/null; printf 'pw-status:$2y$05$fakehashfakehashfakehashfakehashfakehashfakehash\n' ;;
*pwbase*)
	printf "%s\n" "$*" >>"$FAKE_LOG.docker"
	if [ "${FAKE_PERM:-ok}" = fail ]; then echo "cannot read /pwbase/secrets/zabbix_token"; exit 1; fi
	;;
esac
EOF
chmod +x "$BIN/curl" "$BIN/docker"
printf 'fake-ca\n' >"$WORK/ca.pem"
printf 'token\n' >"$WORK/ztoken"
printf 'secret\n' >"$WORK/osecret"

# run_init CASE [env assignments...] -- [init.sh args...]: runs a fresh copy; the log is $WORK/CASE/out
run_init() {
	_case=$1
	shift
	mkdeploy "$WORK/$_case"
	: >"$WORK/$_case/curl.log"
	_envs=
	while [ $# -gt 0 ] && [ "$1" != -- ]; do
		_envs="$_envs $1"
		shift
	done
	[ $# -eq 0 ] || shift
	# shellcheck disable=SC2086
	(cd "$WORK/$_case" && env PATH="$BIN:$PATH" FAKE_LOG="$WORK/$_case/curl.log" $_envs \
		sh deploy/init.sh --base-dir "$WORK/$_case/base" --host pw.example.test \
		--oidc-issuer https://kc.example.test/realms/x --zabbix-token-file "$WORK/ztoken" \
		--oidc-secret-file "$WORK/osecret" --tls proxy "$@" >"$WORK/$_case/out" 2>&1)
}

# --- URL normalisation: every form must reach curl as the same address ---
want="https://zbx.example.test/api_jsonrpc.php"
n=0
for in in zbx.example.test zbx.example.test/ https://zbx.example.test https://zbx.example.test/ \
	https://zbx.example.test/api_jsonrpc.php zbx.example.test/api_jsonrpc.php/ HTTPS://zbx.example.test//; do
	n=$((n + 1))
	if run_init "u$n" -- --zabbix-url "$in" && [ "$(tail -n 1 "$WORK/u$n/curl.log")" = "$want" ]; then
		ok "url normalised: $in"
	else bad "url normalised: $in"; fi
done
if run_init uport -- --zabbix-url zbx.example.test:8443/zabbix/ &&
	[ "$(tail -n 1 "$WORK/uport/curl.log")" = "https://zbx.example.test:8443/zabbix/api_jsonrpc.php" ]; then
	ok "url keeps port and path"
else bad "url keeps port and path"; fi
check "config.toml has the normalised url" grep -q "^url = \"$want\"" "$WORK/u1/base/config.toml"
if run_init uhttp -- --zabbix-url http://zbx.example.test; then bad "http url is refused"; else ok "http url is refused"; fi

# --- the test call fails: no config.toml, a clear message; the skip flag writes it ---
if run_init zfail FAKE_CURL=fail -- --zabbix-url zbx.example.test; then bad "failed test call stops the script"; else
	if [ ! -e "$WORK/zfail/base/config.toml" ] && grep -q "skip-zabbix-check" "$WORK/zfail/out" && grep -q "apiinfo.version" "$WORK/zfail/out"; then
		ok "failed test call: no config.toml, message names the flag"
	else bad "failed test call: no config.toml, message names the flag"; fi
fi
if run_init zhtml FAKE_CURL=html -- --zabbix-url zbx.example.test; then bad "non-Zabbix answer stops the script"; else ok "non-Zabbix answer stops the script"; fi
if run_init zskip FAKE_CURL=fail -- --zabbix-url zbx.example.test --skip-zabbix-check && [ -e "$WORK/zskip/base/config.toml" ]; then
	ok "--skip-zabbix-check writes config.toml"
else bad "--skip-zabbix-check writes config.toml"; fi
if run_init zskipenv FAKE_CURL=fail PW_INIT_SKIP_ZABBIX_CHECK=yes -- --zabbix-url zbx.example.test && [ -e "$WORK/zskipenv/base/config.toml" ]; then
	ok "PW_INIT_SKIP_ZABBIX_CHECK=yes writes config.toml"
else bad "PW_INIT_SKIP_ZABBIX_CHECK=yes writes config.toml"; fi

# --- profiles ---
if run_init prec -- --zabbix-url zbx.example.test; then
	f="$WORK/prec/base/config.toml"
	check "default profile is recommended: all four sections" sh -c "grep -q '^\[history\]' $f && grep -q '^\[exploit\]' $f && grep -q '^\[vendor\]' $f && grep -q '^\[arch\]' $f"
	check "recommended: no marker lines left" sh -c "! grep -q PROFILE- $f"
	check "recommended: egress hosts are listed" sh -c "grep -q security.archlinux.org $WORK/prec/out && grep -q www.cisa.gov $WORK/prec/out"
else bad "default profile run"; fi
if run_init pmin -- --zabbix-url zbx.example.test --profile minimal; then
	f="$WORK/pmin/base/config.toml"
	check "minimal profile: no history, exploit, vendor, arch" sh -c "! grep -q '^\[history\]' $f && ! grep -q '^\[exploit\]' $f && ! grep -q '^\[vendor\]' $f && ! grep -q '^\[arch\]' $f"
	check "minimal profile: [zabbix] and [trivy] stay" sh -c "grep -q '^\[zabbix\]' $f && grep -q '^\[trivy\]' $f"
else bad "minimal profile run"; fi
if run_init penv PW_INIT_PROFILE=minimal -- --zabbix-url zbx.example.test && ! grep -q '^\[exploit\]' "$WORK/penv/base/config.toml"; then
	ok "PW_INIT_PROFILE=minimal"
else bad "PW_INIT_PROFILE=minimal"; fi
if run_init pbad -- --zabbix-url zbx.example.test --profile fancy; then bad "unknown profile is refused"; else ok "unknown profile is refused"; fi

# --- secret permissions: modes, and the uid 65532 read test ---
mode() { stat -c %a "$1"; }
if [ "$(mode "$WORK/prec/base/secrets")" = 750 ] && [ "$(mode "$WORK/prec/base/secrets/zabbix_token")" = 640 ] &&
	[ "$(mode "$WORK/prec/base/secrets/audit_key")" = 640 ] && [ "$(mode "$WORK/prec/base/secrets/status_htpasswd")" = 640 ]; then
	ok "secrets folder 0750, secret files 0640"
else bad "secrets folder 0750, secret files 0640"; fi
check "permission test ran as 65532:65532" grep -q -- "--user 65532:65532" "$WORK/prec/curl.log.docker"
if run_init pfail FAKE_PERM=fail -- --zabbix-url zbx.example.test; then bad "unreadable secrets stop the script"; else
	if grep -q "cannot read" "$WORK/pfail/out" && grep -q "chown root:65532" "$WORK/pfail/out"; then
		ok "unreadable secrets: error with the fix command"
	else bad "unreadable secrets: error with the fix command"; fi
fi

# --- CA wiring in the compose files ---
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
	cat >"$WORK/env" <<EOF
PW_HOST=pw.example.test
PW_OIDC_ISSUER=https://kc.example.test/realms/x
PW_ACME_CA_SERVER=https://ca.example.test/dir
PW_SECRETS_DIR=$WORK
PW_CONFIG_FILE=$WORK/env
PW_CA_ROOT_FILE=$WORK/ca.pem
EOF
	cfg=$(docker compose -f "$HERE/compose.yaml" -f "$HERE/compose.chatbot.yaml" --env-file "$WORK/env" config 2>&1) || cfg=
	if [ -n "$cfg" ]; then
		# patchsight, trivy-db-init and chatbot (trivy-db is in the tools profile): three SSL_CERT_DIR entries
		check "compose: SSL_CERT_DIR in 3 containers" test "$(printf '%s\n' "$cfg" | grep -c 'SSL_CERT_DIR: /etc/ssl/certs:/run/ca')" = 3
		check "compose: CA file mounted in 5 containers" test "$(printf '%s\n' "$cfg" | grep -c "source: $WORK/ca.pem")" -ge 5
	else bad "compose config with a CA file"; fi
	# without a CA file: the patchsight and chatbot mounts fall back to /dev/null (never a missing path)
	grep -v '^PW_CA_ROOT_FILE=' "$WORK/env" >"$WORK/env2"
	cfg2=$(PW_CA_ROOT_FILE=/dev/null docker compose -f "$HERE/compose.yaml" -f "$HERE/compose.chatbot.yaml" --env-file "$WORK/env2" config 2>&1) || cfg2=
	check "compose config without a CA file (empty file)" test -n "$cfg2"
else
	printf 'skip  compose checks (docker compose not available)\n'
fi

if [ "$FAILS" -ne 0 ]; then
	printf '%s check(s) failed\n' "$FAILS"
	exit 1
fi
printf 'all checks passed\n'
