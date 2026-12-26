#!/bin/sh
# PatchSight first-time setup: asks a few questions, then writes the folders, secrets, deploy/.env
# and config.toml that deploy/compose.yaml needs. After it, one `docker compose ... up -d` starts the stack.
#
#   sh deploy/init.sh                      # interactive
#   sh deploy/init.sh --help               # all flags (every flag has a PW_INIT_* environment variable)
#
# Safe to run again: an existing secret, .env or config.toml is never overwritten ("kept").
# It writes no auth code: the status password hash comes from `htpasswd` in a throw-away httpd container
# (the same command as docs/INSTALL.md, "Status API password").
set -eu
umask 077

SELF_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SELF_DIR/.env"
ENV_EXAMPLE="$SELF_DIR/.env.example"
TOML_TEMPLATE="$SELF_DIR/patchsight.toml.template"
# Release image of this project (see .github/workflows/release.yml: ghcr.io/<owner>/patchsight:X.Y.Z and :latest).
DEFAULT_IMAGE="ghcr.io/leon2003m/patchsight:latest"
LE_DIRECTORY="https://acme-v02.api.letsencrypt.org/directory"

usage() {
	cat <<'EOF'
Usage: sh deploy/init.sh [options]

Every option can also be set with the environment variable shown in brackets.
Without a value the script asks (only when it runs in a terminal).

  --base-dir DIR            Folder for secrets, CA file and config.toml. Default /opt/patchsight   [PW_INIT_BASE_DIR]
  --host NAME               Public DNS name of PatchSight                                          [PW_INIT_HOST]
  --zabbix-url URL          Zabbix address. A host name, host:port or a full URL; the script adds
                            https:// and /api_jsonrpc.php where they are missing                   [PW_INIT_ZABBIX_URL]
  --skip-zabbix-check       Do not make the test call to the Zabbix API (apiinfo.version)          [PW_INIT_SKIP_ZABBIX_CHECK]
  --profile NAME            recommended (default) | minimal                                        [PW_INIT_PROFILE]
                            recommended = history, exploit feeds (KEV, EPSS), vendor verdicts and the Arch tracker are on
                                          (the script lists the outbound hosts that you must allow)
                            minimal     = those four sections are left out (the code default is off)
  --oidc-issuer URL         Issuer address of the OIDC realm                                       [PW_INIT_OIDC_ISSUER]
  --oidc-client-id ID       OIDC client id. Default patchsight                                     [PW_INIT_OIDC_CLIENT_ID]
  --oidc-public-ca yes|no   yes = the OIDC provider has a certificate from a public CA. Default no [PW_INIT_OIDC_PUBLIC_CA]
  --tls MODE                letsencrypt (default) | acme | proxy                                   [PW_INIT_TLS]
                            letsencrypt = Traefik gets certificates from Let's Encrypt
                            acme        = Traefik uses your own ACME CA (needs --acme-url)
                            proxy       = you run your own reverse proxy; Traefik does not run (deploy/compose.byo-proxy.yaml)
  --acme-url URL            ACME directory address of your CA (mode acme)                          [PW_INIT_ACME_URL]
  --acme-cert-hours N       Certificate lifetime in hours (mode acme, default 24)                  [PW_INIT_ACME_CERT_HOURS]
  --ca-root-file FILE       PEM file with the root certificate of your CA (mode acme)              [PW_INIT_CA_ROOT_FILE]
  --zabbix-token-file FILE  File with the Zabbix API token (else the script asks, no echo)         [PW_INIT_ZABBIX_TOKEN_FILE]
  --oidc-secret-file FILE   File with the OIDC client secret (else the script asks, no echo)       [PW_INIT_OIDC_SECRET_FILE]
  --image NAME              Image to run. Default the release image                                [PW_INIT_IMAGE]
  --build                   Use the image patchsight:local, built on this host (no registry pull)
  -h, --help                This text
EOF
}

die() {
	printf 'init.sh: error: %s\n' "$*" >&2
	exit 1
}
say() { printf '%s\n' "$*"; }

BASE_DIR=${PW_INIT_BASE_DIR:-}
HOST=${PW_INIT_HOST:-}
ZABBIX_URL=${PW_INIT_ZABBIX_URL:-}
SKIP_ZCHECK=${PW_INIT_SKIP_ZABBIX_CHECK:-no}
PROFILE=${PW_INIT_PROFILE:-}
OIDC_ISSUER=${PW_INIT_OIDC_ISSUER:-}
OIDC_CLIENT_ID=${PW_INIT_OIDC_CLIENT_ID:-}
OIDC_PUBLIC_CA=${PW_INIT_OIDC_PUBLIC_CA:-}
TLS=${PW_INIT_TLS:-}
ACME_URL=${PW_INIT_ACME_URL:-}
ACME_HOURS=${PW_INIT_ACME_CERT_HOURS:-}
CA_ROOT_SRC=${PW_INIT_CA_ROOT_FILE:-}
ZTOKEN_FILE=${PW_INIT_ZABBIX_TOKEN_FILE:-}
OSECRET_FILE=${PW_INIT_OIDC_SECRET_FILE:-}
IMAGE=${PW_INIT_IMAGE:-}
BUILD=no

while [ $# -gt 0 ]; do
	opt=$1
	case $opt in
	-h | --help)
		usage
		exit 0
		;;
	--build)
		BUILD=yes
		shift
		continue
		;;
	--skip-zabbix-check)
		SKIP_ZCHECK=yes
		shift
		continue
		;;
	--base-dir | --host | --zabbix-url | --oidc-issuer | --oidc-client-id | --oidc-public-ca | --tls | --acme-url | \
		--acme-cert-hours | --ca-root-file | --zabbix-token-file | --oidc-secret-file | --image | --profile) ;;
	*) die "unknown option: $opt (see --help)" ;;
	esac
	[ $# -ge 2 ] || die "option $opt needs a value"
	val=$2
	case $opt in
	--base-dir) BASE_DIR=$val ;;
	--host) HOST=$val ;;
	--zabbix-url) ZABBIX_URL=$val ;;
	--oidc-issuer) OIDC_ISSUER=$val ;;
	--oidc-client-id) OIDC_CLIENT_ID=$val ;;
	--oidc-public-ca) OIDC_PUBLIC_CA=$val ;;
	--tls) TLS=$val ;;
	--acme-url) ACME_URL=$val ;;
	--acme-cert-hours) ACME_HOURS=$val ;;
	--ca-root-file) CA_ROOT_SRC=$val ;;
	--zabbix-token-file) ZTOKEN_FILE=$val ;;
	--oidc-secret-file) OSECRET_FILE=$val ;;
	--image) IMAGE=$val ;;
	--profile) PROFILE=$val ;;
	esac
	shift 2
done

[ -f "$ENV_EXAMPLE" ] || die "missing $ENV_EXAMPLE (run the script from a PatchSight checkout)"
[ -f "$TOML_TEMPLATE" ] || die "missing $TOML_TEMPLATE"

INTERACTIVE=no
[ -t 0 ] && INTERACTIVE=yes

# ask VAR "question" [default]: keeps a value that is already set, else asks, else uses the default.
ask() {
	_var=$1
	_q=$2
	_def=${3:-}
	eval "_cur=\${$_var}"
	if [ -n "$_cur" ]; then return 0; fi
	if [ "$INTERACTIVE" = yes ]; then
		if [ -n "$_def" ]; then
			printf '%s [%s]: ' "$_q" "$_def"
		else
			printf '%s: ' "$_q"
		fi
		read -r _ans || _ans=
		[ -n "$_ans" ] || _ans=$_def
	else
		_ans=$_def
	fi
	[ -n "$_ans" ] || die "no value for: $_q (give it as a flag or an environment variable)"
	eval "$_var=\$_ans"
}

# read_secret VAR "question": reads a line without echo.
read_secret() {
	[ "$INTERACTIVE" = yes ] || die "no terminal: give the secret as a file ($2)"
	printf '%s: ' "$2"
	_old=$(stty -g)
	trap 'stty "$_old"' EXIT INT TERM
	stty -echo
	read -r _sec || _sec=
	stty "$_old"
	trap - EXIT INT TERM
	printf '\n'
	[ -n "$_sec" ] || die "empty value for: $2"
	eval "$1=\$_sec"
}

# Values go into sed and TOML: allow only a plain character set.
check_chars() {
	case $2 in
	*[!A-Za-z0-9._~:/%@+=-]*) die "$1 has a character that is not allowed here (use letters, digits and . _ ~ : / % @ + = -)" ;;
	esac
	[ -n "$2" ] || die "$1 is empty"
}

# normalize_zabbix_url: turns what the operator typed into https://host[:port][/path]/api_jsonrpc.php.
# Accepts a bare host, host:port, a URL with or without a scheme, a trailing slash and /api_jsonrpc.php.
normalize_zabbix_url() {
	_u=$(printf '%s' "$ZABBIX_URL" | tr -d ' \t\r\n')
	case $_u in
	[Hh][Tt][Tt][Pp][Ss]://*) _u="https://${_u#????????}" ;;
	[Hh][Tt][Tt][Pp]://*) die "the Zabbix URL must use https (got http://)" ;;
	*://*) die "the Zabbix URL has a scheme that is not supported (use https)" ;;
	https//*) _u="https://${_u#https//}" ;; # a typo of the scheme
	*) _u="https://$_u" ;;
	esac
	while :; do
		case $_u in
		*/) _u=${_u%/} ;;
		*/api_jsonrpc.php) _u=${_u%/api_jsonrpc.php} ;;
		*) break ;;
		esac
	done
	[ -n "${_u#https://}" ] || die "the Zabbix URL has no host name"
	case ${_u#https://} in /*) die "the Zabbix URL has no host name" ;; esac
	ZABBIX_URL="$_u/api_jsonrpc.php"
}

ask BASE_DIR "Base folder for secrets and config" /opt/patchsight
ask HOST "Public DNS name of PatchSight (for example patchsight.example.com)"
ask ZABBIX_URL "Zabbix address (zabbix.example.com or https://zabbix.example.com/api_jsonrpc.php)"
ask OIDC_ISSUER "OIDC issuer address (https://keycloak.example.com/realms/main)"
ask OIDC_CLIENT_ID "OIDC client id" patchsight
ask OIDC_PUBLIC_CA "Does your OIDC provider use a certificate from a public CA? (yes/no)" no
ask TLS "Certificates: letsencrypt, acme (your own ACME CA) or proxy (your own reverse proxy)" letsencrypt
ask PROFILE "Feature profile: recommended (history, KEV/EPSS, vendor verdicts, Arch) or minimal" recommended

case $TLS in
letsencrypt | proxy) ;;
acme)
	ask ACME_URL "ACME directory address of your CA"
	ask CA_ROOT_SRC "PEM file with the root certificate of your CA"
	;;
*) die "--tls must be letsencrypt, acme or proxy" ;;
esac
case $OIDC_PUBLIC_CA in
yes | y | true) OIDC_PUBLIC_CA=true ;;
no | n | false) OIDC_PUBLIC_CA=false ;;
*) die "--oidc-public-ca must be yes or no" ;;
esac

check_chars "base dir" "$BASE_DIR"
check_chars "host" "$HOST"
normalize_zabbix_url
check_chars "Zabbix URL" "$ZABBIX_URL"
check_chars "OIDC issuer" "$OIDC_ISSUER"
check_chars "OIDC client id" "$OIDC_CLIENT_ID"
case $HOST in */* | *:*) die "host must be a DNS name without scheme or port" ;; esac
case $ZABBIX_URL in https://*) ;; *) die "the Zabbix URL must start with https:// (plain http is not allowed)" ;; esac
case $PROFILE in
recommended | minimal) ;;
*) die "--profile must be recommended or minimal" ;;
esac
case $SKIP_ZCHECK in
yes | y | true | 1) SKIP_ZCHECK=yes ;;
*) SKIP_ZCHECK=no ;;
esac
case $OIDC_ISSUER in https://*) ;; *) die "the OIDC issuer must start with https://" ;; esac

case $TLS in
letsencrypt)
	ACME_URL=$LE_DIRECTORY
	ACME_HOURS=2160
	;;
acme)
	check_chars "ACME URL" "$ACME_URL"
	case $ACME_URL in https://*) ;; *) die "the ACME URL must start with https://" ;; esac
	[ -n "$ACME_HOURS" ] || ACME_HOURS=24
	case $ACME_HOURS in *[!0-9]* | '') die "--acme-cert-hours must be a number" ;; esac
	[ -r "$CA_ROOT_SRC" ] || die "cannot read the CA root file: $CA_ROOT_SRC"
	;;
proxy)
	ACME_URL=$LE_DIRECTORY # unused: Traefik does not run in this mode, but the compose file needs a value
	ACME_HOURS=2160
	;;
esac

if [ -z "$IMAGE" ]; then
	if [ "$BUILD" = yes ]; then
		IMAGE="patchsight:local"
	else
		# On a release tag (git checkout vX.Y.Z), pin the image to that version; else use :latest.
		_tag=$(git -C "$SELF_DIR" describe --tags --exact-match 2>/dev/null || true)
		case $_tag in
		v[0-9]*) IMAGE="${DEFAULT_IMAGE%:*}:${_tag#v}" ;;
		*) IMAGE=$DEFAULT_IMAGE ;;
		esac
	fi
fi
check_chars "image" "$IMAGE"

SECRETS="$BASE_DIR/secrets"
CA_DIR="$BASE_DIR/ca"
CONFIG="$BASE_DIR/config.toml"
CA_ROOT="$CA_DIR/root_ca.crt"

IS_ROOT=no
[ "$(id -u)" = 0 ] && IS_ROOT=yes

# --- folders ---
make_dir() { # make_dir MODE DIR [GROUP]
	if [ -d "$2" ]; then
		say "kept     $2"
		return 0
	fi
	if [ "$IS_ROOT" = yes ] && [ -n "${3:-}" ]; then
		install -d -m "$1" -o root -g "$3" "$2"
	else
		install -d -m "$1" "$2"
	fi
	say "created  $2 (mode $1)"
}
if ! [ -d "$BASE_DIR" ]; then
	mkdir -p "$BASE_DIR" 2>/dev/null || die "cannot create $BASE_DIR (run as root, or use sudo)"
	chmod 0755 "$BASE_DIR" # the containers (uid 65532) must reach secrets/, ca/ and config.toml below it
fi
make_dir 0750 "$SECRETS" 65532
make_dir 0755 "$CA_DIR"

# write_secret NAME: the content comes on stdin; an existing file is kept.
SECRET_FILES=
write_secret() {
	_f="$SECRETS/$1"
	if [ -e "$_f" ]; then
		say "kept     $_f"
		cat >/dev/null
		return 0
	fi
	cat >"$_f"
	chmod 0640 "$_f"
	SECRET_FILES="$SECRET_FILES $_f"
	say "created  $_f (mode 0640)"
}

# --- secrets ---
if ! [ -e "$SECRETS/audit_key" ]; then
	command -v openssl >/dev/null 2>&1 || die "openssl is needed to make the secrets"
fi
openssl_hex() { openssl rand -hex "$1" | tr -d '\n'; }
gen_secret() { # gen_secret NAME BYTES
	if [ -e "$SECRETS/$1" ]; then say "kept     $SECRETS/$1"; else openssl_hex "$2" | write_secret "$1"; fi
}
gen_secret audit_key 32
gen_secret oauth2_cookie_secret 16

# status htpasswd: the hash is made by htpasswd (httpd image), the password is shown once.
STATUS_PASS=
if [ -e "$SECRETS/status_htpasswd" ]; then
	say "kept     $SECRETS/status_htpasswd"
else
	command -v docker >/dev/null 2>&1 || die "docker is needed to make the status password hash"
	STATUS_PASS=$(openssl_hex 24)
	_hash=$(printf '%s' "$STATUS_PASS" | docker run --rm -i --network none --entrypoint htpasswd httpd:2.4-alpine -niB pw-status) ||
		die "htpasswd in the httpd container failed (is the image httpd:2.4-alpine available?)"
	[ -n "$_hash" ] || die "htpasswd returned nothing"
	printf '%s\n' "$_hash" | write_secret status_htpasswd
fi

# tokens: from a file, or typed without echo
secret_from() { # secret_from NAME FILE "question"
	if [ -e "$SECRETS/$1" ]; then
		say "kept     $SECRETS/$1"
		return 0
	fi
	if [ -n "$2" ]; then
		[ -r "$2" ] || die "cannot read $2"
		tr -d '\r\n' <"$2" | write_secret "$1"
	else
		read_secret _typed "$3"
		printf '%s' "$_typed" | write_secret "$1"
		_typed=
	fi
	[ -s "$SECRETS/$1" ] || die "$1 is empty"
}
secret_from zabbix_token "$ZTOKEN_FILE" "Paste the Zabbix API token (hidden)"
secret_from oauth2_client_secret "$OSECRET_FILE" "Paste the OIDC client secret (hidden)"

# Owner and modes of every secret file and of the folder, also of the ones that were kept from an earlier run.
# The containers (oauth2-proxy, patchsight, traefik) run as uid/gid 65532: group 65532 reads, others cannot.
SECRET_NAMES="audit_key oauth2_cookie_secret status_htpasswd zabbix_token oauth2_client_secret"
if [ "$IS_ROOT" = yes ]; then
	chown root:65532 "$SECRETS"
	chmod 0750 "$SECRETS"
	for n in $SECRET_NAMES; do
		[ -e "$SECRETS/$n" ] || continue
		chown root:65532 "$SECRETS/$n"
		chmod 0640 "$SECRETS/$n"
	done
	say "set      owner root:65532, mode 0750 on $SECRETS and 0640 on the secret files"
fi

# --- CA root file (must exist; Traefik and oauth2-proxy mount it) ---
if [ -e "$CA_ROOT" ]; then
	say "kept     $CA_ROOT"
else
	if [ "$TLS" = acme ]; then
		cp "$CA_ROOT_SRC" "$CA_ROOT"
	else
		_bundle=
		for b in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
			if [ -r "$b" ]; then
				_bundle=$b
				break
			fi
		done
		[ -n "$_bundle" ] || die "no system CA bundle found: give --ca-root-file with a PEM file"
		cp "$_bundle" "$CA_ROOT"
	fi
	chmod 0644 "$CA_ROOT"
	say "created  $CA_ROOT (mode 0644)"
fi
# A private OIDC CA needs the root file of that CA: with mode letsencrypt the file is the system bundle.
if [ "$TLS" != acme ] && [ "$OIDC_PUBLIC_CA" = false ]; then
	say "note     your OIDC provider uses a private CA: put its root certificate into $CA_ROOT"
	say "         (or add it to that file), then run this script's next command."
fi

# --- Zabbix test call ---
# apiinfo.version needs no login. The first try uses the system roots; the second one the CA file of this install.
zabbix_try() { # zabbix_try [CAFILE]: prints the answer or the curl error
	if [ -n "${1:-}" ]; then
		curl -sS --max-time 15 --cacert "$1" -H 'Content-Type: application/json-rpc' \
			-d '{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}' "$ZABBIX_URL" 2>&1
	else
		curl -sS --max-time 15 -H 'Content-Type: application/json-rpc' \
			-d '{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}' "$ZABBIX_URL" 2>&1
	fi
}
check_zabbix() {
	if [ "$SKIP_ZCHECK" = yes ]; then
		say "skipped  the Zabbix test call (--skip-zabbix-check)"
		return 0
	fi
	if ! command -v curl >/dev/null 2>&1; then
		say "warning  curl is not installed: the Zabbix address was not tested"
		return 0
	fi
	while :; do
		_zout=$(zabbix_try) || _zout=$(zabbix_try "$CA_ROOT") || true
		case $_zout in
		*'"result"'*)
			_zver=$(printf '%s' "$_zout" | sed -n 's/.*"result" *: *"\([^"]*\)".*/\1/p')
			say "checked  Zabbix API answers at $ZABBIX_URL (version ${_zver:-unknown})"
			return 0
			;;
		esac
		_zshort=$(printf '%s' "$_zout" | tr '\r\n' '  ' | cut -c1-200)
		printf 'init.sh: error: the Zabbix test call (apiinfo.version) to %s failed:\n  %s\n' "$ZABBIX_URL" "${_zshort:-no answer}" >&2
		printf '  Check the address, the DNS name, the firewall and the certificate (a private CA: --ca-root-file).\n' >&2
		if [ "$INTERACTIVE" = yes ]; then
			printf 'New Zabbix address (Enter = stop): '
			read -r _znew || _znew=
			[ -n "$_znew" ] || die "stopped. Run the script again, or use --skip-zabbix-check to skip the test call"
			ZABBIX_URL=$_znew
			normalize_zabbix_url
			check_chars "Zabbix URL" "$ZABBIX_URL"
		else
			die "fix the address (--zabbix-url), or use --skip-zabbix-check to skip the test call"
		fi
	done
}
if [ -e "$CONFIG" ]; then
	say "kept     $CONFIG: the Zabbix address was not tested"
else
	check_zabbix
fi

# --- deploy/.env ---
if [ -e "$ENV_FILE" ]; then
	say "kept     $ENV_FILE (the answers above were not applied to it)"
else
	cp "$ENV_EXAMPLE" "$ENV_FILE.tmp"
	set_env() { # set_env KEY VALUE
		grep -q "^$1=" "$ENV_FILE.tmp" || die "key $1 is not in .env.example"
		sed "s|^$1=.*|$1=$2|" "$ENV_FILE.tmp" >"$ENV_FILE.tmp2"
		mv "$ENV_FILE.tmp2" "$ENV_FILE.tmp"
	}
	set_env PW_HOST "$HOST"
	set_env PW_OIDC_ISSUER "$OIDC_ISSUER"
	set_env PW_OIDC_CLIENT_ID "$OIDC_CLIENT_ID"
	set_env PW_ACME_CA_SERVER "$ACME_URL"
	set_env PW_ACME_CERT_HOURS "$ACME_HOURS"
	set_env PW_CA_ROOT_FILE "$CA_ROOT"
	set_env PW_OIDC_USE_SYSTEM_TRUST "$OIDC_PUBLIC_CA"
	set_env PW_SECRETS_DIR "$SECRETS"
	set_env PW_CONFIG_FILE "$CONFIG"
	set_env PW_IMAGE "$IMAGE"
	if [ "$TLS" = proxy ]; then set_env PW_BIND_IP 127.0.0.1; fi
	mv "$ENV_FILE.tmp" "$ENV_FILE"
	chmod 0640 "$ENV_FILE"
	say "created  $ENV_FILE"
fi

# --- config.toml ---
if [ -e "$CONFIG" ]; then
	say "kept     $CONFIG (the answers above were not applied to it)"
else
	sed -e "s|^public_url = \"https://REPLACE-ME\"|public_url = \"https://$HOST\"|" \
		-e "s|^url = \"https://REPLACE-ME/api_jsonrpc.php\"|url = \"$ZABBIX_URL\"|" \
		-e '/^url = "https:\/\/REPLACE-ME"$/d' \
		"$TOML_TEMPLATE" >"$CONFIG.tmp"
	if [ "$PROFILE" = minimal ]; then
		sed '/^#PROFILE-RECOMMENDED-BEGIN/,/^#PROFILE-RECOMMENDED-END/d' "$CONFIG.tmp" >"$CONFIG.tmp2"
	else
		sed -e '/^#PROFILE-RECOMMENDED-BEGIN/d' -e '/^#PROFILE-RECOMMENDED-END/d' "$CONFIG.tmp" >"$CONFIG.tmp2"
	fi
	mv "$CONFIG.tmp2" "$CONFIG.tmp"
	if grep -v '^[[:space:]]*#' "$CONFIG.tmp" | grep REPLACE-ME >/dev/null; then
		rm -f "$CONFIG.tmp"
		die "the config template still has a REPLACE-ME after the fill-in; the template changed, edit this script"
	fi
	mv "$CONFIG.tmp" "$CONFIG"
	chmod 0644 "$CONFIG"
	say "created  $CONFIG (mode 0644, profile $PROFILE)"
fi

# --- can uid/gid 65532 read what the containers need? ---
fix_cmd="sudo chmod 0755 $BASE_DIR $CA_DIR; sudo chmod 0644 $CA_ROOT $CONFIG; sudo chown root:65532 $SECRETS $SECRETS/*; sudo chmod 0750 $SECRETS; sudo chmod 0640 $SECRETS/*"
verify_perms() {
	if ! command -v docker >/dev/null 2>&1; then
		say "warning  docker not found: could not test that uid 65532 reads the secrets. Run: $fix_cmd"
		return 0
	fi
	_pout=$(docker run --rm --network none --user 65532:65532 -v "$BASE_DIR:/pwbase:ro" --entrypoint sh busybox:1.38.0 -c '
		rc=0
		for f in /pwbase/secrets/audit_key /pwbase/secrets/oauth2_cookie_secret /pwbase/secrets/status_htpasswd \
			/pwbase/secrets/zabbix_token /pwbase/secrets/oauth2_client_secret /pwbase/ca/root_ca.crt /pwbase/config.toml; do
			cat "$f" >/dev/null 2>&1 || { echo "cannot read $f"; rc=1; }
		done
		exit $rc' 2>&1) && return 0
	case $_pout in
	*"cannot read"*) die "uid/gid 65532 (the containers) cannot read all files:
$_pout
Fix it with:
  $fix_cmd" ;;
	*) say "warning  the permission test did not run (docker said: $(printf '%s' "$_pout" | tr '\n' ' ' | cut -c1-160)). Run the compose command anyway and read the logs." ;;
	esac
}
verify_perms

# Show short paths when the script runs from the repository top folder.
BYO_FILE=""
if [ "$TLS" = proxy ]; then BYO_FILE="compose.byo-proxy.yaml"; fi
if [ "$(pwd)" = "$(dirname -- "$SELF_DIR")" ]; then
	COMPOSE="docker compose -f deploy/compose.yaml${BYO_FILE:+ -f deploy/$BYO_FILE} --env-file deploy/.env"
else
	COMPOSE="docker compose -f $SELF_DIR/compose.yaml${BYO_FILE:+ -f $SELF_DIR/$BYO_FILE} --env-file $ENV_FILE"
fi
say ""
if [ -n "$STATUS_PASS" ]; then
	say "================================================================"
	say "STATUS API PASSWORD (shown once, not stored anywhere in clear):"
	say "  user:     pw-status"
	say "  password: $STATUS_PASS"
	say "Put it into the Zabbix secret macro {\$PW.STATUS.PASSWORD} now,"
	say "then clear your terminal scrollback."
	say "================================================================"
	say ""
fi
if [ "$BUILD" = yes ]; then
	say "Next: build the image once, then start the stack."
	say "  $COMPOSE build patchsight"
else
	say "Next: start the stack. It pulls the image and loads the Trivy database on the first start."
fi
say "  $COMPOSE up -d"
if [ "$TLS" = proxy ]; then
	say "Own reverse proxy: Traefik does not run. oauth2-proxy listens on 127.0.0.1:4180. The status"
	say "bridge has no TCP port: it makes a unix socket in a host directory. Before the first start, set"
	say "PW_BYO_STATUS_GID (the group id of your proxy) and PW_BYO_STATUS_SOCK_DIR in $ENV_FILE and make"
	say "the directory (docs/INSTALL.md, section 6.5)."
	say "Use the same -f files in every later compose command."
fi
if [ "$PROFILE" = recommended ]; then
	say ""
	say "Profile recommended: history, exploit feeds, vendor verdicts and the Arch tracker are on."
	say "Open outbound https (port 443) from this host to:"
	say "  www.cisa.gov, epss.empiricalsecurity.com            (CISA KEV and FIRST EPSS)"
	say "  security-tracker.debian.org, ubuntu.com,"
	say "  access.redhat.com, security.archlinux.org           (vendor verdicts and Arch tracker)"
	say "  ghcr.io                                             (Trivy database, the first start and every refresh)"
	say "  the Zabbix host: $ZABBIX_URL"
	say "A missing outbound rule shows as a feed error in the UI; the rest keeps working."
fi
