#!/bin/bash
# pw-crypto-scan.sh  -- writes the ZABBIX-KEYS "crypto" v1 file (docs/ZABBIX-KEYS.md, #pw-v1 crypto)
#   #pw-v1 crypto
#   <one line of JSON, "format":1>
#
# What the host offers on its own crypto interfaces, measured from inside the host, read-only:
#   ssh      the effective server settings from "sshd -T" (kex, ciphers, MACs, host key and public key
#            algorithms) and the type and size of the host keys (ssh-keygen -l)
#   tls      every listening TCP port is tried locally with the host's own openssl (s_client): protocol
#            versions, cipher suites (also DHE with the group size), key exchange groups, and the
#            certificate chain (key type, size, signature algorithm, SHA-256 fingerprint)
#   certfiles  certificate files on disk that web server configs and /etc/letsencrypt name
#   openssl  openssl.cnf (MinProtocol, CipherString, SECLEVEL, ...) and the crypto-policies name
#
# Cheap and bounded: at most MAX_PORTS listening endpoints (address and port; "ports_total" counts them), MAX_HS handshakes in all and HS_PORT per port, every call
# has a time limit. It sends only TLS handshakes to ports of this host (127.0.0.1 or the address the
# port listens on), never logs in and never changes anything. A part that cannot be read is listed in
# "errors"; PatchSight then shows the host as not covered for that part, never as clean.
#
# Reading /etc/ssh host keys, sshd -T and /etc/letsencrypt needs root, so this runs as root from
# pw-crypto-scan.service (daily) and writes the result atomically to /var/lib/patchsight/crypto.json
# (0644). The Zabbix UserParameter (pw-crypto.sh) only cats that file. On any failure the old file stays
# and ages out: PatchSight treats the state as unknown.
#
# Usage: pw-crypto-scan.sh [output-file]
# Test hooks (environment, for the lab and the tests): PW_CRYPTO_OPENSSL, PW_CRYPTO_SSHD,
# PW_CRYPTO_SSHKEYGEN, PW_CRYPTO_OPENSSL_CNF, PW_CRYPTO_PORTS ("port[:addr] ..." replaces the ss list),
# PW_CRYPTO_NO_CERTFILES=1, PW_CRYPTO_MAX_PORTS, PW_CRYPTO_MAX_HS, PW_CRYPTO_HS_PORT, PW_CRYPTO_TIMEOUT.
set -o pipefail
export LC_ALL=C
OUT=${1:-/var/lib/patchsight/crypto.json}
OSSL=${PW_CRYPTO_OPENSSL:-openssl}
SSHD=${PW_CRYPTO_SSHD:-}
KEYGEN=${PW_CRYPTO_SSHKEYGEN:-ssh-keygen}
MAX_PORTS=${PW_CRYPTO_MAX_PORTS:-40}
MAX_HS=${PW_CRYPTO_MAX_HS:-800}
HS_PORT=${PW_CRYPTO_HS_PORT:-200}
TMO=${PW_CRYPTO_TIMEOUT:-5}
MAX_SUITES=80
MAX_CERTFILES=30
SECZERO='ALL:COMPLEMENTOFALL:@SECLEVEL=0'

# Result file access: root and the group of the Zabbix agent user only (mode 0640). The agent user is
# "zabbix" on Debian, RHEL and Alpine packages; PW_AGENT_GROUP or PW_AGENT_USER (for example in
# /etc/patchsight/crypto-scan.env) name another one. When no group is found the file stays root-only (0600)
# and the item becomes unsupported (unknown), never world-readable.
restrict_file() {
  local f=$1 g=${PW_AGENT_GROUP:-}
  if [ -z "$g" ]; then g=$(id -gn "${PW_AGENT_USER:-zabbix}" 2>/dev/null) || g=""; fi
  if [ -n "$g" ] && chgrp -- "$g" "$f" 2>/dev/null; then
    chmod 0640 -- "$f"
  else
    echo "warning: no agent group found (set PW_AGENT_GROUP): $f stays root-only, the Zabbix item will be unsupported" >&2
    chmod 0600 -- "$f"
  fi
}

tmp=$(mktemp -d) || exit 1
trap 'rm -rf -- "$tmp"' EXIT
hs=0
errors=()

# ---- JSON helpers: ASCII only, quotes and backslashes escaped ----
jesc() { printf '%s' "$1" | tr -cd '\040-\176' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
jstr() { printf '"%s"' "$(jesc "$1")"; }
# jarr item... -> ["a","b"]
jarr() {
  local out="[" sep="" x
  for x in "$@"; do out="$out$sep\"$(jesc "$x")\""; sep=,; done
  printf '%s]' "$out"
}
# csv -> items on lines (a comma separated sshd value), max 200
csvlines() { printf '%s' "$1" | tr ',' '\n' | sed -e '/^$/d' | head -n 200; }
joinc() { local IFS=,; printf '%s' "$*"; }
note_error() { errors+=("$1"); }

lc() { printf '%s' "$1" | tr 'A-Z' 'a-z'; }
vname() {
  case "$1" in
    SSLv3) echo ssl3.0 ;; TLSv1) echo tls1.0 ;; TLSv1.1) echo tls1.1 ;; TLSv1.2) echo tls1.2 ;; TLSv1.3) echo tls1.3 ;;
    *) printf '%s' "$1" | tr 'A-Z' 'a-z' ;;
  esac
}

# ---- openssl facts ----
have_ossl=0
ossl_ver=""
if command -v "$OSSL" >/dev/null 2>&1; then
  have_ossl=1
  ossl_ver=$(timeout 10 "$OSSL" version 2>/dev/null | head -n1)
fi
ossl_major=0; ossl_minor=0
case "$ossl_ver" in
  "OpenSSL "[0-9]*)
    v=${ossl_ver#OpenSSL }; v=${v%% *}
    ossl_major=${v%%.*}; rest=${v#*.}; ossl_minor=${rest%%.*}
    case "$ossl_major$ossl_minor" in *[!0-9]*) ossl_major=0; ossl_minor=0 ;; esac ;;
esac

# ---- one s_client run: sc <args>; output in $tmp/sc.out, exit status in $SC_RC ----
ADDR=""
STARTTLS=()
SC_RC=0
sc() {
  hs=$((hs + 1)); port_hs=$((port_hs + 1))
  timeout "$TMO" "$OSSL" s_client -connect "$ADDR" "${STARTTLS[@]}" -showcerts "$@" </dev/null >"$tmp/sc.out" 2>&1
  SC_RC=$?
  return 0
}
budget_left() { [ "$hs" -lt "$MAX_HS" ] && [ "$port_hs" -lt "$HS_PORT" ]; }
sc_ok() { grep -Eq '^New, (TLSv|SSLv|DTLS)[0-9.]+, Cipher is [^(]' "$tmp/sc.out"; }
sc_proto() { sed -n 's/^New, \([A-Za-z0-9.]*\), Cipher is .*$/\1/p' "$tmp/sc.out" | head -n1; }
sc_cipher() { sed -n 's/^New, [A-Za-z0-9.]*, Cipher is \(.*\)$/\1/p' "$tmp/sc.out" | head -n1; }
sc_temp() {
  local t
  t=$(sed -n 's/^\(Peer\|Server\) Temp Key: *//p' "$tmp/sc.out" | head -n1)
  [ -n "$t" ] || t=$(sed -n 's/^Negotiated TLS1.3 group: *//p' "$tmp/sc.out" | head -n1)
  printf '%s' "$t"
}
sc_group13() { sed -n 's/^Negotiated TLS1.3 group: *//p' "$tmp/sc.out" | head -n1; }

# IANA names of the cipher suites: "TLS_..._WITH_... - OPENSSL-NAME ..."
declare -A STD
if [ "$have_ossl" -eq 1 ]; then
  while read -r std dash name _; do
    [ "$dash" = "-" ] && [ -n "$name" ] && STD["$name"]=$std
  done < <(timeout 10 "$OSSL" ciphers -stdname "$SECZERO" 2>/dev/null)
  while read -r std dash name _; do
    [ "$dash" = "-" ] && [ -n "$name" ] && STD["$name"]=$std
  done < <(timeout 10 "$OSSL" ciphers -stdname -tls1_3 2>/dev/null)
fi
stdname() { printf '%s' "${STD[$1]:-$1}"; }

# ---- certificate -> JSON object (pem file) ----
certjson() {
  local f=$1 text alg raw bits curve sig fp subj iss sans nb
  text=$(timeout 10 "$OSSL" x509 -in "$f" -noout -text 2>/dev/null) || return 1
  raw=$(printf '%s\n' "$text" | sed -n 's/^ *Public Key Algorithm: *//p' | head -n1)
  bits=$(printf '%s\n' "$text" | sed -n 's/^ *Public-Key: ([0-9]* bit).*/&/p' | head -n1 | sed 's/[^0-9]*\([0-9]*\).*/\1/')
  curve=$(printf '%s\n' "$text" | sed -n 's/^ *NIST CURVE: *//p' | head -n1)
  [ -n "$curve" ] || curve=$(printf '%s\n' "$text" | sed -n 's/^ *ASN1 OID: *//p' | head -n1)
  sig=$(printf '%s\n' "$text" | sed -n 's/^ *Signature Algorithm: *//p' | head -n1)
  case "$raw" in
    rsaEncryption | rsassaPss | RSASSA-PSS) alg=rsa ;;
    id-ecPublicKey) alg=ecdsa ;;
    ED25519) alg=ed25519; bits=256 ;;
    ED448) alg=ed448; bits=456 ;;
    dsaEncryption) alg=dsa ;;
    *) alg=$(lc "$raw"); case "$alg" in "" | *[!a-z0-9._-]*) alg=unknown ;; esac ;;
  esac
  [ "$alg" = ecdsa ] || curve=""
  fp=$(timeout 10 "$OSSL" x509 -in "$f" -noout -fingerprint -sha256 2>/dev/null | sed -n 's/^[Ss][Hh][Aa]256 Fingerprint=//p' | tr -d ':' | tr 'A-F' 'a-f')
  subj=$(timeout 10 "$OSSL" x509 -in "$f" -noout -subject -nameopt RFC2253 2>/dev/null | sed -n 's/^subject= *//p' | cut -c1-200)
  iss=$(timeout 10 "$OSSL" x509 -in "$f" -noout -issuer -nameopt RFC2253 2>/dev/null | sed -n 's/^issuer= *//p' | cut -c1-200)
  nb=$(timeout 10 "$OSSL" x509 -in "$f" -noout -enddate 2>/dev/null | sed -n 's/^notAfter=//p')
  sans=$(printf '%s\n' "$text" | sed -n '/Subject Alternative Name/{n;p;}' | tr ',' '\n' | sed -e 's/^ *//' -e '/^$/d' | head -n 5)
  local sa=() line
  while IFS= read -r line; do [ -n "$line" ] && sa+=("$line"); done <<<"$sans"
  printf '{"alg":%s,"bits":%d,"curve":%s,"sigalg":%s,"fp":%s,"subject":%s,"issuer":%s,"sans":%s,"not_after":%s}' \
    "$(jstr "$alg")" "${bits:-0}" "$(jstr "$curve")" "$(jstr "$sig")" "$(jstr "$fp")" "$(jstr "$subj")" "$(jstr "$iss")" "$(jarr "${sa[@]}")" "$(jstr "$nb")"
}

# split the PEM blocks of a file into $tmp/<prefix>N.pem (max 4); prints the count
splitpem() {
  local src=$1 prefix=$2
  awk -v p="$tmp/$prefix" '
    /-----BEGIN CERTIFICATE-----/ { if (n < 4) { n++; f = p n ".pem"; on = 1 } }
    on { print > f }
    /-----END CERTIFICATE-----/ { if (on) close(f); on = 0 }
    END { print n + 0 }' "$src"
}

# ---------------------------------------------------------------- ssh
ssh_json='{"present":false}'
sshd_ports=()
find_sshd() {
  [ -n "$SSHD" ] && { command -v "$SSHD" 2>/dev/null; return; }
  command -v sshd 2>/dev/null && return
  for p in /usr/sbin/sshd /sbin/sshd /usr/local/sbin/sshd; do [ -x "$p" ] && { echo "$p"; return; }; done
}
sshd_bin=$(find_sshd)
if [ -n "$sshd_bin" ]; then
  if timeout 15 "$sshd_bin" -T >"$tmp/sshd.t" 2>"$tmp/sshd.err" && [ -s "$tmp/sshd.t" ]; then
    getv() { awk -v k="$1" 'tolower($1) == k { sub(/^[^ ]+ +/, ""); print; exit }' "$tmp/sshd.t"; }
    mapfile -t kex < <(csvlines "$(getv kexalgorithms)")
    mapfile -t ciph < <(csvlines "$(getv ciphers)")
    mapfile -t macs < <(csvlines "$(getv macs)")
    mapfile -t hka < <(csvlines "$(getv hostkeyalgorithms)")
    mapfile -t pka < <(csvlines "$(getv pubkeyacceptedalgorithms)")
    mapfile -t sshd_ports < <(awk 'tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }' "$tmp/sshd.t" | sort -un | head -n 8)
    mapfile -t hkfiles < <(awk 'tolower($1) == "hostkey" { print $2 }' "$tmp/sshd.t" | head -n 8)
    keys=""
    ksep=""
    for hk in "${hkfiles[@]}"; do
      pub=$hk.pub
      src=""
      if [ -r "$pub" ]; then src=$pub
      elif [ -r "$hk" ] && timeout 10 "$KEYGEN" -y -f "$hk" >"$tmp/hk.pub" 2>/dev/null; then src=$tmp/hk.pub
      fi
      [ -n "$src" ] || continue
      l=$(timeout 10 "$KEYGEN" -l -f "$src" -E sha256 2>/dev/null | head -n1) || continue
      set -- $l
      kbits=$1; kfp=${2#SHA256:}; ktype=$(lc "${4//[()]/}")
      case "$kbits" in "" | *[!0-9]*) continue ;; esac
      kfph=$(printf '%s=' "$kfp" | base64 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n')
      keys="$keys$ksep{\"type\":$(jstr "$ktype"),\"bits\":$kbits,\"fp\":$(jstr "$kfph")}"
      ksep=,
    done
    ssh_json=$(printf '{"present":true,"ports":[%s],"kex":%s,"ciphers":%s,"macs":%s,"hostkeyalgorithms":%s,"pubkeyacceptedalgorithms":%s,"hostkeys":[%s]}' \
      "$(joinc "${sshd_ports[@]}")" "$(jarr "${kex[@]}")" "$(jarr "${ciph[@]}")" "$(jarr "${macs[@]}")" "$(jarr "${hka[@]}")" "$(jarr "${pka[@]}")" "$keys")
  else
    note_error "ssh: sshd -T failed: $(head -c 200 "$tmp/sshd.err" | tr '\n' ' ')"
    ssh_json='{"present":true,"ports":[],"kex":[],"ciphers":[],"macs":[],"hostkeyalgorithms":[],"pubkeyacceptedalgorithms":[],"hostkeys":[]}'
  fi
fi

# ---------------------------------------------------------------- openssl system settings
ossl_json='{"present":false}'
if [ "$have_ossl" -eq 1 ]; then
  cnf=${PW_CRYPTO_OPENSSL_CNF:-}
  if [ -z "$cnf" ]; then
    dir=$(timeout 10 "$OSSL" version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: *"\(.*\)"/\1/p')
    [ -n "$dir" ] && cnf=$dir/openssl.cnf
  fi
  settings=""
  ssep=""
  seclevel=-1
  found=false
  if [ -n "$cnf" ] && [ -r "$cnf" ]; then
    found=true
    while IFS=$'\t' read -r k v; do
      [ -n "$k" ] || continue
      settings="$settings$ssep{\"k\":$(jstr "$k"),\"v\":$(jstr "$v")}"
      ssep=,
      if [ "$k" = CipherString ]; then
        sl=$(printf '%s' "$v" | sed -n 's/.*@SECLEVEL=\([0-9]\).*/\1/p')
        [ -z "$sl" ] || seclevel=$sl
      fi
    done < <(sed -e 's/[#;].*$//' "$cnf" |
      awk -F= '{ k = $1; gsub(/^[ \t]+|[ \t]+$/, "", k);
        if (k ~ /^(MinProtocol|MaxProtocol|CipherString|Ciphersuites|Groups|Curves|SignatureAlgorithms|Options)$/) {
          v = substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t]+$/, "", v); print k "\t" v } }' | head -n 20)
  fi
  policy=""
  if [ -r /etc/crypto-policies/config ]; then
    policy=$(sed -e 's/#.*$//' /etc/crypto-policies/config | awk 'NF { print $1; exit }')
  fi
  ossl_json=$(printf '{"present":true,"version":%s,"config_found":%s,"seclevel":%d,"settings":[%s],"crypto_policy":%s}' \
    "$(jstr "$ossl_ver")" "$found" "$seclevel" "$settings" "$(jstr "$policy")")
else
  note_error "openssl: command not found; TLS cannot be tested on this host"
fi

# ---------------------------------------------------------------- tls
declare -A STARTTLS_OF=([25]=smtp [587]=smtp [143]=imap [110]=pop3 [21]=ftp [5432]=postgres [389]=ldap)
tls_items=""
tls_sep=""
untested=()
ports_total=0
ports_skipped=0
skipped_list=""
ports_tested=0
plain_ports=()

# listening endpoints: "port addr" lines, wildcard = "*"
list_ports() {
  if [ -n "${PW_CRYPTO_PORTS:-}" ]; then
    local e
    for e in $PW_CRYPTO_PORTS; do
      case "$e" in *:*) echo "${e%%:*} ${e#*:}" ;; *) echo "$e 127.0.0.1" ;; esac
    done
    return 0
  fi
  command -v ss >/dev/null 2>&1 || return 1
  ss -H -ltn 2>/dev/null | awk '{ a = $4; p = a; sub(/.*:/, "", p); sub(/:[0-9]+$/, "", a); sub(/%.*/, "", a);
    if (a == "" || a == "0.0.0.0" || a == "::" || a == "[::]" || a == "*") a = "*"; if (p ~ /^[0-9]+$/) print p, a }'
}

probe_port() {
  local port=$1 laddr=$2 conn st notes=() versions=() suites="" ssep="" groups=() chain="" csep="" status reason=""
  case "$laddr" in "*") conn=127.0.0.1 ;; *:*) conn="[${laddr//[\[\]]/}]" ;; *) conn=$laddr ;; esac
  ADDR="$conn:$port"
  st=${STARTTLS_OF[$port]:-}
  STARTTLS=()
  if [ -n "$st" ]; then
    if "$OSSL" s_client -help 2>&1 | grep -q -- "-starttls"; then STARTTLS=(-starttls "$st"); else st=""; fi
  fi
  port_hs=0
  rm -f "$tmp/okout" "$tmp/first.out"
  # default handshake; a server that only speaks legacy TLS needs the second try (security level 0)
  sc
  if sc_ok; then
    status=ok
    cp "$tmp/sc.out" "$tmp/okout"
  else
    cp "$tmp/sc.out" "$tmp/first.out"
    sc -cipher "$SECZERO"
    if sc_ok; then status=ok; cp "$tmp/sc.out" "$tmp/okout"; else status=fail; fi
  fi
  # versions and suites
  local vf vn name temp
  for vf in tls1_3 tls1_2 tls1_1 tls1 ssl3; do
    case "$vf" in
      tls1_3) vn=tls1.3 ;; tls1_2) vn=tls1.2 ;; tls1_1) vn=tls1.1 ;; tls1) vn=tls1.0 ;; ssl3) vn=ssl3.0 ;;
    esac
    if ! "$OSSL" s_client -help 2>&1 | grep -q -- " -$vf "; then
      case " ${untested[*]} " in *" $vn "*) ;; *) untested+=("$vn") ;; esac
      continue
    fi
    budget_left || { notes+=("handshake budget reached before $vn"); continue; }
    if [ "$vf" = tls1_3 ]; then
      sc -tls1_3
    else
      sc "-$vf" -cipher "$SECZERO"
    fi
    sc_ok || continue
    status=ok
    [ -s "$tmp/okout" ] || cp "$tmp/sc.out" "$tmp/okout"
    versions+=("$vn")
    local excl="" n=0 list13="TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
    while :; do
      name=$(sc_cipher)
      temp=$(sc_temp)
      suites="$suites$ssep{\"v\":\"$vn\",\"s\":$(jstr "$(stdname "$name")"),\"t\":$(jstr "$temp")}"
      ssep=,
      n=$((n + 1))
      if [ "$n" -ge "$MAX_SUITES" ]; then notes+=("more than $MAX_SUITES suites for $vn, list cut"); break; fi
      budget_left || { notes+=("handshake budget reached while listing suites of $vn"); break; }
      if [ "$vf" = tls1_3 ]; then
        list13=$(printf '%s' ":$list13:" | sed -e "s/:$name:/:/" -e 's/^:\(.*\):$/\1/' -e 's/::*/:/g')
        [ -n "$list13" ] && [ "$list13" != ":" ] || break
        sc -tls1_3 -ciphersuites "$list13"
      else
        excl="$excl:!$name"
        sc "-$vf" -cipher "$SECZERO$excl"
      fi
      sc_ok || break
    done
  done
  # groups: TLS 1.3 if offered, else TLS 1.2
  if [ "$status" = ok ]; then
    local cand=(X25519 P-256 P-384 P-521 X448) g gv
    [ "$ossl_major" -ge 3 ] && cand+=(ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192)
    { [ "$ossl_major" -gt 3 ] || { [ "$ossl_major" -eq 3 ] && [ "$ossl_minor" -ge 5 ]; }; } && cand+=(X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024)
    local v13=0 v12=0
    case " ${versions[*]} " in *" tls1.3 "*) v13=1 ;; esac
    case " ${versions[*]} " in *" tls1.2 "*) v12=1 ;; esac
    if [ "$v13" -eq 1 ] || [ "$v12" -eq 1 ]; then
      for g in "${cand[@]}"; do
        budget_left || { notes+=("handshake budget reached while testing groups"); break; }
        gv=""
        if [ "$v13" -eq 1 ]; then
          sc -tls1_3 -groups "$g"
          sc_ok && gv=tls1.3
        fi
        case "$g" in ffdhe* | *MLKEM*) ;; *)
          if [ -z "$gv" ] && [ "$v12" -eq 1 ]; then
            sc -tls1_2 -groups "$g"
            sc_ok && gv=tls1.2
          fi ;;
        esac
        [ -n "$gv" ] && groups+=("$g")
      done
    fi
  fi
  # certificate chain from the first handshake that worked
  if [ -s "$tmp/okout" ]; then
    awk '/-----BEGIN CERTIFICATE-----/ { on = 1 } on { print } /-----END CERTIFICATE-----/ { on = 0 }' "$tmp/okout" >"$tmp/chain.pem"
    local cnt i
    cnt=$(splitpem "$tmp/chain.pem" ch)
    for ((i = 1; i <= cnt; i++)); do
      local cj
      cj=$(certjson "$tmp/ch$i.pem") && { chain="$chain$csep$cj"; csep=,; }
      rm -f "$tmp/ch$i.pem"
    done
    if [ -z "$chain" ]; then notes+=("no certificate could be read"); fi
  fi
  if [ "$status" != ok ]; then
    local out=$tmp/first.out
    [ -s "$out" ] || out=$tmp/sc.out
    if [ "$SC_RC" -eq 124 ] && ! grep -Eq 'wrong version number|packet length too long|unknown protocol' "$out"; then
      status=error; reason="no answer within ${TMO}s"
    elif grep -Eqi 'wrong version number|packet length too long|unknown protocol|http/1\.|record layer failure|ssl_error_syscall' "$out"; then
      status=notls; reason="not TLS"
    elif grep -Eqi 'alert|handshake failure|no shared cipher|protocol version|no protocols available' "$out"; then
      status=error; reason=$(grep -Ei 'alert|handshake failure|no shared cipher|protocol version' "$out" | head -n1 | cut -c1-150)
    elif grep -Eqi 'read 0 bytes|unexpected eof|connection reset|errno=104' "$out"; then
      status=notls; reason="closed without a TLS answer"
    else
      status=error; reason=$(grep -Ei 'error|fail' "$out" | head -n1 | cut -c1-150)
      [ -n "$reason" ] || reason="no TLS handshake completed"
    fi
  fi
  if [ "$status" = notls ]; then
    case " ${plain_ports[*]:-} " in *" $port "*) ;; *) plain_ports+=("$port") ;; esac
    return 0
  fi
  local vl="" vsep="" gl="" x
  for x in "${versions[@]}"; do vl="$vl$vsep\"$x\""; vsep=,; done
  gl=$(jarr "${groups[@]}")
  tls_items="$tls_items$tls_sep{\"port\":$port,\"addr\":$(jstr "$laddr"),\"starttls\":$(jstr "$st"),\"status\":$(jstr "$status"),\"reason\":$(jstr "$reason"),\"versions\":[$vl],\"suites\":[$suites],\"groups\":$gl,\"chain\":[$chain],\"notes\":$(jarr "${notes[@]}")}"
  tls_sep=,
}

tls_error=""
if [ "$have_ossl" -eq 1 ]; then
  if list_ports >"$tmp/ports.txt"; then
    # one line per distinct endpoint (address AND port): two listeners on one port, for example
    # 127.0.0.1:8443 and 10.0.0.5:8443, are two different services and are both tested
    sort -u -k1,1n -k2,2 "$tmp/ports.txt" >"$tmp/ports.u"
    while read -r p a; do
      [ -n "$p" ] || continue
      ports_total=$((ports_total + 1))
      skip=0
      for sp in "${sshd_ports[@]}"; do [ "$sp" = "$p" ] && skip=1; done
      [ "$skip" -eq 0 ] || continue
      if [ "$ports_total" -gt "$MAX_PORTS" ] || [ "$hs" -ge "$MAX_HS" ]; then
        ports_skipped=$((ports_skipped + 1))
        if [ "$ports_skipped" -le 10 ]; then skipped_list="$skipped_list${skipped_list:+, }$a:$p"; fi
        continue
      fi
      ports_tested=$((ports_tested + 1))
      probe_port "$p" "$a"
    done <"$tmp/ports.u"
    if [ "$ports_skipped" -gt 0 ]; then
      first10=""
      if [ "$ports_skipped" -gt 10 ]; then first10=", first 10"; fi
      note_error "tls: $ports_skipped listening endpoint(s) not tested (limit of endpoints or handshakes reached$first10): $skipped_list"
    fi
  else
    tls_error="ss not found or failed: listening ports unknown"
    note_error "tls: $tls_error"
  fi
fi

# ---------------------------------------------------------------- certificate files
certfiles=""
cf_sep=""
if [ "$have_ossl" -eq 1 ] && [ -z "${PW_CRYPTO_NO_CERTFILES:-}" ]; then
  {
    for d in /etc/letsencrypt/live/*/cert.pem; do [ -r "$d" ] && echo "$d"; done
    for f in /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* /etc/apache2/sites-enabled/*.conf /etc/apache2/apache2.conf /etc/apache2/conf-enabled/*.conf /etc/apache2/mods-enabled/ssl.conf /etc/httpd/conf.d/*.conf; do
      [ -f "$f" ] && [ -r "$f" ] && sed -n -e 's/[#].*$//' -e 's/^ *ssl_certificate  *\([^; ]*\);.*/\1/p' -e 's/^ *SSLCertificateFile  *"\{0,1\}\([^" ]*\)"\{0,1\}.*/\1/p' "$f"
    done
  } 2>/dev/null | grep -E '^/[A-Za-z0-9._+/@-]*$' | sort -u | head -n "$MAX_CERTFILES" >"$tmp/certfiles.txt"
  while read -r f; do
    [ -r "$f" ] || continue
    cnt=$(splitpem "$f" cf)
    [ "$cnt" -ge 1 ] || continue
    cj=$(certjson "$tmp/cf1.pem") || continue
    certfiles="$certfiles$cf_sep{\"path\":$(jstr "$f"),\"cert\":$cj}"
    cf_sep=,
    rm -f "$tmp/cf1.pem" "$tmp/cf2.pem" "$tmp/cf3.pem" "$tmp/cf4.pem"
  done <"$tmp/certfiles.txt"
fi

# ---------------------------------------------------------------- assemble
gen=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ut=""
usep=""
for x in "${untested[@]}"; do ut="$ut$usep\"$x\""; usep=,; done
mkdir -p -- "$(dirname -- "$OUT")" || exit 1
{
  echo "#pw-v1 crypto"
  printf '{"format":1,"generated":"%s","openssl":%s,"ssh":%s,' "$gen" "$ossl_json" "$ssh_json"
  printf '"tls":{"ports_total":%d,"ports_tested":%d,"handshakes":%d,"untested_versions":[%s],"plain_ports":[%s],"endpoints":[%s]},' \
    "$ports_total" "$ports_tested" "$hs" "$ut" "$(joinc "${plain_ports[@]}")" "$tls_items"
  printf '"certfiles":[%s],"errors":%s}\n' "$certfiles" "$(jarr "${errors[@]}")"
} >"$tmp/out.json" || exit 1
[ -s "$tmp/out.json" ] || exit 1
(umask 077; cat -- "$tmp/out.json" >"$OUT.new") && restrict_file "$OUT.new" && mv -f -- "$OUT.new" "$OUT"
