#!/bin/sh
# Tests lab/agent/install.sh (and, when ansible-playbook is there, playbooks/agent-install.yml) against temp configs:
# the /etc layout and the /usr/etc layout (SUSE 16). It runs as fake root in a user and mount namespace
# (unshare -rm) with an empty /usr/local/lib and /run, so it changes nothing on this machine. Needs python3.
# shellcheck disable=SC2016,SC2317 # check() runs helpers indirectly; sh -c scripts take their arguments
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
if [ "${PW_IN_NS:-}" != 1 ]; then
  if ! unshare -rm true 2>/dev/null; then echo "SKIP test-pw-agent-install: no user namespaces here"; exit 0; fi
  PW_IN_NS=1 exec unshare -rm sh "$0"
fi
ansible=$(command -v ansible-playbook || true)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# The tool may live under /usr/local, so only its lib folder is hidden.
mount -t tmpfs tmpfs /usr/local/lib
mount -t tmpfs tmpfs /run
fail=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; printf '%s\n' "$out" | tail -n 15; fail=1; }
check() { l=$1; shift; if "$@"; then ok "$l"; else bad "$l"; fi; }
has() { grep -qxF -- "$2" "$1"; }
said() { printf '%s' "$out" | grep -qF -- "$1"; }

etc=$tmp/etc/zabbix_agent2.conf
dir=$tmp/etc/zabbix_agent2.d
vendor=$tmp/usr-etc/zabbix_agent2.conf
sysconfig=$tmp/sysconfig
drop=$dir/zz-patchsight-agent.conf

fresh_usretc() { # [Server value]
  rm -rf "${tmp:?}/etc" "$tmp/usr-etc" "$sysconfig"
  mkdir -p "$dir" "$tmp/usr-etc/zabbix_agent2.d/plugins.d"
  printf '# Server=\nServer=%s\nServerActive=127.0.0.1\nHostname=Zabbix server\nInclude=%s\nInclude=%s\nInclude=%s\n' "${1:-127.0.0.1}" \
    "$tmp/usr-etc/zabbix_agent2.d/plugins.d/*.conf" "$tmp/usr-etc/zabbix_agent2.d/*.conf" "$dir/*.conf" >"$vendor"
  vendorsum=$(sha256sum <"$vendor")
}
vendor_same() { [ "$(sha256sum <"$vendor")" = "$vendorsum" ]; }
inst() {
  rc=0
  out=$(PW_CONF=$etc PW_CONF_DIR=$dir PW_VENDOR_CONF=$vendor PW_SYSCONFIG=$sysconfig \
    sh "$repo/lab/agent/install.sh" --server proxy.example --no-restart "$@" 2>&1) || rc=$?
}
refused() { [ "$rc" -ne 0 ] && said "$1" && [ ! -e "$drop" ] && [ ! -e "$dir/patchsight.conf" ]; }

# /etc layout: unchanged behaviour, no drop-in even when a package file exists.
fresh_usretc
printf 'Server=10.0.0.1\nServerActive=old\nHostname=keep-me\n' >"$etc"
inst --active-only
check "etc layout: main config is edited" has "$etc" ServerActive=proxy.example
check "etc layout: Server line is deleted" sh -c '! grep -q "^Server=" "$1"' sh "$etc"
check "etc layout: Hostname is kept" has "$etc" Hostname=keep-me
check "etc layout: no drop-in" test ! -e "$drop"
inst --active-only
check "etc layout: second run changes nothing" said "nothing to change"

fresh_usretc
umask 077
inst --hostname web1
umask 022
check "usr/etc: install succeeds" test "$rc" -eq 0
check "usr/etc: ServerActive in the drop-in" has "$drop" ServerActive=proxy.example
check "usr/etc: Hostname in the drop-in" has "$drop" Hostname=web1
check "usr/etc: Timeout in the drop-in" has "$drop" Timeout=30
check "usr/etc: drop-in is 0644 even with umask 077" test "$(stat -c %a "$drop")" = 644
check "usr/etc: Server is left alone" sh -c '! grep -q "^Server=" "$1"' sh "$drop"
check "usr/etc: package file untouched" vendor_same
inst
check "usr/etc: second run without --hostname changes nothing" said "nothing to change"
check "usr/etc: given Hostname stays" has "$drop" Hostname=web1
inst --active-only
check "usr/etc: active-only writes an empty Server=" has "$drop" Server=
inst --active-only
check "usr/etc: active-only is idempotent" said "nothing to change"
check "usr/etc: package file untouched after active-only" vendor_same

fresh_usretc
inst
check "usr/etc: package Hostname is kept without --hostname" sh -c '! grep -q "^Hostname=" "$1"' sh "$drop"

fresh_usretc
inst --server '[fe80::1]'
inst --server '[fe80::1]'
check "a server with brackets is idempotent" said "nothing to change"

fresh_usretc; rm "$vendor"
inst
check "no config at all is refused" refused "not found"
fresh_usretc; printf 'CONFFILE="/srv/own.conf"\n' >"$sysconfig"
inst
check "another CONFFILE in sysconfig is refused" refused "sets CONFFILE=/srv/own.conf"
fresh_usretc; printf 'CONFFILE=%s\n' "$vendor" >"$sysconfig"
inst
check "the package CONFFILE in sysconfig is fine" test "$rc" -eq 0
fresh_usretc; sed -i "\\|^Include=$dir|d" "$vendor"
inst
check "no Include of the drop-in folder is refused" refused "no Include= line"
fresh_usretc; echo 'Server=10.0.0.9' >"$dir/zzz-own.conf"
inst
check "a later drop-in that would win is refused" refused "is read after"

# Docker host: the Server= in force counts, wherever it is set.
python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' /run/docker.sock
fresh_usretc
inst
check "docker: local Server= of the package file is refused" refused "admits local users (127.0.0.1"
inst --active-only
check "docker: active-only passes" test "$rc" -eq 0
inst
check "docker: the empty Server= of the drop-in counts on the next run" test "$rc" -eq 0
fresh_usretc 10.0.0.1; echo 'Server = localhost' >"$dir/10-own.conf"
inst
check "docker: local Server= of a drop-in is refused" refused "admits local users (localhost"
fresh_usretc 10.0.0.1
inst
check "docker: remote Server= passes" test "$rc" -eq 0

if [ -z "$ansible" ]; then
  echo "SKIP  playbook part: no ansible-playbook"
else
  src=$tmp/src
  mkdir "$src"
  echo 'UserParameter=x,true' >"$src/patchsight.conf"
  echo '#!/bin/sh' >"$src/pw-test.sh"
  play() {
    rc=0
    out=$(ANSIBLE_INVENTORY=$repo/ci/playbook-lint/inventory.ini ANSIBLE_LOCAL_TEMP=$tmp/at ANSIBLE_REMOTE_TEMP=$tmp/ar \
      ANSIBLE_HOME=$tmp/ah "$ansible" -e pw_hosts=dummy-host -e ansible_become=false -e pw_restart_agent=false \
      -e pw_docker_proxy=false -e "pw_agent_conf=$etc" -e "pw_agent_conf_dir=$dir" -e "pw_agent_vendor_conf=$vendor" \
      -e "pw_agent_sysconfig=$sysconfig" -e "pw_agent_src=$src" "$@" "$repo/playbooks/agent-install.yml" 2>&1) || rc=$?
  }
  unchanged() { [ "$rc" -eq 0 ] && said "changed=0 "; }
  rm /run/docker.sock

  fresh_usretc
  play --check -e pw_zabbix_server=proxy.example -e pw_zabbix_hostname=web1
  check "play usr/etc: check mode works and writes nothing" sh -c '[ "$1" -eq 0 ] && [ ! -e "$2" ]' sh "$rc" "$drop"
  play -e pw_zabbix_server=proxy.example -e pw_force_server_active=true -e pw_zabbix_hostname=web1 -e pw_active_only=true
  check "play usr/etc: run succeeds" test "$rc" -eq 0
  check "play usr/etc: ServerActive" has "$drop" ServerActive=proxy.example
  check "play usr/etc: Hostname" has "$drop" Hostname=web1
  check "play usr/etc: empty Server=" has "$drop" Server=
  check "play usr/etc: package file untouched" vendor_same
  play -e pw_zabbix_server=proxy.example -e pw_force_server_active=true -e pw_zabbix_hostname=web1 -e pw_active_only=true
  check "play usr/etc: second run changes nothing" unchanged
  play
  check "play usr/etc: run without variables keeps the values" unchanged
  inst --hostname web1 --active-only
  check "install.sh after the playbook keeps the drop-in values" sh -c 'grep -qx "Hostname=web1" "$1" && grep -qx "Server=" "$1"' sh "$drop"

  fresh_usretc
  printf 'ServerActive=old\n' >"$etc"
  play
  check "play etc layout: no drop-in" sh -c '[ "$1" -eq 0 ] && [ ! -e "$2" ]' sh "$rc" "$drop"

  fresh_usretc; printf 'CONFFILE=/srv/own.conf\n' >"$sysconfig"
  play
  check "play: another CONFFILE is refused" said "refusing: $sysconfig sets CONFFILE"
  fresh_usretc; rm "$vendor"
  play
  check "play: no config at all is refused" said "refusing: $etc not found"
  fresh_usretc; echo 'Hostname=x' >"$dir/zzz-own.conf"
  play
  check "play: a later drop-in that would win is refused" sh -c '[ "$1" -ne 0 ] && [ ! -e "$2" ]' sh "$rc" "$drop"

  python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' /run/docker.sock
  fresh_usretc
  play --check -e pw_docker_proxy=true
  check "play docker: local Server= of the package file is refused" said "lets local users"
fi

[ "$fail" -eq 0 ] && echo "test-pw-agent-install: all tests passed"
exit "$fail"
