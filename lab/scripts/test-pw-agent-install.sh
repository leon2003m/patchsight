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
# run as real root, the namespace still sees the real files: hide what the installer and the playbook delete or read
for hide in /etc/sudoers.d /etc/patchsight /var/lib/patchsight; do
  if [ -d "$hide" ]; then mount -t tmpfs tmpfs "$hide"; fi
done
export PW_HELPER_ETC="$tmp/h/etc" PW_HELPER_STATE="$tmp/h/state" PW_HELPER_UNITS="$tmp/h/units"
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

# A config without a final newline: the new key must get its own line.
fresh_usretc
printf 'Hostname=keep-me\nLogFileSize=10' >"$etc"
inst --active-only
check "etc layout: no final newline keeps the last line" has "$etc" LogFileSize=10
check "etc layout: no final newline adds ServerActive on its own line" has "$etc" ServerActive=proxy.example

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

# Root helper, with fake systemctl, getent, setpriv and getenforce. The service is not faked away: "start" runs
# the installed writer (its fixed paths moved into the temp folder) and setpriv runs the installed reader, so the
# install passes only when a result that the reader accepts was really published.
mkdir -p "$tmp/fake" "$tmp/scan" /run/systemd/system   # the last one: the installer wants systemd as the init system
cat >"$tmp/fake/systemctl" <<'EOT'
#!/bin/sh
echo "$*" >>"$FAKE_LOG"
# the files that are still there when the service is stopped
case "$*" in "stop pw-root-read.service") [ -f "$PW_HELPER_UNITS/pw-root-read.service" ] && [ -f "$PW_HELPER_STATE/root-read.txt" ] && echo "files-present" >>"$FAKE_LOG" ;; esac
case "$*" in
  "start pw-root-read.service")
    sed -e "s|/etc/patchsight/|$PW_HELPER_ETC/|g" -e "s|/var/lib/patchsight/|$PW_HELPER_STATE/|g" \
      -e "s|^getent=getent\$|getent=$FAKE_DIR/getent|" /usr/local/lib/patchsight/pw-root-read.sh >"$FAKE_DIR/writer.sh"
    bash "$FAKE_DIR/writer.sh" begin || exit 1
    [ "${FAKE_START_RC:-0}" -eq 0 ] || exit "$FAKE_START_RC" # like a sandbox that cannot be set up
    exec bash "$FAKE_DIR/writer.sh" ;;
esac
exit 0
EOT
cat >"$tmp/fake/getent" <<'EOT'
#!/bin/sh
case "$1 ${2:-}" in
  "group "*) echo "zabbix:x:0:" ;;
  "passwd "*) echo "zabbix:x:998:0::/:/bin/false" ;;
esac
EOT
cat >"$tmp/fake/setpriv" <<'EOT'
#!/bin/sh
for a; do script=$a; done
PW_ROOT="$FAKE_DIR/../scan" PW_ROOT_HELPER_FLAG="$PW_HELPER_ETC/root-helper.enabled" \
  PW_ROOT_RESULT="$PW_HELPER_STATE/root-read.txt" exec bash "$script"
EOT
printf '#!/bin/sh\necho "${FAKE_SELINUX:-Disabled}"\n' >"$tmp/fake/getenforce"
realid=$(command -v id)
printf '#!/bin/sh\n[ "$*" = "-g zabbix" ] && { echo 0; exit 0; }\nexec %s "$@"\n' "$realid" >"$tmp/fake/id"
chmod +x "$tmp/fake"/*
export FAKE_LOG="$tmp/fake.log" FAKE_DIR="$tmp/fake"
oldpath=$PATH
PATH=$tmp/fake:$PATH
helper_fresh() { rm -rf "$tmp/h" /run/patchsight-root-read; mkdir -p "$PW_HELPER_UNITS" "$PW_HELPER_STATE"; : >"$FAKE_LOG"; fresh_usretc 10.0.0.1; }
helper_fresh
if [ -d /etc/sudoers.d ]; then : >/etc/sudoers.d/patchsight-root-read; fi
rm -rf /usr/local/lib/patchsight
inst --root-helper
check "root helper: install succeeds" sh -c '[ "$1" -eq 0 ]' sh "$rc"
check "root helper: says it works" said "root helper works"
check "root helper: the service is enabled too (one run at every boot)" has "$FAKE_LOG" "enable pw-root-read.service"
# The fake setpriv does not drop privileges: this test runs as the only mapped user of a user namespace, which
# cannot become another account. So the file mode and group of the published result are checked directly (the real
# service under systemd and the read as the user zabbix are checked on a lab host).
echo "NOTE  test-pw-agent-install: privileges are NOT dropped here, the result file mode and group are checked instead"
check "root helper: the result has mode 0640 and the agent group" sh -c '[ "$(stat -c "%a %g" "$1/root-read.txt")" = "640 0" ]' sh "$PW_HELPER_STATE"
check "root helper: a result of a finished run is there" sh -c 'grep -q "^#pw-v1 root-read-end" "$1/root-read.txt" && grep -q "^done " /run/patchsight-root-read/state' sh "$PW_HELPER_STATE"
if [ -d /etc/sudoers.d ]; then
  check "root helper: the sudo rule is deleted before the scripts are copied" sh -c 'printf "%s\n" "$1" | awk "/deleted .*sudoers/ { s = NR } /^updated .*pw-root-read[.]sh/ { u = NR } END { exit !(s && u && s < u) }"' sh "$out"
fi
inum=$(stat -c %i "$PW_HELPER_STATE/root-read.txt")
: >"$FAKE_LOG"
inst --root-helper
check "root helper: a second run changes nothing" said "nothing to change"
check "root helper: a second run deletes no result" test -s "$PW_HELPER_STATE/root-read.txt"
check "root helper: the second result was published by rename" sh -c '[ "$(stat -c %i "$1")" != "$2" ]' sh "$PW_HELPER_STATE/root-read.txt" "$inum"
export FAKE_START_RC=1
inst --root-helper
check "root helper: a failed service start fails the install" sh -c '[ "$1" -ne 0 ]' sh "$rc"
check "root helper: no success claim after a failed start" sh -c '! printf "%s" "$1" | grep -q "root helper works"' sh "$out"
unset FAKE_START_RC
helper_fresh
export FAKE_SELINUX=Enforcing
inst --root-helper
check "root helper: SELinux enforcing is not claimed as working" sh -c '! printf "%s" "$1" | grep -q "root helper works"' sh "$out"
check "root helper: SELinux enforcing says how to check" said "ausearch -m avc"
unset FAKE_SELINUX
helper_fresh
fresh_usretc
inst --root-helper
check "root helper: a local Server= is refused" refused "root helper listings"
check "root helper: nothing was switched on" test ! -e "$PW_HELPER_ETC/root-helper.enabled"
inst --root-helper --allow-local-passive
check "root helper: --allow-local-passive accepts it" test "$rc" -eq 0
inst --root-helper --active-only
check "root helper: --active-only passes" test "$rc" -eq 0
: >"$FAKE_LOG"
inst --no-root-helper
check "root helper: the service is stopped before the files are deleted" has "$FAKE_LOG" files-present
check "root helper: removed" sh -c '[ ! -e "$1/pw-root-read.service" ] && [ ! -e "$2/root-read.txt" ] && [ ! -e "$3/root-helper.enabled" ]' sh "$PW_HELPER_UNITS" "$PW_HELPER_STATE" "$PW_HELPER_ETC"

# An implicit upgrade (only the switch file of the old version) never stops halfway: every refusal comes before the
# first change, and it says so.
old_upgrade() { # <Server value>: a host as the sudo version left it
  helper_fresh
  fresh_usretc "$1"
  mkdir -p "$PW_HELPER_ETC" /usr/local/lib/patchsight
  : >"$PW_HELPER_ETC/root-helper.enabled"
  printf 'old\n' >/usr/local/lib/patchsight/pw-root-read.sh
  if [ -d /etc/sudoers.d ]; then : >/etc/sudoers.d/patchsight-root-read; fi
}
untouched() { [ "$(cat /usr/local/lib/patchsight/pw-root-read.sh)" = old ] && [ ! -e "$drop" ] && { [ ! -d /etc/sudoers.d ] || [ -e /etc/sudoers.d/patchsight-root-read ]; }; }
old_upgrade 127.0.0.1
inst
check "upgrade: the default local Server= refuses the whole run" refused "Nothing was changed"
check "upgrade: refused before anything changed (scripts, sudo rule, units)" untouched
check "upgrade: the refusal names the ways out" said "--allow-local-passive"
old_upgrade 10.0.0.1
mkdir -p "$dir"; printf 'Server=127.0.0.1\n' >"$dir/zz-other.conf"; printf 'Include=%s/*.conf\n' "$dir" >>"$vendor"
inst
check "upgrade: a local Server= in an included file is seen too" refused "Nothing was changed"
check "upgrade: that refusal changed nothing" untouched
old_upgrade 10.0.0.1
rm -f "$vendor"; printf 'Server=10.0.0.1\nInclude=%s/*.conf\n' "$dir" >"$etc"; printf 'Server=127.0.0.1\n' >"$dir/zz-other.conf"
inst
check "upgrade: /etc layout: a local Server= in an included file is refused" refused "Nothing was changed"
old_upgrade 10.0.0.1
nosp=$tmp/nosetpriv; mkdir -p "$nosp"
for f in /usr/bin/* /bin/*; do [ "${f##*/}" = setpriv ] || [ -e "$nosp/${f##*/}" ] || ln -s "$f" "$nosp/${f##*/}"; done
for f in "$tmp/fake"/*; do [ "${f##*/}" = setpriv ] || ln -sf "$f" "$nosp/${f##*/}"; done   # the fakes win
saved=$PATH; PATH=$nosp
inst
PATH=$saved
check "upgrade: a missing setpriv refuses before any change" refused "needs setpriv"
check "upgrade: that refusal changed nothing" untouched
rm -rf /run/systemd/system
old_upgrade 10.0.0.1
inst
check "upgrade: without systemd as init the helper is switched off with a warning, nothing aborts" sh -c '[ "$1" -eq 0 ] && [ ! -e "$2/root-helper.enabled" ]' sh "$rc" "$PW_HELPER_ETC"
check "upgrade: that warning says why" said "needs systemd"
old_upgrade 10.0.0.1
inst --root-helper
check "root helper: --root-helper without systemd as init is refused before any change" refused "needs systemd"
check "root helper: that refusal changed nothing" untouched
mkdir -p /run/systemd/system
PATH=$oldpath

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
  rm /run/docker.sock
  fresh_usretc
  play --check -e pw_root_helper=true
  check "play root helper: local Server= is refused" said "lets local users"
  rm -rf /run/systemd/system
  fresh_usretc 10.0.0.1
  play --check -e pw_root_helper=true
  check "play root helper: no systemd as init is refused before any change" said "needs the root helper"
  mkdir -p /run/systemd/system
fi

[ "$fail" -eq 0 ] && echo "test-pw-agent-install: all tests passed"
exit "$fail"
