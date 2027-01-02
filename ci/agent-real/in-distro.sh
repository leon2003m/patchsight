#!/bin/sh
# Job install-distros, inside the container (repo at /src, read-only): a stub agent, install.sh, the item scripts.
# shellcheck disable=SC2016,SC2154,SC1091 # sh -c scripts take their arguments; variables come from lib.sh
# The Zabbix agent itself is a stub here (config, user and a sleeping unit): the test is about install.sh and the scripts,
# and not every distro ships zabbix-agent2 in its own repositories. The real agent is tested in install-real.
# There is no sudo in these images: nothing of the agent may need it.
# Usage: in-distro.sh <debian|rpm|alpine>
set -eu
family=$1
repo=/src
# shellcheck source=ci/agent-real/lib.sh
. "$repo/ci/agent-real/lib.sh"
PW_HOST=ci-$family
PW_SERVER=zbx.example
. /etc/os-release
echo "== $PRETTY_NAME ($family)"

# stub agent: user, config (package defaults), and a unit that only sleeps
if command -v useradd >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin zabbix
else
  addgroup -S zabbix
  adduser -S -G zabbix -H -s /sbin/nologin zabbix
fi
mkdir -p "$confd"
printf '# Server=\nServer=127.0.0.1\nServerActive=127.0.0.1\nHostname=Zabbix server\nInclude=/etc/zabbix/zabbix_agent2.d/*.conf\n' >"$conf"
systemd=0
if [ -d /run/systemd/system ]; then
  systemd=1
  printf '[Unit]\nDescription=stub zabbix-agent2\n[Service]\nUser=zabbix\nExecStart=/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n' \
    >"$units/zabbix-agent2.service"
  systemctl daemon-reload
  systemctl enable --now zabbix-agent2
fi
[ "$family" = alpine ] || [ "$systemd" -eq 1 ] || { echo "systemd is not running in the $family image" >&2; exit 1; }
make_probe

echo "== refusal: a bad --server value changes nothing"
before=$(sha256sum <"$conf")
run sh "$agent/install.sh" --server 'bad host' --hostname "$PW_HOST"
check "bad --server is refused" test "$rc" -ne 0
check "message names --server" said "--server has a character that is not allowed"
check "nothing was installed" sh -c '[ ! -e /usr/local/lib/patchsight ] && [ ! -e /etc/zabbix/zabbix_agent2.d/patchsight.conf ]'
for v in 'a$b' 'a/b' "$(printf 'a\nb')"; do
  run sh "$agent/install.sh" --server "$v" --hostname "$PW_HOST"
  check "--server with a forbidden character is refused" said "--server has a character that is not allowed"
done
run sh "$agent/install.sh" --server "$PW_SERVER" --hostname 'bad/host'
check "bad --hostname is refused" said "--hostname is not a valid Zabbix host name"
check "agent config is unchanged" test "$(sha256sum <"$conf")" = "$before"

if [ "$systemd" -eq 1 ]; then
  echo "== install with all scans and the root helper (systemd)"
  args="--server $PW_SERVER --hostname $PW_HOST --active-only --lang-scan --crypto-scan --firmware-scan --discover-scan"
  make_leftovers
  # shellcheck disable=SC2086
  install_sh $args --root-helper
  check "install.sh exits 0" test "$rc" -eq 0
  end_state_systemd
  # shellcheck disable=SC2086
  install_sh $args
  check "second run changes nothing" said "nothing to change"
  check_helper_on
  # shellcheck disable=SC2086
  install_sh $args --no-root-helper
  check "--no-root-helper exits 0" test "$rc" -eq 0
  check_helper_off
else
  echo "== no systemd (OpenRC distro): scans and the root helper are refused before any change"
  for opt in --lang-scan --crypto-scan --firmware-scan --discover-scan; do
    run sh "$agent/install.sh" --server "$PW_SERVER" --hostname "$PW_HOST" --active-only "$opt"
    check "$opt is refused without systemd" test "$rc" -ne 0
    check "message says the scan timers need systemd" said "the scan timers need systemd"
    check "message says Nothing was changed" said "Nothing was changed"
  done
  run sh "$agent/install.sh" --server "$PW_SERVER" --hostname "$PW_HOST" --active-only --root-helper
  check "--root-helper is refused without systemd" test "$rc" -ne 0
  check "message says the root helper needs systemd" said "--root-helper needs systemd"
  check "after the refusals: agent config is unchanged" test "$(sha256sum <"$conf")" = "$before"
  check "after the refusals: nothing was installed" sh -c '[ ! -e /usr/local/lib/patchsight ] && [ ! -e /etc/zabbix/zabbix_agent2.d/patchsight.conf ]'

  echo "== plain install"
  make_leftovers
  # No OpenRC in the image: --no-restart, the agent restart is the admin's job then.
  run sh "$agent/install.sh" --server "$PW_SERVER" --hostname "$PW_HOST" --active-only --no-restart
  check "plain install works" test "$rc" -eq 0
  check "install.sh says to restart the agent yourself" said "restart zabbix-agent2 yourself"
  check_files
  check "no systemd unit was written" sh -c '! ls /etc/systemd/system/pw-* >/dev/null 2>&1'

  echo "== a host that had the root helper (sudo version) and has no systemd"
  mkdir -p /etc/patchsight "$state"
  : >/etc/patchsight/root-helper.enabled
  printf '#pw-v1 root-read\n' >"$state/root-read.txt"
  run sh "$agent/install.sh" --server "$PW_SERVER" --hostname "$PW_HOST" --active-only --no-restart
  check "upgrade works" test "$rc" -eq 0
  check "upgrade warns that the helper is switched off" said "the root helper needs systemd now: it is switched off"
  check "switch file and old result are removed" sh -c '[ ! -e /etc/patchsight/root-helper.enabled ] && [ ! -e /var/lib/patchsight/root-read.txt ]'
  unmanaged
  check "unmanaged-files: exit 0" test "$rc" -eq 0
  check "unmanaged-files: no @root-helper line" not outmatch '^@root-helper'
  check "unmanaged-files: probe is reported @unreadable (not scanned, not clean)" outline "@unreadable /opt/pw-ci-probe"

  echo "== the scan items report 'unknown', never an empty result"
  for s in lang crypto firmware; do
    run as_zabbix "$lib/pw-compress.sh pw-$s.sh"
    check "patchsight $s item fails and has no value" sh -c '[ "$1" -ne 0 ] && ! printf "%s\n" "$2" | grep -q "^#pw-"' sh "$rc" "$out"
  done
fi

echo "== item scripts as the user zabbix (working directory /)"
# plain_of <script>: run pw-compress.sh for it and print the decompressed text
plain_of() { as_zabbix "$lib/pw-compress.sh $1" | sed 's/^#pw-gz1 //' | base64 -d | gzip -dc; }
case $family in debian) own=dpkg ;; rpm) own=rpm ;; alpine) own=apk ;; esac
for pm in dpkg rpm pacman apk; do
  run as_zabbix "$lib/pw-compress.sh pw-$pm.sh"
  check "pw-$pm.sh via pw-compress.sh: exit 0 and #pw-gz1 output" sh -c '[ "$1" -eq 0 ] && printf "%s\n" "$2" | grep -q "^#pw-gz1 "' sh "$rc" "$out"
  out=$(plain_of "pw-$pm.sh" 2>&1 || true)
  if [ "$pm" = "$own" ]; then
    check "pw-$pm.sh lists the packages of this distro (bash, no @absent)" sh -c 'printf "%s\n" "$1" | grep -qw bash && ! printf "%s\n" "$1" | grep -q "^@absent"' sh "$out"
  else
    check "pw-$pm.sh answers @absent here" outmatch '^@absent'
  fi
done
run as_zabbix "$lib/pw-virt-container.sh"
check "pw-virt-container.sh sees the docker container" test "$out" = docker

finish "install-distros $PW_HOST"
