#!/bin/sh
# Job install-real: install.sh on a real Ubuntu VM (systemd as PID 1) with the real zabbix-agent2 package.
# shellcheck disable=SC2016,SC2154,SC1091 # sh -c scripts take their arguments; variables come from lib.sh
# Run as root. Steps: refusal, install with all options, what the agent itself reports, idempotence, upgrade,
# a broken root helper, switching it off.
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
# shellcheck source=ci/agent-real/lib.sh
. "$repo/ci/agent-real/lib.sh"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
PW_HOST=ci-agent-real
PW_SERVER=192.0.2.10 # TEST-NET-1, never reachable; the agent keeps running without a server
args="--server $PW_SERVER --hostname $PW_HOST --active-only --lang-scan --crypto-scan --firmware-scan --discover-scan"
trap drop_fake_sock EXIT

install_agent_apt
make_probe
ensure_docker_sock

echo "== refusal: local Server= on a Docker host"
before=$(sha256sum <"$conf")
install_sh --server "$PW_SERVER" --hostname "$PW_HOST"
check "refused with a non-zero exit" test "$rc" -ne 0
check "message says Nothing was changed" said "Nothing was changed"
check "message names the local Server= entry" said "admits local users"
check "agent config is unchanged" test "$(sha256sum <"$conf")" = "$before"
check "no scripts and no patchsight.conf were installed" sh -c '[ ! -e /usr/local/lib/patchsight ] && [ ! -e /etc/zabbix/zabbix_agent2.d/patchsight.conf ]'

echo "== install with all scans and the root helper"
make_leftovers
# shellcheck disable=SC2086
install_sh $args --root-helper
check "install.sh exits 0" test "$rc" -eq 0
check "install.sh reports a working root helper" said "root helper works"
check "install.sh restarted the agent" said "restarted zabbix-agent2"
end_state_systemd

echo "== what the Zabbix agent itself answers (UserParameter, user zabbix)"
run sudo -u zabbix timeout 60 zabbix_agent2 -c "$conf" -t patchsight.agent.bundle
check "agent item patchsight.agent.bundle is the expected fingerprint" said "$(bundle_expected)"
run sudo -u zabbix timeout 60 zabbix_agent2 -c "$conf" -t patchsight.unmanaged.files
out=$(printf '%s\n' "$out" | sed -n 's/.*#pw-gz1 \([A-Za-z0-9+\/=]*\).*/\1/p' | base64 -d | gzip -dc)
check "agent item patchsight.unmanaged.files: @root-helper ok" outmatch '^@root-helper ok [0-9][0-9]*$'
check "agent item patchsight.unmanaged.files: probe is listed" outline /opt/pw-ci-probe

echo "== second run, without --root-helper: keeps the helper and changes nothing"
pid=$(systemctl show -p MainPID --value zabbix-agent2)
# shellcheck disable=SC2086
install_sh $args
check "second run: exit 0" test "$rc" -eq 0
check "second run says nothing to change" said "nothing to change"
check "second run does not restart the agent" test "$(systemctl show -p MainPID --value zabbix-agent2)" = "$pid"
check_helper_on

echo "== upgrade: a changed script is put back and the agent restarts"
echo '# tampered' >>"$lib/pw-dpkg.sh"
run as_zabbix "$lib/pw-bundle.sh"
check "a changed script changes the fingerprint" test "$out" != "$(bundle_expected)"
# shellcheck disable=SC2086
install_sh $args
check "upgrade run: updated the changed script" said "updated $lib/pw-dpkg.sh"
check "upgrade run: restarted the agent" said "restarted zabbix-agent2"
check_files

echo "== broken root helper: the installer fails and the folders stay not scanned"
chmod 666 /etc/patchsight/root-read.paths
# shellcheck disable=SC2086
install_sh $args
check "install.sh exits non-zero" test "$rc" -ne 0
check "message says the root helper does not work" said "the root helper does not work"
unmanaged
check "unmanaged-files: @root-helper failed" outmatch '^@root-helper failed '
check "unmanaged-files: probe is reported @unreadable" outline "@unreadable /opt/pw-ci-probe"
chmod 644 /etc/patchsight/root-read.paths
# shellcheck disable=SC2086
install_sh $args
check "repaired: install.sh exits 0" test "$rc" -eq 0
check_helper_on

echo "== --no-root-helper removes it"
# shellcheck disable=SC2086
install_sh $args --no-root-helper
check "--no-root-helper exits 0" test "$rc" -eq 0
check_helper_off
check "zabbix-agent2 still runs" systemctl is-active --quiet zabbix-agent2

finish install-real
