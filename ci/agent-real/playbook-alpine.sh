#!/bin/sh
# Job playbook (part 2): the playbook on Alpine, which has no systemd. Runs INSIDE an alpine container (repo at /src, read-only).
# shellcheck disable=SC2016,SC2154,SC1091 # sh -c scripts take their arguments; variables come from lib.sh
# ansible-core is the Alpine package (version not pinned here; the image is pinned by digest). The playbook does not
# refuse on Alpine: it installs bash, warns, and skips the timers and the root helper. That is what is asserted.
set -eu
repo=/src
# shellcheck source=ci/agent-real/lib.sh
. "$repo/ci/agent-real/lib.sh"
PW_HOST=ci-playbook-alpine
PW_SERVER=zbx.example
apk add --quiet ansible-core python3 shadow
addgroup -S zabbix 2>/dev/null || true
adduser -S -G zabbix -H -s /sbin/nologin zabbix 2>/dev/null || true
mkdir -p "$confd"
printf 'Server=127.0.0.1\nServerActive=127.0.0.1\nHostname=Zabbix server\nInclude=/etc/zabbix/zabbix_agent2.d/*.conf\n' >"$conf"

play() {
  run ansible-playbook -i localhost, -c local -e ansible_become=false -e pw_hosts=localhost -e pw_docker_proxy=false \
    -e pw_restart_agent=false -e "pw_zabbix_server=$PW_SERVER" -e pw_force_server_active=true -e "pw_zabbix_hostname=$PW_HOST" \
    -e pw_active_only=true -e pw_lang_scan=true -e pw_crypto_scan=true -e pw_firmware_scan=true -e pw_discover_scan=true \
    -e pw_root_helper=true -e ansible_python_interpreter=/usr/bin/python3 "$repo/playbooks/agent-install.yml"
}
make_leftovers
play
check "playbook run succeeds" test "$rc" -eq 0
check "playbook warns that Alpine has no systemd" said "Alpine runs OpenRC, not systemd"
check "playbook says the skipped parts are not covered" said "Those items stay not covered on this host (not clean)."
check "bash was installed" test -x /bin/bash
check_files
check "sudoers rule of older versions is deleted" gone /etc/sudoers.d/patchsight-root-read
check "no systemd unit was written" sh -c '! ls /etc/systemd/system/pw-* >/dev/null 2>&1'
check "root helper switch is not created" gone /etc/patchsight/root-helper.enabled
play
check "second run: exit 0" test "$rc" -eq 0
check "second run: changed=0" outmatch 'changed=0 '
finish playbook-alpine
