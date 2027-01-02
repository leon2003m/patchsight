#!/bin/sh
# Job playbook (part 1): a REAL run of playbooks/agent-install.yml against localhost of an Ubuntu VM (connection local).
# The "playbook lint and tests" job of ci.yml only runs it with --check against a temp config; nothing is installed there.
# shellcheck disable=SC2016,SC2154,SC1091 # sh -c scripts take their arguments; variables come from lib.sh
# Run as root (ansible_become=false, root is already there). ansible-core comes from the hash-pinned
# ci/playbook-lint/requirements.txt in a venv. It needs Python 3.13 or newer on the controller, which the system
# Python of a runner image may not be: the venv uses the 3.13 of the runner's tool cache. The target side uses
# /usr/bin/python3.
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
# shellcheck source=ci/agent-real/lib.sh
. "$repo/ci/agent-real/lib.sh"
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 2; }
PW_HOST=ci-playbook
PW_SERVER=192.0.2.10
venv=$PWD/pw-venv
trap drop_fake_sock EXIT

install_agent_apt
py=$(find /opt/hostedtoolcache/Python -mindepth 2 -maxdepth 2 -path '*/3.13.*/x64' | sort -V | tail -n 1)
[ -n "$py" ] || { echo "no Python 3.13 in the tool cache of this runner" >&2; exit 1; }
export LD_LIBRARY_PATH="$py/lib"
"$py/bin/python3.13" -m venv "$venv"
"$venv/bin/pip" install --quiet --require-hashes --no-deps -r "$repo/ci/playbook-lint/requirements.txt"
"$venv/bin/ansible-playbook" --version | head -n 1
make_probe
ensure_docker_sock

# The playbook sets Timeout=30 only for an agent older than 7.0 (newer agents use the timeout of each item).
major=$(zabbix_agent2 --version | sed -n 's/.*(Zabbix) \([0-9]*\).*/\1/p' | head -n 1)
[ -n "$major" ] || { echo "cannot read the agent version" >&2; exit 1; }
check_timeout() {
  if [ "$major" -lt 7 ]; then check "Timeout is 30 (agent $major)" has "$conf" Timeout=30
  else check "no Timeout= line is added (agent $major)" no_line "$conf" '^Timeout='; fi
}

play() {
  systemctl reset-failed pw-root-read.service >/dev/null 2>&1 || :
  run env ANSIBLE_LOCAL_TEMP="$PWD/ansible-tmp" ANSIBLE_REMOTE_TEMP="$PWD/ansible-rtmp" ANSIBLE_HOME="$PWD/ansible-home" \
    "$venv/bin/ansible-playbook" -i localhost, -c local -e ansible_become=false -e pw_hosts=localhost \
    -e ansible_python_interpreter=/usr/bin/python3 "$@" "$repo/playbooks/agent-install.yml"
}

echo "== refusal: local Server= with the Docker proxy or the root helper"
before=$(sha256sum <"$conf")
for sw in "-e pw_docker_proxy=true" "-e pw_docker_proxy=false -e pw_root_helper=true"; do
  # shellcheck disable=SC2086
  play $sw -e "pw_zabbix_server=$PW_SERVER"
  check "playbook refuses ($sw)" test "$rc" -ne 0
  check "message says local users" said "lets local users"
  check "agent config is unchanged" test "$(sha256sum <"$conf")" = "$before"
  check "no patchsight.conf was installed" gone "$confd/patchsight.conf"
done

echo "== install with all scans and the root helper"
make_leftovers
set -- -e pw_docker_proxy=false -e "pw_zabbix_server=$PW_SERVER" -e pw_force_server_active=true -e "pw_zabbix_hostname=$PW_HOST" \
  -e pw_active_only=true -e pw_lang_scan=true -e pw_crypto_scan=true -e pw_firmware_scan=true -e pw_discover_scan=true
play "$@" -e pw_root_helper=true
check "playbook run succeeds" test "$rc" -eq 0
end_state_systemd

echo "== second run, without pw_root_helper: keeps the helper and changes nothing"
play "$@"
check "second run: exit 0" test "$rc" -eq 0
check "second run: changed=0" outmatch 'changed=0 '
check_helper_on

echo "== pw_root_helper=false removes it"
play "$@" -e pw_root_helper=false
check "removal run succeeds" test "$rc" -eq 0
check_helper_off

finish playbook
