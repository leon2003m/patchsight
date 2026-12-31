#!/bin/sh
# Behaviour tests of playbooks/agent-install.yml. They run inside the playbook-lint container (read-only
# repo, no root), so every run uses --check: no file is written. The main config is a temp file and the
# play must report the right tasks as changed or skipped. Needs no network. Sourced by run.sh (uses $fail).
t_dir=$(mktemp -d)
t_conf=$t_dir/zabbix_agent2.conf
t_src=$t_dir/agent
mkdir "$t_src"
printf '# test\nUserParameter=x,true\n' > "$t_src/patchsight.conf"
printf '#!/bin/sh\n' > "$t_src/pw-test.sh"

t_run() { # extra ansible-playbook args; output in $t_out, status in $t_rc
  t_out=$(ansible-playbook --check -e target_hosts=dummy-host -e ansible_become=false -e pw_restart_agent=false -e pw_hosts=dummy-host \
    -e "pw_agent_conf=$t_conf" -e "pw_agent_conf_dir=$t_dir/d" -e "pw_agent_src=$t_src" "$@" "$LIB/agent-install.yml" 2>&1)
  t_rc=$?
}
t_task() { # task name: prints the status line of the task ("changed", "skipping", "ok")
  printf '%s\n' "$t_out" | awk -v n="TASK [$1]" 'index($0, n) == 1 {f=1; next} f && /^(changed|ok|skipping|fatal)/ {sub(":","",$1); print $1; exit}'
}
t_expect() { # label, condition result (0 = pass)
  if [ "$2" -eq 0 ]; then echo "agent-install ok: $1"; else echo "agent-install FAILED: $1"; printf '%s\n' "$t_out" | tail -n 25; fail=1; fi
}
t_is() { [ "$(t_task "$1")" = "$2" ]; }
t_conf_with() { printf '# ServerActive=\n%s\nInclude=%s/d/*.conf\n' "$1" "$t_dir" > "$t_conf"; }

# Is this a Debian/RedHat/SUSE/Arch family host? The test host is Debian, so the play must run.
t_conf_with 'ServerActive=proxy-a.example:10051'
t_sum=$(sha256sum "$t_conf")

t_run -e pw_zabbix_server=other.example
t_expect "existing ServerActive is kept (rc 0, task skipped)" $([ $t_rc -eq 0 ] && t_is "Set ServerActive (only when missing or empty, or when forced)" skipping; echo $?)
t_expect "existing ServerActive that differs prints a note" $(printf '%s' "$t_out" | grep -q 'NOTE .*proxy-a.example:10051 is kept'; echo $?)

t_run
t_expect "pw_zabbix_server is not needed when ServerActive exists" $([ $t_rc -eq 0 ]; echo $?)

t_run -e pw_zabbix_server=other.example -e pw_force_server_active=true
t_expect "pw_force_server_active replaces the value" $(t_is "Set ServerActive (only when missing or empty, or when forced)" changed; echo $?)

t_run -e pw_force_server_active=true
t_expect "force without pw_zabbix_server is refused before any change" $([ $t_rc -ne 0 ] && printf '%s' "$t_out" | grep -q 'refusing' && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)

t_conf_with ''
t_run -e pw_zabbix_server=other.example
t_expect "a host with no ServerActive gets the value" $(t_is "Set ServerActive (only when missing or empty, or when forced)" changed; echo $?)
t_run
t_expect "a host with no ServerActive and no pw_zabbix_server is refused" $([ $t_rc -ne 0 ] && printf '%s' "$t_out" | grep -q 'refusing'; echo $?)

t_conf_with 'ServerActive='
t_run -e pw_zabbix_server=other.example
t_expect "an empty ServerActive counts as missing" $(t_is "Set ServerActive (only when missing or empty, or when forced)" changed; echo $?)

t_run -e '{"pw_zabbix_server": "bad value;$(x)"}'
t_expect "a bad pw_zabbix_server is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)

t_run -e pw_active_only=maybe -e pw_zabbix_server=x.example
t_expect "a bad switch is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)
t_run -e pw_docker_mode=socket -e pw_zabbix_server=x.example
t_expect "a bad pw_docker_mode is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)
t_run -e pw_docker_mode=timer -e pw_zabbix_server=x.example
t_expect "pw_docker_mode=timer on a host without docker.sock changes no Docker part" $([ $t_rc -eq 0 ] && t_is "Install curl and jq (pw-docker-containers.sh needs them)" skipping; echo $?)

t_conf_with 'ServerActive=proxy-a.example:10051'
t_run -e pw_podman_proxy=maybe
t_expect "a bad pw_podman_proxy is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)
t_run -e pw_podman_proxy=true
t_expect "pw_podman_proxy on a host without podman changes no Podman part" $([ $t_rc -eq 0 ] && ! t_is "Enable and start the Podman API socket" changed; echo $?)

t_run -e pw_podman_rootless_users=ci
t_expect "a rootless user list that is no list is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)
t_run -e '{"pw_podman_rootless_users": ["a b;x"]}'
t_expect "a bad rootless user name is refused before any change" $([ $t_rc -ne 0 ] && ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; echo $?)
t_run
t_expect "no rootless user: no rootless part" $([ $t_rc -eq 0 ] && t_is "Make the parent folders of the user snapshots" skipping; echo $?)

t_conf_with 'ServerActive=proxy-a.example:10051'
t_sum=$(sha256sum "$t_conf")
t_run -e pw_integration_mode=true -e pw_zabbix_server=other.example -e pw_force_server_active=true -e pw_active_only=true -e pw_zabbix_hostname=zz
t_expect "integration mode: main config tasks are skipped" $([ $t_rc -eq 0 ] && t_is "Set ServerActive (only when missing or empty, or when forced)" skipping; echo $?)
t_expect "integration mode: main config is byte-identical" $([ "$(sha256sum "$t_conf")" = "$t_sum" ]; echo $?)

printf '# ServerActive=\n' > "$t_conf"
t_run -e pw_integration_mode=true
t_expect "integration mode warns about a main config without Include and ServerActive" $(printf '%s' "$t_out" | grep -q 'WARNING .*no active Include'; echo $?)
t_expect "integration mode needs no pw_zabbix_server" $([ $t_rc -eq 0 ]; echo $?)

rm -rf "$t_dir"
