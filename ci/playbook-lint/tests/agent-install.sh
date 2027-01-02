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

# Every input check stops the whole batch: a bad value of the second host, before any change on the first.
t_run_pair() { # runs the play on both hosts of $t_dir/inv.ini
  t_out=$(ansible-playbook --check -i "$t_dir/inv.ini" -e ansible_become=false -e pw_restart_agent=false -e pw_hosts=pair \
    -e "pw_agent_conf=$t_conf" -e "pw_agent_conf_dir=$t_dir/d" "$LIB/agent-install.yml" 2>&1)
  t_rc=$?
}
t_unchanged() { ! printf '%s' "$t_out" | grep -q 'TASK \[Make the script folder\]'; }
t_pair() { # label, host variables of the second host [, host variables of the first host]
  printf '[pair]\ndummy-host ansible_connection=local %s\nother-host ansible_connection=local %s\n[pair:vars]\npw_agent_src=%s\n' \
    "${3-}" "$2" "$t_src" > "$t_dir/inv.ini"
  t_run_pair
  t_expect "$1 of the second host is refused before any change" $([ $t_rc -ne 0 ] && printf '%s' "$t_out" | grep -q 'refusing' && t_unchanged; echo $?)
}
t_conf_with 'ServerActive=proxy-a.example:10051'
t_pair "an unpinned proxy image" 'pw_docker_proxy_image=registry/team/proxy:latest'
t_pair "a bad rootless user list" 'pw_podman_rootless_users=ci'
t_pair "an unknown rootless user" "pw_podman_rootless_users=\"['pw-gone-user']\""
t_pair "a bad Zabbix host name" 'pw_zabbix_hostname=bad/name'
# a host variable wins over the group variable of the same name
t_pair "a missing agent source" "pw_agent_src=$t_dir/nowhere"
t_conf_with ''
t_pair "a missing pw_zabbix_server" '' 'pw_zabbix_server=x.example'

# The rootless task files, run for real (not --check) with a fake systemctl and runuser. 999999 and pw-gone-user
# do not exist; daemon (user ID 1) and bin (user ID 2) do.
# The fake programs lie in the image: /tmp of the container does not run programs.
mkdir -p "$t_dir/fake"
t_tasks() { # task file, extra args
  t_file=$1
  shift
  : > "$t_dir/fake/calls"
  t_out=$(ansible-playbook -e "pw_fake=$t_dir/fake" -e "pw_fake_bin=$CI/tests/fake" -e "pw_task_file=$t_file" "$@" ci/playbook-lint/tests/agent-rootless.yml 2>&1)
  t_rc=$?
}
t_calls() { grep -q -- "$1" "$t_dir/fake/calls"; }

t_one='{"pw_rl": [{"name": "daemon", "uid": "1"}]}'
touch "$t_dir/fake/stopped"
t_tasks podman-user-socket.yml -e "$t_one"
t_expect "an enabled but stopped Podman socket of a user is started" $([ $t_rc -eq 0 ] && t_calls '^--user enable --now podman.socket$'; echo $?)
rm "$t_dir/fake/stopped"
t_tasks podman-user-socket.yml -e "$t_one"
t_expect "a running Podman socket is left alone" $([ $t_rc -eq 0 ] && t_calls 'is-active' && ! t_calls 'enable --now'; echo $?)

t_cleanup() { # name of a gone user with a timer ("" = none), extra args: fresh folders, then the cleanup tasks
  t_gone=$1
  shift
  rm -rf "$t_dir/rl" "$t_dir/wants"
  mkdir -p "$t_dir/rl/1" "$t_dir/rl/2" "$t_dir/rl/999999" "$t_dir/wants"
  touch "$t_dir/wants/pw-podman-user-snapshot@daemon.timer"
  [ -z "$t_gone" ] || touch "$t_dir/wants/pw-podman-user-snapshot@$t_gone.timer"
  t_tasks podman-user-cleanup.yml -e "pw_rl_dir=$t_dir/rl" -e "pw_rl_wants=$t_dir/wants" -e "pw_rl_nsswitch=$t_dir/nss" "$@"
}
t_nss() { printf '# user sources\n%s\ngroup: files\n' "$1" > "$t_dir/nss"; }
t_nss 'passwd: files systemd # local only' 
t_dirs() { [ "$(ls "$t_dir/rl" | tr '\n' ' ')" = "$1" ]; }
t_stopped() { t_calls "stop pw-podman-user-snapshot@$1.timer" && t_calls "disable pw-podman-user-snapshot@$1.timer"; }

t_cleanup ''
t_expect "variable not set, no timer of a gone user: only the folder of an unknown ID goes" $([ $t_rc -eq 0 ] && t_dirs '1 2 ' && ! t_calls 'stop '; echo $?)
# the ID 2 stands for the ID of the deleted user pw-gone-user, now used by bin, which has no timer
t_cleanup pw-gone-user
t_expect "variable not set: a gone user loses timer and folder, also when another user has its ID now" $([ $t_rc -eq 0 ] && t_dirs '1 ' && t_stopped pw-gone-user && ! t_calls '@daemon'; echo $?)
t_cleanup pw-gone-user -e '{"pw_podman_rootless_users": ["daemon"]}' -e '{"pw_rootless": ["daemon"]}' -e "$t_one"
t_expect "a listed user keeps folder and timer next to removed ones" $([ $t_rc -eq 0 ] && t_dirs '1 ' && t_stopped pw-gone-user && ! t_calls '@daemon'; echo $?)
t_cleanup pw-gone-user -e '{"pw_podman_rootless_users": []}'
t_expect "an empty rootless list removes every user" $([ $t_rc -eq 0 ] && t_dirs '' && t_stopped pw-gone-user && t_stopped daemon; echo $?)

# getent also says "not found" while SSSD or LDAP is down: with such a source, nothing is removed
for t_line in 'passwd: files sss' 'passwd: sss files [SUCCESS=merge] systemd' 'passwd: files ldap' 'passwd: compat' \
  'passwd:files winbind' '# passwd: files'; do
  t_nss "$t_line"
  t_cleanup pw-gone-user
  t_expect "variable not set, '$t_line': a user that is not found keeps timer and folder" $([ $t_rc -eq 0 ] && t_dirs '1 2 999999 ' && ! t_calls 'stop ' && ! t_calls 'disable ' && printf '%s' "$t_out" | grep -q 'keeping the rootless'; echo $?)
done
t_cleanup pw-gone-user -e "pw_rl_nsswitch=$t_dir/no-nsswitch"
t_expect "variable not set, no nsswitch.conf: nothing is removed" $([ $t_rc -eq 0 ] && t_dirs '1 2 999999 ' && ! t_calls 'disable '; echo $?)
t_nss 'passwd: files sss'
t_cleanup pw-gone-user -e '{"pw_podman_rootless_users": []}'
t_expect "a set rootless list removes users also with a network source" $([ $t_rc -eq 0 ] && t_dirs '' && t_stopped pw-gone-user; echo $?)

rm -rf "$t_dir"
