#!/bin/sh
# Runs inside the container. Repo is mounted read-only at /repo. Every check runs; any failure fails.
set -u
cd /repo
CI=/ci
PB=lab/playbooks
LIB=playbooks
fail=0
step() { printf '\n== %s\n' "$1"; }
run() { "$@" || fail=1; }

step "yamllint"
run yamllint --strict -c $CI/yamllint.yml $PB $LIB ci/playbook-lint/tests

step "ansible-lint (production profile)"
PATH=$CI/shim:$PATH ansible-lint -c $CI/ansible-lint.yml --offline $PB/stack-update.yml $PB/system-update.yml $PB/tasks/*.yml || fail=1
PATH=$CI/shim:$PATH ansible-lint -c $CI/ansible-lint.yml --offline $LIB/*.yml $LIB/tasks/*.yml $LIB/tasks/*/*.yml || fail=1

step "ansible-playbook --syntax-check"
for p in stack-update system-update; do
  run ansible-playbook -e target_hosts=dummy-host -e stack=demo -e tag=1.0 --syntax-check $PB/$p.yml
done
for p in agent-install os-update reboot package-remove windows-os-update windows-reboot windows-package-remove; do
  run ansible-playbook -e target_hosts=dummy-host -e pw_zabbix_server=zbx.example -e 'remove_packages=[nano]' --syntax-check $LIB/$p.yml
done

step "windows logic tests (fake facts, no Windows host)"
run ansible-playbook ci/playbook-lint/tests/windows-logic.yml

step "windows playbooks refuse bad input before any host is contacted"
# Each case must exit non-zero and say "refusing". dummy-host uses the local connection, so a valid
# call must still be refused by the host play (Windows connection check), never run on this machine.
expect_refuse() {
  label=$1; shift
  out=$(ansible-playbook "$@" 2>&1); rc=$?
  if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q 'refusing'; then
    echo "refused ok: $label"
  else
    echo "NOT REFUSED: $label (rc=$rc)"; printf '%s
' "$out" | tail -n 8; fail=1
  fi
}
for p in windows-os-update windows-reboot windows-package-remove; do
  for t in localhost all 'dummy-host,other' 'dummy-*' '' 'Dummy_Host' 'unknown-host'; do
    expect_refuse "$p target_hosts='$t'" -e "target_hosts=$t" -e 'remove_packages=[Foo]' $LIB/$p.yml
  done
  expect_refuse "$p valid call on a non-Windows connection" -e target_hosts=dummy-host -e 'remove_packages=[Foo]' $LIB/$p.yml
done
expect_refuse "windows-os-update security_only=maybe" -e target_hosts=dummy-host -e security_only=maybe $LIB/windows-os-update.yml
expect_refuse "windows-os-update reboot_after=yes please" -e target_hosts=dummy-host -e 'reboot_after=yes please' $LIB/windows-os-update.yml
expect_refuse "windows-os-update reboot_timeout=5" -e target_hosts=dummy-host -e reboot_timeout=5 $LIB/windows-os-update.yml
expect_refuse "windows-reboot force_reboot=2" -e target_hosts=dummy-host -e force_reboot=2 $LIB/windows-reboot.yml
expect_refuse "windows-reboot reboot_timeout=99999" -e target_hosts=dummy-host -e reboot_timeout=99999 $LIB/windows-reboot.yml
for v in '[]' '["-rf"]' '["a;b"]' '[".NET Runtime 8"]' '["Foo","Foo"]' '"Foo"' '{"a":"b"}' '["x$(calc)"]' '["Microsoft Visual C++ 2015-2022 Redistributable (x64)"]' '["OpenSSH for Windows"]' '[1]'; do
  expect_refuse "windows-package-remove remove_packages=$v" -e target_hosts=dummy-host -e "{\"remove_packages\": $v}" $LIB/windows-package-remove.yml
done
expect_refuse "windows-package-remove 21 names" -e target_hosts=dummy-host   -e '{"remove_packages": ["a1","a2","a3","a4","a5","a6","a7","a8","a9","a10","a11","a12","a13","a14","a15","a16","a17","a18","a19","a20","a21"]}' $LIB/windows-package-remove.yml

step "agent-install behaviour (check mode, temp config)"
. $CI/tests/agent-install.sh

step "policy self-test (bad fixtures must be rejected)"
run python3 -I $CI/policy.py --selftest $CI/fixtures

step "policy check"
run python3 -I $CI/policy.py $PB $LIB

step "gitleaks"
# --no-git scans the working tree; --redact keeps secret values out of the output.
run gitleaks dir --redact --no-banner -c $CI/gitleaks.toml /repo

if [ "$fail" -ne 0 ]; then printf '\nPLAYBOOK CI: FAILED\n'; exit 1; fi
printf '\nPLAYBOOK CI: ALL CHECKS PASSED\n'
