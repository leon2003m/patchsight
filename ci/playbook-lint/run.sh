#!/bin/sh
# Runs inside the container. Repo is mounted read-only at /repo. Every check runs; any failure fails.
set -u
cd /repo
CI=/ci
PB=lab/playbooks
fail=0
step() { printf '\n== %s\n' "$1"; }
run() { "$@" || fail=1; }

step "yamllint"
run yamllint --strict -c $CI/yamllint.yml $PB

step "ansible-lint (production profile)"
PATH=$CI/shim:$PATH ansible-lint -c $CI/ansible-lint.yml --offline $PB/stack-update.yml $PB/system-update.yml $PB/tasks/*.yml || fail=1

step "ansible-playbook --syntax-check"
for p in stack-update system-update; do
  run ansible-playbook -e target_hosts=dummy-host -e stack=demo -e tag=1.0 --syntax-check $PB/$p.yml
done

step "policy self-test (bad fixtures must be rejected)"
run python3 -I $CI/policy.py --selftest $CI/fixtures

step "policy check"
run python3 -I $CI/policy.py $PB

step "gitleaks"
# --no-git scans the working tree; --redact keeps secret values out of the output.
run gitleaks dir --redact --no-banner -c $CI/gitleaks.toml /repo

if [ "$fail" -ne 0 ]; then printf '\nPLAYBOOK CI: FAILED\n'; exit 1; fi
printf '\nPLAYBOOK CI: ALL CHECKS PASSED\n'
