#!/bin/bash
# Runs inside the ansible runner container (see run.sh). Tests the playbooks of playbooks/ against
# ONE prepared container host. Prints one line per check: "RESULT <host> <check> ok|FAIL".
# Usage: in-runner.sh <host> <family> <security: ok|refuse> <depcase|-> <debian-marker: marker|none>
set -u
host="$1"; family="$2"; security="$3"; depcase="$4"
cd /repo/playbooks
export ANSIBLE_INVENTORY=/inv/inventory.ini
LOG=/tmp/out.$$
pass=0

res() { echo "RESULT $host $1 $2"; [ "$2" = ok ] || pass=1; }

# run_pb <playbook> <extra args...>: runs, keeps output in $LOG, returns the exit code
run_pb() { ansible-playbook "$@" >"$LOG" 2>&1; return $?; }
show() { sed 's/^/    | /' "$LOG" | tail -n "${1:-25}"; }

# expect_refusal <check> <text that must be in the output> <playbook> <args...>
expect_refusal() {
  local check="$1" text="$2"; shift 2
  if run_pb "$@"; then res "$check" FAIL; echo "    (expected a refusal, but it succeeded)"; show
  elif grep -q -- "$text" "$LOG"; then res "$check" ok
  else res "$check" FAIL; echo "    (failed, but without the text: $text)"; show; fi
}
expect_ok() {
  local check="$1" text="$2"; shift 2
  if run_pb "$@" && grep -q -- "$text" "$LOG"; then res "$check" ok; else res "$check" FAIL; show 40; fi
}
adhoc() { ansible "$host" -b -m "$@" >"$LOG" 2>&1; }

echo "== $host ($family)"

# 1. target_hosts refusals: nothing may reach a host
bad=0
for t in localhost all "$host,other-host" "$host:other-host" Bad_Name 'nonexistent-host' '' '*'; do
  if run_pb os-update.yml -e "target_hosts=$t" || ! grep -q "refusing: target_hosts" "$LOG"; then
    bad=1; echo "    target_hosts='$t' was not refused"; show 10
  fi
done
if run_pb os-update.yml; then bad=1; echo "    missing target_hosts was accepted"; fi
[ $bad -eq 0 ] && res bad-target-refusal ok || res bad-target-refusal FAIL

# 2. os-update (full)
expect_ok os-update "changed_packages=" os-update.yml -e "target_hosts=$host"
# 2b. os-update again must still work (idempotent run)
expect_ok os-update-rerun "changed_packages=" os-update.yml -e "target_hosts=$host"
# 2c. security_only: works or refuses clearly, never a silent full upgrade
if [ "$security" = ok ]; then
  expect_ok security-only "changed_packages=" os-update.yml -e "target_hosts=$host" -e security_only=true
else
  expect_refusal security-only "refusing: security_only is not supported" os-update.yml -e "target_hosts=$host" -e security_only=true
fi
expect_refusal security-only-bad-value "security_only must be true or false" os-update.yml -e "target_hosts=$host" -e security_only=maybe

# 3. reboot detection (containers cannot reboot: test_skip_reboot)
# A container shares the kernel of the docker host, so dnf and zypper may say "needed"; only
# apt (marker file) and Alpine (/lib/modules) must say "clean" here.
case "$family" in
  debian|alpine|archlinux) clean_re="reboot_needed=False" ;;
  *) clean_re="reboot_needed=\(True\|False\)" ;;
esac
expect_ok reboot-detect-clean "$clean_re" reboot.yml -e "target_hosts=$host" -e test_skip_reboot=true
case "$family" in
  debian) adhoc ansible.builtin.file -a "path=/var/run/reboot-required state=touch" ;;
  alpine) adhoc ansible.builtin.file -a "path=/lib/modules/99.0.0-test state=directory" ;;
  archlinux) adhoc ansible.builtin.file -a "path=/usr/lib/modules/99.0.0-test state=directory" ;;
esac
case "$family" in
  debian|alpine|archlinux) expect_ok reboot-detect-needed "reboot_needed=True" reboot.yml -e "target_hosts=$host" -e test_skip_reboot=true
                 expect_ok reboot-skipped "reboot skipped by test_skip_reboot" reboot.yml -e "target_hosts=$host" -e test_skip_reboot=true ;;
esac
expect_refusal reboot-bad-timeout "reboot_timeout must be 60 to 3600" reboot.yml -e "target_hosts=$host" -e reboot_timeout=5
expect_refusal reboot-bad-flag "must be true or false" reboot.yml -e "target_hosts=$host" -e test_skip_reboot=maybe

# 4. package-remove
expect_refusal protected-refusal "contains a protected package" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["sudo"]}'
expect_refusal protected-kernel "contains a protected package" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["tree", "linux-image-amd64"]}'
expect_refusal protected-python "contains a protected package" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["python3"]}'
expect_refusal bad-name-refusal "strict name pattern" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["tree; id"]}'
expect_refusal bad-name-option "strict name pattern" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["-y"]}'
expect_refusal packages-not-list "strict name pattern" package-remove.yml -e "target_hosts=$host" -e 'remove_packages=tree'
if [ "$depcase" != "-" ]; then
  expect_refusal dependency-plan "would also remove" package-remove.yml -e "target_hosts=$host" -e "{\"remove_packages\": [\"$depcase\"]}"
fi
pkg_installed() { # the package manager is the judge (busybox on Alpine has a "tree" applet)
  case "$family" in
    debian) adhoc ansible.builtin.command -a "dpkg -s tree" ;;
    alpine) adhoc ansible.builtin.command -a "apk info -e tree" ;;
    archlinux) adhoc ansible.builtin.command -a "pacman -Qi tree" ;;
    *) adhoc ansible.builtin.command -a "rpm -q tree" ;;
  esac
}
pkg_installed
if [ $? -ne 0 ]; then res tree-installed FAIL; show 5; else res tree-installed ok; fi
expect_ok package-remove "removed " package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["tree"]}'
pkg_installed
if [ $? -eq 0 ]; then res tree-gone FAIL; show 5; else res tree-gone ok; fi
expect_ok package-remove-rerun "not installed, skipped" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["tree"]}'

# 5. unsupported distribution: fake an unknown distribution, must fail clearly (last, it breaks facts)
for f in arch-release alpine-release debian_version redhat-release oracle-release centos-release almalinux-release rocky-release fedora-release enterprise-release SuSE-release system-release lsb-release; do
  adhoc ansible.builtin.file -a "path=/etc/$f state=absent"
done
adhoc ansible.builtin.copy -a 'dest=/etc/os-release content="NAME=\"Gentoo\"\nID=gentoo\nPRETTY_NAME=\"Gentoo Linux\"\n" mode=0644'
expect_refusal unsupported-distro "refusing: unsupported system" os-update.yml -e "target_hosts=$host"
expect_refusal unsupported-distro-remove "refusing: unsupported system" package-remove.yml -e "target_hosts=$host" -e '{"remove_packages": ["tree"]}'

rm -f "$LOG"
exit $pass
