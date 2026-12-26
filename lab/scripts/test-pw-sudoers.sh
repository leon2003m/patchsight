#!/bin/bash
# Self-test of the two sudoers files of the root helper (lab/agent/patchsight-root-read*.sudoers):
#   bash lab/scripts/test-pw-sudoers.sh
# It checks the rule text, and it runs the real visudo of classic sudo (visudo in PATH, when it is the
# classic one) and of sudo-rs (PW_VISUDO_RS=<path of the sudo-rs visudo>). A visudo that is not there is
# reported as SKIP, never as PASS. Needs no root.
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
classic=$here/../agent/patchsight-root-read.sudoers
rs=$here/../agent/patchsight-root-read.sudo-rs.sudoers
rule='zabbix ALL=(root) NOPASSWD: /usr/local/lib/patchsight/pw-root-read.sh ""'
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
skip() { echo "SKIP  $1"; }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
# shellcheck disable=SC2317 # called through check
quiet() { "$@" >/dev/null 2>&1; }
rules() { grep -v -e '^#' -e '^[[:space:]]*$' -- "$1"; }

# The rule is the same in both files: one script, no argument, user zabbix only.
check "classic file: the one rule" [ "$(rules "$classic" | grep -v '^Defaults')" = "$rule" ]
check "sudo-rs file: only the one rule" [ "$(rules "$rs")" = "$rule" ]
# Classic sudo keeps the environment reset and the fixed PATH for this command, also when the host
# turned env_reset off globally.
d=$(rules "$classic" | grep '^Defaults!/usr/local/lib/patchsight/pw-root-read.sh ')
case $d in *" env_reset"*) ok "classic file: env_reset" ;; *) bad "classic file: env_reset" ;; esac
case $d in *'secure_path="/usr/bin:/bin"'*) ok "classic file: secure_path" ;; *) bad "classic file: secure_path" ;; esac
# The helper sets its own PATH, which the sudo-rs file relies on.
check "helper sets its own PATH" grep -q '^export LC_ALL=C PATH=/usr/bin:/bin$' "$here/../agent/pw-root-read.sh"

if command -v visudo >/dev/null 2>&1 && visudo -V 2>&1 | head -1 | grep -q 'version 1\.'; then
  check "classic visudo accepts the classic file" quiet visudo -cf "$classic"
  check "classic visudo accepts the sudo-rs file" quiet visudo -cf "$rs"
else
  skip "classic visudo not found"
fi
if [ -n "${PW_VISUDO_RS:-}" ] && [ -x "$PW_VISUDO_RS" ]; then
  # install.sh tries the classic file first: sudo-rs must reject it (else it would get requiretty), and
  # must accept the sudo-rs file.
  check "sudo-rs visudo accepts the sudo-rs file" quiet "$PW_VISUDO_RS" -c -f "$rs"
  if "$PW_VISUDO_RS" -c -f "$classic" >/dev/null 2>&1; then
    echo "NOTE  sudo-rs visudo accepts the classic file too (newer sudo-rs): install.sh then uses the classic file"
  else
    ok "sudo-rs visudo rejects the classic file (install.sh falls back to the sudo-rs file)"
  fi
else
  skip "sudo-rs visudo not given (PW_VISUDO_RS)"
fi
exit "$fail"
