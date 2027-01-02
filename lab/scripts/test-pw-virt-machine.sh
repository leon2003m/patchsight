#!/bin/bash
# Self-test of lab/agent/pw-virt-machine.sh, no real VM needed (the detect command is
# overridden by PW_VIRT_DETECT, see the script header). Needs only bash:
#   bash lab/scripts/test-pw-virt-machine.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-virt-machine.sh
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: $2"; fail=1; }

# fake systemd-detect-virt: prints $1, exits $2; only "-v" is answered
fake() { printf '#!/bin/sh\n[ "$1" = "-v" ] || exit 2\necho "%s"\nexit %s\n' "$1" "$2" >"$d/sdv"; chmod +x "$d/sdv"; }

# vrun <name> <expected stdout> <expected rc>
vrun() {
  local name=$1 want=$2 wrc=$3 got rc
  got=$(PW_VIRT_DETECT=${PW_VIRT_DETECT-$d/sdv} bash "$script" 2>/dev/null); rc=$?
  if [ "$got" = "$want" ] && [ "$rc" = "$wrc" ]; then ok "$name"; else bad "$name" "want '$want' rc=$wrc, got '$got' rc=$rc"; fi
}

for t in kvm qemu vmware microsoft oracle xen bochs uml parallels bhyve qnx acrn powervm apple sre google amazon zvm vm-other; do
  fake "$t" 0; vrun "systemd-detect-virt says $t" "$t" 0
done
fake none 1; vrun "systemd-detect-virt says none: physical" none 0
fake "weird-hv" 0; vrun "unlisted type is unknown, never a guess" "pw-virt-machine: cannot tell" 1
fake "KVM" 0; vrun "upper case is not trusted" "pw-virt-machine: cannot tell" 1
fake "kvm;rm -rf /" 0; vrun "garbage is not trusted" "pw-virt-machine: cannot tell" 1
fake "" 1; vrun "empty answer is unknown" "pw-virt-machine: cannot tell" 1
fake "lxc" 0; vrun "a container name is not a machine type" "pw-virt-machine: cannot tell" 1
PW_VIRT_DETECT=none vrun "without systemd-detect-virt: unknown, never physical" "pw-virt-machine: cannot tell" 1
PW_VIRT_DETECT=$d/missing vrun "detect command not found: unknown" "pw-virt-machine: cannot tell" 1

exit $fail
