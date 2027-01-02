#!/bin/bash
# patchsight.virt.machine  -- ZABBIX-KEYS: the virtual machine type of this host, one lower-case token
#
#   kvm | qemu | vmware | microsoft | oracle | xen | bochs | uml | parallels | bhyve | qnx | acrn |
#   powervm | apple | sre | google | amazon | zvm | vm-other
#         this host is a virtual machine of that hypervisor. PatchSight shows it as "VM" in the
#         machine type filter and in the host lists. "vm-other" is a VM of a type systemd does not know.
#   none  this host is not a virtual machine: physical hardware (bare metal). A container on bare metal
#         also answers none here; the container type is its own item (patchsight.virt.container).
#   exit 1 with a short text and no token: cannot tell. PatchSight treats that as unknown (shown as
#         "unknown" in the machine type filter). Never guess "physical" or "VM".
#
# Only systemd-detect-virt -v is trusted (it prints the type, or "none" with exit 1). Any other
# word is not trusted: unknown. Without systemd-detect-virt the script cannot tell (no file based
# fallback: a wrong "none" would label a VM as physical).
#
# Read-only, no root needed. Input is overridable for the test (lab/scripts/test-pw-virt-machine.sh):
#   PW_VIRT_DETECT   command instead of systemd-detect-virt (path; "none" = behave as missing)
export LC_ALL=C

types=" kvm qemu vmware microsoft oracle xen bochs uml parallels bhyve qnx acrn powervm apple sre google amazon zvm vm-other "

detect=${PW_VIRT_DETECT-systemd-detect-virt}
if [ "$detect" != none ] && command -v "$detect" >/dev/null 2>&1; then
  out=$("$detect" -v 2>/dev/null)
  out=${out//[$'\r\n\t ']/}
  if [[ "$out" =~ ^[a-z][a-z0-9-]{0,31}$ ]]; then
    [ "$out" = none ] && { echo none; exit 0; }
    case "$types" in *" $out "*) echo "$out"; exit 0 ;; esac
  fi
fi
echo "pw-virt-machine: cannot tell"
exit 1
