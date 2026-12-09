# Kernel modules and NIC drivers

Why: the CVE scan covers a kernel module when it comes with the kernel package or when another package owns it. A module
that is built outside the kernel tree is not covered. Examples are DKMS builds, vendor `.ko` files (NVIDIA, ZFS,
VirtualBox) and vendor NIC drivers. Without this feature such a module is invisible, and the host can look clean.

The feature is off by default. Set `[kmod] enabled = true` (see [CONFIG.md](CONFIG.md)). The data comes from the Zabbix
item `patchsight.kmod` (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Kernel modules and NIC drivers"). PatchSight does not
connect to your hosts.

## What PatchSight does with the data

| Module | Result |
|---|---|
| In the kernel tree (a file below `kernel/`, no taint flag `O` or `E`) | Covered by the CVEs of the kernel package. Not listed. |
| A package owns the file (`dpkg -S`, `rpm -qf`) | Covered by the CVEs of that package. Not listed. |
| Out-of-tree and no owning package | Shown on the host software tab (filter "Unmanaged") with the origin "Kernel module outside the package manager". The status is "not scanned". It counts as not covered. |
| Out-of-tree and an admin confirmed the product | Matched against the NVD by CPE, as for other unmanaged software. |

A system container (LXC, systemd-nspawn, OpenVZ) uses the kernel of its hypervisor, so it sees all modules of that kernel.
The container reports its type in the item. PatchSight stores the list, but does not mark its modules as out-of-tree:
the hypervisor host reports them, and it stays not covered for them. If the container type is not known, or the host is
an application container (Docker, Podman), the strict rule applies.

A host that sends no current list is not covered for kernel modules. This is never "clean".

## Confirm a module

Open the host, then the software tab. For an out-of-tree module, use "Confirm what this is". The module name is the path of
the confirmation. Enter the product, the CPE vendor and product, and the version. PatchSight does not read a CPE from the
DKMS name. It does not guess a product. The reason: a wrong guess would show a module as covered when it is not.

## NIC drivers

The item lists the driver module of each network interface. If that driver is out-of-tree, it is in the list above. The
firmware of a NIC is a different topic (see [FIRMWARE.md](FIRMWARE.md)).

## Limits

- The script has no root rights. Without `modinfo`, PatchSight knows a module only by its taint flag.
- A module that the kernel does not mark (no taint flag) and that sits below `kernel/` is treated as in-tree.
- DKMS builds that are not loaded are stored, but only a loaded out-of-tree module is listed on the software tab.
