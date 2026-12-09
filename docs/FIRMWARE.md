# Firmware inventory

Why: a BIOS, BMC, NIC or disk firmware can have a vulnerability long before a CVE or a vendor advisory exists for it.
With the firmware inventory you can see which firmware versions your physical hosts run, search them by vendor, model
and version, and see when a version changed. It is the same idea as the cryptography library inventory
([CRYPTO-LIBRARIES.md](CRYPTO-LIBRARIES.md)).

## How it works

PatchSight does not connect to your hosts. It does not use IPMI or Redfish. Each physical host reads its own firmware
and sends the result in the Zabbix item `patchsight.firmware`. See [ZABBIX-KEYS.md](ZABBIX-KEYS.md), "Firmware
inventory", for the format.

| Component | Source on the host |
|---|---|
| System BIOS/UEFI, system model | `/sys/class/dmi/id` (`dmidecode` if a file is empty) |
| BMC (iDRAC, iLO, IPMI) | `ipmitool mc info`, only if `ipmitool` is installed and `/dev/ipmi0` exists |
| Other devices | `fwupdmgr get-devices --json`, only if fwupd and `jq` are installed. No refresh, no network. |
| NICs | `ethtool -i` for physical interfaces (the driver module of a NIC is in [KMOD.md](KMOD.md)) |
| NVMe and SATA/SAS disks | `/sys/class/nvme`, and `smartctl -i` if installed |

A virtual machine reports only its type (`systemd-detect-virt --vm`). It has no firmware to check, and PatchSight does
not flag it. The scan never installs, refreshes or changes anything. It never reads serial numbers, MAC addresses or UUIDs.

## Turn it on

1. On each host, install the agent part. Use `install.sh --firmware-scan` (Ansible: `pw_firmware_scan=true`), or follow
   "Step 3c" in [ZABBIX-KEYS.md](ZABBIX-KEYS.md). Import the newest Zabbix template, which has the item.
2. In the PatchSight config, set `[firmware] enabled = true`. See [CONFIG.md](CONFIG.md).

The agent part runs as root, because `ipmitool`, `smartctl -i` and `dmidecode` need it. The `systemd` unit keeps only the
capabilities `CAP_SYS_RAWIO`, `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH`, can write only to `/var/lib/patchsight`, and
blocks every network packet (`IPAddressDeny=any`). The Zabbix user only reads the result file.

## What you see

- Page `/firmware`: one row for each component. You can filter by host, component, vendor, model and version (a part of
  the text is enough, case does not matter), sort on every column on the server, and set the items per page. A host name
  links to the host page.
- The same page lists the hosts that are not covered, and the newest firmware changes.
- The host page has a Firmware card with the components of the host and its change history.

Coverage: a host that sends no item, has an unsupported item, an unreadable item, or a scan older than
`[firmware] agent_max_age` (default 72 hours) is **not covered**. Its firmware is unknown. PatchSight never shows it as up
to date, and it does not list the old components as current. A tool that is missing on a host (for example `ethtool`)
makes only that part not covered, and the item says so.

## History

PatchSight keeps one history entry for each new component, each changed version and each removed component. The entry is
dated with the time of the scan on the host. A part that the scan could not read is not a removal: the stored components
of that kind stay. This answers "when was the firmware of host X updated".

## Matching to CVEs

This version does not match firmware to CVEs. The data is ready for it: each component has `vendor`, `model` and `version`
as the host reports them (and the fwupd GUIDs). A later change can build hardware CPEs from these fields. The tables are
`firmware_hosts`, `firmware_items` and `firmware_changes` (migration `0152_firmware.sql`).
