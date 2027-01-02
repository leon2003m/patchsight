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

A virtual machine reports only its type (`systemd-detect-virt --vm`). It reports no firmware, and PatchSight does
not check or flag it. The scan never installs, refreshes or changes anything. It never reads serial numbers, MAC addresses or UUIDs.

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

Why: a firmware version is only useful for a check if it is tied to the CVEs of that firmware. NVD names firmware and
hardware with CPEs, for example `cpe:2.3:o:dell:poweredge_r740_firmware`. This part of PatchSight matches each firmware
component to such a CPE and uses the same matcher as for external assets ([EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md),
"Hardware assets").

It is off by default. Turn it on with `[firmware] match_cves = true`. It needs `[firmware] enabled = true` and the NVD
feed (`[nvd] url`), or PatchSight does not start. See [CONFIG.md](CONFIG.md).

### How a component gets its CPE

1. **An admin's statement wins.** An admin confirms or corrects the CPE of one component model (kind, vendor and model, in
   one tenant). The statement has the date and the name of the admin. It works like "Confirm unmanaged software": it is
   the admin's word, and PatchSight does not check it on the host.
2. **A guess, only for the system BIOS.** If the system maker is in a built-in list (Dell, HP, HPE, Lenovo, Supermicro,
   Fujitsu, Cisco, ASUS, Gigabyte, Intel) and the model is a real name, PatchSight builds
   `cpe:2.3:o:<vendor>:<model>_firmware`. For example Dell and `PowerEdge R740` give `dell:poweredge_r740_firmware`. NVD
   names the BIOS of many machines like this, but not all of them. So the match shows as a **guess** with the confidence
   "medium".
3. **Nothing for every other component.** A BMC, NIC, disk or fwupd device has no reliable vendor and model names, so
   PatchSight does not guess. An admin has to confirm the CPE.

The firmware version of the component is the version that the host reports. If it changes, the host moves to the findings
of the new version at the next feed round. A statement is about the model, so a new version never makes it stale. A
statement is **stale** when no host reports the model any more. A stale statement matches nothing. It stays in the list
until an admin removes it.

### What is covered, and what is not

A component is **covered** only if both are true:

- it has a CPE, and the NVD data of that CPE was fetched at least once, and
- the CPE is confirmed by an admin, **or** NVD knows at least one CVE for that product name. A guess that NVD does not
  know may have a wrong name. This must not look like "no vulnerabilities".

Everything else is **not covered**: no CPE, a guess that NVD does not know, or NVD data that is not fetched yet. A
covered component with no CVE means "no known CVE as of the last feed data". It does not prove that the firmware is safe.
Components of a host without current firmware data are not matched at all (see "Coverage" above).

### Where you see it

- Page `/firmware/matching` ("Firmware matching"): one row for each component model with its CPE, the confidence (a guess
  is marked), the coverage, the number of open CVEs and a list of them. An admin of the tenant confirms, corrects or
  removes the CPE here. A viewer sees the page and cannot change anything.
- The Firmware card of the host page has a "CVE check" column: the coverage, the CPE, and the open CVEs of the
  component. A CVE links to its page.
- The findings are also external-asset findings, with the asset kind `firmware`. There is one asset for each tenant, CPE
  and firmware version. They count in the asset numbers of the overview and the chat messages of the asset feed. Their
  state follows the rules of "Hardware assets": a vulnerable version range that holds the firmware version gives
  "affected"; an unreadable range gives "assess".

### Limits of this version

- The firmware findings are not part of the package findings. They do not appear in the main `/vulns` list, the proposals
  or the SLA clock. They are listed on the pages above and on the asset pages. This is a known gap.
- The match uses the CPE part `o` or `a` and does not use `hardware_cpe` to narrow the NVD configurations. A CVE that needs
  other hardware can show as a false alarm. This is accepted: a missed vulnerability is worse.
- A tenant that confirms nothing has only the BIOS guesses.

### Devices without an agent

A switch, a BMC or another device that only SNMP reaches is an external asset ([EXTERNAL-ASSETS.md](EXTERNAL-ASSETS.md)).
Its firmware version is the `version` of the asset (or a Zabbix item), and its `cpe` is the firmware CPE. It goes through
the same NVD matcher as a firmware component of a host. It does not need `match_cves`, and the admin statement is the
`cpe` line of the assets file.

### Data

The tables are `firmware_hosts`, `firmware_items` and `firmware_changes` (migration `0152_firmware.sql`), and
`firmware_cpe_overrides` and `firmware_matches` (migration `0173_firmware_match.sql`). `firmware_matches` is rebuilt from
the others. See [DATA-LOCATIONS.md](DATA-LOCATIONS.md).
