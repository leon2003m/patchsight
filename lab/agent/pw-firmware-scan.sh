#!/bin/bash
# pw-firmware-scan.sh  -- writes the ZABBIX-KEYS "firmware" v1 file (docs/ZABBIX-KEYS.md, #pw-v1 firmware)
#   #pw-v1 firmware
#   <one line of JSON, "format":1>
#
# The firmware versions of this host, read from inside the host, read-only:
#   bios     system BIOS/UEFI: /sys/class/dmi/id (dmidecode as fallback), with the system and board model
#   bmc      the management controller (iDRAC, iLO, IPMI): "ipmitool mc info", only when ipmitool is
#            installed and /dev/ipmi0 exists
#   fwupd    the devices that fwupd knows: "fwupdmgr get-devices --json" (needs jq), no refresh, no network
#   nic      physical network interfaces: driver and firmware version from "ethtool -i"
#   disk     NVMe controllers (/sys/class/nvme) and SATA/SAS disks ("smartctl -i", only when installed)
# A virtual machine reports only {"virtual":"<type>"} and no items: no firmware, not flagged.
#
# Serial numbers, MAC addresses and UUIDs are never read. Nothing is installed, refreshed or changed.
# Bounded: at most MAX_ITEMS items, 64 disks, 64 interfaces, every command has a time limit. A tool that
# is missing or fails is listed in "errors"; the run still writes what it has. PatchSight then shows
# the part as not covered, never as up to date.
#
# Why root (timer, not the zabbix user): sysfs DMI, NVMe and ethtool -i can be read by any user, but
# ipmitool (/dev/ipmi0), smartctl -i (raw disk ioctl) and dmidecode need root. So this runs as root from
# pw-firmware-scan.service (daily) and writes /var/lib/patchsight/firmware.json (0644); the UserParameter
# (pw-firmware.sh) only cats that file, as the zabbix user, like the crypto scan. Least privilege: the
# unit keeps only CAP_SYS_RAWIO, CAP_SYS_ADMIN and CAP_DAC_READ_SEARCH, cannot write outside
# /var/lib/patchsight, and IPAddressDeny=any blocks every network packet. On any failure the old file
# stays and ages out: PatchSight treats the state as unknown.
#
# Usage: pw-firmware-scan.sh [output-file]
# Test hooks (environment, for the lab and the tests): PW_FW_DETECT_VIRT, PW_FW_DMI_DIR, PW_FW_DMIDECODE,
# PW_FW_IPMITOOL, PW_FW_IPMI_DEV, PW_FW_FWUPDMGR, PW_FW_ETHTOOL, PW_FW_NET_DIR, PW_FW_NVME_DIR,
# PW_FW_BLOCK_DIR, PW_FW_SMARTCTL, PW_FW_MAX_ITEMS, PW_FW_TIMEOUT. A value "none" turns that tool off.
set -o pipefail
export LC_ALL=C
OUT=${1:-/var/lib/patchsight/firmware.json}
DETECT=${PW_FW_DETECT_VIRT-systemd-detect-virt}
DMI=${PW_FW_DMI_DIR:-/sys/class/dmi/id}
DMIDECODE=${PW_FW_DMIDECODE-dmidecode}
IPMITOOL=${PW_FW_IPMITOOL-ipmitool}
IPMIDEV=${PW_FW_IPMI_DEV:-/dev/ipmi0}
FWUPD=${PW_FW_FWUPDMGR-fwupdmgr}
ETHTOOL=${PW_FW_ETHTOOL-ethtool}
NETDIR=${PW_FW_NET_DIR:-/sys/class/net}
NVMEDIR=${PW_FW_NVME_DIR:-/sys/class/nvme}
BLOCKDIR=${PW_FW_BLOCK_DIR:-/sys/block}
SMARTCTL=${PW_FW_SMARTCTL-smartctl}
MAX_ITEMS=${PW_FW_MAX_ITEMS:-200}
TMO=${PW_FW_TIMEOUT:-10}

# Result file access: root and the group of the Zabbix agent user only (mode 0640). The agent user is
# "zabbix" on Debian, RHEL and Alpine packages; PW_AGENT_GROUP or PW_AGENT_USER (for example in
# /etc/patchsight/firmware-scan.env) name another one. When no group is found the file stays root-only (0600)
# and the item becomes unsupported (unknown), never world-readable.
restrict_file() {
  local f=$1 g=${PW_AGENT_GROUP:-}
  if [ -z "$g" ]; then g=$(id -gn "${PW_AGENT_USER:-zabbix}" 2>/dev/null) || g=""; fi
  if [ -n "$g" ] && chgrp -- "$g" "$f" 2>/dev/null; then
    chmod 0640 -- "$f"
  else
    echo "warning: no agent group found (set PW_AGENT_GROUP): $f stays root-only, the Zabbix item will be unsupported" >&2
    chmod 0600 -- "$f"
  fi
}

tmp=$(mktemp -d) || exit 1
trap 'rm -rf -- "$tmp"' EXIT
errors=()
items=()
seen=" "

# ---- JSON helpers: ASCII only, quotes and backslashes escaped, 128 characters at most ----
jesc() { printf '%s' "$1" | tr -cd '\040-\176' | cut -c1-128 | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
jstr() { printf '"%s"' "$(jesc "$1")"; }
note_error() { errors+=("$1"); }
# trim <text>: no leading or trailing blanks
trim() { local s=$1; s=${s#"${s%%[![:space:]]*}"}; s=${s%"${s##*[![:space:]]}"}; printf '%s' "$s"; }
# have <command or path|none>
have() { [ -n "$1" ] && [ "$1" != none ] && command -v "$1" >/dev/null 2>&1; }
readf() { [ -r "$1" ] && head -n1 -- "$1" 2>/dev/null | tr -d '\r'; }

# add_item kind id name vendor model version date source [guid...]
# id is unique per host and kind; an item without a version is not stored (nothing to compare).
add_item() {
  local kind=$1 id=$2 name=$3 vendor=$4 model=$5 version=$6 date=$7 source=$8 g gj="" sep=""
  shift 8
  version=$(trim "$version")
  case "$version" in "" | N/A | n/a | "Not Specified" | "To Be Filled By O.E.M." | Unknown | unknown) return 0 ;; esac
  case "$seen" in *" $kind:$id "*) return 0 ;; esac
  if [ "${#items[@]}" -ge "$MAX_ITEMS" ]; then
    case "$seen" in *" limit "*) ;; *) seen="$seen limit "; note_error "items: limit of $MAX_ITEMS reached, more devices not listed" ;; esac
    return 0
  fi
  seen="$seen$kind:$id "
  for g in "$@"; do
    case "$g" in *[!0-9a-fA-F-]* | "") continue ;; esac
    gj="$gj$sep\"$(jesc "$g")\""; sep=,
  done
  items+=("{\"kind\":\"$kind\",\"id\":$(jstr "$id"),\"name\":$(jstr "$name"),\"vendor\":$(jstr "$(trim "$vendor")"),\"model\":$(jstr "$(trim "$model")"),\"version\":$(jstr "$version"),\"date\":$(jstr "$(trim "$date")"),\"source\":\"$source\",\"guids\":[$gj]}")
}

# MM/DD/YYYY (the DMI date) -> YYYY-MM-DD; anything else is kept as it is
isodate() {
  case "$1" in
    [0-1][0-9]/[0-3][0-9]/[0-9][0-9][0-9][0-9]) printf '%s-%s-%s' "${1:6:4}" "${1:0:2}" "${1:3:2}" ;;
    *) printf '%s' "$1" ;;
  esac
}

gen=$(date -u +%Y-%m-%dT%H:%M:%SZ)
virt=""
sysjson='{"vendor":"","product":"","board_vendor":"","board_name":""}'
write_out() {
  local e="" sep="" x list="" isep=""
  for x in "${errors[@]}"; do e="$e$sep$(jstr "$x")"; sep=,; done
  for x in "${items[@]}"; do list="$list$isep$x"; isep=,; done
  mkdir -p -- "$(dirname -- "$OUT")" || exit 1
  {
    echo "#pw-v1 firmware"
    printf '{"format":1,"generated":"%s","virtual":%s,"system":%s,"items":[%s],"errors":[%s]}\n' "$gen" "$(jstr "$virt")" "$sysjson" "$list" "$e"
  } >"$tmp/out.json" || exit 1
  [ -s "$tmp/out.json" ] || exit 1
  (umask 077; cat -- "$tmp/out.json" >"$OUT.new") && restrict_file "$OUT.new" && mv -f -- "$OUT.new" "$OUT"
}

# ---------------------------------------------------------------- virtualization
if have "$DETECT"; then
  v=$(timeout "$TMO" "$DETECT" --vm 2>/dev/null | head -n1)
  case "$v" in
    none | "") ;;
    *[!a-z0-9-]*) note_error "virt: unexpected output of systemd-detect-virt, treated as physical" ;;
    *) virt=$v ;;
  esac
else
  note_error "virt: systemd-detect-virt not found: virtual or physical is unknown"
fi
if [ -n "$virt" ]; then
  errors=()
  write_out
  exit $?
fi

# ---------------------------------------------------------------- BIOS / UEFI and system model
dmi() { readf "$DMI/$1"; }
bvendor=$(dmi bios_vendor); bversion=$(dmi bios_version); bdate=$(dmi bios_date)
svendor=$(dmi sys_vendor); sproduct=$(dmi product_name)
mvendor=$(dmi board_vendor); mname=$(dmi board_name)
if { [ -z "$bversion" ] || [ -z "$svendor" ]; } && have "$DMIDECODE"; then
  dmis() { timeout "$TMO" "$DMIDECODE" -s "$1" 2>/dev/null | grep -v '^#' | head -n1; }
  [ -n "$bvendor" ] || bvendor=$(dmis bios-vendor)
  [ -n "$bversion" ] || bversion=$(dmis bios-version)
  [ -n "$bdate" ] || bdate=$(dmis bios-release-date)
  [ -n "$svendor" ] || svendor=$(dmis system-manufacturer)
  [ -n "$sproduct" ] || sproduct=$(dmis system-product-name)
  [ -n "$mvendor" ] || mvendor=$(dmis baseboard-manufacturer)
  [ -n "$mname" ] || mname=$(dmis baseboard-product-name)
fi
if [ -z "$bversion" ]; then
  note_error "bios: no BIOS version (no DMI data in $DMI and no dmidecode result)"
else
  model=$sproduct
  [ -n "$model" ] || model=$mname
  add_item bios bios "System BIOS/UEFI" "$bvendor" "$model" "$bversion" "$(isodate "$bdate")" dmi
fi
sysjson="{\"vendor\":$(jstr "$(trim "$svendor")"),\"product\":$(jstr "$(trim "$sproduct")"),\"board_vendor\":$(jstr "$(trim "$mvendor")"),\"board_name\":$(jstr "$(trim "$mname")")}"

# ---------------------------------------------------------------- BMC
if have "$IPMITOOL"; then
  if [ -e "$IPMIDEV" ]; then
    if timeout "$TMO" "$IPMITOOL" mc info >"$tmp/mc.txt" 2>/dev/null; then
      mcv=$(sed -n 's/^Firmware Revision *: *//p' "$tmp/mc.txt" | head -n1)
      mcm=$(sed -n 's/^Manufacturer Name *: *//p' "$tmp/mc.txt" | head -n1)
      mcp=$(sed -n 's/^Product ID *: *\([0-9]*\).*/\1/p' "$tmp/mc.txt" | head -n1)
      [ -n "$mcv" ] || note_error "bmc: ipmitool mc info has no firmware revision"
      add_item bmc bmc "Baseboard management controller" "$mcm" "${mcp:+IPMI product id $mcp}" "$mcv" "" ipmitool
    else
      note_error "bmc: ipmitool mc info failed"
    fi
  fi # no /dev/ipmi0: no BMC that this host can reach, not an error
elif [ -e "$IPMIDEV" ]; then
  note_error "bmc: $IPMIDEV exists but ipmitool is not installed"
fi

# ---------------------------------------------------------------- fwupd
if have "$FWUPD"; then
  if ! have jq; then
    note_error "fwupd: jq not found, fwupd devices not read"
  elif timeout "$TMO" "$FWUPD" get-devices --json --no-unreported-check --no-metadata-check >"$tmp/fwupd.json" 2>/dev/null || [ -s "$tmp/fwupd.json" ]; then
    if jq -e '.Devices' "$tmp/fwupd.json" >/dev/null 2>&1; then
      n=0
      while IFS="|" read -r did name vendor version gl; do
        n=$((n + 1)); [ "$n" -le 100 ] || break
        # shellcheck disable=SC2086
        add_item fwupd "$did" "$name" "$vendor" "$name" "$version" "" fwupd $gl
      done < <(jq -r '.Devices[] | select((.Version // "") != "") | [(.DeviceId // ""), (.Name // ""), (.Vendor // ""), (.Version // ""), ((.Guid // []) | .[0:4] | join(" "))] | map(tostring | gsub("[|\t\n\r]"; " ")) | join("|")' "$tmp/fwupd.json" 2>/dev/null)
    else
      note_error "fwupd: no device list in the output"
    fi
  else
    note_error "fwupd: fwupdmgr get-devices failed (daemon not running?)"
  fi
fi

# ---------------------------------------------------------------- NICs (physical interfaces only)
pcivendor() { local v; v=$(readf "$1/device/vendor"); v=${v#0x}; case "$v" in "" | *[!0-9a-fA-F]*) ;; *) printf 'pci:%s' "$v" ;; esac; }
if have "$ETHTOOL"; then
  n=0
  for d in "$NETDIR"/*; do
    [ -e "$d/device" ] || continue # virtual interfaces (lo, bridges, veth, bond) have no device link
    n=$((n + 1)); [ "$n" -le 64 ] || { note_error "nic: more than 64 interfaces, rest not listed"; break; }
    i=${d##*/}
    case "$i" in *[!A-Za-z0-9._:-]* | "") continue ;; esac
    if timeout "$TMO" "$ETHTOOL" -i "$i" >"$tmp/eth.txt" 2>/dev/null; then
      drv=$(sed -n 's/^driver: *//p' "$tmp/eth.txt" | head -n1)
      fw=$(sed -n 's/^firmware-version: *//p' "$tmp/eth.txt" | head -n1)
      add_item nic "$i" "NIC $i" "$(pcivendor "$d")" "$drv" "$fw" "" ethtool
    else
      note_error "nic: ethtool -i $i failed"
    fi
  done
elif ls "$NETDIR"/*/device >/dev/null 2>&1; then
  note_error "nic: ethtool not installed, NIC firmware not read"
fi

# ---------------------------------------------------------------- NVMe controllers and disks
n=0
for d in "$NVMEDIR"/nvme*; do
  [ -d "$d" ] || continue
  n=$((n + 1)); [ "$n" -le 64 ] || { note_error "disk: more than 64 NVMe controllers, rest not listed"; break; }
  i=${d##*/}
  case "$i" in *[!a-z0-9]*) continue ;; esac
  add_item disk "$i" "NVMe $i" "$(pcivendor "$d")" "$(readf "$d/model")" "$(readf "$d/firmware_rev")" "" sysfs
done
if have "$SMARTCTL"; then
  n=0
  for d in "$BLOCKDIR"/sd*; do
    [ -d "$d" ] || continue
    n=$((n + 1)); [ "$n" -le 64 ] || { note_error "disk: more than 64 SATA/SAS disks, rest not listed"; break; }
    i=${d##*/}
    case "$i" in *[!a-z]*) continue ;; esac
    [ "$(readf "$d/removable")" = 1 ] && continue
    : >"$tmp/smart.txt"
    timeout "$TMO" "$SMARTCTL" -n standby -i "/dev/$i" >"$tmp/smart.txt" 2>/dev/null  # never spin up a sleeping disk
    if [ -s "$tmp/smart.txt" ]; then
      model=$(sed -n -e 's/^Device Model: *//p' -e 's/^Product: *//p' "$tmp/smart.txt" | head -n1)
      fw=$(sed -n -e 's/^Firmware Version: *//p' -e 's/^Revision: *//p' "$tmp/smart.txt" | head -n1)
      vend=$(sed -n 's/^Vendor: *//p' "$tmp/smart.txt" | head -n1)
      [ -n "$model" ] || model=$(readf "$d/device/model")
      [ -n "$fw" ] || fw=$(readf "$d/device/rev")       # sleeping disk: the kernel copy (may be short)
      [ -n "$fw" ] || note_error "disk: smartctl -i /dev/$i has no firmware version"
      add_item disk "$i" "Disk $i" "$vend" "$model" "$fw" "" smartctl
    else
      note_error "disk: smartctl -i /dev/$i failed"
    fi
  done
elif ls "$BLOCKDIR"/sd* >/dev/null 2>&1; then
  note_error "disk: smartctl not installed, SATA/SAS disk firmware not read"
fi

write_out
