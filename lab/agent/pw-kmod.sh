#!/bin/bash
# patchsight.kmod  -- ZABBIX-KEYS "kmod" v1
#   #pw-v1 kmod
#   {"format":1,"generated":"...","container":"","modules":[...],"dkms":[...],"nics":[...],"errors":[...]}
# Loaded kernel modules of this host, read-only, no root needed:
#   modules  every loaded module from /proc/modules: name, taint flags, and (from modinfo, or /sys/module when
#            modinfo is absent) version, srcversion, vermagic and the file path. For a module that may be built
#            outside the kernel tree (taint flag O or E, or a file path outside kernel/) the owning package
#            is looked up with dpkg -S or rpm -qf. PatchSight decides what is out-of-tree.
#   dkms     the lines of "dkms status" (the DKMS builds, whether loaded or not)
#   nics     the driver bound to each network interface with a device (/sys/class/net/*/device/driver)
# A tool that is missing is not an error of the script: the part is left out and a note goes to "errors".
# container: the container type (systemd-detect-virt -c); a system container shares the kernel of its hypervisor,
#            so the script does not look its modules up (the hypervisor host reports them).
# The scan is bounded: at most PW_KMOD_MAX modules, a time limit per tool call and one total limit. modinfo, dpkg and rpm
# run once for all modules, not once per module.
# Test hooks (environment): PW_KMOD_PROC, PW_KMOD_SYS_DIR, PW_KMOD_MODINFO, PW_KMOD_DKMS, PW_KMOD_DPKG,
# PW_KMOD_RPM, PW_KMOD_NET_DIR, PW_KMOD_DETECT, PW_KMOD_CONTAINER_FILE, PW_KMOD_MAX, PW_KMOD_TIMEOUT, PW_KMOD_TOTAL. A value "none" turns a tool off.
set -o pipefail
export LC_ALL=C
PATH="$PATH:/usr/sbin:/sbin"
PROC=${PW_KMOD_PROC:-/proc/modules}
SYSDIR=${PW_KMOD_SYS_DIR:-/sys/module}
MODINFO=${PW_KMOD_MODINFO-modinfo}
DKMS=${PW_KMOD_DKMS-dkms}
DPKG=${PW_KMOD_DPKG-dpkg}
RPM=${PW_KMOD_RPM-rpm}
NETDIR=${PW_KMOD_NET_DIR:-/sys/class/net}
MAX=${PW_KMOD_MAX:-400}
TMO=${PW_KMOD_TIMEOUT:-8}
TOTAL=${PW_KMOD_TOTAL:-15}
DETECT=${PW_KMOD_DETECT-systemd-detect-virt}
CONTAINER_FILE=${PW_KMOD_CONTAINER_FILE:-/run/systemd/container}
MAXOWNER=40

errors=()
note_error() { errors+=("$1"); }
# jstr <text>: sets J to the JSON string (quoted, printable ASCII only, at most 200 characters). No fork.
J=""
jstr() {
  local s=${1//[^[:print:]]/}
  s=${s:0:200}
  s=${s//\\/\\\\}
  J="\"${s//\"/\\\"}\""
}
have() { [ -n "$1" ] && [ "$1" != none ] && command -v "$1" >/dev/null 2>&1; }
# run <seconds> <command...>: the command with a time limit when timeout exists
run() { local t=$1; shift; if command -v timeout >/dev/null 2>&1; then timeout "$t" "$@"; else "$@"; fi; }
# readf <file>: sets V to the first line of the file ("" when not readable). No fork.
V=""
readf() { V=""; [ -r "$1" ] && { IFS= read -r V <"$1" 2>/dev/null || :; }; V=${V//$'\r'/}; }
# left <seconds>: the part of the total time that is left (at least 1), at most the given seconds
left() { local l=$((TOTAL - (SECONDS - start))); [ "$l" -ge 1 ] || l=1; [ "$l" -le "$1" ] || l=$1; echo "$l"; }

start=$SECONDS
if [ ! -r "$PROC" ]; then
  echo "kmod: $PROC is not readable" >&2
  exit 1
fi

# Container: a system container shares the kernel of its hypervisor, so its module list is the list of the host
# kernel. The hypervisor reports those modules itself. The script says so, and does not look them up again.
container=""
if have "$DETECT"; then
  container=$(run 3 "$DETECT" -c 2>/dev/null | head -n1)
fi
if [ -z "$container" ]; then
  readf "$CONTAINER_FILE"; container=$V
fi
case "$container" in none | "") container="" ;; *[!a-z0-9-]*) container="" ;; esac
syscontainer=0
case "$container" in lxc | lxc-libvirt | systemd-nspawn | openvz) syscontainer=1 ;; esac

have_awk=0
command -v awk >/dev/null 2>&1 && have_awk=1
have_modinfo=0
if [ "$syscontainer" -eq 1 ]; then
  :
elif [ "$have_awk" -eq 0 ]; then
  note_error "awk not found: file paths of the modules are not known, origin by taint flags only"
elif have "$MODINFO"; then
  have_modinfo=1
else
  note_error "modinfo not found: file paths of the modules are not known, origin by taint flags only"
fi
have_dpkg=0; have_rpm=0
have "$DPKG" && have_dpkg=1
have "$RPM" && have_rpm=1
if [ "$syscontainer" -eq 0 ] && [ "$have_dpkg" -eq 0 ] && [ "$have_rpm" -eq 0 ]; then
  note_error "dpkg and rpm not found: no module has an owning package"
fi

# Pass 1: read /proc/modules.
names=(); taints=()
while read -r name _size _ref _deps _state _addr taint _rest; do
  [ -n "$name" ] || continue
  case "$name" in *[!A-Za-z0-9_.-]*) continue ;; esac
  if [ "${#names[@]}" -ge "$MAX" ]; then
    note_error "modules: limit of $MAX reached, more modules not listed"
    break
  fi
  case "$taint" in "("*")") taint=${taint#(}; taint=${taint%)} ;; *) taint="" ;; esac
  names+=("$name"); taints+=("$taint")
done <"$PROC"

# Pass 2: one modinfo call for all modules. An awk pass turns the records into one line per module:
# name, file, version, srcversion, vermagic (separated by \001). The record key is the "name:" field;
# without it, the base name of the file.
declare -A m_path m_ver m_src m_vm
if [ "$have_modinfo" -eq 1 ] && [ "${#names[@]}" -gt 0 ]; then
  info=$(run "$(left "$TMO")" "$MODINFO" -- "${names[@]}" 2>/dev/null | awk '
    function flush(   k, f) {
      if (!have) return
      k = nm
      if (k == "" && fn != "" && fn != "(builtin)") { f = fn; sub(/.*\//, "", f); sub(/\.ko(\.[a-z0-9]+)?$/, "", f); gsub(/-/, "_", f); k = f }
      if (k != "") printf "%s\001%s\001%s\001%s\001%s\n", k, fn, ver, src, vm
      have = 0; nm = ""; fn = ""; ver = ""; src = ""; vm = ""
    }
    /^filename:/ { flush(); have = 1; sub(/^filename: */, ""); fn = $0; next }
    /^name:/ { sub(/^name: */, ""); nm = $0; next }
    /^version:/ && ver == "" { sub(/^version: */, ""); ver = $0; next }
    /^srcversion:/ && src == "" { sub(/^srcversion: */, ""); src = $0; next }
    /^vermagic:/ && vm == "" { sub(/^vermagic: */, ""); vm = $0; next }
    END { flush() }')
  seen=0
  while IFS=$'\001' read -r k f v sv vm; do
    [ -n "$k" ] || continue
    m_path[$k]=$f; m_ver[$k]=$v; m_src[$k]=$sv; m_vm[$k]=$vm
    seen=$((seen + 1))
  done <<<"$info"
  [ "$seen" -gt 0 ] || note_error "modinfo gave no data for any module: file paths not known, origin by taint flags only"
  [ $((SECONDS - start)) -lt "$TOTAL" ] || note_error "modules: total time limit of ${TOTAL}s reached, modinfo may not be complete"
fi

# Pass 3: candidates for an owning package, looked up in one dpkg or rpm call.
declare -A m_owner cand_seen
cand_paths=()
if [ "$syscontainer" -eq 0 ] && { [ "$have_dpkg" -eq 1 ] || [ "$have_rpm" -eq 1 ]; }; then
  for i in "${!names[@]}"; do
    n=${names[$i]}; path=${m_path[$n]-}
    [ "$path" = "(builtin)" ] && path=""
    [ -n "$path" ] || continue
    cand=0
    case "${taints[$i]}" in *O* | *E*) cand=1 ;; esac
    case "$path" in */kernel/*) ;; *) cand=1 ;; esac
    [ "$cand" -eq 1 ] || continue
    [ -z "${cand_seen[$path]-}" ] || continue
    if [ "${#cand_paths[@]}" -ge "$MAXOWNER" ]; then
      note_error "modules: owner lookup limited to $MAXOWNER files"
      break
    fi
    cand_seen[$path]=1; cand_paths+=("$path")
  done
  if [ "${#cand_paths[@]}" -gt 0 ] && [ "$have_dpkg" -eq 1 ]; then
    # "pkg: /path" or "pkg:arch: /path"; several owners ("a, b: /path") are not used
    while IFS=$'\001' read -r f o; do
      case "$o" in *" "* | "") continue ;; esac
      m_owner[$f]=$o
    done < <(run "$(left "$TMO")" "$DPKG" -S -- "${cand_paths[@]}" 2>/dev/null | awk '
      { i = index($0, ": /"); if (i == 0) next; o = substr($0, 1, i - 1); f = substr($0, i + 2); sub(/:[a-z0-9-]+$/, "", o); printf "%s\001%s\n", f, o }')
  elif [ "${#cand_paths[@]}" -gt 0 ]; then
    # one line per file, in order; "file X is not owned by any package" has spaces
    i=0
    while IFS= read -r o; do
      f=${cand_paths[$i]-}; i=$((i + 1))
      [ -n "$f" ] || break
      case "$o" in *" "* | "") continue ;; esac
      m_owner[$f]=$o
    done < <(run "$(left "$TMO")" "$RPM" -qf --qf '%{NAME}\n' -- "${cand_paths[@]}" 2>/dev/null)
  fi
fi

modules=()
for i in "${!names[@]}"; do
  name=${names[$i]}; taint=${taints[$i]}
  path=${m_path[$name]-}; version=${m_ver[$name]-}; srcversion=${m_src[$name]-}; vermagic=${m_vm[$name]-}
  [ "$path" = "(builtin)" ] && path=""
  if [ -z "$version" ]; then readf "$SYSDIR/$name/version"; version=$V; fi
  if [ -z "$srcversion" ]; then readf "$SYSDIR/$name/srcversion"; srcversion=$V; fi
  owner=""; [ -z "$path" ] || owner=${m_owner[$path]-}
  jstr "$name"; j1=$J; jstr "$version"; j2=$J; jstr "$srcversion"; j3=$J; jstr "$vermagic"; j4=$J
  jstr "$path"; j5=$J; jstr "$taint"; j6=$J; jstr "$owner"; j7=$J
  modules+=("{\"name\":$j1,\"version\":$j2,\"srcversion\":$j3,\"vermagic\":$j4,\"path\":$j5,\"taint\":$j6,\"owner\":$j7}")
done

dkms=()
if have "$DKMS"; then
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [ "${#dkms[@]}" -lt 200 ] || break
    jstr "$line"; dkms+=("$J")
  done < <(run "$TMO" "$DKMS" status 2>/dev/null)
else
  note_error "dkms not found: DKMS builds not listed"
fi

nics=()
for d in "$NETDIR"/*; do
  [ -e "$d/device/driver" ] || continue
  [ "${#nics[@]}" -lt 100 ] || break
  i=${d##*/}
  drv=$(readlink -- "$d/device/driver" 2>/dev/null)
  drv=${drv##*/}
  [ -n "$drv" ] || continue
  readf "$d/device/driver/module/version"
  jstr "$i"; j1=$J; jstr "$drv"; j2=$J; jstr "$V"; j3=$J
  nics+=("{\"iface\":$j1,\"driver\":$j2,\"version\":$j3}")
done

join() { local sep="" out="" x; for x in "$@"; do out="$out$sep$x"; sep=,; done; printf '%s' "$out"; }
errs=()
for x in "${errors[@]}"; do jstr "$x"; errs+=("$J"); done
jstr "$container"
echo "#pw-v1 kmod"
printf '{"format":1,"generated":"%s","container":%s,"modules":[%s],"dkms":[%s],"nics":[%s],"errors":[%s]}\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$J" "$(join "${modules[@]}")" "$(join "${dkms[@]}")" "$(join "${nics[@]}")" "$(join "${errs[@]}")"
