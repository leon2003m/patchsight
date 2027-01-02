#!/bin/sh
# Install the PatchSight agent side on THIS host (the no-Ansible way; same result as
# playbooks/agent-install.yml). Run it as root from a copy of the lab/agent folder.
#
#   sh install.sh --server proxy.example.com [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--discover-scan] [--root-helper|--no-root-helper] [--allow-local-passive] [--docker-mode proxy|timer|cron] [--no-restart]
#
# --hostname NAME replaces an existing Hostname= line. Without it, an existing active Hostname= line is kept
# and a host with none gets the output of hostname.
# --root-helper turns on the optional root helper (off by default, see docs/INSTALL.md, "Root helper"):
# pw-root-read.service + .timer (runs as root, writes a result file the user zabbix can read), the list
# /etc/patchsight/root-read.paths (written only when it does not exist) and the switch file
# /etc/patchsight/root-helper.enabled. Needs systemd. A host that has the switch file is upgraded without
# the option. --no-root-helper removes the timer, the service, the result file and the switch file.
# The sudoers file of older versions is always deleted.
# --active-only deletes the Server= line (passive checks off). Without it, Server= stays.
# On a Docker host (/var/run/docker.sock exists) the script refuses to run when Server= admits a local address
# (127.0.0.0/8, ::1, localhost, an address or name of this host, or any range): every local user could then
# read the patchsight.docker.* items through the passive agent port. Use --active-only, remove the local
# entries from Server=, or accept the exposure with --allow-local-passive.
#
# --docker-mode timer|cron (Docker hosts only) installs the Docker snapshot job (docs/INSTALL.md, "Docker snapshot"):
# the system user pw-docker (no login, no home, member of the group of docker.sock), the directory
# /var/lib/patchsight/docker (pw-docker:zabbix, 2750), the switch file /etc/patchsight/docker-snapshot and either
# pw-docker-snapshot.service + .timer or /etc/cron.d/pw-docker-snapshot. It stops a pw-docker-proxy.service.
# --docker-mode proxy removes the snapshot job again (the socket proxy itself comes from the playbook).
# Without --docker-mode nothing Docker-related changes.
#
# When the main config is missing and /usr/etc/zabbix/zabbix_agent2.conf exists (SUSE 16), the package file is
# never edited. The settings go into one drop-in of PatchSight, zz-patchsight-agent.conf in PW_CONF_DIR.
#
# Safe to run again: a second run changes nothing and does not restart the agent.
# Environment: PW_CONF (default /etc/zabbix/zabbix_agent2.conf), PW_CONF_DIR (default /etc/zabbix/zabbix_agent2.d),
# PW_VENDOR_CONF (default /usr/etc/zabbix/zabbix_agent2.conf), PW_SYSCONFIG (default /etc/sysconfig/zabbix-agent2).
set -eu

src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
conf=${PW_CONF:-/etc/zabbix/zabbix_agent2.conf}
confdir=${PW_CONF_DIR:-/etc/zabbix/zabbix_agent2.d}
vendor=${PW_VENDOR_CONF:-/usr/etc/zabbix/zabbix_agent2.conf}
sysconfig=${PW_SYSCONFIG:-/etc/sysconfig/zabbix-agent2}
dropin=zz-patchsight-agent.conf
dropinhead='# Written by PatchSight (install.sh or agent-install.yml). The package config is not edited.'
libdir=/usr/local/lib/patchsight
server=
name=
lang=0
crypto=0
firmware=0
discover=0
roothelper=
active=0
localpassive=0
restart=1
changed=0
dockermode=

die() { echo "install.sh: $*" >&2; exit 1; }
usage() { echo "usage: sh install.sh --server HOST [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--discover-scan] [--root-helper|--no-root-helper] [--allow-local-passive] [--docker-mode proxy|timer|cron] [--no-restart]" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --server) [ $# -ge 2 ] || usage; server=$2; shift 2 ;;
    --hostname) [ $# -ge 2 ] || usage; name=$2; shift 2 ;;
    --active-only) active=1; shift ;;
    --lang-scan) lang=1; shift ;;
    --crypto-scan) crypto=1; shift ;;
    --firmware-scan) firmware=1; shift ;;
    --discover-scan) discover=1; shift ;;
    --root-helper) roothelper=1; shift ;;
    --no-root-helper) roothelper=0; shift ;;
    --allow-local-passive) localpassive=1; shift ;;
    --docker-mode) [ $# -ge 2 ] || usage; dockermode=$2; shift 2 ;;
    --no-restart) restart=0; shift ;;
    *) usage ;;
  esac
done

[ -n "$server" ] || usage
namegiven=1
[ -n "$name" ] || { namegiven=0; name=$(hostname); }
[ "$(id -u)" -eq 0 ] || die "run as root"
# Not a case pattern: busybox sh (Alpine) does not take an escaped ] inside brackets, so the pattern let every value pass.
[ "$(printf '%s' "$server" | tr -d 'A-Za-z0-9._:,;[]-' | wc -c)" -eq 0 ] || die "--server has a character that is not allowed"
case $name in
  [!A-Za-z0-9]* | *[!A-Za-z0-9\ ._-]*) die "--hostname is not a valid Zabbix host name" ;;
esac
case $dockermode in '' | proxy | cron) ;; timer) command -v systemctl >/dev/null 2>&1 || die "--docker-mode timer needs systemd" ;; *) usage ;; esac
case $dockermode in timer | cron)
  [ -S /var/run/docker.sock ] || die "--docker-mode $dockermode: /var/run/docker.sock not found"
  getent group zabbix >/dev/null || die "--docker-mode $dockermode: the group zabbix does not exist"
  command -v useradd >/dev/null 2>&1 || die "--docker-mode $dockermode needs useradd" ;;
esac
[ -f "$conf" ] || [ -f "$vendor" ] || die "$conf not found (and no $vendor). Install zabbix-agent2 first."
[ -f "$src/patchsight.conf" ] || die "patchsight.conf not found next to install.sh"

# The test moves the folders of the root helper.
hetc=${PW_HELPER_ETC:-/etc/patchsight}
hstate=${PW_HELPER_STATE:-/var/lib/patchsight}
hunits=${PW_HELPER_UNITS:-/etc/systemd/system}

# An earlier setup (the switch file) is kept and upgraded unless --no-root-helper is given.
# systemd_pid1: systemctl exists and systemd is the init system (a container may have the tool without it).
systemd_pid1() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }
if [ -z "$roothelper" ]; then
  roothelper=keep
  if [ -e "$hetc/root-helper.enabled" ]; then
    if systemd_pid1; then
      roothelper=1
    else
      # an older version used sudo: without systemd there is no replacement, the result would be missing for ever
      roothelper=0
      echo "WARNING: the root helper needs systemd now: it is switched off, root-only folders show as not scanned" >&2
    fi
  fi
fi
# Refused before the first change: else the config is written and the agent is not restarted.
if [ "$lang$crypto$firmware$discover" != "0000" ] && ! command -v systemctl >/dev/null 2>&1; then
  die "the scan timers need systemd (this host has none, for example Alpine). Run again without --lang-scan, --crypto-scan, --firmware-scan and --discover-scan. Nothing was changed."
fi
# Every refusal of the root helper comes here, before the first change: an upgrade never stops halfway.
if [ "$roothelper" = 1 ]; then
  systemd_pid1 || die "--root-helper needs systemd as the init system. Nothing was changed."
  command -v setpriv >/dev/null 2>&1 || die "the root helper needs setpriv (util-linux). Install it or use --no-root-helper. Nothing was changed."
  getent passwd zabbix >/dev/null || die "the root helper needs the user zabbix, which does not exist. Nothing was changed."
  for u in pw-root-read.service pw-root-read.timer pw-root-read.sh; do
    [ -f "$src/$u" ] || die "$u not found next to install.sh. Nothing was changed."
  done
fi

# conf_lines <file> <depth>: print the lines of a config file in the order the agent reads them (Include= expanded).
conf_lines() (
  [ "$2" -lt 5 ] || die "too many nested Include= lines at $1"
  while IFS= read -r line || [ -n "$line" ]; do
    printf '%s\n' "$line"
    case $line in *Include*) ;; *) continue ;; esac
    pat=$(printf '%s\n' "$line" | sed -n 's/^[[:space:]]*Include[[:space:]]*=[[:space:]]*//p' | sed 's/[[:space:]]*$//')
    [ -n "$pat" ] || continue
    case $pat in /*) ;; *) die "relative Include=$pat in $1 is not supported" ;; esac
    if [ -d "$pat" ]; then pat="${pat%/}/*"; fi
    LC_ALL=C
    IFS=
    for f in $pat; do
      if [ -f "$f" ]; then conf_lines "$f" $(($2 + 1)) || exit 1; fi
    done
  done <"$1"
)

# current: the file that holds the settings in force. conf: the file that this script edits. Both are the main
# config, except on the /usr/etc layout: there current is a copy of the effective values and conf is the drop-in.
current=$conf
usretc=0
if [ ! -f "$conf" ]; then
  usretc=1
  if [ -f "$sysconfig" ]; then
    used=$(sed -n 's/^[[:space:]]*CONFFILE=//p' "$sysconfig" | tail -n 1 | tr -d "\"'")
    [ -z "$used" ] || [ "$used" = "$vendor" ] || die "$sysconfig sets CONFFILE=$used. Run again with PW_CONF=$used. Nothing was changed."
  fi
  lines=$(mktemp)
  current=$(mktemp)
  trap 'rm -f "$lines" "$current"' EXIT
  conf_lines "$vendor" 0 >"$lines" || die "cannot read $vendor. Nothing was changed."
  awk '/^[ \t]*#/ { next }
    { i = index($0, "="); if (!i) next
      k = substr($0, 1, i - 1); v = substr($0, i + 1)
      gsub(/^[ \t]+|[ \t\r]+$/, "", k); gsub(/^[ \t]+|[ \t\r]+$/, "", v)
      if (k == "Include") print k "=" v
      else if (k == "Server" || k == "ServerActive" || k == "Hostname") last[k] = v }
    END { for (k in last) print k "=" last[k] }' "$lines" >"$current"
  grep -qxF -e "Include=$confdir/*.conf" -e "Include=$confdir/" -e "Include=$confdir" "$current" ||
    die "$vendor has no Include= line for $confdir. Nothing was changed."
  # A drop-in that is read after ours would silently win.
  for f in "$confdir"/*.conf; do
    b=${f##*/}
    if [ ! -f "$f" ] || [ "$b" = "$dropin" ]; then continue; fi
    [ "$(printf '%s\n' "$b" "$dropin" | LC_ALL=C sort | tail -n 1)" = "$b" ] || continue
    if grep -Eq '^[[:space:]]*(Server|ServerActive|Hostname|Timeout)[[:space:]]*=' "$f"; then
      die "$f is read after $dropin and sets Server, ServerActive, Hostname or Timeout. Rename or edit it. Nothing was changed."
    fi
  done
  conf=$confdir/$dropin
fi

# local_servers: print the Server= entries that a local user can use to reach the passive agent port.
# Conservative: a range (with /) always counts, and so does a name that resolves to an address of this host.
# The Server= lines of the main config and of the files it includes (a drop-in counts too). When an include cannot
# be read, the main config alone is used.
server_lines() {
  if [ "$usretc" -eq 0 ]; then conf_lines "$current" 0 2>/dev/null || cat "$current"; else cat "$current"; fi | grep '^Server=' || :
}
local_servers() {
  own=$( { ip -o addr show 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4 }'; hostname -i 2>/dev/null | tr ' ' '\n'; } | sort -u)
  server_lines | sed 's/^Server=//; s/#.*//' | tr ',' '\n' | while read -r e; do
    [ -n "$e" ] || continue
    a=$(printf '%s' "$e" | tr -d '[]' | sed 's/%.*//' | tr '[:upper:]' '[:lower:]')
    case $a in
      127.* | ::1 | ::ffff:127.* | 0:0:0:0:0:0:0:1 | localhost | localhost.* | */*) echo "$e"; continue ;;
    esac
    addrs=$a
    case $a in
      *[!0-9a-f.:]*) addrs=$(getent ahosts "$a" 2>/dev/null | awk '{ print $1 }' | sort -u) ;;
    esac
    for x in $addrs; do
      case $x in 127.* | ::1 | ::ffff:127.*) echo "$e"; break ;; esac
      if printf '%s\n' "$own" | grep -qxF -- "$x"; then echo "$e"; break; fi
    done
  done
}
# What the passive agent port would show to every local user: the Docker items, and with the root helper the
# listings of root-only folders.
what='' host=''
if [ -S /var/run/docker.sock ]; then what="the patchsight.docker.* items"; host="this is a Docker host"; fi
if [ "$roothelper" = 1 ]; then
  host=${host:-the root helper is on}
  what="${what:+$what and }the root helper listings (patchsight.unmanaged.files and any file the agent user can read)"
fi
if [ "$active" -eq 0 ] && [ -n "$what" ] && [ -n "$(server_lines)" ]; then
  hits=$(local_servers | tr '\n' ' ')
  if [ -n "$hits" ]; then
    if [ "$localpassive" -eq 1 ]; then
      echo "WARNING: Server= admits local users ($hits); every local user can read $what (--allow-local-passive)" >&2
    else
      die "$host and Server= admits local users ($hits). Every local user could read $what through the passive agent port. Use --active-only, remove the local entries from Server=, or accept it with --allow-local-passive. Nothing was changed."
    fi
  fi
fi

# put <source> <destination> <mode>: copy only when the content or the mode differs.
put() {
  if [ -f "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ] && [ "$(stat -c %a "$2")" = "$3" ] && [ "$(stat -c %U:%G "$2")" = "root:root" ]; then
    return 0
  fi
  install -m "$3" -o root -g root "$1" "$2"
  echo "updated $2"
  changed=1
}

# setkey <key> <value>: make exactly one active "key=value" line. Replaces the active line, else
# adds after the commented default, else at the end.
setkey() {
  if grep -qxF -- "$1=$2" "$conf" && [ "$(grep -c "^$1=" "$conf")" -eq 1 ]; then
    return 0
  fi
  tmp=$(mktemp "$conf.XXXXXX")
  if grep -q "^$1=" "$conf"; then
    awk -v k="$1" -v v="$2" 'BEGIN { p = k "=" } index($0, p) == 1 { if (!done) { print p v; done = 1 }; next } { print }' "$conf" > "$tmp"
  elif grep -q "^# $1=" "$conf"; then
    awk -v k="$1" -v v="$2" 'BEGIN { p = "# " k "=" } { print } index($0, p) == 1 && !done { print k "=" v; done = 1 }' "$conf" > "$tmp"
  else
    awk 1 "$conf" > "$tmp" # awk ends the last line with a newline, so the new key gets its own line
    echo "$1=$2" >> "$tmp"
  fi
  cat "$tmp" > "$conf"
  rm -f "$tmp"
  echo "set $1 in $conf"
  changed=1
}

# The sudo rule of older versions: it never worked for an agent with NoNewPrivileges. It goes before the new
# scripts are copied, so that an interrupted upgrade never leaves the new root helper callable through sudo.
if [ -e /etc/sudoers.d/patchsight-root-read ]; then
  rm -f /etc/sudoers.d/patchsight-root-read
  echo "deleted /etc/sudoers.d/patchsight-root-read"
fi

install -d -m 0755 -o root -g root "$libdir" "$confdir"
for f in "$src"/pw-*.sh; do
  [ -f "$f" ] || die "no pw-*.sh next to install.sh"
  put "$f" "$libdir/$(basename "$f")" 755
done
put "$src/patchsight.conf" "$confdir/patchsight.conf" 644

if [ -e "$confdir/patchwarden.conf" ]; then
  rm -f "$confdir/patchwarden.conf"
  echo "deleted $confdir/patchwarden.conf"
  changed=1
fi

if [ "$usretc" -eq 1 ]; then
  if [ ! -f "$conf" ]; then
    (umask 022 && printf '%s\n' "$dropinhead" >"$conf")
    echo "wrote $conf"
    changed=1
  fi
  if [ "$(stat -c %a "$conf")" != 644 ]; then chmod 0644 "$conf"; changed=1; fi
fi

setkey ServerActive "$server"
if [ "$active" -eq 1 ] && [ "$usretc" -eq 1 ]; then
  setkey Server "" # an empty value turns passive checks off and wins over the package file
elif [ "$active" -eq 1 ] && grep -q '^Server=' "$conf"; then
  tmp=$(mktemp "$conf.XXXXXX")
  grep -v '^Server=' "$conf" > "$tmp" || true
  cat "$tmp" > "$conf"
  rm -f "$tmp"
  echo "deleted the Server line in $conf"
  changed=1
fi
if [ "$namegiven" -eq 1 ] || ! grep -q '^Hostname=' "$current"; then setkey Hostname "$name"; fi
setkey Timeout 30

# timer_units <name>: install <name>.service and <name>.timer and enable the timer.
timer_units() {
  unitdir=${2:-/etc/systemd/system}
  units=0
  for u in "$1.service" "$1.timer"; do
    [ -f "$src/$u" ] || die "$u not found next to install.sh"
    before=$changed
    changed=0
    put "$src/$u" "$unitdir/$u" 644
    [ "$changed" -eq 0 ] || units=1
    changed=$((before + changed))
  done
  if [ "$units" -eq 1 ]; then systemctl daemon-reload; fi
  # a unit that has an [Install] section of its own (the root helper runs once at boot) is enabled too
  if grep -q '^\[Install\]' "$src/$1.service"; then systemctl enable "$1.service"; fi
  systemctl enable --now "$1.timer"
}
if [ "$lang" -eq 1 ]; then timer_units pw-lang-scan; fi
if [ "$crypto" -eq 1 ]; then timer_units pw-crypto-scan; fi
if [ "$firmware" -eq 1 ]; then timer_units pw-firmware-scan; fi
if [ "$discover" -eq 1 ]; then timer_units pw-discover-scan; fi

# Docker snapshot job (--docker-mode). snap_off <keep>: remove the parts of the other modes.
snap_off() {
  if [ "$1" != timer ] && [ -f /etc/systemd/system/pw-docker-snapshot.timer ]; then
    systemctl disable --now pw-docker-snapshot.timer
    rm -f /etc/systemd/system/pw-docker-snapshot.timer /etc/systemd/system/pw-docker-snapshot.service
    systemctl daemon-reload; echo "removed pw-docker-snapshot.timer"
  fi
  if [ "$1" != cron ] && [ -f /etc/cron.d/pw-docker-snapshot ]; then rm -f /etc/cron.d/pw-docker-snapshot; echo "removed /etc/cron.d/pw-docker-snapshot"; fi
  if [ "$1" = proxy ] && [ -f /etc/patchsight/docker-snapshot ]; then rm -f /etc/patchsight/docker-snapshot; echo "removed /etc/patchsight/docker-snapshot"; fi
}
case $dockermode in
  proxy) snap_off proxy ;;
  timer | cron)
    sockgroup=$(stat -c %G /var/run/docker.sock)
    [ "$sockgroup" != root ] || die "the group of /var/run/docker.sock is root: pw-docker would need root"
    if ! getent passwd pw-docker >/dev/null; then
      useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin pw-docker
      echo "created the user pw-docker"
    fi
    if ! id -nG pw-docker | tr ' ' '\n' | grep -qx "$sockgroup"; then
      usermod -a -G "$sockgroup" pw-docker; echo "added pw-docker to the group $sockgroup"
    fi
    install -d -m 0755 -o root -g root /var/lib/patchsight /etc/patchsight
    install -d -m 2750 -o pw-docker -g zabbix /var/lib/patchsight/docker
    if [ ! -f /etc/patchsight/docker-snapshot ]; then
      printf '%s\n' /var/lib/patchsight/docker/containers.txt >/etc/patchsight/docker-snapshot
      chmod 0644 /etc/patchsight/docker-snapshot; echo "wrote /etc/patchsight/docker-snapshot"
    fi
    snap_off "$dockermode"
    if [ "$dockermode" = timer ]; then
      timer_units pw-docker-snapshot
      systemctl start pw-docker-snapshot.service || echo "WARNING: first Docker snapshot failed" >&2
    else
      install -d -m 0755 /etc/cron.d
      put "$src/pw-docker-snapshot.cron" /etc/cron.d/pw-docker-snapshot 644
      [ -f /var/lib/patchsight/docker/containers.txt ] || runuser -u pw-docker -- "$libdir/pw-docker-snapshot.sh" ||
        echo "WARNING: first Docker snapshot failed (curl and jq installed?)" >&2
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl is-enabled --quiet pw-docker-proxy.service 2>/dev/null; then
      systemctl disable --now pw-docker-proxy.service; echo "stopped pw-docker-proxy.service (the snapshot job replaces it)"
    fi ;;
esac

rhfail=
case $roothelper in
  1)
    install -d -m 0755 -o root -g root "$hetc" "$hstate"
    if [ ! -e "$hetc/root-read.paths" ]; then
      printf '%s\n' '# Directories that pw-root-read.sh may list (one absolute path per line). See docs/INSTALL.md.' /opt /srv /var/www /var/opt \
        >"$hetc/root-read.paths"
      chmod 0644 "$hetc/root-read.paths"
      chown root:root "$hetc/root-read.paths"
      echo "wrote $hetc/root-read.paths"
    fi
    if [ ! -e "$hetc/root-helper.enabled" ]; then
      : >"$hetc/root-helper.enabled"
      chmod 0644 "$hetc/root-helper.enabled"
      echo "root helper switched on ($hetc/root-helper.enabled)"
    fi
    timer_units pw-root-read "$hunits"
    # a new run: the agent takes only the result of the last run, so an old one cannot pass the check below
    if ! systemctl start pw-root-read.service; then
      rhfail=1
      echo "WARNING: pw-root-read.service failed (journalctl -u pw-root-read)" >&2
    fi
    ;;
  0)
    # switch file first (no new run starts), then stop the timer and a run that is still active, then delete
    rm -f "$hetc/root-helper.enabled"
    if [ -f "$hunits/pw-root-read.timer" ] || [ -f "$hunits/pw-root-read.service" ]; then
      [ ! -f "$hunits/pw-root-read.timer" ] || systemctl disable --now pw-root-read.timer
      [ ! -f "$hunits/pw-root-read.service" ] || { systemctl disable pw-root-read.service || :; systemctl stop pw-root-read.service; }
      rm -f "$hunits/pw-root-read.timer" "$hunits/pw-root-read.service"
      systemctl daemon-reload
      echo "removed pw-root-read.timer"
    fi
    rm -f "$hstate/root-read.txt"
    ;;
esac

if [ "$changed" -eq 0 ]; then
  echo "nothing to change"
elif [ "$restart" -eq 1 ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart zabbix-agent2
  else
    rc-service zabbix-agent2 restart
  fi
  echo "restarted zabbix-agent2"
else
  echo "changed; restart zabbix-agent2 yourself"
fi

# The root helper counts only when the user zabbix gets its result under NoNewPrivileges, as the agent does.
if [ "$roothelper" = 1 ]; then
  [ -z "$rhfail" ] || die "the root helper does not work: pw-root-read.service failed (journalctl -u pw-root-read)"
  state=$(setpriv --reuid=zabbix --regid="$(id -g zabbix)" --init-groups --no-new-privs "$libdir/pw-unmanaged-files.sh" |
    sed -n 's/^@root-helper //p')
  case $state in
    "ok "*) ;;
    *) die "the root helper does not work for the user zabbix: ${state:-no state} (journalctl -u pw-root-read)" ;;
  esac
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = Enforcing ]; then
    # setpriv does not run in the SELinux domain of the agent, so this check cannot show that the agent may read it
    echo "root helper: the result is there and the file rights are right. SELinux is enforcing: this is NOT verified for the agent."
    echo "After the next refresh check 'patchsight doctor' (line root-helper) and the host page in PatchSight, and run: ausearch -m avc -ts recent"
  else
    echo "root helper works (the user zabbix reads the result)"
  fi
fi
