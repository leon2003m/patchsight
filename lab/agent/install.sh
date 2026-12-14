#!/bin/sh
# Install the PatchSight agent side on THIS host (the no-Ansible way; same result as
# playbooks/agent-install.yml). Run it as root from a copy of the lab/agent folder.
#
#   sh install.sh --server proxy.example.com [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--root-helper] [--allow-local-passive] [--docker-mode proxy|timer|cron] [--no-restart]
#
# --hostname NAME replaces an existing Hostname= line. Without it, an existing active Hostname= line is kept
# and a host with none gets the output of hostname.
# --root-helper turns on the optional root helper (off by default, see docs/INSTALL.md, "Root helper"):
# a sudoers rule that lets the user zabbix run the one read-only script pw-root-read.sh, the list
# /etc/patchsight/root-read.paths (written only when it does not exist) and the switch file
# /etc/patchsight/root-helper.enabled. Needs sudo and visudo.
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
# Safe to run again: a second run changes nothing and does not restart the agent.
# Environment: PW_CONF (default /etc/zabbix/zabbix_agent2.conf), PW_CONF_DIR (default /etc/zabbix/zabbix_agent2.d).
set -eu

src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
conf=${PW_CONF:-/etc/zabbix/zabbix_agent2.conf}
confdir=${PW_CONF_DIR:-/etc/zabbix/zabbix_agent2.d}
libdir=/usr/local/lib/patchsight
server=
name=
lang=0
crypto=0
firmware=0
roothelper=0
active=0
localpassive=0
restart=1
changed=0
dockermode=

die() { echo "install.sh: $*" >&2; exit 1; }
usage() { echo "usage: sh install.sh --server HOST [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--root-helper] [--allow-local-passive] [--docker-mode proxy|timer|cron] [--no-restart]" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --server) [ $# -ge 2 ] || usage; server=$2; shift 2 ;;
    --hostname) [ $# -ge 2 ] || usage; name=$2; shift 2 ;;
    --active-only) active=1; shift ;;
    --lang-scan) lang=1; shift ;;
    --crypto-scan) crypto=1; shift ;;
    --firmware-scan) firmware=1; shift ;;
    --root-helper) roothelper=1; shift ;;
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
case $server in *[!A-Za-z0-9._:,\;\[\]-]*) die "--server has a character that is not allowed" ;; esac
case $name in
  [!A-Za-z0-9]* | *[!A-Za-z0-9\ ._-]*) die "--hostname is not a valid Zabbix host name" ;;
esac
case $dockermode in '' | proxy | cron) ;; timer) command -v systemctl >/dev/null 2>&1 || die "--docker-mode timer needs systemd" ;; *) usage ;; esac
case $dockermode in timer | cron)
  [ -S /var/run/docker.sock ] || die "--docker-mode $dockermode: /var/run/docker.sock not found"
  getent group zabbix >/dev/null || die "--docker-mode $dockermode: the group zabbix does not exist"
  command -v useradd >/dev/null 2>&1 || die "--docker-mode $dockermode needs useradd" ;;
esac
[ -f "$conf" ] || die "$conf not found. Install zabbix-agent2 first."
[ -f "$src/patchsight.conf" ] || die "patchsight.conf not found next to install.sh"

# local_servers: print the Server= entries that a local user can use to reach the passive agent port.
# Conservative: a range (with /) always counts, and so does a name that resolves to an address of this host.
local_servers() {
  own=$( { ip -o addr show 2>/dev/null | awk '{ sub(/\/.*/, "", $4); print $4 }'; hostname -i 2>/dev/null | tr ' ' '\n'; } | sort -u)
  grep '^Server=' "$conf" | sed 's/^Server=//; s/#.*//' | tr ',' '\n' | while read -r e; do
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
if [ "$active" -eq 0 ] && [ -S /var/run/docker.sock ] && grep -q '^Server=' "$conf"; then
  hits=$(local_servers | tr '\n' ' ')
  if [ -n "$hits" ]; then
    if [ "$localpassive" -eq 1 ]; then
      echo "WARNING: Server= admits local users ($hits); every local user can read the patchsight.docker.* items (--allow-local-passive)" >&2
    else
      die "this is a Docker host and Server= admits local users ($hits). Every local user could read the patchsight.docker.* items through the passive agent port. Use --active-only, remove the local entries from Server=, or accept it with --allow-local-passive. Nothing was changed."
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
  if grep -qx "$1=$2" "$conf" && [ "$(grep -c "^$1=" "$conf")" -eq 1 ]; then
    return 0
  fi
  tmp=$(mktemp "$conf.XXXXXX")
  if grep -q "^$1=" "$conf"; then
    awk -v k="$1" -v v="$2" 'BEGIN { p = k "=" } index($0, p) == 1 { if (!done) { print p v; done = 1 }; next } { print }' "$conf" > "$tmp"
  elif grep -q "^# $1=" "$conf"; then
    awk -v k="$1" -v v="$2" 'BEGIN { p = "# " k "=" } { print } index($0, p) == 1 && !done { print k "=" v; done = 1 }' "$conf" > "$tmp"
  else
    cat "$conf" > "$tmp"
    echo "$1=$2" >> "$tmp"
  fi
  cat "$tmp" > "$conf"
  rm -f "$tmp"
  echo "set $1 in $conf"
  changed=1
}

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

setkey ServerActive "$server"
if [ "$active" -eq 1 ] && grep -q '^Server=' "$conf"; then
  tmp=$(mktemp "$conf.XXXXXX")
  grep -v '^Server=' "$conf" > "$tmp" || true
  cat "$tmp" > "$conf"
  rm -f "$tmp"
  echo "deleted the Server line in $conf"
  changed=1
fi
if [ "$namegiven" -eq 1 ] || ! grep -q '^Hostname=' "$conf"; then setkey Hostname "$name"; fi
setkey Timeout 30

# timer_units <name>: install <name>.service and <name>.timer and enable the timer.
timer_units() {
  units=0
  for u in "$1.service" "$1.timer"; do
    [ -f "$src/$u" ] || die "$u not found next to install.sh"
    before=$changed
    changed=0
    put "$src/$u" "/etc/systemd/system/$u" 644
    [ "$changed" -eq 0 ] || units=1
    changed=$((before + changed))
  done
  if [ "$units" -eq 1 ]; then systemctl daemon-reload; fi
  systemctl enable --now "$1.timer"
}
if [ "$lang$crypto$firmware" != "000" ] && ! command -v systemctl >/dev/null 2>&1; then
  die "the scan timers need systemd (this host has none, for example Alpine). Run again without --lang-scan, --crypto-scan and --firmware-scan."
fi
if [ "$lang" -eq 1 ]; then timer_units pw-lang-scan; fi
if [ "$crypto" -eq 1 ]; then timer_units pw-crypto-scan; fi
if [ "$firmware" -eq 1 ]; then timer_units pw-firmware-scan; fi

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

if [ "$roothelper" -eq 1 ]; then
  [ -f "$src/patchsight-root-read.sudoers" ] || die "patchsight-root-read.sudoers not found next to install.sh"
  command -v visudo >/dev/null 2>&1 || die "visudo not found: install sudo first"
  visudo -cf "$src/patchsight-root-read.sudoers" >/dev/null || die "the sudoers file is not valid"
  install -d -m 0755 -o root -g root /etc/patchsight /etc/sudoers.d
  put "$src/patchsight-root-read.sudoers" /etc/sudoers.d/patchsight-root-read 440
  if [ ! -e /etc/patchsight/root-read.paths ]; then
    printf '%s\n' '# Directories that pw-root-read.sh may list (one absolute path per line). See docs/INSTALL.md.' /opt /srv /var/www /var/opt \
      >/etc/patchsight/root-read.paths
    chmod 0644 /etc/patchsight/root-read.paths
    chown root:root /etc/patchsight/root-read.paths
    echo "wrote /etc/patchsight/root-read.paths"
  fi
  if [ ! -e /etc/patchsight/root-helper.enabled ]; then
    : >/etc/patchsight/root-helper.enabled
    echo "root helper switched on (/etc/patchsight/root-helper.enabled)"
  fi
fi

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
