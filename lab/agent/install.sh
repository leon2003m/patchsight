#!/bin/sh
# Install the PatchSight agent side on THIS host (the no-Ansible way; same result as
# playbooks/agent-install.yml). Run it as root from a copy of the lab/agent folder.
#
#   sh install.sh --server proxy.example.com [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--no-restart]
#
# --hostname NAME replaces an existing Hostname= line. Without it, an existing active Hostname= line is kept
# and a host with none gets the output of hostname.
# --active-only deletes the Server= line (passive checks off). Without it, Server= stays.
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
active=0
restart=1
changed=0

die() { echo "install.sh: $*" >&2; exit 1; }
usage() { echo "usage: sh install.sh --server HOST [--hostname NAME] [--active-only] [--lang-scan] [--crypto-scan] [--firmware-scan] [--no-restart]" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --server) [ $# -ge 2 ] || usage; server=$2; shift 2 ;;
    --hostname) [ $# -ge 2 ] || usage; name=$2; shift 2 ;;
    --active-only) active=1; shift ;;
    --lang-scan) lang=1; shift ;;
    --crypto-scan) crypto=1; shift ;;
    --firmware-scan) firmware=1; shift ;;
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
[ -f "$conf" ] || die "$conf not found. Install zabbix-agent2 first."
[ -f "$src/patchsight.conf" ] || die "patchsight.conf not found next to install.sh"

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
if [ "$lang" -eq 1 ]; then timer_units pw-lang-scan; fi
if [ "$crypto" -eq 1 ]; then timer_units pw-crypto-scan; fi
if [ "$firmware" -eq 1 ]; then timer_units pw-firmware-scan; fi

if [ "$changed" -eq 0 ]; then
  echo "nothing to change"
elif [ "$restart" -eq 1 ]; then
  systemctl restart zabbix-agent2
  echo "restarted zabbix-agent2"
else
  echo "changed; restart zabbix-agent2 yourself"
fi
