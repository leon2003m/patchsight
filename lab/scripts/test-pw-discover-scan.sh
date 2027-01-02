#!/bin/bash
# Self-test of lab/agent/pw-discover-scan.sh with a fake root (PW_ROOT):
#   bash lab/scripts/test-pw-discover-scan.sh
# It checks the three sources (home folders, systemd units, cron jobs), the skipped package folders, the
# classes, the cap and the file mode. The script is run as the current user (it needs no root for a fake root).
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-discover-scan.sh
d=$(mktemp -d)
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf -- "$d"' EXIT
fail=0
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1"; fail=1; }
g=$(id -gn)
scan() { rc=0; PW_ROOT="$d/root" PW_AGENT_GROUP="$g" bash "$script" "$d/out.txt" 2>"$d/err" || rc=$?; }
mkx() { mkdir -p "$(dirname -- "$d/root$1")"; printf '%s' "${2:-#!/bin/sh
}" >"$d/root$1"; chmod +x "$d/root$1"; }

rm -rf "$d/root"; mkdir -p "$d/root"
# home folders and /root
mkx /root/bin/rtool
mkx /home/u/.local/bin/atool
mkx /home/u/work/prog
mkx /home/u/node_modules/x/cli
ln -s /nowhere "$d/root/home/u/.local/bin/alink"
mkdir -p "$d/root/home/u"; : >"$d/root/home/u/plain.txt"
# systemd units
mkx /opt/svc/run
mkx /opt/svc/job.py '#!/usr/bin/python3
'
mkx /usr/local/sbin/agent
mkx /usr/bin/ownedbin
mkdir -p "$d/root/etc/systemd/system/web.service.d"
cat >"$d/root/etc/systemd/system/web.service" <<'EOT'
[Service]
ExecStartPre=-/opt/svc/run --check
ExecStart=/usr/bin/python3 -u /opt/svc/job.py
ExecStop=/bin/true
ExecReload=!/usr/local/sbin/agent reload
ExecStartPost=/opt/missing/gone
ExecStopPost=/opt/ignored-by-design
EOT
printf '[Service]\nExecStart=/usr/bin/ownedbin %%h\nExecStart=/usr/bin/env FOO=1 /opt/svc/run\n' >"$d/root/etc/systemd/system/web.service.d/override.conf"
# a unit symlinked from a distribution folder is not read
mkdir -p "$d/root/usr/lib/systemd/system" && printf '[Service]\nExecStart=/opt/svc/distunit\n' >"$d/root/usr/lib/systemd/system/dist.service"
mkx /opt/svc/distunit
ln -s /usr/lib/systemd/system/dist.service "$d/root/etc/systemd/system/dist.service"
# a unit linked from outside the distribution folders is read
mkdir -p "$d/root/opt/linked" && printf '[Service]\nExecStart=/opt/linked/bin/daemon\n' >"$d/root/opt/linked/linked.service"
mkx /opt/linked/bin/daemon
ln -s "$d/root/opt/linked/linked.service" "$d/root/etc/systemd/system/linked.service"
# cron
mkx /opt/jobs/backup.sh
mkx /opt/jobs/user.sh
mkdir -p "$d/root/etc/cron.d" "$d/root/var/spool/cron/crontabs"
printf 'SHELL=/bin/sh\n# 0 0 * * * root /opt/jobs/commented\n17 3 * * * root cd / && /opt/jobs/backup.sh >/dev/null 2>&1\n*/5 * * * * root /usr/bin/ownedbin\n' >"$d/root/etc/crontab"
printf '@reboot /opt/jobs/user.sh --now\n0 4 * * * /var/log/not-executable.log\n' >"$d/root/var/spool/cron/crontabs/ann"
mkdir -p "$d/root/var/log"; : >"$d/root/var/log/not-executable.log"

scan
list=$(grep -v '^#\|^@' "$d/out.txt" | tr '\n' ' ')
want='/home/u/.local/bin/alink /home/u/.local/bin/atool /home/u/work/prog /opt/jobs/backup.sh /opt/jobs/user.sh /opt/linked/bin/daemon /opt/svc/job.py /opt/svc/run /root/bin/rtool /usr/local/sbin/agent '
if [ "$rc" -eq 0 ] && [ "$list" = "$want" ]; then ok "home folders, systemd units (prefixes, interpreter, drop-in, linked unit) and cron jobs found; package folders, distro units, node_modules, missing and non-executable files skipped"; else bad "paths (rc=$rc got '$list')"; fi
if [ "$(sed -n 1p "$d/out.txt")" = '#pw-v1 discover' ] && sed -n 2p "$d/out.txt" | grep -q '^@generated	20'; then ok "header and @generated line"; else bad "header"; fi
if [ "$(stat -c %a "$d/out.txt")" = 640 ] || [ "$(stat -c %a "$d/out.txt")" = 600 ]; then ok "result file is not world readable"; else bad "file mode $(stat -c %a "$d/out.txt")"; fi
if grep -qx '@class own-script /usr/local/sbin/agent' "$d/out.txt" && ! grep -q '^@class.*/opt/svc/run' "$d/out.txt"; then ok "class: script in /usr/local/sbin is an own script, a program elsewhere has none"; else bad "classes"; fi
if ! grep -q '^@truncated' "$d/out.txt"; then ok "no cut mark below the cap"; else bad "cut mark"; fi
# a failed run keeps the old file
printf 'old\n' >"$d/out.txt"
rc=0; PW_ROOT="$d/root" PW_AGENT_GROUP="$g" bash "$script" "$d/no-such-dir/out.txt" 2>/dev/null || rc=$?
if [ "$rc" -ne 0 ] && [ "$(cat "$d/out.txt")" = old ]; then ok "failure: exit non-zero, the old file stays"; else bad "failure handling (rc=$rc)"; fi
# the cap: 350 programs in one home folder
rm -rf "$d/root/home/u"; mkdir -p "$d/root/home/u/bin"
for i in $(seq 1 350); do mkx "/home/u/bin/p$i"; done
scan
if [ "$rc" -eq 0 ] && grep -qx '@truncated cap 300' "$d/out.txt" && [ "$(grep -vc '^[#@]' "$d/out.txt")" -eq 300 ]; then ok "cap: 300 paths, then @truncated cap 300"; else bad "cap (rc=$rc, $(grep -vc '^[#@]' "$d/out.txt") paths)"; fi
# odd characters: listed with "_", not classified
rm -rf "$d/root/home/u"
mkx "/home/u/bin/we ird"
scan
if grep -qx '/home/u/bin/we_ird' "$d/out.txt"; then ok "odd character in a name is replaced"; else bad "odd name"; fi
exit "$fail"
