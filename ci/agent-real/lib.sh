#!/bin/sh
# Shared helpers and asserts of the real agent tests (ci/agent-real). Sourced, not run. Needs root.
# shellcheck disable=SC2034,SC2016,SC2317 # variables are used by the sourcing script; check() runs helpers indirectly
repo=${repo:-$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)}
agent=$repo/lab/agent
lib=/usr/local/lib/patchsight
conf=/etc/zabbix/zabbix_agent2.conf
confd=/etc/zabbix/zabbix_agent2.d
state=/var/lib/patchsight
units=/etc/systemd/system
fail=0
out=
rc=0

ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; [ -z "${out:-}" ] || printf '%s\n' "$out" | tail -n 25 | sed 's/^/      | /'; fail=1; }
check() { l=$1; shift; if "$@"; then ok "$l"; else bad "$l"; fi; }
not() { ! "$@"; }
has() { grep -qxF -- "$2" "$1"; }
said() { printf '%s' "$out" | grep -qF -- "$1"; }
# outline <whole line> / outmatch <regex>: a line of $out
outline() { printf '%s\n' "$out" | grep -qxF -- "$1"; }
outmatch() { printf '%s\n' "$out" | grep -q -- "$1"; }
# run <command...>: keep the output in $out and the exit code in $rc (never stops the script)
run() { rc=0; out=$("$@" 2>&1) || rc=$?; }
finish() {
  if [ "$fail" -eq 0 ]; then echo "$1: all checks passed"; else echo "$1: FAILED"; fi
  exit "$fail"
}
# as_zabbix <shell command>: run it as the user zabbix with / as the working directory (like the agent)
as_zabbix() {
  if command -v sudo >/dev/null 2>&1; then sudo -u zabbix sh -c "cd / && $1"; else su -s /bin/sh zabbix -c "cd / && $1"; fi
}
is_mode() { [ "$(stat -c '%a %U:%G' -- "$1")" = "$2" ]; }
same_file() { cmp -s "$1" "$2" && is_mode "$2" "$3"; }
no_line() { ! grep -q "$2" "$1"; }
gone() { [ ! -e "$1" ] && [ ! -L "$1" ]; }
unit_is() { [ "$(systemctl is-enabled "$1" 2>/dev/null)" = enabled ]; }

# The fingerprint that this PatchSight build expects from an up-to-date host.
bundle_expected() { sed -n 's/^const Expected = "\(pwb1:[0-9a-f]*\)"$/\1/p' "$repo/internal/agentbundle/expected.go"; }

# A fake Docker socket makes install.sh and the playbook treat the host as a Docker host (GitHub runners have a real one).
fake_sock=
ensure_docker_sock() {
  [ -S /var/run/docker.sock ] && return 0
  mkdir -p /var/run
  python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' /var/run/docker.sock
  fake_sock=1
}
drop_fake_sock() { [ -z "$fake_sock" ] || rm -f /var/run/docker.sock; }

# The agent comes from the Ubuntu archive (apt verifies it with the archive key). The package starts the service.
install_agent_apt() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq zabbix-agent2 sudo
  systemctl is-active --quiet zabbix-agent2 || systemctl start zabbix-agent2
}

# What the scans and the root helper must find. /opt/pw-ci-probe is root-only (0700): the user zabbix cannot look into
# it. It holds the metadata of one Python package (language scan). /root/pw-ci-tool is a program outside the package
# manager that only the root discovery can see.
make_probe() {
  d=/opt/pw-ci-probe/venv/lib/python3.12/site-packages/pwciprobe-1.2.3.dist-info
  mkdir -p "$d"
  printf 'Metadata-Version: 2.1\nName: pwciprobe\nVersion: 1.2.3\n' >"$d/METADATA"
  chmod 700 /opt/pw-ci-probe
  printf '#!/bin/sh\nexit 0\n' >/root/pw-ci-tool
  chmod 755 /root/pw-ci-tool
}
# Leftovers of older versions that an install must delete.
make_leftovers() {
  mkdir -p /etc/sudoers.d "$confd"
  echo '# rule of an older PatchSight version' >/etc/sudoers.d/patchsight-root-read
  echo '# old name' >"$confd/patchwarden.conf"
}

# unmanaged: the output of pw-unmanaged-files.sh as the agent gets it (user zabbix, NoNewPrivileges on systemd hosts)
unmanaged() {
  if [ -d /run/systemd/system ]; then
    run sh -c 'cd / && exec setpriv --reuid=zabbix --regid="$(id -g zabbix)" --init-groups --no-new-privs "$1"' sh "$lib/pw-unmanaged-files.sh"
  else
    run as_zabbix "$lib/pw-unmanaged-files.sh"
  fi
}

# check_files: the files and settings of every install. Needs PW_HOST and PW_SERVER.
check_files() {
  check "patchsight.conf is installed (644 root:root, same content)" same_file "$agent/patchsight.conf" "$confd/patchsight.conf" "644 root:root"
  check "ServerActive is the server" has "$conf" "ServerActive=$PW_SERVER"
  check "Hostname is set" has "$conf" "Hostname=$PW_HOST"
  check "no Server= line (active only)" no_line "$conf" '^Server='
  missing=0
  for f in "$agent"/pw-*.sh; do
    b=$(basename "$f")
    same_file "$f" "$lib/$b" "755 root:root" || { missing=1; echo "      script wrong or missing: $b"; }
  done
  check "all pw-*.sh scripts installed (755 root:root, same content)" test "$missing" -eq 0
  run as_zabbix "$lib/pw-bundle.sh"
  check "pw-bundle.sh as zabbix gives the fingerprint this build expects" test "$out" = "$(bundle_expected)"
}

check_helper_on() {
  for u in pw-root-read.service pw-root-read.timer; do
    check "$u is installed (644 root:root, same content)" same_file "$agent/$u" "$units/$u" "644 root:root"
    check "$u is enabled" unit_is "$u"
  done
  check "pw-root-read.timer is active" systemctl is-active --quiet pw-root-read.timer
  check "root-read.paths is 644 root:root" is_mode /etc/patchsight/root-read.paths "644 root:root"
  check "root-read.paths lists /opt" has /etc/patchsight/root-read.paths /opt
  check "switch file is 644 root:root" is_mode /etc/patchsight/root-helper.enabled "644 root:root"
  check "root helper result is 640 root:zabbix" is_mode "$state/root-read.txt" "640 root:zabbix"
  check "result lists /opt completely" has "$state/root-read.txt" "@dir /opt"
  check "result lists the probe" has "$state/root-read.txt" /opt/pw-ci-probe
  check "result is complete (end line)" has "$state/root-read.txt" "#pw-v1 root-read-end"
  check "run state says done" grep -q '^done ' /run/patchsight-root-read/state
  unmanaged
  check "unmanaged-files: exit 0" test "$rc" -eq 0
  check "unmanaged-files: @root-helper ok" outmatch '^@root-helper ok [0-9][0-9]*$'
  check "unmanaged-files: probe is listed" outline /opt/pw-ci-probe
  check "unmanaged-files: probe is not @unreadable" not outline "@unreadable /opt/pw-ci-probe"
}

check_helper_off() {
  for f in "$units/pw-root-read.service" "$units/pw-root-read.timer" "$state/root-read.txt" /etc/patchsight/root-helper.enabled; do
    check "$f is gone" gone "$f"
  done
  check "pw-root-read.timer is not enabled" not unit_is pw-root-read.timer
  check "pw-root-read.timer is not active" not systemctl is-active --quiet pw-root-read.timer
  unmanaged
  check "unmanaged-files: no @root-helper line" not outmatch '^@root-helper'
  check "unmanaged-files: probe is reported @unreadable (not scanned, not clean)" outline "@unreadable /opt/pw-ci-probe"
}

# check_scans: the four root scans: units, one run each, result file, and what the agent user reads from it.
check_scans() {
  for s in lang crypto firmware discover; do
    u=pw-$s-scan
    check "$u.service is installed (644 root:root, same content)" same_file "$agent/$u.service" "$units/$u.service" "644 root:root"
    check "$u.timer is installed (644 root:root, same content)" same_file "$agent/$u.timer" "$units/$u.timer" "644 root:root"
    check "$u.timer is enabled" unit_is "$u.timer"
    check "$u.timer is active" systemctl is-active --quiet "$u.timer"
    run systemctl start "$u.service"
    [ "$rc" -eq 0 ] || out=$(journalctl -u "$u.service" --no-pager 2>&1)
    check "$u.service runs" test "$rc" -eq 0
    case $s in lang | discover) f=$state/$s.txt ;; *) f=$state/$s.json ;; esac
    check "$f is 640 root:zabbix" is_mode "$f" "640 root:zabbix"
    run head -n 1 "$f"
    check "$f starts with #pw-v1 $s" test "$out" = "#pw-v1 $s"
    [ "$s" != discover ] || continue
    # by checksum: the list of a big host does not fit into one argument
    run as_zabbix "$lib/pw-$s.sh | sha256sum"
    check "pw-$s.sh as zabbix delivers the result" test "$out" = "$(sha256sum <"$f")"
  done
  check "language scan found the package in the root-only folder" grep -q 'pwciprobe.*1\.2\.3' "$state/lang.txt"
  check "root discovery found the program in /root" grep -q '/root/pw-ci-tool' "$state/discover.txt"
  unmanaged
  check "unmanaged-files: the program in /root is listed" outline /root/pw-ci-tool
}

# install.sh always sets Timeout=30. playbook.sh replaces this: the playbook sets it only for an agent older than 7.0.
check_timeout() { check "Timeout is 30" has "$conf" Timeout=30; }

# end_state_systemd: the state after an install with all scans and the root helper on a systemd host.
end_state_systemd() {
  check_files
  check_timeout
  check "sudoers rule of older versions is deleted" gone /etc/sudoers.d/patchsight-root-read
  check "patchwarden.conf of older versions is deleted" gone "$confd/patchwarden.conf"
  check "$state is 755 root:root" is_mode "$state" "755 root:root"
  check_helper_on
  check_scans
  check "zabbix-agent2 is running" systemctl is-active --quiet zabbix-agent2
}

# install_sh <args...>: run install.sh. reset-failed also clears the start rate limit of the helper between quick runs.
install_sh() {
  systemctl reset-failed pw-root-read.service >/dev/null 2>&1 || :
  run sh "$agent/install.sh" "$@"
}
