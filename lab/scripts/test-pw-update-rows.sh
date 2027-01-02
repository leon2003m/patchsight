#!/bin/bash
# Tests lab/agent/pw-rpm-updates.sh (yum), pw-pacman-upgradable.sh and pw-apk-upgradable.sh with fake tools:
# a row that cannot be sent is "@invalid" (never skipped), yum line wrapping, the apk name rule.
# Runs every awk found (mawk, gawk, busybox). Changes nothing on this machine.
set -u
repo=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pw-upd.XXXXXX") || { echo "FAIL  mktemp"; exit 1; }
[ -n "$tmp" ] && [ -d "$tmp" ] || { echo "FAIL  no temp dir"; exit 1; }
trap 'rm -rf "$tmp"' EXIT
fail=0
tab=$(printf '\t')
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; printf '%s\n' "$out"; fail=1; }
check() { l=$1; shift; if "$@"; then ok "$l"; else bad "$l"; fi; }
has() { printf '%s\n' "$out" | grep -qxF -- "$1"; }
count() { printf '%s\n' "$out" | grep -cxF -- "$1"; }

command -v mawk >/dev/null 2>&1 || { echo "FAIL  mawk is not installed: this test needs it"; exit 1; }
impls=
for impl in mawk gawk busybox; do
  command -v "$impl" >/dev/null 2>&1 || { echo "SKIP  !!! $impl awk not available !!!"; continue; }
  mkdir -p "$tmp/awk-$impl/bin" || exit 1
  if [ "$impl" = busybox ]; then
    busybox awk 'BEGIN{}' 2>/dev/null || { echo "SKIP  !!! busybox awk not available !!!"; continue; }
    printf '#!/bin/sh\nexec %s awk "$@"\n' "$(command -v busybox)" >"$tmp/awk-$impl/bin/awk"
  else
    printf '#!/bin/sh\nexec %s "$@"\n' "$(command -v "$impl")" >"$tmp/awk-$impl/bin/awk"
  fi
  chmod +x "$tmp/awk-$impl/bin/awk"
  # a PATH without dnf, zypper, apk and pacman of the host: only the tools the scripts need
  for t in sed sort mktemp rm cat head find; do ln -s "$(command -v $t)" "$tmp/awk-$impl/bin/$t" 2>/dev/null; done
  impls="$impls $impl"
done
[ -n "$impls" ] || { echo "FAIL  no awk found"; exit 1; }
echo "awk implementations:$impls"

# fakes (shared): rpm lists the installed packages, yum prints $PW_FAKE_YUM, checkupdates $PW_FAKE_UPD, apk $PW_FAKE_APK.
cat >"$tmp/fake-rpm" <<'F'
#!/bin/sh
cat "$PW_FAKE_RPM"
F
cat >"$tmp/fake-yum" <<'F'
#!/bin/sh
cat "$PW_FAKE_YUM"; exit 100
F
cat >"$tmp/fake-checkupdates" <<'F'
#!/bin/sh
cat "$PW_FAKE_UPD"
F
cat >"$tmp/fake-apk" <<'F'
#!/bin/sh
cat "$PW_FAKE_APK"
F
printf '#!/bin/sh\nexit 0\n' >"$tmp/fake-pacman"
chmod +x "$tmp"/fake-*

# run <script> <fake tool>...: the fakes are the only package tools in the PATH of the script
run() {
  b=$tmp/awk-$impl/bin
  rm -f "$b/rpm" "$b/yum" "$b/checkupdates" "$b/pacman" "$b/apk"
  s=$1; shift
  for t in "$@"; do ln -s "$tmp/fake-$t" "$b/$t"; done
  set -- "$s"
  rc=0
  out=$(PATH="$b" PW_FAKE_RPM="$tmp/rpm" PW_FAKE_YUM="$tmp/yum" PW_FAKE_UPD="$tmp/upd" PW_FAKE_APK="$tmp/apk" PW_APK_CACHE="$tmp/cache" \
    /bin/bash "$repo/lab/agent/$1") || rc=$?
}

printf 'bash.x86_64\t5.1-1\nkernel-core.x86_64\t5.14-1\nkernel-core.x86_64\t5.14-2\nvery-long-package-name-of-a-library-that-wraps-x.noarch\t1.0-1\nopenssl.x86_64\t1:3.0-1\n' >"$tmp/rpm"
mkdir -p "$tmp/cache"; : >"$tmp/cache/APKINDEX.abc.tar.gz"

for impl in $impls; do
  # yum: a long name on its own line, the version and repository on the next one
  cat >"$tmp/yum" <<'F'

bash.x86_64                       5.1-2                      baseos
very-long-package-name-of-a-library-that-wraps-x.noarch
                                  1.0-2                      appstream
kernel-core.x86_64                5.14-3                     baseos
openssl.x86_64                    1:3.0-2                    baseos
F
  run pw-rpm-updates.sh rpm yum
  check "$impl: yum: exit status 0" test "$rc" -eq 0
  check "$impl: yum: plain row" has "bash${tab}5.1-1${tab}5.1-2${tab}baseos"
  check "$impl: yum: wrapped row joined" has "very-long-package-name-of-a-library-that-wraps-x${tab}1.0-1${tab}1.0-2${tab}appstream"
  check "$impl: yum: highest installed kernel is the current version" has "kernel-core${tab}5.14-2${tab}5.14-3${tab}baseos"
  check "$impl: yum: epoch kept" has "openssl${tab}1:3.0-1${tab}1:3.0-2${tab}baseos"
  check "$impl: yum: no @invalid" test "$(count @invalid)" -eq 0

  # yum: rows that cannot be read are marked, never skipped
  cat >"$tmp/yum" <<'F'
bash.x86_64                       5.1-2                      baseos
garbage line with five fields here
Bad_Name!.x86_64                  1-1                        baseos
dangling-name.x86_64
F
  run pw-rpm-updates.sh rpm yum
  check "$impl: yum bad rows: the good row is kept" has "bash${tab}5.1-1${tab}5.1-2${tab}baseos"
  check "$impl: yum bad rows: one marker per unreadable row (3)" test "$(count @invalid)" -eq 3
  check "$impl: yum bad rows: exit status 0" test "$rc" -eq 0

  # pacman
  printf 'bash 5.2-1 -> 5.2-2\nlibxml2 1:2.14-1 -> 1:2.14-2\nbad name 1 -> 2\nbroken line\n' >"$tmp/upd"
  run pw-pacman-upgradable.sh pacman checkupdates
  check "$impl: pacman: plain row" has "bash${tab}5.2-1${tab}5.2-2"
  check "$impl: pacman: epoch row" has "libxml2${tab}1:2.14-1${tab}1:2.14-2"
  check "$impl: pacman: two unreadable rows are two markers" test "$(count @invalid)" -eq 2
  printf 'bash 5.2-1 -> 5.2-2\n' >"$tmp/upd"
  run pw-pacman-upgradable.sh pacman checkupdates
  check "$impl: pacman: clean list has no marker" test "$(count @invalid)" -eq 0

  # apk
  cat >"$tmp/apk" <<'F'
busybox-1.36.1-r5 x86_64 {busybox} (GPL-2.0-only) [upgradable from: busybox-1.36.1-r4]
libcrypto3-3.1.4-r1 x86_64 {openssl} (Apache-2.0) [upgradable from: libcrypto3-3.1.4-r0]
_hidden-1.0-r1 x86_64 {x} (MIT) [upgradable from: _hidden-1.0-r0]
nodash x86_64 {x} (MIT) [upgradable from: nodash]
weird line without the upgrade marker
F
  run pw-apk-upgradable.sh apk
  check "$impl: apk: exit status 0" test "$rc" -eq 0
  check "$impl: apk: plain row" has "busybox${tab}1.36.1-r4${tab}1.36.1-r5"
  check "$impl: apk: name with digits" has "libcrypto3${tab}3.1.4-r0${tab}3.1.4-r1"
  check "$impl: apk: a name the server rejects is marked, not sent" test "$(printf '%s\n' "$out" | grep -c '^_hidden')" -eq 0
  check "$impl: apk: three unreadable rows are three markers" test "$(count @invalid)" -eq 3
done

[ "$fail" -eq 0 ] && echo "test-pw-update-rows: all tests passed"
exit "$fail"
