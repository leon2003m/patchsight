#!/bin/bash
# Tests lab/agent/pw-apt-upgradable.sh with a fake apt-get: multiarch names, rows that fail the character checks
# and the security source. Changes nothing on this machine.
set -u
repo=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pw-apt.XXXXXX") || { echo "FAIL  mktemp"; exit 1; }
[ -n "$tmp" ] && [ -d "$tmp" ] || { echo "FAIL  no temp dir"; exit 1; }
trap 'rm -rf "$tmp"' EXIT
fail=0
tab=$(printf '\t')
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; printf '%s\n' "$out"; fail=1; }
check() { l=$1; shift; if "$@"; then ok "$l"; else bad "$l"; fi; }
has() { printf '%s\n' "$out" | grep -qxF -- "$1"; }
count() { printf '%s\n' "$out" | grep -cxF -- "$1"; }
rows() { printf '%s\n' "$out" | grep -c "^$1${tab}"; }
# run <apt-get -s lines>: the script output in $out, its exit status in $rc.
run() {
  printf '#!/bin/sh\ncat <<'"'"'OUT'"'"'\nReading package lists...\n%s\nOUT\n' "$1" >"$tmp/apt-get"
  chmod +x "$tmp/apt-get"
  rc=0
  out=$(PATH="$tmp/awk-$impl:$tmp:$PATH" bash "$repo/lab/agent/pw-apt-upgradable.sh") || rc=$?
}

# Every awk the agent may meet: mawk (Debian/Ubuntu), gawk, busybox (Alpine). Each one found here runs all cases.
# mawk is required (the awk of most hosts and of the CI image); another missing one is reported loudly.
command -v mawk >/dev/null 2>&1 || { echo "FAIL  mawk is not installed: this test needs it"; exit 1; }
skip() { echo "SKIP  !!! $1 awk not available: the APT script is NOT tested with it !!!"; }
impls=
for impl in mawk gawk busybox; do
  command -v "$impl" >/dev/null 2>&1 || { skip "$impl"; continue; }
  mkdir -p "$tmp/awk-$impl" || { echo "FAIL  mkdir"; exit 1; }
  if [ "$impl" = busybox ]; then
    busybox awk 'BEGIN{}' 2>/dev/null || { skip busybox; continue; }
    printf '#!/bin/sh\nexec busybox awk "$@"\n' >"$tmp/awk-$impl/awk"
  else
    printf '#!/bin/sh\nexec %s "$@"\n' "$(command -v "$impl")" >"$tmp/awk-$impl/awk"
  fi
  chmod +x "$tmp/awk-$impl/awk"
  impls="$impls $impl"
done
[ -n "$impls" ] || { echo "FAIL  no awk found"; exit 1; }
echo "awk implementations:$impls"
for impl in $impls; do
  run 'Inst libc6 [2.41-11] (2.41-12 Debian:13.2/trixie-security [amd64])
Inst libfoo:i386 [1.0-1] (1.0-2 Debian:13.2/trixie-security [i386])
Inst libfoo [1.0-1] (1.0-2 Debian:13.2/trixie [amd64])
Inst Bad_Name [1.0] (1.1 Debian:13.2/trixie [amd64])
Inst newpkg (1.0 Debian:13.2/trixie [amd64])
Conf libc6 (2.41-12 Debian:13.2/trixie-security [amd64])'
  check "$impl: exit status 0" test "$rc" -eq 0
  check "$impl: header" sh -c '[ "$(printf "%s\n" "$1" | head -n 1)" = "#pw-v1 apt-upgradable" ]' sh "$out"
  check "$impl: plain upgrade with security suite" has "libc6${tab}2.41-11${tab}2.41-12${tab}trixie-security"
  check "$impl: multiarch pair is one row with the security suite of either row" has "libfoo${tab}1.0-1${tab}1.0-2${tab}trixie-security"
  check "$impl: multiarch pair gives exactly one row" test "$(rows libfoo)" -eq 1
  check "$impl: the bad name is exactly one @invalid" test "$(count @invalid)" -eq 1
  check "$impl: new installs are not reported" test "$(rows newpkg)" -eq 0

  run 'Inst libfoo [1.0-1] (1.0-2 Debian:13.2/trixie-security [amd64])
Inst libfoo:i386 [1.0-1] (1.0-2 Debian:13.2/trixie [i386])'
  check "$impl: reverse order: security suite kept" has "libfoo${tab}1.0-1${tab}1.0-2${tab}trixie-security"
  check "$impl: reverse order: no @invalid" test "$(count @invalid)" -eq 0

  run 'Inst libbar:i386 [2.0-1] (2.0-2 Debian:13.2/trixie-security [i386])'
  check "$impl: foreign only: row with its architecture" has "libbar:i386${tab}2.0-1${tab}2.0-2${tab}trixie-security"
  check "$impl: foreign only: no row by plain name" test "$(rows libbar)" -eq 0
  check "$impl: foreign only: not marked @invalid" test "$(count @invalid)" -eq 0

  run 'Inst libbaz [3.0-1] (3.0-2 Debian:13.2/trixie [amd64])
Inst libbaz:i386 [3.0-1] (3.0-3 Debian:13.2/trixie [i386])'
  check "$impl: other foreign version: native row sent" has "libbaz${tab}3.0-1${tab}3.0-2${tab}trixie"
  check "$impl: other foreign version: foreign row sent" has "libbaz:i386${tab}3.0-1${tab}3.0-3${tab}trixie"
  check "$impl: other foreign version: not marked @invalid" test "$(count @invalid)" -eq 0

  run 'Inst libqux:i386 [1.0-1] (1.0-2 Debian:13.2/trixie-security [i386])
Inst libqux [1.0-1] (1.0-2 Debian:13.2/trixie [amd64])
Inst libqux:armhf [1.0-1] (1.0-3 Debian:13.2/trixie [armhf])'
  check "$impl: two foreign architectures, one differs: native row with the security suite" has "libqux${tab}1.0-1${tab}1.0-2${tab}trixie-security"
  check "$impl: two foreign architectures, one differs: armhf row sent" has "libqux:armhf${tab}1.0-1${tab}1.0-3${tab}trixie"
  check "$impl: two foreign architectures, one differs: i386 merged" test "$(rows libqux:i386)" -eq 0
  check "$impl: two foreign architectures: exit status 0" test "$rc" -eq 0

  run 'Inst Bad_Foo:i386 [1.0-1] (1.0-2 Debian:13.2/trixie [i386])
Inst libok [1.0] (1.1 Debian:13.2/trixie [amd64])'
  check "$impl: foreign row with bad characters: marked @invalid" test "$(count @invalid)" -eq 1
  check "$impl: foreign row with bad characters: other rows kept" has "libok${tab}1.0${tab}1.1${tab}trixie"

  run 'Inst libdoc:i386 [1.0-1] (1.0-2 Debian:13.2/trixie [all])
Inst libarch:all [1.0-1] (1.0-2 Debian:13.2/trixie [all])
Inst libdup [1.0-1] (1.0-2 Debian:13.2/trixie [amd64])
Inst libdup:i386 [1.0-1] (1.0-2 Debian:13.2/trixie-security [all])'
  check "$impl: foreign package that became arch all is reported by its plain name" has "libdoc${tab}1.0-1${tab}1.0-2${tab}trixie"
  check "$impl: name:all is reported by its plain name" has "libarch${tab}1.0-1${tab}1.0-2${tab}trixie"
  check "$impl: arch all next to a native row: one row, security suite kept" has "libdup${tab}1.0-1${tab}1.0-2${tab}trixie-security"
  check "$impl: arch all next to a native row gives one row" test "$(rows libdup)" -eq 1
  check "$impl: arch all rows are not marked @invalid" test "$(count @invalid)" -eq 0

  run 'Inst lib64z1 [1:1.3-1] (1:1.3-2+deb13u1 Debian-Security:13/trixie-security, Debian:13.2/trixie [amd64])
Inst libstdc++6:i386 [14.2.0-19] (14.2.0-20 Debian:13.2/trixie [i386])'
  check "$impl: epoch, +debNuN and two origins" has "lib64z1${tab}1:1.3-1${tab}1:1.3-2+deb13u1${tab}trixie-security"
  check "$impl: a name with ++ and a foreign architecture" has "libstdc++6:i386${tab}14.2.0-19${tab}14.2.0-20${tab}trixie"
  check "$impl: real shapes: no @invalid" test "$(count @invalid)" -eq 0

  run 'Conf libc6 (2.41-12 Debian:13.2/trixie-security [amd64])'
  check "$impl: no upgrades: only the header" test "$out" = "#pw-v1 apt-upgradable"
  check "$impl: no upgrades: exit status 0" test "$rc" -eq 0

done

[ "$fail" -eq 0 ] && echo "test-pw-apt-upgradable: all tests passed"
exit "$fail"
