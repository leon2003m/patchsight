#!/bin/bash
# Self-test of the default Python folders of lab/agent/pw-lang-scan.sh (versioned python3.N folders of rpm and
# Arch hosts, also in lib64, and lib64 as a link to lib):
#   bash lab/scripts/test-pw-lang-roots.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
d=$(mktemp -d) || exit 1
trap 'chmod -R u+rwx -- "${d:?}"; rm -rf -- "${d:?}"' EXIT
d=$(cd -P -- "$d" && pwd -P) || exit 1
# pkg <lib folder> <python folder> <name>
pkg() {
  local p=$d/$1/$2/site-packages/$3-1.0.dist-info
  mkdir -p "$p"
  printf 'Name: %s\nVersion: 1.0\n' "$3" >"$p/METADATA"
}
pkg lib python3.13 alpha
pkg lib64 python3.12 beta
pkg lib python3 gamma
mkdir -p "$d/empty" "$d/dpkg"
: >"$d/dpkg/none.list"
ln -s lib "$d/liblink"
if ! PW_AGENT_GROUP=$(id -gn) PW_LANG_ROOTS="$d/empty" PW_LANG_PYLIBS="$d/lib $d/lib64 $d/liblink" \
  PW_LANG_DPKG_LISTS="$d/dpkg/*.list" bash "$here/../agent/pw-lang-scan.sh" "$d/lang.txt"; then
  echo "FAIL  the scan failed"; exit 1
fi
fail=0
for n in alpha beta gamma; do
  got=$(awk -F'\t' -v n="$n" '$1 == "pypi" && $2 == n { print $3 " " $5 }' "$d/lang.txt")
  if [ "$got" = "1.0 1" ]; then echo "PASS  $n is listed once"; else echo "FAIL  $n: '$got'"; fail=1; fi
done
[ "$fail" = 0 ] || cat "$d/lang.txt"

# A Python folder, or a whole lib folder, that cannot be entered is listed as unreadable, never dropped.
if [ "$(id -u)" = 0 ]; then
  echo "SKIP  unreadable Python folders (root can read everything)"
else
  pkg lib python3.14 delta
  pkg locked python3.13 epsilon
  mkdir -p "$d/target/python3.11" "$d/linked"
  ln -s "$d/target/python3.11" "$d/linked/python3.11"
  chmod 000 "$d/lib/python3.14" "$d/locked" "$d/target"
  if ! PW_AGENT_GROUP=$(id -gn) PW_LANG_ROOTS="$d/empty" PW_LANG_PYLIBS="$d/lib $d/locked $d/linked" \
    PW_LANG_DPKG_LISTS="$d/dpkg/*.list" bash "$here/../agent/pw-lang-scan.sh" "$d/lang2.txt"; then
    echo "FAIL  the scan with unreadable folders failed"; exit 1
  fi
  for p in "$d/lib/python3.14" "$d/locked" "$d/linked/python3.11"; do
    if grep -qxF "@unreadable $p" "$d/lang2.txt"; then echo "PASS  unreadable: ${p#"$d"/}"
    else echo "FAIL  not marked unreadable: ${p#"$d"/}"; cat "$d/lang2.txt"; fail=1; fi
  done
fi
exit "$fail"
