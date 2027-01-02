#!/bin/bash
# Self-test of lab/agent/pw-pacman.sh and pw-pacman-upgradable.sh with a fake pacman and a fake
# checkupdates (no Arch Linux needed). Needs bash and awk:  bash lab/scripts/test-pw-pacman.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir "$d/bin"
fail=0
check() { # name got want
  if [ "$2" = "$3" ]; then echo "PASS  $1"; else echo "FAIL  $1"; printf '%s\n' "$2" | cat -A; fail=1; fi
}

# The fake pacman prints $PW_FAKE_QI for -Qi and $PW_FAKE_QM for -Qmq (exit 1 when empty, like pacman).
cat >"$d/bin/pacman" <<'F'
#!/bin/sh
case "$1" in
  -Qi) [ -n "${PW_FAKE_FAIL:-}" ] && exit 1; cat "$PW_FAKE_QI" ;;
  -Qmq) [ -s "$PW_FAKE_QM" ] || exit 1; cat "$PW_FAKE_QM" ;;
  *) exit 2 ;;
esac
F
chmod +x "$d/bin/pacman"
cat >"$d/qi" <<'F'
Name            : bash
Version         : 5.2.037-2
Description     : The GNU Bourne Again shell
Architecture    : x86_64
URL             : https://www.gnu.org/software/bash/

Name            : ca-certificates
Version         : 20240618-1
Architecture    : any

Name            : libxml2
Version         : 1:2.14.4-1
Architecture    : x86_64

Name            : yay
Version         : 12.4.2-1
Architecture    : x86_64
F
printf 'yay\n' >"$d/qm"

got=$(PATH=$d/bin:$PATH PW_FAKE_QI=$d/qi PW_FAKE_QM=$d/qm bash "$here/../agent/pw-pacman.sh"; echo "rc=$?")
want=$(printf '#pw-v1 pacman\nbash\t5.2.037-2\tx86_64\trepo\nca-certificates\t20240618-1\tany\trepo\nlibxml2\t1:2.14.4-1\tx86_64\trepo\nyay\t12.4.2-1\tx86_64\tforeign\nrc=0')
check pacman-list "$got" "$want"

: >"$d/qm-empty"
got=$(PATH=$d/bin:$PATH PW_FAKE_QI=$d/qi PW_FAKE_QM=$d/qm-empty bash "$here/../agent/pw-pacman.sh" 2>&1 | sed -n 2p)
check pacman-no-foreign "$got" "$(printf 'bash\t5.2.037-2\tx86_64\trepo')"

got=$(PATH=$d/bin:$PATH PW_FAKE_FAIL=1 PW_FAKE_QI=$d/qi PW_FAKE_QM=$d/qm bash "$here/../agent/pw-pacman.sh" 2>/dev/null; echo "rc=$?")
check pacman-failure-no-value "$got" "rc=1"

# A package name or version outside the contract fails the whole item (never a hidden package).
printf 'Name            : evil;name\nVersion         : 1.0-1\nArchitecture    : x86_64\n' >"$d/qi-bad"
got=$(PATH=$d/bin:$PATH PW_FAKE_QI=$d/qi-bad PW_FAKE_QM=$d/qm bash "$here/../agent/pw-pacman.sh" 2>/dev/null; echo "rc=$?")
check pacman-bad-row-fails "$got" "rc=3"

: >"$d/qi-empty"
got=$(PATH=$d/bin:$PATH PW_FAKE_QI=$d/qi-empty PW_FAKE_QM=$d/qm bash "$here/../agent/pw-pacman.sh" 2>/dev/null; echo "rc=$?")
check pacman-empty-fails "$got" "rc=1"

# checkupdates: 0 = updates, 2 = none, 1 = error, missing = error.
cat >"$d/bin/checkupdates" <<'F'
#!/bin/sh
cat "$PW_FAKE_UPD"
exit "${PW_FAKE_RC:-0}"
F
chmod +x "$d/bin/checkupdates"
printf 'bash 5.2.037-2 -> 5.2.037-3\nlibxml2 1:2.14.4-1 -> 1:2.14.5-1\nbroken line\nevil;x 1 -> 2\n' >"$d/upd"
got=$(PATH=$d/bin:$PATH PW_FAKE_UPD=$d/upd bash "$here/../agent/pw-pacman-upgradable.sh"; echo "rc=$?")
want=$(printf '#pw-v1 pacman-upgradable\nbash\t5.2.037-2\t5.2.037-3\nlibxml2\t1:2.14.4-1\t1:2.14.5-1\n@invalid\n@invalid\nrc=0')
check upgradable-list "$got" "$want"

: >"$d/upd-none"
got=$(PATH=$d/bin:$PATH PW_FAKE_RC=2 PW_FAKE_UPD=$d/upd-none bash "$here/../agent/pw-pacman-upgradable.sh"; echo "rc=$?")
check upgradable-none "$got" "$(printf '#pw-v1 pacman-upgradable\nrc=0')"

got=$(PATH=$d/bin:$PATH PW_FAKE_RC=1 PW_FAKE_UPD=$d/upd-none bash "$here/../agent/pw-pacman-upgradable.sh" 2>/dev/null; echo "rc=$?")
check upgradable-error-no-value "$got" "rc=1"

rm "$d/bin/checkupdates"
got=$(PATH=$d/bin:/usr/bin:/bin bash "$here/../agent/pw-pacman-upgradable.sh" 2>/dev/null; echo "rc=$?")
check upgradable-missing-tool "$got" "rc=1"

# A host without pacman answers "@absent" with exit 0 (no unsupported item on Debian hosts).
mkdir "$d/empty"
got=$(PATH=$d/empty /bin/bash "$here/../agent/pw-pacman.sh"; echo "rc=$?")
check pacman-absent "$got" "$(printf '#pw-v1 pacman\n@absent\nrc=0')"
got=$(PATH=$d/empty /bin/bash "$here/../agent/pw-pacman-upgradable.sh"; echo "rc=$?")
check upgradable-absent "$got" "$(printf '#pw-v1 pacman-upgradable\n@absent\nrc=0')"

exit $fail
