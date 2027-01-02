#!/bin/bash
# Self-test of "unknown is never clean" cases of the agent scripts:
#   bash lab/scripts/test-pw-agent-failsafe.sh
# bash older than 4.4, busybox find and timeout (Alpine), folders root cannot read, cut lists, rpm in one call.
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
agent=$here/../agent
d=$(mktemp -d) || exit 1
trap 'chmod -R u+rwx "${d:?}" 2>/dev/null; rm -rf -- "${d:?}"' EXIT
fail=0
bash=$(command -v bash)
ok() { echo "PASS  $1"; }
bad() { echo "FAIL  $1: rc=$rc out='$out' err='$err'"; fail=1; }
run() { rc=0; out=$("$@" 2>"$d/err") || rc=$?; err=$(cat "$d/err"); }
tool() { mkdir -p "$(dirname -- "$1")"; printf '%s\n' '#!/bin/bash' "$2" >"$1"; chmod +x "$1"; }
g=$(id -gn)

# fake dpkg-query: nothing is owned
tool "$d/dpkg/dpkg-query" 'exit 1'

# 1. bash before 4.4 has no "mapfile -d" (RHEL 7, SLES 12): the processes must still be read
mkdir -p "$d/proc/100"
printf '/opt/stray/x\0--flag\0' >"$d/proc/100/cmdline"
printf '%s\n' 'mapfile() { case " $* " in *" -d "*) echo "mapfile: -d: invalid option" >&2; return 2 ;; esac; builtin mapfile "$@"; }' >"$d/oldbash"
run env BASH_ENV="$d/oldbash" PATH="$d/dpkg:$PATH" PW_PROC="$d/proc" "$bash" "$agent/pw-unmanaged-procs.sh"
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-procs\n/opt/stray/x' ]; then ok "old bash: processes are read"; else bad "old bash"; fi

# 2. nothing to list, but the search was cut: the marker stays
mkdir -p "$d/empty"
for r in time cap; do
  printf '#pw-v1 discover\n@truncated %s 0\n' "$r" >"$d/discover.txt"
  run env PATH="$d/dpkg:$PATH" PW_ROOT="$d/empty" PW_DISCOVER_FILE="$d/discover.txt" "$bash" "$agent/pw-unmanaged-files.sh"
  if [ "$rc" -eq 0 ] && [ "$out" = "#pw-v1 unmanaged-files"$'\n'"@truncated $r 0" ]; then ok "empty list, discovery cut ($r): marked"; else bad "empty cut $r"; fi
done
# the home search ran out of time: busybox timeout ends with 143, GNU with 124
mkdir -p "$d/homes/tmp"
for code in 124 143; do
  tool "$d/to$code/timeout" "exit $code"
  run env PATH="$d/to$code:$d/dpkg:$PATH" PW_ROOT="$d/homes" PW_DISCOVER_FILE="$d/none" "$bash" "$agent/pw-unmanaged-files.sh"
  if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-files\n@truncated time 0' ]; then ok "empty list, home search timed out ($code): marked"; else bad "timeout $code"; fi
done

if [ "$(id -u)" -eq 0 ]; then echo "SKIP  unreadable folders (root reads everything)"; else
  # 3. busybox find prints no quotes around the path, and ends with 0 when only "-empty" fails
  real=$(command -v find)
  tool "$d/bb/find" "t=\$(mktemp); rc=0; '$real' \"\$@\" 2>\"\$t\" || rc=\$?; sed \"s/'//g\" \"\$t\" >&2; rm -f \"\$t\"
case \" \$* \" in *' -empty '*) [ -z \"\${BB_RC0:-}\" ] || rc=0 ;; esac; exit \$rc"
  mkdir -p "$d/u/home/u/bin" "$d/u/home/u/priv" "$d/u/opt/locked"
  chmod 000 "$d/u/home/u/priv" "$d/u/opt/locked"
  for rc0 in '' 1; do
    run env BB_RC0="$rc0" PATH="$d/bb:$d/dpkg:$PATH" PW_ROOT="$d/u" PW_DISCOVER_FILE="$d/none" "$bash" "$agent/pw-unmanaged-files.sh"
    if [ "$rc" -eq 0 ] && grep -qx '@unreadable /home/u/priv' <<<"$out" && grep -qx '@unreadable /opt/locked' <<<"$out"; then
      ok "busybox find messages: unreadable folders marked${rc0:+ (find ends with 0)}"
    else bad "busybox find${rc0:+ rc0}"; fi
  done
  mkdir -p "$d/lang/locked"; chmod 000 "$d/lang/locked"
  : >"$d/nolist"
  run env PATH="$d/bb:$PATH" PW_AGENT_GROUP="$g" PW_LANG_ROOTS="$d/lang" PW_LANG_PYLIBS="$d/empty" PW_LANG_DPKG_LISTS="$d/nolist" \
    "$bash" "$agent/pw-lang-scan.sh" "$d/lang.txt"
  if [ "$rc" -eq 0 ] && grep -qxF "@unreadable $d/lang/locked" "$d/lang.txt"; then ok "busybox find messages: language scan marks the folder"; else bad "busybox lang scan"; fi

  # 4. a home folder that the root discovery cannot read (NFS root_squash) is unreadable, also in the item
  run env PW_ROOT="$d/u" PW_AGENT_GROUP="$g" "$bash" "$agent/pw-discover-scan.sh" "$d/discover.txt"
  if [ "$rc" -eq 0 ] && grep -qx '@unreadable /home/u/priv' "$d/discover.txt"; then ok "discovery: unreadable home folder marked"; else bad "discovery unreadable"; fi
  run env PATH="$d/dpkg:$PATH" PW_ROOT="$d/u" PW_DISCOVER_FILE="$d/discover.txt" "$bash" "$agent/pw-unmanaged-files.sh"
  if [ "$rc" -eq 0 ] && grep -qx '@unreadable /home/u/priv' <<<"$out"; then ok "item takes the unreadable folder of the discovery"; else bad "discovery reader"; fi
fi

# 6. rpm: one call for all paths, never one per path
mkdir -p "$d/rpmbin" "$d/r/opt/owned-app" "$d/r/opt/stray-app"
for t in bash awk ls find mktemp rm cat dirname readlink realpath head sort tr sed stat timeout; do
  ln -s "$(command -v "$t")" "$d/rpmbin/$t"
done
: >"$d/r/opt/owned-app/f"; : >"$d/r/opt/stray-app/f"
tool "$d/rpmbin/rpm" "echo \"\$1\" >>'$d/rpm.log'
[ \"\$1\" = -qa ] || exit 1
printf '%s\n' /opt/owned-app /usr/bin/true"
run env PATH="$d/rpmbin" PW_ROOT="$d/r" PW_DISCOVER_FILE="$d/none" "$bash" "$agent/pw-unmanaged-files.sh"
if [ "$rc" -eq 0 ] && grep -qx '/opt/stray-app' <<<"$out" && ! grep -qx '/opt/owned-app' <<<"$out" && [ "$(cat "$d/rpm.log")" = -qa ]; then ok "rpm: files, one call"; else bad "rpm files"; fi
: >"$d/rpm.log"; mkdir -p "$d/rproc/1" "$d/rproc/2"
printf '/opt/owned-app\0' >"$d/rproc/1/cmdline"; printf '/opt/stray-app/x\0' >"$d/rproc/2/cmdline"
run env PATH="$d/rpmbin" PW_PROC="$d/rproc" "$bash" "$agent/pw-unmanaged-procs.sh"
if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 unmanaged-procs\n/opt/stray-app/x' ] && [ "$(cat "$d/rpm.log")" = -qa ]; then ok "rpm: processes, one call"; else bad "rpm procs"; fi

# 8. Alpine with a merged /usr: the modules are below usr/lib/modules
printf 'P:linux-lts\nF:usr/lib/modules/6.12.2-0-lts\n\n' >"$d/apkdb"
for c in '6.12.1-0-lts 1' '6.12.2-0-lts 0'; do
  run env PW_APK_DB="$d/apkdb" PW_KERNEL_RELEASE="${c% *}" PW_VIRT_CONTAINER='' PW_REBOOT_REQUIRED_FILE="$d/none" "$bash" "$agent/pw-reboot-required.sh"
  if [ "$rc" -eq 0 ] && [ "$out" = "${c#* }" ]; then ok "Alpine usr/lib/modules, running ${c% *}: ${c#* }"; else bad "Alpine modules $c"; fi
done

# 9. git checkouts: a cut list says so
tool "$d/git/git" 'case "$*" in *"rev-parse HEAD") echo abcdef0 ;; *) exit 1 ;; esac'
mkdir -p "$d/repos/a/.git" "$d/repos/b/.git"
git_run() { run env PW_GIT_BIN="$d/git/git" PW_GIT_DIRS="$d/repos" "$@" "$bash" "$agent/pw-git-checkouts.sh"; }
git_run PW_GIT_MAX=50
if [ "$rc" -eq 0 ] && [ "$(wc -l <<<"$out")" -eq 3 ] && ! grep -q '^@' <<<"$out"; then ok "git: complete list, no marker"; else bad "git complete"; fi
git_run PW_GIT_MAX=2
if [ "$rc" -eq 0 ] && ! grep -q '^@' <<<"$out"; then ok "git: as many checkouts as the cap, no marker"; else bad "git at cap"; fi
git_run PW_GIT_MAX=1
if [ "$rc" -eq 0 ] && [ "$(wc -l <<<"$out")" -eq 3 ] && [ "${out##*$'\n'}" = '@truncated' ]; then ok "git: row cap marked"; else bad "git cap"; fi
for code in 124 143; do
  tool "$d/gto$code/find" "exit $code"
  git_run PATH="$d/gto$code:$PATH"
  if [ "$rc" -eq 0 ] && [ "$out" = $'#pw-v1 git\n@truncated' ]; then ok "git: search timed out ($code) marked"; else bad "git find $code"; fi
done
exit "$fail"
