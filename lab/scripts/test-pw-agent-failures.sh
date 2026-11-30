#!/bin/bash
# Self-test: a failed call inside an agent script fails the run and the script
# prints no "#pw-v1" header (so PatchSight reads "not covered", never a valid
# empty or partial list). Fake docker and find on PATH, no real runtime needed:
#   bash lab/scripts/test-pw-agent-failures.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
agent=$here/../agent
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0
bash=$(command -v bash)
mkdir -p "$d/bin" "$d/ok"

# check <name> <expect: ok|fail> <path dir> <script>
check() {
  local name=$1 want=$2 pdir=$3 s=$4 out rc=0
  out=$(PATH="$pdir:$PATH" PW_ROOT="${CHECK_ROOT-$d/none}" PW_PROC_DIR="$d/none" "$bash" "$agent/$s" 2>"$d/err") || rc=$?
  if [ "$want" = fail ]; then
    if [ "$rc" -ne 0 ] && ! grep -q '#pw-v1' <<<"$out"; then echo "PASS  $name"; else echo "FAIL  $name: rc=$rc out='$out'"; fail=1; fi
  else
    if [ "$rc" -eq 0 ] && grep -q '^#pw-v1' <<<"$out"; then echo "PASS  $name"; else echo "FAIL  $name: rc=$rc out='$out' err='$(cat "$d/err")'"; fail=1; fi
  fi
}

# docker: the daemon answers "container ls" with an error
printf '#!/bin/sh\necho "Cannot connect to the Docker daemon" >&2\nexit 1\n' >"$d/bin/docker"
chmod +x "$d/bin/docker"
check "docker ls fails" fail "$d/bin" pw-docker-containers.sh

# docker: ls works, inspect fails midway (partial output must not carry a header)
mkdir -p "$d/bin2"
cat >"$d/bin2/docker" <<'EOT'
#!/bin/sh
case "$2" in
  ls) echo abc123 ;;
  inspect) printf 'a\037img\037sha\037\037running\n'; exit 1 ;;
esac
EOT
chmod +x "$d/bin2/docker"
check "docker inspect fails midway" fail "$d/bin2" pw-docker-containers.sh

# docker: healthy and empty
printf '#!/bin/sh\nexit 0\n' >"$d/ok/docker"; chmod +x "$d/ok/docker"
check "docker empty list" ok "$d/ok" pw-docker-containers.sh

# unmanaged-files: a find that fails for another reason than an unreadable entry (a Permission
# denied on a depth-1 entry is tolerated, see test-pw-unmanaged-files.sh)
mkdir -p "$d/bin3"
printf '#!/bin/sh\necho "find: x: Input/output error" >&2\nexit 1\n' >"$d/bin3/find"; chmod +x "$d/bin3/find"
if [ -d /opt ] || [ -d /usr/local/bin ] || [ -d /usr/local/lib ]; then
  CHECK_ROOT= check "find fails" fail "$d/bin3" pw-unmanaged-files.sh
else
  echo "SKIP  find fails: none of /opt, /usr/local/{bin,lib} exists here"
fi
exit "$fail"
