#!/bin/bash
# Self-test: a failed call inside an agent script fails the run and the script
# prints no "#pw-v1" header (so PatchSight reads "not covered", never a valid
# empty or partial list). Fake curl and find on PATH, no real runtime needed:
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

# docker: fake curl answers the two list calls of the proxy (legacy unix:// path, so no real
# socket is needed). FAKE_C / FAKE_I: answer for /containers/json and /images/json, "FAIL" = error.
fakecurl() {  # fakecurl <dir> <containers answer> <images answer>
  mkdir -p "$1"
  cat >"$1/curl" <<EOT
#!/bin/sh
for a; do u=\$a; done
case "\$u" in
  */containers/json*) a='$2' ;;
  */images/json*) a='$3' ;;
  *) echo "unexpected call \$u" >&2; exit 22 ;;
esac
[ "\$a" = FAIL ] && { echo "curl: (7) Couldn't connect" >&2; exit 7; }
printf '%s\n' "\$a"
EOT
  chmod +x "$1/curl"
}
export PW_DOCKER_SOCK=$d/none/docker.sock PW_DOCKER_HOST=unix:///nonexistent/docker.sock
fakecurl "$d/bin" FAIL '[]'
check "docker container list fails" fail "$d/bin" pw-docker-containers.sh
fakecurl "$d/bin2" '{"message":"oops"}' '[]'
check "docker container list is not a list" fail "$d/bin2" pw-docker-containers.sh
fakecurl "$d/bin4" '[{"Names":["/a"],"Image":"x:1","ImageID":"sha256:'"$(printf 'a%.0s' {1..64})"'","State":"running"}]' FAIL
check "docker image list fails (rows without digest)" ok "$d/bin4" pw-docker-containers.sh
fakecurl "$d/ok" '[]' '[]'
check "docker empty list" ok "$d/ok" pw-docker-containers.sh

# docker snapshot mode (PW_DOCKER_SNAPSHOT = path of the file that pw-docker-snapshot.sh writes):
# a fresh file is printed; a stale, missing or headerless file fails (not covered, never "no containers").
snap=$d/snap/containers.txt
mkdir -p "$d/snap"
PW_DOCKER_SNAPSHOT=off PW_DOCKER_SOCK=$d/none/s PATH="$d/bin4:$PATH" "$bash" "$agent/pw-docker-snapshot.sh" "$snap" 2>/dev/null
if [ "$(head -n1 "$snap")" = '#pw-v1 docker' ] && grep -q '^a	x:1	' "$snap" && [ "$(stat -c %a "$snap")" = 640 ] \
  && [ -z "$(find "$d/snap" -name 'containers.txt.*')" ]; then echo "PASS  docker snapshot job writes the file"; else echo "FAIL  docker snapshot job: $(cat "$snap" 2>&1)"; fail=1; fi
cp "$snap" "$d/snap/keep"
PW_DOCKER_SNAPSHOT=off PW_DOCKER_SOCK=$d/none/s PATH="$d/bin:$PATH" "$bash" "$agent/pw-docker-snapshot.sh" "$snap" 2>/dev/null && { echo "FAIL  docker snapshot job ignores a failed list call"; fail=1; }
if cmp -s "$snap" "$d/snap/keep" && [ -z "$(find "$d/snap" -name 'containers.txt.*')" ]; then echo "PASS  docker snapshot job keeps the old file on an error"; else echo "FAIL  docker snapshot job replaced the file on an error"; fail=1; fi
export PW_DOCKER_SNAPSHOT=$snap
check "docker snapshot fresh" ok "$d/nopath" pw-docker-containers.sh
if [ "$(PW_ROOT=$d/none "$bash" "$agent/pw-docker-containers.sh")" = "$(cat "$snap")" ]; then echo "PASS  docker snapshot printed as is"; else echo "FAIL  docker snapshot output differs"; fail=1; fi
touch -d '-21 minutes' "$snap"
check "docker snapshot stale (21 min)" fail "$d/nopath" pw-docker-containers.sh
printf 'a\tx:1\n' >"$snap"
check "docker snapshot without header" fail "$d/nopath" pw-docker-containers.sh
rm -f "$snap"
check "docker snapshot missing" fail "$d/nopath" pw-docker-containers.sh
unset PW_DOCKER_SNAPSHOT PW_DOCKER_SOCK PW_DOCKER_HOST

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
