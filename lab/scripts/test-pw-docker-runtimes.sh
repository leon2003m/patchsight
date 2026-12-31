#!/bin/bash
# Self-test of the "other container runtime" detection in lab/agent/pw-docker-containers.sh
# without docker (fake root directory and fake /proc, empty PATH):
#   bash lab/scripts/test-pw-docker-runtimes.sh
# Plain LXC (Proxmox) is not a runtime signal: empty inventory, exit 0.
# Host without the PatchSight Docker socket proxy: no runtime -> header only, exit 0; any runtime signal -> exit != 0 and
# NO "#pw-v1" header on stdout (the host is then "not covered", never "no containers").
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-docker-containers.sh
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
fail=0
bash=$(command -v bash)

# case <name> <expect: ok|fail> <setup shell snippet, cwd = fake root>
case_() {
  local name=$1 want=$2 setup=$3 out err rc=0
  rm -rf "$d/root" "$d/proc"; mkdir -p "$d/root/usr/bin" "$d/root/run" "$d/proc/1" "$d/proc/42"
  echo systemd >"$d/proc/1/comm"; echo bash >"$d/proc/42/comm"
  (cd "$d/root" && eval "$setup")
  out=$(PATH="$d/nopath" PW_DOCKER_SOCK="$d/none/s" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") || rc=$?
  err=$(cat "$d/err")
  if [ "$want" = ok ]; then
    if [ "$rc" -eq 0 ] && [ "$out" = '#pw-v1 docker' ]; then echo "PASS  $name"; else echo "FAIL  $name: rc=$rc out='$out' err='$err'"; fail=1; fi
  else
    if [ "$rc" -ne 0 ] && [ -z "$out" ] && [ -n "$err" ]; then echo "PASS  $name -> $err"; else echo "FAIL  $name: rc=$rc out='$out' err='$err'"; fail=1; fi
  fi
}

case_ "no runtime at all" ok ':'
case_ "podman binary" fail 'touch usr/bin/podman; chmod +x usr/bin/podman'
case_ "nerdctl binary" fail 'touch usr/bin/nerdctl; chmod +x usr/bin/nerdctl'
case_ "k3s binary" fail 'touch usr/bin/k3s; chmod +x usr/bin/k3s'
case_ "crictl binary" fail 'touch usr/bin/crictl; chmod +x usr/bin/crictl'
case_ "incus binary" fail 'touch usr/bin/incus; chmod +x usr/bin/incus'
case_ "lxd snap binary" fail 'mkdir -p snap/bin; touch snap/bin/lxd; chmod +x snap/bin/lxd'
case_ "Proxmox LXC only (lxc-ls, lxc, lxc-start process)" ok 'touch usr/bin/lxc-ls usr/bin/lxc usr/bin/pct; chmod +x usr/bin/lxc-ls usr/bin/lxc usr/bin/pct; echo lxc-start >../proc/42/comm'
case_ "containerd socket only" fail 'mkdir -p run/containerd; touch run/containerd/containerd.sock'
case_ "docker socket without CLI" fail 'touch run/docker.sock'
case_ "podman socket" fail 'mkdir -p run/podman; touch run/podman/podman.sock'
case_ "rootless podman socket only" fail 'mkdir -p run/user/1000/podman; touch run/user/1000/podman/podman.sock'
if grep -q 'rootless Podman without a current snapshot' "$d/err"; then echo "PASS  rootless socket: reason"; else echo "FAIL  rootless socket: reason: $(cat "$d/err")"; fail=1; fi
case_ "rootless podman container" fail 'echo conmon >../proc/42/comm; printf "Name:\tconmon\nUid:\t1000\t1000\t1000\t1000\n" >../proc/42/status'
if grep -q 'rootless Podman without a current snapshot' "$d/err"; then echo "PASS  rootless container: reason"; else echo "FAIL  rootless container: reason: $(cat "$d/err")"; fail=1; fi
case_ "running containerd process" fail 'echo containerd >../proc/42/comm'
case_ "running crio process" fail 'echo crio >../proc/42/comm'
case_ "running incusd process" fail 'echo incusd >../proc/42/comm'
case_ "lxd-installer stub only (Ubuntu)" ok 'mkdir -p usr/sbin; printf "#!/bin/sh\nexec /usr/share/lxd-installer/lxd-installer \"\$@\"\n" >usr/sbin/lxd; cp usr/sbin/lxd usr/bin/lxc; chmod +x usr/sbin/lxd usr/bin/lxc'
case_ "lxd as real binary" fail 'mkdir -p usr/sbin; printf "\177ELF" >usr/sbin/lxd; chmod +x usr/sbin/lxd'
case_ "lxd script not from lxd-installer" fail 'mkdir -p usr/sbin; printf "#!/bin/sh\nexec /opt/lxd/bin/lxd\n" >usr/sbin/lxd; chmod +x usr/sbin/lxd'
case_ "containerd process of a Proxmox LXC guest" ok 'echo containerd >../proc/42/comm; echo "0::/lxc/105/ns/system.slice/containerd.service" >../proc/42/cgroup'
case_ "containerd process of an LXD guest" ok 'echo containerd >../proc/42/comm; echo "0::/lxc.payload.web1/system.slice/containerd.service" >../proc/42/cgroup'
case_ "containerd process on the host (cgroup)" fail 'echo containerd >../proc/42/comm; echo "0::/system.slice/containerd.service" >../proc/42/cgroup'
case_ "unrelated process and files" ok 'touch usr/bin/ls run/foo.sock; echo nginx >../proc/42/comm'

# Rootless Podman with per-user snapshots. The zabbix user never needs /run/user/<uid>.
tools=$d/tools
mkdir -p "$tools"
for t in stat date cat head; do ln -s "$(command -v "$t")" "$tools/$t"; done
tab=$'\t'
dg=sha256:$(printf 'c%.0s' {1..64}) id=sha256:$(printf 'a%.0s' {1..64})
# shellcheck disable=SC2034 # used inside the quoted test commands below
img_row="image-aaaaaaaaaaaa${tab}docker.io/library/node:22${tab}$dg${tab}${tab}image${tab}${tab}${tab}$id${tab}${tab}"
# shellcheck disable=SC2034 # used inside the quoted test commands below
run_row="job${tab}docker.io/library/nginx:1.27${tab}$dg${tab}shop${tab}running${tab}/srv/x${tab}/srv/x/c.yml${tab}$id${tab}${tab}1.27"

# runner [linger|nolinger]: fake root of a CI runner host with rootless Podman and no unit
runner() {
  mkdir -p etc usr/bin var/lib/systemd/linger
  echo 'forgejo-runner:x:933:933::/var/lib/forgejo-runner:/bin/sh' >etc/passwd
  echo 'forgejo-runner:100000:65536' >etc/subuid
  [ "${1:-linger}" = nolinger ] || : >var/lib/systemd/linger/forgejo-runner
  touch usr/bin/podman usr/bin/crun
  chmod +x usr/bin/podman usr/bin/crun
}
# snapshot <rows...>: the snapshot file of the runner user
snapshot() {
  mkdir -p var/lib/patchsight/podman/933
  printf '%s\n' '#pw-v1 docker' "$@" >var/lib/patchsight/podman/933/snapshot.txt
}

# rl <name> <ok|fail> <setup> [<text that stdout (ok) or stderr (fail) must hold>] [<text stderr must not hold>]
rl() {
  local name=$1 want=$2 setup=$3 has=${4:-} hasnot=${5:-} out err rc=0 good=0
  rm -rf "$d/root" "$d/proc"; mkdir -p "$d/root/run" "$d/proc/1" "$d/proc/42"
  echo systemd >"$d/proc/1/comm"; echo bash >"$d/proc/42/comm"
  (cd "$d/root" && eval "$setup")
  out=$(PATH="$tools" PW_DOCKER_SOCK="$d/none/s" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") || rc=$?
  err=$(cat "$d/err")
  if [ "$want" = ok ]; then
    [ "$rc" -eq 0 ] && [ "${out%%$'\n'*}" = '#pw-v1 docker' ] && [[ $out == *"$has"* ]] && good=1
  else
    [ "$rc" -eq 3 ] && [ -z "$out" ] && [[ $err == *"$has"* ]] && good=1
    if [ -n "$hasnot" ] && [[ $err == *"$hasnot"* ]]; then good=0; fi
  fi
  if [ "$good" = 1 ]; then echo "PASS  $name"; else echo "FAIL  $name: rc=$rc out='$out' err='$err'"; fail=1; fi
}

rl "idle runner, images only: covered and listed" ok 'runner; snapshot "$img_row"' "rootless.forgejo-runner.image-aaaaaaaaaaaa${tab}docker.io/library/node:22${tab}$dg${tab}${tab}image"
rl "idle runner, empty snapshot: covered" ok 'runner; snapshot'
rl "snapshot row: name has the user, compose fields are empty" ok 'runner; snapshot "$run_row"' \
  "rootless.forgejo-runner.job${tab}docker.io/library/nginx:1.27${tab}$dg${tab}${tab}running${tab}${tab}${tab}$id${tab}${tab}1.27"
rl "running rootless container with snapshot: covered" ok 'runner; snapshot "$run_row"; echo conmon >../proc/42/comm; printf "Uid:\t933\t933\t933\t933\n" >../proc/42/status'
rl "podman-docker wrapper next to a snapshot: covered" ok 'runner; snapshot; printf "#!/bin/sh\nexec /usr/bin/podman\n" >usr/bin/docker; chmod +x usr/bin/docker'
rl "idle runner without the unit: rootless step, not the proxy step" fail 'runner' 'users: forgejo-runner): enable pw-podman-user-snapshot@' 'pw_podman_proxy'
rl "running rootless container without snapshot" fail 'echo conmon >../proc/42/comm; printf "Uid:\t1000\t1000\t1000\t1000\n" >../proc/42/status' 'users: 1000)'
rl "stale snapshot: not covered" fail 'runner; snapshot "$img_row"; touch -d "30 minutes ago" var/lib/patchsight/podman/933/snapshot.txt' 'users: forgejo-runner)'
rl "snapshot without header: not covered, content not printed" fail 'runner; snapshot; echo hunter2 >var/lib/patchsight/podman/933/snapshot.txt' 'users: forgejo-runner)' hunter2
rl "snapshot is a link: not followed" fail 'runner; snapshot; mv var/lib/patchsight/podman/933/snapshot.txt real; ln -s "$PWD/real" var/lib/patchsight/podman/933/snapshot.txt' 'users: forgejo-runner)'
rl "subordinate IDs, no linger: both steps" fail 'runner nolinger' 'if root runs Podman, set pw_podman_proxy=true'
rl "snapshot and Podman of root without proxy" fail 'runner; snapshot; mkdir -p run/podman; touch run/podman/podman.sock' 'set pw_podman_proxy=true'
rl "snapshot and Docker without proxy" fail 'runner; snapshot; touch usr/bin/dockerd; chmod +x usr/bin/dockerd' 'container runtime present'
rl "no unit and Podman of root: both steps" fail 'runner; mkdir -p run/podman; touch run/podman/podman.sock' 'root also runs Podman'

# the list of the host engine (here: the Docker snapshot file) and the user snapshot are merged
mkdir -p "$d/snap"
printf '#pw-v1 docker\nweb\tx:1\t\t\trunning\n' >"$d/snap/c"
export PW_DOCKER_SNAPSHOT=$d/snap/c
rl "rootful and rootless rows merged" ok 'runner; snapshot "$img_row"' $'web\tx:1\t\t\trunning\nrootless.forgejo-runner.image-'
rl "rootful list but a user without snapshot" fail 'runner' 'users: forgejo-runner)'
unset PW_DOCKER_SNAPSHOT

# the snapshot job of a user, with a fake podman (CLI path) and a fake id (the job refuses root)
u=$d/user
mkdir -p "$u/bin" "$u/out"
printf '#!/bin/sh\necho 933\n' >"$u/bin/id"
b64=$(printf 'b%.0s' {1..64}) d64=$(printf 'd%.0s' {1..64})
cat >"$u/ps.json" <<EOF
[{"Id":"c1","Names":["job"],"Image":"docker.io/library/nginx:1.27","ImageID":"${id#sha256:}","State":"exited","Labels":null}]
EOF
cat >"$u/images.json" <<EOF
[{"Id":"${id#sha256:}","Names":["docker.io/library/nginx:1.27"],"RepoDigests":["docker.io/library/nginx@$dg"]},
 {"Id":"$b64","Names":["docker.io/library/node:22"],"RepoDigests":["docker.io/library/node@$dg"],"Labels":null},
 {"Id":"$d64","RepoDigests":[]}]
EOF
printf '#!/bin/sh\ncase "$1" in ps) cat "%s" ;; images) cat "%s" ;; *) exit 1 ;; esac\n' "$u/ps.json" "$u/images.json" >"$u/bin/podman"
chmod +x "$u/bin/id" "$u/bin/podman"
job=$here/../agent/pw-podman-user-snapshot.sh
PATH="$u/bin:$PATH" PW_PODMAN_SOCK="$d/none/s" "$bash" "$job" "$u/out/snapshot.txt" 2>"$d/err"
want="#pw-v1 docker
job${tab}docker.io/library/nginx:1.27${tab}$dg${tab}${tab}exited${tab}${tab}${tab}$id${tab}${tab}
image-bbbbbbbbbbbb${tab}docker.io/library/node:22${tab}$dg${tab}${tab}image${tab}${tab}${tab}sha256:$b64${tab}${tab}"
if [ "$(cat "$u/out/snapshot.txt" 2>/dev/null)" = "$want" ] && [ "$(stat -c %a "$u/out/snapshot.txt")" = 640 ]; then
  echo "PASS  user snapshot: containers and unused images, no unnamed layer"
else
  echo "FAIL  user snapshot: $(cat "$u/out/snapshot.txt" "$d/err" 2>&1)"; fail=1
fi
cp "$u/out/snapshot.txt" "$u/keep"
printf '#!/bin/sh\nexit 1\n' >"$u/bin/podman"
if ! PATH="$u/bin:$PATH" PW_PODMAN_SOCK="$d/none/s" "$bash" "$job" "$u/out/snapshot.txt" 2>/dev/null \
  && cmp -s "$u/keep" "$u/out/snapshot.txt" && [ -z "$(find "$u/out" -name 'snapshot.txt.*')" ]; then
  echo "PASS  user snapshot keeps the old file on an error"
else
  echo "FAIL  user snapshot on an error"; fail=1
fi

# a docker CLI without the PatchSight socket proxy: the script never calls the CLI -> not covered
mkdir -p "$d/bin"
printf '#!/bin/sh\nexit 0\n' >"$d/bin/docker"; chmod +x "$d/bin/docker"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/none" PW_PROC_DIR="$d/none" PW_DOCKER_SOCK="$d/none/s" "$bash" "$script" 2>/dev/null) || rc=$?
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then echo "PASS  docker CLI without proxy: not covered"; else echo "FAIL  docker CLI: rc=$rc out='$out'"; fail=1; fi
exit "$fail"
