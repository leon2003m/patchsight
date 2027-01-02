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
for t in stat date cat head dd tr timeout; do ln -s "$(command -v "$t")" "$tools/$t"; done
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
# control bytes in a file that the user writes never reach the output (tabs still separate the fields)
# shellcheck disable=SC2034 # used inside the quoted test command below
ctl_row=$'j\001o\eb\r\x1f\x7f'"${tab}docker.io/library/nginx:1.27"$'\r'"${tab}$dg${tab}shop${tab}run"$'\e'"ning${tab}/srv/x${tab}/srv/x/c.yml${tab}$id${tab}${tab}1.27"$'\r'
rl "control bytes in a rootless row are removed" ok 'runner; snapshot "$ctl_row"' \
  "rootless.forgejo-runner.job${tab}docker.io/library/nginx:1.27${tab}$dg${tab}${tab}running${tab}${tab}${tab}$id${tab}${tab}1.27"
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

# with a Docker source, a second engine is not in the list: not covered. Docker's own containerd is no signal.
# eng <name> <ok|fail> <setup>
eng() {
  local name=$1 want=$2 setup=$3 out err rc=0 good=0
  rm -rf "${d:?}/root" "${d:?}/proc"; mkdir -p "$d/root/usr/bin" "$d/root/run" "$d/proc/1" "$d/proc/42"
  echo systemd >"$d/proc/1/comm"; echo bash >"$d/proc/42/comm"
  (cd "$d/root" && printf '#pw-v1 docker\n' >snap && eval "$setup")
  out=$(PATH="$tools" PW_DOCKER_SNAPSHOT="$d/root/snap" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") || rc=$?
  err=$(cat "$d/err")
  if [ "$want" = ok ]; then [ "$rc" -eq 0 ] && [ "$out" = '#pw-v1 docker' ] && good=1
  else [ "$rc" -eq 3 ] && [ -z "$out" ] && [[ $err == *'another container engine'* ]] && good=1; fi
  if [ "$good" = 1 ]; then echo "PASS  $name"; else echo "FAIL  $name: rc=$rc out='$out' err='$err'"; fail=1; fi
}
eng "Docker with its containerd: covered" ok 'touch usr/bin/containerd usr/bin/ctr usr/bin/runc; chmod +x usr/bin/containerd usr/bin/ctr usr/bin/runc; echo containerd >../proc/42/comm'
eng "Docker and k3s binary" fail 'mkdir -p usr/local/bin; touch usr/local/bin/k3s; chmod +x usr/local/bin/k3s'
eng "Docker and a CRI-O socket" fail 'mkdir -p run/crio; touch run/crio/crio.sock'
eng "Docker and an incus daemon" fail 'echo incusd >../proc/42/comm'
eng "Docker and LXD" fail 'mkdir -p snap/bin; touch snap/bin/lxd; chmod +x snap/bin/lxd'
eng "k3s inside a Docker container (k3d): covered" ok 'echo k3s-server >../proc/42/comm; printf "0::/system.slice/docker-%064d.scope\n" 1 >../proc/42/cgroup'

rl "snapshot with a time in the future: not covered" fail 'runner; snapshot "$img_row"; touch -d "10 minutes" var/lib/patchsight/podman/933/snapshot.txt' 'users: forgejo-runner)'
# The user changes the file after the checks: this stat grows it past 4 MiB (the header stays) and still
# answers a size question with a small number.
mkdir -p "$d/swap"
for t in date cat head dd tr timeout; do ln -s "$(command -v "$t")" "$d/swap/$t"; done
printf '#!/bin/sh\ncase "$*" in *%%s*) echo 200; exit 0 ;; esac\n%s "$@" || exit\nfor f; do :; done\n%s if=/dev/zero bs=65536 count=80 >>"$f" 2>/dev/null\n' \
  "$(command -v stat)" "$(command -v dd)" >"$d/swap/stat"
chmod +x "$d/swap/stat"
keep_tools=$tools tools=$d/swap
rl "snapshot grows after the checks: read is limited, not covered" fail 'runner; snapshot "$img_row"' 'users: forgejo-runner)'
tools=$keep_tools
# two users whose names differ only in the dot get different container names
two_users() {
  mkdir -p etc var/lib/patchsight/podman/1001 var/lib/patchsight/podman/1002
  printf '%s\n' 'ci.a:x:1001:1001::/h:/bin/sh' 'ci_a:x:1002:1002::/h:/bin/sh' >etc/passwd
  printf '%s\n' '#pw-v1 docker' "$run_row" | tee var/lib/patchsight/podman/1001/snapshot.txt >var/lib/patchsight/podman/1002/snapshot.txt
}
rl "users ci.a and ci_a: the changed name has the user ID" ok two_users "rootless.ci_a-u1001.job$tab"
rl "users ci.a and ci_a: the other name stays" ok two_users "rootless.ci_a.job$tab"

# the list of the host engine (here: the Docker snapshot file) and the user snapshot are merged
mkdir -p "$d/snap"
printf '#pw-v1 docker\nweb\tx:1\t\t\trunning\n' >"$d/snap/c"
export PW_DOCKER_SNAPSHOT=$d/snap/c
rl "rootful and rootless rows merged" ok 'runner; snapshot "$img_row"' $'web\tx:1\t\t\trunning\nrootless.forgejo-runner.image-'
rl "rootful list but a user without snapshot" fail 'runner' 'users: forgejo-runner)'
rl "Docker snapshot while Podman of root also runs a container: not covered" fail \
  'echo dockerd >../proc/1/comm; echo conmon >../proc/42/comm; printf "Uid:\t0\t0\t0\t0\n" >../proc/42/status' \
  'Docker and Podman containers both run'
rl "Docker stopped, its list file still current, Podman of root runs a container: not covered" fail \
  'echo conmon >../proc/42/comm; printf "Uid:\t0\t0\t0\t0\n" >../proc/42/status' \
  'Docker and Podman containers both run'
# Podman in Docker (a CI host): a conmon inside a Docker container is no Podman of root and needs no user snapshot
cid=$(printf 'e%.0s' {1..64})
# nest <uid> <cgroup path>: dockerd runs, and a conmon of this user in this cgroup
nest() {
  echo dockerd >../proc/1/comm; echo conmon >../proc/42/comm
  printf 'Uid:\t%s\t%s\t%s\t%s\n' "$1" "$1" "$1" "$1" >../proc/42/status
  echo "0::$2" >../proc/42/cgroup
}
rl "conmon of root inside a Docker container (systemd driver): covered" ok "nest 0 /system.slice/docker-$cid.scope/libpod_parent"
rl "conmon of root inside a Docker container (cgroupfs driver): covered" ok "nest 0 /docker/$cid"
rl "conmon of a user inside a Docker container: no user snapshot needed" ok "nest 1000 /system.slice/docker-$cid.scope"
rl "conmon of root in a rootless Docker container: not covered" fail \
  "nest 0 /user.slice/user-1000.slice/user@1000.service/app.slice/docker-$cid.scope" 'Docker and Podman containers both run'
rl "conmon of root next to the Docker service: not covered" fail 'nest 0 /system.slice/docker.service' \
  'Docker and Podman containers both run'

rm -rf "$d/root" "$d/proc"; mkdir -p "$d/root" "$d/proc"
# up to 60 s in the future is current (coarse time stamps), more is not
touch -d "45 seconds" "$d/snap/c"
if PATH="$tools" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" >/dev/null 2>"$d/err"; then
  echo "PASS  Docker snapshot 45 s in the future: current"
else echo "FAIL  Docker snapshot 45 s in the future: $(cat "$d/err")"; fail=1; fi
touch -d "90 seconds" "$d/snap/c"
if PATH="$tools" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" >/dev/null 2>&1; then
  echo "FAIL  Docker snapshot 90 s in the future: accepted"; fail=1
else echo "PASS  Docker snapshot 90 s in the future: refused"; fi
touch -d "10 minutes" "$d/snap/c"
out=$(PATH="$tools" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") && rc=0 || rc=$?
if [ "$rc" != 0 ] && [ -z "$out" ] && grep -q 'is the clock right' "$d/err"; then echo "PASS  Docker snapshot from the future: refused"
else echo "FAIL  Docker snapshot from the future: rc=$rc $(cat "$d/err")"; fail=1; fi
unset PW_DOCKER_SNAPSHOT

# two lists of 2.5 MiB are each within the limit but together more than PatchSight takes: fail, never a cut list
rm -rf "$d/root" "$d/proc"; mkdir -p "$d/root/etc" "$d/root/var/lib/patchsight/podman/1001" "$d/root/var/lib/patchsight/podman/1002" "$d/proc"
printf '%s\n' 'one:x:1001:1001::/h:/bin/sh' 'two:x:1002:1002::/h:/bin/sh' >"$d/root/etc/passwd"
long=$(head -c 52000 /dev/zero | tr '\0' x)
{
  echo '#pw-v1 docker'
  for i in $(seq 50); do printf 'c%s\t%s\t\t\trunning\t\t\t\t\t\n' "$i" "$long"; done
} >"$d/root/var/lib/patchsight/podman/1001/snapshot.txt"
cp "$d/root/var/lib/patchsight/podman/1001/snapshot.txt" "$d/root/var/lib/patchsight/podman/1002/snapshot.txt"
rc=0
out=$(PATH="$tools" PW_DOCKER_SOCK="$d/none/s" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") || rc=$?
if [ "$rc" -ne 0 ] && [ -z "$out" ] && grep -q 'together larger than 4 MiB' "$d/err"; then
  echo "PASS  rootless lists together over 4 MiB: not covered"
else
  echo "FAIL  rootless lists together over 4 MiB: rc=$rc bytes=${#out} $(head -c 300 "$d/err")"; fail=1
fi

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

# The proxy call starts a stopped Docker (socket activation) while Podman of root runs a container: the fake curl
# adds the dockerd process. The list holds Docker only, so it does not count.
if command -v jq >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  rm -rf "$d/root" "$d/proc"; mkdir -p "$d/root" "$d/proc/1" "$d/proc/42" "$d/act"
  echo systemd >"$d/proc/1/comm"; echo conmon >"$d/proc/42/comm"; printf 'Uid:\t0\t0\t0\t0\n' >"$d/proc/42/status"
  printf '#!/bin/sh\nmkdir -p "%s/43" && echo dockerd >"%s/43/comm"\necho "[]"\n' "$d/proc" "$d/proc" >"$d/act/curl"
  chmod +x "$d/act/curl"
  python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$d/act/s"
  rc=0
  out=$(PATH="$d/act:$PATH" PW_DOCKER_SOCK="$d/act/s" PW_ROOT="$d/root" PW_PROC_DIR="$d/proc" "$bash" "$script" 2>"$d/err") || rc=$?
  if [ "$rc" = 3 ] && [ -z "$out" ] && grep -q 'Docker and Podman containers both run' "$d/err"; then
    echo "PASS  Docker started by the proxy call next to Podman of root: not covered"
  else
    echo "FAIL  Docker started by the proxy call: rc=$rc out='$out' err='$(cat "$d/err")'"; fail=1
  fi
else
  echo "SKIP  socket activation case (jq and python3 needed)"
fi

# a docker CLI without the PatchSight socket proxy: the script never calls the CLI -> not covered
mkdir -p "$d/bin"
printf '#!/bin/sh\nexit 0\n' >"$d/bin/docker"; chmod +x "$d/bin/docker"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/none" PW_PROC_DIR="$d/none" PW_DOCKER_SOCK="$d/none/s" "$bash" "$script" 2>/dev/null) || rc=$?
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then echo "PASS  docker CLI without proxy: not covered"; else echo "FAIL  docker CLI: rc=$rc out='$out'"; fail=1; fi
exit "$fail"
