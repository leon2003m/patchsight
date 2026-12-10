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

# a docker CLI without the PatchSight socket proxy: the script never calls the CLI -> not covered
mkdir -p "$d/bin"
printf '#!/bin/sh\nexit 0\n' >"$d/bin/docker"; chmod +x "$d/bin/docker"
rc=0; out=$(PATH="$d/bin:$PATH" PW_ROOT="$d/none" PW_PROC_DIR="$d/none" PW_DOCKER_SOCK="$d/none/s" "$bash" "$script" 2>/dev/null) || rc=$?
if [ "$rc" -ne 0 ] && [ -z "$out" ]; then echo "PASS  docker CLI without proxy: not covered"; else echo "FAIL  docker CLI: rc=$rc out='$out'"; fail=1; fi
exit "$fail"
