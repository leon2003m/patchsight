#!/bin/bash
# Self-test of lab/agent/pw-dpkg-origin.sh with fake dpkg-query and apt-cache (no apt needed).
# Needs bash and awk:  bash lab/scripts/test-pw-dpkg-origin.sh
set -uo pipefail
here=$(dirname -- "$(readlink -f -- "$0")")
script=$here/../agent/pw-dpkg-origin.sh
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir "$d/bin"
cat >"$d/bin/dpkg-query" <<'F'
#!/bin/sh
printf 'installed %s\n' bash aptly-pkg freight-pkg docker-ce local-pkg
F
cat >"$d/bin/apt-cache" <<'F'
#!/bin/sh
# no package names: the list of package files; with names: the policy
if [ "$#" -le 7 ]; then cat "$PW_FAKE_FILES"; else cat "$PW_FAKE_POLICY"; fi
F
chmod +x "$d/bin/dpkg-query" "$d/bin/apt-cache"
cat >"$d/files" <<'F'
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://deb.example.org/debian bookworm/main amd64 Packages
     release v=12,o=Debian,a=stable,n=bookworm,l=Debian,c=main,b=amd64
 500 https://bob:s3cret@repo.example.org:8443/aptly/pub noble/main amd64 Packages
     release o=. noble,a=noble,n=noble,c=main,b=amd64
 500 http://apt.example.org/freight/ ./ Packages
     release o=Freight,a=trixie,n=trixie,l=Lab Repo
 500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages?x=1
     release o=Docker,a=bookworm,n=bookworm,l=Docker CE Stable,c=stable,b=amd64
F
pol() { printf '%s:\n  Installed: 1.0\n  Candidate: 1.0\n  Version table:\n *** 1.0 500\n        %s\n' "$1" "$2"; }
{
  pol bash "500 https://deb.example.org/debian bookworm/main amd64 Packages"
  pol aptly-pkg "500 https://bob:s3cret@repo.example.org:8443/aptly/pub noble/main amd64 Packages"
  pol freight-pkg "500 http://apt.example.org/freight/ ./ Packages"
  pol docker-ce "500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages?x=1"
  pol local-pkg "100 /var/lib/dpkg/status"
} >"$d/pols"
got=$(PATH=$d/bin:$PATH PW_FAKE_FILES=$d/files PW_FAKE_POLICY=$d/pols bash "$script"; echo "rc=$?")
want=$(printf '#pw-v1 dpkg-origin\n@distro\tknown\naptly-pkg\t1.0\t._noble\t\trepo.example.org:8443/aptly/pub noble\nfreight-pkg\t1.0\tFreight\tLab_Repo\tapt.example.org/freight trixie\ndocker-ce\t1.0\tDocker\tDocker_CE_Stable\tdownload.docker.com/linux/debian bookworm\nlocal-pkg\t1.0\tdpkg-status\t\t\nrc=0')
if [ "$got" = "$want" ]; then echo "PASS  dpkg-origin"; else echo "FAIL  dpkg-origin"; echo "$got" | cat -A; exit 1; fi
case $got in *s3cret*|*bob*) echo "FAIL  credentials leaked"; exit 1;; esac
