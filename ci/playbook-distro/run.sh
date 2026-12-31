#!/bin/sh
# Distro integration test for playbooks/ (make playbook-distro-test). NOT part of make check.
# For each distro: start a container from an official image with a pinned tag, prepare it (the
# harness installs python3 and sudo; the playbooks never use raw), run the playbooks with the
# docker connection plugin from a pinned ansible runner container, print a result table.
# Needs docker (or CONTAINER=podman with a docker-compatible socket). Needs network (pulls images and
# packages). The containers cannot reboot, so reboot.yml runs with test_skip_reboot=true.
# Usage: run.sh [host-name ...]     (default: all distros of the table below)
# Do not run it in the backup window; it is heavy (many package downloads).
# SECURITY: the runner container gets the Docker socket of the host (-v $SOCK). Access to the socket is
# root on the host, also with --cap-drop ALL and a read-only container. Run this only by hand on your own
# workstation or on a dedicated or rootless Docker daemon. NEVER run it on a shared CI runner.
set -u
CONTAINER=${CONTAINER:-docker}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RUNNER_IMAGE=${RUNNER_IMAGE:-patchsight-playbook-distro:local}
SOCK=${DOCKER_SOCK:-/var/run/docker.sock}
WORK=$(mktemp -d)
RESULTS="$WORK/results"
: > "$RESULTS"
trap 'for c in $($CONTAINER ps -aq --filter label=patchsight-distro-test=1); do $CONTAINER rm -f "$c" >/dev/null 2>&1; done; rm -rf "$WORK"' EXIT INT TERM

# host-name | image (explicit tag, never latest) | family | python package | python interpreter | security_only | dependency-plan case
TABLE='debian-trixie|debian:trixie|debian|python3|/usr/bin/python3|refuse|libpam0g
debian-bookworm|debian:bookworm|debian|python3|/usr/bin/python3|refuse|libpam0g
ubuntu-2404|ubuntu:24.04|debian|python3|/usr/bin/python3|refuse|libpam0g
ubuntu-2204|ubuntu:22.04|debian|python3|/usr/bin/python3|refuse|libpam0g
rocky-9|rockylinux/rockylinux:9|redhat|python3|/usr/bin/python3|ok|pam
alma-9|almalinux:9|redhat|python3|/usr/bin/python3|ok|pam
oracle-9|oraclelinux:9|redhat|python3|/usr/bin/python3|ok|pam
centos-stream9|quay.io/centos/centos:stream9|redhat|python3|/usr/bin/python3|ok|pam
fedora-44|fedora:44|redhat|python3|/usr/bin/python3|ok|pam
amazon-2023|amazonlinux:2023.12.20261120.0|redhat|python3|/usr/bin/python3|ok|pam
leap-156|opensuse/leap:15.6|suse|python311|/usr/bin/python3.11|ok|pam
tumbleweed|opensuse/tumbleweed@sha256:de198006bb92ea500f18a3b34fc8d06f2aab019e0eeb42f0963e002633ab2f4f|suse|python3|/usr/bin/python3|refuse|pam
alpine-324|alpine:3.24.4|alpine|python3|/usr/bin/python3|refuse|libcrypto3
arch-20261129|archlinux:base-20261129.0.632636|archlinux|python|/usr/bin/python3|refuse|libcap'

want=" $* "
if [ ! -S "$SOCK" ]; then echo "no docker socket at $SOCK" >&2; exit 2; fi

$CONTAINER build -q -t "$RUNNER_IMAGE" -f "$ROOT/ci/playbook-distro/Dockerfile" "$ROOT/ci/playbook-lint" >/dev/null || exit 2

fail=0
echo "$TABLE" | while IFS='|' read -r name image family pypkg pyexe security dep; do
  case "$want" in "  ") ;; *" $name "*) ;; *) continue ;; esac
  cname="pwt-$name"
  echo
  echo "##### $name  ($image)"
  $CONTAINER rm -f "$cname" >/dev/null 2>&1
  if ! $CONTAINER run -d --name "$cname" --label patchsight-distro-test=1 "$image" sleep 7200 >/dev/null; then
    echo "RESULT $name container-start FAIL" | tee -a "$RESULTS"; continue
  fi
  if ! $CONTAINER exec -i "$cname" sh -s "$pypkg" < "$ROOT/ci/playbook-distro/prep.sh" >"$WORK/prep.log" 2>&1; then
    tail -n 15 "$WORK/prep.log"; echo "RESULT $name prepare FAIL" | tee -a "$RESULTS"; $CONTAINER rm -f "$cname" >/dev/null 2>&1; continue
  fi
  mkdir -p "$WORK/inv-$name"
  {
    echo "[all]"
    echo "$name ansible_host=$cname ansible_connection=community.docker.docker ansible_user=root ansible_python_interpreter=$pyexe"
  } > "$WORK/inv-$name/inventory.ini"
  $CONTAINER run --rm --network none --user "$(id -u):$(id -g)" --group-add "$(stat -c %g "$SOCK")" \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -v "$SOCK:/var/run/docker.sock" -v "$ROOT:/repo:ro" -v "$WORK/inv-$name:/inv:ro" \
    "$RUNNER_IMAGE" bash /repo/ci/playbook-distro/in-runner.sh "$name" "$family" "$security" "$dep" 2>&1 | tee -a "$WORK/out" | tee "$WORK/cur" | grep -v '^RESULT' | cat
  grep '^RESULT' "$WORK/cur" >> "$RESULTS"
  $CONTAINER rm -f "$cname" >/dev/null 2>&1
done

echo
echo "================ RESULT TABLE ================"
python3 - "$RESULTS" <<'EOF'
import sys, collections
rows = collections.OrderedDict()
checks = []
for line in open(sys.argv[1]):
    p = line.split()
    if len(p) != 4:
        continue
    _, host, check, status = p
    rows.setdefault(host, {})[check] = status
    if check not in checks:
        checks.append(check)
w = max([len(h) for h in rows] + [4])
print("host".ljust(w), *[c for c in checks], sep="  ")
bad = 0
for h, r in rows.items():
    cells = []
    for c in checks:
        s = r.get(c, "-")
        bad += s not in ("ok", "-")
        cells.append(s.ljust(len(c)))
    print(h.ljust(w), *cells, sep="  ")
print()
print("FAILED CHECKS: %d" % bad)
sys.exit(1 if bad or not rows else 0)
EOF
rc=$?
if [ $rc -eq 0 ]; then echo "PLAYBOOK DISTRO TEST: ALL CHECKS PASSED"; else echo "PLAYBOOK DISTRO TEST: FAILED"; fi
exit $rc
