#!/bin/sh
# First-boot lab provisioning: refresh apt lists from the fake repo and make
# sure pw-demo 1.0 is installed (so 1.1 shows up as upgradable).
set -eu
apt-get update -o Acquire::Retries=3
if ! dpkg -s pw-demo >/dev/null 2>&1; then
  apt-get install -y --allow-downgrades pw-demo=1.0
fi
# Python/npm/composer inventory: first run now instead of waiting for the timer.
systemctl start --no-block pw-lang-scan.service || true
