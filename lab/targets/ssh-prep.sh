#!/bin/sh
# Runs before sshd: fresh host keys per container, install the lab public key.
set -eu
ssh-keygen -A
install -d -m 700 -o pwops -g pwops /home/pwops/.ssh
install -m 600 -o pwops -g pwops /etc/pw-lab/authorized_keys /home/pwops/.ssh/authorized_keys
