#!/bin/sh
# Container healthcheck: every lab unit must be active (is-active with several
# units succeeds if ANY is active, hence the loop) and sshd must listen.
units="ssh zabbix-agent2 pw-lab-init"
[ -d /opt/docker ] && units="$units docker pw-stacks-up"
for u in $units; do systemctl is-active --quiet "$u" || exit 1; done
ss -ltn | grep -q ':22 '
