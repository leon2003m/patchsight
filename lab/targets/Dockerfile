# Lab target host: systemd + sshd (key only) + Zabbix Agent 2 + PatchSight
# UserParameters. Runs under sysbox-runc (no --privileged).
ARG BASE_IMAGE

# --- PatchSight Docker info service (cmd/pw-docker-info), the same binary as production -----
# The named build context "src" is the repository root (lab/compose.yaml: additional_contexts).
# The command uses only the standard library, so go.mod and vendor/modules.txt are enough.
FROM golang:1.27.4-bookworm AS docker-info
WORKDIR /src
COPY --from=src go.mod go.sum ./
COPY --from=src vendor/modules.txt vendor/modules.txt
COPY --from=src cmd/pw-docker-info/ cmd/pw-docker-info/
RUN CGO_ENABLED=0 go build -mod=vendor -trimpath -o /pw-docker-info ./cmd/pw-docker-info

FROM ${BASE_IMAGE}
ARG ZBX_RELEASE_URL
ARG WITH_DOCKER=0
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus openssh-server sudo ca-certificates curl \
      iproute2 procps python3 python3-apt apt-utils gnupg \
 && curl -fsSL -o /tmp/zbx-release.deb "${ZBX_RELEASE_URL}" \
 && dpkg -i /tmp/zbx-release.deb && rm /tmp/zbx-release.deb \
 && apt-get update \
 && apt-get install -y --no-install-recommends zabbix-agent2 \
 && if [ "${WITH_DOCKER}" = 1 ]; then \
      apt-get install -y --no-install-recommends docker.io docker-cli docker-compose iptables; \
    fi \
 # Offline & deterministic: from here on only the lab apt repo is configured.
 && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/* \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* /etc/machine-id \
 && systemctl mask apt-daily.timer apt-daily-upgrade.timer getty@tty1.service \
      console-getty.service \
 && systemctl enable ssh zabbix-agent2

# --- admin user for Ansible (key-only; key is installed at boot) -------------
RUN useradd -m -s /bin/bash pwops && passwd -l pwops \
 && echo 'pwops ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/pwops && chmod 440 /etc/sudoers.d/pwops

# --- sshd: key only ------------------------------------------------------------
COPY targets/sshd-pwlab.conf /etc/ssh/sshd_config.d/10-pwlab.conf
COPY targets/ssh-prep.sh /usr/local/sbin/pw-lab-ssh-prep
COPY targets/ssh-prep.conf /etc/systemd/system/ssh.service.d/10-pwlab.conf

# --- Zabbix agent 2 + patchsight user parameters -----------------------------
COPY agent/ /usr/local/lib/patchsight/
COPY --from=docker-info /pw-docker-info /usr/local/lib/patchsight/pw-docker-info
RUN mv /usr/local/lib/patchsight/patchsight.conf /etc/zabbix/zabbix_agent2.d/patchsight.conf \
 && chown -R root:root /usr/local/lib/patchsight && chmod 0755 /usr/local/lib/patchsight/*.sh \
 && test -x /usr/local/lib/patchsight/pw-compress.sh \
 && sed -i -e 's/^Server=/# Server=/' \
           -e 's/^ServerActive=.*/ServerActive=zabbix-server/' \
           -e 's/^Hostname=/# Hostname=/' /etc/zabbix/zabbix_agent2.conf \
 && echo 'Timeout=30' >> /etc/zabbix/zabbix_agent2.d/patchsight.conf

# --- Python/npm inventory: root scanner (hardened unit) + nightly timer ------
RUN mv /usr/local/lib/patchsight/pw-lang-scan.service /usr/local/lib/patchsight/pw-lang-scan.timer /etc/systemd/system/ \
 && systemctl enable pw-lang-scan.timer

# --- seeded language packages: fake but realistic metadata of known-vulnerable
# versions, written directly (no pip/npm; nothing is installed or executed).
#   requests 2.25.1 in a user venv under a 0700 home (zabbix cannot read it),
#   lodash 4.17.20 under /opt/app/node_modules.
RUN chmod 0700 /home/pwops \
 && PYV=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])') \
 && SP=/home/pwops/venv/lib/python${PYV}/site-packages \
 && mkdir -p ${SP}/requests-2.25.1.dist-info /opt/app/node_modules/lodash \
 && printf 'Metadata-Version: 2.1\nName: requests\nVersion: 2.25.1\nSummary: Python HTTP for Humans.\nHome-page: https://requests.readthedocs.io\nLicense: Apache 2.0\nRequires-Dist: urllib3 (<1.27,>=1.21.1)\n\nRequests is an elegant and simple HTTP library for Python.\n' > ${SP}/requests-2.25.1.dist-info/METADATA \
 && printf '{\n  "name": "lodash",\n  "version": "4.17.20",\n  "description": "Lodash modular utilities.",\n  "license": "MIT",\n  "main": "lodash.js"\n}\n' > /opt/app/node_modules/lodash/package.json \
 && chown -R pwops:pwops /home/pwops/venv

# --- PHP applications (composer inventory), only on targets built with WITH_APPS=1:
#   /var/www/glpi     the real GLPI release tarball (pinned version, sha256 checked),
#                     installed the way operators do it: unpacked, not a package.
#   /var/www/erp      seeded fake-but-realistic composer metadata, root package
#                     dolibarr/dolibarr 18.0.0 (a Packagist package with advisories).
#   /var/www/intranet seeded composer metadata of an application whose root version
#                     is a branch ("dev-main"): detected, but no version to match.
ARG WITH_APPS=0
ARG GLPI_VERSION=10.0.10
ARG GLPI_SHA256=b303eece25bcbf81cd6bcd74b2a8412f02b33c3471bd935530b06470dcf7b051
RUN if [ "${WITH_APPS}" = 1 ]; then \
      curl -fsSL -o /tmp/glpi.tgz "https://github.com/glpi-project/glpi/releases/download/${GLPI_VERSION}/glpi-${GLPI_VERSION}.tgz" \
      && echo "${GLPI_SHA256}  /tmp/glpi.tgz" | sha256sum -c - \
      && mkdir -p /var/www && tar xzf /tmp/glpi.tgz -C /var/www --no-same-owner && rm /tmp/glpi.tgz \
      && mkdir -p /var/www/erp/vendor/composer /var/www/intranet/vendor/composer \
      && printf "<?php return array(\n    'root' => array(\n        'name' => 'dolibarr/dolibarr',\n        'pretty_version' => '18.0.0',\n        'version' => '18.0.0.0',\n        'type' => 'project',\n    ),\n    'versions' => array(),\n);\n" > /var/www/erp/vendor/composer/installed.php \
      && printf "<?php return array(\n    'root' => array(\n        'name' => 'acme/intranet',\n        'pretty_version' => 'dev-main',\n        'version' => 'dev-main',\n        'type' => 'project',\n    ),\n    'versions' => array(),\n);\n" > /var/www/intranet/vendor/composer/installed.php; \
    fi

# --- lab provisioning ---------------------------------------------------------
COPY targets/lab-apt.list /etc/apt/sources.list.d/pw-lab.list
COPY targets/lab-init.sh /usr/local/sbin/pw-lab-init
COPY targets/lab-init.service /etc/systemd/system/pw-lab-init.service
COPY targets/lab-health.sh /usr/local/sbin/pw-lab-health
COPY targets/stacks/ /opt/docker/
COPY targets/stacks-up.sh /usr/local/sbin/pw-stacks-up
COPY targets/stacks-up.service /etc/systemd/system/pw-stacks-up.service
RUN chmod 0755 /usr/local/sbin/pw-lab-* /usr/local/sbin/pw-stacks-up \
 && systemctl enable pw-lab-init.service \
 && if [ "${WITH_DOCKER}" = 1 ]; then \
      mkdir -p /etc/docker /etc/patchsight \
      && echo '{"insecure-registries":["registry:5000"],"dns":["10.77.42.1"]}' > /etc/docker/daemon.json \
      # Docker items through the PatchSight Docker info service (unix socket, zabbix only), as in production.
      # No generic Docker socket proxy and no /etc/patchsight/docker-host.
      && chmod 0755 /usr/local/lib/patchsight/pw-docker-info \
      && mv /usr/local/lib/patchsight/pw-docker-info.socket /usr/local/lib/patchsight/pw-docker-info.service /etc/systemd/system/ \
      && systemctl enable docker pw-docker-info.socket pw-stacks-up.service; \
    else rm -rf /opt/docker /usr/local/lib/patchsight/pw-docker-info; fi

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
