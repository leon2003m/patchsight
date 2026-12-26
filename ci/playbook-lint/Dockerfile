# Containerised CI gate for lab/playbooks and playbooks. Build needs network; the checks run with --network none.
# Base pinned by digest (debian:trixie-slim).
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

ARG GITLEAKS_VERSION=8.30.1

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*

# Python tools: exact versions with hashes (requirements.txt is generated from requirements.in).
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

# community.general (zypper and apk modules, version_sort filter): pinned release, sha256 verified.
# The checks run with --network none, so the collection is baked into the image.
ARG CG_VERSION=14.1.0
ARG CG_SHA256=66ff821506a82ba6eb658245fa66be3fa38f38b033980df9d545e435344a6f75
RUN set -eu; \
    mkdir /tmp/cg && cd /tmp/cg; \
    curl -fsSL -o cg.tar.gz "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/community-general-${CG_VERSION}.tar.gz"; \
    echo "${CG_SHA256}  cg.tar.gz" | sha256sum -c -; \
    /opt/venv/bin/ansible-galaxy collection install --no-deps -p /opt/collections cg.tar.gz; \
    cd /; rm -rf /tmp/cg

# ansible.windows (setup, win_updates, win_reboot, win_reg_stat, win_package, win_powershell): pinned release,
# sha256 verified. Needed to syntax-check the Windows playbooks offline.
ARG AW_VERSION=3.9.2
ARG AW_SHA256=d1452eb1fa6b55ec75a81be32daa08e9ab0d5086dc3ad5ec8687e3a80b366422
RUN set -eu; \
    mkdir /tmp/aw && cd /tmp/aw; \
    curl -fsSL -o aw.tar.gz "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/ansible-windows-${AW_VERSION}.tar.gz"; \
    echo "${AW_SHA256}  aw.tar.gz" | sha256sum -c -; \
    /opt/venv/bin/ansible-galaxy collection install --no-deps -p /opt/collections aw.tar.gz; \
    cd /; rm -rf /tmp/aw

# gitleaks: pinned release, sha256 verified against the release checksums file.
RUN set -eu; \
    f="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"; \
    mkdir /tmp/gl && cd /tmp/gl; \
    curl -fsSLO "$base/$f"; \
    curl -fsSLO "$base/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; \
    grep " $f\$" "gitleaks_${GITLEAKS_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "$f" gitleaks; \
    install -m 0755 gitleaks /usr/local/bin/gitleaks; \
    cd /; rm -rf /tmp/gl; \
    apt-get purge -y --auto-remove curl >/dev/null 2>&1 || true

ENV PATH=/opt/venv/bin:$PATH \
    ANSIBLE_COLLECTIONS_PATH=/opt/collections \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible \
    ANSIBLE_INVENTORY=/ci/inventory.ini \
    ANSIBLE_HOME=/tmp/ansible-home \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1

COPY . /ci/
RUN chmod +x /ci/run.sh
WORKDIR /repo
ENTRYPOINT ["/ci/run.sh"]
