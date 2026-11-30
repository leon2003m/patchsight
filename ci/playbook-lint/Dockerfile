# Containerised CI gate for lab/playbooks. Build needs network; the checks run with --network none.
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
    ANSIBLE_LOCAL_TEMP=/tmp/ansible \
    ANSIBLE_INVENTORY=/ci/inventory.ini \
    ANSIBLE_HOME=/tmp/ansible-home \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1

COPY . /ci/
RUN chmod +x /ci/run.sh
WORKDIR /repo
ENTRYPOINT ["/ci/run.sh"]
