# Ansible runner for the distro integration test (make playbook-distro-test).
# Build: docker build -f ci/playbook-distro/Dockerfile ci/playbook-lint   (the context holds requirements.txt)
# Same base and same hash-pinned ansible-core as the lint image, plus the docker CLI and the
# community.docker connection plugin. It reaches the test containers through the docker socket.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv ca-certificates curl docker-cli \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && rm /tmp/requirements.txt

ARG CG_VERSION=14.1.0
ARG CG_SHA256=66ff821506a82ba6eb658245fa66be3fa38f38b033980df9d545e435344a6f75
ARG CD_VERSION=5.4.1
ARG CD_SHA256=3e12510403160aaac50b3b11c99aca73c99b28bc4d34995fedcdb2494cde0a5f
RUN set -eu; \
    base="https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts"; \
    mkdir /tmp/col && cd /tmp/col; \
    curl -fsSL -o cg.tar.gz "$base/community-general-${CG_VERSION}.tar.gz"; \
    echo "${CG_SHA256}  cg.tar.gz" | sha256sum -c -; \
    curl -fsSL -o cd.tar.gz "$base/community-docker-${CD_VERSION}.tar.gz"; \
    echo "${CD_SHA256}  cd.tar.gz" | sha256sum -c -; \
    /opt/venv/bin/ansible-galaxy collection install --no-deps -p /opt/collections cg.tar.gz cd.tar.gz; \
    cd /; rm -rf /tmp/col; \
    apt-get purge -y --auto-remove curl >/dev/null 2>&1 || true

ENV PATH=/opt/venv/bin:$PATH \
    ANSIBLE_COLLECTIONS_PATH=/opt/collections \
    ANSIBLE_LOCAL_TEMP=/tmp/ansible \
    ANSIBLE_HOME=/tmp/ansible-home \
    ANSIBLE_REMOTE_TMP=/tmp/.ansible-tmp \
    ANSIBLE_NOCOLOR=1 \
    ANSIBLE_DEPRECATION_WARNINGS=false \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1
WORKDIR /repo
