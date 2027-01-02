# Rebuild of wollomatic/socket-proxy 1.14.0 (the Docker socket proxy that playbooks/agent-install.yml runs on Docker
# hosts) with a fixed Go toolchain.
#
# Why: the upstream 1.14.0 image is built with Go 1.27.4. Its stdlib has 6 fixable CVEs (fixed in Go 1.27.5):
# CVE-2026-97044, -97047, -97048, -97049, -97050, -97053. This file builds the same upstream source with Go 1.27.5.
# Drop this rebuild (and go back to the upstream image in pw_docker_proxy_image) when an upstream release is built
# with a Go version that has these fixes.
#
# Source: the upstream tag 1.14.0 = commit 09e1d8513bb02cb7ba62128199512e8a0bfad43a. The archive of that commit is
# pinned by SHA256 (GitHub commit archive; its tree is the same as the tag archive).
# The module has no dependencies, so the build downloads nothing else. GOTOOLCHAIN=local stops a toolchain switch.
# Final stage: the same as the upstream image (scratch, uid 65534, /socket-proxy as entrypoint, /healthcheck), so
# lab/agent/pw-docker-proxy.service works without a change. One difference: no VOLUME /var/run/docker.sock. buildah
# (the CI builder) writes a VOLUME path into the layer as a directory, and then the bind mount of the socket file fails
# ("not a directory"). The unit always mounts the socket, so the VOLUME line has no function.
#
# Registry-gated environments pass --build-arg GO_BASE=<mirror>/library/golang@sha256:... (same as deploy/Dockerfile).
# The base is an amd64 digest of golang 1.27.5-alpine: some registries refuse the multi-arch index digest.
ARG GO_BASE=docker.io/library/golang@sha256:8880bf9b77fb0f31eaf36b526f5a11eeaa808318e3d54468af6ec8771f2229fb
FROM ${GO_BASE} AS build
ARG SP_VERSION=1.14.0
ARG SP_COMMIT=09e1d8513bb02cb7ba62128199512e8a0bfad43a
ARG SP_SRC_SHA256=ba71a2125fc3f353ed9dc6b734ee00284723ba8306c14dcb421f1a43f7898ae0
RUN set -eu; f=/tmp/socket-proxy-src.tar.gz; \
    wget -q -O "$f" "https://github.com/wollomatic/socket-proxy/archive/${SP_COMMIT}.tar.gz"; \
    echo "${SP_SRC_SHA256}  $f" | sha256sum -c -; \
    mkdir -p /src && tar -xzf "$f" -C /src --strip-components=1 && rm "$f"
WORKDIR /src
# Same flags as the upstream Dockerfile, plus GOTOOLCHAIN=local.
RUN set -eu; \
    export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64; \
    go version | grep -q ' go1\.27\.5 ' || { go version; echo "need Go 1.27.5" >&2; exit 1; }; \
    mkdir -p /out; \
    go build -tags=netgo -gcflags=all=-d=checkptr -ldflags="-w -s -X 'main.version=${SP_VERSION}'" -trimpath \
        -o /out/ ./cmd/socket-proxy ./cmd/healthcheck

FROM scratch
LABEL org.opencontainers.image.title="socket-proxy (wollomatic/socket-proxy 1.14.0, rebuilt with Go 1.27.5)" \
      org.opencontainers.image.description="A lightweight Unix socket proxy with configurable access controls" \
      org.opencontainers.image.url="https://github.com/wollomatic/socket-proxy" \
      org.opencontainers.image.source="https://github.com/wollomatic/socket-proxy" \
      org.opencontainers.image.version="1.14.0-go1.27.5" \
      org.opencontainers.image.revision="09e1d8513bb02cb7ba62128199512e8a0bfad43a" \
      org.opencontainers.image.licenses="MIT AND Apache-2.0"
USER 65534:65534
EXPOSE 2375
ENTRYPOINT ["/socket-proxy"]
COPY --from=build /out/healthcheck /out/socket-proxy /
