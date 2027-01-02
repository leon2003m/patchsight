# Production image. The Dockerfile in the repo root stays the local development build. PatchSight itself builds
# vendored. The only downloads are the trivy source archive (pinned by SHA256) and its Go modules (sumdb-checked);
# the aquasec/trivy image carries git CVEs that a registry's High gate may block. Registry-gated environments pass --build-arg GO_BASE=<mirror>/library/golang@sha256:...
# Final stage: scratch, nonroot uid 65532.
#
# The base is an amd64 digest: some registries refuse the multi-arch index digest as "without vulnerability scanning".
ARG GO_BASE=docker.io/library/golang@sha256:8880bf9b77fb0f31eaf36b526f5a11eeaa808318e3d54468af6ec8771f2229fb
FROM ${GO_BASE} AS build
# golang 1.27.5-alpine: the Debian golang images never pass the High gate (unfixed openssh/git/krb5 CVEs).
WORKDIR /src
COPY . .
# .git is not in the build context, so the CI passes the commit as VERSION (shown as app_version in the diag log).
ARG VERSION=
RUN CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /out/patchsight ./cmd/patchsight
# scratch has no mkdir: the empty mount points are prepared here. Compose mounts volumes over them.
RUN mkdir -p /out/data/trivy-cache /out/run/pw /out/tmp \
    && chown -R 65532:65532 /out/data /out/run \
    && chmod 750 /out/data /out/data/trivy-cache /out/run/pw \
    && chmod 1777 /out/tmp

# Trivy CLI, built from the pinned v0.76.2 source archive (SHA256 checked) with patched modules, because the upstream
# release binary ships an old Go stdlib and vulnerable modules that the registry's High gate blocks (x/crypto
# GO-2026-5932, otel sdk CVE-2026-128085, klauspost/compress GO-2026-6865, x/net CVE-2026-97044/-97047). Fetches modules from the Go proxy
# (checked against sum.golang.org). Drop the go get line once an upstream release carries these fixes.
# PatchSight runs trivy offline against the DB in /data/trivy-cache.
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SRC_SHA256=ea2670e94696508b12687e1f8ac35a6fe529893e351b7e38362c4a385ff2db9a
RUN set -eu; f="trivy-src-${TRIVY_VERSION}.tar.gz"; \
    wget -q -O "/tmp/$f" "https://github.com/aquasecurity/trivy/archive/refs/tags/v${TRIVY_VERSION}.tar.gz"; \
    echo "${TRIVY_SRC_SHA256}  /tmp/$f" | sha256sum -c -; \
    mkdir -p /tmp/trivy && tar -xzf "/tmp/$f" -C /tmp/trivy --strip-components=1 && rm "/tmp/$f"; \
    cd /tmp/trivy; \
    export GOTOOLCHAIN=local GOFLAGS=-mod=mod CGO_ENABLED=0; \
    go get golang.org/x/crypto@v0.60.0 \
        go.opentelemetry.io/otel/sdk@v1.47.0 github.com/klauspost/compress@v1.20.2 \
        golang.org/x/net@v0.64.0; \
    go build -trimpath -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /out/trivy ./cmd/trivy; \
    cd /; rm -rf /tmp/trivy "$(go env GOMODCACHE)" "$(go env GOCACHE)"

FROM scratch
COPY --from=build --chown=0:0 /out/patchsight /patchsight
COPY --from=build /out/data /data
COPY --from=build /out/run /run
COPY --from=build /out/tmp /tmp
# System roots for outbound https (scratch has none). Compose adds the operator CA through SSL_CERT_DIR.
COPY --from=build --chown=0:0 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=0:0 /out/trivy /usr/local/bin/trivy
USER 65532:65532
WORKDIR /data
ENV PATH=/usr/local/bin
ENTRYPOINT ["/patchsight"]
CMD ["-config", "/etc/patchsight/config.toml"]
