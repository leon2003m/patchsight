# PatchSight image. Build: docker build -t patchsight:dev .
# Needs no network beyond the base images: modules are vendored.
# trivy for CVE matching ([trivy] in the config): built from the pinned release tag (commit checked)
# with patched dependencies, because the upstream v0.76.2 binary ships vulnerable modules
# (x/crypto GO-2026-5932, otel sdk CVE-2026-128085, klauspost/compress) and an old Go stdlib.
# Drop the go get line once an upstream release includes these fixes. Needs network at build time only.
# Base images are pinned by digest (multi-arch index; the tag stays in the reference for reading).
# Bump tag and digest together, on purpose: docker buildx imagetools inspect <image>:<tag>.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS trivy
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_COMMIT=3f6334d223b52188324af3b9923b4249cd206652
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN set -eu; \
    git clone -q --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy.git /trivy; \
    test "$(git -C /trivy rev-parse HEAD)" = "${TRIVY_COMMIT}"; \
    cd /trivy; \
    go get golang.org/x/crypto@v0.60.0 \
        go.opentelemetry.io/otel/sdk@v1.47.0 github.com/klauspost/compress@v1.20.2 golang.org/x/net@v0.64.0; \
    go mod tidy; \
    mkdir -p /out; \
    go build -trimpath -ldflags="-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /out/trivy ./cmd/trivy

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor ./vendor
COPY changelog.go CHANGELOG.md ./
COPY cmd ./cmd
COPY internal ./internal
# VERSION (release or commit) is shown as app_version in the diagnostics log.
ARG VERSION=
RUN CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -ldflags="-s -w -X main.buildVersion=${VERSION}" -o /out/patchsight ./cmd/patchsight
# Directories the nonroot user owns (a fresh named volume inherits this).
# data/trivy-cache holds the Trivy DB, which is filled from outside (docs/REFERENCE.md, "CVE matching").
RUN mkdir -p /out/data/trivy-cache /out/run/pw && chown -R 65532:65532 /out/data /out/run/pw && chmod 750 /out/data /out/run/pw

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/patchsight /patchsight
COPY --from=trivy /out/trivy /usr/local/bin/trivy
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/run/pw /run/pw
USER 65532:65532
WORKDIR /data
ENTRYPOINT ["/patchsight"]
CMD ["-config", "/etc/patchsight/config.toml"]
