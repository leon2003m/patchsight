#!/bin/sh
# Runs a shell command inside the digest-pinned Go image on the CI runner (repo in src/).
#   GO_IMAGE=... sh src/ci/go-docker.sh 'make vet'
# Extra docker arguments go in DOCKER_ARGS (for example -e CGO_ENABLED=1).
set -eu

goversion=$(awk '/^go [0-9]/ {print $2; exit}' src/go.mod)
echo "Go version from go.mod: $goversion"
# The image is pinned by digest. Bump GO_IMAGE together with the go line of go.mod.
case "$GO_IMAGE" in
"golang:${goversion}@sha256:"*) ;;
*) echo "GO_IMAGE $GO_IMAGE does not match go $goversion in go.mod" >&2; exit 1 ;;
esac
cache=${RUNNER_TEMP:-/tmp}/pw-go-cache
mkdir -p "$cache/build" "$cache/mod"
# DOCKER_ARGS is split on purpose.
# shellcheck disable=SC2086
exec docker run --rm -v "$PWD/src:/src" -w /src \
	-v "$cache/build:/root/.cache/go-build" -v "$cache/mod:/go/pkg/mod" \
	-e GOFLAGS=-mod=vendor ${DOCKER_ARGS:-} \
	"$GO_IMAGE" \
	sh -c 'git config --global --add safe.directory /src && '"$1"
