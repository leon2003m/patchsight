#!/bin/sh
# Bring up every compose stack under /opt/docker (idempotent).
set -eu
for f in /opt/docker/*/compose.yaml; do
  d=$(dirname "$f")
  (cd "$d" && docker compose up -d)
done
