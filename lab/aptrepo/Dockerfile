# Builds the fake apt repo (flat layout) with pw-demo 1.0 and 1.1 and serves it
# over plain HTTP. LAB ONLY: unsigned, targets use [trusted=yes].
FROM debian:13.7-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends dpkg-dev apt-utils \
 && rm -rf /var/lib/apt/lists/*
COPY build.sh /build.sh
RUN sh /build.sh

FROM nginx:1.31.2-alpine
COPY --from=build /repo /usr/share/nginx/html
