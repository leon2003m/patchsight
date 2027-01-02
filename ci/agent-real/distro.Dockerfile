# Test image of one distro for the install-distros job: the pinned base image plus what install.sh and the item
# scripts need, and systemd as init where the distro has it. Build: --build-arg BASE=<image@sha256:digest>.
ARG BASE
FROM ${BASE}
COPY prep-distro.sh /prep-distro.sh
RUN sh /prep-distro.sh && rm /prep-distro.sh
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
