ARG IMAGE=debian:12
FROM ${IMAGE}
USER root
ENV container=docker
RUN set -eu; \
    if command -v apt-get >/dev/null; then \
        export DEBIAN_FRONTEND=noninteractive; \
        apt-get -o APT::Update::Error-Mode=any update; \
        apt-get install -y --no-install-recommends systemd systemd-sysv dbus curl ca-certificates procps; \
    else \
        dnf -y install --allowerasing systemd curl ca-certificates procps-ng gawk; \
    fi; \
    test -x /lib/systemd/systemd
# Keep background package managers out of scve's transactions.
RUN systemctl --root=/ mask apt-daily.timer apt-daily-upgrade.timer \
    unattended-upgrades.service dnf-automatic.timer dnf-makecache.timer
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/lib/systemd/systemd"]
