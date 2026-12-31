# A minimal server that boots systemd, for tests/e2e/container/run.sh
ARG BASE=debian:13
FROM ${BASE}
ENV container=docker
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        systemd systemd-sysv dbus ca-certificates curl gnupg iproute2 procps kmod cron sudo \
        openssh-server rsyslog logrotate tzdata sqlite3 python3 file \
    # Images for containers refuse to start services that a package installs
    && rm -f /usr/sbin/policy-rc.d /etc/apt/apt.conf.d/docker-* /etc/dpkg/dpkg.cfg.d/excludes \
    && systemctl mask systemd-udevd.service systemd-logind.service getty.target console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
