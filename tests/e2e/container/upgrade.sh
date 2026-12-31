#!/usr/bin/env bash
# Upgrades a Debian 12 server with two sites to Debian 13, as docs/02-ARCHITECTURE.md §5 describes.
#   tests/e2e/container/upgrade.sh <awxops binary>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
name=awxops-e2e-debian-12
srv() { docker exec -e LC_ALL=C.UTF-8 -e DEBIAN_FRONTEND=noninteractive "$name" "$@"; }

"$here/run.sh" debian:12 "${1:?usage: $0 <awxops binary>}" "stack.sh --keep-sites"
srv bash -c 'grep -rl bookworm /etc/apt/sources.list* | xargs sed -i s/bookworm/trixie/g; rm -f /usr/sbin/policy-rc.d
    apt-get update -q && apt-get -yq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold full-upgrade'
docker restart -t 60 "$name" >/dev/null
for _ in $(seq 60); do
    [[ $(srv systemctl is-system-running 2>/dev/null || true) =~ running|degraded ]] && break
    sleep 1
done
srv grep VERSION_ID=.13 /etc/os-release
srv bash /root/e2e/container/small-server.sh
srv awxops maintenance --sync-repos --yes
srv awxops sync
srv awxops stack tune --profile=auto --apply
srv bash /root/e2e/after-upgrade.sh
