#!/usr/bin/env bash
# Makes this container look like a server with 1 GB of memory. Run it again after a restart.
set -euo pipefail
awk '/^MemTotal:/ { $2 = 1000000 } /^MemFree:/ { $2 = 300000 } /^MemAvailable:/ { $2 = 700000 }
     /^Swap/ { $2 = 0 } { printf "%-16s%8s %s\n", $1, $2, $3 }' /proc/meminfo >/run/e2e-meminfo
mount --bind /run/e2e-meminfo /proc/meminfo
# The swap files of the machine that runs the container aren't ours
head -1 /proc/swaps >/run/e2e-swaps
mount --bind /run/e2e-swaps /proc/swaps
# Neither is a ZRAM device, and its kernel module can't be loaded from in here
[ ! -e /sys/block/zram0 ] || mount -t tmpfs none /sys/block
