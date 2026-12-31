#!/usr/bin/env bash
# Checks the two sites that `stack.sh --keep-sites` left behind, after the server was upgraded.
set -u
fail=0
bad() { echo "FAIL $1"; fail=1; }
for unit in nginx mariadb redis-server fail2ban awxops-monitor; do systemctl is-active -q $unit || bad "$unit is not running"; done
awxops clean --fastcgi >/dev/null; sleep 1
for s in cache-a.test cache-b.test; do
    for want in MISS HIT; do
        got=$(curl -s -o /dev/null -D - --max-time 30 -H "Host: $s" http://127.0.0.1/ | tr -d '\r')
        [[ $got == *"X-Cache-Status: $want"* ]] || bad "$s is not a $want: $got"
        [[ $got == *"X-Content-Type-Options: nosniff"* ]] || bad "$s has no security headers"
    done
    awxops wp $s -- redis status 2>/dev/null | grep -q Connected || bad "$s has no object cache"
done
[[ $fail == 0 ]] && echo "Both sites work after the upgrade"
