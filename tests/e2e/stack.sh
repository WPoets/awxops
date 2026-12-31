#!/usr/bin/env bash
# Checks what `stack install` and `site create --wpfc` promise: services, page cache, object cache,
# headers, blocked files, purges that stay within one site, and memory use at rest.
# Run as root on a THROWAWAY server with the stack installed; it creates and deletes two sites.
#   tests/e2e/stack.sh [--keep-sites | --delete-sites]
set -u
a=cache-a.test b=cache-b.test
fail=0 total=0
is() { # is <name> <expected regex> <got>
    total=$((total + 1))
    [[ $3 =~ ^($2)$ ]] || { echo "FAIL $1: got '${3:0:200}', expected $2"; fail=$((fail + 1)); }
}
ok() { total=$((total + 1)); if "${@:2}" >/tmp/e2e.out 2>&1; then :; else echo "FAIL $1"; tail -5 /tmp/e2e.out; fail=$((fail + 1)); fi; }
get() { curl -s -o /dev/null -D - --max-time 30 -H "Host: $1" "http://127.0.0.1$2" | tr -d '\r'; }
header() { get "$1" "$2" | grep -i "^$3:" | cut -d' ' -f2-; }
status() { get "$1" "$2" | head -1 | cut -d' ' -f2; }
cache() { header "$1" "$2" X-Cache-Status; }

if [[ ${1:-} == --delete-sites ]]; then
    for s in $a $b; do awxops site delete $s --no-prompt || exit 1; done
    exit
fi

for unit in nginx mariadb redis-server fail2ban awxops-monitor "$(cd /etc/php && ls -d 8.* | tail -1 | sed 's/.*/php&-fpm/')"; do
    ok "$unit runs" systemctl is-active "$unit"
done
for timer in awxops-daily awxops-wpcron awxops-ssl-renew; do ok "$timer is scheduled" systemctl is-active $timer.timer; done
is "RAM of the profile" '.*9[0-9][0-9].*' "$(awk '/MemTotal/ {print $2/1024}' /proc/meminfo)"

for s in $a $b; do
    awxops site create $s --wpfc --user=ops_e2e --email="ops@$s" >/tmp/$s.log 2>&1 || { cat /tmp/$s.log; exit 1; }
done
root=/var/www/$a/htdocs

# The first visit may already have been made by awxops itself
awxops clean --fastcgi >/dev/null; sleep 1
for s in $a $b; do
    is "$s first visit" MISS "$(cache $s /)"
    is "$s second visit" HIT "$(cache $s /)"
done
is "tracking parameters use the same page" HIT "$(cache $a '/?utm_source=x&fbclid=y')"
is "other parameters don't" 'MISS|BYPASS' "$(cache $a '/?s=x')"

is "Redis socket" PONG "$(redis-cli -s /run/redis/redis-server.sock ping)"
total=$((total + 1)); awxops wp $a -- redis status 2>/dev/null | grep -q Connected || { echo "FAIL object cache is not connected"; fail=$((fail + 1)); }

static=/wp-includes/js/jquery/jquery.min.js
for page in / $static; do
    is "X-Content-Type-Options on $page" nosniff "$(header $a $page X-Content-Type-Options)"
    is "X-Frame-Options on $page" SAMEORIGIN "$(header $a $page X-Frame-Options)"
    is "Referrer-Policy on $page" '.+' "$(header $a $page Referrer-Policy)"
done
is "one Cache-Control on a static file" 1 "$(get $a $static | grep -ci '^cache-control:')"

echo '<?php echo 1;' >$root/wp-content/uploads/x.php
for p in /wp-config.php /wp-content/uploads/x.php /.env /.git/config; do is "$p" 403 "$(status $a $p)"; done
rm $root/wp-content/uploads/x.php

# An edited post is fresh, and so is its site's home page; the other site's pages stay cached.
# The home page doesn't have to show the post: that depends on the theme.
page=$(awxops wp $a -- post url 1 2>/dev/null | tail -1); page=/${page#*://*/}
for p in / "$page"; do get $a "$p" >/dev/null; is "$p is cached before the edit" HIT "$(cache $a "$p")"; done
get $b / >/dev/null
awxops wp $a -- post update 1 --post_title="Edited in E2E" >/tmp/e2e.out 2>&1 || cat /tmp/e2e.out
sleep 5
is "the home page was purged" MISS "$(cache $a /)"
fresh=no; [[ $(curl -s -H "Host: $a" "http://127.0.0.1$page") == *"Edited in E2E"* ]] && fresh=yes
is "the edited post on $page is fresh" yes $fresh
[[ $fresh == yes ]] || journalctl -u "awxops-purge@$a.path" -u "awxops-purge@$a.service" -n 20 --no-pager
is "the other site stays cached" HIT "$(cache $b /)"

# Memory at rest, without the page cache: PHP workers have gone after 10 seconds
sleep 45
used=$(awk '$1 ~ /^(anon|shmem|slab_unreclaimable|kernel_stack|pagetables|percpu)$/ { sum += $2 } END { print int(sum / 1048576) }' /sys/fs/cgroup/memory.stat)
echo "Memory at rest: $used MB"
total=$((total + 1)); [[ $used -gt 0 && $used -lt 400 ]] || { echo "FAIL memory at rest: $used MB, limit 400"; ps -eo rss,args --sort=-rss | head -20; fail=$((fail + 1)); }

if [[ ${1:-} != --keep-sites ]]; then
    for s in $a $b; do ok "delete $s" awxops site delete $s --no-prompt; done
fi
echo "$((total - fail)) of $total checks passed"
[[ $fail == 0 ]]
