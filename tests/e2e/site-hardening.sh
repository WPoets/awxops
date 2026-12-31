#!/usr/bin/env bash
# Checks read-only code, Redis isolation, outgoing connections and account rules on a real server.
# Run as root on a THROWAWAY server with awxops installed; it creates and deletes four sites.
#   tests/e2e/site-hardening.sh
set -u
site=hard-e2e.test other=soft-e2e.test
root=/var/www/$site/htdocs
login_pw=$(od -An -N12 -tx1 /dev/urandom | tr -d " \n")
fail=0 total=0
ok() { total=$((total + 1)); if "${@:2}" >/tmp/e2e.out 2>&1; then :; else echo "FAIL $1"; tail -8 /tmp/e2e.out; fail=$((fail + 1)); fi; }
no() { total=$((total + 1)); if "${@:2}" >/dev/null 2>&1; then echo "FAIL $1 (was possible)"; fail=$((fail + 1)); fi; }
has() { total=$((total + 1)); [[ $3 =~ $2 ]] || { echo "FAIL $1: got '${3:0:200}', expected $2"; fail=$((fail + 1)); }; }
wp() { awxops wp "$site" -- "$@" 2>/dev/null; }
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 -H "Host: $site" "$@"; }

# Awesome XP, which one part below needs, comes from GitHub with the default collection. GitHub answers
# 60 lookups an hour for each address, and CI machines share theirs. Asking for the rest is free.
collection=--collection=default
left=$(curl -s --max-time 20 https://api.github.com/rate_limit | python3 -c 'import json, sys; print(json.load(sys.stdin)["rate"]["remaining"])' 2>/dev/null)
if [[ ${left:-0} -lt 25 ]]; then
    collection=
    echo "SKIP the checks of plugins from GitHub: it answers only ${left:-0} more lookups from this address"
fi
for s in "$site $collection" $other; do
    # shellcheck disable=SC2086 # a site and its option
    awxops site create $s --wpfc --user=ops_e2e --email="ops@$site" --pass="$login_pw" >/tmp/site.log 2>&1 || { cat /tmp/site.log; exit 1; }
done
has "new sites share Redis" /run/redis/redis-server.sock "$(grep WP_REDIS_PATH $root/wp-config.php)"
awxops site update $site --redis-isolation=on >/dev/null || exit 1
awxops site update $other --readonly-code=off --egress-filter=off --require-2fa=off >/dev/null || exit 1
sleep 1

# A script in the web root runs as PHP-FPM does, once the allowlist lets visitors open it
awxops site update $site --php-allow-path=/probe-e2e.php >/dev/null || exit 1
probe=$root/probe-e2e.php
cat >"$probe" <<'P'
<?php
error_reporting(0);
$net = fn($h, $p) => ($s = fsockopen($h, $p, $n, $e, 2)) ? 'open' : 'closed';
$r = new Redis();
$redis = function ($sock) use ($r) { try { return $r->connect($sock) && $r->ping() ? 'open' : 'closed'; } catch (Throwable $e) { return 'closed'; } };
$w = fn($f) => file_put_contents(__DIR__ . "/$f", 'x') !== false ? (unlink(__DIR__ . "/$f") ? 'yes' : 'half') : 'no';
echo json_encode([
    'w_root' => $w('x.php'), 'w_plugin' => $w('wp-content/plugins/x.php'), 'w_core' => $w('wp-includes/x.php'), 'w_mu' => $w('wp-content/mu-plugins/x.php'),
    'w_config' => file_put_contents(__DIR__ . '/wp-config.php', 'x', FILE_APPEND) !== false ? 'yes' : 'no', 'chmod' => chmod(__DIR__ . '/wp-config.php', 0666) ? 'yes' : 'no',
    'w_upload' => $w('wp-content/uploads/x.txt'), 'w_cache' => $w('wp-content/cache/x.txt'), 'r_config' => is_readable(__DIR__ . '/wp-config.php') ? 'yes' : 'no',
    'metadata' => $net('169.254.169.254', 80), 'tools' => $net('127.0.0.1', 22), 'private' => $net('10.255.255.1', 80),
    'http' => $net('127.0.0.1', 80), 'db' => $net('127.0.0.1', 3306), 'wporg' => $net('api.wordpress.org', 443), 'dns' => gethostbyname('wordpress.org') !== 'wordpress.org' ? 'open' : 'closed',
    'own' => $redis('/run/awxops-redis/' . posix_getpwuid(posix_geteuid())['name'] . '/redis.sock'), 'shared' => $redis('/run/redis/redis-server.sock'),
    'etc' => is_readable('/etc/awxops/config.toml') ? 'yes' : 'no',
]);
P
chown --reference="$root/index.php" "$probe"; chmod 640 "$probe"
out=$(curl -s --max-time 60 -H "Host: $site" http://127.0.0.1/probe-e2e.php)
rm -f "$probe"
awxops site update $site --php-allow-path=none >/dev/null || exit 1
for k in w_root w_plugin w_core w_mu w_config chmod etc; do has "$k" "\"$k\":\"no\"" "$out"; done
for k in w_upload w_cache r_config; do has "$k" "\"$k\":\"yes\"" "$out"; done
for k in metadata tools private shared; do has "$k" "\"$k\":\"closed\"" "$out"; done
for k in http db wporg dns own; do has "$k" "\"$k\":\"open\"" "$out"; done
no "the other site's user can open this site's Redis" runuser -u awx_soft_e2e_test -- redis-cli -s /run/awxops-redis/$(stat -c %U $root/wp-content/uploads)/redis.sock ping
no "Nginx can read wp-config.php" runuser -u www-data -- cat $root/wp-config.php

# WordPress still works
has "home page" 200 "$(code http://127.0.0.1/)"
has "object cache" Connected "$(wp redis status)"
ok "cron" awxops cron run
ok "plugin install" awxops wp $site -- plugin install classic-editor --version=1.6.5 --activate
has "plugin owner" awc_ "$(stat -c %U $root/wp-content/plugins/classic-editor/classic-editor.php)"
ok "plugin update" awxops update $site --plugins --no-backup
no "plugin was not updated" test "$(wp plugin get classic-editor --field=version)" = 1.6.5
ok "media upload" awxops wp $site -- media import $root/wp-admin/images/w-logo-blue.png
has "upload owner" awx_ "$(stat -c %U "$(find $root/wp-content/uploads -name '*.png' | head -1)")"
ok "option change" awxops wp $site -- option update blogdescription hello
has "dashboard installs are off" 1 "$(wp eval 'echo defined("DISALLOW_FILE_MODS") && DISALLOW_FILE_MODS ? 1 : 0;')"
ok "purge queue" awxops clean --queue $site

if [[ -n $collection ]]; then
xp=$root/wp-content/plugins/awesome-xp
ok "Awesome XP matches its release" awxops secure --wp-audit $site
echo '// x' >>$xp/awesome-xp.php; echo '<?php' >$xp/core/x-e2e.php
audit=$(awxops --json secure --wp-audit $site)
has "changed release file" 'awesome-xp/awesome-xp.php \(changed\)' "$audit"
has "added file" 'x-e2e.php \(not part of the release\)' "$audit"
sed -i 's/^\( *\*\? *Version:\).*/\1 1.0.0/' $xp/awesome-xp.php
has "old version is reported" 'Awesome XP 1.0.0' "$(awxops secure --vuln-check $site)"
ok "GitHub update" awxops update $site --plugins --no-backup
no "GitHub plugin was not updated" grep -q 'Version: 1.0.0' $xp/awesome-xp.php
ok "clean after the update" awxops secure --wp-audit $site
fi

# PHP files that belong to nothing
ok "a new site has a clean audit" awxops secure --wp-audit $site
echo '<?php echo 1;' >$root/wp-e2e.php; mkdir -p $root/old; echo '<?php echo 1;' >$root/old/x.php
awxops secure --fix-perms $site >/dev/null
touch -d '2020-01-01' $root/wp-e2e.php $root/old/x.php
audit=$(awxops --json secure --wp-audit $site); has "exit code of the audit" 7 $?
has "old file in the root" 'wp-e2e.php \(new\)' "$audit"
has "old file in a folder" 'old/x.php \(new\)' "$audit"
rm -rf $root/wp-e2e.php $root/old/x.php
echo '<?php echo 2;' >$root/old/mine.php; awxops secure --fix-perms $site >/dev/null
awxops secure --wp-audit $site --accept-changes >/dev/null
ok "accepted file" awxops secure --wp-audit $site
echo '<?php echo 3;' >$root/old/mine.php
has "accepted file that changed" 'old/mine.php \(changed\)' "$(awxops --json secure --wp-audit $site)"
rm -rf $root/old

# Suspicious code in a plugin of ours, which has no checksums
mkdir $root/wp-content/plugins/e2e-own
own=$root/wp-content/plugins/e2e-own/e2e-own.php
printf '<?php\n/* Plugin Name: E2E Own */\n' >$own
awxops secure --fix-perms $site >/dev/null
ok "plugin of our own" awxops secure --wp-audit $site
echo 'eval(base64_decode("eA=="));' >>$own; touch -d '2020-01-01' $own
has "backdated code" 'recent_webshell_hits": \[[^]]*e2e-own.php' "$(awxops --json secure --wp-audit $site)"
has "it is reported again" 'recent_webshell_hits": \[[^]]*e2e-own.php' "$(awxops --json secure --wp-audit $site)"
awxops secure --wp-audit $site --accept-changes >/dev/null
ok "accepted code, full scan" awxops secure --wp-audit $site --full
echo '<?php eval($_POST["x"]);' >/var/www/$site/tmp/phpE2E; touch -d '2020-01-01' /var/www/$site/tmp/phpE2E
ok "tmp is not part of the nightly audit" awxops secure --wp-audit $site
has "tmp is part of the full scan" 'tmp/phpE2E' "$(awxops --json secure --wp-audit $site --full)"
awxops secure --scan-folder /var/www/$site/htdocs >/dev/null; has "exit code of the folder scan" 7 $?
rm -rf $root/wp-content/plugins/e2e-own /var/www/$site/tmp/phpE2E

# Accounts
json=http://127.0.0.1/wp-json/wp/v2
has "users endpoint" 404 "$(code $json/users)"
# The theme of the default collection answers 403 itself
has "author redirect" "403|404" "$(code "http://127.0.0.1/?author=1")"
has "author page" 200 "$(code http://127.0.0.1/author/ops_e2e/)"
wp option update siteurl http://$site >/dev/null
login() { # login <domain>: prints the dashboard's status and location
    local jar; jar=$(mktemp)
    curl -s -o /dev/null -c "$jar" -H "Host: $1" -d "log=ops_e2e&pwd=$login_pw" http://127.0.0.1/wp-login.php
    sed -i "s/127.0.0.1/$1/" "$jar"
    curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -b "$jar" --resolve "$1:80:127.0.0.1" "http://$1/wp-admin/plugins.php"
    rm -f "$jar"
}
has "administrator without 2FA" "302 .*profile.php" "$(login $site)"
has "2FA not required" 200 "$(login $other)"
# Application passwords need HTTPS, except on a local site
wp config set WP_ENVIRONMENT_TYPE local >/dev/null
app=$(wp user application-password create ops_e2e mcp --porcelain)
has "application password" 200 "$(code -u "ops_e2e:$app" "$json/users?context=edit")"
has "batch for a logged-in user" 207 "$(code -u "ops_e2e:$app" -X POST -H 'Content-Type: application/json' -d '{"requests":[{"method":"POST","path":"/wp/v2/tags","body":{"name":"e2e"}}]}' http://127.0.0.1/wp-json/batch/v1)"
awxops site update $site --app-passwords=editor >/dev/null
has "application password of another role" "401|404" "$(code -u "ops_e2e:$app" "$json/users/me")"
wp user create second second@$site --role=administrator >/dev/null
has "new administrator is reported" '"event":"created","user":"second"' "$(cat /var/www/$site/tmp/admin-events.log 2>/dev/null; sqlite3 /var/lib/awxops/awxops.db 'select message from alerts_log' 2>/dev/null | sed 's/.*second.*created.*/"event":"created","user":"second"/')"

# A site user that tries to become root
runuser -u "$(stat -c %U /var/www/$site/tmp)" -- sudo -S true </dev/null >/dev/null 2>&1
sleep 2; systemctl restart awxops-monitor; sleep 25
has "attempt to become root is reported" "critical.*$site .*was refused" "$(tail -20 /var/log/awxops/monitor.log)"

# Turning it off gives the code back
awxops site update $site --readonly-code=off --redis-isolation=off --require-2fa=off --hide-users=off --app-passwords=on --admin-alerts=off --lock-batch-api=off >/dev/null || fail=$((fail + 1))
has "code owner" awx_ "$(stat -c %U $root/wp-config.php)"
no "DISALLOW_FILE_MODS stays" grep -q DISALLOW_FILE_MODS $root/wp-config.php
no "mu-plugin stays" test -e $root/wp-content/mu-plugins/awxops-security.php
has "home page afterwards" 200 "$(code http://127.0.0.1/)"
has "shared object cache" Connected "$(wp redis status)"

# Clones get their own Redis and code user. With 1 GB of RAM there is room for two sites with their own user
ok "delete $other" awxops site delete $other --no-prompt
awxops site update $site --readonly-code=on --redis-isolation=on >/dev/null
ok "clone" awxops site clone $site clone-e2e.test
has "clone uses its own Redis" awx_clone "$(grep WP_REDIS_PATH /var/www/clone-e2e.test/htdocs/wp-config.php)"
has "clone answers" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: clone-e2e.test' http://127.0.0.1/)"

ok "delete the clone" awxops site delete clone-e2e.test --no-prompt

# Hardening an older site that shares its Linux user
awxops site create shared-e2e.test --wp --pool=shared --user=ops_e2e --email=ops@shared-e2e.test --pass="$login_pw" >/dev/null || fail=$((fail + 1))
awxops site update shared-e2e.test --waf=log --php-allowlist=log --require-2fa=off --hide-users=off >/dev/null
sroot=/var/www/shared-e2e.test/htdocs
has "shared sites are named" 'pool=isolated' "$(awxops secure --harden shared-e2e.test --waf=log 2>&1)"
has "trial only logs" 'waf=log' "$(awxops site info shared-e2e.test)"
ok "own user" awxops site update shared-e2e.test --pool=isolated
has "files have the new user" awx_shared_e2e "$(stat -c %U $sroot/wp-config.php)"
has "PHP runs as the new user" 'user = awx_shared_e2e' "$(cat /etc/php/*/fpm/pool.d/shared_e2e_test.conf)"
has "site answers with its own user" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: shared-e2e.test' "http://127.0.0.1/?x=1")"
ok "harden" awxops secure --harden shared-e2e.test
has "code is read-only" awc_shared_e2e "$(stat -c %U $sroot/wp-config.php)"
info=$(awxops site info shared-e2e.test)
for s in waf=block php-allowlist=block readonly-code=on egress-filter=on require-2fa=on; do has "$s" "$s" "$info"; done
has "hardened site answers" 200 "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: shared-e2e.test' "http://127.0.0.1/?x=2")"
has "second run changes nothing" 'nothing to change' "$(awxops secure --harden shared-e2e.test)"

for s in shared-e2e.test $site; do ok "delete $s" awxops site delete $s --no-prompt; done
no "users are left behind" sh -c 'getent passwd | grep -q "aw[xc]_.*e2e"'
no "Redis is left behind" sh -c 'systemctl list-units --all "awxops-redis@*e2e*" --no-legend | grep -q active.*running'
echo "$((total - fail)) of $total checks passed"
[[ $fail == 0 ]]
