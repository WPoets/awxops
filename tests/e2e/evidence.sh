#!/usr/bin/env bash
# Checks that `secure --collect-evidence` saves what an intruder left, no secrets, and changes nothing.
# Run as root on a THROWAWAY server with the stack installed; it creates and deletes a site.
#   tests/e2e/evidence.sh
set -u
site=evidence-e2e.test root=/var/www/$site/htdocs
dir=$(mktemp -d /root/evidence.XXXX) out=$dir/unpacked
fail=0 total=0
ok() { total=$((total + 1)); if "${@:2}" >/tmp/e2e.out 2>&1; then :; else echo "FAIL $1"; tail -5 /tmp/e2e.out; fail=$((fail + 1)); fi; }
no() { total=$((total + 1)); if "${@:2}" >/tmp/e2e.out 2>&1; then echo "FAIL $1"; tail -5 /tmp/e2e.out; fail=$((fail + 1)); fi; }
# Everything the command could have changed: content, dates and rights
state() {
    find /etc /var/lib/awxops /var/log/awxops "/var/www/$site" /usr/local -printf '%p %s %m %U:%G %T@ %C@\n' 2>/dev/null |
        grep -v "monitor\|/awxops.db-\|/logs/\|/tmp/purge" | sort
}
awxops site create $site --wp --user=ops_e2e --email=ops@$site >/tmp/$site.log 2>&1 || { cat /tmp/$site.log; exit 1; }
user=$(stat -c %U /var/www/$site/tmp)
awxops secure --wp-audit $site >/dev/null

# What an intruder leaves behind
echo '<?php eval($_POST["x"]);' >$root/wp-content/evil.php; chown "$user:$user" $root/wp-content/evil.php
touch -d 2020-01-01 $root/wp-content/evil.php
awxops wp $site -- user create intruder i@evil.test --role=administrator --porcelain >/dev/null 2>&1
echo '* * * * * root /tmp/backdoor' >/etc/cron.d/evidence-e2e
printf -- '-----BEGIN %s-----\nnot-for-the-archive\n' 'OPENSSH PRIVATE KEY' >/etc/cron.d/evidence-key
ln -s /etc/shadow /var/www/$site/logs/evil.log
printf '%s\n' first | gzip >/var/www/$site/logs/access.log.3.gz
# Not a copy of `sleep`: on Ubuntu 26.04 that is one program with many names
mkfifo /tmp/backdoor.pipe; cp /bin/bash /tmp/backdoor; /tmp/backdoor -c 'read -r -t 600 <>/tmp/backdoor.pipe' & sleep 1; rm -f /tmp/backdoor
curl -s -o /dev/null -H "Host: $site" "http://127.0.0.1/evidence-marker"
systemctl stop awxops-monitor awxops-wpcron.timer; sleep 6

state >$dir/before
ok "collect" awxops secure --collect-evidence $site --output $dir/evidence.tar.gz
tee $dir/printed </tmp/e2e.out
state >$dir/after
ok "nothing else changed" diff $dir/before $dir/after
ok "only root can read it" test "$(stat -c '%a %U' $dir/evidence.tar.gz)" = "600 root"
ok "its hash is printed" grep -q "$(sha256sum $dir/evidence.tar.gz | cut -c1-64)" $dir/printed
mkdir $out; tar -xzf $dir/evidence.tar.gz -C $out

ok "the deleted program that runs" grep -q '"program":"/tmp/backdoor (deleted)"' $out/volatile/processes.jsonl
ok "connections" grep -q nginx $out/volatile/connections.txt
ok "the scheduled job" grep -q backdoor $out/persistence/files/etc/cron.d/evidence-e2e
ok "the back-dated file, with its hash" grep -q "evil.php.*$(sha256sum $root/wp-content/evil.php | cut -c1-64)" $out/changed/$site.jsonl
ok "the audit finds it" grep -q 'wp-content/evil.php' $out/audit/$site.json
ok "the new administrator" grep -q intruder $out/audit/$site-administrators.tsv
ok "the visit" grep -q evidence-marker $out/logs/var/www/$site/logs/access.log
ok "a compressed log" zgrep -q first $out/logs/var/www/$site/logs/access.log.3.gz
ok "the log of awxops" test -s $out/logs/var/log/awxops/awxops.log
no "no password hashes" grep -rqF "$(sed -n 2p /etc/shadow)" $out
no "no private key" grep -rq not-for-the-archive $out
secrets=$(find /etc/awxops/secrets -type f -size +8c 2>/dev/null)
for f in $secrets; do no "no secret from $f" grep -rqF -f <(grep -o '[^= ]\{12,\}' "$f") $out; done
ok "every file matches the manifest" python3 - $out <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
manifest = json.loads((root / "manifest.json").read_text())
listed = {f["name"]: f["sha256"] for f in manifest["files"]}
found = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in root.rglob("*") if p.is_file() and p.name != "manifest.json"}
assert listed == found, set(listed.items()) ^ set(found.items())
problems = {p["source"] for p in manifest["problems"]}
assert "/etc/cron.d/evidence-key" in problems, problems
print(json.dumps(manifest["problems"], indent=1))
PY
cat /tmp/e2e.out

no "an existing file is kept" awxops secure --collect-evidence --output $dir/evidence.tar.gz
no "not below the sites" awxops secure --collect-evidence --output $root/evidence.tar.gz
no "unknown site" awxops secure --collect-evidence nope.test --output $dir/nope.tar.gz
no "and no file for it" test -e $dir/nope.tar.gz
head -c 8M /dev/urandom | base64 >/var/www/$site/logs/big.log
ok "with a limit" awxops --json secure --collect-evidence $site --max-size=4M --output $dir/small.tar.gz
cp /tmp/e2e.out $dir/printed
ok "that is kept" test "$(stat -c %s $dir/small.tar.gz)" -lt 6000000
ok "and mentioned" grep -q 'big.log' $dir/printed

systemctl start awxops-monitor awxops-wpcron.timer
pkill -f '^/tmp/backdoor'
rm -rf "$dir" /tmp/backdoor.pipe /etc/cron.d/evidence-e2e /etc/cron.d/evidence-key
ok "delete" awxops site delete $site --no-prompt
echo "$((total - fail)) of $total checks passed"
[[ $fail == 0 ]]
