#!/usr/bin/env bash
# Checks that ways back into the server are found, and that awxops and packages raise no alarm.
# Run as root on a THROWAWAY server with the stack installed; it creates and deletes a site.
#   tests/e2e/host-audit.sh
set -u
site=host-e2e.test
fail=0 total=0
ok() { total=$((total + 1)); if "${@:2}" >/tmp/e2e.out 2>&1; then :; else echo "FAIL $1"; cat /tmp/e2e.out; fail=$((fail + 1)); fi; }
found() { # found <name> <regex>: the audit reports it, and is content again without it
    local got; got=$(awxops secure --host-audit); local code=$?
    total=$((total + 1))
    [[ $code == 7 && $got =~ $2 ]] || { echo "FAIL $1 (exit $code): $got"; fail=$((fail + 1)); }
}
rm -f /var/lib/awxops/baseline/_host.json
ok "first audit accepts" awxops secure --host-audit
ok "nothing changed" awxops secure --host-audit

# awxops's own changes: users, units, SSH settings
awxops site create $site --wp --user=ops_e2e --email=ops@$site >/tmp/$site.log 2>&1 || { cat /tmp/$site.log; exit 1; }
ok "after site create" awxops secure --host-audit
awxops site update $site --redis-isolation=on >/dev/null
ok "after an own Redis" awxops secure --host-audit
# As before the first login after a restart, on systems where systemd starts SSH on demand
systemctl is-active -q ssh.socket && { systemctl stop ssh.service; rm -rf /run/sshd; }
ok "SSH hardening" awxops secure --ssh --allowpassword
ok "after SSH hardening" awxops secure --host-audit
apt-get install -y -q anacron >/dev/null 2>&1
ok "after installing a package with jobs and services" awxops secure --host-audit

user=$(stat -c %U /var/www/$site/tmp)
home=$(getent passwd "$user" | cut -d: -f6)
mkdir -p "$home/.ssh"; ssh-keygen -q -t ed25519 -N '' -f /tmp/e2e-key <<<y >/dev/null
print=$(ssh-keygen -lf /tmp/e2e-key.pub | cut -d' ' -f2)
cp /tmp/e2e-key.pub "$home/.ssh/authorized_keys"
found "SSH key of a site user" "SSH key for $user: ssh-ed25519 ${print//+/\\+}"
ln -sf /etc/shadow "$home/.ssh/authorized_keys"
ok "a link to another file shows nothing" awxops secure --host-audit
rm -rf "$home/.ssh"

echo '* * * * * root true' >/etc/cron.d/e2e; found "cron job" '/etc/cron.d/e2e \(new\)'; rm /etc/cron.d/e2e
echo '#' >>/etc/cron.daily/dpkg; found "changed job of a package" '/etc/cron.daily/dpkg \(changed\)'; sed -i '$d' /etc/cron.daily/dpkg
echo '* * * * * true' | crontab -u www-data -; found "crontab of a user" 'crontabs/www-data \(new\)'; crontab -u www-data -r
mkdir -p /etc/systemd/system/nginx.service.d; echo '[Service]' >/etc/systemd/system/nginx.service.d/e2e.conf
found "drop-in" 'nginx.service.d/e2e.conf \(new\)'; rm /etc/systemd/system/nginx.service.d/e2e.conf
echo "$user ALL=(ALL) NOPASSWD: ALL" >/etc/sudoers.d/e2e; found "sudo rule" 'sudoers.d/e2e \(new\)'; rm /etc/sudoers.d/e2e
gpasswd -a "$user" sudo >/dev/null; found "sudo group" "$user in the group sudo"
awxops --json maintenance --daily >/tmp/e2e.out 2>&1
total=$((total + 1)); grep -q "in the group sudo" /var/log/awxops/monitor.log || { echo "FAIL the nightly job reports it"; tail -5 /var/log/awxops/monitor.log; fail=$((fail + 1)); }
ok "accept" awxops secure --host-audit --accept-changes
ok "accepted" awxops secure --host-audit
gpasswd -d "$user" sudo >/dev/null; found "removed again" "$user in the group sudo \(removed\)"
useradd -o -u 0 -M e2eroot; found "second root" 'account e2eroot has all rights'
awxops secure --host-audit --accept-changes >/dev/null; ok "second root accepted" awxops secure --host-audit
sed -i '/^e2eroot:/d' /etc/passwd /etc/shadow
awxops secure --host-audit --accept-changes >/dev/null
echo x >/var/lib/awxops/baseline/_host.json; found "damaged baseline" 'is damaged'
ok "accepting repairs it" awxops secure --host-audit --accept-changes
ok "delete" awxops site delete $site --no-prompt
ok "after site delete" awxops secure --host-audit
echo "$((total - fail)) of $total checks passed"
[[ $fail == 0 ]]
