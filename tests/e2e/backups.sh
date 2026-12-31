#!/usr/bin/env bash
# Off-site backups against a folder instead of a B2 bucket: backup, restore, damage and recovery.
# Run as root on a THROWAWAY server after `awxops stack install`. Deletes every site at the end.
# What only a real bucket can prove is in docs/08-BACKUPS.md §8.
set -uo pipefail

REPO=/var/lib/awxops/e2e-repo
KIT=/root/e2e-kit.txt
COPY=/var/lib/awxops/e2e-copy
COPY_KIT=/root/e2e-copy-kit.txt
RO=/mnt/e2e-read-only
RESTIC=/usr/local/lib/awxops/restic-0.20.0
A=backup-a.test
B=backup-b.test
SA=${A//[.-]/_}
FAKE=$(mktemp -d)
pass=0
total=0

check() { # <description> <command...>
    total=$((total + 1))
    if "${@:2}" >/tmp/e2e.out 2>&1; then
        pass=$((pass + 1))
    else
        echo "FAIL: $1"
        tail -5 /tmp/e2e.out | sed 's/^/      /'
    fi
}
fails() { ! "$@"; }
says() { # <text> <command...>
    local text
    text=$("${@:2}" 2>&1)
    [[ $text == *"$1"* ]] || { echo "$text"; return 1; }
}
is() { [ "$1" = "$2" ] || { echo "got '$1', want '$2'"; return 1; }; }
wpa() { awxops wp "$A" "$@" 2>/dev/null; }
blogname() { mariadb -N -e "SELECT option_value FROM $(tables)options WHERE option_name='blogname'" "wp_$SA"; }
tables() { grep -oP "table_prefix = '\K[^']+" "/var/www/$A/htdocs/wp-config.php"; }
sqlite() { sqlite3 /var/lib/awxops/awxops.db "$1"; }
newest() { awxops --json backup list "$A" --dest=b2 | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][0][sys.argv[1]])' "$1"; }

server_repo() { "$RESTIC" -r "$REPO" -p /etc/awxops/secrets/backup-repo.key "$@"; }
read_only() { mkdir -p "$RO" && mount --bind "$1" "$RO" && mount -o remount,ro,bind "$RO"; }
lose_server() {
    systemctl disable --now awxops-backup.timer 2>/dev/null
    for d in $(sqlite "SELECT domain FROM sites"); do awxops -y site delete "$d" --no-prompt >/dev/null; done
    rm -rf /etc/awxops/secrets/* /var/lib/awxops/restic-cache /var/lib/awxops/awxops.db
    sed -i '/^\[backup\]/,/^\[/{s/^enabled = true/enabled = false/;s/^bucket = .*/bucket = ""/}' /etc/awxops/config.toml
}

# What an earlier run left behind
sqlite "DELETE FROM backup_policies; DELETE FROM backup_runs; DELETE FROM meta WHERE key LIKE 'backup%' OR key LIKE 'copy%'"
umount "$RO" 2>/dev/null
rm -rf "$REPO" "$REPO.saved" "$KIT" "$COPY" "$COPY_KIT" /etc/awxops/copies /root/e2e-target /etc/awxops/secrets/backup-*

for d in $(sqlite "SELECT domain FROM sites"); do awxops -y site delete "$d" --no-prompt >/dev/null; done
awxops site create "$A" --wp --user=ops_e2e --email=a@example.com >/dev/null || exit 1
awxops site create "$B" --html >/dev/null || exit 1
UP="/var/www/$A/htdocs/wp-content/uploads"
mkdir -p "$UP" && echo original >"$UP/photo.txt" && echo '<h1>b</h1>' >"/var/www/$B/htdocs/index.html"
ln -s /etc/passwd "$UP/evil"; ln -s photo.txt "$UP/good"
mkdir -p "/var/www/$A/htdocs/wp-content/cache"; echo x >"/var/www/$A/htdocs/wp-content/cache/skipped"
mariadb "wp_$SA" -e "CREATE TABLE t (id INT); CREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW SET NEW.id = NEW.id + 1; CREATE VIEW v AS SELECT * FROM t;"

echo "== Setup"
check "not set up yet" fails awxops backup create --dest=b2
check "S3 is refused" fails awxops backup create --dest=s3
awxops backup init --bucket="$REPO" --kit-out="$KIT" >/tmp/init.out 2>&1
check "init" is $? 0
check "kit is private" is "$(stat -c %a "$KIT")" 600
check "kit has the password" grep -qF "$(cat /etc/awxops/secrets/backup-repo.key)" "$KIT"
check "output has no password" fails grep -qF "$(cat /etc/awxops/secrets/backup-repo.key)" /tmp/init.out
check "the nightly job looks at the backups" says "check that the backups can save" awxops --dry-run maintenance --daily
check "status warns about the kit" says "recovery kit is not confirmed" awxops backup status
check "kit can't be confirmed while it is here" fails awxops backup confirm-kit
cp "$KIT" /tmp/kit-elsewhere; rm "$KIT"
check "kit confirmed" awxops backup confirm-kit
check "timer runs" systemctl is-active awxops-backup.timer
check "second init is refused" fails awxops backup init --bucket="$REPO" --kit-out=/root/kit2

echo "== Backups"
check "backup" awxops backup create "$A" --dest=b2
check "unchanged backup adds under 5 MB" [ "$(sqlite "SELECT bytes_added FROM backup_runs WHERE domain='$A' ORDER BY started_at DESC LIMIT 1")" -lt 5000000 ]
check "verify" awxops backup verify "$A"
check "no scratch database is left" is "$(mariadb -N -e "SHOW DATABASES LIKE 'awx\_restore%'; SELECT user FROM mysql.user WHERE user LIKE 'awx\_restore%'")" ""
runs() { sqlite "SELECT count(*) FROM backup_runs WHERE kind IN ('full', 'db')"; }
n=$(runs)
check "nothing is due" awxops backup run
check "nothing was done" is "$(runs)" "$n"
sqlite "UPDATE backup_policies SET next_run_at='2026-01-01T00:00:00+00:00' WHERE domain='$B'"
check "one site is due" awxops backup run
check "only that site ran" is "$(sqlite "SELECT domain FROM backup_runs WHERE kind='full' ORDER BY started_at DESC LIMIT 1")" "$B"
check "its next run is in the future" [ "$(sqlite "SELECT next_run_at > strftime('%Y-%m-%dT%H:%M:%S','now') FROM backup_policies WHERE domain='$B'")" = 1 ]

echo "== Contents"
notes() { awxops --json backup status | python3 -c 'import json,sys; print([s["notes"] for s in json.load(sys.stdin)["data"]["sites"] if s["domain"] == sys.argv[1]])' "$A"; }
check "a new site has nothing to note" is "$(notes)" "[[]]"
mkdir -p "$UP/2026/12"; echo jpg >"$UP/2026/12/é 1.jpg"
P=$(tables)
mariadb "wp_$SA" -e "INSERT INTO ${P}postmeta (post_id, meta_key, meta_value) VALUES (1, '_wp_attached_file', '2026/12/é 1.jpg'), (2, '_wp_attached_file', '2026/12/never.jpg')"
mariadb "wp_$SA" -e "CREATE TABLE old (id INT) ENGINE=MyISAM"
check "a table that isn't InnoDB" says "1 table(s) are not InnoDB (old)" awxops backup create "$A" --dest=b2
check "a file that was gone before" says "1 media file(s) that WordPress lists no longer exist, for example 2026/12/never.jpg" awxops backup status
check "the other one is there" fails says "NOT in the backup" awxops backup status
mv "$UP" /srv/e2e-uploads; ln -s /srv/e2e-uploads "$UP"
check "uploads outside the site" says "1 media file(s) are NOT in the backup, for example 2026/12/é 1.jpg" awxops backup create "$A" --dest=b2
check "that is an alert" [ "$(sqlite "SELECT count(*) FROM alerts_log WHERE message LIKE '%NOT in the backup%'")" -ge 1 ]
rm "$UP"; mv /srv/e2e-uploads "$UP"
mariadb "wp_$SA" -e "DROP TABLE old; DELETE FROM ${P}postmeta WHERE meta_key='_wp_attached_file'"
awxops backup create "$A" --dest=b2 >/dev/null
check "nothing left to note" is "$(notes)" "[[]]"
awxops backup resume "$A" >/dev/null # losing the uploads looked suspicious

echo "== Policy"
check "frequency and retention" says "every 4h" awxops backup policy "$A" --every 4h --retention 365d
check "other site keeps the default" says "every 1d" awxops backup policy "$B"
check "unsupported frequency" fails awxops backup policy "$A" --every 3h
check "unsupported retention" fails awxops backup policy "$A" --retention 100d
check "reset" says "every 1d, kept for 180 days" awxops backup policy "$A" --reset

echo "== Restore"
good=$(newest id)
wpa option update blogname Changed >/dev/null
echo changed >"$UP/photo.txt"; echo later >"$UP/later.txt"
check "needs a confirmation" fails awxops backup restore "$A" --dest=b2 </dev/null
check "nothing is old enough" says "No good off-site backup" awxops -y backup restore "$A" --dest=b2 --before=2000-01-01
check "restore to a folder" awxops backup restore "$A" --dest=b2 --target=/root/e2e-target
check "folder has files and dump" test -s /root/e2e-target/db.sql -a -f /root/e2e-target/htdocs/wp-config.php
check "cache was left out" test ! -e /root/e2e-target/htdocs/wp-content/cache/skipped
check "live site is unchanged" is "$(blogname)" Changed
check "database only" awxops -y backup restore "$A" --dest=b2 --db
check "database is back" fails is "$(blogname)" Changed
check "files are not" is "$(cat "$UP/photo.txt")" changed
wpa option update blogname Changed >/dev/null
check "full restore" awxops -y backup restore "$A" --dest=b2
check "database is back again" fails is "$(blogname)" Changed
check "trigger and view work" is "$(mariadb -N "wp_$SA" -e 'INSERT INTO t VALUES (1); SELECT * FROM v')" 2
check "file is back" is "$(cat "$UP/photo.txt")" original
check "newer file is gone" test ! -e "$UP/later.txt"
check "link out of the site is left out" test ! -L "$UP/evil"
check "link inside the site stays" is "$(cat "$UP/good")" original
check "site answers" is "$(curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/")" 200
check "nothing is left behind" is "$(ls -A "/var/www/$A" | grep restore; ls /var/lib/awxops/restore-journal)" ""
check "WP-Cron isn't paused" is "$(sqlite "SELECT count(*) FROM meta WHERE key LIKE 'cron_paused%$A'")" 0
check "audit is clean" awxops secure --wp-audit "$A"

echo "== Failures"
cat >"$FAKE/mariadb-dump" <<'F'
#!/bin/sh
cat "$FAKE_DUMP"; exit "${FAKE_RC:-0}"
F
chmod +x "$FAKE/mariadb-dump"
bad_backup() { FAKE_DUMP=$1 FAKE_RC=${2:-0} PATH="$FAKE:$PATH" awxops backup create "$A" --dest=b2; }
echo "CREATE TABLE x (a INT);" >"$FAKE/cut.sql"
check "a failing dump fails the backup" fails bad_backup "$FAKE/cut.sql" 1
check "and leaves no good backup" is "$(newest id)" "$good"
wpa option update blogname Live >/dev/null
bad_backup "$FAKE/cut.sql" >/dev/null 2>&1
check "a cut-off dump is not restored" says "cut off" awxops -y backup restore "$A" --dest=b2
i=0
for sql in "CREATE TABLE mysql.e2e (a INT);" "GRANT ALL ON *.* TO 'x'@'localhost';" "\\! touch /tmp/e2e-pwned" "SELECT 1 INTO OUTFILE '/tmp/e2e-pwned2';" "USE wp_other; DROP TABLE IF EXISTS mysql.user;"; do
    i=$((i + 1))
    printf '%s\n-- Dump completed\n' "$sql" >"$FAKE/evil.sql"
    bad_backup "$FAKE/evil.sql" >/dev/null 2>&1
    check "malicious dump $i is not restored" fails awxops -y backup restore "$A" --dest=b2 --db
done
check "nothing ran" test ! -e /tmp/e2e-pwned -a ! -e /tmp/e2e-pwned2
check "live site is unchanged" is "$(blogname)" Live
check "verify fails" fails awxops backup verify "$A"
check "a much smaller database pauses the clean-up" says "clean-up paused" awxops backup status
check "resume" awxops backup resume "$A"
check "an older backup can be picked" awxops -y backup restore "$A" --dest=b2 --snapshot="$good"
check "and is back" fails is "$(blogname)" Live

echo "== Interrupted restore"
wpa option update blogname BeforeCrash >/dev/null
cat >"$FAKE/mariadb" <<F
#!/bin/sh
case "\$*" in *defaults-file*wp_$SA*) sleep 60 ;; esac
exec /usr/bin/mariadb "\$@"
F
chmod +x "$FAKE/mariadb"
rm "$FAKE/mariadb-dump"
PATH="$FAKE:$PATH" awxops -y backup restore "$A" --dest=b2 --snapshot="$good" >/dev/null 2>&1 &
restore=$!
for _ in $(seq 60); do pgrep -fx 'sleep 60' >/dev/null && break; sleep 0.5; done
{ kill -9 $restore; pkill -fx 'sleep 60'; wait $restore; } 2>/dev/null
check "visitors get 503 meanwhile" is "$(curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/?nocache=$RANDOM")" 503
check "database is gone" is "$(mariadb -N "wp_$SA" -e 'SHOW TABLES')" ""
check "the next pass undoes it" says "was undone" awxops backup run
check "no scratch database is left" is "$(mariadb -N -e "SHOW DATABASES LIKE 'awx\_restore%'")" ""
check "database is as before" is "$(blogname)" BeforeCrash
check "site answers" is "$(curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/?nocache=$RANDOM")" 200
rm "$FAKE/mariadb"

echo "== Clean-up"
check "backup" awxops backup create "$A" --dest=b2 --protect
check "protected" is "$(newest protected)" True
sqlite "UPDATE meta SET value='2026-01-01T00:00:00+00:00' WHERE key='backup_maintenance'"
check "weekly maintenance" awxops backup run
check "is not repeated" fails is "$(sqlite "SELECT value FROM meta WHERE key='backup_maintenance'")" "2026-01-01T00:00:00+00:00"
check "good backups are still there" says "$good" awxops backup list "$A" --dest=b2

echo "== Independent copy"
# This server stands in for the other machine. It sees the backups through a read-only mount,
# like a key that can only read.
copy() { awxops backup copy "$@"; }
password=$(sed -n 's/^Repository password: //p' /tmp/kit-elsewhere)
sqlite "DELETE FROM alerts_log"
read_only "$REPO"
check "the mount is read-only" fails touch "$RO/x"
check "the server warns" says "no independent copy" awxops backup status
check "not on the server itself" says "another machine" env AWXOPS_BACKUP_PASSWORD="$password" awxops backup copy init --from="$REPO" --to="$COPY" --kit-out="$COPY_KIT"
check "wrong password" fails env AWXOPS_BACKUP_PASSWORD=wrong awxops backup copy init --from="$RO" --to="$COPY" --kit-out="$COPY_KIT"
check "init" env AWXOPS_BACKUP_PASSWORD="$password" awxops backup copy init --from="$RO" --to="$COPY" --kit-out="$COPY_KIT"
check "kit is private" is "$(stat -c %a "$COPY_KIT")" 600
check "the copy has its own password" fails grep -qF "$password" "$COPY_KIT"
check "the keys are private" is "$(find /etc/awxops/copies -perm /077)" ""
check "timer runs" systemctl is-active awxops-copy.timer
check "it holds the backups" says "$good" awxops backup copy list "$A"
check "and only complete ones" fails says INCOMPLETE awxops backup copy list
check "nothing is due" is "$(copy run)" ""
check "confirm" awxops backup confirm-copy
check "the server is satisfied" says "Independent copy: confirmed" awxops backup status
check "backup" awxops backup create "$A" --dest=b2
check "only that one is new" says "copied 1 new" awxops backup copy run --now
check "status" says "$A: newest backup" awxops backup copy status
rm -rf /root/e2e-target
check "restore to a folder" awxops backup copy restore "$A" --target=/root/e2e-target
check "folder has files and dump" test -s /root/e2e-target/db.sql -a -f /root/e2e-target/htdocs/wp-config.php
check "nothing looked wrong so far" is "$(sqlite "SELECT message FROM alerts_log")" ""
check "the keys stay out of the server's own backup" is "$(server_repo ls latest --tag part:files,type:server | grep -E 'copies|backup-repo')" ""
# Somebody took over the server
cp -a "$REPO" "$REPO.saved"
n=$(copy list | wc -l)
server_repo snapshots --json | python3 -c 'import json,sys; print("\n".join(s["id"] for s in json.load(sys.stdin)))' | xargs "$RESTIC" -r "$REPO" -p /etc/awxops/secrets/backup-repo.key forget >/dev/null
server_repo prune >/dev/null 2>&1
echo evil | server_repo backup --stdin --time "$(date -d '20 days ago' '+%F %T')" --tag run:evil --tag "site-id:x" --tag "domain:$A" --tag type:full --tag part:record >/dev/null
sqlite "UPDATE meta SET value='2026-01-01T00:00:00+00:00' WHERE key LIKE 'copy_maintenance%'"
check "copying goes on" awxops backup copy run --now
check "the loss is noticed" says "disappeared from the server's bucket" awxops backup copy status
check "with an alert" [ "$(sqlite "SELECT count(*) FROM alerts_log WHERE message LIKE '%disappeared%'")" = 1 ]
check "the copy lost nothing" is "$(copy list | wc -l)" "$n"
check "the backdated one is not copied" fails says evil awxops backup copy list
check "resume" awxops backup copy resume
check "looked into: no new alarm" awxops backup copy run --now
check "still none" fails says "not deleted" awxops backup copy status
find "$REPO" -mindepth 1 -delete; cp -a "$REPO.saved/." "$REPO/"
sqlite "UPDATE meta SET value='2026-01-01T00:00:00+00:00' WHERE key LIKE 'copy_maintenance%'"
check "weekly maintenance" awxops backup copy run --now
check "good backups are still there" says "$good" awxops backup copy list "$A"
umount "$RO"
check "an unreachable bucket fails" fails awxops backup copy run --now
sqlite "UPDATE meta SET value='2026-01-01T00:00:00+00:00' WHERE key LIKE 'copy_last%'"
copy run >/dev/null 2>&1
check "with an alert after 36 hours" [ "$(sqlite "SELECT count(*) FROM alerts_log WHERE message LIKE '%nothing was copied%'")" = 1 ]
check "status says so" says "Nothing was copied" awxops backup copy status
read_only "$REPO"

echo "== Lost server"
wpa option update blogname Final >/dev/null; echo final >"$UP/photo.txt"
check "last backup" awxops backup create --dest=b2
check "last copy" awxops backup copy run --now
umount "$RO"
copy_password=$(sed -n 's/^Repository password: //p' "$COPY_KIT")
check "recover needs a fresh server" fails awxops -y backup recover --bucket="$REPO"
lose_server
check "wrong password" fails env AWXOPS_BACKUP_PASSWORD=wrong awxops -y backup recover --bucket="$REPO"
check "recover" env AWXOPS_BACKUP_PASSWORD="$password" awxops -y backup recover --bucket="$REPO"
check "database" is "$(blogname)" Final
check "files" is "$(cat "$UP/photo.txt")" final
check "WordPress answers" is "$(curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/")" 200
check "the other site" is "$(curl -s --resolve "$B:80:127.0.0.1" "http://$B/")" '<h1>b</h1>'
check "WP-Cron waits for DNS" is "$(sqlite "SELECT count(*) FROM meta WHERE key LIKE 'cron_paused%$A'")" 1
check "backups go on" awxops backup create --dest=b2
check "with the same history" says "$good" awxops backup list "$A" --dest=b2
check "audit is clean" awxops secure --wp-audit "$A"

echo "== New secrets"
conf=/var/www/$A/htdocs/wp-config.php
secret() { grep -oP "define\(\s*'$1',\s*'\K[^']+" "$conf"; }
answers() { curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/?nocache=$RANDOM"; }
old_pass=$(secret DB_PASSWORD) old_key=$(secret AUTH_KEY) old_owner=$(stat -c %U:%G:%a "$conf")
old_hash=$(wpa user get ops_e2e --field=user_pass)
wpa user application-password create ops_e2e e2e --porcelain >/dev/null
check "needs a confirmation" fails awxops secure --rotate-secrets "$A" </dev/null
check "nothing changed yet" is "$(secret DB_PASSWORD)" "$old_pass"
awxops -y secure --rotate-secrets "$A" >/tmp/rotate.out 2>&1
check "rotate" is $? 0
check "new database password" fails is "$(secret DB_PASSWORD)" "$old_pass"
check "new salts" fails is "$(secret AUTH_KEY)" "$old_key"
check "new administrator password" fails is "$(wpa user get ops_e2e --field=user_pass)" "$old_hash"
check "no application passwords" is "$(wpa user application-password list ops_e2e --format=count)" 0
check "the old password is refused" fails mariadb -u "$(secret DB_USER)" -p"$old_pass" -e 'SELECT 1'
check "awxops knows the new one" grep -qF "$(secret DB_PASSWORD)" "/etc/awxops/secrets/$SA.toml"
check "output has no password" fails grep -qF "$(secret DB_PASSWORD)" /tmp/rotate.out
check "owner and mode stay" is "$(stat -c %U:%G:%a "$conf")" "$old_owner"
check "WordPress answers" is "$(answers)" 200
check "audit is clean" awxops secure --wp-audit "$A"
old_pass=$(secret DB_PASSWORD)

echo "== Lost server, and lost backups"
lose_server
rm -rf "$REPO"
read_only "$COPY"
check "the server's password doesn't open the copy" fails env AWXOPS_BACKUP_PASSWORD="$password" awxops -y backup recover --from-copy --bucket="$RO"
check "and is not kept" test ! -e /etc/awxops/secrets/backup-repo.key
check "no backup is old enough" fails env AWXOPS_BACKUP_PASSWORD="$copy_password" awxops -y backup recover --from-copy --bucket="$RO" --before=2000-01-01
check "recover from the copy" env AWXOPS_BACKUP_PASSWORD="$copy_password" awxops -y backup recover --from-copy --bucket="$RO" --before="$(date -d tomorrow +%F)" --rotate-secrets
check "with new secrets" fails is "$(secret DB_PASSWORD)" "$old_pass"
check "database" is "$(blogname)" Final
check "files" is "$(cat "$UP/photo.txt")" final
check "WordPress answers" is "$(curl -s -o /dev/null -w '%{http_code}' --resolve "$A:80:127.0.0.1" "http://$A/")" 200
check "the copy's password is gone" test ! -e /etc/awxops/secrets/backup-repo.key
check "no new backups go to the copy" says "not set up" awxops backup status
check "audit is clean" awxops secure --wp-audit "$A"
umount "$RO"

systemctl disable --now awxops-copy.timer 2>/dev/null
for d in $(sqlite "SELECT domain FROM sites"); do awxops -y site delete "$d" --no-prompt >/dev/null; done
sed -i '/^\[backup\]/,/^\[/{s/^enabled = true/enabled = false/;s/^bucket = .*/bucket = ""/}' /etc/awxops/config.toml
rm -rf "$REPO" "$REPO.saved" "$COPY" "$COPY_KIT" /etc/awxops/copies "$RO" "$FAKE" /tmp/kit-elsewhere /root/e2e-target /etc/awxops/secrets/backup-repo.key
echo "$pass of $total checks passed"
[ "$pass" -eq "$total" ]
