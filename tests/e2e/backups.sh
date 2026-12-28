#!/usr/bin/env bash
# Off-site backups against a folder instead of a B2 bucket: backup, restore, damage and recovery.
# Run as root on a THROWAWAY server after `awxops stack install`. Deletes every site at the end.
# What only a real bucket can prove is in docs/08-BACKUPS.md §8.
set -uo pipefail

REPO=/var/lib/awxops/e2e-repo
KIT=/root/e2e-kit.txt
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

# What an earlier run left behind
sqlite "DELETE FROM backup_policies; DELETE FROM backup_runs; DELETE FROM meta WHERE key LIKE 'backup%'"
rm -rf "$REPO" "$KIT" /root/e2e-target /etc/awxops/secrets/backup-*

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
for _ in $(seq 60); do pgrep -f 'sleep 60' >/dev/null && break; sleep 0.5; done
{ kill -9 $restore; pkill -f 'sleep 60'; wait $restore; } 2>/dev/null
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

echo "== Lost server"
wpa option update blogname Final >/dev/null; echo final >"$UP/photo.txt"
check "last backup" awxops backup create --dest=b2
check "recover needs a fresh server" fails awxops -y backup recover --bucket="$REPO"
password=$(sed -n 's/^Repository password: //p' /tmp/kit-elsewhere)
systemctl disable --now awxops-backup.timer 2>/dev/null
for d in $(sqlite "SELECT domain FROM sites"); do awxops -y site delete "$d" --no-prompt >/dev/null; done
rm -rf /etc/awxops/secrets/* /var/lib/awxops/restic-cache /var/lib/awxops/awxops.db
sed -i '/^\[backup\]/,/^\[/{s/^enabled = true/enabled = false/;s/^bucket = .*/bucket = ""/}' /etc/awxops/config.toml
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

for d in $(sqlite "SELECT domain FROM sites"); do awxops -y site delete "$d" --no-prompt >/dev/null; done
sed -i '/^\[backup\]/,/^\[/{s/^enabled = true/enabled = false/;s/^bucket = .*/bucket = ""/}' /etc/awxops/config.toml
rm -rf "$REPO" "$FAKE" /tmp/kit-elsewhere /root/e2e-target /etc/awxops/secrets/backup-repo.key
echo "$pass of $total checks passed"
[ "$pass" -eq "$total" ]
