# Changelog

All notable changes to `awxops` are documented in this file.

## [v0.3.3] - 2026-12-31

### What Changed
- **The backup warning about a site that lost or changed most of its data says how to accept the change** if it was intentional. `awxops backup resume` confirms that in clearer words, and says so if the site you name was not paused. The warnings about an independent copy and `awxops backup copy resume` do the same.

## [v0.3.2] - 2026-12-31

**`stack install` works on new servers again.** In v0.3.0 and v0.3.1 it stopped with `unknown "awx_php_found" variable`. Servers that already had a site were not affected.

**After upgrading, run `sudo awxops sync` once.** If you forward logs, the access logs of your sites are no longer sent after that. To keep sending them, run `sudo awxops secure --log-access=all`.

This release was installed and tested on complete Ubuntu 22.04, 24.04 and 26.04 and Debian 12 and 13 servers, for amd64 and arm64. They ran in containers with 1 GB of RAM. Let's Encrypt certificates and real storage buckets were not part of that test.

### What Changed
- **`awxops secure --host-audit` finds ways back into the server**: SSH keys, scheduled jobs, systemd units, `sudo` rights and privileged users that are new or changed. It also runs every night, and alerts. The first run accepts what is there, except a second account with UID 0. Changes by awxops and by system updates raise no alarm. Accept your own with `--accept-changes`.
- **The audit scans every changed PHP file for webshells**, not only those from the last 24 hours, and also notices files whose date was set back. The first nightly audit after the upgrade scans every PHP file once. `secure --wp-audit --full` does that at any time, and `secure --scan-folder <folder>` checks an unpacked backup before you restore it. Accept your own code with `--accept-changes`.
- **`awxops secure --collect-evidence --output <file>`** saves processes, connections, ways back in, changed files, audit results and logs in one archive before you clean up a hacked server. It changes nothing else, and leaves out secrets and private keys. [08 §6](https://github.com/WPoets/awxops/blob/main/docs/08-BACKUPS.md#after-a-break-in) says when to use it.
- **`secure --log-forward` sends access logs only when you ask for them**: `--log-access=all`, or a list of domains. Query strings, which can contain password reset keys and tokens, are left out unless you add `--log-queries`. The log of `awxops` commands is now forwarded, with passwords removed.
- **Every change to awxops is tested on complete servers**: the whole stack is installed on every supported system and both architectures, with tests for caching, security rules, backups and an upgrade from Debian 12 to 13. A version that fails can't be released.

### Fixes
- **`stack install` works on a server without sites.** See above.
- **An edited page is fresh at once.** Nginx could keep sending the old copy of a popular page for up to 60 seconds after the page cache was cleared. `sudo awxops sync` applies the fix to your sites.
- **`secure --ssh` works on Ubuntu 24.04 before the first SSH login after a restart**, for example from your provider's web console. It stopped with `Missing privilege separation directory: /run/sshd`.
- **A plugin of your own without a `Version:` line no longer fails the audit.** It is named as a plugin without official checksums, like your other plugins.
- **More secrets are left out of the `awxops` command log**, such as values set with `awxops wp <domain> -- config set` and `option update`.
- **A hacked site can't stop the audit** with a pipe or a huge file in place of `wp-config.php` or a drop-in.

## [v0.3.1] - 2026-12-30

**After upgrading, run `sudo awxops sync` once** if you use Awesome Cache on Cloudflare: it updates the cache purge plugin of your existing `--wpfc` sites. **If a script of yours restores local backups, add `--yes` to it.**

This release has been tested with automated tests, but not yet on a complete Debian or Ubuntu server. Upgrade a server that isn't important first.

### What Changed
- **`backup restore` from a local archive asks before it replaces the site**, as off-site restores already did. It names the backup it is about to use. Scripts must pass `--yes`; without it they exit `2` and change nothing.
- **Clearing the page cache also clears Cloudflare's copy** on sites with the Awesome Cache on Cloudflare plugin, if the plugin is connected to Cloudflare. This happens when content changes, after updates, and with `awxops clean`. Sites without the plugin are unaffected.

## [v0.3.0] - 2026-12-30

**After upgrading, run `sudo awxops sync` once.** It adds the new Nginx rules, log settings and checks. Your existing sites keep working as before: they get limits on batches of REST API requests, and the PHP allowlist only logs. Preview the rest with `sudo awxops secure --harden --dry-run`, then follow [the security guide](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#37-security-hardening--monitoring).

This release has been tested with automated tests and on a local Nginx and WordPress, but not yet on a complete Debian or Ubuntu server. Upgrade a server that isn't important first.

### What Changed
- **`awxops update` also updates plugins and themes from GitHub releases**, by hand and with `--auto-update`. awxops remembers the repository of everything it installs from GitHub, and recognises Awesome XP, Awesome Enterprise WP, Monomyth FSE and the GitHub plugins of your collections on sites that already have them. A release must state the version it was published as, and the old files are put back if WordPress doesn't load with the new ones. A plugin that was installed as a fixed release (`github:owner/repo@1.2.3`) is listed but not updated.
- **Awesome XP before 1.2.7 and Awesome Enterprise before 3.6.5 are reported as vulnerable.** These versions let visitors inject SQL, and public vulnerability databases don't list them. The nightly job sends a critical alert, `secure --vuln-check` exits `7`, and `import` warns before you switch DNS. If the version of an Awesome Enterprise library can't be read, that is reported too.
- **PHP allowlist**: On new WordPress sites, visitors can only open WordPress's own PHP files, so a planted script doesn't run even if its name looks like WordPress's. Older and imported sites only log what would be blocked until you set `--php-allowlist=block`. Allow a plugin's own file or folder with `--php-allow-path`. Run `sudo awxops sync` after upgrading.
- **The audit reports PHP files that belong to nothing**: every PHP file outside WordPress, plugins, themes and must-use plugins, whatever its age. **Your next nightly audit can alert about files of your own.** Look at them, then accept them once with `awxops secure --wp-audit <domain> --accept-changes`.
- **`awxops secure --harden [<domain>]`** gives older and imported WordPress sites the protections of new ones in one step, with `--dry-run` and a trial mode (`--waf=log`) in which the filters only log.
- **The audit checks plugins and themes from GitHub**: Every file is compared with the release that it came from. Changed, missing and added files are reported, and so is a version that was never released.
- **Batches of REST API requests need a login** on new WordPress sites (`--lock-batch-api`), because one request to `/wp-json/batch/v1` can hide 25 others from rate limits and logs. Batches are also limited to 1 request a second on every site. WooCommerce's cart isn't affected. `secure --harden` turns the lock on for older sites.
- **Alert when a site tries to become root**: a critical alert if the Linux user of a site is refused by `sudo`, `su`, `pkexec` or polkit. That is a common next step after a website is hacked.
- **Logs are kept long enough to investigate a break-in**: access and error logs of the sites for 90 days instead of 14 (`[security].log_days`), the system journal for 90 days, and the request filter's log for 30. **This takes more disk space**; lower `log_days` on a small server with busy sites.
- **More requests are logged**: files that are blocked or missing, and everything under `/css/` and `/js/`, where Awesome Enterprise answers with PHP. Static files that were sent are still left out.
- **`secure --log-forward` also sends the access logs of every site**, with visitors' addresses and complete URLs. If you already forward logs, this starts with your next `sudo awxops sync`.
- **The daily summary is on by default** once an alert channel is turned on. If `config.toml` already contains `daily_digest = false`, it stays off.
- **Recovery after a break-in**: `backup recover --before=<date> --rotate-secrets` rebuilds a server from backups older than the break-in, then changes what the intruder could read. `backup restore --before=<date>` does the first part for one site. [08 §6](https://github.com/WPoets/awxops/blob/main/docs/08-BACKUPS.md#after-a-break-in) has every step.
- **`awxops secure --rotate-secrets [<domain>]`** gives WordPress sites a new database password, new salts and new administrator passwords, deletes application passwords and logs everybody out. It names other secrets in `wp-config.php` for you to replace.
- **Reminders until the backups can save the server**: `stack install` and a weekly alert say if off-site backups, the recovery kit, the independent copy or a tested restore are missing. Turn it off with `remind = false` under `[backup]`.

### Fixes
- **The daily summary counts the whole last 24 hours.** It skipped everything before the nightly log rotation.
- **`site update --pool=isolated` now isolates the site.** It made a separate PHP pool that still ran as `www-data`, the user of all shared sites. Run it again for sites that you switched earlier; `secure --harden` names them.

## [v0.2.2] - 2026-12-29

### Fixes
- **Backblaze keys made with the current `b2` tool work.** `backup init`, `backup copy init` and `backup recover --from-copy` stopped with `This request is not currently supported on API version number 3`. Keys made earlier keep working.

## [v0.2.1] - 2026-12-28

### What Changed
- **Independent copy of the backups** (#33): A second machine that you trust pulls every backup once a day with a key that can only read, into a repository with its own password (`awxops backup copy`). It never follows deletions on the server, and raises an alert when backups disappear, shrink or stop. `backup recover --from-copy` rebuilds a server from it. See [Off-site backups](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#off-site-backups-backblaze-b2).
- **Missing media files are noticed**: If WordPress lists files that exist but aren't in the off-site backup, for example because `uploads` is a link to another disk, awxops raises an alert. `backup status` also names tables that aren't InnoDB.
- **Expired backups aren't deleted if the server's clock differs from Backblaze's by more than an hour.**
- **Archives in Amazon S3 and minimal WordPress backups are postponed**, because they would save too little. [08](https://github.com/WPoets/awxops/blob/main/docs/08-BACKUPS.md) has the reasons.

## [v0.2.0] - 2026-12-28

**After upgrading, run `sudo awxops sync` once.** It adds the new Nginx rules, Fail2Ban jail, timers and PHP-FPM limits. Your existing sites keep working as before: they get rate limits, a report-only Content Security Policy and more blocked files, and the request filter only logs. [Turn on the rest per site](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#37-security-hardening--monitoring).

### Changes for New Sites
- **WP Admin can't install, update or delete plugins and themes** on new WordPress sites, because PHP can no longer change the site's code. Use `awxops update`, `awxops wp <domain> plugin install …` or `--auto-update`. `--readonly-code=off` restores the old behaviour.
- **Administrators and editors must set up two-factor login** (`--require-2fa=off` to skip).
- **HSTS is on** for new sites with a certificate, without subdomains (`--hsts=off` to skip). `--hsts` no longer includes subdomains on new sites; use `--hsts=subdomains`.
- **PHP can't reach private networks, cloud metadata or local services** (`--egress-filter=off`, or list exceptions in `[security].egress_allow`).
- To change these defaults, edit `[security]` in `/etc/awxops/config.toml`.

### What Changed
- **Request filter and limits** (#40): Blocks SQL injection, cross-site scripting, path traversal, code execution attempts and known scanners before they reach the page cache or PHP, with a log-only mode and per-site exceptions (`--waf`, `--waf-skip`, `--waf-skip-path`). Also limits the REST API, `admin-ajax.php`, comments, connections and request sizes.
- **More blocked files** (#39): Database files, credentials, whole-site archives, backup plugins' folders, `.phtml` and similar files, PHP in cache and upgrade folders, and internal WordPress scripts.
- **Accounts** (#41): `--require-2fa`, `--login-ip`, `--hide-users`, `--app-passwords` and `--admin-alerts` per site, and `secure --reset-2fa` for a lost device.
- **Isolation** (#42): Read-only code, an outgoing connection filter, a systemd sandbox for PHP-FPM, and optionally a Redis instance of its own for a site (`--redis-isolation=on`). Redis stays shared by default.
- **Browser protection and Cloudflare** (#43): Content Security Policy (`--csp`, `--csp-policy`), safe SVG and HTML uploads, and `--cloudflare-only`. Cloudflare's address ranges are refreshed every night.
- **Nightly job** (#44): WordPress updates after a backup (`--auto-update`), a lookup of vulnerable, abandoned and unused plugins and themes on wpvulnerability.net, and alerts about operating system updates and restarts. `unattended-upgrades` is installed and turned on, unless the server has it explicitly turned off.
- **Logs, bans and audits** (#45): Matched requests go to `/var/log/awxops/waf/waf.log`, and Fail2Ban bans repeat offenders. Audits run every night and also check plugin checksums, `wp-config.php`, must-use plugins, drop-ins and administrators. `secure --log-forward` sends security logs to another server over TLS.
- **Monitoring** (#32): Swap, load, every PHP version in use, PHP-FPM queues, MariaDB connections and Nginx status. `monitor top` shows CPU, requests per second, cache hits, PHP workers and database connections until you press Ctrl-C.
- **Microsoft Teams alerts**, with mentions for critical ones.
- **Off-site backups to Backblaze B2** (#33): Encrypted, with a schedule and retention per site, weekly checks, monthly test restores, `backup restore --dest=b2`, and `backup recover` for a lost server. **Not yet tested against a real bucket**: follow the manual test in [08 §8](https://github.com/WPoets/awxops/blob/main/docs/08-BACKUPS.md) before you rely on it. Archives in Amazon S3 are not implemented.
- **`site info` shows the security settings.**

### Fixes
- **Fixed `stack install`, `sync` and `site create` failing with `Health check failed for http://127.0.0.1/`** on v0.1.24 with the default Nginx setup.
- **Release binaries now start on Ubuntu 22.04 and Debian 12.** Earlier ones needed glibc 2.39 and stopped with `version 'GLIBC_2.39' not found`.
- **The SMTP password is no longer visible** in the process list while an alert email is sent, and secrets are removed from alert messages and warnings.

## [v0.1.24] - 2026-12-27

### What Changed
- **`awxops site delete` now requires confirmation** (breaking change for non-interactive scripts): It lists what will be removed—including `/var/www/<domain>/backups`, files, database, Redis DB, and site user—and prompts `[y/N]`. Pass `--yes` or `--no-prompt` to skip the prompt; running non-interactively (or with `--json`) without either flag now exits `2`. Post-delete PHP pool rebalance failures are now reported instead of swallowed, and `--force` controls whether an over-budget rebalance proceeds.
- **WP-Rocket Nginx rules (`--wprocket`)**: Added `/etc/nginx/common/wprocket.conf` serving WP-Rocket's static HTML cache with standard bypasses and `security-headers.conf` on both locations. `--wpce` and `--wpsc` remain accepted with a warning noting plugin-specific rules are planned for a future release.
- **Backend tools hardening**: The backend vhost (default port `22222`) now uses a self-signed TLS cert under `/etc/awxops/ssl/backend/`, defaults to `deny all` until both HTTP Basic Auth and an IP allowlist are configured, preserves the existing allowlist on `secure --auth` / `--port`, and updates the vhost filename, symlink, listen port, and htpasswd path together when `tools_port` changes.
- **Pinned and checksum-verified external downloads**: `stack install` now pins and verifies SHA-256 checksums for WP-CLI (`3.0.1`), Adminer (`6.3.4`), phpMyAdmin (`5.2.3`), phpRedisAdmin (`1.29.0`), and predis (`3.8.2`), and verifies Composer's installer against `https://composer.github.io/installer.sig` (SHA-384) before running `php`. Mismatches abort with exit code `6`.
- **ARM64 MariaDB `O_DIRECT` probe and jemalloc preload**: On ARM/ARM64, `awxops` probes `O_DIRECT` on MariaDB's data directory and falls back to `innodb_flush_method = fsync` with a warning if unsupported. When `libjemalloc.so.2` is installed in standard multiarch paths, `LD_PRELOAD` is added to MariaDB's systemd drop-in.
- **ACME ARI renewal window**: Native certificate renewal checks the CA's RFC 9773 ARI `suggestedWindow` and falls back to `renew_before_days` when unavailable (`acme.sh` certs continue renewing via `awxops ssl renew` with `--nocron`).
- **Expanded `awxops info`**: Reports per-service systemd RAM (`--ram`), live PHP limits (`--php`), and FastCGI cache entries/size plus `HIT`/`MISS`/`BYPASS`/`EXPIRED`/`STALE` stats (`--nginx` and `--json`), backed by `log_format awxops_cache` in `/etc/nginx/conf.d/00-awxops-log-format.conf`.
- **Database diagnostics & safety**: `db optimize` checks leading indexes on `<prefix>options(autoload)` and `<prefix>postmeta(meta_key(191))`; `db slowlog` parses, normalizes, ranks, and schema-filters slow queries; `db tune` reports all listed runtime status variables and refuses `--apply` (`OomRisk`, exit `4`) if worst-case MariaDB memory reaches 85% of physical RAM.
- **Backups & maintenance**: `backup create` rejects `--dest=s3` ("S3 backups are not implemented") and unknown destinations with exit `2`; `backup restore` now imports `backups/<stem>.sql` (failing if missing) and cleans up the extracted SQL file; `maintenance` snapshots managed configs to `/var/backups/awxops/pre-upgrade-<timestamp>.tar.zst` (`0600`) before upgrading.
- **Security & reliability fixes**:
  - `ConfigTransaction` preserves file modes and symlink targets across rollback and runs FastCGI `/fpm-ping` + HTTP request health checks.
  - Database and WordPress admin passwords are kept off process command lines (`mariadb` reads SQL from stdin; WP-CLI uses a temporary `0600` `WP_CLI_CONFIG_PATH` YAML file).
  - Monitor daemon and `monitor test-alert` load alert secrets from `/etc/awxops/monitor.env` (`0600`) and warn when an enabled channel is missing its secret.
  - `secure --ssh` without `--sshport` keeps the existing SSH port and ensures UFW allows it before restarting SSH.
  - HTTP-01 `.well-known/acme-challenge` directories stay owned by `site_user:site_user` (`02750`/`0640`) with `www-data` in the site group.
  - Per-domain FastCGI purge matches the exact host (and `www.`) instead of substrings.
  - `--wpsubdomain` vhosts include `*.domain` in `server_name`.
  - WordPress `site create` fails on permalink rewrite/flush or Redis object-cache install/enable failures, and sets `object_cache = true` only after both succeed.
  - `--dry-run` no longer writes PHP pool sizes to SQLite; shared PHP pools are written per PHP version; WooCommerce/PHP-version scaling options and ZRAM probing are shared consistently across commands.
  - `awxops cron run` passes `TMPDIR=/var/www/<domain>/tmp/wp`.
  - `site create`/`update` reject per-site `--cache-storage` with exit `2` pointing to `stack tune --cache-storage`.
  - Invoking the binary as `wo` reports `wo` in clap help and usage output.
  - `import --from-wordops` preserves `OomRisk` exit code `4`, deduplicates error detail output in `main.rs`, and replaces the unsupported `--pool=shared` hint.
- **`[general].timezone` is applied on `stack install` and `sync`**: The default is `Asia/Kolkata`. The OS timezone is set with `timedatectl` (or `/etc/localtime` if that command is missing), and PHP gets `date.timezone` for FPM and CLI. Invalid names exit `2`. After editing the timezone in `/etc/awxops/config.toml`, run `sudo awxops sync`. Existing servers keep the timezone already written in `config.toml`.
- **CLI actions are written to `/var/log/awxops/awxops.log`**: Each command appends one line with the exit code. Passwords from `--pass`, `--dbpass`, `--password`, `--admin_password`, and `secure --auth` are redacted. `awxops log show` with no flags reads this file.

## [v0.1.23] - 2026-12-26

### What Changed
- **Fixed Redis settings on Awesome Enterprise sites copied from WordOps**: `import --from-wordops` left `REDIS_HOST` and `REDIS_PORT` in `wp-config.php` at the old server's values, usually `127.0.0.1` and `6379`, where awxops's Redis doesn't listen. They now point at its socket. `REDIS_LOGGING_DB` and `redis_db` in `CONNECTIONS` now use the site's own Redis database. If `CONNECTIONS` uses several different numbers, they are kept and listed for you to check. To fix a site you already copied, see [Redis settings](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#redis-settings-in-wp-configphp).

## [v0.1.22] - 2026-12-26

### What Changed
- **Fixed `stack install` failing on Ubuntu 26.04** with `Unable to locate package php8.4-fpm`: The PHP repository awxops used has no packages for 26.04. It now uses `packages.sury.org`, from the same maintainer, on that release. Run `sudo awxops stack install --yes` again after upgrading. If you added `packages.sury.org` to `/etc/apt/sources.list.d/` yourself, remove that file first, or apt reports conflicting keys.

## [v0.1.21] - 2026-12-26

### What Changed
- **Migrate sites from a WordOps server**: On a new server with the awxops stack, `sudo awxops import --from-wordops --ssh root@<old-server>` copies HTML, PHP, MySQL and WordPress sites over SSH with their files, databases and SSL certificates. The WordOps server is only read. A site that fails is removed again from the new server. This is new and has not been tested between two real servers yet, so start with one unimportant site. See [Migrating from WordOps](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#39-migrating-from-wordops).
- **`import --from-wordops` no longer runs on the WordOps server itself**: It could not work there, and v0.1.20 and earlier recorded the sites in awxops before failing. If you ran it on a WordOps server, **don't run `awxops site delete` there, because that deletes the live site**. If you never created sites with awxops on that server, move `/var/lib/awxops/awxops.db` away instead.
- **WP-Cron stays paused on migrated sites** until you run `sudo awxops cron resume <domain>`, so scheduled emails and renewals don't run on both servers.

## [v0.1.20] - 2026-12-26

### What Changed
- **Starter code in the `default` collection**: New sites created with `--collection=default` now import the Awesome XP core modules, CSS and JS from the latest [`aw-setup`](https://github.com/WPoets/aw-setup) release, and their admin user gets the `develop_for_awesomeui` capability. On existing sites the imports run only with `--with-imports`, and never replace modules the site already has. The capability is granted there too, so a site with several administrators needs `--user=<login>` or `[wordpress].default_user`.

## [v0.1.19] - 2026-12-26

**After upgrading, run `sudo awxops sync` once** so existing servers get the new Nginx and Fail2Ban rules. It rewrites site vhosts, so keep custom rules in `/var/www/<domain>/conf/nginx/*.conf`.

**If the server is behind a load balancer or proxy other than Cloudflare, [set up visitor IPs](https://github.com/WPoets/awxops/blob/main/docs/USAGE.md#cloudflare-load-balancers-and-other-proxies) before running `sync`.** Fail2Ban's website bans now work, and could otherwise ban the proxy and take every site offline.

### What Changed
- **Fixed backup files being downloadable**: Nginx blocked names like `/.sql` but not `/dump.sql` or `/wp-config.php.bak`. WordPress sites now block copies of `wp-config.php`, database dumps, backup copies, logs and config files whatever their name. PHP and HTML sites block database dumps and backup copies.
- **Fixed login limits behind Cloudflare**: Nginx saw Cloudflare's address instead of the visitor's, so one visitor could use up the login limit for everyone on that address. The visitor's IP is now used for limits and logs, and is trusted only from Cloudflare's own ranges. A server that already sets `real_ip_header` in `/etc/nginx/conf.d/` keeps its own setup.
- **Fixed Fail2Ban never banning anyone on websites**: The login rule couldn't match a log line, the scanner rule read the wrong log, on Ubuntu 24.04 no website rule read the logs at all, and a new install didn't load the rules until a site was created. Repeated failed logins and scans are now banned for an hour. Private addresses are never banned, and your own `ignoreip` list in `/etc/fail2ban/jail.local` is respected. SSH bans were not affected.
- **Fixed `secure --wp-admin` breaking logins**: Nginx couldn't read the password file, so protected pages returned `500` even with the right password. `secure --auth` had the same problem. `sync` repairs existing sites.
- **Clearer audits (`secure --wp-audit`, `monitor audit`)**: They list the files involved, and exit with the new code `7` if they find problems or can't finish a check. A mistyped domain is an error, and both need `sudo`.
- **More reliable audits**: They report unexpected files in WordPress core folders, use checksums the site can't tamper with, detect code that runs visitor input, and no longer flag ordinary plugins for using `gzinflate()` or `str_rot13()`.

## [v0.1.18] - 2026-12-26

**After upgrading, run `sudo awxops secure --fix-perms` once** to convert existing sites.

**If you have used `site clone` on a WordPress site, repair the original first** (see below).

### What Changed
- **Fixed `site clone` using the original's live database**: Clones kept the original's `wp-config.php`, so both sites shared one MariaDB database and one Redis database, and the original's stored URLs were rewritten to the clone's domain (often hidden by the Redis object cache until it was flushed). A clone now gets its own database, Redis index, temp directory and page-cache purge worker, and any failed step stops the command. To repair a site cloned with v0.1.17 or earlier:
  1. `sudo awxops wp <original> search-replace <clone> <original> --all-tables-with-prefix --dry-run`. If it reports replacements, run it again without `--dry-run`, then `sudo awxops wp <original> cache flush`.
  2. `sudo awxops site delete <clone>` and clone again. Anything edited on the old clone was saved in the original.
- **`site clone` rejects sites it cannot clone safely**: Multisite, `--mysql`, proxy and alias sites are refused instead of silently becoming plain HTML sites. PHP, WP Rocket, Cache Enabler and WP Super Cache sites keep their type.
- **Fixed Nginx 403 on plugin/theme assets after installs and updates**: Files unpacked by WP Admin or WP-CLI got the site user's private group, which Nginx could not read. (WordPress `chmod`s the directories it creates, and Linux then drops the setgid bit the old layout relied on.) `www-data` is now a member of each isolated site's group and site files are `user:user`, so new files are readable without a follow-up permission fix. Sites still cannot read each other's files.
- **Added `awxops wp <domain> <command>`**: Runs any WP-CLI command as the site's Linux user with the right paths and temp directories. Plugin, theme and core changes also reload PHP-FPM and Nginx and purge that site's page cache.
- **Added `awxops update [<domain> | --all-sites]`**: Backs up, updates plugins and themes (`--plugins`, `--themes`, `--core`, `--exclude`), verifies the installed versions, then reloads PHP-FPM and Nginx and purges the page cache. `--check` only lists updates. Keeps the newest 3 pre-update backups per site (`--keep-backups`, `--no-backup`).
- **Fixed `backup create`**: Archives no longer include earlier backups (each one contained all previous ones), a failed database dump is now an error instead of being ignored, and `/var/www/<domain>/backups` is readable by root only.
- **Fixed re-creating a deleted site**: The site's Linux group is removed along with its user.
- **Fixed stray `OK` lines** from Redis and Fail2Ban in the output of `site create`, `site delete` and `clean`, which broke `--json`.

## [v0.1.17] - 2026-12-25

### What Changed
- **XML content imports in collections (`imports`)**: Collections can list WordPress export (WXR) files as `https://` URLs or absolute paths. They are imported in order with `wp import --authors=skip` as the site's Linux user, with the site's Redis database flushed after each file. Imports run on `site create`; on existing sites they run only with `--with-imports` (`collection apply` and `site update --collection`). Items skipped because their post type is not registered are reported as warnings.
- **Admin capabilities in collections (`admin_caps`)**: Grants extra capabilities (e.g. `develop_for_awesomeui`) to the site's admin user. On existing sites with several administrators, choose one with `--user=<login>` or `[wordpress].default_user`.

## [v0.1.16] - 2026-12-25

### What Changed
- **Default pretty permalinks (`/%postname%/`) on new WordPress sites**: Added `[wordpress].permalink_structure` (defaulting to `"/%postname%/"`, overridable in [`config.example.toml`](config.example.toml)) and updated `site create` to run `wp rewrite structure` + `wp rewrite flush` automatically (plus `wp rewrite flush` at the end of `apply_collection_to_site`) so `/wp-json/` REST & MCP OAuth routes work out of the box.

## [v0.1.15] - 2026-12-25

### What Changed
- **Fixed PHP 8.5 package list (`php8.5-opcache` removed)**: PHP 8.5 bundles OPcache directly into core (`php8.5-common` / `php8.5-fpm`), so `stack install --php85` and `stack upgrade --php85` now omit the nonexistent `php8.5-opcache` package while keeping it for PHP 8.3/8.4.
- **Upgraded default MariaDB LTS to 12.3 (`[mariadb].version`)**: Switched default upstream MariaDB repository in `sync_upstream_repos` from `11.8` to `12.3` LTS (supported until June 2029) and made `[mariadb].version` configurable in `/etc/awxops/config.toml` ([`config.example.toml`](config.example.toml)).

## [v0.1.14] - 2026-12-24

### What Changed
- **Fixed SSH custom port (`--sshport`) on Ubuntu 22.10+ / 24.04 `ssh.socket` systems**: When `ssh.socket` is active or enabled, `awxops secure --ssh --sshport=<port>` now writes `/etc/systemd/system/ssh.socket.d/00-awxops-listen.conf`, reloads systemd, restarts `ssh.socket` and `ssh.service`, and verifies the new port is listening before removing `ufw allow 22/tcp`.

## [v0.1.13] - 2026-12-24

### What Changed
- **Fixed Nginx 403 on plugin/theme static assets (`tmp/wp` setgid + `WP_TEMP_DIR`)**: Isolated sites now separate private PHP sessions (`/var/www/<domain>/tmp`, `0750 user:user`) from WordPress/WP-CLI unpacks (`/var/www/<domain>/tmp/wp`, setgid `2750 user:www-data`), configured `WP_TEMP_DIR` in `wp-config.php`, updated PHP-FPM `upload_tmp_dir` / `sys_temp_dir` / `TMPDIR`, and passed `TMPDIR` to WP-CLI so plugins/themes installed or updated in WP Admin inherit group `www-data`.
- **Added `awxops secure --fix-perms [domain]`**: Re-enforces webroot (`user:www-data` `2750`/`0640`), `wp-config.php` (`0600`), setgid `/var/www/<domain>/tmp/wp` (`2750`), and `WP_TEMP_DIR` across one or all managed sites.

## [v0.1.12] - 2026-12-24

### What Changed
- **Fixed Fail2Ban `allowipv6` warning placement**: Moved `allowipv6 = auto` out of `/etc/fail2ban/jail.d/awxops.conf` (`[DEFAULT]`) into `/etc/fail2ban/fail2ban.d/awxops.conf` (`[Definition]`), written by `stack install` and `secure --ssh`.
- **Immediate WordPress login output on `site create`**: Prints `WordPress Admin: <user> / <pass>` right after `wp core install` completes so subsequent `-le` or `--collection` failures never hide the generated admin credentials.
- **Transient DNS/network retry for WP/GitHub installs**: Automatically retries transient network errors (`Resolving timed out`, `HTTP 429/502/503/504`, connection resets/timeouts) up to 3 times inside `install_wp_item`.

## [v0.1.11] - 2026-12-24

### What Changed
- **Raw PHP expression `{ raw = "..." }` support & default `CONNECTIONS` constant**: Added `{ raw = "<php_expr>" }` TOML value support in `[wp_config]` / `[wordpress.wp_config]` (expanding placeholders such as `{redis_db}` and writing unquoted via `wp config set --raw`), and added `CONNECTIONS` (`cdn_code` pointing to `https://cdn.getawesomestudio.com/code` with `'redis_db'=>{redis_db}`) to [`collections/default.toml`](collections/default.toml) and [`config.example.toml`](config.example.toml).

## [v0.1.10] - 2026-12-24

### What Changed
- **Dynamic `{dynamic_site_url}` & `LOG_EXCEPTIONS = false` in `default` collection**: Switched `SITE_URL` and `HOME_URL` in [`collections/default.toml`](collections/default.toml) to the PHP-8-safe dynamic expression `((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? '<domain>')` (written unquoted with `--raw`), added `LOG_EXCEPTIONS = false`, and preserved dynamic `$_SERVER` constants during `-le` / `--le=purge` URL updates.

## [v0.1.9] - 2026-12-24

### What Changed
- **Required WordPress username/email & no-`admin` policy**: Removed `awxadmin` / `admin@<domain>` fallbacks from `site create` and `secure --wp-admin`. WordPress site creation now requires an explicit username and email (`--user` / `--email`, `[wordpress].default_user` / `default_email` in `/etc/awxops/config.toml`, or interactive TTY prompt with confirmation to save defaults), auto-populates empty saved defaults when passed via CLI, and rejects any username equal to, starting with, or ending with `admin`.

## [v0.1.8] - 2026-12-24

### What Changed
- **Configurable `wp-config.php` constants (`[wordpress.wp_config]` & `[wp_config]`)**: Added `wp_config` constant mapping to `/etc/awxops/config.toml` ([`config.example.toml`](config.example.toml)) and collection TOMLs ([`collections/default.toml`](collections/default.toml)) with placeholder expansion (`{site_url}`, `{domain}`, `{scheme}`, `{redis_db}`) and automatic `--raw` handling for booleans, numbers, and `{redis_db}` while preserving existing constants in `wp-config.php`.

## [v0.1.7] - 2026-12-24

### What Changed
- **Fixed `awesome-xp` activation constants (`wp-config.php`)**: Before installing/activating collections containing `awesome-xp`, `awxops` now ensures `SITE_URL`, `HOME_URL`, `REDIS_HOST`, `REDIS_PORT`, `REDIS_DATABASE_GLOBAL_CACHE`, and `REDIS_DATABASE_SESSION_CACHE` are defined in `wp-config.php`, and keeps `SITE_URL` / `HOME_URL` synced on `-le` / `--le=purge` updates.
- **Fixed `activate_theme` for GitHub/local themes**: When `activate_theme` matches an already-installed theme directory under `wp-content/themes/<slug>` (such as `monomyth-fse` installed from `themes`), `awxops` now runs `wp theme activate <slug>` instead of calling `wp theme install` against WordPress.org.

## [v0.1.6] - 2026-12-24

### What Changed
- **GitHub release URL resolution for collections**: `plugins`, `inactive_plugins`, `themes`, and `activate_theme` now resolve GitHub release/repo specs (`https://github.com/<owner>/<repo>/releases/latest`, `/releases/tag/<tag>`, repo URL, or `github:<owner>/<repo>[@tag]`), preferring uploaded `.zip` assets or normalizing GitHub tag tarballs to the `<repo>` directory slug.
- **Built-in opt-in `default` collection & canonical config (`collections/default.toml`, `config.example.toml`)**: Ships an opt-in `default` collection (`awesome-xp`, `wordpress-seo`, `custom-post-type-ui`, `smtp`, `wordpress-importer`, `acrossai-abilities-manager`, `acrossai-mcp-manager`, `advanced-custom-fields`, `two-factor`, and `monomyth-fse`), normalizes `https://wordpress.org/plugins/<slug>/` and `/themes/<slug>/` URLs, initializes `/etc/awxops/config.toml` from the documented template on fresh `stack install`, and uploads `config.example.toml` + `default.toml` as GitHub Release assets.

## [v0.1.5] - 2026-12-24

### What Changed
- **Added standardized WordPress plugin & theme collections (`awxops collection`)**: Define reusable bundles under `[wordpress.collections.<name>]` in `/etc/awxops/config.toml` or `/etc/awxops/collections/<name>.toml` (supporting wp.org slugs, local `.zip` files, and HTTPS `.zip` URLs, `inactive_plugins`, `activate_theme`, and `remove_default_plugins`).
- **Multi-server collection CLI & `site create` integration**: Added `awxops collection <list|show|add|remove|apply>` (including `--from <path_or_url>` and `--set-default` / `--all-sites`) plus `--collection` and `--no-collection` on `site create` / `site update`. When `[wordpress].default_collection` is set, every new WordPress site receives the collection automatically as the site's unprivileged Linux user.
- **Automatic WordPress `home`/`siteurl` HTTPS sync**: `site create -le` and `site update -le` / `--le=purge` now update WordPress's `home` and `siteurl` options to `https://` or `http://` automatically to prevent redirect loops.

## [v0.1.4] - 2026-12-23

### What Changed
- **Added `--phpredisadmin` stack option**: Installs `phpRedisAdmin` (`v1.29.0`) with `predis` (`v3.8.2`) under `/var/www/22222/htdocs/cache/redis/phpRedisAdmin`, preconfigured for the `/run/redis/redis-server.sock` Unix socket across all 64 databases (`0..63`) without requiring Composer.
- **Dedicated `22222` PHP-FPM pool**: Backend tools (`--adminer`, `--phpmyadmin`, `--phpredisadmin`) now run on a dedicated zero-idle `ondemand` pool (`/run/php/php<ver>-fpm-22222.sock`, `max_children = 2`) instead of relying on `-shared.sock`, and warn when `/etc/awxops/htpasswd/22222` is not yet configured.
- **Scoped single-item `stack install`, `stack upgrade`, and `stack remove`**: Passing component flags (such as `--composer`, `--wpcli`, `--phpredisadmin`, `--nginx`, or `--php85`) now installs, upgrades (`apt-get install --only-upgrade`, `wp cli update`, `composer self-update`), or removes only the requested component instead of touching unrelated services or running a full `dist-upgrade`.
- **Fail2Ban IPv6 default**: Added `allowipv6 = auto` under `[DEFAULT]` in `/etc/fail2ban/jail.d/awxops.conf` to silence the Fail2Ban reload warning.

## [v0.1.3] - 2026-12-23

### What Changed
- **Zero-idle PHP-FPM health pool (`00-awxops-ping.conf`)**: Writes a minimal `ondemand` `[awxops-ping]` pool (`max_children = 1`, `0` workers at idle) so `php-fpm -t` and service startup succeed before any sites are created.
- **Clean post-install service activation**: Explicitly enables and restarts `nginx`, `php-fpm`, `mariadb`, and `redis-server` after `apt-get install` so newly written `php.ini`, `99-awxops.cnf`, `awxops.conf`, and systemd drop-ins take effect immediately.
- **Fail2Ban empty glob fix**: Added `/var/log/nginx/access.log` to `[awxops-wplogin]` and pre-created `/var/log/nginx/{access,error}.log` so `fail2ban` starts cleanly when no `/var/www/*/logs/access.log` files exist yet.

## [v0.1.2] - 2026-12-23

### What Changed
- **Added `awxops self-update`**: Checks GitHub Releases (`--check`), downloads `awxops-linux-<amd64|arm64>` + `SHA256SUMS.txt` (`--version`, `--force`, `--dry-run`, `--json`), verifies the SHA-256 digest, and atomically replaces the running binary.

## [v0.1.1] - 2026-12-23

### What Changed
- **One-command installer (`install.sh`)**: Added `install.sh` (uploaded directly as a GitHub Release asset to avoid `raw.githubusercontent.com` TLS/ISP blocks) with `--version`, `--wo`/`--no-wo`, `--stack`, and SHA-256 verification, and isolated `/etc/os-release` in a subshell so Ubuntu's `VERSION` does not override the release tag variable.
- **Fixed Redis & MariaDB APT keyrings**: Switched Redis key fetch from retired `https://packages.redis.io/gpg` (`403`) to `https://packages.redis.io/keys/deb`, dearmored MariaDB's ASCII-armored `mariadb_release_signing_key.pgp`, enforced `0644` keyring permissions, and ensured `curl` + `gnupg` exist before syncing repos.
- **Fixed `nginx.org` install staging**: Created Nginx directories (`modules-enabled`, `conf.d`, `common`, `snippets`, `sites-available`, `sites-enabled`), removed `nginx.org`'s `conf.d/default.conf` inside the transaction so `nginx -t` avoids duplicate `default_server` errors, ensured `/run/redis` ownership, and re-staged configs after `apt_install`.

## [v0.1.0] - 2026-12-23

### What Changed
- **Initial release of `awxops`**: Single-binary Rust WordOps-compatible LEMP + WordPress provisioning, scaling, hardening, and monitoring CLI targeting Ubuntu 22.04/24.04/26.04 LTS and Debian 12/13 (`amd64` & `arm64`).
- **Core subsystems**: `clap` CLI + `wo` compatibility & `-le` flag normalizer, `/etc/awxops/config.toml` & continuous RAM scaling engine (`1gb`..`16gb+` + PHP worker budget allocator), SQLite state DB (`/var/lib/awxops/awxops.db`), Askama templates, private mount-namespace config validator + atomic rollback guard, native ACME HTTP-01/Cloudflare DNS-01 + pinned `acme.sh` fallback, FastCGI purge queue (`O_NOFOLLOW`), WP-Cron runner, `db tune/optimize/slowlog`, `secure`, `monitor` daemon + alerts, `backup/restore`, `site clone`, and `import --from-wordops`.
- **Docs & CI/Release automation**: Added [docs/USAGE.md](docs/USAGE.md), updated [README.md](README.md) with Ubuntu install and usage guides, and added GitHub Actions CI + cross-compiled `amd64`/`arm64` release workflows.
