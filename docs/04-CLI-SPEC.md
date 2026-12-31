# WordOps-Compatible CLI & State Database Specification

## 1. CLI Design & WordOps Compatibility

- **Binary Name:** `awxops`
- **Optional WordOps Symlink:** `ln -s /usr/local/bin/awxops /usr/local/bin/wo` (when invoked as `wo`, `awxops` honors `argv[0]` compatibility mode seamlessly).
- **WordOps Legacy Flag Normalizer (`main.rs`):** Before `clap` v4 parses CLI flags, `awxops` normalizes WordOps's single-dash multi-letter `-le` / `-le=*` flag into `--le` / `--le=*` (since `clap` treats `-le` as `-l -e`).
- **Global Flags (available on all subcommands):**
  - `--json`: Output structured JSON response (`{ "status": "ok", "data": ..., "warnings": [] }`).
  - `--dry-run`: Print execution plan, config diffs, and package commands without mutating the system.
  - `-y`, `--yes` / `--non-interactive`: Skip confirmation prompts (required for automation/AI agents).
  - `--profile <1gb|2gb|4gb|8gb|16gb|auto>`: Override detected hardware RAM/CPU auto-scaling profile (default: `auto`).
  - `-v`, `--verbose` / `-q`, `--quiet`: Control log verbosity.

### Standard Exit Codes
| Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | General runtime error |
| `2` | Invalid CLI arguments or conflicting flags |
| `3` | Permission error (must run as root / `sudo`) |
| `4` | Pre-flight or config validation failed (`nginx -t`, `php-fpm -t`, insufficient RAM/disk) |
| `5` | Target resource not found (site/stack/service missing) |
| `6` | External command failure (`apt-get`, `wp`, `acme.sh`, `systemctl`) |
| `7` | A WordPress audit or vulnerability check ran, but found problems or could not finish a check. With `--json`, `status` is still `ok` and each site has its own `ok` field |

### `--json` Output Shape
Success:
```json
{ "status": "ok", "data": { }, "warnings": [] }
```
Failure (the process exits with the same code as `error.code`):
```json
{
  "status": "error",
  "error": {
    "code": 4,
    "kind": "config_validation_failed",
    "message": "nginx -t failed for example.com",
    "detail": "nginx: [emerg] unknown directive ..."
  },
  "warnings": []
}
```
- `kind` is a stable snake_case name for the error type (`config_validation_failed`, `oom_risk`, `apt_lock_timeout`, `site_not_found`, …). `message` is for people and may change between releases.
- With `--dry-run`, `data` holds the plan: `{ "dry_run": true, "plan": [ { "action": "write", "path": "...", "diff": "..." }, { "action": "run", "command": "..." } ] }`.
- JSON goes to stdout; logs and progress go to stderr, so stdout always parses.

---

## 2. Command Reference & Flag Matrix

### 2.1 `awxops stack` (Server Stack Provisioning & Tuning)
```text
awxops stack install [FLAGS]
awxops stack remove [FLAGS]
awxops stack purge [FLAGS]
awxops stack upgrade [FLAGS]
awxops stack status
awxops stack reset [FLAGS]
awxops stack tune [FLAGS]
```
**Component Flags (`install`, `remove`, `purge`, `upgrade`, `reset`):**
- *(no flags on `install`)*: Installs the **Optimal Auto-Scaled LEMP + Redis Bundle** (`--nginx`, `--php`, `--mysql`, `--redis`, `--wpcli`, `--ufw`, `--fail2ban`, `--monitor`, plus swap/zram/sysctl tuning scaled to detected RAM, with 1 GB as minimum benchmark). Note: Unlike WordOps, **Netdata, phpMyAdmin, and Adminer are NOT installed by default** to save 200+ MB RAM.
- `--nginx` : Upstream `nginx.org` (or native distro `nginx`) with HTTP/2, HTTP/3 (`quic`), Gzip, and FastCGI cache zones (`--nginx-repo=nginx_org|distro`).
- `--php` / `--php83` / `--php84` / `--php85` : PHP-FPM (default `8.4`) + common WordPress extensions (`curl, gd, imagick, intl, mbstring, mysql, redis, xml, zip, bcmath, opcache`). Older WordOps flags (`--php74` … `--php82`) still parse, but exit `2` with an end-of-life message.
- `--mysql` / `--mariadb` : **MariaDB** (preferred SQL engine; `--mysql` kept for WordOps parity) + hardware-scaled `99-awxops.cnf` (NVMe/SSD IOPS & RAM auto-tuned).
- `--redis` : **Redis** (mandatory core component) configured with Unix socket, `activedefrag`, `save ""` cache discipline, and RAM-scaled `maxmemory` (`--redis-persist` enables RDB/AOF on `>= 2 GB`). Redis can't be left out of the stack: `stack remove --redis` and `stack purge --redis` exit `2`. Redis goes only when the whole stack is removed.
- `--wpcli` : Latest WP-CLI binary (`/usr/local/bin/wp`).
- `--composer` : PHP Composer.
- `--ufw` : Configure UFW / `nftables` firewall (ports `22`, `80`, `443`).
- `--fail2ban` : Fail2Ban with SSH + WP login jails, banning through `nftables` sets.
- `--monitor` : Enable `awxops-monitor.service` (<10 MB RSS telemetry & watchdog).
- `--adminer` : Install Adminer behind protected backend port `22222` (IP/BasicAuth gated).
- `--phpmyadmin` : Install phpMyAdmin behind protected backend port `22222`.
- `--phpredisadmin` : Install phpRedisAdmin behind protected backend port `22222`, pointed at the Redis Unix socket.
- `--all` : Full stack including Composer + Adminer (on `reset`, regenerates clean configs for Nginx, PHP, MariaDB, and Redis).

**Tuning Flags (`awxops stack tune`, also aliased as `awxops tune`):**
- `--profile=auto|1gb|2gb|4gb|8gb|16gb` : Recompute and apply service allocations for current/target RAM.
- `--cache-valid=<200_ttl,inactive,301_404_ttl>` : Set global FastCGI cache TTLs (e.g., `1h,20m,10m`, adapting Webinoly's cache-valid feature into WordOps flag syntax).
- `--cache-storage=<disk|tmpfs>` : FastCGI cache backend (`disk` `/var/cache/nginx` default; `tmpfs` dedicated `/var/cache/nginx-tmpfs`).
- `--db-heavy` / `--strict-acid` / `--redis-persist` / `--no-jit` / `--apply`.

---

### 2.2 `awxops site` (Website Lifecycle Management)
```text
awxops site create <domain> [FLAGS]
awxops site update <domain> [FLAGS]
awxops site delete <domain> [--no-prompt] [--files] [--db]
awxops site list [--json]
awxops site info <domain> [--json]
awxops site show <domain>
awxops site edit <domain>
awxops site enable <domain>
awxops site disable <domain>
awxops site cd <domain>                 # Requires `eval "$(awxops shell-init)"`
awxops site clone <source_domain> <target_domain> [--staging]
```

**Site Type Flags (Mutually Exclusive):**
If no site-type flag is given, `site create` provisions `--html`.
- `--html` : Static HTML site (no PHP, no DB).
- `--php` : Pure PHP site (no DB).
- `--mysql` : PHP + MariaDB database + user.
- `--wp` : Standard WordPress (no page cache; OPcache + Redis object cache).
- `--wpfc` : WordPress + **Nginx FastCGI Page Cache** + **Redis Object Cache**. Edited content is purged automatically through the awxops purge queue (03 §2.6); `awxops clean --fastcgi` purges by hand.
- `--wpredis` : WordOps compatibility flag. On default upstream `nginx.org` builds (which omit `srcache`/`redis2`), maps to `--wpfc` with a notice; uses Nginx `srcache`+`redis2` only when a module-enabled Nginx repo is explicitly configured.
- `--wprocket` : WordPress + WP-Rocket compatible Nginx rules (`/etc/nginx/common/wprocket.conf`).
- `--wpce` : WordPress + Cache Enabler (*plugin-specific Nginx rules planned for a future release*; currently uses `wpcommon-php.conf` + Redis object cache).
- `--wpsc` : WordPress + WP Super Cache (*plugin-specific Nginx rules planned for a future release*; currently uses `wpcommon-php.conf` + Redis object cache).
- `--wpsubdir` / `--wpsubdomain` : WordPress Multisite (subdirectory or subdomain).
- `--proxy=<host:port>` : Reverse proxy vhost (e.g., Node/Rust/Go app on `127.0.0.1:3000`).
- `--alias=<target_domain>` : 301 redirect alias to an existing site.

Every WordPress type (`--wp`, `--wpfc`, `--wpredis`, `--wprocket`, `--wpce`, `--wpsc`, `--wpsubdir`, `--wpsubdomain`) gets the Redis object cache: the `redis-cache` plugin, pointed at the Unix socket and the site's own Redis database.

**PHP, Cache & Isolation Modifiers:**
- `--php83` / `--php84` / `--php85` (or `--php=8.4`)
- `--pool=<isolated|shared>` : Isolated Linux user + dedicated `ondemand` pool (default) vs shared pool for ultra-dense multi-site. `site update --pool=isolated` creates the user and gives it the site's files.
- `--pm=<ondemand|dynamic>` : Override pool process manager.
- `--woo` : Apply WooCommerce profile (`memory_limit=256M`, cart/checkout cache bypasses).
- `--redis` : Accepted for WordOps scripts. It changes nothing, because every WordPress site already gets the Redis object cache.
- `--cache=<on|off>` : Convenience alias on `site update` for switching between `--wpfc` (`on`) and `--wp` (`off`), while keeping WordOps's `site update <domain> --wpfc` / `--wp` as the primary syntax.
- `--cache-valid=<200_ttl,301_404_ttl>` : Override per-site FastCGI cache TTLs (e.g., `1h,10m`); global `inactive` is set via `awxops stack tune --cache-valid=...`.
- `--cache-storage=<disk|tmpfs>` : WordOps compatibility flag. FastCGI cache files live in one shared Nginx zone, so the backend is server-wide. Set it with `awxops tune --cache-storage=disk|tmpfs --apply` (`disk` `/var/cache/nginx`, `tmpfs` `/var/cache/nginx-tmpfs`).

**SSL & Security Flags:**
- `-le` / `--letsencrypt` : Issue Let's Encrypt TLS cert (`www` + apex SANs) via HTTP-01 with the native client (`--force` forces reissue).
- `--letsencrypt=wildcard` / `--le=wildcard` : Issue wildcard cert via DNS-01. `--dns=dns_cf` uses the native client and the Cloudflare API; any other acme.sh provider name (`--dns=dns_hetzner`, `--dns=dns_aws`, …) installs the pinned `acme.sh` on first use (02 §4.7). Without `--dns`, exits `2`.
- `--le=purge` / `--le=clean` : Remove Let's Encrypt cert & revert vhost cleanly to HTTP.
- `--hsts[=<on|off|subdomains>]` : `Strict-Transport-Security` header for one year. New sites with a certificate get it by default, without subdomains; `--hsts=off` leaves it out, and `--hsts=subdomains` adds `includeSubDomains`. Sites created before v0.2.0 keep what they had.
- `--xmlrpc=<on|off>` : Default `off` (blocked in Nginx).

**Hardening Flags (`site create` and `site update`):**

What each one does is in [05 §1](05-SECURITY-MONITORING.md). New sites start from `[security]` in `config.toml` (02 §4.5). Sites created before v0.2.0 start with `--waf=log`, `--php-allowlist=log`, rate limits on, `--csp=report` and everything else off.

| Flag | Values | New site | Effect |
| :--- | :--- | :--- | :--- |
| `--waf` | `block`, `log`, `off` | `block` | Request filter for attacks in URLs and for scanners |
| `--waf-skip` | `sqli,xss,traversal,nullbyte,linebreak,sysfile,rce,scanner` or `none` | `none` | Rules that don't apply to this site |
| `--waf-skip-path` | URL path prefixes or `none` | `none` | Paths that the filter ignores |
| `--php-allowlist` | `block`, `log`, `off` | `block` | Only WordPress's own entry points can be opened as PHP files |
| `--php-allow-path` | files, folders ending in `/`, or `none` | `none` | Other PHP files that this site needs |
| `--rate-limits` | `on`, `off` | `on` | Limits on the REST API, `admin-ajax.php`, comments and connections |
| `--login-ip` | addresses, CIDRs or `off` | `off` | Only these addresses can open the login page and WP Admin |
| `--hide-users` | `on`, `off` | `on` | No usernames for visitors who aren't logged in |
| `--app-passwords` | `on`, `off` or roles | `on` | WordPress application passwords |
| `--require-2fa` | `on`, `off` | `on` | Administrators and editors must set up two-factor login |
| `--admin-alerts` | `on`, `off` | `on` | Alert when an administrator is added or changed |
| `--lock-batch-api` | `on`, `off` | `on` | Only logged-in users can send batches to the REST API |
| `--readonly-code` | `on`, `off` | `on` | PHP can't change WordPress, plugins or themes |
| `--writable` | directories below `htdocs` or `none` | `none` | Exceptions to `--readonly-code` |
| `--egress-filter` | `on`, `off` | `on` | PHP can't reach cloud metadata, private networks or local services |
| `--redis-isolation` | `on`, `off` | `off` | The site has its own Redis instance |
| `--csp` | `report`, `enforce`, `off` | `report` | Content Security Policy |
| `--csp-policy` | a policy or `default` | `default` | The policy itself |
| `--cloudflare-only` | `on`, `off` | `off` | Refuse visitors who don't come through Cloudflare |
| `--auto-update` | `off`, `all` or `core,plugins,themes` | `off` | Nightly updates after a backup |
| `--auto-update-exclude` | slugs or `none` | `none` | Plugins and themes that nightly updates leave alone |

- `--readonly-code`, `--egress-filter` and `--redis-isolation` need the site's own Linux user, so with `--pool=shared` they are off by default and exit `2` when turned on.
- `--readonly-code`, `--redis-isolation`, `--hide-users`, `--app-passwords`, `--require-2fa`, `--admin-alerts`, `--lock-batch-api`, `--php-allowlist` and `--auto-update` apply to WordPress sites only.
- `site clone` copies the settings. `site info` shows them.

**WordPress Provisioning Flags:**
- `--user=<username>` : WordPress administrator login. Required on a non-interactive create, unless `[wordpress].default_user` is set. Usernames equal to, starting with, or ending with `admin` are refused. On an interactive TTY, `awxops` prompts.
- `--pass=<password>` (default: cryptographically random 20-char password, printed at create time)
- `--email=<email>` : Required on a non-interactive create, unless `[wordpress].default_email` is set. On an interactive TTY, `awxops` prompts.
- `--title=<site_title>`
- `--prefix=<wp_prefix>` (default: randomized 5-char prefix `wp_<rand>_` or `wp_` when `--wo-compat`)
- `--vhostonly` : Provision Nginx vhost + DB without installing WP files (for migrations).
- `--wo-compat` : Use WordOps defaults where `awxops` differs. Currently this means table prefix `wp_` instead of a random one.

---

### WordPress: WP-CLI & Updates
```bash
awxops wp <domain> <wp-cli command...>  # Any WP-CLI command as the site's Linux user
awxops update <domain> | --all-sites    # Back up, then update plugins + themes
  [--check] [--plugins] [--themes] [--core] [--exclude=<slug,...>] [--no-backup] [--keep-backups=<n>]
```
Plugins and themes that came from GitHub releases are compared with the newest release and replaced by it. Their repository is kept in the state database (`github_<slug>`). An item installed as a fixed release is reported as `pinned` and not updated.

### 2.3 `awxops clean` (Cache Clearing)
```text
awxops clean [FLAGS] [<domain>]
```
- `--fastcgi` *(default if no flag given)* : Purge Nginx FastCGI cache (`/var/cache/nginx` or `/var/cache/nginx-tmpfs`, all sites or specific `<domain>`). All sites share one cache zone, so a per-domain purge walks the cache and deletes the files whose `KEY:` line names that domain. If Awesome Cache on Cloudflare is installed, also runs `wp weo purge --all` for each affected WordPress site.
- `--fastcgi --queue <domain>` : Internal. Processes the site's purge queue; started by `awxops-purge@<domain>.service` (03 §2.6). Cloudflare is not purged here: the mu-plugin already requested that in WordPress.
- `--redis` : Flush Redis cache (`FLUSHALL`, or `FLUSHDB` on the site's own Redis database when `<domain>` is given).
- `--opcache` : Reset OPcache with a graceful PHP-FPM reload (`systemctl reload php<ver>-fpm`; running requests finish first). Every pool of a PHP version shares one OPcache, so this resets it for all sites on that version; `<domain>` only picks the version.
- `--all` : Purge FastCGI + Redis + OPcache.

---

### 2.4 `awxops secure` (Server & Backend Hardening)
```text
awxops secure [FLAGS]
```
- `--auth <user> <pass>` : Set/update HTTP Basic Auth for the `22222` backend tools vhost.
- `--port <port>` : Change backend vhost port (default: `22222`).
- `--ip <cidr[,cidr...]>` : Restrict backend `22222` (and optional SSH) access to allowlisted IPs.
- `--ssh` : Harden `/etc/ssh/sshd_config.d/00-awxops.conf` (03 §7.1; disable root password login, disable `PermitEmptyPasswords`, `MaxAuthTries 3`, `X11Forwarding no`).
- `--sshport <port>` : Change SSH port and update firewall rules atomically before restarting `sshd`.
- `--allowpassword` : Keep SSH password authentication enabled during `--ssh` hardening.
- `--wp-admin [<domain>] [--user=<u_name> --pass=<p_word>] [--off]` : Add/remove optional HTTP Basic Auth gate in front of `wp-login.php` & `/wp-admin/` (excluding `admin-ajax.php`), following `wo secure --auth` syntax.
- `--wp-audit [<domain>] [--full] [--accept-changes]` : Audit one WordPress site, or all (05 §2.3). Exits `7` if it finds problems. `--full` looks for suspicious code in every PHP file and in the site's `tmp` folder, not only in files that changed since the last audit. `--accept-changes` records the current `wp-config.php`, must-use plugins, drop-ins, administrators, other PHP files and suspicious code as correct.
- `--host-audit [--accept-changes]` : Report SSH keys, scheduled jobs, systemd units, `sudo` rights and privileged users that are new or changed since you accepted them (05 §2.3). The first run accepts what it finds, except a second account with UID 0. Exits `7` if it finds something or can't finish a check.
- `--scan-folder <folder>` : Look for suspicious code in every PHP file of a folder that isn't a site, such as an unpacked backup. Exits `7` if it finds any or can't read a file. Changes nothing.
- `--collect-evidence [<domain>] --output <file.tar.gz> [--since <date>] [--until <date>] [--max-size <size>]` : Save processes, connections, scheduled jobs, SSH keys, changed files, logs and audit results in one archive, before you clean up or rebuild a hacked server (05 §2.6). Covers the server and one site, or all sites. Changes nothing else, and isn't written to the `awxops` log either. Default: the last 30 days and at most `2G` before compression. Refuses an existing file, and any folder below `/var/www`. A source that can't be read is listed in the output and in `manifest.json`, and doesn't change the exit code. If the archive itself can't be finished, it exits `1` and keeps what was saved.
- `--vuln-check [<domain>]` : Look up the installed plugins and themes of one site, or all, on wpvulnerability.net, and check Awesome XP and Awesome Enterprise against their first safe versions (05 §2.3). Exits `7` if any is vulnerable.
- `--harden [<domain>] [--waf=log]` : Raise the security settings of one WordPress site, or all, to what new sites start with (`[security]`, and HSTS if the site has a certificate). Never weakens a setting and keeps exceptions. `--waf=log` makes the request filter and the PHP allowlist only log. Refuses `--readonly-code` and `--egress-filter` for a site without its own Linux user and names the command that gives it one. Stops with exit `6` if a home page breaks, and prints how to undo it.
- `--reset-2fa <domain> --user=<user>` : Remove a WordPress user's two-factor settings after they lost their device.
- `--rotate-secrets [<domain>]` : After a break-in, give one WordPress site, or all, a new database password and new salts, give its administrators new random passwords, delete all application passwords and log everybody out. Asks first, or needs `--yes`. The new passwords are not shown. Lists the names of other secrets in `wp-config.php`, which you replace yourself. If WordPress doesn't work with the new database password, the old one is put back. Exits `6` if a site failed; the others are still changed.
- `--log-forward <host:port> --log-ca <file> [--log-cert <file> --log-key <file>]` : Send the security logs and the `awxops` command log to another server over TLS (05 §2.7). `--log-forward=off` stops it.
- `--log-access <all|off|domain,...> [--log-queries]` : Also send the access logs of every site, or of some. Off by default. Needs `--log-forward`, in the same command or an earlier one. Query strings are left out unless you add `--log-queries`.
- `--fix-perms [<domain>]` : Restore the ownership and modes of a site's files, or of every site.

---

### 2.5 `awxops maintenance`, `info`, `log`, `sync`, `db`, `ssl`, `cron`, `monitor`, `backup`
All extensions strictly follow WordOps's `<noun> <verb> [<target>] [--flags]` convention:
- `awxops maintenance [--security-only] [--sync-repos] [--daily]`: Snapshots managed configs (`/etc/awxops`, `/etc/nginx`, `/etc/php`, `/etc/mysql`, `/etc/redis`) to `/var/backups/awxops/pre-upgrade-<timestamp>.tar.zst` (mode `0600`), then runs safe non-interactive `apt update && apt dist-upgrade` (`--force-confold`), `autoremove`, and `autoclean` (log rotation/purging is handled by the installed logrotate rules); `--sync-repos` refreshes upstream Nginx/PHP/MariaDB/Redis APT GPG keys and source lists (`amd64` & `arm64`). `--daily` runs the nightly checks, automatic WordPress updates and reports instead (05 §2.3); `awxops-daily.timer` starts it at about 04:00.
- `awxops info [--nginx] [--php] [--mysql] [--redis] [--ram] [--arch] [--json]`: Snapshot of architecture (`amd64`/`arm64`), page size, versions, RAM usage per service, PHP limits, InnoDB pool, cache hit stats.
- `awxops log show [<domain>] [--nginx] [--php] [--mysql] [--error] [--access] [--lines=100] [--follow]`: Tail or inspect logs cleanly. With no domain or service flags, shows `/var/log/awxops/awxops.log` (CLI action audit log; passwords are redacted).
- `awxops sync`: Synchronize SQLite site/SSL state with Nginx vhosts and issued certificates (WordOps `wo sync` parity), refresh the shared Nginx files (`common/`, `snippets/`, `conf.d/`), timers, jails and the monitor after a self-update, and apply `[general].timezone` to the OS and PHP.
- `awxops db tune [--apply] [--strict-acid] [--json]`: Analyzes live MariaDB runtime metrics (InnoDB buffer-pool hit rate, tmp disk tables, max connections) and applies hardware-scaled best-practice tuning.
- `awxops db optimize [<domain>] [--convert-innodb] [--clean-transients] [--json]`: Audits `wp_options` autoload bloat, checks indexes, converts MyISAM -> InnoDB, and runs `mariadb-check --optimize`.
- `awxops db slowlog [<domain>] [--lines=50]`: Summarizes slowest queries from MariaDB slow query log.
- `awxops ssl renew [<domain>] [--force]`: Automated renewal entrypoint invoked twice daily by `awxops-ssl-renew.timer` (reloads Nginx atomically when certs renew).
- `awxops cron run [<domain>]`: Runs due WP-Cron events for every active WordPress site (or one), one site at a time, each as its own site user. Invoked every 5 minutes by `awxops-wpcron.timer`; safe to run by hand.
- `awxops monitor <status|top|daemon|test-alert|audit>`: Live resource dashboard, background watchdog daemon control, and security audit.
  - `awxops monitor test-alert`: Sends a synthetic alert to every enabled alert channel. With Microsoft Teams enabled ([05 §2.4.1](05-SECURITY-MONITORING.md#241-microsoft-teams-adaptive-cards)), it sends an Adaptive Card and includes `teams` in the `--json` output's `delivered_channels` when the webhook accepts it. A Teams failure adds a redacted warning to `warnings`.
- `awxops backup <create|list|restore> [<domain>]`: Low-I/O `nice -n 19 ionice -c3` DB dump + `zstd` archive in `/var/www/<domain>/backups`.
- **Off-site backups** (design and what is built so far: [08](08-BACKUPS.md)): Encrypted backups to Backblaze B2 with `--dest=b2`. Moving older backups to Amazon S3 is not implemented, so `--dest=s3` exits `2`.
  - `awxops backup b2-template`: Prints the B2 bucket settings, lifecycle rules and restricted application-key settings.
  - `awxops backup aws-template` *(postponed)*: Prints a CloudFormation template for the S3 archive bucket, lifecycle rules and limited IAM user.
  - `awxops backup init --bucket=<b2-bucket> --kit-out=<path>`: Checks the B2 bucket and key, creates the repository, runs the first backup and writes the recovery kit to a protected file. Exits `4` if the key can permanently delete old versions. Reads the key from `B2_ACCOUNT_ID` and `B2_ACCOUNT_KEY`, or asks for it.
  - `awxops backup confirm-kit`: Confirms that the recovery kit is stored somewhere else.
  - `awxops backup archive enable --bucket=<s3-bucket> --region=<region> --archive-recipient=<public-key> --kit-out=<path>` *(postponed)*: Checks the S3 archive bucket and key, enables migration and issues an updated recovery kit.
  - `awxops backup policy <domain> [--every <frequency>] [--retention <days>d] [--keep-all[=true|false]] [--heartbeat-url-env <name>] [--show] [--reset] [--dry-run]`: Shows or changes a site's backup policy. Frequencies: `2h`, `4h`, `6h`, `12h`, `1d`, `7d`, `15d`, `30d`. Retention: 180–365 days. *(Postponed: `--archive-storage`, `--wordpress-mode`.)*
  - `awxops backup create [<domain>] --dest=b2 [--protect]`: Backs up now to B2. `--protect` keeps the backup for at least 30 days.
  - `awxops backup run`: Does whatever is due (backups, retention, checks, test restore). Started by `awxops-backup.timer` every 15 minutes.
  - `awxops backup list [<domain>] --dest=b2`: Lists runs from the B2 repository itself, so it is right even if SQLite is lost.
  - `awxops backup restore <domain> --dest=b2 [--snapshot=<run-id> | --before=<date>] [--files | --db] [--target=<dir>] [--force]`: Restores files and database (newest `ok` run by default, or the newest from before a date). `--target` only writes the backup to a folder. `--force` continues when the pre-restore backup fails.
  - `awxops backup verify [<domain>]`: Runs the integrity check and a test restore now.
  - `awxops backup status [--json]`: Last good run and next run per site, last check and test restore, anything that is paused, media files that are not in the backup, tables that aren't InnoDB, whether the recovery kit and an independent copy were confirmed, and sites without a tested restore in the last 45 days.
  - `awxops backup resume [<domain>]`: Deletes expired backups again after a warning paused that (08 §4).
  - `awxops backup recover --bucket=<b2-bucket> [--from-copy] [--site=<domain>] [--before=<date>] [--rotate-secrets]`: Rebuilds sites on a fresh server from the recovery kit. `--before` only uses backups from before a break-in. `--rotate-secrets` then does the same as `secure --rotate-secrets`. `--from-copy` only reads the bucket, deletes its key and password afterwards, and leaves off-site backups off.
  - `awxops backup confirm-copy`: Run on the server. Notes that another machine keeps an independent copy, which ends the warning in `backup status`.
  - **Independent copy** (08 §3), on another trusted machine that needs only the `awxops` program. `--name` picks one of several copies.
    - `awxops backup copy b2-template`: Prints the keys and the bucket that a copy needs.
    - `awxops backup copy init --from=<bucket> --to=<bucket|/folder> --kit-out=<path> [--retention=<days>d]`: Checks the keys, makes the first copy, writes its recovery kit and starts `awxops-copy.timer`. Exits `4` if the key for `--from` can do more than read, or on the server that makes the backups. Reads `B2_SOURCE_ACCOUNT_ID`, `B2_SOURCE_ACCOUNT_KEY`, `B2_ACCOUNT_ID`, `B2_ACCOUNT_KEY` and `AWXOPS_BACKUP_PASSWORD`, or asks for them.
    - `awxops backup copy run [--now] [--name=<name>]`: Copies what is new, once a day. Started every hour by the timer.
    - `awxops backup copy <status|list [<domain>]>`: Shows how recent the copies are, or lists their backups.
    - `awxops backup copy restore <domain> --target=<dir> [--snapshot=<run-id>]`: Unpacks a copied backup into a folder.
    - `awxops backup copy resume [--name=<name>]`: Deletes expired backups from the copy again after a warning paused that.
- `awxops shell-init`: Outputs a POSIX/bash/zsh shell function (`wo()`/`awxops()`) so `awxops site cd <domain>` can change the parent shell's directory (since a child binary cannot `chdir` its parent shell).
- `awxops import --from-wordops --ssh=<user@host> [--ssh-port=<n>] [--ssh-key=<path>] [--site=<domain>]... [--php=<ver>] [--force]`: Runs on a new awxops server and copies sites from a WordOps server, which is only read. Without `--ssh`, or on a server that runs WordOps, it exits `4` before changing anything.
- `awxops cron resume <domain>`: Starts WP-Cron on a migrated site. `cron run` skips the site until then.

---

## 3. SQLite State Schema (`/var/lib/awxops/awxops.db`)

```sql
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT NOT NULL UNIQUE,
    slug            TEXT NOT NULL UNIQUE,       -- e.g. example_com
    site_type       TEXT NOT NULL,              -- html | php | mysql | wp | wpsubdir | wpsubdomain | proxy | alias
    cache_type        TEXT NOT NULL DEFAULT 'none', -- none | wpfc | wpredis | wprocket | wpce | wpsc
    cache_valid_200   TEXT,                         -- e.g. "24h" (NULL = inherit global)
    cache_valid_other TEXT,                         -- e.g. "1m" (NULL = inherit global)
    object_cache      INTEGER NOT NULL DEFAULT 0,   -- 1 for every WordPress site; 0 for html/php/mysql/proxy/alias
    redis_db          INTEGER UNIQUE,               -- Redis database index 1–63 (NULL for non-WordPress sites)
    php_version       TEXT,                         -- e.g. "8.3" or NULL for html/proxy
    pool_mode         TEXT NOT NULL DEFAULT 'isolated', -- isolated | shared
    pm_mode           TEXT NOT NULL DEFAULT 'ondemand', -- ondemand | dynamic
    pm_max_children   INTEGER,                      -- pool size from the global worker budget (02 §4.1); NULL without PHP or in the shared pool
    woo_profile       INTEGER NOT NULL DEFAULT 0,   -- 1 if WooCommerce memory/cache profile active
    linux_user        TEXT,                         -- e.g. awx_example_com
    webroot           TEXT NOT NULL,                -- /var/www/example.com/htdocs
    db_name           TEXT,
    db_user           TEXT,
    db_host           TEXT DEFAULT 'localhost',
    ssl_enabled       INTEGER NOT NULL DEFAULT 0,
    ssl_provider      TEXT,                         -- letsencrypt | wildcard | custom
    ssl_client        TEXT,                         -- native | acme_sh (NULL for custom certs)
    dns_provider      TEXT,                         -- e.g. dns_cf; NULL for HTTP-01
    ssl_expires_at    TEXT,                         -- ISO-8601 timestamp
    hsts_enabled      INTEGER NOT NULL DEFAULT 0,
    xmlrpc_enabled    INTEGER NOT NULL DEFAULT 0,
    security          TEXT NOT NULL DEFAULT '{}',   -- hardening flags (§2.2) as JSON; a missing key has its pre-0.2.0 default
    wp_admin_auth     INTEGER NOT NULL DEFAULT 0,   -- 1 if HTTP Basic Auth active on wp-admin
    is_enabled        INTEGER NOT NULL DEFAULT 1,
    proxy_target      TEXT,
    alias_target      TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id     INTEGER REFERENCES sites(id) ON DELETE CASCADE,
    dest_type   TEXT NOT NULL,                      -- local
    location    TEXT NOT NULL,
    size_bytes  INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

-- Off-site backups (08). Keyed by a stable site id, so history outlives `site delete`, and a domain
-- that is created again starts its own. The restic repository is the source of truth; these tables
-- drive scheduling, status and alerts.
CREATE TABLE IF NOT EXISTS backup_runs (
    id          TEXT PRIMARY KEY,                  -- run id, also the restic tag run:<id>
    site_key    TEXT NOT NULL,
    domain      TEXT NOT NULL,
    kind        TEXT NOT NULL,
    status      TEXT NOT NULL,                     -- running | ok | partial | failed
    files       INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL DEFAULT 0,
    db_bytes    INTEGER NOT NULL DEFAULT 0,
    bytes_added INTEGER NOT NULL DEFAULT 0,        -- new data uploaded after deduplication
    error       TEXT,
    started_at  TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS backup_policies (
    site_key          TEXT PRIMARY KEY,
    domain            TEXT NOT NULL,
    frequency         TEXT,                        -- NULL = global default, as in the next two
    retention_days    INTEGER,
    keep_all          INTEGER,
    heartbeat_url_env TEXT,
    next_run_at       TEXT,
    failures          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    severity    TEXT NOT NULL,                  -- info | warn | critical
    category    TEXT NOT NULL,                  -- memory | service | ssl | security | disk | backup
    message     TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
```
> **Security Note:** Database passwords are NOT stored in plain text in SQLite unless strictly required for automated backup/migration; if stored for `site info` or `backup`, they live in `/etc/awxops/secrets/<slug>.toml` with `0600` `root:root` permissions (or site-local `.my.cnf` with `0600`).
