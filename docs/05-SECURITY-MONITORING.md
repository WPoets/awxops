# Security Hardening & Lightweight Monitoring Specification

On a **1 GB RAM VPS**, traditional monitoring & security suites (Netdata ~200 MB, Wazuh agent ~150 MB, ClamAV ~900+ MB) defeat the goal of lean WordPress hosting. `awxops` delivers defense-in-depth and real-time observability in **about 30–50 MB total** (Fail2Ban at ~25–35 MB plus the native `<10 MB` Rust `awxops-monitor` daemon; `nftables` rules live in the kernel).

---

## 1. Defense-in-Depth Security Architecture

### Layer 1: Network & Firewall (`nftables` / `ufw`)
- Default policy: `deny incoming`, `allow outgoing`.
- Allowed inbound ports by default: `22/tcp` (or custom `--sshport`), `80/tcp`, `443/tcp`, `443/udp` (HTTP/3 QUIC).
- Backend port `22222/tcp`: **Closed by default** unless `adminer` / `phpmyadmin` / `phpredisadmin` is explicitly installed. The vhost enables TLS (self-signed cert in `/etc/awxops/ssl/backend/`), emits `deny all` until both **IP allowlist + HTTP Basic Auth** are configured, preserves the existing allowlist on `secure --auth`/`--port`, and tracks the configured `tools_port` across vhost, listen port, and htpasswd paths.
- The exact UFW rules, Fail2Ban jails and sshd drop-in are in [03 §7](03-CONFIGS-1GB.md).

### Layer 2: Brute-Force & Scanner Mitigation
- **Nginx Edge Rate Limiting (`limit_req_zone`)**:
  - `/wp-login.php`: `1 req/sec`, `burst=5`, returning HTTP `429` before touching PHP-FPM or MariaDB (stops credential stuffing with near-zero CPU/RAM).
  - `/xmlrpc.php`: Denied (`403`/`444`) by default.
  - Sites behind Cloudflare are limited by the visitor's own IP (03 §2.5).
- **Fail2Ban (Minimal Footprint Mode)**:
  - Uses `nftables` sets (`banaction = nftables-multiport`) instead of legacy `iptables` chains.
  - Enabled jails: `sshd`, `nginx-http-auth`, `awxops-wplogin` (bans IPs after 8 failed/429 `wp-login.php` hits in 2m), `nginx-botsearch` (bans IPs after 5 `404`s in 10m on phpMyAdmin, webmail, `cgi-bin` or missing `wp-login.php` URLs).
  - The website jails never ban private addresses, where load balancers usually sit. Behind Cloudflare or another proxy, a ban can't stop the visitor, because connections come from the proxy; the login limit still applies.
  - Servers behind a proxy other than Cloudflare need setup first: [USAGE §3.7](USAGE.md#cloudflare-load-balancers-and-other-proxies).

### Layer 3: OS & Site Isolation
- Each site created with `--pool=isolated` runs under its own unprivileged Linux user (`awx_<slug>`), preventing cross-site file read/write via PHP.
- `wp-config.php` forced to `0600` (`awx_<slug>:awx_<slug>`; under `--pool=shared`, owned by the shared pool's user).
- Site files belong to `awx_<slug>:awx_<slug>` (`2750`/`0640`). Nginx reads them because `www-data` is a member of each site's group; other site users are not.
- `php_admin_value[open_basedir]` restricts PHP file access to `/var/www/<domain>/htdocs:/var/www/<domain>/tmp:/usr/share/php`. Shared `/tmp` is excluded. Sessions use `/var/www/<domain>/tmp` (`0700`); uploads and PHP temp files use `/var/www/<domain>/tmp/wp`.
- `disable_functions` blocks the common shell-execution functions (`exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,show_source`). It is set per pool, so one site can be relaxed alone, and WP-CLI is unaffected (it uses the CLI `php.ini`). Treat it as a speed bump: the per-site Linux user is the real boundary.

### Layer 4: WordPress Application Hardening (`awxops site create` defaults)
When installing WordPress via WP-CLI, `awxops` automatically configures:
1. `DISALLOW_FILE_EDIT = true` in `wp-config.php` (disables built-in Theme/Plugin PHP editor).
2. Randomized table prefix (unless `--wo-compat` requests `wp_`).
3. Strong auto-generated 64-char WP salts.
4. `wp-content/uploads/*.php` execution blocked in Nginx.
5. **FastCGI + Redis Object Cache hygiene**: Installs the `awxops-purge` mu-plugin on `--wpfc` sites, which queues changed URLs for a root-side purge (03 §2.6), and `redis-cache` on every WordPress site, pointed at `/run/redis/redis-server.sock` and the site's own Redis database.
6. **System WP-Cron**: Sets `DISABLE_WP_CRON = true` in `wp-config.php` and schedules `wp cron event run --due-now` via `awxops-wpcron.timer`, running as the site's own user, never root (see 03 §6.2).

---

## 2. Lightweight Monitoring (`awxops monitor`)

### 2.1 Resource Footprint Target
- Binary: `awxops monitor daemon` managed by `systemd` (`MemoryMax=32M`, `Nice=10`).
- Expected steady-state RSS: **4 MB – 9 MB**.
- Polling cadence:
  - Fast loop (`15s`): Memory/Swap/ZRAM pressure, load average, critical service liveness (`nginx`, `php*-fpm`, `mariadb`, `redis-server`).
  - Medium loop (`5m`): Disk space usage, Nginx `stub_status` active connections & request rate, PHP-FPM pool `active/idle/listen queue` depth, MariaDB active threads.
  - Slow loop (`6h` / daily): SSL certificate expiry check (`< 14 days` warn, `< 5 days` critical), APT pending security updates, WordPress integrity audit, and, once S3 backups are set up, the age of each site's last good backup ([08 §7](08-BACKUPS.md); planned).

### 2.2 OOM-Prevention Watchdog (Smart 1 GB Guard)
Instead of waiting for the Linux kernel OOM killer to kill MariaDB randomly:
- **Warning Threshold (`RAM + ZRAM pressure > 82%` or Swap > 60% for >60s)**:
  - Logs top 5 RSS processes to `/var/log/awxops/monitor.log` + fires warning alert.
- **Emergency Relief Action (opt-in: `auto_relief_php_reload = true`, default `false`)**:
  - Gracefully reloads PHP-FPM (`systemctl reload php<ver>-fpm`) to reclaim fragmented worker memory. Workers finish their current request first (`process_control_timeout = 10s` keeps the reload from hanging).
  - Nothing else. Nginx's cache manager already keeps the FastCGI cache under `max_size`, and the kernel frees page cache on its own under pressure, so the daemon touches neither.

### 2.3 Security & Integrity Audits (`awxops monitor audit` / `awxops secure --wp-audit`)
Runs on demand, as root, without ClamAV's 1 GB RAM signature database:
1. **WP Core Integrity**: Runs `wp core verify-checksums` as the site user (never with `--allow-root`) and lists changed, missing and unexpected core files. WP-CLI's cache and config are ignored, because the site could have written them. `readme.html` and `license.txt` are skipped.
2. **Suspicious File Detection**: Lists `.php` / `.phtml` / `.phar` files in `wp-content/uploads/` (except the empty `index.php` files plugins add), and PHP files changed in the last 24 hours that `eval` decoded text or visitor input. `eval` or a decoder alone is normal plugin code and isn't reported.
3. **Permission Drift Check**: Flags world-writable (`o+w`) files/dirs, and any `wp-config.php` whose mode isn't `0600`.

The command exits `7` if it finds a problem or can't finish a check, so a failed checksum download never looks like a clean site. An enabled file editor (`DISALLOW_FILE_EDIT`) is only noted.

**Not implemented yet:** scheduled audits with alerts, and a digest of blocked scanner IPs, `wp-login.php` 429 bursts and failed SSH logins.

### 2.4 Alerting Channels (`/etc/awxops/config.toml`)
Thresholds and channels live in the `[monitor]` and `[alerts]` sections of `/etc/awxops/config.toml`. [02 §4.5](02-ARCHITECTURE.md) owns the keys and defaults; they aren't repeated here, so the two docs can't drift apart.

- **Thresholds:** RAM warn and critical, disk warn, SSL days left. The PHP-FPM relief action (§2.2) is off by default.
- **Channels:** Telegram, Slack, a generic JSON webhook (Discord or custom endpoints), and an SMTP relay. Secrets (`AWXOPS_TG_TOKEN`, `AWXOPS_SLACK_WEBHOOK`, `AWXOPS_SMTP_PASSWORD`) go in `/etc/awxops/monitor.env` (mode `0600`), loaded by both `awxops-monitor.service` (`EnvironmentFile=-/etc/awxops/monitor.env`) and `awxops monitor test-alert`. Enabled channels missing a secret produce a warning.
- **Storm control:** the same alert isn't repeated within `cooldown_secs`.

### 2.5 CLI Observability Commands
- `awxops monitor status` (or `--json`): Current health summary, RAM breakdown per stack service, SSL countdowns, recent alerts.
- `awxops monitor top`: Live terminal dashboard (lightweight `ratatui` or ANSI refresh loop) showing CPU, RAM/ZRAM, Nginx req/s, FastCGI cache hit ratio, PHP-FPM active/queued workers, and MariaDB connections.
- `awxops monitor audit`: On-demand security & WP checksum audit across all sites.
- `awxops monitor test-alert`: Sends a synthetic alert to verify Telegram/Webhook/SMTP delivery.
