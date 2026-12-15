# Security Hardening & Lightweight Monitoring Specification

On a **1 GB RAM VPS**, traditional monitoring & security suites (Netdata ~200 MB, Wazuh agent ~150 MB, ClamAV ~900+ MB) defeat the goal of lean WordPress hosting. `awxops` delivers defense-in-depth and real-time observability in **under ~35 MB total** (including `nftables`/Fail2Ban + the native `<10 MB` Rust `awxops-monitor` daemon).

---

## 1. Defense-in-Depth Security Architecture

### Layer 1: Network & Firewall (`nftables` / `ufw`)
- Default policy: `deny incoming`, `allow outgoing`.
- Allowed inbound ports by default: `22/tcp` (or custom `--sshport`), `80/tcp`, `443/tcp`, `443/udp` (HTTP/3 QUIC).
- Backend port `22222/tcp`: **Closed by default** unless `adminer` / `phpmyadmin` / `monitor` web endpoint is explicitly enabled, and strictly gated by **IP allowlist + TLS + HTTP Basic Auth**.

### Layer 2: Brute-Force & Scanner Mitigation
- **Nginx Edge Rate Limiting (`limit_req_zone`)**:
  - `/wp-login.php`: `1 req/sec`, `burst=5`, returning HTTP `429` before touching PHP-FPM or MariaDB (stops credential stuffing with near-zero CPU/RAM).
  - `/xmlrpc.php`: Denied (`403`/`444`) by default.
- **Fail2Ban (Minimal Footprint Mode) or Native `awxops` Log Watcher**:
  - Uses `nftables` sets (`banaction = nftables-multiport`) instead of legacy `iptables` chains.
  - Enabled jails: `sshd`, `nginx-http-auth`, `awxops-wplogin` (bans IPs exceeding 8 failed/429 `wp-login.php` hits in 2m), `nginx-botsearch` (blocks high-rate `.env` / `wp-config.php~` / `phpinfo.php` scanners).

### Layer 3: OS & Site Isolation
- Each site created with `--pool=isolated` runs under its own unprivileged Linux user (`awx_<slug>`), preventing cross-site file read/write via PHP.
- `wp-config.php` forced to `0600` (`awx_<slug>:awx_<slug>`).
- `php_admin_value[open_basedir]` restricts PHP execution strictly to `/var/www/<domain>/htdocs:/tmp:/usr/share/php`.
- `disable_functions` disables shell execution (`exec,passthru,shell_exec,system,popen,show_source`) inside `/etc/php/8.3/fpm/conf.d/99-awxops.ini`, leaving `/etc/php/8.3/cli/php.ini` (and WP-CLI) unaffected.

### Layer 4: WordPress Application Hardening (`awxops site create` defaults)
When installing WordPress via WP-CLI, `awxops` automatically configures:
1. `DISALLOW_FILE_EDIT = true` in `wp-config.php` (disables built-in Theme/Plugin PHP editor).
2. Randomized table prefix (unless `--wo-compat` requests `wp_`).
3. Strong auto-generated 64-char WP salts.
4. `wp-content/uploads/*.php` execution blocked in Nginx.
5. **FastCGI + Redis Object Cache hygiene**: Installs/configures `nginx-helper` (using filesystem FastCGI purge mode for upstream `nginx.org` compatibility) + `redis-cache` pointed at `/run/redis/redis-server.sock`.
6. **System WP-Cron**: Sets `DISABLE_WP_CRON = true` in `wp-config.php` and schedules `wp cron event run --due-now` via `awxops-wpcron.timer`.

---

## 2. Lightweight Monitoring (`awxops monitor`)

### 2.1 Resource Footprint Target
- Binary: `awxops monitor daemon` managed by `systemd` (`MemoryMax=32M`, `Nice=10`).
- Expected steady-state RSS: **4 MB – 9 MB**.
- Polling cadence:
  - Fast loop (`15s`): Memory/Swap/ZRAM pressure, load average, critical service liveness (`nginx`, `php*-fpm`, `mariadb`, `redis-server`).
  - Medium loop (`5m`): Disk space usage, Nginx `stub_status` active connections & request rate, PHP-FPM pool `active/idle/listen queue` depth, MariaDB active threads.
  - Slow loop (`6h` / daily): SSL certificate expiry check (`< 14 days` warn, `< 5 days` critical), APT pending security updates, WordPress integrity audit.

### 2.2 OOM-Prevention Watchdog (Smart 1 GB Guard)
Instead of waiting for the Linux kernel OOM killer to kill MariaDB randomly:
- **Warning Threshold (`RAM + ZRAM pressure > 82%` or Swap > 60% for >60s)**:
  - Logs top 5 RSS processes to `/var/log/awxops/monitor.log` + fires warning alert.
- **Emergency Relief Action (optional opt-in `auto_relief = true`)**:
  - Gracefully reloads idle PHP-FPM workers (`systemctl reload php8.3-fpm`) to reclaim fragmented worker memory without dropping active DB transactions.
  - Flushes oversized FastCGI cache entries if cache size exceeds configured `max_size` (and drops Linux page cache cleanly via `sync` if needed).

### 2.3 Security & Integrity Audits (`awxops monitor audit` / `awxops secure --wp-audit`)
Runs without ClamAV's 1 GB RAM signature database:
1. **WP Core Integrity**: Executes `wp core verify-checksums --allow-root` (or checks SHA256 hashes natively) per WP site; alerts immediately if core files are modified.
2. **Suspicious File Detection**: Fast Rust directory walk over `wp-content/uploads/` looking for unexpected `.php` / `.phtml` / `.phar` files, and scanning recently modified `.php` files (<24h) for common webshell signatures (`eval(base64_decode`, `gzinflate(`, `str_rot13(`) with low false-positive reporting.
3. **Permission Drift Check**: Flags world-writable (`o+w`) files/dirs or readable `wp-config.php` (`> 0640`).
4. **Auth & Log Anomaly Digest**: Summarizes top blocked scanner IPs, `wp-login.php` 429 bursts, and SSH failed attempts.

### 2.4 Alerting Channels (`/etc/awxops/config.toml`)
The `[monitor]` and `[alerts]` sections live inside the canonical `/etc/awxops/config.toml` (full schema in [02-ARCHITECTURE.md](02-ARCHITECTURE.md)):
```toml
[monitor]
enabled = true
interval_secs = 15
ram_warn_percent = 82
ram_critical_percent = 92
disk_warn_percent = 85
ssl_warn_days = 14
auto_relief_php_reload = true

[alerts]
cooldown_secs = 1800                    # Prevent alert storms

[alerts.telegram]
enabled = false
bot_token_env = "AWXOPS_TG_TOKEN"       # Or stored in 0600 secrets file
chat_id = ""

[alerts.webhook]
enabled = false
url = "https://hooks.example.com/awxops" # Slack / Discord / custom JSON webhook
```

### 2.5 CLI Observability Commands
- `awxops monitor status` (or `--json`): Current health summary, RAM breakdown per stack service, SSL countdowns, recent alerts.
- `awxops monitor top`: Live terminal dashboard (lightweight `ratatui` or ANSI refresh loop) showing CPU, RAM/ZRAM, Nginx req/s, FastCGI cache hit ratio, PHP-FPM active/queued workers, and MariaDB connections.
- `awxops monitor audit`: On-demand security & WP checksum audit across all sites.
- `awxops monitor test-alert`: Sends a synthetic alert to verify Telegram/Webhook/SMTP delivery.
