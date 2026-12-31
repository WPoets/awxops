# Technical Architecture & Rust Implementation Approach: `awxops`

This document defines the software architecture, crate selections, execution safety model, filesystem layout, and implementation blueprint for an engineering agent building `awxops` in Rust.

---

## 1. Architectural Principles

1. **Single Native Binary, Zero Runtime Dependencies**:
   - `awxops` compiles to a single binary (`/usr/local/bin/awxops`) targeting both `x86_64-unknown-linux-gnu` (`amd64`) and `aarch64-unknown-linux-gnu` (`arm64` — AWS Graviton, Ampere Altra, Hetzner CAX, Raspberry Pi 4/5).
   - No Python, no virtualenv, no pip conflicts across Ubuntu/Debian upgrades; pre-install declarative `/etc/awxops/config.toml` (Webinoly-style) lets `cloud-init` or agents pre-seed stack preferences.
2. **Idempotent Plan -> Validate -> Apply -> Reload**:
   - Mutations never blindly overwrite live configs.
   - Every operation computes desired state, writes to staging/temp files with backup snapshots, runs native syntax validators (`nginx -t`, `php-fpm<ver> -t`, etc.), atomically swaps files (`rename(2)`), and reloads services — rolling back automatically if validation or reload fails.
3. **Host-Native Services (No Container Overhead)**:
   - On 1 GB RAM, Docker daemon + per-site containers waste 100–250 MB RAM and complicate kernel/tmpfs caching. `awxops` manages native APT packages (`nginx`, `php*-fpm`, `mariadb-server`, `redis-server`) orchestrated via `systemd`.
4. **Dual Human + Machine Interface**:
   - Clean colored terminal output + progress steps for humans; `--json` structured output + deterministic exit codes for AI agents and CI/automation scripts.
5. **Memory-Conscious by Construction**:
   - The CLI exits immediately after operations (`0 MB` idle).
   - The optional `awxops-monitor` daemon (`awxops monitor daemon`) uses non-blocking async I/O (`tokio` current-thread runtime) or a pure sync loop with `std::thread::sleep` + `sysinfo`, targeting `< 10 MB` RSS.

---

## 2. Recommended Rust Stack & Crates

| Responsibility | Recommended Crate | Rationale |
| :--- | :--- | :--- |
| CLI Parsing | `clap` (v4, `derive`) | Supports WordOps subcommands + `argv` pre-normalizer (maps `-le` / `-le=*` -> `--le` / `--le=*` before `clap`) |
| Config Templating | `askama` (compile-time) or `tera` | `askama` embeds templates directly into the binary with zero runtime parsing overhead and compile-time type safety |
| Local State DB | `rusqlite` (`bundled`) | Bundles SQLite statically; tracks sites, DBs, PHP versions, SSL state, and WordOps imports |
| Serialization | `serde`, `serde_json`, `toml` | Handles `--json` CLI output, `/etc/awxops/config.toml`, and monitoring alert payloads |
| System Telemetry | `sysinfo`, `nix` | Native `/proc` and `statvfs` inspection, Linux user/group creation, `chmod`/`chown`, `rlimit` |
| Process Execution | `tokio::process` or `std::process::Command` | Safe `apt-get`, `systemctl`, `wp`, `nginx`, `acme.sh` (DNS fallback only) invocations with captured stdout/stderr & timeouts |
| Crypto / Secrets | `rand`, `argon2` / `sha2` | Cryptographically secure DB passwords, WP salts, HTTP Basic Auth (`htpasswd` APR1/bcrypt) |
| Logging | `tracing`, `tracing-subscriber` | CLI action audit lines in `/var/log/awxops/awxops.log`; human-readable tracing on stderr |
| Error Handling | `thiserror`, `anyhow` | Typed domain errors (`ConfigValidationFailed`, `OomRiskWarning`, `AptLockTimeout`) + rich context |
| HTTP Client (Alerts/ACME) | `reqwest` (`rustls-tls`) | Webhook/Telegram alerts, ACME and Cloudflare API calls without OpenSSL dependency pain |
| ACME Client | `instant-acme` | Native RFC 8555 client (HTTP-01, DNS-01) on the same `rustls` stack; see §4.7 |
| Testing | `assert_cmd`, `predicates`, `tempfile` | Snapshot/golden-file tests for rendered Nginx/PHP/MariaDB configs + CLI integration tests |

---

## 3. Codebase Module Layout (Target Workspace)

```text
awxops/
├── Cargo.toml
├── docs/                       # Product & Technical Specifications
├── templates/                  # Embedded Askama templates
│   ├── nginx/
│   │   ├── nginx.conf.j2
│   │   ├── conf.d/             # 00-default-server.conf (catch-all + QUIC reuseport), Cloudflare ranges, 02-awxops-security.conf
│   │   ├── snippets/           # security-headers.conf, security-headers-base.conf (included inside server/location blocks)
│   │   ├── common/             # wpcommon-php.conf, wpfc.conf, wp-security.conf, request-guard.conf, locations.conf
│   │   └── sites/              # vhost-wp.conf, vhost-php.conf, vhost-html.conf, vhost-proxy.conf
│   ├── php/
│   │   ├── php.ini.j2
│   │   ├── php-fpm.conf.j2
│   │   └── pool.conf.j2
│   ├── wordpress/
│   │   ├── awxops-purge.php.j2    # mu-plugin that queues changed URLs for purging
│   │   └── awxops-security.php.j2 # mu-plugin for the account rules (05 §1, layer 4)
│   ├── fail2ban/
│   │   ├── awxops.conf.j2      # jails
│   │   ├── awxops-waf.conf.j2
│   │   └── awxops-wplogin.conf.j2
│   ├── ssh/
│   │   └── 00-awxops.conf.j2
│   ├── mariadb/
│   │   └── 99-awxops.cnf.j2
│   ├── redis/
│   │   ├── redis.conf.j2
│   │   └── site.conf.j2        # one site's own instance
│   ├── rsyslog/
│   │   └── 90-awxops-forward.conf.j2
│   ├── logrotate/
│   │   ├── awxops.j2
│   │   └── awxops-waf.j2
│   ├── sysctl/
│   │   └── 99-awxops.conf.j2
│   ├── tmpfiles/
│   │   └── awxops-thp.conf.j2
│   └── systemd/
│       ├── awxops-backup.service.j2
│       ├── awxops-backup.timer.j2
│       ├── awxops-copy.service.j2
│       ├── awxops-copy.timer.j2
│       ├── awxops-daily.service.j2
│       ├── awxops-daily.timer.j2
│       ├── awxops-egress.service.j2
│       ├── awxops-monitor.service.j2
│       ├── awxops-purge@.path.j2
│       ├── awxops-purge@.service.j2
│       ├── awxops-redis@.service.j2
│       ├── awxops-ssl-renew.service.j2
│       ├── awxops-ssl-renew.timer.j2
│       ├── awxops-wpcron.service.j2
│       ├── awxops-wpcron.timer.j2
│       ├── awxops-zram.service.j2
│       ├── mariadb-awxops.conf.j2      # drop-in: MALLOC_ARENA_MAX
│       ├── php-fpm-awxops.conf.j2      # drop-in: MALLOC_ARENA_MAX, OOMScoreAdjust, sandbox
│       └── var-cache-nginx\x2dtmpfs.mount.j2
└── src/
    ├── main.rs                 # Entrypoint, root check, `wo` symlink + `-le` argv normalizer
    ├── cli/                    # Clap command definitions (WordOps-compatible)
    │   ├── mod.rs
    │   ├── stack.rs
    │   ├── site.rs
    │   ├── db.rs
    │   ├── tune.rs
    │   ├── ssl.rs
    │   ├── cron.rs
    │   ├── clean.rs
    │   ├── secure.rs
    │   ├── maintenance.rs
    │   ├── info.rs
    │   ├── log.rs
    │   ├── monitor.rs
    │   ├── backup.rs
    │   └── import.rs
    ├── config/                 # Global config (`/etc/awxops/config.toml`) & RAM profiler
    ├── db/                     # SQLite state store (`/var/lib/awxops/awxops.db`) & migrations
    ├── backup/                 # Off-site backups (08): policies, B2 checks, restic, restore, recovery
    ├── ops/                    # Local backups, updates, the nightly job
    ├── os/                     # APT wrapper, systemd service manager, user/group, swap/zram, firewall, outgoing filter, Cloudflare ranges
    ├── stack/                  # Installers & tuners for Nginx, PHP-FPM, MariaDB, Redis, WP-CLI, ACME
    ├── site/                   # Site lifecycle engine (create, update, delete, ssl, wp-cli setup)
    ├── templates/              # Askama template structs & rendering helpers
    ├── security/               # SSH hardening, fail2ban/nftables, per-site policy, WP audit, vulnerability lookup, log forwarding
    ├── monitor/                # Lightweight telemetry collector, OOM watchdog, alerting webhooks
    └── util/                   # Atomic file writer + rollback guard, password generator, JSON output
```

---

## 4. Core Engineering Subsystems

### 4.1 Hardware Profiler & Continuous Auto-Scaling Engine (`config/profile.rs`)
While **1 GB RAM** is the minimum benchmark profile, `awxops` never hard-caps larger servers. It reads `/proc/meminfo`, CPU core count, and `/sys/block/*/queue/rotational` (NVMe/SSD vs HDD) to compute exact configurations continuously (or via `--profile=1gb|2gb|4gb|8gb|16gb|auto`):

| Parameter | `1gb` *(Benchmark)* | `2gb` | `4gb` | `8gb` | `16gb+` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Swapfile Size | 1.5 GB | 2 GB | 2 GB | 2 GB | 4 GB |
| ZRAM Compressed Swap | 512 MB (`zstd`) | 512 MB (`zstd`) | 1 GB (`zstd`) | 2 GB (`zstd`) | 2 GB (`zstd`) |
| `nginx` `worker_processes` | `min(cores, 2)` (`1`–`2`) | `auto` | `auto` | `auto` | `auto` |
| `fastcgi_cache` path | `/var/cache/nginx` SSD (`256M` max_size) | `512M` SSD | `1G` SSD | `2G` SSD | `4G` SSD |
| `mariadb` `innodb_buffer_pool_size` | `128M` | `512M` | `1024M` | `2560M` | `5120M+` |
| `mariadb` `performance_schema` | `OFF` | `OFF` | `ON` | `ON` | `ON` |
| `mariadb` `max_connections` | `30` | `60` | `100` | `150` | `250` |
| `redis` `maxmemory` *(Mandatory)* | `64mb` | `128mb` | `256mb` | `512mb` | `1024mb` |
| `php` OPcache `memory_consumption` | `96` | `128` | `192` | `256` | `512` |
| `php` default `pm` mode | `ondemand` | `dynamic` | `dynamic` | `dynamic` | `dynamic` |
| Global PHP worker budget (`max_children`) | `7` | `14` | `33` | `56` | `154` |

*(Generated from the formulas in [06-SCALING-MARIADB-REDIS.md](06-SCALING-MARIADB-REDIS.md), which owns these numbers. 06 also covers the `awxops db tune/optimize` engine and Redis practices.)*

**Multi-Site PHP-FPM Budget Guard (Critical for 1 GB RAM):**
- When creating multiple sites on a 1 GB server, naive per-site `pm = dynamic` pools with `max_children = 10` each will instantly blow past 1 GB RAM if multiple sites receive traffic!
- **Solution**:
  - Default mode on `<= 1GB`: **`pm = ondemand`** per site with `pm.process_idle_timeout = 10s`.
  - Every pool's `pm.max_children` comes out of one **global worker budget** (`global_max_children`, defined in [06](06-SCALING-MARIADB-REDIS.md)). The sum across all pools never exceeds it.
  - Allocation: the first site gets the whole budget. Each new site takes a share, and existing pools are rebalanced in the same config transaction (§4.2), with a floor of `2` per site. Example with the 1 GB budget of `7`: 1 site → `7`; 2 sites → `4 + 3`; 3 sites → `3 + 2 + 2`.
  - `--pool=shared` puts those sites in one pool, which counts as one participant in the budget (same floor of `2`). On a server with only shared sites it gets the whole budget. Its size is stored in `meta` as `shared_pool_max_children`, and its sites have `pm_max_children = NULL` (see §4.3 for what sharing gives up).
  - Sites without PHP (`--html`, `--proxy`, `--alias`) take nothing from the budget.
  - The budget assumes one PHP version. Each extra PHP version with active pools runs its own PHP-FPM master and OPcache, and shrinks the budget ([06](06-SCALING-MARIADB-REDIS.md) §1, step 6).
  - If the budget can't give every site its floor of `2`, `site create` refuses unless `--force`, and suggests `--pool=shared` or a bigger server.

### 4.2 Transactional File Mutation & Rollback Guard (`util/tx.rs`)
Every config change uses a RAII `ConfigTransaction`. Live files aren't touched until the whole new set has passed validation:
1. **Snapshot** the current target files into `/var/backups/awxops/tx-<timestamp>/`.
2. **Stage** a copy of each affected config tree (`/etc/nginx`, `/etc/php/<ver>/fpm`) under `/var/lib/awxops/stage/tx-<timestamp>/`, with the rendered files applied.
3. **Validate** the staged tree in a private mount namespace: `unshare(CLONE_NEWNS)`, bind-mount the staged tree over the real path, then run `nginx -t` or `php-fpm<ver> -t`. Includes keep their absolute paths, so nothing is rewritten, and the live system never sees the staged files. On failure: stop, exit `4`, live files unchanged.
4. **Swap**: write each file to a hidden temp name next to its target (`.<name>.awxops-tmp`, explicit `0644`/`0640`, `fsync`), then `rename(2)` it over the target. Hidden names keep half-written files out of include globs such as `sites-enabled/*`.
5. **Reload** the affected units (`systemctl reload nginx`, `systemctl reload php<ver>-fpm`).
6. **Health check**: the unit is active, and Nginx and PHP-FPM answer a request (the site itself, or `/fpm-ping`).
7. **On failure in steps 4–6**: restore the snapshot, reload again, and exit `4` with the validator or service output in the error.

MariaDB and Redis have no config syntax check. Their changes skip step 3, restart instead of reload, and must pass `mariadb-admin ping` / `redis-cli -s /run/redis/redis-server.sock ping` within 30 s. Failure restores the snapshot and restarts again.

### 4.3 Site Isolation Model (SpinupWP-Inspired + 1 GB Friendly)
- **Isolated Mode (`--pool=isolated`, default for 1–3 sites)**:
  - Each site gets a dedicated unprivileged Linux user `awx_<slug>` (e.g., `awx_example_com`) with no login shell (`/usr/sbin/nologin`).
  - Site webroot `/var/www/<domain>/htdocs` is owned by `awx_<slug>:awx_<slug>` (`2750` dirs, `0640` files; `wp-config.php` `0600` owned by `awx_<slug>`).
  - `www-data` is a member of each site's private group, so Nginx can read whatever PHP, WP Admin or WP-CLI creates there. Setgid on `www-data`-owned directories is not enough: WordPress `chmod`s every directory it creates, and Linux drops setgid when the caller isn't in the directory's group. Site users are not in each other's groups.
  - Nginx (`www-data`) can read static assets via the site's group (`rx`), while PHP executes strictly as `awx_<slug>` via `/run/php/php<ver>-fpm-<slug>.sock` (`0660`, `awx_<slug>:www-data`).
  - Cross-site lateral compromise (a hacked plugin on Site A reading Site B's `wp-config.php` DB password) is blocked at the OS UID level. The one exception is Redis: all sites share one instance, so a compromised site can read other sites' cached objects, unless a site has its own (`--redis-isolation`, off by default; 06 §3.1).
  - With `--readonly-code`, code belongs to a second user, `awc_<slug>`, and PHP can only read it (05 §1, layer 3).
  - Every WP-CLI call `awxops` makes (install, plugin setup, cron, checksums) runs as `awx_<slug>` via `runuser`. `awxops` never passes `--allow-root`.
  - All pools of one PHP version share one PHP-FPM master and one OPcache. `opcache.validate_permission = 1` stops a pool from running cached scripts it couldn't read itself, and a blocked `opcache.restrict_api` stops any site from listing or resetting the cache ([03](03-CONFIGS-1GB.md) §3.1).
- **Shared Micro-Pool Mode (`--pool=shared`)**:
  - Optional flag for hosting 5–15 micro/hobby sites on a single 1 GB VPS where separate PHP-FPM master/socket overhead or OPcache fragmentation must be minimized. `open_basedir` is set per vhost with `fastcgi_param PHP_ADMIN_VALUE "open_basedir=..."`, because one pool can't carry a per-site value.
  - All sites run as one PHP user, so a compromised site can read the others. Use it only for sites you would accept losing together.

### 4.4 WordOps Filesystem Compatibility Layout
```text
/etc/awxops/
├── config.toml                 # Global tool config, tuning profile, alert endpoints
├── keys/                       # Protected credentials and the ACME account key (0600)
└── ssl/<domain>/               # fullchain.pem, key.pem (0600) for every certificate, whichever client issued it
/var/lib/awxops/
├── awxops.db                   # SQLite inventory (sites, dbs, php versions, ssl, checksums)
├── stage/                      # Staged config trees, validated before the swap (§4.2)
├── acme.sh/                    # Only present once a non-Cloudflare DNS provider is used (§4.7)
└── restic-cache/               # Only present once off-site backups are set up (08 §2)
/var/log/awxops/
├── awxops.log                  # CLI action audit log
└── monitor.log                 # Telemetry & security alerts
/var/www/<domain>/
├── htdocs/                     # Webroot (WordPress / PHP / HTML)
├── tmp/                        # Per-site PHP sessions (`0700`); `tmp/wp` is WP_TEMP_DIR / upload temp; `tmp/wp-cli` is the WP-CLI cache
├── conf/nginx/                 # User-preserved custom Nginx includes (*.conf)
├── logs/                       # Per-site access.log & error.log (logrotated)
└── backups/                    # Local archives, including pre-update backups (off-site backups are streamed, not staged here)
/etc/nginx/
├── nginx.conf
├── conf.d/                     # 00-default-server.conf (catch-all, QUIC reuseport), 01-cloudflare-realip.conf
├── common/                     # Shared WP/PHP/Cache location blocks (wpfc.conf, wp-security.conf)
├── snippets/                   # Small includes for server/location blocks (security-headers.conf)
├── sites-available/            # Generated site vhosts
└── sites-enabled/              # Symlinks
```

### 4.5 Canonical `/etc/awxops/config.toml` Schema
Pre-seedable before `stack install` (Webinoly-style) and consumed by `tune`, `monitor`, and `site`:
```toml
[general]
profile = "auto"                # auto | 1gb | 2gb | 4gb | 8gb | 16gb
timezone = "Asia/Kolkata"       # IANA zone; applied on stack install and sync
tools_port = 22222

[nginx]
repo = "nginx_org"              # nginx_org | distro
branch = "mainline"             # mainline | stable
cache_storage = "disk"          # disk (/var/cache/nginx) | tmpfs (/var/cache/nginx-tmpfs)
fastcgi_inactive = "24h"
fastcgi_valid_200 = "24h"
fastcgi_valid_other = "1m"

[php]
default_version = "8.4"          # 8.3 | 8.4 | 8.5
pool_mode = "isolated"          # isolated | shared
jit_enabled = true

[mariadb]
version = "12.3"                # 12.3 LTS default; 11.8 LTS also accepted
strict_acid = false             # false -> trx_commit=2; true -> trx_commit=1
db_heavy = false

[redis]                         # always installed (core stack); no on/off key
persist = false                 # false -> save "" (pure cache); true -> RDB/AOF (>=2GB)

[ssl]
email = ""                      # ACME account contact (optional, recommended)
ca = "letsencrypt"              # letsencrypt | letsencrypt_staging
renew_before_days = 30          # fallback when the CA offers no ARI renewal window

[ssl.cloudflare]                # native DNS-01 for --dns=dns_cf
api_token_env = "AWXOPS_CF_TOKEN"   # scoped token: Zone.DNS edit on the site's zone only

[security]                      # what new sites start with; change a site with `site update`
waf = "block"                   # block | log | off
php_allowlist = "block"         # block | log | off
hide_users = true
require_2fa = true              # administrators and editors
admin_alerts = true
lock_batch_api = true           # /wp-json/batch/v1 needs a login
readonly_code = true
redis_isolation = false         # true: own Redis instance per site
hsts = true                     # sites with a certificate; without subdomains
csp = "report"                  # report | enforce | off
egress_filter = true
auto_update = []                # any of "core", "plugins", "themes"
# The rest is for the whole server
egress_allow = []               # "address" or "address:port" that filtered sites may reach anyway
scheduled_audit = true          # nightly audit of the server and of every WordPress site
vulnerability_check = true      # nightly lookup on wpvulnerability.net
daily_digest = true             # daily summary, once an alert channel is on
log_days = 90                   # access and error logs of the sites

[security.log_forward]          # set by `awxops secure --log-forward`
target = ""                     # host:port
ca_file = ""
cert_file = ""
key_file = ""
access_logs = []                # ["all"] or domains whose access logs are sent too
access_queries = false          # true sends complete URLs

[backup]                        # off-site backups (08)
enabled = false                 # set to true by `awxops backup init`
bucket = ""                     # Backblaze B2 bucket
frequency = "1d"                # 2h | 4h | 6h | 12h | 1d | 7d | 15d | 30d
retention_days = 180            # 180–365, total age from backup creation
keep_all_backups = false        # true keeps every successful backup until retention expires
db_interval_hours = 0           # additional DB backups; 0 = default (WooCommerce every 6 hours)
include = []                    # paths to back up despite general exclusions, or outside default directories
exclude = []                    # added to the built-in exclusions
limit_upload_kib = 0            # KiB/s; 0 = unlimited
max_age_hours = 0               # 0 = derive alert threshold from each site's frequency
heartbeat_url_env = "AWXOPS_BACKUP_HEARTBEAT_URL"
remind = true                   # weekly reminder of what the backups still miss
# Postponed with S3 archives and minimal WordPress backups; not read:
# archive_enabled, archive_bucket, region, archive_storage, s3_after_days, deep_archive_after_days,
# min_migration_savings_percent, wordpress_mode, binlog_shipping

[monitor]
enabled = true
interval_secs = 15
ram_warn_percent = 82
ram_critical_percent = 92
swap_warn_percent = 60          # for more than 60 s
load_warn_per_core = 4.0        # 5-minute load average per CPU core
disk_warn_percent = 85
ssl_warn_days = 14
auto_relief_php_reload = false  # opt-in: reload PHP-FPM when RAM is critical

[alerts]
cooldown_secs = 1800            # secrets go in /etc/awxops/monitor.env (mode 0600)

[alerts.telegram]
enabled = false
bot_token_env = "AWXOPS_TG_TOKEN"
chat_id = ""

[alerts.webhook]
enabled = false
url = ""                        # Slack-compatible, Discord or custom JSON endpoint

[alerts.slack]
enabled = false
webhook_url_env = "AWXOPS_SLACK_WEBHOOK"

[alerts.teams]                  # Microsoft Teams Workflows webhook (05 §2.4.1)
enabled = false
webhook_url_env = "AWXOPS_TEAMS_WEBHOOK"
critical_mentions = []          # UPNs or Microsoft Entra object IDs of people to tag on critical alerts

[alerts.smtp]                   # transactional relay only; no local mail server
enabled = false
host = ""
port = 587
username = ""
password_env = "AWXOPS_SMTP_PASSWORD"
from = ""
to = ""

[wordpress]
default_user = ""               # required with default_email for non-interactive WP create, unless --user/--email are passed
default_email = ""
permalink_structure = "/%postname%/"
default_collection = ""         # opt-in; empty means `site create` does not apply a collection
```

Per-site backup overrides for `frequency`, `retention_days` and `keep_all_backups` are set with `awxops backup policy` and stored in SQLite, which is part of every server backup (08 §4).

### 4.6 Supported Releases

| Release | Status (Dec 2026) | Distro Nginx | Notes |
| :--- | :--- | :--- | :--- |
| Ubuntu 22.04 LTS | Standard support until Apr 2027 | 1.18 | Old `listen ... http2` syntax and no QUIC when `repo = "distro"` |
| Ubuntu 24.04 LTS | Supported | 1.24 | Old `listen ... http2` syntax and no QUIC when `repo = "distro"` |
| Ubuntu 26.04 LTS | Supported | detected | |
| Debian 12 (bookworm) | Oldstable; Debian LTS security until Jun 2028 | 1.22 | Old `listen ... http2` syntax and no QUIC when `repo = "distro"` |
| Debian 13 (trixie) | Stable | 1.26 | `/tmp` is a RAM-backed `tmpfs` by default on new installs (see below) |

- **Release check:** `awxops` reads `ID`, `VERSION_ID` and `VERSION_CODENAME` from `/etc/os-release`. Any other release fails preflight with exit `4`.
- **Behaviour comes from detection, not the release name.** Nginx features come from `nginx -v` / `nginx -V` (1.25+ gets `http2 on`; QUIC lines only when `http_v3_module` is built in), PHP and MariaDB features from their reported versions. A new release then mostly needs a CI entry, not code.
- **APT sources:** upstream repos (`nginx.org`, Ondřej PPA on Ubuntu 22.04/24.04 or `packages.sury.org` on Ubuntu 26.04 and Debian, `deb.mariadb.org`, `packages.redis.io`) are written as deb822 `/etc/apt/sources.list.d/awxops-<name>.sources` files with `Signed-By:` keyrings in `/etc/apt/keyrings/`, on every release. `apt-key` is never used. The suite is the detected codename.
- **Debian 13 `/tmp`:** files in `/tmp` use RAM, which matters on 1 GB. PHP already uses each site's on-disk `tmp/` and `tmp/wp` (03 §3.2), and `awxops` keeps its own temporary work (staging, backups, downloads) under `/var/lib/awxops` and `/var/tmp`. It leaves the `/tmp` mount alone, but `awxops info --ram` reports `/tmp` usage so it isn't invisible.
- **Release upgrades:** after an in-place upgrade (for example Debian 12 → 13), `awxops maintenance --sync-repos` rewrites the upstream sources for the new codename, and `awxops sync` re-renders configs that depend on detected versions.

### 4.7 Certificates (ACME)
`awxops` issues certificates itself and uses `acme.sh` only where writing provider code isn't worth it:

| Request | Client | Challenge |
| :--- | :--- | :--- |
| `-le` / `--letsencrypt` (apex + `www`) | Native (`instant-acme`) | HTTP-01 via `/var/www/<domain>/htdocs/.well-known/acme-challenge/` |
| `--le=wildcard --dns=dns_cf` | Native | DNS-01 through the Cloudflare API |
| `--le=wildcard --dns=<any other dns_*>` | `acme.sh` | DNS-01 through that acme.sh provider |

- **Native client:** one account key in `/etc/awxops/keys/acme-account.key`. Errors map straight onto exit codes and the `--json` error shape (04 §1). HTTP-01 challenge files are written as the site user and removed after validation.
- **acme.sh fallback, installed on first use only.** `awxops` downloads the release tag pinned in the awxops binary and checks it against the SHA-256 also built into the binary; a mismatch aborts with exit `6`. It installs with `--nocron` under `/var/lib/awxops/acme.sh`, and every call passes `--server letsencrypt` (acme.sh otherwise defaults to ZeroSSL). Provider credentials are passed as environment variables read from `/etc/awxops/secrets/dns-<provider>.env` (`0600`).
- **One output path.** Both clients install certificates into `/etc/awxops/ssl/<domain>/`, so vhosts never care which client issued them.
- **One renewal path.** `awxops-ssl-renew.timer` runs `awxops ssl renew` twice a day. For native certificates it asks the CA for its ARI renewal window and renews inside it, or `renew_before_days` before expiry if the CA has none; this copes with Let's Encrypt's announced move to shorter certificate lifetimes. acme.sh certificates are renewed by `awxops` calling `acme.sh --renew` from the same command. acme.sh never runs its own cron.
- **Every renewal reloads Nginx through the transaction guard (§4.2)**, and a failed renewal raises an `ssl` alert.
- **WordOps migration:** the certificate and key named in the site's `ssl.conf` are copied into `/etc/awxops/ssl/<domain>/`. Those from `/etc/letsencrypt/` are renewed by the native client over HTTP-01; any other certificate is recorded as `custom` and never renewed.

### 4.8 Pinned External Tool Downloads
Every binary/archive downloaded by `awxops` outside APT is pinned in source and verified before installation; any mismatch aborts with exit `6`:

| Tool | Version | Verification |
| :--- | :--- | :--- |
| `acme.sh` (non-Cloudflare DNS fallback) | `3.1.0` | SHA-256 `d3f5e4222845d05a7d79f2e1f1c5f0b6137f8c3a5cb0a0db4c8309a3c4dc43c3` |
| WP-CLI | `3.0.1` | SHA-256 `9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161` |
| Adminer | `6.3.4` | SHA-256 `97c850d110c9b3207ccdea5f83c6314f2e4faacff2607e9d9d143ac89a826b70` |
| phpMyAdmin | `5.2.3` | SHA-256 `12ba1c425fa4071abbd4e7668c9ebdeac0b0755a467a6d6d5026122bb47c102b` |
| phpRedisAdmin | `1.29.0` | SHA-256 `a3a0d51ddfd617261d09974b5173304108fea1f8ec89f54f0d90cbfb8d97a5cc` |
| predis | `3.8.2` | SHA-256 `c1632ec2d55651c1e343b76759f5b8d76d18496403832119620f71876471eaac` |
| Composer installer | Official | Verified against `https://composer.github.io/installer.sig` (SHA-384) before invoking `php` |

---

## 5. Agent Implementation & Testing Strategy

Because `awxops` will primarily be built by a coding agent, the implementation must follow strict verification gates:

1. **Phase-by-Phase Build Order**:
   - **Milestone 1**: CLI skeleton (`clap`), SQLite schema (`rusqlite`), RAM profiler, Askama template rendering, and **golden snapshot tests** verifying exact output of all Nginx/PHP/MariaDB/Redis configs.
   - **Milestone 2**: `os` layer (APT wrapper with `DEBIAN_FRONTEND=noninteractive` + dpkg lock wait, `systemd`, `zram`/swap, `ufw`/`nftables`) + `stack install`.
   - **Milestone 3**: `site create/update/delete/list/info/enable/disable` + WP-CLI integration + ACME SSL with `ssl renew` and its timer + `cron run` and its timer (sites are created with `DISABLE_WP_CRON`, so cron must ship with them) + the FastCGI purge queue + `sync`.
   - **Milestone 4**: `clean`, `secure`, `maintenance`, `info`, `log`, `db tune/optimize/slowlog`. This completes Phase 1 ([01](01-PRD.md) §5).
   - **Milestone 5** (Phase 2): `monitor` daemon + alerts + WP security auditor.
   - **Milestone 6** (Phase 3): local `backup`/`restore`, `site clone`, `stack tune`, `import --from-wordops`.
   - **Milestone 7** (Phase 3): Off-site backups ([08](08-BACKUPS.md)), starting with B2, in this order: `init` with its safety probes, per-site scheduling, `run`, independent copies, `restore` and `recover`, then retention, checks and alerts. Add migration cost reporting next, followed by S3 archiving and archive restores. Restore comes before retention, so nothing is deleted until restoring is proven.
2. **Test Harness**:
   - **Unit tests**: CLI flag parsing (all WordOps flags), RAM math calculations, password/salt generation, Nginx vhost rendering diffs.
   - **Containerized E2E Tests** (`.github/workflows/ci.yml`, for every pull request and every commit on `main`): `tests/e2e/container/run.sh` boots a server with `systemd` in a container for every supported release (Ubuntu 22.04/24.04/26.04, Debian 12/13) on **both `linux/amd64` and `linux/arm64`**, gives it 1 GB of RAM, and runs `awxops stack install`. Then `tests/e2e/stack.sh` creates two sites with `--wpfc` and checks `X-Cache-Status: MISS` then `HIT`, the Redis socket, security headers on PHP and static responses, and idle memory `< 400 MB` (excluding page cache). To run it yourself on a Linux machine with Docker: `tests/e2e/container/run.sh debian:13 target/release/awxops stack.sh`.
   - **Not covered by containers:** `zram` (the 2 GB swap file is used instead), kernel settings that a container can't change, certificates from Let's Encrypt, and real storage buckets.
   - **Release gate**: `.github/workflows/release.yml` refuses a tag whose commit didn't pass CI.
   - **WordOps Parity Matrix Tests**: Automated CLI parser tests ensuring every documented WordOps command invocation parses without error.
   - **Nginx Rule Tests** (E2E): `/wp-config.php`, `/wp-content/uploads/x.php` and `/.env` return `403`; a tracking-only query string (`?utm_source=x`) gets `HIT`; a static asset carries the security headers and exactly one `Cache-Control`.
   - **Purge Tests** (E2E): editing a post through WP-CLI makes its next request a `MISS`, while another site's cached pages stay `HIT`.
   - **Upgrade Test** (`tests/e2e/container/upgrade.sh`, both architectures): a Debian 12 server with two sites is `dist-upgrade`d to Debian 13; after `awxops maintenance --sync-repos`, `awxops sync` and `awxops stack tune --profile=auto --apply`, both sites still pass the cache and header checks.
   - **Security and Backup Tests** (E2E, run as root on a throwaway server): `tests/e2e/nginx-rules.sh <domain>` (blocked and allowed requests), `tests/e2e/site-hardening.sh` (read-only code, Redis and network isolation, accounts), `tests/e2e/host-audit.sh` (ways back into the server), `tests/e2e/log-forward.sh` (what a log server receives), `tests/e2e/evidence.sh` (evidence after a break-in) and `tests/e2e/backups.sh` (off-site backup, restore, failures and recovery against a local folder).
   - **Off-site Backup Tests**: the list in [08 §8](08-BACKUPS.md), against real throwaway B2 and S3 buckets.
   - **Rollback Tests**: a deliberately broken template fails validation, exits `4`, and leaves every live file byte-for-byte unchanged.
