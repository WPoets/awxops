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
| Process Execution | `tokio::process` or `std::process::Command` | Safe `apt-get`, `systemctl`, `wp`, `nginx`, `acme.sh` invocations with captured stdout/stderr & timeouts |
| Crypto / Secrets | `rand`, `argon2` / `sha2` | Cryptographically secure DB passwords, WP salts, HTTP Basic Auth (`htpasswd` APR1/bcrypt) |
| Logging | `tracing`, `tracing-subscriber` | Structured file logs (`/var/log/awxops/awxops.log`) + human-readable stderr |
| Error Handling | `thiserror`, `anyhow` | Typed domain errors (`ConfigValidationFailed`, `OomRiskWarning`, `AptLockTimeout`) + rich context |
| HTTP Client (Alerts/ACME) | `reqwest` (`rustls-tls`) | Webhook/Telegram alerts and optional native ACME / Cloudflare API calls without OpenSSL dependency pain |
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
│   │   ├── conf.d/             # gzip, fastcgi, rate_limit
│   │   ├── snippets/           # security-headers.conf (included inside server/location blocks)
│   │   ├── common/             # wpcommon-php.conf, wpfc.conf, wp-security.conf, locations.conf
│   │   └── sites/              # vhost-wp.conf, vhost-php.conf, vhost-html.conf, vhost-proxy.conf
│   ├── php/
│   │   ├── php.ini.j2
│   │   └── pool.conf.j2
│   ├── mariadb/
│   │   └── 99-awxops.cnf.j2
│   ├── redis/
│   │   └── redis.conf.j2
│   ├── logrotate/
│   │   └── awxops.j2
│   ├── sysctl/
│   │   └── 99-awxops.conf.j2
│   └── systemd/
│       ├── awxops-monitor.service.j2
│       ├── awxops-ssl-renew.timer.j2
│       ├── awxops-wpcron.service.j2
│       ├── awxops-wpcron.timer.j2
│       ├── var-cache-nginx\x2dtmpfs.mount.j2
│       └── zram.service.j2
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
    ├── os/                     # APT wrapper, systemd service manager, user/group, swap/zram, firewall
    ├── stack/                  # Installers & tuners for Nginx, PHP-FPM, MariaDB, Redis, WP-CLI, ACME
    ├── site/                   # Site lifecycle engine (create, update, delete, ssl, wp-cli setup)
    ├── templates/              # Askama template structs & rendering helpers
    ├── security/               # SSH hardening, fail2ban/nftables, WP checksums & permissions audit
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
  - `--pool=shared` runs all sites in one pool capped at the full budget (see §4.3 for what that gives up).
  - If the budget can't give every site its floor of `2`, `site create` refuses unless `--force`, and suggests `--pool=shared` or a bigger server.

### 4.2 Transactional File Mutation & Rollback Guard (`util/tx.rs`)
Every config change uses a RAII `ConfigTransaction`:
1. Snapshot existing target files into memory or `/var/backups/awxops/tx-<timestamp>/`.
2. Write rendered templates to `<target>.tmp` with explicit `0644`/`0640` permissions.
3. Atomically `rename` `<target>.tmp` -> `<target>`.
4. Run validators (`nginx -t`, `php-fpm<ver> -t`).
5. On error: restore all backups, reload nothing, return structured error + non-zero exit code.
6. On success: reload affected `systemd` units cleanly (`systemctl reload nginx`).

### 4.3 Site Isolation Model (SpinupWP-Inspired + 1 GB Friendly)
- **Isolated Mode (`--pool=isolated`, default for 1–3 sites)**:
  - Each site gets a dedicated unprivileged Linux user `awx_<slug>` (e.g., `awx_example_com`) with no login shell (`/usr/sbin/nologin`).
  - Site webroot `/var/www/<domain>/htdocs` is owned by `awx_<slug>:www-data` (`2750` dirs, `0640` files; `wp-config.php` `0600` owned by `awx_<slug>`).
  - The setgid bit on directories makes files that PHP creates (uploads, plugin updates, cache files) inherit group `www-data`, so Nginx can still serve them. `wp-config.php` also sets `FS_CHMOD_DIR = 02750` and `FS_CHMOD_FILE = 0640` so WordPress's own writes use the same modes.
  - Nginx (`www-data`) can read static assets via group `www-data` (`rx`), while PHP executes strictly as `awx_<slug>` via `/run/php/php<ver>-fpm-<slug>.sock` (`0660`, `awx_<slug>:www-data`).
  - Cross-site lateral compromise (a hacked plugin on Site A reading Site B's `wp-config.php` DB password) is blocked at the OS UID level. The one exception is Redis: all sites share one instance, so a compromised site can read other sites' cached objects (see 06 §3.6).
  - Every WP-CLI call `awxops` makes (install, plugin setup, cron, checksums) runs as `awx_<slug>` via `runuser`. `awxops` never passes `--allow-root`.
- **Shared Micro-Pool Mode (`--pool=shared`)**:
  - Optional flag for hosting 5–15 micro/hobby sites on a single 1 GB VPS where separate PHP-FPM master/socket overhead or OPcache fragmentation must be minimized. `open_basedir` is set per vhost with `fastcgi_param PHP_ADMIN_VALUE "open_basedir=..."`, because one pool can't carry a per-site value.
  - All sites run as one PHP user, so a compromised site can read the others. Use it only for sites you would accept losing together.

### 4.4 WordOps Filesystem Compatibility Layout
```text
/etc/awxops/
├── config.toml                 # Global tool config, tuning profile, alert endpoints
└── keys/                       # Encrypted/protected credentials or ACME keys
/var/lib/awxops/
└── awxops.db                   # SQLite inventory (sites, dbs, php versions, ssl, checksums)
/var/log/awxops/
├── awxops.log                  # CLI action audit log
└── monitor.log                 # Telemetry & security alerts
/var/www/<domain>/
├── htdocs/                     # Webroot (WordPress / PHP / HTML)
├── tmp/                        # Per-site PHP session/temp dir (inside open_basedir)
├── conf/nginx/                 # User-preserved custom Nginx includes (*.conf)
├── logs/                       # Per-site access.log & error.log (logrotated)
└── backups/                    # Local staging/pre-update snapshots (optional)
/etc/nginx/
├── nginx.conf
├── conf.d/                     # Extra http-level config (gzip, rate-limit zones)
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
timezone = "UTC"
tools_port = 22222

[nginx]
repo = "nginx_org"              # nginx_org | distro
branch = "mainline"             # mainline | stable
cache_storage = "disk"          # disk (/var/cache/nginx) | tmpfs (/var/cache/nginx-tmpfs)
fastcgi_inactive = "60m"
fastcgi_valid_200 = "60m"
fastcgi_valid_other = "1m"

[php]
default_version = "8.4"          # 8.3 | 8.4 | 8.5
pool_mode = "isolated"          # isolated | shared
jit_enabled = true

[mariadb]
strict_acid = false             # false -> trx_commit=2; true -> trx_commit=1
db_heavy = false

[redis]                         # always installed (core stack); no on/off key
persist = false                 # false -> save "" (pure cache); true -> RDB/AOF (>=2GB)

[monitor]
enabled = true
interval_secs = 15
ram_warn_percent = 82
ram_critical_percent = 92
disk_warn_percent = 85
ssl_warn_days = 14
auto_relief_php_reload = false  # opt-in: reload PHP-FPM when RAM is critical

[alerts]
cooldown_secs = 1800

[alerts.telegram]
enabled = false
bot_token_env = "AWXOPS_TG_TOKEN"
chat_id = ""

[alerts.webhook]
enabled = false
url = ""
```

---

## 5. Agent Implementation & Testing Strategy

Because `awxops` will primarily be built by a coding agent, the implementation must follow strict verification gates:

1. **Phase-by-Phase Build Order**:
   - **Milestone 1**: CLI skeleton (`clap`), SQLite schema (`rusqlite`), RAM profiler, Askama template rendering, and **golden snapshot tests** verifying exact output of all Nginx/PHP/MariaDB/Redis configs.
   - **Milestone 2**: `os` layer (APT wrapper with `DEBIAN_FRONTEND=noninteractive` + dpkg lock wait, `systemd`, `zram`/swap, `ufw`/`nftables`) + `stack install`.
   - **Milestone 3**: `site create/update/delete/list/info/enable/disable` + WP-CLI integration + `acme.sh`/ACME SSL.
   - **Milestone 4**: `clean`, `secure`, `maintenance`, `info`, `log`.
   - **Milestone 5**: `monitor` daemon + WP security auditor + `backup`/`restore`.
2. **Test Harness**:
   - **Unit tests**: CLI flag parsing (all WordOps flags), RAM math calculations, password/salt generation, Nginx vhost rendering diffs.
   - **Containerized E2E Tests**: `systemd`-enabled containers for every supported release (Ubuntu 22.04/24.04/26.04, Debian 12) on **both `linux/amd64` and `linux/arm64`** running `awxops stack install` -> `awxops site create test.local --wpfc` -> `curl` verifying `X-Cache-Status: MISS` then `HIT`, Redis Unix socket connectivity, security headers present on PHP & static responses, and idle memory `< 400 MB` (excluding page cache).
   - **WordOps Parity Matrix Tests**: Automated CLI parser tests ensuring every documented WordOps command invocation parses without error.
