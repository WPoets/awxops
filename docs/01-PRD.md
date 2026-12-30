# Product Requirements Document (PRD): `awxops`

**Version:** 1.1 (Draft Spec)  
**Target Implementation Language:** Rust  
**Baseline Benchmark:** 1 GB RAM Linux VPS (auto-scales dynamically for 2 GB, 4 GB, 8 GB, 16 GB+ servers)  
**Target OS:** Ubuntu 22.04/24.04/26.04 LTS, Debian 12/13 (`x86_64` & `aarch64`)  
**Preferred Database & Cache:** MariaDB (12.3 LTS default; 11.8 LTS supported) + Redis (Mandatory Core Stack)  
**Compatibility Baseline:** WordOps (`wo`) CLI grammar and workflows  

---

## 1. Executive Summary & Vision

**`awxops`** is a single-binary, Rust-powered server provisioning, site management, caching, and lightweight security-monitoring CLI for Nginx + PHP + MariaDB + Redis + WordPress stacks.

Existing WordPress LEMP builders each excel in one area while falling short in another on resource-constrained servers:
- **WordOps (`wo`)**: Ergonomic CLI (`wo stack install`, `wo site create --wpfc -le`), great Nginx FastCGI/Redis routing, but written in Python with brittle OS/PPA dependencies, heavy Netdata defaults, and generic PHP/MariaDB tuning that risks OOM-kills on 1 GB RAM VPS instances.
- **SlickStack**: Ultra-lean OS tuning and strong Nginx security/FastCGI defaults, but opinionated single-site bash scripts without multi-site lifecycle management.
- **SpinupWP / RunCloud**: Best-in-class per-site user/PHP-FPM isolation and clean Nginx security header inheritance, but SaaS-dependent and heavier on baseline control-plane overhead.
- **EasyEngine v4**: Clean CLI, but Docker-per-site architecture adds container/memory overhead unsuitable for 1 GB RAM.
- **Webinoly**: Excellent FastCGI cache TTL granularity (`-cache-valid`), declarative `webinoly.conf`, clean upstream PPAs (`arm64` + `amd64`), and `wp-admin` auth locks, though Ubuntu-only and shared `www-data` execution.

**`awxops` synthesizes the best across all of them**: WordOps-compatible CLI ergonomics + SlickStack's low-memory discipline + SpinupWP's site isolation and Nginx correctness + Webinoly's ARM64/upstream package rigor, declarative config, and cache/auth controls + a zero-dependency Rust binary with built-in lightweight security monitoring (<10 MB RSS).

---

## 2. Target Users & Personas

1. **Solo Developers & Indie Makers**: Running 1–5 production WordPress or PHP sites on $4–$6/month 1 GB RAM VPS instances (Hetzner, DigitalOcean, Vultr, Linode, Oracle Free Tier).
2. **Agencies / DevOps Engineers**: Provisioning repeatable, hardened, WordOps-familiar servers via cloud-init or AI/automation agents (using `--json` output and `--dry-run`).
3. **WordOps Migrators**: Users who already know `wo site create ... --wpfc -le` muscle memory and want drop-in CLI familiarity without Python dependency breakage.

---

## 3. Product Goals & Non-Goals

### Goals
- **Drop-in WordOps CLI Familiarity**: Mirror WordOps command hierarchy (`stack`, `site`, `clean`, `secure`, `maintenance`, `info`, `log`) with an optional `wo` compatibility symlink.
- **1 GB RAM Benchmark + Automatic Multi-Tier Scaling**: Guaranteed OOM-safe performance on 1 GB RAM (`<400 MB` idle, zero OOM kills via `zram` + swap + `pm = ondemand` + `performance_schema = OFF` + Redis `save ""` + SSD-backed FastCGI cache using Linux Page Cache), while **automatically scaling** InnoDB buffer pools, PHP-FPM workers, OPcache, FastCGI cache `max_size`, and Redis `maxmemory` when provisioned on `2 GB`, `4 GB`, `8 GB`, or `16 GB+` servers.
- **MariaDB & Redis as First-Class Core Stack**: MariaDB is the preferred SQL engine with built-in hardware-aware tuning and WordPress DB optimization (`awxops db tune` / `optimize`). Redis is **mandatory/enabled by default** in the core stack over a Unix socket, with each site in its own Redis database (`WP_REDIS_DATABASE`).
- **Single Static/Minimal Rust Binary**: `awxops` itself needs no Python, pip, or runtime interpreter. The default stack does install Fail2Ban (Python); that is a deliberate exception.
- **Safe, Atomic, Idempotent Operations**: Every config change renders deterministically, validates (`nginx -t`, `php-fpm -t`), and rolls back cleanly on failure.
- **Built-in Low-Overhead Security & Monitoring**: Replace Netdata (~200 MB RAM) with a Rust telemetry/watchdog & security scanner (<10 MB RSS).
- **Agent & Automation Ready**: Every query/mutation supports `--json`, `--yes`/`--non-interactive`, and `--dry-run`.

### Non-Goals (Out of Scope for v1.x)
- Multi-node / Kubernetes / Docker-per-site orchestration (breaks 1 GB RAM efficiency).
- Heavy web-based SaaS control panel UI (CLI + optional read-only/ephemeral terminal or lightweight metrics endpoint only).
- Non-Nginx web servers (Apache/OpenLiteSpeed) or non-APT distros (RHEL/AlmaLinux deferred post-v1).
- Built-in mail server (Postfix full mailstack / Dovecot / Roundcube — huge RAM & IP reputation trap; transactional SMTP relay config only).

---

## 4. 1 GB RAM Resource Budget (Success Criteria)

Target server: **1 vCPU / 1024 MiB RAM / 20+ GB SSD** running 1–3 WordPress sites (e.g., 1 active blog/WooCommerce + 1–2 low-traffic sites).

| Component | Target Idle RAM | Target Peak RAM | Key Enabler |
| :--- | :--- | :--- | :--- |
| Linux Kernel + systemd + sshd + journald | ~120 MB | ~150 MB | `SystemMaxUse=500M` journal cap (on disk) |
| `awxops` monitor daemon (optional) | ~6 MB | ~12 MB | Native Rust binary, zero GC |
| Nginx (1–2 workers, HTTP/2/3, Gzip) | ~18 MB | ~45 MB | SSD `/var/cache/nginx` + Linux Page Cache |
| MariaDB 12.3 / 11.8 LTS | ~110 MB | ~190 MB | `performance_schema=OFF`, `128M` InnoDB pool |
| Redis (Unix socket) | ~12 MB | ~70 MB | `maxmemory 64mb`, `save ""` (no fork spikes) |
| PHP-FPM 8.4/8.5 (`ondemand` / tuned) | ~35 MB | ~280 MB | 7 workers × ~40 MB PSS (includes each worker's share of OPcache `96M`) |
| Fail2Ban / `nftables` security layer | ~25 MB | ~35 MB | Minimal jails (`sshd`, `wp-login`, scanners) |
| **Total OS + Stack** | **~326 MB** | **~782 MB** | **~240 MB headroom + ZRAM/Swap safety net** |

**Acceptance Benchmarks (1 GB VPS):**
- Cold idle memory usage `< 400 MB` (excluding Linux page cache).
- Cached WordPress TTFB `< 30 ms` locally, sustaining `500+ req/s` on 1 vCPU via FastCGI cache without spawning PHP workers.
- Zero OOM kills under simulated `50` concurrent uncached/login requests (handled gracefully via `limit_req` + `pm.max_children` queue + zram).

---

## 5. Prioritized Feature List & Roadmap

### Phase 1 — MVP (Core WordOps Parity + 1 GB Tuning)
| ID | Feature | WordOps Parity | Enhancement Over WordOps |
| :--- | :--- | :--- | :--- |
| F1.1 | **OS Preflight & Dynamic RAM/CPU Auto-Scaler** | Partial | Auto-detects exact RAM (`1GB` benchmark up to `16GB+`) & NVMe/SSD IOPS; scales swap/zram, sysctl, Nginx, PHP-FPM, MariaDB, Redis |
| F1.2 | **`stack install/remove/upgrade/status`** | Yes | Installs upstream Nginx, PHP (8.3/8.4/8.5), **MariaDB** (preferred), **Redis** (mandatory core), WP-CLI, UFW/nftables, ACME |
| F1.3 | **`site create` (HTML, PHP, MySQL, WP, Proxy, Alias)** | Yes | Supports `--wp`, `--wpfc` (default FastCGI + Redis object cache), `--wpredis` (compat alias or module repo), `--wprocket` (static page-cache Nginx rules), `--wpce`/`--wpsc` (plugin-specific rules planned for a future release; currently standard WP + Redis object cache), `--wpsubdir`, `--wpsubdomain`; wires the Redis object cache (every WordPress type) over the Unix socket with a per-site Redis database, automatic FastCGI purging, and system WP-Cron |
| F1.4 | **PHP-FPM Pool Isolation Options** | No | Per-site Linux user + `pm=ondemand` (`--pool=isolated` default) or shared micro-pool (`--pool=shared`) |
| F1.5 | **Let's Encrypt SSL (`-le`, wildcard, HSTS, auto-renew)** | Yes | Native Rust ACME client for HTTP-01 and Cloudflare DNS-01; pinned `acme.sh` only for other DNS providers. One systemd renewal timer for both, ARI-aware renewal, `--le=purge` |
| F1.6 | **Site Lifecycle (`update`, `delete`, `list`, `info`, `enable`, `disable`, `show`, `edit`)** | Yes | Atomic Nginx config validation + rollback + `--json` output |
| F1.7 | **Cache Management (`clean --fastcgi/--redis/--opcache/--all`)** | Yes | Safe per-site or global FastCGI cache purge (plus automatic purge on content edits, 03 §2.6) + OPcache reset via graceful PHP-FPM reload |
| F1.8 | **System Maintenance & Info (`maintenance`, `info`, `log`)** | Yes | Non-interactive APT security/dist-upgrade with pre-upgrade config backup |
| F1.9 | **MariaDB Optimization Suite (`awxops db`)** | No | Version-aware MariaDB tuning (`tune`), MyISAM->InnoDB conversion, `wp_options` autoload audit, transient cleanup (`optimize`) |

### Phase 2 — Security Hardening & Lightweight Monitoring
| ID | Feature | WordOps Parity | Enhancement Over WordOps |
| :--- | :--- | :--- | :--- |
| F2.1 | **`secure` Command Suite** | Yes | SSH hardening, backend port/auth/IP allowlist, `wp-login.php` rate-limit, XML-RPC block |
| F2.2 | **Best-Practice Nginx Security Layer** | Partial | Snippet-included headers in all location blocks (fixes Nginx `add_header` inheritance bug), request filter with log-only mode, scanner rules, rate and size limits, `uploads/*.php` deny, CSP |
| F2.3 | **`awxops monitor` (Telemetry & Watchdog)** | Replaces Netdata | <10 MB RSS daemon/cron: CPU/RAM/Swap/Disk, PHP-FPM/Nginx/MariaDB health, SSL expiry, OOM early-warning |
| F2.4 | **WordPress Security & Integrity Checks** | No | Nightly core and plugin checksum verification, `wp-config.php` permission audit, vulnerable/abandoned/unused plugin check, alerts for changed key files and administrators |
| F2.5 | **Alerting Hooks** | No | Webhook, Telegram, Slack, Microsoft Teams (Adaptive Cards; [05 §2.4.1](05-SECURITY-MONITORING.md#241-microsoft-teams-adaptive-cards)), or SMTP relay alerts on high RAM (warn 82%, critical 92%, set in `config.toml`), service down, brute-force spike, or checksum mismatch |

### Phase 3 — Backups, Cloning & Agent Ecosystem
| ID | Feature | WordOps Parity | Enhancement Over WordOps |
| :--- | :--- | :--- | :--- |
| F3.1 | **`awxops backup` / `restore`** | No | Local `mariadb-dump` + `zstd` archives (done). Off-site: deduplicated, encrypted `restic` backups to Backblaze B2, with per-site frequency and retention, tamper protection and scheduled test restores ([08](08-BACKUPS.md); done). An independent copy on another machine (done). Cost-based migration to Amazon S3 and minimal WordPress backups are postponed, because they would save too little |
| F3.2 | **Staging & Cloning (`site clone`)** | No | Clone production site -> staging subdomain with automatic WP search-replace and `noindex` header |
| F3.3 | **Profile Tuning (`awxops stack tune --profile=auto\|1gb\|2gb\|4gb\|8gb\|16gb`)** | No | Recomputes PHP-FPM `max_children`, MariaDB `innodb_buffer_pool_size`, Redis `maxmemory`, and Nginx workers on VPS resize |
| F3.4 | **`wo` Compatibility Shim & Migration Importer** | Partial | `awxops import --from-wordops --ssh <host>` copies sites from a live WordOps server to a new awxops server |

---

## 6. Compatibility & UX Requirements

1. **Command Symmetry**: Any standard WordOps script using `wo site create example.com --wpfc --php83 -le` must work identically when replacing `wo` with `awxops` (or enabling the `wo` symlink).
2. **Predictable Filesystem Layout**: Preserve `/var/www/<domain>/htdocs` and `/etc/nginx/sites-available/<domain>` conventions so admins and WP-CLI scripts feel right at home.
3. **Config Customization Safety**: User edits in `/var/www/<domain>/conf/nginx/*.conf` are preserved across `awxops site update` (like WordOps's `conf/nginx/` include pattern).
4. **Zero-Surprise Defaults**:
   - Never expose `phpMyAdmin` or `Adminer` publicly by default; require explicit `awxops stack install --adminer` + backend IP/auth protection on port `22222`.
   - Always validate configs before they go live (`nginx -t`, `php-fpm -t` against a staged copy). MariaDB and Redis have no syntax check, so they are health-checked after restart and rolled back on failure (02 §4.2).
