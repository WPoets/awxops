# Webinoly Review & ARM64 (`aarch64`) Architecture Support Specification

This document records the architectural review of **Webinoly (`webinoly.com`)**, identifies the strongest patterns to adopt into `awxops`, and defines **first-class `arm64` (`aarch64`) support** across Nginx, PHP, MariaDB, Redis, and the Rust binary itself.

---

## 1. Webinoly Configuration & Feature Review

Webinoly is a mature Ubuntu-focused LEMP automation CLI known for tight FastCGI micro-caching, clean upstream packaging, and zero-bloat defaults. Below is what `awxops` adopts vs. where `awxops` improves upon Webinoly:

### What `awxops` Adopts from Webinoly
1. **Upstream Official Package Discipline (Zero Custom Compilation)**:
   - Like Webinoly, `awxops` never compiles Nginx/PHP/MariaDB from source on target VPSes (which destroys 1 GB RAM servers and slows installs). It uses verified upstream APT repositories (`nginx.org` / Ondřej PPA for Nginx & PHP, `deb.mariadb.org` for MariaDB, `packages.redis.io` / Ubuntu-Debian upstream for Redis).
   - **Repo Sync Command**: Adopt Webinoly's `-external-sources-update` concept as `awxops maintenance --sync-repos` to refresh GPG keys and APT source lists cleanly for both `amd64` and `arm64`.
2. **Pre-Install Declarative Config (`webinoly.conf` -> `/etc/awxops/config.toml`)**:
   - Webinoly allows pre-seeding `/opt/webinoly/webinoly.conf` (Nginx `stable` vs `mainline`, upload size, timezone, tools port) before `stack -lemp`.
   - `awxops` adopts this via `/etc/awxops/config.toml` so `cloud-init` and AI agents can drop a single TOML file and run `awxops stack install --yes`.
3. **Granular FastCGI Cache Validity Tuning (WordOps-Formatted)**:
   - Webinoly separates cache lifetime into `[200_ttl, inactive_timeout, 301_404_ttl]` (e.g., `1h, 20m, 10m` for active sites vs `7d, 24h, 10m` for static-like blogs).
   - `awxops` exposes this strictly in WordOps `--double-dash` flag style: `awxops stack tune --cache-valid=1h,20m,10m` globally, and `awxops site update <domain> --cache-valid=1h,10m` per-site (`200_ttl` and `301_404_ttl` are per-vhost; `inactive` applies globally on `fastcgi_cache_path`).
4. **Targeted Service Config Reset (WordOps `stack reset` Format)**:
   - Adapts Webinoly's `-server-reset=nginx|php|mysql|all` directly into WordOps's `stack` verb grammar:
     `awxops stack reset --nginx`, `awxops stack reset --php`, `awxops stack reset --mysql` (or `--mariadb`), `awxops stack reset --redis`, or `awxops stack reset --all`.
5. **Fast Site Cache Toggle & `wp-admin` Extra Auth Lock**:
   - `awxops site update <domain> --wpfc` / `--wp` (WordOps native) with `--cache=on|off` as an optional alias.
   - `awxops secure --wp-admin <domain>` (matching `wo secure --auth` style) adds optional HTTP Basic Auth in front of `wp-login.php` & `/wp-admin/` (excluding `/wp-admin/admin-ajax.php`), a signature Webinoly hardening pattern.

### Where `awxops` Goes Further Than Webinoly
- **OS Coverage**: Webinoly restricts support primarily to Ubuntu LTS; `awxops` supports **both Ubuntu 22.04/24.04/26.04 LTS and Debian 12/13** cleanly.
- **Site Isolation**: Webinoly runs PHP sites under a shared `www-data` user by default; `awxops` supports SpinupWP-style **per-site Linux user isolation (`--pool=isolated`)** out of the box alongside `--pool=shared`.
- **1 GB RAM Guardrails**: `awxops` enforces strict ZRAM + disk swap, Redis `save ""` (preventing `BGSAVE` OOM), `pm = ondemand` worker budgets, and a `<10 MB` Rust security/telemetry daemon.
- **Safe Rollback & JSON**: Atomic file swap + `nginx -t` / `php-fpm -t` rollback and native `--json` / `--dry-run` support.

---

## 2. Native ARM64 (`aarch64` / `arm64`) Support Specification

ARM64 servers (AWS Graviton `t4g.micro` 1 GB, Hetzner `CAX11` Ampere, Oracle Cloud Ampere A1, Raspberry Pi 4/5) offer superior price-to-performance and are a **Tier-1 target architecture** for `awxops`.

### 2.1 Architecture Detection & Binary Distribution
- Rust release artifacts built for both:
  - `x86_64-unknown-linux-gnu` (and optional `musl`)
  - `aarch64-unknown-linux-gnu` (and optional `musl`)
- Runtime detection maps `uname -m` (`aarch64` -> Debian/Ubuntu `arm64` APT arch; `x86_64` -> `amd64`), plus inspects:
  - `getconf PAGESIZE` (handles standard `4096` byte pages as well as `16384`/`65536` byte pages found on some ARM64 kernels like Raspberry Pi 5 / custom kernels).
  - `/sys/block/*/queue/rotational` & NVMe detection.

### 2.2 Per-Component ARM64 (`arm64`) Package & Config Matrix

| Component | Upstream `arm64` APT Source | ARM64-Specific Tuning & Guardrails in `awxops` |
| :--- | :--- | :--- |
| **Nginx** | `nginx.org` official repo (`[arch=amd64,arm64]`) or distro `nginx` | Native `arm64` builds include HTTP/2, HTTP/3 (`quic`), and Gzip (no third-party C modules, so no ABI breakage on upgrades; FastCGI purges happen on the filesystem). On multi-core `<= 1 GB` ARM instances, `worker_processes` is explicitly rendered as `min(cores, 2)` (not `auto`). |
| **PHP (8.3 / 8.4 / 8.5)** | `ppa:ondrej/php` (Ubuntu 22.04/24.04) / `packages.sury.org/php` (Ubuntu 26.04, Debian) — full `arm64` support | **OPcache JIT (`aarch64`)**: PHP 8.2+ JIT works on `aarch64`, using `16M` buffer on 1 GB; `awxops` supports `--no-jit` fallback if specific legacy extensions conflict. **glibc arena cap**: sets `MALLOC_ARENA_MAX=2` in PHP-FPM systemd drop-in to reduce multi-core ARM64 RSS fragmentation by ~15–25% (set on every architecture; 03 §3.3). |
| **MariaDB (12.3 / 11.8 LTS)** | Official `deb.mariadb.org` repo ships native `arm64` builds for Ubuntu and Debian (CI confirms packages exist for each supported release) | **ARM64 Memory & Storage Hygiene**: Sets `MALLOC_ARENA_MAX=2` (or `jemalloc` preload when available) to keep multi-core ARM64 RSS predictable *(omits `innodb_buffer_pool_instances`, removed in MariaDB 10.6+)*. Verifies `O_DIRECT` support on ARM SBC/SD/eMMC storage, falling back cleanly if unsupported. |
| **Redis (7.x)** | `packages.redis.io/deb` (`arm64`) or Ubuntu/Debian `redis-server` | **Page Size & THP Check**: Checks `getconf PAGESIZE` and disables Transparent Huge Pages (`transparent_hugepage=never`). On `>= 4` ARM64 vCPUs with `>= 4 GB` RAM, sets `io-threads 2` (or `4` on `>= 8` vCPUs). Uses Unix socket `/run/redis/redis-server.sock` identically across `amd64` and `arm64`. |
| **WP-CLI & ACME** | Official PHAR (`wp`); native Rust ACME client, plus pinned `acme.sh` for non-Cloudflare DNS-01 | Architecture-independent (pure PHP / Rust / POSIX shell). |
| **Kernel / ZRAM** | `linux-modules-extra` / `zram` kernel module | **Preflight Check**: Minimal cloud ARM64 kernels (e.g., some container/custom VPS kernels) occasionally omit `zram.ko`. `awxops` tests `modprobe zram` first; if unavailable, it logs a warning and automatically expands the disk `/swapfile` from `1.5G` to `2G` as fallback instead of failing! |

### 2.3 ARM64 Verification Gate (CI & Test Matrix)
Every `awxops` release must pass automated CI checks on **both `linux/amd64` and `linux/arm64`** (native GitHub Actions runners for each; [02 §5](02-ARCHITECTURE.md)):
1. Cross-compile / native `cargo test` on `aarch64-unknown-linux-gnu`.
2. Containerized `systemd` E2E test on every supported release (`arm64`) validating `stack install` (Nginx + PHP 8.4 + MariaDB + Redis), `site create --wpfc`, `X-Cache-Status: HIT`, Redis object cache Unix socket ping, and idle RAM `< 400 MB`.
