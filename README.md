# `awxops` — Specification & Architecture Suite

**`awxops`** is a planned **Rust-based, WordOps-compatible** server provisioning, site management, caching, and lightweight security-monitoring CLI engineered with **1 GB RAM as its efficiency benchmark**—while **automatically scaling** Nginx, PHP-FPM, **MariaDB** (preferred SQL engine), and **Redis** (required core cache) for `2 GB`, `4 GB`, `8 GB`, and `16 GB+` servers.

> **Status:** Product & Technical Specification Phase (no source code yet — designed as the blueprint for an autonomous Rust coding agent).

---

## Specification Documents

1. **[01-PRD.md](docs/01-PRD.md)** — Product vision, target personas, goals/non-goals, 1 GB RAM memory budget (<400 MB idle, <770 MB peak), WordOps parity matrix, and 3-phase feature roadmap.
2. **[02-ARCHITECTURE.md](docs/02-ARCHITECTURE.md)** — Rust workspace layout, crate choices (`clap`, `askama`, `rusqlite`, `sysinfo`, `tokio`/`reqwest`), RAM auto-profiler, atomic config transaction/rollback guard, per-site isolation model, and agent test harness.
3. **[03-CONFIGS-1GB.md](docs/03-CONFIGS-1GB.md)** — Concrete 1 GB baseline configurations (synthesizing WordOps, SlickStack, SpinupWP, CentminMod, Webinoly) for ZRAM + swap, `sysctl`, `journald`, upstream Nginx + SSD FastCGI cache + security headers, PHP-FPM `ondemand` + OPcache, MariaDB (`performance_schema=OFF`), Redis (`save ""` + Unix socket), Logrotate, and system WP-Cron.
4. **[04-CLI-SPEC.md](docs/04-CLI-SPEC.md)** — Full WordOps-compatible CLI command grammar (`stack`, `site`, `clean`, `secure`, `maintenance`, `info`, `log`, `sync`, plus `db`, `ssl`, `monitor`, `backup`, `shell-init`, `import`), `-le` normalizer, exit codes, `--json`/`--dry-run` contracts, and SQLite inventory schema.
5. **[05-SECURITY-MONITORING.md](docs/05-SECURITY-MONITORING.md)** — Defense-in-depth (`nftables`, `wp-login.php` rate limiting, site isolation) and `<10 MB` RSS Rust monitoring daemon replacing Netdata/ClamAV with OOM early-warning, WP core checksum verification, and webhook/Telegram alerting.
6. **[06-SCALING-MARIADB-REDIS.md](docs/06-SCALING-MARIADB-REDIS.md)** — Dynamic multi-RAM auto-scaling engine (`1 GB` -> `16 GB+` continuous formulas & tier tables), dedicated **MariaDB** optimization suite (`awxops db tune/optimize/slowlog`, NVMe/SSD IOPS detection, `wp_options` autoload audit), and **Redis** mandatory core cache best practices (`WP_CACHE_KEY_SALT`, Unix socket, `activedefrag`, `io-threads`).
7. **[07-ARM64-WEBINOLY-REVIEW.md](docs/07-ARM64-WEBINOLY-REVIEW.md)** — Review of **Webinoly** (`webinoly.com`) configurations/features adapted strictly into WordOps CLI format (`config.toml` pre-seeding, `stack reset`, `stack tune --cache-valid`, `maintenance --sync-repos`, `secure --wp-admin`) and **Tier-1 ARM64 (`aarch64`)** support matrix for Nginx, PHP, MariaDB, Redis, page-size/ZRAM fallbacks, and `MALLOC_ARENA_MAX=2` memory discipline.
