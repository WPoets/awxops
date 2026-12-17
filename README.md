# awxops

A single Rust binary that sets up and runs WordPress servers (Nginx, PHP-FPM, MariaDB, Redis) using WordOps commands, and stays stable on a 1 GB VPS.

> **Status:** Specification only. There is no code yet. These docs are the blueprint for an AI coding agent building `awxops`.

---

## Why this exists

The existing tools each solve part of the problem:

- **WordOps** has the best CLI, but it's Python with fragile dependencies, and its defaults can run a 1 GB server out of memory.
- **SlickStack** tunes low-memory servers well, but it's a single-site bash script.
- **SpinupWP / RunCloud** isolate sites properly, but they're SaaS products with control-plane overhead.
- **EasyEngine** runs each site in Docker, which costs too much RAM at 1 GB.
- **Webinoly** has clean packaging and fine-grained cache controls, but it's Ubuntu-only and runs every site as `www-data`.

`awxops` keeps the WordOps CLI and adds low-memory tuning, per-site isolation, safe config changes, and built-in monitoring. It ships as one binary with no runtime dependencies.

## What it looks like

```bash
awxops stack install                              # Nginx + PHP + MariaDB + Redis, tuned to detected RAM
awxops site create example.com --wpfc -le         # WordPress + FastCGI cache + Redis + Let's Encrypt
awxops stack tune --profile=auto --apply          # re-tune after resizing the VPS
awxops db optimize example.com --clean-transients
awxops monitor status --json
```

Existing `wo` scripts keep working: symlink `wo` to `awxops`, or replace `wo` with `awxops` in the scripts.

## Design commitments

These hold across every doc. If a later detail contradicts one of them, the detail is wrong.

1. **1 GB is the floor, not the ceiling.** Idle stays under 400 MB and peak under 790 MB on 1 vCPU / 1 GB, with no OOM kills. Larger servers get settings scaled up automatically.
2. **WordOps grammar.** Commands, flags, and filesystem paths (`/var/www/<domain>/htdocs`) match WordOps unless a doc says otherwise.
3. **No silent breakage.** Every change follows plan → stage a copy → validate the staged copy (`nginx -t`, `php-fpm -t`) → atomic swap → reload → health check. Live files aren't touched until validation passes. Anything that fails rolls back.
4. **Built for machines too.** Every command supports `--json`, `--dry-run`, and `--yes`, with documented exit codes.
5. **One binary, native services.** `awxops` itself needs no Python, Docker, or SaaS. Fail2Ban (Python) is the one deliberate exception in the default stack. Services are APT packages managed by systemd.

## Specification

Read in order. Each doc answers one question.

| # | Doc | Answers |
| :-- | :-- | :-- |
| 01 | [PRD](docs/01-PRD.md) | What are we building, for whom, and in which phase? Memory budget, WordOps parity matrix, roadmap. |
| 02 | [Architecture](docs/02-ARCHITECTURE.md) | How is the Rust code organised? Crates, module layout, rollback guard, site isolation, `config.toml` schema, build milestones, test harness. |
| 03 | [1 GB configs](docs/03-CONFIGS-1GB.md) | What exactly gets written to disk on a 1 GB server? Full sysctl, journald, Nginx, PHP-FPM, MariaDB, Redis, logrotate, and WP-Cron configs. |
| 04 | [CLI spec](docs/04-CLI-SPEC.md) | What can the user type? Command grammar, flags, exit codes, `--json` shape, SQLite schema. |
| 05 | [Security & monitoring](docs/05-SECURITY-MONITORING.md) | How is the server protected and watched? Firewall, rate limits, isolation layers, the `<10 MB` monitor daemon, alerts. |
| 06 | [Scaling, MariaDB, Redis](docs/06-SCALING-MARIADB-REDIS.md) | How do settings change from 1 GB to 16 GB+? Scaling formulas and tier table, `awxops db` commands, Redis practices. |
| 07 | [Webinoly & ARM64](docs/07-ARM64-WEBINOLY-REVIEW.md) | What do we take from Webinoly, and what changes on `aarch64`? |

### Which doc wins when they disagree

Some facts appear in more than one doc. Each fact has one owner:

| Fact | Owner |
| :-- | :-- |
| Scaling numbers (buffer pools, workers, `maxmemory`, per tier) | **06 formulas** (every tier table is generated from them) |
| Commands and flags | **04** |
| `config.toml` keys and defaults | **02 §4.5** |
| Rendered config file contents | **03** |
| Scope and phase of a feature | **01** |

## Decisions

Settled on 2026-12-15. The docs already reflect these.

- **Redis is mandatory.** There is no `--no-redis` flag and no `[redis] enabled` key.
- **Redis is shared, with one Redis database per site.** No Redis users or passwords. Caches stay apart, but this isn't a security boundary: a compromised site can read other sites' cache.
- **Fail2Ban handles brute-force blocking.** "No Python" applies to `awxops` itself, not to everything on the server.
- **The scaling formulas in 06 are the source of truth.** The tier tables are their output, and a golden test fails if doc and code disagree.
- **The 1 GB PHP worker budget is 7.** Peak is ~782 MB, so the peak target is under 790 MB.
- **Supported OS:** Ubuntu 22.04, 24.04 and 26.04 LTS, and Debian 12 and 13 (02 §4.6).
- **The idle RAM gate is `< 400 MB`** everywhere, CI included.

Settled on 2026-12-17:

- **awxops purges the FastCGI cache, not WordPress.** Under per-site isolation PHP can't reach `/var/cache/nginx`, so a small mu-plugin queues changed URLs and a root-side `awxops` unit deletes the cache files (03 §2.6). `nginx-helper` isn't installed.
- **Every WordPress site gets the Redis object cache**, whatever its cache type. `--redis` on `site create` is accepted for WordOps scripts and changes nothing.
- **Config is validated before it goes live.** New files are staged in a copy of the config tree and checked in a private mount namespace; only then are they swapped in (02 §4.2).
- **OPcache is locked down.** All pools of one PHP version share one OPcache, so `opcache.validate_permission = 1` is set and `opcache.restrict_api` is blocked. `clean --opcache` reloads PHP-FPM instead.
- **The sshd drop-in is `00-awxops.conf`.** sshd keeps the first value it reads, so a `99-` file would lose to cloud images' `50-cloud-init.conf`.
- **Debian 13 is supported**, alongside Debian 12. Release-specific behaviour comes from detection, not from the release name (02 §4.6).
- **ACME is native, with acme.sh as a fallback.** `awxops` issues HTTP-01 and Cloudflare DNS-01 certificates itself. Only a wildcard request for another DNS provider (`--dns=dns_*`) installs `acme.sh`, pinned and checksummed, with awxops still owning renewals (02 §4.7).
- **Shared Nginx files stay shared.** `common/*.conf` and the security-headers snippet read per-site values (PHP socket, HSTS, `Alt-Svc`) from variables the vhost sets (03 §2.5).

## Out of scope (v1)

Multi-node or Kubernetes, Docker-per-site, a web control panel, Apache/OpenLiteSpeed, non-APT distros, and running a mail server (sending through an SMTP relay is supported).

## License

[GPL-3.0](LICENSE)
