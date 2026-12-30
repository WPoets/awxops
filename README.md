# awxops

A single Rust binary that sets up and runs WordPress servers (Nginx, PHP-FPM, MariaDB, Redis) using WordOps commands, and stays stable on a 1 GB VPS.

> **Status:** Alpha implementation complete (`cargo build --release` / `cargo test`). See [Quick Documentation](docs/USAGE.md) for build, CLI, and workflow instructions.

---

## Why this exists

The existing tools each solve part of the problem:

- **WordOps** has the best CLI, but it's Python with fragile dependencies, and its defaults can run a 1 GB server out of memory.
- **SlickStack** tunes low-memory servers well, but it's a single-site bash script.
- **SpinupWP / RunCloud** isolate sites properly, but they're SaaS products with control-plane overhead.
- **EasyEngine** runs each site in Docker, which costs too much RAM at 1 GB.
- **Webinoly** has clean packaging and fine-grained cache controls, but it's Ubuntu-only and runs every site as `www-data`.

`awxops` keeps the WordOps CLI and adds low-memory tuning, per-site isolation, safe config changes, and built-in monitoring. It ships as one binary with no runtime dependencies.

## Install on Ubuntu (22.04 / 24.04 / 26.04 LTS)

Supported architectures: `amd64` (`x86_64`) and `arm64` (`aarch64`). Also supports Debian 12 and 13.

### Option 1: One-command install (recommended)

Downloads the `amd64` or `arm64` release binary, verifies its SHA-256 checksum, installs `/usr/local/bin/awxops`, and links `wo` (unless `wo` already exists):

```bash
curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash
```

To install the binary **and** provision the full LEMP + Redis stack in one command:

```bash
curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash -s -- --stack
```

Optional shell helper for `awxops site cd`:

```bash
echo 'eval "$(awxops shell-init)"' >> ~/.bashrc
```

<details>
<summary>Manual binary download & checksum verification</summary>

```bash
ARCH=$(dpkg --print-architecture) # amd64 or arm64
curl -fsSL "https://github.com/WPoets/awxops/releases/latest/download/awxops-linux-${ARCH}" -o /tmp/awxops
curl -fsSL "https://github.com/WPoets/awxops/releases/latest/download/SHA256SUMS.txt" -o /tmp/SHA256SUMS.txt
(cd /tmp && grep "awxops-linux-${ARCH}$" SHA256SUMS.txt | sed "s/awxops-linux-${ARCH}/awxops/" | sha256sum -c -)
sudo install -m 0755 /tmp/awxops /usr/local/bin/awxops
rm -f /tmp/awxops /tmp/SHA256SUMS.txt
sudo ln -sf /usr/local/bin/awxops /usr/local/bin/wo
```

</details>

### Option 2: Build from source on Ubuntu

```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config curl git
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"

git clone https://github.com/WPoets/awxops.git
cd awxops
cargo build --release
sudo install -m 0755 target/release/awxops /usr/local/bin/awxops
```

## Quick Start & Usage

```bash
# 1. Preview what will be installed and tuned for your server's RAM/CPU
awxops stack install --dry-run

# 2. Install Nginx + PHP-FPM 8.4 + MariaDB + Redis + WP-CLI + UFW + Fail2Ban + Monitor
sudo awxops stack install --yes

# Optional components (Composer, Adminer, phpMyAdmin, phpRedisAdmin behind port 22222;
# locked down with TLS + deny all until `secure --auth` and `secure --ip` are set)
sudo awxops stack install --composer --yes
sudo awxops stack install --adminer --phpredisadmin --yes

# 3. Create a WordPress site with FastCGI page cache, Redis object cache, and Let's Encrypt SSL
sudo awxops site create example.com --wpfc -le --hsts

# Optional: apply the built-in `default` collection or import your own plugin/theme collection
awxops collection show default
sudo awxops site create example.com --wpfc -le --collection=default
sudo awxops collection add agency --from https://example.com/my-collection.toml --set-default

# 4. Update plugins and themes (backs up first), or run any WP-CLI command as the site's user
sudo awxops update example.com --check
sudo awxops update example.com
sudo awxops wp example.com plugin install woocommerce --activate

# 5. Inspect stack services, RAM, and site details
awxops stack status
awxops info --ram
awxops site list
awxops site info example.com

# 6. Re-tune after resizing a VPS, clean caches, optimize DB, harden SSH, or self-update
sudo awxops stack tune --profile=auto --apply
sudo awxops clean --all
sudo awxops db optimize example.com --convert-innodb --clean-transients
sudo awxops secure --ssh
sudo awxops secure --wp-audit
sudo awxops self-update
awxops monitor status --json
```

See [Quick Documentation](docs/USAGE.md) for the full command cheat sheet, global flags (`--json`, `--dry-run`, `--yes`, `--profile`), exit codes, and paths.

Existing `wo` scripts keep working: symlink `wo` to `awxops`, or replace `wo` with `awxops` in the scripts.

### Moving from WordOps

awxops can't share a server with WordOps: both manage the same Nginx, PHP, MariaDB and Redis setup. **Don't run `awxops stack install` on a WordOps server.** Set up a new server and copy the sites to it over SSH:

```bash
# On the new server
sudo awxops stack install --yes
sudo awxops import --from-wordops --ssh root@<wordops-server> --dry-run
sudo awxops import --from-wordops --ssh root@<wordops-server> --site example.com
```

If sites are skipped because they use PHP 8.2 or older, [add `--php=8.4` to your command](docs/USAGE.md#if-sites-are-skipped-because-of-their-php-version), then test each copy before switching DNS.

The import logs in with a password or an [SSH key](docs/USAGE.md#step-1-let-the-new-server-log-in-to-the-wordops-server). The WordOps server is only read, so its sites stay live until you switch DNS. This feature is new: start with one unimportant site, and read [Migrating from WordOps](docs/USAGE.md#39-migrating-from-wordops) first.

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
| — | [Quick documentation](docs/USAGE.md) | How do I build, install, and run `awxops`? Quick-start workflows, flags, exit codes, and paths. |
| — | [FAQ](docs/FAQ.md) | Short answers to common questions: updates, PHP versions, passwords, 403 errors, Cloudflare, WordOps migration. |
| — | [Changelog](CHANGELOG.md) | What changed in each release? Release notes from `v0.1.0` onward. |
| 01 | [PRD](docs/01-PRD.md) | What are we building, for whom, and in which phase? Memory budget, WordOps parity matrix, roadmap. |
| 02 | [Architecture](docs/02-ARCHITECTURE.md) | How is the Rust code organised? Crates, module layout, rollback guard, site isolation, `config.toml` schema, build milestones, test harness. |
| 03 | [1 GB configs](docs/03-CONFIGS-1GB.md) | What exactly gets written to disk on a 1 GB server? Full sysctl, journald, Nginx, PHP-FPM, MariaDB, Redis, logrotate, and WP-Cron configs. |
| 04 | [CLI spec](docs/04-CLI-SPEC.md) | What can the user type? Command grammar, flags, exit codes, `--json` shape, SQLite schema. |
| 05 | [Security & monitoring](docs/05-SECURITY-MONITORING.md) | How is the server protected and watched? Firewall, rate limits, isolation layers, the `<10 MB` monitor daemon, alerts. |
| 06 | [Scaling, MariaDB, Redis](docs/06-SCALING-MARIADB-REDIS.md) | How do settings change from 1 GB to 16 GB+? Scaling formulas and tier table, `awxops db` commands, Redis practices. |
| 07 | [Webinoly & ARM64](docs/07-ARM64-WEBINOLY-REVIEW.md) | What do we take from Webinoly, and what changes on `aarch64`? |
| 08 | [Off-site backups](docs/08-BACKUPS.md) | How do backups stay cheap and restorable? Engine, bucket and key setup, retention, cost, restore and verification. *Backblaze B2 and an independent copy on another machine work; Amazon S3 archives are postponed.* |

### Which doc wins when they disagree

Some facts appear in more than one doc. Each fact has one owner:

| Fact | Owner |
| :-- | :-- |
| Scaling numbers (buffer pools, workers, `maxmemory`, per tier) | **06 formulas** (every tier table is generated from them) |
| Commands and flags | **04** |
| `config.toml` keys and defaults | **02 §4.5** |
| Rendered config file contents | **03** |
| Scope and phase of a feature | **01** |
| Backup design, retention and cost | **08** |

## Decisions

Settled on 2026-12-15. The docs already reflect these.

- **Redis is mandatory.** There is no `--no-redis` flag and no `[redis] enabled` key.
- **Redis is shared, with one Redis database per site.** No Redis users or passwords. Caches stay apart, but this isn't a security boundary: a compromised site can read other sites' cache. Reviewed and kept in v0.2.0 (#42); `--redis-isolation=on` gives a single site its own instance (06 §3.1).
- **Fail2Ban handles brute-force blocking.** "No Python" applies to `awxops` itself, not to everything on the server.
- **The scaling formulas in 06 are the source of truth.** The tier tables are their output, and a golden test fails if doc and code disagree.
- **The 1 GB PHP worker budget is 7.** Peak is ~782 MB, so the peak target is under 790 MB.
- **Supported OS:** Ubuntu 22.04, 24.04 and 26.04 LTS, and Debian 12 and 13 (02 §4.6).
- **The idle RAM gate is `< 400 MB`** everywhere, CI included.

Settled on 2026-12-17:

- **awxops purges the FastCGI cache, not WordPress.** Under per-site isolation PHP can't reach `/var/cache/nginx`, so a small mu-plugin queues changed URLs and a root-side `awxops` unit deletes the cache files (03 §2.6). `nginx-helper` isn't installed. When Awesome Cache on Cloudflare is active, the same mu-plugin also asks that plugin to purge the matching Cloudflare HTML.
- **Every WordPress site gets the Redis object cache**, whatever its cache type. `--redis` on `site create` is accepted for WordOps scripts and changes nothing.
- **Config is validated before it goes live.** New files are staged in a copy of the config tree and checked in a private mount namespace; only then are they swapped in (02 §4.2).
- **OPcache is locked down.** All pools of one PHP version share one OPcache, so `opcache.validate_permission = 1` is set and `opcache.restrict_api` is blocked. `clean --opcache` reloads PHP-FPM instead.
- **The sshd drop-in is `00-awxops.conf`.** sshd keeps the first value it reads, so a `99-` file would lose to cloud images' `50-cloud-init.conf`.
- **Debian 13 is supported**, alongside Debian 12. Release-specific behaviour comes from detection, not from the release name (02 §4.6).
- **ACME is native, with acme.sh as a fallback.** `awxops` issues HTTP-01 and Cloudflare DNS-01 certificates itself. Only a wildcard request for another DNS provider (`--dns=dns_*`) installs `acme.sh`, pinned and checksummed, with awxops still owning renewals (02 §4.7).
- **Shared Nginx files stay shared.** `common/*.conf` and the security-headers snippet read per-site values (PHP socket, HSTS, `Alt-Svc`) from variables the vhost sets (03 §2.5).

Settled on 2026-12-26 (Amazon S3 archives were postponed on 2026-12-28, because they would save too little; see the table in 08):

- **Off-site backups use restic and Backblaze B2 for initial uploads**, with one bucket and one repository per server, and optional Amazon S3 archives (08 §2).
- **Versioning, limited keys, S3 Object Lock and an independent copy protect backups from a hacked server.** The production server cannot access the independent copy or decrypt S3 archives (08 §3).
- **Each site has its own backup frequency and retention of 180–365 days.** From day 30, backups can move to S3 Glacier Instant Retrieval, and from day 90 to Deep Archive, when moving saves money (08 §4).
- **A backup counts only once it has been test-restored.** Checks run weekly, every active site is test-restored monthly, and full server recovery is tested quarterly (08 §7).

Settled on 2026-12-28 (v0.2.0):

- **New sites start hardened; existing sites don't change until you ask.** Older sites only log what the request filter would block. Every setting can be changed per site (04 §2.2).
- **PHP can't change a new site's code.** Plugins are installed and updated with `awxops`, not in WP Admin. `--readonly-code=off` brings the dashboard's buttons back (05 §1).
- **Vulnerability checks use wpvulnerability.net**, which gets plugin and theme slugs and the WordPress version (05 §2.3).
- **Forwarded logs go through the system's `rsyslog`**, over TLS only (05 §2.7).

## Out of scope (v1)

Multi-node or Kubernetes, Docker-per-site, a web control panel, Apache/OpenLiteSpeed, non-APT distros, and running a mail server (sending through an SMTP relay is supported).

## License

[GPL-3.0](LICENSE)
