# `awxops` Quick Documentation

`awxops` is a single-binary Rust CLI for provisioning, tuning, securing, and monitoring WordPress LEMP stacks (`Nginx` + `PHP-FPM` + `MariaDB` + `Redis`) with WordOps-compatible commands.

---

## 1. Build & Install

### Supported Targets
- **OS:** Ubuntu `22.04`, `24.04`, `26.04` LTS and Debian `12`, `13`
- **Architectures:** `x86_64` (`amd64`) and `aarch64` (`arm64`)

### One-Command Install (Ubuntu / Debian, `amd64` & `arm64`)
```bash
curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash
```
Pass `--stack` to install the LEMP + Redis stack immediately too:
```bash
curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash -s -- --stack
```

### Manual Prebuilt Binary Install
```bash
ARCH=$(dpkg --print-architecture) # amd64 or arm64
curl -fsSL "https://github.com/WPoets/awxops/releases/latest/download/awxops-linux-${ARCH}" -o /tmp/awxops
sudo install -m 0755 /tmp/awxops /usr/local/bin/awxops
rm -f /tmp/awxops
```

### Build from Source
```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config curl git
cargo build --release
sudo install -m 0755 target/release/awxops /usr/local/bin/awxops
```

Optional WordOps compatibility symlink (`wo` runs identically to `awxops`):
```bash
sudo ln -s /usr/local/bin/awxops /usr/local/bin/wo
```

Optional shell integration (enables `awxops site cd <domain>`):
```bash
eval "$(awxops shell-init)"
```

---

## 2. Global Flags & Exit Codes

Available on every subcommand:

| Flag | Description |
| :--- | :--- |
| `--json` | Emit structured JSON (`{"status":"ok","data":...,"warnings":[]}`) to stdout; logs go to stderr |
| `--dry-run` | Print planned file writes/diffs and commands without modifying the system |
| `-y`, `--yes`, `--non-interactive` | Skip confirmation prompts |
| `--profile <PROFILE>` | Override detected RAM profile (`auto`, `1gb`, `2gb`, `4gb`, `8gb`, `16gb`) |
| `-v`, `--verbose` | Enable debug logging |
| `-q`, `--quiet` | Suppress informational output |

| Exit Code | Meaning |
| :--- | :--- |
| `0` | Success |
| `1` | General runtime error |
| `2` | Invalid CLI arguments or conflicting flags (e.g. EOL PHP `--php74`..`--php82`, `stack remove --redis`, `--le=wildcard` without `--dns`) |
| `3` | Permission error (must run as `root` / `sudo`) |
| `4` | Pre-flight or config validation failed (`nginx -t`, `php-fpm -t`, unsupported OS, PHP worker budget exceeded) |
| `5` | Target resource or site not found |
| `6` | External command failure (`apt-get`, `wp`, `systemctl`, `acme.sh`, APT lock timeout, checksum mismatch) |

---

## 3. Common Workflows

### 3.1 Install & Tune the Stack
```bash
# Inspect the install plan first without making changes
awxops stack install --dry-run --json

# Install default stack: Nginx, PHP 8.4, MariaDB, Redis, WP-CLI, UFW, Fail2Ban, Monitor, ZRAM + swap
sudo awxops stack install --yes

# Install optional or individual components cleanly
sudo awxops stack install --composer --yes
sudo awxops stack install --adminer --phpredisadmin --yes

# Upgrade individual components (or run full stack upgrade)
sudo awxops stack upgrade --nginx --yes
sudo awxops stack upgrade --composer --wpcli --yes

# Check service health and memory usage
awxops stack status

# Preview or apply tuning after a VPS RAM resize
sudo awxops stack tune --profile=auto --apply
sudo awxops tune --cache-valid=1h,20m,10m --cache-storage=disk --apply
```

> **Note:** Redis is a mandatory core component. `stack remove --redis` and `stack purge --redis` exit with code `2`; Redis is only removed when removing `--all`.

### 3.2 Create & Manage Sites
```bash
# WordPress + Nginx FastCGI cache + Redis object cache + Let's Encrypt HTTP-01 + HSTS
# On an interactive TTY without --user/--email, awxops prompts for them (never using 'admin*' prefixes/suffixes) and offers to save defaults.
sudo awxops site create example.com --wpfc -le --hsts --user=wpoetsops --email=ops@example.com

# Wildcard SSL via native Cloudflare DNS-01 (reads AWXOPS_CF_TOKEN or /etc/awxops/secrets/dns-dns_cf.env)
sudo awxops site create example.com --wpfc -le=wildcard --dns=dns_cf --user=wpoetsops --email=ops@example.com

# Other site types
sudo awxops site create static.example.com --html
sudo awxops site create app.example.com --php --pool=shared
sudo awxops site create api.example.com --proxy=127.0.0.1:3000
sudo awxops site create www-old.example.com --alias=example.com

# Lifecycle operations
awxops site list
awxops site info example.com
awxops site show example.com
sudo awxops site update example.com --wp --php84 --woo
sudo awxops site disable example.com
sudo awxops site enable example.com
sudo awxops site clone example.com staging.example.com --staging   # own database; WordPress (single site), PHP and HTML
sudo awxops site delete example.com --no-prompt
```

### 3.3 Standardized Plugin & Theme Collections (Multi-Server)
Collections let you bundle plugins and themes (from WordPress.org slugs, `https://wordpress.org/plugins/<slug>/` or `/themes/<slug>/` URLs, GitHub release specs like `https://github.com/<owner>/<repo>/releases/latest`, local `.zip` files, or direct `.zip` URLs) into a single opt-in flag (`--collection=<name|path|url>`).

#### Built-in `default` Collection (Opt-In)
`awxops` ships with a built-in [`default` collection](../collections/default.toml) (also attached to every GitHub Release as `default.toml`, alongside [`config.example.toml`](../config.example.toml)). It is **opt-in** and never forced onto plain `site create` unless you request it or set `[wordpress].default_collection`:

```bash
# Inspect the built-in default collection
awxops collection show default

# Apply it when creating or updating a site
sudo awxops site create example.com --wpfc -le --collection=default
sudo awxops site update example.com --collection=default

# Or apply to existing sites later
sudo awxops collection apply default example.com        # or --all-sites
```

#### Publishing & Using Your Own Custom Collections
1. **Write a collection TOML** (`agency.toml`):
   ```toml
   description = "Agency baseline plugins & FSE theme"
   remove_default_plugins = true
   plugins = [
     "https://github.com/WPoets/awesome-xp/releases/latest",
     "wordpress-seo",
     "wordpress-importer",
     "https://wordpress.org/plugins/wp-mail-smtp/",
     "https://example.com/downloads/pro-plugin.zip",
   ]
   inactive_plugins = ["query-monitor"]
   themes = ["https://github.com/WPoets/monomyth-fse/releases/latest"]
   activate_theme = "monomyth-fse"

   # Optional: WordPress export (WXR) files, imported in this order
   imports = [
     "https://example.com/starter/post-types.xml",
     "https://example.com/starter/content.xml",
   ]
   # Optional: extra capabilities for the site's admin user
   admin_caps = ["develop_for_awesomeui"]

   [wp_config]
   SITE_URL = "{dynamic_site_url}"
   HOME_URL = "{dynamic_site_url}"
   REDIS_HOST = "/run/redis/redis-server.sock"
   REDIS_PORT = 0
   REDIS_DATABASE_GLOBAL_CACHE = "{redis_db}"
   REDIS_DATABASE_SESSION_CACHE = "{redis_db}"
   LOG_EXCEPTIONS = false
   CONNECTIONS = { raw = "array('cdn_code'=> array('connection_service'=>'url_conn', 'url'=>'https://cdn.getawesomestudio.com/code', 'redis_db'=>{redis_db}, 'cache_expiry'=>30000))" }
   ```
   Supported `[wp_config]` / `[wordpress.wp_config]` placeholders: `{dynamic_site_url}`, `{site_url}`, `{domain}`, `{scheme}`, and `{redis_db}` (integers, booleans, `{ raw = "<php_expr>" }`, `{dynamic_site_url}`, and `{redis_db}` are written unquoted with `--raw`; existing constants in `wp-config.php` are preserved, and `-le`/`--le=purge` skips overwriting dynamic `$_SERVER`-based `SITE_URL`/`HOME_URL` constants).
2. **Share it anywhere**: host `agency.toml` on an HTTPS URL (e.g., your own domain or GitHub Release asset), drop it at `/etc/awxops/collections/agency.toml`, or embed it under `[wordpress.collections.agency]` in `/etc/awxops/config.toml`.
3. **Use it on any server**:
   ```bash
   # Apply directly from URL on a single site
   sudo awxops site create client.com --wpfc -le --collection=https://example.com/agency.toml

   # Or save locally across the server (optionally as the automatic default for new sites)
   sudo awxops collection add agency --from https://example.com/agency.toml --set-default
   sudo awxops collection add local-pack --plugins=wordpress-seo,two-factor --themes=twentytwentyfive --activate-theme=twentytwentyfive

   awxops collection list
   sudo awxops site create autosite.com --wpfc -le          # uses default_collection when set
   sudo awxops site create plain.com --wpfc --no-collection  # opt out when default_collection is set
   ```

#### XML Imports & Admin Capabilities
`imports` takes `https://` URLs or absolute file paths. Local files must be readable by the site's Linux user. The `wordpress-importer` plugin must be in the collection's `plugins` (or already active).

- **When imports run**: always on `site create`. On existing sites they are skipped unless you pass `--with-imports`:
  ```bash
  sudo awxops collection apply agency example.com --with-imports
  sudo awxops site update example.com --collection=agency --with-imports
  ```
- **Order matters**: files are imported one at a time after plugins and themes are active, and the site's Redis database is flushed after each file. List files that register post types before files that contain items of those types. Items whose post type is not registered are skipped and reported as a warning.
- **Running imports again**: the importer skips posts whose title, date, and type already exist. Posts whose title or date was edited, and navigation menu items, can be duplicated.
- **Authors**: author data in the file is ignored, so imported posts have no author assigned.

`admin_caps` is applied every time the collection is applied. On `site create` it goes to the new admin user. On existing sites it goes to `--user=<login>` if given, otherwise to the only administrator, otherwise to `[wordpress].default_user`. If none of these identifies one administrator, the step fails and asks for `--user`.

To download the canonical documented config or default collection from GitHub Releases manually:
```bash
sudo curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/config.example.toml -o /etc/awxops/config.toml
sudo curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/default.toml -o /etc/awxops/collections/default.toml
```

### 3.4 Installing & Updating Plugins, Themes and Core
Use WP Admin as usual, or either command below. Files always end up owned by the site's Linux user and readable by Nginx, so no permission fix is needed afterwards.

**`awxops wp <domain> <command>`** runs any WP-CLI command as the site's user. After a plugin, theme or core change it also reloads PHP and Nginx and purges that site's page cache:
```bash
sudo awxops wp example.com plugin list --update=available
sudo awxops wp example.com plugin install woocommerce --activate
sudo awxops wp example.com plugin update woocommerce
sudo awxops wp example.com plugin install https://example.com/plugin.zip --force   # install or replace from a zip
sudo awxops wp example.com db export - > /root/example.sql                          # output goes to your shell
```
Everything after the domain is passed to WP-CLI, so put `awxops` options such as `--dry-run` before `wp`.

**`awxops update`** backs up each site, updates plugins and themes, then reloads PHP and Nginx and purges the page cache. Sites with nothing to update are left alone, and a site whose backup fails is not updated:
```bash
sudo awxops update example.com --check                 # list available updates only
sudo awxops update example.com                         # plugins + themes
sudo awxops update example.com --exclude=woocommerce   # leave some out
sudo awxops update --all-sites --plugins               # plugins on every WordPress site
sudo awxops update example.com --core                  # WordPress core only (add --plugins --themes for everything)
```
Backups go to `/var/www/<domain>/backups/*-preupdate.tar.zst`. The newest 3 are kept (`--keep-backups=N`); backups made with `awxops backup create` are never deleted. Use `--no-backup` to skip.

If WordPress no longer loads after an update, the command stops on that site and prints the `awxops backup restore` command that puts the old files back. Restoring does not import the database; its dump is unpacked to `/var/www/<domain>/backups/*.sql` in case you need it.

Plugins installed from GitHub appear here only if they include their own updater. Otherwise re-apply their collection, or reinstall the release zip with `awxops wp <domain> plugin install <zip-url> --force`.

> **Upgrading from v0.1.17 or earlier:** run `sudo awxops secure --fix-perms` once to convert existing sites.

### 3.5 Purge Caches
```bash
# Purge FastCGI page cache (all sites or one domain)
sudo awxops clean --fastcgi
sudo awxops clean --fastcgi example.com

# Flush Redis object cache (all DBs or just the site's assigned DB 1..63)
sudo awxops clean --redis example.com

# Reset OPcache (graceful PHP-FPM reload) and purge everything
sudo awxops clean --all
```

### 3.6 MariaDB Diagnostics & Optimization
```bash
sudo awxops db tune                  # Analyze buffer pool hit ratio & tmp disk tables
sudo awxops db tune --apply          # Apply hardware-scaled 99-awxops.cnf
sudo awxops db optimize example.com --convert-innodb --clean-transients
sudo awxops db slowlog --lines=50
```

### 3.7 Security Hardening & Monitoring
```bash
# Harden SSH (writes /etc/ssh/sshd_config.d/00-awxops.conf after checking authorized_keys)
sudo awxops secure --ssh

# Add HTTP Basic Auth to wp-login.php & /wp-admin/ (excluding admin-ajax.php)
sudo awxops secure --wp-admin example.com --user=wpoetsops --pass='StrongPass!'

# Run WordPress permissions, wp-config.php (0600), and core checksum audit
sudo awxops secure --wp-audit example.com

# Re-apply webroot (user:user 2750/0640), wp-config.php (0600), tmp/, and Nginx group access
sudo awxops secure --fix-perms example.com   # or omit domain for all sites

# Telemetry & alerting
awxops monitor status --json
awxops monitor top
sudo awxops monitor audit
sudo awxops monitor test-alert
```

### 3.8 Maintenance, Backups, SSL, Cron & Import
```bash
sudo awxops maintenance --sync-repos          # Refresh upstream deb822 APT sources & keyrings
sudo awxops maintenance --security-only       # Non-interactive security updates
sudo awxops self-update                       # Update awxops binary to latest release (or --check)
sudo awxops ssl renew                         # Renew native & acme.sh certs (also run by timer)
sudo awxops cron run                          # Run due WP-Cron events as each site's Linux user
sudo awxops backup create example.com         # Low-I/O MariaDB dump + tar.zst archive
sudo awxops sync                              # Re-render vhosts/pools from SQLite state
sudo awxops import --from-wordops             # Import existing sites from /var/lib/wo/dbase.db
```

---

## 4. Key Files on Disk

| Path | Purpose |
| :--- | :--- |
| `/etc/awxops/config.toml` | Global profile, Nginx, PHP, MariaDB, Redis, SSL, monitor & alert settings |
| `/etc/awxops/ssl/<domain>/` | Issued `fullchain.pem` and `key.pem` (`0600`) |
| `/etc/awxops/secrets/<slug>.toml` | Per-site MariaDB credentials (`0600`) |
| `/etc/awxops/secrets/dns-<provider>.env` | DNS-01 provider API credentials (`0600`) |
| `/var/lib/awxops/awxops.db` | SQLite inventory (`meta`, `sites`, `backups`, `alerts_log`) |
| `/var/www/<domain>/htdocs/` | Site webroot, owned by the site user (`2750` dirs, `0640` files, `0600` `wp-config.php`); Nginx reads it through the site's group |
| `/var/www/<domain>/conf/nginx/*.conf` | User-preserved custom Nginx includes |
| `/var/log/awxops/` | `awxops.log` and `monitor.log` |
