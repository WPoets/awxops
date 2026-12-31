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
| `7` | A WordPress audit ran, but found problems or could not finish a check |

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

`[general].timezone` in `/etc/awxops/config.toml` defaults to `Asia/Kolkata` and is applied on `stack install` and `sync`: the OS timezone plus PHP `date.timezone`. Use an IANA name such as `Asia/Kolkata` or `UTC`. After you change it, run `sudo awxops sync`.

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

On `site create` it also imports the Awesome XP starter code (`core.xml`, `awxcss.xml`, `awxjs.xml`) from the latest [`aw-setup` release](https://github.com/WPoets/aw-setup/releases/latest) and grants the site admin `develop_for_awesomeui`. See [XML Imports & Admin Capabilities](#xml-imports--admin-capabilities) for how this works on existing sites.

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

If WordPress no longer loads after an update, the command stops on that site and prints the `awxops backup restore` command that puts the old files back. Restoring also puts the database back, so anything written since the backup is lost.

**Plugins and themes from GitHub releases** are updated too, although WordPress doesn't know about them. This covers what a collection installed from GitHub, and Awesome XP, Awesome Enterprise WP and Monomyth FSE however they got there. awxops:
- compares the installed version with the newest release that isn't a pre-release;
- checks GitHub's checksum if the release has its own zip file (GitHub states none for source archives), and that the files state the version of the release;
- puts the old files back if WordPress doesn't load with the new ones.

A plugin installed as a fixed release (`github:owner/repo@1.2.3`) is listed as `pinned` and stays at that version. To let it follow new releases, apply a collection that names it without a version. Folders that are links or Git checkouts are left alone. A plugin that you install yourself with `awxops wp <domain> plugin install <zip-url>` isn't covered unless one of your collections names its repository.

The Awesome Enterprise library (`AWESOME_PATH` in `wp-config.php`) is not a plugin, and awxops can't update it. Update it with Composer.

> **Upgrading from v0.1.17 or earlier:** run `sudo awxops secure --fix-perms` once to convert existing sites.

### 3.5 Purge Caches
```bash
# Purge FastCGI page cache (all sites or one domain).
# Also purges Cloudflare HTML when Awesome Cache on Cloudflare is installed.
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

# Audit one site: permissions, changed core files, PHP in uploads, suspicious code (exits 7 on problems)
sudo awxops secure --wp-audit example.com

# Accept changes you made yourself to wp-config.php, must-use plugins, drop-ins or administrators,
# PHP files of your own that don't belong to WordPress, a plugin or a theme, and code that only looks suspicious
sudo awxops secure --wp-audit example.com --accept-changes

# Look for suspicious code in every PHP file, whatever its age, or in a backup before you restore it
sudo awxops secure --wp-audit example.com --full
sudo awxops secure --scan-folder /root/unpacked-backup

# New SSH keys, cron jobs, services or administrators on the server itself; then accept those that are yours
sudo awxops secure --host-audit
sudo awxops secure --host-audit --accept-changes

# After a break-in: save processes, connections, changed files and logs before you clean up. Changes nothing else
sudo awxops secure --collect-evidence --output /root/evidence.tar.gz

# Look up known vulnerabilities, outdated Awesome XP or Awesome Enterprise, abandoned and unused plugins (exits 7 if any is vulnerable)
sudo awxops secure --vuln-check example.com

# Re-apply webroot (user:user 2750/0640), wp-config.php (0600), tmp/, and Nginx group access
sudo awxops secure --fix-perms example.com   # or omit domain for all sites

# Telemetry & alerting
awxops monitor status --json
awxops monitor top
sudo awxops monitor audit                     # The same audit for every WordPress site
sudo awxops monitor test-alert                # Uses /etc/awxops/monitor.env (mode 0600)
```

**What new sites start with.** Since v0.2.0, a new WordPress site is created with these protections. Older and imported sites keep working as before until you turn them on:
```bash
sudo awxops secure --harden old.example.com --dry-run      # what would change
sudo awxops secure --harden old.example.com --waf=log      # 1. all protections, but filters only write to the log
sudo zgrep -h 'site=old.example.com ' /var/log/awxops/waf/waf.log*   # after a few days: exceptions needed?
sudo awxops secure --harden old.example.com                # 2. then let them block
sudo awxops secure --harden                                # or every WordPress site, one after another
```
`--harden` raises each setting to what new sites start with. It never weakens one, and it keeps your exceptions. If a home page stops working, it stops there and prints the command that puts the old settings back.

A site made with `--pool=shared` runs as the same Linux user as the other shared sites, so its code can't be protected. `--harden` says so and does the rest. Give the site its own user with `sudo awxops site update <domain> --pool=isolated`, then run it again.

| Protection | What you notice | Turn it off |
| :--- | :--- | :--- |
| PHP can't change the site's code | WP Admin can't install, update or delete plugins and themes. Use `awxops update` and `awxops wp <domain> plugin install …` | `--readonly-code=off` |
| Two-factor login | Administrators and editors must set it up at their next login | `--require-2fa=off` |
| Request filter | Requests that look like attacks get `403` | `--waf=log` |
| PHP allowlist | A PHP file that isn't one of WordPress's own entry points gets `403` when it is opened by its URL | `--php-allowlist=log` |
| REST batch lock | `/wp-json/batch/v1` gets `401` without a login. A public page that sends batches stops working; WooCommerce's cart uses another address | `--lock-batch-api=off` |
| Outgoing filter | PHP can't reach private addresses. Allow one with `egress_allow` in `config.toml`, then run `awxops sync` | `--egress-filter=off` |

To change what new sites start with, edit `[security]` in `/etc/awxops/config.toml`. Optional extras:
```bash
sudo awxops site update example.com --login-ip=198.51.100.7,203.0.113.0/24   # who can open the login page
sudo awxops site update example.com --cloudflare-only=on                     # refuse visitors who bypass Cloudflare
sudo awxops site update example.com --auto-update=all --auto-update-exclude=woocommerce   # nightly, after a backup
sudo awxops site update example.com --app-passwords=administrator            # or off
sudo awxops site update example.com --csp=enforce                            # after checking the browser console
sudo awxops site update example.com --redis-isolation=on                     # own Redis instance, so other sites can't read its cache
```
All flags are in [04 §2.2](04-CLI-SPEC.md).

**A plugin is blocked by the filter?** Find the rule in the log, then make an exception for it, or for one path:
```bash
sudo grep 'site=example.com ' /var/log/awxops/waf/waf.log | tail
sudo awxops site update example.com --waf-skip=sqli
sudo awxops site update example.com --waf-skip-path=/wp-json/my-plugin/
sudo awxops site update example.com --php-allow-path=/wp-content/plugins/my-plugin/   # for rule=php
```
Each of these flags replaces the site's earlier list.

**A plugin must write somewhere else?** With read-only code, PHP can write to uploads, cache folders and the folders of some known plugins. Add others with `--writable=wp-content/my-plugin-data`.

**The nightly check** runs at about 04:00: audits of the server and of every WordPress site, vulnerabilities, automatic updates, and operating system updates. Results go to your alert channels and `awxops monitor status`. Run it by hand with `sudo awxops maintenance --daily`.

**Alerts.** Turn on a channel in `/etc/awxops/config.toml` and put its secret in `/etc/awxops/monitor.env` (mode `0600`). For Microsoft Teams, see [05 §2.4.1](05-SECURITY-MONITORING.md#241-microsoft-teams-adaptive-cards). Then:
```bash
sudo systemctl restart awxops-monitor
sudo awxops monitor test-alert
```

**"… tried to get the rights of another user and was refused".** A site's Linux user tried `sudo` or something similar. If you didn't do that yourself, for example with `runuser` or a cron job, treat the site as hacked and follow [After a break-in](08-BACKUPS.md#after-a-break-in).

**Blocked files.** Nginx answers `403` for database dumps (`.sql`, `.sql.gz`) and backup copies (`.bak`, `.old`, `.orig`, `.save`, `.swp`, `~`). On WordPress sites it also blocks copies of `wp-config.php`, database files, archives of the whole site, backup plugins' folders, and `.log`, `.conf`, `.cfg`, `.ini`, `.inc`, `.dist` and `.sh` files. To offer one for download, add `location = /path/file.sh { }` to a `.conf` file in `/var/www/<domain>/conf/nginx/`, then run `sudo nginx -t && sudo systemctl reload nginx`. Uploaded HTML files are downloaded instead of opened. If you host HTML courses in `uploads`, add `location ^~ /wp-content/uploads/courses/ { }` the same way.

**Bans.** Fail2Ban blocks an address on ports 80 and 443 for an hour after 8 failed WordPress logins in 2 minutes, 5 wrong `--wp-admin` passwords in 10 minutes, 5 scans for tools such as phpMyAdmin in 10 minutes, or 10 requests blocked by the filter in 10 minutes.
```bash
sudo fail2ban-client status awxops-wplogin    # Who is banned
sudo fail2ban-client unban 198.51.100.7       # Lift a ban
```
To never ban an address, such as your office, list it in `/etc/fail2ban/jail.local`, then run `sudo fail2ban-client reload`:
```ini
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 198.51.100.7
```

#### Cloudflare, load balancers and other proxies

Behind a proxy, Nginx must be told where to find the visitor's IP. If it isn't, everyone shares one login limit, and **Fail2Ban can ban the proxy, which takes every site offline for an hour**.

| In front of the server | What to do |
| :--- | :--- |
| Nothing, or only Cloudflare | Nothing. Cloudflare is set up automatically. |
| Load balancer, CDN or reverse proxy (HTTP/HTTPS mode) | Follow the steps below |
| Cloudflare, then a load balancer | Follow the steps below, and trust Cloudflare's ranges too (step 2) |
| Cloudflare Tunnel on this server | Follow the steps below, with `set_real_ip_from 127.0.0.1;`, `set_real_ip_from ::1;` and `real_ip_header CF-Connecting-IP;` |
| TCP load balancer that keeps the visitor's IP (e.g. AWS NLB with client IP preservation) | Nothing |
| TCP load balancer using the PROXY protocol | Not supported. Use HTTP/HTTPS mode. |

Do this **before** sending traffic through the proxy. If a server is already behind one, do it before you run `awxops sync` on v0.1.19 or later.

1. **Set up the proxy.** It must pass on the original `Host` header and add the visitor's IP to `X-Forwarded-For`. For sites with SSL, it must connect to this server over **HTTPS (port 443)**, because plain HTTP is redirected to HTTPS and would loop.
2. **Tell Nginx which addresses to trust.** Create `/etc/nginx/conf.d/realip.conf` with every address or range the proxy connects from:
   ```nginx
   set_real_ip_from 203.0.113.10;
   set_real_ip_from 203.0.113.11;
   real_ip_header X-Forwarded-For;
   real_ip_recursive on;
   ```
   List only the proxy's own addresses: anyone you trust here can pretend to be any visitor. If Cloudflare is in front of the load balancer, add its ranges too, **before** step 4:
   ```bash
   grep -h set_real_ip_from /etc/nginx/conf.d/01-cloudflare-realip.conf | sudo tee -a /etc/nginx/conf.d/realip.conf
   ```
3. **Tell Fail2Ban never to ban the proxy.** Add the same addresses to `ignoreip` in `/etc/fail2ban/jail.local`, as shown above. Website bans already skip private addresses (`10.x`, `172.16–31.x`, `192.168.x`, `fc00::/7`).
4. **Apply it.** Your file replaces the Cloudflare one, which `sync` removes:
   ```bash
   sudo awxops sync
   ```
5. **Check it.** Open the site from your phone. The first column must show the phone's public IP, not the proxy's:
   ```bash
   sudo tail /var/www/example.com/logs/access.log
   ```

**Bans don't reach visitors behind a proxy.** The server only ever sees connections from the proxy, so a banned visitor still gets through. The login limit still works for each visitor. To block someone completely, use the proxy's own firewall.

**If the proxy can only use plain HTTP to this server**, keep the site without SSL in `awxops` and let the proxy handle HTTPS. The proxy must also send `X-Forwarded-Proto`, and WordPress needs this right after `<?php` in `wp-config.php`, or `/wp-admin/` redirects in a loop:
```php
if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
    $_SERVER['HTTPS'] = 'on';
}
```
Then run `sudo systemctl reload php8.4-fpm` (use the site's PHP version).

### 3.8 Maintenance, Backups, SSL & Cron
```bash
sudo awxops maintenance --sync-repos          # Refresh upstream deb822 APT sources & keyrings
sudo awxops maintenance --security-only       # Non-interactive security updates
sudo awxops self-update                       # Update awxops binary to latest release (or --check)
sudo awxops ssl renew                         # Renew native & acme.sh certs (also run by timer)
sudo awxops cron run                          # Run due WP-Cron events as each site's Linux user
sudo awxops backup create example.com         # Low-I/O MariaDB dump + tar.zst archive
sudo awxops sync                              # Re-render Nginx rules, vhosts and pools, and apply [general].timezone (run after self-update)
sudo awxops cron resume example.com           # Start WP-Cron on a migrated site
```

#### Off-site backups (Backblaze B2)
Encrypted backups to a bucket of your own. New in v0.2.0 and **not yet tested against a real bucket**, so start with an unimportant server. What works and what doesn't is in [08](08-BACKUPS.md).
```bash
awxops backup b2-template                                     # 1. the bucket and key to create at Backblaze
sudo awxops backup init --bucket=my-bucket --kit-out=/root/recovery-kit.txt   # 2. asks for the key, makes the first backup
# 3. Copy the recovery kit to another computer. Without it, nobody can read the backups if the server is lost.
sudo awxops backup confirm-kit
```
From then on, a timer backs up every site daily and WooCommerce databases every 6 hours, keeps backups for 180 days, checks them weekly and test-restores every site monthly.
```bash
sudo awxops backup status
sudo awxops backup policy example.com --every 4h --retention 365d
sudo awxops backup list example.com --dest=b2
sudo awxops backup restore example.com --dest=b2 [--snapshot=<run-id>] [--files | --db]
sudo awxops backup restore example.com --dest=b2 --target=/root/look        # only unpack it
```
**If the server is lost:** install awxops and its stack on a fresh server, create a new key, then run `sudo awxops backup recover --bucket=my-bucket` with the recovery kit at hand. Point DNS at the new server, then run `sudo awxops cron resume <domain>` for each site and `sudo systemctl enable --now awxops-backup.timer`.

**If the server was hacked:** also rebuild it, but from a backup that is older than the first sign of the break-in, and change the passwords that the intruder could read. [After a break-in](08-BACKUPS.md#after-a-break-in) has every step.
```bash
sudo awxops backup recover --bucket=my-bucket --before=2026-12-12 --rotate-secrets
sudo awxops secure --rotate-secrets [example.com]              # the same change of passwords on a server that stays
```

**Reminders.** Until off-site backups, the recovery kit, the independent copy and a tested restore are all in place, `awxops` reminds you after `stack install` and then weekly. Turn that off with `remind = false` under `[backup]` in `/etc/awxops/config.toml`.

**Protect the backups from a hacked server.** Whoever takes over the server also has the key to its bucket, and can delete every backup. Backblaze keeps deleted files for 30 days only. A second machine that you trust, such as an office server, can keep an independent copy that the server can't reach. It needs Debian or Ubuntu and the `awxops` program, but not its stack:
```bash
awxops backup copy b2-template                                 # 1. the keys and the bucket to create
sudo awxops backup copy init --from=my-bucket --to=my-copy --kit-out=/root/copy-kit.txt   # 2. on the second machine
sudo awxops backup confirm-copy                                # 3. on the server
```
`--to` also takes a folder, such as `/mnt/disk/backups`. On the second machine, look at the copy with `awxops backup copy status` and `list`, and unpack a site with `copy restore <domain> --target=<dir>`. Set up alerts there too: it is the one that notices when backups disappear or stop. If you need to rebuild the server from the copy, use `sudo awxops backup recover --from-copy --bucket=my-copy`.

To hear about a server that is down, put the URL of a dead-man's-switch service in `AWXOPS_BACKUP_HEARTBEAT_URL` in `/etc/awxops/monitor.env`.

### 3.9 Migrating from WordOps
Sites are copied from the WordOps server to a **new** server over SSH. The WordOps server is only read, so its sites stay live until you switch DNS. awxops and WordOps can't share a server, because both manage the same Nginx, PHP, MariaDB and Redis setup. Never run `awxops stack install` on the WordOps server.

This feature is new in v0.1.21. Start with one unimportant site and check it before you copy the rest.

To keep using the same machine or IP address, migrate to a temporary awxops server, switch DNS to it, reinstall the original server with a clean OS and awxops, then move the sites back by hand.

The examples use `203.0.113.10` as the WordOps server's address.

#### Step 1: Let the new server log in to the WordOps server
The import needs a password or an SSH key. If root can log in to the WordOps server with a password, skip to step 2: the import asks for it once. If you get `Permission denied`, set up a key.

1. **On the new server**, create a key and show its public half:
   ```bash
   sudo mkdir -p -m 700 /root/.ssh
   sudo ssh-keygen -t ed25519 -f /root/.ssh/wordops_migrate -N "" -C awxops-migrate
   sudo cat /root/.ssh/wordops_migrate.pub
   ```
2. **On the WordOps server**, as root, add the line it printed. Use `>>`: a single `>` erases your existing keys and can lock you out.
   ```bash
   mkdir -p -m 700 /root/.ssh
   echo 'PASTE-THE-PUBLIC-KEY-LINE-HERE' >> /root/.ssh/authorized_keys
   chmod 600 /root/.ssh/authorized_keys
   ```
3. **On the new server**, add `--ssh-key /root/.ssh/wordops_migrate` to every `awxops import` command below. With `sudo`, SSH looks for keys in `/root/.ssh`, so keys in your own user's folder or on your laptop are not used.

The first connection asks you to confirm the WordOps server's fingerprint; type `yes` if it is the right server.

#### Step 2: Copy the sites
```bash
# On the new server
sudo awxops stack install --yes
sudo awxops import --from-wordops --ssh root@203.0.113.10 --dry-run              # Test the login and list what would be copied
sudo awxops import --from-wordops --ssh root@203.0.113.10 --site example.com     # Start with one site
sudo awxops import --from-wordops --ssh root@203.0.113.10                        # Then the rest
```

| Option | Purpose |
| :--- | :--- |
| `--site <domain>` | Copy only this site (repeatable) |
| `--php=<8.3\|8.4\|8.5>` | PHP version for sites whose own version isn't installed here. Needed for PHP 8.2 and older, which awxops doesn't support |
| `--ssh-key <path>` | Private key from step 1. Not needed for password logins |
| `--ssh-port <port>` | If the WordOps server's SSH isn't on port 22 |
| `--ssh <user>@<host>` | A user other than root works only if they can use `sudo` without a password |
| `--force` | Continue when the sites need more PHP workers than the server's RAM allows |

#### If sites are skipped because of their PHP version
awxops supports PHP 8.3, 8.4 and 8.5. Sites on an older version are skipped until you choose a newer one:

```text
WARN: Skipping example.com: it uses PHP 8.1, which awxops does not support. Check that it works on a newer version, then pass e.g. --php=8.4
Dry run plan (0 actions):
```

Add `--php=8.4` to your command:
```bash
sudo awxops import --from-wordops --ssh root@203.0.113.10 --php=8.4 --dry-run             # List what would be copied
sudo awxops import --from-wordops --ssh root@203.0.113.10 --php=8.4 --site example.com    # Start with one site
sudo awxops import --from-wordops --ssh root@203.0.113.10 --php=8.4                       # Then the rest
```

Only the copy on the new server uses PHP 8.4. Sites whose own version is installed on the new server keep it. The import doesn't check that a site's plugins, theme and custom code work on the newer version, so test each copy before you switch DNS.

#### Redis settings in `wp-config.php`
The import points each WordPress site at Redis on the new server, which uses a Unix socket instead of `127.0.0.1:6379`. If `wp-config.php` has Awesome Enterprise's own Redis settings, they are updated too:

| Setting | New value |
| :--- | :--- |
| `REDIS_HOST` | `/run/redis/redis-server.sock` |
| `REDIS_PORT` | `0` |
| `REDIS_DATABASE_GLOBAL_CACHE`, `REDIS_DATABASE_SESSION_CACHE`, `REDIS_LOGGING_DB`, and `redis_db` in `CONNECTIONS` | The site's own Redis database number |

If `CONNECTIONS` uses several different `redis_db` numbers, they are kept, because connections that share a number can load each other's cached code. The import lists them. Each must be between 1 and 63 and not used by another site on the server: check a site's number with `sudo awxops wp <domain> config get WP_REDIS_DATABASE`. New sites take the lowest free number, so choose from the top, such as 63.

v0.1.22 and earlier didn't update `REDIS_HOST` and `REDIS_PORT`. To fix a site copied with them, run this on the new server:
```bash
sudo awxops wp example.com config set REDIS_HOST /run/redis/redis-server.sock --type=constant
sudo awxops wp example.com config set REDIS_PORT 0 --raw --type=constant
```
Then check the `redis_db` numbers in `CONNECTIONS`. If they are all the same, change them to the number shown by `sudo awxops wp example.com config get WP_REDIS_DATABASE`. Otherwise follow the rule above.

#### Step 3: Test and switch each site
1. **Test it** by pointing the domain at the new server in your own hosts file. The copied certificate already works there.
2. **Switch DNS.** Posts, orders and uploads added on the old server after the copy are not included. To copy a site again, run `sudo awxops site delete <domain>` **on the new server**, then import it again.
3. **Start scheduled tasks**: `sudo awxops cron resume <domain>`. WP-Cron is paused until then, so emails and renewals don't run on both servers. Until you switch, avoid working in the copy's WP Admin on shops: plugins such as WooCommerce can also run scheduled tasks from there.
4. **Turn on the protections of new sites**: `sudo awxops secure --harden <domain>`. An imported site starts with filters that only log. See [§3.7](#37-security-hardening--monitoring).

#### Step 4: Remove the key
When every site is moved, delete the `awxops-migrate` line from `/root/.ssh/authorized_keys` on the WordOps server, because that key gives full root access to it. Then, on the new server: `sudo rm /root/.ssh/wordops_migrate /root/.ssh/wordops_migrate.pub`.

#### What isn't copied
- Multisite, proxy and alias sites, and sites whose database is on another server. They are listed as skipped.
- Custom Nginx rules, including access restrictions, are saved to `/var/www/<domain>/conf/wordops/` but not active. Move the ones you need to `conf/nginx/`.
- System cron jobs, email settings, and server-wide changes.

#### If a site fails
It is removed again from the new server and the others continue. Sites already on the new server are skipped, so the command can be run again.

---

## 4. Key Files on Disk

| Path | Purpose |
| :--- | :--- |
| `/etc/awxops/config.toml` | Global profile, Nginx, PHP, MariaDB, Redis, SSL, security, backup, monitor & alert settings |
| `/etc/awxops/monitor.env` | Secrets of the alert channels and heartbeats (`0600`) |
| `/etc/awxops/secrets/backup-b2.env`, `backup-repo.key` | Key and password of the off-site backups (`0600`) |
| `/etc/awxops/copies/<name>/` | On a machine that copies another server's backups: settings, keys and passwords (`0700`) |
| `/etc/awxops/ssl/<domain>/` | Issued `fullchain.pem` and `key.pem` (`0600`) |
| `/etc/awxops/secrets/<slug>.toml` | Per-site MariaDB credentials (`0600`) |
| `/etc/awxops/secrets/dns-<provider>.env` | DNS-01 provider API credentials (`0600`) |
| `/var/lib/awxops/awxops.db` | SQLite inventory (`meta`, `sites`, `backups`, `backup_runs`, `backup_policies`, `alerts_log`) |
| `/var/www/<domain>/htdocs/` | Site webroot, owned by the site user (`2750` dirs, `0640` files, `0600` `wp-config.php`); Nginx reads it through the site's group |
| `/var/www/<domain>/conf/nginx/*.conf` | User-preserved custom Nginx includes |
| `/var/log/awxops/` | `awxops.log` (CLI actions; `awxops log show`), `monitor.log` (alerts) and `waf/waf.log` (request filter). How long logs are kept: [05 §2.6](05-SECURITY-MONITORING.md#26-logs-after-a-break-in) |
