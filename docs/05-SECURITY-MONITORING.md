# Security Hardening & Lightweight Monitoring Specification

On a **1 GB RAM VPS**, traditional monitoring & security suites (Netdata ~200 MB, Wazuh agent ~150 MB, ClamAV ~900+ MB) defeat the goal of lean WordPress hosting. `awxops` delivers defense-in-depth and real-time observability in **about 30–50 MB total** (Fail2Ban at ~25–35 MB plus the native `<10 MB` Rust `awxops-monitor` daemon; `nftables` rules live in the kernel).

---

## 1. Defense-in-Depth Security Architecture

### Layer 1: Network & Firewall (`nftables` / `ufw`)
- Default policy: `deny incoming`, `allow outgoing`.
- Allowed inbound ports by default: `22/tcp` (or custom `--sshport`), `80/tcp`, `443/tcp`, `443/udp` (HTTP/3 QUIC).
- Backend port `22222/tcp`: **Closed by default** unless `adminer` / `phpmyadmin` / `phpredisadmin` is explicitly installed. The vhost enables TLS (self-signed cert in `/etc/awxops/ssl/backend/`), emits `deny all` until both **IP allowlist + HTTP Basic Auth** are configured, preserves the existing allowlist on `secure --auth`/`--port`, and tracks the configured `tools_port` across vhost, listen port, and htpasswd paths.
- The exact UFW rules, Fail2Ban jails and sshd drop-in are in [03 §7](03-CONFIGS-1GB.md).

- **Outgoing connections of site users** (`--egress-filter`, on for new sites): an `nftables` table owned by `awxops` stops a site's PHP from reaching cloud metadata services, private networks and services on the server itself. MariaDB, the site's Redis socket, DNS, the server's own web ports and the public internet stay reachable. List exceptions, such as a database on a private address, in `[security].egress_allow`. `awxops-egress.service` loads the rules at boot.
- **Cloudflare only** (`--cloudflare-only`, off by default): Nginx answers `403` to anyone who doesn't come through Cloudflare, except for certificate challenges. The nightly job keeps the list of Cloudflare addresses current. This is per site and in Nginx, because the firewall can't tell two sites on one address apart.

### Layer 2: Brute-Force & Scanner Mitigation
- **Request filter** (`--waf`; `block` for new sites, `log` for older ones): Nginx `map` rules check the URL and the user agent before the page cache and PHP. Adapted from the ideas in [BBQ Firewall](https://github.com/WPPlugins/block-bad-queries).

  | Rule | Matches |
  | :--- | :--- |
  | `sqli` | SQL injection: `UNION SELECT`, delay functions, writing query results to files |
  | `xss` | Script tags, event handlers and `javascript:` links, encoded or not |
  | `traversal` | `../` in query strings |
  | `nullbyte`, `linebreak` | Encoded null bytes and line breaks |
  | `sysfile` | `/etc/passwd`, `/proc/self/environ`, `wp-config.php` as a parameter |
  | `rce` | PHP stream wrappers, PHP code and remote file inclusion; parameters with a normal `https://` URL are fine |
  | `scanner` | User agents of tools such as `sqlmap`, `nikto` and `masscan` |

  Matches go to `/var/log/awxops/waf/waf.log` with the time, address, site, rule, method and path. The query string is left out, because it can hold passwords and tokens. The log rotates daily or at 10 MB. It is kept for 30 days, or 300 files if a flood of requests fills them sooner. If a rule gets in the way of a plugin, use `--waf-skip=<rule>` or `--waf-skip-path=<path>`. The filter doesn't read POST bodies.
- **PHP allowlist** (`--php-allowlist`, `block` on new WordPress sites, `log` on older and imported ones): visitors can only start the PHP files that WordPress expects them to open: `index.php`, `wp-login.php`, `wp-cron.php`, `wp-comments-post.php`, a few more by exact name, and the files directly in `wp-admin`, `wp-admin/network` and `wp-admin/user`. Every other PHP file that exists answers `403`, so a planted `wp-xz.php` or `wp-content/plugins/x/shell.php` doesn't run. Code that WordPress loads itself isn't affected.
  - Some plugins have a file that a browser or payment provider opens directly. Allow it with `--php-allow-path=/wp-content/plugins/my-plugin/` (a folder and everything in it) or `--php-allow-path=/index-bootstrap.php` (one file). PHP in uploads, cache and upgrade folders stays blocked.
  - Matches go to the same log with `rule=php`. They don't count for a Fail2Ban ban, because a normal visitor can open such a file too.
  - It doesn't stop malicious code in a file that WordPress loads or that visitors may open. The audit looks for that.
- **Nginx Edge Rate Limiting (`limit_req_zone`)**:
  - `/wp-login.php`: `1 req/sec`, `burst=5`, returning HTTP `429` before touching PHP-FPM or MariaDB (stops credential stuffing with near-zero CPU/RAM).
  - `/xmlrpc.php`: Denied (`403`/`444`) by default.
  - REST API and `admin-ajax.php`: 10 requests a second each, with a burst of 60. Batches of REST requests (`/wp-json/batch/v1`): 1 a second, with a burst of 20. Comments: 6 a minute, with a burst of 5. At most 60 connections per address, not counting images, scripts and other files. `--rate-limits=off` turns these five off for a site. Private addresses are exempt, because a load balancer there stands for many visitors.
  - Requests that declare more than about 100 KB for login, 1 MB for comments or 10 MB for the REST API are refused. Media uploads keep the site's upload limit.
  - Sites behind Cloudflare are limited by the visitor's own IP (03 §2.5).
- **Fail2Ban (Minimal Footprint Mode)**:
  - Uses `nftables` sets (`banaction = nftables-multiport`) instead of legacy `iptables` chains.
  - Enabled jails: `sshd`, `nginx-http-auth`, `awxops-wplogin` (bans IPs after 8 failed/429 `wp-login.php` hits in 2m), `nginx-botsearch` (bans IPs after 5 `404`s in 10m on phpMyAdmin, webmail, `cgi-bin` or missing `wp-login.php` URLs), `awxops-waf` (bans IPs after 10 requests blocked by the filter in 10m; matches on log-only sites don't count).
  - The website jails never ban private addresses, where load balancers usually sit. Behind Cloudflare or another proxy, a ban can't stop the visitor, because connections come from the proxy; the login limit still applies.
  - Servers behind a proxy other than Cloudflare need setup first: [USAGE §3.7](USAGE.md#cloudflare-load-balancers-and-other-proxies).

### Layer 3: OS & Site Isolation
- Each site created with `--pool=isolated` runs under its own unprivileged Linux user (`awx_<slug>`), preventing cross-site file read/write via PHP.
- `wp-config.php` forced to `0600` (`awx_<slug>:awx_<slug>`; under `--pool=shared`, owned by the shared pool's user).
- Site files belong to `awx_<slug>:awx_<slug>` (`2750`/`0640`). Nginx reads them because `www-data` is a member of each site's group; other site users are not.
- `php_admin_value[open_basedir]` restricts PHP file access to `/var/www/<domain>/htdocs:/var/www/<domain>/tmp:/usr/share/php`. Shared `/tmp` is excluded. Sessions use `/var/www/<domain>/tmp` (`0700`); uploads and PHP temp files use `/var/www/<domain>/tmp/wp`.
- `disable_functions` blocks the common shell-execution functions (`exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,show_source`). It is set per pool, so one site can be relaxed alone, and WP-CLI is unaffected (it uses the CLI `php.ini`). Treat it as a speed bump: the per-site Linux user is the real boundary.
- **Read-only code** (`--readonly-code`, on for new isolated WordPress sites): WordPress, plugins, themes and `wp-config.php` belong to a second Linux user, `awc_<slug>`, so PHP can run them but not change them. PHP can write only to uploads, cache folders and a few folders that well-known plugins need; `--writable` adds more. Installing, updating and deleting in WP Admin is therefore off. Use `awxops update`, `awxops wp <domain> plugin install …` or `--auto-update`.
- **Redis** is shared by all sites, each with its own database. That keeps caches apart, but it isn't a security boundary: a hacked site can read or change the others' cache (06 §3.1). For a site that needs more, `--redis-isolation=on` starts `awxops-redis@<user>.service`, with a socket in a folder that only that site's user can open.
- **PHP-FPM service**: systemd takes away what PHP never needs, such as writing to system folders, loading kernel modules and reading `/etc/awxops` or `/home` (03 §3.3).
- A site without its own user (`--pool=shared`) can't use read-only code, its own Redis or the outgoing filter.

### Layer 4: WordPress Application Hardening (`awxops site create` defaults)
When installing WordPress via WP-CLI, `awxops` automatically configures:
1. `DISALLOW_FILE_EDIT = true` in `wp-config.php` (disables built-in Theme/Plugin PHP editor).
2. Randomized table prefix (unless `--wo-compat` requests `wp_`).
3. Strong auto-generated 64-char WP salts.
4. `wp-content/uploads/*.php` execution blocked in Nginx.
5. **FastCGI + Redis Object Cache hygiene**: Installs the `awxops-purge` mu-plugin on `--wpfc` sites, which queues changed URLs for a root-side purge (03 §2.6), and `redis-cache` on every WordPress site, pointed at `/run/redis/redis-server.sock` and the site's own Redis database.
6. **Accounts**, through the `awxops-security` must-use plugin (each per site, for new and existing sites):
   - `--require-2fa`: administrators and editors must set up two-factor login before they can use WP Admin. `awxops` installs the Two Factor plugin. If someone loses their device, run `awxops secure --reset-2fa <domain> --user=<user>`.
   - `--hide-users`: the REST API, `?author=N` and the sitemap don't reveal usernames to visitors. Author pages keep working.
   - `--app-passwords`: application passwords for everyone, nobody or some roles. They stay on by default, because integrations such as MCP use them.
   - `--admin-alerts`: an alert when an administrator is added, a user becomes one, or an administrator's email or password changes. The nightly audit also finds administrators that were added directly in the database.
   - `--lock-batch-api`: `/wp-json/batch/v1` answers `401` to visitors who aren't logged in. One request there runs up to 25 others that no rate limit or log sees. WordPress uses it only in WP Admin. WooCommerce's cart has a batch address of its own (`/wp-json/wc/store/v1/batch`), which stays open.
   - `--login-ip`: only the listed addresses can open `wp-login.php` and `/wp-admin/`, enforced in Nginx. `admin-ajax.php` and `admin-post.php` stay public. The password form of protected posts uses `wp-login.php`, so it stops working for other visitors.
7. **Files that Nginx never serves**: database files and dumps, credentials, logs, copies of `wp-config.php`, archives of the whole site, backup plugins' folders, other PHP extensions such as `.phtml`, and PHP in `uploads`, `cache` and `upgrade`. The exact rules are in 03 §2.4.
8. **Browser protection**:
   - Uploaded SVG files can't run scripts, and uploaded HTML files are downloaded instead of opened.
   - `--csp`: a Content Security Policy that starts in report-only mode, where browsers only list violations in their console. Change it with `--csp-policy` and switch to `--csp=enforce` when the console is clean.
   - HSTS is on for new sites with a certificate, without subdomains (`--hsts=off` to leave it out). Existing sites don't change.
9. **System WP-Cron**: Sets `DISABLE_WP_CRON = true` in `wp-config.php` and schedules `wp cron event run --due-now` via `awxops-wpcron.timer`, running as the site's own user, never root (see 03 §6.2).

---

## 2. Lightweight Monitoring (`awxops monitor`)

### 2.1 Resource Footprint Target
- Binary: `awxops monitor daemon` managed by `systemd` (`MemoryMax=32M`, `Nice=10`).
- Expected steady-state RSS: **4 MB – 9 MB**.
- Polling cadence:
  - Fast loop (`15s`): Memory/Swap/ZRAM pressure, load average, critical service liveness (`nginx`, `php*-fpm`, `mariadb`, `redis-server`).
  - Medium loop (`5m`): Disk space usage, Nginx `stub_status` active connections & request rate, PHP-FPM pool `active/idle/listen queue` depth, MariaDB active threads, administrator changes, attempts by site users to become root and, once off-site backups are set up, the age of each site's last good backup ([08 §7](08-BACKUPS.md)).
  - Slow loop (`6h`): SSL certificate expiry check (`< 14 days` warn, `< 5 days` critical).
  - Nightly (`awxops-daily.timer`, §2.3): pending operating system security updates and WordPress audits. They run outside the daemon, so it stays small.
- What raises an alert:

  | Check | Alert |
  | :--- | :--- |
  | RAM + ZRAM | Above `ram_warn_percent` or `ram_critical_percent` |
  | Swap | Above `swap_warn_percent` for more than 60 s |
  | Load | 5-minute average above `load_warn_per_core` × CPU cores |
  | Services | `nginx`, `mariadb`, `redis-server`, every PHP version in use or a site's own Redis isn't running |
  | Disk | Above `disk_warn_percent` |
  | Site users | `sudo`, `su`, `pkexec`, polkit or `newgrp` refused one of them (§2.3) |
  | PHP-FPM | 5 or more requests waiting for a worker, or the pool doesn't answer |
  | MariaDB | 90% or more of `max_connections` in use |

### 2.2 OOM-Prevention Watchdog (Smart 1 GB Guard)
Instead of waiting for the Linux kernel OOM killer to kill MariaDB randomly:
- **Warning Threshold (`RAM + ZRAM pressure > 82%` or Swap > 60% for >60s)**:
  - Logs top 5 RSS processes to `/var/log/awxops/monitor.log` + fires warning alert.
- **Emergency Relief Action (opt-in: `auto_relief_php_reload = true`, default `false`)**:
  - Gracefully reloads PHP-FPM (`systemctl reload php<ver>-fpm`) to reclaim fragmented worker memory. Workers finish their current request first (`process_control_timeout = 10s` keeps the reload from hanging).
  - Nothing else. Nginx's cache manager already keeps the FastCGI cache under `max_size`, and the kernel frees page cache on its own under pressure, so the daemon touches neither.

### 2.3 Security & Integrity Audits (`awxops monitor audit` / `awxops secure --wp-audit`)
Runs every night and on demand, as root, without ClamAV's 1 GB RAM signature database:
1. **WP Core Integrity**: Runs `wp core verify-checksums` as the site user (never with `--allow-root`) and lists changed, missing and unexpected core files. WP-CLI's cache and config are ignored, because the site could have written them. `readme.html` and `license.txt` are skipped.
2. **Plugin Integrity**: Compares plugins from WordPress.org with their published checksums. Plugins and themes from GitHub releases ([USAGE §3.4](USAGE.md)) are compared with the files of their release: changed, missing and added files are reported. awxops saves the SHA-256 of every file when it installs a release, and downloads the release once if a site already had it. The lists are in `/var/lib/awxops/github/checksums/`, where sites can't change them. A version that the project never released is a problem too. Other plugins are only named, because nobody publishes checksums for them.
3. **Changes to key files**: Reports changes to `wp-config.php`, must-use plugins, drop-ins such as `object-cache.php`, and the list of administrators since they were last accepted. The first audit of a site accepts what it finds. Accept later changes with `awxops secure --wp-audit <domain> --accept-changes`. Changes that `awxops` makes itself are accepted automatically.
4. **PHP that belongs to nothing**: Reports every PHP file in the web root that isn't part of WordPress, a plugin, a theme or a must-use plugin, whatever its age, such as `wp-xz.php` or `old/shell.php`. A file is reported until you accept it with `--accept-changes`, and again when its content changes. Unlike the key files above, nothing is accepted automatically: not on the first audit, and not when a backup is restored, because the backup could already contain it. Uploads have their own check, cache and update folders are left out, and in the data folders of known plugins only new files count.
5. **Suspicious File Detection**: Lists `.php` / `.phtml` / `.phar` files in `wp-content/uploads/` (except the empty `index.php` files plugins add), and PHP files that `eval` decoded text or visitor input. `eval` or a decoder alone is normal plugin code and isn't reported.
   - **Which files:** those whose content, owner or mode changed since the last scan that finished and found nothing. A hacker can set back the modification time of a file (`mtime`), but not the time of its last change in the file system (`ctime`), so awxops looks at both. The first scan of a site covers every file, and a missed night leaves no gap.
   - **Every file, whatever its age:** `awxops secure --wp-audit <domain> --full`. It also looks at every file in `/var/www/<domain>/tmp`.
   - **A folder that isn't a site**, such as a backup you unpacked with `--target`: `awxops secure --scan-folder <folder>`, before you restore it.
   - **Your own code is reported?** `--accept-changes` accepts it until its content changes. Of 97,000 PHP files in the 200 most popular plugins, one was reported: MainWP Child, which runs code that its dashboard sends.
   - Core files are left out while their checksums could be compared. A file above 16 MB, or one that can't be judged within 20 seconds, is reported. Files are read one at a time, so memory use stays low.
6. **Permission Drift Check**: Flags world-writable (`o+w`) files/dirs, and any `wp-config.php` whose mode isn't `0600`.

The command exits `7` if it finds a problem or can't finish a check, so a failed checksum download never looks like a clean site. An enabled file editor (`DISALLOW_FILE_EDIT`) is only noted.

**The server itself** (`awxops secure --host-audit`, and every night): A hacker who became root often leaves a way back in outside the websites. The first audit accepts what it finds. After that, awxops reports what is new or changed until you accept it with `--host-audit --accept-changes`:

| Checked | Where |
| :--- | :--- |
| SSH keys of every user, site users included, and SSH settings | `authorized_keys`, and other files that `sshd` is set to read; `/etc/ssh/sshd_config` |
| Scheduled jobs | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.*`, and the crontabs of users |
| Services, timers and drop-ins | `/etc/systemd/system`, `/etc/systemd/user`, `/usr/local/lib/systemd/system`, `/etc/init.d`, `/etc/rc.local` |
| Rights | `/etc/sudoers` and `/etc/sudoers.d`; members of `sudo`, `docker`, `lxd` and other groups that lead to root |
| Libraries that are loaded into every program | `/etc/ld.so.preload` |

- **A second account with UID 0** is reported from the first audit on, until you accept it.
- **No alerts about updates:** files that match what their Debian or Ubuntu package installed are left out, and so are new revisions of snaps. Changes that an `awxops` command makes are accepted automatically.
- Findings name a file, user or key fingerprint, never what a file contains. A user who links `authorized_keys` to another file learns nothing.
- A file that can't be read, or a damaged baseline, is reported and exits `7`.
- **It doesn't see everything.** It doesn't check programs, kernel modules or files of packages that `dpkg` keeps no checksum for, and somebody who is root can also change the baseline in `/var/lib/awxops/baseline`. Send the logs to another server (§2.7) to keep evidence out of their reach.

**The nightly job.** `awxops-daily.timer` runs `awxops maintenance --daily` at about 04:00:
- **Audit** of the server and of every WordPress site (`[security].scheduled_audit`).
- **Our own software**: Awesome XP before `1.2.7`, the Awesome Enterprise library before `3.6.5`, and every version of the old Awesome Enterprise plugin have SQL injection holes that public databases don't list. awxops knows these versions and sends a critical alert. Plugins are recognised by their header, also in a renamed folder. The library is found through `AWESOME_PATH` in `wp-config.php`; its version comes from its changelog, and its module query is checked directly. A version that can't be read is reported, never assumed to be safe. This check asks no other service, so it also runs without `vulnerability_check`.
- **Vulnerabilities** (`[security].vulnerability_check`): looks up installed plugins and themes on [wpvulnerability.net](https://www.wpvulnerability.net/). It sends the slugs of plugins and themes, custom ones included, and the WordPress version, but never the site's name or plugin versions. As with any request, the service sees the server's IP address. The answers only produce alerts; they never install, update or remove anything. Vulnerable extensions are `critical`, abandoned ones `warn` and unused ones `info`. `awxops secure --vuln-check [<domain>]` does the same on demand.
- **WordPress updates** for sites with `--auto-update`, after a backup, and with an alert if one fails.
- **Operating system**: alerts about pending security updates and a needed restart. With automatic updates on, it waits 2 days for them. `stack install` and `sync` install `unattended-upgrades` and turn it on, unless the server explicitly has it turned off.
- **Backups** (`[backup].remind`): what is still missing before the backups can save this server, once a week until it is done ([08 §7](08-BACKUPS.md)).
- **Cloudflare addresses** for visitor IPs and `--cloudflare-only`.
- **Daily summary** (`[security].daily_digest`, on by default): blocked requests, limited logins and failed SSH logins of the last 24 hours. It is sent once an alert channel is turned on.

A finding that stays the same is reported again after a week, not every night. The job takes the same locks as `awxops update` and `backup`, so they never overlap.

**Attempts to become root.** Every 5 minutes, the monitor reads the system journal for site users (`awx_*`, `awc_*` and `www-data`) that `sudo`, `su`, `pkexec`, polkit or `newgrp` refused. Websites never need these programs, so the alert is `critical` and names the site.
- The alert quotes one log line without the arguments of the command, because they can hold passwords.
- A command that your own `sudoers` file allows, for example for a deployment script, raises no alert.
- **It doesn't see everything.** `NoNewPrivileges` stops `sudo` in PHP before it can write to the log. That blocks the attempt, but nothing reports it. An attack on the kernel leaves no such line either.

### 2.4 Alerting Channels (`/etc/awxops/config.toml`)
Thresholds and channels live in the `[monitor]` and `[alerts]` sections of `/etc/awxops/config.toml`. [02 §4.5](02-ARCHITECTURE.md) owns the keys and defaults; they aren't repeated here, so the two docs can't drift apart.

- **Thresholds:** RAM warn and critical, swap, load per core, disk warn, SSL days left. The PHP-FPM relief action (§2.2) is off by default.
- **Channels:** Telegram, Slack, Microsoft Teams (§2.4.1), a generic JSON webhook (Discord or custom endpoints), and an SMTP relay. Secrets (`AWXOPS_TG_TOKEN`, `AWXOPS_SLACK_WEBHOOK`, `AWXOPS_TEAMS_WEBHOOK`, `AWXOPS_SMTP_PASSWORD`) go in `/etc/awxops/monitor.env` (mode `0600`), loaded by both `awxops-monitor.service` (`EnvironmentFile=-/etc/awxops/monitor.env`) and `awxops monitor test-alert`. Enabled channels missing a secret produce a warning. Known secrets are removed from messages and warnings before they are sent or logged.
- **Storm control:** the same alert isn't repeated within `cooldown_secs`.

#### 2.4.1 Microsoft Teams Adaptive Cards

Microsoft Teams is an independent alert channel configured under `[alerts.teams]` ([02 §4.5](02-ARCHITECTURE.md)). It is disabled by default, including when an existing configuration omits this section.

1. In Microsoft Teams, open **Workflows** and create a workflow from **Send webhook alerts to a channel**, or create one using the **When a Teams webhook request is received** trigger for a channel or chat. The workflow must post the received Adaptive Card to the selected destination. Configure the trigger to accept requests from anyone, so that the signed webhook URL itself authorizes the request.
2. Store the complete webhook URL in `/etc/awxops/monitor.env` (mode `0600`), for example `AWXOPS_TEAMS_WEBHOOK='https://example.com/workflows/…?sig=…'`. Quote the value to preserve the query string. Enable `[alerts.teams]` and restart `awxops-monitor.service`.
3. Run `awxops monitor test-alert` and check that the card appears in Teams.

This channel uses Microsoft Teams Workflows, which replaced the Office 365 Connectors retired in May 2026. See [Microsoft's incoming webhook documentation](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook).

**Request.** Send an HTTPS `POST` with `Content-Type: application/json` to the stored URL, preserving its path and query string exactly. The body is one Adaptive Card in the Teams message envelope:

```json
{
  "type": "message",
  "attachments": [
    {
      "contentType": "application/vnd.microsoft.card.adaptive",
      "contentUrl": null,
      "content": {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": [
          {
            "type": "TextBlock",
            "text": "awxops: memory alert",
            "weight": "Bolder",
            "size": "Medium",
            "wrap": true,
            "color": "Attention"
          },
          {
            "type": "FactSet",
            "facts": [
              { "title": "Server", "value": "web-01" },
              { "title": "Severity", "value": "critical" },
              { "title": "Category", "value": "memory" },
              { "title": "Time (UTC)", "value": "2026-12-28T11:48:00Z" }
            ]
          },
          {
            "type": "TextBlock",
            "text": "Memory usage is above the critical threshold.",
            "wrap": true
          }
        ]
      }
    }
  ]
}
```

- **Content:** The title is `awxops: <category> alert`. Its color is `Attention` for `critical`, `Warning` for `warn`, and `Accent` for `info`. The facts contain the system hostname (`unknown` if unavailable), severity, category, and the UTC time the alert was dispatched, in RFC 3339. The final text block contains the alert message. Test alerts use severity `info` and category `test`, with the title `awxops: test alert`.
- **Encoding:** Serialize the payload with `serde_json`. Escape Markdown control characters in alert-derived text and remove control characters other than newlines and tabs, so that content such as filenames reported by a security audit cannot introduce links or mentions. Redact any known alert secrets that appear in the message.
- **Size:** Keep the complete serialized request at or below 24 KiB, under Microsoft's 28 KB limit. If the message is too long, shorten it at a UTF-8 character boundary and append `… [truncated; see /var/log/awxops/monitor.log]`, preserving complete Markdown escape sequences. Measure the serialized request after escaping. Limit each other alert-derived field to 256 bytes using the same character-boundary rules. The full alert remains in the local log and database. Add any configured mentions before measuring the request, and preserve all mentions when shortening the alert message.
- **Security:** Resolve the webhook URL using the same secret-loading rules as Slack. Require an HTTPS URL with a host and no embedded username or password. Accept any HTTPS host, because Microsoft generates the workflow URL and its hostname can vary. Verify TLS certificates and disable redirects. Never write the webhook URL, its signature, or the response body to logs, CLI output, or the card.

**Mentioning people on critical alerts.** `alerts.teams.critical_mentions` is an optional list of individual people to tag whenever a `critical` alert is sent to Teams, including critical backup alerts. Each entry is the person's Microsoft Entra user principal name (UPN, usually their sign-in email) or Microsoft Entra object ID:

```toml
[alerts.teams]
enabled = true
webhook_url_env = "AWXOPS_TEAMS_WEBHOOK"
critical_mentions = [
  "alice@example.com",
  "bob@example.com",
  "49c4641c-ab91-4248-aebb-6a7de286397b",
]
```

- Each listed person must have access to the destination channel or chat. Set the workflow's **Post card in a chat or channel** action to post as **Flow bot**, and forward the complete received card, including `msteams`.
- Insert a wrapping `TextBlock` directly after the title that mentions every valid listed person in configuration order. Add a matching `mention` entity for each person to the card's `msteams.entities`. For example, the following additions tag two people:

```json
{
  "body": [
    {
      "type": "TextBlock",
      "text": "Attention: <at>alice@example.com</at>, <at>bob@example.com</at>",
      "wrap": true
    }
  ],
  "msteams": {
    "entities": [
      {
        "type": "mention",
        "text": "<at>alice@example.com</at>",
        "mentioned": { "id": "alice@example.com", "name": "alice@example.com" }
      },
      {
        "type": "mention",
        "text": "<at>bob@example.com</at>",
        "mentioned": { "id": "bob@example.com", "name": "bob@example.com" }
      }
    ]
  }
}
```

- Use each configured identifier, after trimming surrounding whitespace, as both the displayed mention text and `mentioned.id` and `mentioned.name`. This keeps every mention distinct even if two people have the same display name. Remove case-insensitive duplicate identifiers, keeping the first occurrence.
- Allow up to 10 entries. Each entry must be a UUID in canonical hyphenated form or a UPN of at most 113 characters with a non-empty local part, a single `@`, and a non-empty domain. Reject whitespace within the entry, control characters, and `<`, `>`, `[`, `]`, `(`, `)`, `\`, `*`, and backticks. Use each valid identifier unchanged inside its mention tags.
- If an entry is invalid or the list exceeds 10 entries, log a warning identifying `alerts.teams.critical_mentions` and the entry position, skip that entry, and still send the critical alert with the remaining valid mentions. Process only the first 10 entries.
- Warning, info, and test alerts contain no mentions. Critical alerts also contain no mentions when the list is empty or omitted. In these cases, omit both the mention text block and `msteams`.
- Generate mentions only from this configuration. Neutralize `<at>` and `</at>` tags in alert-derived text, regardless of letter case, by replacing their angle brackets with full-width equivalents (`＜` and `＞`), while keeping the generated mention tags intact.

**Delivery.** Teams receives every alert sent through the shared alert dispatcher, including backup alerts, subject to the existing `cooldown_secs`. Send to Teams after the other enabled channels so that a slow Teams request does not delay them. Use a 5-second timeout for the request and send each alert once, which avoids duplicate cards when a timeout occurs after the workflow accepted the request.

- Any HTTP 2xx response, including `202 Accepted` with an empty body, counts as accepted by the webhook and adds `teams` to `delivered_channels`. The workflow posts the card asynchronously, so later workflow failures are visible only in the workflow's run history.
- A missing secret, invalid URL, timeout, network error, redirect, or non-2xx response skips or fails only the Teams delivery and produces a warning naming `teams` and the failure type or HTTP status. For HTTP `429`, the warning identifies rate limiting.
- A disabled Teams channel sends no request and produces no warning.

**Acceptance tests.** Use a local mock HTTP server or an injectable test transport; automated tests must not contact Microsoft.

1. Existing configurations without `[alerts.teams]` load with Teams disabled. Disabled Teams sends nothing.
2. Info, warning, critical, backup, and test alerts produce the specified Adaptive Card, with the correct severity color and alert details.
3. Quotes, newlines, Unicode, and Markdown in alert messages produce valid JSON and cannot introduce card elements or links. Oversized messages stay within the size limit and indicate truncation.
4. HTTP `200` and `202` with an empty body report `teams` as delivered. Missing secrets, invalid URLs, redirects, timeouts, `400`, `429`, and `500` produce redacted warnings, and the other enabled channels still receive the alert.
5. The request preserves the webhook's complete query string. Repeated alerts within `cooldown_secs` are suppressed as for the other channels.
6. Critical alerts, including critical backup alerts, mention every configured person in order, with matching `msteams.entities`, using both UPNs and object IDs. Warning, info, and test alerts contain no mentions, and neither do critical alerts when the list is empty or omitted.
7. Duplicate mention entries produce one mention. Invalid entries and entries beyond the limit produce warnings while the critical alert is still delivered with the valid mentions. Oversized critical alerts retain all valid mentions, and mention markup in alert content cannot tag anyone.

### 2.5 CLI Observability Commands
- `awxops monitor status` (or `--json`): Current health summary, RAM breakdown per stack service, SSL countdowns, recent alerts.
- `awxops monitor top`: Live terminal dashboard (until Ctrl-C) showing CPU, RAM/ZRAM, Nginx req/s, FastCGI cache hit ratio, PHP-FPM active/queued workers, and MariaDB connections. Prints one sample with `--json` or when the output isn't a terminal.
- `awxops monitor audit`: On-demand security & WP checksum audit across all sites. `awxops secure --host-audit` does the same for the server itself.
- `awxops monitor test-alert`: Sends a synthetic alert to verify Telegram/Slack/Microsoft Teams/Webhook/SMTP delivery.

### 2.6 Logs After a Break-in
A break-in is often noticed weeks later, so the logs that show how it happened are kept for that long:

| Log | Kept | Where |
| :--- | :--- | :--- |
| Access, error and PHP slow logs of every site | 90 days (`[security].log_days`, then `awxops sync`) | `/var/www/<domain>/logs/` |
| Request filter and PHP allowlist | 30 days or 300 files | `/var/log/awxops/waf/` |
| Alerts and `awxops` commands | as long as the sites' logs | `/var/log/awxops/` |
| Logins, `sudo` and services | 90 days or 500 MB | `journalctl` |

- **Disk space:** a compressed access log takes roughly a tenth of its size. On a busy site with a small disk, lower `log_days`. Then delete older files yourself, because logrotate forgets about them.
- **Every request is logged, except static files that were sent successfully.** Blocked and missing files are logged, and so is everything under `/css/` and `/js/`: Awesome Enterprise answers there with PHP.

**Save the evidence first.** Processes and connections are gone after a restart, and cleaning up destroys the rest:
```bash
sudo awxops secure --collect-evidence --output /root/evidence.tar.gz                    # the server and all sites
sudo awxops secure --collect-evidence example.com --since 2026-12-01 --output /root/evidence.tar.gz
```

| In the archive | Contents |
| :--- | :--- |
| `volatile/` | Running processes with their parents, users and programs, including programs that were deleted from disk; network connections; who is logged in; firewall rules, mounts, kernel modules, services and timers |
| `persistence/` | Accounts and groups, `authorized_keys`, cron jobs, systemd units, `sudo` rights, SSH settings, and files that run at login. `index.jsonl` lists each with its dates and owner |
| `changed/` | Files of the sites, and in `/tmp`, `/var/tmp`, `/dev/shm`, `/usr/local`, `/etc`, `/root` and `/home`, that changed in the given time: `mtime`, `ctime`, owner, mode and SHA-256. The files themselves aren't copied |
| `audit/` | The audit of the server (§2.3), a scan of all PHP files of each site, and its administrators as the database lists them |
| `logs/` | Logs of the sites, `awxops`, the request filter, Nginx, PHP, Fail2Ban, logins, `sudo` and `apt`, including rotated files |
| `manifest.json` | awxops version, host name, start and end time, a SHA-256 for each file, and what could not be saved |

- **It changes nothing but the archive.** It doesn't run any code of the sites and saves no audit results. That's why it can't compare WordPress and its plugins with their checksums: run `sudo awxops secure --wp-audit` afterwards.
- **The archive is confidential.** Only root can read it (`0600`). Secrets in `/etc/awxops`, password hashes, private keys and the environment of processes are left out, but logs contain personal data, and commands and settings can contain passwords.
- **Copy it to another computer** and note the SHA-256 that the command prints. Somebody with root access could change the archive on the server.
- **Size:** at most 2 GB before compression, and never more than half of the free disk space. The newest logs come first. Logs that don't fit are listed; raise the limit with `--max-size=10G`, or choose a folder on another disk.
- `--since` and `--until` select files by their dates. A log file is saved whole if it contains something from that time.
- **It can't prove that a server is clean.** An intruder with root access can hide processes and change logs. Copies of the logs on another server (§2.7) can't be changed from here.

### 2.7 Sending Security Logs to Another Server
A hacker with root access can erase local logs, so copies on another server are worth having. `awxops` uses the `rsyslog` that Ubuntu and Debian provide:
```bash
sudo awxops secure --log-forward logs.example.com:6514 --log-ca /root/ca.pem \
  --log-cert /root/web-01.pem --log-key /root/web-01.key
```
- **Sent:** requests that the filter matched, `awxops` alerts, the log of `awxops` commands with passwords left out, Fail2Ban bans, logins, and `sudo` and polkit use.
- **Encrypted and checked in both directions:** TLS only. The other server must show a certificate for the given host name, signed by `--log-ca`. With `--log-cert` and `--log-key`, this server proves who it is; have the log server require that.
- While the other server is away, up to 50 MB of logs wait on disk. Beyond that, new lines are only kept on this server.
- `--log-forward=off` stops it.

**Access logs** show when and how somebody got in, but stay on this server until you ask for them:
```bash
sudo awxops secure --log-access=all                          # every site, also those you create later
sudo awxops secure --log-access=example.com,shop.example.com # only these
sudo awxops secure --log-access=off
```
- **They are personal data:** visitors' IP addresses, browsers and the pages they opened. The log server must be allowed to hold them.
- **Query strings are replaced by `?***`**, in URLs and in referrers, because they can contain password reset keys, tokens and search terms. An SQL injection is then only visible in the log of the request filter. Add `--log-queries` to send complete URLs.
- Every line starts with `site=<domain>`. A site that you delete is taken off the list.
- **Volume:** about 200 to 300 bytes per request, so 100,000 requests a day are 20 to 30 MB. Nginx writes a copy to `/var/log/awxops/forward/access.log`, which is rotated at 50 MB. While the other server is away, up to 200 MB more wait on disk.
- They have a queue of their own. A flood of visits can fill it, but can't push out or delay the security logs above.
- Error logs are never sent. PHP and plugins write anything into them, passwords included, so they can't be cleaned reliably.

From v0.3.0 to v0.3.1, `--log-forward` always sent all access logs with complete URLs. This ends with the first `awxops sync` on v0.3.2, until you choose it with `--log-access`.
