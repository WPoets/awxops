# Security Hardening & Lightweight Monitoring Specification

On a **1 GB RAM VPS**, traditional monitoring & security suites (Netdata ~200 MB, Wazuh agent ~150 MB, ClamAV ~900+ MB) defeat the goal of lean WordPress hosting. `awxops` delivers defense-in-depth and real-time observability in **about 30–50 MB total** (Fail2Ban at ~25–35 MB plus the native `<10 MB` Rust `awxops-monitor` daemon; `nftables` rules live in the kernel).

---

## 1. Defense-in-Depth Security Architecture

### Layer 1: Network & Firewall (`nftables` / `ufw`)
- Default policy: `deny incoming`, `allow outgoing`.
- Allowed inbound ports by default: `22/tcp` (or custom `--sshport`), `80/tcp`, `443/tcp`, `443/udp` (HTTP/3 QUIC).
- Backend port `22222/tcp`: **Closed by default** unless `adminer` / `phpmyadmin` / `phpredisadmin` is explicitly installed. The vhost enables TLS (self-signed cert in `/etc/awxops/ssl/backend/`), emits `deny all` until both **IP allowlist + HTTP Basic Auth** are configured, preserves the existing allowlist on `secure --auth`/`--port`, and tracks the configured `tools_port` across vhost, listen port, and htpasswd paths.
- The exact UFW rules, Fail2Ban jails and sshd drop-in are in [03 §7](03-CONFIGS-1GB.md).

### Layer 2: Brute-Force & Scanner Mitigation
- **Nginx Edge Rate Limiting (`limit_req_zone`)**:
  - `/wp-login.php`: `1 req/sec`, `burst=5`, returning HTTP `429` before touching PHP-FPM or MariaDB (stops credential stuffing with near-zero CPU/RAM).
  - `/xmlrpc.php`: Denied (`403`/`444`) by default.
  - Sites behind Cloudflare are limited by the visitor's own IP (03 §2.5).
- **Fail2Ban (Minimal Footprint Mode)**:
  - Uses `nftables` sets (`banaction = nftables-multiport`) instead of legacy `iptables` chains.
  - Enabled jails: `sshd`, `nginx-http-auth`, `awxops-wplogin` (bans IPs after 8 failed/429 `wp-login.php` hits in 2m), `nginx-botsearch` (bans IPs after 5 `404`s in 10m on phpMyAdmin, webmail, `cgi-bin` or missing `wp-login.php` URLs).
  - The website jails never ban private addresses, where load balancers usually sit. Behind Cloudflare or another proxy, a ban can't stop the visitor, because connections come from the proxy; the login limit still applies.
  - Servers behind a proxy other than Cloudflare need setup first: [USAGE §3.7](USAGE.md#cloudflare-load-balancers-and-other-proxies).

### Layer 3: OS & Site Isolation
- Each site created with `--pool=isolated` runs under its own unprivileged Linux user (`awx_<slug>`), preventing cross-site file read/write via PHP.
- `wp-config.php` forced to `0600` (`awx_<slug>:awx_<slug>`; under `--pool=shared`, owned by the shared pool's user).
- Site files belong to `awx_<slug>:awx_<slug>` (`2750`/`0640`). Nginx reads them because `www-data` is a member of each site's group; other site users are not.
- `php_admin_value[open_basedir]` restricts PHP file access to `/var/www/<domain>/htdocs:/var/www/<domain>/tmp:/usr/share/php`. Shared `/tmp` is excluded. Sessions use `/var/www/<domain>/tmp` (`0700`); uploads and PHP temp files use `/var/www/<domain>/tmp/wp`.
- `disable_functions` blocks the common shell-execution functions (`exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,show_source`). It is set per pool, so one site can be relaxed alone, and WP-CLI is unaffected (it uses the CLI `php.ini`). Treat it as a speed bump: the per-site Linux user is the real boundary.

### Layer 4: WordPress Application Hardening (`awxops site create` defaults)
When installing WordPress via WP-CLI, `awxops` automatically configures:
1. `DISALLOW_FILE_EDIT = true` in `wp-config.php` (disables built-in Theme/Plugin PHP editor).
2. Randomized table prefix (unless `--wo-compat` requests `wp_`).
3. Strong auto-generated 64-char WP salts.
4. `wp-content/uploads/*.php` execution blocked in Nginx.
5. **FastCGI + Redis Object Cache hygiene**: Installs the `awxops-purge` mu-plugin on `--wpfc` sites, which queues changed URLs for a root-side purge (03 §2.6), and `redis-cache` on every WordPress site, pointed at `/run/redis/redis-server.sock` and the site's own Redis database.
6. **System WP-Cron**: Sets `DISABLE_WP_CRON = true` in `wp-config.php` and schedules `wp cron event run --due-now` via `awxops-wpcron.timer`, running as the site's own user, never root (see 03 §6.2).

---

## 2. Lightweight Monitoring (`awxops monitor`)

### 2.1 Resource Footprint Target
- Binary: `awxops monitor daemon` managed by `systemd` (`MemoryMax=32M`, `Nice=10`).
- Expected steady-state RSS: **4 MB – 9 MB**.
- Polling cadence:
  - Fast loop (`15s`): Memory/Swap/ZRAM pressure, load average, critical service liveness (`nginx`, `php*-fpm`, `mariadb`, `redis-server`).
  - Medium loop (`5m`): Disk space usage, Nginx `stub_status` active connections & request rate, PHP-FPM pool `active/idle/listen queue` depth, MariaDB active threads, and, once off-site backups are set up, the age of each site's last good backup ([08 §7](08-BACKUPS.md); planned).
  - Slow loop (`6h` / daily): SSL certificate expiry check (`< 14 days` warn, `< 5 days` critical), APT pending security updates, WordPress integrity audit.

### 2.2 OOM-Prevention Watchdog (Smart 1 GB Guard)
Instead of waiting for the Linux kernel OOM killer to kill MariaDB randomly:
- **Warning Threshold (`RAM + ZRAM pressure > 82%` or Swap > 60% for >60s)**:
  - Logs top 5 RSS processes to `/var/log/awxops/monitor.log` + fires warning alert.
- **Emergency Relief Action (opt-in: `auto_relief_php_reload = true`, default `false`)**:
  - Gracefully reloads PHP-FPM (`systemctl reload php<ver>-fpm`) to reclaim fragmented worker memory. Workers finish their current request first (`process_control_timeout = 10s` keeps the reload from hanging).
  - Nothing else. Nginx's cache manager already keeps the FastCGI cache under `max_size`, and the kernel frees page cache on its own under pressure, so the daemon touches neither.

### 2.3 Security & Integrity Audits (`awxops monitor audit` / `awxops secure --wp-audit`)
Runs on demand, as root, without ClamAV's 1 GB RAM signature database:
1. **WP Core Integrity**: Runs `wp core verify-checksums` as the site user (never with `--allow-root`) and lists changed, missing and unexpected core files. WP-CLI's cache and config are ignored, because the site could have written them. `readme.html` and `license.txt` are skipped.
2. **Suspicious File Detection**: Lists `.php` / `.phtml` / `.phar` files in `wp-content/uploads/` (except the empty `index.php` files plugins add), and PHP files changed in the last 24 hours that `eval` decoded text or visitor input. `eval` or a decoder alone is normal plugin code and isn't reported.
3. **Permission Drift Check**: Flags world-writable (`o+w`) files/dirs, and any `wp-config.php` whose mode isn't `0600`.

The command exits `7` if it finds a problem or can't finish a check, so a failed checksum download never looks like a clean site. An enabled file editor (`DISALLOW_FILE_EDIT`) is only noted.

**Not implemented yet:** scheduled audits with alerts, and a digest of blocked scanner IPs, `wp-login.php` 429 bursts and failed SSH logins.

### 2.4 Alerting Channels (`/etc/awxops/config.toml`)
Thresholds and channels live in the `[monitor]` and `[alerts]` sections of `/etc/awxops/config.toml`. [02 §4.5](02-ARCHITECTURE.md) owns the keys and defaults; they aren't repeated here, so the two docs can't drift apart.

- **Thresholds:** RAM warn and critical, disk warn, SSL days left. The PHP-FPM relief action (§2.2) is off by default.
- **Channels:** Telegram, Slack, Microsoft Teams (§2.4.1; planned), a generic JSON webhook (Discord or custom endpoints), and an SMTP relay. Secrets (`AWXOPS_TG_TOKEN`, `AWXOPS_SLACK_WEBHOOK`, `AWXOPS_TEAMS_WEBHOOK`, `AWXOPS_SMTP_PASSWORD`) go in `/etc/awxops/monitor.env` (mode `0600`), loaded by both `awxops-monitor.service` (`EnvironmentFile=-/etc/awxops/monitor.env`) and `awxops monitor test-alert`. Enabled channels missing a secret produce a warning.
- **Storm control:** the same alert isn't repeated within `cooldown_secs`.

#### 2.4.1 Microsoft Teams Adaptive Cards (planned)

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
- `awxops monitor top`: Live terminal dashboard (lightweight `ratatui` or ANSI refresh loop) showing CPU, RAM/ZRAM, Nginx req/s, FastCGI cache hit ratio, PHP-FPM active/queued workers, and MariaDB connections.
- `awxops monitor audit`: On-demand security & WP checksum audit across all sites.
- `awxops monitor test-alert`: Sends a synthetic alert to verify Telegram/Slack/Microsoft Teams (planned)/Webhook/SMTP delivery.
