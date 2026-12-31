# 1 GB RAM Benchmark & Best-of-Breed Configuration Blueprint

This document defines the exact OS, Nginx, PHP-FPM, MariaDB, and Redis configurations that `awxops` generates for its **1 GB RAM (1024 MiB) baseline benchmark**. When provisioned on servers with **more RAM (2 GB, 4 GB, 8 GB, 16 GB+)**, `awxops` automatically scales buffer pools, PHP workers, OPcache, FastCGI cache size, and Redis `maxmemory` using the formulas and tier tables in **[06-SCALING-MARIADB-REDIS.md](06-SCALING-MARIADB-REDIS.md)**.

These configs synthesize battle-tested practices from **WordOps**, **SlickStack**, **SpinupWP**, and **CentminMod**, tuned for sub-30 ms cached TTFB without OOM kills.

---

## 1. OS, Kernel, Swap & Journald Tuning

### 1.1 ZRAM + Disk Swap Safety Net (`/etc/systemd/zram-generator.conf` or `zram` setup + `/swapfile`)
On 1 GB RAM, disk swap alone causes severe I/O stalls under spikes, while zero swap causes instant kernel OOM-kills. `awxops` configures **hybrid ZRAM + disk swap**:
- **ZRAM (`512 MB`, `zstd`, priority `100`)**: Compresses cold pages in RAM (~3:1 ratio, storing ~512 MB in ~170 MB physical RAM) at memory speed before touching disk.
- **Disk `/swapfile` (`1.5 GB`, `0600`, priority `10`)**: Secondary safety net for unexpected memory bursts (e.g., `apt upgrade`, `wp-cli` updates, Composer).

### 1.2 Kernel Sysctl (`/etc/sysctl.d/99-awxops.conf`)
```ini
# Memory pressure discipline for 1GB VPS
vm.swappiness = 10
vm.vfs_cache_pressure = 50
vm.dirty_background_ratio = 5
vm.dirty_ratio = 10
vm.overcommit_memory = 1              # Required for Redis background operations without premature ENOMEM

# Network & HTTP/2/3 throughput (BBR + socket backlog)
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 4096
net.core.netdev_max_backlog = 4096
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_slow_start_after_idle = 0
net.core.rmem_max = 2500000           # Recommended for HTTP/3 QUIC UDP buffers
net.core.wmem_max = 2500000

# Security hardening
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
```

### 1.3 Systemd Journald Cap (`/etc/systemd/journald.conf.d/99-awxops.conf`)
Keeps 90 days of system logs, such as logins and `sudo`, in at most 500 MB on disk:
```ini
[Journal]
Storage=persistent
SystemMaxUse=500M
SystemMaxFileSize=32M
RuntimeMaxUse=32M
MaxRetentionSec=90day
Compress=yes
```

### 1.4 ZRAM & Swapfile
`awxops` ships its own zram unit instead of depending on `systemd-zram-generator`, which isn't installed everywhere. `/etc/systemd/system/awxops-zram.service`:
```ini
[Unit]
Description=awxops zram swap
After=local-fs.target
Before=swap.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/sbin/modprobe zram num_devices=1
ExecStart=/bin/sh -c 'echo zstd > /sys/block/zram0/comp_algorithm && echo {{ zram_size }} > /sys/block/zram0/disksize && mkswap /dev/zram0 && swapon -p 100 /dev/zram0'
ExecStop=/bin/sh -c 'swapoff /dev/zram0 && echo 1 > /sys/block/zram0/reset'

[Install]
WantedBy=swap.target
```
The swapfile is created with `fallocate` (or `dd` where the filesystem doesn't support it), set to `0600`, formatted with `mkswap`, and added to `/etc/fstab`:
```text
/swapfile none swap sw,pri=10 0 0
```
If `modprobe zram` fails, the zram unit isn't installed and the swapfile grows from `1.5G` to `2G` instead (07 §2.2).

### 1.5 Transparent Huge Pages (`/etc/tmpfiles.d/awxops-thp.conf`)
THP causes latency spikes and memory bloat in Redis and MariaDB:
```text
w /sys/kernel/mm/transparent_hugepage/enabled - - - - never
w /sys/kernel/mm/transparent_hugepage/defrag  - - - - never
```

---

## 2. Nginx Best-Practice Configuration

### 2.1 Main `/etc/nginx/nginx.conf` (1 GB Profile)
Combines WordOps modularity with SlickStack buffer discipline and SpinupWP TLS/header correctness:
```nginx
user www-data;
worker_processes {{ nginx_workers }};    # Rendered as min(cores, 2) on <=1GB RAM (~12-18 MB/worker); `auto` on >=2GB
worker_rlimit_nofile 65535;
pid /run/nginx.pid;
include /etc/nginx/modules-enabled/*.conf;

events {
    worker_connections {{ nginx_worker_connections }};  # 2048 at 1 GB: enough for 1 vCPU without wasting slab memory (tiers in 06)
    multi_accept on;
    use epoll;
}

http {
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 30s;
    keepalive_requests 500;
    types_hash_max_size 2048;
    server_tokens off;                  # Hide Nginx version

    # Buffer & body tuning (prevents excessive per-connection RAM allocation)
    client_max_body_size 64m;
    client_body_buffer_size 16k;
    client_header_buffer_size 2k;
    large_client_header_buffers 4 8k;

    # File descriptor cache (huge speedup for static WordPress assets)
    open_file_cache max={{ open_file_cache_max }} inactive=30s;   # 5000 at 1 GB
    open_file_cache_valid 60s;
    open_file_cache_min_uses 2;
    open_file_cache_errors on;

    include /etc/nginx/mime.types;
    default_type application/octet-stream;

    # Modern TLS 1.2 / 1.3
    # No OCSP stapling: Let's Encrypt shut down OCSP in Aug 2025 and its certs carry no OCSP URL.
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;   # ~40,000 TLS sessions in 10MB
    ssl_session_timeout 1d;
    ssl_session_tickets off;            # Forward secrecy best practice

    # Compression: Gzip (universal on upstream nginx.org & distro builds; Brotli enabled if ngx_brotli is present)
    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;                  # Sweet spot CPU vs ratio on 1 vCPU
    gzip_min_length 256;
    gzip_types text/plain text/css text/xml application/json application/javascript application/rss+xml application/atom+xml image/svg+xml font/woff2;

    # Global Rate Limiting Zones (Brute-force & flood protection)
    limit_req_zone $binary_remote_addr zone=wp_login:10m rate=1r/s;
    limit_req_zone $binary_remote_addr zone=wp_xmlrpc:5m rate=1r/m;   # used only by sites with --xmlrpc=on

    # FastCGI Cache Zone (Default: SSD /var/cache/nginx + Linux Page Cache; max_size=256m on 1GB)
    # Optional `--cache-storage=tmpfs` uses dedicated /var/cache/nginx-tmpfs systemd mount (never /var/run!)
    fastcgi_cache_path {{ fastcgi_cache_dir }} levels=1:2 keys_zone=WORDPRESS:{{ keys_zone_size }} max_size={{ fastcgi_max_size }} inactive={{ fastcgi_inactive }} use_temp_path=off;
    # Cache key ignores tracking-only query strings (utm_*, fbclid, gclid, msclkid).
    # $request_path = URI without its query string. $clean_args = "" when every arg is a tracking arg.
    # Built from $request_uri, not $uri: $uri becomes /index.php after try_files and would collapse every page into one key.
    # Defined inline (not in conf.d/) because the maps must exist before fastcgi_cache_key uses them.
    map $request_uri $request_path {
        "~^(?<p>[^?]*)" $p;
    }
    map $args $clean_args {
        default $args;
        "~^(?:(?:utm_[a-z_]+|fbclid|gclid|msclkid)=[^&]*(?:&|$))+$" "";
    }
    fastcgi_cache_key "$scheme$request_method$host$request_path$clean_args";
    fastcgi_cache_use_stale error timeout invalid_header updating http_500 http_503;
    fastcgi_cache_lock on;
    fastcgi_cache_lock_timeout 5s;
    fastcgi_ignore_headers Cache-Control Expires Set-Cookie;

    # Logging (buffer writes to reduce disk I/O)
    access_log /var/log/nginx/access.log combined buffer=32k flush=5s;
    error_log /var/log/nginx/error.log warn;

    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
```
> **Why disk, not tmpfs (`fastcgi_cache_path`):** Defaulting to SSD-backed `/var/cache/nginx` (`max_size=256m` on 1 GB) lets the Linux kernel Page Cache hold hot HTML in free RAM dynamically while releasing it instantly under memory pressure—avoiding fixed `tmpfs` OOM/overflow risks. Users on slow SD-card SBCs can opt into `--cache-storage=tmpfs`, which mounts a dedicated bounded `/var/cache/nginx-tmpfs` unit (isolated from `/run`).

### 2.2 Security Headers Snippet (`/etc/nginx/snippets/security-headers.conf`)
**Critical SpinupWP Lesson:** In Nginx, any `location` block that uses `add_header` (such as `add_header X-Cache-Status` inside `location ~ \.php$`) **drops all server-level `add_header` directives**.  
Therefore, `awxops` includes `security-headers.conf` explicitly in both the `server` block AND the `location ~ \.php$` / static asset blocks:
```nginx
include /etc/nginx/snippets/security-headers-base.conf;
# Nginx leaves out a header whose value is empty
add_header Content-Security-Policy $awx_csp always;
add_header Content-Security-Policy-Report-Only $awx_csp_report always;
```
`/etc/nginx/snippets/security-headers-base.conf` holds the headers that every response gets. Uploaded SVG and HTML files include it directly, because they have a stricter policy of their own (§2.4):
```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
add_header Strict-Transport-Security $awx_hsts always;   # "max-age=31536000" with HSTS, else ""
add_header Alt-Svc $awx_alt_svc always;                  # 'h3=":443"; ma=86400' on SSL sites, else ""
```
Per-site values come from variables the vhost sets (§2.5), so the shared snippets serve sites with and without HSTS, HTTP/3 or a policy.

### 2.3 WordPress FastCGI Cache Rules (`/etc/nginx/common/wpfc.conf`)
Combines WordOps + SpinupWP + WooCommerce bypass rules. Like every file in `common/`, it is shared by all sites and reads per-site values (`$awx_php_sock`) from the vhost (§2.5):
```nginx
set $skip_cache 0;

# Never cache POST, or URLs with real query args (tracking-only args are ignored via $clean_args)
if ($request_method = POST) { set $skip_cache 1; }
if ($clean_args != "") { set $skip_cache 1; }

# Never cache admin, login, feeds, sitemaps, or WooCommerce dynamic routes
if ($request_uri ~* "/wp-admin/|/wp-json/|/xmlrpc.php|wp-.*\.php|^/feed/|/index\.php|sitemap(_index)?\.xml|/cart/|/checkout/|/my-account/|/addons/") {
    set $skip_cache 1;
}

# Never cache logged-in WordPress users, commenters, or active WooCommerce carts
if ($http_cookie ~* "comment_author|wordpress_[a-f0-9]+|wp-postpass|wordpress_no_cache|wordpress_logged_in|woocommerce_items_in_cart|woocommerce_cart_hash|wp_woocommerce_session_") {
    set $skip_cache 1;
}

location / {
    try_files $uri $uri/ /index.php?$args;
}

location ~ \.php$ {
    try_files $uri =404;
    include fastcgi_params;
    fastcgi_index index.php;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass $awx_php_sock;                 # set per site in the vhost (§2.5)

    # FastCGI Cache Directives
    fastcgi_cache WORDPRESS;
    open_file_cache off;                        # otherwise Nginx sends a popular page for up to 60 s after it was purged
    fastcgi_cache_valid 200 301 302 24h;        # edited content is purged through the awxops queue (§2.6), so long-lived is safe
    fastcgi_cache_valid 404 1m;
    fastcgi_cache_bypass $skip_cache;
    fastcgi_no_cache $skip_cache;

    # Keep buffers lean for 1GB RAM
    fastcgi_buffers 16 16k;
    fastcgi_buffer_size 32k;
    fastcgi_read_timeout 120s;

    include /etc/nginx/snippets/security-headers.conf;
    add_header X-Cache-Status $upstream_cache_status always;
}
```
> **Tracking parameters:** the two `map` blocks in `nginx.conf` (§2.1) let requests with only `?utm_*=`, `?fbclid=`, `?gclid=` or `?msclkid=` hit the cache. A URL with any other argument still bypasses the cache. Trade-off: plugins that read UTM values server-side won't see them on cached hits (JavaScript analytics are unaffected).

### 2.4 WordPress Hardening Rules (`/etc/nginx/common/wp-security.conf`)
Included in every WordPress site vhost, **before** `wpfc.conf`. Nginx uses the first regex location that matches, in file order, so these rules must come first; otherwise `location ~ \.php$` would run `wp-config.php` and `uploads/*.php` instead of denying them (§2.5):
```nginx
# Block dotfiles except ACME /.well-known/
location ~ /\.(?!well-known).* {
    deny all;
    log_not_found off;
}

# Block wp-config copies, database files, credentials, backups, logs & config files, whatever their name
location ~* (?:/(?:readme\.html|license\.txt|error_log|wp-config[^/]*\.(?:php[^/]*|txt))|\.(?:bak|old|orig|save|sw[op]|sql(?:\.(?:tar\.)?(?:gz|bz2|xz|zst|zip|7z))?|db|sqlite3?|mysql|cfg|pass|pwd|conf|dist|inc|ini|log|sh)|~)$ {
    deny all;
    log_not_found off;
}

# Block copies of the whole site or its database left in the web root
location ~* ^/(?:db|database|mysql|sql|dump|wp|wordpress|www|web|website|site|html|htdocs|public_html|backups?|full)(?:[-_.]?[0-9][-_.0-9]*)?\.(?:zip|rar|7z|tar|tgz|tbz2?|txz|(?:tar\.)?(?:gz|bz2|xz|zst))$ {
    deny all;
    log_not_found off;
}

# Block the folders where backup plugins keep copies of the site
location ~* /wp-content/(?:updraft|ai1wm-backups|backup-db|backups|backups-dup-(?:lite|pro)|wpvividbackups|backup-guard|backupwordpress-[^/]*|uploads/(?:backwpup|backupbuddy)[^/]*)(?:/|$) {
    deny all;
    log_not_found off;
}

# PHP under another extension: never run by awxops, so it would be shown as text
location ~* \.(?:phtml|phar|pht|phps|php[0-9]+)(?:/|$) {
    deny all;
}

# Block PHP execution inside uploads, cache & update folders
location ~* /(?:uploads|files|wp-content/(?:uploads|blogs\.dir|cache|upgrade|upgrade-temp-backup))/.*\.php(?:/|$) {
    deny all;
}

# Block internal scripts that are only ever included by other files
location ~* /wp-includes/(?!js/tinymce/wp-tinymce\.php$|ms-files\.php$).*\.php$ {
    deny all;
}
location ~* /wp-admin/includes/ {
    deny all;
}
location ~* /wp-install\.php$ {
    deny all;
}

# The web installer only works until awxops or `awxops sync` finds WordPress installed
location ~* /wp-admin/(?:install|setup-config)\.php$ {
    if ($awx_allow_install = "0") {
        return 403;
    }
    try_files $uri =404;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass $awx_php_sock;
    fastcgi_param PHP_ADMIN_VALUE $awx_php_admin_value;
    include /etc/nginx/snippets/security-headers.conf;
}

# Rate-limit wp-login.php against credential stuffing
location = /wp-login.php {
    limit_req zone=wp_login burst=5 nodelay;
    limit_req_status 429;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass $awx_php_sock;
    fastcgi_param PHP_ADMIN_VALUE $awx_php_admin_value;
    include /etc/nginx/snippets/security-headers.conf;
}

# Block xmlrpc.php by default (toggleable via `awxops site update --xmlrpc=on`)
location = /xmlrpc.php {
    if ($awx_xmlrpc = "0") {
        return 403;
    }
    limit_req zone=wp_xmlrpc burst=2 nodelay;
    limit_req_status 429;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass $awx_php_sock;
    fastcgi_param PHP_ADMIN_VALUE $awx_php_admin_value;
    include /etc/nginx/snippets/security-headers.conf;
}

# Scripts inside an uploaded SVG or HTML file would run as part of this site
location ~* ^(?:/[^/]+)?/(?:wp-content/(?:uploads|blogs\.dir)|uploads|files)/.*\.svgz?$ {
    log_not_found off;
    include /etc/nginx/snippets/security-headers-base.conf;
    add_header Content-Security-Policy "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; sandbox" always;
    add_header Cache-Control "public, max-age=15552000, immutable";
}
location ~* ^(?:/[^/]+)?/(?:wp-content/(?:uploads|blogs\.dir)|uploads|files)/.*\.(?:html?|xhtml|shtml|xht|mht(?:ml)?)$ {
    include /etc/nginx/snippets/security-headers-base.conf;
    add_header Content-Security-Policy "default-src 'none'; sandbox" always;
    add_header Content-Disposition "attachment" always;
}

# Static asset caching
location ~* \.(?:css|js|jpg|jpeg|gif|png|webp|avif|svg|ico|woff2?|ttf|eot)$ {
    log_not_found off;
    include /etc/nginx/snippets/security-headers.conf;
    add_header Cache-Control "public, max-age=15552000, immutable";
}
```
`common/wp-security-auth.conf` comes from the same template. It is for sites with `secure --wp-admin` and adds the password to `wp-login.php` and `/wp-admin/`, except `admin-ajax.php`.

To offer a blocked file for download, or to let an uploaded HTML page open in the browser, add a `location = /path/file` or `location ^~ /path/` block to a `.conf` file in `/var/www/<domain>/conf/nginx/`. Those win over the regex rules above.

PHP and HTML sites use `common/locations.conf` instead. It blocks database dumps and backup copies too, but not logs, configs or scripts, which such sites may publish on purpose.

### 2.5 WordPress Site Vhost (`/etc/nginx/sites-available/<domain>`)
Rendered from `templates/nginx/sites/vhost-wp.conf`. Example for `--wpfc -le`:
```nginx
server {
    listen 80;
    listen [::]:80;
    server_name {{ domain }} www.{{ domain }};

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/{{ domain }}/htdocs;
    }
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    listen 443 quic;                  # reuseport lives on the default server, below
    listen [::]:443 quic;
    http2 on;
    http3 on;
    server_name {{ domain }} www.{{ domain }};

    root /var/www/{{ domain }}/htdocs;
    index index.php index.html;

    access_log /var/www/{{ domain }}/logs/access.log combined buffer=32k flush=5s if=$awx_access_log;
    error_log  /var/www/{{ domain }}/logs/error.log warn;

    ssl_certificate     {{ ssl_cert_path }};
    ssl_certificate_key {{ ssl_key_path }};

    # Per-site values read by the shared snippet and common/ files
    set $awx_php_sock "unix:/run/php/php{{ php_version }}-fpm-{{ site_slug }}.sock";
    set $awx_hsts     "{{ hsts_value }}";          # "" with --hsts=off
    set $awx_alt_svc  'h3=":443"; ma=86400';

    # Hardening switches of this site (04 §2.2), read by conf.d/02-awxops-security.conf
    set $awx_site     "{{ domain }}";
    set $awx_waf_mode "block";                     # block | log | off
    # … $awx_waf_skip, $awx_waf_path_ok, $awx_limits, $awx_login_ok, $awx_cf_only, $awx_csp, $awx_csp_report
    include /etc/nginx/common/request-guard.conf;

    include /etc/nginx/snippets/security-headers.conf;

    # Order matters: Nginx uses the first regex location that matches, in file order.
    include /etc/nginx/common/wp-security.conf;            # 1. deny and rate-limit rules
    include /etc/nginx/common/wpfc.conf;                   # 2. cache rules + location ~ \.php$
    include /var/www/{{ domain }}/conf/nginx/*.conf;      # 3. user includes, last
}
```
- **Include order is part of the contract**, and the E2E rule tests (02 §5) check it. User files come last, so a user's regex location can't override the deny rules; user prefix locations (`location /app/`) work as usual.
- **Without SSL**, the port-80 block carries the whole site (root, variables, includes) and `$awx_alt_svc` is empty.
- **Older Nginx:** the template follows `nginx -V`, not the release name (02 §4.6). Below 1.25 (distro Nginx on Ubuntu 22.04/24.04 and Debian 12) it renders `listen 443 ssl http2;` and leaves out `http2 on`, `http3 on` and the QUIC `listen` lines. QUIC lines are also left out of any build without `http_v3_module`, and then `$awx_alt_svc` is empty.

The catch-all default server (`/etc/nginx/conf.d/00-default-server.conf`) answers requests for unknown hosts and holds the one `reuseport` that QUIC needs. Nginx allows `reuseport` only once per address and port, so it can't go in the site vhosts:
```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    listen 443 quic reuseport default_server;
    listen [::]:443 quic reuseport default_server;
    ssl_reject_handshake on;          # no certificate needed; unknown SNI gets a TLS alert
    return 444;
}
```

**Visitor IPs behind Cloudflare** (`/etc/nginx/conf.d/01-cloudflare-realip.conf`): one `set_real_ip_from` per Cloudflare range, plus `real_ip_header CF-Connecting-IP`. Without it, `$binary_remote_addr` and the access logs hold Cloudflare's address, and rate limits hit every visitor behind it. The header is ignored from any other address, so it can't be forged by connecting to the server directly. Nginx accepts only one `real_ip_header` per level, so the file is left out if another file in `conf.d/` (or a hand-edited `nginx.conf`) sets it. The ranges are built into `awxops`, and the nightly job (05 §2.3) refreshes them from [Cloudflare](https://www.cloudflare.com/ips/). A download that doesn't look like a full list of public ranges is ignored. `/etc/nginx/conf.d/01-awxops-cloudflare-ranges.conf` holds the same ranges for `--cloudflare-only`.

**Request filter and limits**: `/etc/nginx/conf.d/02-awxops-security.conf` holds one `map` per filter rule, the rate-limit zones, the request size limits and the access rules, once for all sites (05 §1). Its comments explain each pattern. It also sets `client_header_timeout 15s`, `client_body_timeout 30s` and `send_timeout 30s`, unless `nginx.conf` or another file does. `/etc/nginx/common/request-guard.conf` applies it in every vhost, before the page cache and PHP:
```nginx
access_log /var/log/awxops/waf/waf.log awxops_waf if=$awx_waf_action;
# Only while `secure --log-access` is on
access_log /var/log/awxops/forward/access.log awxops_forward buffer=32k flush=5s if=$awx_forward_log;

if ($awx_origin_denied) { return 403; }
if ($awx_login_denied) { return 403; }
if ($awx_waf_action = block) { return 403; }
if ($awx_body_too_large) { return 413; }

limit_req zone=awx_api burst=60 nodelay;
limit_req zone=awx_batch burst=20 nodelay;
limit_req zone=awx_ajax burst=60 nodelay;
limit_req zone=awx_comment burst=5 nodelay;
limit_req_status 429;
limit_conn awx_conn 60;
limit_conn_status 429;
```

### 2.6 FastCGI Cache Purging
PHP can't purge the cache itself: cache files belong to `www-data` in `0700` directories, and `open_basedir` keeps PHP out of `/var/cache/nginx` anyway. So purging is split in two:

1. **The mu-plugin** `wp-content/mu-plugins/awxops-purge.php` (installed on `--wpfc` sites) appends one URL per line to `/var/www/<domain>/tmp/purge.queue` under `flock`, or the single word `ALL`. It queues:
   - post published, updated, trashed or unpublished: the post's URL, the home page, its category and tag archives, and the feed;
   - comment approved, edited or deleted: the post's URL;
   - theme switch, Customizer save, menu change, plugin or core update: `ALL`.
   If Awesome Cache on Cloudflare is active, the same request also fires `weo_purge` with those URLs, or `weo_purge_all` for `ALL`. Duplicate Cloudflare purges from that plugin's own content hooks collapse into one shutdown batch.
2. **`awxops-purge@<domain>.path`** watches that file (`PathChanged=`) and starts `awxops-purge@<domain>.service`, which runs `awxops clean --fastcgi --queue <domain>` as root. That command:
   - renames the queue to `purge.queue.<pid>` so new lines go to a fresh file, then opens it with `O_NOFOLLOW`, refusing anything that isn't a regular file owned by the site user, or is over 1 MB;
   - uses only the **path** of each URL. The host is always the site's own domain and its `www.` form, so a site can purge only its own pages;
   - for each path, builds the cache keys (`$scheme$request_method$host$request_path` for `http`/`https`, `GET`/`HEAD`, apex/`www`), takes the `md5` of each, and deletes `<cache_dir>/<last char>/<2 chars before it>/<md5>` (the `levels=1:2` layout);
   - for `ALL`, walks the cache directory and deletes every file whose `KEY:` header line has this site's host.
   The queue worker does not call Cloudflare again: the mu-plugin already asked for the edge purge. A manual `awxops clean --fastcgi` does call `wp weo purge --all` when that WP-CLI command exists.

Cached pages always have an empty `$clean_args` (pages with real query args aren't cached), which is why the key can be built from the path alone. A URL requested with different percent-encoding from the one WordPress emits isn't purged and expires on its TTL instead.

---

## 3. PHP-FPM & OPcache Tuning (1 GB Profile)

### 3.1 `php.ini` Overrides (`/etc/php/<ver>/fpm/conf.d/99-awxops.ini`)
```ini
[PHP]
date.timezone = Asia/Kolkata          ; From [general].timezone; also written to conf.d/99-awxops-timezone.ini
memory_limit = 128M                   ; Per-request cap. --woo sites get 256M in their pool (§3.2)
max_execution_time = 120
max_input_time = 60
max_input_vars = 3000
upload_max_filesize = 64M
post_max_size = 64M
expose_php = Off
cgi.fix_pathinfo = 0

; disable_functions is set per pool (§3.2), not here, so one site can be relaxed without relaxing all.

[opcache]
opcache.enable = 1
opcache.enable_cli = 0                ; Save RAM on short-lived WP-CLI runs
opcache.memory_consumption = 96       ; 96MB shared across workers in pool
opcache.interned_strings_buffer = 16
opcache.max_accelerated_files = 10000
opcache.revalidate_freq = 60          ; Check timestamps every 60s (cuts stat() syscalls)
opcache.validate_timestamps = 1
opcache.save_comments = 1             ; Required by WordPress annotations/REST/WooCommerce
opcache.validate_permission = 1       ; All pools of one PHP version share this cache: a pool can't run cached scripts it couldn't read
opcache.restrict_api = /usr/lib/awxops/opcache-api-disabled/   ; never exists, so no site can call opcache_get_status() or opcache_reset()
opcache.jit = tracing
opcache.jit_buffer_size = 16M         ; Modest JIT buffer safe for 1GB RAM
```

### 3.2 PHP-FPM Pool (`/etc/php/<ver>/fpm/pool.d/<site_slug>.conf`)
```ini
[{{ site_slug }}]
user = {{ site_user }}
group = {{ site_user }}

listen = /run/php/php{{ php_version }}-fpm-{{ site_slug }}.sock
listen.owner = {{ site_user }}
listen.group = www-data
listen.mode = 0660

; 1GB RAM optimization: ondemand spawns 0 workers when idle, caps peak strictly
pm = ondemand
pm.max_children = {{ pm_max_children }} ; from the global worker budget (7 at 1 GB, see 02 §4.1)
pm.process_idle_timeout = 10s
pm.max_requests = 500                 ; Recycles workers to prevent plugin memory leaks

; Health & monitoring integration
pm.status_path = /fpm-status-{{ site_slug }}
ping.path = /fpm-ping
request_terminate_timeout = 120s
request_slowlog_timeout = 10s
slowlog = /var/www/{{ domain }}/logs/php-slow.log

; Security sandboxing. Each site gets its own temp dir (`0700`, owned by the site user).
; Sessions stay in `tmp/`. Uploads and PHP temp files use `tmp/wp` (`WP_TEMP_DIR`).
; Shared /tmp is deliberately excluded: it would let one site read another's sessions and in-progress uploads.
php_admin_value[open_basedir] = /var/www/{{ domain }}/htdocs:/var/www/{{ domain }}/tmp:/usr/share/php
php_admin_value[session.save_path] = /var/www/{{ domain }}/tmp
php_admin_value[upload_tmp_dir] = /var/www/{{ domain }}/tmp/wp
php_admin_value[sys_temp_dir] = /var/www/{{ domain }}/tmp/wp
env[TMPDIR] = /var/www/{{ domain }}/tmp/wp

; Block common shell-execution functions. A speed bump, not a sandbox: the per-site Linux user is the real boundary.
; WP-CLI is unaffected (it reads the CLI php.ini). A site that needs shell access gets a pool without this line.
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,show_source

; --woo sites only:
; php_admin_value[memory_limit] = 256M
```
> **Note:** For a single-site high-traffic 1 GB server (`--pm=dynamic`), `awxops` switches to `pm = dynamic`, `pm.start_servers = 1`, `pm.min_spare_servers = 1`, `pm.max_spare_servers = 2`, `pm.max_children = 7`. One warm worker cuts cold-spawn latency and raises idle by about 40 MB (to ~366 MB), inside the `< 400 MB` gate; two warm workers would break it. Peak is unchanged.

### 3.3 PHP-FPM Master & systemd Drop-in
`/etc/php/<ver>/fpm/php-fpm.conf`, rendered whole in place of the distro file:
```ini
[global]
pid = /run/php/php{{ php_version }}-fpm.pid
error_log = /var/log/php{{ php_version }}-fpm.log
emergency_restart_threshold = 5
emergency_restart_interval = 1m
process_control_timeout = 10s         ; a reload waits at most 10s for running requests (05 §2.2)
include = /etc/php/{{ php_version }}/fpm/pool.d/*.conf
```
The distro's default `www` pool (`pool.d/www.conf`) is removed, because it would spawn workers outside the budget.

`/etc/systemd/system/php<ver>-fpm.service.d/awxops.conf`, on every architecture:
```ini
[Service]
# Cap glibc malloc arenas: cuts RSS fragmentation on multi-core servers (07 §2.2)
Environment=MALLOC_ARENA_MAX=2
# If the kernel OOM killer runs anyway, it takes a PHP worker before MariaDB
OOMScoreAdjust=300

# What a hacked site can do to the rest of the server
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_FOWNER CAP_KILL CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_SYS_NICE CAP_SYS_RESOURCE
ProtectSystem=full
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
InaccessiblePaths=-/etc/awxops -/var/lib/awxops/awxops.db -/var/backups/awxops
```
`NoNewPrivileges` is left out if the server's mail program needs its setuid or setgid bit, because PHP's `mail()` would stop working.

---

## 4. MariaDB Low-Memory Configuration (`/etc/mysql/mariadb.conf.d/99-awxops.cnf`)

Default MariaDB configurations easily consume **350–450 MB** at idle due to `performance_schema` and oversized buffers. On 1 GB RAM, `awxops` enforces:
```ini
[mysqld]
# Identity, Charset & Security
bind-address = 127.0.0.1
skip-name-resolve = 1
local-infile = 0
character-set-server = utf8mb4
collation-server = utf8mb4_unicode_ci

# Crucial RAM Savings for 1GB Benchmark (auto-scales on 2GB+ via `awxops stack tune`)
performance_schema = OFF              # Saves ~80-120MB RAM on <=2GB; ON at >=4GB
innodb_buffer_pool_size = 128M
innodb_log_file_size = 32M
innodb_log_buffer_size = 8M
innodb_flush_log_at_trx_commit = 2    # Dramatic SSD write speedup, safe for WP (--strict-acid sets 1)
# innodb_flush_method is left unset when O_DIRECT is supported (Linux default on MariaDB 10.6+; deprecated from 11.0).
# On ARM/ARM64 SBC/SD/eMMC storage where O_DIRECT fails the probe, awxops warns and sets `innodb_flush_method = fsync`.
innodb_io_capacity = 400              # Auto-tuned: 1000 for NVMe, 400 SSD, 200 HDD
innodb_io_capacity_max = 800
aria_pagecache_buffer_size = 16M      # MariaDB internal temp-table engine buffer

# Connection & Per-Thread Buffers (keep small: multiplied per connection!)
max_connections = 30
thread_cache_size = 8
table_open_cache = 400
table_definition_cache = 400
tmp_table_size = 16M
max_heap_table_size = 16M
sort_buffer_size = 512K
read_buffer_size = 256K
read_rnd_buffer_size = 512K
join_buffer_size = 512K

# Disable legacy query cache (causes mutex contention)
query_cache_type = 0
query_cache_size = 0

# Slow query log for diagnostics
slow_query_log = 1
long_query_time = 2.0
slow_query_log_file = /var/log/mysql/mariadb-slow.log
```

`/etc/systemd/system/mariadb.service.d/awxops.conf`:
```ini
[Service]
# Cap glibc malloc arenas so RSS stays predictable on multi-core servers (07 §2.2)
Environment=MALLOC_ARENA_MAX=2
```

---

## 5. Redis Cache Configuration (`/etc/redis/awxops.conf`)

A classic WordOps/Redis failure mode on 1 GB RAM is **Redis RDB `BGSAVE` calling `fork()`**, doubling memory usage under copy-on-write and triggering an OOM kill. Since `awxops` uses Redis strictly as a volatile object/page cache, it writes the settings below to `/etc/redis/awxops.conf` and appends `include /etc/redis/awxops.conf` as the last line of the distro `redis.conf`. Redis keeps the last value it reads, so these win:
```conf
# Listen on Unix socket only (faster than TCP 127.0.0.1, zero network exposure)
port 0
unixsocket /run/redis/redis-server.sock
unixsocketperm 770

# Hard RAM Ceiling
maxmemory 64mb
maxmemory-policy allkeys-lru
maxmemory-samples 5

# Disable disk snapshots & AOF for pure cache workloads (prevents fork() OOM spikes!)
save ""
appendonly no

# Connection & latency hygiene
timeout 300
tcp-keepalive 60
databases 64                          # one database per site, 0 reserved (06 §3.6)
lazyfree-lazy-eviction yes
lazyfree-lazy-expire yes
activedefrag yes                      # Prevents jemalloc memory fragmentation over time
```
> `www-data` and per-site `awx_*` PHP-FPM users are added to the `redis` group so they can connect cleanly over `/run/redis/redis-server.sock` without opening TCP port `6379`. Every site can reach the whole instance: per-site databases keep caches apart, but they are not a security boundary (06 §3.6).

---

### 5.1 One Instance per Site (`/etc/awxops-redis/<site user>.conf`)
WordPress sites with `--redis-isolation` (05 §1, layer 3) use their own instance, started by `awxops-redis@<site user>.service`. The config isn't in `/etc/redis`, because that folder is closed to other users:
```conf
# Managed by awxops: object cache of one site. Only its own Linux users can open the socket.
port 0
unixsocket /run/awxops-redis/awx_example_com/redis.sock
unixsocketperm 770
supervised systemd
dir /run/awxops-redis/awx_example_com
maxmemory {{ maxmemory_mb }}mb
maxmemory-policy allkeys-lru
save ""
appendonly no
timeout 300
databases 64
```

---

## 6. Logrotate & System WP-Cron (1 GB Hygiene)

### 6.1 Logrotate (`/etc/logrotate.d/awxops`)
Prevents Nginx, PHP slow logs, MariaDB slow logs, and `awxops` logs from exhausting small VPS disks:
```text
# Long enough to find out how somebody got in: [security].log_days in /etc/awxops/config.toml
/var/www/*/logs/*.log /var/log/awxops/*.log {
    daily
    rotate 90
    maxage 90
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid) || true
    endscript
}
/var/log/mysql/mariadb-slow.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
}
```

`/etc/logrotate.d/awxops-waf`, for the request filter's log:
```conf
# The awxops monitor also runs this between the daily rotations once the log passes maxsize
/var/log/awxops/waf/*.log {
    daily
    maxsize 10M
    # 30 days, unless a flood of requests fills 300 files first
    rotate 300
    maxage 30
    missingok
    notifempty
    compress
    sharedscripts
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid) || true
    endscript
}
# Only a buffer for rsyslog; the sites' own logs are kept for longer
/var/log/awxops/forward/*.log {
    daily
    maxsize 50M
    rotate 1
    missingok
    notifempty
    sharedscripts
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid) || true
    endscript
}
```

### 6.2 System WP-Cron (`DISABLE_WP_CRON` + `awxops-wpcron.timer`)
Visitor-triggered `wp-cron.php` causes unexpected PHP-FPM worker spikes and interferes with FastCGI caching. On WordPress creation, `awxops` sets `define('DISABLE_WP_CRON', true);` in `wp-config.php`.

Every `5m`, `awxops-wpcron.timer` starts `awxops-wpcron.service`, which runs `awxops cron run`. That command works through the active WordPress sites one at a time, so PHP spawns never pile up. For each site it drops to the site's own user before calling WP-CLI:

```bash
runuser -u awx_<slug> -- env HOME=/var/www/<domain>/tmp TMPDIR=/var/www/<domain>/tmp/wp WP_CLI_CACHE_DIR=/var/www/<domain>/tmp/wp-cli \
  timeout 300 nice -n 15 wp cron event run --due-now --path=/var/www/<domain>/htdocs
```

- **Never root.** Cron events run plugin code, so a compromised plugin gets only that site's permissions, the same as it has under PHP-FPM.
- **No `--allow-root`.** WP-CLI refuses to run as root without that flag, so leaving it out turns any code path that forgets to drop privileges into a loud failure instead of a silent root run.
- **One stuck site can't block the rest.** `timeout 300` ends it, the failure is logged and alerted, and the loop moves on.
- Under `--pool=shared`, events run as the shared pool's user.

---

## 7. Security Service Configs

### 7.1 SSH (`/etc/ssh/sshd_config.d/00-awxops.conf`, written by `awxops secure --ssh`)
For most options sshd keeps the **first** value it reads, and it reads `sshd_config.d/*.conf` in name order. The file is named `00-` so it wins over cloud images' `50-cloud-init.conf`, which often sets `PasswordAuthentication yes`.
```text
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
```
- `--allowpassword` leaves out the `PasswordAuthentication no` line.
- `awxops` refuses to turn off password login unless `root` or a sudo user has a non-empty `authorized_keys`, so it can't lock you out.
- The file is checked with `sshd -t` before `sshd` is reloaded.

### 7.2 Firewall (UFW)
```bash
ufw default deny incoming
ufw default allow outgoing
ufw allow {{ ssh_port }}/tcp
ufw allow 80/tcp
ufw allow 443/tcp
ufw allow 443/udp        # HTTP/3
```
- Port `22222` (or `[general].tools_port`) uses a self-signed TLS cert under `/etc/awxops/ssl/backend/` and emits `deny all;` until both `secure --auth` and `secure --ip` are configured. UFW allows it only for the `secure --ip` allowlist (`ufw allow from <cidr> to any port <port> proto tcp`). Changing `--port` migrates the vhost filename, listen port, and `/etc/awxops/htpasswd/<port>` together while preserving the IP allowlist.
- `secure --sshport` adds the new port, reloads `sshd`, checks it is listening, and only then removes the old rule.
- Fail2Ban bans through its own `nftables` table, separate from UFW's rules, so the two don't interfere.

### 7.3 Fail2Ban (`/etc/fail2ban/jail.d/awxops.conf`)
```ini
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports
bantime = 1h
findtime = 10m
maxretry = 5
dbpurgeage = 1d

[sshd]
enabled = true
port = {{ ssh_port }}
backend = systemd

# The website jails read Nginx's log files; Ubuntu 24.04 defaults to the systemd journal.
# They skip private addresses: a load balancer on one would otherwise be banned for its visitors.
[nginx-http-auth]
enabled = true
backend = auto
ignoreip = %(default/ignoreip)s 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
logpath = /var/log/nginx/error.log
          /var/www/*/logs/error.log

[awxops-wplogin]
enabled = true
filter = awxops-wplogin
port = http,https
backend = auto
ignoreip = %(default/ignoreip)s 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
logpath = /var/log/nginx/access.log
          /var/www/*/logs/access.log
findtime = 2m
maxretry = 8

# These 404s are only in the access logs. The filter's own webmail list also has `mail`, which
# would ban visitors who follow broken links such as /mail-order/.
[nginx-botsearch]
enabled = true
filter = nginx-botsearch[webmail="roundcube|horde|(v-?)?webmail"]
port = http,https
backend = auto
ignoreip = %(default/ignoreip)s 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
logpath = /var/log/nginx/access.log
          /var/www/*/logs/access.log

# Requests that the request filter blocked: a visitor may trip a rule once, a scanner keeps going
[awxops-waf]
enabled = true
filter = awxops-waf
port = http,https
backend = auto
ignoreip = %(default/ignoreip)s 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7
logpath = /var/log/awxops/waf/waf.log
findtime = 10m
maxretry = 10
```
`/etc/fail2ban/filter.d/awxops-waf.conf`:
```ini
[Definition]
# Only blocked requests count. In log-only mode a site is still finding out which rules fit.
failregex = ^\s*<HOST> site=\S+ action=block rule=
ignoreregex =
```
`/etc/fail2ban/jail.d/00-awxops.conf`:
```ini
# Fail2Ban's own default, written out because the website jails in awxops.conf add to it.
# Don't edit: to never ban an address, set ignoreip under [DEFAULT] in /etc/fail2ban/jail.local.
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
```
`/etc/fail2ban/filter.d/awxops-wplogin.conf`:
```ini
[Definition]
# A failed WordPress login re-renders the form (200); a successful one redirects (302). 429 = already rate-limited.
# Fail2Ban cuts the date out before matching, so the brackets are empty.
failregex = ^<HOST> \S+ \S+ \[[^\]]*\] "POST /wp-login\.php[^"]*" (?:200|429)
ignoreregex =
```
- `backend = auto` for the website jails: Ubuntu 24.04 sets `backend = systemd` for every jail, and with it `logpath` is ignored and nothing is ever banned.
- `ignoreip`: `%(default/ignoreip)s` keeps the admin's own list from `jail.local`. It must be defined somewhere or Fail2Ban won't start, so `00-awxops.conf` sets it with the lowest priority.
- A jail without any log file also stops Fail2Ban, and SSH protection with it. `stack install --fail2ban` and `stack purge --nginx` therefore create empty logs in `/var/log/nginx`.
- `awxops sync` rewrites these files and keeps the SSH port. Put local changes in `/etc/fail2ban/jail.local`.
- Behind a load balancer or another proxy, see [USAGE §3.7](USAGE.md#cloudflare-load-balancers-and-other-proxies).
- `backend = systemd` for `sshd`: Debian 12 and 13 have no `/var/log/auth.log` by default, only the journal. It needs `python3-systemd`, which `--fail2ban` installs.
- Log globs are expanded when Fail2Ban starts, so `site create` and `site delete` run `fail2ban-client reload`.
