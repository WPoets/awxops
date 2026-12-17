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
Prevents `systemd-journald` from consuming 100+ MB of `/var/log/journal` cache/RAM on small VPS disks:
```ini
[Journal]
SystemMaxUse=100M
RuntimeMaxUse=32M
MaxRetentionSec=14day
Compress=yes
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
    worker_connections 2048;            # Sufficient for 1 vCPU without wasting slab memory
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
    open_file_cache max=5000 inactive=30s;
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
    limit_req_zone $binary_remote_addr zone=wp_xmlrpc:5m rate=1r/m;
    limit_conn_zone $binary_remote_addr zone=addr_conn:10m;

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
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
# HSTS added conditionally when --hsts or SSL is active:
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
```

### 2.3 WordPress FastCGI Cache Rules (`/etc/nginx/common/wpfc.conf`)
Combines WordOps + SpinupWP + WooCommerce bypass rules:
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
    fastcgi_pass unix:/run/php/php{{ php_version }}-fpm-{{ site_slug }}.sock;

    # FastCGI Cache Directives
    fastcgi_cache WORDPRESS;
    fastcgi_cache_valid 200 301 302 24h;        # nginx-helper purges edited posts, so long-lived is safe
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
Included in every WordPress site vhost:
```nginx
# Block dotfiles except ACME /.well-known/
location ~ /\.(?!well-known).* {
    deny all;
    access_log off;
    log_not_found off;
}

# Block sensitive WordPress & backup files
location ~* /(?:wp-config\.php|wp-config-sample\.php|readme\.html|license\.txt|debug\.log|\.(?:bak|conf|dist|fla|in[ci]|log|psd|sh|sql|sw[op]))$ {
    deny all;
    access_log off;
    log_not_found off;
}

# Block PHP execution inside uploads & wp-content/cache
location ~* /(?:uploads|files|wp-content/uploads)/.*\.php$ {
    deny all;
}

# Rate-limit wp-login.php against credential stuffing
location = /wp-login.php {
    limit_req zone=wp_login burst=5 nodelay;
    limit_req_status 429;
    include fastcgi_params;
    fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    fastcgi_pass unix:/run/php/php{{ php_version }}-fpm-{{ site_slug }}.sock;
    include /etc/nginx/snippets/security-headers.conf;
}

# Block xmlrpc.php by default (toggleable via `awxops site update --xmlrpc=on`)
location = /xmlrpc.php {
    deny all;
    access_log off;
    log_not_found off;
}

# Static asset caching + suppress noisy logs
location ~* \.(?:css|js|jpg|jpeg|gif|png|webp|avif|svg|ico|woff2?|ttf|eot)$ {
    expires 180d;
    access_log off;
    log_not_found off;
    include /etc/nginx/snippets/security-headers.conf;
    add_header Cache-Control "public, immutable";
}
```

---

## 3. PHP-FPM & OPcache Tuning (1 GB Profile)

### 3.1 `php.ini` Overrides (`/etc/php/<ver>/fpm/conf.d/99-awxops.ini`)
```ini
[PHP]
memory_limit = 128M                   ; Hard per-request cap (256M only if --woo flag used)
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

; Security sandboxing. Each site gets its own temp dir (0750, owned by the site user).
; Shared /tmp is deliberately excluded: it would let one site read another's sessions and in-progress uploads.
php_admin_value[open_basedir] = /var/www/{{ domain }}/htdocs:/var/www/{{ domain }}/tmp:/usr/share/php
php_admin_value[session.save_path] = /var/www/{{ domain }}/tmp
php_admin_value[upload_tmp_dir] = /var/www/{{ domain }}/tmp
php_admin_value[sys_temp_dir] = /var/www/{{ domain }}/tmp
env[TMPDIR] = /var/www/{{ domain }}/tmp

; Block common shell-execution functions. A speed bump, not a sandbox: the per-site Linux user is the real boundary.
; WP-CLI is unaffected (it reads the CLI php.ini). A site that needs shell access gets a pool without this line.
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,show_source
```
> **Note:** For a single-site high-traffic 1 GB server (`--pm=dynamic`), `awxops` switches to `pm = dynamic`, `pm.start_servers = 2`, `pm.min_spare_servers = 1`, `pm.max_spare_servers = 3`, `pm.max_children = 7` to eliminate cold-spawn latency while staying inside the same RAM ceiling.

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
innodb_flush_method = O_DIRECT        # Avoids double-buffering in OS page cache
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

---

## 5. Redis Cache Configuration (`/etc/redis/redis.conf` override)

A classic WordOps/Redis failure mode on 1 GB RAM is **Redis RDB `BGSAVE` calling `fork()`**, doubling memory usage under copy-on-write and triggering an OOM kill. Since `awxops` uses Redis strictly as a volatile object/page cache:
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

## 6. Logrotate & System WP-Cron (1 GB Hygiene)

### 6.1 Logrotate (`/etc/logrotate.d/awxops`)
Prevents Nginx, PHP slow logs, MariaDB slow logs, and `awxops` logs from exhausting small VPS disks:
```text
/var/www/*/logs/*.log /var/log/awxops/*.log /var/log/mysql/mariadb-slow.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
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
runuser -u awx_<slug> -- env HOME=/var/www/<domain>/tmp WP_CLI_CACHE_DIR=/var/www/<domain>/tmp/wp-cli \
  timeout 300 nice -n 15 wp cron event run --due-now --path=/var/www/<domain>/htdocs
```

- **Never root.** Cron events run plugin code, so a compromised plugin gets only that site's permissions, the same as it has under PHP-FPM.
- **No `--allow-root`.** WP-CLI refuses to run as root without that flag, so leaving it out turns any code path that forgets to drop privileges into a loud failure instead of a silent root run.
- **One stuck site can't block the rest.** `timeout 300` ends it, the failure is logged and alerted, and the loop moves on.
- Under `--pool=shared`, events run as the shared pool's user.
