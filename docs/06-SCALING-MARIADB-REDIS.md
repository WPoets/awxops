# Dynamic Multi-RAM Scaling, MariaDB Optimization & Redis Best Practices

While **1 GB RAM** is the baseline efficiency benchmark for `awxops`, servers provisioned with **more RAM (2 GB, 4 GB, 8 GB, 16 GB+)** must not stay constrained by 1 GB limits. `awxops` inspects actual system hardware (`/proc/meminfo`, CPU core count, NVMe vs SATA rotational disk flag) at `stack install` and `awxops stack tune` time to compute optimal parameters automatically.

---

## 1. Dynamic RAM & CPU Auto-Scaling Engine

Instead of rigid static files, `awxops` uses **continuous formulas bounded by safety caps** (and mapped to readable tier defaults below). Re-running `awxops stack tune --profile=auto --apply` after resizing a VPS recalculates and safely reloads all services.

### Multi-Tier Resource Allocation Matrix

*The buffer pool, `innodb_log_file_size`, Redis `maxmemory` and PHP worker rows are generated from the formulas in the next section; the other rows are tier lookups. Don't edit the generated rows by hand: change the formula.*

| Parameter | **1 GB** *(Benchmark)* | **2 GB** | **4 GB** | **8 GB** | **16 GB+** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ZRAM (`zstd`)** | 512 MB | 512 MB | 1 GB | 2 GB | 2 GB |
| **Disk `/swapfile`** | 1.5 GB | 2 GB | 2 GB | 2 GB | 4 GB |
| **Nginx `worker_processes`** | `min(cores, 2)` (`1`–`2`) | `auto` | `auto` | `auto` | `auto` |
| **Nginx `worker_connections`** | `2048` | `4096` | `4096` | `8192` | `8192` |
| **Nginx `fastcgi_cache` `keys_zone`** | `10m` | `20m` | `40m` | `64m` | `128m` |
| **Nginx `fastcgi_cache` `max_size`** | `256m` (SSD) | `512m` (SSD) | `1g` (SSD) | `2g` (SSD) | `4g` (SSD) |
| **Nginx `open_file_cache` `max`** | `5000` | `10000` | `20000` | `50000` | `100000` |
| **PHP-FPM default `pm`** | `ondemand` | `dynamic` | `dynamic` | `dynamic` | `dynamic` |
| **PHP-FPM global `max_children`** | `7` | `14` | `33` | `56` | `154` |
| **PHP-FPM global `max_children` (WooCommerce present)** | `5` | `10` | `24` | `41` | `112` |
| **PHP `memory_limit` (WP / Woo)** | `128M` / `256M` | `256M` / `256M` | `256M` / `512M` | `512M` / `512M` | `512M` / `512M` |
| **PHP OPcache `memory_consumption`** | `96` MB | `128` MB | `192` MB | `256` MB | `512` MB |
| **PHP OPcache `max_accelerated_files`** | `10000` | `20000` | `32531` | `65407` | `100000` |
| **PHP OPcache `jit_buffer_size`** | `16M` | `32M` | `64M` | `128M` | `128M` |
| **MariaDB `innodb_buffer_pool_size`** | `128M` | `512M` | `1024M` (1G) | `2560M` (2.5G) | `5120M` (5G) |
| **MariaDB `innodb_log_file_size`** | `32M` | `128M` | `256M` | `640M` | `1024M` |
| **MariaDB `max_connections`** | `30` | `60` | `100` | `150` | `250` |
| **MariaDB `performance_schema`** | `OFF` | `OFF` | `ON` | `ON` | `ON` |
| **Redis `maxmemory`** | `64mb` | `128mb` | `256mb` | `512mb` | `1024mb` |
| **Redis `io-threads`** *(by vCPU count)* | `1` (off) | `1` (off) | `2` if ≥4 vCPU | `2` if ≥4 vCPU, `4` if ≥8 vCPU | `2` if ≥4 vCPU, `4` if ≥8 vCPU |

### Scaling formulas (source of truth)

The profiler (`config/profile.rs`) implements these formulas. A golden test regenerates the table above from the code and fails if the doc and the code disagree. The 16 GB+ column shows values at exactly 16 GB; larger servers keep scaling until the caps.

Every other row is a tier lookup, using the highest tier at or below the detected RAM: ZRAM and swapfile sizes, Nginx `worker_connections`, `keys_zone`, `max_size` and `open_file_cache`, PHP `memory_limit`, OPcache and JIT sizes, MariaDB `max_connections` and `performance_schema`, and Redis `io-threads`.

For detected RAM `R` (MB):

1. **OS reserve** (kernel, systemd, sshd, journald, Nginx, monitor, Fail2Ban): `os_mb = clamp(200 + 0.04·R, 240, 640)`.
2. **Headroom** (page cache for the FastCGI cache, `apt` and WP-CLI bursts): `head_mb = clamp(0.20·R, 200, 2048)`.
3. **Redis:** `maxmemory = clamp(nearest_pow2(0.06·R), 32, 2048)`, budgeted as `redis_mb = 1.1 × maxmemory` for allocator overhead.
4. **MariaDB buffer pool**, rounded to the nearest `64M`:
   - `R ≤ 1024`: fixed `128M`, to protect PHP headroom.
   - `1024 < R ≤ 4096`: `25%` of `R`.
   - `R > 4096`: `31.25%` of `R` (`45%` with `--db-heavy`).
   - Budgeted as `mariadb_mb = pool + max(64, 0.25 × pool)` for connections, temp tables and the Aria cache.
   - `innodb_log_file_size` is `25%` of the pool, rounded to `64M`, min `32M`, max `1G`.
5. **PHP-FPM global worker budget:**
   - `avail_php_mb = R − head_mb − os_mb − redis_mb − mariadb_mb`
   - `global_max_children = floor(avail_php_mb / worker_mb)`, with `worker_mb = 40` (`55` if any WooCommerce site exists).
   - `worker_mb` is PSS (proportional set size): a worker's private memory plus its share of OPcache. That's why OPcache has no separate line.
6. **Extra PHP versions:** the tables assume one PHP version. Each additional version with active pools runs its own PHP-FPM master and OPcache, so before step 5's division: `avail_php_mb −= (opcache_mb + 30) × (php_versions − 1)`, where `opcache_mb` is the tier's `memory_consumption` and `30` covers the master process and JIT buffer. At 1 GB a second version costs `126 MB`, which is 3 of the 7 workers.

**Worked example (1 GB):** `1024 − 205 (headroom) − 241 (OS) − 70 (Redis) − 192 (MariaDB) = 316 MB` → `7` workers. With all 7 busy, peak is `241 + 70 + 192 + 7 × 40 ≈ 783 MB`, inside the `790 MB` target.

**Non-standard sizes** use the same formulas, e.g. 1.5 GB → pool `384M`, `10` workers; 3 GB → pool `768M`, `25` workers; 6 GB → pool `1920M`, `44` workers.

---

## 2. MariaDB Optimization & Best-Practice Engine (`awxops db`)

MariaDB is the **first-class preferred database** in `awxops` (MariaDB 12.3 LTS by default, 11.8 LTS supported; 10.11 and 11.4 are accepted on imported servers). Every installation and `awxops db tune` run follows production MariaDB + WordPress best practices:

### 2.1 Version-Aware & Hardware-Aware Server Config (`/etc/mysql/mariadb.conf.d/99-awxops.cnf`)

| Directive | Best-Practice Strategy | Why It Matters |
| :--- | :--- | :--- |
| `bind-address = 127.0.0.1` + `skip-name-resolve = 1` | Localhost only + skip DNS reverse lookups | Eliminates DNS latency on connections and blocks external DB port exposure |
| `innodb_buffer_pool_size` | Scales `128M` -> `5G+` by RAM tier | Keeps hot WordPress `wp_posts`, `wp_postmeta`, `wp_options` indexes in RAM *(note: `innodb_buffer_pool_instances` is omitted, as MariaDB 10.6+ removed it)* |
| `innodb_log_file_size` | ~25% of `innodb_buffer_pool_size` (`32M` -> `1G`) | Prevents excessive checkpoint flushing under heavy WooCommerce/import writes |
| `innodb_flush_method` (not set) | Left at the Linux default, `O_DIRECT` (MariaDB 10.6+); the variable is deprecated from 11.0 | Direct I/O avoids double-caching InnoDB pages in both MariaDB and the Linux page cache (vital on 1–4 GB) |
| `innodb_flush_log_at_trx_commit` | `2` (default LEMP speed) or `1` (`--strict-acid`) | `2` flushes to OS cache per commit and fsyncs once/sec — huge write boost on budget VPS SSDs |
| `innodb_io_capacity` / `innodb_io_capacity_max` | Auto-detect `/sys/block/*/queue/rotational`: `1000`/`2000` (NVMe), `400`/`800` (SSD), `200`/`400` (HDD) | Matches background flushing speed to real disk IOPS |
| `performance_schema` | `OFF` on `<= 2 GB`; `ON` on `>= 4 GB` | Saves ~80–120 MB RAM on 1–2 GB servers while enabling deep diagnostics on 4 GB+ |
| `tmp_table_size` & `max_heap_table_size` | Equal values: `16M` (1 GB) -> `64M` (4 GB+) | Keeps complex WP meta/WooCommerce `ORDER BY` temp tables in RAM instead of disk |
| `table_open_cache` & `table_definition_cache` | `400` (1 GB) -> `2000` (4 GB) -> `4000` (8 GB+) | Prevents constant `.frm`/table reopening across multi-site WordPress installs |
| `aria_pagecache_buffer_size` | `16M` (1 GB) -> `64M` (4 GB+) | MariaDB uses Aria internally for system/on-disk temp tables |
| `max_connections` + `thread_cache_size` | `30`/`8` (1 GB) -> `100`/`24` (4 GB) -> `250`/`48` (16 GB) | Prevents per-connection buffer OOM while caching threads for bursts |
| `query_cache_type = 0`, `query_cache_size = 0` | Disabled across all tiers | Avoids global query-cache mutex bottleneck in modern MariaDB |
| `character-set-server = utf8mb4`, `collation-server = utf8mb4_unicode_ci` | Full Unicode emoji/multilingual support | Standard requirement for modern WordPress |
| `slow_query_log = 1`, `long_query_time = 2.0` | Always enabled with logrotate | Makes identifying slow plugins/meta queries effortless |

### 2.2 WordPress-Specific MariaDB Optimizations (`awxops db` Subcommands)

1. **`awxops db tune [--apply]`**:
   - Inspects live runtime telemetry (`Uptime`, `Innodb_buffer_pool_read_requests`, `Innodb_buffer_pool_reads`, `Created_tmp_disk_tables`, `Max_used_connections`, `Threads_created`, `Opened_tables`).
   - Computes buffer-pool hit ratio (target `>= 99%`), tmp disk table ratio, and per-connection worst-case memory footprint (`global_buffers + max_connections * per_thread_buffers`).
   - Recommends or atomically applies tuned `99-awxops.cnf` overrides with safety check (`max_possible_ram < 85% physical RAM`).
2. **`awxops db optimize [<domain>]`**:
   - **Engine Normalization**: Detects any legacy `MyISAM` WordPress tables and offers/executes `ALTER TABLE ... ENGINE=InnoDB` (prevents table-level locking under traffic).
   - **`wp_options` Autoload Audit**: Queries `SUM(LENGTH(option_value)) FROM wp_options WHERE autoload IN ('yes', 'on', 'auto')` — alerts if autoloaded data exceeds `800 KB` (a top cause of slow WordPress TTFB and PHP memory bloat!) and lists top 10 offending option names.
   - **Expired Transients & Bloat Cleanup**: Safely purges expired `_transient_timeout_*` rows and optionally optimizes fragmented InnoDB tables (`mariadb-check --optimize`).
   - **Index Check**: Verifies index presence on `wp_options(autoload)` and `wp_postmeta(meta_key(191))`.
3. **`awxops db slowlog [--lines=50]`**:
   - Aggregates and ranks slowest recurring SQL patterns from `/var/log/mysql/mariadb-slow.log`.

---

## 3. Redis (Required Core Component) Best-Practice Configuration

Redis is a **mandatory core component** of the `awxops` stack (installed and wired by default on `stack install`). It powers **WordPress Object Caching** (eliminating repetitive `wp_options` / `wp_postmeta` SQL queries on uncached/logged-in/WooCommerce pages) and optional **Nginx Redis full-page caching** (`--wpredis`).

### 3.1 Core Best Practices Applied Automatically
1. **Unix Domain Socket Transport (`unixsocket /run/redis/redis-server.sock`)**:
   - `port 0` disables TCP port `6379` entirely (zero network attack surface, ~25–35% lower latency than `127.0.0.1:6379` TCP loopback).
   - `unixsocketperm 770`; `www-data` and all per-site `awx_*` PHP-FPM users are added to the `redis` group.
2. **Strict Memory Cap + Eviction Policy**:
   - Scales cleanly from `maxmemory 64mb` (1 GB VPS) up to `256mb` (4 GB) and `1024mb+` (16 GB+).
   - `maxmemory-policy allkeys-lru` (or `volatile-lru` option) ensures Redis never throws `OOM command not allowed` errors to WordPress when full.
   - `lazyfree-lazy-eviction yes` and `lazyfree-lazy-expire yes` offload key freeing to background threads so large cache evictions don't stall PHP requests.
3. **Zero `fork()` OOM Risk in Cache Mode (`save ""`, `appendonly no`)**:
   - Default profile disables RDB snapshots and AOF because WordPress Object Cache & Page Cache are ephemeral (source of truth is MariaDB). Disabling `BGSAVE` eliminates `fork()` copy-on-write memory spikes on 1–2 GB servers.
   - Optional `--redis-persist` flag enables RDB/AOF on `>= 2 GB` servers if the user stores WooCommerce sessions or background job queues in Redis.
4. **Memory Defragmentation & Multi-Core I/O**:
   - `activedefrag yes` enabled automatically (prevents jemalloc fragmentation creep over months of uptime).
   - On servers with `>= 4` vCPUs, `io-threads 2` (or `4` on `>= 8` vCPUs) accelerates pipelined I/O.
5. **OS Kernel Hygiene for Redis**:
   - `vm.overcommit_memory = 1` and `net.core.somaxconn = 4096` in `99-awxops.conf`.
   - **Transparent Huge Pages (THP) disabled** (`transparent_hugepage=never` via systemd unit/tmpfiles `/sys/kernel/mm/transparent_hugepage/enabled`) to prevent latency spikes.
6. **One Redis database per site (`WP_REDIS_DATABASE`)**:
   - Redis runs with `databases 64`. Database `0` is reserved, so a site that loses its setting lands in an empty database rather than in another site's cache. 63 sites per server is far beyond what a 1–16 GB box hosts, and empty databases cost almost nothing.
   - `awxops site create` gives each WordPress site the lowest free index from `1` to `63`, stores it in `sites.redis_db`, and writes `WP_REDIS_DATABASE`, `WP_REDIS_SCHEME => 'unix'` and `WP_REDIS_PATH => '/run/redis/redis-server.sock'` into `wp-config.php`. No user, password or key salt is needed: sites never share a keyspace.
   - `awxops clean --redis <domain>` runs `FLUSHDB` on that site's database only. `awxops site delete` flushes the database before its index is reused.
   - **Not a security boundary.** Every site on the shared instance can `SELECT` any database, so one compromised site can read and change other sites' cached objects. This is an accepted trade-off to keep Redis shared and credential-free. For a site that must be kept apart, use the next point.
   - **One shared memory limit.** All databases share one `maxmemory` with `allkeys-lru`, so a busy site can push a quieter site's keys out. The cost is a cache miss, not an error.
7. **Optional: an instance of its own (`awxops site update <domain> --redis-isolation=on`, off by default)**:
   - `awxops-redis@<site user>.service` listens on `/run/awxops-redis/<site user>/redis.sock`, in a folder that only that user can open. The site's user isn't in the `redis` group, so it can't open the shared socket either.
   - The site keeps its database number, and `WP_REDIS_PATH` points at its own socket. `awxops clean --redis <domain>` and `site delete` use the right instance.
   - The instances share the `maxmemory` from the tier table equally, with at least 16 MB each. It is redistributed when sites are added or removed, without losing cached data. An idle instance uses a few MB. The shared `redis-server` keeps running with its own limit, so with sites on both, Redis as a whole can use more than the table says.
