use std::fs;

use serde::{Deserialize, Serialize};

use crate::error::{AwxError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileName {
    Auto,
    Ram1Gb,
    Ram2Gb,
    Ram4Gb,
    Ram8Gb,
    Ram16Gb,
}

impl ProfileName {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "1gb" => Ok(Self::Ram1Gb),
            "2gb" => Ok(Self::Ram2Gb),
            "4gb" => Ok(Self::Ram4Gb),
            "8gb" => Ok(Self::Ram8Gb),
            "16gb" | "16gb+" => Ok(Self::Ram16Gb),
            other => Err(AwxError::InvalidArgs(format!(
                "Invalid profile '{other}'; expected auto|1gb|2gb|4gb|8gb|16gb"
            ))),
        }
    }

    pub fn forced_ram_mb(self) -> Option<u64> {
        match self {
            Self::Auto => None,
            Self::Ram1Gb => Some(1024),
            Self::Ram2Gb => Some(2048),
            Self::Ram4Gb => Some(4096),
            Self::Ram8Gb => Some(8192),
            Self::Ram16Gb => Some(16384),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageKind {
    Nvme,
    Ssd,
    Hdd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareInfo {
    pub total_ram_mb: u64,
    pub cpu_cores: usize,
    pub storage_kind: StorageKind,
    pub page_size_bytes: usize,
    pub arch: String,
    pub has_zram: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScalingOptions {
    pub db_heavy: bool,
    pub strict_acid: bool,
    pub woo_present: bool,
    pub php_versions: usize,
    pub zram_available: bool,
    pub jit_enabled: bool,
    pub redis_persist: bool,
}

impl Default for ScalingOptions {
    fn default() -> Self {
        Self {
            db_heavy: false,
            strict_acid: false,
            woo_present: false,
            php_versions: 1,
            zram_available: true,
            jit_enabled: true,
            redis_persist: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputedProfile {
    pub tier_label: String,
    pub ram_mb: u64,
    pub cpu_cores: usize,
    pub zram_mb: u64,
    pub swapfile_mb: u64,
    pub nginx_workers: String,
    pub nginx_worker_connections: u32,
    pub fastcgi_keys_zone: String,
    pub fastcgi_max_size: String,
    pub open_file_cache_max: u32,
    pub php_default_pm: String,
    pub php_global_max_children: u32,
    pub php_memory_limit_wp: String,
    pub php_memory_limit_woo: String,
    pub opcache_memory_consumption: u32,
    pub opcache_max_accelerated_files: u32,
    pub opcache_jit_buffer_size: String,
    pub innodb_buffer_pool_size_mb: u64,
    pub innodb_log_file_size_mb: u64,
    pub innodb_log_buffer_size_mb: u64,
    pub innodb_flush_log_at_trx_commit: u8,
    pub innodb_io_capacity: u32,
    pub innodb_io_capacity_max: u32,
    pub aria_pagecache_buffer_size_mb: u64,
    pub mariadb_max_connections: u32,
    pub mariadb_thread_cache_size: u32,
    pub mariadb_table_open_cache: u32,
    pub mariadb_table_definition_cache: u32,
    pub mariadb_tmp_table_size_mb: u64,
    pub mariadb_performance_schema: bool,
    pub redis_maxmemory_mb: u64,
    pub redis_io_threads: u32,
}

#[derive(Debug, Clone, Copy)]
struct TierDefaults {
    label: &'static str,
    min_ram_mb: u64,
    zram_mb: u64,
    swapfile_mb: u64,
    nginx_worker_connections: u32,
    fastcgi_keys_zone: &'static str,
    fastcgi_max_size: &'static str,
    open_file_cache_max: u32,
    php_memory_limit_wp: &'static str,
    php_memory_limit_woo: &'static str,
    opcache_memory_consumption: u32,
    opcache_max_accelerated_files: u32,
    opcache_jit_buffer_size: &'static str,
    mariadb_max_connections: u32,
    mariadb_thread_cache_size: u32,
    mariadb_table_open_cache: u32,
    mariadb_tmp_table_size_mb: u64,
    aria_pagecache_buffer_size_mb: u64,
    innodb_log_buffer_size_mb: u64,
    mariadb_performance_schema: bool,
}

const TIERS: &[TierDefaults] = &[
    TierDefaults {
        label: "1gb",
        min_ram_mb: 0,
        zram_mb: 512,
        swapfile_mb: 1536,
        nginx_worker_connections: 2048,
        fastcgi_keys_zone: "10m",
        fastcgi_max_size: "256m",
        open_file_cache_max: 5000,
        php_memory_limit_wp: "128M",
        php_memory_limit_woo: "256M",
        opcache_memory_consumption: 96,
        opcache_max_accelerated_files: 10000,
        opcache_jit_buffer_size: "16M",
        mariadb_max_connections: 30,
        mariadb_thread_cache_size: 8,
        mariadb_table_open_cache: 400,
        mariadb_tmp_table_size_mb: 16,
        aria_pagecache_buffer_size_mb: 16,
        innodb_log_buffer_size_mb: 8,
        mariadb_performance_schema: false,
    },
    TierDefaults {
        label: "2gb",
        min_ram_mb: 1800,
        zram_mb: 512,
        swapfile_mb: 2048,
        nginx_worker_connections: 4096,
        fastcgi_keys_zone: "20m",
        fastcgi_max_size: "512m",
        open_file_cache_max: 10000,
        php_memory_limit_wp: "256M",
        php_memory_limit_woo: "256M",
        opcache_memory_consumption: 128,
        opcache_max_accelerated_files: 20000,
        opcache_jit_buffer_size: "32M",
        mariadb_max_connections: 60,
        mariadb_thread_cache_size: 16,
        mariadb_table_open_cache: 1000,
        mariadb_tmp_table_size_mb: 32,
        aria_pagecache_buffer_size_mb: 32,
        innodb_log_buffer_size_mb: 16,
        mariadb_performance_schema: false,
    },
    TierDefaults {
        label: "4gb",
        min_ram_mb: 3600,
        zram_mb: 1024,
        swapfile_mb: 2048,
        nginx_worker_connections: 4096,
        fastcgi_keys_zone: "40m",
        fastcgi_max_size: "1g",
        open_file_cache_max: 20000,
        php_memory_limit_wp: "256M",
        php_memory_limit_woo: "512M",
        opcache_memory_consumption: 192,
        opcache_max_accelerated_files: 32531,
        opcache_jit_buffer_size: "64M",
        mariadb_max_connections: 100,
        mariadb_thread_cache_size: 24,
        mariadb_table_open_cache: 2000,
        mariadb_tmp_table_size_mb: 64,
        aria_pagecache_buffer_size_mb: 64,
        innodb_log_buffer_size_mb: 16,
        mariadb_performance_schema: true,
    },
    TierDefaults {
        label: "8gb",
        min_ram_mb: 7200,
        zram_mb: 2048,
        swapfile_mb: 2048,
        nginx_worker_connections: 8192,
        fastcgi_keys_zone: "64m",
        fastcgi_max_size: "2g",
        open_file_cache_max: 50000,
        php_memory_limit_wp: "512M",
        php_memory_limit_woo: "512M",
        opcache_memory_consumption: 256,
        opcache_max_accelerated_files: 65407,
        opcache_jit_buffer_size: "128M",
        mariadb_max_connections: 150,
        mariadb_thread_cache_size: 32,
        mariadb_table_open_cache: 4000,
        mariadb_tmp_table_size_mb: 64,
        aria_pagecache_buffer_size_mb: 64,
        innodb_log_buffer_size_mb: 32,
        mariadb_performance_schema: true,
    },
    TierDefaults {
        label: "16gb",
        min_ram_mb: 14500,
        zram_mb: 2048,
        swapfile_mb: 4096,
        nginx_worker_connections: 8192,
        fastcgi_keys_zone: "128m",
        fastcgi_max_size: "4g",
        open_file_cache_max: 100000,
        php_memory_limit_wp: "512M",
        php_memory_limit_woo: "512M",
        opcache_memory_consumption: 512,
        opcache_max_accelerated_files: 100000,
        opcache_jit_buffer_size: "128M",
        mariadb_max_connections: 250,
        mariadb_thread_cache_size: 48,
        mariadb_table_open_cache: 4000,
        mariadb_tmp_table_size_mb: 64,
        aria_pagecache_buffer_size_mb: 64,
        innodb_log_buffer_size_mb: 32,
        mariadb_performance_schema: true,
    },
];

fn lookup_tier(ram_mb: u64) -> &'static TierDefaults {
    let mut best = &TIERS[0];
    for t in TIERS {
        if ram_mb >= t.min_ram_mb {
            best = t;
        }
    }
    best
}

fn nearest_pow2(val: f64) -> u64 {
    if val <= 1.0 {
        return 1;
    }
    let exp_floor = val.log2().floor() as u32;
    let exp_ceil = exp_floor + 1;
    let low = 2f64.powi(exp_floor as i32);
    let high = 2f64.powi(exp_ceil as i32);
    if (val - low) < (high - val) {
        low as u64
    } else {
        high as u64
    }
}

fn round_nearest_64(val: f64) -> u64 {
    ((val / 64.0).round() as u64) * 64
}

/// Compute scaling profile using the canonical formulas in docs/06-SCALING-MARIADB-REDIS.md.
pub fn compute_profile(hw: &HardwareInfo, opts: &ScalingOptions) -> ComputedProfile {
    let r = hw.total_ram_mb as f64;
    let tier = lookup_tier(hw.total_ram_mb);

    // 1. OS reserve: clamp(200 + 0.04*R, 240, 640)
    let os_mb = (200.0 + 0.04 * r).clamp(240.0, 640.0);

    // 2. Headroom: clamp(0.20*R, 200, 2048)
    let head_mb = (0.20 * r).clamp(200.0, 2048.0);

    // 3. Redis: maxmemory = clamp(nearest_pow2(0.06*R), 32, 2048)
    let redis_maxmemory_mb = nearest_pow2(0.06 * r).clamp(32, 2048);
    let redis_mb = 1.1 * (redis_maxmemory_mb as f64);

    // 4. MariaDB buffer pool rounded to nearest 64M
    let pool_mb = if hw.total_ram_mb <= 1024 {
        128
    } else if hw.total_ram_mb <= 4096 {
        round_nearest_64(0.25 * r).max(128)
    } else {
        let ratio = if opts.db_heavy { 0.45 } else { 0.3125 };
        round_nearest_64(ratio * r).max(128)
    };
    let mariadb_mb = (pool_mb as f64) + (0.25 * (pool_mb as f64)).max(64.0);
    let raw_log_mb = 0.25 * (pool_mb as f64);
    let innodb_log_file_size_mb = if raw_log_mb <= 32.0 {
        32
    } else {
        round_nearest_64(raw_log_mb).clamp(32, 1024)
    };

    // 5. PHP-FPM global worker budget
    let mut avail_php_mb = r - head_mb - os_mb - redis_mb - mariadb_mb;

    // 6. Extra PHP versions
    let extra_versions = opts.php_versions.saturating_sub(1);
    if extra_versions > 0 {
        avail_php_mb -= ((tier.opcache_memory_consumption as f64) + 30.0) * (extra_versions as f64);
    }

    let worker_mb = if opts.woo_present { 55.0 } else { 40.0 };
    let php_global_max_children = if avail_php_mb <= 0.0 {
        2
    } else {
        (avail_php_mb / worker_mb).floor().max(2.0) as u32
    };

    let (io_cap, io_cap_max) = match hw.storage_kind {
        StorageKind::Nvme => (1000, 2000),
        StorageKind::Ssd => (400, 800),
        StorageKind::Hdd => (200, 400),
    };

    let swapfile_mb = if !opts.zram_available && hw.total_ram_mb <= 1500 {
        2048
    } else {
        tier.swapfile_mb
    };

    let nginx_workers = if hw.total_ram_mb <= 1500 {
        hw.cpu_cores.clamp(1, 2).to_string()
    } else {
        "auto".to_string()
    };

    let php_default_pm = if hw.total_ram_mb <= 1500 {
        "ondemand".to_string()
    } else {
        "dynamic".to_string()
    };

    let redis_io_threads = if hw.total_ram_mb >= 3600 {
        if hw.cpu_cores >= 8 {
            4
        } else if hw.cpu_cores >= 4 {
            2
        } else {
            1
        }
    } else {
        1
    };

    ComputedProfile {
        tier_label: tier.label.to_string(),
        ram_mb: hw.total_ram_mb,
        cpu_cores: hw.cpu_cores,
        zram_mb: if opts.zram_available { tier.zram_mb } else { 0 },
        swapfile_mb,
        nginx_workers,
        nginx_worker_connections: tier.nginx_worker_connections,
        fastcgi_keys_zone: tier.fastcgi_keys_zone.to_string(),
        fastcgi_max_size: tier.fastcgi_max_size.to_string(),
        open_file_cache_max: tier.open_file_cache_max,
        php_default_pm,
        php_global_max_children,
        php_memory_limit_wp: tier.php_memory_limit_wp.to_string(),
        php_memory_limit_woo: tier.php_memory_limit_woo.to_string(),
        opcache_memory_consumption: tier.opcache_memory_consumption,
        opcache_max_accelerated_files: tier.opcache_max_accelerated_files,
        opcache_jit_buffer_size: if opts.jit_enabled {
            tier.opcache_jit_buffer_size.to_string()
        } else {
            "0".to_string()
        },
        innodb_buffer_pool_size_mb: pool_mb,
        innodb_log_file_size_mb,
        innodb_log_buffer_size_mb: tier.innodb_log_buffer_size_mb,
        innodb_flush_log_at_trx_commit: if opts.strict_acid { 1 } else { 2 },
        innodb_io_capacity: io_cap,
        innodb_io_capacity_max: io_cap_max,
        aria_pagecache_buffer_size_mb: tier.aria_pagecache_buffer_size_mb,
        mariadb_max_connections: tier.mariadb_max_connections,
        mariadb_thread_cache_size: tier.mariadb_thread_cache_size,
        mariadb_table_open_cache: tier.mariadb_table_open_cache,
        mariadb_table_definition_cache: tier.mariadb_table_open_cache,
        mariadb_tmp_table_size_mb: tier.mariadb_tmp_table_size_mb,
        mariadb_performance_schema: tier.mariadb_performance_schema,
        redis_maxmemory_mb,
        redis_io_threads,
    }
}

/// Detect real host hardware (RAM from /proc/meminfo on Linux or sysinfo, CPU count, disk rotational).
pub fn detect_hardware(profile_override: ProfileName) -> HardwareInfo {
    let mut sys = sysinfo::System::new_all();
    sys.refresh_memory();
    sys.refresh_cpu_all();

    let detected_ram_mb = read_proc_memtotal_mb().unwrap_or_else(|| {
        let kb = sys.total_memory() / 1024;
        (kb / 1024).max(512)
    });

    let total_ram_mb = profile_override.forced_ram_mb().unwrap_or(detected_ram_mb);
    let cpu_cores = sys.cpus().len().max(1);
    let storage_kind = detect_storage_kind();
    let page_size_bytes = detect_page_size();
    let arch = std::env::consts::ARCH.to_string();
    let has_zram = std::path::Path::new("/sys/block/zram0").exists();

    HardwareInfo {
        total_ram_mb,
        cpu_cores,
        storage_kind,
        page_size_bytes,
        arch,
        has_zram,
    }
}

fn read_proc_memtotal_mb() -> Option<u64> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            // Normalize cloud VPS RAM (e.g., 980 MiB on a "1 GB" VM -> 1024 if within 10% below standard power-of-two,
            // or exact MiB). Actually exact MiB = kb / 1024; round up small hypervisor reserve for tier matching?
            // Wait: 980 MB VPS still has 980 MB physical RAM, so using actual MiB is safer against OOM!
            return Some(kb / 1024);
        }
    }
    None
}

fn detect_storage_kind() -> StorageKind {
    if let Ok(entries) = fs::read_dir("/sys/block") {
        let mut saw_ssd = false;
        let mut saw_hdd = false;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
                continue;
            }
            if name.starts_with("nvme") {
                return StorageKind::Nvme;
            }
            let rot_path = entry.path().join("queue/rotational");
            if let Ok(rot) = fs::read_to_string(rot_path) {
                if rot.trim() == "0" {
                    saw_ssd = true;
                } else {
                    saw_hdd = true;
                }
            }
        }
        if saw_ssd {
            return StorageKind::Ssd;
        }
        if saw_hdd {
            return StorageKind::Hdd;
        }
    }
    StorageKind::Ssd
}

fn detect_page_size() -> usize {
    #[cfg(unix)]
    unsafe {
        let ps = libc::sysconf(libc::_SC_PAGESIZE);
        if ps > 0 {
            return ps as usize;
        }
    }
    4096
}

/// Build scaling options consistently from config and site records.
pub fn scaling_options_for_sites(
    cfg: &crate::config::AwxConfig,
    sites: &[crate::db::SiteRecord],
    zram_available: bool,
) -> ScalingOptions {
    let woo_present = sites.iter().any(|s| s.woo_profile);
    let mut php_versions: Vec<&str> = sites
        .iter()
        .filter(|s| s.is_enabled)
        .filter_map(|s| s.php_version.as_deref())
        .collect();
    php_versions.sort_unstable();
    php_versions.dedup();
    ScalingOptions {
        db_heavy: cfg.mariadb.db_heavy,
        strict_acid: cfg.mariadb.strict_acid,
        woo_present,
        php_versions: php_versions.len().max(1),
        zram_available,
        jit_enabled: cfg.php.jit_enabled,
        redis_persist: cfg.redis.persist,
    }
}

/// Allocate `pm.max_children` per participant from `global_budget` with floor `2`.
/// Participants: each isolated PHP site + 1 shared pool (if any shared sites exist).
/// Returns Ok(allocations) or Err(OomRisk) if `budget < participants * 2` (unless `force` is true).
pub fn allocate_php_worker_budget(
    global_budget: u32,
    participant_count: usize,
    force: bool,
) -> Result<Vec<u32>> {
    if participant_count == 0 {
        return Ok(Vec::new());
    }
    let min_required = (participant_count as u32) * 2;
    if global_budget < min_required && !force {
        return Err(AwxError::OomRisk(format!(
            "Global PHP worker budget ({global_budget}) cannot guarantee the floor of 2 workers across {participant_count} PHP pools. Consolidate sites onto one shared pool (and a single PHP version), upgrade server RAM, or pass --force."
        )));
    }
    let effective_budget = global_budget.max(participant_count as u32);
    let base = effective_budget / (participant_count as u32);
    let rem = effective_budget % (participant_count as u32);
    let mut allocs = Vec::with_capacity(participant_count);
    for i in 0..participant_count {
        let extra = if (i as u32) < rem { 1 } else { 0 };
        allocs.push((base + extra).max(1));
    }
    Ok(allocs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hw_for(ram_mb: u64, cores: usize) -> HardwareInfo {
        HardwareInfo {
            total_ram_mb: ram_mb,
            cpu_cores: cores,
            storage_kind: StorageKind::Ssd,
            page_size_bytes: 4096,
            arch: "x86_64".to_string(),
            has_zram: true,
        }
    }

    #[test]
    fn golden_scaling_table_matches_doc_06() {
        let cases = [
            // (ram_mb, wp_workers, woo_workers, pool_mb, log_mb, redis_mb)
            (1024, 7, 5, 128, 32, 64),
            (2048, 14, 10, 512, 128, 128),
            (4096, 33, 24, 1024, 256, 256),
            (8192, 56, 41, 2560, 640, 512),
            (16384, 154, 112, 5120, 1024, 1024),
        ];

        for (ram, exp_wp, exp_woo, exp_pool, exp_log, exp_redis) in cases {
            let hw = hw_for(ram, 4);
            let p_wp = compute_profile(&hw, &ScalingOptions::default());
            assert_eq!(
                p_wp.php_global_max_children, exp_wp,
                "WP workers at {ram}MB"
            );
            assert_eq!(p_wp.innodb_buffer_pool_size_mb, exp_pool, "pool at {ram}MB");
            assert_eq!(p_wp.innodb_log_file_size_mb, exp_log, "log at {ram}MB");
            assert_eq!(p_wp.redis_maxmemory_mb, exp_redis, "redis at {ram}MB");

            let p_woo = compute_profile(
                &hw,
                &ScalingOptions {
                    woo_present: true,
                    ..Default::default()
                },
            );
            assert_eq!(
                p_woo.php_global_max_children, exp_woo,
                "Woo workers at {ram}MB"
            );
        }
    }

    #[test]
    fn non_standard_ram_sizes_match_doc_06_examples() {
        // 1.5 GB -> pool 384M, 10 workers
        let p15 = compute_profile(&hw_for(1536, 2), &ScalingOptions::default());
        assert_eq!(p15.innodb_buffer_pool_size_mb, 384);
        assert_eq!(p15.php_global_max_children, 10);

        // 3 GB -> pool 768M, 25 workers
        let p3 = compute_profile(&hw_for(3072, 2), &ScalingOptions::default());
        assert_eq!(p3.innodb_buffer_pool_size_mb, 768);
        assert_eq!(p3.php_global_max_children, 25);

        // 6 GB -> pool 1920M, 44 workers
        let p6 = compute_profile(&hw_for(6144, 4), &ScalingOptions::default());
        assert_eq!(p6.innodb_buffer_pool_size_mb, 1920);
        assert_eq!(p6.php_global_max_children, 44);
    }

    #[test]
    fn extra_php_version_shrinks_1gb_budget() {
        let p = compute_profile(
            &hw_for(1024, 1),
            &ScalingOptions {
                php_versions: 2,
                ..Default::default()
            },
        );
        // 315.84 - (96 + 30) = 189.84 -> floor(189.84 / 40) = 4
        assert_eq!(p.php_global_max_children, 4);
    }

    #[test]
    fn budget_allocation_matches_doc_02() {
        assert_eq!(allocate_php_worker_budget(7, 1, false).unwrap(), vec![7]);
        assert_eq!(allocate_php_worker_budget(7, 2, false).unwrap(), vec![4, 3]);
        assert_eq!(
            allocate_php_worker_budget(7, 3, false).unwrap(),
            vec![3, 2, 2]
        );
        let err = allocate_php_worker_budget(7, 4, false).unwrap_err();
        assert_eq!(err.exit_code(), 4);
        assert!(!err.to_string().contains("--pool=shared"));
        assert!(err.to_string().contains("shared pool"));
        assert!(allocate_php_worker_budget(7, 4, true).is_ok());
    }

    #[test]
    fn scaling_options_track_woo_and_php_versions() {
        let mk = |id: i64, ver: &str, woo: bool, enabled: bool| crate::db::SiteRecord {
            id,
            domain: format!("s{id}.com"),
            slug: format!("s{id}_com"),
            site_type: "wp".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(id - 1),
            php_version: Some(ver.to_string()),
            pool_mode: "isolated".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: None,
            woo_profile: woo,
            linux_user: Some(format!("awx_s{id}")),
            webroot: format!("/var/www/s{id}.com/htdocs"),
            db_name: Some("wp".to_string()),
            db_user: Some("wp".to_string()),
            db_host: Some("localhost".to_string()),
            ssl_enabled: false,
            ssl_provider: None,
            ssl_client: None,
            dns_provider: None,
            ssl_expires_at: None,
            hsts_enabled: false,
            xmlrpc_enabled: false,
            wp_admin_auth: false,
            is_enabled: enabled,
            proxy_target: None,
            alias_target: None,
            security: Default::default(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let cfg = crate::config::AwxConfig::default();

        // Two PHP versions + WooCommerce shrink 1 GB budget
        let sites = vec![mk(1, "8.3", false, true), mk(2, "8.4", true, true)];
        let opts = scaling_options_for_sites(&cfg, &sites, true);
        assert!(opts.woo_present);
        assert_eq!(opts.php_versions, 2);

        // Deleting/removing the 8.3 site restores php_versions to 1
        let remaining = vec![mk(2, "8.4", true, true)];
        let opts_after = scaling_options_for_sites(&cfg, &remaining, true);
        assert!(opts_after.woo_present);
        assert_eq!(opts_after.php_versions, 1);

        // Disabled second PHP version does not inflate active pool count
        let with_disabled = vec![mk(1, "8.3", false, false), mk(2, "8.4", false, true)];
        let opts_disabled = scaling_options_for_sites(&cfg, &with_disabled, true);
        assert!(!opts_disabled.woo_present);
        assert_eq!(opts_disabled.php_versions, 1);
    }
}
