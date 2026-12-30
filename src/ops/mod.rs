mod daily;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sysinfo::System;

use crate::cli::backup::{BackupArgs, BackupSubcommand};
use crate::cli::info::InfoArgs;
use crate::cli::log::{LogArgs, LogSubcommand};
use crate::cli::maintenance::MaintenanceArgs;
use crate::cli::{GlobalOpts, SelfUpdateArgs};
use crate::config::profile::{compute_profile, detect_hardware, ProfileName};
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::apt::{apt_upgrade, sync_upstream_repos};
use crate::os::release::detect_os_release;
use crate::os::users::require_root;
use crate::security::baseline;
use crate::site::handle_sync;
use crate::site::harden;
use crate::util::output::OutputContext;

#[derive(Debug, Serialize)]
pub struct InfoReport {
    pub arch: String,
    pub page_size_bytes: usize,
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub tmpfs_tmp_used_mb: Option<f64>,
    pub service_memory: Vec<ServiceMemory>,
    pub php_limits: Option<PhpLimits>,
    pub cache_stats: CacheStats,
    pub profile: crate::config::profile::ComputedProfile,
    pub versions: ComponentVersions,
}

#[derive(Debug, Serialize)]
pub struct ServiceMemory {
    pub unit: String,
    pub active: bool,
    pub memory_mb: Option<f64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct PhpLimits {
    pub memory_limit: Option<String>,
    pub max_execution_time: Option<String>,
    pub max_input_time: Option<String>,
    pub max_input_vars: Option<String>,
    pub upload_max_filesize: Option<String>,
    pub post_max_size: Option<String>,
    pub opcache_memory_consumption: Option<String>,
    pub opcache_jit: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct CacheStats {
    pub cache_dir: String,
    pub entries: u64,
    pub size_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub bypasses: u64,
    pub expired: u64,
    pub stale: u64,
    pub hit_ratio_pct: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct ComponentVersions {
    pub nginx: Option<String>,
    pub php: Option<String>,
    pub mariadb: Option<String>,
    pub redis: Option<String>,
}

pub fn handle_maintenance(
    args: MaintenanceArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if args.daily {
        return daily::handle_daily(global, out);
    }
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;

    if args.sync_repos {
        let os = detect_os_release()?;
        let sources = sync_upstream_repos(
            &os,
            &cfg.nginx.repo,
            &cfg.nginx.branch,
            &cfg.mariadb.version,
            global.dry_run,
        )?;
        if global.dry_run {
            let steps: Vec<_> = sources
                .iter()
                .map(|(p, _)| crate::util::output::PlanStep::Write {
                    path: p.clone(),
                    diff: None,
                })
                .collect();
            out.print_dry_run(&steps);
            return Ok(());
        }
        if global.json {
            out.print_json_ok(&serde_json::json!({
                "synced_repos": sources.iter().map(|(p, _)| p).collect::<Vec<_>>()
            }));
        } else {
            out.info(format!("Synced {} upstream APT repo files.", sources.len()));
        }
        return Ok(());
    }

    if global.dry_run {
        out.print_dry_run(&[
            crate::util::output::PlanStep::Run {
                command: format!(
                    "tar --zstd -cf {CONFIG_BACKUP_DIR}/pre-upgrade-<timestamp>.tar.zst {}",
                    MANAGED_CONFIG_DIRS.join(" ")
                ),
            },
            crate::util::output::PlanStep::Run {
                command: if args.security_only {
                    "unattended-upgrade (security-only)".to_string()
                } else {
                    "apt-get update && apt-get dist-upgrade -y && apt-get autoremove -y".to_string()
                },
            },
        ]);
        return Ok(());
    }

    let sources: Vec<&Path> = MANAGED_CONFIG_DIRS.iter().map(Path::new).collect();
    let backup_path = backup_managed_configs(Path::new(CONFIG_BACKUP_DIR), &sources)?;
    out.info(format!(
        "Saved pre-upgrade config backup to {}",
        backup_path.display()
    ));

    apt_upgrade(args.security_only)?;
    let _ = handle_sync(global, out);
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "maintenance": true,
            "security_only": args.security_only,
            "config_backup": backup_path.display().to_string(),
        }));
    } else {
        out.info("System maintenance completed.");
    }
    Ok(())
}

pub fn handle_info(args: InfoArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let sites = StateDb::open_default()
        .and_then(|db| db.list_sites())
        .unwrap_or_default();
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(&cfg, &sites, hw.has_zram),
    );

    let mut sys = System::new_all();
    sys.refresh_memory();
    let ram_used_mb = sys.used_memory() / (1024 * 1024);

    let versions = ComponentVersions {
        nginx: cmd_version("nginx", &["-v"]),
        php: cmd_version(&format!("php{}", cfg.php.default_version), &["-v"])
            .or_else(|| cmd_version("php", &["-v"])),
        mariadb: cmd_version("mariadb", &["--version"]),
        redis: cmd_version("redis-server", &["--version"]),
    };

    let tmpfs_tmp_used_mb = detect_tmp_usage_mb();
    let service_memory = collect_service_memory(&cfg, &sites);
    let php_limits = collect_php_limits(&cfg.php.default_version);
    let cache_dir = if cfg.nginx.cache_storage == "tmpfs" {
        "/var/cache/nginx-tmpfs"
    } else {
        "/var/cache/nginx"
    };
    let mut log_paths: Vec<PathBuf> = sites
        .iter()
        .map(|s| PathBuf::from(format!("/var/www/{}/logs/access.log", s.domain)))
        .collect();
    log_paths.push(PathBuf::from("/var/log/nginx/access.log"));
    let cache_stats = collect_cache_stats(Path::new(cache_dir), &log_paths);

    let report = InfoReport {
        arch: hw.arch.clone(),
        page_size_bytes: hw.page_size_bytes,
        ram_total_mb: hw.total_ram_mb,
        ram_used_mb,
        tmpfs_tmp_used_mb,
        service_memory,
        php_limits,
        cache_stats,
        profile: computed,
        versions,
    };

    if global.json {
        out.print_json_ok(&report);
        return Ok(());
    }

    let show_all = !(args.nginx || args.php || args.mysql || args.redis || args.ram || args.arch);
    if show_all || args.arch {
        out.info(format!(
            "Arch: {} | Page size: {} bytes",
            report.arch, report.page_size_bytes
        ));
    }
    if show_all || args.ram {
        out.info(format!(
            "RAM: {}/{} MB (tier {}) | /tmp usage: {}",
            report.ram_used_mb,
            report.ram_total_mb,
            report.profile.tier_label,
            report
                .tmpfs_tmp_used_mb
                .map(|m| format!("{m:.1} MB"))
                .unwrap_or_else(|| "-".into())
        ));
        let svc_parts: Vec<String> = report
            .service_memory
            .iter()
            .filter_map(|s| s.memory_mb.map(|m| format!("{}={m:.1}MB", s.unit)))
            .collect();
        if svc_parts.is_empty() {
            out.info("Services RAM: unavailable");
        } else {
            out.info(format!("Services RAM: {}", svc_parts.join(", ")));
        }
    }
    if show_all || args.nginx {
        out.info(format!(
            "Nginx: {}",
            report.versions.nginx.as_deref().unwrap_or("not installed")
        ));
        let ratio = report
            .cache_stats
            .hit_ratio_pct
            .map(|r| format!("{r:.1}%"))
            .unwrap_or_else(|| "-".to_string());
        out.info(format!(
            "Cache: {} ({} files, {:.1} MB) | HIT={} MISS={} BYPASS={} EXPIRED={} STALE={} (hit ratio {})",
            report.cache_stats.cache_dir,
            report.cache_stats.entries,
            report.cache_stats.size_bytes as f64 / (1024.0 * 1024.0),
            report.cache_stats.hits,
            report.cache_stats.misses,
            report.cache_stats.bypasses,
            report.cache_stats.expired,
            report.cache_stats.stale,
            ratio
        ));
    }
    if show_all || args.php {
        out.info(format!(
            "PHP:   {} (global worker budget {})",
            report.versions.php.as_deref().unwrap_or("not installed"),
            report.profile.php_global_max_children
        ));
        if let Some(ref lim) = report.php_limits {
            out.info(format!(
                "PHP limits: memory_limit={} upload_max_filesize={} post_max_size={} max_execution_time={} opcache={}M jit={}",
                lim.memory_limit.as_deref().unwrap_or("-"),
                lim.upload_max_filesize.as_deref().unwrap_or("-"),
                lim.post_max_size.as_deref().unwrap_or("-"),
                lim.max_execution_time.as_deref().unwrap_or("-"),
                lim.opcache_memory_consumption.as_deref().unwrap_or("-"),
                lim.opcache_jit.as_deref().unwrap_or("-"),
            ));
        }
    }
    if show_all || args.mysql {
        out.info(format!(
            "DB:    {} (InnoDB pool {}M)",
            report
                .versions
                .mariadb
                .as_deref()
                .unwrap_or("not installed"),
            report.profile.innodb_buffer_pool_size_mb
        ));
    }
    if show_all || args.redis {
        out.info(format!(
            "Redis: {} (maxmemory {}mb)",
            report.versions.redis.as_deref().unwrap_or("not installed"),
            report.profile.redis_maxmemory_mb
        ));
    }
    Ok(())
}

pub fn handle_log(args: LogArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let LogSubcommand::Show(show) = args.command;
    let path = if let Some(ref domain) = show.domain {
        if show.error {
            format!("/var/www/{domain}/logs/error.log")
        } else if show.php {
            format!("/var/www/{domain}/logs/php-slow.log")
        } else {
            format!("/var/www/{domain}/logs/access.log")
        }
    } else if show.mysql {
        "/var/log/mysql/mariadb-slow.log".to_string()
    } else if show.php {
        let cfg = AwxConfig::load_default_path()?;
        format!("/var/log/php{}-fpm.log", cfg.php.default_version)
    } else if show.error {
        "/var/log/nginx/error.log".to_string()
    } else if show.access || show.nginx {
        "/var/log/nginx/access.log".to_string()
    } else {
        crate::util::auditlog::AWXOPS_LOG.to_string()
    };

    if show.follow {
        let _ = Command::new("tail")
            .args(["-n", &show.lines.to_string(), "-f", &path])
            .status();
        return Ok(());
    }

    if !Path::new(&path).exists() {
        return Err(AwxError::NotFound(format!("Log file not found: {path}")));
    }
    let raw = fs::read_to_string(&path)?;
    let tail: Vec<String> = raw
        .lines()
        .rev()
        .take(show.lines)
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    if global.json {
        out.print_json_ok(&serde_json::json!({ "path": path, "lines": tail }));
    } else {
        for l in tail {
            println!("{l}");
        }
    }
    Ok(())
}

/// Archive a site's `htdocs` and a fresh database dump into `/var/www/<domain>/backups`.
/// `label` is appended to the file name. Returns the archive path.
pub fn backup_site(db: &StateDb, site: &SiteRecord, dest: &str, label: &str) -> Result<String> {
    let _lock = crate::util::lock::site_data(&site.slug)?;
    let site_base = PathBuf::from(format!("/var/www/{}", site.domain));
    let backup_dir = site_base.join("backups");
    fs::create_dir_all(&backup_dir)?;
    // Archives hold wp-config.php and the database: keep other local users out
    fs::set_permissions(&backup_dir, fs::Permissions::from_mode(0o700))?;

    let stem = format!(
        "{}-{}{label}",
        site.slug,
        Utc::now().format("%Y%m%d-%H%M%S")
    );
    let archive = backup_dir.join(format!("{stem}.tar.zst"));
    let sql_name = format!("{stem}.sql");
    let sql_tmp = backup_dir.join(&sql_name);

    let res = write_backup(&site_base, site.db_name.as_deref(), &archive, &sql_name);
    let _ = fs::remove_file(&sql_tmp);
    if let Err(e) = res {
        let _ = fs::remove_file(&archive);
        return Err(e);
    }

    let size_bytes = fs::metadata(&archive).map(|m| m.len() as i64).unwrap_or(0);
    let loc = archive.display().to_string();
    db.insert_backup(Some(site.id), dest, &loc, size_bytes)?;
    Ok(loc)
}

fn write_backup(
    site_base: &Path,
    db_name: Option<&str>,
    archive: &Path,
    sql_name: &str,
) -> Result<()> {
    let sql_rel = format!("backups/{sql_name}");
    let mut members = vec!["htdocs"];
    if let Some(db_name) = db_name {
        // Straight to disk: a dump can be larger than a small VPS's RAM
        let dump = Command::new("nice")
            .args([
                "-n",
                "19",
                "ionice",
                "-c3",
                "mariadb-dump",
                "--single-transaction",
                db_name,
            ])
            .stdout(fs::File::create(site_base.join(&sql_rel))?)
            .output()?;
        if !dump.status.success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("mariadb-dump {db_name}"),
                detail: String::from_utf8_lossy(&dump.stderr).trim().to_string(),
            });
        }
        members.push(&sql_rel);
    }

    // Only this run's dump is added from backups/, never earlier archives
    let tar = Command::new("nice")
        .args(["-n", "19", "ionice", "-c3", "tar", "--zstd", "-cf"])
        .arg(archive)
        .arg("-C")
        .arg(site_base)
        .args(&members)
        .output()?;
    // GNU tar exits 1 when a file changed while being read, which is normal on a live site
    if !matches!(tar.status.code(), Some(0 | 1)) {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("tar --zstd -cf {}", archive.display()),
            detail: String::from_utf8_lossy(&tar.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn backup_sql_rel_path(archive: &Path) -> Option<String> {
    let fname = archive.file_name()?.to_str()?;
    let stem = fname.strip_suffix(".tar.zst")?;
    if stem.is_empty() {
        return None;
    }
    Some(format!("backups/{stem}.sql"))
}

fn import_mariadb_dump(db_name: &str, sql_path: &Path) -> Result<()> {
    let file = fs::File::open(sql_path)?;
    let out = Command::new("mariadb").arg(db_name).stdin(file).output()?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("mariadb {db_name}"),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Ask before a local archive replaces the live site. Unlike an off-site restore, this one doesn't
/// save the current state first.
fn confirm_local_restore(
    global: &GlobalOpts,
    domain: &str,
    archive: &Path,
    has_db: bool,
) -> Result<()> {
    if !archive.is_file() {
        return Err(AwxError::NotFound(format!(
            "Backup {} does not exist",
            archive.display()
        )));
    }
    let what = if has_db {
        "files and database"
    } else {
        "files"
    };
    crate::backup::confirm(
        global,
        &format!(
            "Replace the current {what} of {domain} with the backup {}? Everything newer is lost, and the current state is not saved first.",
            archive.display()
        ),
    )
}

fn restore_backup_archive(
    archive: &Path,
    site_base: &Path,
    db_name: Option<&str>,
    import_sql: impl FnOnce(&str, &Path) -> Result<()>,
) -> Result<bool> {
    let status = Command::new("tar")
        .args(["--zstd", "-xf"])
        .arg(archive)
        .arg("-C")
        .arg(site_base)
        .status()?;
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "tar --zstd -xf".to_string(),
            detail: "Restore extraction failed".to_string(),
        });
    }

    let Some(db_name) = db_name else {
        return Ok(false);
    };

    let sql_rel = backup_sql_rel_path(archive).ok_or_else(|| {
        AwxError::NotFound(format!(
            "Cannot determine SQL dump name from archive {}",
            archive.display()
        ))
    })?;
    let sql_path = site_base.join(&sql_rel);
    if !sql_path.is_file() {
        return Err(AwxError::NotFound(format!(
            "SQL dump missing from backup archive: expected {}",
            sql_path.display()
        )));
    }
    let res = import_sql(db_name, &sql_path);
    let _ = fs::remove_file(&sql_path);
    res?;
    Ok(true)
}

/// Unpack only the database dump of a local archive into `dir`.
pub fn extract_archive_sql(archive: &Path, dir: &Path) -> Result<PathBuf> {
    let rel = backup_sql_rel_path(archive)
        .ok_or_else(|| AwxError::NotFound(format!("No dump in {}", archive.display())))?;
    let out = Command::new("tar")
        .args(["--zstd", "-xf"])
        .arg(archive)
        .arg("-C")
        .arg(dir)
        .arg(&rel)
        .output()?;
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "tar --zstd -xf".to_string(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(dir.join(rel))
}

pub const CONFIG_BACKUP_DIR: &str = "/var/backups/awxops";
pub const MANAGED_CONFIG_DIRS: &[&str] = &[
    "/etc/awxops",
    "/etc/nginx",
    "/etc/php",
    "/etc/mysql",
    "/etc/redis",
];

fn backup_managed_configs(backup_root: &Path, sources: &[&Path]) -> Result<PathBuf> {
    let existing: Vec<&Path> = sources.iter().copied().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        return Err(AwxError::NotFound(
            "No managed config directories found to back up".to_string(),
        ));
    }
    fs::create_dir_all(backup_root)?;
    fs::set_permissions(backup_root, fs::Permissions::from_mode(0o700))?;

    let archive = backup_root.join(format!(
        "pre-upgrade-{}.tar.zst",
        Utc::now().format("%Y%m%d-%H%M%S")
    ));
    let mut cmd = Command::new("tar");
    cmd.args(["--zstd", "-cf"]).arg(&archive);
    for src in existing {
        cmd.arg(src);
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let _ = fs::remove_file(&archive);
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("tar --zstd -cf {}", archive.display()),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o600))?;
    Ok(archive)
}

pub fn validate_backup_dest(dest: &str) -> Result<()> {
    match dest.to_ascii_lowercase().as_str() {
        "local" | "b2" => Ok(()),
        "s3" => Err(AwxError::InvalidArgs(
            "Archiving to S3 is not implemented; use --dest=b2 for off-site backups".to_string(),
        )),
        _ => Err(AwxError::InvalidArgs(format!(
            "Unknown backup destination '{dest}'; supported values: local, b2"
        ))),
    }
}

pub fn handle_backup(args: BackupArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let dest = match &args.command {
        BackupSubcommand::Create { dest, .. } | BackupSubcommand::List { dest, .. } => dest,
        BackupSubcommand::Restore(r) => &r.dest,
        _ => "b2",
    };
    validate_backup_dest(dest)?;
    if dest.eq_ignore_ascii_case("b2") {
        return crate::backup::handle(args.command, global, out);
    }
    match args.command {
        BackupSubcommand::Create {
            domain,
            dest,
            protect,
        } => {
            if protect {
                return Err(AwxError::InvalidArgs(
                    "--protect needs --dest=b2".to_string(),
                ));
            }
            if !global.dry_run {
                require_root()?;
            }
            let db = StateDb::open_default()?;
            let sites = db.list_sites()?;
            let targets: Vec<_> = sites
                .into_iter()
                .filter(|s| domain.as_deref().is_none_or(|d| d == s.domain))
                .collect();
            if let Some(ref d) = domain {
                if targets.is_empty() {
                    return Err(AwxError::SiteNotFound(d.clone()));
                }
            }

            if global.dry_run {
                let steps: Vec<_> = targets
                    .iter()
                    .map(|s| crate::util::output::PlanStep::Run {
                        command: format!("nice -n 19 ionice -c3 backup {} -> {dest}", s.domain),
                    })
                    .collect();
                out.print_dry_run(&steps);
                return Ok(());
            }

            let mut created = Vec::new();
            for s in &targets {
                created.push(backup_site(&db, s, &dest, "")?);
            }

            if global.json {
                out.print_json_ok(&serde_json::json!({ "backups": created }));
            } else {
                out.info(format!("Created {} backup(s).", created.len()));
            }
            Ok(())
        }
        BackupSubcommand::List { domain, .. } => {
            let db = StateDb::open_default()?;
            let site_id = if let Some(ref d) = domain {
                Some(db.get_site_required(d)?.id)
            } else {
                None
            };
            let list = db.list_backups(site_id)?;
            if global.json {
                out.print_json_ok(&list);
            } else {
                for b in list {
                    out.info(format!(
                        "#{} [{}] {} ({} bytes) @ {}",
                        b.id, b.dest_type, b.location, b.size_bytes, b.created_at
                    ));
                }
            }
            Ok(())
        }
        BackupSubcommand::Restore(args) => {
            let (domain, file) = (args.domain, args.file);
            if args.snapshot.is_some()
                || args.before.is_some()
                || args.files
                || args.db
                || args.target.is_some()
                || args.force
            {
                return Err(AwxError::InvalidArgs(
                    "--snapshot, --before, --files, --db, --target and --force need --dest=b2"
                        .to_string(),
                ));
            }
            if !global.dry_run {
                require_root()?;
            }
            let db = StateDb::open_default()?;
            let site = db.get_site_required(&domain)?;
            let archive = if let Some(f) = file {
                PathBuf::from(f)
            } else {
                let list = db.list_backups(Some(site.id))?;
                PathBuf::from(
                    list.first()
                        .ok_or_else(|| AwxError::NotFound(format!("No backups for {domain}")))?
                        .location
                        .clone(),
                )
            };

            let site_base = PathBuf::from(format!("/var/www/{domain}"));
            let sql_rel = backup_sql_rel_path(&archive);
            if global.dry_run {
                let mut steps = vec![crate::util::output::PlanStep::Run {
                    command: format!(
                        "tar --zstd -xf {} -C {}",
                        archive.display(),
                        site_base.display()
                    ),
                }];
                if let Some(ref db_name) = site.db_name {
                    let sql_disp = sql_rel
                        .as_deref()
                        .map(|r| site_base.join(r).display().to_string())
                        .unwrap_or_else(|| format!("{}/backups/<dump>.sql", site_base.display()));
                    steps.push(crate::util::output::PlanStep::Run {
                        command: format!("mariadb {db_name} < {sql_disp}"),
                    });
                }
                out.print_dry_run(&steps);
                return Ok(());
            }

            confirm_local_restore(global, &domain, &archive, site.db_name.is_some())?;
            let _lock = crate::util::lock::site_data(&site.slug)?;
            let imported_db = baseline::accept_changes_of(&site, || {
                harden::with_code_unlocked(&site, || {
                    restore_backup_archive(
                        &archive,
                        &site_base,
                        site.db_name.as_deref(),
                        import_mariadb_dump,
                    )
                })
            })?;
            // The archive may be older than the site's current settings
            let cfg = AwxConfig::load_default_path()?;
            harden::apply_permissions(&site)?;
            if crate::wp::is_wordpress(&site) {
                baseline::accept_changes_of(&site, || harden::apply(&site, &cfg))?;
                crate::wp::refresh_site_caches(&site, &cfg, out);
            }

            if global.json {
                out.print_json_ok(&serde_json::json!({
                    "restored": domain,
                    "archive": archive.display().to_string(),
                    "database_restored": imported_db,
                }));
            } else if imported_db {
                out.info(format!(
                    "Restored {domain} (files and database) from {}",
                    archive.display()
                ));
            } else {
                out.info(format!("Restored {domain} from {}", archive.display()));
            }
            Ok(())
        }
        _ => crate::backup::handle(args.command, global, out),
    }
}

pub fn handle_shell_init(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let snippet = r#"awxops() {
    if [ "$1" = "site" ] && [ "$2" = "cd" ] && [ -n "$3" ]; then
        local dir
        dir="$(command awxops site cd "$3")" || return $?
        cd "$dir" || return $?
    else
        command awxops "$@"
    fi
}
wo() {
    awxops "$@"
}
"#;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "script": snippet }));
    } else {
        print!("{snippet}");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct SelfUpdateReport {
    pub current_version: String,
    pub target_tag: String,
    pub target_version: String,
    pub update_available: bool,
    pub updated: bool,
    pub binary_path: String,
}

pub fn handle_self_update(
    args: SelfUpdateArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => {
            if !global.dry_run {
                return Err(AwxError::PreflightFailed(format!(
                    "Self-update supports Linux x86_64/aarch64 binaries (current arch: {other})"
                )));
            }
            "amd64"
        }
    };
    if !global.dry_run && !args.check && std::env::consts::OS != "linux" {
        return Err(AwxError::PreflightFailed(format!(
            "Self-update installs Linux binaries only (current OS: {})",
            std::env::consts::OS
        )));
    }

    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let exe_path =
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/awxops"));
    let asset_name = format!("awxops-linux-{arch}");

    if global.dry_run {
        let base = if args.version == "latest" {
            "https://github.com/WPoets/awxops/releases/latest/download".to_string()
        } else {
            let tag = normalize_tag(&args.version);
            format!("https://github.com/WPoets/awxops/releases/download/{tag}")
        };
        out.print_dry_run(&[
            crate::util::output::PlanStep::Run {
                command: format!(
                    "download {base}/{asset_name} + SHA256SUMS.txt and verify SHA-256"
                ),
            },
            crate::util::output::PlanStep::Write {
                path: exe_path.display().to_string(),
                diff: None,
            },
        ]);
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AwxError::Runtime(format!("Async runtime error: {e}")))?;

    let client = reqwest::Client::builder()
        .user_agent(format!("awxops/{current_version}"))
        .build()
        .map_err(|e| AwxError::Runtime(format!("HTTP client error: {e}")))?;

    let api_url = if args.version == "latest" {
        "https://api.github.com/repos/WPoets/awxops/releases/latest".to_string()
    } else {
        let tag = normalize_tag(&args.version);
        format!("https://api.github.com/repos/WPoets/awxops/releases/tags/{tag}")
    };

    let release: serde_json::Value = rt.block_on(async {
        let resp =
            client
                .get(&api_url)
                .send()
                .await
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: format!("GET {api_url}"),
                    detail: e.to_string(),
                })?;
        if !resp.status().is_success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("GET {api_url}"),
                detail: format!("HTTP {}", resp.status()),
            });
        }
        resp.json()
            .await
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("parse release JSON from {api_url}"),
                detail: e.to_string(),
            })
    })?;

    let target_tag = release["tag_name"]
        .as_str()
        .ok_or_else(|| AwxError::Runtime("Missing tag_name in release metadata".into()))?
        .to_string();
    let target_version = target_tag.trim_start_matches('v').to_string();
    let update_available = is_newer_version(&current_version, &target_version);

    if args.check {
        let report = SelfUpdateReport {
            current_version,
            target_tag,
            target_version,
            update_available,
            updated: false,
            binary_path: exe_path.display().to_string(),
        };
        if global.json {
            out.print_json_ok(&report);
        } else if report.update_available {
            out.info(format!(
                "Update available: {} -> {} ({}). Run `sudo awxops self-update`.",
                report.current_version, report.target_version, report.target_tag
            ));
        } else {
            out.info(format!(
                "awxops {} is up to date (latest: {}).",
                report.current_version, report.target_tag
            ));
        }
        return Ok(());
    }

    if args.version == "latest" && !update_available && !args.force {
        let report = SelfUpdateReport {
            current_version: current_version.clone(),
            target_tag: target_tag.clone(),
            target_version,
            update_available: false,
            updated: false,
            binary_path: exe_path.display().to_string(),
        };
        if global.json {
            out.print_json_ok(&report);
        } else {
            out.info(format!(
                "awxops {current_version} is already up to date ({target_tag})."
            ));
        }
        return Ok(());
    }

    require_root()?;

    let assets = release["assets"].as_array();
    let bin_url = find_asset_url(assets, &asset_name).unwrap_or_else(|| {
        format!("https://github.com/WPoets/awxops/releases/download/{target_tag}/{asset_name}")
    });
    let sums_url = find_asset_url(assets, "SHA256SUMS.txt").unwrap_or_else(|| {
        format!("https://github.com/WPoets/awxops/releases/download/{target_tag}/SHA256SUMS.txt")
    });

    let (sums_text, bin_bytes) = rt.block_on(async {
        let sums_resp =
            client
                .get(&sums_url)
                .send()
                .await
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: format!("GET {sums_url}"),
                    detail: e.to_string(),
                })?;
        if !sums_resp.status().is_success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("GET {sums_url}"),
                detail: format!("HTTP {}", sums_resp.status()),
            });
        }
        let sums_text = sums_resp
            .text()
            .await
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("read {sums_url}"),
                detail: e.to_string(),
            })?;

        let bin_resp =
            client
                .get(&bin_url)
                .send()
                .await
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: format!("GET {bin_url}"),
                    detail: e.to_string(),
                })?;
        if !bin_resp.status().is_success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("GET {bin_url}"),
                detail: format!("HTTP {}", bin_resp.status()),
            });
        }
        let bin_bytes = bin_resp
            .bytes()
            .await
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("read {bin_url}"),
                detail: e.to_string(),
            })?;
        Ok((sums_text, bin_bytes))
    })?;

    let expected_sha = parse_sha256sums_for_asset(&sums_text, &asset_name)?;
    let actual_sha = hex::encode(Sha256::digest(&bin_bytes));
    if actual_sha != expected_sha {
        return Err(AwxError::ChecksumMismatch(format!(
            "{asset_name} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
        )));
    }

    crate::util::tx::atomic_write_file(&exe_path, &bin_bytes, 0o755)?;

    let report = SelfUpdateReport {
        current_version: current_version.clone(),
        target_tag: target_tag.clone(),
        target_version: target_version.clone(),
        update_available,
        updated: true,
        binary_path: exe_path.display().to_string(),
    };
    if global.json {
        out.print_json_ok(&report);
    } else {
        out.info(format!(
            "Updated awxops {current_version} -> {target_version} at {}",
            exe_path.display()
        ));
    }
    Ok(())
}

fn normalize_tag(v: &str) -> String {
    let trimmed = v.trim();
    if trimmed.starts_with('v') {
        trimmed.to_string()
    } else {
        format!("v{trimmed}")
    }
}

fn parse_semver(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().trim_start_matches('v').split('-').next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    Some((major, minor, patch))
}

fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(c), Some(n)) => n > c,
        _ => candidate.trim_start_matches('v') != current.trim_start_matches('v'),
    }
}

fn find_asset_url(assets: Option<&Vec<serde_json::Value>>, name: &str) -> Option<String> {
    let list = assets?;
    for a in list {
        if a["name"].as_str() == Some(name) {
            if let Some(url) = a["browser_download_url"].as_str() {
                return Some(url.to_string());
            }
        }
    }
    None
}

fn parse_sha256sums_for_asset(sums_text: &str, asset: &str) -> Result<String> {
    for line in sums_text.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(hash), Some(file)) = (parts.next(), parts.next()) {
            let file_clean = file.trim_start_matches('*');
            if file_clean == asset && hash.len() == 64 {
                return Ok(hash.to_ascii_lowercase());
            }
        }
    }
    Err(AwxError::ChecksumMismatch(format!(
        "No SHA-256 entry for {asset} in SHA256SUMS.txt"
    )))
}

fn cmd_version(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let combined = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    combined
        .lines()
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn collect_service_memory(cfg: &AwxConfig, sites: &[SiteRecord]) -> Vec<ServiceMemory> {
    let mut php_versions: Vec<String> = vec![cfg.php.default_version.clone()];
    for s in sites {
        if let Some(ref pv) = s.php_version {
            if !php_versions.contains(pv) {
                php_versions.push(pv.clone());
            }
        }
    }
    php_versions.sort();

    let mut units: Vec<String> = vec!["nginx.service".to_string()];
    for pv in php_versions {
        units.push(format!("php{pv}-fpm.service"));
    }
    units.extend(
        [
            "mariadb.service",
            "redis-server.service",
            "fail2ban.service",
            "awxops-monitor.service",
        ]
        .into_iter()
        .map(str::to_string),
    );

    units
        .into_iter()
        .map(|unit| {
            let active = crate::os::systemd::is_active(&unit);
            let memory_mb = crate::os::systemd::unit_memory_bytes(&unit)
                .map(|b| ((b as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0);
            ServiceMemory {
                unit,
                active,
                memory_mb,
            }
        })
        .collect()
}

fn parse_php_limits_ini(content: &str) -> PhpLimits {
    let mut lim = PhpLimits::default();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('[') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().to_string();
        if val.is_empty() {
            continue;
        }
        match key {
            "memory_limit" => lim.memory_limit = Some(val),
            "max_execution_time" => lim.max_execution_time = Some(val),
            "max_input_time" => lim.max_input_time = Some(val),
            "max_input_vars" => lim.max_input_vars = Some(val),
            "upload_max_filesize" => lim.upload_max_filesize = Some(val),
            "post_max_size" => lim.post_max_size = Some(val),
            "opcache.memory_consumption" => lim.opcache_memory_consumption = Some(val),
            "opcache.jit" => lim.opcache_jit = Some(val),
            _ => {}
        }
    }
    lim
}

fn parse_php_info_output(content: &str) -> PhpLimits {
    let mut lim = PhpLimits::default();
    for line in content.lines() {
        let Some((k, rest)) = line.split_once("=>") else {
            continue;
        };
        let key = k.trim();
        let val = rest.split("=>").next().unwrap_or("").trim().to_string();
        if val.is_empty() || val == "no value" {
            continue;
        }
        match key {
            "memory_limit" => lim.memory_limit = Some(val),
            "max_execution_time" => lim.max_execution_time = Some(val),
            "max_input_time" => lim.max_input_time = Some(val),
            "max_input_vars" => lim.max_input_vars = Some(val),
            "upload_max_filesize" => lim.upload_max_filesize = Some(val),
            "post_max_size" => lim.post_max_size = Some(val),
            "opcache.memory_consumption" => lim.opcache_memory_consumption = Some(val),
            "opcache.jit" => lim.opcache_jit = Some(val),
            _ => {}
        }
    }
    lim
}

fn collect_php_limits(php_ver: &str) -> Option<PhpLimits> {
    let ini_path = format!("/etc/php/{php_ver}/fpm/conf.d/99-awxops.ini");
    if let Ok(raw) = fs::read_to_string(&ini_path) {
        let lim = parse_php_limits_ini(&raw);
        if lim.memory_limit.is_some() || lim.upload_max_filesize.is_some() {
            return Some(lim);
        }
    }
    for bin in [
        format!("php-fpm{php_ver}"),
        format!("php{php_ver}"),
        "php".to_string(),
    ] {
        if let Ok(out) = Command::new(&bin).arg("-i").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let lim = parse_php_info_output(&text);
                if lim.memory_limit.is_some() || lim.upload_max_filesize.is_some() {
                    return Some(lim);
                }
            }
        }
    }
    None
}

fn walk_cache_dir(dir: &Path, entries: &mut u64, size_bytes: &mut u64) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() {
            walk_cache_dir(&path, entries, size_bytes);
        } else if ft.is_file() {
            *entries += 1;
            *size_bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
}

fn tally_cache_statuses(log_text: &str, stats: &mut CacheStats) {
    for line in log_text.lines() {
        if let Some(pos) = line.rfind("cache=") {
            let status = line[pos + "cache=".len()..]
                .split_whitespace()
                .next()
                .unwrap_or("");
            match status {
                "HIT" => stats.hits += 1,
                "MISS" => stats.misses += 1,
                "BYPASS" => stats.bypasses += 1,
                "EXPIRED" => stats.expired += 1,
                "STALE" => stats.stale += 1,
                _ => {}
            }
        }
    }
}

fn collect_cache_stats(cache_dir: &Path, log_paths: &[PathBuf]) -> CacheStats {
    let mut stats = CacheStats {
        cache_dir: cache_dir.display().to_string(),
        ..Default::default()
    };
    if cache_dir.is_dir() {
        walk_cache_dir(cache_dir, &mut stats.entries, &mut stats.size_bytes);
    }
    for lp in log_paths {
        if let Ok(text) = fs::read_to_string(lp) {
            tally_cache_statuses(&text, &mut stats);
        }
    }
    let denom = stats.hits + stats.misses;
    if denom > 0 {
        stats.hit_ratio_pct = Some((stats.hits as f64 / denom as f64 * 1000.0).round() / 10.0);
    }
    stats
}

fn detect_tmp_usage_mb() -> Option<f64> {
    let out = Command::new("df").args(["-k", "/tmp"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    let used_kb: f64 = cols.get(2)?.parse().ok()?;
    Some((used_kb / 1024.0 * 10.0).round() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_self_update_semver_and_checksum_parsing() {
        assert!(is_newer_version("0.1.1", "0.1.2"));
        assert!(is_newer_version("0.1.1", "v0.2.0"));
        assert!(!is_newer_version("0.1.2", "0.1.2"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));

        let sums = "ab2e0c74f486a1cd08e55c72639694b2cf4cdfeba4ed72deb5d3367dfb5d1229  awxops-linux-amd64\n\
                    b0cc0edcfd1a7aaa066dd12d78b815fbee1d6753e9db471c51d0bdfab7bb4c9f  awxops-linux-arm64\n";
        assert_eq!(
            parse_sha256sums_for_asset(sums, "awxops-linux-amd64").unwrap(),
            "ab2e0c74f486a1cd08e55c72639694b2cf4cdfeba4ed72deb5d3367dfb5d1229"
        );
        assert!(parse_sha256sums_for_asset(sums, "missing-asset").is_err());
    }

    #[test]
    fn test_backup_sql_rel_path_and_restore_archive() {
        assert_eq!(
            backup_sql_rel_path(Path::new(
                "/var/www/ex.com/backups/ex_com-20261227-120000.tar.zst"
            ))
            .as_deref(),
            Some("backups/ex_com-20261227-120000.sql")
        );
        assert_eq!(
            backup_sql_rel_path(Path::new(
                "/var/www/ex.com/backups/ex_com-20261227-120000-pre-update.tar.zst"
            ))
            .as_deref(),
            Some("backups/ex_com-20261227-120000-pre-update.sql")
        );
        assert_eq!(backup_sql_rel_path(Path::new("/tmp/not-zstd.tar.gz")), None);

        let zstd_ok = Command::new("zstd").arg("--version").output().is_ok();
        if !zstd_ok {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let src_base = dir.path().join("src");
        let dst_base = dir.path().join("dst");
        fs::create_dir_all(src_base.join("htdocs")).unwrap();
        fs::create_dir_all(src_base.join("backups")).unwrap();
        fs::create_dir_all(&dst_base).unwrap();
        fs::write(src_base.join("htdocs/index.php"), "<?php echo 'ok';").unwrap();
        let stem = "ex_com-20261227-120000";
        let sql_rel = format!("backups/{stem}.sql");
        fs::write(src_base.join(&sql_rel), "CREATE TABLE t (id INT);").unwrap();
        let archive = dir.path().join(format!("{stem}.tar.zst"));
        let tar_status = Command::new("tar")
            .args(["--zstd", "-cf"])
            .arg(&archive)
            .arg("-C")
            .arg(&src_base)
            .args(["htdocs", &sql_rel])
            .status()
            .unwrap();
        assert!(tar_status.success());

        let mut seen = None;
        let imported = restore_backup_archive(&archive, &dst_base, Some("wp_ex"), |db, sql| {
            seen = Some((db.to_string(), fs::read_to_string(sql).unwrap()));
            Ok(())
        })
        .unwrap();
        assert!(imported);
        assert_eq!(
            fs::read_to_string(dst_base.join("htdocs/index.php")).unwrap(),
            "<?php echo 'ok';"
        );
        assert_eq!(
            seen,
            Some(("wp_ex".to_string(), "CREATE TABLE t (id INT);".to_string()))
        );
        assert!(!dst_base.join(&sql_rel).exists());

        // Archive without SQL dump fails for a DB site
        let archive_no_sql = dir.path().join(format!("{stem}-nosql.tar.zst"));
        let tar_no_sql = Command::new("tar")
            .args(["--zstd", "-cf"])
            .arg(&archive_no_sql)
            .arg("-C")
            .arg(&src_base)
            .arg("htdocs")
            .status()
            .unwrap();
        assert!(tar_no_sql.success());
        let err = restore_backup_archive(&archive_no_sql, &dst_base, Some("wp_ex"), |_, _| Ok(()))
            .unwrap_err();
        assert!(err.to_string().contains("SQL dump missing"));
    }

    #[test]
    fn local_restore_needs_a_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("ex_com-20261227-120000.tar.zst");
        // `json` never prompts, so the test doesn't depend on a terminal
        let mut global = GlobalOpts {
            json: true,
            dry_run: false,
            yes: true,
            profile: "auto".to_string(),
            verbose: false,
            quiet: false,
        };

        let err = confirm_local_restore(&global, "ex.com", &archive, true).unwrap_err();
        assert!(matches!(err, AwxError::NotFound(_)), "{err}");

        fs::write(&archive, "").unwrap();
        confirm_local_restore(&global, "ex.com", &archive, true).unwrap();

        global.yes = false;
        let err = confirm_local_restore(&global, "ex.com", &archive, true).unwrap_err();
        assert!(matches!(err, AwxError::InvalidArgs(_)), "{err}");
        let text = err.to_string();
        assert!(text.contains("files and database of ex.com"), "{text}");
        assert!(text.contains(&archive.display().to_string()), "{text}");
        assert!(text.contains("Pass --yes"), "{text}");
        let err = confirm_local_restore(&global, "ex.com", &archive, false).unwrap_err();
        assert!(err.to_string().contains("current files of ex.com"), "{err}");
    }

    #[test]
    fn test_backup_managed_configs() {
        if Command::new("zstd").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let etc_awx = dir.path().join("etc-awxops");
        let missing = dir.path().join("missing");
        let backups = dir.path().join("backups");
        fs::create_dir_all(&etc_awx).unwrap();
        fs::write(etc_awx.join("config.toml"), "[general]\n").unwrap();

        let archive = backup_managed_configs(&backups, &[&etc_awx, &missing]).unwrap();
        assert!(archive.is_file());
        let mode = fs::metadata(&archive).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn test_parse_php_limits_and_cache_stats() {
        let ini = "\
[PHP]
memory_limit = 256M
max_execution_time = 120
max_input_time = 60
max_input_vars = 3000
upload_max_filesize = 64M
post_max_size = 64M

[opcache]
opcache.memory_consumption = 128
opcache.jit = disable
";
        let lim = parse_php_limits_ini(ini);
        assert_eq!(lim.memory_limit.as_deref(), Some("256M"));
        assert_eq!(lim.upload_max_filesize.as_deref(), Some("64M"));
        assert_eq!(lim.opcache_memory_consumption.as_deref(), Some("128"));
        assert_eq!(lim.opcache_jit.as_deref(), Some("disable"));

        let php_i = "memory_limit => 128M => 128M\nupload_max_filesize => 32M => 32M\n";
        let lim_i = parse_php_info_output(php_i);
        assert_eq!(lim_i.memory_limit.as_deref(), Some("128M"));
        assert_eq!(lim_i.upload_max_filesize.as_deref(), Some("32M"));

        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        fs::create_dir_all(cache.join("a/bc")).unwrap();
        fs::write(cache.join("a/bc/entry1"), "hello").unwrap();
        let log = dir.path().join("access.log");
        fs::write(
            &log,
            "1.2.3.4 - - [27/Dec/2026:10:00:00 +0000] \"GET / HTTP/2.0\" 200 100 \"-\" \"curl\" cache=HIT\n\
             1.2.3.4 - - [27/Dec/2026:10:00:01 +0000] \"GET /a HTTP/2.0\" 200 100 \"-\" \"curl\" cache=HIT\n\
             1.2.3.4 - - [27/Dec/2026:10:00:02 +0000] \"GET /b HTTP/2.0\" 200 100 \"-\" \"curl\" cache=HIT\n\
             1.2.3.4 - - [27/Dec/2026:10:00:03 +0000] \"GET /c HTTP/2.0\" 200 100 \"-\" \"curl\" cache=MISS\n\
             1.2.3.4 - - [27/Dec/2026:10:00:04 +0000] \"POST /wp-login.php HTTP/2.0\" 200 100 \"-\" \"curl\" cache=BYPASS\n",
        )
        .unwrap();
        let stats = collect_cache_stats(&cache, &[log]);
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.size_bytes, 5);
        assert_eq!(stats.hits, 3);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.bypasses, 1);
        assert_eq!(stats.hit_ratio_pct, Some(75.0));
    }
}
