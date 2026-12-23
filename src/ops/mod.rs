use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::Serialize;
use sysinfo::System;

use crate::cli::backup::{BackupArgs, BackupSubcommand};
use crate::cli::info::InfoArgs;
use crate::cli::log::{LogArgs, LogSubcommand};
use crate::cli::maintenance::MaintenanceArgs;
use crate::cli::GlobalOpts;
use crate::config::profile::{compute_profile, detect_hardware, ProfileName, ScalingOptions};
use crate::config::AwxConfig;
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::os::apt::{apt_upgrade, sync_upstream_repos};
use crate::os::release::detect_os_release;
use crate::os::users::require_root;
use crate::site::handle_sync;
use crate::util::output::OutputContext;

#[derive(Debug, Serialize)]
pub struct InfoReport {
    pub arch: String,
    pub page_size_bytes: usize,
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub tmpfs_tmp_used_mb: Option<f64>,
    pub profile: crate::config::profile::ComputedProfile,
    pub versions: ComponentVersions,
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
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;

    if args.sync_repos {
        let os = detect_os_release()?;
        let sources = sync_upstream_repos(&os, &cfg.nginx.repo, &cfg.nginx.branch, global.dry_run)?;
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
        out.print_dry_run(&[crate::util::output::PlanStep::Run {
            command: if args.security_only {
                "unattended-upgrade (security-only)".to_string()
            } else {
                "apt-get update && apt-get dist-upgrade -y && apt-get autoremove -y".to_string()
            },
        }]);
        return Ok(());
    }

    apt_upgrade(args.security_only)?;
    let _ = handle_sync(global, out);
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "maintenance": true,
            "security_only": args.security_only
        }));
    } else {
        out.info("System maintenance completed.");
    }
    Ok(())
}

pub fn handle_info(args: InfoArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let computed = compute_profile(&hw, &ScalingOptions::default());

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
    let report = InfoReport {
        arch: hw.arch.clone(),
        page_size_bytes: hw.page_size_bytes,
        ram_total_mb: hw.total_ram_mb,
        ram_used_mb,
        tmpfs_tmp_used_mb,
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
    }
    if show_all || args.nginx {
        out.info(format!(
            "Nginx: {}",
            report.versions.nginx.as_deref().unwrap_or("not installed")
        ));
    }
    if show_all || args.php {
        out.info(format!(
            "PHP:   {} (global worker budget {})",
            report.versions.php.as_deref().unwrap_or("not installed"),
            report.profile.php_global_max_children
        ));
    }
    if show_all || args.mysql {
        out.info(format!(
            "DB:    {} (InnoDB pool {}M)",
            report.versions.mariadb.as_deref().unwrap_or("not installed"),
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
        "/var/log/awxops/awxops.log".to_string()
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

pub fn handle_backup(args: BackupArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match args.command {
        BackupSubcommand::Create { domain, dest } => {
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
            let ts = Utc::now().format("%Y%m%d-%H%M%S");
            for s in targets {
                let backup_dir = PathBuf::from(format!("/var/www/{}/backups", s.domain));
                fs::create_dir_all(&backup_dir)?;
                let archive = backup_dir.join(format!("{}-{ts}.tar.zst", s.slug));
                let sql_tmp = backup_dir.join(format!("{}-{ts}.sql", s.slug));

                if let Some(ref db_name) = s.db_name {
                    let dump = Command::new("nice")
                        .args(["-n", "19", "ionice", "-c3", "mariadb-dump", db_name])
                        .output()?;
                    if dump.status.success() {
                        fs::write(&sql_tmp, &dump.stdout)?;
                    }
                }

                let status = Command::new("nice")
                    .args([
                        "-n",
                        "19",
                        "ionice",
                        "-c3",
                        "tar",
                        "--zstd",
                        "-cf",
                    ])
                    .arg(&archive)
                    .args(["-C", &format!("/var/www/{}", s.domain), "htdocs", "backups"])
                    .status()?;
                let _ = fs::remove_file(&sql_tmp);
                if !status.success() {
                    return Err(AwxError::ExternalCommandFailed {
                        cmd: "tar --zstd".to_string(),
                        detail: format!("Backup failed for {}", s.domain),
                    });
                }

                let size_bytes = fs::metadata(&archive).map(|m| m.len() as i64).unwrap_or(0);
                let loc = archive.display().to_string();
                db.insert_backup(Some(s.id), &dest, &loc, size_bytes)?;
                created.push(loc);
            }

            if global.json {
                out.print_json_ok(&serde_json::json!({ "backups": created }));
            } else {
                out.info(format!("Created {} backup(s).", created.len()));
            }
            Ok(())
        }
        BackupSubcommand::List { domain } => {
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
        BackupSubcommand::Restore { domain, file } => {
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

            if global.dry_run {
                out.print_dry_run(&[crate::util::output::PlanStep::Run {
                    command: format!("tar --zstd -xf {} -C /var/www/{domain}", archive.display()),
                }]);
                return Ok(());
            }

            let status = Command::new("tar")
                .args(["--zstd", "-xf"])
                .arg(&archive)
                .args(["-C", &format!("/var/www/{domain}")])
                .status()?;
            if !status.success() {
                return Err(AwxError::ExternalCommandFailed {
                    cmd: "tar --zstd -xf".to_string(),
                    detail: "Restore extraction failed".to_string(),
                });
            }

            if global.json {
                out.print_json_ok(&serde_json::json!({ "restored": domain, "archive": archive.display().to_string() }));
            } else {
                out.info(format!("Restored {domain} from {}", archive.display()));
            }
            Ok(())
        }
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
