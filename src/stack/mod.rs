pub mod acme;
pub mod db_tools;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use askama::Template;
use serde::Serialize;

use crate::cli::stack::{StackArgs, StackComponentFlags, StackSubcommand};
use crate::cli::tune::TuneArgs;
use crate::cli::GlobalOpts;
use crate::config::profile::{
    allocate_php_worker_budget, compute_profile, detect_hardware, ComputedProfile, ProfileName,
    ScalingOptions,
};
use crate::config::{AwxConfig, ALL_SITES, CONFIG_PATH};
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::os::apt::{
    apt_install, apt_install_only_upgrade, apt_remove, apt_update, apt_upgrade, sync_upstream_repos,
};
use crate::os::firewall::configure_default_ufw;
use crate::os::release::{detect_nginx_capabilities, detect_os_release};
use crate::os::swap::{probe_zram_available, resolve_zram_available, setup_zram_and_swap};
use crate::os::systemd::{
    apply_kernel_configs, daemon_reload, disable_now, enable_now, is_active, restart,
    unit_memory_bytes,
};
use crate::os::users::{add_user_to_group, require_root};
use crate::templates::*;
use crate::util::output::OutputContext;
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};

#[derive(Debug, Serialize)]
pub struct StackStatusReport {
    pub profile: ComputedProfile,
    pub services: Vec<ServiceStatus>,
}

#[derive(Debug, Serialize)]
pub struct ServiceStatus {
    pub name: String,
    pub active: bool,
    pub memory_mb: Option<f64>,
}

pub fn handle_stack(args: StackArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match args.command {
        StackSubcommand::Install(flags) => install_stack(flags, global, out),
        StackSubcommand::Remove(flags) => remove_stack(flags, false, global, out),
        StackSubcommand::Purge(flags) => remove_stack(flags, true, global, out),
        StackSubcommand::Upgrade(flags) => upgrade_stack(flags, global, out),
        StackSubcommand::Status => stack_status(global, out),
        StackSubcommand::Reset(flags) => reset_stack(flags, global, out),
        StackSubcommand::Tune(tune) => handle_tune(tune, global, out),
    }
}

pub fn handle_tune(tune: TuneArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !global.dry_run && tune.apply {
        require_root()?;
    }

    let mut cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default().or_else(|_| StateDb::open_in_memory())?;
    let sites = db.list_sites().unwrap_or_default();

    if let Some(ref cv) = tune.cache_valid {
        let parts: Vec<&str> = cv.split(',').map(|s| s.trim()).collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(AwxError::InvalidArgs(
                "--cache-valid requires <200_ttl,inactive,301_404_ttl>, e.g. 1h,20m,10m"
                    .to_string(),
            ));
        }
        cfg.nginx.fastcgi_valid_200 = parts[0].to_string();
        cfg.nginx.fastcgi_inactive = parts[1].to_string();
        cfg.nginx.fastcgi_valid_other = parts[2].to_string();
    }
    if let Some(ref cs) = tune.cache_storage {
        match cs.as_str() {
            "disk" | "tmpfs" => cfg.nginx.cache_storage = cs.clone(),
            other => {
                return Err(AwxError::InvalidArgs(format!(
                    "Invalid --cache-storage '{other}'; expected disk|tmpfs"
                )));
            }
        }
    }
    if tune.db_heavy {
        cfg.mariadb.db_heavy = true;
    }
    if tune.strict_acid {
        cfg.mariadb.strict_acid = true;
    }
    if tune.redis_persist {
        cfg.redis.persist = true;
    }
    if tune.no_jit {
        cfg.php.jit_enabled = false;
    }

    let profile_name = ProfileName::parse(&global.profile)?;
    let hw = detect_hardware(profile_name);
    let scaling_opts = crate::config::profile::scaling_options_for_sites(
        &cfg,
        &sites,
        resolve_zram_available(hw.has_zram, || !global.dry_run && probe_zram_available()),
    );
    let computed = compute_profile(&hw, &scaling_opts);

    let mut tx = ConfigTransaction::default_new();
    let php_ver = cfg.php.default_version.clone();
    stage_all_service_configs(&mut tx, &computed, &cfg, &php_ver)?;

    // Rebalance existing PHP pools from the new global budget
    let pool_plan = if !sites.is_empty() {
        rebalance_php_pools_into_tx(&mut tx, &sites, &computed, &cfg, false)?
    } else {
        PoolAllocationPlan::default()
    };

    if global.dry_run || !tune.apply {
        if global.dry_run {
            out.print_dry_run(&tx.dry_run_steps());
        } else if global.json {
            out.print_json_ok(&serde_json::json!({
                "applied": false,
                "profile": computed,
                "hint": "Pass --apply to write and reload configurations"
            }));
        } else {
            out.info(format!(
                "Computed profile: {} ({} MB RAM, {} vCPU)",
                computed.tier_label, computed.ram_mb, computed.cpu_cores
            ));
            out.info(format!(
                "  MariaDB InnoDB pool: {}M | Log: {}M | max_connections: {} | perf_schema: {}",
                computed.innodb_buffer_pool_size_mb,
                computed.innodb_log_file_size_mb,
                computed.mariadb_max_connections,
                if computed.mariadb_performance_schema {
                    "ON"
                } else {
                    "OFF"
                }
            ));
            out.info(format!(
                "  PHP-FPM global max_children: {} (pm={}, OPcache={}M) | Redis maxmemory: {}mb",
                computed.php_global_max_children,
                computed.php_default_pm,
                computed.opcache_memory_consumption,
                computed.redis_maxmemory_mb
            ));
            out.info("Pass --apply to write and reload configurations.");
        }
        return Ok(());
    }

    cfg.save_to(Path::new(CONFIG_PATH))?;
    if cfg.nginx.cache_storage == "tmpfs" {
        ensure_nginx_tmpfs_mount(&computed)?;
    }
    tx.commit()?;
    pool_plan.apply(&db)?;

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "applied": true,
            "profile": computed
        }));
    } else {
        out.info(format!(
            "Applied tuning profile '{}' and reloaded services.",
            computed.tier_label
        ));
    }
    Ok(())
}

fn install_stack(
    flags: StackComponentFlags,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    flags.check_eol_php()?;
    if !global.dry_run {
        require_root()?;
    }

    let mut cfg = AwxConfig::load_default_path()?;
    let timezone = crate::os::timezone::validate_timezone(&cfg.general.timezone)?;
    if let Some(ref repo) = flags.nginx_repo {
        match repo.as_str() {
            "nginx_org" | "distro" => cfg.nginx.repo = repo.clone(),
            other => {
                return Err(AwxError::InvalidArgs(format!(
                    "Invalid --nginx-repo '{other}'; expected nginx_org|distro"
                )));
            }
        }
    }
    if flags.redis_persist {
        cfg.redis.persist = true;
    }

    let php_ver = selected_php_version(&flags, &cfg);
    let default_bundle = !flags.any_selected();
    let full_install = default_bundle || flags.all;

    if full_install {
        cfg.php.default_version = php_ver.clone();
    }

    let want_nginx = full_install || flags.nginx;
    let want_php = full_install || flags.php || flags.php83 || flags.php84 || flags.php85;
    let want_mariadb = full_install || flags.mysql;
    let want_redis = full_install || flags.redis;
    let want_wpcli = full_install || flags.wpcli;
    let want_composer = flags.all || flags.composer;
    let want_ufw = full_install || flags.ufw;
    let want_fail2ban = full_install || flags.fail2ban;
    let want_monitor = full_install || flags.monitor;
    let want_adminer = flags.all || flags.adminer;
    let want_phpmyadmin = flags.phpmyadmin;
    let want_phpredisadmin = flags.phpredisadmin;
    let want_backend_tools = want_adminer || want_phpmyadmin || want_phpredisadmin;

    let os = detect_os_release().or_else(|e| {
        if global.dry_run {
            Ok(crate::os::release::OsRelease {
                distro: crate::os::release::Distro::Ubuntu,
                version_id: "24.04".to_string(),
                codename: "noble".to_string(),
                apt_arch: "amd64".to_string(),
            })
        } else {
            Err(e)
        }
    })?;

    let profile_name = ProfileName::parse(&global.profile)?;
    let hw = detect_hardware(profile_name);
    let zram_ok = if global.dry_run {
        true
    } else {
        resolve_zram_available(hw.has_zram, probe_zram_available)
    };
    if !zram_ok {
        out.warn("zram kernel module unavailable; expanding /swapfile to 2G fallback");
    }

    let computed = compute_profile(
        &hw,
        &ScalingOptions {
            db_heavy: cfg.mariadb.db_heavy,
            strict_acid: cfg.mariadb.strict_acid,
            woo_present: false,
            php_versions: 1,
            zram_available: zram_ok,
            jit_enabled: cfg.php.jit_enabled,
            redis_persist: cfg.redis.persist,
        },
    );

    let mut packages: Vec<String> = Vec::new();
    if full_install {
        for base in [
            "curl",
            "gnupg2",
            "ca-certificates",
            "lsb-release",
            "zstd",
            "bzip2",
            "logrotate",
            "unzip",
            "sqlite3",
            "nftables",
            "unattended-upgrades",
        ] {
            packages.push(base.to_string());
        }
    }
    if want_nginx {
        packages.push("nginx".to_string());
    }
    if want_php {
        packages.extend(php_packages_for_version(&php_ver));
    } else if want_composer && !Path::new("/usr/bin/php").exists() {
        packages.push(format!("php{php_ver}-cli"));
    }
    if want_mariadb {
        packages.push("mariadb-server".to_string());
        packages.push("mariadb-client".to_string());
    }
    if want_redis {
        packages.push("redis-server".to_string());
    }
    if want_ufw {
        packages.push("ufw".to_string());
    }
    if want_fail2ban {
        packages.push("fail2ban".to_string());
        packages.push("python3-systemd".to_string());
    }

    let mut tx = ConfigTransaction::default_new();
    if want_nginx {
        stage_nginx_configs(&mut tx, &computed, &cfg)?;
    }
    if want_php {
        stage_php_configs(&mut tx, &computed, &cfg, &php_ver)?;
    }
    if want_mariadb {
        stage_mariadb_config(&mut tx, &computed)?;
    }
    if want_redis {
        stage_redis_config(&mut tx, &computed, cfg.redis.persist)?;
    }

    if global.dry_run {
        let mut steps = tx.dry_run_steps();
        if !packages.is_empty() {
            steps.insert(
                0,
                crate::util::output::PlanStep::Run {
                    command: format!(
                        "apt-get install -y {} (arch={}, codename={})",
                        packages.join(" "),
                        os.apt_arch,
                        os.codename
                    ),
                },
            );
        }
        if want_wpcli {
            steps.push(crate::util::output::PlanStep::Run {
                command: "install WP-CLI -> /usr/local/bin/wp".to_string(),
            });
        }
        if want_composer {
            steps.push(crate::util::output::PlanStep::Run {
                command: "install Composer -> /usr/local/bin/composer".to_string(),
            });
        }
        if want_backend_tools {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!(
                    "install backend tools on port {} (adminer={}, phpmyadmin={}, phpredisadmin={})",
                    cfg.general.tools_port, want_adminer, want_phpmyadmin, want_phpredisadmin
                ),
            });
        }
        steps.push(crate::util::output::PlanStep::Run {
            command: crate::os::timezone::timezone_plan_command(&timezone),
        });
        out.print_dry_run(&steps);
        return Ok(());
    }

    // 1. Save /etc/awxops/config.toml (if new or overridden) & open SQLite DB
    fs::create_dir_all("/etc/awxops/keys")?;
    fs::create_dir_all("/etc/awxops/secrets")?;
    fs::create_dir_all("/etc/awxops/ssl")?;
    fs::create_dir_all("/etc/awxops/collections")?;
    ensure_waf_log()?;
    fs::create_dir_all("/var/lib/awxops/shared-tmp")?;
    if !Path::new(CONFIG_PATH).exists() {
        if flags.nginx_repo.is_none() && !flags.redis_persist && cfg.php.default_version == "8.4" {
            crate::util::tx::atomic_write_file(
                Path::new(CONFIG_PATH),
                include_str!("../../config.example.toml").as_bytes(),
                0o644,
            )?;
        } else {
            cfg.save_to(Path::new(CONFIG_PATH))?;
        }
    } else if flags.nginx_repo.is_some() || flags.redis_persist {
        cfg.save_to(Path::new(CONFIG_PATH))?;
    }
    let db = StateDb::open_default()?;
    if full_install {
        db.set_meta("stack_installed", "1")?;
        db.set_meta("default_php", &php_ver)?;
    }

    // 2. Sync upstream deb822 APT repos & install selected packages
    if !packages.is_empty() {
        sync_upstream_repos(
            &os,
            &cfg.nginx.repo,
            &cfg.nginx.branch,
            &cfg.mariadb.version,
            false,
        )?;
        apt_update()?;
        let pkg_refs: Vec<&str> = packages.iter().map(|s| s.as_str()).collect();
        apt_install(&pkg_refs)?;
    }

    // 3. OS Kernel / ZRAM / Swap tuning (full install only)
    if full_install {
        setup_zram_and_swap(computed.zram_mb, computed.swapfile_mb)?;

        // 4. Write sysctl, journald, THP tmpfiles, logrotate
        atomic_write_file(
            Path::new("/etc/sysctl.d/99-awxops.conf"),
            SysctlTemplate.render()?.as_bytes(),
            0o644,
        )?;
        atomic_write_file(
            Path::new(JOURNALD_CONF),
            JournaldTemplate.render()?.as_bytes(),
            0o644,
        )?;
        atomic_write_file(
            Path::new("/etc/tmpfiles.d/awxops-thp.conf"),
            TmpfilesThpTemplate.render()?.as_bytes(),
            0o644,
        )?;
        write_logrotate()?;
        apply_kernel_configs()?;
        turn_on_automatic_updates(out);
    }

    // 5. Remove distro default PHP www pool and Nginx default site
    if want_php {
        let _ = fs::remove_file(format!("/etc/php/{php_ver}/fpm/pool.d/www.conf"));
        fs::create_dir_all("/var/lib/awxops/shared-tmp")?;
        let _ = Command::new("chown")
            .args(["www-data:www-data", "/var/lib/awxops/shared-tmp"])
            .status();
        let _ = Command::new("chmod")
            .args(["0750", "/var/lib/awxops/shared-tmp"])
            .status();
    }
    if want_nginx {
        for dir in [
            "/etc/nginx/modules-enabled",
            "/etc/nginx/conf.d",
            "/etc/nginx/common",
            "/etc/nginx/snippets",
            "/etc/nginx/sites-available",
            "/etc/nginx/sites-enabled",
        ] {
            fs::create_dir_all(dir)?;
        }
        let _ = fs::remove_file("/etc/nginx/sites-enabled/default");
        let _ = fs::remove_file("/etc/nginx/conf.d/default.conf");
        fs::create_dir_all("/var/cache/nginx")?;
        let _ = Command::new("chown")
            .args(["www-data:www-data", "/var/cache/nginx"])
            .status();
        let _ = Command::new("chmod")
            .args(["0700", "/var/cache/nginx"])
            .status();
        if cfg.nginx.cache_storage == "tmpfs" {
            ensure_nginx_tmpfs_mount(&computed)?;
        }
    }

    // 6. Ensure Redis socket include in /etc/redis/redis.conf and group membership
    if want_redis {
        ensure_redis_include()?;
        add_user_to_group("www-data", "redis");
        fs::create_dir_all("/run/redis")?;
        let _ = Command::new("chown")
            .args(["redis:redis", "/run/redis"])
            .status();
    }

    // 7. Write systemd drop-ins & core timers/units
    if full_install || want_php || want_mariadb || want_monitor {
        install_systemd_units_scoped(
            full_install,
            want_php.then_some(php_ver.as_str()),
            want_mariadb,
            want_monitor,
        )?;
    }

    // 8. Re-stage only selected services now that packages are installed, then validate & swap
    let mut live_tx = ConfigTransaction::default_new();
    if want_nginx {
        stage_nginx_configs(&mut live_tx, &computed, &cfg)?;
        live_tx.remove_file("/etc/nginx/conf.d/default.conf");
        live_tx.remove_file("/etc/nginx/sites-enabled/default");
    }
    let mut pool_plan = PoolAllocationPlan::default();
    if want_php {
        stage_php_configs(&mut live_tx, &computed, &cfg, &php_ver)?;
        live_tx.remove_file(format!("/etc/php/{php_ver}/fpm/pool.d/www.conf"));
        if !full_install {
            let sites = db.list_sites().unwrap_or_default();
            if !sites.is_empty() {
                if let Ok(plan) =
                    rebalance_php_pools_into_tx(&mut live_tx, &sites, &computed, &cfg, true)
                {
                    pool_plan = plan;
                }
            }
        }
    }
    if want_mariadb {
        stage_mariadb_config(&mut live_tx, &computed)?;
    }
    if want_redis {
        stage_redis_config(&mut live_tx, &computed, cfg.redis.persist)?;
    }
    if !live_tx.ops.is_empty() {
        for reload in &mut live_tx.reloads {
            reload.restart = true;
            let _ = crate::os::systemd::run_systemctl(&["enable", &reload.unit]);
        }
        live_tx.commit()?;
        let _ = pool_plan.apply(&db);
    }

    crate::os::timezone::apply_timezone(&timezone)?;

    // 9. WP-CLI & Composer
    if want_wpcli {
        install_wpcli()?;
    }
    if want_composer {
        install_composer()?;
    }

    // 10. UFW & Fail2Ban
    if want_ufw {
        configure_default_ufw(22)?;
    }
    if want_fail2ban {
        ensure_nginx_logs();
        for (path, text) in fail2ban_configs(None)? {
            atomic_write_file(Path::new(path), text.as_bytes(), 0o644)?;
        }
        enable_now("fail2ban")?;
        // APT already started it with the distro's defaults
        restart("fail2ban")?;
    }

    if want_backend_tools {
        install_backend_tools(
            want_adminer,
            want_phpmyadmin,
            want_phpredisadmin,
            &cfg,
            &php_ver,
            out,
        )?;
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "installed": true,
            "profile": computed,
            "php_version": php_ver,
            "os": os
        }));
    } else {
        out.info(format!(
            "awxops stack installed ({} profile, {} MB RAM, PHP {php_ver}).",
            computed.tier_label, computed.ram_mb
        ));
    }
    if full_install && cfg.backup.remind {
        for step in crate::backup::missing(&cfg, &db, chrono::Utc::now()) {
            out.warn(step);
        }
    }
    Ok(())
}

fn remove_stack(
    flags: StackComponentFlags,
    purge: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    flags.check_eol_php()?;
    // Spec 04 §2.1: Redis can't be left out of the stack; stack remove/purge --redis exits 2.
    if flags.redis && !flags.all {
        return Err(AwxError::InvalidArgs(
            "Redis is a mandatory core component and cannot be removed independently; use --all to remove the entire stack".to_string(),
        ));
    }
    if !global.dry_run {
        require_root()?;
    }

    let cfg = AwxConfig::load_default_path()?;
    let php_ver = selected_php_version(&flags, &cfg);
    let mut pkgs: Vec<String> = Vec::new();
    let all = flags.all || !flags.any_selected();

    if all || flags.nginx {
        pkgs.push("nginx".to_string());
    }
    if all || flags.php || flags.php83 || flags.php84 || flags.php85 {
        pkgs.push(format!("php{php_ver}-fpm"));
        pkgs.push(format!("php{php_ver}-cli"));
    }
    if all || flags.mysql {
        pkgs.push("mariadb-server".to_string());
    }
    if all {
        pkgs.push("redis-server".to_string());
    }
    if all || flags.fail2ban {
        pkgs.push("fail2ban".to_string());
    }

    let mut removed_paths: Vec<String> = Vec::new();
    if all || flags.adminer {
        removed_paths.push("/var/www/22222/htdocs/db/adminer".to_string());
    }
    if all || flags.phpmyadmin {
        removed_paths.push("/var/www/22222/htdocs/db/pma".to_string());
    }
    if all || flags.phpredisadmin {
        removed_paths.push("/var/www/22222/htdocs/cache/redis/phpRedisAdmin".to_string());
    }
    if all || flags.wpcli {
        removed_paths.push("/usr/local/bin/wp".to_string());
    }
    if all || flags.composer {
        removed_paths.push("/usr/local/bin/composer".to_string());
    }

    if global.dry_run {
        let action = if purge { "purge" } else { "remove" };
        let mut steps = Vec::new();
        if !pkgs.is_empty() {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!("apt-get {action} -y {}", pkgs.join(" ")),
            });
        }
        for p in &removed_paths {
            steps.push(crate::util::output::PlanStep::Remove { path: p.clone() });
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    if all {
        // They need what is being removed, and would report failures every day
        for timer in ["awxops-daily.timer", "awxops-backup.timer"] {
            let _ = disable_now(timer);
        }
    }
    if !pkgs.is_empty() {
        let refs: Vec<&str> = pkgs.iter().map(|s| s.as_str()).collect();
        apt_remove(&refs, purge)?;
        if purge && flags.nginx && !all && Path::new(FAIL2BAN_JAIL_CONF).exists() {
            ensure_nginx_logs(); // purging Nginx deletes its logs
        }
    }
    for p in &removed_paths {
        let path = Path::new(p);
        if path.is_dir() {
            let _ = fs::remove_dir_all(path);
        } else if path.exists() {
            let _ = fs::remove_file(path);
        }
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "removed": pkgs,
            "removed_paths": removed_paths,
            "purged": purge
        }));
    } else {
        out.info(format!(
            "{}: packages={:?}, paths={:?}",
            if purge { "Purged" } else { "Removed" },
            pkgs,
            removed_paths
        ));
    }
    Ok(())
}

fn upgrade_stack(
    flags: StackComponentFlags,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    flags.check_eol_php()?;
    if !global.dry_run {
        require_root()?;
    }

    let cfg = AwxConfig::load_default_path()?;
    let php_ver = selected_php_version(&flags, &cfg);
    let full_upgrade = !flags.any_selected() || flags.all;

    let mut apt_pkgs: Vec<String> = Vec::new();
    if !full_upgrade {
        if flags.nginx {
            apt_pkgs.push("nginx".to_string());
        }
        if flags.php || flags.php83 || flags.php84 || flags.php85 {
            apt_pkgs.extend(php_packages_for_version(&php_ver));
        }
        if flags.mysql {
            apt_pkgs.push("mariadb-server".to_string());
            apt_pkgs.push("mariadb-client".to_string());
        }
        if flags.redis {
            apt_pkgs.push("redis-server".to_string());
        }
        if flags.ufw {
            apt_pkgs.push("ufw".to_string());
        }
        if flags.fail2ban {
            apt_pkgs.push("fail2ban".to_string());
        }
    }

    let do_wpcli = flags.wpcli || (full_upgrade && Path::new("/usr/local/bin/wp").exists());
    let do_composer =
        flags.composer || (full_upgrade && Path::new("/usr/local/bin/composer").exists());
    let do_backend_tools = flags.adminer || flags.phpmyadmin || flags.phpredisadmin;

    if global.dry_run {
        let mut steps = Vec::new();
        if full_upgrade {
            steps.push(crate::util::output::PlanStep::Run {
                command: "apt-get update && apt-get dist-upgrade -y".to_string(),
            });
        } else if !apt_pkgs.is_empty() {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!(
                    "apt-get update && apt-get install --only-upgrade -y {}",
                    apt_pkgs.join(" ")
                ),
            });
        }
        if do_wpcli {
            steps.push(crate::util::output::PlanStep::Run {
                command: "wp cli update --yes".to_string(),
            });
        }
        if do_composer {
            steps.push(crate::util::output::PlanStep::Run {
                command: "composer self-update".to_string(),
            });
        }
        if do_backend_tools {
            steps.push(crate::util::output::PlanStep::Run {
                command: "refresh selected backend tools on port 22222".to_string(),
            });
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut upgraded: Vec<String> = Vec::new();
    if full_upgrade {
        apt_upgrade(false)?;
        upgraded.push("apt:dist-upgrade".to_string());
    } else if !apt_pkgs.is_empty() {
        apt_update()?;
        let refs: Vec<&str> = apt_pkgs.iter().map(|s| s.as_str()).collect();
        apt_install_only_upgrade(&refs)?;
        upgraded.extend(apt_pkgs);
    }

    if do_wpcli {
        if Path::new("/usr/local/bin/wp").exists() {
            let _ = Command::new("wp").args(["cli", "update", "--yes"]).status();
        } else {
            install_wpcli()?;
        }
        upgraded.push("wp-cli".to_string());
    }

    if do_composer {
        if Path::new("/usr/local/bin/composer").exists() {
            let status = Command::new("composer")
                .arg("self-update")
                .status()
                .map_err(|e| AwxError::ExternalCommandFailed {
                    cmd: "composer self-update".to_string(),
                    detail: e.to_string(),
                })?;
            if !status.success() {
                return Err(AwxError::ExternalCommandFailed {
                    cmd: "composer self-update".to_string(),
                    detail: "Composer self-update failed".to_string(),
                });
            }
        } else {
            install_composer()?;
        }
        upgraded.push("composer".to_string());
    }

    if do_backend_tools {
        install_backend_tools(
            flags.adminer,
            flags.phpmyadmin,
            flags.phpredisadmin,
            &cfg,
            &php_ver,
            out,
        )?;
        upgraded.push("backend-tools".to_string());
    }

    if flags.monitor {
        out.info("To upgrade the awxops binary/monitor itself, run `sudo awxops self-update`.");
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({ "upgraded": upgraded }));
    } else {
        out.info(format!("Upgraded: {}", upgraded.join(", ")));
    }
    Ok(())
}

fn stack_status(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let sites = StateDb::open_default()
        .and_then(|db| db.list_sites())
        .unwrap_or_default();
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(&cfg, &sites, hw.has_zram),
    );

    let php_unit = format!("php{}-fpm.service", cfg.php.default_version);
    let candidates = [
        "nginx.service",
        php_unit.as_str(),
        "mariadb.service",
        "redis-server.service",
        "fail2ban.service",
        "awxops-monitor.service",
    ];
    let services: Vec<ServiceStatus> = candidates
        .iter()
        .map(|name| ServiceStatus {
            name: (*name).to_string(),
            active: is_active(name),
            memory_mb: unit_memory_bytes(name)
                .map(|b| ((b as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0),
        })
        .collect();

    let report = StackStatusReport {
        profile: computed,
        services,
    };

    if global.json {
        out.print_json_ok(&report);
    } else {
        out.info(format!(
            "Profile: {} ({} MB RAM, {} vCPU)",
            report.profile.tier_label, report.profile.ram_mb, report.profile.cpu_cores
        ));
        for s in &report.services {
            let state = if s.active { "active" } else { "inactive" };
            let mem = s
                .memory_mb
                .map(|m| format!("{m:.1} MB"))
                .unwrap_or_else(|| "-".to_string());
            out.info(format!("  {:<24} {:<10} {}", s.name, state, mem));
        }
    }
    Ok(())
}

fn reset_stack(
    flags: StackComponentFlags,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    flags.check_eol_php()?;
    if !global.dry_run {
        require_root()?;
    }

    let cfg = AwxConfig::load_default_path()?;
    let php_ver = selected_php_version(&flags, &cfg);
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let sites = StateDb::open_default()
        .and_then(|db| db.list_sites())
        .unwrap_or_default();
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(
            &cfg,
            &sites,
            resolve_zram_available(hw.has_zram, || !global.dry_run && probe_zram_available()),
        ),
    );

    let all = flags.all || !flags.any_selected();
    let mut tx = ConfigTransaction::default_new();
    if all || flags.nginx {
        stage_nginx_configs(&mut tx, &computed, &cfg)?;
    }
    if all || flags.php || flags.php83 || flags.php84 || flags.php85 {
        stage_php_configs(&mut tx, &computed, &cfg, &php_ver)?;
    }
    if all || flags.mysql {
        stage_mariadb_config(&mut tx, &computed)?;
    }
    if all || flags.redis {
        stage_redis_config(&mut tx, &computed, cfg.redis.persist)?;
    }

    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }

    tx.commit()?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "reset": true }));
    } else {
        out.info("Stack service configurations reset and reloaded.");
    }
    Ok(())
}

pub fn stage_all_service_configs(
    tx: &mut ConfigTransaction,
    computed: &ComputedProfile,
    cfg: &AwxConfig,
    php_ver: &str,
) -> Result<()> {
    stage_nginx_configs(tx, computed, cfg)?;
    stage_php_configs(tx, computed, cfg, php_ver)?;
    stage_mariadb_config(tx, computed)?;
    stage_redis_config(tx, computed, cfg.redis.persist)?;
    Ok(())
}

/// Fail2Ban refuses to start, SSH protection included, when a jail has no log file at all.
fn ensure_nginx_logs() {
    let _ = fs::create_dir_all("/var/log/nginx");
    for p in ["/var/log/nginx/access.log", "/var/log/nginx/error.log"] {
        if !Path::new(p).exists() {
            let _ = fs::OpenOptions::new().create(true).append(true).open(p);
        }
    }
}

/// Nginx can't create the directories, and Fail2Ban doesn't start a jail without its log file.
pub fn ensure_waf_log() -> Result<()> {
    fs::create_dir_all(FORWARD_LOG_DIR)?;
    fs::create_dir_all(WAF_LOG_DIR)?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(Path::new(WAF_LOG_DIR).join("waf.log"))?;
    Ok(())
}

pub const FAIL2BAN_JAIL_CONF: &str = "/etc/fail2ban/jail.d/awxops.conf";

/// Every Fail2Ban file awxops manages. Without `ssh_port`, the port already in use is kept.
pub fn fail2ban_configs(ssh_port: Option<u16>) -> Result<[(&'static str, String); 5]> {
    let ssh_port = ssh_port
        .or_else(|| fail2ban_ssh_port(&fs::read_to_string(FAIL2BAN_JAIL_CONF).ok()?))
        .unwrap_or(22);
    Ok([
        (
            "/etc/fail2ban/fail2ban.d/awxops.conf",
            Fail2BanDaemonConfTemplate.render()?,
        ),
        (
            "/etc/fail2ban/filter.d/awxops-wplogin.conf",
            Fail2BanWpLoginFilterTemplate.render()?,
        ),
        (
            "/etc/fail2ban/filter.d/awxops-waf.conf",
            Fail2BanWafFilterTemplate.render()?,
        ),
        (
            "/etc/fail2ban/jail.d/00-awxops.conf",
            Fail2BanDefaultsTemplate.render()?,
        ),
        (
            FAIL2BAN_JAIL_CONF,
            Fail2BanJailTemplate { ssh_port }.render()?,
        ),
    ])
}

fn fail2ban_ssh_port(jail_conf: &str) -> Option<u16> {
    jail_conf
        .lines()
        .skip_while(|l| l.trim() != "[sshd]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| l.strip_prefix("port")?.trim_start().strip_prefix('='))
        .and_then(|v| v.trim().parse().ok())
}

const CLOUDFLARE_REALIP_CONF: &str = "/etc/nginx/conf.d/01-cloudflare-realip.conf";
const CLOUDFLARE_RANGES_CONF: &str = "/etc/nginx/conf.d/01-awxops-cloudflare-ranges.conf";
const NGINX_SECURITY_CONF: &str = "/etc/nginx/conf.d/02-awxops-security.conf";
const REQUEST_GUARD_CONF: &str = "/etc/nginx/common/request-guard.conf";
const PHP_ALLOWLIST_CONF: &str = "/etc/nginx/common/php-allowlist.conf";
pub const WAF_LOG_DIR: &str = "/var/log/awxops/waf";
pub const FORWARD_LOG_DIR: &str = "/var/log/awxops/forward";
const JOURNALD_CONF: &str = "/etc/systemd/journald.conf.d/99-awxops.conf";
pub const AWXOPS_LOG_FORMAT_CONF: &str = "/etc/nginx/conf.d/00-awxops-log-format.conf";
pub const WPROCKET_COMMON_CONF: &str = "/etc/nginx/common/wprocket.conf";
pub const AWXOPS_LOG_FORMAT_CONTENT: &str = "\
# Managed by awxops: combined format plus FastCGI cache status for `awxops info`.
log_format awxops_cache '$remote_addr - $remote_user [$time_local] \"$request\" '
                        '$status $body_bytes_sent \"$http_referer\" '
                        '\"$http_user_agent\" cache=$upstream_cache_status';
";

/// Whether an admin's own config already sets `directive` for the whole server.
fn own_config_sets(nginx_dir: &Path, check_nginx_conf: bool, directive: &str) -> bool {
    let mut files: Vec<PathBuf> = fs::read_dir(nginx_dir.join("conf.d"))
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    files.retain(|p| {
        p.extension().is_some_and(|x| x == "conf")
            && ![CLOUDFLARE_REALIP_CONF, NGINX_SECURITY_CONF]
                .iter()
                .any(|own| p.file_name() == Path::new(own).file_name())
    });
    if check_nginx_conf {
        files.push(nginx_dir.join("nginx.conf"));
    }
    files.iter().any(|p| {
        fs::read_to_string(p).is_ok_and(|text| {
            text.lines()
                .any(|l| l.split_whitespace().next() == Some(directive))
        })
    })
}

/// Add the shared Nginx files if an older awxops wrote the ones on this server: a site's own
/// config relies on them, and Nginx would reject it.
pub fn ensure_nginx_shared_configs(tx: &mut ConfigTransaction, cfg: &AwxConfig) -> Result<()> {
    let current = [
        REQUEST_GUARD_CONF,
        PHP_ALLOWLIST_CONF,
        NGINX_SECURITY_CONF,
        WPROCKET_COMMON_CONF,
        AWXOPS_LOG_FORMAT_CONF,
    ]
    .iter()
    .all(|p| Path::new(p).exists());
    if current {
        return Ok(());
    }
    stage_nginx_shared_configs(tx, cfg, false)
}

/// Rewrite the Nginx files that all sites share, for example after Cloudflare's ranges changed.
pub fn apply_nginx_shared_configs(cfg: &AwxConfig) -> Result<()> {
    let mut tx = ConfigTransaction::default_new();
    stage_nginx_shared_configs(&mut tx, cfg, false)?;
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    tx.commit()?;
    Ok(())
}

pub fn stage_nginx_configs(
    tx: &mut ConfigTransaction,
    computed: &ComputedProfile,
    cfg: &AwxConfig,
) -> Result<()> {
    tx.write_file(
        "/etc/nginx/nginx.conf",
        NginxConfTemplate::from_profile(computed, cfg).render()?,
        0o644,
    );
    stage_nginx_shared_configs(tx, cfg, true)
}

/// Stage every Nginx file that all sites share, except `nginx.conf` itself.
/// `replaces_nginx_conf`: the same transaction also rewrites `nginx.conf`.
pub fn stage_nginx_shared_configs(
    tx: &mut ConfigTransaction,
    cfg: &AwxConfig,
    replaces_nginx_conf: bool,
) -> Result<()> {
    let caps = detect_nginx_capabilities();
    let nginx_dir = Path::new("/etc/nginx");
    let ranges = crate::os::cloudflare::ranges();
    // Nginx rejects a second `real_ip_header`, so leave an existing real-IP setup alone
    if own_config_sets(nginx_dir, !replaces_nginx_conf, "real_ip_header") {
        if Path::new(CLOUDFLARE_REALIP_CONF).exists() {
            tx.remove_file(CLOUDFLARE_REALIP_CONF);
        }
    } else {
        tx.write_file(
            CLOUDFLARE_REALIP_CONF,
            CloudflareRealIpTemplate {
                ranges: ranges.clone(),
            }
            .render()?,
            0o644,
        );
    }
    tx.write_file(
        CLOUDFLARE_RANGES_CONF,
        CloudflareRangesTemplate { ranges }.render()?,
        0o644,
    );
    let forward = &cfg.security.log_forward;
    let own_timeouts = [
        "client_header_timeout",
        "client_body_timeout",
        "send_timeout",
        "reset_timedout_connection",
    ]
    .iter()
    .any(|d| own_config_sets(nginx_dir, !replaces_nginx_conf, d));
    tx.write_file(
        NGINX_SECURITY_CONF,
        NginxSecurityTemplate {
            set_timeouts: !own_timeouts,
            forward_access: forward.sends_access_logs(),
            // A long domain is too much for the hash table of a `map`, so these aren't plain names
            forward_sites: match &forward.access_logs[..] {
                sites if sites.iter().any(|s| s == ALL_SITES) => Vec::new(),
                sites => sites.iter().map(|s| s.replace('.', "\\.")).collect(),
            },
            forward_queries: forward.access_queries,
        }
        .render()?,
        0o644,
    );
    tx.write_file(
        REQUEST_GUARD_CONF,
        RequestGuardTemplate {
            forward_access: forward.sends_access_logs(),
        }
        .render()?,
        0o644,
    );
    tx.write_file(PHP_ALLOWLIST_CONF, PhpAllowlistTemplate.render()?, 0o644);
    tx.write_file(
        "/etc/nginx/snippets/security-headers-base.conf",
        SecurityHeadersBaseTemplate.render()?,
        0o644,
    );
    tx.write_file(
        "/etc/nginx/conf.d/00-default-server.conf",
        DefaultServerTemplate {
            has_quic: caps.has_quic,
        }
        .render()?,
        0o644,
    );
    tx.write_file(AWXOPS_LOG_FORMAT_CONF, AWXOPS_LOG_FORMAT_CONTENT, 0o644);
    tx.write_file(
        "/etc/nginx/snippets/security-headers.conf",
        SecurityHeadersTemplate.render()?,
        0o644,
    );
    tx.write_file(
        "/etc/nginx/common/wpfc.conf",
        WpfcConfTemplate {
            fastcgi_valid_200: cfg.nginx.fastcgi_valid_200.clone(),
            fastcgi_valid_other: cfg.nginx.fastcgi_valid_other.clone(),
        }
        .render()?,
        0o644,
    );
    tx.write_file(
        "/etc/nginx/common/wp-security.conf",
        WpSecurityConfTemplate { admin_auth: false }.render()?,
        0o644,
    );
    tx.write_file(
        "/etc/nginx/common/wp-security-auth.conf",
        WpSecurityConfTemplate { admin_auth: true }.render()?,
        0o644,
    );
    tx.write_file(
        "/etc/nginx/common/wpcommon-php.conf",
        WpCommonPhpConfTemplate.render()?,
        0o644,
    );
    tx.write_file(WPROCKET_COMMON_CONF, WpRocketConfTemplate.render()?, 0o644);
    tx.write_file(
        "/etc/nginx/common/locations.conf",
        LocationsConfTemplate.render()?,
        0o644,
    );
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    Ok(())
}

pub fn stage_php_configs(
    tx: &mut ConfigTransaction,
    computed: &ComputedProfile,
    cfg: &AwxConfig,
    php_ver: &str,
) -> Result<()> {
    let timezone = crate::os::timezone::validate_timezone(&cfg.general.timezone)?;
    let timezone_dropin = crate::os::timezone::timezone_dropin(&timezone);
    tx.write_file(
        format!("/etc/php/{php_ver}/fpm/conf.d/99-awxops.ini"),
        PhpIniTemplate::from_profile(computed, cfg.php.jit_enabled, &timezone).render()?,
        0o644,
    );
    tx.write_file(
        format!("/etc/php/{php_ver}/fpm/conf.d/99-awxops-timezone.ini"),
        timezone_dropin.clone(),
        0o644,
    );
    tx.write_file(
        format!("/etc/php/{php_ver}/cli/conf.d/99-awxops-timezone.ini"),
        timezone_dropin,
        0o644,
    );
    tx.write_file(
        format!("/etc/php/{php_ver}/fpm/php-fpm.conf"),
        PhpFpmConfTemplate {
            php_version: php_ver.to_string(),
        }
        .render()?,
        0o644,
    );
    // Keep one zero-idle ondemand health pool so `php-fpm -t` passes when 0 sites exist
    let ping_pool = format!(
        "[awxops-ping]\n\
         user = www-data\n\
         group = www-data\n\
         listen = /run/php/php{php_ver}-fpm-ping.sock\n\
         listen.owner = www-data\n\
         listen.group = www-data\n\
         listen.mode = 0660\n\
         pm = ondemand\n\
         pm.max_children = 1\n\
         pm.process_idle_timeout = 5s\n\
         ping.path = /fpm-ping\n"
    );
    tx.write_file(
        format!("/etc/php/{php_ver}/fpm/pool.d/00-awxops-ping.conf"),
        ping_pool,
        0o644,
    );
    tx.add_validator(ValidationTarget::PhpFpm(php_ver.to_string()));
    tx.add_reload(format!("php{php_ver}-fpm.service"), false);
    Ok(())
}

pub fn resolve_mariadb_flush_method(
    is_arm: bool,
    o_direct_supported: bool,
) -> Option<&'static str> {
    if is_arm && !o_direct_supported {
        Some("fsync")
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn probe_o_direct(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let probe_path = dir.join(".awxops-odirect-probe");
    let Ok(c_path) = CString::new(probe_path.as_os_str().as_bytes()) else {
        return true;
    };
    unsafe {
        let fd = libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC | libc::O_DIRECT,
            0o600,
        );
        if fd < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            let _ = libc::unlink(c_path.as_ptr());
            return !matches!(err, Some(libc::EINVAL) | Some(libc::EOPNOTSUPP));
        }
        libc::close(fd);
        libc::unlink(c_path.as_ptr());
    }
    true
}

#[cfg(not(target_os = "linux"))]
pub fn probe_o_direct(_dir: &Path) -> bool {
    true
}

pub fn detect_jemalloc_path(candidates: &[&str]) -> Option<String> {
    candidates
        .iter()
        .find(|p| Path::new(p).is_file())
        .map(|p| (*p).to_string())
}

const JEMALLOC_CANDIDATES: &[&str] = &[
    "/usr/lib/aarch64-linux-gnu/libjemalloc.so.2",
    "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2",
    "/usr/lib/arm-linux-gnueabihf/libjemalloc.so.2",
    "/usr/lib/libjemalloc.so.2",
];

pub fn stage_mariadb_config(tx: &mut ConfigTransaction, computed: &ComputedProfile) -> Result<()> {
    let mut tpl = MariaDbConfTemplate::from_profile(computed);
    let is_arm = matches!(std::env::consts::ARCH, "aarch64" | "arm");
    let probe_dir = if Path::new("/var/lib/mysql").is_dir() {
        Path::new("/var/lib/mysql")
    } else {
        Path::new("/var/lib")
    };
    let o_direct_ok = if is_arm {
        probe_o_direct(probe_dir)
    } else {
        true
    };
    if let Some(method) = resolve_mariadb_flush_method(is_arm, o_direct_ok) {
        tracing::warn!(
            dir = %probe_dir.display(),
            method,
            "O_DIRECT is unsupported on MariaDB data filesystem; falling back to innodb_flush_method"
        );
        tpl.innodb_flush_method = method.to_string();
    }
    tx.write_file(
        "/etc/mysql/mariadb.conf.d/99-awxops.cnf",
        tpl.render()?,
        0o644,
    );
    tx.add_validator(ValidationTarget::MariaDb);
    tx.add_reload("mariadb.service", true);
    Ok(())
}

pub fn stage_redis_config(
    tx: &mut ConfigTransaction,
    computed: &ComputedProfile,
    persist: bool,
) -> Result<()> {
    tx.write_file(
        "/etc/redis/awxops.conf",
        RedisConfTemplate::from_profile(computed, persist).render()?,
        0o644,
    );
    tx.add_validator(ValidationTarget::Redis);
    tx.add_reload("redis-server.service", true);
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub struct PoolAllocationPlan {
    pub isolated: Vec<(String, u32)>,
    pub shared: Vec<(String, u32)>,
}

impl PoolAllocationPlan {
    pub fn apply(&self, db: &StateDb) -> Result<()> {
        for (domain, max_children) in &self.isolated {
            if let Some(mut site) = db.get_site(domain)? {
                site.pm_max_children = Some(*max_children as i64);
                db.update_site(&site)?;
            }
        }
        if !self.shared.is_empty() {
            let total: u32 = self.shared.iter().map(|(_, n)| *n).sum();
            db.set_meta("shared_pool_max_children", &total.to_string())?;
            for (ver, max_children) in &self.shared {
                db.set_meta(
                    &format!("shared_pool_max_children_{ver}"),
                    &max_children.to_string(),
                )?;
            }
        }
        Ok(())
    }
}

pub fn rebalance_php_pools_into_tx(
    tx: &mut ConfigTransaction,
    sites: &[crate::db::SiteRecord],
    computed: &ComputedProfile,
    cfg: &AwxConfig,
    force: bool,
) -> Result<PoolAllocationPlan> {
    let isolated_sites: Vec<&crate::db::SiteRecord> = sites
        .iter()
        .filter(|s| s.php_version.is_some() && s.pool_mode == "isolated" && s.is_enabled)
        .collect();
    let mut shared_by_version: std::collections::BTreeMap<String, Vec<&crate::db::SiteRecord>> =
        std::collections::BTreeMap::new();
    for site in sites
        .iter()
        .filter(|s| s.php_version.is_some() && s.pool_mode == "shared" && s.is_enabled)
    {
        let ver = site
            .php_version
            .as_deref()
            .unwrap_or(&cfg.php.default_version)
            .to_string();
        shared_by_version.entry(ver).or_default().push(site);
    }

    let participants = isolated_sites.len() + shared_by_version.len();
    if participants == 0 {
        return Ok(PoolAllocationPlan::default());
    }

    let allocs = allocate_php_worker_budget(computed.php_global_max_children, participants, force)?;
    let mut plan = PoolAllocationPlan::default();

    for (idx, site) in isolated_sites.iter().enumerate() {
        let max_children = allocs[idx];
        let php_ver = site
            .php_version
            .as_deref()
            .unwrap_or(&cfg.php.default_version);
        let user = site.linux_user.as_deref().unwrap_or("www-data");
        let pool_conf = PhpPoolTemplate {
            pool_slug: site.slug.clone(),
            site_user: user.to_string(),
            php_version: php_ver.to_string(),
            pm_mode: site.pm_mode.clone(),
            pm_max_children: max_children,
            pm_start_servers: 1,
            pm_min_spare_servers: 1,
            pm_max_spare_servers: max_children.min(2),
            slowlog_path: format!("/var/www/{}/logs/php-slow.log", site.domain),
            is_isolated: true,
            domain: site.domain.clone(),
            woo_memory_limit: site.woo_profile,
            woo_memory_limit_val: computed.php_memory_limit_woo.clone(),
        }
        .render()?;
        tx.write_file(
            format!("/etc/php/{php_ver}/fpm/pool.d/{}.conf", site.slug),
            pool_conf,
            0o644,
        );
        tx.add_validator(ValidationTarget::PhpFpm(php_ver.to_string()));
        tx.add_reload(format!("php{php_ver}-fpm.service"), false);

        plan.isolated.push((site.domain.clone(), max_children));
    }

    let base_idx = isolated_sites.len();
    for (offset, (php_ver, group)) in shared_by_version.iter().enumerate() {
        let shared_max = allocs[base_idx + offset];
        plan.shared.push((php_ver.clone(), shared_max));
        let woo_any = group.iter().any(|s| s.woo_profile);
        let pool_conf = PhpPoolTemplate {
            pool_slug: "shared".to_string(),
            site_user: "www-data".to_string(),
            php_version: php_ver.clone(),
            pm_mode: computed.php_default_pm.clone(),
            pm_max_children: shared_max,
            pm_start_servers: 1,
            pm_min_spare_servers: 1,
            pm_max_spare_servers: shared_max.min(2),
            slowlog_path: "/var/log/awxops/php-shared-slow.log".to_string(),
            is_isolated: false,
            domain: "shared".to_string(),
            woo_memory_limit: woo_any,
            woo_memory_limit_val: computed.php_memory_limit_woo.clone(),
        }
        .render()?;
        tx.write_file(
            format!("/etc/php/{php_ver}/fpm/pool.d/shared.conf"),
            pool_conf,
            0o644,
        );
        tx.add_validator(ValidationTarget::PhpFpm(php_ver.clone()));
        tx.add_reload(format!("php{php_ver}-fpm.service"), false);
    }

    Ok(plan)
}

fn ensure_redis_include() -> Result<()> {
    let redis_conf = Path::new("/etc/redis/redis.conf");
    if !redis_conf.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(redis_conf)?;
    let include_line = "include /etc/redis/awxops.conf";
    if !content.lines().any(|l| l.trim() == include_line) {
        let mut updated = content;
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(include_line);
        updated.push('\n');
        atomic_write_file(redis_conf, updated.as_bytes(), 0o644)?;
    }
    Ok(())
}

fn ensure_nginx_tmpfs_mount(computed: &ComputedProfile) -> Result<()> {
    fs::create_dir_all("/var/cache/nginx-tmpfs")?;
    let unit = SystemdNginxTmpfsMountTemplate {
        tmpfs_size: computed.fastcgi_max_size.clone(),
    }
    .render()?;
    atomic_write_file(
        Path::new("/etc/systemd/system/var-cache-nginx\\x2dtmpfs.mount"),
        unit.as_bytes(),
        0o644,
    )?;
    daemon_reload()?;
    enable_now("var-cache-nginx\\x2dtmpfs.mount")?;
    Ok(())
}

/// Write `text` if the file differs. Returns whether it did.
fn write_if_changed(path: &str, text: &str) -> Result<bool> {
    if fs::read_to_string(path).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    atomic_write_file(Path::new(path), text.as_bytes(), 0o644)?;
    Ok(true)
}

/// Whether the local mail program needs setuid or setgid, which `NoNewPrivileges` turns off.
fn mail_needs_privileges() -> bool {
    use std::os::unix::fs::PermissionsExt;
    [
        "/usr/sbin/postdrop",
        "/usr/sbin/sendmail",
        "/usr/sbin/exim4",
    ]
    .iter()
    .any(|p| fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o6000 != 0))
}

fn write_php_dropin(ver: &str) -> Result<bool> {
    write_if_changed(
        &format!("/etc/systemd/system/php{ver}-fpm.service.d/awxops.conf"),
        &SystemdPhpFpmDropInTemplate {
            no_new_privileges: !mail_needs_privileges(),
        }
        .render()?,
    )
}

fn write_core_units() -> Result<bool> {
    let units = [
        ("awxops-purge@.path", SystemdPurgePathTemplate.render()?),
        (
            "awxops-purge@.service",
            SystemdPurgeServiceTemplate.render()?,
        ),
        (
            "awxops-ssl-renew.service",
            SystemdSslRenewServiceTemplate.render()?,
        ),
        (
            "awxops-ssl-renew.timer",
            SystemdSslRenewTimerTemplate.render()?,
        ),
        (
            "awxops-wpcron.service",
            SystemdWpCronServiceTemplate.render()?,
        ),
        ("awxops-wpcron.timer", SystemdWpCronTimerTemplate.render()?),
        (
            "awxops-daily.service",
            SystemdDailyServiceTemplate.render()?,
        ),
        ("awxops-daily.timer", SystemdDailyTimerTemplate.render()?),
        (
            "awxops-backup.service",
            crate::templates::SystemdBackupServiceTemplate.render()?,
        ),
        (
            "awxops-backup.timer",
            crate::templates::SystemdBackupTimerTemplate.render()?,
        ),
        ("awxops-redis@.service", SystemdRedisSiteTemplate.render()?),
    ];
    let mut changed = false;
    for (name, text) in units {
        changed |= write_if_changed(&format!("/etc/systemd/system/{name}"), &text)?;
    }
    Ok(changed)
}

fn write_logrotate() -> Result<()> {
    let days = AwxConfig::load_default_path()?.security.log_days.max(1);
    write_if_changed(
        "/etc/logrotate.d/awxops",
        &LogrotateTemplate { days }.render()?,
    )?;
    write_if_changed(
        "/etc/logrotate.d/awxops-waf",
        &LogrotateWafTemplate.render()?,
    )?;
    Ok(())
}

pub fn installed_php_versions() -> Vec<String> {
    let mut versions: Vec<String> = fs::read_dir("/etc/php")
        .map(|d| {
            d.flatten()
                .filter(|e| e.path().join("fpm/php-fpm.conf").exists())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    versions.sort();
    versions
}

fn turn_on_automatic_updates(out: &mut OutputContext) {
    match crate::os::apt::ensure_automatic_updates() {
        Ok(true) => {}
        Ok(false) => out.warn("Automatic security updates of the operating system are turned off in /etc/apt/apt.conf.d. Turn them on, or run `awxops maintenance --security-only` often."),
        Err(e) => out.warn(format!("Automatic security updates were not configured: {e}")),
    }
}

/// Bring services and timers that an older awxops set up to this version. Only for servers where
/// `awxops stack install` ran.
pub fn refresh_system_files(out: &mut OutputContext) -> Result<()> {
    if !Path::new("/etc/systemd/system/awxops-wpcron.timer").exists() {
        return Ok(());
    }
    let missing: Vec<&str> = [
        ("nftables", "/usr/sbin/nft"),
        ("unattended-upgrades", "/usr/bin/unattended-upgrade"),
    ]
    .iter()
    .filter(|(_, path)| !Path::new(path).exists())
    .map(|(package, _)| *package)
    .collect();
    if let Err(e) = crate::os::apt::apt_install(&missing) {
        out.warn(format!("Could not install {}: {e}", missing.join(" and ")));
    }
    turn_on_automatic_updates(out);
    let mut changed = write_core_units()?;
    if Path::new("/etc/systemd/system/awxops-monitor.service").exists() {
        let monitor = write_if_changed(
            "/etc/systemd/system/awxops-monitor.service",
            &SystemdMonitorServiceTemplate.render()?,
        )?;
        changed |= monitor;
    }
    let mut restart_php = Vec::new();
    for ver in installed_php_versions() {
        if write_php_dropin(&ver)? {
            restart_php.push(ver);
        }
    }
    write_logrotate()?;
    if write_if_changed(JOURNALD_CONF, &JournaldTemplate.render()?)? {
        restart("systemd-journald.service")?;
    }
    if let Err(e) = crate::security::log_forward::refresh() {
        out.warn(format!(
            "Sending logs to another server was not updated: {e}"
        ));
    }
    if changed || !restart_php.is_empty() {
        daemon_reload()?;
    }
    for ver in restart_php {
        restart(&format!("php{ver}-fpm.service"))?;
    }
    // It still runs the binary from before an update
    if is_active("awxops-monitor.service") {
        restart("awxops-monitor.service")?;
    }
    enable_now("awxops-daily.timer")
}

fn install_systemd_units_scoped(
    full_install: bool,
    php_ver: Option<&str>,
    want_mariadb: bool,
    enable_monitor: bool,
) -> Result<()> {
    if let Some(ver) = php_ver {
        write_php_dropin(ver)?;
    }
    if want_mariadb {
        let jemalloc_path = detect_jemalloc_path(JEMALLOC_CANDIDATES).unwrap_or_default();
        write_if_changed(
            "/etc/systemd/system/mariadb.service.d/awxops.conf",
            &SystemdMariaDbDropInTemplate { jemalloc_path }.render()?,
        )?;
    }
    if full_install {
        write_core_units()?;
    }
    if full_install || enable_monitor {
        write_if_changed(
            "/etc/systemd/system/awxops-monitor.service",
            &SystemdMonitorServiceTemplate.render()?,
        )?;
    }

    daemon_reload()?;
    if full_install {
        enable_now("awxops-ssl-renew.timer")?;
        enable_now("awxops-wpcron.timer")?;
        enable_now("awxops-daily.timer")?;
    }
    if enable_monitor {
        enable_now("awxops-monitor.service")?;
    }
    Ok(())
}

pub const WP_CLI_VERSION: &str = "3.0.1";
pub const WP_CLI_URL: &str =
    "https://github.com/wp-cli/wp-cli/releases/download/v3.0.1/wp-cli-3.0.1.phar";
pub const WP_CLI_SHA256: &str = "9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161";

pub const ADMINER_VERSION: &str = "6.3.4";
pub const ADMINER_URL: &str =
    "https://github.com/vrana/adminer/releases/download/v6.3.4/adminer-6.3.4.php";
pub const ADMINER_SHA256: &str = "97c850d110c9b3207ccdea5f83c6314f2e4faacff2607e9d9d143ac89a826b70";

pub const PHPMYADMIN_VERSION: &str = "5.2.3";
pub const PHPMYADMIN_URL: &str =
    "https://files.phpmyadmin.net/phpMyAdmin/5.2.3/phpMyAdmin-5.2.3-all-languages.tar.gz";
pub const PHPMYADMIN_SHA256: &str =
    "12ba1c425fa4071abbd4e7668c9ebdeac0b0755a467a6d6d5026122bb47c102b";

pub const PHPREDISADMIN_VERSION: &str = "1.29.0";
pub const PHPREDISADMIN_URL: &str =
    "https://github.com/erikdubbelboer/phpRedisAdmin/archive/refs/tags/v1.29.0.tar.gz";
pub const PHPREDISADMIN_SHA256: &str =
    "a3a0d51ddfd617261d09974b5173304108fea1f8ec89f54f0d90cbfb8d97a5cc";

pub const PREDIS_VERSION: &str = "3.8.2";
pub const PREDIS_URL: &str = "https://github.com/predis/predis/archive/refs/tags/v3.8.2.tar.gz";
pub const PREDIS_SHA256: &str = "c1632ec2d55651c1e343b76759f5b8d76d18496403832119620f71876471eaac";

pub const COMPOSER_INSTALLER_URL: &str = "https://getcomposer.org/installer";
pub const COMPOSER_SIG_URL: &str = "https://composer.github.io/installer.sig";

fn verify_sha256_bytes(label: &str, bytes: &[u8], expected_hex: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(AwxError::ChecksumMismatch(format!(
            "{label}: expected SHA-256 {expected_hex}, got {actual}"
        )));
    }
    Ok(())
}

fn verify_sha384_bytes(label: &str, bytes: &[u8], expected_hex: &str) -> Result<()> {
    use sha2::{Digest, Sha384};
    let expected = expected_hex.trim();
    if expected.len() != 96 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AwxError::ChecksumMismatch(format!(
            "{label}: invalid SHA-384 signature '{expected}'"
        )));
    }
    let actual = hex::encode(Sha384::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(AwxError::ChecksumMismatch(format!(
            "{label}: expected SHA-384 {expected}, got {actual}"
        )));
    }
    Ok(())
}

fn download_url_to_file(label: &str, url: &str, dest: &Path) -> Result<()> {
    let out = Command::new("curl")
        .args(["-fsSL", url, "-o"])
        .arg(dest)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("curl {label}"),
            detail: e.to_string(),
        })?;
    if !out.status.success() {
        let _ = fs::remove_file(dest);
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("curl {label}"),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

pub fn download_verified_sha256(
    label: &str,
    url: &str,
    expected_sha256: &str,
    dest: &Path,
) -> Result<()> {
    download_url_to_file(label, url, dest)?;
    let bytes = fs::read(dest)?;
    if let Err(e) = verify_sha256_bytes(label, &bytes, expected_sha256) {
        let _ = fs::remove_file(dest);
        return Err(e);
    }
    Ok(())
}

fn download_and_extract_verified_tarball(
    label: &str,
    url: &str,
    expected_sha256: &str,
    dest_dir: &Path,
) -> Result<()> {
    let tmp = PathBuf::from(format!(
        "/var/tmp/awxops-{}.tar.gz",
        label.to_ascii_lowercase().replace(' ', "-")
    ));
    download_verified_sha256(label, url, expected_sha256, &tmp)?;
    fs::create_dir_all(dest_dir)?;
    let out = Command::new("tar")
        .args(["xzf"])
        .arg(&tmp)
        .args(["--strip-components=1", "-C"])
        .arg(dest_dir)
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: format!("extract {label}"),
            detail: e.to_string(),
        })?;
    let _ = fs::remove_file(&tmp);
    if !out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("extract {label}"),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn install_wpcli() -> Result<()> {
    let dest = Path::new("/usr/local/bin/wp");
    if dest.exists() {
        return Ok(());
    }
    download_verified_sha256(
        &format!("WP-CLI v{WP_CLI_VERSION}"),
        WP_CLI_URL,
        WP_CLI_SHA256,
        dest,
    )?;
    let _ = Command::new("chmod")
        .args(["0755", "/usr/local/bin/wp"])
        .status();
    Ok(())
}

fn install_composer() -> Result<()> {
    let dest = Path::new("/usr/local/bin/composer");
    if dest.exists() {
        return Ok(());
    }
    let sig_out = Command::new("curl")
        .args(["-fsSL", COMPOSER_SIG_URL])
        .output()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "curl composer installer.sig".to_string(),
            detail: e.to_string(),
        })?;
    if !sig_out.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "curl composer installer.sig".to_string(),
            detail: String::from_utf8_lossy(&sig_out.stderr).trim().to_string(),
        });
    }
    let expected_sig = String::from_utf8_lossy(&sig_out.stdout).trim().to_string();

    let setup_path = Path::new("/var/tmp/awxops-composer-setup.php");
    download_url_to_file("composer installer", COMPOSER_INSTALLER_URL, setup_path)?;
    let bytes = fs::read(setup_path)?;
    if let Err(e) = verify_sha384_bytes("Composer installer", &bytes, &expected_sig) {
        let _ = fs::remove_file(setup_path);
        return Err(e);
    }

    let status = Command::new("php")
        .arg(setup_path)
        .args(["--install-dir=/usr/local/bin", "--filename=composer"])
        .status()
        .map_err(|e| AwxError::ExternalCommandFailed {
            cmd: "install composer".to_string(),
            detail: e.to_string(),
        })?;
    let _ = fs::remove_file(setup_path);
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: "install composer".to_string(),
            detail: "Composer installation failed".to_string(),
        });
    }
    Ok(())
}

fn install_backend_tools(
    adminer: bool,
    phpmyadmin: bool,
    phpredisadmin: bool,
    cfg: &AwxConfig,
    php_ver: &str,
    out: &mut OutputContext,
) -> Result<()> {
    fs::create_dir_all("/var/www/22222/htdocs")?;
    if adminer {
        fs::create_dir_all("/var/www/22222/htdocs/db/adminer")?;
        download_verified_sha256(
            &format!("Adminer v{ADMINER_VERSION}"),
            ADMINER_URL,
            ADMINER_SHA256,
            Path::new("/var/www/22222/htdocs/db/adminer/index.php"),
        )?;
    }
    if phpmyadmin {
        download_and_extract_verified_tarball(
            &format!("phpMyAdmin {PHPMYADMIN_VERSION}"),
            PHPMYADMIN_URL,
            PHPMYADMIN_SHA256,
            Path::new("/var/www/22222/htdocs/db/pma"),
        )?;
    }
    if phpredisadmin {
        install_phpredisadmin()?;
    }

    let _ = crate::os::users::chown_recursive(
        Path::new("/var/www/22222/htdocs"),
        "www-data",
        "www-data",
    );

    // Dedicated ondemand PHP-FPM pool for port 22222 backend tools (0 idle workers)
    let pool_22222 = format!(
        "[awxops-22222]\n\
         user = www-data\n\
         group = www-data\n\
         listen = /run/php/php{php_ver}-fpm-22222.sock\n\
         listen.owner = www-data\n\
         listen.group = www-data\n\
         listen.mode = 0660\n\
         pm = ondemand\n\
         pm.max_children = 2\n\
         pm.process_idle_timeout = 10s\n\
         pm.max_requests = 200\n\
         php_admin_value[open_basedir] = /var/www/22222/htdocs:/var/lib/awxops/shared-tmp:/usr/share/php:/run/redis\n\
         php_admin_value[session.save_path] = /var/lib/awxops/shared-tmp\n\
         php_admin_value[upload_tmp_dir] = /var/lib/awxops/shared-tmp\n"
    );

    let port = cfg.general.tools_port;
    let htpasswd = crate::security::backend_htpasswd_path(port);
    let cert_path = crate::security::backend_ssl_cert_path();
    let key_path = crate::security::backend_ssl_key_path();
    crate::security::ensure_backend_self_signed_cert(&cert_path, &key_path)?;

    let auth_enabled = htpasswd.exists();
    let available = crate::security::backend_vhost_available(port);
    let enabled = crate::security::backend_vhost_enabled(port);
    let allow_ips = fs::read_to_string(&available)
        .map(|t| crate::security::parse_backend_allow_ips(&t))
        .unwrap_or_default();
    if !auth_enabled || allow_ips.is_empty() {
        out.warn(format!(
            "Backend port {port} is locked down (deny all) until both auth and IP allowlist are set; run `sudo awxops secure --auth <user> <pass>` and `sudo awxops secure --ip <cidr>`."
        ));
    }

    let caps = detect_nginx_capabilities();
    let vhost = VhostBackendTemplate {
        tools_port: port,
        php_version: php_ver.to_string(),
        has_ssl: true,
        http2_modern: caps.http2_modern,
        ssl_cert_path: cert_path.display().to_string(),
        ssl_key_path: key_path.display().to_string(),
        allow_ips,
        auth_enabled,
        htpasswd_path: htpasswd.display().to_string(),
    }
    .render()?;

    let mut tx = ConfigTransaction::default_new();
    tx.write_file(
        format!("/etc/php/{php_ver}/fpm/pool.d/22222.conf"),
        pool_22222,
        0o644,
    );
    tx.add_validator(ValidationTarget::PhpFpm(php_ver.to_string()));
    tx.add_reload(format!("php{php_ver}-fpm.service"), false);
    tx.write_file(&available, vhost, 0o644);
    tx.symlink(&available, &enabled);
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    tx.commit()?;
    Ok(())
}

fn install_phpredisadmin() -> Result<()> {
    let dir = Path::new("/var/www/22222/htdocs/cache/redis/phpRedisAdmin");
    download_and_extract_verified_tarball(
        &format!("phpRedisAdmin v{PHPREDISADMIN_VERSION}"),
        PHPREDISADMIN_URL,
        PHPREDISADMIN_SHA256,
        dir,
    )?;
    download_and_extract_verified_tarball(
        &format!("predis v{PREDIS_VERSION}"),
        PREDIS_URL,
        PREDIS_SHA256,
        &dir.join("vendor/predis"),
    )?;

    let autoload = "<?php\nrequire_once __DIR__ . '/predis/src/Autoloader.php';\nPredis\\Autoloader::register();\n";
    atomic_write_file(&dir.join("vendor/autoload.php"), autoload.as_bytes(), 0o644)?;

    let config_inc = r#"<?php
$config = array(
  'servers' => array(
    array(
      'name'      => 'awxops-local-redis',
      'scheme'    => 'unix',
      'path'      => '/run/redis/redis-server.sock',
      'databases' => 64,
      'filter'    => '*',
      'hide'      => false,
    ),
  ),
  'seperator' => ':',
  'showEmptyNamespaceAsKey' => false,
  'hideEmptyDBs' => true,
  'allow_no_auth' => true,
  'cookie_auth' => false,
);
"#;
    atomic_write_file(
        &dir.join("includes/config.inc.php"),
        config_inc.as_bytes(),
        0o640,
    )?;
    Ok(())
}

fn php_packages_for_version(php_ver: &str) -> Vec<String> {
    let mut exts = vec![
        "fpm", "cli", "common", "curl", "gd", "imagick", "intl", "mbstring", "mysql", "redis",
        "xml", "zip", "bcmath",
    ];
    // PHP 8.5+ bundles OPcache directly in core (no standalone php8.5-opcache package).
    let is_8_5_or_newer = php_ver
        .split_once('.')
        .and_then(|(maj, min)| Some((maj.parse::<u32>().ok()?, min.parse::<u32>().ok()?)))
        .is_some_and(|(maj, min)| maj > 8 || (maj == 8 && min >= 5));
    if !is_8_5_or_newer {
        exts.push("opcache");
    }
    exts.into_iter()
        .map(|ext| format!("php{php_ver}-{ext}"))
        .collect()
}

fn selected_php_version(flags: &StackComponentFlags, cfg: &AwxConfig) -> String {
    if flags.php83 {
        "8.3".to_string()
    } else if flags.php84 {
        "8.4".to_string()
    } else if flags.php85 {
        "8.5".to_string()
    } else {
        cfg.php.default_version.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail2ban_ssh_port_survives_a_rewrite() {
        let conf = Fail2BanJailTemplate { ssh_port: 2222 }.render().unwrap();
        assert_eq!(fail2ban_ssh_port(&conf), Some(2222));
        assert_eq!(fail2ban_ssh_port("[awxops-wplogin]\nport = 80\n"), None);
    }

    #[test]
    fn own_real_ip_setup_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let conf_d = dir.path().join("conf.d");
        fs::create_dir(&conf_d).unwrap();
        fs::write(
            dir.path().join("nginx.conf"),
            "http {\n    real_ip_header X-Real-IP;\n}\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("01-cloudflare-realip.conf"),
            "real_ip_header CF-Connecting-IP;\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("notes.conf"),
            "# real_ip_header is not set here\n",
        )
        .unwrap();
        assert!(!own_config_sets(dir.path(), false, "real_ip_header"));
        assert!(own_config_sets(dir.path(), true, "real_ip_header"));

        fs::write(
            conf_d.join("cloudflare.conf"),
            "  real_ip_header CF-Connecting-IP;\n",
        )
        .unwrap();
        assert!(own_config_sets(dir.path(), false, "real_ip_header"));
    }

    #[test]
    fn test_php_packages_for_version_skips_opcache_on_8_5() {
        let p84 = php_packages_for_version("8.4");
        assert!(p84.contains(&"php8.4-fpm".to_string()));
        assert!(p84.contains(&"php8.4-opcache".to_string()));

        let p85 = php_packages_for_version("8.5");
        assert!(p85.contains(&"php8.5-fpm".to_string()));
        assert!(p85.contains(&"php8.5-redis".to_string()));
        assert!(!p85.contains(&"php8.5-opcache".to_string()));
    }

    #[test]
    fn rebalance_does_not_mutate_db_until_applied() {
        let dir = tempfile::tempdir().unwrap();
        let db = StateDb::open(&dir.path().join("state.db")).unwrap();
        let iso = db
            .insert_site(&crate::db::NewSite {
                domain: "iso.com".to_string(),
                slug: "iso_com".to_string(),
                site_type: "wp".to_string(),
                cache_type: "wpfc".to_string(),
                cache_valid_200: None,
                cache_valid_other: None,
                object_cache: true,
                redis_db: Some(0),
                php_version: Some("8.4".to_string()),
                pool_mode: "isolated".to_string(),
                pm_mode: "ondemand".to_string(),
                pm_max_children: Some(1),
                woo_profile: false,
                linux_user: Some("awx_iso_com".to_string()),
                webroot: "/var/www/iso.com/htdocs".to_string(),
                db_name: Some("wp_iso".to_string()),
                db_user: Some("wp_iso".to_string()),
                db_host: Some("localhost".to_string()),
                ssl_enabled: false,
                ssl_provider: None,
                ssl_client: None,
                dns_provider: None,
                ssl_expires_at: None,
                hsts_enabled: false,
                xmlrpc_enabled: false,
                wp_admin_auth: false,
                is_enabled: true,
                proxy_target: None,
                alias_target: None,
                security: Default::default(),
            })
            .unwrap();
        let shared = db
            .insert_site(&crate::db::NewSite {
                domain: "shared.com".to_string(),
                slug: "shared_com".to_string(),
                site_type: "wp".to_string(),
                cache_type: "wpfc".to_string(),
                cache_valid_200: None,
                cache_valid_other: None,
                object_cache: true,
                redis_db: Some(1),
                php_version: Some("8.4".to_string()),
                pool_mode: "shared".to_string(),
                pm_mode: "ondemand".to_string(),
                pm_max_children: None,
                woo_profile: false,
                linux_user: Some("www-data".to_string()),
                webroot: "/var/www/shared.com/htdocs".to_string(),
                db_name: Some("wp_shared".to_string()),
                db_user: Some("wp_shared".to_string()),
                db_host: Some("localhost".to_string()),
                ssl_enabled: false,
                ssl_provider: None,
                ssl_client: None,
                dns_provider: None,
                ssl_expires_at: None,
                hsts_enabled: false,
                xmlrpc_enabled: false,
                wp_admin_auth: false,
                is_enabled: true,
                proxy_target: None,
                alias_target: None,
                security: Default::default(),
            })
            .unwrap();

        let cfg = AwxConfig::default();
        let hw = crate::config::profile::HardwareInfo {
            total_ram_mb: 1024,
            cpu_cores: 1,
            storage_kind: crate::config::profile::StorageKind::Ssd,
            page_size_bytes: 4096,
            arch: "x86_64".to_string(),
            has_zram: true,
        };
        let computed = compute_profile(&hw, &ScalingOptions::default());
        let mut tx = ConfigTransaction::default_new();
        let plan =
            rebalance_php_pools_into_tx(&mut tx, &[iso.clone(), shared], &computed, &cfg, false)
                .unwrap();

        // Dry-run / pre-commit: DB must be unchanged.
        assert_eq!(
            db.get_site("iso.com").unwrap().unwrap().pm_max_children,
            Some(1)
        );
        assert_eq!(db.get_meta("shared_pool_max_children").unwrap(), None);

        // After commit + apply: DB reflects allocated values (7 split across 2 pools = 4, 3).
        plan.apply(&db).unwrap();
        assert_eq!(
            db.get_site("iso.com").unwrap().unwrap().pm_max_children,
            Some(4)
        );
        assert_eq!(
            db.get_meta("shared_pool_max_children").unwrap().as_deref(),
            Some("3")
        );
    }

    #[test]
    fn shared_pool_written_per_php_version() {
        let mut cfg = AwxConfig::default();
        cfg.php.default_version = "8.4".to_string();
        let hw = crate::config::profile::HardwareInfo {
            total_ram_mb: 1024,
            cpu_cores: 1,
            storage_kind: crate::config::profile::StorageKind::Ssd,
            page_size_bytes: 4096,
            arch: "x86_64".to_string(),
            has_zram: true,
        };
        let computed = compute_profile(
            &hw,
            &ScalingOptions {
                php_versions: 2,
                ..Default::default()
            },
        );
        let mk_shared = |id: i64, domain: &str, ver: &str| crate::db::SiteRecord {
            id,
            domain: domain.to_string(),
            slug: domain.replace('.', "_"),
            site_type: "wp".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(id - 1),
            php_version: Some(ver.to_string()),
            pool_mode: "shared".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: None,
            woo_profile: false,
            linux_user: Some("www-data".to_string()),
            webroot: format!("/var/www/{domain}/htdocs"),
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
            is_enabled: true,
            proxy_target: None,
            alias_target: None,
            security: Default::default(),
            created_at: String::new(),
            updated_at: String::new(),
        };
        let sites = vec![mk_shared(1, "a.com", "8.3"), mk_shared(2, "b.com", "8.5")];
        let mut tx = ConfigTransaction::default_new();
        let plan = rebalance_php_pools_into_tx(&mut tx, &sites, &computed, &cfg, false).unwrap();
        let paths: Vec<String> = tx
            .ops
            .iter()
            .filter_map(|op| match op {
                crate::util::tx::StagedOp::Write { path, .. } => Some(path.display().to_string()),
                _ => None,
            })
            .collect();
        assert!(paths.contains(&"/etc/php/8.3/fpm/pool.d/shared.conf".to_string()));
        assert!(paths.contains(&"/etc/php/8.5/fpm/pool.d/shared.conf".to_string()));
        assert!(!paths.contains(&"/etc/php/8.4/fpm/pool.d/shared.conf".to_string()));
        assert_eq!(plan.shared.len(), 2);
        assert_eq!(plan.shared[0].0, "8.3");
        assert_eq!(plan.shared[1].0, "8.5");
    }

    #[test]
    fn arm64_flush_method_and_jemalloc_detection() {
        assert_eq!(resolve_mariadb_flush_method(false, false), None);
        assert_eq!(resolve_mariadb_flush_method(true, true), None);
        assert_eq!(resolve_mariadb_flush_method(true, false), Some("fsync"));

        let dir = tempfile::tempdir().unwrap();
        let fake_so = dir.path().join("libjemalloc.so.2");
        fs::write(&fake_so, b"so").unwrap();
        assert_eq!(
            detect_jemalloc_path(&["/nonexistent/libjemalloc.so.2", fake_so.to_str().unwrap()]),
            Some(fake_so.to_str().unwrap().to_string())
        );
        assert_eq!(
            detect_jemalloc_path(&["/nonexistent/libjemalloc.so.2"]),
            None
        );
    }

    #[test]
    fn checksum_verifiers_reject_mismatch_with_exit_6() {
        // SHA-256("abc")
        let sha256_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_sha256_bytes("test", b"abc", sha256_abc).is_ok());
        let err = verify_sha256_bytes("test", b"xyz", sha256_abc).unwrap_err();
        assert_eq!(err.exit_code(), 6);

        // SHA-384("abc")
        let sha384_abc = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
        assert!(verify_sha384_bytes("composer", b"abc", sha384_abc).is_ok());
        let err384 = verify_sha384_bytes("composer", b"xyz", sha384_abc).unwrap_err();
        assert_eq!(err384.exit_code(), 6);
        assert_eq!(
            verify_sha384_bytes("composer", b"abc", "not-a-hash")
                .unwrap_err()
                .exit_code(),
            6
        );
    }
}
