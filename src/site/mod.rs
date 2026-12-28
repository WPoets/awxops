pub mod harden;
mod wordops;

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use askama::Template;
use md5::{Digest, Md5};
use serde::Serialize;

use crate::cli::clean::CleanArgs;
use crate::cli::collection::{CollectionAddArgs, CollectionArgs, CollectionSubcommand};
use crate::cli::cron::{CronArgs, CronSubcommand};
use crate::cli::import::ImportArgs;
use crate::cli::site::{SiteArgs, SiteCloneArgs, SiteDeleteFlags, SiteMutateFlags, SiteSubcommand};
use crate::cli::GlobalOpts;
use crate::config::profile::{compute_profile, detect_hardware, ProfileName, ScalingOptions};
use crate::config::{AwxConfig, WpCollection, CONFIG_PATH};
use crate::db::{NewSite, SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::redis::{self, flush_site as flush_redis_db};
use crate::os::release::detect_nginx_capabilities;
use crate::os::systemd::{daemon_reload, disable_now, enable_now, is_active, reload};
use crate::os::users::{
    enforce_webroot_permissions, ensure_site_tmp_permissions, ensure_site_user,
    give_nginx_htpasswd_access, remove_site_user, require_root, run_as_user,
};
use crate::security::policy::SiteSecurity;
use crate::stack::acme::{issue_certificate, purge_certificate};
use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::stack::{
    ensure_nginx_shared_configs, fail2ban_configs, rebalance_php_pools_into_tx,
    stage_nginx_shared_configs, FAIL2BAN_JAIL_CONF,
};
use crate::templates::{render_site_vhost, WpPurgeMuPluginTemplate};
use crate::util::output::OutputContext;
use crate::util::password::{
    domain_to_slug, random_password, random_wp_prefix, site_linux_user, validate_domain,
    validate_wp_email, validate_wp_username,
};
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};
use crate::wp::SiteWp;

#[derive(Debug, Serialize)]
pub struct SiteCreateOutput {
    pub site: SiteRecord,
    pub wp_admin_user: Option<String>,
    pub wp_admin_pass: Option<String>,
}

pub fn handle_site(args: SiteArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    // Each of these reads the list of sites, then changes files that depend on all of them
    let changes_sites = matches!(
        args.command,
        SiteSubcommand::Create(_)
            | SiteSubcommand::Update(_)
            | SiteSubcommand::Delete(_)
            | SiteSubcommand::Enable(_)
            | SiteSubcommand::Disable(_)
            | SiteSubcommand::Clone(_)
    );
    let _lock = if changes_sites && !global.dry_run && require_root().is_ok() {
        Some(crate::util::lock::config()?)
    } else {
        None
    };
    match args.command {
        SiteSubcommand::Create(flags) => site_create(flags, global, out),
        SiteSubcommand::Update(flags) => site_update(flags, global, out),
        SiteSubcommand::Delete(flags) => site_delete(flags, global, out),
        SiteSubcommand::List => site_list(global, out),
        SiteSubcommand::Info(t) => site_info(&t.domain, global, out),
        SiteSubcommand::Show(t) => site_show(&t.domain, global, out),
        SiteSubcommand::Edit(t) => site_edit(&t.domain, global, out),
        SiteSubcommand::Enable(t) => site_toggle(&t.domain, true, global, out),
        SiteSubcommand::Disable(t) => site_toggle(&t.domain, false, global, out),
        SiteSubcommand::Cd(t) => site_cd(&t.domain, global, out),
        SiteSubcommand::Clone(c) => site_clone(c, global, out),
    }
}

fn check_eol_php_site(flags: &SiteMutateFlags) -> Result<()> {
    for (flag, ver) in [
        (flags.php74, "7.4"),
        (flags.php80, "8.0"),
        (flags.php81, "8.1"),
        (flags.php82, "8.2"),
    ] {
        if flag {
            return Err(AwxError::InvalidArgs(format!(
                "PHP {ver} is end-of-life and unsupported by awxops; use --php83, --php84, or --php85"
            )));
        }
    }
    if let Some(ref v) = flags.php {
        if matches!(v.as_str(), "7.4" | "8.0" | "8.1" | "8.2") {
            return Err(AwxError::InvalidArgs(format!(
                "PHP {v} is end-of-life and unsupported by awxops"
            )));
        }
    }
    Ok(())
}

fn resolve_site_type_and_cache(
    flags: &SiteMutateFlags,
    out: &mut OutputContext,
) -> Result<(String, String)> {
    let mut selected = Vec::new();
    if flags.html {
        selected.push(("html", "none"));
    }
    if flags.php.as_deref() == Some("") {
        selected.push(("php", "none"));
    }
    if flags.mysql {
        selected.push(("mysql", "none"));
    }
    if flags.wp {
        selected.push(("wp", "none"));
    }
    if flags.wpfc {
        selected.push(("wp", "wpfc"));
    }
    if flags.wpredis {
        out.warn("--wpredis mapped to --wpfc + Redis object cache on upstream nginx.org builds");
        selected.push(("wp", "wpfc"));
    }
    if flags.wprocket {
        selected.push(("wp", "wprocket"));
    }
    if flags.wpce {
        out.warn("--wpce plugin-specific Nginx cache rules are planned for a future release; using standard WordPress PHP rules with Redis object cache");
        selected.push(("wp", "wpce"));
    }
    if flags.wpsc {
        out.warn("--wpsc plugin-specific Nginx cache rules are planned for a future release; using standard WordPress PHP rules with Redis object cache");
        selected.push(("wp", "wpsc"));
    }
    if flags.wpsubdir {
        selected.push(("wpsubdir", "wpfc"));
    }
    if flags.wpsubdomain {
        selected.push(("wpsubdomain", "wpfc"));
    }
    if flags.proxy.is_some() {
        selected.push(("proxy", "none"));
    }
    if flags.alias.is_some() {
        selected.push(("alias", "none"));
    }

    if selected.len() > 1 {
        return Err(AwxError::InvalidArgs(
            "Site type flags are mutually exclusive".to_string(),
        ));
    }
    if let Some((st, ct)) = selected.first() {
        Ok(((*st).to_string(), (*ct).to_string()))
    } else {
        Ok(("html".to_string(), "none".to_string()))
    }
}

fn resolve_php_version(flags: &SiteMutateFlags, cfg: &AwxConfig) -> String {
    if flags.php83 {
        "8.3".to_string()
    } else if flags.php84 {
        "8.4".to_string()
    } else if flags.php85 {
        "8.5".to_string()
    } else if let Some(ref v) = flags.php {
        if !v.is_empty() {
            v.clone()
        } else {
            cfg.php.default_version.clone()
        }
    } else {
        cfg.php.default_version.clone()
    }
}

fn parse_two_ttls(spec: &str) -> Result<(String, String)> {
    let parts: Vec<&str> = spec.split(',').map(|s| s.trim()).collect();
    if parts.len() != 2 || parts.iter().any(|p| p.is_empty()) {
        return Err(AwxError::InvalidArgs(
            "--cache-valid on site requires <200_ttl,301_404_ttl>, e.g. 1h,10m".to_string(),
        ));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let mut line = String::new();
    let read = io::stdin()
        .read_line(&mut line)
        .map_err(|e| AwxError::Runtime(format!("Failed reading stdin: {e}")))?;
    if read == 0 {
        return Err(AwxError::InvalidArgs(
            "Input aborted before required value was provided".to_string(),
        ));
    }
    Ok(line.trim().to_string())
}

fn resolve_wp_credentials(
    flags: &SiteMutateFlags,
    cfg: &mut AwxConfig,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<(String, String)> {
    let saved_user = cfg.wordpress.default_user.trim().to_string();
    let saved_email = cfg.wordpress.default_email.trim().to_string();
    let interactive = !global.json && !global.yes && !global.dry_run && io::stdin().is_terminal();

    let mut prompted_user = false;
    let user = if let Some(ref u) = flags.user {
        validate_wp_username(u)?
    } else if interactive {
        prompted_user = true;
        let has_valid_saved = !saved_user.is_empty() && validate_wp_username(&saved_user).is_ok();
        loop {
            let prompt = if has_valid_saved {
                format!("WordPress username (must not start/end with 'admin') [{saved_user}]: ")
            } else {
                "WordPress username (must not start/end with 'admin'): ".to_string()
            };
            let entered = prompt_line(&prompt)?;
            let candidate = if entered.is_empty() && has_valid_saved {
                saved_user.clone()
            } else {
                entered
            };
            match validate_wp_username(&candidate) {
                Ok(valid) => break valid,
                Err(e) => out.warn(e.to_string()),
            }
        }
    } else if !saved_user.is_empty() {
        validate_wp_username(&saved_user)?
    } else {
        return Err(AwxError::InvalidArgs(
            "WordPress site creation requires --user=<username> and --email=<email> (or [wordpress].default_user and default_email in /etc/awxops/config.toml)"
                .to_string(),
        ));
    };

    let mut prompted_email = false;
    let email = if let Some(ref e) = flags.email {
        validate_wp_email(e)?
    } else if interactive {
        prompted_email = true;
        let has_valid_saved = !saved_email.is_empty() && validate_wp_email(&saved_email).is_ok();
        loop {
            let prompt = if has_valid_saved {
                format!("WordPress admin email [{saved_email}]: ")
            } else {
                "WordPress admin email: ".to_string()
            };
            let entered = prompt_line(&prompt)?;
            let candidate = if entered.is_empty() && has_valid_saved {
                saved_email.clone()
            } else {
                entered
            };
            match validate_wp_email(&candidate) {
                Ok(valid) => break valid,
                Err(e) => out.warn(e.to_string()),
            }
        }
    } else if !saved_email.is_empty() {
        validate_wp_email(&saved_email)?
    } else {
        return Err(AwxError::InvalidArgs(
            "WordPress site creation requires --user=<username> and --email=<email> (or [wordpress].default_user and default_email in /etc/awxops/config.toml)"
                .to_string(),
        ));
    };

    if !global.dry_run {
        let missing_saved_user = saved_user.is_empty();
        let missing_saved_email = saved_email.is_empty();
        let changed_from_saved = user != saved_user || email != saved_email;

        if prompted_user || prompted_email {
            if changed_from_saved {
                let ans = prompt_line(
                    "Save this username and email as defaults in /etc/awxops/config.toml? [y/N]: ",
                )?;
                if matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes") {
                    cfg.wordpress.default_user = user.clone();
                    cfg.wordpress.default_email = email.clone();
                    cfg.save_to(Path::new(CONFIG_PATH))?;
                }
            }
        } else if missing_saved_user || missing_saved_email {
            // CLI flags provided while defaults in config.toml were still empty: keep them as defaults
            if missing_saved_user {
                cfg.wordpress.default_user = user.clone();
            }
            if missing_saved_email {
                cfg.wordpress.default_email = email.clone();
            }
            cfg.save_to(Path::new(CONFIG_PATH))?;
        }
    }

    Ok((user, email))
}

/// Apply the security flags and return whether the site sends HSTS once it has a certificate.
fn apply_security_flags(
    flags: &SiteMutateFlags,
    hsts: bool,
    security: &mut SiteSecurity,
    isolated: bool,
) -> Result<bool> {
    security.apply_flags(&flags.security, isolated)?;
    match flags.hsts.as_deref() {
        None => return Ok(hsts),
        Some("on") => security.hsts_subdomains = false,
        Some("subdomains") => security.hsts_subdomains = true,
        Some("off") => return Ok(false),
        Some(other) => {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid --hsts '{other}'; expected on|off|subdomains"
            )));
        }
    }
    Ok(true)
}

fn reject_per_site_cache_storage(flags: &SiteMutateFlags) -> Result<()> {
    if flags.cache_storage.is_some() {
        return Err(AwxError::InvalidArgs(
            "--cache-storage is server-wide (shared FastCGI cache zone); use `awxops stack tune --cache-storage=disk|tmpfs --apply` (or `awxops tune --cache-storage=disk|tmpfs --apply`)".to_string(),
        ));
    }
    Ok(())
}

fn site_create(flags: SiteMutateFlags, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    check_eol_php_site(&flags)?;
    reject_per_site_cache_storage(&flags)?;
    validate_domain(&flags.domain)?;

    if let Some(Some(ref le_mode)) = flags.letsencrypt {
        if le_mode == "wildcard" && flags.dns.is_none() {
            return Err(AwxError::InvalidArgs(
                "--le=wildcard requires --dns=<provider> (e.g. --dns=dns_cf)".to_string(),
            ));
        }
    }

    if !global.dry_run {
        require_root()?;
    }

    let mut cfg = AwxConfig::load_default_path()?;
    let (site_type, cache_type) = resolve_site_type_and_cache(&flags, out)?;
    let is_wp = matches!(site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain");
    if flags.collection.is_some() && !is_wp {
        return Err(AwxError::InvalidArgs(
            "--collection can only be used with WordPress site types".to_string(),
        ));
    }
    let wp_credentials = if is_wp && !flags.vhostonly {
        Some(resolve_wp_credentials(&flags, &mut cfg, global, out)?)
    } else {
        None
    };
    let collection_spec: Option<String> = if is_wp && !flags.no_collection {
        flags.collection.clone().or_else(|| {
            let def = cfg.wordpress.default_collection.trim();
            if def.is_empty() {
                None
            } else {
                Some(def.to_string())
            }
        })
    } else {
        None
    };
    let resolved_collection = if let Some(ref spec) = collection_spec {
        if global.dry_run && (spec.starts_with("http://") || spec.starts_with("https://")) {
            None
        } else {
            Some(resolve_collection(spec, &cfg)?)
        }
    } else {
        None
    };
    let needs_php = matches!(
        site_type.as_str(),
        "php" | "mysql" | "wp" | "wpsubdir" | "wpsubdomain"
    );
    let needs_db = matches!(
        site_type.as_str(),
        "mysql" | "wp" | "wpsubdir" | "wpsubdomain"
    );

    let php_version = if needs_php {
        Some(resolve_php_version(&flags, &cfg))
    } else {
        None
    };

    let pool_mode = match flags.pool.as_deref() {
        Some("isolated") => "isolated".to_string(),
        Some("shared") => "shared".to_string(),
        Some(other) => {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid --pool '{other}'; expected isolated|shared"
            )));
        }
        None => cfg.php.pool_mode.clone(),
    };

    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let db = if global.dry_run {
        StateDb::open_default().or_else(|_| StateDb::open_in_memory())?
    } else {
        StateDb::open_default()?
    };

    if db.get_site(&flags.domain)?.is_some() {
        return Err(AwxError::PreflightFailed(format!(
            "Site '{}' already exists",
            flags.domain
        )));
    }

    let existing_sites = db.list_sites()?;
    let woo_present = flags.woo || existing_sites.iter().any(|s| s.woo_profile);
    let mut active_php_vers: Vec<String> = existing_sites
        .iter()
        .filter_map(|s| s.php_version.clone())
        .collect();
    if let Some(ref pv) = php_version {
        active_php_vers.push(pv.clone());
    }
    active_php_vers.sort();
    active_php_vers.dedup();
    let computed = compute_profile(
        &hw,
        &ScalingOptions {
            db_heavy: cfg.mariadb.db_heavy,
            strict_acid: cfg.mariadb.strict_acid,
            woo_present,
            php_versions: active_php_vers.len().max(1),
            zram_available: crate::os::swap::resolve_zram_available(hw.has_zram, || {
                !global.dry_run && crate::os::swap::probe_zram_available()
            }),
            jit_enabled: cfg.php.jit_enabled,
            redis_persist: cfg.redis.persist,
        },
    );

    let pm_mode = flags
        .pm
        .clone()
        .unwrap_or_else(|| computed.php_default_pm.clone());

    let (cache_valid_200, cache_valid_other) = if let Some(ref cv) = flags.cache_valid {
        let (a, b) = parse_two_ttls(cv)?;
        (Some(a), Some(b))
    } else {
        (None, None)
    };

    let isolated = needs_php && pool_mode == "isolated";
    let mut security = flags
        .base_security
        .clone()
        .unwrap_or_else(|| SiteSecurity::for_new_site(&cfg.security, is_wp, isolated));
    // Clones and migrations copy a finished site
    security.allow_install = is_wp && flags.vhostonly && flags.base_security.is_none();
    let hsts_enabled = apply_security_flags(&flags, cfg.security.hsts, &mut security, isolated)?;

    let slug = domain_to_slug(&flags.domain);
    let linux_user = if needs_php {
        if pool_mode == "isolated" {
            Some(site_linux_user(&slug))
        } else {
            Some("www-data".to_string())
        }
    } else {
        None
    };

    let redis_db = if is_wp {
        Some(db.allocate_redis_db()?)
    } else {
        None
    };

    let (db_name, db_user) = if let (true, Some(c)) = (needs_db, &flags.db_credentials) {
        (Some(c.name.clone()), Some(c.user.clone()))
    } else if needs_db {
        let base = format!("wp_{}", slug.chars().take(24).collect::<String>());
        (Some(base.clone()), Some(base))
    } else {
        (None, None)
    };

    let webroot = format!("/var/www/{}/htdocs", flags.domain);

    let new_site = SiteRecord {
        id: 0,
        domain: flags.domain.clone(),
        slug: slug.clone(),
        site_type: site_type.clone(),
        cache_type: cache_type.clone(),
        cache_valid_200,
        cache_valid_other,
        object_cache: false,
        redis_db,
        php_version: php_version.clone(),
        pool_mode: pool_mode.clone(),
        pm_mode,
        pm_max_children: None,
        woo_profile: flags.woo,
        linux_user: linux_user.clone(),
        webroot: webroot.clone(),
        db_name: db_name.clone(),
        db_user: db_user.clone(),
        db_host: if needs_db {
            Some("localhost".to_string())
        } else {
            None
        },
        ssl_enabled: false,
        ssl_provider: None,
        ssl_client: None,
        dns_provider: None,
        ssl_expires_at: None,
        hsts_enabled,
        xmlrpc_enabled: flags.xmlrpc.as_deref() == Some("on"),
        wp_admin_auth: false,
        is_enabled: true,
        proxy_target: flags.proxy.clone(),
        alias_target: flags.alias.clone(),
        security,
        created_at: String::new(),
        updated_at: String::new(),
    };

    let caps = detect_nginx_capabilities();
    let vhost_http = render_site_vhost(&new_site, caps.http2_modern, caps.has_quic)?;
    let mut all_sites_for_budget = existing_sites.clone();
    all_sites_for_budget.push(new_site.clone());

    let mut tx = ConfigTransaction::default_new();
    ensure_nginx_shared_configs(&mut tx, &cfg)?;
    tx.write_file(
        format!("/etc/nginx/sites-available/{}", flags.domain),
        vhost_http,
        0o644,
    );
    tx.symlink(
        format!("/etc/nginx/sites-available/{}", flags.domain),
        format!("/etc/nginx/sites-enabled/{}", flags.domain),
    );
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    let pool_plan =
        rebalance_php_pools_into_tx(&mut tx, &all_sites_for_budget, &computed, &cfg, flags.force)?;

    if global.dry_run {
        let mut steps = tx.dry_run_steps();
        let permalink = cfg.wordpress.permalink_structure.trim();
        if is_wp && !flags.vhostonly && !permalink.is_empty() {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!(
                    "wp rewrite structure '{permalink}' --path={webroot} && wp rewrite flush --path={webroot}"
                ),
            });
        }
        if let Some(ref spec) = collection_spec {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!("apply WordPress collection '{spec}' to {}", flags.domain),
            });
            if let Some(ref col) = resolved_collection {
                steps.extend(collection_extra_steps(col, &flags.domain, true));
            }
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    // 1. Create Linux user and site directories
    let site_base = format!("/var/www/{}", flags.domain);
    fs::create_dir_all(format!("{site_base}/htdocs"))?;
    fs::create_dir_all(format!("{site_base}/tmp/wp"))?;
    fs::create_dir_all(format!("{site_base}/tmp/wp-cli"))?;
    fs::create_dir_all(format!("{site_base}/conf/nginx"))?;
    fs::create_dir_all(format!("{site_base}/logs"))?;
    fs::create_dir_all(format!("{site_base}/backups"))?;

    if let Some(ref user) = linux_user {
        if user != "www-data" {
            ensure_site_user(user)?;
        }
        enforce_webroot_permissions(Path::new(&webroot), user)?;
        ensure_site_tmp_permissions(Path::new(&site_base), user)?;
    }

    // 2. Create MariaDB database & user if needed
    let db_pass = if let (Some(ref dn), Some(ref du)) = (&db_name, &db_user) {
        let pass = match flags.db_credentials {
            Some(ref c) => c.pass.clone(),
            None => random_password(24),
        };
        let sql = format!(
            "CREATE DATABASE IF NOT EXISTS `{dn}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; \
             CREATE USER IF NOT EXISTS '{du}'@'localhost' IDENTIFIED BY '{pass}'; \
             GRANT ALL PRIVILEGES ON `{dn}`.* TO '{du}'@'localhost'; \
             FLUSH PRIVILEGES;"
        );
        run_mariadb_admin_sql(&sql)?;
        let secret_toml = format!("db_name = \"{dn}\"\ndb_user = \"{du}\"\ndb_pass = \"{pass}\"\n");
        atomic_write_file(
            Path::new(&format!("/etc/awxops/secrets/{slug}.toml")),
            secret_toml.as_bytes(),
            0o600,
        )?;
        Some(pass)
    } else {
        None
    };

    // 3. Persist SQLite record & commit Nginx + PHP-FPM transaction
    let mut inserted = db.insert_site(&NewSite {
        domain: new_site.domain.clone(),
        slug: new_site.slug.clone(),
        site_type: new_site.site_type.clone(),
        cache_type: new_site.cache_type.clone(),
        cache_valid_200: new_site.cache_valid_200.clone(),
        cache_valid_other: new_site.cache_valid_other.clone(),
        object_cache: new_site.object_cache,
        redis_db: new_site.redis_db,
        php_version: new_site.php_version.clone(),
        pool_mode: new_site.pool_mode.clone(),
        pm_mode: new_site.pm_mode.clone(),
        pm_max_children: new_site.pm_max_children,
        woo_profile: new_site.woo_profile,
        linux_user: new_site.linux_user.clone(),
        webroot: new_site.webroot.clone(),
        db_name: new_site.db_name.clone(),
        db_user: new_site.db_user.clone(),
        db_host: new_site.db_host.clone(),
        ssl_enabled: false,
        ssl_provider: None,
        ssl_client: None,
        dns_provider: None,
        ssl_expires_at: None,
        hsts_enabled: new_site.hsts_enabled,
        xmlrpc_enabled: new_site.xmlrpc_enabled,
        wp_admin_auth: false,
        is_enabled: true,
        proxy_target: new_site.proxy_target.clone(),
        alias_target: new_site.alias_target.clone(),
        security: new_site.security.clone(),
    })?;

    tx.commit()?;
    pool_plan.apply(&db)?;
    if let Some((_, max_c)) = pool_plan
        .isolated
        .iter()
        .find(|(d, _)| d == &inserted.domain)
    {
        inserted.pm_max_children = Some(*max_c as i64);
    }

    // 4. Install WordPress via WP-CLI as the site's own user (never --allow-root)
    let mut wp_admin_user = None;
    let mut wp_admin_pass = None;
    if is_wp && !flags.vhostonly {
        let user_for_wp = linux_user.as_deref().unwrap_or("www-data");
        let tmp_dir = format!("{site_base}/tmp");
        let wp_tmp_dir = format!("{tmp_dir}/wp");
        let cache_dir = format!("{tmp_dir}/wp-cli");
        let env = [
            ("HOME", tmp_dir.as_str()),
            ("WP_CLI_CACHE_DIR", cache_dir.as_str()),
            ("TMPDIR", wp_tmp_dir.as_str()),
        ];

        run_as_user(
            user_for_wp,
            &env,
            "wp",
            &["core", "download", &format!("--path={webroot}")],
        )?;

        let prefix = flags.prefix.clone().unwrap_or_else(|| {
            if flags.wo_compat {
                "wp_".to_string()
            } else {
                random_wp_prefix()
            }
        });
        let rdb = redis_db.unwrap_or(1);
        let extra_php = format!(
            "define('DISALLOW_FILE_EDIT', true);\n\
             define('DISABLE_WP_CRON', true);\n\
             define('FS_CHMOD_DIR', 02750);\n\
             define('FS_CHMOD_FILE', 0640);\n\
             define('WP_TEMP_DIR', '{wp_tmp_dir}');\n\
             define('WP_REDIS_SCHEME', 'unix');\n\
             define('WP_REDIS_PATH', '/run/redis/redis-server.sock');\n\
             define('WP_REDIS_DATABASE', {rdb});\n"
        );

        run_wp_with_secret_config(
            user_for_wp,
            &env,
            Path::new(&wp_tmp_dir),
            "config create",
            "dbpass",
            db_pass.as_deref().unwrap_or(""),
            &[
                "config",
                "create",
                &format!("--path={webroot}"),
                &format!("--dbname={}", db_name.as_deref().unwrap_or("")),
                &format!("--dbuser={}", db_user.as_deref().unwrap_or("")),
                "--dbhost=localhost",
                &format!("--dbprefix={prefix}"),
                &format!("--extra-php={extra_php}"),
            ],
        )?;

        let (admin_user, admin_email) = wp_credentials.clone().ok_or_else(|| {
            AwxError::InvalidArgs(
                "WordPress username and email must be provided before installation".to_string(),
            )
        })?;
        let admin_pass = flags.pass.clone().unwrap_or_else(|| random_password(20));
        let title = flags.title.clone().unwrap_or_else(|| flags.domain.clone());
        let install_cmd = match site_type.as_str() {
            "wpsubdir" => "multisite-install",
            "wpsubdomain" => "multisite-install",
            _ => "install",
        };
        let mut install_args = vec![
            "core".to_string(),
            install_cmd.to_string(),
            format!("--path={webroot}"),
            format!("--url=http://{}", flags.domain),
            format!("--title={title}"),
            format!("--admin_user={admin_user}"),
            format!("--admin_email={admin_email}"),
            "--skip-email".to_string(),
        ];
        if site_type == "wpsubdomain" {
            install_args.push("--subdomains".to_string());
        }
        let arg_refs: Vec<&str> = install_args.iter().map(|s| s.as_str()).collect();
        let install_section = format!("core {install_cmd}");
        run_wp_with_secret_config(
            user_for_wp,
            &env,
            Path::new(&wp_tmp_dir),
            &install_section,
            "admin_password",
            &admin_pass,
            &arg_refs,
        )?;

        let permalink = cfg.wordpress.permalink_structure.trim();
        if !permalink.is_empty() {
            run_as_user(
                user_for_wp,
                &env,
                "wp",
                &[
                    "rewrite",
                    "structure",
                    permalink,
                    &format!("--path={webroot}"),
                ],
            )?;
            run_as_user(
                user_for_wp,
                &env,
                "wp",
                &["rewrite", "flush", &format!("--path={webroot}")],
            )?;
        }

        // Install & activate Redis Object Cache on every WP site
        install_and_enable_redis_cache(&db, &mut inserted, user_for_wp, &env)?;

        if cache_type == "wpfc" {
            install_purge_worker(&flags.domain, &webroot, user_for_wp)?;
        }

        enforce_webroot_permissions(Path::new(&webroot), user_for_wp)?;
        if !global.json {
            out.info(format!("WordPress Admin: {admin_user} / {admin_pass}"));
        }
        wp_admin_user = Some(admin_user);
        wp_admin_pass = Some(admin_pass);
    } else if site_type == "html" {
        let index = format!("{webroot}/index.html");
        if !Path::new(&index).exists() {
            atomic_write_file(
                Path::new(&index),
                format!("<h1>{}</h1>\n", flags.domain).as_bytes(),
                0o644,
            )?;
        }
    }

    // 5. Issue Let's Encrypt certificate if `-le` / `--letsencrypt` requested
    if let Some(ref le_opt) = flags.letsencrypt {
        let wildcard = le_opt.as_deref() == Some("wildcard");
        let issued = issue_certificate(&inserted, wildcard, flags.dns.as_deref(), &cfg)?;
        inserted.ssl_enabled = true;
        inserted.ssl_provider = Some(issued.ssl_provider);
        inserted.ssl_client = Some(issued.ssl_client);
        inserted.dns_provider = issued.dns_provider;
        inserted.ssl_expires_at = issued.expires_at;
        db.update_site(&inserted)?;

        let vhost_ssl = render_site_vhost(&inserted, caps.http2_modern, caps.has_quic)?;
        let mut ssl_tx = ConfigTransaction::default_new();
        ssl_tx.write_file(
            format!("/etc/nginx/sites-available/{}", inserted.domain),
            vhost_ssl,
            0o644,
        );
        ssl_tx.add_validator(ValidationTarget::Nginx);
        ssl_tx.add_reload("nginx.service", false);
        ssl_tx.commit()?;

        if is_wp && !flags.vhostonly {
            let user_for_wp = inserted.linux_user.as_deref().unwrap_or("www-data");
            update_wp_site_urls(&inserted.domain, &inserted.webroot, user_for_wp, true);
        }
    }

    // 6. Apply WordPress plugin/theme collection or global [wordpress.wp_config] constants
    if is_wp && !flags.vhostonly {
        if let Some(ref col) = resolved_collection {
            let opts = CollectionApplyOpts {
                run_imports: true,
                admin_user: wp_admin_user.as_deref(),
            };
            apply_collection_to_site(&inserted, &cfg, col, &opts, out)?;
        } else if !cfg.wordpress.wp_config.is_empty() {
            let user_for_wp = inserted.linux_user.as_deref().unwrap_or("www-data");
            let tmp_dir = format!("/var/www/{}/tmp", inserted.domain);
            let cache_dir = format!("{tmp_dir}/wp-cli");
            let env = [
                ("HOME", tmp_dir.as_str()),
                ("WP_CLI_CACHE_DIR", cache_dir.as_str()),
            ];
            let path_flag = format!("--path={}", inserted.webroot);
            apply_wp_config_constants(&inserted, &cfg, None, user_for_wp, &env, &path_flag)?;
            enforce_webroot_permissions(Path::new(&inserted.webroot), user_for_wp)?;
        }
    }

    // 7. Security settings that change files, once everything is installed
    harden::apply_server_wide(&db, &cfg, computed.redis_maxmemory_mb, out)?;
    harden::apply(&inserted, &cfg)?;

    // Reload fail2ban so log globs pick up the new site's logs (03 §7.3)
    if Path::new("/etc/fail2ban").exists() {
        let _ = Command::new("fail2ban-client").arg("reload").output();
    }

    let final_record = db.get_site_required(&flags.domain)?;
    if global.json {
        out.print_json_ok(&SiteCreateOutput {
            site: final_record,
            wp_admin_user,
            wp_admin_pass,
        });
    } else {
        out.info(format!(
            "Created site {} ({}/{})",
            final_record.domain, final_record.site_type, final_record.cache_type
        ));
    }
    Ok(())
}

fn site_update(flags: SiteMutateFlags, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    check_eol_php_site(&flags)?;
    reject_per_site_cache_storage(&flags)?;
    if flags.with_imports && flags.collection.is_none() {
        return Err(AwxError::InvalidArgs(
            "--with-imports requires --collection=<name|path|url>".to_string(),
        ));
    }
    if !global.dry_run {
        require_root()?;
    }

    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let mut site = db.get_site_required(&flags.domain)?;

    if flags.wpfc || flags.cache.as_deref() == Some("on") {
        site.cache_type = "wpfc".to_string();
    } else if flags.wprocket {
        site.cache_type = "wprocket".to_string();
    } else if flags.wpce {
        out.warn("--wpce plugin-specific Nginx cache rules are planned for a future release; using standard WordPress PHP rules with Redis object cache");
        site.cache_type = "wpce".to_string();
    } else if flags.wpsc {
        out.warn("--wpsc plugin-specific Nginx cache rules are planned for a future release; using standard WordPress PHP rules with Redis object cache");
        site.cache_type = "wpsc".to_string();
    } else if flags.wp || flags.cache.as_deref() == Some("off") {
        site.cache_type = "none".to_string();
    }

    if flags.php83
        || flags.php84
        || flags.php85
        || flags.php.as_deref().is_some_and(|v| !v.is_empty())
    {
        site.php_version = Some(resolve_php_version(&flags, &cfg));
    }

    if let Some(ref pool) = flags.pool {
        site.pool_mode = pool.clone();
    }
    if let Some(ref pm) = flags.pm {
        site.pm_mode = pm.clone();
    }
    if flags.woo {
        site.woo_profile = true;
    }
    site.hsts_enabled = {
        let isolated = site.pool_mode == "isolated" && site.php_version.is_some();
        apply_security_flags(&flags, site.hsts_enabled, &mut site.security, isolated)?
    };
    if let Some(ref x) = flags.xmlrpc {
        site.xmlrpc_enabled = x == "on";
    }
    if let Some(ref cv) = flags.cache_valid {
        let (a, b) = parse_two_ttls(cv)?;
        site.cache_valid_200 = Some(a);
        site.cache_valid_other = Some(b);
    }

    if let Some(ref le_opt) = flags.letsencrypt {
        match le_opt.as_deref() {
            Some("purge") | Some("clean") => {
                if !global.dry_run {
                    purge_certificate(&site.domain)?;
                }
                site.ssl_enabled = false;
                site.ssl_provider = None;
                site.ssl_client = None;
                site.dns_provider = None;
                site.ssl_expires_at = None;
            }
            Some("wildcard") => {
                if flags.dns.is_none() {
                    return Err(AwxError::InvalidArgs(
                        "--le=wildcard requires --dns=<provider>".to_string(),
                    ));
                }
                if !global.dry_run {
                    let issued = issue_certificate(&site, true, flags.dns.as_deref(), &cfg)?;
                    site.ssl_enabled = true;
                    site.ssl_provider = Some(issued.ssl_provider);
                    site.ssl_client = Some(issued.ssl_client);
                    site.dns_provider = issued.dns_provider;
                    site.ssl_expires_at = issued.expires_at;
                }
            }
            _ => {
                if !global.dry_run {
                    let issued = issue_certificate(&site, false, None, &cfg)?;
                    site.ssl_enabled = true;
                    site.ssl_provider = Some(issued.ssl_provider);
                    site.ssl_client = Some(issued.ssl_client);
                    site.dns_provider = None;
                    site.ssl_expires_at = issued.expires_at;
                }
            }
        }
    }

    if !global.dry_run {
        harden::close_installer(&mut site);
    }

    let caps = detect_nginx_capabilities();
    let vhost = render_site_vhost(&site, caps.http2_modern, caps.has_quic)?;
    let mut tx = ConfigTransaction::default_new();
    ensure_nginx_shared_configs(&mut tx, &cfg)?;
    tx.write_file(
        format!("/etc/nginx/sites-available/{}", site.domain),
        vhost,
        0o644,
    );
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);

    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let mut all_sites = db.list_sites()?;
    for s in &mut all_sites {
        if s.domain == site.domain {
            *s = site.clone();
        }
    }
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(
            &cfg,
            &all_sites,
            crate::os::swap::resolve_zram_available(hw.has_zram, || {
                !global.dry_run && crate::os::swap::probe_zram_available()
            }),
        ),
    );
    let pool_plan = rebalance_php_pools_into_tx(&mut tx, &all_sites, &computed, &cfg, flags.force)?;

    if global.dry_run {
        let mut steps = tx.dry_run_steps();
        if let Some(ref spec) = flags.collection {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!("apply WordPress collection '{spec}' to {}", flags.domain),
            });
            if !spec.starts_with("http://") && !spec.starts_with("https://") {
                let col = resolve_collection(spec, &cfg)?;
                steps.extend(collection_extra_steps(
                    &col,
                    &flags.domain,
                    flags.with_imports,
                ));
            }
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    tx.commit()?;
    db.update_site(&site)?;
    pool_plan.apply(&db)?;
    harden::apply_server_wide(&db, &cfg, computed.redis_maxmemory_mb, out)?;
    harden::apply(&site, &cfg)?;

    let is_wp = matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain");
    if is_wp && flags.letsencrypt.is_some() {
        let user_for_wp = site.linux_user.as_deref().unwrap_or("www-data");
        update_wp_site_urls(&site.domain, &site.webroot, user_for_wp, site.ssl_enabled);
    }
    if let Some(ref spec) = flags.collection {
        if !is_wp {
            return Err(AwxError::InvalidArgs(
                "--collection can only be applied to WordPress sites".to_string(),
            ));
        }
        let col = resolve_collection(spec, &cfg)?;
        let opts = CollectionApplyOpts {
            run_imports: flags.with_imports,
            admin_user: flags.user.as_deref(),
        };
        apply_collection_to_site(&site, &cfg, &col, &opts, out)?;
    }

    if global.json {
        out.print_json_ok(&site);
    } else {
        out.info(format!("Updated site {}", site.domain));
    }
    Ok(())
}

fn annotate_post_delete_rebalance_err(domain: &str, err: AwxError) -> AwxError {
    let prefix = format!("Site {domain} was deleted, but rebalancing remaining PHP pools failed");
    match err {
        AwxError::ConfigValidationFailed { message, detail } => AwxError::ConfigValidationFailed {
            message: format!("{prefix}: {message}"),
            detail,
        },
        AwxError::ExternalCommandFailed { cmd, detail } => AwxError::ExternalCommandFailed {
            cmd,
            detail: format!("{prefix}: {detail}"),
        },
        AwxError::OomRisk(msg) => AwxError::OomRisk(format!("{prefix}: {msg}")),
        AwxError::PreflightFailed(msg) => AwxError::PreflightFailed(format!("{prefix}: {msg}")),
        other => AwxError::Runtime(format!("{prefix}: {other}")),
    }
}

fn format_delete_summary(site: &SiteRecord, remove_files: bool, remove_db: bool) -> Vec<String> {
    let mut items = vec![format!(
        "Nginx vhost (/etc/nginx/sites-available/{}, sites-enabled/{})",
        site.domain, site.domain
    )];
    if let Some(ref pv) = site.php_version {
        if site.pool_mode == "isolated" {
            items.push(format!(
                "PHP-FPM pool (/etc/php/{pv}/fpm/pool.d/{}.conf)",
                site.slug
            ));
        }
    }
    if remove_files {
        items.push(format!(
            "Site files and local backups (/var/www/{}, including /var/www/{}/backups)",
            site.domain, site.domain
        ));
    }
    if remove_db {
        if let (Some(ref dn), Some(ref du)) = (&site.db_name, &site.db_user) {
            items.push(format!("Database '{dn}' and DB user '{du}'"));
        }
        items.push(format!(
            "DB credentials (/etc/awxops/secrets/{}.toml)",
            site.slug
        ));
    }
    if let Some(rdb) = site.redis_db {
        items.push(format!("Redis DB {rdb} (FLUSHDB)"));
    }
    if site.pool_mode == "isolated" {
        if let Some(ref user) = site.linux_user {
            if user != "www-data" {
                items.push(format!("Linux user '{user}'"));
            }
        }
    }
    items
}

fn check_delete_confirmation(
    site: &SiteRecord,
    remove_files: bool,
    remove_db: bool,
    skip_prompt: bool,
    is_tty: bool,
    read_answer: impl FnOnce() -> Result<String>,
) -> Result<bool> {
    if skip_prompt {
        return Ok(true);
    }
    if !is_tty {
        return Err(AwxError::InvalidArgs(format!(
            "Refusing to delete '{}' non-interactively without --yes or --no-prompt.",
            site.domain
        )));
    }
    let items = format_delete_summary(site, remove_files, remove_db);
    eprintln!("This will permanently delete site '{}':", site.domain);
    for item in items {
        eprintln!("  - {item}");
    }
    eprint!("Proceed? [y/N]: ");
    let _ = io::stderr().flush();
    let answer = read_answer()?;
    let trimmed = answer.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

fn site_delete(flags: SiteDeleteFlags, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let site = db.get_site_required(&flags.domain)?;

    let remove_files = flags.files || !flags.db;
    let remove_db = flags.db || !flags.files;

    let mut tx = ConfigTransaction::default_new();
    tx.remove_file(format!("/etc/nginx/sites-enabled/{}", site.domain));
    tx.remove_file(format!("/etc/nginx/sites-available/{}", site.domain));
    if let Some(ref pv) = site.php_version {
        if site.pool_mode == "isolated" {
            tx.remove_file(format!("/etc/php/{pv}/fpm/pool.d/{}.conf", site.slug));
            tx.add_validator(ValidationTarget::PhpFpm(pv.clone()));
            tx.add_reload(format!("php{pv}-fpm.service"), false);
        }
    }
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);

    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }

    let skip_prompt = flags.no_prompt || global.yes;
    let is_tty = !global.json && io::stdin().is_terminal();
    let confirmed =
        check_delete_confirmation(&site, remove_files, remove_db, skip_prompt, is_tty, || {
            let mut line = String::new();
            io::stdin()
                .read_line(&mut line)
                .map_err(|e| AwxError::Runtime(format!("Failed reading stdin: {e}")))?;
            Ok(line)
        })?;
    if !confirmed {
        out.info(format!("Aborted deleting site {}.", site.domain));
        return Ok(());
    }

    // Flush site's own Redis database before releasing its index
    flush_redis_db(&site);

    let _ = disable_now(&format!("awxops-purge@{}.path", site.domain));
    tx.commit()?;

    if remove_db {
        if let (Some(ref dn), Some(ref du)) = (&site.db_name, &site.db_user) {
            let _ = run_mariadb_admin_sql(&format!(
                "DROP DATABASE IF EXISTS `{dn}`; DROP USER IF EXISTS '{du}'@'localhost';"
            ));
        }
        let _ = fs::remove_file(format!("/etc/awxops/secrets/{}.toml", site.slug));
    }

    if remove_files {
        let _ = fs::remove_dir_all(format!("/var/www/{}", site.domain));
    }

    harden::remove(&site);
    if site.pool_mode == "isolated" {
        if let Some(ref user) = site.linux_user {
            if user != "www-data" {
                remove_site_user(user);
            }
        }
    }

    db.delete_site(&site.domain)?;
    db.set_cron_paused(&site.domain, false)?;

    // Rebalance remaining PHP pools; the site is already deleted so surface any failure clearly.
    let remaining = db.list_sites()?;
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(
            &cfg,
            &remaining,
            crate::os::swap::resolve_zram_available(hw.has_zram, || {
                crate::os::swap::probe_zram_available()
            }),
        ),
    );
    let mut reb_tx = ConfigTransaction::default_new();
    let pool_plan =
        rebalance_php_pools_into_tx(&mut reb_tx, &remaining, &computed, &cfg, flags.force)
            .map_err(|e| annotate_post_delete_rebalance_err(&site.domain, e))?;
    reb_tx
        .commit()
        .map_err(|e| annotate_post_delete_rebalance_err(&site.domain, e))?;
    pool_plan
        .apply(&db)
        .map_err(|e| annotate_post_delete_rebalance_err(&site.domain, e))?;

    harden::apply_server_wide(&db, &cfg, computed.redis_maxmemory_mb, out)?;

    if Path::new("/etc/fail2ban").exists() {
        let _ = Command::new("fail2ban-client").arg("reload").output();
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({ "deleted": site.domain }));
    } else {
        out.info(format!("Deleted site {}", site.domain));
    }
    Ok(())
}

fn site_list(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let db = StateDb::open_default()?;
    let sites = db.list_sites()?;
    if global.json {
        out.print_json_ok(&sites);
    } else if sites.is_empty() {
        out.info("No sites managed by awxops.");
    } else {
        for s in &sites {
            let status = if s.is_enabled { "enabled" } else { "disabled" };
            let ssl = if s.ssl_enabled { "SSL" } else { "HTTP" };
            out.info(format!(
                "{:<30} {:<10} {:<8} {:<6} {}",
                s.domain, s.site_type, s.cache_type, ssl, status
            ));
        }
    }
    Ok(())
}

fn site_info(domain: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let db = StateDb::open_default()?;
    let site = db.get_site_required(domain)?;
    if global.json {
        out.print_json_ok(&site);
    } else {
        out.info(format!("Domain:       {}", site.domain));
        out.info(format!(
            "Type/Cache:   {}/{}",
            site.site_type, site.cache_type
        ));
        out.info(format!("Webroot:      {}", site.webroot));
        out.info(format!(
            "PHP/Pool:     {} ({}, pm={}, max_children={:?})",
            site.php_version.as_deref().unwrap_or("-"),
            site.pool_mode,
            site.pm_mode,
            site.pm_max_children
        ));
        out.info(format!(
            "Redis DB:     {}",
            site.redis_db
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into())
        ));
        out.info(format!(
            "SSL:          {} ({})",
            site.ssl_enabled,
            site.ssl_provider.as_deref().unwrap_or("-")
        ));
        out.info(format!(
            "Security:     {}",
            site.security.summary().join(", ")
        ));
    }
    Ok(())
}

fn site_show(domain: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let path = format!("/etc/nginx/sites-available/{domain}");
    if !Path::new(&path).exists() {
        return Err(AwxError::SiteNotFound(domain.to_string()));
    }
    let content = fs::read_to_string(&path)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "path": path, "content": content }));
    } else {
        print!("{content}");
    }
    Ok(())
}

fn site_edit(domain: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    require_root()?;
    let path = PathBuf::from(format!("/etc/nginx/sites-available/{domain}"));
    if !path.exists() {
        return Err(AwxError::SiteNotFound(domain.to_string()));
    }
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "nano".to_string());
    let tmp = PathBuf::from(format!("/var/lib/awxops/stage/edit-{domain}.conf"));
    fs::create_dir_all("/var/lib/awxops/stage")?;
    fs::copy(&path, &tmp)?;
    let status = Command::new(&editor).arg(&tmp).status()?;
    if !status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: editor,
            detail: "Editor exited non-zero".to_string(),
        });
    }
    let edited = fs::read(&tmp)?;
    let _ = fs::remove_file(&tmp);

    let mut tx = ConfigTransaction::default_new();
    tx.write_file(&path, edited, 0o644);
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }
    tx.commit()?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "edited": domain }));
    } else {
        out.info(format!("Validated and saved {domain}."));
    }
    Ok(())
}

fn site_toggle(
    domain: &str,
    enable: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let db = StateDb::open_default()?;
    let mut site = db.get_site_required(domain)?;
    site.is_enabled = enable;

    let mut tx = ConfigTransaction::default_new();
    let available = format!("/etc/nginx/sites-available/{domain}");
    let enabled = format!("/etc/nginx/sites-enabled/{domain}");
    if enable {
        tx.symlink(available, enabled);
    } else {
        tx.remove_file(enabled);
    }
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);

    if global.dry_run {
        out.print_dry_run(&tx.dry_run_steps());
        return Ok(());
    }
    tx.commit()?;
    db.update_site(&site)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "domain": domain, "enabled": enable }));
    } else {
        out.info(format!(
            "{} site {domain}",
            if enable { "Enabled" } else { "Disabled" }
        ));
    }
    Ok(())
}

fn site_cd(domain: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let db = StateDb::open_default()?;
    let site = db.get_site_required(domain)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "webroot": site.webroot }));
    } else {
        println!("{}", site.webroot);
    }
    Ok(())
}

/// Install the awxops-purge mu-plugin and the systemd path unit that empties its queue.
fn install_purge_worker(domain: &str, webroot: &str, user: &str) -> Result<()> {
    let mu_dir = format!("{webroot}/wp-content/mu-plugins");
    fs::create_dir_all(&mu_dir)?;
    let mu_code = WpPurgeMuPluginTemplate {
        domain: domain.to_string(),
    }
    .render()?;
    atomic_write_file(
        Path::new(&format!("{mu_dir}/awxops-purge.php")),
        mu_code.as_bytes(),
        0o640,
    )?;
    let queue_file = format!("/var/www/{domain}/tmp/purge.queue");
    atomic_write_file(Path::new(&queue_file), b"", 0o640)?;
    let _ = Command::new("chown")
        .args([&format!("{user}:{user}"), &queue_file])
        .status();
    let _ = enable_purge_worker(domain);
    Ok(())
}

pub fn enable_purge_worker(domain: &str) -> Result<()> {
    daemon_reload()?;
    enable_now(&format!("awxops-purge@{domain}.path"))
}

/// `site create` flags that reproduce `src`, or an error for types that can't be cloned safely.
fn clone_flags(src: &SiteRecord, target: &str) -> Result<SiteMutateFlags> {
    let mut flags = SiteMutateFlags {
        domain: target.to_string(),
        base_security: Some(src.security.clone()),
        pool: Some(src.pool_mode.clone()),
        pm: Some(src.pm_mode.clone()),
        woo: src.woo_profile,
        vhostonly: true,
        no_collection: true,
        ..Default::default()
    };
    match (src.site_type.as_str(), src.cache_type.as_str()) {
        ("html", _) => flags.html = true,
        ("php", _) => flags.php = Some(String::new()),
        ("wp", "none") => flags.wp = true,
        ("wp", "wpfc" | "wpredis") => flags.wpfc = true,
        ("wp", "wprocket") => flags.wprocket = true,
        ("wp", "wpce") => flags.wpce = true,
        ("wp", "wpsc") => flags.wpsc = true,
        ("mysql", _) => {
            return Err(AwxError::InvalidArgs(format!(
                "Cannot clone '{}': awxops does not know where a custom PHP app keeps its database \
                 settings, so the clone would keep using the original's database",
                src.domain
            )));
        }
        (t, c) => {
            return Err(AwxError::InvalidArgs(format!(
                "Cloning is not supported for site type '{t}' (cache '{c}')"
            )));
        }
    }
    match src.php_version.as_deref() {
        Some("8.3") => flags.php83 = true,
        Some("8.4") => flags.php84 = true,
        Some("8.5") => flags.php85 = true,
        _ => {}
    }
    Ok(flags)
}

/// Replace `<prefix><from>` with `<new_prefix><to>` where `from` is a complete host name.
fn replace_host(text: &str, prefix: &str, from: &str, new_prefix: &str, to: &str) -> String {
    let needle = format!("{prefix}{from}");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        out.push_str(&rest[..pos]);
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            out.push_str(&needle);
        } else {
            out.push_str(new_prefix);
            out.push_str(to);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Point URLs, paths and Redis indexes in a copied `wp-config.php` at the clone.
/// Database constants are set separately with `wp config set`.
fn rewrite_cloned_wp_config(text: &str, src: &str, dst: &str, redis: Option<(i64, i64)>) -> String {
    let mut out = text.to_string();
    for (prefix, new_prefix) in [
        ("://www.", "://"),
        ("://", "://"),
        ("/var/www/", "/var/www/"),
        ("'", "'"),
        ("\"", "\""),
    ] {
        out = replace_host(&out, prefix, src, new_prefix, dst);
    }
    if let Some((from, to)) = redis {
        // `CONNECTIONS` in the default collection: 'redis_db'=>N
        for arrow in ["'redis_db'=>", "'redis_db' => "] {
            out = replace_host(&out, arrow, &from.to_string(), arrow, &to.to_string());
        }
    }
    out
}

/// Write the clone's `wp-config.php` with its own database, Redis index and paths.
fn write_cloned_wp_config(
    src: &SiteRecord,
    dst: &SiteRecord,
    wp: &SiteWp,
    user: &str,
) -> Result<()> {
    let original = fs::read_to_string(Path::new(&src.webroot).join("wp-config.php"))?;
    let text = rewrite_cloned_wp_config(
        &harden::with_redis_of(dst, &original),
        &src.domain,
        &dst.domain,
        src.redis_db.zip(dst.redis_db),
    );
    install_copied_wp_config(&text, &src.domain, None, &[], dst, wp, user)
}

/// Install a `wp-config.php` copied from another site, with `dst`'s own database and Redis index.
///
/// `expected_db`: fail unless this is the database the copied file names.
/// `constants`: more constants to set, as raw PHP values. `None` removes the constant.
fn install_copied_wp_config(
    text: &str,
    source: &str,
    expected_db: Option<&str>,
    constants: &[(&str, Option<&str>)],
    dst: &SiteRecord,
    wp: &SiteWp,
    user: &str,
) -> Result<()> {
    let secrets_path = format!("/etc/awxops/secrets/{}.toml", dst.slug);
    let secrets: toml::Value = toml::from_str(&fs::read_to_string(&secrets_path)?)
        .map_err(|e| AwxError::Runtime(format!("Cannot read {secrets_path}: {e}")))?;
    let secret = |key: &str| {
        secrets
            .get(key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| AwxError::Runtime(format!("Missing {key} in {secrets_path}")))
    };
    let db_name = secret("db_name")?;

    // Edited outside the webroot: until it is complete it still names the original's database
    let staged = format!("/var/www/{}/tmp/wp/clone-wp-config.php", dst.domain);
    atomic_write_file(Path::new(&staged), text.as_bytes(), 0o600)?;
    let _ = Command::new("chown")
        .args([&format!("{user}:{user}"), &staged])
        .status();
    let file_flag = format!("--config-file={staged}");
    let set_raw = |name: &str, value: &str| {
        wp.run(&[
            "config",
            "set",
            name,
            value,
            "--type=constant",
            "--raw",
            &file_flag,
        ])
    };
    // Evaluates the file, so this also catches configs that set DB_NAME in another way
    let current_db = || wp.run(&["config", "get", "DB_NAME", "--type=constant", &file_flag]);

    let edit = || -> Result<Vec<u8>> {
        if let Some(expected) = expected_db {
            let actual = current_db()?;
            if actual.trim() != expected {
                return Err(AwxError::Runtime(format!(
                    "wp-config.php of {source} uses the database '{}', not '{expected}'",
                    actual.trim()
                )));
            }
        }
        for (name, value) in [
            ("DB_NAME", db_name),
            ("DB_USER", secret("db_user")?),
            ("DB_PASSWORD", secret("db_pass")?),
            ("DB_HOST", "localhost"),
        ] {
            wp.run(&["config", "set", name, value, "--type=constant", &file_flag])
                // The error text includes the command, and so the password
                .map_err(|_| AwxError::Runtime(format!("Could not set {name} in {staged}")))?;
        }
        if let Some(redis_db) = dst.redis_db {
            let index = redis_db.to_string();
            set_raw("WP_REDIS_DATABASE", &index)?;
            for name in [
                "REDIS_DATABASE_GLOBAL_CACHE",
                "REDIS_DATABASE_SESSION_CACHE",
                "REDIS_LOGGING_DB",
            ] {
                if wp.run(&["config", "has", name, &file_flag]).is_ok() {
                    set_raw(name, &index)?;
                }
            }
        }
        for (name, value) in constants {
            if let Some(value) = value {
                set_raw(name, value)?;
            } else if wp.run(&["config", "has", name, &file_flag]).is_ok() {
                wp.run(&["config", "delete", name, &file_flag])?;
            }
        }
        let actual = current_db()?;
        if actual.trim() != db_name {
            return Err(AwxError::Runtime(format!(
                "wp-config.php of {source} sets its database in an unsupported way; the copy would use '{}'",
                actual.trim()
            )));
        }
        Ok(fs::read(&staged)?)
    };
    let edited = edit();
    let _ = fs::remove_file(&staged);
    atomic_write_file(
        &Path::new(&dst.webroot).join("wp-config.php"),
        &edited?,
        0o600,
    )
}

/// Run `from | to`, failing if either side fails. The names are used in error messages.
fn pipe_commands(mut from: Command, from_name: &str, mut to: Command, to_name: &str) -> Result<()> {
    let failed = |cmd: &str, detail: &str| AwxError::ExternalCommandFailed {
        cmd: cmd.to_string(),
        detail: detail.to_string(),
    };
    let mut source = from
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| failed(from_name, &e.to_string()))?;
    let result = match source.stdout.take() {
        Some(stdout) => to.stdin(stdout).output(),
        None => return Err(failed(from_name, "no output")),
    };
    // Closes our copy of the pipe, so `from` stops if `to` ended early
    drop(to);
    let source_status = source.wait()?;
    let result = result.map_err(|e| failed(to_name, &e.to_string()))?;
    if !result.status.success() {
        return Err(failed(
            to_name,
            String::from_utf8_lossy(&result.stderr).trim(),
        ));
    }
    if !source_status.success() {
        return Err(failed(from_name, "could not read all the data"));
    }
    Ok(())
}

/// Copy one database into another, failing if either side fails.
fn copy_database(from: &str, to: &str) -> Result<()> {
    let mut dump = Command::new("mariadb-dump");
    dump.args(["--single-transaction", from]);
    let mut import = Command::new("mariadb");
    import.arg(to);
    pipe_commands(
        dump,
        &format!("mariadb-dump {from}"),
        import,
        &format!("mariadb {to}"),
    )
}

/// Copy everything in the webroot except `wp-config.php`, which is written separately.
fn copy_webroot(src: &str, dst: &str) -> Result<()> {
    let entries: Vec<PathBuf> = fs::read_dir(src)?
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|e| e.file_name() != "wp-config.php")
        .map(|e| e.path())
        .collect();
    if entries.is_empty() {
        return Ok(());
    }
    let cp = Command::new("cp")
        .args(["-a", "-t", dst, "--"])
        .args(&entries)
        .output()?;
    if !cp.status.success() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("cp -a {src} {dst}"),
            detail: String::from_utf8_lossy(&cp.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Fill the freshly created WordPress site `dst` with a copy of `src`.
///
/// The database and `wp-config.php` go first: WordPress files without a config would show the
/// public installer, and nothing may run while the config still names the original's database.
fn clone_wordpress(src: &SiteRecord, dst: &SiteRecord, staging: bool) -> Result<()> {
    let (Some(src_db), Some(dst_db)) = (&src.db_name, &dst.db_name) else {
        return Err(AwxError::Runtime(format!(
            "No database recorded for {} or {}",
            src.domain, dst.domain
        )));
    };
    let user = dst.linux_user.as_deref().unwrap_or("www-data");
    let wp = SiteWp::prepare(dst)?;

    copy_database(src_db, dst_db)?;
    write_cloned_wp_config(src, dst, &wp, user)?;
    copy_webroot(&src.webroot, &dst.webroot)?;
    if dst.cache_type == "wpfc" {
        install_purge_worker(&dst.domain, &dst.webroot, user)?;
    }
    flush_redis_db(dst);
    enforce_webroot_permissions(Path::new(&dst.webroot), user)?;

    wp.run(&[
        "search-replace",
        &src.domain,
        &dst.domain,
        "--all-tables-with-prefix",
        "--skip-plugins",
        "--skip-themes",
    ])?;
    // The clone has no certificate yet, so it must not redirect to https
    update_wp_site_urls(&dst.domain, &dst.webroot, user, dst.ssl_enabled);
    if staging {
        wp.run(&["option", "update", "blog_public", "0"])?;
    }
    flush_redis_db(dst);

    let siteurl = wp.run(&["option", "get", "siteurl"])?;
    if !siteurl.contains(&dst.domain) {
        return Err(AwxError::Runtime(format!(
            "Clone still uses the address {}",
            siteurl.trim()
        )));
    }
    Ok(())
}

fn site_clone(args: SiteCloneArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    validate_domain(&args.target_domain)?;
    if !global.dry_run {
        require_root()?;
    }
    let db = StateDb::open_default()?;
    let src = db.get_site_required(&args.source_domain)?;
    let flags = clone_flags(&src, &args.target_domain)?;

    // Create the empty target first. In --json mode only the clone result below is printed.
    let create_opts = GlobalOpts {
        json: global.json && global.dry_run,
        ..global.clone()
    };
    site_create(flags, &create_opts, out)?;
    if global.dry_run {
        return Ok(());
    }

    let dst = db.get_site_required(&args.target_domain)?;
    let copied = if dst.site_type == "wp" {
        clone_wordpress(&src, &dst, args.staging)
    } else {
        copy_webroot(&src.webroot, &dst.webroot).and_then(|()| match dst.linux_user {
            Some(ref u) => enforce_webroot_permissions(Path::new(&dst.webroot), u),
            None => Ok(()),
        })
    };
    if let Err(e) = copied {
        out.warn(format!(
            "{} is incomplete. Remove it with: sudo awxops site delete {}",
            dst.domain, dst.domain
        ));
        return Err(e);
    }

    harden::apply(&dst, &AwxConfig::load_default_path()?)?;

    if args.staging {
        atomic_write_file(
            Path::new(&format!(
                "/var/www/{}/conf/nginx/staging-noindex.conf",
                dst.domain
            )),
            b"add_header X-Robots-Tag \"noindex, nofollow\" always;\n",
            0o644,
        )?;
        reload("nginx.service")?;
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "cloned_from": src.domain,
            "target": dst.domain,
            "staging": args.staging
        }));
    } else {
        out.info(format!("Cloned {} -> {}", src.domain, dst.domain));
        if src.ssl_enabled {
            out.info(format!(
                "It uses http for now. Add a certificate with: sudo awxops site update {} -le",
                dst.domain
            ));
        }
    }
    Ok(())
}

pub fn handle_clean(args: CleanArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let cache_dir = fastcgi_cache_dir(&cfg);

    if let Some(ref queue_domain) = args.queue {
        let purged = process_fastcgi_purge_queue(queue_domain, &cache_dir)?;
        if global.json {
            out.print_json_ok(
                &serde_json::json!({ "queue_domain": queue_domain, "purged_files": purged }),
            );
        } else {
            out.info(format!(
                "Purged {purged} FastCGI cache entries for {queue_domain}."
            ));
        }
        return Ok(());
    }

    let do_fastcgi = args.all || args.fastcgi || (!args.redis && !args.opcache);
    let do_redis = args.all || args.redis;
    let do_opcache = args.all || args.opcache;

    if global.dry_run {
        let mut steps = Vec::new();
        if do_fastcgi {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!("purge FastCGI cache under {}", cache_dir.display()),
            });
        }
        if do_redis {
            steps.push(crate::util::output::PlanStep::Run {
                command: "redis-cli FLUSHDB / FLUSHALL".to_string(),
            });
        }
        if do_opcache {
            steps.push(crate::util::output::PlanStep::Run {
                command: "systemctl reload php*-fpm".to_string(),
            });
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut purged_files = 0usize;
    if do_fastcgi && cache_dir.exists() {
        purged_files = purge_fastcgi_dir(&cache_dir, args.domain.as_deref())?;
    }

    if do_redis {
        if let Some(ref d) = args.domain {
            let db = StateDb::open_default()?;
            let site = db.get_site_required(d)?;
            flush_redis_db(&site);
        } else {
            let _ = redis::cli(redis::SHARED_SOCKET, &["FLUSHALL"]);
            for site in StateDb::open_default()?.list_sites()? {
                flush_redis_db(&site);
            }
        }
    }

    if do_opcache {
        let ver = if let Some(ref d) = args.domain {
            StateDb::open_default()?
                .get_site(d)?
                .and_then(|s| s.php_version)
                .unwrap_or_else(|| cfg.php.default_version.clone())
        } else {
            cfg.php.default_version.clone()
        };
        let _ = Command::new("systemctl")
            .args(["reload", &format!("php{ver}-fpm.service")])
            .status();
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "fastcgi_purged": purged_files,
            "redis": do_redis,
            "opcache": do_opcache
        }));
    } else {
        out.info(format!(
            "Clean complete (fastcgi_purged={purged_files}, redis={do_redis}, opcache={do_opcache})."
        ));
    }
    Ok(())
}

/// Process `/var/www/<domain>/tmp/purge.queue` per spec 03 §2.6.
pub fn process_fastcgi_purge_queue(domain: &str, cache_dir: &Path) -> Result<usize> {
    let tmp_dir = PathBuf::from(format!("/var/www/{domain}/tmp"));
    let expected_uid = StateDb::open_default()
        .ok()
        .and_then(|db| db.get_site(domain).ok().flatten())
        .and_then(|site| site.linux_user)
        .and_then(|user| nix::unistd::User::from_name(&user).ok().flatten())
        .map(|u| u.uid.as_raw());
    process_fastcgi_purge_queue_in(domain, &tmp_dir, cache_dir, expected_uid)
}

pub fn process_fastcgi_purge_queue_in(
    domain: &str,
    tmp_dir: &Path,
    cache_dir: &Path,
    expected_uid: Option<u32>,
) -> Result<usize> {
    let queue_path = tmp_dir.join("purge.queue");
    if !queue_path.exists() && !queue_path.is_symlink() {
        return Ok(0);
    }

    let rotated = tmp_dir.join(format!("purge.queue.{}", std::process::id()));
    fs::rename(&queue_path, &rotated)?;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&rotated)
        .map_err(|e| {
            let _ = fs::remove_file(&rotated);
            AwxError::PreflightFailed(format!("Cannot open purge.queue safely: {e}"))
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        let _ = fs::remove_file(&rotated);
        return Err(AwxError::PreflightFailed(
            "Invalid purge.queue (non-regular or >1MB)".to_string(),
        ));
    }

    if let Some(uid) = expected_uid {
        if meta.uid() != uid && meta.uid() != 0 {
            let _ = fs::remove_file(&rotated);
            return Err(AwxError::PermissionDenied(format!(
                "purge.queue for {domain} has unexpected owner UID {}",
                meta.uid()
            )));
        }
    }

    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    let _ = fs::remove_file(&rotated);

    let mut purge_all = false;
    let mut paths = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if l == "ALL" {
            purge_all = true;
            break;
        }
        if let Some(p) = extract_url_path(l) {
            paths.push(p);
        }
    }

    if purge_all {
        return purge_fastcgi_dir(cache_dir, Some(domain));
    }

    let mut removed = 0usize;
    let www_host = format!("www.{domain}");
    for path in paths {
        for scheme in ["http", "https"] {
            for method in ["GET", "HEAD"] {
                for host in [domain, www_host.as_str()] {
                    let key = format!("{scheme}{method}{host}{path}");
                    let hash = hex::encode(Md5::digest(key.as_bytes()));
                    if hash.len() == 32 {
                        let l1 = &hash[31..32];
                        let l2 = &hash[29..31];
                        let cache_file = cache_dir.join(l1).join(l2).join(&hash);
                        if cache_file.exists() && fs::remove_file(&cache_file).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
        }
    }
    Ok(removed)
}

fn extract_url_path(input: &str) -> Option<String> {
    let without_query = input.split('?').next().unwrap_or(input);
    if let Some(pos) = without_query.find("://") {
        let after_scheme = &without_query[pos + 3..];
        if let Some(slash) = after_scheme.find('/') {
            return Some(after_scheme[slash..].to_string());
        }
        return Some("/".to_string());
    }
    if without_query.starts_with('/') {
        Some(without_query.to_string())
    } else {
        Some(format!("/{without_query}"))
    }
}

/// Purge every cached page of one site from the configured FastCGI cache.
pub fn purge_site_fastcgi_cache(cfg: &AwxConfig, domain: &str) -> Result<usize> {
    purge_fastcgi_dir(&fastcgi_cache_dir(cfg), Some(domain))
}

fn fastcgi_cache_dir(cfg: &AwxConfig) -> PathBuf {
    if cfg.nginx.cache_storage == "tmpfs" {
        PathBuf::from("/var/cache/nginx-tmpfs")
    } else {
        PathBuf::from("/var/cache/nginx")
    }
}

fn purge_fastcgi_dir(dir: &Path, domain_filter: Option<&str>) -> Result<usize> {
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0usize;
    purge_fastcgi_walk(dir, domain_filter, &mut removed)?;
    Ok(removed)
}

fn purge_fastcgi_walk(dir: &Path, domain_filter: Option<&str>, removed: &mut usize) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            purge_fastcgi_walk(&p, domain_filter, removed)?;
        } else if entry.file_type()?.is_file() {
            let should_delete = match domain_filter {
                None => true,
                Some(dom) => cache_file_matches_domain(&p, dom),
            };
            if should_delete && fs::remove_file(&p).is_ok() {
                *removed += 1;
            }
        }
    }
    Ok(())
}

fn cache_key_matches_domain(key: &str, domain: &str) -> bool {
    let k = key.trim();
    let after_scheme = k
        .strip_prefix("https")
        .or_else(|| k.strip_prefix("http"))
        .unwrap_or("");
    let after_method = after_scheme
        .strip_prefix("GET")
        .or_else(|| after_scheme.strip_prefix("HEAD"))
        .unwrap_or("");
    if after_method.is_empty() {
        return false;
    }
    let host = after_method.split(['/', '?', ':']).next().unwrap_or("");
    if host.is_empty() {
        return false;
    }
    let target = domain.trim().to_ascii_lowercase();
    let target_bare = target.strip_prefix("www.").unwrap_or(&target);
    let host_lc = host.to_ascii_lowercase();
    host_lc == target_bare || host_lc == format!("www.{target_bare}")
}

fn cache_file_matches_domain(path: &Path, domain: &str) -> bool {
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    let mut reader = BufReader::new(f);
    let mut buf = Vec::with_capacity(512);
    for _ in 0..8 {
        buf.clear();
        if reader.read_until(b'\n', &mut buf).unwrap_or(0) == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Some(key) = line.strip_prefix("KEY:") {
            return cache_key_matches_domain(key, domain);
        }
    }
    false
}

fn cron_wp_args(user: &str, domain: &str, webroot: &str) -> Vec<String> {
    let tmp_dir = format!("/var/www/{domain}/tmp");
    let wp_tmp_dir = format!("{tmp_dir}/wp");
    let cache_dir = format!("{tmp_dir}/wp-cli");
    vec![
        "-u".to_string(),
        user.to_string(),
        "--".to_string(),
        "env".to_string(),
        format!("HOME={tmp_dir}"),
        format!("TMPDIR={wp_tmp_dir}"),
        format!("WP_CLI_CACHE_DIR={cache_dir}"),
        "timeout".to_string(),
        "300".to_string(),
        "nice".to_string(),
        "-n".to_string(),
        "15".to_string(),
        "wp".to_string(),
        "cron".to_string(),
        "event".to_string(),
        "run".to_string(),
        "--due-now".to_string(),
        format!("--path={webroot}"),
    ]
}

pub fn handle_cron(args: CronArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match args.command {
        CronSubcommand::Run { domain } => {
            if !global.dry_run {
                require_root()?;
            }
            let db = StateDb::open_default()?;
            let sites = db.list_sites()?;
            let mut ran = Vec::new();
            let mut failed = Vec::new();
            let mut paused = Vec::new();

            for site in sites {
                if !site.is_enabled {
                    continue;
                }
                if !matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain") {
                    continue;
                }
                if let Some(ref d) = domain {
                    if &site.domain != d {
                        continue;
                    }
                }
                if db.is_cron_paused(&site.domain)? {
                    paused.push(site.domain.clone());
                    continue;
                }
                let user = site.linux_user.as_deref().unwrap_or("www-data");
                if global.dry_run {
                    ran.push(site.domain.clone());
                    continue;
                }
                let args = cron_wp_args(user, &site.domain, &site.webroot);
                let res = Command::new("runuser").args(&args).output();
                match res {
                    Ok(o) if o.status.success() => ran.push(site.domain.clone()),
                    Ok(o) => {
                        let msg = format!(
                            "WP-Cron failed for {}: {}",
                            site.domain,
                            String::from_utf8_lossy(&o.stderr).trim()
                        );
                        let _ = db.log_alert("warn", "cron", &msg);
                        out.warn(msg);
                        failed.push(site.domain.clone());
                    }
                    Err(e) => {
                        let msg = format!("WP-Cron error for {}: {e}", site.domain);
                        let _ = db.log_alert("warn", "cron", &msg);
                        out.warn(msg);
                        failed.push(site.domain.clone());
                    }
                }
            }

            if global.json {
                out.print_json_ok(&serde_json::json!({
                    "ran": ran,
                    "failed": failed,
                    "paused": paused
                }));
            } else {
                out.info(format!(
                    "WP-Cron finished: {} succeeded, {} failed.",
                    ran.len(),
                    failed.len()
                ));
                if !paused.is_empty() {
                    out.info(format!(
                        "Paused since their migration: {}. Once a domain points at this server: sudo awxops cron resume <domain>",
                        paused.join(", ")
                    ));
                }
            }
            Ok(())
        }
        CronSubcommand::Resume { domain } => {
            if !global.dry_run {
                require_root()?;
            }
            let db = StateDb::open_default()?;
            crate::wp::require_wordpress(&db, &domain)?;
            if global.dry_run {
                out.print_dry_run(&[crate::util::output::PlanStep::Run {
                    command: format!("resume WP-Cron for {domain}"),
                }]);
                return Ok(());
            }
            db.set_cron_paused(&domain, false)?;
            if global.json {
                out.print_json_ok(&serde_json::json!({ "resumed": domain }));
            } else {
                out.info(format!("WP-Cron is running for {domain}"));
            }
            Ok(())
        }
    }
}

pub fn handle_sync(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let _lock = if global.dry_run {
        None
    } else {
        require_root()?;
        Some(crate::util::lock::config()?)
    };
    let cfg = AwxConfig::load_default_path()?;
    let timezone = crate::os::timezone::validate_timezone(&cfg.general.timezone)?;
    let db = StateDb::open_default()?;
    let mut sites = db.list_sites()?;
    if !global.dry_run {
        for s in &mut sites {
            if s.security.allow_install {
                harden::close_installer(s);
                db.update_site(s)?;
            }
        }
    }
    let caps = detect_nginx_capabilities();
    let hw = detect_hardware(ProfileName::parse(&global.profile)?);
    let computed = compute_profile(
        &hw,
        &crate::config::profile::scaling_options_for_sites(
            &cfg,
            &sites,
            crate::os::swap::resolve_zram_available(hw.has_zram, || {
                !global.dry_run && crate::os::swap::probe_zram_available()
            }),
        ),
    );

    let mut tx = ConfigTransaction::default_new();
    // Also brings security rules from a newer awxops version to an existing server
    stage_nginx_shared_configs(&mut tx, &cfg, false)?;
    for s in &sites {
        let vhost = render_site_vhost(s, caps.http2_modern, caps.has_quic)?;
        tx.write_file(
            format!("/etc/nginx/sites-available/{}", s.domain),
            vhost,
            0o644,
        );
        if s.is_enabled {
            tx.symlink(
                format!("/etc/nginx/sites-available/{}", s.domain),
                format!("/etc/nginx/sites-enabled/{}", s.domain),
            );
        }
    }
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    let manages_fail2ban = Path::new(FAIL2BAN_JAIL_CONF).exists();
    if manages_fail2ban {
        for (path, text) in fail2ban_configs(None)? {
            tx.write_file(path, text, 0o644);
        }
    }
    let pool_plan = rebalance_php_pools_into_tx(&mut tx, &sites, &computed, &cfg, true)?;

    if global.dry_run {
        let mut steps = tx.dry_run_steps();
        steps.push(crate::util::output::PlanStep::Run {
            command: crate::os::timezone::timezone_plan_command(&timezone),
        });
        for path in crate::os::timezone::php_timezone_paths() {
            steps.push(crate::util::output::PlanStep::Write {
                path: path.display().to_string(),
                diff: None,
            });
        }
        out.print_dry_run(&steps);
        return Ok(());
    }
    // The services of a server set up by an older awxops, before config relies on them
    crate::stack::refresh_system_files(out)?;
    tx.commit()?;
    pool_plan.apply(&db)?;
    harden::apply_server_wide(&db, &cfg, computed.redis_maxmemory_mb, out)?;
    for s in &sites {
        if let Err(e) = harden::apply(s, &cfg) {
            out.warn(format!("{}: security settings not applied: {e}", s.domain));
        }
    }
    crate::os::timezone::apply_timezone(&timezone)?;
    give_nginx_htpasswd_access()?;
    if manages_fail2ban && is_active("fail2ban.service") {
        let reload = Command::new("fail2ban-client").arg("reload").output()?;
        if !reload.status.success() {
            out.warn(format!(
                "Fail2Ban did not reload, so its new rules are not active: {}",
                String::from_utf8_lossy(&reload.stderr).trim()
            ));
        }
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({ "synced_sites": sites.len() }));
    } else {
        out.info(format!("Synced {} site configurations.", sites.len()));
    }
    Ok(())
}

pub fn handle_import(args: ImportArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !args.from_wordops {
        return Err(AwxError::InvalidArgs(
            "Pass --from-wordops to import from WordOps".to_string(),
        ));
    }
    let Some(ref target) = args.ssh else {
        return Err(AwxError::PreflightFailed(
            "WordOps sites can't be imported on the server that runs them: the WordOps and awxops \
             Nginx, PHP and package setups conflict. Nothing was changed.\n\
             Set up a new server with `sudo awxops stack install --yes`, then copy the sites from there with:\n  \
             sudo awxops import --from-wordops --ssh root@<this server>"
                .to_string(),
        ));
    };
    wordops::migrate(target, &args, global, out)
}

pub const COLLECTIONS_DIR: &str = "/etc/awxops/collections";

pub fn handle_collection(
    args: CollectionArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    match args.command {
        CollectionSubcommand::List => collection_list(global, out),
        CollectionSubcommand::Show { name } => collection_show(&name, global, out),
        CollectionSubcommand::Add(add) => collection_add(add, global, out),
        CollectionSubcommand::Remove { name } => collection_remove(&name, global, out),
        CollectionSubcommand::Apply {
            name,
            domain,
            all_sites,
            with_imports,
            user,
        } => {
            let opts = CollectionApplyOpts {
                run_imports: with_imports,
                admin_user: user.as_deref(),
            };
            collection_apply(&name, domain, all_sites, &opts, global, out)
        }
    }
}

fn validate_collection_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AwxError::InvalidArgs(format!(
            "Invalid collection name '{name}'; use [a-zA-Z0-9_-]"
        )));
    }
    Ok(())
}

const BUILTIN_DEFAULT_COLLECTION: &str = include_str!("../../collections/default.toml");

/// Load a collection by name, path, or URL and reject invalid `imports` / `admin_caps`
/// up front, before any site is created or changed.
pub fn resolve_collection(spec: &str, cfg: &AwxConfig) -> Result<WpCollection> {
    let col = load_collection(spec, cfg)?;
    validate_collection(&col)?;
    Ok(col)
}

fn validate_collection(col: &WpCollection) -> Result<()> {
    for src in &col.imports {
        // Local files are read by the site's own user, never root, so a shared collection
        // cannot be used to expose root-only files to a site.
        if !src.starts_with("https://") && !src.starts_with('/') {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid import '{src}'; use an https:// URL or an absolute file path"
            )));
        }
    }
    for cap in &col.admin_caps {
        if cap.is_empty()
            || cap.starts_with('-')
            || !cap
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid admin capability '{cap}'; use [a-zA-Z0-9_-]"
            )));
        }
    }
    Ok(())
}

fn load_collection(spec: &str, cfg: &AwxConfig) -> Result<WpCollection> {
    if spec.starts_with("http://") || spec.starts_with("https://") {
        let out = Command::new("curl")
            .args(["-fsSL", spec])
            .output()
            .map_err(|e| AwxError::ExternalCommandFailed {
                cmd: format!("curl {spec}"),
                detail: e.to_string(),
            })?;
        if !out.status.success() {
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("curl {spec}"),
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        return Ok(toml::from_str(&raw)?);
    }

    let as_path = Path::new(spec);
    if (spec.contains('/') || spec.ends_with(".toml")) && as_path.exists() {
        let raw = fs::read_to_string(as_path)?;
        return Ok(toml::from_str(&raw)?);
    }

    let file_path = PathBuf::from(format!("{COLLECTIONS_DIR}/{spec}.toml"));
    if file_path.exists() {
        let raw = fs::read_to_string(&file_path)?;
        return Ok(toml::from_str(&raw)?);
    }

    if let Some(col) = cfg.wordpress.collections.get(spec) {
        return Ok(col.clone());
    }

    if spec == "default" {
        return Ok(toml::from_str(BUILTIN_DEFAULT_COLLECTION)?);
    }

    Err(AwxError::NotFound(format!(
        "Collection '{spec}' not found in {COLLECTIONS_DIR}/ or [wordpress.collections] in {CONFIG_PATH}"
    )))
}

fn collection_list(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let mut all: std::collections::BTreeMap<String, (String, WpCollection)> =
        std::collections::BTreeMap::new();

    if let Ok(col) = toml::from_str::<WpCollection>(BUILTIN_DEFAULT_COLLECTION) {
        all.insert("default".to_string(), ("built-in".to_string(), col));
    }

    for (k, v) in &cfg.wordpress.collections {
        all.insert(k.clone(), ("config.toml".to_string(), v.clone()));
    }

    let dir = Path::new(COLLECTIONS_DIR);
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if let Ok(raw) = fs::read_to_string(&path) {
                        if let Ok(col) = toml::from_str::<WpCollection>(&raw) {
                            all.insert(stem.to_string(), (path.display().to_string(), col));
                        }
                    }
                }
            }
        }
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "default_collection": cfg.wordpress.default_collection,
            "collections": all
        }));
    } else if all.is_empty() {
        out.info("No WordPress collections configured.");
    } else {
        for (name, (source, col)) in &all {
            let def = if cfg.wordpress.default_collection == *name {
                " [default]"
            } else {
                ""
            };
            out.info(format!(
                "{}{} ({}): plugins={}, inactive={}, themes={}, activate_theme={}, imports={}, admin_caps={}",
                name,
                def,
                source,
                col.plugins.len(),
                col.inactive_plugins.len(),
                col.themes.len(),
                col.activate_theme.as_deref().unwrap_or("-"),
                col.imports.len(),
                col.admin_caps.len()
            ));
        }
    }
    Ok(())
}

fn collection_show(name: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let col = resolve_collection(name, &cfg)?;
    if global.json {
        out.print_json_ok(&col);
    } else {
        let toml_str = toml::to_string_pretty(&col)
            .map_err(|e| AwxError::Runtime(format!("Serialize collection: {e}")))?;
        print!("{toml_str}");
    }
    Ok(())
}

fn collection_add(
    args: CollectionAddArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    validate_collection_name(&args.name)?;
    if !global.dry_run {
        require_root()?;
    }
    let mut cfg = AwxConfig::load_default_path()?;

    let col = if let Some(ref from_spec) = args.from {
        resolve_collection(from_spec, &cfg)?
    } else {
        WpCollection {
            description: args.description.unwrap_or_default(),
            remove_default_plugins: args.remove_default_plugins,
            wp_config: Default::default(),
            plugins: args.plugins,
            inactive_plugins: args.inactive_plugins,
            themes: args.themes,
            activate_theme: args.activate_theme,
            imports: args.imports,
            admin_caps: args.admin_caps,
        }
    };
    validate_collection(&col)?;

    let dest = PathBuf::from(format!("{COLLECTIONS_DIR}/{}.toml", args.name));
    let content = toml::to_string_pretty(&col)
        .map_err(|e| AwxError::Runtime(format!("Serialize collection: {e}")))?;

    if global.dry_run {
        let mut steps = vec![crate::util::output::PlanStep::Write {
            path: dest.display().to_string(),
            diff: Some(content),
        }];
        if args.set_default {
            steps.push(crate::util::output::PlanStep::Write {
                path: CONFIG_PATH.to_string(),
                diff: Some(format!("default_collection = \"{}\"", args.name)),
            });
        }
        out.print_dry_run(&steps);
        return Ok(());
    }

    atomic_write_file(&dest, content.as_bytes(), 0o644)?;
    if args.set_default {
        cfg.wordpress.default_collection = args.name.clone();
        cfg.save_to(Path::new(CONFIG_PATH))?;
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "saved": dest.display().to_string(),
            "name": args.name,
            "default": args.set_default,
            "collection": col
        }));
    } else {
        out.info(format!(
            "Saved collection '{}' to {}{}.",
            args.name,
            dest.display(),
            if args.set_default {
                " (set as default)"
            } else {
                ""
            }
        ));
    }
    Ok(())
}

fn collection_remove(name: &str, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    validate_collection_name(name)?;
    if !global.dry_run {
        require_root()?;
    }
    let path = PathBuf::from(format!("{COLLECTIONS_DIR}/{name}.toml"));
    if !path.exists() {
        return Err(AwxError::NotFound(format!(
            "Collection file {} not found",
            path.display()
        )));
    }
    if global.dry_run {
        out.print_dry_run(&[crate::util::output::PlanStep::Remove {
            path: path.display().to_string(),
        }]);
        return Ok(());
    }
    fs::remove_file(&path)?;
    let mut cfg = AwxConfig::load_default_path()?;
    if cfg.wordpress.default_collection == name {
        cfg.wordpress.default_collection.clear();
        cfg.save_to(Path::new(CONFIG_PATH))?;
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({ "removed": name }));
    } else {
        out.info(format!("Removed collection '{name}'."));
    }
    Ok(())
}

fn collection_apply(
    name: &str,
    domain: Option<String>,
    all_sites: bool,
    opts: &CollectionApplyOpts,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if !all_sites && domain.is_none() {
        return Err(AwxError::InvalidArgs(
            "Specify a <domain> or pass --all-sites".to_string(),
        ));
    }
    if !global.dry_run {
        require_root()?;
    }
    let cfg = AwxConfig::load_default_path()?;
    let col = resolve_collection(name, &cfg)?;
    let db = StateDb::open_default()?;

    let targets: Vec<SiteRecord> = if all_sites {
        db.list_sites()?
            .into_iter()
            .filter(|s| matches!(s.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain"))
            .collect()
    } else {
        let d = domain.as_deref().unwrap_or("");
        let site = db.get_site_required(d)?;
        if !matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain") {
            return Err(AwxError::InvalidArgs(format!(
                "Site '{d}' is type '{}', not WordPress",
                site.site_type
            )));
        }
        vec![site]
    };

    if global.dry_run {
        let steps: Vec<_> = targets
            .iter()
            .flat_map(|s| {
                let mut steps = vec![crate::util::output::PlanStep::Run {
                    command: format!("apply collection '{name}' to {}", s.domain),
                }];
                steps.extend(collection_extra_steps(&col, &s.domain, opts.run_imports));
                steps
            })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut applied = Vec::new();
    for site in &targets {
        apply_collection_to_site(site, &cfg, &col, opts, out)?;
        applied.push(site.domain.clone());
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({
            "collection": name,
            "applied_sites": applied,
            "with_imports": opts.run_imports
        }));
    } else {
        out.info(format!(
            "Applied collection '{name}' to {} site(s).",
            applied.len()
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct CollectionApplyOpts<'a> {
    /// Run the collection's XML `imports` (always on create, opt-in on existing sites)
    pub run_imports: bool,
    /// Administrator login that receives `admin_caps`; inferred when `None`
    pub admin_user: Option<&'a str>,
}

/// Dry-run steps for a collection's `admin_caps` and `imports`.
fn collection_extra_steps(
    col: &WpCollection,
    domain: &str,
    run_imports: bool,
) -> Vec<crate::util::output::PlanStep> {
    let mut steps = Vec::new();
    if !col.admin_caps.is_empty() {
        steps.push(crate::util::output::PlanStep::Run {
            command: format!(
                "grant admin capabilities on {domain}: {}",
                col.admin_caps.join(", ")
            ),
        });
    }
    if run_imports {
        for src in &col.imports {
            steps.push(crate::util::output::PlanStep::Run {
                command: format!("import {src} into {domain} and flush its Redis database"),
            });
        }
    }
    steps
}

pub fn apply_collection_to_site(
    site: &SiteRecord,
    cfg: &AwxConfig,
    col: &WpCollection,
    opts: &CollectionApplyOpts,
    out: &mut OutputContext,
) -> Result<()> {
    crate::security::baseline::accept_changes_of(site, || {
        harden::with_code_unlocked(site, || install_collection(site, cfg, col, opts, out))
    })?;
    // The collection may name the server-wide Redis socket
    harden::apply(site, cfg)
}

fn install_collection(
    site: &SiteRecord,
    cfg: &AwxConfig,
    col: &WpCollection,
    opts: &CollectionApplyOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let user = site.linux_user.as_deref().unwrap_or("www-data");
    let site_base = format!("/var/www/{}", site.domain);
    let tmp_dir = format!("{site_base}/tmp");
    let wp_tmp_dir = format!("{tmp_dir}/wp");
    let cache_dir = format!("{tmp_dir}/wp-cli");
    if site.pool_mode == "isolated" && Path::new(&site_base).exists() {
        ensure_site_tmp_permissions(Path::new(&site_base), user)?;
    }
    let env = [
        ("HOME", tmp_dir.as_str()),
        ("WP_CLI_CACHE_DIR", cache_dir.as_str()),
        ("TMPDIR", wp_tmp_dir.as_str()),
    ];
    let path_flag = format!("--path={}", site.webroot);

    if site.pool_mode == "isolated" && Path::new(&site.webroot).join("wp-config.php").exists() {
        let _ =
            ensure_wp_config_constant(user, &env, &path_flag, "WP_TEMP_DIR", &wp_tmp_dir, false);
    }

    if col.remove_default_plugins {
        let _ = run_as_user(
            user,
            &env,
            "wp",
            &[
                "plugin",
                "delete",
                "hello",
                "akismet",
                &path_flag,
                "--skip-plugins",
                "--skip-themes",
            ],
        );
    }

    apply_wp_config_constants(site, cfg, Some(col), user, &env, &path_flag)?;

    let mut errors: Vec<String> = Vec::new();

    for plugin in &col.plugins {
        let p = plugin.trim();
        if p.is_empty() {
            continue;
        }
        if let Err(e) = install_wp_item(site, user, &env, "plugin", p, true) {
            out.warn(format!("Failed plugin '{p}' on {}: {e}", site.domain));
            errors.push(format!("plugin:{p}"));
        }
    }

    for plugin in &col.inactive_plugins {
        let p = plugin.trim();
        if p.is_empty() {
            continue;
        }
        if let Err(e) = install_wp_item(site, user, &env, "plugin", p, false) {
            out.warn(format!(
                "Failed inactive plugin '{p}' on {}: {e}",
                site.domain
            ));
            errors.push(format!("inactive_plugin:{p}"));
        }
    }

    for theme in &col.themes {
        let t = theme.trim();
        if t.is_empty() {
            continue;
        }
        if let Err(e) = install_wp_item(site, user, &env, "theme", t, false) {
            out.warn(format!("Failed theme '{t}' on {}: {e}", site.domain));
            errors.push(format!("theme:{t}"));
        }
    }

    if let Some(ref theme) = col.activate_theme {
        let t = theme.trim();
        if !t.is_empty() {
            let res = if is_local_installed_theme(&site.webroot, t) {
                run_as_user(user, &env, "wp", &["theme", "activate", t, &path_flag]).map(|_| ())
            } else {
                install_wp_item(site, user, &env, "theme", t, true)
            };
            if let Err(e) = res {
                out.warn(format!(
                    "Failed activate_theme '{t}' on {}: {e}",
                    site.domain
                ));
                errors.push(format!("activate_theme:{t}"));
            }
        }
    }

    if !col.admin_caps.is_empty() {
        let res = grant_admin_caps(
            &col.admin_caps,
            opts.admin_user,
            &cfg.wordpress.default_user,
            user,
            &env,
            &path_flag,
        );
        if let Err(e) = res {
            out.warn(format!("Failed admin_caps on {}: {e}", site.domain));
            errors.push("admin_caps".to_string());
        }
    }

    // Imports run last (plugins/themes register the post types they need) and one process
    // per file, so an earlier file can register post types used by a later one.
    if opts.run_imports {
        if !col.imports.is_empty() && !Path::new(&wp_tmp_dir).is_dir() {
            ensure_site_tmp_permissions(Path::new(&site_base), user)?;
        }
        let total = col.imports.len();
        for (i, src) in col.imports.iter().enumerate() {
            out.info(format!(
                "Importing {src} into {} ({}/{total})...",
                site.domain,
                i + 1
            ));
            match import_wxr(src, i, &wp_tmp_dir, user, &env, &path_flag) {
                Ok(failures) => {
                    if let Some(msg) = failures.describe() {
                        out.warn(format!("Import '{src}' on {}: {msg}", site.domain));
                    }
                }
                Err(e) => {
                    out.warn(format!("Failed import '{src}' on {}: {e}", site.domain));
                    errors.push(format!("import:{src}"));
                }
            }
            flush_site_object_cache(site, user, &env, &path_flag);
        }
    } else if !col.imports.is_empty() {
        out.info(format!(
            "Skipped {} XML import(s) on {}; pass --with-imports to run them.",
            col.imports.len(),
            site.domain
        ));
    }

    let _ = run_as_user(user, &env, "wp", &["rewrite", "flush", &path_flag]);
    enforce_webroot_permissions(Path::new(&site.webroot), user)?;

    if !errors.is_empty() {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("apply collection on {}", site.domain),
            detail: format!("Failed items: {}", errors.join(", ")),
        });
    }
    Ok(())
}

/// Items the WordPress Importer dropped. It only prints these and still exits 0.
#[derive(Debug, Default, PartialEq, Eq)]
struct ImportFailures {
    invalid_post_types: std::collections::BTreeMap<String, usize>,
    other: usize,
}

impl ImportFailures {
    fn parse(stdout: &str) -> Self {
        let mut failures = Self::default();
        for line in stdout.split('\n').flat_map(|l| l.split("<br />")) {
            if !line.contains("Failed to import ") {
                continue;
            }
            match line.rsplit_once("Invalid post type ") {
                Some((_, post_type)) => {
                    *failures
                        .invalid_post_types
                        .entry(post_type.trim().to_string())
                        .or_default() += 1;
                }
                None => failures.other += 1,
            }
        }
        failures
    }

    fn describe(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.invalid_post_types.is_empty() {
            let types: Vec<String> = self
                .invalid_post_types
                .iter()
                .map(|(t, n)| format!("{t} ({n})"))
                .collect();
            parts.push(format!(
                "items skipped because their post type is not registered: {} \
                 (check plugins and the order of `imports`)",
                types.join(", ")
            ));
        }
        if self.other > 0 {
            parts.push(format!("{} other item(s) failed to import", self.other));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// Import one WXR file with `wp import` as the site's own user.
fn import_wxr(
    src: &str,
    index: usize,
    wp_tmp_dir: &str,
    user: &str,
    env: &[(&str, &str)],
    path_flag: &str,
) -> Result<ImportFailures> {
    let is_url = src.starts_with("https://");
    let file = if is_url {
        format!("{wp_tmp_dir}/import-{}-{index}.xml", std::process::id())
    } else {
        src.to_string()
    };

    let result = (|| {
        if is_url {
            let args = [
                "-fsSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--retry",
                "2",
                "--connect-timeout",
                "20",
                "-o",
                file.as_str(),
                src,
            ];
            retry_on_transient(|| run_as_user(user, env, "curl", &args).map(|_| ()))?;
        } else if run_as_user(user, env, "test", &["-r", src]).is_err() {
            return Err(AwxError::NotFound(format!(
                "'{src}' does not exist or is not readable by site user '{user}'"
            )));
        }
        run_as_user(
            user,
            env,
            "wp",
            &["import", &file, "--authors=skip", path_flag],
        )
    })();
    if is_url {
        let _ = run_as_user(user, env, "rm", &["-f", &file]);
    }

    let stdout = String::from_utf8_lossy(&result?.stdout).into_owned();
    // The importer can abort on a malformed file with exit code 0; only this line means it finished.
    if !stdout.contains("Success: Finished importing") {
        return Err(AwxError::ExternalCommandFailed {
            cmd: format!("wp import {src}"),
            detail:
                "Importer stopped before finishing; is this a valid WordPress export (WXR) file?"
                    .to_string(),
        });
    }
    Ok(ImportFailures::parse(&stdout))
}

fn render_wp_cli_secret_yaml(subcommand: &str, key: &str, value: &str) -> Result<String> {
    let quoted = serde_json::to_string(value)
        .map_err(|e| AwxError::Runtime(format!("Failed encoding WP-CLI secret: {e}")))?;
    Ok(format!("{subcommand}:\n  {key}: {quoted}\n"))
}

fn run_wp_with_secret_config(
    user: &str,
    env: &[(&str, &str)],
    tmp_dir: &Path,
    subcommand: &str,
    key: &str,
    secret: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    let cfg_path = tmp_dir.join(format!(".awx-wp-secret-{}.yml", random_password(12)));
    let yaml = render_wp_cli_secret_yaml(subcommand, key, secret)?;
    atomic_write_file(&cfg_path, yaml.as_bytes(), 0o600)?;
    if user != "root" {
        let _ = Command::new("chown")
            .args([&format!("{user}:{user}")])
            .arg(&cfg_path)
            .status();
    }
    let cfg_str = cfg_path.to_string_lossy().to_string();
    let mut full_env = env.to_vec();
    full_env.push(("WP_CLI_CONFIG_PATH", &cfg_str));
    let res = run_as_user(user, &full_env, "wp", args);
    let _ = fs::remove_file(&cfg_path);
    res
}

fn install_and_enable_redis_cache(
    db: &StateDb,
    site: &mut SiteRecord,
    user: &str,
    env: &[(&str, &str)],
) -> Result<()> {
    let path_flag = format!("--path={}", site.webroot);
    retry_on_transient(|| {
        run_as_user(
            user,
            env,
            "wp",
            &["plugin", "install", "redis-cache", "--activate", &path_flag],
        )
    })?;
    run_as_user(user, env, "wp", &["redis", "enable", &path_flag])?;
    site.object_cache = true;
    db.update_site(site)?;
    Ok(())
}

fn flush_site_object_cache(site: &SiteRecord, user: &str, env: &[(&str, &str)], path_flag: &str) {
    flush_redis_db(site);
    let _ = run_as_user(user, env, "wp", &["cache", "flush", path_flag]);
}

/// Pick the administrator that receives `admin_caps`: the requested login, else the only
/// administrator, else `[wordpress].default_user`. Never guesses between several.
fn select_admin_user(
    admins: &serde_json::Value,
    requested: Option<&str>,
    default_user: &str,
) -> Result<String> {
    let admins: Vec<(String, &str)> = admins
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| {
                    let id = match &row["ID"] {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Number(n) => n.to_string(),
                        _ => return None,
                    };
                    Some((id, row["user_login"].as_str()?))
                })
                .collect()
        })
        .unwrap_or_default();
    let find = |login: &str| {
        admins
            .iter()
            .find(|(_, l)| l.eq_ignore_ascii_case(login))
            .map(|(id, _)| id.clone())
    };

    if let Some(login) = requested {
        return find(login)
            .ok_or_else(|| AwxError::NotFound(format!("'{login}' is not an administrator")));
    }
    if let [(id, _)] = admins.as_slice() {
        return Ok(id.clone());
    }
    find(default_user.trim()).ok_or_else(|| {
        let logins: Vec<&str> = admins.iter().map(|(_, l)| *l).collect();
        AwxError::InvalidArgs(if logins.is_empty() {
            "No administrator found".to_string()
        } else {
            format!(
                "Several administrators ({}); choose one with --user=<login>",
                logins.join(", ")
            )
        })
    })
}

fn grant_admin_caps(
    caps: &[String],
    requested: Option<&str>,
    default_user: &str,
    user: &str,
    env: &[(&str, &str)],
    path_flag: &str,
) -> Result<()> {
    let listed = run_as_user(
        user,
        env,
        "wp",
        &[
            "user",
            "list",
            "--role=administrator",
            "--fields=ID,user_login",
            "--format=json",
            path_flag,
            "--skip-plugins",
            "--skip-themes",
        ],
    )?;
    let admins: serde_json::Value = serde_json::from_slice(&listed.stdout)
        .map_err(|e| AwxError::Runtime(format!("Parse `wp user list` output: {e}")))?;
    let id = select_admin_user(&admins, requested, default_user)?;
    for cap in caps {
        run_as_user(
            user,
            env,
            "wp",
            &[
                "user",
                "add-cap",
                &id,
                cap,
                path_flag,
                "--skip-plugins",
                "--skip-themes",
            ],
        )?;
    }
    Ok(())
}

fn render_wp_config_entries(
    domain: &str,
    redis_db: Option<i64>,
    cfg: &AwxConfig,
    col: Option<&WpCollection>,
    https: bool,
) -> Vec<(String, String, bool)> {
    let mut merged: std::collections::BTreeMap<String, &toml::Value> =
        std::collections::BTreeMap::new();
    for (k, v) in &cfg.wordpress.wp_config {
        merged.insert(k.clone(), v);
    }
    if let Some(c) = col {
        for (k, v) in &c.wp_config {
            merged.insert(k.clone(), v);
        }
    }

    let scheme = if https { "https" } else { "http" };
    let site_url = format!("{scheme}://{domain}");
    let dynamic_site_url = format!(
        "((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? '{domain}')"
    );
    let rdb = redis_db.unwrap_or(1).to_string();

    let mut out = Vec::new();
    for (raw_name, val) in merged {
        let name = raw_name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let expand_placeholders = |input: &str| -> String {
            input
                .replace("{dynamic_site_url}", &dynamic_site_url)
                .replace("{site_url}", &site_url)
                .replace("{domain}", domain)
                .replace("{scheme}", scheme)
                .replace("{redis_db}", &rdb)
        };
        match val {
            toml::Value::Boolean(b) => out.push((name, b.to_string(), true)),
            toml::Value::Integer(n) => out.push((name, n.to_string(), true)),
            toml::Value::Float(f) => out.push((name, f.to_string(), true)),
            toml::Value::String(s) => {
                let trimmed = s.trim();
                let is_raw = trimmed == "{redis_db}" || trimmed.contains("{dynamic_site_url}");
                out.push((name, expand_placeholders(s), is_raw));
            }
            toml::Value::Table(tbl) => {
                if let Some(toml::Value::String(raw_expr)) = tbl.get("raw") {
                    out.push((name, expand_placeholders(raw_expr), true));
                }
            }
            _ => {}
        }
    }
    out
}

fn apply_wp_config_constants(
    site: &SiteRecord,
    cfg: &AwxConfig,
    col: Option<&WpCollection>,
    user: &str,
    env: &[(&str, &str)],
    path_flag: &str,
) -> Result<()> {
    let has_configured =
        !cfg.wordpress.wp_config.is_empty() || col.is_some_and(|c| !c.wp_config.is_empty());
    if !has_configured {
        return Ok(());
    }

    let https = if site.ssl_enabled {
        true
    } else {
        run_as_user(
            user,
            env,
            "wp",
            &[
                "option",
                "get",
                "siteurl",
                path_flag,
                "--skip-plugins",
                "--skip-themes",
            ],
        )
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .starts_with("https://")
        })
        .unwrap_or(false)
    };

    for (name, value, raw) in render_wp_config_entries(&site.domain, site.redis_db, cfg, col, https)
    {
        ensure_wp_config_constant(user, env, path_flag, &name, &value, raw)?;
    }
    Ok(())
}

fn is_local_installed_theme(webroot: &str, theme_spec: &str) -> bool {
    let t = theme_spec.trim();
    if t.is_empty()
        || parse_github_release_spec(t).is_some()
        || t.starts_with("http://")
        || t.starts_with("https://")
        || t.ends_with(".zip")
        || t.contains('/')
    {
        return false;
    }
    Path::new(webroot)
        .join("wp-content")
        .join("themes")
        .join(t)
        .exists()
}

pub(crate) fn ensure_wp_config_constant(
    user: &str,
    env: &[(&str, &str)],
    path_flag: &str,
    name: &str,
    value: &str,
    raw: bool,
) -> Result<()> {
    if run_as_user(
        user,
        env,
        "wp",
        &[
            "config",
            "has",
            name,
            path_flag,
            "--skip-plugins",
            "--skip-themes",
        ],
    )
    .is_ok()
    {
        return Ok(());
    }

    let mut args = vec![
        "config",
        "set",
        name,
        value,
        "--type=constant",
        path_flag,
        "--skip-plugins",
        "--skip-themes",
    ];
    if raw {
        args.push("--raw");
    }
    run_as_user(user, env, "wp", &args)?;
    Ok(())
}

fn update_wp_site_urls(domain: &str, webroot: &str, user: &str, https: bool) {
    let scheme = if https { "https" } else { "http" };
    let url = format!("{scheme}://{domain}");
    let tmp_dir = format!("/var/www/{domain}/tmp");
    let cache_dir = format!("{tmp_dir}/wp-cli");
    let env = [
        ("HOME", tmp_dir.as_str()),
        ("WP_CLI_CACHE_DIR", cache_dir.as_str()),
    ];
    let path_flag = format!("--path={webroot}");
    let _ = run_as_user(
        user,
        &env,
        "wp",
        &[
            "option",
            "update",
            "home",
            &url,
            &path_flag,
            "--skip-plugins",
            "--skip-themes",
        ],
    );
    let _ = run_as_user(
        user,
        &env,
        "wp",
        &[
            "option",
            "update",
            "siteurl",
            &url,
            &path_flag,
            "--skip-plugins",
            "--skip-themes",
        ],
    );
    let wp_cfg_raw =
        fs::read_to_string(Path::new(webroot).join("wp-config.php")).unwrap_or_default();
    for const_name in ["SITE_URL", "HOME_URL"] {
        let is_dynamic = wp_cfg_raw
            .lines()
            .any(|line| line.contains(const_name) && line.contains("$_SERVER"));
        if !is_dynamic
            && run_as_user(
                user,
                &env,
                "wp",
                &[
                    "config",
                    "has",
                    const_name,
                    &path_flag,
                    "--skip-plugins",
                    "--skip-themes",
                ],
            )
            .is_ok()
        {
            let _ = run_as_user(
                user,
                &env,
                "wp",
                &[
                    "config",
                    "set",
                    const_name,
                    &url,
                    "--type=constant",
                    &path_flag,
                    "--skip-plugins",
                    "--skip-themes",
                ],
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GitHubReleaseSpec {
    owner: String,
    repo: String,
    tag: Option<String>,
}

/// Parse GitHub release/repo specs such as:
/// - `https://github.com/WPoets/awesome-xp/releases/latest`
/// - `https://github.com/WPoets/awesome-xp/releases/tag/1.2.3`
/// - `https://github.com/WPoets/awesome-xp`
/// - `github:WPoets/awesome-xp` or `github:WPoets/awesome-xp@1.2.3`
fn parse_github_release_spec(spec: &str) -> Option<GitHubReleaseSpec> {
    let s = spec.trim().trim_end_matches('/');
    if let Some(rest) = s.strip_prefix("github:") {
        let (repo_part, tag) = match rest.split_once('@') {
            Some((r, t)) => (r, Some(t.to_string())),
            None => (rest, None),
        };
        let (owner, repo) = repo_part.split_once('/')?;
        let repo = repo.trim_end_matches(".git");
        if owner.is_empty() || repo.is_empty() || repo.contains('/') {
            return None;
        }
        return Some(GitHubReleaseSpec {
            owner: owner.to_string(),
            repo: repo.to_string(),
            tag: tag.filter(|t| !t.is_empty()),
        });
    }

    let after_host = s
        .strip_prefix("https://github.com/")
        .or_else(|| s.strip_prefix("http://github.com/"))?;
    let parts: Vec<&str> = after_host.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let owner = parts[0];
    let repo = parts[1].trim_end_matches(".git");
    if owner.is_empty() || repo.is_empty() {
        return None;
    }

    if parts.len() == 2 {
        return Some(GitHubReleaseSpec {
            owner: owner.to_string(),
            repo: repo.to_string(),
            tag: None,
        });
    }
    if parts.len() == 4 && parts[2] == "releases" && parts[3] == "latest" {
        return Some(GitHubReleaseSpec {
            owner: owner.to_string(),
            repo: repo.to_string(),
            tag: None,
        });
    }
    if parts.len() == 5 && parts[2] == "releases" && parts[3] == "tag" {
        return Some(GitHubReleaseSpec {
            owner: owner.to_string(),
            repo: repo.to_string(),
            tag: Some(parts[4].to_string()),
        });
    }
    None
}

fn select_release_zip_asset(release: &serde_json::Value, repo: &str) -> Option<String> {
    let assets = release["assets"].as_array()?;
    let exact = format!("{repo}.zip").to_ascii_lowercase();
    let prefix = format!("{repo}-").to_ascii_lowercase();

    for a in assets {
        if let Some(name) = a["name"].as_str() {
            if name.to_ascii_lowercase() == exact {
                return a["browser_download_url"].as_str().map(|s| s.to_string());
            }
        }
    }
    for a in assets {
        if let Some(name) = a["name"].as_str() {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with(&prefix) && lower.ends_with(".zip") {
                return a["browser_download_url"].as_str().map(|s| s.to_string());
            }
        }
    }
    for a in assets {
        if let Some(name) = a["name"].as_str() {
            if name.to_ascii_lowercase().ends_with(".zip") {
                return a["browser_download_url"].as_str().map(|s| s.to_string());
            }
        }
    }
    None
}

fn normalize_wp_org_spec(kind: &str, spec: &str) -> String {
    let prefixes: &[&str] = match kind {
        "plugin" => &[
            "https://wordpress.org/plugins/",
            "http://wordpress.org/plugins/",
        ],
        "theme" => &[
            "https://wordpress.org/themes/",
            "http://wordpress.org/themes/",
        ],
        _ => return spec.to_string(),
    };
    for prefix in prefixes {
        if let Some(rest) = spec.strip_prefix(prefix) {
            let slug = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
            if !slug.is_empty() {
                return slug.to_string();
            }
        }
    }
    spec.to_string()
}

fn is_transient_network_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    [
        "resolving timed out",
        "operation timed out",
        "connection timed out",
        "timed out",
        "could not resolve host",
        "temporary failure in name resolution",
        "connection reset",
        "connection refused",
        "unexpected eof",
        "http 429",
        "http 502",
        "http 503",
        "http 504",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn retry_on_transient<T, F>(mut op: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    const MAX_ATTEMPTS: usize = 3;
    let mut attempt = 0;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                attempt += 1;
                if attempt >= MAX_ATTEMPTS || !is_transient_network_error(&err.to_string()) {
                    return Err(err);
                }
                std::thread::sleep(std::time::Duration::from_secs((attempt as u64) * 2));
            }
        }
    }
}

fn install_wp_item(
    site: &SiteRecord,
    user: &str,
    env: &[(&str, &str)],
    kind: &str,
    spec: &str,
    activate: bool,
) -> Result<()> {
    let normalized = normalize_wp_org_spec(kind, spec);
    let spec = normalized.as_str();
    let path_flag = format!("--path={}", site.webroot);

    if let Some(gh) = parse_github_release_spec(spec) {
        let api_url = match &gh.tag {
            Some(tag) => format!(
                "https://api.github.com/repos/{}/{}/releases/tags/{tag}",
                gh.owner, gh.repo
            ),
            None => format!(
                "https://api.github.com/repos/{}/{}/releases/latest",
                gh.owner, gh.repo
            ),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AwxError::Runtime(format!("Async runtime error: {e}")))?;
        let client = reqwest::Client::builder()
            .user_agent(concat!("awxops/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| AwxError::Runtime(format!("HTTP client error: {e}")))?;

        let release: serde_json::Value = retry_on_transient(|| {
            rt.block_on(async {
                let resp = client.get(&api_url).send().await.map_err(|e| {
                    AwxError::ExternalCommandFailed {
                        cmd: format!("GET {api_url}"),
                        detail: e.to_string(),
                    }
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
            })
        })?;

        if let Some(zip_url) = select_release_zip_asset(&release, &gh.repo) {
            let mut args = vec![kind, "install", &zip_url, "--force", &path_flag];
            if activate {
                args.push("--activate");
            }
            retry_on_transient(|| run_as_user(user, env, "wp", &args).map(|_| ()))?;
            return Ok(());
        }

        let tarball_url =
            release["tarball_url"]
                .as_str()
                .ok_or_else(|| AwxError::ExternalCommandFailed {
                    cmd: format!("GET {api_url}"),
                    detail: "Release has neither .zip assets nor tarball_url".to_string(),
                })?;

        let bytes = retry_on_transient(|| {
            rt.block_on(async {
                let resp = client.get(tarball_url).send().await.map_err(|e| {
                    AwxError::ExternalCommandFailed {
                        cmd: format!("GET {tarball_url}"),
                        detail: e.to_string(),
                    }
                })?;
                if !resp.status().is_success() {
                    return Err(AwxError::ExternalCommandFailed {
                        cmd: format!("GET {tarball_url}"),
                        detail: format!("HTTP {}", resp.status()),
                    });
                }
                resp.bytes()
                    .await
                    .map_err(|e| AwxError::ExternalCommandFailed {
                        cmd: format!("read {tarball_url}"),
                        detail: e.to_string(),
                    })
            })
        })?;

        let tmp_base = PathBuf::from(format!("/var/www/{}/tmp/wp", site.domain));
        let stage_dir = tmp_base.join(format!("gh-{}-{}", gh.repo, std::process::id()));
        let tar_file = tmp_base.join(format!("gh-{}-{}.tar.gz", gh.repo, std::process::id()));
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&stage_dir)?;
        fs::write(&tar_file, &bytes)?;

        let tar_status = Command::new("tar")
            .args(["-xzf"])
            .arg(&tar_file)
            .args(["-C"])
            .arg(&stage_dir)
            .status();
        let _ = fs::remove_file(&tar_file);

        if !tar_status.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(AwxError::ExternalCommandFailed {
                cmd: format!("tar -xzf {tarball_url}"),
                detail: "Failed to unpack GitHub tarball".to_string(),
            });
        }

        // GitHub tarballs contain a single top-level `<owner>-<repo>-<sha>` folder; normalize to `<repo>`
        let extracted_root = fs::read_dir(&stage_dir)?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.is_dir())
            .ok_or_else(|| AwxError::Runtime("Empty GitHub release tarball".to_string()))?;

        let wp_subdir = if kind == "theme" { "themes" } else { "plugins" };
        let target_dir = PathBuf::from(&site.webroot)
            .join("wp-content")
            .join(wp_subdir)
            .join(&gh.repo);
        if let Some(parent) = target_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        if target_dir.exists() {
            fs::remove_dir_all(&target_dir)?;
        }
        if fs::rename(&extracted_root, &target_dir).is_err() {
            let cp_ok = Command::new("cp")
                .args(["-a"])
                .arg(&extracted_root)
                .arg(&target_dir)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !cp_ok {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(AwxError::Runtime(format!(
                    "Failed to place {} into {}",
                    gh.repo,
                    target_dir.display()
                )));
            }
        }
        let _ = fs::remove_dir_all(&stage_dir);
        let _ = crate::os::users::chown_recursive(&target_dir, user, user);

        if activate {
            run_as_user(user, env, "wp", &[kind, "activate", &gh.repo, &path_flag])?;
        }
        return Ok(());
    }

    let mut args = vec![kind, "install", spec, &path_flag];
    if activate {
        args.push("--activate");
    }
    retry_on_transient(|| run_as_user(user, env, "wp", &args).map(|_| ()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_fastcgi_purge_queue_path_hashing() {
        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        let domain = "example.com";
        let key = "httpsGETexample.com/hello-world/";
        let hash = hex::encode(Md5::digest(key.as_bytes()));
        let file_path = cache_dir
            .join(&hash[31..32])
            .join(&hash[29..31])
            .join(&hash);
        fs::create_dir_all(file_path.parent().unwrap()).unwrap();
        fs::write(&file_path, format!("KEY: {key}\nHTTP/1.1 200 OK\n")).unwrap();
        assert!(file_path.exists());

        let purged = purge_fastcgi_dir(&cache_dir, Some(domain)).unwrap();
        assert_eq!(purged, 1);
        assert!(!file_path.exists());
    }

    #[test]
    fn test_rewrite_cloned_wp_config() {
        let src = "define('WP_TEMP_DIR', '/var/www/example.com/tmp/wp');\n\
                   define('WP_HOME', 'https://www.example.com');\n\
                   define('WP_SITEURL', \"https://example.com/wp\");\n\
                   define('COOKIE_DOMAIN', 'example.com');\n\
                   define('OTHER', 'https://example.com.au');\n\
                   define('CONNECTIONS', array('redis_db'=>3, 'x'=>array('redis_db'=>30)));\n";
        let out = rewrite_cloned_wp_config(src, "example.com", "staging.example.com", Some((3, 7)));
        assert_eq!(
            out,
            "define('WP_TEMP_DIR', '/var/www/staging.example.com/tmp/wp');\n\
             define('WP_HOME', 'https://staging.example.com');\n\
             define('WP_SITEURL', \"https://staging.example.com/wp\");\n\
             define('COOKIE_DOMAIN', 'staging.example.com');\n\
             define('OTHER', 'https://example.com.au');\n\
             define('CONNECTIONS', array('redis_db'=>7, 'x'=>array('redis_db'=>30)));\n"
        );
    }

    #[test]
    fn test_purge_queue_url_and_symlink_rejection() {
        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        let site_tmp = tmp.path().join("site_tmp");
        fs::create_dir_all(&site_tmp).unwrap();

        let domain = "example.com";
        let key_target = "httpsGETexample.com/post-1/";
        let hash_target = hex::encode(Md5::digest(key_target.as_bytes()));
        let file_target = cache_dir
            .join(&hash_target[31..32])
            .join(&hash_target[29..31])
            .join(&hash_target);
        fs::create_dir_all(file_target.parent().unwrap()).unwrap();
        fs::write(&file_target, format!("KEY: {key_target}\n")).unwrap();

        let key_other = "httpsGETother.com/post-1/";
        let hash_other = hex::encode(Md5::digest(key_other.as_bytes()));
        let file_other = cache_dir
            .join(&hash_other[31..32])
            .join(&hash_other[29..31])
            .join(&hash_other);
        fs::create_dir_all(file_other.parent().unwrap()).unwrap();
        fs::write(&file_other, format!("KEY: {key_other}\n")).unwrap();

        fs::write(
            site_tmp.join("purge.queue"),
            "https://example.com/post-1/?utm_source=test\n",
        )
        .unwrap();
        let purged = process_fastcgi_purge_queue_in(domain, &site_tmp, &cache_dir, None).unwrap();
        assert_eq!(purged, 1);
        assert!(!file_target.exists());
        assert!(file_other.exists());

        let secret = tmp.path().join("secret.txt");
        fs::write(&secret, "ALL\n").unwrap();
        std::os::unix::fs::symlink(&secret, site_tmp.join("purge.queue")).unwrap();
        assert!(process_fastcgi_purge_queue_in(domain, &site_tmp, &cache_dir, None).is_err());
        assert!(file_other.exists());
    }

    #[test]
    fn test_collection_file_save_and_resolve() {
        let tmp = TempDir::new().unwrap();
        let col_path = tmp.path().join("agency.toml");
        let col = WpCollection {
            description: "Agency default".to_string(),
            remove_default_plugins: true,
            wp_config: Default::default(),
            plugins: vec!["wordfence".to_string(), "wp-mail-smtp".to_string()],
            inactive_plugins: vec!["query-monitor".to_string()],
            themes: vec!["kadence".to_string()],
            activate_theme: Some("kadence".to_string()),
            imports: vec!["https://example.com/starter.xml".to_string()],
            admin_caps: vec!["develop_for_awesomeui".to_string()],
        };
        let encoded = toml::to_string_pretty(&col).unwrap();
        fs::write(&col_path, encoded).unwrap();

        let cfg = AwxConfig::default();
        let loaded = resolve_collection(&col_path.display().to_string(), &cfg).unwrap();
        assert_eq!(loaded.plugins, vec!["wordfence", "wp-mail-smtp"]);
        assert_eq!(loaded.activate_theme.as_deref(), Some("kadence"));
        assert!(loaded.remove_default_plugins);
        assert_eq!(loaded.imports, vec!["https://example.com/starter.xml"]);
        assert_eq!(loaded.admin_caps, vec!["develop_for_awesomeui"]);
    }

    #[test]
    fn test_collection_rejects_unsafe_imports_and_caps() {
        let with = |imports: &[&str], caps: &[&str]| WpCollection {
            imports: imports.iter().map(|s| s.to_string()).collect(),
            admin_caps: caps.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        assert!(validate_collection(&with(
            &["https://example.com/a.xml", "/srv/seed/b.xml"],
            &["develop_for_awesomeui", "edit-things"]
        ))
        .is_ok());
        for bad in ["http://example.com/a.xml", "a.xml", "--skip=x", ""] {
            assert!(validate_collection(&with(&[bad], &[])).is_err(), "{bad}");
        }
        for bad in ["", "--force", "a b", "x;id"] {
            assert!(validate_collection(&with(&[], &[bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_import_failures_parsing() {
        let clean = "Starting the import process...\n-- Imported post as post_id #5\n\
                     Success: Finished importing from 'a.xml' file.\n";
        assert_eq!(ImportFailures::parse(clean).describe(), None);

        let partial = "Failed to import &#8220;Nav&#8221;: Invalid post type m_skin<br />\
                       Failed to import &#8220;Form&#8221;: Invalid post type m_skin<br />\n\
                       Failed to import &#8220;Core&#8221;: Invalid post type c_skin<br />\n\
                       Failed to import Media &#8220;logo&#8221;<br />\n\
                       Success: Finished importing from 'a.xml' file.\n";
        let failures = ImportFailures::parse(partial);
        assert_eq!(failures.invalid_post_types["m_skin"], 2);
        assert_eq!(failures.invalid_post_types["c_skin"], 1);
        assert_eq!(failures.other, 1);
        let msg = failures.describe().unwrap();
        assert!(msg.contains("c_skin (1), m_skin (2)"));
        assert!(msg.contains("1 other item(s)"));
    }

    #[test]
    fn test_select_admin_user() {
        let one = serde_json::json!([{ "ID": 1, "user_login": "ops" }]);
        let two = serde_json::json!([
            { "ID": 1, "user_login": "ops" },
            { "ID": "7", "user_login": "client" }
        ]);
        assert_eq!(select_admin_user(&one, None, "").unwrap(), "1");
        assert_eq!(select_admin_user(&two, Some("client"), "ops").unwrap(), "7");
        assert_eq!(select_admin_user(&two, None, "ops").unwrap(), "1");
        // Never guess between administrators, and never fall back from an explicit login
        let err = select_admin_user(&two, None, "").unwrap_err().to_string();
        assert!(err.contains("ops, client") && err.contains("--user"));
        assert!(select_admin_user(&two, Some("editor"), "ops").is_err());
        assert!(select_admin_user(&serde_json::json!([]), None, "ops").is_err());
    }

    #[test]
    fn test_github_release_spec_parsing_and_asset_selection() {
        assert_eq!(
            parse_github_release_spec("https://github.com/WPoets/awesome-xp/releases/latest"),
            Some(GitHubReleaseSpec {
                owner: "WPoets".to_string(),
                repo: "awesome-xp".to_string(),
                tag: None,
            })
        );
        assert_eq!(
            parse_github_release_spec("https://github.com/WPoets/awesome-xp/releases/tag/1.2.3"),
            Some(GitHubReleaseSpec {
                owner: "WPoets".to_string(),
                repo: "awesome-xp".to_string(),
                tag: Some("1.2.3".to_string()),
            })
        );
        assert_eq!(
            parse_github_release_spec("github:WPoets/awesome-xp@1.2.3"),
            Some(GitHubReleaseSpec {
                owner: "WPoets".to_string(),
                repo: "awesome-xp".to_string(),
                tag: Some("1.2.3".to_string()),
            })
        );
        assert_eq!(
            parse_github_release_spec(
                "https://github.com/WPoets/awesome-xp/releases/latest/download/awesome-xp.zip"
            ),
            None
        );

        let release_json = serde_json::json!({
            "assets": [
                { "name": "source.zip", "browser_download_url": "https://example.com/source.zip" },
                { "name": "awesome-xp.zip", "browser_download_url": "https://example.com/awesome-xp.zip" }
            ]
        });
        assert_eq!(
            select_release_zip_asset(&release_json, "awesome-xp").as_deref(),
            Some("https://example.com/awesome-xp.zip")
        );
    }

    #[test]
    fn test_builtin_default_collection_and_wp_org_normalization() {
        let cfg = AwxConfig::default();
        let col = resolve_collection("default", &cfg).unwrap();
        assert!(col.remove_default_plugins);
        assert_eq!(col.plugins.len(), 9);
        assert_eq!(
            col.plugins[0],
            "https://github.com/WPoets/awesome-xp/releases/latest"
        );
        assert!(col.plugins.contains(&"wordpress-seo".to_string()));
        assert!(col.plugins.contains(&"two-factor".to_string()));
        assert_eq!(col.activate_theme.as_deref(), Some("monomyth-fse"));
        assert!(col.plugins.contains(&"wordpress-importer".to_string()));
        // core.xml registers the post types used by the other files
        let files: Vec<&str> = col
            .imports
            .iter()
            .filter_map(|u| u.rsplit('/').next())
            .collect();
        assert_eq!(files, ["core.xml", "awxcss.xml", "awxjs.xml"]);
        assert_eq!(col.admin_caps, ["develop_for_awesomeui"]);

        assert_eq!(
            normalize_wp_org_spec("plugin", "https://wordpress.org/plugins/wordpress-seo/"),
            "wordpress-seo"
        );
        assert_eq!(
            normalize_wp_org_spec("theme", "https://wordpress.org/themes/twentytwentyfive/"),
            "twentytwentyfive"
        );
        assert_eq!(
            normalize_wp_org_spec("plugin", "https://example.com/my-plugin.zip"),
            "https://example.com/my-plugin.zip"
        );
        assert_eq!(
            col.wp_config.get("SITE_URL").and_then(|v| v.as_str()),
            Some("{dynamic_site_url}")
        );
        assert_eq!(
            col.wp_config.get("REDIS_PORT").and_then(|v| v.as_integer()),
            Some(0)
        );
        assert_eq!(
            col.wp_config
                .get("LOG_EXCEPTIONS")
                .and_then(|v| v.as_bool()),
            Some(false)
        );

        let mut custom_cfg = cfg.clone();
        custom_cfg.wordpress.wp_config.insert(
            "WP_MEMORY_LIMIT".to_string(),
            toml::Value::String("256M".to_string()),
        );
        custom_cfg
            .wordpress
            .wp_config
            .insert("REDIS_PORT".to_string(), toml::Value::Integer(6379));
        let rendered =
            render_wp_config_entries("awxd.wordpoets.com", Some(3), &custom_cfg, Some(&col), true);
        let expected_dynamic =
            "((!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? 'awxd.wordpoets.com')";
        assert!(rendered.contains(&("SITE_URL".to_string(), expected_dynamic.to_string(), true)));
        assert!(rendered.contains(&("HOME_URL".to_string(), expected_dynamic.to_string(), true)));
        assert!(rendered.contains(&("LOG_EXCEPTIONS".to_string(), "false".to_string(), true)));
        assert!(rendered.contains(&(
            "CONNECTIONS".to_string(),
            "array('cdn_code'=> array('connection_service'=>'url_conn', 'url'=>'https://cdn.getawesomestudio.com/code', 'redis_db'=>3, 'cache_expiry'=>30000))".to_string(),
            true
        )));
        assert!(rendered.contains(&(
            "REDIS_HOST".to_string(),
            "/run/redis/redis-server.sock".to_string(),
            false
        )));
        // Collection overrides global REDIS_PORT
        assert!(rendered.contains(&("REDIS_PORT".to_string(), "0".to_string(), true)));
        assert!(rendered.contains(&(
            "REDIS_DATABASE_GLOBAL_CACHE".to_string(),
            "3".to_string(),
            true
        )));
        assert!(rendered.contains(&(
            "REDIS_DATABASE_SESSION_CACHE".to_string(),
            "3".to_string(),
            true
        )));
        assert!(rendered.contains(&("WP_MEMORY_LIMIT".to_string(), "256M".to_string(), false)));

        let tmp = TempDir::new().unwrap();
        let theme_dir = tmp
            .path()
            .join("wp-content")
            .join("themes")
            .join("monomyth-fse");
        fs::create_dir_all(&theme_dir).unwrap();
        let root_str = tmp.path().to_string_lossy().to_string();
        assert!(is_local_installed_theme(&root_str, "monomyth-fse"));
        assert!(!is_local_installed_theme(&root_str, "kadence"));
        assert!(!is_local_installed_theme(
            &root_str,
            "https://github.com/WPoets/monomyth-fse/releases/latest"
        ));

        assert!(is_transient_network_error(
            "cURL error 28: Resolving timed out after 10000 milliseconds"
        ));
        assert!(is_transient_network_error("GET ...: HTTP 503"));
        assert!(!is_transient_network_error("Theme not found"));

        let mut attempts = 0;
        let val = retry_on_transient(|| {
            attempts += 1;
            if attempts < 2 {
                Err(AwxError::ExternalCommandFailed {
                    cmd: "wp plugin install".to_string(),
                    detail: "cURL error 28: Resolving timed out".to_string(),
                })
            } else {
                Ok("ok")
            }
        })
        .unwrap();
        assert_eq!(val, "ok");
        assert_eq!(attempts, 2);

        let mut perm_attempts = 0;
        let err = retry_on_transient::<(), _>(|| {
            perm_attempts += 1;
            Err(AwxError::ExternalCommandFailed {
                cmd: "wp plugin install".to_string(),
                detail: "Fatal error: plugin not found".to_string(),
            })
        })
        .unwrap_err();
        assert_eq!(perm_attempts, 1);
        assert!(err.to_string().contains("plugin not found"));
    }

    #[test]
    fn test_cron_wp_args_sets_tmpdir() {
        let args = cron_wp_args("awx_ex", "example.com", "/var/www/example.com/htdocs");
        assert!(args.contains(&"HOME=/var/www/example.com/tmp".to_string()));
        assert!(args.contains(&"TMPDIR=/var/www/example.com/tmp/wp".to_string()));
        assert!(args.contains(&"WP_CLI_CACHE_DIR=/var/www/example.com/tmp/wp-cli".to_string()));
        assert!(args.contains(&"--path=/var/www/example.com/htdocs".to_string()));
    }

    #[test]
    fn test_annotate_post_delete_rebalance_err_preserves_exit_code() {
        let err = annotate_post_delete_rebalance_err(
            "gone.com",
            AwxError::ConfigValidationFailed {
                message: "php-fpm test failed".to_string(),
                detail: "bad syntax".to_string(),
            },
        );
        assert_eq!(err.exit_code(), 4);
        assert!(err.to_string().contains("gone.com was deleted"));
        assert!(err.to_string().contains("rebalancing remaining PHP pools"));
        assert_eq!(err.detail(), Some("bad syntax"));

        let oom = annotate_post_delete_rebalance_err(
            "gone.com",
            AwxError::OomRisk("budget exceeded".to_string()),
        );
        assert_eq!(oom.exit_code(), 4);
        assert!(oom.to_string().contains("budget exceeded"));
    }

    #[test]
    fn test_cache_key_matches_exact_domain_and_www() {
        assert!(cache_key_matches_domain("httpsGETshop.com/", "shop.com"));
        assert!(cache_key_matches_domain("httpGETshop.com/cart", "shop.com"));
        assert!(cache_key_matches_domain(
            "httpsGETwww.shop.com/about",
            "shop.com"
        ));
        assert!(cache_key_matches_domain(
            "httpsHEADshop.com/feed",
            "shop.com"
        ));
        assert!(cache_key_matches_domain("httpsGETSHOP.COM/", "shop.com"));
        assert!(cache_key_matches_domain(
            "httpsGETshop.com:443/",
            "shop.com"
        ));
        assert!(!cache_key_matches_domain("httpsGETmyshop.com/", "shop.com"));
        assert!(!cache_key_matches_domain(
            "httpsGETshop.com.evil.com/",
            "shop.com"
        ));
        assert!(!cache_key_matches_domain(
            "httpsGETblog.shop.com/",
            "shop.com"
        ));
        assert!(!cache_key_matches_domain(
            "httpsGETother.com/?ref=shop.com",
            "shop.com"
        ));

        let tmp = tempfile::tempdir().unwrap();
        let f_shop = tmp.path().join("1");
        let f_www = tmp.path().join("2");
        let f_myshop = tmp.path().join("3");
        fs::write(&f_shop, "KEY: httpsGETshop.com/\n").unwrap();
        fs::write(&f_www, "KEY: httpGETwww.shop.com/page\n").unwrap();
        fs::write(&f_myshop, "KEY: httpsGETmyshop.com/\n").unwrap();

        let mut removed = 0;
        purge_fastcgi_walk(tmp.path(), Some("shop.com"), &mut removed).unwrap();
        assert_eq!(removed, 2);
        assert!(!f_shop.exists());
        assert!(!f_www.exists());
        assert!(f_myshop.exists());
    }

    #[test]
    fn test_site_delete_confirmation_and_summary() {
        let site = SiteRecord {
            id: 1,
            domain: "victim.com".to_string(),
            slug: "victim_com".to_string(),
            site_type: "wp".to_string(),
            cache_type: "wpfc".to_string(),
            cache_valid_200: None,
            cache_valid_other: None,
            object_cache: true,
            redis_db: Some(2),
            php_version: Some("8.4".to_string()),
            pool_mode: "isolated".to_string(),
            pm_mode: "ondemand".to_string(),
            pm_max_children: Some(4),
            woo_profile: false,
            linux_user: Some("awx_victim_com".to_string()),
            webroot: "/var/www/victim.com/htdocs".to_string(),
            db_name: Some("wp_victim".to_string()),
            db_user: Some("wp_victim".to_string()),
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

        let summary = format_delete_summary(&site, true, true);
        assert!(summary
            .iter()
            .any(|s| s.contains("/var/www/victim.com/backups")));
        assert!(summary.iter().any(|s| s.contains("Database 'wp_victim'")));

        // --yes / --no-prompt skips prompt even without a TTY
        assert!(
            check_delete_confirmation(&site, true, true, true, false, || Ok("n".into())).unwrap()
        );

        // Non-TTY without --yes/--no-prompt returns exit code 2
        let err = check_delete_confirmation(&site, true, true, false, false, || Ok("y".into()))
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains("--no-prompt"));

        // TTY honors y/yes and aborts on anything else
        assert!(
            check_delete_confirmation(&site, true, true, false, true, || Ok("y\n".into())).unwrap()
        );
        assert!(
            !check_delete_confirmation(&site, true, true, false, true, || Ok("\n".into())).unwrap()
        );
    }

    #[test]
    fn test_wp_cli_secret_yaml_quotes_special_chars() {
        let yaml =
            render_wp_cli_secret_yaml("core install", "admin_password", "p\"a\\s#s: -1").unwrap();
        assert!(yaml.starts_with("core install:\n  admin_password: "));
        let val_line = yaml.lines().nth(1).unwrap().trim_start();
        let json_str = val_line.strip_prefix("admin_password: ").unwrap();
        let decoded: String = serde_json::from_str(json_str).unwrap();
        assert_eq!(decoded, "p\"a\\s#s: -1");
    }
}
