//! `awxops import --from-wordops --ssh`: copy sites from a live WordOps server to this one.
//!
//! The WordOps server is only read. Every site is built here with `site create`, so it gets the
//! same isolation as any other site, and is removed again if a later step fails.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;

use super::{
    flush_redis_db, install_copied_wp_config, install_purge_worker, pipe_commands, site_create,
    site_delete, site_toggle,
};
use crate::cli::import::ImportArgs;
use crate::cli::site::{DbCredentials, SiteDeleteFlags, SiteMutateFlags};
use crate::cli::GlobalOpts;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::os::release::detect_nginx_capabilities;
use crate::os::users::{
    chown_recursive, enforce_webroot_permissions, remove_site_user, require_root, user_exists,
};
use crate::stack::acme::{purge_certificate, read_cert_expiry};
use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::templates::render_site_vhost;
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::{domain_to_slug, random_alnum, site_linux_user, validate_domain};
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};
use crate::wp::{is_wordpress, SiteWp};

const SUPPORTED_PHP: [&str; 3] = ["8.3", "8.4", "8.5"];
/// Where WP-CLI inserts new constants
const WP_CONFIG_ANCHOR: &str = "/* That's all, stop editing! Happy publishing. */";

#[derive(Debug, Default, Clone)]
struct WoSite {
    domain: String,
    site_type: String,
    cache_type: String,
    php_version: Option<String>,
    path: String,
    ssl: bool,
    enabled: bool,
    db_name: Option<String>,
    db_user: Option<String>,
    db_password: Option<String>,
    db_host: Option<String>,
}

#[derive(Debug)]
struct PlannedSite {
    wo: WoSite,
    flags: SiteMutateFlags,
    php: Option<String>,
}

#[derive(Debug, Serialize)]
struct SkippedSite {
    domain: String,
    reason: String,
}

#[derive(Debug, Serialize)]
struct MigratedSite {
    domain: String,
    php_version: Option<String>,
    ssl: bool,
    cron_paused: bool,
    notes: Vec<String>,
}

pub(super) fn migrate(
    target: &str,
    args: &ImportArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    validate_ssh_target(target)?;
    for domain in &args.sites {
        validate_domain(domain)?;
    }
    if let Some(ref v) = args.php {
        if !SUPPORTED_PHP.contains(&v.as_str()) {
            return Err(AwxError::InvalidArgs(format!(
                "Invalid --php '{v}'; expected {}",
                SUPPORTED_PHP.join("|")
            )));
        }
    }
    if !global.dry_run {
        require_root()?;
    }
    check_this_server(Path::new("/etc/nginx"))?;
    let installed_php: Vec<&str> = SUPPORTED_PHP
        .into_iter()
        .filter(|v| Path::new(&format!("/etc/php/{v}/fpm")).is_dir())
        .collect();
    if let Some(ref v) = args.php {
        if !installed_php.contains(&v.as_str()) {
            return Err(AwxError::PreflightFailed(format!(
                "PHP {v} is not installed here. Install it with: sudo awxops stack install --php{}",
                v.replace('.', "")
            )));
        }
    }

    let remote = Remote::connect(target, args)?;
    let mut sites = read_wordops_sites(&remote, &args.db_path)?;
    if !args.sites.is_empty() {
        for wanted in &args.sites {
            if !sites.iter().any(|s| &s.domain == wanted) {
                return Err(AwxError::SiteNotFound(format!("{wanted} (on {target})")));
            }
        }
        sites.retain(|s| args.sites.contains(&s.domain));
    }

    let db = if global.dry_run {
        StateDb::open_default().or_else(|_| StateDb::open_in_memory())?
    } else {
        StateDb::open_default()?
    };
    let mut planned = Vec::new();
    let mut skipped = Vec::new();
    for wo in sites {
        let domain = wo.domain.clone();
        let taken = db.get_site(&domain)?.is_some();
        let plan = if taken {
            Err("already on this server".to_string())
        } else {
            plan_site(wo, &installed_php, args.php.as_deref(), args.force)
        };
        match plan {
            Ok(p) if Path::new(&format!("/var/www/{}", p.wo.domain)).exists() => {
                skipped.push(SkippedSite {
                    reason: format!("/var/www/{domain} already exists on this server"),
                    domain,
                })
            }
            Ok(p) => planned.push(p),
            Err(reason) => skipped.push(SkippedSite { domain, reason }),
        }
    }
    for s in &skipped {
        out.warn(format!("Skipping {}: {}", s.domain, s.reason));
    }

    if global.dry_run {
        let steps: Vec<PlanStep> = planned
            .iter()
            .map(|p| PlanStep::Run {
                command: describe_plan(p, target),
            })
            .collect();
        out.print_dry_run(&steps);
        return Ok(());
    }

    let mut migrated = Vec::new();
    let mut failed: Vec<SkippedSite> = Vec::new();
    let mut all_oom_risk = true;
    for plan in planned {
        out.info(describe_plan(&plan, target));
        let domain = plan.wo.domain.clone();
        match migrate_site(&remote, plan, &db, global, out) {
            Ok(site) => {
                for note in &site.notes {
                    out.warn(format!("{domain}: {note}"));
                }
                out.info(format!("Migrated {domain}"));
                migrated.push(site);
            }
            Err(e) => {
                if !matches!(e, AwxError::OomRisk(_)) {
                    all_oom_risk = false;
                }
                let reason = match e.detail() {
                    Some(d) if !d.is_empty() && !e.to_string().contains(d) => format!("{e}: {d}"),
                    _ => e.to_string(),
                };
                out.warn(format!("{domain} was not migrated: {reason}"));
                failed.push(SkippedSite { domain, reason });
            }
        }
    }

    if !migrated.is_empty() {
        print_next_steps(&migrated, target, out);
    }
    if !failed.is_empty() {
        return Err(summarize_import_failures(
            migrated.len(),
            &failed,
            all_oom_risk,
        ));
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "migrated": migrated,
            "skipped": skipped
        }));
    } else {
        out.info(format!(
            "Migrated {} sites, skipped {}.",
            migrated.len(),
            skipped.len()
        ));
    }
    Ok(())
}

fn summarize_import_failures(
    migrated_count: usize,
    failed: &[SkippedSite],
    all_oom_risk: bool,
) -> AwxError {
    let domains: Vec<&str> = failed.iter().map(|f| f.domain.as_str()).collect();
    let summary = format!(
        "{migrated_count} migrated, {} failed: {}",
        failed.len(),
        domains.join(", ")
    );
    if all_oom_risk {
        AwxError::OomRisk(summary)
    } else {
        AwxError::ExternalCommandFailed {
            cmd: "awxops import --from-wordops".to_string(),
            detail: summary,
        }
    }
}

fn print_next_steps(migrated: &[MigratedSite], target: &str, out: &OutputContext) {
    out.info(format!(
        "\nThe sites on {target} are unchanged and still live. For each migrated site:\n  \
         1. Test it here before switching: point the domain at this server in your own hosts file.\n  \
         2. Switch its DNS to this server. Changes made on the old server since this copy are not included.\n  \
         3. For WordPress, start scheduled tasks here: sudo awxops cron resume <domain>\n  \
         4. Turn on the protections of new sites: sudo awxops secure --harden <domain>"
    ));
    let without_ssl: Vec<&str> = migrated
        .iter()
        .filter(|s| !s.ssl)
        .map(|s| s.domain.as_str())
        .collect();
    if !without_ssl.is_empty() {
        out.info(format!(
            "  5. These have no certificate here; after the DNS switch run `sudo awxops site update <domain> -le`: {}",
            without_ssl.join(", ")
        ));
    }
}

fn describe_plan(p: &PlannedSite, target: &str) -> String {
    let php = match (&p.php, &p.wo.php_version) {
        (Some(new), Some(old)) if new != old => format!(", PHP {old} -> {new}"),
        (Some(new), _) => format!(", PHP {new}"),
        _ => String::new(),
    };
    let ssl = if p.wo.ssl { ", SSL" } else { "" };
    format!(
        "migrate {} from {target} ({}/{}{php}{ssl})",
        p.wo.domain, p.wo.site_type, p.wo.cache_type
    )
}

/// The awxops stack must be installed here, and WordOps must not.
fn check_this_server(nginx_dir: &Path) -> Result<()> {
    let nginx_conf = fs::read_to_string(nginx_dir.join("nginx.conf")).unwrap_or_default();
    if nginx_conf.contains("WordOps") || nginx_dir.join("common/locations-wo.conf").exists() {
        return Err(AwxError::PreflightFailed(
            "This server runs WordOps. Run the migration on a new server with the awxops stack; nothing was changed."
                .to_string(),
        ));
    }
    if !nginx_conf.contains("zone=wp_login") {
        return Err(AwxError::PreflightFailed(
            "The awxops stack is not installed here. Run `sudo awxops stack install --yes` first; nothing was changed."
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_ssh_target(target: &str) -> Result<()> {
    let ok = !target.is_empty()
        && !target.starts_with('-')
        && !target.contains("@-")
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "@.-_:".contains(c));
    if ok {
        Ok(())
    } else {
        Err(AwxError::InvalidArgs(format!(
            "Invalid --ssh '{target}'; expected user@host"
        )))
    }
}

/// `site create` flags for a WordOps site, or the reason it can't be migrated.
fn plan_site(
    wo: WoSite,
    installed_php: &[&str],
    fallback_php: Option<&str>,
    force: bool,
) -> std::result::Result<PlannedSite, String> {
    validate_domain(&wo.domain).map_err(|e| e.to_string())?;
    let mut flags = SiteMutateFlags {
        // It worked without these protections so far, so nothing is blocked before a review
        base_security: Some(Default::default()),
        domain: wo.domain.clone(),
        vhostonly: true,
        no_collection: true,
        force,
        ..Default::default()
    };
    match wo.site_type.as_str() {
        "html" => flags.html = true,
        "php" => flags.php = Some(String::new()),
        "mysql" => flags.mysql = true,
        "wp" => match wo.cache_type.as_str() {
            "wpfc" | "wpredis" => flags.wpfc = true,
            "wprocket" => flags.wprocket = true,
            "wpce" => flags.wpce = true,
            "wpsc" => flags.wpsc = true,
            _ => flags.wp = true,
        },
        "wpsubdir" | "wpsubdomain" => {
            return Err("WordPress multisite can't be migrated yet".to_string())
        }
        "proxy" => {
            return Err(format!(
                "proxy sites have no files to copy; create it with: sudo awxops site create {} --proxy=<host:port>",
                wo.domain
            ))
        }
        "alias" => {
            return Err(format!(
                "alias sites have no files to copy; create it with: sudo awxops site create {} --alias=<domain>",
                wo.domain
            ))
        }
        other => return Err(format!("site type '{other}' is not supported")),
    }

    // WordOps records a PHP version even for sites that don't use PHP
    let php = if flags.html {
        None
    } else {
        let own = wo.php_version.as_deref().unwrap_or("");
        let chosen = if installed_php.contains(&own) {
            own
        } else if let Some(v) = fallback_php {
            v
        } else if SUPPORTED_PHP.contains(&own) {
            return Err(format!(
                "it uses PHP {own}, which is not installed here. Run `sudo awxops stack install --php{}`, or pass --php=<version>",
                own.replace('.', "")
            ));
        } else {
            return Err(format!(
                "it uses PHP {}, which awxops does not support. Check that it works on a newer version, then pass e.g. --php=8.4",
                if own.is_empty() { "(unknown)" } else { own }
            ));
        };
        match chosen {
            "8.3" => flags.php83 = true,
            "8.5" => flags.php85 = true,
            _ => flags.php84 = true,
        }
        Some(chosen.to_string())
    };

    if matches!(wo.site_type.as_str(), "mysql" | "wp") {
        if !matches!(
            wo.db_host.as_deref(),
            None | Some("" | "localhost" | "127.0.0.1")
        ) {
            return Err("its database is on another server".to_string());
        }
        flags.db_credentials = Some(db_credentials(&wo)?);
    }
    Ok(PlannedSite { wo, flags, php })
}

/// Keep the site's database name and login: PHP apps keep working unchanged, and so do views and
/// triggers, which name the login that defined them.
fn db_credentials(wo: &WoSite) -> std::result::Result<DbCredentials, String> {
    let (Some(name), Some(user), Some(pass)) = (&wo.db_name, &wo.db_user, &wo.db_password) else {
        return Err("WordOps has no database login recorded for it".to_string());
    };
    let is_name = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    };
    // They end up in SQL and TOML
    if !is_name(name)
        || !is_name(user)
        || pass.is_empty()
        || pass
            .chars()
            .any(|c| c.is_control() || matches!(c, '\'' | '"' | '\\'))
    {
        return Err("its database name, user or password has unsupported characters".to_string());
    }
    if matches!(
        name.as_str(),
        "mysql" | "sys" | "information_schema" | "performance_schema"
    ) || matches!(user.as_str(), "root" | "mysql" | "mariadb-sys")
    {
        return Err(format!(
            "it uses the system database or user '{name}'/'{user}'"
        ));
    }
    Ok(DbCredentials {
        name: name.clone(),
        user: user.clone(),
        pass: pass.clone(),
    })
}

/// Build one site here and fill it from the WordOps server; on failure, remove it again.
fn migrate_site(
    remote: &Remote,
    plan: PlannedSite,
    db: &StateDb,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<MigratedSite> {
    let PlannedSite { wo, flags, php } = plan;
    let creds = flags.db_credentials.clone();
    if let Some(ref c) = creds {
        check_database_is_free(c)?;
    }
    let linux_user = site_linux_user(&domain_to_slug(&wo.domain));
    if user_exists(&linux_user) {
        return Err(AwxError::PreflightFailed(format!(
            "the Linux user {linux_user} already exists on this server"
        )));
    }

    // From here on everything named after this site was made by this run, so it is safe to remove
    let quiet = GlobalOpts {
        json: false,
        ..global.clone()
    };
    let result = db
        .set_cron_paused(&wo.domain, matches!(wo.site_type.as_str(), "wp"))
        .and_then(|()| site_create(flags, &quiet, out))
        .and_then(|()| db.get_site_required(&wo.domain))
        .and_then(|site| fill_site(remote, &wo, site, db, php, &quiet, out));
    if result.is_err() {
        if let Err(e) = remove_failed_site(&wo.domain, &linux_user, creds.as_ref(), db, &quiet, out)
        {
            out.warn(format!(
                "Could not clean up {}: {e}. On THIS server only, run: sudo awxops site delete {}",
                wo.domain, wo.domain
            ));
        }
    }
    result
}

fn check_database_is_free(c: &DbCredentials) -> Result<()> {
    let found = run_mariadb_admin_sql(&format!(
        "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{}') \
         + (SELECT COUNT(*) FROM mysql.user WHERE User = '{}')",
        c.name, c.user
    ))?;
    if found.trim() == "0" {
        return Ok(());
    }
    Err(AwxError::PreflightFailed(format!(
        "the database '{}' or its user '{}' already exists on this server",
        c.name, c.user
    )))
}

fn remove_failed_site(
    domain: &str,
    linux_user: &str,
    creds: Option<&DbCredentials>,
    db: &StateDb,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if db.get_site(domain)?.is_some() {
        let flags = SiteDeleteFlags {
            domain: domain.to_string(),
            no_prompt: true,
            files: false,
            db: false,
            force: true,
        };
        site_delete(flags, global, out)?;
    } else {
        // `site create` failed before it recorded the site
        if let Some(c) = creds {
            run_mariadb_admin_sql(&format!(
                "DROP DATABASE IF EXISTS `{}`; DROP USER IF EXISTS '{}'@'localhost';",
                c.name, c.user
            ))?;
            let _ = fs::remove_file(format!(
                "/etc/awxops/secrets/{}.toml",
                domain_to_slug(domain)
            ));
        }
        let _ = fs::remove_dir_all(format!("/var/www/{domain}"));
        remove_site_user(linux_user);
    }
    db.set_cron_paused(domain, false)?;
    purge_certificate(domain)
}

fn fill_site(
    remote: &Remote,
    wo: &WoSite,
    mut site: SiteRecord,
    db: &StateDb,
    php: Option<String>,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<MigratedSite> {
    let domain = wo.domain.as_str();
    let user = site.linux_user.clone().unwrap_or("www-data".to_string());
    let remote_root = format!("{}/htdocs", wo.path);
    let is_wp = is_wordpress(&site);
    let mut notes = Vec::new();

    if let Some(ref name) = site.db_name {
        out.info(format!("  {domain}: copying the database"));
        let mut import = Command::new("mariadb");
        import.args(["--default-character-set=utf8mb4", name]);
        pipe_commands(
            remote.command(&dump_script(name)),
            &format!("dump of {name}"),
            import,
            &format!("mariadb {name}"),
        )?;
    }

    // Before the other files: WordPress without a config would show the public installer
    if is_wp {
        let kept = install_wp_config(remote, wo, &site, &user)?;
        if !kept.is_empty() {
            let kept: Vec<String> = kept.iter().map(|n| n.to_string()).collect();
            notes.push(format!(
                "CONNECTIONS in its wp-config.php uses several redis_db numbers ({}), which were kept. Change any that is over 63 or used by another site here",
                kept.join(", ")
            ));
        }
    } else if site.site_type == "html" {
        // The placeholder page from `site create`
        let _ = fs::remove_file(Path::new(&site.webroot).join("index.html"));
    }

    out.info(format!("  {domain}: copying files"));
    let mut unpack = Command::new("tar");
    unpack.args([
        "--no-same-owner",
        "--no-same-permissions",
        "-C",
        &site.webroot,
        "-xf",
        "-",
    ]);
    pipe_commands(
        remote.command(&tar_script(&remote_root, is_wp)),
        &format!("copy of {remote_root}"),
        unpack,
        "tar",
    )?;
    if is_wp && site.cache_type == "wpfc" {
        install_purge_worker(domain, &site.webroot, &user)?;
    }
    if site.linux_user.is_some() {
        enforce_webroot_permissions(Path::new(&site.webroot), &user)?;
    } else {
        // Static sites have no user of their own; Nginx only needs to read them
        chown_recursive(Path::new(&site.webroot), "root", "www-data")?;
    }

    let nginx_files = remote.list_nginx_conf(&wo.path)?;
    let custom: Vec<&String> = nginx_files
        .iter()
        .filter(|f| !matches!(f.as_str(), "ssl.conf" | "hsts.conf"))
        .collect();
    if !custom.is_empty() {
        let dir = format!("/var/www/{domain}/conf/wordops");
        for file in &custom {
            let path = format!("{}/conf/nginx/{file}", wo.path);
            if let Some(text) = remote.read_file(&path)? {
                atomic_write_file(&Path::new(&dir).join(file), &text, 0o600)?;
            }
        }
        notes.push(format!(
            "its custom Nginx rules, which may include access restrictions, are NOT active here. Review them in {dir}, then move what you need to /var/www/{domain}/conf/nginx/"
        ));
    }

    if wo.ssl {
        let hsts = nginx_files.iter().any(|f| f == "hsts.conf");
        if let Err(e) = install_certificate(remote, wo, &mut site, hsts, db) {
            purge_certificate(domain)?;
            notes.push(format!("its SSL certificate could not be used here: {e}"));
        } else if site
            .ssl_expires_at
            .as_deref()
            .and_then(|e| chrono::DateTime::parse_from_rfc3339(e).ok())
            .is_some_and(|e| e < chrono::Utc::now())
        {
            notes.push("its SSL certificate has expired".to_string());
        }
    }

    if is_wp {
        flush_redis_db(&site);
        let wp = SiteWp::prepare(&site)?;
        let url = wp.run(&[
            "option",
            "get",
            "siteurl",
            "--skip-plugins",
            "--skip-themes",
        ])?;
        if !url.contains(domain) {
            notes.push(format!("its WordPress address is {}", url.trim()));
        }
        let own = crate::security::first_party::check(&site);
        notes.extend(
            own.insecure
                .into_iter()
                .map(|n| format!("BEFORE you switch its DNS: {n}")),
        );
        notes.extend(own.errors);
    }
    if wo.enabled {
        match http_status(domain, "/", site.ssl_enabled) {
            Some(code) if (200..400).contains(&code) || code == 401 => {}
            Some(code) => notes.push(format!("its home page answers with HTTP {code} here")),
            None => notes.push("its home page did not answer here".to_string()),
        }
    } else {
        site_toggle(domain, false, global, out)?;
    }

    Ok(MigratedSite {
        domain: domain.to_string(),
        php_version: php,
        ssl: site.ssl_enabled,
        cron_paused: is_wp,
        notes,
    })
}

/// WordOps keeps `wp-config.php` one level above the webroot; awxops keeps it inside.
///
/// Returns the `redis_db` numbers that were kept because the site uses more than one.
fn install_wp_config(
    remote: &Remote,
    wo: &WoSite,
    site: &SiteRecord,
    user: &str,
) -> Result<BTreeSet<i64>> {
    // Same order as WordPress
    let config = match remote.read_file(&format!("{}/htdocs/wp-config.php", wo.path))? {
        Some(c) => c,
        None => remote
            .read_file(&format!("{}/wp-config.php", wo.path))?
            .ok_or_else(|| {
                AwxError::NotFound(format!("wp-config.php of {} was not found", wo.domain))
            })?,
    };
    let text = String::from_utf8(config)
        .map_err(|_| AwxError::Runtime("wp-config.php is not valid UTF-8".to_string()))?;
    let (own_index, mut redis_dbs) = with_redis_db_numbers(&text, site.redis_db.unwrap_or(0));
    // Cache keys don't name their connection, so connections kept apart must not share a database
    let text = if redis_dbs.len() == 1 && site.redis_db.is_some() {
        redis_dbs.clear();
        own_index
    } else {
        text
    };
    let temp_dir = format!("'/var/www/{}/tmp/wp'", wo.domain);
    let mut constants = vec![
        ("DISABLE_WP_CRON", Some("true")),
        ("FS_CHMOD_DIR", Some("02750")),
        ("FS_CHMOD_FILE", Some("0640")),
        ("WP_TEMP_DIR", Some(temp_dir.as_str())),
        ("WP_REDIS_SCHEME", Some("'unix'")),
        ("WP_REDIS_PATH", Some("'/run/redis/redis-server.sock'")),
        // Redis has no password here
        ("WP_REDIS_PASSWORD", None),
    ];
    constants.extend(awesome_redis_constants(&text));
    let wp = SiteWp::prepare(site)?;
    install_copied_wp_config(
        &with_wp_config_anchor(&text),
        &wo.domain,
        wo.db_name.as_deref(),
        &constants,
        site,
        &wp,
        user,
    )?;
    Ok(redis_dbs)
}

/// Awesome Enterprise connects with its own constants. WordOps's Redis uses TCP, but here it only
/// listens on a socket. Sites without them don't need them.
fn awesome_redis_constants(text: &str) -> Vec<(&'static str, Option<&'static str>)> {
    [
        ("REDIS_HOST", "'/run/redis/redis-server.sock'"),
        ("REDIS_PORT", "0"),
    ]
    .into_iter()
    .filter(|(name, _)| {
        // With the quotes, so that WP_REDIS_HOST doesn't match
        text.contains(&format!("'{name}'")) || text.contains(&format!("\"{name}\""))
    })
    .map(|(name, value)| (name, Some(value)))
    .collect()
}

/// Point every `'redis_db' => <number>` (Awesome Enterprise's `CONNECTIONS`) at the site's own
/// Redis database: the old number may belong to another site here, or not exist.
/// Also returns the old numbers.
fn with_redis_db_numbers(text: &str, index: i64) -> (String, BTreeSet<i64>) {
    let mut old = BTreeSet::new();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("redis_db") {
        let (before, after) = rest.split_at(pos + "redis_db".len());
        out.push_str(before);
        rest = after;
        let value = after
            .strip_prefix(['\'', '"'])
            .and_then(|s| s.trim_start().strip_prefix("=>"))
            .map(|s| s.trim_start().trim_start_matches(['\'', '"']));
        if let Some(value) = value {
            let digits = value.len() - value.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if let Ok(number) = value[..digits].parse() {
                old.insert(number);
                out.push_str(&after[..after.len() - value.len()]);
                out.push_str(&index.to_string());
                rest = &value[digits..];
            }
        }
    }
    out.push_str(rest);
    (out, old)
}

/// WP-CLI adds constants above the "stop editing" comment, and fails if someone removed it.
fn with_wp_config_anchor(text: &str) -> String {
    if text.contains("/* That's all, stop editing!") {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 64);
    let mut added = false;
    for line in text.split_inclusive('\n') {
        let code = line.trim_start();
        if !added && code.starts_with("require") && code.contains("wp-settings.php") {
            out.push_str(WP_CONFIG_ANCHOR);
            out.push('\n');
            added = true;
        }
        out.push_str(line);
    }
    out
}

/// Copy the certificate and switch the vhost to HTTPS.
fn install_certificate(
    remote: &Remote,
    wo: &WoSite,
    site: &mut SiteRecord,
    hsts: bool,
    db: &StateDb,
) -> Result<()> {
    // A subdomain can use its parent's wildcard certificate, so ask the config
    let ssl_conf = remote
        .read_file(&format!("{}/conf/nginx/ssl.conf", wo.path))?
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let (cert_path, key_path) = certificate_paths(&ssl_conf, &wo.domain);
    let read = |path: &str| {
        remote
            .read_file(path)?
            .ok_or_else(|| AwxError::NotFound(format!("{path} was not found")))
    };
    let (cert, key) = (read(&cert_path)?, read(&key_path)?);
    let dir = PathBuf::from(format!("/etc/awxops/ssl/{}", site.domain));
    let local_cert = dir.join("fullchain.pem");
    atomic_write_file(&local_cert, &cert, 0o644)?;
    atomic_write_file(&dir.join("key.pem"), &key, 0o600)?;

    let mut updated = site.clone();
    updated.ssl_enabled = true;
    updated.hsts_enabled = hsts;
    // Browsers remember WordOps' header, which covers subdomains
    updated.security.hsts_subdomains = hsts;
    if cert_path.starts_with("/etc/letsencrypt/") {
        updated.ssl_provider = Some("letsencrypt".to_string());
        updated.ssl_client = Some("native".to_string());
    } else {
        // Never renewed automatically
        updated.ssl_provider = Some("custom".to_string());
    }
    updated.ssl_expires_at = read_cert_expiry(&local_cert);

    let caps = detect_nginx_capabilities();
    let mut tx = ConfigTransaction::default_new();
    tx.write_file(
        format!("/etc/nginx/sites-available/{}", site.domain),
        render_site_vhost(&updated, caps.http2_modern, caps.has_quic)?,
        0o644,
    );
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    tx.commit()?;
    db.update_site(&updated)?;
    *site = updated;
    Ok(())
}

/// The certificate and key named in a WordOps `ssl.conf`, or WordOps's default paths.
fn certificate_paths(ssl_conf: &str, domain: &str) -> (String, String) {
    let directive = |name: &str| {
        ssl_conf.lines().find_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some(name))
                .then(|| words.next())
                .flatten()
                .map(|v| {
                    v.trim_end_matches(';')
                        .trim_matches(['"', '\''])
                        .to_string()
                })
        })
    };
    let live = format!("/etc/letsencrypt/live/{domain}");
    (
        directive("ssl_certificate").unwrap_or(format!("{live}/fullchain.pem")),
        directive("ssl_certificate_key").unwrap_or(format!("{live}/key.pem")),
    )
}

/// Status of the site's home page as served by this server, whatever DNS says.
/// The answer of this server for `path`, whatever DNS says.
pub fn http_status(domain: &str, path: &str, https: bool) -> Option<u16> {
    let (scheme, port) = if https { ("https", 443) } else { ("http", 80) };
    let out = Command::new("curl")
        .args([
            "-ksS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "30",
        ])
        .args(["--resolve", &format!("{domain}:{port}:127.0.0.1")])
        .arg(format!("{scheme}://{domain}{path}"))
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .ok()
        .filter(|c| *c != 0)
}

fn read_wordops_sites(remote: &Remote, db_path: &str) -> Result<Vec<WoSite>> {
    let bytes = remote.read_file(db_path)?.ok_or_else(|| {
        AwxError::NotFound(format!(
            "WordOps database not found at {db_path} on {}",
            remote.target
        ))
    })?;
    // It holds database passwords; the directory is private and removed at the end
    let copy = remote.dir.join("wordops.db");
    fs::write(&copy, bytes)?;
    parse_wordops_db(&copy)
}

fn parse_wordops_db(path: &Path) -> Result<Vec<WoSite>> {
    let conn = rusqlite::Connection::open(path)?;
    let mut stmt = conn.prepare(
        "SELECT sitename, site_type, cache_type, php_version, site_path, is_ssl, is_enabled,
                db_name, db_user, db_password, db_host
         FROM sites ORDER BY sitename",
    )?;
    let text = |r: &rusqlite::Row, i: usize| -> rusqlite::Result<Option<String>> { r.get(i) };
    let sites = stmt
        .query_map([], |r| {
            let domain = text(r, 0)?.unwrap_or_default();
            let path = text(r, 4)?
                .filter(|p| p.starts_with('/'))
                .unwrap_or_else(|| format!("/var/www/{domain}"));
            Ok(WoSite {
                site_type: text(r, 1)?.unwrap_or_default(),
                cache_type: text(r, 2)?
                    .filter(|c| !c.is_empty())
                    .unwrap_or("basic".to_string()),
                php_version: text(r, 3)?,
                path: path.trim_end_matches('/').to_string(),
                ssl: r.get::<_, Option<bool>>(5)?.unwrap_or(false),
                enabled: r.get::<_, Option<bool>>(6)?.unwrap_or(true),
                db_name: text(r, 7)?,
                db_user: text(r, 8)?,
                db_password: text(r, 9)?,
                db_host: text(r, 10)?,
                domain,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(sites)
}

/// Quote a word for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn dump_script(db_name: &str) -> String {
    format!(
        "if command -v mariadb-dump >/dev/null 2>&1; then d=mariadb-dump; else d=mysqldump; fi; \
         exec \"$d\" --single-transaction --quick --routines --default-character-set=utf8mb4 {}",
        sh_quote(db_name)
    )
}

/// `tar` exits 1 when a file changed while it was read, which is normal on a live site.
fn tar_script(webroot: &str, skip_wp_config: bool) -> String {
    let exclude = if skip_wp_config {
        "--anchored --exclude=./wp-config.php "
    } else {
        ""
    };
    format!(
        "tar -C {} {exclude}-cf - .; [ $? -le 1 ]",
        sh_quote(webroot)
    )
}

/// The WordOps server, reached over one shared SSH connection so a password is asked only once.
struct Remote {
    target: String,
    options: Vec<String>,
    sudo: bool,
    /// Private directory for the SSH control socket and the copy of the WordOps database
    dir: PathBuf,
}

impl Remote {
    fn connect(target: &str, args: &ImportArgs) -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("awxops-wo-{}", random_alnum(12)));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let mut options: Vec<String> = [
            "-T",
            "-oControlMaster=auto",
            "-oControlPersist=3600",
            "-oServerAliveInterval=30",
            "-oConnectTimeout=20",
        ]
        .map(String::from)
        .to_vec();
        options.push(format!("-oControlPath={}/ssh", dir.display()));
        if let Some(port) = args.ssh_port {
            options.push(format!("-p{port}"));
        }
        if let Some(ref key) = args.ssh_key {
            options.push("-i".to_string());
            options.push(key.display().to_string());
        }
        let mut remote = Self {
            target: target.to_string(),
            options,
            sudo: false,
            dir,
        };
        let uid = remote.run("id -u")?;
        if String::from_utf8_lossy(&uid).trim() != "0" {
            remote.sudo = true;
            remote.run("true").map_err(|_| {
                AwxError::PermissionDenied(format!(
                    "{target} is not root and can't use sudo without a password. Connect as root, e.g. --ssh root@<host>"
                ))
            })?;
        }
        Ok(remote)
    }

    fn command(&self, script: &str) -> Command {
        let sudo = if self.sudo { "sudo -n -H " } else { "" };
        let mut cmd = Command::new("ssh");
        cmd.args(&self.options)
            .arg(&self.target)
            .arg(format!("{sudo}sh -c {}", sh_quote(script)))
            .stdin(Stdio::null());
        cmd
    }

    /// Exit code and output. SSH's own messages and prompts go to the terminal.
    fn exec(&self, script: &str) -> Result<(Option<i32>, Vec<u8>)> {
        let failed = |detail: String| AwxError::ExternalCommandFailed {
            cmd: format!("ssh {}", self.target),
            detail,
        };
        let out = self
            .command(script)
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| failed(e.to_string()))?;
        if out.status.code() == Some(255) {
            return Err(failed("the SSH connection failed".to_string()));
        }
        Ok((out.status.code(), out.stdout))
    }

    fn run(&self, script: &str) -> Result<Vec<u8>> {
        match self.exec(script)? {
            (Some(0), stdout) => Ok(stdout),
            (code, _) => Err(AwxError::ExternalCommandFailed {
                cmd: format!("ssh {}", self.target),
                detail: format!("a remote command failed with exit code {code:?}"),
            }),
        }
    }

    /// Contents of a remote file, or `None` if it doesn't exist.
    fn read_file(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let p = sh_quote(path);
        match self.exec(&format!("[ -f {p} ] || exit 44; exec cat {p}"))? {
            (Some(0), bytes) => Ok(Some(bytes)),
            (Some(44), _) => Ok(None),
            _ => Err(AwxError::ExternalCommandFailed {
                cmd: format!("ssh {}", self.target),
                detail: format!("could not read {path}"),
            }),
        }
    }

    /// Names of the active `*.conf` files in a site's `conf/nginx`.
    fn list_nginx_conf(&self, site_path: &str) -> Result<BTreeSet<String>> {
        let raw = self.run(&format!(
            "cd {} 2>/dev/null || exit 0; for f in *.conf; do [ ! -f \"$f\" ] || printf '%s\\n' \"$f\"; done",
            sh_quote(&format!("{site_path}/conf/nginx"))
        ))?;
        Ok(String::from_utf8_lossy(&raw)
            .lines()
            .filter(|l| !l.is_empty() && !l.contains('/'))
            .map(str::to_string)
            .collect())
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        let _ = Command::new("ssh")
            .args(&self.options)
            .args(["-O", "exit", &self.target])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wo_site(site_type: &str, cache: &str, php: &str) -> WoSite {
        WoSite {
            domain: "example.com".to_string(),
            site_type: site_type.to_string(),
            cache_type: cache.to_string(),
            php_version: Some(php.to_string()),
            path: "/var/www/example.com".to_string(),
            enabled: true,
            db_name: Some("example_com_AbCd1234".to_string()),
            db_user: Some("examplecomXy12".to_string()),
            db_password: Some("s3cretPass".to_string()),
            db_host: Some("localhost".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn plans_supported_sites() {
        let p = plan_site(wo_site("wp", "wpredis", "8.4"), &["8.4"], None, false).unwrap();
        assert!(p.flags.wpfc && p.flags.php84 && p.flags.vhostonly && p.flags.no_collection);
        assert_eq!(p.php.as_deref(), Some("8.4"));
        assert_eq!(p.flags.db_credentials.unwrap().name, "example_com_AbCd1234");

        // An installed version wins over --php; anything else needs it
        let p = plan_site(
            wo_site("wp", "basic", "8.3"),
            &["8.3", "8.4"],
            Some("8.4"),
            false,
        );
        assert!(p.unwrap().flags.php83);
        let p = plan_site(
            wo_site("mysql", "basic", "7.4"),
            &["8.4"],
            Some("8.4"),
            false,
        )
        .unwrap();
        assert!(p.flags.mysql && p.flags.php84);
        assert!(
            plan_site(wo_site("php", "basic", "8.1"), &["8.4"], None, false)
                .unwrap_err()
                .contains("--php=8.4")
        );
        assert!(
            plan_site(wo_site("php", "basic", "8.3"), &["8.4"], None, false)
                .unwrap_err()
                .contains("--php83")
        );

        // WordOps records PHP 8.1 for static sites too
        let p = plan_site(wo_site("html", "basic", "8.1"), &["8.4"], None, false).unwrap();
        assert!(p.flags.html && p.php.is_none() && p.flags.db_credentials.is_none());
    }

    #[test]
    fn refuses_sites_it_cannot_copy() {
        for t in ["wpsubdir", "wpsubdomain", "proxy", "alias", "subsite"] {
            assert!(
                plan_site(wo_site(t, "", "8.4"), &["8.4"], None, false).is_err(),
                "{t}"
            );
        }
        let refused = |change: fn(&mut WoSite)| {
            let mut s = wo_site("wp", "wpfc", "8.4");
            change(&mut s);
            plan_site(s, &["8.4"], None, false).is_err()
        };
        assert!(!refused(|_| {}));
        assert!(refused(|s| s.db_host = Some("10.0.0.5".into())));
        assert!(refused(|s| s.db_password = Some("a'b".into())));
        assert!(refused(|s| s.db_name = Some("x`; DROP".into())));
        assert!(refused(|s| s.db_user = Some("root".into())));
        assert!(refused(|s| s.db_password = None));
        assert!(refused(|s| s.domain = "../etc".into()));
    }

    #[test]
    fn detects_wordops_and_missing_stack() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        assert!(check_this_server(dir.path()).is_err());
        fs::write(
            &conf,
            "limit_req_zone $binary_remote_addr zone=wp_login:10m rate=1r/s;",
        )
        .unwrap();
        assert!(check_this_server(dir.path()).is_ok());
        fs::create_dir(dir.path().join("common")).unwrap();
        fs::write(dir.path().join("common/locations-wo.conf"), "").unwrap();
        assert!(check_this_server(dir.path()).is_err());
    }

    #[test]
    fn reads_certificate_paths() {
        let conf = "listen 443 ssl;\n\
                    ssl_certificate     /etc/letsencrypt/live/parent.com/fullchain.pem;\n\
                    ssl_certificate_key     /etc/letsencrypt/live/parent.com/key.pem;\n\
                    ssl_trusted_certificate /etc/letsencrypt/live/parent.com/ca.pem;\n";
        let live = |d: &str, f: &str| format!("/etc/letsencrypt/live/{d}/{f}.pem");
        assert_eq!(
            certificate_paths(conf, "sub.parent.com"),
            (live("parent.com", "fullchain"), live("parent.com", "key"))
        );
        assert_eq!(
            certificate_paths("", "example.com"),
            (live("example.com", "fullchain"), live("example.com", "key"))
        );
    }

    #[test]
    fn adds_a_missing_wp_config_anchor() {
        let bare = "<?php\ndefine('DB_NAME', 'x');\nrequire_once ABSPATH . 'wp-settings.php';\n";
        let fixed = with_wp_config_anchor(bare);
        assert!(fixed.contains(&format!("{WP_CONFIG_ANCHOR}\nrequire_once")));
        assert_eq!(with_wp_config_anchor(&fixed), fixed);
    }

    #[test]
    fn awesome_redis_constants_are_set_only_when_defined() {
        let config = "define('REDIS_HOST', '127.0.0.1');\ndefine( \"REDIS_PORT\", '6379' );\n";
        assert_eq!(
            awesome_redis_constants(config),
            [
                ("REDIS_HOST", Some("'/run/redis/redis-server.sock'")),
                ("REDIS_PORT", Some("0")),
            ]
        );
        assert!(awesome_redis_constants("define('WP_REDIS_HOST', '127.0.0.1');").is_empty());
    }

    #[test]
    fn redis_db_numbers_point_at_the_new_site() {
        assert_eq!(
            with_redis_db_numbers(
                "array('a'=>array('redis_db'=>89), \"redis_db\" => '5', 'redis_db'=>MY_DB, 'redis_db_x'=>4)",
                7
            ),
            (
                "array('a'=>array('redis_db'=>7), \"redis_db\" => '7', 'redis_db'=>MY_DB, 'redis_db_x'=>4)"
                    .to_string(),
                BTreeSet::from([5, 89])
            )
        );
    }

    #[test]
    fn reads_the_wordops_database() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let conn = rusqlite::Connection::open(file.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE sites (id INTEGER PRIMARY KEY, sitename VARCHAR, site_type VARCHAR,
                cache_type VARCHAR, site_path VARCHAR, created_on DATETIME, is_enabled BOOLEAN NOT NULL,
                is_ssl BOOLEAN, storage_fs VARCHAR, storage_db VARCHAR, db_name VARCHAR,
                db_user VARCHAR, db_password VARCHAR, db_host VARCHAR, is_hhvm BOOLEAN,
                php_version VARCHAR);
             INSERT INTO sites (sitename, site_type, cache_type, site_path, is_enabled, is_ssl,
                db_name, db_user, db_password, db_host, php_version)
             VALUES ('b.com', 'wp', 'wpfc', '/var/www/b.com', 1, 1, 'b_com', 'bcom', 'pw', 'localhost', '8.3'),
                    ('a.com', 'proxy', '', NULL, 0, NULL, NULL, NULL, NULL, 'localhost', '8.1');",
        )
        .unwrap();
        let sites = parse_wordops_db(file.path()).unwrap();
        assert_eq!(sites.len(), 2);
        assert_eq!(
            (sites[0].domain.as_str(), sites[0].enabled, sites[0].ssl),
            ("a.com", false, false)
        );
        assert_eq!(sites[0].path, "/var/www/a.com");
        assert!(sites[1].ssl && sites[1].enabled);
        assert_eq!(sites[1].db_password.as_deref(), Some("pw"));
    }

    #[test]
    fn ssh_targets_cannot_inject_options() {
        assert!(validate_ssh_target("root@203.0.113.10").is_ok());
        assert!(validate_ssh_target("old-server").is_ok());
        for bad in ["", "-oProxyCommand=x", "root@-oX", "root@a b", "a;b"] {
            assert!(validate_ssh_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn remote_scripts_work_in_a_real_shell() {
        let sh = |script: &str| Command::new("sh").args(["-c", script]).output().unwrap();
        assert_eq!(
            sh(&format!("printf %s {}", sh_quote("a'b $x"))).stdout,
            b"a'b $x"
        );

        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("it's");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("index.php"), "x").unwrap();
        fs::write(root.join("sub/wp-config.php"), "kept").unwrap();
        let dst = tempfile::tempdir().unwrap();
        let mut from = Command::new("sh");
        from.args(["-c", &tar_script(root.to_str().unwrap(), false)]);
        let mut to = Command::new("tar");
        to.arg("-C").arg(dst.path()).args(["-xf", "-"]);
        pipe_commands(from, "source", to, "tar").unwrap();
        assert!(dst.path().join("sub/wp-config.php").exists());

        // Either side failing is an error, and an early exit of the reader doesn't hang
        let cmd = |s: &str| {
            let mut c = Command::new("sh");
            c.args(["-c", s]);
            c
        };
        assert!(pipe_commands(cmd("echo x; exit 3"), "a", cmd("cat"), "b").is_err());
        assert!(pipe_commands(cmd("yes"), "a", cmd("exit 1"), "b").is_err());
    }

    #[test]
    fn import_failures_preserve_oom_risk_exit_code() {
        let failed = vec![SkippedSite {
            domain: "awxdocs.com".to_string(),
            reason: "budget too small".to_string(),
        }];
        let oom = summarize_import_failures(0, &failed, true);
        assert_eq!(oom.exit_code(), 4);
        assert_eq!(oom.to_string(), "0 migrated, 1 failed: awxdocs.com");

        let other = summarize_import_failures(0, &failed, false);
        assert_eq!(other.exit_code(), 6);
        assert!(other
            .to_string()
            .contains(other.detail().expect("detail present")));
    }
}
