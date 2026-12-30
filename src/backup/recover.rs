//! Rebuilds the sites of a lost server on a fresh one (docs/08 §6).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, NaiveDate, Utc};

use super::policy::{site_key, Run};
use super::restic::{self, Repo};
use super::{confirm, full_message, newest, plan, SERVER, STAGE};
use crate::cli::GlobalOpts;
use crate::config::{AwxConfig, CONFIG_PATH};
use crate::db::{SiteRecord, StateDb, DB_PATH};
use crate::error::{AwxError, Result};
use crate::os::users::{ensure_site_tmp_permissions, ensure_site_user, require_root};
use crate::security::rotate;
use crate::site::harden;
use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::util::output::OutputContext;
use crate::util::tx::atomic_write_file;

const WORK: &str = "/var/lib/awxops/recover";

pub fn recover(
    bucket: &str,
    from_copy: bool,
    only: Option<&str>,
    before: Option<&str>,
    rotate_secrets: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    super::validate_bucket(bucket)?;
    let before = before.map(parse_before).transpose()?;
    let mut steps = vec![
        format!("open the backups in {bucket} with the password of the recovery kit"),
        "restore /etc/awxops and the list of sites".to_string(),
        match before {
            Some(b) => format!(
                "restore each site's newest good backup from before {} UTC",
                b.format("%Y-%m-%d %H:%M")
            ),
            None => "restore each site's newest good backup".to_string(),
        },
        "recreate users, databases, PHP pools and Nginx configuration".to_string(),
    ];
    if rotate_secrets {
        steps.push(
            "change the database passwords, salts and administrator passwords of the sites"
                .to_string(),
        );
    }
    let steps: Vec<&str> = steps.iter().map(String::as_str).collect();
    if plan(global, out, &steps) {
        return Ok(());
    }
    require_root()?;
    let mut cfg = AwxConfig::load_default_path()?;
    if cfg.backup.enabled || !StateDb::open_default()?.list_sites()?.is_empty() {
        return Err(AwxError::PreflightFailed(
            "This server already has sites or backups. `recover` rebuilds a lost server on a fresh one, after `awxops stack install`".to_string(),
        ));
    }
    // A server that was rebuilt from the copy must not be able to reach it, however this ends
    let _forget = from_copy.then_some(ForgetKeys);
    if from_copy {
        connect_to_copy(bucket, out)?;
    } else {
        super::connect(bucket)?;
    }
    let password = super::ask_secret(
        "AWXOPS_BACKUP_PASSWORD",
        "Repository password from the recovery kit",
    )?;
    atomic_write_file(Path::new(restic::PASSWORD_FILE), password.as_bytes(), 0o600)?;
    restic::install()?;
    cfg.backup.bucket = bucket.to_string();
    let mut repo = Repo::open(&cfg.backup)?;
    if from_copy {
        repo = repo.read_only();
    }
    let o = super::Offsite {
        db: StateDb::open_in_memory()?,
        cfg,
        repo,
    };
    let runs: Vec<Run> = match o.runs() {
        Ok(r) => r
            .into_iter()
            .filter(|r| before.is_none_or(|b| r.time < b))
            .collect(),
        Err(e) => {
            forget_keys();
            return Err(e);
        }
    };
    let server = newest(&runs, SERVER, |_| true)
        .ok_or_else(|| AwxError::NotFound("No backup of a server configuration".to_string()))?;

    let work = Path::new(WORK);
    let _ = fs::remove_dir_all(work);
    fs::create_dir_all(work)?;
    fs::set_permissions(work, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    let after = After {
        from_copy,
        rotate_secrets,
        was_hacked: before.is_some(),
    };
    let res = rebuild(&o, &runs, server, only, &after, work, global, out);
    let _ = fs::remove_dir_all(work);
    res
}

/// Check the key for the copy's bucket and store it for the time of the recovery.
fn connect_to_copy(bucket: &str, out: &mut OutputContext) -> Result<()> {
    if restic::is_local(bucket) {
        return Ok(());
    }
    let id = super::ask_secret("B2_ACCOUNT_ID", "ID of a key that reads the copy")?;
    let key = super::ask_secret("B2_ACCOUNT_KEY", "That key")?;
    let problems = super::b2::check_reader(bucket, &id, &key)?.problems;
    if !problems.is_empty() {
        // Not the moment to insist
        out.warn(format!(
            "Delete this key after the recovery: {}",
            problems.join("; ")
        ));
    }
    super::save_b2_key(Path::new(restic::B2_ENV), &id, &key)
}

struct ForgetKeys;

impl Drop for ForgetKeys {
    fn drop(&mut self) {
        forget_keys();
    }
}

fn forget_keys() {
    for f in [restic::PASSWORD_FILE, restic::B2_ENV] {
        let _ = fs::remove_file(f);
    }
}

/// `2026-12-01`, or a full time.
pub fn parse_before(v: &str) -> Result<DateTime<Utc>> {
    v.parse::<NaiveDate>()
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|t| t.and_utc())
        .or_else(|| super::parse_time(v))
        .ok_or_else(|| AwxError::InvalidArgs(format!("'{v}' is not a date such as 2026-12-01")))
}

/// What the end of a recovery depends on.
struct After {
    from_copy: bool,
    rotate_secrets: bool,
    /// Older backups than the newest are chosen after a break-in
    was_hacked: bool,
}

#[allow(clippy::too_many_arguments)]
fn rebuild(
    o: &super::Offsite,
    runs: &[Run],
    server: &Run,
    only: Option<&str>,
    after: &After,
    work: &Path,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let files = o
        .parts(server)?
        .files
        .ok_or_else(|| AwxError::NotFound("The server backup holds no files".to_string()))?;
    o.repo.restore(&files.id, work, &[])?;
    let staged_db = work.join(&STAGE[1..]).join("awxops.db");
    let db = StateDb::open(&staged_db)?;
    let all = db.list_sites()?;
    if let Some(d) = only {
        if !all.iter().any(|s| s.domain == d) {
            return Err(AwxError::SiteNotFound(d.to_string()));
        }
        for s in all.iter().filter(|s| s.domain != d) {
            db.delete_site(&s.domain)?;
        }
    }
    let sites = db.list_sites()?;

    // Everything that could stop this later, before the first change
    let installed = crate::stack::installed_php_versions();
    let mut missing: Vec<String> = sites
        .iter()
        .filter_map(|s| s.php_version.clone())
        .filter(|v| !installed.contains(v))
        .collect();
    missing.sort();
    missing.dedup();
    if !missing.is_empty() {
        return Err(AwxError::PreflightFailed(format!(
            "The sites need PHP {}, which is not installed here. See `awxops stack install --help`",
            missing.join(" and ")
        )));
    }
    out.info(format!(
        "Server configuration of {} UTC",
        server.time.format("%Y-%m-%d %H:%M")
    ));
    for s in &sites {
        let when = newest(runs, &site_key(s), |r| r.kind == "full")
            .map_or("NO GOOD BACKUP".to_string(), |r| {
                format!("{} UTC", r.time.format("%Y-%m-%d %H:%M"))
            });
        out.info(format!("  {}: {when}", s.domain));
    }
    confirm(
        global,
        "Rebuild these sites here? The old server must be switched off.",
    )?;

    db.close()?;
    copy_config(&work.join("etc/awxops"))?;
    let mut cfg = AwxConfig::load_default_path()?;
    cfg.backup.bucket = o.cfg.backup.bucket.clone();
    if after.from_copy {
        // New backups belong in a bucket of their own
        cfg.backup.enabled = false;
        cfg.backup.bucket = String::new();
    }
    cfg.save_to(Path::new(CONFIG_PATH))?;
    fs::copy(&staged_db, DB_PATH)?;
    fs::set_permissions(DB_PATH, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;

    let db = StateDb::open_default()?;
    let mut failed = Vec::new();
    for site in &sites {
        // Its emails and renewals would run here and on the old server
        db.set_cron_paused(&site.domain, true)?;
        let run = newest(runs, &site_key(site), |r| r.kind == "full");
        if let Err(e) = rebuild_site(o, site, run) {
            failed.push(format!("{}: {}", site.domain, full_message(&e)));
        } else {
            out.info(format!("{}: files and database restored", site.domain));
        }
    }
    let global_quiet = GlobalOpts {
        json: false,
        ..global.clone()
    };
    crate::site::handle_sync(&global_quiet, out)?;
    for site in &sites {
        if let Err(e) = settle(site) {
            failed.push(format!("{}: {}", site.domain, full_message(&e)));
        }
    }
    if after.rotate_secrets {
        for site in sites.iter().filter(|s| s.db_name.is_some()) {
            match rotate::rotate_site(site, &cfg, out) {
                Ok(r) => rotate::report(&r, out),
                Err(e) => failed.push(format!(
                    "{}: secrets not changed: {}",
                    site.domain,
                    full_message(&e)
                )),
            }
        }
        rotate::remind(out);
    }
    super::fail_if_any(&failed)?;
    let check = if after.was_hacked {
        "Look for traces of the break-in: sudo awxops monitor audit, and sudo awxops secure --vuln-check. Update what let the intruder in."
    } else {
        "Check each site, for example with an entry in your computer's hosts file."
    };
    let secrets = if after.was_hacked && !after.rotate_secrets {
        " First change every password that the old server knew: sudo awxops secure --rotate-secrets"
    } else {
        ""
    };
    super::answer(
        global,
        out,
        &format!(
            "Rebuilt {} site(s). Next:\n\
             1. {check}\n\
             2. Point DNS here.{secrets}\n\
             3. sudo awxops cron resume <domain> for each WordPress site.\n\
             4. {}",
            sites.len(),
            if after.from_copy {
                "Off-site backups are off. Set them up again with a new bucket: awxops backup b2-template".to_string()
            } else {
                format!("sudo systemctl enable --now {}", super::TIMER)
            }
        ),
        serde_json::json!({ "recovered": sites.iter().map(|s| &s.domain).collect::<Vec<_>>() }),
    );
    Ok(())
}

/// Everything but the backup keys, which were just typed in.
fn copy_config(from: &Path) -> Result<()> {
    let status = Command::new("cp")
        .args(["-a", "--no-preserve=links"])
        .arg(from.join("."))
        .arg("/etc/awxops/")
        .status()?;
    if status.success() {
        return Ok(());
    }
    Err(AwxError::Runtime(
        "Could not copy the configuration to /etc/awxops".to_string(),
    ))
}

fn rebuild_site(o: &super::Offsite, site: &SiteRecord, run: Option<&Run>) -> Result<()> {
    let base = PathBuf::from(format!("/var/www/{}", site.domain));
    for dir in [
        "htdocs",
        "tmp/wp",
        "tmp/wp-cli",
        "conf/nginx",
        "logs",
        "backups",
    ] {
        fs::create_dir_all(base.join(dir))?;
    }
    if let Some(user) = site.linux_user.as_deref() {
        if user != "www-data" {
            ensure_site_user(user)?;
        }
        ensure_site_tmp_permissions(&base, user)?;
    }
    if let (Some(name), Some(user)) = (&site.db_name, &site.db_user) {
        create_database(site, name, user)?;
    }
    if matches!(site.site_type.as_str(), "proxy" | "alias") {
        return Ok(());
    }
    let run = run.ok_or_else(|| AwxError::NotFound("there is no good backup".to_string()))?;
    let parts = o.parts(run)?;
    if let Some(ref files) = parts.files {
        o.repo.restore(&files.id, &base, &[])?;
        super::restore::remove_unsafe_entries(&base.join("htdocs"))?;
    }
    if let (Some(d), Some(name)) = (&parts.db, &site.db_name) {
        let dump = Path::new(WORK).join("db.sql");
        o.repo.dump_to(&d.id, &super::dump_path(d, site), &dump)?;
        super::restore::test_dump(&dump, crate::wp::is_wordpress(site))?;
        super::restore::replace_database(site, name, &dump)?;
        fs::remove_file(&dump)?;
    }
    Ok(())
}

fn create_database(site: &SiteRecord, name: &str, user: &str) -> Result<()> {
    let (_, pass) = super::restore::site_login(site)?;
    let pass = pass.replace('\\', "\\\\").replace('\'', "\\'");
    run_mariadb_admin_sql(&format!(
        "CREATE DATABASE IF NOT EXISTS `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci; \
         CREATE USER IF NOT EXISTS '{user}'@'localhost' IDENTIFIED BY '{pass}'; \
         GRANT ALL PRIVILEGES ON `{name}`.* TO '{user}'@'localhost';"
    ))
    .map(|_| ())
}

fn settle(site: &SiteRecord) -> Result<()> {
    harden::apply_permissions(site)?;
    if crate::wp::is_wordpress(site) {
        crate::site::enable_purge_worker(&site.domain)?;
        // Accept what was restored as the known state
        crate::security::baseline::check(site, true)?;
        crate::wp::SiteWp::prepare(site)?.run(&["option", "get", "siteurl"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_understood() {
        assert_eq!(
            parse_before("2026-12-01").unwrap().to_rfc3339(),
            "2026-12-01T00:00:00+00:00"
        );
        assert_eq!(
            parse_before("2026-12-01T02:00:00+02:00")
                .unwrap()
                .to_rfc3339(),
            "2026-12-01T00:00:00+00:00"
        );
        assert!(parse_before("yesterday").is_err());
    }
}
