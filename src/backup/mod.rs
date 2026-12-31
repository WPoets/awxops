//! Encrypted off-site backups in Backblaze B2, using restic (docs/08).

mod b2;
mod contents;
mod copy;
pub mod policy;
pub mod recover;
mod restic;
mod restore;

use std::collections::BTreeMap;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::{DateTime, Datelike, Utc};

use crate::cli::backup::{BackupSubcommand, PolicyArgs, RestoreArgs};
use crate::cli::GlobalOpts;
use crate::config::{AwxConfig, CONFIG_PATH};
use crate::db::{BackupPolicy, BackupRun, SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::monitor::alerts::Alerter;
use crate::os::systemd::enable_now;
use crate::os::users::require_root;
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::random_alnum;
use crate::util::tx::atomic_write_file;
use policy::{effective, site_key, Effective, Run, Size};
use restic::{Repo, Saved, Snapshot};

const TIMER: &str = "awxops-backup.timer";
/// Site key of the server's own configuration
const SERVER: &str = "server";
const STAGE: &str = "/var/lib/awxops/backup-stage";
const DAY: i64 = 86_400;
const B2_PRICE_PER_GB: f64 = 0.00695;
const B2_FREE_GB: f64 = 10.0;

/// Can be rebuilt, or is a backup already.
const EXCLUDES: [&str; 9] = [
    "wp-content/cache",
    "wp-content/upgrade",
    "wp-content/debug.log",
    "wp-content/updraft",
    "wp-content/ai1wm-backups",
    "wp-content/backwpup-*",
    "wp-content/uploads/backwpup-*",
    "node_modules",
    ".git",
];

struct Offsite {
    cfg: AwxConfig,
    db: StateDb,
    repo: Repo,
}

pub fn is_enabled(cfg: &AwxConfig) -> bool {
    cfg.backup.enabled
}

fn lock() -> Result<crate::util::lock::Lock> {
    crate::util::lock::acquire(Path::new("/run/awxops"), "backup", Duration::from_secs(5))
}

/// Handles every subcommand that isn't about local archives.
pub fn handle(
    command: BackupSubcommand,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    match command {
        BackupSubcommand::B2Template => {
            if global.json {
                out.print_json_ok(&serde_json::json!({ "template": b2::TEMPLATE }));
            } else {
                print!("{}", b2::TEMPLATE);
            }
            Ok(())
        }
        BackupSubcommand::Init { bucket, kit_out } => init(&bucket, &kit_out, global, out),
        BackupSubcommand::ConfirmKit => confirm_kit(global, out),
        BackupSubcommand::Policy(args) => set_policy(args, global, out),
        BackupSubcommand::Create {
            domain, protect, ..
        } => create(domain.as_deref(), protect, global, out),
        BackupSubcommand::Run => run(global, out),
        BackupSubcommand::List { domain, .. } => list(domain.as_deref(), global, out),
        BackupSubcommand::Restore(args) => restore_site(args, global, out),
        BackupSubcommand::Verify { domain } => verify(domain.as_deref(), global, out),
        BackupSubcommand::Status => status(global, out),
        BackupSubcommand::Resume { domain } => resume(domain.as_deref(), global, out),
        BackupSubcommand::Copy(args) => copy::handle(args.command, global, out),
        BackupSubcommand::ConfirmCopy => confirm_copy(global, out),
        BackupSubcommand::Recover {
            bucket,
            site,
            before,
            from_copy,
            rotate_secrets,
        } => recover::recover(
            &bucket,
            from_copy,
            site.as_deref(),
            before.as_deref(),
            rotate_secrets,
            global,
            out,
        ),
    }
}

fn plan(global: &GlobalOpts, out: &mut OutputContext, steps: &[&str]) -> bool {
    if global.dry_run {
        let steps: Vec<PlanStep> = steps
            .iter()
            .map(|s| PlanStep::Run {
                command: s.to_string(),
            })
            .collect();
        out.print_dry_run(&steps);
    }
    global.dry_run
}

/// What to do about a pause, up to the command that ends it.
const LOOK: &str = "Look into it, then run";
/// The same for a site that lost or changed most of its data, which may be intentional.
const ACCEPT: &str = "If you did not expect this, check the site first: you may need an old backup. If the change was intentional, accept it with";

/// Show `text` to people, or `json` to programs.
fn answer(global: &GlobalOpts, out: &mut OutputContext, text: &str, json: serde_json::Value) {
    if global.json {
        out.print_json_ok(&json);
    } else {
        out.info(text);
    }
}

/// A secret from the environment, or typed in without showing it.
fn ask_secret(name: &str, question: &str) -> Result<String> {
    if let Some(v) = std::env::var(name).ok().filter(|v| !v.trim().is_empty()) {
        return Ok(v.trim().to_string());
    }
    if !std::io::stdin().is_terminal() {
        return Err(AwxError::InvalidArgs(format!(
            "{question} is missing; set {name} in the environment"
        )));
    }
    eprint!("{question}: ");
    let _ = std::io::stderr().flush();
    let echo = |on: &str| {
        let _ = Command::new("stty").arg(on).status();
    };
    echo("-echo");
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    echo("echo");
    eprintln!();
    read?;
    let line = line.trim().to_string();
    if line.is_empty() {
        return Err(AwxError::InvalidArgs(format!("{question} is empty")));
    }
    Ok(line)
}

fn save_b2_key(path: &Path, id: &str, key: &str) -> Result<()> {
    if [id, key].iter().any(|v| v.contains(char::is_whitespace)) {
        return Err(AwxError::InvalidArgs(
            "The B2 key contains spaces".to_string(),
        ));
    }
    atomic_write_file(
        path,
        format!("B2_ACCOUNT_ID={id}\nB2_ACCOUNT_KEY={key}\n").as_bytes(),
        0o600,
    )
}

fn validate_bucket(bucket: &str) -> Result<()> {
    let valid = if restic::is_local(bucket) {
        !bucket.contains("..") && bucket.len() > 1
    } else {
        (6..=63).contains(&bucket.len())
            && !bucket.starts_with('-')
            && bucket
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if valid {
        Ok(())
    } else {
        Err(AwxError::InvalidArgs(format!(
            "'{bucket}' is not a B2 bucket name"
        )))
    }
}

/// Check the bucket and store the key. Asks for the key.
fn connect(bucket: &str) -> Result<()> {
    if restic::is_local(bucket) {
        return Ok(());
    }
    let id = ask_secret("B2_ACCOUNT_ID", "B2 key ID")?;
    let key = ask_secret("B2_ACCOUNT_KEY", "B2 application key")?;
    let problems = b2::check(bucket, &id, &key)?.problems;
    if !problems.is_empty() {
        return Err(AwxError::PreflightFailed(format!(
            "The B2 bucket or key is not safe for backups: {}. See `awxops backup b2-template`",
            problems.join("; ")
        )));
    }
    save_b2_key(Path::new(restic::B2_ENV), &id, &key)
}

fn init(bucket: &str, kit: &Path, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    validate_bucket(bucket)?;
    if !kit.is_absolute() {
        return Err(AwxError::InvalidArgs(
            "--kit-out needs an absolute path".to_string(),
        ));
    }
    if plan(
        global,
        out,
        &[
            &format!("check the bucket {bucket} and its key"),
            &format!("install restic {}", restic::VERSION),
            "create an encrypted repository in the bucket",
            &format!("write the recovery kit to {}", kit.display()),
            "back up the server and every site, then every 15 minutes whatever is due",
        ],
    ) {
        return Ok(());
    }
    require_root()?;
    let _lock = lock()?;
    let mut cfg = AwxConfig::load_default_path()?;
    if cfg.backup.enabled {
        return Err(AwxError::PreflightFailed(format!(
            "Off-site backups already go to {}",
            cfg.backup.bucket
        )));
    }
    if kit.exists() {
        return Err(AwxError::PreflightFailed(format!(
            "{} already exists",
            kit.display()
        )));
    }
    effective(&cfg.backup, None, false)?;
    out.info(format!(
        "Not backed up, because it can be rebuilt or is a backup already: {}. If a site keeps something important there, list it in [backup] include in {CONFIG_PATH}.",
        EXCLUDES.join(", ")
    ));
    if restic::is_local(bucket) {
        out.warn("This is a folder on this server, not an off-site backup: it is lost with the server. Use it for testing or for a mounted disk.");
    }
    connect(bucket)?;
    restic::install()?;
    cfg.backup.bucket = bucket.to_string();
    let password_file = Path::new(restic::PASSWORD_FILE);
    if !password_file.exists() {
        atomic_write_file(password_file, random_alnum(48).as_bytes(), 0o600)?;
    }
    let repo = Repo::open(&cfg.backup)?;
    // Fails if there already is one, so two servers can't share it by mistake
    if !repo.exists() {
        repo.init()?;
    }
    cfg.backup.enabled = true;
    // Before anything is stored that only this password can read
    write_kit(&cfg, kit)?;
    cfg.save_to(Path::new(CONFIG_PATH))?;

    let mut o = Offsite {
        db: StateDb::open_default()?,
        cfg,
        repo,
    };
    o.db.set_meta("backup_kit", &kit.display().to_string())?;
    o.db.delete_meta("backup_kit_confirmed")?;
    o.db.delete_meta("backup_copy_confirmed")?;
    enable_now(TIMER)?;
    out.info("Taking the first backup...");
    let failed = o.back_up_everything(false, out);
    answer(
        global,
        out,
        &format!(
            "Off-site backups are on.\n\nMove the recovery kit off this server now: {}\nWithout it, nobody can read the backups if this server is lost. Then run:\n  sudo awxops backup confirm-kit\n\nA backup only counts once a restore of it was tested. That happens for one site every 15 minutes from now on; see `sudo awxops backup status`.",
            kit.display()
        ),
        serde_json::json!({ "bucket": bucket, "kit": kit, "failed": failed }),
    );
    fail_if_any(&failed)
}

fn fail_if_any(failed: &[String]) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    Err(AwxError::ExternalCommandFailed {
        cmd: "awxops backup".to_string(),
        detail: failed.join("\n"),
    })
}

fn write_kit(cfg: &AwxConfig, path: &Path) -> Result<()> {
    let password = fs::read_to_string(restic::PASSWORD_FILE)?;
    let key_id = restic::read_b2_key().map_or("-".to_string(), |(id, _)| id);
    let text = format!(
        "awxops recovery kit, {date}\n\
         Keep this away from the server, for example in a password manager.\n\n\
         B2 bucket:           {bucket}\n\
         B2 key ID in use:    {key_id}\n\
         Repository password: {password}\n\
         awxops version:      {version}\n\
         restic version:      {restic}\n\n\
         The B2 key itself is not here. After losing the server, create a new one with your own\n\
         Backblaze login (`awxops backup b2-template` shows how) and delete the old one.\n\n\
         To rebuild the server, on a fresh one with the old one switched off:\n\
         \x20 sudo awxops stack install\n\
         \x20 sudo awxops backup recover --bucket={bucket}\n\n\
         To read the backups without awxops, with B2_ACCOUNT_ID and B2_ACCOUNT_KEY set:\n\
         \x20 restic -r b2:{bucket} snapshots\n",
        date = Utc::now().format("%Y-%m-%d"),
        bucket = cfg.backup.bucket,
        version = env!("CARGO_PKG_VERSION"),
        restic = restic::VERSION,
    );
    atomic_write_file(path, text.as_bytes(), 0o600)
}

fn confirm_kit(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if plan(
        global,
        out,
        &["note that the recovery kit is stored elsewhere"],
    ) {
        return Ok(());
    }
    let o = Offsite::open()?;
    if let Some(path) = o.db.get_meta("backup_kit")? {
        if Path::new(&path).exists() {
            return Err(AwxError::PreflightFailed(format!(
                "The kit is still on this server. Copy {path} somewhere safe, delete it here, and run this again"
            )));
        }
    }
    o.db.set_meta("backup_kit_confirmed", "1")?;
    answer(
        global,
        out,
        "The recovery kit is confirmed.",
        serde_json::json!({ "confirmed": true }),
    );
    Ok(())
}

/// The server can't see the copy: whoever takes it over must not learn where that is.
fn confirm_copy(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if plan(
        global,
        out,
        &["note that another machine copies these backups"],
    ) {
        return Ok(());
    }
    let o = Offsite::open()?;
    o.mark("backup_copy_confirmed", Utc::now())?;
    answer(
        global,
        out,
        "Noted. From now on, the machine that makes the copy reports problems with it.",
        serde_json::json!({ "confirmed": true }),
    );
    Ok(())
}

/// How one backup run ended.
struct Outcome {
    id: String,
    error: Option<String>,
}

impl Offsite {
    fn open() -> Result<Self> {
        require_root()?;
        let cfg = AwxConfig::load_default_path()?;
        if !cfg.backup.enabled {
            return Err(AwxError::PreflightFailed(
                "Off-site backups are not set up. Start with `awxops backup b2-template`"
                    .to_string(),
            ));
        }
        Ok(Self {
            db: StateDb::open_default()?,
            repo: Repo::open(&cfg.backup)?,
            cfg,
        })
    }

    fn sites(&self) -> Result<Vec<SiteRecord>> {
        Ok(self
            .db
            .list_sites()?
            .into_iter()
            .filter(|s| !matches!(s.site_type.as_str(), "proxy" | "alias"))
            .collect())
    }

    fn policy(&self, site: &SiteRecord) -> Result<(Option<BackupPolicy>, Effective)> {
        let own = self.db.get_backup_policy(&site_key(site))?;
        let e = effective(&self.cfg.backup, own.as_ref(), site.woo_profile)?;
        Ok((own, e))
    }

    /// Back up one site: `full` or `db`.
    fn back_up_site(&self, site: &SiteRecord, kind: &str, protect: bool) -> Outcome {
        let key = site_key(site);
        self.record(&key, &site.domain, kind, |id| {
            let _lock = crate::util::lock::site_data(&site.slug)?;
            let mut tags = vec![
                format!("run:{id}"),
                format!("site-id:{key}"),
                format!("site:{}", site.slug),
                format!("domain:{}", site.domain),
                format!("type:{kind}"),
            ];
            if protect {
                tags.push("protect".to_string());
            }
            let mut size = Size::default();
            let mut added = 0;
            let mut unmodified = None;
            let mut incomplete = false;
            let media = contents::media(site);
            // The database first: a file that arrives in between is then only an extra file
            if let Some(ref name) = site.db_name {
                let saved = self.save_database(site, name, &tags)?;
                size.db_bytes = saved.summary.total_bytes_processed;
                added += saved.summary.data_added_packed;
            }
            if kind == "full" {
                let base = PathBuf::from(format!("/var/www/{}", site.domain));
                let paths: Vec<String> = ["htdocs", "conf/nginx"]
                    .iter()
                    .filter(|p| base.join(p).is_dir())
                    .map(|p| p.to_string())
                    .collect();
                if !paths.is_empty() {
                    let mut tags = tags.clone();
                    tags.push("part:files".to_string());
                    let saved = self
                        .repo
                        .save_files(&base, &paths, &self.excludes(), &tags)?;
                    size.files = saved.summary.total_files_processed;
                    size.bytes = saved.summary.total_bytes_processed;
                    added += saved.summary.data_added_packed;
                    unmodified = Some(saved.summary.files_unmodified);
                    incomplete = saved.incomplete;
                    self.note_contents(site, &key, &saved.summary.snapshot_id, media);
                }
            }
            if incomplete {
                return Err(AwxError::Runtime(
                    "some files could not be read, so this backup is incomplete".to_string(),
                ));
            }
            let record = serde_json::json!({
                "run": id, "site_key": key, "domain": site.domain, "kind": kind,
                "files": size.files, "bytes": size.bytes, "db_bytes": size.db_bytes,
                "awxops": env!("CARGO_PKG_VERSION"),
            });
            self.save_record(&record, &tags)?;
            self.watch_for_losses(site, &key, kind, size, unmodified)?;
            Ok((size, added))
        })
    }

    /// Remember what a backup does not hold, or not reliably.
    fn note_contents(
        &self,
        site: &SiteRecord,
        key: &str,
        snapshot: &str,
        media: Result<Vec<String>>,
    ) {
        let found = media.and_then(|m| contents::check(site, &self.repo, snapshot, m));
        let mut notes = contents::unsafe_tables(site);
        let left_out = format!("backup_left_out:{key}");
        match found {
            Ok(c) => {
                if let Some(why) = c.left_out {
                    if self.is_due(&left_out, 30, Utc::now()) {
                        self.alert("critical", &format!("{}: {why}", site.domain));
                        let _ = self.mark(&left_out, Utc::now());
                    }
                    notes.push(why);
                } else {
                    let _ = self.db.delete_meta(&left_out);
                }
                notes.extend(c.gone);
            }
            Err(e) => notes.push(format!(
                "could not check that every media file is in the backup: {}",
                full_message(&e)
            )),
        }
        let _ = self.db.set_meta(
            &format!("backup_notes:{key}"),
            &serde_json::to_string(&notes).unwrap_or_default(),
        );
    }

    fn notes(&self, key: &str) -> Vec<String> {
        self.db
            .get_meta(&format!("backup_notes:{key}"))
            .ok()
            .flatten()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn save_database(&self, site: &SiteRecord, name: &str, tags: &[String]) -> Result<Saved> {
        let mut tags = tags.to_vec();
        tags.push("part:db".to_string());
        self.repo.save_output(
            &format!("db/{}.sql", site.slug),
            &[
                "mariadb-dump",
                "--single-transaction",
                "--quick",
                "--routines",
                "--triggers",
                "--events",
                "--hex-blob",
                "--skip-dump-date",
                name,
            ],
            &tags,
        )
    }

    /// The last step of a good run. Without it, the run counts as partial.
    fn save_record(&self, record: &serde_json::Value, tags: &[String]) -> Result<()> {
        let mut tags = tags.to_vec();
        tags.push("part:record".to_string());
        self.repo
            .save_bytes("record.json", record.to_string().as_bytes(), &tags)
            .map(|_| ())
    }

    fn excludes(&self) -> Vec<String> {
        let b = &self.cfg.backup;
        EXCLUDES
            .iter()
            .map(|e| e.to_string())
            .chain(b.exclude.iter().cloned())
            // restic reads `!` as "back it up after all"
            .chain(
                b.include
                    .iter()
                    .filter(|i| !i.starts_with('/'))
                    .map(|i| format!("!{i}")),
            )
            .collect()
    }

    /// Stop deleting old backups when a site lost most of its data: they may be needed.
    fn watch_for_losses(
        &self,
        site: &SiteRecord,
        key: &str,
        kind: &str,
        size: Size,
        unmodified: Option<i64>,
    ) -> Result<()> {
        let Some(before) = self.db.last_backup_run(key, Some(kind))? else {
            return Ok(());
        };
        let old = Size {
            files: before.files,
            bytes: before.bytes,
            db_bytes: before.db_bytes,
        };
        if let Some(why) = policy::suspicious(old, size, unmodified) {
            self.pause_with(key, &format!("{}: {why}", site.domain), ACCEPT)?;
        }
        Ok(())
    }

    fn pause(&self, key: &str, why: &str) -> Result<()> {
        self.pause_with(key, why, LOOK)
    }

    /// `advice` leads up to the command that ends the pause.
    fn pause_with(&self, key: &str, why: &str, advice: &str) -> Result<()> {
        if self.db.get_meta(&format!("backup_paused:{key}"))?.is_some() {
            return Ok(());
        }
        self.db.set_meta(&format!("backup_paused:{key}"), why)?;
        let what = if key == SERVER {
            String::new()
        } else {
            format!(" {}", why.split(':').next().unwrap_or_default())
        };
        self.alert(
            "critical",
            &format!("Old backups are not deleted for now, because something looks wrong. {why}. {advice}: sudo awxops backup resume{what}"),
        );
        Ok(())
    }

    fn alert(&self, severity: &str, message: &str) {
        Alerter::new(&self.cfg, &self.db).send(message, severity, "backup", message);
    }

    fn back_up_server(&self) -> Outcome {
        self.record(SERVER, "", SERVER, |id| {
            let stage = Path::new(STAGE);
            let _ = fs::remove_dir_all(stage);
            fs::create_dir_all(stage)?;
            fs::set_permissions(stage, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
            self.db.copy_to(&stage.join("awxops.db"))?;
            let mut paths = vec!["etc/awxops".to_string(), STAGE[1..].to_string()];
            // Folders outside the sites
            for extra in self
                .cfg
                .backup
                .include
                .iter()
                .filter(|i| i.starts_with('/'))
            {
                if Path::new(extra).exists() {
                    paths.push(extra[1..].to_string());
                } else {
                    self.alert(
                        "warn",
                        &format!("{extra} in [backup] include does not exist"),
                    );
                }
            }
            let tags = vec![
                format!("run:{id}"),
                format!("site-id:{SERVER}"),
                format!("type:{SERVER}"),
            ];
            let mut with_part = tags.clone();
            with_part.push("part:files".to_string());
            let saved = self.repo.save_files(
                Path::new("/"),
                &paths,
                // The keys of the backup itself
                &[
                    "/etc/awxops/secrets/backup-*".to_string(),
                    copy::DIR.to_string(),
                ],
                &with_part,
            );
            let _ = fs::remove_dir_all(stage);
            let saved = saved?;
            if saved.incomplete {
                return Err(AwxError::Runtime(
                    "some files could not be read".to_string(),
                ));
            }
            self.save_record(&serde_json::json!({ "run": id, "kind": SERVER }), &tags)?;
            Ok((
                Size {
                    files: saved.summary.total_files_processed,
                    bytes: saved.summary.total_bytes_processed,
                    db_bytes: 0,
                },
                saved.summary.data_added_packed,
            ))
        })
    }

    /// Keep track of one piece of work in the local database.
    fn record(
        &self,
        key: &str,
        domain: &str,
        kind: &str,
        work: impl FnOnce(&str) -> Result<(Size, i64)>,
    ) -> Outcome {
        let started = Utc::now();
        let id = format!(
            "{}-{}",
            started.format("%Y%m%dT%H%M%SZ"),
            random_alnum(4).to_ascii_lowercase()
        );
        let mut run = BackupRun {
            id: id.clone(),
            site_key: key.to_string(),
            domain: domain.to_string(),
            kind: kind.to_string(),
            status: "running".to_string(),
            started_at: started.to_rfc3339(),
            ..Default::default()
        };
        let res = self.db.save_backup_run(&run).and_then(|()| work(&id));
        run.finished_at = Some(Utc::now().to_rfc3339());
        match res {
            Ok((size, added)) => {
                run.status = "ok".to_string();
                run.files = size.files;
                run.bytes = size.bytes;
                run.db_bytes = size.db_bytes;
                run.bytes_added = added;
            }
            Err(e) => {
                run.status = "failed".to_string();
                run.error = Some(full_message(&e));
            }
        }
        let _ = self.db.save_backup_run(&run);
        Outcome {
            id,
            error: run.error,
        }
    }

    /// Returns what failed.
    fn back_up_everything(&mut self, protect: bool, out: &mut OutputContext) -> Vec<String> {
        let mut failed = Vec::new();
        let now = Utc::now();
        if let Some(e) = self.back_up_server().error {
            failed.push(format!("server configuration: {e}"));
        } else {
            let _ = self.mark("backup_server", now);
            let _ = self.db.set_meta("backup_server_hash", &self.server_hash());
        }
        for site in self.sites().unwrap_or_default() {
            let o = self.back_up_site(&site, "full", protect);
            match o.error {
                Some(e) => failed.push(format!("{}: {e}", site.domain)),
                None => {
                    out.info(format!("{}: backed up as {}", site.domain, o.id));
                    self.show_notes(&site, out);
                    let _ = self.schedule_after(&site, now, now);
                }
            }
        }
        failed
    }

    fn show_notes(&self, site: &SiteRecord, out: &mut OutputContext) {
        for n in self.notes(&site_key(site)) {
            out.warn(format!("{}: {n}", site.domain));
        }
    }

    /// Plan the next scheduled run, unless one is planned already.
    fn schedule_after(
        &self,
        site: &SiteRecord,
        scheduled: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let (own, e) = self.policy(site)?;
        let mut p = own.unwrap_or_else(|| BackupPolicy {
            site_key: site_key(site),
            domain: site.domain.clone(),
            ..Default::default()
        });
        let planned = p.next_run_at.as_deref().and_then(parse_time);
        if planned.is_none_or(|t| t <= now) {
            p.next_run_at = Some(policy::next_run(scheduled, e.every_hours, now).to_rfc3339());
        }
        p.failures = 0;
        self.db.save_backup_policy(&p)
    }

    fn mark(&self, key: &str, at: DateTime<Utc>) -> Result<()> {
        self.db.set_meta(key, &at.to_rfc3339())
    }

    fn marked(&self, key: &str) -> Option<DateTime<Utc>> {
        self.db
            .get_meta(key)
            .ok()
            .flatten()
            .and_then(|t| parse_time(&t))
    }

    /// Whether something that happens every `days` is due.
    fn is_due(&self, key: &str, days: i64, now: DateTime<Utc>) -> bool {
        self.marked(key)
            .is_none_or(|t| (now - t).num_seconds() >= days * DAY)
    }

    /// Changes whenever a site, policy or setting does.
    fn server_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(fs::read(CONFIG_PATH).unwrap_or_default());
        for s in self.db.list_sites().unwrap_or_default() {
            h.update(serde_json::to_vec(&s).unwrap_or_default());
            if let Ok(Some(mut p)) = self.db.get_backup_policy(&site_key(&s)) {
                p.next_run_at = None;
                p.failures = 0;
                h.update(serde_json::to_vec(&p).unwrap_or_default());
            }
        }
        hex::encode(h.finalize())
    }

    /// All runs in the repository, newest first.
    fn runs(&self) -> Result<Vec<Run>> {
        Ok(group_runs(&self.repo.snapshots()?))
    }

    /// Pause all deleting if the bucket, the key or this server's clock can't be trusted.
    fn check_bucket(&self, now: DateTime<Utc>) -> Result<()> {
        let mut real = None;
        if !restic::is_local(&self.cfg.backup.bucket) {
            let (id, key) = restic::read_b2_key()?;
            let c = b2::check(&self.cfg.backup.bucket, &id, &key)?;
            real = c.time;
            if !c.problems.is_empty() {
                self.pause(
                    SERVER,
                    &format!("The backup bucket changed: {}", c.problems.join("; ")),
                )?;
            }
        }
        match wrong_clock(self.marked("backup_maintenance"), real, now) {
            Some(why) => self.pause(SERVER, &why),
            None => Ok(()),
        }
    }

    /// Delete expired backups and check the repository.
    fn maintain(&self, now: DateTime<Utc>) -> Result<()> {
        self.check_bucket(now)?;
        if self
            .db
            .get_meta(&format!("backup_paused:{SERVER}"))?
            .is_none()
        {
            let sites = self.sites()?;
            let mut by_site: BTreeMap<String, Vec<Run>> = BTreeMap::new();
            for r in self.runs()? {
                by_site.entry(r.site_key.clone()).or_default().push(r);
            }
            let mut gone: Vec<String> = Vec::new();
            for (key, runs) in &by_site {
                if self.db.get_meta(&format!("backup_paused:{key}"))?.is_some() {
                    continue;
                }
                let e = effective(
                    &self.cfg.backup,
                    self.db.get_backup_policy(key)?.as_ref(),
                    false,
                )?;
                let active = key == SERVER || sites.iter().any(|s| site_key(s) == *key);
                let ids = policy::expired(runs, &e, active, now);
                gone.extend(
                    runs.iter()
                        .filter(|r| ids.contains(&r.id))
                        .flat_map(|r| r.snapshots.clone()),
                );
            }
            self.repo.forget(&gone)?;
            self.repo.prune()?;
        }
        if let Err(e) = self.repo.check(Some(&weekly_part(now))) {
            self.pause(
                SERVER,
                &format!(
                    "The backup repository did not pass its check: {}",
                    full_message(&e)
                ),
            )?;
        }
        self.mark("backup_maintenance", now)
    }

    /// Restore a site's newest backup in private, to prove that it works.
    fn test_restore(&self, site: &SiteRecord) -> Outcome {
        let key = site_key(site);
        self.record(&key, &site.domain, "test_restore", |_| {
            let runs = self.runs()?;
            let run = newest(&runs, &key, |r| r.kind == "full")
                .ok_or_else(|| AwxError::NotFound("there is no good backup yet".to_string()))?;
            let stage = PathBuf::from(format!("/var/lib/awxops/restore-test/{}", site.slug));
            let _ = fs::remove_dir_all(&stage);
            fs::create_dir_all(&stage)?;
            fs::set_permissions(&stage, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
            let res = self.test_run(site, run, &stage);
            let _ = fs::remove_dir_all(&stage);
            res.map(|()| (Size::default(), 0))
        })
    }

    fn test_run(&self, site: &SiteRecord, run: &Run, stage: &Path) -> Result<()> {
        let parts = self.parts(run)?;
        if let Some(ref db) = parts.db {
            // The dump, and the database that is made from it
            need_space(stage, db.summary.total_bytes_processed * 3)?;
            let dump = stage.join("db.sql");
            self.repo.dump_to(&db.id, &dump_path(db, site), &dump)?;
            restore::test_dump(&dump, crate::wp::is_wordpress(site))?;
        }
        if let Some(ref files) = parts.files {
            let sample = self.repo.sample_files(&files.id, 20)?;
            if !sample.is_empty() {
                self.repo.restore(&files.id, stage, &sample)?;
            }
        }
        Ok(())
    }

    fn parts(&self, run: &Run) -> Result<Parts> {
        parts_of(&self.repo, run)
    }
}

fn parts_of(repo: &Repo, run: &Run) -> Result<Parts> {
    let all = repo.snapshots()?;
    let part = |name: &str| {
        all.iter()
            .find(|s| run.snapshots.contains(&s.id) && s.tag("part") == Some(name))
            .cloned()
    };
    Ok(Parts {
        db: part("db"),
        files: part("files"),
    })
}

/// The part of the repository whose data is read this week. A year covers all of it.
fn weekly_part(now: DateTime<Utc>) -> String {
    format!("{}/52", (now.iso_week().week() - 1) % 52 + 1)
}

/// Deleting old backups by a wrong clock could delete good ones. `last` is the time of the
/// previous run, and `real` the time according to somebody else.
fn wrong_clock(
    last: Option<DateTime<Utc>>,
    real: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<String> {
    if last.is_some_and(|t| t > now) {
        return Some("the clock went backwards".to_string());
    }
    let off = (now - real?).num_minutes();
    (off.abs() > 60).then(|| {
        format!(
            "the clock is {} minutes {} Backblaze's",
            off.abs(),
            if off > 0 { "ahead of" } else { "behind" }
        )
    })
}

struct Parts {
    db: Option<Snapshot>,
    files: Option<Snapshot>,
}

impl Parts {
    /// Disk space for the files, and for `copies` of the database.
    fn bytes(&self, copies: i64) -> i64 {
        let size = |s: &Option<Snapshot>| s.as_ref().map_or(0, |s| s.summary.total_bytes_processed);
        size(&self.files) + size(&self.db) * copies
    }
}

/// The dump's path in its snapshot. The slug can differ after a site was created again.
fn dump_path(snapshot: &Snapshot, site: &SiteRecord) -> String {
    format!("/db/{}.sql", snapshot.tag("site").unwrap_or(&site.slug))
}

fn full_message(e: &AwxError) -> String {
    match e.detail() {
        Some(d) if !d.is_empty() && !e.to_string().contains(d) => format!("{e}: {d}"),
        _ => e.to_string(),
    }
}

fn parse_time(t: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(t).ok().map(|t| t.to_utc())
}

fn need_space(dir: &Path, bytes: i64) -> Result<()> {
    let stat = nix::sys::statvfs::statvfs(dir)
        .map_err(|e| AwxError::Runtime(format!("Cannot read the free space: {e}")))?;
    let free = stat.blocks_available() as u64 * stat.fragment_size() as u64;
    if (bytes.max(0) as u64) < free {
        return Ok(());
    }
    Err(AwxError::PreflightFailed(format!(
        "This needs {} MB of free disk space, and there are {} MB",
        bytes >> 20,
        free >> 20
    )))
}

fn group_runs(snapshots: &[Snapshot]) -> Vec<Run> {
    let mut runs: BTreeMap<String, Run> = BTreeMap::new();
    for s in snapshots {
        let (Some(id), Some(key)) = (s.tag("run"), s.tag("site-id")) else {
            continue;
        };
        let run = runs.entry(id.to_string()).or_insert_with(|| Run {
            id: id.to_string(),
            site_key: key.to_string(),
            domain: s.tag("domain").unwrap_or_default().to_string(),
            kind: s.tag("type").unwrap_or_default().to_string(),
            time: s.time,
            ok: false,
            protected: false,
            snapshots: Vec::new(),
        });
        run.time = run.time.min(s.time);
        run.ok |= s.tag("part") == Some("record");
        run.protected |= s.tags.iter().any(|t| t == "protect");
        run.snapshots.push(s.id.clone());
    }
    let mut runs: Vec<Run> = runs.into_values().collect();
    runs.sort_by_key(|r| std::cmp::Reverse(r.time));
    runs
}

fn newest<'a>(runs: &'a [Run], key: &str, wanted: impl Fn(&Run) -> bool) -> Option<&'a Run> {
    runs.iter().find(|r| r.ok && r.site_key == key && wanted(r))
}

fn create(
    domain: Option<&str>,
    protect: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let what = domain.unwrap_or("the server and every site");
    if plan(global, out, &[&format!("back up {what} off-site")]) {
        return Ok(());
    }
    let mut o = Offsite::open()?;
    let _lock = lock()?;
    o.repo.unlock_stale()?;
    let failed = match domain {
        None => o.back_up_everything(protect, out),
        Some(d) => {
            let site = o.db.get_site_required(d)?;
            let outcome = o.back_up_site(&site, "full", protect);
            if outcome.error.is_none() {
                out.info(format!("{d}: backed up as {}", outcome.id));
                o.show_notes(&site, out);
            }
            outcome
                .error
                .map(|e| format!("{d}: {e}"))
                .into_iter()
                .collect()
        }
    };
    fail_if_any(&failed)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "backed_up": what }));
    }
    Ok(())
}

/// A protected off-site backup before `awxops update` changes a site.
pub fn before_update(site: &SiteRecord) -> Result<()> {
    let o = Offsite::open()?;
    let _lock = lock()?;
    match o.back_up_site(site, "full", true).error {
        None => Ok(()),
        Some(e) => Err(AwxError::Runtime(format!("off-site backup: {e}"))),
    }
}

/// One pass of the scheduler: whatever is due.
fn run(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if plan(global, out, &["back up and check whatever is due"]) {
        return Ok(());
    }
    require_root()?;
    let db = StateDb::open_default()?;
    let cfg = AwxConfig::load_default_path()?;
    for (message, fine) in restore::undo_interrupted(&db) {
        let severity = if fine { "warn" } else { "critical" };
        out.warn(&message);
        Alerter::new(&cfg, &db).send(&message, severity, "backup", &message);
    }
    restore::clean_up(&db.list_sites()?);
    if !cfg.backup.enabled {
        out.info("Off-site backups are not set up.");
        return Ok(());
    }
    let Ok(_lock) = lock() else {
        out.info("Another backup is still running.");
        return Ok(());
    };
    let o = Offsite::open()?;
    let now = Utc::now();
    let mut failed: Vec<String> = Vec::new();
    o.repo.unlock_stale()?;

    if o.is_due("backup_bucket_check", 1, now) {
        match o.check_bucket(now) {
            Ok(()) => o.mark("backup_bucket_check", now)?,
            Err(e) => failed.push(format!("bucket check: {}", full_message(&e))),
        }
    }
    let hash = o.server_hash();
    if o.is_due("backup_server", 1, now)
        || o.db.get_meta("backup_server_hash")?.as_ref() != Some(&hash)
    {
        match o.back_up_server().error {
            None => {
                o.mark("backup_server", now)?;
                o.db.set_meta("backup_server_hash", &hash)?;
            }
            Some(e) => {
                failed.push(format!("server configuration: {e}"));
                if o.is_due("backup_server", 2, now) {
                    o.alert(
                        "critical",
                        &format!("The server configuration could not be backed up: {e}"),
                    );
                }
            }
        }
    }
    for site in o.sites()? {
        if let Err(e) = scheduled_site(&o, &site, now, out) {
            failed.push(format!("{}: {}", site.domain, full_message(&e)));
        }
    }
    // Each site's turn comes once a month
    for site in o.sites()? {
        let key = format!("backup_test:{}", site_key(&site));
        let has_backup =
            o.db.last_backup_run(&site_key(&site), Some("full"))?
                .is_some();
        if !has_backup || !o.is_due(&key, 30, now) {
            continue;
        }
        if let Some(e) = o.test_restore(&site).error {
            failed.push(format!("{}: test restore: {e}", site.domain));
            // Try again in a week
            o.mark(&key, now - chrono::Duration::days(23))?;
            if e.contains("free disk space") {
                o.alert(
                    "warn",
                    &format!("The backup of {} was not tested: {e}", site.domain),
                );
            } else {
                o.pause(
                    &site_key(&site),
                    &format!("{}: a test restore failed: {e}", site.domain),
                )?;
            }
        } else {
            o.mark(&key, now)?;
        }
        break;
    }
    if o.is_due("backup_maintenance", 7, now)
        || o.marked("backup_maintenance").is_some_and(|t| t > now)
    {
        if o.marked("backup_maintenance").is_none() {
            // Nothing can have expired yet
            o.mark("backup_maintenance", now)?;
        } else if !clock_is_synchronized() {
            o.alert(
                "warn",
                "Old backups were not cleaned up, because the server's clock is not synchronized",
            );
        } else if let Err(e) = o.maintain(now) {
            let message = format!(
                "The weekly clean-up of backups failed: {}",
                full_message(&e)
            );
            o.alert("critical", &message);
            failed.push(message);
        }
    }
    if failed.is_empty() {
        heartbeat(&o.cfg.backup.heartbeat_url_env, out);
    }
    for f in &failed {
        out.warn(f);
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({ "failed": failed }));
    }
    fail_if_any(&failed)
}

fn clock_is_synchronized() -> bool {
    Command::new("timedatectl")
        .args(["show", "-p", "NTPSynchronized", "--value"])
        .output()
        .map_or(true, |o| String::from_utf8_lossy(&o.stdout).trim() != "no")
}

/// Tell an outside service that backups are running. It notices when this stops.
fn heartbeat(variable: &str, out: &mut OutputContext) {
    let Some(url) = crate::monitor::alerts::secret(variable) else {
        return;
    };
    if crate::util::http::get_text(&url, 64 * 1024).is_err() {
        out.warn(format!("The heartbeat in {variable} could not be sent"));
    }
}

fn scheduled_site(
    o: &Offsite,
    site: &SiteRecord,
    now: DateTime<Utc>,
    out: &mut OutputContext,
) -> Result<()> {
    let (own, e) = o.policy(site)?;
    let key = site_key(site);
    let planned = own
        .as_ref()
        .and_then(|p| p.next_run_at.as_deref())
        .and_then(parse_time);
    if planned.is_none_or(|t| t <= now) {
        let outcome = o.back_up_site(site, "full", false);
        let Some(error) = outcome.error else {
            o.schedule_after(site, planned.unwrap_or(now), now)?;
            if let Some(ref v) = e.heartbeat_url_env {
                heartbeat(v, out);
            }
            return Ok(());
        };
        let mut p = own.unwrap_or_else(|| BackupPolicy {
            site_key: key,
            domain: site.domain.clone(),
            ..Default::default()
        });
        p.failures += 1;
        if p.failures <= 2 {
            p.next_run_at = Some((now + chrono::Duration::minutes(30)).to_rfc3339());
        } else {
            o.alert(
                "critical",
                &format!(
                    "The off-site backup of {} failed 3 times: {error}",
                    site.domain
                ),
            );
            p.failures = 0;
            p.next_run_at =
                Some(policy::next_run(planned.unwrap_or(now), e.every_hours, now).to_rfc3339());
        }
        o.db.save_backup_policy(&p)?;
        return Err(AwxError::Runtime(error));
    }
    if let Some(hours) = e.db_every_hours.filter(|_| site.db_name.is_some()) {
        let last =
            o.db.last_backup_run(&key, None)?
                .and_then(|r| parse_time(&r.started_at));
        if last.is_none_or(|t| (now - t).num_hours() >= hours) {
            if let Some(error) = o.back_up_site(site, "db", false).error {
                return Err(AwxError::Runtime(error));
            }
        }
    }
    Ok(())
}

/// What is still missing before the backups can save this server from a failed disk or an
/// intruder. A backup only counts after a restore of it was tested.
pub fn missing(cfg: &AwxConfig, db: &StateDb, now: DateTime<Utc>) -> Vec<String> {
    if !cfg.backup.enabled {
        return vec!["There are no off-site backups. If this server fails or is hacked, its sites can't be rebuilt. `awxops backup b2-template` shows what to create; then run: sudo awxops backup init".to_string()];
    }
    let mut out = Vec::new();
    let noted = |key: &str| db.get_meta(key).ok().flatten().is_some();
    if !noted("backup_kit_confirmed") {
        out.push("The recovery kit is not confirmed. If this server is lost, nobody can read the backups. Move the kit elsewhere and run: sudo awxops backup confirm-kit".to_string());
    }
    if restic::is_local(&cfg.backup.bucket) {
        out.push("The backups are on this server, so they are lost with it.".to_string());
    }
    if !noted("backup_copy_confirmed") {
        out.push("There is no independent copy: whoever takes over this server could delete every backup, and after 30 days nobody can get them back. `awxops backup copy b2-template` shows how to set one up on another machine; then run: sudo awxops backup confirm-copy".to_string());
    }
    let is_older = |t: &str, days: i64| parse_time(t).is_none_or(|t| (now - t).num_days() >= days);
    let untested: Vec<String> = db
        .list_sites()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !matches!(s.site_type.as_str(), "proxy" | "alias"))
        // The first test follows the first backup
        .filter(|s| is_older(&s.created_at, 2))
        .filter(|s| {
            let test = db.last_backup_run(&site_key(s), Some("test_restore"));
            // Each site's turn comes every 30 days
            test.ok()
                .flatten()
                .is_none_or(|r| is_older(&r.started_at, 45))
        })
        .map(|s| s.domain)
        .collect();
    if !untested.is_empty() {
        out.push(format!(
            "Not proven to work: no restore was tested in the last 45 days for {}. Run: sudo awxops backup verify",
            untested.join(", ")
        ));
    }
    out
}

/// Messages for sites whose newest good backup is too old. Used by the monitor.
pub fn overdue(cfg: &AwxConfig, db: &StateDb, now: DateTime<Utc>) -> Vec<(String, String)> {
    if !cfg.backup.enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    for site in db.list_sites().unwrap_or_default() {
        if matches!(site.site_type.as_str(), "proxy" | "alias") {
            continue;
        }
        let key = site_key(&site);
        let own = db.get_backup_policy(&key).ok().flatten();
        let Ok(e) = effective(&cfg.backup, own.as_ref(), site.woo_profile) else {
            continue;
        };
        let limit = policy::max_age_hours(&cfg.backup, e.every_hours);
        let last = db
            .last_backup_run(&key, Some("full"))
            .ok()
            .flatten()
            .and_then(|r| parse_time(&r.started_at));
        // A new site has until the same limit for its first one
        let Some(since) = last.or_else(|| parse_time(&site.created_at)) else {
            continue;
        };
        let age = (now - since).num_hours();
        if age >= limit {
            let what = if last.is_some() {
                format!("is {age} hours old")
            } else {
                "does not exist".to_string()
            };
            out.push((
                format!("backup_age_{}", site.domain),
                format!("The newest good off-site backup of {} {what}; expected every {}. See: sudo awxops backup status", site.domain, e.frequency),
            ));
        }
    }
    out
}

fn list(domain: Option<&str>, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let o = Offsite::open()?;
    let runs: Vec<Run> = o
        .runs()?
        .into_iter()
        .filter(|r| domain.is_none_or(|d| d == r.domain))
        .collect();
    print_runs(&runs, None, global, out);
    Ok(())
}

fn print_runs(runs: &[Run], domain: Option<&str>, global: &GlobalOpts, out: &mut OutputContext) {
    let runs: Vec<&Run> = runs
        .iter()
        .filter(|r| domain.is_none_or(|d| d == r.domain))
        .collect();
    if global.json {
        out.print_json_ok(&runs);
        return;
    }
    for r in &runs {
        let name = if r.kind == SERVER {
            "(server)"
        } else {
            &r.domain
        };
        let mut notes = Vec::new();
        if !r.ok {
            notes.push("INCOMPLETE");
        }
        if r.protected {
            notes.push("protected");
        }
        out.info(format!(
            "{}  {:<6} {name}  {} UTC  {}",
            r.id,
            r.kind,
            r.time.format("%Y-%m-%d %H:%M"),
            notes.join(", ")
        ));
    }
    if runs.is_empty() {
        out.info("No off-site backups.");
    }
}

/// Put a backup in an empty folder, without running anything in it.
fn restore_to_folder(
    repo: &Repo,
    run: &Run,
    parts: &Parts,
    target: &Path,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if target.exists() && fs::read_dir(target)?.next().is_some() {
        return Err(AwxError::PreflightFailed(format!(
            "{} is not empty",
            target.display()
        )));
    }
    fs::create_dir_all(target)?;
    fs::set_permissions(target, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    need_space(target, parts.bytes(1))?;
    if let Some(ref f) = parts.files {
        repo.restore(&f.id, target, &[])?;
        warn_removed(&restore::remove_unsafe_entries(target)?, out);
    }
    if let Some(ref d) = parts.db {
        let path = format!("/db/{}.sql", d.tag("site").unwrap_or_default());
        repo.dump_to(&d.id, &path, &target.join("db.sql"))?;
    }
    answer(
        global,
        out,
        &format!("Backup {} is in {}", run.id, target.display()),
        serde_json::json!({ "run": run.id, "target": target }),
    );
    Ok(())
}

fn restore_site(args: RestoreArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let domain = &args.domain;
    let live = args.target.is_none();
    let (want_files, want_db) = (!args.db, !args.files);
    let before = args.before.as_deref().map(recover::parse_before);
    let before = before.transpose()?;
    if plan(
        global,
        out,
        &[
            &format!("find the backup of {domain} and check it in a private folder"),
            &if live {
                format!("back up {domain} locally, then switch the backup in")
            } else {
                "leave it in the target folder".to_string()
            },
        ],
    ) {
        return Ok(());
    }
    let o = Offsite::open()?;
    let runs = o.runs()?;
    let site = o.db.get_site(domain)?;
    let key = site.as_ref().map(site_key);
    let run = match args.snapshot {
        Some(ref id) => runs
            .iter()
            .find(|r| r.id == *id && r.domain == *domain)
            .ok_or_else(|| AwxError::NotFound(format!("No backup {id} of {domain}")))?,
        None => runs
            .iter()
            .filter(|r| r.ok && r.domain == *domain)
            .filter(|r| before.is_none_or(|b| r.time < b))
            .filter(|r| key.as_ref().is_none_or(|k| *k == r.site_key))
            .find(|r| r.kind == "full" || !want_files)
            .ok_or_else(|| AwxError::NotFound(format!("No good off-site backup of {domain}")))?,
    };
    if !run.ok {
        return Err(AwxError::PreflightFailed(format!(
            "The backup {} is incomplete",
            run.id
        )));
    }
    let parts = o.parts(run)?;
    if want_files && parts.files.is_none() && !(args.db || run.kind == "db") {
        return Err(AwxError::NotFound(format!("{} holds no files", run.id)));
    }
    let parts = Parts {
        files: parts.files.filter(|_| want_files),
        db: parts.db.filter(|_| want_db),
    };

    if let Some(ref target) = args.target {
        return restore_to_folder(&o.repo, run, &parts, target, global, out);
    }

    let Parts {
        ref files,
        db: ref database,
    } = parts;
    let site = site.ok_or_else(|| {
        AwxError::NotFound(format!(
            "{domain} is not on this server. Create it first, or use --target=<dir> to only get the files"
        ))
    })?;
    if database.is_some() && site.db_name.is_none() {
        return Err(AwxError::PreflightFailed(format!(
            "{domain} has no database to restore into; use --files"
        )));
    }
    confirm(
        global,
        &format!(
            "Replace the current {} of {domain} with the backup of {} UTC? Everything newer is lost.",
            match (files.is_some(), database.is_some()) {
                (true, true) => "files and database",
                (true, false) => "files",
                _ => "database",
            },
            run.time.format("%Y-%m-%d %H:%M")
        ),
    )?;
    let _lock = crate::util::lock::site_data(&site.slug)?;
    let dir = restore::stage_dir(&site, &run.id)?;
    let staged = (|| {
        need_space(&dir, parts.bytes(3))?;
        if let Some(f) = files {
            let new = dir.join("new");
            o.repo.restore(&f.id, &new, &[])?;
            warn_removed(&restore::remove_unsafe_entries(&new)?, out);
        }
        if let Some(d) = database {
            let dump = dir.join("db.sql");
            o.repo.dump_to(&d.id, &dump_path(d, &site), &dump)?;
            restore::test_dump(&dump, crate::wp::is_wordpress(&site))?;
        }
        out.info("The backup is complete and readable. Saving the current state...");
        match crate::ops::backup_site(&o.db, &site, "local", "-prerestore") {
            Ok(a) => Ok(Some(PathBuf::from(a))),
            Err(e) if args.force => {
                out.warn(format!("Continuing without a backup of the current state: {e}"));
                Ok(None)
            }
            Err(e) => Err(AwxError::Runtime(format!(
                "The current state could not be saved, so nothing was changed: {e}. --force restores anyway"
            ))),
        }
    })();
    let archive = match staged {
        Ok(a) => a,
        Err(e) => {
            let _ = fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    let staged = restore::Staged {
        files: files.is_some(),
        database: database.is_some(),
        dir,
    };
    restore::switch_in(&o.db, &site, &staged, archive.clone(), out)?;
    answer(
        global,
        out,
        &format!(
            "Restored {domain} from {}. The state before: {}",
            run.id,
            archive
                .as_ref()
                .map_or("not saved".to_string(), |a| a.display().to_string())
        ),
        serde_json::json!({ "restored": domain, "run": run.id, "previous_state": archive }),
    );
    Ok(())
}

fn warn_removed(removed: &[String], out: &mut OutputContext) {
    if !removed.is_empty() {
        out.warn(format!(
            "Left out {} link(s) or special file(s) that lead out of the site: {}",
            removed.len(),
            removed
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
}

pub(crate) fn confirm(global: &GlobalOpts, question: &str) -> Result<()> {
    if global.yes {
        return Ok(());
    }
    if global.json || !std::io::stdin().is_terminal() {
        return Err(AwxError::InvalidArgs(format!(
            "{question} Pass --yes to confirm"
        )));
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(AwxError::InvalidArgs("Nothing was changed".to_string()))
    }
}

fn verify(domain: Option<&str>, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if plan(
        global,
        out,
        &[
            "check the repository",
            "restore the newest backups in private",
        ],
    ) {
        return Ok(());
    }
    let o = Offsite::open()?;
    let _lock = lock()?;
    o.repo.unlock_stale()?;
    let sites = match domain {
        Some(d) => vec![o.db.get_site_required(d)?],
        None => o.sites()?,
    };
    let mut failed = Vec::new();
    if let Err(e) = o.repo.check(None) {
        failed.push(format!("repository: {}", full_message(&e)));
    }
    for site in &sites {
        match o.test_restore(site).error {
            None => out.info(format!(
                "{}: the newest backup can be restored",
                site.domain
            )),
            Some(e) => failed.push(format!("{}: {e}", site.domain)),
        }
    }
    fail_if_any(&failed)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "verified": sites.len() }));
    }
    Ok(())
}

fn status(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let o = Offsite::open()?;
    let stored = o.repo.stored_bytes()?;
    let gb = stored as f64 / 1e9;
    let cost = (gb - B2_FREE_GB).max(0.0) * B2_PRICE_PER_GB;
    let mut sites = Vec::new();
    for site in o.sites()? {
        let (own, e) = o.policy(&site)?;
        let key = site_key(&site);
        let test = o.db.last_backup_run(&key, Some("test_restore"))?;
        let failure = o.db.last_failed_backup_run(&key)?;
        sites.push(serde_json::json!({
            "domain": site.domain,
            "policy": e,
            "last_ok": o.db.last_backup_run(&key, Some("full"))?.map(|r| r.started_at),
            "last_error": failure.map(|r| r.error),
            "next_run": own.and_then(|p| p.next_run_at),
            "last_test_restore": test.map(|r| r.started_at),
            "cleanup_paused": o.db.get_meta(&format!("backup_paused:{key}"))?,
            "notes": o.notes(&key),
        }));
    }
    let mut warnings = missing(&o.cfg, &o.db, Utc::now());
    let copy = o.marked("backup_copy_confirmed");
    if let Some(why) = o.db.get_meta(&format!("backup_paused:{SERVER}"))? {
        warnings.push(format!("Old backups are not deleted: {why}"));
    }
    for (_, message) in overdue(&o.cfg, &o.db, Utc::now()) {
        warnings.push(message);
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "bucket": o.cfg.backup.bucket,
            "stored_bytes": stored,
            "estimated_usd_per_month": (cost * 100.0).round() / 100.0,
            "last_maintenance": o.marked("backup_maintenance"),
            "independent_copy_confirmed": copy,
            "sites": sites,
            "warnings": warnings,
        }));
        return Ok(());
    }
    out.info(format!(
        "{}: {gb:.2} GB stored, about ${cost:.2} a month",
        o.cfg.backup.bucket
    ));
    let text = |v: &serde_json::Value| {
        v.as_str().map_or("never".to_string(), |t| {
            parse_time(t).map_or(t.to_string(), |t| {
                t.format("%Y-%m-%d %H:%M UTC").to_string()
            })
        })
    };
    for s in &sites {
        out.info(format!(
            "{}\n  last good backup {}, next {}, tested {}",
            s["domain"].as_str().unwrap_or_default(),
            text(&s["last_ok"]),
            text(&s["next_run"]),
            text(&s["last_test_restore"]),
        ));
        for (name, key) in [
            ("last error", "last_error"),
            ("clean-up paused", "cleanup_paused"),
        ] {
            if let Some(v) = s[key].as_str() {
                out.info(format!("  {name}: {v}"));
            }
        }
        for n in s["notes"].as_array().into_iter().flatten() {
            out.info(format!("  note: {}", n.as_str().unwrap_or_default()));
        }
    }
    if let Some(t) = copy {
        out.info(format!(
            "Independent copy: confirmed on {}. The machine that makes it reports problems.",
            t.format("%Y-%m-%d")
        ));
    }
    for w in warnings {
        out.warn(w);
    }
    Ok(())
}

fn resume(domain: Option<&str>, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let what = domain.unwrap_or("the whole server");
    if plan(
        global,
        out,
        &[&format!("delete expired backups of {what} again")],
    ) {
        return Ok(());
    }
    let o = Offsite::open()?;
    let key = match domain {
        Some(d) => site_key(&o.db.get_site_required(d)?),
        None => SERVER.to_string(),
    };
    let paused = format!("backup_paused:{key}");
    let was_paused = o.db.get_meta(&paused)?.is_some();
    o.db.delete_meta(&paused)?;
    if domain.is_none() {
        // A clock that was wrong left a time in the future
        if o.marked("backup_maintenance")
            .is_some_and(|t| t > Utc::now())
        {
            o.mark("backup_maintenance", Utc::now())?;
        }
    }
    let text = if was_paused {
        format!("Accepted. Backups of {what} expire on their normal schedule again.")
    } else {
        format!("The clean-up of backups of {what} was not paused, so there was nothing to accept.")
    };
    answer(global, out, &text, serde_json::json!({ "resumed": what }));
    Ok(())
}

fn set_policy(args: PolicyArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if let Some(ref f) = args.every {
        policy::parse_frequency(f)?;
    }
    let changes = args.every.is_some()
        || args.retention.is_some()
        || args.keep_all.is_some()
        || args.heartbeat_url_env.is_some()
        || args.reset;
    if args.show && changes {
        return Err(AwxError::InvalidArgs(
            "--show only shows the policy; leave it out to change something".to_string(),
        ));
    }
    let retention = args
        .retention
        .as_deref()
        .map(policy::parse_retention)
        .transpose()?;
    let o = Offsite::open()?;
    let site = o.db.get_site_required(&args.domain)?;
    let (own, before) = o.policy(&site)?;
    let mut p = own.unwrap_or_default();
    p.site_key = site_key(&site);
    p.domain = site.domain.clone();
    if args.reset {
        p.frequency = None;
        p.retention_days = None;
        p.keep_all = None;
        p.heartbeat_url_env = None;
    }
    if args.every.is_some() {
        p.frequency = args.every;
    }
    if retention.is_some() {
        p.retention_days = retention;
    }
    if args.keep_all.is_some() {
        p.keep_all = args.keep_all;
    }
    if args.heartbeat_url_env.is_some() {
        p.heartbeat_url_env = args.heartbeat_url_env;
    }
    let after = effective(&o.cfg.backup, Some(&p), site.woo_profile)?;
    let changed = before != after;
    let now = Utc::now();
    let mut lost = Vec::new();
    if changed {
        let runs: Vec<Run> = o
            .runs()?
            .into_iter()
            .filter(|r| r.site_key == p.site_key)
            .collect();
        let old = policy::expired(&runs, &before, true, now);
        lost = policy::expired(&runs, &after, true, now)
            .into_iter()
            .filter(|id| !old.contains(id))
            .collect();
    }
    if changed && !global.dry_run {
        if !lost.is_empty() {
            confirm(
                global,
                &format!(
                    "This deletes {} backup(s) of {} at the next clean-up. Continue?",
                    lost.len(),
                    site.domain
                ),
            )?;
        }
        if before.every_hours != after.every_hours {
            let last =
                o.db.last_backup_run(&p.site_key, Some("full"))?
                    .and_then(|r| parse_time(&r.started_at));
            p.next_run_at =
                last.map(|t| (t + chrono::Duration::hours(after.every_hours)).to_rfc3339());
        }
        o.db.save_backup_policy(&p)?;
    }
    let extra = after
        .db_every_hours
        .map_or(String::new(), |h| format!(", database every {h}h"));
    answer(
        global,
        out,
        &format!(
            "{}{}: backed up every {}{extra}, kept for {} days{}. At most about {} hours of changes can be lost.{}",
            if global.dry_run { "Would be: " } else { "" },
            site.domain,
            after.frequency,
            after.retention_days,
            if after.keep_all { ", all of them" } else { "" },
            after.every_hours,
            if lost.is_empty() { String::new() } else { format!(" Deletes: {}", lost.join(", ")) },
        ),
        serde_json::json!({ "domain": site.domain, "policy": after, "deletes": lost, "changed": changed && !global.dry_run }),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_counts_after_a_tested_restore() {
        let db = StateDb::open_in_memory().unwrap();
        let mut cfg = AwxConfig::default();
        let now = Utc::now();
        let has = |cfg: &AwxConfig, days: i64, what: &str| {
            let list = missing(cfg, &db, now + chrono::Duration::days(days));
            list.iter().any(|m| m.contains(what))
        };
        assert_eq!(missing(&cfg, &db, now).len(), 1);
        assert!(has(&cfg, 0, "no off-site backups"));

        cfg.backup.enabled = true;
        cfg.backup.bucket = "bucket".into();
        let site = db
            .insert_site(&crate::db::NewSite {
                domain: "a.test".into(),
                slug: "a_test".into(),
                site_type: "wp".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(has(&cfg, 0, "recovery kit") && has(&cfg, 0, "independent copy"));
        for key in ["backup_kit_confirmed", "backup_copy_confirmed"] {
            db.set_meta(key, "1").unwrap();
        }
        // A new site has two days for its first test
        assert!(missing(&cfg, &db, now).is_empty());
        assert!(has(
            &cfg,
            3,
            "no restore was tested in the last 45 days for a.test"
        ));
        let mut run = BackupRun {
            id: "t".into(),
            site_key: site_key(&site),
            kind: "test_restore".into(),
            status: "failed".into(),
            started_at: now.to_rfc3339(),
            ..Default::default()
        };
        db.save_backup_run(&run).unwrap();
        assert!(has(&cfg, 3, "a.test"));
        run.status = "ok".into();
        db.save_backup_run(&run).unwrap();
        assert!(!has(&cfg, 44, "a.test") && has(&cfg, 46, "a.test"));
    }

    #[test]
    fn runs_are_read_back_from_tags() {
        let snapshot = |id: &str, time: &str, tags: &[&str]| -> Snapshot {
            serde_json::from_value(serde_json::json!({"id": id, "time": time, "tags": tags}))
                .unwrap()
        };
        let common = [
            "run:r1",
            "site-id:k",
            "site:a_com",
            "domain:a.com",
            "type:full",
            "protect",
        ];
        let with = |part: &'static str| [&common[..], &[part]].concat();
        let runs = group_runs(&[
            snapshot("1", "2026-01-01T00:00:00Z", &with("part:db")),
            snapshot("2", "2026-01-01T00:01:00Z", &with("part:files")),
            snapshot("3", "2026-01-01T00:02:00Z", &with("part:record")),
            snapshot(
                "4",
                "2026-01-02T00:00:00+02:00",
                &[
                    "run:r2",
                    "site-id:k",
                    "domain:a.com",
                    "type:full",
                    "part:db",
                ],
            ),
            snapshot("5", "2026-01-03T00:00:00Z", &["made by hand"]),
        ]);
        assert_eq!(runs.len(), 2);
        assert_eq!((runs[0].id.as_str(), runs[0].ok), ("r2", false));
        assert!(runs[1].ok && runs[1].protected);
        assert_eq!(runs[1].snapshots, ["1", "2", "3"]);
        assert_eq!(newest(&runs, "k", |_| true).unwrap().id, "r1");
        assert!(newest(&runs, "other", |_| true).is_none());
    }

    #[test]
    fn wrong_clocks_are_noticed() {
        let now = parse_time("2026-12-28T12:00:00Z").unwrap();
        let ago = |m: i64| Some(now - chrono::Duration::minutes(m));
        assert_eq!(wrong_clock(None, None, now), None);
        assert_eq!(wrong_clock(ago(60 * 24 * 7), ago(1), now), None);
        assert!(wrong_clock(ago(-1), None, now)
            .unwrap()
            .contains("backwards"));
        assert!(wrong_clock(ago(5), ago(90), now)
            .unwrap()
            .contains("90 minutes ahead"));
        assert!(wrong_clock(ago(5), ago(-90), now)
            .unwrap()
            .contains("90 minutes behind"));
    }

    #[test]
    fn bucket_names() {
        for good in ["my-bucket1", "/mnt/disk/backups"] {
            validate_bucket(good).unwrap();
        }
        for bad in [
            "",
            "a",
            "has space",
            "b2:bucket",
            "--option",
            "/",
            "/a/../etc",
            "x_y_z_1",
        ] {
            assert!(validate_bucket(bad).is_err(), "{bad}");
        }
    }
}
