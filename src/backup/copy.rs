//! An independent copy of another server's backups (docs/08 §3).
//!
//! Runs on a machine that the server knows nothing about. It pulls new backups with a key that can
//! only read them, into a repository with its own password, and decides by itself what to delete.
//! Nothing that happens on the server, or to its backups, can remove a backup from the copy.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use askama::Template;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::policy::{self, Effective, Run, Size};
use super::restic::{self, Repo, Snapshot};
use super::{
    answer, ask_secret, b2, fail_if_any, full_message, group_runs, heartbeat, newest, parse_time,
    plan, save_b2_key, wrong_clock, DAY, SERVER,
};
use crate::cli::backup::CopySubcommand;
use crate::cli::GlobalOpts;
use crate::config::{AwxConfig, BackupConfig};
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::monitor::alerts::Alerter;
use crate::os::users::require_root;
use crate::util::output::OutputContext;
use crate::util::password::random_alnum;
use crate::util::tx::atomic_write_file;

/// Settings and keys, which don't belong in this machine's own backups
pub const DIR: &str = "/etc/awxops/copies";
const TIMER: &str = "awxops-copy.timer";
const HEARTBEAT: &str = "AWXOPS_COPY_HEARTBEAT_URL";
/// Once a day, with some slack for the hourly timer
const EVERY_HOURS: i64 = 23;
const MAX_AGE_HOURS: i64 = 36;
/// Even a slow first upload doesn't take longer to show up
const LATE_DAYS: i64 = 7;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Settings {
    /// Bucket or folder of the server
    from: String,
    /// Where restic reads it
    from_location: String,
    to: String,
    retention_days: i64,
    created_at: DateTime<Utc>,
}

struct IndependentCopy {
    name: String,
    settings: Settings,
    cfg: AwxConfig,
    db: StateDb,
    source: Repo,
    dest: Repo,
}

pub fn handle(command: CopySubcommand, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    match command {
        CopySubcommand::B2Template => {
            if global.json {
                out.print_json_ok(&serde_json::json!({ "template": b2::COPY_TEMPLATE }));
            } else {
                print!("{}", b2::COPY_TEMPLATE);
            }
            Ok(())
        }
        CopySubcommand::Init {
            from,
            to,
            retention,
            kit_out,
        } => init(&from, &to, &retention, &kit_out, global, out),
        CopySubcommand::Run { name, now } => run(name.as_deref(), now, global, out),
        CopySubcommand::Status => status(global, out),
        CopySubcommand::List { name, domain } => {
            let c = IndependentCopy::open_one(name.as_deref())?;
            super::print_runs(
                &group_runs(&c.dest.snapshots()?),
                domain.as_deref(),
                global,
                out,
            );
            Ok(())
        }
        CopySubcommand::Restore {
            domain,
            target,
            snapshot,
            name,
        } => {
            if plan(
                global,
                out,
                &[&format!(
                    "put the copied backup of {domain} in {}",
                    target.display()
                )],
            ) {
                return Ok(());
            }
            let c = IndependentCopy::open_one(name.as_deref())?;
            let runs = group_runs(&c.dest.snapshots()?);
            let run = runs
                .iter()
                .filter(|r| r.ok && r.domain == domain)
                .find(|r| match snapshot {
                    Some(ref id) => r.id == *id,
                    None => r.kind == "full",
                })
                .ok_or_else(|| {
                    AwxError::NotFound(format!("No such good backup of {domain} in the copy"))
                })?;
            let parts = super::parts_of(&c.dest, run)?;
            super::restore_to_folder(&c.dest, run, &parts, &target, global, out)
        }
        CopySubcommand::Resume { name } => resume(name.as_deref(), global, out),
    }
}

/// A folder name for the bucket or path that is copied.
fn name_of(from: &str) -> String {
    let name: String = from
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    name.trim_matches('-').to_ascii_lowercase()
}

fn init(
    from: &str,
    to: &str,
    retention: &str,
    kit: &Path,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    super::validate_bucket(from)?;
    super::validate_bucket(to)?;
    let retention_days = policy::parse_retention(retention)?;
    if from == to {
        return Err(AwxError::InvalidArgs(
            "The copy needs another place than the backups themselves".to_string(),
        ));
    }
    if !kit.is_absolute() {
        return Err(AwxError::InvalidArgs(
            "--kit-out needs an absolute path".to_string(),
        ));
    }
    if plan(
        global,
        out,
        &[
            &format!("check that the key for {from} can only read"),
            &format!("install restic {}", restic::VERSION),
            &format!("create an encrypted repository with its own password in {to}"),
            &format!("write its recovery kit to {}", kit.display()),
            "copy every good backup now, then new ones every day",
        ],
    ) {
        return Ok(());
    }
    require_root()?;
    let cfg = AwxConfig::load_default_path()?;
    if cfg.backup.enabled && cfg.backup.bucket == from {
        return Err(AwxError::PreflightFailed(
            "This is the server that makes these backups. Whoever takes it over would reach the copy too, so set the copy up on another machine".to_string(),
        ));
    }
    let name = name_of(from);
    let dir = Path::new(DIR).join(&name);
    if dir.join("copy.toml").exists() {
        return Err(AwxError::PreflightFailed(format!(
            "{from} is copied already. See `awxops backup copy status`"
        )));
    }
    if kit.exists() {
        return Err(AwxError::PreflightFailed(format!(
            "{} already exists",
            kit.display()
        )));
    }
    fs::create_dir_all(&dir)?;
    for d in [Path::new(DIR), &dir] {
        fs::set_permissions(d, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }

    let mut from_location = from.to_string();
    let mut account = None;
    if !restic::is_local(from) {
        let id = ask_secret(
            "B2_SOURCE_ACCOUNT_ID",
            "ID of the key that reads the server's bucket",
        )?;
        let key = ask_secret("B2_SOURCE_ACCOUNT_KEY", "That key")?;
        let c = b2::check_reader(from, &id, &key)?;
        refuse(&c.problems)?;
        save_b2_key(&dir.join("from-b2.env"), &id, &key)?;
        from_location = format!("s3:{}/{from}", c.s3_url);
        account = Some(c.account);
    }
    if restic::is_local(to) {
        out.info(format!("The copy goes to {to}. Make sure that this is a disk of this machine, and not one that the server can reach."));
    } else {
        let id = ask_secret("B2_ACCOUNT_ID", "ID of the key for the copy's bucket")?;
        let key = ask_secret("B2_ACCOUNT_KEY", "That key")?;
        let c = b2::check(to, &id, &key)?;
        refuse(&c.problems)?;
        if account == Some(c.account) {
            out.warn("Both buckets are in the same Backblaze account. Whoever gets into that account can delete the backups and the copy.");
        }
        save_b2_key(&dir.join("to-b2.env"), &id, &key)?;
    }
    let password = ask_secret(
        "AWXOPS_BACKUP_PASSWORD",
        "Repository password from the server's recovery kit",
    )?;
    atomic_write_file(&dir.join("from.key"), password.as_bytes(), 0o600)?;
    let own = dir.join("to.key");
    if !own.exists() {
        atomic_write_file(&own, random_alnum(48).as_bytes(), 0o600)?;
    }
    restic::install()?;

    let settings = Settings {
        from: from.to_string(),
        from_location,
        to: to.to_string(),
        retention_days,
        created_at: Utc::now(),
    };
    let c = IndependentCopy::new(name.clone(), settings, cfg)?;
    c.source.snapshots()?;
    if !c.dest.exists() {
        c.dest.init()?;
    }
    write_kit(&c, kit)?;
    let text = toml::to_string_pretty(&c.settings)
        .map_err(|e| AwxError::Runtime(format!("Serialize copy.toml: {e}")))?;
    // Last: from here on, the copy is set up
    atomic_write_file(&dir.join("copy.toml"), text.as_bytes(), 0o600)?;
    for (unit, text) in [
        (
            "awxops-copy.service",
            crate::templates::SystemdCopyServiceTemplate.render()?,
        ),
        (TIMER, crate::templates::SystemdCopyTimerTemplate.render()?),
    ] {
        atomic_write_file(
            &Path::new("/etc/systemd/system").join(unit),
            text.as_bytes(),
            0o644,
        )?;
    }
    crate::os::systemd::daemon_reload()?;
    crate::os::systemd::enable_now(TIMER)?;
    out.info("Copying every good backup. The first time downloads all of them...");
    let _lock = c.lock()?;
    let copied = c.copy(Utc::now()).map_err(|e| {
        AwxError::Runtime(format!(
            "The copy is set up and its recovery kit is in {}, but the first copy failed: {}. {TIMER} tries again every hour",
            kit.display(),
            full_message(&e)
        ))
    })?;
    answer(
        global,
        out,
        &format!(
            "Copied {copied} backup(s); new ones follow every day.\n\n\
             1. Keep the recovery kit somewhere else than on this machine, then delete it here: {}\n\
             2. On the server: sudo awxops backup confirm-copy\n\
             3. Set up [alerts] in /etc/awxops/config.toml on this machine, and {HEARTBEAT} in /etc/awxops/monitor.env, so that you notice when copying stops.",
            kit.display()
        ),
        serde_json::json!({ "name": name, "copied": copied, "kit": kit }),
    );
    Ok(())
}

fn refuse(problems: &[String]) -> Result<()> {
    if problems.is_empty() {
        return Ok(());
    }
    Err(AwxError::PreflightFailed(format!(
        "The B2 bucket or key is not safe for an independent copy: {}. See `awxops backup copy b2-template`",
        problems.join("; ")
    )))
}

fn write_kit(c: &IndependentCopy, path: &Path) -> Result<()> {
    let to = &c.settings.to;
    let local = restic::is_local(to);
    let text = format!(
        "awxops recovery kit of an independent copy, {date}\n\
         Keep this away from the server and from the machine that makes the copy.\n\n\
         Copy of:             {from}\n\
         Stored in:           {to}\n\
         Repository password: {password}\n\
         awxops version:      {version}\n\
         restic version:      {restic}\n\n\
         To rebuild the server from the copy, on a fresh one with the old one switched off:\n\
         \x20 sudo awxops stack install\n\
         {prepare}\
         \x20 sudo awxops backup recover --from-copy --bucket={to}\n\n\
         To read the copy without awxops:\n\
         \x20 restic -r {location} snapshots\n",
        date = Utc::now().format("%Y-%m-%d"),
        from = c.settings.from,
        password = fs::read_to_string(Path::new(DIR).join(&c.name).join("to.key"))?,
        version = env!("CARGO_PKG_VERSION"),
        restic = restic::VERSION,
        prepare = if local {
            format!("  (copy the folder {to} to the same place on the fresh server)\n")
        } else {
            "  (create a key that can only read the bucket; see `awxops backup copy b2-template`)\n"
                .to_string()
        },
        location = if local {
            to.clone()
        } else {
            format!("b2:{to}")
        },
    );
    atomic_write_file(path, text.as_bytes(), 0o600)
}

fn names() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(DIR)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("copy.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

impl IndependentCopy {
    fn new(name: String, settings: Settings, cfg: AwxConfig) -> Result<Self> {
        let dir = Path::new(DIR).join(&name);
        Ok(Self {
            source: Repo::open_source(
                &settings.from_location,
                &dir.join("from.key"),
                &dir.join("from-b2.env"),
            )?,
            dest: Repo::open_with(
                &settings.to,
                &dir.join("to.key"),
                &dir.join("to-b2.env"),
                cfg.backup.limit_upload_kib,
            )?,
            db: StateDb::open_default()?,
            name,
            settings,
            cfg,
        })
    }

    fn open(name: &str) -> Result<Self> {
        let path = Path::new(DIR).join(name).join("copy.toml");
        let settings = toml::from_str(&fs::read_to_string(&path)?)
            .map_err(|e| AwxError::Runtime(format!("{}: {e}", path.display())))?;
        Self::new(name.to_string(), settings, AwxConfig::load_default_path()?)
    }

    /// The named copies, or all of them.
    fn open_all(name: Option<&str>) -> Result<Vec<Self>> {
        require_root()?;
        let mut names = names();
        if let Some(wanted) = name {
            names.retain(|n| *n == name_of(wanted));
        }
        if names.is_empty() {
            return Err(AwxError::NotFound(match name {
                Some(n) => format!("This machine has no copy of {n}"),
                None => {
                    "This machine copies no backups. Start with `awxops backup copy b2-template`"
                        .to_string()
                }
            }));
        }
        names.iter().map(|n| Self::open(n)).collect()
    }

    fn open_one(name: Option<&str>) -> Result<Self> {
        let mut all = Self::open_all(name)?;
        if all.len() > 1 {
            let names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
            return Err(AwxError::InvalidArgs(format!(
                "Choose one with --name: {}",
                names.join(", ")
            )));
        }
        Ok(all.remove(0))
    }

    fn lock(&self) -> Result<crate::util::lock::Lock> {
        crate::util::lock::acquire(
            Path::new("/run/awxops"),
            &format!("copy-{}", self.name),
            std::time::Duration::from_secs(5),
        )
    }

    fn key(&self, what: &str) -> String {
        format!("copy_{what}:{}", self.name)
    }

    fn time(&self, what: &str) -> Option<DateTime<Utc>> {
        parse_time(&self.db.get_meta(&self.key(what)).ok().flatten()?)
    }

    fn set_time(&self, what: &str, at: DateTime<Utc>) -> Result<()> {
        self.db.set_meta(&self.key(what), &at.to_rfc3339())
    }

    fn paused(&self) -> Result<Option<String>> {
        self.db.get_meta(&self.key("paused"))
    }

    fn alert(&self, severity: &str, message: &str) {
        let message = format!("Copy of {}: {message}", self.settings.from);
        Alerter::new(&self.cfg, &self.db).send(&message, severity, "backup", &message);
    }

    fn pause(&self, why: &str) -> Result<()> {
        self.pause_with(why, super::LOOK)
    }

    /// `advice` leads up to the command that ends the pause.
    fn pause_with(&self, why: &str, advice: &str) -> Result<()> {
        if self.paused()?.is_some() {
            return Ok(());
        }
        self.db.set_meta(&self.key("paused"), why)?;
        self.alert(
            "critical",
            &format!("old backups are not deleted from the copy for now, because something looks wrong. {why}. {advice} (on this machine): sudo awxops backup copy resume --name={}", self.name),
        );
        Ok(())
    }

    fn plan(&self) -> Result<Effective> {
        let cfg = BackupConfig {
            retention_days: self.settings.retention_days,
            ..Default::default()
        };
        policy::effective(&cfg, None, false)
    }

    /// Copy what is new. Returns the number of new backups.
    fn copy(&self, now: DateTime<Utc>) -> Result<usize> {
        let last = self.time("last");
        self.check_clock_and_key(last, now)?;
        let there_all = self.source.snapshots()?;
        self.dest.unlock_stale()?;
        let here_all = self.dest.snapshots()?;
        let there = group_runs(&there_all);
        let here = group_runs(&here_all);
        let e = self.plan()?;

        if let Some(why) = lost(&there, &here, &e, self.time("accepted"), now) {
            self.pause(&why)?;
        }
        let have: HashSet<&str> = here
            .iter()
            .filter(|r| r.ok)
            .map(|r| r.id.as_str())
            .collect();
        let (new, odd): (Vec<&Run>, Vec<&Run>) = there
            .iter()
            .filter(|r| r.ok && !have.contains(r.id.as_str()))
            .partition(|r| has_plausible_time(r, last, now));
        self.report_odd(&odd)?;
        let new = worth_copying(&new, &here, &there, &e, now);

        // The record last: it tells that a backup is complete
        let is_record: HashSet<&str> = there_all
            .iter()
            .filter(|s| s.tag("part") == Some("record"))
            .map(|s| s.id.as_str())
            .collect();
        let (records, data): (Vec<String>, Vec<String>) = new
            .iter()
            .flat_map(|r| r.snapshots.iter().cloned())
            .partition(|id| is_record.contains(id.as_str()));
        self.dest.copy_from(&self.source, &data)?;
        self.dest.copy_from(&self.source, &records)?;

        let here_all = if new.is_empty() {
            here_all
        } else {
            self.dest.snapshots()?
        };
        let here = group_runs(&here_all);
        for r in &new {
            let arrived = here
                .iter()
                .any(|h| h.id == r.id && h.ok && h.snapshots.len() >= r.snapshots.len());
            if !arrived {
                return Err(AwxError::Runtime(format!(
                    "the backup {} is not complete in the copy",
                    r.id
                )));
            }
        }
        if last.is_some() {
            for r in new.iter().rev() {
                if let Some(why) = shrunk(&r.id, &here, &here_all) {
                    self.pause_with(&why, super::ACCEPT)?;
                }
            }
        }
        self.set_time("last", now)?;
        // The server's configuration is backed up every day, whatever the sites do
        let newest = newest(&here, SERVER, |_| true).map(|r| r.time);
        if newest.is_none_or(|t| (now - t).num_hours() >= MAX_AGE_HOURS) {
            self.alert(
                "critical",
                &format!(
                    "the server has not made a backup {}. Check the server",
                    newest.map_or("yet".to_string(), |t| format!(
                        "since {} UTC",
                        t.format("%Y-%m-%d %H:%M")
                    ))
                ),
            );
        }
        self.maintain(now, &there).inspect_err(|e| {
            self.alert(
                "critical",
                &format!("the weekly clean-up failed: {}", full_message(e)),
            )
        })?;
        Ok(new.len())
    }

    /// The server doesn't get to decide what this machine's clock says, but Backblaze may notice
    /// that it is wrong.
    fn check_clock_and_key(&self, last: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Result<()> {
        let mut real = None;
        if self.settings.from_location.contains(".backblazeb2.com/") {
            let path = Path::new(DIR).join(&self.name).join("from-b2.env");
            let (id, key) = restic::read_b2_key_from(&path)?;
            let c = b2::check_reader(&self.settings.from, &id, &key)?;
            real = c.time;
            if !c.problems.is_empty() {
                self.pause(&c.problems.join("; "))?;
            }
        }
        if let Some(why) = wrong_clock(last, real, now) {
            self.pause(&why)?;
        }
        Ok(())
    }

    /// Backups with an impossible time could push real ones out of the schedule.
    fn report_odd(&self, odd: &[&Run]) -> Result<()> {
        let known: HashSet<String> = self
            .db
            .get_meta(&self.key("odd"))?
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let ids: HashSet<String> = odd.iter().map(|r| r.id.clone()).collect();
        if let Some(r) = odd.iter().find(|r| !known.contains(&r.id)) {
            self.pause(&format!(
                "{} new backup(s) claim to be from an impossible time and were not copied, for example {} of {} UTC",
                odd.len(),
                r.id,
                r.time.format("%Y-%m-%d %H:%M")
            ))?;
        }
        self.db.set_meta(
            &self.key("odd"),
            &serde_json::to_string(&ids).unwrap_or_default(),
        )
    }

    /// Every week: delete what has expired by this machine's own rules, and check the copy.
    fn maintain(&self, now: DateTime<Utc>, there: &[Run]) -> Result<()> {
        let Some(last) = self.time("maintenance") else {
            return self.set_time("maintenance", now);
        };
        if (now - last).num_seconds() < 7 * DAY {
            return Ok(());
        }
        if !restic::is_local(&self.settings.to) {
            let path = Path::new(DIR).join(&self.name).join("to-b2.env");
            let (id, key) = restic::read_b2_key_from(&path)?;
            let problems = b2::check(&self.settings.to, &id, &key)?.problems;
            if !problems.is_empty() {
                self.pause(&problems.join("; "))?;
            }
        }
        if !super::clock_is_synchronized() {
            self.alert(
                "warn",
                "old backups were not cleaned up, because this machine's clock is not synchronized",
            );
        } else if self.paused()?.is_none() {
            let e = self.plan()?;
            let mut by_site: BTreeMap<String, Vec<Run>> = BTreeMap::new();
            for r in group_runs(&self.dest.snapshots()?) {
                by_site.entry(r.site_key.clone()).or_default().push(r);
            }
            let mut gone = Vec::new();
            for (key, runs) in &by_site {
                let ids = policy::expired(runs, &e, is_active(key, there), now);
                gone.extend(
                    runs.iter()
                        .filter(|r| ids.contains(&r.id))
                        .flat_map(|r| r.snapshots.clone()),
                );
            }
            self.dest.forget(&gone)?;
            self.dest.prune()?;
        }
        if let Err(e) = self.dest.check(Some(&super::weekly_part(now))) {
            self.pause(&format!(
                "the copy did not pass its check: {}",
                full_message(&e)
            ))?;
        }
        self.set_time("maintenance", now)
    }

    fn is_overdue(&self, now: DateTime<Utc>) -> bool {
        let since = self.time("last").unwrap_or(self.settings.created_at);
        (now - since).num_hours() >= MAX_AGE_HOURS
    }
}

/// The newest backup of a site that still exists is kept forever.
fn is_active(key: &str, there: &[Run]) -> bool {
    key == SERVER || there.iter().any(|r| r.ok && r.site_key == key)
}

/// Whoever controls the server can write any time into a backup.
fn has_plausible_time(r: &Run, last: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    r.time <= now + chrono::Duration::hours(1)
        && last.is_none_or(|l| r.time >= l - chrono::Duration::days(LATE_DAYS))
}

/// Leaves out what the next clean-up would delete again.
fn worth_copying<'a>(
    new: &[&'a Run],
    here: &[Run],
    there: &[Run],
    e: &Effective,
    now: DateTime<Utc>,
) -> Vec<&'a Run> {
    let mut by_site: BTreeMap<&str, Vec<Run>> = BTreeMap::new();
    for r in here.iter().filter(|r| r.ok).chain(new.iter().copied()) {
        by_site.entry(&r.site_key).or_default().push(r.clone());
    }
    let expired: HashSet<String> = by_site
        .iter()
        .flat_map(|(key, runs)| policy::expired(runs, e, is_active(key, there), now))
        .collect();
    new.iter()
        .filter(|r| !expired.contains(&r.id))
        .copied()
        .collect()
}

/// Whether the server lost backups that nothing should have deleted yet.
fn lost(
    there: &[Run],
    here: &[Run],
    e: &Effective,
    accepted: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Option<String> {
    let remaining: HashSet<&str> = there.iter().map(|r| r.id.as_str()).collect();
    let mut by_site: BTreeMap<&str, Vec<&Run>> = BTreeMap::new();
    for r in here {
        by_site.entry(&r.site_key).or_default().push(r);
    }
    for (key, runs) in by_site {
        // A later backup of the same day, not copied yet, makes an earlier one expire
        let all: Vec<Run> = runs
            .iter()
            .copied()
            .chain(there.iter().filter(|r| r.site_key == key))
            .cloned()
            .collect();
        let expired = policy::expired(&all, e, true, now);
        let expected: Vec<&Run> = runs
            .iter()
            .copied()
            .filter(|r| r.ok && !expired.contains(&r.id))
            .filter(|r| (now - r.time).num_days() < 30 && accepted.is_none_or(|a| r.time > a))
            .collect();
        let missing = expected
            .iter()
            .filter(|r| !remaining.contains(r.id.as_str()))
            .count();
        if missing > 0 && missing * 2 >= expected.len() {
            let what = match expected[0].domain.as_str() {
                "" => "its own configuration",
                d => d,
            };
            return Some(format!(
                "{missing} of {} recent backups of {what} disappeared from the server's bucket",
                expected.len()
            ));
        }
    }
    None
}

fn size_of(run: &Run, all: &[Snapshot]) -> (Size, Option<i64>) {
    let mut size = Size::default();
    let mut unmodified = None;
    for s in all.iter().filter(|s| run.snapshots.contains(&s.id)) {
        match s.tag("part") {
            Some("files") => {
                size.files = s.summary.total_files_processed;
                size.bytes = s.summary.total_bytes_processed;
                unmodified = Some(s.summary.files_unmodified);
            }
            Some("db") => size.db_bytes = s.summary.total_bytes_processed,
            _ => {}
        }
    }
    (size, unmodified)
}

/// Whether a backup lost most of what the one before had. A server that was taken over may keep
/// quiet about it.
fn shrunk(id: &str, here: &[Run], all: &[Snapshot]) -> Option<String> {
    // Its snapshots have other IDs here than on the server
    let run = here.iter().find(|r| r.id == id)?;
    if run.kind == SERVER {
        return None;
    }
    let before = here
        .iter()
        .find(|r| r.ok && r.site_key == run.site_key && r.kind == run.kind && r.time < run.time)?;
    let (after, unmodified) = size_of(run, all);
    policy::suspicious(size_of(before, all).0, after, unmodified)
        .map(|why| format!("{}: {why}", run.domain))
}

fn run(
    name: Option<&str>,
    always: bool,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if plan(global, out, &["copy the backups that are new"]) {
        return Ok(());
    }
    let now = Utc::now();
    let mut failed = Vec::new();
    for c in IndependentCopy::open_all(name)? {
        // A time in the future means that the clock was wrong
        let recent = |t: DateTime<Utc>| t <= now && (now - t).num_hours() < EVERY_HOURS;
        if !always && c.time("last").is_some_and(recent) {
            continue;
        }
        let Ok(_lock) = c.lock() else {
            out.info(format!("{}: another run is still copying", c.settings.from));
            continue;
        };
        match c.copy(now) {
            Ok(n) => out.info(format!("{}: copied {n} new backup(s)", c.settings.from)),
            Err(e) => {
                let e = full_message(&e);
                if c.is_overdue(now) {
                    c.alert(
                        "critical",
                        &format!("nothing was copied for more than {MAX_AGE_HOURS} hours: {e}"),
                    );
                }
                failed.push(format!("{}: {e}", c.settings.from));
            }
        }
    }
    fail_if_any(&failed)?;
    heartbeat(HEARTBEAT, out);
    if global.json {
        out.print_json_ok(&serde_json::json!({ "failed": failed }));
    }
    Ok(())
}

fn status(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let now = Utc::now();
    let mut all = Vec::new();
    for c in IndependentCopy::open_all(None)? {
        let runs = group_runs(&c.dest.snapshots()?);
        let mut newest: BTreeMap<&str, &Run> = BTreeMap::new();
        for r in runs.iter().filter(|r| r.ok && r.kind != "db") {
            newest.entry(&r.site_key).or_insert(r);
        }
        let mut sites: Vec<(String, DateTime<Utc>)> = newest
            .values()
            .map(|r| {
                let name = if r.kind == SERVER {
                    "(server)"
                } else {
                    &r.domain
                };
                (name.to_string(), r.time)
            })
            .collect();
        sites.sort();
        let mut warnings = Vec::new();
        if c.is_overdue(now) {
            warnings.push(format!(
                "Nothing was copied for more than {MAX_AGE_HOURS} hours. See: journalctl -u awxops-copy"
            ));
        }
        if let Some(why) = c.paused()? {
            warnings.push(format!("Old backups are not deleted from the copy: {why}"));
        }
        let stored = c.dest.stored_bytes()?;
        let last = c.time("last");
        if !global.json {
            out.info(format!(
                "{} -> {}: {:.2} GB, last copied {}",
                c.settings.from,
                c.settings.to,
                stored as f64 / 1e9,
                last.map_or("never".to_string(), |t| t
                    .format("%Y-%m-%d %H:%M UTC")
                    .to_string())
            ));
            for (name, time) in &sites {
                out.info(format!(
                    "  {name}: newest backup of {} UTC",
                    time.format("%Y-%m-%d %H:%M")
                ));
            }
            for w in &warnings {
                out.warn(w);
            }
        }
        all.push(serde_json::json!({
            "name": c.name,
            "from": c.settings.from,
            "to": c.settings.to,
            "stored_bytes": stored,
            "last_copy": last,
            "newest": sites.into_iter().map(|(n, t)| serde_json::json!({ "name": n, "time": t })).collect::<Vec<_>>(),
            "warnings": warnings,
        }));
    }
    if global.json {
        out.print_json_ok(&all);
    }
    Ok(())
}

fn resume(name: Option<&str>, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if plan(global, out, &["delete expired backups from the copy again"]) {
        return Ok(());
    }
    let c = IndependentCopy::open_one(name)?;
    let now = Utc::now();
    let was_paused = c.paused()?.is_some();
    c.db.delete_meta(&c.key("paused"))?;
    // What is missing on the server until now has been looked at
    c.set_time("accepted", now)?;
    for what in ["last", "maintenance"] {
        if c.time(what).is_some_and(|t| t > now) {
            c.set_time(what, now)?;
        }
    }
    let from = &c.settings.from;
    let text = if was_paused {
        format!("Accepted. Backups in the copy of {from} expire on their normal schedule again.")
    } else {
        format!(
            "The clean-up of the copy of {from} was not paused, so there was nothing to accept."
        )
    };
    answer(global, out, &text, serde_json::json!({ "resumed": c.name }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn now() -> DateTime<Utc> {
        parse_time("2026-12-28T12:00:00Z").unwrap()
    }

    fn at(hours_ago: i64) -> Run {
        Run {
            id: format!("r{hours_ago}"),
            site_key: "k".into(),
            domain: "a.com".into(),
            kind: "full".into(),
            time: now() - Duration::hours(hours_ago),
            ok: true,
            protected: false,
            snapshots: vec![format!("s{hours_ago}")],
        }
    }

    fn daily(days: std::ops::Range<i64>) -> Vec<Run> {
        days.map(|d| at(d * 24)).collect()
    }

    fn rules() -> Effective {
        policy::effective(&BackupConfig::default(), None, false).unwrap()
    }

    #[test]
    fn copies_are_named_after_their_source() {
        assert_eq!(name_of("my-bucket"), "my-bucket");
        assert_eq!(name_of("/mnt/disk/a"), "mnt-disk-a");
        assert_eq!(name_of("../x"), "x");
    }

    #[test]
    fn backups_with_an_impossible_time_are_refused() {
        let last = Some(now() - Duration::days(1));
        assert!(has_plausible_time(&at(2), last, now()));
        assert!(has_plausible_time(&at(3 * 24), last, now()));
        assert!(!has_plausible_time(&at(20 * 24), last, now()));
        assert!(!has_plausible_time(&at(-3), last, now()));
        // The first copy takes the whole history, and a late one what it missed
        assert!(has_plausible_time(&at(100 * 24), None, now()));
        let long_ago = Some(now() - Duration::days(30));
        assert!(has_plausible_time(&at(29 * 24), long_ago, now()));
    }

    #[test]
    fn expired_backups_are_not_copied_again() {
        let there = daily(0..400);
        let new: Vec<&Run> = there.iter().collect();
        let copied = worth_copying(&new, &[], &there, &rules(), now());
        assert!(copied.len() > 30 && copied.len() < 50, "{}", copied.len());
        let here: Vec<Run> = copied.into_iter().cloned().collect();
        let rest: Vec<&Run> = there
            .iter()
            .filter(|r| !here.iter().any(|h| h.id == r.id))
            .collect();
        assert!(worth_copying(&rest, &here, &there, &rules(), now()).is_empty());
    }

    #[test]
    fn deleted_backups_are_noticed() {
        let here = daily(0..60);
        let all_there = daily(0..60);
        assert_eq!(lost(&all_there, &here, &rules(), None, now()), None);
        // Its own clean-up may be ahead of ours
        let thinned: Vec<Run> = daily(0..60)
            .into_iter()
            .filter(|r| (now() - r.time).num_days() < 28)
            .collect();
        assert_eq!(lost(&thinned, &here, &rules(), None, now()), None);
        let why = lost(&daily(0..5), &here, &rules(), None, now()).unwrap();
        assert!(why.contains("25 of 30") && why.contains("a.com"), "{why}");
        assert!(lost(&[], &here, &rules(), None, now()).is_some());
        assert_eq!(lost(&[], &here, &rules(), Some(now()), now()), None);
    }

    #[test]
    fn a_site_that_lost_its_files_is_noticed() {
        let snapshot = |id: &str, files: i64| -> Snapshot {
            serde_json::from_value(serde_json::json!({
                "id": id, "time": now(), "tags": ["part:files"],
                "summary": {"total_files_processed": files, "total_bytes_processed": files, "files_unmodified": files}
            }))
            .unwrap()
        };
        let runs = daily(0..2);
        let same = [snapshot("s0", 100), snapshot("s24", 100)];
        assert_eq!(shrunk("r0", &runs, &same), None);
        let less = [snapshot("s0", 10), snapshot("s24", 100)];
        assert!(shrunk("r0", &runs, &less).unwrap().starts_with("a.com"));
        // Nothing to compare the oldest one with
        assert_eq!(shrunk("r24", &runs, &less), None);
    }
}
