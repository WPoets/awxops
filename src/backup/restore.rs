//! Puts a backup back. Everything is checked in a private folder first, and an interrupted
//! restore is undone by the next scheduler pass (docs/08 §6).

use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::security::baseline;
use crate::site::harden;
use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::util::output::OutputContext;
use crate::util::password::random_alnum;
use crate::util::tx::atomic_write_file;

const SCRATCH: &str = "awx_restore_";
const JOURNALS: &str = "/var/lib/awxops/restore-journal";

fn sql_failed(detail: String) -> AwxError {
    AwxError::ExternalCommandFailed {
        cmd: "import of the database backup".to_string(),
        detail,
    }
}

/// A MariaDB user that can reach one database and nothing else, so that a dump can't either.
struct Login {
    name: String,
    pass: String,
}

/// An empty database with a user of its own. Dropping this drops both.
struct Scratch {
    db: String,
    login: Login,
}

impl Scratch {
    fn new() -> Result<Self> {
        // With the process, to find what a killed one left behind
        let name = format!("{SCRATCH}{}_{}", std::process::id(), random_alnum(8));
        let scratch = Self {
            db: name.clone(),
            login: Login {
                name,
                pass: random_alnum(32),
            },
        };
        run_mariadb_admin_sql(&format!(
            // `_` stands for any character in GRANT
            "CREATE DATABASE `{db}` CHARACTER SET utf8mb4; CREATE USER '{db}'@'localhost' IDENTIFIED BY '{pass}'; GRANT ALL PRIVILEGES ON `{pattern}`.* TO '{db}'@'localhost';",
            db = scratch.db,
            pass = scratch.login.pass,
            pattern = scratch.db.replace('_', "\\_")
        ))?;
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = run_mariadb_admin_sql(&format!(
            "DROP DATABASE IF EXISTS `{db}`; DROP USER IF EXISTS '{db}'@'localhost'",
            db = self.db
        ));
    }
}

/// The site's own database user and password.
pub fn site_login(site: &SiteRecord) -> Result<(String, String)> {
    let path = format!("/etc/awxops/secrets/{}.toml", site.slug);
    let missing = || {
        AwxError::NotFound(format!(
            "The database password of {} in {path}",
            site.domain
        ))
    };
    let secrets: toml::Value = fs::read_to_string(&path)
        .ok()
        .and_then(|t| toml::from_str(&t).ok())
        .ok_or_else(missing)?;
    let text = |k: &str| secrets.get(k).and_then(|v| v.as_str()).map(String::from);
    text("db_user").zip(text("db_pass")).ok_or_else(missing)
}

/// Views and triggers name the user who made them. Only administrators may import that, and the
/// user may not exist any more, so the importing user becomes the owner: the site's own one.
fn without_definer(line: &[u8]) -> Vec<u8> {
    let head = &line[..line.len().min(400)];
    let is_definition = head.starts_with(b"/*!50") || head.starts_with(b"CREATE DEFINER");
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let Some(start) = find(head, b"DEFINER=`").filter(|_| is_definition) else {
        return line.to_vec();
    };
    let Some(at) = find(&line[start..], b"`@`") else {
        return line.to_vec();
    };
    let host = start + at + 3;
    let Some(end) = line[host..].iter().position(|b| *b == b'`') else {
        return line.to_vec();
    };
    [&line[..start], &line[host + end + 1..]].concat()
}

/// mariadb-dump ends with this line only if nothing went wrong.
fn is_complete_dump(dump: &Path) -> Result<bool> {
    let mut f = fs::File::open(dump)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(200)))?;
    let mut end = Vec::new();
    f.read_to_end(&mut end)?;
    Ok(String::from_utf8_lossy(&end)
        .trim_end()
        .lines()
        .last()
        .is_some_and(|l| l.starts_with("-- Dump completed")))
}

fn import(dump: &Path, db: &str, user: &Login) -> Result<()> {
    let mut options = tempfile::NamedTempFile::new()?;
    write!(
        options,
        "[client]\nuser=\"{}\"\npassword=\"{}\"\nhost=localhost\n",
        user.name,
        // Option files read backslashes as escapes
        user.pass.replace('\\', "\\\\").replace('"', "\\\"")
    )?;
    let mut child = Command::new("mariadb")
        .arg(format!("--defaults-file={}", options.path().display()))
        .args(["--sandbox", "--binary-mode", db])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut written = Ok(());
    if let Some(mut stdin) = child.stdin.take() {
        let mut reader = BufReader::with_capacity(256 * 1024, fs::File::open(dump)?);
        let mut line = Vec::new();
        while reader.read_until(b'\n', &mut line)? > 0 {
            written = stdin.write_all(&without_definer(&line));
            if written.is_err() {
                break;
            }
            line.clear();
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(sql_failed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    written.map_err(|e| sql_failed(e.to_string()))
}

/// Prove that a dump can be restored, without touching the live database.
pub fn test_dump(dump: &Path, is_wordpress: bool) -> Result<()> {
    if !is_complete_dump(dump)? {
        return Err(sql_failed("the dump is cut off".to_string()));
    }
    let scratch = Scratch::new()?;
    let db = &scratch.db;
    import(dump, db, &scratch.login)?;
    if is_wordpress {
        for table in ["options", "users"] {
            let names = run_mariadb_admin_sql(&format!(
                "SELECT table_name FROM information_schema.tables WHERE table_schema = '{db}' AND table_name LIKE '%\\_{table}' ORDER BY CHAR_LENGTH(table_name)"
            ))?;
            let filled = names.lines().filter(|n| !n.contains('`')).any(|n| {
                run_mariadb_admin_sql(&format!("SELECT 1 FROM `{db}`.`{n}` LIMIT 1"))
                    .is_ok_and(|r| !r.trim().is_empty())
            });
            if !filled {
                return Err(sql_failed(format!(
                    "the WordPress table '{table}' is missing or empty"
                )));
            }
        }
    }
    Ok(())
}

/// Replace a site's live database with a tested dump.
pub fn replace_database(site: &SiteRecord, db: &str, dump: &Path) -> Result<()> {
    let (name, pass) = site_login(site)?;
    run_mariadb_admin_sql(&format!(
        "DROP DATABASE IF EXISTS `{db}`; CREATE DATABASE `{db}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
    ))?;
    import(dump, db, &Login { name, pass })
}

/// Remove links that lead out of the restored folder, and anything that isn't a file or folder.
/// Returns what was removed.
pub fn remove_unsafe_entries(root: &Path) -> Result<Vec<String>> {
    fn escapes(root: &Path, link: &Path, target: &Path) -> bool {
        let Ok(inside) = link.parent().unwrap_or(root).strip_prefix(root) else {
            return true;
        };
        if target.is_absolute() {
            return true;
        }
        let mut depth = inside.components().count() as i64;
        for c in target.components() {
            match c {
                Component::ParentDir => depth -= 1,
                Component::Normal(_) => depth += 1,
                _ => {}
            }
            if depth < 0 {
                return true;
            }
        }
        false
    }
    fn walk(root: &Path, dir: &Path, removed: &mut Vec<String>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            let bad = if kind.is_symlink() {
                escapes(root, &path, &fs::read_link(&path)?)
            } else {
                !kind.is_dir() && !kind.is_file()
            };
            if bad {
                fs::remove_file(&path)?;
                removed.push(
                    path.strip_prefix(root)
                        .unwrap_or(&path)
                        .display()
                        .to_string(),
                );
            } else if kind.is_dir() {
                walk(root, &path, removed)?;
            }
        }
        Ok(())
    }
    let mut removed = Vec::new();
    walk(root, root, &mut removed)?;
    Ok(removed)
}

/// What an interrupted restore changed, to undo it.
#[derive(Debug, Serialize, Deserialize)]
struct Journal {
    domain: String,
    stage: PathBuf,
    /// Local backup of the site from just before
    archive: Option<PathBuf>,
    /// The live database was or is being replaced
    database: bool,
    cron_was_paused: bool,
}

fn journal_path(slug: &str) -> PathBuf {
    Path::new(JOURNALS).join(format!("{slug}.json"))
}

impl Journal {
    fn save(&self, slug: &str) -> Result<()> {
        let text = serde_json::to_string(self).unwrap_or_default();
        atomic_write_file(&journal_path(slug), text.as_bytes(), 0o600)
    }
}

fn site_base(site: &SiteRecord) -> PathBuf {
    PathBuf::from(format!("/var/www/{}", site.domain))
}

/// Folders of a site that a file backup holds.
const PARTS: [&str; 2] = ["htdocs", "conf/nginx"];

fn undo(db: &StateDb, site: &SiteRecord, j: &Journal) -> Result<()> {
    let base = site_base(site);
    for part in PARTS {
        let old = j.stage.join("old").join(part);
        if old.exists() {
            let live = base.join(part);
            if live.exists() {
                fs::remove_dir_all(&live)?;
            }
            fs::rename(old, live)?;
        }
    }
    if j.database {
        if let Some(ref name) = site.db_name {
            let archive = j.archive.as_deref().ok_or_else(|| {
                AwxError::Runtime(
                    "the database can't be put back, because there was no local backup".to_string(),
                )
            })?;
            let sql = crate::ops::extract_archive_sql(archive, &j.stage)?;
            replace_database(site, name, &sql)?;
        }
    }
    finish(db, site, j)
}

/// End maintenance mode and remove the traces of a restore.
fn finish(db: &StateDb, site: &SiteRecord, j: &Journal) -> Result<()> {
    let _ = fs::remove_file(site_base(site).join("htdocs/.maintenance"));
    db.set_cron_paused(&site.domain, j.cron_was_paused)?;
    fs::remove_file(journal_path(&site.slug))?;
    let _ = fs::remove_dir_all(&j.stage);
    Ok(())
}

/// Remove scratch databases and unpacked backups of processes that were killed.
pub fn clean_up(sites: &[SiteRecord]) {
    let is_running = |name: &str| {
        name.strip_prefix(SCRATCH)
            .and_then(|r| r.split('_').next())
            .and_then(|pid| fs::read_to_string(format!("/proc/{pid}/comm")).ok())
            .is_some_and(|c| c.trim() == "awxops")
    };
    let names = run_mariadb_admin_sql(&format!(
        "SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE '{p}%' UNION SELECT user FROM mysql.user WHERE user LIKE '{p}%'",
        p = SCRATCH.replace('_', "\\_")
    ))
    .unwrap_or_default();
    for name in names.lines().filter(|n| !is_running(n)) {
        if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            let _ = run_mariadb_admin_sql(&format!(
                "DROP DATABASE IF EXISTS `{name}`; DROP USER IF EXISTS '{name}'@'localhost'"
            ));
        }
    }
    for site in sites {
        if journal_path(&site.slug).exists() {
            continue;
        }
        for entry in fs::read_dir(site_base(site))
            .into_iter()
            .flatten()
            .flatten()
        {
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|e| e.as_secs() > 86_400));
            if old && entry.file_name().to_string_lossy().starts_with(".restore-") {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

/// Undo restores that a crash or restart interrupted. Returns a message for each.
pub fn undo_interrupted(db: &StateDb) -> Vec<(String, bool)> {
    let mut messages = Vec::new();
    for entry in fs::read_dir(JOURNALS).into_iter().flatten().flatten() {
        let Some(j) = fs::read_to_string(entry.path())
            .ok()
            .and_then(|t| serde_json::from_str::<Journal>(&t).ok())
        else {
            continue;
        };
        let undone = db.get_site_required(&j.domain).and_then(|site| {
            // Held by a restore that is still running
            let _lock = crate::util::lock::site_data(&site.slug)?;
            if !entry.path().exists() {
                return Ok(false);
            }
            undo(db, &site, &j)?;
            let _ = settle(&site);
            Ok(true)
        });
        match undone {
            Ok(true) => messages.push((
                format!(
                    "An interrupted restore of {} was undone; the site is as it was before",
                    j.domain
                ),
                true,
            )),
            Ok(false) => {}
            Err(AwxError::PreflightFailed(_)) => {}
            Err(e) => messages.push((
                format!(
                    "An interrupted restore of {} could not be undone: {e}. Local backup: {}",
                    j.domain,
                    j.archive
                        .as_ref()
                        .map_or("none".to_string(), |a| a.display().to_string())
                ),
                false,
            )),
        }
    }
    messages
}

/// Owners, permissions and security settings of the site as it is now.
fn settle(site: &SiteRecord) -> Result<()> {
    let cfg = crate::config::AwxConfig::load_default_path()?;
    harden::apply_permissions(site)?;
    if crate::wp::is_wordpress(site) {
        harden::apply(site, &cfg)?;
    }
    crate::os::systemd::reload("nginx.service")
}

fn nginx_accepts_config() -> Result<()> {
    let out = Command::new("nginx").args(["-t", "-q"]).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(AwxError::ConfigValidationFailed {
        message: "Nginx rejects the site's restored configuration".to_string(),
        detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
    })
}

/// A checked backup, ready to be switched in.
pub struct Staged {
    /// Holds `new/htdocs`, `new/conf/nginx` and `db.sql`, as far as they are restored
    pub dir: PathBuf,
    pub files: bool,
    pub database: bool,
}

pub fn stage_dir(site: &SiteRecord, run_id: &str) -> Result<PathBuf> {
    // On the same disk as the site, so that switching is a rename
    let dir = site_base(site).join(format!(".restore-{run_id}"));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(dir.join("new"))?;
    fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(dir)
}

/// Switch a staged backup into the live site, or leave the site as it was.
pub fn switch_in(
    db: &StateDb,
    site: &SiteRecord,
    staged: &Staged,
    archive: Option<PathBuf>,
    out: &mut OutputContext,
) -> Result<()> {
    let mut journal = Journal {
        domain: site.domain.clone(),
        stage: staged.dir.clone(),
        archive,
        database: false,
        cron_was_paused: db.is_cron_paused(&site.domain)?,
    };
    journal.save(&site.slug)?;
    let res = baseline::accept_changes_of(site, || switch(db, site, staged, &mut journal));
    if let Err(e) = res {
        let undone = undo(db, site, &journal);
        let _ = settle(site);
        return Err(match undone {
            Ok(()) => AwxError::Runtime(format!("Nothing was restored; the site is unchanged. {e}")),
            Err(u) => AwxError::Runtime(format!(
                "The restore failed ({e}) and could not be undone: {u}. Local backup of the site: {}",
                journal
                    .archive
                    .as_ref()
                    .map_or("none".to_string(), |a| a.display().to_string())
            )),
        });
    }
    finish(db, site, &journal)?;
    let cfg = crate::config::AwxConfig::load_default_path()?;
    crate::wp::refresh_site_caches(site, &cfg, out);
    Ok(())
}

fn switch(db: &StateDb, site: &SiteRecord, staged: &Staged, journal: &mut Journal) -> Result<()> {
    let base = site_base(site);
    let is_wp = crate::wp::is_wordpress(site);
    db.set_cron_paused(&site.domain, true)?;
    if is_wp {
        // WordPress answers every request with 503 until this file is gone
        for root in [base.join("htdocs"), staged.dir.join("new/htdocs")] {
            if root.is_dir() {
                atomic_write_file(
                    &root.join(".maintenance"),
                    b"<?php $upgrading = 4102444800;\n",
                    0o644,
                )?;
            }
        }
    }
    if staged.files {
        for part in PARTS {
            let new = staged.dir.join("new").join(part);
            if !new.is_dir() {
                continue;
            }
            let live = base.join(part);
            let old = staged.dir.join("old").join(part);
            fs::create_dir_all(old.parent().unwrap_or(&staged.dir))?;
            fs::create_dir_all(live.parent().unwrap_or(&base))?;
            if live.exists() {
                fs::rename(&live, old)?;
            }
            fs::rename(new, live)?;
        }
        nginx_accepts_config()?;
    }
    if staged.database {
        if let Some(ref name) = site.db_name {
            journal.database = true;
            journal.save(&site.slug)?;
            replace_database(site, name, &staged.dir.join("db.sql"))?;
        }
    }
    settle(site)?;
    if is_wp {
        // Fails if WordPress can't start or can't reach its database
        crate::wp::SiteWp::prepare(site)?.run(&["option", "get", "siteurl"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definers_are_removed_from_definitions_only() {
        let f = |s: &str| String::from_utf8(without_definer(s.as_bytes())).unwrap();
        assert_eq!(
            f("/*!50017 DEFINER=`wp_a`@`localhost`*/ /*!50003 TRIGGER t\n"),
            "/*!50017 */ /*!50003 TRIGGER t\n"
        );
        assert_eq!(
            f("CREATE DEFINER=`a`@`%` PROCEDURE p()\n"),
            "CREATE  PROCEDURE p()\n"
        );
        let data = "INSERT INTO `x` VALUES ('DEFINER=`a`@`b`');\n";
        assert_eq!(f(data), data);
        assert_eq!(f("/*!50013 DEFINER=`a"), "/*!50013 DEFINER=`a");
    }

    #[test]
    fn a_cut_off_dump_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("d.sql");
        fs::write(&p, "INSERT 1;\n-- Dump completed\n").unwrap();
        assert!(is_complete_dump(&p).unwrap());
        fs::write(&p, "-- Dump completed\nINSERT").unwrap();
        assert!(!is_complete_dump(&p).unwrap());
        fs::write(&p, "").unwrap();
        assert!(!is_complete_dump(&p).unwrap());
    }

    #[test]
    fn links_out_of_the_site_are_removed() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("htdocs/a")).unwrap();
        fs::write(root.join("htdocs/f"), "x").unwrap();
        symlink("../f", root.join("htdocs/a/good")).unwrap();
        symlink("/etc/passwd", root.join("htdocs/abs")).unwrap();
        symlink("../../../etc/passwd", root.join("htdocs/a/up")).unwrap();
        symlink("x/../../../y", root.join("htdocs/sneaky")).unwrap();
        let mut removed = remove_unsafe_entries(root).unwrap();
        removed.sort();
        assert_eq!(removed, ["htdocs/a/up", "htdocs/abs", "htdocs/sneaky"]);
        assert!(root.join("htdocs/a/good").exists());
    }
}
