//! What a site's sensitive files and administrators looked like when they were last accepted.
//!
//! These files have no official checksums, so the audit can only report that they changed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::SiteRecord;
use crate::error::AwxError;
use crate::error::Result;
use crate::security::audit::{is_empty_index, is_php_file};
use crate::security::host::read_limited;
use crate::site::harden::DATA_DIRS;
use crate::util::tx::atomic_write_file;
use crate::wp::SiteWp;

pub const DIR: &str = "/var/lib/awxops/baseline";

/// Files WordPress loads by name on every request, outside core, plugins and themes.
const FILES: [&str; 13] = [
    "wp-config.php",
    ".user.ini",
    "wp-content/advanced-cache.php",
    "wp-content/object-cache.php",
    "wp-content/db.php",
    "wp-content/db-error.php",
    "wp-content/fatal-error-handler.php",
    "wp-content/install.php",
    "wp-content/maintenance.php",
    "wp-content/php-error.php",
    "wp-content/sunrise.php",
    "wp-content/blog-deleted.php",
    "wp-content/blog-suspended.php",
];
const MU_PLUGINS: &str = "wp-content/mu-plugins";

/// File path or `administrator <login>`, with a hash of its content or email address.
pub type Snapshot = BTreeMap<String, String>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Stored {
    items: Snapshot,
    /// PHP files outside WordPress, plugins and themes that the administrator accepted
    #[serde(default)]
    php: Snapshot,
    #[serde(default)]
    scanned: Scanned,
}

/// Where the scan for suspicious code (`code_scan`) got to.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Scanned {
    /// When the last scan started that finished and left nothing to look at
    pub at: Option<DateTime<Utc>>,
    /// Suspicious files that the administrator accepted, with a hash of their content
    pub accepted: Snapshot,
}

fn path(site: &SiteRecord) -> PathBuf {
    Path::new(DIR).join(format!("{}.json", site.slug))
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn add_dir(dir: &Path, webroot: &Path, out: &mut Snapshot) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            add_dir(&p, webroot, out);
        } else if let Ok(rel) = p.strip_prefix(webroot) {
            let value = if kind.is_symlink() {
                format!(
                    "link to {}",
                    fs::read_link(&p).unwrap_or_default().display()
                )
            } else {
                hash(&read_limited(&p).unwrap_or_default())
            };
            out.insert(rel.display().to_string(), value);
        }
    }
}

fn files(webroot: &Path) -> Snapshot {
    let mut out = Snapshot::new();
    for name in FILES {
        if let Ok(bytes) = read_limited(&webroot.join(name)) {
            out.insert(name.to_string(), hash(&bytes));
        }
    }
    add_dir(&webroot.join(MU_PLUGINS), webroot, &mut out);
    out
}

fn take(site: &SiteRecord) -> Result<Snapshot> {
    let mut snapshot = files(Path::new(&site.webroot));
    let admins = SiteWp::prepare(site)?.run(&[
        "user",
        "list",
        "--role=administrator",
        "--fields=user_login,user_email",
        "--format=csv",
        "--skip-plugins",
        "--skip-themes",
    ])?;
    for line in admins.lines().skip(1) {
        if let Some((login, email)) = line.split_once(',') {
            snapshot.insert(format!("administrator {login}"), hash(email.as_bytes()));
        }
    }
    Ok(snapshot)
}

fn load(site: &SiteRecord) -> Option<Stored> {
    let text = fs::read_to_string(path(site)).ok()?;
    serde_json::from_str(&text).ok()
}

fn save(site: &SiteRecord, stored: &Stored) -> Result<()> {
    let text = serde_json::to_string_pretty(stored)?;
    atomic_write_file(&path(site), text.as_bytes(), 0o600)
}

/// PHP in the root of WordPress. The checksums cover these files.
const CORE_FILES: [&str; 14] = [
    "index.php",
    "wp-activate.php",
    "wp-blog-header.php",
    "wp-comments-post.php",
    "wp-config-sample.php",
    "wp-cron.php",
    "wp-links-opml.php",
    "wp-load.php",
    "wp-login.php",
    "wp-mail.php",
    "wp-settings.php",
    "wp-signup.php",
    "wp-trackback.php",
    "xmlrpc.php",
];

/// Folders that other checks cover, or that hold PHP files which change all the time. Nginx never
/// runs PHP in the uploads, cache and upgrade folders.
const OTHER_CHECKS: [&str; 9] = [
    "wp-admin",
    "wp-includes",
    "wp-content/plugins",
    "wp-content/themes",
    MU_PLUGINS,
    "wp-content/uploads",
    "wp-content/cache",
    "wp-content/upgrade",
    "wp-content/upgrade-temp-backup",
];

/// No real script is larger. A site could use a huge one to stop the audit.
const MAX_PHP: u64 = 32 * 1024 * 1024;

/// PHP files that belong neither to WordPress nor to a plugin or theme. Files in `data_dirs` are
/// rewritten by plugins, so only their names count.
fn other_php(webroot: &Path, data_dirs: &[&str]) -> Snapshot {
    fn walk(dir: &Path, webroot: &Path, data_dirs: &[&str], out: &mut Snapshot) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            let (Ok(kind), Ok(rel)) = (e.file_type(), p.strip_prefix(webroot)) else {
                continue;
            };
            let name = rel.display().to_string();
            if OTHER_CHECKS.contains(&name.as_str())
                || CORE_FILES.contains(&name.as_str())
                || FILES.contains(&name.as_str())
            {
                continue;
            }
            if kind.is_dir() {
                walk(&p, webroot, data_dirs, out);
            } else if kind.is_symlink() {
                if is_php_file(&p) || p.is_dir() {
                    let target = fs::read_link(&p).unwrap_or_default();
                    out.insert(name, format!("link to {}", target.display()));
                }
            } else if kind.is_file() && is_php_file(&p) && !is_empty_index(&p) {
                let size = e.metadata().map_or(0, |m| m.len());
                if size > MAX_PHP {
                    out.insert(name, format!("{size} bytes"));
                    continue;
                }
                let bytes = fs::read(&p).unwrap_or_default();
                if rel.starts_with("wp-content/languages") && is_translation(&bytes) {
                    continue;
                }
                let value = if data_dirs.iter().any(|d| rel.starts_with(d)) {
                    "data".to_string()
                } else {
                    hash(&bytes)
                };
                out.insert(name, value);
            }
        }
    }
    let mut out = Snapshot::new();
    walk(webroot, webroot, data_dirs, &mut out);
    out
}

/// Whether a file is a WordPress translation (`<?php return ['text' => 'text'];`) and nothing
/// else. WordPress installs new ones by itself.
fn is_translation(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Some(rest) = text.trim_start().strip_prefix("<?php") else {
        return false;
    };
    // Without its texts, the file may only consist of the characters and words of a list
    let mut code = String::new();
    let mut chars = rest
        .replace(r#""\0""#, "''")
        .chars()
        .collect::<Vec<_>>()
        .into_iter();
    while let Some(c) = chars.next() {
        if c != '\'' {
            code.push(c);
            continue;
        }
        loop {
            match chars.next() {
                Some('\\') => _ = chars.next(),
                Some('\'') => break,
                Some(_) => {}
                None => return false,
            }
        }
    }
    let code = code.trim();
    code.strip_prefix("return").is_some_and(|list| {
        list.replace("null", "")
            .chars()
            .all(|c| c.is_whitespace() || c.is_ascii_digit() || "[]=>,.;".contains(c))
    })
}

/// PHP files outside WordPress, plugins and themes that are new or changed since the
/// administrator last accepted them. A file is never accepted just because it was there first, or
/// because awxops restored it: it could be what an attacker left.
pub fn check_php(site: &SiteRecord, accept: bool) -> Result<Vec<String>> {
    let data_dirs: Vec<&str> = DATA_DIRS
        .into_iter()
        .chain(site.security.writable.iter().map(String::as_str))
        .collect();
    let now = other_php(Path::new(&site.webroot), &data_dirs);
    let stored = load(site);
    if accept {
        // Without a baseline, `check` makes one with the rest of the state
        let mut stored = match stored {
            Some(s) => s,
            None => Stored {
                items: take(site)?,
                ..Default::default()
            },
        };
        stored.php = now;
        save(site, &stored)?;
        return Ok(Vec::new());
    }
    let known = stored.map(|s| s.php).unwrap_or_default();
    let mut found = changes(&known, &now);
    // It is fine if one is gone
    found.retain(|c| !c.ends_with(" (removed)"));
    Ok(found)
}

pub fn changes(old: &Snapshot, new: &Snapshot) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in new {
        match old.get(name) {
            None => out.push(format!("{name} (new)")),
            Some(v) if v != value => out.push(format!("{name} (changed)")),
            _ => {}
        }
    }
    out.extend(
        old.keys()
            .filter(|k| !new.contains_key(*k))
            .map(|k| format!("{k} (removed)")),
    );
    out
}

/// Differences from the accepted state. The first call accepts the current state.
pub fn check(site: &SiteRecord, accept: bool) -> Result<Vec<String>> {
    let now = take(site)?;
    let old = load(site);
    match old {
        Some(ref old) if !accept => Ok(changes(&old.items, &now)),
        _ => {
            let stored = Stored {
                items: now,
                ..old.unwrap_or_default()
            };
            save(site, &stored)?;
            Ok(Vec::new())
        }
    }
}

/// Like `check`, but without the administrators, which only the site's code can list, and without
/// saving anything.
pub fn check_files(site: &SiteRecord) -> Result<Vec<String>> {
    let known = load(site)
        .ok_or_else(|| AwxError::NotFound("nobody has accepted a state of this site yet".into()))?;
    let mut items = known.items;
    items.retain(|name, _| !name.starts_with("administrator "));
    Ok(changes(&items, &files(Path::new(&site.webroot))))
}

pub fn scanned(site: &SiteRecord) -> Scanned {
    load(site).map(|s| s.scanned).unwrap_or_default()
}

/// Without a baseline, which `check` makes, nothing is saved and the next scan covers everything.
pub fn set_scanned(site: &SiteRecord, scanned: Scanned) -> Result<()> {
    match load(site) {
        Some(stored) => save(site, &Stored { scanned, ..stored }),
        None => Ok(()),
    }
}

/// What `now` should be compared with after awxops changed `before` into `after`: its own changes
/// are accepted, and anything that already differed stays reported.
pub fn merge(accepted: &Snapshot, before: &Snapshot, after: &Snapshot) -> Snapshot {
    let mut out = accepted.clone();
    let names = before.keys().chain(after.keys());
    for name in names {
        if before.get(name) == after.get(name) || accepted.get(name) != before.get(name) {
            continue;
        }
        match after.get(name) {
            Some(v) => out.insert(name.clone(), v.clone()),
            None => out.remove(name),
        };
    }
    out
}

/// Run `work`, which changes the site on the administrator's behalf, and accept what it changed.
pub fn accept_changes_of<T>(site: &SiteRecord, work: impl FnOnce() -> T) -> T {
    let known = load(site).and_then(|accepted| Some((accepted, take(site).ok()?)));
    let result = work();
    if let Some((accepted, before)) = known {
        if let Ok(after) = take(site) {
            let items = merge(&accepted.items, &before, &after);
            if items != accepted.items {
                let merged = Stored { items, ..accepted };
                if let Err(e) = save(site, &merged) {
                    tracing::warn!(
                        "Could not update the audit baseline of {}: {e}",
                        site.domain
                    );
                }
            }
        }
    }
    result
}

pub fn remove(site: &SiteRecord) {
    let _ = fs::remove_file(path(site));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(items: &[(&str, &str)]) -> Snapshot {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn awxops_accepts_only_its_own_changes() {
        let accepted = snap(&[("wp-config.php", "1"), ("wp-content/db.php", "1")]);
        // An attacker changed db.php and added a file; then awxops changed wp-config.php
        let before = snap(&[
            ("wp-config.php", "1"),
            ("wp-content/db.php", "2"),
            ("mu/evil.php", "9"),
        ]);
        let after = snap(&[
            ("wp-config.php", "5"),
            ("wp-content/db.php", "2"),
            ("mu/evil.php", "9"),
            ("mu/own.php", "3"),
        ]);
        let merged = merge(&accepted, &before, &after);
        assert_eq!(
            changes(&merged, &after),
            ["mu/evil.php (new)", "wp-content/db.php (changed)"]
        );
    }

    #[test]
    fn php_that_belongs_to_nothing_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let put = |name: &str, text: &str| {
            let p = root.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        };
        for f in [
            "index.php",
            "wp-config.php",
            "wp-content/object-cache.php",
            "wp-content/plugins/a/a.php",
            "wp-content/themes/t/functions.php",
            "wp-content/mu-plugins/a.php",
            "wp-content/uploads/a.php",
            "wp-includes/a.php",
            "readme.txt",
        ] {
            put(f, "<?php a();");
        }
        put("wp-content/index.php", "<?php\n// Silence is golden.\n");
        put(
            "wp-content/languages/de.l10n.php",
            "<?php\nreturn ['x'=>'it\\'s $a(b)','p'=>'a' . \"\\0\" . 'b','n'=>null];",
        );
        assert_eq!(other_php(root, &[]), Snapshot::new());

        put("wp-xz.php", "<?php a();");
        put("old/x.PHTML", "x");
        put(
            "wp-content/languages/fr.l10n.php",
            "<?php\nreturn ['x'=>a('y')];",
        );
        put("wp-content/wflogs/rules.php", "1");
        std::os::unix::fs::symlink("/tmp", root.join("link")).unwrap();
        let found = other_php(root, &["wp-content/wflogs"]);
        assert_eq!(
            found.keys().collect::<Vec<_>>(),
            [
                "link",
                "old/x.PHTML",
                "wp-content/languages/fr.l10n.php",
                "wp-content/wflogs/rules.php",
                "wp-xz.php"
            ]
        );
        put("wp-content/wflogs/rules.php", "2");
        put("wp-xz.php", "<?php b();");
        assert_eq!(
            changes(&found, &other_php(root, &["wp-content/wflogs"])),
            ["wp-xz.php (changed)"]
        );
    }

    #[test]
    fn only_plain_translations_pass() {
        for (text, want) in [
            ("<?php\nreturn ['a'=>['b'=>'c']];\n", true),
            ("<?php return ['a'=>'b']; system('id');", false),
            ("<?php return ['a'=>`id`];", false),
            ("<?php return ['a'=>\"$x\"];", false),
            ("<?php return ['a'=>'b", false),
            ("<?php $a = ['a'];", false),
            ("x", false),
        ] {
            assert_eq!(is_translation(text.as_bytes()), want, "{text}");
        }
    }

    #[test]
    fn baselines_of_older_versions_are_read() {
        let old: Stored = serde_json::from_str(r#"{"items":{"wp-config.php":"1"}}"#).unwrap();
        assert!(old.php.is_empty() && old.items.len() == 1 && old.scanned.at.is_none());
    }

    #[test]
    fn sensitive_files_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("wp-content/mu-plugins/sub")).unwrap();
        for f in [
            "wp-config.php",
            "index.php",
            "wp-content/object-cache.php",
            "wp-content/mu-plugins/sub/a.php",
        ] {
            fs::write(root.join(f), "x").unwrap();
        }
        let names: Vec<String> = files(root).into_keys().collect();
        assert_eq!(
            names,
            [
                "wp-config.php",
                "wp-content/mu-plugins/sub/a.php",
                "wp-content/object-cache.php"
            ]
        );
    }
}
