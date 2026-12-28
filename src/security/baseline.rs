//! What a site's sensitive files and administrators looked like when they were last accepted.
//!
//! These files have no official checksums, so the audit can only report that they changed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::db::SiteRecord;
use crate::error::Result;
use crate::util::tx::atomic_write_file;
use crate::wp::SiteWp;

const DIR: &str = "/var/lib/awxops/baseline";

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
                hash(&fs::read(&p).unwrap_or_default())
            };
            out.insert(rel.display().to_string(), value);
        }
    }
}

fn files(webroot: &Path) -> Snapshot {
    let mut out = Snapshot::new();
    for name in FILES {
        if let Ok(bytes) = fs::read(webroot.join(name)) {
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

fn load(site: &SiteRecord) -> Option<Snapshot> {
    let text = fs::read_to_string(path(site)).ok()?;
    serde_json::from_str::<Stored>(&text).ok().map(|s| s.items)
}

fn save(site: &SiteRecord, items: Snapshot) -> Result<()> {
    let text = serde_json::to_string_pretty(&Stored { items })?;
    atomic_write_file(&path(site), text.as_bytes(), 0o600)
}

fn changes(old: &Snapshot, new: &Snapshot) -> Vec<String> {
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
    match load(site) {
        Some(old) if !accept => Ok(changes(&old, &now)),
        _ => {
            save(site, now)?;
            Ok(Vec::new())
        }
    }
}

/// What `now` should be compared with after awxops changed `before` into `after`: its own changes
/// are accepted, and anything that already differed stays reported.
fn merge(accepted: &Snapshot, before: &Snapshot, after: &Snapshot) -> Snapshot {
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
            let merged = merge(&accepted, &before, &after);
            if merged != accepted {
                if let Err(e) = save(site, merged) {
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
