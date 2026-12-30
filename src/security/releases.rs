//! Compares plugins and themes from GitHub with the files of their release.
//!
//! WordPress.org publishes checksums only for its own plugins. For the others, awxops keeps the
//! checksums of every release that it downloads, in files that sites can't change.

use std::collections::BTreeSet;
use std::path::Path;

use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::{AwxError, Result};
use crate::wp::github::{hash_file, header_version, item_dir, sources, walk, Checksums, Releases};

#[derive(Debug, Default)]
pub struct GithubCheck {
    /// `plugin/<folder>` or `theme/<folder>`
    pub checked: BTreeSet<String>,
    pub issues: Vec<String>,
    /// Git checkouts, which match no release
    pub not_checked: Vec<String>,
    pub errors: Vec<String>,
}

pub fn check(db: &StateDb, cfg: &AwxConfig, site: &SiteRecord) -> GithubCheck {
    let mut out = GithubCheck::default();
    let sources = match sources(db, cfg, site) {
        Ok(s) => s,
        Err(e) => {
            out.errors.push(e.to_string());
            return out;
        }
    };
    let mut releases = Releases::default();
    for (key, source) in &sources {
        let Some((kind, name)) = key.split_once('/') else {
            continue;
        };
        let dir = item_dir(&site.webroot, kind, name);
        // Only where awxops didn't install it: an attacker can add a `.git` folder as well
        if source.tag.is_empty() && dir.join(".git").exists() {
            out.not_checked.push(name.to_string());
            continue;
        }
        let stated = header_version(&dir, kind);
        let list = stated
            .iter()
            .chain((!source.tag.is_empty()).then_some(&source.tag))
            .map(|version| releases.checksums(source, version))
            .find(|r| !matches!(r, Ok(None)));
        let place = format!("wp-content/{kind}s/{name}");
        let result = match list {
            Some(Ok(Some(list))) => compare_files(&dir, &place, &list),
            Some(Err(e)) => Err(e),
            _ => Err(AwxError::NotFound(format!(
                "{} is not a release of github.com/{}/{}",
                stated.map_or("its version".to_string(), |v| format!("version {v}")),
                source.owner,
                source.repo
            ))),
        };
        out.checked.insert(key.clone());
        match result {
            Ok(issues) => out.issues.extend(issues),
            Err(e) => out.errors.push(format!(
                "{name}: {}",
                e.detail().map_or(e.to_string(), String::from)
            )),
        }
    }
    out
}

/// No release has a larger file. A site could use a huge one to stop the audit.
const MAX_FILE: u64 = 512 * 1024 * 1024;

fn compare_files(dir: &Path, place: &str, release: &Checksums) -> Result<Vec<String>> {
    let mut issues = Vec::new();
    let mut seen = BTreeSet::new();
    walk(dir, &mut |rel, e| {
        seen.insert(rel.to_string());
        let what = match release.get(rel) {
            None => "not part of the release",
            Some(_) if !e.file_type()?.is_file() => "a link or special file",
            Some(_) if e.metadata()?.len() > MAX_FILE => "changed",
            Some(want) if hash_file(&e.path())? != *want => "changed",
            Some(_) => return Ok(()),
        };
        issues.push(format!("{place}/{rel} ({what})"));
        Ok(())
    })?;
    // Files like `.github/x` are often left out on purpose
    let hidden = |rel: &str| rel.split('/').any(|part| part.starts_with('.'));
    issues.extend(
        release
            .keys()
            .filter(|rel| !seen.contains(*rel) && !hidden(rel))
            .map(|rel| format!("{place}/{rel} (missing)")),
    );
    issues.sort();
    Ok(issues)
}

/// Whether a line of the WordPress.org check is about something that came from GitHub.
/// WordPress.org can have another plugin with the same name.
pub fn is_from_github(checked: &BTreeSet<String>, issue: &str) -> bool {
    issue
        .strip_prefix("wp-content/plugins/")
        .and_then(|r| r.split('/').next())
        .is_some_and(|name| checked.contains(&format!("plugin/{name}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn checksums_of(dir: &Path) -> Checksums {
        let mut list = Checksums::new();
        walk(dir, &mut |rel, e| {
            list.insert(rel.to_string(), hash_file(&e.path())?);
            Ok(())
        })
        .unwrap();
        list
    }

    #[test]
    fn changed_missing_and_added_files_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("lib/deep")).unwrap();
        for f in ["main.php", "lib/a.php", "lib/deep/b.js", ".gitignore"] {
            fs::write(root.join(f), f).unwrap();
        }
        let release = checksums_of(root);
        assert_eq!(release.len(), 4);
        let check = || compare_files(root, "p", &release).unwrap();
        assert!(check().is_empty());

        fs::write(root.join("main.php"), "evil").unwrap();
        fs::write(root.join("lib/shell.php"), "evil").unwrap();
        fs::remove_file(root.join("lib/deep/b.js")).unwrap();
        fs::remove_file(root.join(".gitignore")).unwrap();
        fs::remove_file(root.join("lib/a.php")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", root.join("lib/a.php")).unwrap();
        assert_eq!(
            check(),
            [
                "p/lib/a.php (a link or special file)",
                "p/lib/deep/b.js (missing)",
                "p/lib/shell.php (not part of the release)",
                "p/main.php (changed)"
            ]
        );
    }

    #[test]
    fn wordpress_org_does_not_judge_github_plugins() {
        let checked = BTreeSet::from(["plugin/tool".to_string()]);
        assert!(is_from_github(
            &checked,
            "wp-content/plugins/tool/a.php (x)"
        ));
        assert!(!is_from_github(
            &checked,
            "wp-content/plugins/tools/a.php (x)"
        ));
    }
}
