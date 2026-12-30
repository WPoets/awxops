//! Our own software with known security holes.
//!
//! Vulnerability databases don't list Awesome XP and Awesome Enterprise, so their first safe
//! versions are kept here. Everything is read from the files, without starting WordPress: the
//! check has to work on a site that is broken or hacked.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::db::SiteRecord;
use crate::security::vulns::compare;
use crate::wp::{github, SiteWp};

const LIBRARY: &str = "Awesome Enterprise library";
const LIBRARY_SAFE: &str = "3.6.5";

/// `Plugin Name` header and the first version without known holes. None is known for the old
/// Awesome Enterprise plugin, which came before the library.
const PLUGINS: [(&str, Option<&str>); 2] =
    [("Awesome XP", Some("1.2.7")), ("Awesome Enterprise", None)];

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    /// Software that must be updated
    pub insecure: Vec<String>,
    /// What could not be checked. Never read this as safe
    pub errors: Vec<String>,
}

impl Findings {
    /// Everything in one sentence, for an alert. `None` if there is nothing to say.
    pub fn summary(&self, domain: &str) -> Option<String> {
        let all: Vec<&str> = self
            .insecure
            .iter()
            .chain(&self.errors)
            .map(String::as_str)
            .collect();
        (!all.is_empty()).then(|| format!("{domain}: {}", all.join("; ")))
    }
}

pub fn check(site: &SiteRecord) -> Findings {
    let mut found = Findings::default();
    let webroot = Path::new(&site.webroot);
    check_plugins(webroot, &site.domain, &mut found);

    let config = fs::read_to_string(webroot.join("wp-config.php")).unwrap_or_default();
    if config.contains("AWESOME_PATH") {
        // The value can be an expression, so PHP has to work it out
        let path = SiteWp::prepare(site)
            .and_then(|wp| wp.run(&["config", "get", "AWESOME_PATH", "--type=constant"]));
        match path {
            Ok(p) => check_library(Path::new(p.trim()), &mut found),
            Err(_) => found.errors.push(format!(
                "{LIBRARY}: could not be checked, because AWESOME_PATH in wp-config.php could not be read"
            )),
        }
    }
    found
}

fn check_plugins(webroot: &Path, domain: &str, found: &mut Findings) {
    let dirs = fs::read_dir(webroot.join("wp-content/plugins"));
    for dir in dirs.into_iter().flatten().flatten() {
        let Some((name, version)) = github::plugin_header(&dir.path()) else {
            continue;
        };
        let Some((name, safe)) = PLUGINS.iter().find(|(n, _)| *n == name) else {
            continue;
        };
        let folder = dir.file_name().to_string_lossy().into_owned();
        let Some(version) = version else {
            found.errors.push(format!(
                "{name} ({folder}): could not be checked, because it does not state its version"
            ));
            continue;
        };
        match safe {
            None => found.insecure.push(format!(
                "{name} {version} ({folder}) has known SQL injection holes, and no fixed version is known; replace it"
            )),
            Some(safe) if compare(&version, safe).is_lt() => found.insecure.push(format!(
                "{name} {version} has known SQL injection holes; update it to {safe} or later: sudo awxops update {domain} --plugins"
            )),
            Some(_) => {}
        }
    }
}

/// Composer puts this library anywhere on the disk. It states its version only in its changelog.
fn check_library(dir: &Path, found: &mut Findings) {
    let fix = format!("update it to {LIBRARY_SAFE} or later with Composer");
    let place = dir.display();
    // The query that was used in real attacks. Finding it is proof, whatever the version says
    let connector = read(&dir.join("core-handlers/connectors/wp_conn.php"));
    if connector.as_deref().is_some_and(has_injectable_query) {
        found.insecure.push(format!(
            "{LIBRARY} in {place} builds SQL queries from request data; {fix}"
        ));
        return;
    }
    let version = read(&dir.join("README.md")).and_then(|t| changelog_version(&t));
    match version {
        Some(v) if compare(&v, LIBRARY_SAFE).is_lt() => found.insecure.push(format!(
            "{LIBRARY} {v} in {place} has known SQL injection holes; {fix}"
        )),
        Some(_) if connector.is_some() => {}
        _ => found.errors.push(format!(
            "{LIBRARY}: could not be checked, because {place} does not show which version it is; make sure that it is {LIBRARY_SAFE} or later"
        )),
    }
}

/// A regular file, up to a size that no such file reaches.
fn read(path: &Path) -> Option<String> {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut bytes = Vec::new();
    let file = fs::File::open(path).ok()?;
    file.take(1024 * 1024).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// `post_name='" . $module . "'`: the module name goes into the query as it is.
fn has_injectable_query(php: &str) -> bool {
    php.lines()
        .map(|l| l.split_whitespace().collect::<String>())
        .any(|l| !l.starts_with("//") && l.contains("post_name='\".$module.\"'"))
}

/// The first heading like `##### 3.6.5`.
fn changelog_version(readme: &str) -> Option<String> {
    readme.lines().find_map(|l| {
        let title = l.trim().strip_prefix("##")?.trim_start_matches('#').trim();
        (title.starts_with(|c: char| c.is_ascii_digit())
            && title.contains('.')
            && title.chars().all(|c| c.is_ascii_digit() || c == '.'))
        .then(|| title.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn old_plugins_are_found_by_name_not_by_folder() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = |folder: &str, header: &str| {
            write(
                &dir.path()
                    .join(format!("wp-content/plugins/{folder}/main.php")),
                &format!("<?php\n/*\n{header}\n*/"),
            )
        };
        plugin("awesome-xp", "Plugin Name: Awesome XP\nVersion: 1.2.7.1");
        plugin(
            "awesome-enterprise-wp",
            "Plugin Name: Awesome Enterprise WP\nVersion: 3.2.5",
        );
        let mut found = Findings::default();
        check_plugins(dir.path(), "a.com", &mut found);
        assert_eq!(found, Findings::default());

        plugin("renamed", "Plugin Name: Awesome XP\nVersion: 1.2.6");
        plugin("old", "Plugin Name: Awesome Enterprise\nVersion: 1.3.4");
        plugin("none", "Plugin Name: Awesome XP");
        check_plugins(dir.path(), "a.com", &mut found);
        found.insecure.sort();
        assert_eq!(found.insecure.len(), 2, "{found:?}");
        assert!(found.insecure[0].starts_with("Awesome Enterprise 1.3.4 (old)"));
        assert!(found.insecure[1].starts_with("Awesome XP 1.2.6"));
        assert_eq!(found.errors.len(), 1);
        assert!(found.summary("a.com").unwrap().starts_with("a.com: "));
        assert_eq!(Findings::default().summary("a.com"), None);
    }

    #[test]
    fn the_library_is_judged_by_code_and_changelog() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let check = || {
            let mut f = Findings::default();
            check_library(root, &mut f);
            (f.insecure.len(), f.errors.len())
        };
        let safe = r#"//$sql="... post_name='" . $module . "'";
            $sql="select a from ".$t." where post_type=? and post_name=?";"#;
        let bad = r#"$sql="select a from ".$t." where post_name='" . $module . "'";"#;
        let connector = root.join("core-handlers/connectors/wp_conn.php");
        let readme = root.join("README.md");

        assert_eq!(check(), (0, 1), "nothing there");
        write(&connector, safe);
        assert_eq!(check(), (0, 1), "no version");
        write(
            &readme,
            "# X\n### Changelog\n##### 3.6.5\n* a\n##### 3.6.4\n",
        );
        assert_eq!(check(), (0, 0));
        write(&connector, bad);
        assert_eq!(check(), (1, 0), "patched README, old code");
        write(&connector, safe);
        write(&readme, "##### 3.6.4\n");
        assert_eq!(check(), (1, 0));
    }
}
