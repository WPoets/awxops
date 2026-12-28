//! Whether a backup holds everything that a site needs, and what makes it less reliable.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::restic::Repo;
use crate::db::SiteRecord;
use crate::error::Result;
use crate::stack::db_tools::{detect_wp_table_prefix, run_mariadb_admin_sql};

const UPLOADS: &str = "htdocs/wp-content/uploads";

#[derive(Default)]
pub struct Checked {
    /// Media files that exist, but not in the backup
    pub left_out: Option<String>,
    /// Media files that WordPress lists, but that are gone
    pub gone: Option<String>,
}

fn is_name(v: &str) -> bool {
    !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The site's media files according to its database, below `UPLOADS`.
pub fn media(site: &SiteRecord) -> Result<Vec<String>> {
    let Some(db) = site.db_name.as_deref().filter(|d| is_name(d)) else {
        return Ok(Vec::new());
    };
    let webroot = PathBuf::from(format!("/var/www/{}/htdocs", site.domain));
    // The site can write anything into this file
    let prefix = match detect_wp_table_prefix(&webroot) {
        Some(p) if crate::wp::is_wordpress(site) && is_name(&p) => p,
        _ => return Ok(Vec::new()),
    };
    let tables = run_mariadb_admin_sql(&format!(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = '{db}' AND table_name REGEXP '^{prefix}([0-9]+_)?postmeta$'"
    ))?;
    let mut all = Vec::new();
    for table in tables.lines().map(str::trim).filter(|t| is_name(t)) {
        let values = run_mariadb_admin_sql(&format!(
            "SET NAMES utf8mb4; SELECT meta_value FROM `{db}`.`{table}` WHERE meta_key = '_wp_attached_file'"
        ))?;
        let dir = subsite_dir(table, &prefix);
        all.extend(
            values
                .lines()
                .filter(|v| is_relative_file(v))
                .map(|v| format!("{dir}{v}")),
        );
    }
    Ok(all)
}

/// A multisite network keeps the files of site 2 in `sites/2`.
fn subsite_dir(table: &str, prefix: &str) -> String {
    table
        .strip_prefix(prefix)
        .and_then(|t| t.strip_suffix("_postmeta"))
        .map_or(String::new(), |n| format!("sites/{n}/"))
}

/// Not an address, a path from the root, or something that MariaDB had to escape.
fn is_relative_file(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with('/')
        && !v.contains("://")
        && !v.contains('\\')
        && !v.split('/').any(|p| p == "..")
}

/// Compare the media files from before the backup with what it holds.
pub fn check(
    site: &SiteRecord,
    repo: &Repo,
    snapshot: &str,
    media: Vec<String>,
) -> Result<Checked> {
    if media.is_empty() {
        return Ok(Checked::default());
    }
    let mut missing: HashSet<String> = media.into_iter().collect();
    let dir = format!("/{UPLOADS}");
    repo.each_file(snapshot, &dir, |path| {
        if let Some(p) = path.strip_prefix(&dir) {
            missing.remove(p.trim_start_matches('/'));
        }
    })?;
    let base = Path::new("/var/www").join(&site.domain).join(UPLOADS);
    Ok(judge(missing, |f| {
        fs::metadata(base.join(f)).is_ok_and(|m| m.is_file())
    }))
}

fn judge(missing: HashSet<String>, exists: impl Fn(&str) -> bool) -> Checked {
    let (mut left_out, mut gone): (Vec<String>, Vec<String>) =
        missing.into_iter().partition(|f| exists(f));
    left_out.sort();
    gone.sort();
    Checked {
        left_out: left_out.first().map(|f| {
            format!(
                "{} media file(s) are NOT in the backup, for example {f}. Either wp-content/uploads is a link to another folder: add that folder to [backup] include. Or [backup] exclude leaves them out",
                left_out.len()
            )
        }),
        gone: gone.first().map(|f| {
            format!(
                "{} media file(s) that WordPress lists no longer exist, for example {f}",
                gone.len()
            )
        }),
    }
}

/// Only InnoDB tables are saved as they were at one moment.
pub fn unsafe_tables(site: &SiteRecord) -> Vec<String> {
    let Some(db) = site.db_name.as_deref().filter(|d| is_name(d)) else {
        return Vec::new();
    };
    let tables = run_mariadb_admin_sql(&format!(
        "SELECT table_name FROM information_schema.tables WHERE table_schema = '{db}' AND table_type = 'BASE TABLE' AND engine <> 'InnoDB' ORDER BY table_name"
    ))
    .unwrap_or_default();
    let tables: Vec<&str> = tables
        .lines()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if tables.is_empty() {
        return Vec::new();
    }
    let shown = tables
        .iter()
        .take(5)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    vec![format!(
        "{} table(s) are not InnoDB ({shown}{}), so a change during the backup can leave them inconsistent. To convert MyISAM tables: sudo awxops db optimize {} --convert-innodb",
        tables.len(),
        if tables.len() > 5 { ", ..." } else { "" },
        site.domain
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_paths() {
        assert!(is_relative_file("2026/12/photo é.jpg"));
        for bad in [
            "",
            "/etc/passwd",
            "https://cdn/x.jpg",
            "../x",
            "a/../../x",
            "a\\nb",
        ] {
            assert!(!is_relative_file(bad), "{bad}");
        }
        assert_eq!(subsite_dir("wp_postmeta", "wp_"), "");
        assert_eq!(subsite_dir("wp_12_postmeta", "wp_"), "sites/12/");
    }

    #[test]
    fn existing_files_that_are_left_out_are_the_problem() {
        let missing = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        let c = judge(missing(&["b.jpg", "a.jpg", "gone.jpg"]), |f| {
            f != "gone.jpg"
        });
        let left_out = c.left_out.unwrap();
        assert!(left_out.starts_with("2 media") && left_out.contains("a.jpg"));
        assert!(c.gone.unwrap().contains("gone.jpg"));
        let c = judge(missing(&[]), |_| true);
        assert!(c.left_out.is_none() && c.gone.is_none());
    }
}
