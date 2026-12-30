//! Known vulnerabilities, abandoned and unused plugins and themes.
//!
//! wpvulnerability.net is free and needs no key. It only gets the slug or the WordPress version;
//! the version of a plugin is compared here.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::db::SiteRecord;
use crate::error::Result;
use crate::util::http::get_text;
use crate::wp::{parse_wp_json, SiteWp};

const API: &str = "https://www.wpvulnerability.net";
const ABANDONED_DAYS: i64 = 730;

#[derive(Debug, Clone, Default, Deserialize)]
struct Answer {
    #[serde(default)]
    data: Option<Entry>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct Entry {
    #[serde(default)]
    vulnerability: Option<Vec<Vulnerability>>,
    /// Time of the last release, as a Unix timestamp
    #[serde(default)]
    latest: serde_json::Value,
    #[serde(default)]
    closed: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
struct Vulnerability {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    operator: Option<Operator>,
    #[serde(default)]
    source: Vec<Source>,
}

#[derive(Debug, Clone, Deserialize)]
struct Operator {
    min_version: Option<String>,
    min_operator: Option<String>,
    max_version: Option<String>,
    max_operator: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct Source {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct Installed {
    name: String,
    status: String,
    version: String,
}

#[derive(Debug, Default, Serialize)]
pub struct SiteExtensions {
    pub domain: String,
    pub vulnerable: Vec<String>,
    pub abandoned: Vec<String>,
    pub unused: Vec<String>,
    /// Items that could not be looked up
    pub errors: Vec<String>,
}

fn is_set(v: &serde_json::Value) -> bool {
    matches!(v.as_i64(), Some(n) if n != 0)
        || matches!(v.as_str(), Some(s) if !s.is_empty() && s != "0")
}

/// Compare versions the way PHP's `version_compare` orders them, for the forms plugins use.
pub fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(v: &str) -> Vec<(i64, u64)> {
        let mut out = Vec::new();
        let mut rest = v.trim().trim_start_matches(['v', 'V']);
        while !rest.is_empty() {
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            if digits > 0 {
                out.push((3, rest[..digits].parse().unwrap_or(u64::MAX)));
                rest = &rest[digits..];
                continue;
            }
            let letters = rest.chars().take_while(char::is_ascii_alphabetic).count();
            if letters > 0 {
                let rank = match rest[..letters].to_ascii_lowercase().as_str() {
                    "dev" | "alpha" | "a" => -3,
                    "beta" | "b" => -2,
                    "rc" | "c" => -1,
                    _ => 1,
                };
                out.push((rank, 0));
                rest = &rest[letters..];
                continue;
            }
            let mut chars = rest.chars();
            chars.next();
            rest = chars.as_str();
        }
        while out.last() == Some(&(3, 0)) {
            out.pop();
        }
        out
    }
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        // A missing part is 0: higher than `beta`, lower than a number
        let end = (3, 0);
        let order = a.get(i).unwrap_or(&end).cmp(b.get(i).unwrap_or(&end));
        if order.is_ne() {
            return order;
        }
    }
    std::cmp::Ordering::Equal
}

impl Operator {
    fn matches(&self, version: &str) -> bool {
        let test = |op: &Option<String>, limit: &Option<String>| {
            let (Some(op), Some(limit)) = (op.as_deref(), limit.as_deref()) else {
                return None;
            };
            let order = compare(version, limit);
            Some(match op {
                "lt" => order.is_lt(),
                "le" => order.is_le(),
                "gt" => order.is_gt(),
                "ge" => order.is_ge(),
                "eq" => order.is_eq(),
                _ => return None,
            })
        };
        match (
            test(&self.min_operator, &self.min_version),
            test(&self.max_operator, &self.max_version),
        ) {
            (None, None) => false,
            (min, max) => min.unwrap_or(true) && max.unwrap_or(true),
        }
    }
}

fn describe(v: &Vulnerability) -> String {
    let id = v
        .source
        .iter()
        .find(|s| s.id.starts_with("CVE-"))
        .or(v.source.first());
    let title = v
        .source
        .iter()
        .map(|s| s.name.as_str())
        .find(|n| !n.is_empty() && !n.starts_with("CVE-") && !n.starts_with("EUVD-"))
        .or(v.name.as_deref())
        .unwrap_or("known vulnerability");
    match id {
        Some(s) if s.id.starts_with("CVE-") => format!("{title} ({})", s.id),
        _ => title.to_string(),
    }
}

/// Looks up each plugin, theme and WordPress version once per run.
#[derive(Default)]
pub struct Lookup {
    seen: HashMap<String, std::result::Result<Entry, String>>,
}

impl Lookup {
    fn get(&mut self, kind: &str, name: &str) -> std::result::Result<Entry, String> {
        let key = format!("{kind}/{name}");
        self.seen
            .entry(key.clone())
            .or_insert_with(|| {
                get_text(&format!("{API}/{key}/"), 8 * 1024 * 1024)
                    .map_err(|e| e.detail().unwrap_or("request failed").to_string())
                    .and_then(|text| {
                        serde_json::from_str::<Answer>(&text)
                            .map(|a| a.data.unwrap_or_default())
                            .map_err(|_| "unexpected answer".to_string())
                    })
            })
            .clone()
    }
}

fn is_slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 200
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn check_site(site: &SiteRecord, lookup: &mut Lookup, now: DateTime<Utc>) -> SiteExtensions {
    let mut report = SiteExtensions {
        domain: site.domain.clone(),
        ..Default::default()
    };
    if let Err(e) = look_up_installed(site, lookup, now, &mut report) {
        // One broken site must not hide what is known about it or about the others
        report
            .errors
            .push(e.detail().map_or(e.to_string(), String::from));
    }
    report
}

fn look_up_installed(
    site: &SiteRecord,
    lookup: &mut Lookup,
    now: DateTime<Utc>,
    report: &mut SiteExtensions,
) -> Result<()> {
    let wp = SiteWp::prepare(site)?;
    let core = wp.run(&["core", "version"])?.trim().to_string();
    match lookup.get("core", &core) {
        Ok(entry) => {
            let known = entry.vulnerability.unwrap_or_default();
            if !known.is_empty() {
                report.vulnerable.push(format!(
                    "WordPress {core}: {} known issue(s), e.g. {}",
                    known.len(),
                    describe(&known[0])
                ));
            }
        }
        Err(e) => report.errors.push(format!("WordPress {core}: {e}")),
    }

    for kind in ["plugin", "theme"] {
        let json = wp.run(&[
            kind,
            "list",
            "--fields=name,status,version",
            "--skip-update-check",
            "--skip-plugins",
            "--skip-themes",
            "--format=json",
        ])?;
        for item in parse_wp_json::<Installed>(&json)? {
            if matches!(item.status.as_str(), "must-use" | "dropin") || !is_slug(&item.name) {
                continue;
            }
            let label = format!("{kind} {} {}", item.name, item.version);
            if item.status == "inactive" {
                report.unused.push(label.clone());
            }
            let entry = match lookup.get(kind, &item.name) {
                Ok(e) => e,
                Err(e) => {
                    report.errors.push(format!("{label}: {e}"));
                    continue;
                }
            };
            judge(&entry, &item.version, &label, now, report);
        }
    }
    Ok(())
}

fn judge(
    entry: &Entry,
    version: &str,
    label: &str,
    now: DateTime<Utc>,
    report: &mut SiteExtensions,
) {
    for v in entry.vulnerability.iter().flatten() {
        if v.operator.as_ref().is_some_and(|o| o.matches(version)) {
            report.vulnerable.push(format!("{label}: {}", describe(v)));
        }
    }
    let last_release = match &entry.latest {
        serde_json::Value::String(s) => s.parse::<i64>().ok(),
        v => v.as_i64(),
    };
    if is_set(&entry.closed) {
        report
            .abandoned
            .push(format!("{label}: removed from WordPress.org"));
    } else if let Some(t) = last_release.filter(|t| *t > 0) {
        let days = (now.timestamp() - t) / 86400;
        if days > ABANDONED_DAYS {
            report
                .abandoned
                .push(format!("{label}: last release {} years ago", days / 365));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn versions_are_ordered_like_php() {
        for (a, b, want) in [
            ("7.0", "7.1", Less),
            ("7.10", "7.9", Greater),
            ("7.1", "7.1.0", Equal),
            ("1.0-beta2", "1.0", Less),
            ("1.0-rc1", "1.0-beta3", Greater),
            ("1.0.1", "1.0-rc1", Greater),
            ("v2.3", "2.3", Equal),
        ] {
            assert_eq!(compare(a, b), want, "{a} {b}");
        }
    }

    #[test]
    fn an_api_answer_is_judged_by_installed_version() {
        let entry = serde_json::from_str::<Answer>(
            r#"{"error":0,"data":{"latest":"1600000000","closed":0,"vulnerability":[
              {"name":"X < 7.1","operator":{"min_version":"6.0","min_operator":"ge","max_version":"7.1","max_operator":"lt","unfixed":"0"},
               "source":[{"id":"CVE-2021-1","name":"CVE-2021-1"},{"id":"a","name":"X <= 7.0 - Reflected XSS"}]}]}}"#,
        )
        .unwrap()
        .data
        .unwrap();
        let now = DateTime::from_timestamp(1_600_000_000 + 86400 * 800, 0).unwrap();
        let run = |version: &str| {
            let mut r = SiteExtensions::default();
            judge(&entry, version, "plugin x", now, &mut r);
            r
        };
        assert_eq!(
            run("7.0").vulnerable,
            ["plugin x: X <= 7.0 - Reflected XSS (CVE-2021-1)"]
        );
        assert!(run("7.1").vulnerable.is_empty() && run("5.9").vulnerable.is_empty());
        assert_eq!(run("7.1").abandoned, ["plugin x: last release 2 years ago"]);

        let unknown = serde_json::from_str::<Answer>(r#"{"error":1,"data":null}"#).unwrap();
        assert!(unknown.data.is_none());
    }
}
