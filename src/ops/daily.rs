//! `awxops maintenance --daily`: started every night by `awxops-daily.timer`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::{SiteRecord, StateDb};
use crate::error::Result;
use crate::monitor::alerts::Alerter;
use crate::os::users::require_root;
use crate::security::{audit, first_party, host, vulns};
use crate::util::output::{OutputContext, PlanStep};
use crate::util::tx::atomic_write_file;

const STATE_FILE: &str = "/var/lib/awxops/daily.json";
const WEEK_SECS: i64 = 7 * 86_400;

/// What earlier runs found, so that a known finding is repeated weekly instead of daily.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    /// Operating system security updates, with the time they were first seen
    pending_updates: BTreeMap<String, i64>,
    reported: HashMap<String, Reported>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Reported {
    message: String,
    at: i64,
}

impl State {
    /// Whether to send this finding now. `None` as the message means that it is solved.
    fn is_news(&mut self, key: &str, message: Option<&str>, now: i64) -> bool {
        let Some(message) = message else {
            self.reported.remove(key);
            return false;
        };
        if let Some(r) = self.reported.get(key) {
            // A run is never exactly a week after another one
            if r.message == message && now - r.at < WEEK_SECS - 3600 {
                return false;
            }
        }
        self.reported.insert(
            key.to_string(),
            Reported {
                message: message.to_string(),
                at: now,
            },
        );
        true
    }
}

struct Daily<'a> {
    cfg: &'a AwxConfig,
    db: &'a StateDb,
    out: &'a mut OutputContext,
    alerter: Alerter<'a>,
    state: State,
    now: DateTime<Utc>,
    results: Vec<serde_json::Value>,
}

pub fn handle_daily(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if global.dry_run {
        let steps = [
            "refresh Cloudflare's address ranges",
            "check for operating system security updates",
            "update the sites that have automatic updates, after a backup",
            "audit the server's SSH keys, scheduled jobs, services and privileged users",
            "audit every WordPress site",
            "check that Awesome XP and Awesome Enterprise have no known holes",
            "look up installed WordPress software on wpvulnerability.net",
            "check that the backups can save this server",
            "send alerts about what was found",
        ];
        out.print_dry_run(&steps.map(|s| PlanStep::Run {
            command: s.to_string(),
        }));
        return Ok(());
    }
    require_root()?;
    let _lock =
        crate::util::lock::acquire(Path::new("/run/awxops"), "daily", Duration::from_secs(1))?;
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let state = fs::read_to_string(STATE_FILE)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut daily = Daily {
        cfg: &cfg,
        db: &db,
        out,
        alerter: Alerter::new(&cfg, &db),
        state,
        now: Utc::now(),
        results: Vec::new(),
    };
    let sites: Vec<SiteRecord> = db.list_sites()?;
    let wordpress: Vec<&SiteRecord> = sites
        .iter()
        .filter(|s| s.is_enabled && crate::wp::is_wordpress(s))
        .collect();

    daily.cloudflare();
    daily.system_updates();
    daily.site_updates(&wordpress);
    if cfg.security.scheduled_audit {
        let found = host::audit(false, true).summary();
        daily.finding("audit_host", "critical", "security", found.as_deref());
        daily.audits(&wordpress);
    }
    daily.first_party(&wordpress);
    if cfg.security.vulnerability_check {
        daily.vulnerabilities(&wordpress);
    }
    if cfg.backup.remind && !sites.is_empty() {
        let missing = crate::backup::missing(&cfg, &db, daily.now);
        let text = missing.join(" ");
        let message = Some(text.as_str()).filter(|t| !t.is_empty());
        daily.finding("backup_missing", "warn", "backup", message);
    }
    if cfg.security.daily_digest && crate::monitor::alerts::has_channel(&cfg) {
        let text = digest(&sites, daily.now);
        daily.report("digest", "info", "digest", &text);
    }
    let text = serde_json::to_string(&daily.state).unwrap_or_default();
    atomic_write_file(Path::new(STATE_FILE), text.as_bytes(), 0o600)?;
    let results = daily.results;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "findings": results }));
    } else if results.is_empty() {
        out.info("Nothing to report.");
    }
    Ok(())
}

impl Daily<'_> {
    fn report(&mut self, key: &str, severity: &str, category: &str, message: &str) {
        self.out.info(format!("[{severity}] {message}"));
        self.results.push(serde_json::json!({
            "severity": severity,
            "category": category,
            "message": message,
        }));
        self.alerter.send(key, severity, category, message);
    }

    /// Report a finding that stays true until somebody acts, or note that it is gone.
    fn finding(&mut self, key: &str, severity: &str, category: &str, message: Option<&str>) {
        if self.state.is_news(key, message, self.now.timestamp()) {
            self.report(key, severity, category, message.unwrap_or_default());
        }
    }

    fn cloudflare(&mut self) {
        let res = crate::os::cloudflare::refresh().and_then(|changed| {
            if changed && Path::new("/etc/nginx/nginx.conf").exists() {
                crate::stack::apply_nginx_shared_configs(self.cfg)?;
            }
            Ok(())
        });
        // The ranges in use keep working; they change about once a year
        let message = res
            .err()
            .map(|e| format!("Cloudflare's address ranges could not be updated: {e}"));
        if let Some(ref m) = message {
            self.out.warn(m);
        }
    }

    fn system_updates(&mut self) {
        let now = self.now.timestamp();
        let pending: BTreeMap<String, i64> = pending_security_updates()
            .into_iter()
            .map(|p| {
                let seen = self.state.pending_updates.get(&p).copied().unwrap_or(now);
                (p, seen)
            })
            .collect();
        let automatic = crate::os::apt::automatic_updates_enabled();
        let message = if !automatic && !pending.is_empty() {
            Some(format!(
                "{} security update(s) for the operating system are waiting, and automatic updates are off. Run: sudo awxops maintenance --security-only",
                pending.len()
            ))
        } else {
            // Automatic updates install new ones within a day
            let stuck: Vec<&str> = pending
                .iter()
                .filter(|(_, seen)| now - **seen > 2 * 86_400)
                .map(|(p, _)| p.as_str())
                .collect();
            (!stuck.is_empty()).then(|| {
                format!(
                    "Automatic updates did not install these security updates: {}. Run: sudo awxops maintenance --security-only",
                    stuck.iter().take(10).copied().collect::<Vec<_>>().join(", ")
                )
            })
        };
        self.finding("os_updates", "warn", "updates", message.as_deref());
        self.state.pending_updates = pending;

        let reboot = Path::new("/run/reboot-required").exists().then_some(
            "The server must be restarted to finish installing updates, such as a new kernel",
        );
        self.finding("reboot", "info", "updates", reboot);
    }

    fn site_updates(&mut self, sites: &[&SiteRecord]) {
        let mut releases = crate::wp::github::Releases::default();
        for site in sites {
            if site.security.auto_update.is_empty() {
                continue;
            }
            let (updated, problems) =
                crate::wp::auto_update_site(self.db, self.cfg, site, &mut releases, self.out);
            if !problems.is_empty() {
                self.report(
                    &format!("update_{}", site.domain),
                    "critical",
                    "updates",
                    &format!(
                        "Automatic update of {} had problems: {}",
                        site.domain,
                        problems.join("; ")
                    ),
                );
            }
            if !updated.is_empty() {
                self.report(
                    &format!("updated_{}", site.domain),
                    "info",
                    "updates",
                    &format!("{} was updated: {}", site.domain, updated.join(", ")),
                );
            }
        }
    }

    fn audits(&mut self, sites: &[&SiteRecord]) {
        for site in sites {
            let Ok(_lock) = crate::util::lock::site_data(&site.slug) else {
                self.out.warn(format!(
                    "{}: not audited, because another command is working on it",
                    site.domain
                ));
                continue;
            };
            let found = audit::summarize(&audit::audit_site(
                self.db,
                self.cfg,
                site,
                Default::default(),
            ));
            self.finding(
                &format!("audit_{}", site.domain),
                "critical",
                "security",
                found.as_deref(),
            );
        }
    }

    /// Runs even without `vulnerability_check`, because it asks nobody.
    fn first_party(&mut self, sites: &[&SiteRecord]) {
        for site in sites {
            let found = first_party::check(site);
            let severity = if found.insecure.is_empty() {
                "warn"
            } else {
                "critical"
            };
            self.finding(
                &format!("first_party_{}", site.domain),
                severity,
                "vulnerability",
                found.summary(&site.domain).as_deref(),
            );
        }
    }

    fn vulnerabilities(&mut self, sites: &[&SiteRecord]) {
        let mut lookup = vulns::Lookup::default();
        let mut failed = None;
        for site in sites {
            let report = vulns::check_site(site, &mut lookup, self.now);
            if let Some(e) = report.errors.first() {
                failed = Some(format!("{}: {e}", site.domain));
            }
            for (kind, severity, items, text) in [
                (
                    "vulnerable",
                    "critical",
                    &report.vulnerable,
                    "has known vulnerabilities",
                ),
                (
                    "abandoned",
                    "warn",
                    &report.abandoned,
                    "uses abandoned software",
                ),
                (
                    "unused",
                    "info",
                    &report.unused,
                    "has inactive plugins or themes; delete what isn't needed",
                ),
            ] {
                // Without an answer for every item, a finding may still be there
                if items.is_empty() && !report.errors.is_empty() {
                    continue;
                }
                let message =
                    (!items.is_empty()).then(|| format!("{} {text}: {}", site.domain, list(items)));
                self.finding(
                    &format!("{kind}_{}", site.domain),
                    severity,
                    "vulnerability",
                    message.as_deref(),
                );
            }
        }
        let message = failed.map(|f| {
            format!("Some WordPress software could not be checked for vulnerabilities. {f}")
        });
        self.finding("vulns_failed", "warn", "vulnerability", message.as_deref());
    }
}

fn list(items: &[String]) -> String {
    let mut text = items
        .iter()
        .take(10)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if items.len() > 10 {
        text.push_str(&format!("; and {} more", items.len() - 10));
    }
    text
}

fn pending_security_updates() -> Vec<String> {
    Command::new("apt-get")
        .args(["-s", "-q", "dist-upgrade"])
        .env("LC_ALL", "C")
        .output()
        .map(|o| parse_pending(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

fn parse_pending(apt: &str) -> Vec<String> {
    let mut names: Vec<String> = apt
        .lines()
        .filter_map(|l| l.strip_prefix("Inst "))
        .filter(|l| l.contains("-security") || l.contains("Debian-Security"))
        .filter_map(|l| {
            let name = l.split_whitespace().next()?;
            // The version, because a newer fix for the same package is a new one
            let version = l.split_once('(')?.1.split_whitespace().next()?;
            Some(format!("{name} {version}"))
        })
        .collect();
    names.sort();
    names
}

/// `name` and its rotated files in `dir` that were written to since then.
fn rotated(dir: &Path, name: &str, since: DateTime<Utc>) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .and_then(|f| f.strip_prefix(name))
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
                })
                .filter(|e| {
                    e.metadata()
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| DateTime::<Utc>::from(t) >= since)
                })
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

/// Lines of the newest part of a log, at most `max` bytes, one at a time. Compressed logs are
/// read from the start.
fn newest_lines(path: &Path, max: u64, line: impl FnMut(&str)) {
    if path.extension().is_some_and(|x| x == "gz") {
        let child = Command::new("gzip")
            .arg("-dc")
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else { return };
        if let Some(text) = child.stdout.take() {
            each_line(text.take(max), line);
        }
        let _ = child.wait();
        return;
    }
    let Ok(mut f) = File::open(path) else { return };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(max)));
    each_line(f.take(max), line);
}

fn each_line(text: impl Read, mut line: impl FnMut(&str)) {
    let mut reader = BufReader::new(text);
    let mut buf = Vec::new();
    while reader.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
        line(&String::from_utf8_lossy(&buf));
        buf.clear();
    }
}

fn digest(sites: &[SiteRecord], now: DateTime<Utc>) -> String {
    let since = now - chrono::Duration::hours(24);
    let mut blocked: BTreeMap<String, u64> = BTreeMap::new();
    let mut logged = 0u64;
    for file in rotated(Path::new(crate::stack::WAF_LOG_DIR), "waf.log", since) {
        newest_lines(&file, 32 * 1024 * 1024, |l| match waf_entry(l, since) {
            Some((site, true)) => *blocked.entry(site.to_string()).or_default() += 1,
            Some((_, false)) => logged += 1,
            None => {}
        });
    }
    let mut limited = 0u64;
    for site in sites {
        let dir = PathBuf::from(format!("/var/www/{}/logs", site.domain));
        for file in rotated(&dir, "access.log", since) {
            newest_lines(&file, 32 * 1024 * 1024, |l| {
                limited += u64::from(is_limited_login(l, since))
            });
        }
    }
    let total: u64 = blocked.values().sum();
    let mut top: Vec<(&String, &u64)> = blocked.iter().collect();
    top.sort_by(|a, b| b.1.cmp(a.1));
    let mut text = format!("Last 24 hours: {total} request(s) blocked");
    if total > 0 {
        let sites: Vec<String> = top
            .iter()
            .take(5)
            .map(|(site, n)| format!("{site} {n}"))
            .collect();
        text.push_str(&format!(" ({})", sites.join(", ")));
    }
    if logged > 0 {
        text.push_str(&format!(", {logged} more matched in log-only mode"));
    }
    text.push_str(&format!(
        "; {limited} WordPress login(s) rejected by the rate limit; {} failed SSH login(s)",
        failed_ssh_logins()
    ));
    text
}

/// The site of a request filter log line, and whether the request was blocked.
fn waf_entry(line: &str, since: DateTime<Utc>) -> Option<(&str, bool)> {
    let mut parts = line.split(' ');
    let time = DateTime::parse_from_rfc3339(parts.next()?).ok()?;
    let site = parts.nth(1)?.strip_prefix("site=")?;
    let action = parts.next()?.strip_prefix("action=")?;
    (time >= since).then_some((site, action == "block"))
}

fn is_limited_login(line: &str, since: DateTime<Utc>) -> bool {
    line.contains("/wp-login.php")
        && line
            .split('"')
            .nth(2)
            .is_some_and(|status| status.starts_with(" 429 "))
        && line
            .split_once('[')
            .and_then(|(_, r)| r.split_once(']'))
            .and_then(|(t, _)| DateTime::parse_from_str(t, "%d/%b/%Y:%H:%M:%S %z").ok())
            .is_some_and(|t| t >= since)
}

fn failed_ssh_logins() -> u64 {
    let child = Command::new("journalctl")
        .args([
            "-t",
            "sshd",
            "-t",
            "sshd-session",
            "--since",
            "-24h",
            "-o",
            "cat",
            "-q",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else { return 0 };
    let count = child.stdout.take().map_or(0, |o| {
        BufReader::new(o)
            .lines()
            .map_while(std::result::Result::ok)
            .filter(|l| l.starts_with("Failed ") || l.starts_with("Invalid user "))
            .count() as u64
    });
    let _ = child.wait();
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_finding_is_repeated_weekly() {
        let mut s = State::default();
        assert!(s.is_news("k", Some("a"), 0));
        assert!(!s.is_news("k", Some("a"), 86_400));
        assert!(s.is_news("k", Some("b"), 86_400));
        assert!(!s.is_news("k", Some("b"), 7 * 86_400));
        assert!(s.is_news("k", Some("b"), 8 * 86_400));
        assert!(!s.is_news("k", None, 8 * 86_400));
        assert!(s.is_news("k", Some("b"), 9 * 86_400));
    }

    #[test]
    fn only_security_updates_are_listed() {
        let apt = "Inst perl [5.1] (5.2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [arm64]) []\n\
                   Inst nano [1] (2 Ubuntu:24.04/noble-updates [arm64])\n\
                   Inst libc6 [1] (3 Debian-Security:12/stable-security [amd64])\nConf perl (5.2)\n";
        assert_eq!(parse_pending(apt), ["libc6 3", "perl 5.2"]);
    }

    #[test]
    fn rotated_logs_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| fs::write(dir.path().join(name), text).unwrap();
        put("waf.log", "a\n");
        put("waf.log.1", "b\nc\n");
        put("waf.logs", "no\n");
        put("other.log", "no\n");
        let gz = Command::new("gzip")
            .arg(dir.path().join("waf.log.1"))
            .status();
        assert!(gz.unwrap().success());
        let read = |since| {
            let mut lines = Vec::new();
            for f in rotated(dir.path(), "waf.log", since) {
                newest_lines(&f, 1024, |l| lines.push(l.trim().to_string()));
            }
            lines.sort();
            lines
        };
        assert_eq!(
            read(Utc::now() - chrono::Duration::hours(24)),
            ["a", "b", "c"]
        );
        assert!(read(Utc::now() + chrono::Duration::hours(1)).is_empty());
    }

    #[test]
    fn digest_lines_are_recognised() {
        let since = DateTime::parse_from_rfc3339("2026-12-28T00:00:00Z")
            .unwrap()
            .to_utc();
        let waf = "2026-12-28T17:58:55+05:30 203.0.113.9 site=a.test action=block rule=scanner, \"GET /\"";
        assert_eq!(waf_entry(waf, since), Some(("a.test", true)));
        assert_eq!(waf_entry(&waf.replace("12-28T", "12-27T"), since), None);
        assert_eq!(
            waf_entry(&waf.replace("block", "log"), since),
            Some(("a.test", false))
        );
        let login = "203.0.113.9 - - [28/Dec/2026:17:58:55 +0530] \"POST /wp-login.php HTTP/2.0\" 429 162 \"-\" \"x\" cache=-";
        assert!(is_limited_login(login, since));
        assert!(!is_limited_login(&login.replace(" 429 ", " 200 "), since));
        assert!(!is_limited_login(&login.replace("28/Dec", "26/Dec"), since));
    }
}
