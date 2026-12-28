//! When a site is backed up and how long its backups are kept (docs/08 §4). No I/O in here.

use std::collections::{BTreeMap, HashSet};

use chrono::{DateTime, Datelike, Duration, Utc};
use serde::Serialize;

use crate::config::BackupConfig;
use crate::db::{BackupPolicy, SiteRecord};
use crate::error::{AwxError, Result};

pub const FREQUENCIES: [(&str, i64); 8] = [
    ("2h", 2),
    ("4h", 4),
    ("6h", 6),
    ("12h", 12),
    ("1d", 24),
    ("7d", 7 * 24),
    ("15d", 15 * 24),
    ("30d", 30 * 24),
];
const WOO_DB_HOURS: i64 = 6;
pub const PROTECT_DAYS: i64 = 30;

pub fn parse_frequency(v: &str) -> Result<i64> {
    FREQUENCIES
        .iter()
        .find(|(name, _)| *name == v)
        .map(|(_, hours)| *hours)
        .ok_or_else(|| {
            AwxError::InvalidArgs(format!(
                "Unsupported backup frequency '{v}'; use one of {}",
                FREQUENCIES.map(|(n, _)| n).join(", ")
            ))
        })
}

pub fn parse_retention(v: &str) -> Result<i64> {
    v.strip_suffix('d')
        .unwrap_or(v)
        .parse::<i64>()
        .ok()
        .filter(|d| (180..=365).contains(d))
        .ok_or_else(|| {
            AwxError::InvalidArgs(format!("Unsupported retention '{v}'; use 180d to 365d"))
        })
}

/// A site's settings after applying the defaults.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Effective {
    pub frequency: String,
    pub every_hours: i64,
    /// Extra database backups in between
    pub db_every_hours: Option<i64>,
    pub retention_days: i64,
    pub keep_all: bool,
    pub heartbeat_url_env: Option<String>,
}

pub fn effective(cfg: &BackupConfig, own: Option<&BackupPolicy>, woo: bool) -> Result<Effective> {
    let explicit = own.and_then(|p| p.frequency.clone());
    let frequency = explicit.clone().unwrap_or_else(|| cfg.frequency.clone());
    let every_hours = parse_frequency(&frequency)?;
    let db_every = if explicit.is_some() {
        None
    } else if cfg.db_interval_hours > 0 {
        Some(cfg.db_interval_hours as i64)
    } else {
        woo.then_some(WOO_DB_HOURS)
    };
    Ok(Effective {
        frequency,
        every_hours,
        db_every_hours: db_every.filter(|h| *h < every_hours),
        retention_days: match own.and_then(|p| p.retention_days) {
            Some(d) => d,
            None => parse_retention(&cfg.retention_days.to_string())?,
        },
        keep_all: own.and_then(|p| p.keep_all).unwrap_or(cfg.keep_all_backups),
        heartbeat_url_env: own.and_then(|p| p.heartbeat_url_env.clone()),
    })
}

/// Identifies a site even if its domain is deleted and created again.
pub fn site_key(site: &SiteRecord) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{}|{}", site.domain, site.created_at));
    hex::encode(digest)[..16].to_string()
}

/// The first time after `now` that is a whole number of intervals after `scheduled`.
pub fn next_run(scheduled: DateTime<Utc>, every_hours: i64, now: DateTime<Utc>) -> DateTime<Utc> {
    let every = every_hours * 3600;
    let passed = (now - scheduled).num_seconds().max(0) / every + 1;
    scheduled + Duration::seconds(passed * every)
}

/// Age of a site's newest good backup that is worth an alert.
pub fn max_age_hours(cfg: &BackupConfig, every_hours: i64) -> i64 {
    if cfg.max_age_hours > 0 {
        return cfg.max_age_hours as i64;
    }
    every_hours + (every_hours / 2).clamp(2, 12)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Run {
    pub id: String,
    pub site_key: String,
    pub domain: String,
    /// `full`, `db` or `server`
    pub kind: String,
    pub time: DateTime<Utc>,
    /// The completion record was saved
    pub ok: bool,
    pub protected: bool,
    #[serde(skip)]
    pub snapshots: Vec<String>,
}

/// Which runs of one site have expired.
pub fn expired(runs: &[Run], e: &Effective, active: bool, now: DateTime<Utc>) -> Vec<String> {
    let age_hours = |r: &Run| (now - r.time).num_hours();
    let limit = e.retention_days * 24;
    let mut keep: HashSet<&str> = HashSet::new();
    let mut kinds: Vec<&str> = runs.iter().map(|r| r.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();

    for kind in kinds {
        let mut good: Vec<&Run> = runs.iter().filter(|r| r.ok && r.kind == kind).collect();
        good.sort_by_key(|r| std::cmp::Reverse(r.time));
        if let Some(newest) = good.first().filter(|_| active) {
            keep.insert(&newest.id);
        }
        // Covers the whole retention period until a newer one gets that old
        if good.first().is_some_and(|r| age_hours(r) < limit) {
            if let Some(edge) = good.iter().find(|r| age_hours(r) >= limit) {
                keep.insert(&edge.id);
            }
        }
        // Newest first, so the first one of each period is its latest
        let mut periods: BTreeMap<String, &str> = BTreeMap::new();
        for r in good.iter().filter(|r| age_hours(r) < limit) {
            let days = age_hours(r) / 24;
            let every_one = e.keep_all
                || days < 2
                || e.every_hours >= 30 * 24
                || (e.every_hours >= 7 * 24 && days < 90);
            if every_one {
                keep.insert(&r.id);
                continue;
            }
            let period = if days < 30 {
                r.time.format("day %Y-%m-%d").to_string()
            } else if days < 90 {
                let w = r.time.iso_week();
                format!("week {}-{}", w.year(), w.week())
            } else {
                r.time.format("month %Y-%m").to_string()
            };
            periods.entry(period).or_insert(&r.id);
        }
        keep.extend(periods.into_values());
    }
    runs.iter()
        .filter(|r| {
            let young = age_hours(r) < PROTECT_DAYS * 24;
            !keep.contains(r.id.as_str()) && !(young && (r.protected || !r.ok))
        })
        .map(|r| r.id.clone())
        .collect()
}

/// Sizes of one run, to compare it with the one before.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Size {
    pub files: i64,
    pub bytes: i64,
    pub db_bytes: i64,
}

/// Why old backups must not be deleted now, if a site lost or changed most of its data.
pub fn suspicious(before: Size, after: Size, unmodified_files: Option<i64>) -> Option<String> {
    let halved = |what: &str, b: i64, a: i64| {
        (b > 0 && a * 2 < b).then(|| format!("{what} dropped from {b} to {a}"))
    };
    halved("its number of files", before.files, after.files)
        .or_else(|| halved("the size of its files", before.bytes, after.bytes))
        .or_else(|| halved("the size of its database", before.db_bytes, after.db_bytes))
        .or_else(|| {
            let same = unmodified_files?;
            (before.files > 0 && same * 2 < before.files)
                .then(|| "more than half of its files were changed or deleted".to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hours_ago: i64, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::hours(hours_ago)
    }

    fn run(n: usize, kind: &str, time: DateTime<Utc>) -> Run {
        Run {
            id: format!("{kind}{n}"),
            site_key: "k".into(),
            domain: "a.com".into(),
            kind: kind.into(),
            time,
            ok: true,
            protected: false,
            snapshots: vec![],
        }
    }

    fn plan(own: Option<&BackupPolicy>, woo: bool) -> Effective {
        effective(&BackupConfig::default(), own, woo).unwrap()
    }

    #[test]
    fn policies_follow_site_then_server_settings() {
        let d = plan(None, false);
        assert_eq!(
            (d.every_hours, d.db_every_hours, d.retention_days),
            (24, None, 180)
        );
        assert_eq!(plan(None, true).db_every_hours, Some(6));
        let own = BackupPolicy {
            frequency: Some("4h".into()),
            retention_days: Some(365),
            ..Default::default()
        };
        let e = plan(Some(&own), true);
        assert_eq!(
            (e.every_hours, e.db_every_hours, e.retention_days),
            (4, None, 365)
        );
        for bad in ["3h", "1w", "", "24h"] {
            assert!(parse_frequency(bad).is_err());
        }
        for bad in ["179d", "366d", "x", "-200d"] {
            assert!(parse_retention(bad).is_err());
        }
        assert_eq!(parse_retention("200d").unwrap(), 200);
    }

    #[test]
    fn a_missed_schedule_is_caught_up_once() {
        let start: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
        let next = |h: i64| (next_run(start, 4, start + Duration::hours(h)) - start).num_hours();
        assert_eq!((next(0), next(3), next(4), next(27)), (4, 4, 8, 28));
    }

    #[test]
    fn freshness_threshold() {
        let mut c = BackupConfig::default();
        assert_eq!([2, 24, 720].map(|h| max_age_hours(&c, h)), [4, 36, 732]);
        c.max_age_hours = 9;
        assert_eq!(max_age_hours(&c, 24), 9);
    }

    /// Simulates a year of backups, applying retention every week as the scheduler does.
    fn simulate(e: &Effective, every: i64) -> (Vec<Run>, DateTime<Utc>) {
        let start: DateTime<Utc> = "2025-01-01T03:00:00Z".parse().unwrap();
        let mut runs: Vec<Run> = Vec::new();
        let mut now = start;
        for n in 0..(400 * 24 / every) {
            now = start + Duration::hours(n * every);
            runs.push(run(n as usize, "full", now));
            if n % (168 / every).max(1) == 0 {
                let gone = expired(&runs, e, true, now);
                runs.retain(|r| !gone.contains(&r.id));
            }
        }
        let gone = expired(&runs, e, true, now);
        runs.retain(|r| !gone.contains(&r.id));
        (runs, now)
    }

    #[test]
    fn old_backups_are_thinned_to_daily_weekly_and_monthly() {
        let (runs, now) = simulate(&plan(None, false), 6);
        let count = |from: i64, to: i64| {
            runs.iter()
                .filter(|r| {
                    let d = (now - r.time).num_hours();
                    d >= from * 24 && d < to * 24
                })
                .count()
        };
        assert_eq!(count(0, 2), 8);
        assert!((27..=29).contains(&count(2, 30)), "{}", count(2, 30));
        assert!((8..=10).contains(&count(30, 90)), "{}", count(30, 90));
        assert!((3..=4).contains(&count(90, 180)), "{}", count(90, 180));
        assert_eq!(count(180, 10_000), 1);
    }

    #[test]
    fn rare_and_keep_all_schedules_keep_more() {
        let own = |f: &str, keep_all| BackupPolicy {
            frequency: Some(f.into()),
            keep_all: Some(keep_all),
            ..Default::default()
        };
        let (weekly, now) = simulate(&plan(Some(&own("7d", false)), false), 168);
        assert_eq!(
            weekly
                .iter()
                .filter(|r| (now - r.time).num_days() < 90)
                .count(),
            13
        );
        let (all, now) = simulate(&plan(Some(&own("1d", true)), false), 24);
        assert_eq!(
            all.iter()
                .filter(|r| (now - r.time).num_days() < 180)
                .count(),
            180
        );
    }

    #[test]
    fn what_is_never_deleted() {
        let now: DateTime<Utc> = "2026-12-01T12:00:00Z".parse().unwrap();
        let e = plan(None, false);
        let old = [run(1, "full", at(9000, now))];
        assert!(expired(&old, &e, true, now).is_empty());
        assert_eq!(expired(&old, &e, false, now), ["full1"]);

        // A partial run doesn't replace a good one, and is kept for a while
        let mut partial = run(3, "full", at(100, now));
        partial.ok = false;
        let good = run(4, "full", at(102, now));
        let db = run(5, "db", at(99, now));
        let newest = run(6, "full", at(1, now));
        let runs = [partial.clone(), good, db, newest];
        assert!(expired(&runs, &e, true, now).is_empty());
        partial.time = at(31 * 24, now);
        assert_eq!(expired(&[partial], &e, true, now), ["full3"]);

        let mut protected = run(7, "full", at(29 * 24, now));
        protected.protected = true;
        let same_day = run(8, "full", at(29 * 24 - 1, now));
        let latest = run(9, "full", at(1, now));
        let mut runs = [protected, same_day, latest];
        assert!(expired(&runs, &e, true, now).is_empty());
        runs[0].protected = false;
        assert_eq!(expired(&runs, &e, true, now), ["full7"]);
    }

    #[test]
    fn large_losses_are_suspicious() {
        let s = |files, bytes, db_bytes| Size {
            files,
            bytes,
            db_bytes,
        };
        let before = s(100, 1000, 500);
        assert_eq!(suspicious(before, s(90, 900, 480), Some(80)), None);
        assert_eq!(suspicious(Size::default(), s(1, 1, 1), Some(0)), None);
        for (after, same) in [
            (s(49, 900, 480), Some(49)),
            (s(100, 400, 480), Some(100)),
            (s(100, 1000, 0), None),
            (s(100, 1000, 500), Some(10)),
        ] {
            assert!(suspicious(before, after, same).is_some());
        }
    }
}
