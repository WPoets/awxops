//! Cheap readings from `/proc`, Nginx, PHP-FPM and MariaDB. The daemon has 32 MB, so nothing here
//! starts a large program or reads a whole log.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;

use crate::stack::db_tools::run_mariadb_admin_sql;
use crate::util::tx::build_fcgi_request;

const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct NginxStatus {
    pub active: u64,
    /// Since Nginx started
    pub requests: u64,
}

pub fn nginx_status() -> Option<NginxStatus> {
    let mut s =
        TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 80)), TIMEOUT).ok()?;
    s.set_read_timeout(Some(TIMEOUT)).ok()?;
    s.set_write_timeout(Some(TIMEOUT)).ok()?;
    // A name no site can have, so the catch-all server answers
    s.write_all(b"GET /awxops-nginx-status HTTP/1.0\r\nHost: awxops.invalid\r\n\r\n")
        .ok()?;
    let mut text = String::new();
    s.take(8192).read_to_string(&mut text).ok()?;
    parse_nginx_status(&text)
}

fn parse_nginx_status(text: &str) -> Option<NginxStatus> {
    let active = text
        .lines()
        .find_map(|l| l.strip_prefix("Active connections:"))?
        .trim()
        .parse()
        .ok()?;
    let totals = text
        .lines()
        .skip_while(|l| !l.starts_with("server accepts"))
        .nth(1)?;
    Some(NginxStatus {
        active,
        requests: totals.split_whitespace().nth(2)?.parse().ok()?,
    })
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FpmPool {
    pub pool: String,
    pub active: u64,
    pub idle: u64,
    pub queued: u64,
    /// No worker answered in time, or none could be reached
    pub stuck: bool,
}

/// Every PHP-FPM pool that serves websites, found by its socket.
pub fn fpm_pools() -> Vec<FpmPool> {
    let mut socks: Vec<PathBuf> = fs::read_dir("/run/php")
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    socks.sort();
    socks.iter().filter_map(|p| fpm_pool(p)).collect()
}

fn fpm_pool(sock: &Path) -> Option<FpmPool> {
    // php8.4-fpm-<pool>.sock
    let name = sock.file_name()?.to_str()?;
    let pool = name.strip_suffix(".sock")?.split_once("-fpm-")?.1;
    if matches!(pool, "ping" | "22222") {
        return None;
    }
    let read = || -> std::io::Result<String> {
        let mut s = UnixStream::connect(sock)?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.set_write_timeout(Some(TIMEOUT))?;
        s.write_all(&build_fcgi_request(&format!("/fpm-status-{pool}")))?;
        let mut buf = Vec::new();
        s.take(16 * 1024).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    match read() {
        Ok(text) => Some(parse_fpm_status(pool, &text)),
        // Left behind by a removed PHP version
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => None,
        Err(_) => Some(FpmPool {
            pool: pool.to_string(),
            stuck: true,
            ..Default::default()
        }),
    }
}

fn parse_fpm_status(pool: &str, text: &str) -> FpmPool {
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    FpmPool {
        pool: pool.to_string(),
        // Without the worker that answers this request
        active: u64::saturating_sub(value("active processes"), 1),
        idle: value("idle processes"),
        queued: value("listen queue"),
        stuck: false,
    }
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DbConnections {
    pub connected: u64,
    pub running: u64,
    pub max: u64,
}

pub fn mariadb_connections() -> Option<DbConnections> {
    let raw = run_mariadb_admin_sql(
        "SHOW GLOBAL STATUS WHERE Variable_name IN ('Threads_connected','Threads_running'); \
         SHOW GLOBAL VARIABLES LIKE 'max_connections'",
    )
    .ok()?;
    let values: BTreeMap<&str, u64> = raw
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .filter_map(|(k, v)| Some((k, v.trim().parse().ok()?)))
        .collect();
    Some(DbConnections {
        connected: *values.get("Threads_connected")?,
        running: *values.get("Threads_running")?,
        max: *values.get("max_connections")?,
    })
}

/// Busy and total CPU time so far, in ticks.
pub fn cpu_ticks() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/proc/stat").ok()?;
    let v: Vec<u64> = text
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|n| n.parse().ok())
        .collect();
    let total: u64 = v.iter().sum();
    let idle = v.get(3)? + v.get(4)?;
    Some((total - idle, total))
}

/// Memory that ZRAM holds: what was swapped out, and the RAM that takes, in MB.
pub fn zram_mb() -> Option<(u64, u64)> {
    let text = fs::read_to_string("/sys/block/zram0/mm_stat").ok()?;
    let mut v = text
        .split_whitespace()
        .filter_map(|n| n.parse::<u64>().ok());
    let original = v.next()?;
    let used = v.nth(1)?;
    Some((original >> 20, used >> 20))
}

/// Cache results in the newest part of the sites' access logs, as (hits, all cacheable requests).
pub fn cache_hits(logs: &[PathBuf]) -> (u64, u64) {
    let (mut hits, mut total) = (0, 0);
    for path in logs {
        let Ok(mut f) = File::open(path) else {
            continue;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let _ = f.seek(SeekFrom::Start(len.saturating_sub(128 * 1024)));
        let mut buf = Vec::new();
        if f.take(128 * 1024).read_to_end(&mut buf).is_err() {
            continue;
        }
        for line in String::from_utf8_lossy(&buf).lines() {
            match line.rsplit_once(" cache=").map(|(_, s)| s.trim()) {
                Some("HIT") => {
                    hits += 1;
                    total += 1;
                }
                Some("MISS" | "EXPIRED" | "STALE") => total += 1,
                _ => {}
            }
        }
    }
    (hits, total)
}

/// The programs that use the most RAM, as `name (MB)`.
pub fn top_memory(count: usize) -> Vec<String> {
    let page_kb = 4.max(
        nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
            .ok()
            .flatten()
            .unwrap_or(4096)
            / 1024,
    ) as u64;
    let mut list: Vec<(u64, String, String)> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().into_string().ok()?;
            pid.parse::<u32>().ok()?;
            let statm = fs::read_to_string(e.path().join("statm")).ok()?;
            let rss = statm.split_whitespace().nth(1)?.parse::<u64>().ok()? * page_kb;
            let name = fs::read_to_string(e.path().join("comm")).ok()?;
            Some((rss, name.trim().to_string(), pid))
        })
        .collect();
    list.sort_unstable_by(|a, b| b.cmp(a));
    list.into_iter()
        .take(count)
        .map(|(kb, name, pid)| format!("{name}[{pid}] {} MB", kb / 1024))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_pages_are_parsed() {
        let nginx = "HTTP/1.1 200 OK\r\n\r\nActive connections: 3 \nserver accepts handled requests\n 10 10 57 \nReading: 0 Writing: 1 Waiting: 2 \n";
        assert_eq!(
            parse_nginx_status(nginx),
            Some(NginxStatus {
                active: 3,
                requests: 57
            })
        );
        assert_eq!(parse_nginx_status("HTTP/1.1 404 Not Found"), None);

        let fpm = "pool:                 a_com\nstart since:          5\nlisten queue:         4\nmax listen queue:     9\nlisten queue len:     511\nidle processes:       0\nactive processes:     3\ntotal processes:      3\n";
        assert_eq!(
            parse_fpm_status("a_com", fpm),
            FpmPool {
                pool: "a_com".into(),
                active: 2,
                idle: 0,
                queued: 4,
                stuck: false
            }
        );
    }

    #[test]
    fn cache_ratio_counts_only_cacheable_requests() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("access.log");
        fs::write(
            &log,
            "x cache=HIT\nx cache=MISS\nx cache=BYPASS\nx cache=-\nx cache=HIT\n",
        )
        .unwrap();
        assert_eq!(cache_hits(&[log, dir.path().join("none")]), (2, 3));
    }
}
