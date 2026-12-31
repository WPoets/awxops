pub mod alerts;
mod events;
mod metrics;
mod privilege;
mod teams;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sysinfo::{Disks, System};

use crate::cli::monitor::{MonitorArgs, MonitorSubcommand};
use crate::cli::GlobalOpts;
use crate::config::AwxConfig;
use crate::db::StateDb;
use crate::error::Result;
use crate::os::systemd::{is_active, is_enabled};
use crate::security::audit::handle_audit;
use crate::util::output::OutputContext;
use alerts::Alerter;

#[derive(Debug, Serialize)]
pub struct MonitorStatusReport {
    pub ram_total_mb: u64,
    pub ram_used_mb: u64,
    pub ram_used_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub disk_used_pct: f64,
    pub load_avg: [f64; 3],
    pub services: Vec<(String, bool)>,
    pub ssl_expiries: Vec<SslExpiryInfo>,
    pub recent_alerts: Vec<crate::db::AlertLogRecord>,
}

#[derive(Debug, Serialize)]
pub struct SslExpiryInfo {
    pub domain: String,
    pub days_remaining: i64,
}

pub fn handle_monitor(
    args: MonitorArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    match args.command {
        MonitorSubcommand::Status => monitor_status(global, out),
        MonitorSubcommand::Top => monitor_top(global, out),
        MonitorSubcommand::Daemon => run_daemon(out),
        MonitorSubcommand::TestAlert => test_alert(global, out),
        MonitorSubcommand::Audit => handle_audit(None, Default::default(), global, out),
    }
}

pub fn collect_status() -> Result<MonitorStatusReport> {
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default().or_else(|_| StateDb::open_in_memory())?;

    let mut sys = System::new();
    sys.refresh_memory();

    let ram_total_mb = sys.total_memory() / (1024 * 1024);
    let ram_used_mb = sys.used_memory() / (1024 * 1024);
    let ram_used_pct = if ram_total_mb > 0 {
        (ram_used_mb as f64 / ram_total_mb as f64) * 100.0
    } else {
        0.0
    };

    let swap_total_mb = sys.total_swap() / (1024 * 1024);
    let swap_used_mb = sys.used_swap() / (1024 * 1024);

    let disks = Disks::new_with_refreshed_list();
    let disk_used_pct = disks
        .iter()
        .find(|d| d.mount_point() == Path::new("/"))
        .map(|d| {
            let total = d.total_space();
            let avail = d.available_space();
            if total > 0 {
                ((total - avail) as f64 / total as f64) * 100.0
            } else {
                0.0
            }
        })
        .unwrap_or(0.0);

    let la = System::load_average();
    let sites = db.list_sites().unwrap_or_default();
    let mut units = vec!["nginx.service".to_string()];
    units.extend(
        crate::stack::installed_php_versions()
            .iter()
            .map(|v| format!("php{v}-fpm.service")),
    );
    if units.len() == 1 {
        units.push(format!("php{}-fpm.service", cfg.php.default_version));
    }
    units.extend(
        [
            "mariadb.service",
            "redis-server.service",
            "fail2ban.service",
        ]
        .map(String::from),
    );
    units.extend(crate::os::redis::site_units(&sites));
    let services = units
        .into_iter()
        .map(|u| {
            let up = is_active(&u);
            (u, up)
        })
        // Not installed, or turned off on purpose
        .filter(|(u, up)| *up || is_enabled(u))
        .collect();

    let mut ssl_expiries = Vec::new();
    for s in sites {
        if let Some(exp_str) = s.ssl_expires_at {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&exp_str) {
                let days = (dt.with_timezone(&Utc) - Utc::now()).num_days();
                ssl_expiries.push(SslExpiryInfo {
                    domain: s.domain,
                    days_remaining: days,
                });
            }
        }
    }

    let recent_alerts = db.recent_alerts(10).unwrap_or_default();

    Ok(MonitorStatusReport {
        ram_total_mb,
        ram_used_mb,
        ram_used_pct: (ram_used_pct * 10.0).round() / 10.0,
        swap_total_mb,
        swap_used_mb,
        disk_used_pct: (disk_used_pct * 10.0).round() / 10.0,
        load_avg: [la.one, la.five, la.fifteen],
        services,
        ssl_expiries,
        recent_alerts,
    })
}

fn monitor_status(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let report = collect_status()?;
    if global.json {
        out.print_json_ok(&report);
    } else {
        out.info(format!(
            "RAM: {}/{} MB ({:.1}%) | Swap: {}/{} MB | Disk /: {:.1}% | Load: {:.2} {:.2} {:.2}",
            report.ram_used_mb,
            report.ram_total_mb,
            report.ram_used_pct,
            report.swap_used_mb,
            report.swap_total_mb,
            report.disk_used_pct,
            report.load_avg[0],
            report.load_avg[1],
            report.load_avg[2]
        ));
        for (svc, active) in &report.services {
            out.info(format!(
                "  {:<22} {}",
                svc,
                if *active { "active" } else { "DOWN" }
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Default, Serialize)]
struct TopSample {
    cpu_pct: Option<f64>,
    load_avg: [f64; 3],
    ram_used_mb: u64,
    ram_total_mb: u64,
    swap_used_mb: u64,
    swap_total_mb: u64,
    /// What is swapped out to ZRAM, and the RAM it takes there
    zram_mb: Option<(u64, u64)>,
    disk_used_pct: f64,
    nginx_connections: Option<u64>,
    nginx_requests_per_sec: Option<f64>,
    /// Share of cacheable requests served from the page cache, from the newest log lines
    cache_hit_pct: Option<f64>,
    php_pools: Vec<metrics::FpmPool>,
    mariadb: Option<metrics::DbConnections>,
    services: Vec<(String, bool)>,
}

struct Counters {
    at: Instant,
    cpu: Option<(u64, u64)>,
    nginx: Option<metrics::NginxStatus>,
}

impl Counters {
    fn read() -> Self {
        Self {
            at: Instant::now(),
            cpu: metrics::cpu_ticks(),
            nginx: metrics::nginx_status(),
        }
    }
}

fn top_sample(before: &Counters, now: &Counters) -> Result<TopSample> {
    let status = collect_status()?;
    let logs: Vec<PathBuf> = StateDb::open_default()?
        .list_sites()?
        .iter()
        .map(|s| PathBuf::from(format!("/var/www/{}/logs/access.log", s.domain)))
        .collect();
    let (hits, total) = metrics::cache_hits(&logs);
    let one_decimal = |v: f64| (v * 10.0).round() / 10.0;
    let secs = now.at.duration_since(before.at).as_secs_f64().max(0.1);
    Ok(TopSample {
        cpu_pct: before.cpu.zip(now.cpu).and_then(|((b0, t0), (b1, t1))| {
            (t1 > t0).then(|| one_decimal(b1.saturating_sub(b0) as f64 * 100.0 / (t1 - t0) as f64))
        }),
        load_avg: status.load_avg,
        ram_used_mb: status.ram_used_mb,
        ram_total_mb: status.ram_total_mb,
        swap_used_mb: status.swap_used_mb,
        swap_total_mb: status.swap_total_mb,
        zram_mb: metrics::zram_mb(),
        disk_used_pct: status.disk_used_pct,
        nginx_connections: now.nginx.as_ref().map(|n| n.active),
        nginx_requests_per_sec: before.nginx.as_ref().zip(now.nginx.as_ref()).map(|(b, n)| {
            // Without the monitor's own request
            one_decimal(n.requests.saturating_sub(b.requests + 1) as f64 / secs)
        }),
        cache_hit_pct: (total > 0).then(|| one_decimal(hits as f64 * 100.0 / total as f64)),
        php_pools: metrics::fpm_pools(),
        mariadb: metrics::mariadb_connections(),
        services: status.services,
    })
}

fn monitor_top(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    use std::io::IsTerminal;
    crate::os::users::require_root()?;
    let live = std::io::stdout().is_terminal() && !global.json;
    let mut before = Counters::read();
    loop {
        thread::sleep(Duration::from_secs(if live { 2 } else { 1 }));
        let now = Counters::read();
        let sample = top_sample(&before, &now)?;
        before = now;
        if global.json {
            out.print_json_ok(&sample);
            return Ok(());
        }
        if live {
            print!("\x1B[2J\x1B[1;1H");
        }
        print!("{}", render_top(&sample));
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if !live {
            return Ok(());
        }
    }
}

fn render_top(s: &TopSample) -> String {
    let pct = |v: Option<f64>| v.map_or("n/a".to_string(), |v| format!("{v:.1}%"));
    let count = |v: Option<u64>| v.map_or("n/a".to_string(), |v| v.to_string());
    let zram = s.zram_mb.map_or(String::new(), |(orig, used)| {
        format!("  ZRAM {orig} MB in {used} MB")
    });
    let mut out = format!(
        "awxops top (Ctrl-C to exit)\n\n\
         CPU      {}  load {:.2} {:.2} {:.2}\n\
         Memory   {}/{} MB  swap {}/{} MB{zram}\n\
         Disk /   {:.1}%\n\
         Nginx    {} req/s  {} connections  page cache hits {}\n",
        pct(s.cpu_pct),
        s.load_avg[0],
        s.load_avg[1],
        s.load_avg[2],
        s.ram_used_mb,
        s.ram_total_mb,
        s.swap_used_mb,
        s.swap_total_mb,
        s.disk_used_pct,
        s.nginx_requests_per_sec
            .map_or("n/a".to_string(), |v| format!("{v:.1}")),
        count(s.nginx_connections),
        pct(s.cache_hit_pct),
    );
    out.push_str(&match &s.mariadb {
        Some(d) => format!(
            "MariaDB  {} of {} connections  {} running\n",
            d.connected, d.max, d.running
        ),
        None => "MariaDB  n/a\n".to_string(),
    });
    let sum = |f: fn(&metrics::FpmPool) -> u64| s.php_pools.iter().map(f).sum::<u64>();
    out.push_str(&format!(
        "PHP      {} active  {} idle  {} queued\n",
        sum(|p| p.active),
        sum(|p| p.idle),
        sum(|p| p.queued)
    ));
    let mut busy: Vec<&metrics::FpmPool> = s
        .php_pools
        .iter()
        .filter(|p| p.active + p.queued > 0 || p.stuck)
        .collect();
    busy.sort_by_key(|p| std::cmp::Reverse((p.stuck, p.queued, p.active)));
    for p in busy.iter().take(10) {
        out.push_str(&if p.stuck {
            format!("  {:<30} not answering\n", p.pool)
        } else {
            format!(
                "  {:<30} {} active  {} queued\n",
                p.pool, p.active, p.queued
            )
        });
    }
    out.push_str("\nServices\n");
    for (name, up) in &s.services {
        out.push_str(&format!(
            "  {name:<34} {}\n",
            if *up { "up" } else { "DOWN" }
        ));
    }
    out
}

/// Longest a high value may last before it is worth an alert.
const SWAP_GRACE: Duration = Duration::from_secs(60);
const MEDIUM_LOOP: Duration = Duration::from_secs(300);
const SLOW_LOOP: Duration = Duration::from_secs(21600);
/// Waiting requests in one pool. A short queue is normal while `ondemand` starts workers.
const FPM_QUEUE_WARN: u64 = 5;

/// `true` on the first call and then once per `every`.
struct Timer {
    every: Duration,
    last: Option<Instant>,
}

impl Timer {
    fn new(every: Duration) -> Self {
        Self { every, last: None }
    }

    fn is_due(&mut self) -> bool {
        let due = self.last.is_none_or(|t| t.elapsed() >= self.every);
        if due {
            self.last = Some(Instant::now());
        }
        due
    }
}

fn run_daemon(out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let mut alerter = Alerter::new(&cfg, &db);
    let interval = Duration::from_secs(cfg.monitor.interval_secs.max(5));
    let mut medium = Timer::new(MEDIUM_LOOP);
    let mut slow = Timer::new(SLOW_LOOP);
    let mut top_logged = Timer::new(Duration::from_secs(cfg.alerts.cooldown_secs.max(60)));
    let mut swap_high_since: Option<Instant> = None;

    out.info("Starting awxops monitor daemon...");
    loop {
        if let Ok(status) = collect_status() {
            fast_checks(
                &cfg,
                &status,
                &mut alerter,
                &mut swap_high_since,
                &mut top_logged,
            );
            if medium.is_due() {
                medium_checks(&cfg, &db, &status, &mut alerter);
            }
            if slow.is_due() {
                ssl_checks(&cfg, &status, &mut alerter);
            }
        }
        thread::sleep(interval);
    }
}

fn fast_checks(
    cfg: &AwxConfig,
    status: &MonitorStatusReport,
    alerter: &mut Alerter,
    swap_high_since: &mut Option<Instant>,
    top_logged: &mut Timer,
) {
    let m = &cfg.monitor;
    let ram = format!(
        "{:.1}% ({}/{} MB)",
        status.ram_used_pct, status.ram_used_mb, status.ram_total_mb
    );
    let ram_high = status.ram_used_pct >= m.ram_warn_percent;
    if status.ram_used_pct >= m.ram_critical_percent {
        alerter.send(
            "ram_critical",
            "critical",
            "memory",
            &format!("CRITICAL RAM pressure: {ram}"),
        );
        if m.auto_relief_php_reload {
            for ver in crate::stack::installed_php_versions() {
                let _ = Command::new("systemctl")
                    .args(["reload", &format!("php{ver}-fpm.service")])
                    .status();
            }
        }
    } else if ram_high {
        alerter.send(
            "ram_warn",
            "warn",
            "memory",
            &format!("High RAM pressure: {ram}"),
        );
    }

    let swap_pct = if status.swap_total_mb > 0 {
        status.swap_used_mb as f64 * 100.0 / status.swap_total_mb as f64
    } else {
        0.0
    };
    let mut swap_high = false;
    if swap_pct > m.swap_warn_percent {
        let since = swap_high_since.get_or_insert_with(Instant::now);
        swap_high = since.elapsed() >= SWAP_GRACE;
        if swap_high {
            alerter.send(
                "swap_warn",
                "warn",
                "memory",
                &format!(
                    "High swap use for over a minute: {swap_pct:.1}% ({}/{} MB)",
                    status.swap_used_mb, status.swap_total_mb
                ),
            );
        }
    } else {
        *swap_high_since = None;
    }
    if (ram_high || swap_high) && top_logged.is_due() {
        alerts::log_line(
            "info",
            "memory",
            &format!("Largest processes: {}", metrics::top_memory(5).join(", ")),
        );
    }

    let cores = thread::available_parallelism().map_or(1, |n| n.get());
    if status.load_avg[1] > m.load_warn_per_core * cores as f64 {
        alerter.send(
            "load",
            "warn",
            "load",
            &format!(
                "High load for 5 minutes: {:.2} on {cores} CPU core(s)",
                status.load_avg[1]
            ),
        );
    }
    for (name, active) in &status.services {
        if !active {
            alerter.send(
                &format!("svc_down_{name}"),
                "critical",
                "service",
                &format!("Service {name} is DOWN"),
            );
        }
    }
}

fn medium_checks(
    cfg: &AwxConfig,
    db: &StateDb,
    status: &MonitorStatusReport,
    alerter: &mut Alerter,
) {
    if status.disk_used_pct >= cfg.monitor.disk_warn_percent {
        alerter.send(
            "disk_warn",
            "warn",
            "disk",
            &format!("Disk usage high on /: {:.1}%", status.disk_used_pct),
        );
    }
    let is_up = |name: &str| status.services.iter().any(|(n, up)| n == name && *up);
    if is_up("nginx.service") && nginx_status_expected() && metrics::nginx_status().is_none() {
        alerter.send(
            "nginx_status",
            "critical",
            "service",
            "Nginx is running but does not answer requests on port 80",
        );
    }
    for pool in metrics::fpm_pools() {
        if pool.stuck || pool.queued >= FPM_QUEUE_WARN {
            let what = if pool.stuck {
                "does not answer".to_string()
            } else {
                format!("has {} requests waiting for a free worker", pool.queued)
            };
            alerter.send(
                &format!("fpm_{}", pool.pool),
                "warn",
                "php",
                &format!("PHP pool {} {what}", pool.pool),
            );
        }
    }
    if is_up("mariadb.service") {
        match metrics::mariadb_connections() {
            Some(c) if c.connected * 10 >= c.max * 9 => alerter.send(
                "db_connections",
                "warn",
                "database",
                &format!("MariaDB uses {} of {} connections", c.connected, c.max),
            ),
            Some(_) => {}
            None => alerter.send(
                "db_status",
                "critical",
                "database",
                "MariaDB is running but does not answer queries",
            ),
        }
    }
    let sites = db.list_sites().unwrap_or_default();
    for site in &sites {
        for (key, message) in events::take(site) {
            alerter.send(&key, "warn", "accounts", &message);
        }
    }
    for (key, message) in privilege::take(db, &sites, Utc::now().timestamp()) {
        alerter.send(&key, "critical", "security", &message);
    }
    for (key, message) in crate::backup::overdue(cfg, db, chrono::Utc::now()) {
        alerter.send(&key, "critical", "backup", &message);
    }
    rotate_large_logs();
}

fn nginx_status_expected() -> bool {
    fs::read_to_string("/etc/nginx/conf.d/00-default-server.conf")
        .is_ok_and(|t| t.contains("/awxops-nginx-status"))
}

/// logrotate itself only runs once a day, and an attack can fill the log much faster.
fn rotate_large_logs() {
    let over = |dir: &str, file: &str, mb: u64| {
        fs::metadata(Path::new(dir).join(file)).is_ok_and(|m| m.len() > mb * 1024 * 1024)
    };
    if over(crate::stack::WAF_LOG_DIR, "waf.log", 10)
        || over(crate::stack::FORWARD_LOG_DIR, "access.log", 50)
    {
        let _ = Command::new("logrotate")
            .arg("/etc/logrotate.d/awxops-waf")
            .output();
    }
}

fn ssl_checks(cfg: &AwxConfig, status: &MonitorStatusReport, alerter: &mut Alerter) {
    for ssl in &status.ssl_expiries {
        let severity = if ssl.days_remaining <= 5 {
            "critical"
        } else if ssl.days_remaining <= cfg.monitor.ssl_warn_days {
            "warn"
        } else {
            continue;
        };
        alerter.send(
            &format!("ssl_{}", ssl.domain),
            severity,
            "ssl",
            &format!(
                "SSL for {} expires in {} days",
                ssl.domain, ssl.days_remaining
            ),
        );
    }
}

fn test_alert(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let (delivered, warnings) = alerts::dispatch(
        &cfg,
        "info",
        "test",
        "awxops synthetic test alert — notification pipeline verified.",
    );
    for w in &warnings {
        out.warn(w.clone());
    }
    if global.json {
        out.print_json_ok(&serde_json::json!({
            "delivered_channels": delivered,
            "warnings": warnings,
        }));
    } else if delivered.is_empty() {
        if warnings.is_empty() {
            out.info("No alert channels enabled in /etc/awxops/config.toml.");
        } else {
            out.info("No test alerts were delivered; see warnings above.");
        }
    } else {
        out.info(format!("Test alert sent to: {}", delivered.join(", ")));
    }
    Ok(())
}
