use std::collections::HashMap;
use std::fs;
use std::path::Path;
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
use crate::os::systemd::is_active;
use crate::security::audit::handle_audit;
use crate::util::output::OutputContext;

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
        MonitorSubcommand::Top => monitor_top(out),
        MonitorSubcommand::Daemon => run_daemon(out),
        MonitorSubcommand::TestAlert => test_alert(global, out),
        MonitorSubcommand::Audit => handle_audit(None, global, out),
    }
}

pub fn collect_status() -> Result<MonitorStatusReport> {
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default().or_else(|_| StateDb::open_in_memory())?;

    let mut sys = System::new_all();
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
    let php_unit = format!("php{}-fpm.service", cfg.php.default_version);
    let services = [
        "nginx.service",
        php_unit.as_str(),
        "mariadb.service",
        "redis-server.service",
        "fail2ban.service",
    ]
    .iter()
    .map(|u| ((*u).to_string(), is_active(u)))
    .collect();

    let mut ssl_expiries = Vec::new();
    for s in db.list_sites().unwrap_or_default() {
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

fn monitor_top(_out: &mut OutputContext) -> Result<()> {
    println!("awxops monitor top (Ctrl-C to exit)");
    for _ in 0..120 {
        let status = collect_status()?;
        print!("\x1B[2J\x1B[1;1H");
        println!(
            "awxops top — RAM: {}/{} MB ({:.1}%) | Swap: {}/{} MB | Disk: {:.1}% | Load: {:.2}, {:.2}, {:.2}",
            status.ram_used_mb,
            status.ram_total_mb,
            status.ram_used_pct,
            status.swap_used_mb,
            status.swap_total_mb,
            status.disk_used_pct,
            status.load_avg[0],
            status.load_avg[1],
            status.load_avg[2]
        );
        println!("Services:");
        for (svc, up) in &status.services {
            println!("  {:<24} {}", svc, if *up { "UP" } else { "DOWN" });
        }
        thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

fn run_daemon(out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let db = StateDb::open_default()?;
    let mut cooldowns: HashMap<String, Instant> = HashMap::new();
    let mut last_slow_check = Instant::now() - Duration::from_secs(21600);
    let interval = Duration::from_secs(cfg.monitor.interval_secs.max(5));

    out.info("Starting awxops monitor daemon...");
    loop {
        if let Ok(status) = collect_status() {
            // Memory watchdog
            if status.ram_used_pct >= cfg.monitor.ram_critical_percent {
                let msg = format!(
                    "CRITICAL RAM pressure: {:.1}% ({}/{} MB)",
                    status.ram_used_pct, status.ram_used_mb, status.ram_total_mb
                );
                emit_alert(&cfg, &db, &mut cooldowns, "ram_critical", "critical", "memory", &msg);
                if cfg.monitor.auto_relief_php_reload {
                    let unit = format!("php{}-fpm.service", cfg.php.default_version);
                    let _ = Command::new("systemctl").args(["reload", &unit]).status();
                }
            } else if status.ram_used_pct >= cfg.monitor.ram_warn_percent {
                let msg = format!(
                    "High RAM pressure: {:.1}% ({}/{} MB)",
                    status.ram_used_pct, status.ram_used_mb, status.ram_total_mb
                );
                emit_alert(&cfg, &db, &mut cooldowns, "ram_warn", "warn", "memory", &msg);
            }

            if status.disk_used_pct >= cfg.monitor.disk_warn_percent {
                let msg = format!("Disk usage high on /: {:.1}%", status.disk_used_pct);
                emit_alert(&cfg, &db, &mut cooldowns, "disk_warn", "warn", "disk", &msg);
            }

            for (svc, active) in &status.services {
                if !active {
                    let key = format!("svc_down_{svc}");
                    let msg = format!("Service {svc} is DOWN");
                    emit_alert(&cfg, &db, &mut cooldowns, &key, "critical", "service", &msg);
                }
            }

            if last_slow_check.elapsed() >= Duration::from_secs(21600) {
                for ssl in &status.ssl_expiries {
                    if ssl.days_remaining <= 5 {
                        let msg = format!(
                            "SSL for {} expires in {} days",
                            ssl.domain, ssl.days_remaining
                        );
                        emit_alert(
                            &cfg,
                            &db,
                            &mut cooldowns,
                            &format!("ssl_{}", ssl.domain),
                            "critical",
                            "ssl",
                            &msg,
                        );
                    } else if ssl.days_remaining <= cfg.monitor.ssl_warn_days {
                        let msg = format!(
                            "SSL for {} expires in {} days",
                            ssl.domain, ssl.days_remaining
                        );
                        emit_alert(
                            &cfg,
                            &db,
                            &mut cooldowns,
                            &format!("ssl_{}", ssl.domain),
                            "warn",
                            "ssl",
                            &msg,
                        );
                    }
                }
                last_slow_check = Instant::now();
            }
        }
        thread::sleep(interval);
    }
}

pub const MONITOR_ENV_FILE: &str = "/etc/awxops/monitor.env";

fn parse_env_file(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((k, v)) = body.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = v.trim();
        let unquoted = if val.len() >= 2
            && ((val.starts_with('"') && val.ends_with('"'))
                || (val.starts_with('\'') && val.ends_with('\'')))
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        map.insert(key.to_string(), unquoted.to_string());
    }
    map
}

fn load_alert_secrets(path: &Path) -> HashMap<String, String> {
    fs::read_to_string(path)
        .map(|s| parse_env_file(&s))
        .unwrap_or_default()
}

fn resolve_alert_secret(
    var_name: &str,
    channel: &str,
    file_secrets: &HashMap<String, String>,
    env_lookup: impl FnOnce(&str) -> Option<String>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    if var_name.is_empty() {
        warnings.push(format!(
            "Alert channel '{channel}' is enabled but its secret env var name is empty"
        ));
        return None;
    }
    if let Some(val) = file_secrets.get(var_name).filter(|v| !v.is_empty()) {
        return Some(val.clone());
    }
    if let Some(val) = env_lookup(var_name).filter(|v| !v.is_empty()) {
        warnings.push(format!(
            "Alert channel '{channel}' uses {var_name} from the current environment, not {MONITOR_ENV_FILE}; awxops-monitor.service will skip it until it is added to {MONITOR_ENV_FILE} (mode 0600)"
        ));
        return Some(val);
    }
    warnings.push(format!(
        "Alert channel '{channel}' is enabled but {var_name} is missing from {MONITOR_ENV_FILE} and the environment"
    ));
    None
}

fn test_alert(global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    let cfg = AwxConfig::load_default_path()?;
    let (delivered, warnings) = dispatch_alert_channels(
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

fn emit_alert(
    cfg: &AwxConfig,
    db: &StateDb,
    cooldowns: &mut HashMap<String, Instant>,
    dedup_key: &str,
    severity: &str,
    category: &str,
    message: &str,
) {
    let cooldown = Duration::from_secs(cfg.alerts.cooldown_secs);
    if let Some(last) = cooldowns.get(dedup_key) {
        if last.elapsed() < cooldown {
            return;
        }
    }
    cooldowns.insert(dedup_key.to_string(), Instant::now());
    let _ = db.log_alert(severity, category, message);
    let _ = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/var/log/awxops/monitor.log")
        .and_then(|mut f| {
            use std::io::Write;
            writeln!(f, "[{}] [{severity}] [{category}] {message}", Utc::now().to_rfc3339())
        });
    let (_delivered, warnings) = dispatch_alert_channels(cfg, severity, category, message);
    for w in warnings {
        let _ = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/var/log/awxops/monitor.log")
            .and_then(|mut f| {
                use std::io::Write;
                writeln!(f, "[{}] [warn] [alerts] {w}", Utc::now().to_rfc3339())
            });
    }
}

fn dispatch_alert_channels(
    cfg: &AwxConfig,
    severity: &str,
    category: &str,
    message: &str,
) -> (Vec<String>, Vec<String>) {
    let mut delivered = Vec::new();
    let mut warnings = Vec::new();
    let file_secrets = load_alert_secrets(Path::new(MONITOR_ENV_FILE));
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => return (delivered, warnings),
    };

    let client = reqwest::Client::new();
    let text = format!("[awxops][{severity}][{category}] {message}");

    if cfg.alerts.telegram.enabled && !cfg.alerts.telegram.chat_id.is_empty() {
        if let Some(token) = resolve_alert_secret(
            &cfg.alerts.telegram.bot_token_env,
            "telegram",
            &file_secrets,
            |k| std::env::var(k).ok(),
            &mut warnings,
        ) {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let ok = rt.block_on(async {
                client
                    .post(&url)
                    .json(&serde_json::json!({
                        "chat_id": cfg.alerts.telegram.chat_id,
                        "text": text,
                    }))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false)
            });
            if ok {
                delivered.push("telegram".to_string());
            }
        }
    }

    if cfg.alerts.slack.enabled {
        if let Some(url) = resolve_alert_secret(
            &cfg.alerts.slack.webhook_url_env,
            "slack",
            &file_secrets,
            |k| std::env::var(k).ok(),
            &mut warnings,
        ) {
            let ok = rt.block_on(async {
                client
                    .post(&url)
                    .json(&serde_json::json!({ "text": text }))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false)
            });
            if ok {
                delivered.push("slack".to_string());
            }
        }
    }

    if cfg.alerts.webhook.enabled && !cfg.alerts.webhook.url.is_empty() {
        let ok = rt.block_on(async {
            client
                .post(&cfg.alerts.webhook.url)
                .json(&serde_json::json!({
                    "severity": severity,
                    "category": category,
                    "message": message,
                    "text": text,
                    "timestamp": Utc::now().to_rfc3339()
                }))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
        });
        if ok {
            delivered.push("webhook".to_string());
        }
    }

    if cfg.alerts.smtp.enabled && !cfg.alerts.smtp.host.is_empty() && !cfg.alerts.smtp.to.is_empty() {
        if let Some(pass) = resolve_alert_secret(
            &cfg.alerts.smtp.password_env,
            "smtp",
            &file_secrets,
            |k| std::env::var(k).ok(),
            &mut warnings,
        ) {
            let smtp_url = format!("smtp://{}:{}", cfg.alerts.smtp.host, cfg.alerts.smtp.port);
            let payload = format!(
                "From: {}\r\nTo: {}\r\nSubject: [awxops][{severity}] {category} alert\r\n\r\n{message}\r\n",
                cfg.alerts.smtp.from, cfg.alerts.smtp.to
            );
            let mut cmd = Command::new("curl");
            cmd.args([
                "--silent",
                "--show-error",
                "--ssl-reqd",
                "--url",
                &smtp_url,
                "--mail-from",
                &cfg.alerts.smtp.from,
                "--mail-rcpt",
                &cfg.alerts.smtp.to,
                "--user",
                &format!("{}:{pass}", cfg.alerts.smtp.username),
                "--upload-file",
                "-",
            ])
            .stdin(std::process::Stdio::piped());
            if let Ok(mut child) = cmd.spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(payload.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    delivered.push("smtp".to_string());
                }
            }
        }
    }

    (delivered, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_monitor_env_and_warn_on_missing_secrets() {
        let parsed = parse_env_file(
            "# comment\n\nAWXOPS_TG_TOKEN=\"123:abc\"\nexport AWXOPS_SLACK_WEBHOOK='https://hooks.example/x'\nAWXOPS_SMTP_PASSWORD=secret=with=eq\n",
        );
        assert_eq!(parsed.get("AWXOPS_TG_TOKEN").map(String::as_str), Some("123:abc"));
        assert_eq!(
            parsed.get("AWXOPS_SLACK_WEBHOOK").map(String::as_str),
            Some("https://hooks.example/x")
        );
        assert_eq!(
            parsed.get("AWXOPS_SMTP_PASSWORD").map(String::as_str),
            Some("secret=with=eq")
        );

        let mut warnings = Vec::new();
        assert_eq!(
            resolve_alert_secret("AWXOPS_TG_TOKEN", "telegram", &parsed, |_| None, &mut warnings)
                .as_deref(),
            Some("123:abc")
        );
        assert!(warnings.is_empty());

        assert_eq!(
            resolve_alert_secret(
                "MISSING_VAR",
                "slack",
                &parsed,
                |_| Some("from-shell".to_string()),
                &mut warnings
            )
            .as_deref(),
            Some("from-shell")
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains(MONITOR_ENV_FILE));

        warnings.clear();
        assert_eq!(
            resolve_alert_secret("MISSING_VAR", "smtp", &parsed, |_| None, &mut warnings),
            None
        );
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("missing"));
    }
}
