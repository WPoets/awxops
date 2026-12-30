//! Sends alerts to the configured channels.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;

use super::teams;
use crate::config::AwxConfig;
use crate::db::StateDb;

const LOG: &str = "/var/log/awxops/monitor.log";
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

/// A secret of the monitor's environment file, or of this process.
pub fn secret(name: &str) -> Option<String> {
    load_alert_secrets(Path::new(MONITOR_ENV_FILE))
        .remove(name)
        .or_else(|| std::env::var(name).ok())
        .filter(|v| !v.is_empty())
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

/// Logs alerts and sends them, but not the same one again within the cooldown.
pub struct Alerter<'a> {
    cfg: &'a AwxConfig,
    db: &'a StateDb,
    sent: HashMap<String, Instant>,
}

impl<'a> Alerter<'a> {
    pub fn new(cfg: &'a AwxConfig, db: &'a StateDb) -> Self {
        Self {
            cfg,
            db,
            sent: HashMap::new(),
        }
    }

    pub fn send(&mut self, key: &str, severity: &str, category: &str, message: &str) {
        let cooldown = Duration::from_secs(self.cfg.alerts.cooldown_secs);
        self.sent.retain(|_, at| at.elapsed() < cooldown);
        if self.sent.contains_key(key) {
            return;
        }
        self.sent.insert(key.to_string(), Instant::now());
        let _ = self.db.log_alert(severity, category, message);
        log_line(severity, category, message);
        let (_, warnings) = dispatch(self.cfg, severity, category, message);
        for w in warnings {
            log_line("warn", "alerts", &w);
        }
    }
}

pub fn log_line(severity: &str, category: &str, message: &str) {
    let _ = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG)
        .and_then(|mut f| {
            writeln!(
                f,
                "[{}] [{severity}] [{category}] {}",
                Utc::now().to_rfc3339(),
                message.replace('\n', "\\n")
            )
        });
}

/// Whether alerts go anywhere but to the log on this server.
pub fn has_channel(cfg: &AwxConfig) -> bool {
    let a = &cfg.alerts;
    a.telegram.enabled || a.webhook.enabled || a.slack.enabled || a.teams.enabled || a.smtp.enabled
}

/// Send one alert everywhere. Returns the channels that accepted it, and warnings about the rest.
pub fn dispatch(
    cfg: &AwxConfig,
    severity: &str,
    category: &str,
    message: &str,
) -> (Vec<String>, Vec<String>) {
    let secrets = load_alert_secrets(Path::new(MONITOR_ENV_FILE));
    dispatch_with(
        cfg,
        &secrets,
        severity,
        category,
        message,
        teams::is_valid_url,
    )
}

/// Why a request failed, without the address: it often is the secret.
fn failure(result: std::result::Result<reqwest::Response, reqwest::Error>) -> Option<String> {
    match result {
        Ok(r) if r.status().is_success() => None,
        Ok(r) if r.status().is_redirection() => {
            Some(format!("redirect refused (HTTP {})", r.status().as_u16()))
        }
        Ok(r) if r.status().as_u16() == 429 => Some("rate limited (HTTP 429)".to_string()),
        Ok(r) => Some(format!("HTTP {}", r.status().as_u16())),
        Err(e) if e.is_timeout() => Some("timed out".to_string()),
        Err(e) if e.is_builder() => Some("invalid URL".to_string()),
        Err(_) => Some("network error".to_string()),
    }
}

fn dispatch_with(
    cfg: &AwxConfig,
    secrets: &HashMap<String, String>,
    severity: &str,
    category: &str,
    message: &str,
    teams_url_ok: fn(&str) -> bool,
) -> (Vec<String>, Vec<String>) {
    let mut delivered = Vec::new();
    let mut warnings = Vec::new();
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return (delivered, warnings);
    };
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return (delivered, warnings);
    };

    let alerts = &cfg.alerts;
    let mut secret = |enabled: bool, var: &str, channel: &str| {
        enabled
            .then(|| {
                resolve_alert_secret(
                    var,
                    channel,
                    secrets,
                    |k| std::env::var(k).ok(),
                    &mut warnings,
                )
            })
            .flatten()
    };
    let telegram = secret(
        alerts.telegram.enabled && !alerts.telegram.chat_id.is_empty(),
        &alerts.telegram.bot_token_env,
        "telegram",
    );
    let slack = secret(alerts.slack.enabled, &alerts.slack.webhook_url_env, "slack");
    let smtp = secret(
        alerts.smtp.enabled && !alerts.smtp.host.is_empty() && !alerts.smtp.to.is_empty(),
        &alerts.smtp.password_env,
        "smtp",
    );
    let teams_url = secret(alerts.teams.enabled, &alerts.teams.webhook_url_env, "teams");

    // A command's output can end up in an alert
    let mut message = message.to_string();
    for value in [&telegram, &slack, &smtp, &teams_url].into_iter().flatten() {
        if value.len() >= 6 {
            message = message.replace(value.as_str(), "[redacted]");
        }
    }
    let text = format!("[awxops][{severity}][{category}] {message}");
    let time = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let post = |url: &str, body: String| {
        failure(rt.block_on(async {
            client
                .post(url)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
        }))
    };
    let mut results: Vec<(&str, Option<String>)> = Vec::new();
    if let Some(token) = telegram {
        let body = serde_json::json!({ "chat_id": alerts.telegram.chat_id, "text": text });
        let url = format!("https://api.telegram.org/bot{token}/sendMessage");
        results.push(("telegram", post(&url, body.to_string())));
    }
    if let Some(url) = slack {
        results.push((
            "slack",
            post(&url, serde_json::json!({ "text": text }).to_string()),
        ));
    }
    if alerts.webhook.enabled && !alerts.webhook.url.is_empty() {
        let body = serde_json::json!({
            "severity": severity,
            "category": category,
            "message": message,
            "text": text,
            "timestamp": time,
        });
        results.push(("webhook", post(&alerts.webhook.url, body.to_string())));
    }
    if let Some(password) = smtp {
        results.push((
            "smtp",
            send_mail(cfg, &password, severity, category, &message).err(),
        ));
    }
    // Last, so a slow workflow doesn't hold up the others
    if let Some(url) = teams_url {
        if teams_url_ok(&url) {
            let people = teams::mentions(&alerts.teams.critical_mentions, &mut warnings);
            let hostname = nix::unistd::gethostname()
                .ok()
                .and_then(|h| h.into_string().ok())
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            let body = teams::request_body(
                &teams::Card {
                    severity,
                    category,
                    message: &message,
                    hostname: &hostname,
                    time: &time,
                },
                &people,
            );
            results.push(("teams", post(&url, body)));
        } else {
            results.push((
                "teams",
                Some("invalid URL; expected the https:// address of the workflow".to_string()),
            ));
        }
    }
    for (channel, failed) in results {
        match failed {
            None => delivered.push(channel.to_string()),
            Some(why) => warnings.push(format!("Alert channel '{channel}' failed: {why}")),
        }
    }
    (delivered, warnings)
}

/// Quote a value for curl's config file.
fn curl_quote(v: &str) -> String {
    let escaped = v
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("\"{escaped}\"")
}

fn send_mail(
    cfg: &AwxConfig,
    password: &str,
    severity: &str,
    category: &str,
    message: &str,
) -> std::result::Result<(), String> {
    let smtp = &cfg.alerts.smtp;
    let mail = format!(
        "From: {}\r\nTo: {}\r\nSubject: [awxops][{severity}] {category} alert\r\nDate: {}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        smtp.from,
        smtp.to,
        Utc::now().to_rfc2822(),
        message.replace('\n', "\r\n")
    );
    let mut file = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    file.write_all(mail.as_bytes()).map_err(|e| e.to_string())?;
    // Through stdin: every user on the server can read the arguments of a running program
    let config = format!(
        "url = {}\nmail-from = {}\nmail-rcpt = {}\nuser = {}\nupload-file = {}\n",
        curl_quote(&format!("smtp://{}:{}", smtp.host, smtp.port)),
        curl_quote(&smtp.from),
        curl_quote(&smtp.to),
        curl_quote(&format!("{}:{password}", smtp.username)),
        curl_quote(&file.path().display().to_string()),
    );
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--ssl-reqd",
            "--max-time",
            "30",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(config.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr)
        .trim()
        .replace(password, "[redacted]"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// Answers each request with the next status and reports what it received.
    fn mock(statuses: Vec<&'static str>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/hook?sig=a%2Fb&x=1",
            listener.local_addr().unwrap()
        );
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for status in statuses {
                let (mut s, _) = listener.accept().unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = s.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else {
                        continue;
                    };
                    let len: usize = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        tx.send(text).unwrap();
                        break;
                    }
                }
                let _ = write!(s, "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        });
        (url, rx)
    }

    fn setup(webhook: &str, teams_url: Option<&str>) -> (AwxConfig, HashMap<String, String>) {
        let mut cfg = AwxConfig::default();
        assert!(!cfg.alerts.teams.enabled);
        cfg.alerts.webhook.enabled = true;
        cfg.alerts.webhook.url = webhook.to_string();
        cfg.alerts.teams.enabled = true;
        cfg.alerts.teams.critical_mentions = vec!["alice@example.com".to_string()];
        // A name that the environment of the test can't have
        cfg.alerts.teams.webhook_url_env = "AWXOPS_TEST_TEAMS".to_string();
        let secrets = teams_url
            .map(|u| ("AWXOPS_TEST_TEAMS".to_string(), u.to_string()))
            .into_iter()
            .collect();
        (cfg, secrets)
    }

    #[test]
    fn teams_gets_the_card_after_the_other_channels() {
        for status in ["200 OK", "202 Accepted"] {
            let (hook, hook_rx) = mock(vec!["200 OK"]);
            let (teams, teams_rx) = mock(vec![status]);
            let (cfg, secrets) = setup(&hook, Some(&teams));
            let (delivered, warnings) = dispatch_with(
                &cfg,
                &secrets,
                "critical",
                "backup",
                &format!("failed at {teams}"),
                |_| true,
            );
            assert_eq!(delivered, ["webhook", "teams"]);
            assert!(warnings.is_empty());
            let hook_request = hook_rx.recv().unwrap();
            assert!(!hook_request
                .split_once("\r\n\r\n")
                .unwrap()
                .1
                .contains("sig="));
            let request = teams_rx.recv().unwrap();
            assert!(request.starts_with("POST /hook?sig=a%2Fb&x=1 HTTP/1.1"));
            assert!(request.contains("<at>alice@example.com</at>"));
            assert!(request.contains("redacted") && request.contains("awxops: backup alert"));
        }
    }

    #[test]
    fn a_failing_teams_channel_is_reported_without_its_address() {
        for (status, want) in [
            ("400 Bad Request", "HTTP 400"),
            ("429 Too Many Requests", "rate limited (HTTP 429)"),
            ("500 Error", "HTTP 500"),
            ("302 Found", "redirect refused (HTTP 302)"),
        ] {
            let (hook, _hook_rx) = mock(vec!["200 OK"]);
            let (teams, _teams_rx) = mock(vec![status]);
            let (cfg, secrets) = setup(&hook, Some(&teams));
            let (delivered, warnings) =
                dispatch_with(&cfg, &secrets, "warn", "disk", "x", |_| true);
            assert_eq!(delivered, ["webhook"]);
            assert_eq!(warnings, [format!("Alert channel 'teams' failed: {want}")]);
        }
        for (url, want) in [
            (None, "missing"),
            (Some("http://example.com/?sig=s3cret"), "invalid URL"),
        ] {
            let (hook, _hook_rx) = mock(vec!["200 OK"]);
            let (cfg, secrets) = setup(&hook, url);
            let (delivered, warnings) =
                dispatch_with(&cfg, &secrets, "warn", "disk", "x", teams::is_valid_url);
            assert_eq!(delivered, ["webhook"]);
            assert!(
                warnings.len() == 1
                    && warnings[0].contains(want)
                    && !warnings[0].contains("s3cret")
            );
        }
    }

    #[test]
    fn curl_config_values_are_quoted() {
        assert_eq!(curl_quote("a\"b\\c\nurl = x"), "\"a\\\"b\\\\c\\nurl = x\"");
    }

    #[test]
    fn parse_monitor_env_and_warn_on_missing_secrets() {
        let parsed = parse_env_file(
            "# comment\n\nAWXOPS_TG_TOKEN=\"123:abc\"\nexport AWXOPS_SLACK_WEBHOOK='https://hooks.example/x'\nAWXOPS_SMTP_PASSWORD=secret=with=eq\n",
        );
        assert_eq!(
            parsed.get("AWXOPS_TG_TOKEN").map(String::as_str),
            Some("123:abc")
        );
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
            resolve_alert_secret(
                "AWXOPS_TG_TOKEN",
                "telegram",
                &parsed,
                |_| None,
                &mut warnings
            )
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
