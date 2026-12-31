//! Sends the security logs to another server's syslog over TLS, using rsyslog.

use std::fs;
use std::path::Path;
use std::process::Command;

use askama::Template;

use crate::config::{AwxConfig, LogForwardConfig, ALL_SITES, CONFIG_PATH};
use crate::error::{AwxError, Result};
use crate::os::systemd::restart;
use crate::templates::RsyslogForwardTemplate;
use crate::util::tx::atomic_write_file;

const CONF: &str = "/etc/rsyslog.d/90-awxops-forward.conf";
/// rsyslog's AppArmor profile lets it read this directory
const CERT_DIR: &str = "/etc/rsyslog.d/awxops-forward";

/// Split `host:port` or `[ipv6]:port`.
pub fn parse_target(target: &str) -> Result<(String, u16)> {
    let bad = || {
        AwxError::InvalidArgs(format!(
            "Invalid log server '{target}'; expected <host>:<port>"
        ))
    };
    let (host, port) = target.rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or_else(bad)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let valid = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    valid.then(|| (host.to_string(), port)).ok_or_else(bad)
}

pub fn validate(f: &LogForwardConfig) -> Result<()> {
    parse_target(&f.target)?;
    if f.ca_file.is_empty() {
        return Err(AwxError::InvalidArgs(
            "--log-forward needs --log-ca=<file>: the certificate authority that signed the log server's certificate".to_string(),
        ));
    }
    if f.cert_file.is_empty() != f.key_file.is_empty() {
        return Err(AwxError::InvalidArgs(
            "--log-cert and --log-key are used together".to_string(),
        ));
    }
    Ok(())
}

fn render(f: &LogForwardConfig) -> Result<String> {
    let (host, port) = parse_target(&f.target)?;
    Ok(RsyslogForwardTemplate {
        host,
        port,
        dir: CERT_DIR.to_string(),
        client_cert: !f.cert_file.is_empty(),
        access: f.sends_access_logs(),
    }
    .render()?)
}

pub fn enable(f: &LogForwardConfig) -> Result<()> {
    validate(f)?;
    let text = render(f)?;
    let mut files = vec![("ca.pem", &f.ca_file)];
    if !f.cert_file.is_empty() {
        files.push(("cert.pem", &f.cert_file));
        files.push(("key.pem", &f.key_file));
    }
    let mut contents = Vec::new();
    for (name, from) in files {
        let pem =
            fs::read(from).map_err(|e| AwxError::NotFound(format!("Cannot read {from}: {e}")))?;
        contents.push((name, pem));
    }

    crate::os::apt::apt_install(&["rsyslog", "rsyslog-gnutls"])?;
    fs::create_dir_all(CERT_DIR)?;
    // rsyslog gives up root before it opens these. Debian runs it as root, Ubuntu as `syslog`.
    let group = nix::unistd::Group::from_name("syslog").ok().flatten();
    let own = |path: &Path| -> Result<()> {
        if let Some(ref g) = group {
            std::os::unix::fs::chown(path, Some(0), Some(g.gid.as_raw()))?;
        }
        Ok(())
    };
    fs::set_permissions(
        CERT_DIR,
        std::os::unix::fs::PermissionsExt::from_mode(0o750),
    )?;
    own(Path::new(CERT_DIR))?;
    for (name, pem) in contents {
        let path = Path::new(CERT_DIR).join(name);
        atomic_write_file(&path, &pem, 0o640)?;
        own(&path)?;
    }
    install(&text)
}

/// Rewrite rsyslog's part after an update of awxops. The certificates are already in place.
pub fn refresh() -> Result<()> {
    if !Path::new(CONF).exists() {
        return Ok(());
    }
    let cfg = AwxConfig::load_default_path()?.security.log_forward;
    if cfg.target.is_empty() {
        return Ok(());
    }
    let text = render(&cfg)?;
    if fs::read_to_string(CONF)? == text {
        return Ok(());
    }
    install(&text)
}

/// Read `--log-access`: `all`, `off`, or domains of this server.
pub fn parse_access(value: &str, sites: &[String]) -> Result<Vec<String>> {
    match value.trim() {
        "off" => Ok(Vec::new()),
        ALL_SITES => Ok(vec![ALL_SITES.to_string()]),
        list => {
            let mut chosen: Vec<String> = Vec::new();
            for domain in list.split(',').map(str::trim).filter(|d| !d.is_empty()) {
                if !sites.iter().any(|s| s == domain) {
                    return Err(AwxError::SiteNotFound(domain.to_string()));
                }
                if !chosen.iter().any(|c| c == domain) {
                    chosen.push(domain.to_string());
                }
            }
            if chosen.is_empty() {
                return Err(AwxError::InvalidArgs(
                    "--log-access needs `all`, `off` or a list of domains".to_string(),
                ));
            }
            Ok(chosen)
        }
    }
}

/// Bring rsyslog and Nginx in line with a changed choice of access logs, and remember it.
pub fn apply(cfg: &AwxConfig) -> Result<()> {
    let f = &cfg.security.log_forward;
    if !f.target.is_empty() && Path::new(CONF).exists() {
        let text = render(f)?;
        if fs::read_to_string(CONF)? != text {
            install(&text)?;
        }
    }
    cfg.save_to(Path::new(CONFIG_PATH))?;
    if Path::new("/etc/nginx/nginx.conf").exists() {
        crate::stack::ensure_waf_log()?;
        crate::stack::apply_nginx_shared_configs(cfg)?;
    }
    Ok(())
}

/// A new site with the name of a deleted one must not be sent without being asked.
pub fn forget_site(domain: &str) -> Result<()> {
    let mut cfg = AwxConfig::load_default_path()?;
    let logs = &mut cfg.security.log_forward.access_logs;
    let before = logs.len();
    logs.retain(|d| d != domain);
    if logs.len() == before {
        return Ok(());
    }
    apply(&cfg)
}

fn install(text: &str) -> Result<()> {
    let before = fs::read(CONF).ok();
    atomic_write_file(Path::new(CONF), text.as_bytes(), 0o644)?;
    let check = Command::new("rsyslogd").args(["-N1"]).output()?;
    if !check.status.success() {
        match before {
            Some(old) => atomic_write_file(Path::new(CONF), &old, 0o644)?,
            None => fs::remove_file(CONF)?,
        }
        return Err(AwxError::ConfigValidationFailed {
            message: "rsyslog rejected the forwarding configuration".to_string(),
            detail: String::from_utf8_lossy(&check.stderr).trim().to_string(),
        });
    }
    restart("rsyslog.service")
}

pub fn disable() -> Result<()> {
    if Path::new(CONF).exists() {
        fs::remove_file(CONF)?;
        restart("rsyslog.service")?;
    }
    if Path::new(CERT_DIR).exists() {
        fs::remove_dir_all(CERT_DIR)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_and_certificates_are_validated() {
        assert_eq!(
            parse_target("logs.example.com:6514").unwrap(),
            ("logs.example.com".to_string(), 6514)
        );
        assert_eq!(parse_target("[2001:db8::1]:6514").unwrap().0, "2001:db8::1");
        for bad in ["logs.example.com", "a:0", ":1", "a\":1", "a b:1", "a:99999"] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
        let mut f = LogForwardConfig {
            target: "a.com:6514".into(),
            ..Default::default()
        };
        assert!(validate(&f).is_err());
        f.ca_file = "/ca".into();
        validate(&f).unwrap();
        assert!(!render(&f).unwrap().contains("KeyFile"));
        f.key_file = "/key".into();
        assert!(validate(&f).is_err());
        f.cert_file = "/cert".into();
        let text = render(&f).unwrap();
        assert!(text.contains("KeyFile") && text.contains("StreamDriverPermittedPeers=\"a.com\""));
        // Visits are only sent when asked for, and have a queue of their own
        assert!(text.contains("awxops/awxops.log") && !text.contains("awxops_access"));
        f.access_logs = vec!["all".into()];
        assert!(render(&f)
            .unwrap()
            .contains("queue.filename=\"awxops_access\""));
    }

    #[test]
    fn access_logs_are_chosen_per_site() {
        let sites = ["a.com".to_string(), "b.com".to_string()];
        let parse = |v| parse_access(v, &sites);
        assert_eq!(parse("all").unwrap(), ["all"]);
        assert!(parse("off").unwrap().is_empty());
        assert_eq!(parse("b.com, a.com,b.com").unwrap(), ["b.com", "a.com"]);
        assert!(parse("c.com").is_err() && parse(",").is_err());
    }
}
