use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use askama::Template;
use serde::Serialize;

use crate::cli::secure::SecureArgs;
use crate::cli::GlobalOpts;
use crate::config::{AwxConfig, CONFIG_PATH};
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::os::firewall::{allow_backend_port_for_cidrs, run_ufw};
use crate::os::release::detect_nginx_capabilities;
use crate::os::systemd::{daemon_reload, is_active, is_enabled, reload, restart};
use crate::os::users::{
    enforce_webroot_permissions, ensure_site_tmp_permissions, require_root, run_as_user,
};
use crate::templates::{
    render_site_vhost, Fail2BanDaemonConfTemplate, Fail2BanJailTemplate, SshdConfTemplate,
    VhostBackendTemplate,
};
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::{format_htpasswd_apr1, validate_wp_username};
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};

#[derive(Debug, Serialize)]
pub struct WpAuditSiteResult {
    pub domain: String,
    pub wp_config_mode_ok: bool,
    pub disallow_file_edit: bool,
    pub core_checksums_ok: Option<bool>,
    pub suspicious_uploads: Vec<String>,
    pub recent_webshell_hits: Vec<String>,
    pub world_writable_paths: Vec<String>,
}

pub fn handle_secure(args: SecureArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if !global.dry_run && args.wp_audit.is_none() {
        require_root()?;
    }

    if let Some(ref target) = args.wp_audit {
        let filter = if target.is_empty() {
            None
        } else {
            Some(target.clone())
        };
        let results = run_wp_audit(filter.as_deref())?;
        if global.json {
            out.print_json_ok(&results);
        } else {
            for r in &results {
                out.info(format!(
                    "Audit {}: wp-config=0600:{}, DISALLOW_FILE_EDIT:{}, checksums:{:?}, suspicious_uploads:{}, webshell_hits:{}, world_writable:{}",
                    r.domain,
                    r.wp_config_mode_ok,
                    r.disallow_file_edit,
                    r.core_checksums_ok,
                    r.suspicious_uploads.len(),
                    r.recent_webshell_hits.len(),
                    r.world_writable_paths.len(),
                ));
            }
        }
        return Ok(());
    }

    let mut cfg = AwxConfig::load_default_path()?;
    let mut actions: Vec<String> = Vec::new();

    if let Some(ref auth) = args.auth {
        let line = format_htpasswd_apr1(&auth[0], &auth[1]);
        if !global.dry_run {
            atomic_write_file(
                Path::new("/etc/awxops/htpasswd/22222"),
                format!("{line}\n").as_bytes(),
                0o640,
            )?;
        }
        actions.push("Updated backend tools HTTP Basic Auth (/etc/awxops/htpasswd/22222)".into());
    }

    if let Some(port) = args.port {
        cfg.general.tools_port = port;
        if !global.dry_run {
            cfg.save_to(Path::new(CONFIG_PATH))?;
        }
        actions.push(format!("Configured backend tools port {port}"));
    }

    if let Some(ref ip_csv) = args.ip {
        let cidrs: Vec<String> = ip_csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !global.dry_run {
            allow_backend_port_for_cidrs(cfg.general.tools_port, &cidrs)?;
        }
        update_backend_vhost(&cfg, &cidrs, global.dry_run)?;
        actions.push(format!("Restricted backend port {} to {:?}", cfg.general.tools_port, cidrs));
    } else if args.auth.is_some() || args.port.is_some() {
        update_backend_vhost(&cfg, &[], global.dry_run)?;
    }

    if args.ssh || args.sshport.is_some() {
        let ssh_port = args.sshport.unwrap_or(22);
        if !args.allowpassword && !has_nonempty_authorized_keys() && !global.dry_run {
            return Err(AwxError::PreflightFailed(
                "Refusing to disable SSH password login: no non-empty authorized_keys found for root or sudo users. Pass --allowpassword to keep password auth.".to_string(),
            ));
        }

        let ssh_conf = SshdConfTemplate {
            allow_password: args.allowpassword,
            ssh_port,
        }
        .render()?;
        let f2b_jail = Fail2BanJailTemplate { ssh_port }.render()?;

        if !global.dry_run {
            if args.sshport.is_some() {
                run_ufw(&["allow", &format!("{ssh_port}/tcp")])?;
            }
            let mut tx = ConfigTransaction::default_new();
            tx.write_file("/etc/ssh/sshd_config.d/00-awxops.conf", ssh_conf, 0o644);
            tx.add_validator(ValidationTarget::Sshd);
            tx.commit()?;

            // Ubuntu 22.10+/24.04+ uses systemd ssh.socket activation bound to port 22;
            // update its ListenStream override and restart ssh.socket + ssh.service so the new port actually binds.
            let uses_ssh_socket = is_active("ssh.socket") || is_enabled("ssh.socket");
            if uses_ssh_socket {
                atomic_write_file(
                    Path::new("/etc/systemd/system/ssh.socket.d/00-awxops-listen.conf"),
                    render_ssh_socket_dropin(ssh_port).as_bytes(),
                    0o644,
                )?;
                daemon_reload()?;
                restart("ssh.socket")?;
                let _ = restart("ssh.service");
            } else if restart("ssh.service").is_err() {
                let _ = restart("sshd.service");
            }

            if args.sshport.is_some() {
                verify_ssh_port_listening(ssh_port)?;
            }

            if Path::new("/etc/fail2ban").exists() {
                atomic_write_file(
                    Path::new("/etc/fail2ban/fail2ban.d/awxops.conf"),
                    Fail2BanDaemonConfTemplate.render()?.as_bytes(),
                    0o644,
                )?;
                atomic_write_file(
                    Path::new("/etc/fail2ban/jail.d/awxops.conf"),
                    f2b_jail.as_bytes(),
                    0o644,
                )?;
                let _ = Command::new("fail2ban-client").arg("reload").status();
            }
            if let Some(new_port) = args.sshport {
                if new_port != 22 {
                    let _ = run_ufw(&["delete", "allow", "22/tcp"]);
                }
            }
        }
        actions.push(format!(
            "Hardened sshd (port={ssh_port}, allow_password={})",
            args.allowpassword
        ));
    }

    if let Some(ref target) = args.fix_perms {
        if global.dry_run {
            let scope = if target.is_empty() {
                "all managed sites".to_string()
            } else {
                target.clone()
            };
            out.print_dry_run(&[PlanStep::Run {
                command: format!(
                    "add www-data to the site group, then enforce webroot (user:user 2750/0640), wp-config.php (0600), and tmp/ (0700) permissions + WP_TEMP_DIR for {scope}"
                ),
            }]);
            return Ok(());
        }

        let db = StateDb::open_default()?;
        let sites = if target.is_empty() {
            db.list_sites()?
        } else {
            vec![db.get_site_required(target)?]
        };

        for site in &sites {
            let user = site.linux_user.as_deref().unwrap_or("www-data");
            let webroot = Path::new(&site.webroot);
            let site_base = PathBuf::from(format!("/var/www/{}", site.domain));
            if webroot.exists() {
                enforce_webroot_permissions(webroot, user)?;
            }
            if site.pool_mode == "isolated" && site_base.exists() {
                ensure_site_tmp_permissions(&site_base, user)?;
            }
            if matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain")
                && webroot.join("wp-config.php").exists()
            {
                let wp_tmp = format!("/var/www/{}/tmp/wp", site.domain);
                let cache_dir = format!("/var/www/{}/tmp/wp-cli", site.domain);
                let home_dir = format!("/var/www/{}/tmp", site.domain);
                let env = [
                    ("HOME", home_dir.as_str()),
                    ("WP_CLI_CACHE_DIR", cache_dir.as_str()),
                    ("TMPDIR", wp_tmp.as_str()),
                ];
                let path_flag = format!("--path={}", site.webroot);
                let _ = crate::site::ensure_wp_config_constant(
                    user,
                    &env,
                    &path_flag,
                    "WP_TEMP_DIR",
                    &wp_tmp,
                    false,
                );
            }
            actions.push(format!(
                "Fixed webroot and tmp permissions for {} (owner={})",
                site.domain, user
            ));
        }

        // Nginx remembers "permission denied" for up to 60 s (open_file_cache_errors)
        if is_active("nginx.service") {
            reload("nginx.service")?;
        }
    }

    if let Some(ref wp_target) = args.wp_admin {
        let db = StateDb::open_default()?;
        let domain = if wp_target.is_empty() {
            return Err(AwxError::InvalidArgs(
                "Specify a domain for --wp-admin <domain>".to_string(),
            ));
        } else {
            wp_target.clone()
        };
        let mut site = db.get_site_required(&domain)?;
        let caps = detect_nginx_capabilities();
        let mut tx = ConfigTransaction::default_new();

        if args.off {
            site.wp_admin_auth = false;
            tx.remove_file(format!("/etc/awxops/htpasswd/{}", site.slug));
        } else {
            let cfg = AwxConfig::load_default_path()?;
            let raw_user = args
                .user
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    let u = cfg.wordpress.default_user.trim();
                    if u.is_empty() {
                        None
                    } else {
                        Some(u)
                    }
                })
                .ok_or_else(|| {
                    AwxError::InvalidArgs(
                        "--wp-admin requires --user=<username> (or [wordpress].default_user in /etc/awxops/config.toml)"
                            .into(),
                    )
                })?;
            let user = validate_wp_username(raw_user)?;
            let pass = args
                .pass
                .as_deref()
                .ok_or_else(|| AwxError::InvalidArgs("--wp-admin requires --pass=<password>".into()))?;
            let line = format_htpasswd_apr1(&user, pass);
            site.wp_admin_auth = true;
            tx.write_file(
                format!("/etc/awxops/htpasswd/{}", site.slug),
                format!("{line}\n"),
                0o640,
            );
        }

        let vhost = render_site_vhost(&site, caps.http2_modern, caps.has_quic)?;
        tx.write_file(
            format!("/etc/nginx/sites-available/{}", site.domain),
            vhost,
            0o644,
        );
        tx.add_validator(ValidationTarget::Nginx);
        tx.add_reload("nginx.service", false);

        if global.dry_run {
            out.print_dry_run(&tx.dry_run_steps());
            return Ok(());
        }
        tx.commit()?;
        db.update_site(&site)?;
        actions.push(format!(
            "Updated wp-admin HTTP Basic Auth for {} (enabled={})",
            site.domain, site.wp_admin_auth
        ));
    }

    if global.json {
        out.print_json_ok(&serde_json::json!({ "actions": actions }));
    } else if actions.is_empty() {
        out.info("No security action specified. See `awxops secure --help`.");
    } else {
        for a in actions {
            out.info(a);
        }
    }
    Ok(())
}

fn update_backend_vhost(cfg: &AwxConfig, allow_ips: &[String], dry_run: bool) -> Result<()> {
    let available = Path::new("/etc/nginx/sites-available/22222");
    if !available.exists() && !dry_run {
        return Ok(());
    }
    let caps = detect_nginx_capabilities();
    let rendered = VhostBackendTemplate {
        tools_port: cfg.general.tools_port,
        php_version: cfg.php.default_version.clone(),
        has_ssl: false,
        http2_modern: caps.http2_modern,
        ssl_cert_path: String::new(),
        ssl_key_path: String::new(),
        allow_ips: allow_ips.to_vec(),
        auth_enabled: Path::new("/etc/awxops/htpasswd/22222").exists(),
    }
    .render()?;

    if dry_run {
        return Ok(());
    }
    let mut tx = ConfigTransaction::default_new();
    tx.write_file(available, rendered, 0o644);
    tx.add_validator(ValidationTarget::Nginx);
    tx.add_reload("nginx.service", false);
    tx.commit()
}

pub fn has_nonempty_authorized_keys() -> bool {
    let mut candidates = vec![PathBuf::from("/root/.ssh/authorized_keys")];
    if let Ok(entries) = fs::read_dir("/home") {
        for e in entries.flatten() {
            candidates.push(e.path().join(".ssh/authorized_keys"));
        }
    }
    candidates.into_iter().any(|p| {
        fs::read_to_string(p)
            .map(|c| c.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with('#')))
            .unwrap_or(false)
    })
}

pub fn run_wp_audit(domain_filter: Option<&str>) -> Result<Vec<WpAuditSiteResult>> {
    let db = StateDb::open_default()?;
    let sites = db.list_sites()?;
    let mut results = Vec::new();

    for site in sites {
        if let Some(d) = domain_filter {
            if site.domain != d {
                continue;
            }
        }
        if !matches!(site.site_type.as_str(), "wp" | "wpsubdir" | "wpsubdomain") {
            continue;
        }
        let webroot = Path::new(&site.webroot);
        let wp_config = webroot.join("wp-config.php");

        let wp_config_mode_ok = fs::metadata(&wp_config)
            .map(|m| (m.permissions().mode() & 0o777) == 0o600)
            .unwrap_or(false);

        let disallow_file_edit = fs::read_to_string(&wp_config)
            .map(|c| c.contains("DISALLOW_FILE_EDIT") && c.contains("true"))
            .unwrap_or(false);

        let core_checksums_ok = if Path::new("/usr/local/bin/wp").exists() {
            let user = site.linux_user.as_deref().unwrap_or("www-data");
            let tmp_dir = format!("/var/www/{}/tmp", site.domain);
            let cache_dir = format!("{tmp_dir}/wp-cli");
            Some(
                run_as_user(
                    user,
                    &[("HOME", &tmp_dir), ("WP_CLI_CACHE_DIR", &cache_dir)],
                    "wp",
                    &["core", "verify-checksums", &format!("--path={}", site.webroot)],
                )
                .is_ok(),
            )
        } else {
            None
        };

        let mut suspicious_uploads = Vec::new();
        let uploads_dir = webroot.join("wp-content/uploads");
        if uploads_dir.exists() {
            scan_uploads_for_php(&uploads_dir, &mut suspicious_uploads);
        }

        let mut recent_webshell_hits = Vec::new();
        let mut world_writable_paths = Vec::new();
        if webroot.exists() {
            scan_webroot_security(webroot, &mut recent_webshell_hits, &mut world_writable_paths);
        }

        results.push(WpAuditSiteResult {
            domain: site.domain,
            wp_config_mode_ok,
            disallow_file_edit,
            core_checksums_ok,
            suspicious_uploads,
            recent_webshell_hits,
            world_writable_paths,
        });
    }

    Ok(results)
}

fn scan_uploads_for_php(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            scan_uploads_for_php(&p, out);
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            let lower = ext.to_ascii_lowercase();
            if matches!(lower.as_str(), "php" | "phtml" | "phar" | "php5" | "php7") {
                out.push(p.display().to_string());
            }
        }
    }
}

fn scan_webroot_security(
    dir: &Path,
    webshell_hits: &mut Vec<String>,
    world_writable: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for e in entries.flatten() {
        let p = e.path();
        if let Ok(meta) = e.metadata() {
            if (meta.permissions().mode() & 0o002) != 0 {
                world_writable.push(p.display().to_string());
            }
            if meta.is_dir() {
                scan_webroot_security(&p, webshell_hits, world_writable);
            } else if p.extension().and_then(|s| s.to_str()) == Some("php") {
                let recently_modified = meta
                    .modified()
                    .ok()
                    .and_then(|m| now.duration_since(m).ok())
                    .map(|d| d.as_secs() < 86400)
                    .unwrap_or(false);
                if recently_modified {
                    if let Ok(content) = fs::read_to_string(&p) {
                        if content.contains("eval(base64_decode")
                            || content.contains("gzinflate(")
                            || content.contains("str_rot13(")
                        {
                            webshell_hits.push(p.display().to_string());
                        }
                    }
                }
            }
        }
    }
}

fn render_ssh_socket_dropin(ssh_port: u16) -> String {
    format!("[Socket]\nListenStream=\nListenStream={ssh_port}\n")
}

fn is_port_listening_in_ss_output(ss_stdout: &str, port: u16) -> bool {
    let suffix = format!(":{port}");
    ss_stdout.lines().skip(1).any(|line| {
        line.split_whitespace()
            .nth(3)
            .is_some_and(|local_addr| local_addr.ends_with(&suffix))
    })
}

fn verify_ssh_port_listening(ssh_port: u16) -> Result<()> {
    if let Ok(out) = Command::new("ss").args(["-tln"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if is_port_listening_in_ss_output(&text, ssh_port) {
                return Ok(());
            }
        }
    }

    let loopback_v4 = SocketAddr::from(([127, 0, 0, 1], ssh_port));
    if TcpStream::connect_timeout(&loopback_v4, Duration::from_secs(2)).is_ok() {
        return Ok(());
    }

    Err(AwxError::ExternalCommandFailed {
        cmd: format!("verify SSH listening on port {ssh_port}"),
        detail: format!(
            "Nothing is listening on TCP port {ssh_port} after restarting ssh; keeping port 22 UFW rule unchanged"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssh_socket_dropin_and_ss_port_parsing() {
        let dropin = render_ssh_socket_dropin(2222);
        assert_eq!(dropin, "[Socket]\nListenStream=\nListenStream=2222\n");

        let sample = "\
State    Recv-Q   Send-Q     Local Address:Port      Peer Address:Port   Process
LISTEN   0        128              0.0.0.0:2222           0.0.0.0:*
LISTEN   0        4096                [::]:2222              [::]:*
";
        assert!(is_port_listening_in_ss_output(sample, 2222));
        assert!(!is_port_listening_in_ss_output(sample, 22));
    }
}
