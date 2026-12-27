pub mod audit;

use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use askama::Template;

use crate::cli::secure::SecureArgs;
use crate::cli::GlobalOpts;
use crate::config::{AwxConfig, CONFIG_PATH};
use crate::db::StateDb;
use crate::error::{AwxError, Result};
use crate::os::firewall::{allow_backend_port_for_cidrs, run_ufw};
use crate::os::release::detect_nginx_capabilities;
use crate::os::systemd::{daemon_reload, is_active, is_enabled, reload, restart};
use crate::os::users::{
    enforce_webroot_permissions, ensure_site_tmp_permissions, give_nginx_htpasswd_access,
    require_root,
};
use crate::stack::fail2ban_configs;
use crate::templates::{render_site_vhost, SshdConfTemplate, VhostBackendTemplate};
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::{format_htpasswd_apr1, validate_wp_username};
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};

pub fn handle_secure(args: SecureArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if let Some(ref target) = args.wp_audit {
        let domain = Some(target.as_str()).filter(|d| !d.is_empty());
        return audit::handle_audit(domain, global, out);
    }
    if !global.dry_run {
        require_root()?;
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
            give_nginx_htpasswd_access()?;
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
        let ssh_port = args.sshport.unwrap_or_else(detect_current_ssh_port);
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

        if !global.dry_run {
            run_ufw(&["allow", &format!("{ssh_port}/tcp")])?;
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
                for (path, text) in fail2ban_configs(Some(ssh_port))? {
                    atomic_write_file(Path::new(path), text.as_bytes(), 0o644)?;
                }
                let _ = Command::new("fail2ban-client").arg("reload").output();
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
        give_nginx_htpasswd_access()?;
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

fn parse_sshd_port(content: &str) -> Option<u16> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(key), Some(val)) = (parts.next(), parts.next()) {
            if key.eq_ignore_ascii_case("port") {
                if let Ok(port) = val.parse::<u16>() {
                    if port > 0 {
                        return Some(port);
                    }
                }
            }
        }
    }
    None
}

fn parse_ssh_socket_port(content: &str) -> Option<u16> {
    let mut found = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("ListenStream=") {
            let val = val.trim();
            if val.is_empty() {
                found = None;
                continue;
            }
            let port_str = val.rsplit(':').next().unwrap_or(val);
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    found = Some(port);
                }
            }
        }
    }
    found
}

fn detect_ssh_port_in(sshd_dropin: &Path, socket_dropin: &Path, sshd_config: &Path) -> u16 {
    if let Ok(text) = fs::read_to_string(sshd_dropin) {
        if let Some(port) = parse_sshd_port(&text) {
            return port;
        }
    }
    if let Ok(text) = fs::read_to_string(socket_dropin) {
        if let Some(port) = parse_ssh_socket_port(&text) {
            return port;
        }
    }
    if let Ok(text) = fs::read_to_string(sshd_config) {
        if let Some(port) = parse_sshd_port(&text) {
            return port;
        }
    }
    22
}

fn detect_current_ssh_port() -> u16 {
    detect_ssh_port_in(
        Path::new("/etc/ssh/sshd_config.d/00-awxops.conf"),
        Path::new("/etc/systemd/system/ssh.socket.d/00-awxops-listen.conf"),
        Path::new("/etc/ssh/sshd_config"),
    )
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

    #[test]
    fn test_detect_ssh_port_preserves_custom_port() {
        let dir = tempfile::tempdir().unwrap();
        let dropin = dir.path().join("00-awxops.conf");
        let socket = dir.path().join("00-awxops-listen.conf");
        let main_cfg = dir.path().join("sshd_config");

        // Nothing present -> defaults to 22
        assert_eq!(detect_ssh_port_in(&dropin, &socket, &main_cfg), 22);

        // Commented port in main sshd_config is ignored; uncommented is used
        fs::write(&main_cfg, "# Port 2200\nPort 2220\n").unwrap();
        assert_eq!(detect_ssh_port_in(&dropin, &socket, &main_cfg), 2220);

        // systemd ssh.socket drop-in takes precedence over main sshd_config
        fs::write(&socket, render_ssh_socket_dropin(2221)).unwrap();
        assert_eq!(detect_ssh_port_in(&dropin, &socket, &main_cfg), 2221);

        // 00-awxops.conf written by `secure --ssh --sshport=2222` takes precedence
        fs::write(&dropin, "Port 2222\nPasswordAuthentication no\n").unwrap();
        assert_eq!(detect_ssh_port_in(&dropin, &socket, &main_cfg), 2222);
    }
}
