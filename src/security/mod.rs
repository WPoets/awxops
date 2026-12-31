pub mod audit;
pub mod baseline;
pub mod code_scan;
pub mod evidence;
pub mod first_party;
pub mod host;
pub mod log_forward;
pub mod policy;
pub mod raise;
pub mod releases;
pub mod rotate;
pub mod vulns;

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
use crate::os::users::{ensure_site_tmp_permissions, give_nginx_htpasswd_access, require_root};
use crate::site::harden;
use crate::stack::fail2ban_configs;
use crate::templates::{render_site_vhost, SshdConfTemplate, VhostBackendTemplate};
use crate::util::output::{OutputContext, PlanStep};
use crate::util::password::{format_htpasswd_apr1, validate_wp_username};
use crate::util::tx::{atomic_write_file, ConfigTransaction, ValidationTarget};

pub fn handle_secure(args: SecureArgs, global: &GlobalOpts, out: &mut OutputContext) -> Result<()> {
    if let Some(ref target) = args.wp_audit {
        let domain = Some(target.as_str()).filter(|d| !d.is_empty());
        let options = audit::AuditOptions {
            accept_changes: args.accept_changes,
            full: args.full,
            read_only: false,
        };
        return audit::handle_audit(domain, options, global, out);
    }
    if args.host_audit {
        return host::handle(args.accept_changes, global, out);
    }
    if let Some(ref folder) = args.scan_folder {
        return code_scan::handle_folder(folder, global, out);
    }
    if let Some(ref target) = args.collect_evidence {
        return evidence::handle(target, &args, global, out);
    }
    if let Some(ref target) = args.rotate_secrets {
        return rotate::handle(target, global, out);
    }
    if let Some(ref target) = args.harden {
        return raise::handle(target, args.waf.is_some(), global, out);
    }
    if args.vuln_check.is_some() {
        return handle_vuln_check(args.vuln_check.as_deref(), global, out);
    }
    if let Some(ref domain) = args.reset_2fa {
        return reset_two_factor(domain, args.user.as_deref(), global, out);
    }
    if args.log_forward.is_some() || args.log_access.is_some() {
        return handle_log_forward(&args, global, out);
    }
    if !global.dry_run {
        require_root()?;
    }

    let mut cfg = AwxConfig::load_default_path()?;
    let mut actions: Vec<String> = Vec::new();

    let old_tools_port = cfg.general.tools_port;
    let mut port_changed = false;
    if let Some(port) = args.port {
        if port != old_tools_port {
            port_changed = true;
            cfg.general.tools_port = port;
            if !global.dry_run {
                let old_htpasswd = backend_htpasswd_path(old_tools_port);
                let new_htpasswd = backend_htpasswd_path(port);
                if old_htpasswd.exists() && !new_htpasswd.exists() {
                    if let Some(parent) = new_htpasswd.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::rename(&old_htpasswd, &new_htpasswd)?;
                    let _ = fs::set_permissions(
                        &new_htpasswd,
                        std::os::unix::fs::PermissionsExt::from_mode(0o640),
                    );
                }
                cfg.save_to(Path::new(CONFIG_PATH))?;
            }
        }
        actions.push(format!("Configured backend tools port {port}"));
    }

    if let Some(ref auth) = args.auth {
        let htpasswd = backend_htpasswd_path(cfg.general.tools_port);
        let line = format_htpasswd_apr1(&auth[0], &auth[1]);
        if !global.dry_run {
            atomic_write_file(&htpasswd, format!("{line}\n").as_bytes(), 0o640)?;
            give_nginx_htpasswd_access()?;
        }
        actions.push(format!(
            "Updated backend tools HTTP Basic Auth ({})",
            htpasswd.display()
        ));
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
        update_backend_vhost(
            &cfg,
            if port_changed {
                Some(old_tools_port)
            } else {
                None
            },
            &cidrs,
            global.dry_run,
        )?;
        actions.push(format!(
            "Restricted backend port {} to {:?}",
            cfg.general.tools_port, cidrs
        ));
    } else if args.auth.is_some() || args.port.is_some() {
        let read_port = if port_changed {
            old_tools_port
        } else {
            cfg.general.tools_port
        };
        let preserved = fs::read_to_string(backend_vhost_available(read_port))
            .map(|t| parse_backend_allow_ips(&t))
            .unwrap_or_default();
        update_backend_vhost(
            &cfg,
            if port_changed {
                Some(old_tools_port)
            } else {
                None
            },
            &preserved,
            global.dry_run,
        )?;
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
                harden::apply_permissions(site)?;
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
            let pass = args.pass.as_deref().ok_or_else(|| {
                AwxError::InvalidArgs("--wp-admin requires --pass=<password>".into())
            })?;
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

fn handle_log_forward(
    args: &SecureArgs,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let mut cfg = AwxConfig::load_default_path()?;
    let file = |f: &Option<String>| f.clone().unwrap_or_default();
    let mut forward = match args.log_forward.as_deref() {
        Some("off") => crate::config::LogForwardConfig::default(),
        Some(target) => {
            let f = crate::config::LogForwardConfig {
                target: target.to_string(),
                ca_file: file(&args.log_ca),
                cert_file: file(&args.log_cert),
                key_file: file(&args.log_key),
                ..cfg.security.log_forward.clone()
            };
            log_forward::validate(&f)?;
            f
        }
        None => cfg.security.log_forward.clone(),
    };
    if let Some(ref access) = args.log_access {
        if forward.target.is_empty() {
            return Err(AwxError::InvalidArgs(
                "--log-access needs a log server; set one with --log-forward <host:port> --log-ca <file>"
                    .to_string(),
            ));
        }
        let sites = if matches!(access.trim(), "off" | crate::config::ALL_SITES) {
            Vec::new()
        } else {
            let sites = StateDb::open_default()?.list_sites()?;
            sites.into_iter().map(|s| s.domain).collect()
        };
        forward.access_logs = log_forward::parse_access(access, &sites)?;
        forward.access_queries = args.log_queries;
    }
    let action = if forward.target.is_empty() {
        "Logs stay on this server".to_string()
    } else {
        let access = match &forward.access_logs[..] {
            [] => "access logs stay on this server".to_string(),
            sites => format!(
                "with the access logs of {}, {} query strings",
                if sites[0] == crate::config::ALL_SITES {
                    "every site".to_string()
                } else {
                    sites.join(", ")
                },
                if forward.access_queries {
                    "including"
                } else {
                    "without"
                }
            ),
        };
        format!(
            "Security logs are sent to {} over TLS; {access}",
            forward.target
        )
    };
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!("configure rsyslog and Nginx: {action}"),
        }]);
        return Ok(());
    }
    require_root()?;
    if args.log_forward.is_some() {
        if forward.target.is_empty() {
            log_forward::disable()?;
        } else {
            log_forward::enable(&forward)?;
        }
    }
    cfg.security.log_forward = forward;
    log_forward::apply(&cfg)?;
    if global.json {
        out.print_json_ok(&serde_json::json!({ "actions": [action] }));
    } else {
        out.info(action);
    }
    Ok(())
}

fn handle_vuln_check(
    domain: Option<&str>,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: "check the versions of Awesome XP and Awesome Enterprise, and look up WordPress, plugins and themes on wpvulnerability.net (read-only)"
                .to_string(),
        }]);
        return Ok(());
    }
    require_root()?;
    let db = StateDb::open_default()?;
    let sites = match domain.filter(|d| !d.is_empty()) {
        Some(d) => vec![crate::wp::require_wordpress(&db, d)?],
        None => db
            .list_sites()?
            .into_iter()
            .filter(crate::wp::is_wordpress)
            .collect(),
    };
    let mut lookup = vulns::Lookup::default();
    let mut reports = Vec::new();
    for site in &sites {
        let own = first_party::check(site);
        let mut report = vulns::check_site(site, &mut lookup, chrono::Utc::now());
        report.vulnerable.splice(0..0, own.insecure);
        report.errors.splice(0..0, own.errors);
        reports.push(report);
    }
    let bad = reports
        .iter()
        .any(|r| !r.vulnerable.is_empty() || !r.errors.is_empty());
    if global.json {
        out.print_json_ok(&reports);
    } else {
        for r in &reports {
            out.info(format!("{}:", r.domain));
            for (title, items) in [
                ("Known vulnerabilities", &r.vulnerable),
                ("Abandoned", &r.abandoned),
                ("Inactive; delete what you don't need", &r.unused),
                ("Could not be checked", &r.errors),
            ] {
                if items.is_empty() {
                    continue;
                }
                out.info(format!("  {title}:"));
                for item in items {
                    out.info(format!("    {item}"));
                }
            }
            if r.vulnerable.is_empty() && r.errors.is_empty() {
                out.info("  No known vulnerabilities.");
            }
        }
    }
    if bad {
        std::process::exit(crate::error::AUDIT_PROBLEMS_EXIT_CODE);
    }
    Ok(())
}

/// Let a user who lost their second factor log in with only a password once more.
fn reset_two_factor(
    domain: &str,
    user: Option<&str>,
    global: &GlobalOpts,
    out: &mut OutputContext,
) -> Result<()> {
    let user = user.ok_or_else(|| {
        AwxError::InvalidArgs("--reset-2fa needs --user=<WordPress username>".to_string())
    })?;
    // WP-CLI would read it as an option
    if user.starts_with('-') {
        return Err(AwxError::InvalidArgs(format!("Invalid username '{user}'")));
    }
    if global.dry_run {
        out.print_dry_run(&[PlanStep::Run {
            command: format!("remove the two-factor settings of {user} on {domain}"),
        }]);
        return Ok(());
    }
    require_root()?;
    let site = crate::wp::require_wordpress(&StateDb::open_default()?, domain)?;
    let wp = crate::wp::SiteWp::prepare(&site)?;
    wp.run(&["user", "get", user, "--field=ID"])?;
    for key in [
        "_two_factor_enabled_providers",
        "_two_factor_provider",
        "_two_factor_totp_key",
        "_two_factor_totp_last_successful_login",
        "_two_factor_backup_codes",
        "_two_factor_nonce",
    ] {
        // Fails when the user doesn't have this one
        let _ = wp.run(&["user", "meta", "delete", user, key]);
    }
    let _ = wp.run(&["user", "session", "destroy", user, "--all"]);
    if global.json {
        out.print_json_ok(&serde_json::json!({ "domain": domain, "user": user, "reset": true }));
    } else {
        out.info(format!(
            "{user} can log in to {domain} with only a password now. Set up two-factor login again right away."
        ));
    }
    Ok(())
}

pub fn backend_htpasswd_path(port: u16) -> PathBuf {
    PathBuf::from(format!("/etc/awxops/htpasswd/{port}"))
}

pub fn backend_vhost_available(port: u16) -> PathBuf {
    PathBuf::from(format!("/etc/nginx/sites-available/{port}"))
}

pub fn backend_vhost_enabled(port: u16) -> PathBuf {
    PathBuf::from(format!("/etc/nginx/sites-enabled/{port}"))
}

pub fn backend_ssl_cert_path() -> PathBuf {
    PathBuf::from("/etc/awxops/ssl/backend/fullchain.pem")
}

pub fn backend_ssl_key_path() -> PathBuf {
    PathBuf::from("/etc/awxops/ssl/backend/key.pem")
}

pub fn ensure_backend_self_signed_cert(cert_path: &Path, key_path: &Path) -> Result<()> {
    if cert_path.is_file() && key_path.is_file() {
        return Ok(());
    }
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).map_err(|e| {
        AwxError::Runtime(format!("Failed generating backend TLS certificate: {e}"))
    })?;
    atomic_write_file(cert_path, cert.cert.pem().as_bytes(), 0o644)?;
    atomic_write_file(key_path, cert.key_pair.serialize_pem().as_bytes(), 0o600)?;
    Ok(())
}

pub fn parse_backend_allow_ips(vhost: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for line in vhost.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("allow ") {
            let cidr = rest.trim().trim_end_matches(';').trim();
            if !cidr.is_empty() && cidr != "all" {
                ips.push(cidr.to_string());
            }
        }
    }
    ips
}

fn update_backend_vhost(
    cfg: &AwxConfig,
    old_port: Option<u16>,
    allow_ips: &[String],
    dry_run: bool,
) -> Result<()> {
    let port = cfg.general.tools_port;
    let available = backend_vhost_available(port);
    let enabled = backend_vhost_enabled(port);
    let old_available = old_port.map(backend_vhost_available);
    let old_enabled = old_port.map(backend_vhost_enabled);

    let exists = available.exists() || old_available.as_ref().is_some_and(|p| p.exists());
    if !exists && !dry_run {
        return Ok(());
    }
    let cert_path = backend_ssl_cert_path();
    let key_path = backend_ssl_key_path();
    if !dry_run {
        ensure_backend_self_signed_cert(&cert_path, &key_path)?;
    }

    let htpasswd = backend_htpasswd_path(port);
    let auth_enabled = htpasswd.exists();
    let caps = detect_nginx_capabilities();
    let rendered = VhostBackendTemplate {
        tools_port: port,
        php_version: cfg.php.default_version.clone(),
        has_ssl: true,
        http2_modern: caps.http2_modern,
        ssl_cert_path: cert_path.display().to_string(),
        ssl_key_path: key_path.display().to_string(),
        allow_ips: allow_ips.to_vec(),
        auth_enabled,
        htpasswd_path: htpasswd.display().to_string(),
    }
    .render()?;

    if dry_run {
        return Ok(());
    }
    let mut tx = ConfigTransaction::default_new();
    tx.write_file(&available, rendered, 0o644);
    tx.symlink(&available, &enabled);
    if let Some(oe) = old_enabled {
        if oe != enabled {
            tx.remove_file(oe);
        }
    }
    if let Some(oa) = old_available {
        if oa != available {
            tx.remove_file(oa);
        }
    }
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
            .map(|c| {
                c.lines()
                    .any(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            })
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

    #[test]
    fn test_parse_backend_allow_ips_and_self_signed_cert() {
        let vhost = "\
server {
    listen 22222 ssl;
    allow 203.0.113.10/32;
    allow 198.51.100.0/24;
    deny all;
}
";
        assert_eq!(
            parse_backend_allow_ips(vhost),
            vec!["203.0.113.10/32".to_string(), "198.51.100.0/24".to_string()]
        );

        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("fullchain.pem");
        let key = dir.path().join("key.pem");
        ensure_backend_self_signed_cert(&cert, &key).unwrap();
        assert!(cert.is_file());
        assert!(key.is_file());
        assert!(fs::read_to_string(&cert)
            .unwrap()
            .contains("BEGIN CERTIFICATE"));
    }
}
