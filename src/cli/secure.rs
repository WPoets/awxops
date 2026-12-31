use std::path::PathBuf;

use clap::{ArgGroup, Args};

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("audit").args(["wp_audit", "host_audit"])))]
pub struct SecureArgs {
    /// Set/update HTTP Basic Auth for backend tools vhost (port 22222)
    #[arg(long, num_args = 2, value_names = ["USER", "PASS"])]
    pub auth: Option<Vec<String>>,

    /// Change backend tools vhost port (default 22222)
    #[arg(long)]
    pub port: Option<u16>,

    /// Restrict backend tools (and optional SSH) to comma-separated CIDRs
    #[arg(long, value_name = "CIDR[,CIDR...]")]
    pub ip: Option<String>,

    /// Harden SSH daemon configuration (/etc/ssh/sshd_config.d/00-awxops.conf)
    #[arg(long)]
    pub ssh: bool,

    /// Change SSH port and update firewall atomically
    #[arg(long)]
    pub sshport: Option<u16>,

    /// Keep SSH password authentication enabled during --ssh hardening
    #[arg(long)]
    pub allowpassword: bool,

    /// Add or remove HTTP Basic Auth on wp-login.php & /wp-admin/
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub wp_admin: Option<String>,

    #[arg(long)]
    pub user: Option<String>,

    #[arg(long)]
    pub pass: Option<String>,

    #[arg(long)]
    pub off: bool,

    /// Audit one WordPress site, or all if no domain is given: permissions, core files, suspicious PHP (exits 7 if it finds problems)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub wp_audit: Option<String>,

    /// Compare the server's SSH keys, scheduled jobs, services and privileged users with the ones you accepted (exits 7 if it finds changes)
    #[arg(long, conflicts_with = "wp_audit")]
    pub host_audit: bool,

    /// With --wp-audit: accept the current wp-config.php, must-use plugins, drop-ins, administrators, other PHP files and suspicious code.
    /// With --host-audit: accept the current SSH keys, scheduled jobs, services and privileged users
    #[arg(long, requires = "audit")]
    pub accept_changes: bool,

    /// With --wp-audit: look for suspicious code in every PHP file, not only in those that changed since the last audit
    #[arg(long, requires = "wp_audit")]
    pub full: bool,

    /// Look for suspicious code in every PHP file of a folder, such as an unpacked backup (exits 7 if it finds any)
    #[arg(long, value_name = "FOLDER")]
    pub scan_folder: Option<PathBuf>,

    /// After a break-in: save processes, connections, changed files, logs and audit results of the server, and of one site or all, in one archive. Changes nothing else
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DOMAIN", requires = "output")]
    pub collect_evidence: Option<String>,

    /// With --collect-evidence: the new .tar.gz file, outside the folders of the sites
    #[arg(long, requires = "collect_evidence", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// With --collect-evidence: files and logs that changed since this day (default: 30 days ago)
    #[arg(long, requires = "collect_evidence", value_name = "DATE")]
    pub since: Option<String>,

    /// With --collect-evidence: files and logs up to and including this day (default: today)
    #[arg(long, requires = "collect_evidence", value_name = "DATE")]
    pub until: Option<String>,

    /// With --collect-evidence: leave out the oldest logs beyond this size before compression, such as 500M
    #[arg(
        long,
        requires = "collect_evidence",
        value_name = "SIZE",
        default_value = "2G"
    )]
    pub max_size: String,

    /// Give one older or imported WordPress site, or all, the protections that new sites start with
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DOMAIN")]
    pub harden: Option<String>,

    /// With --harden: only log what the request filter and the PHP allowlist would block
    #[arg(long, requires = "harden", value_name = "log", value_parser = ["log"])]
    pub waf: Option<String>,

    /// After a break-in: new database password, salts and administrator passwords for one WordPress site, or all
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "DOMAIN")]
    pub rotate_secrets: Option<String>,

    /// Look for known vulnerabilities, abandoned and unused plugins and themes on one site or all (exits 7 if any are vulnerable)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub vuln_check: Option<String>,

    /// Remove a WordPress user's two-factor settings after they lost their device (with --user)
    #[arg(long = "reset-2fa", value_name = "DOMAIN")]
    pub reset_2fa: Option<String>,

    /// Send the security logs and the awxops command log to another server's syslog over TLS; `off` stops it
    #[arg(long, value_name = "HOST:PORT")]
    pub log_forward: Option<String>,

    /// With --log-forward: PEM file of the authority that signed the log server's certificate
    #[arg(long, requires = "log_forward", value_name = "FILE")]
    pub log_ca: Option<String>,

    /// With --log-forward: this server's own certificate, if the log server asks for one
    #[arg(long, requires = "log_key", value_name = "FILE")]
    pub log_cert: Option<String>,

    /// Private key of --log-cert
    #[arg(long, requires = "log_cert", value_name = "FILE")]
    pub log_key: Option<String>,

    /// Also send the access logs of `all` sites, or of a list of domains; `off` keeps them here (the default)
    #[arg(long, value_name = "all|off|DOMAIN[,DOMAIN...]")]
    pub log_access: Option<String>,

    /// With --log-access: send complete URLs. Query strings can contain password reset keys and tokens
    #[arg(long, requires = "log_access")]
    pub log_queries: bool,

    /// Fix site permissions (webroot user:user 2750/0640, wp-config.php 0600, tmp/, WP_TEMP_DIR, and Nginx group access)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub fix_perms: Option<String>,
}
