use clap::Args;

#[derive(Debug, Args)]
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

    /// Fix site permissions (webroot user:user 2750/0640, wp-config.php 0600, tmp/, WP_TEMP_DIR, and Nginx group access)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub fix_perms: Option<String>,
}
