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

    /// Run WordPress security audit (file permissions, wp-config.php 0600, checksums)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub wp_audit: Option<String>,

    /// Fix webroot permissions (user:www-data 2750/0640, wp-config.php 0600, and setgid tmp/wp + WP_TEMP_DIR)
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub fix_perms: Option<String>,
}
