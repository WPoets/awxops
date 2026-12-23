use clap::{Args, Subcommand};

use crate::cli::tune::TuneArgs;

#[derive(Debug, Args)]
pub struct StackArgs {
    #[command(subcommand)]
    pub command: StackSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum StackSubcommand {
    /// Install LEMP + Redis core stack (or selected components)
    Install(StackComponentFlags),
    /// Remove selected stack components
    Remove(StackComponentFlags),
    /// Purge selected stack components and their configs
    Purge(StackComponentFlags),
    /// Upgrade installed stack packages
    Upgrade(StackComponentFlags),
    /// Show status of core stack services
    Status,
    /// Reset service configurations to clean defaults
    Reset(StackComponentFlags),
    /// Recompute and apply RAM/CPU tuning parameters
    Tune(TuneArgs),
}

#[derive(Debug, Clone, Default, Args)]
pub struct StackComponentFlags {
    #[arg(long)]
    pub nginx: bool,

    /// Upstream nginx.org or distro nginx (nginx_org|distro)
    #[arg(long, value_name = "REPO")]
    pub nginx_repo: Option<String>,

    #[arg(long)]
    pub php: bool,
    #[arg(long)]
    pub php83: bool,
    #[arg(long)]
    pub php84: bool,
    #[arg(long)]
    pub php85: bool,

    // EOL WordOps flags kept for explicit exit-2 diagnostic
    #[arg(long, hide = true)]
    pub php74: bool,
    #[arg(long, hide = true)]
    pub php80: bool,
    #[arg(long, hide = true)]
    pub php81: bool,
    #[arg(long, hide = true)]
    pub php82: bool,

    #[arg(long, alias = "mariadb")]
    pub mysql: bool,

    #[arg(long)]
    pub redis: bool,

    #[arg(long)]
    pub redis_persist: bool,

    #[arg(long)]
    pub wpcli: bool,

    #[arg(long)]
    pub composer: bool,

    #[arg(long)]
    pub ufw: bool,

    #[arg(long)]
    pub fail2ban: bool,

    #[arg(long)]
    pub monitor: bool,

    #[arg(long)]
    pub adminer: bool,

    #[arg(long)]
    pub phpmyadmin: bool,

    #[arg(long)]
    pub phpredisadmin: bool,

    #[arg(long)]
    pub all: bool,
}

impl StackComponentFlags {
    pub fn any_selected(&self) -> bool {
        self.nginx
            || self.php
            || self.php83
            || self.php84
            || self.php85
            || self.php74
            || self.php80
            || self.php81
            || self.php82
            || self.mysql
            || self.redis
            || self.wpcli
            || self.composer
            || self.ufw
            || self.fail2ban
            || self.monitor
            || self.adminer
            || self.phpmyadmin
            || self.phpredisadmin
            || self.all
    }

    pub fn check_eol_php(&self) -> crate::error::Result<()> {
        for (flag, ver) in [
            (self.php74, "7.4"),
            (self.php80, "8.0"),
            (self.php81, "8.1"),
            (self.php82, "8.2"),
        ] {
            if flag {
                return Err(crate::error::AwxError::InvalidArgs(format!(
                    "PHP {ver} is end-of-life and unsupported by awxops; use --php83, --php84, or --php85"
                )));
            }
        }
        Ok(())
    }
}
