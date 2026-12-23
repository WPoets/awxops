use clap::Args;

#[derive(Debug, Args)]
pub struct MaintenanceArgs {
    /// Install security updates only (unattended-upgrade style)
    #[arg(long)]
    pub security_only: bool,

    /// Refresh upstream Nginx/PHP/MariaDB/Redis APT GPG keys and source lists
    #[arg(long)]
    pub sync_repos: bool,
}
