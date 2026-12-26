use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct CronArgs {
    #[command(subcommand)]
    pub command: CronSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CronSubcommand {
    /// Run due WP-Cron events sequentially as each site's own Linux user
    Run { domain: Option<String> },
    /// Start WP-Cron on a migrated site, once its domain points at this server
    Resume { domain: String },
}
