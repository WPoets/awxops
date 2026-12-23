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
}
