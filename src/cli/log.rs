use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct LogArgs {
    #[command(subcommand)]
    pub command: LogSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum LogSubcommand {
    /// Show or tail service or site logs
    Show(LogShowArgs),
}

#[derive(Debug, Args)]
pub struct LogShowArgs {
    pub domain: Option<String>,
    #[arg(long)]
    pub nginx: bool,
    #[arg(long)]
    pub php: bool,
    #[arg(long, alias = "mariadb")]
    pub mysql: bool,
    #[arg(long)]
    pub error: bool,
    #[arg(long)]
    pub access: bool,
    #[arg(long, default_value_t = 100)]
    pub lines: usize,
    #[arg(long, short = 'f')]
    pub follow: bool,
}
