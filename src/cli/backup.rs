use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub command: BackupSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum BackupSubcommand {
    /// Create a low-I/O DB dump + zstd site archive
    Create {
        domain: Option<String>,
        #[arg(long, default_value = "local")]
        dest: String,
    },
    /// List recorded backups
    List { domain: Option<String> },
    /// Restore a site backup
    Restore {
        domain: String,
        #[arg(long)]
        file: Option<String>,
    },
}
