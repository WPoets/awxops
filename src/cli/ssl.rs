use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct SslArgs {
    #[command(subcommand)]
    pub command: SslSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SslSubcommand {
    /// Renew certificates nearing expiration or inside CA ARI window
    Renew {
        domain: Option<String>,
        #[arg(long)]
        force: bool,
    },
}
