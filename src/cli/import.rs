use clap::Args;

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Import existing WordOps sites from /var/lib/wo/dbase.db
    #[arg(long)]
    pub from_wordops: bool,

    /// Optional custom path to WordOps SQLite database
    #[arg(long, default_value = "/var/lib/wo/dbase.db")]
    pub db_path: String,
}
