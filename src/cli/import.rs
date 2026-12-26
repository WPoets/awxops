use std::path::PathBuf;

use clap::Args;

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Migrate sites from a WordOps server; run this on the new awxops server, with --ssh
    #[arg(long)]
    pub from_wordops: bool,

    /// The WordOps server to copy from, e.g. root@203.0.113.10. It is only read, never changed
    #[arg(long, value_name = "USER@HOST")]
    pub ssh: Option<String>,

    /// SSH port of the WordOps server
    #[arg(long, value_name = "PORT", requires = "ssh")]
    pub ssh_port: Option<u16>,

    /// SSH private key file for the WordOps server
    #[arg(long, value_name = "PATH", requires = "ssh")]
    pub ssh_key: Option<PathBuf>,

    /// Migrate only this site (repeatable; default: every site)
    #[arg(long = "site", value_name = "DOMAIN", requires = "ssh")]
    pub sites: Vec<String>,

    /// PHP version for sites whose own version is not installed here
    #[arg(long, value_name = "8.3|8.4|8.5", requires = "ssh")]
    pub php: Option<String>,

    /// Continue when the sites need more PHP workers than this server's RAM allows
    #[arg(long, requires = "ssh")]
    pub force: bool,

    /// Path of the WordOps SQLite database on the WordOps server
    #[arg(long, default_value = "/var/lib/wo/dbase.db")]
    pub db_path: String,
}
