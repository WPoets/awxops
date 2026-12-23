use clap::Args;

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Purge Nginx FastCGI cache (default when no cache flag is specified)
    #[arg(long)]
    pub fastcgi: bool,

    /// Internal: process purge queue for a domain
    #[arg(long, value_name = "DOMAIN")]
    pub queue: Option<String>,

    /// Flush Redis object cache (all DBs or domain's DB)
    #[arg(long)]
    pub redis: bool,

    /// Reset PHP OPcache via graceful PHP-FPM reload
    #[arg(long)]
    pub opcache: bool,

    /// Purge FastCGI + Redis + OPcache
    #[arg(long)]
    pub all: bool,

    /// Optional target domain
    pub domain: Option<String>,
}
