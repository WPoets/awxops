use clap::Args;

#[derive(Debug, Clone, Args)]
pub struct TuneArgs {
    /// Target FastCGI cache TTLs: <200_ttl,inactive,301_404_ttl> (e.g. 1h,20m,10m)
    #[arg(long, value_name = "200_TTL,INACTIVE,OTHER_TTL")]
    pub cache_valid: Option<String>,

    /// FastCGI cache storage backend (disk|tmpfs)
    #[arg(long, value_name = "STORAGE")]
    pub cache_storage: Option<String>,

    /// Allocate larger InnoDB buffer pool (45% of RAM on >4GB)
    #[arg(long)]
    pub db_heavy: bool,

    /// Set innodb_flush_log_at_trx_commit = 1
    #[arg(long)]
    pub strict_acid: bool,

    /// Enable RDB/AOF persistence on Redis (>=2GB)
    #[arg(long)]
    pub redis_persist: bool,

    /// Disable PHP OPcache JIT
    #[arg(long)]
    pub no_jit: bool,

    /// Apply computed tuning changes (without --apply, prints recommendation summary)
    #[arg(long)]
    pub apply: bool,
}
