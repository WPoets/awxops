use clap::Args;

/// Without `--plugins`, `--themes` or `--core`, plugins and themes are updated.
#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// WordPress site to update
    #[arg(required_unless_present = "all_sites", conflicts_with = "all_sites")]
    pub domain: Option<String>,

    /// Update every WordPress site on this server
    #[arg(long)]
    pub all_sites: bool,

    /// List available updates without changing anything
    #[arg(long)]
    pub check: bool,

    /// Update plugins
    #[arg(long)]
    pub plugins: bool,

    /// Update themes
    #[arg(long)]
    pub themes: bool,

    /// Update WordPress core (only when requested)
    #[arg(long)]
    pub core: bool,

    /// Plugin or theme slugs to leave alone
    #[arg(long, value_delimiter = ',', value_name = "SLUG[,SLUG...]")]
    pub exclude: Vec<String>,

    /// Skip the backup taken before each site is updated
    #[arg(long)]
    pub no_backup: bool,

    /// Pre-update backups to keep per site; older ones made by this command are deleted
    #[arg(long, default_value_t = 3, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
    pub keep_backups: u32,
}
