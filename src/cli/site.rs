use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct SiteArgs {
    #[command(subcommand)]
    pub command: SiteSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SiteSubcommand {
    /// Create a new site
    Create(SiteMutateFlags),
    /// Update an existing site's stack, PHP, cache, or SSL flags
    Update(SiteMutateFlags),
    /// Delete a site
    Delete(SiteDeleteFlags),
    /// List all managed sites
    List,
    /// Show detailed site metadata
    Info(SiteTargetArgs),
    /// Display Nginx vhost config for a site
    Show(SiteTargetArgs),
    /// Open site Nginx vhost in $EDITOR and validate on save
    Edit(SiteTargetArgs),
    /// Enable site Nginx vhost
    Enable(SiteTargetArgs),
    /// Disable site Nginx vhost
    Disable(SiteTargetArgs),
    /// Print cd command / path for `awxops shell-init`
    Cd(SiteTargetArgs),
    /// Clone an existing WordPress site to a new domain
    Clone(SiteCloneArgs),
}

#[derive(Debug, Args)]
pub struct SiteTargetArgs {
    pub domain: String,
}

#[derive(Debug, Args)]
pub struct SiteDeleteFlags {
    pub domain: String,
    #[arg(long)]
    pub no_prompt: bool,
    #[arg(long)]
    pub files: bool,
    #[arg(long)]
    pub db: bool,
    /// Proceed with rebalancing remaining PHP pools even if the worker budget is exceeded
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct SiteCloneArgs {
    pub source_domain: String,
    pub target_domain: String,
    #[arg(long)]
    pub staging: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub struct SiteMutateFlags {
    pub domain: String,

    // Site types (mutually exclusive)
    #[arg(long)]
    pub html: bool,
    #[arg(long)]
    pub mysql: bool,
    #[arg(long)]
    pub wp: bool,
    #[arg(long)]
    pub wpfc: bool,
    #[arg(long)]
    pub wpredis: bool,
    /// WordPress with WP-Rocket compatible Nginx rules
    #[arg(long)]
    pub wprocket: bool,
    /// WordPress with Cache Enabler (plugin-specific Nginx rules planned for a future release)
    #[arg(long)]
    pub wpce: bool,
    /// WordPress with WP Super Cache (plugin-specific Nginx rules planned for a future release)
    #[arg(long)]
    pub wpsc: bool,
    #[arg(long)]
    pub wpsubdir: bool,
    #[arg(long)]
    pub wpsubdomain: bool,
    #[arg(long, value_name = "HOST:PORT")]
    pub proxy: Option<String>,
    #[arg(long, value_name = "TARGET_DOMAIN")]
    pub alias: Option<String>,

    // PHP site type (`--php`) OR PHP version (`--php=8.4`)
    #[arg(long = "php", num_args = 0..=1, default_missing_value = "", value_name = "VER")]
    pub php: Option<String>,
    #[arg(long)]
    pub php83: bool,
    #[arg(long)]
    pub php84: bool,
    #[arg(long)]
    pub php85: bool,
    #[arg(long, hide = true)]
    pub php74: bool,
    #[arg(long, hide = true)]
    pub php80: bool,
    #[arg(long, hide = true)]
    pub php81: bool,
    #[arg(long, hide = true)]
    pub php82: bool,

    #[arg(long, value_name = "isolated|shared")]
    pub pool: Option<String>,
    #[arg(long, value_name = "ondemand|dynamic")]
    pub pm: Option<String>,
    #[arg(long)]
    pub woo: bool,
    /// WordOps compat flag (no-op: all WP sites get Redis object cache)
    #[arg(long)]
    pub redis: bool,

    #[arg(long, value_name = "on|off")]
    pub cache: Option<String>,
    #[arg(long, value_name = "200_TTL,OTHER_TTL")]
    pub cache_valid: Option<String>,
    #[arg(long, value_name = "disk|tmpfs")]
    pub cache_storage: Option<String>,

    // SSL & security
    #[arg(long = "le", alias = "letsencrypt", num_args = 0..=1, default_missing_value = "")]
    pub letsencrypt: Option<Option<String>>,
    #[arg(long, value_name = "PROVIDER")]
    pub dns: Option<String>,
    #[arg(long)]
    pub hsts: bool,
    #[arg(long, value_name = "on|off")]
    pub xmlrpc: Option<String>,
    #[arg(long)]
    pub force: bool,

    // WordPress provisioning
    #[arg(long)]
    pub user: Option<String>,
    #[arg(long)]
    pub pass: Option<String>,
    #[arg(long)]
    pub email: Option<String>,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub prefix: Option<String>,
    #[arg(long)]
    pub vhostonly: bool,
    #[arg(long)]
    pub wo_compat: bool,

    /// WordPress plugin/theme collection name, TOML path, or URL (overrides config.toml default)
    #[arg(long, value_name = "NAME|PATH|URL")]
    pub collection: Option<String>,

    /// Skip applying [wordpress].default_collection on site create
    #[arg(long)]
    pub no_collection: bool,

    /// On `site update --collection`, also run the collection's XML `imports` (always run on create)
    #[arg(long)]
    pub with_imports: bool,

    /// Set by migrations: keep this database name and login instead of generating new ones
    #[arg(skip)]
    pub db_credentials: Option<DbCredentials>,
}

#[derive(Clone)]
pub struct DbCredentials {
    pub name: String,
    pub user: String,
    pub pass: String,
}

impl std::fmt::Debug for DbCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DbCredentials({}, {}, ***)", self.name, self.user)
    }
}
