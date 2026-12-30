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
    /// Tell browsers to always use HTTPS. On by default for new sites once they have a certificate
    #[arg(long, num_args = 0..=1, default_missing_value = "on", value_name = "on|off|subdomains")]
    pub hsts: Option<String>,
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

    #[command(flatten)]
    pub security: SecurityFlags,

    /// Set by clones, migrations and `secure --harden`: start from these settings instead of
    /// `[security]` or the site's own
    #[arg(skip)]
    pub base_security: Option<crate::security::policy::SiteSecurity>,

    /// Set by migrations: keep this database name and login instead of generating new ones
    #[arg(skip)]
    pub db_credentials: Option<DbCredentials>,
}

/// Per-site protections. New sites start from `[security]` in config.toml.
#[derive(Debug, Clone, Default, Args)]
#[command(next_help_heading = "Security options")]
pub struct SecurityFlags {
    /// Filter attacks in URLs and by scanner name: block them, only log them, or neither
    #[arg(long, value_name = "block|log|off")]
    pub waf: Option<String>,
    /// Filter rules that don't apply to this site (or `none`)
    #[arg(long, value_name = "RULE[,RULE...]")]
    pub waf_skip: Option<String>,
    /// URL paths, by their first characters, that the filter ignores (or `none`)
    #[arg(long, value_name = "PATH[,PATH...]")]
    pub waf_skip_path: Option<String>,
    /// PHP files that visitors open directly although WordPress doesn't expect it: block, only log, or allow
    #[arg(long, value_name = "block|log|off")]
    pub php_allowlist: Option<String>,
    /// Such PHP files that this site needs: files, or folders ending in / (or `none`)
    #[arg(long, value_name = "PATH[,PATH...]")]
    pub php_allow_path: Option<String>,
    /// Limit how fast one visitor can use the REST API, admin-ajax and comments
    #[arg(long, value_name = "on|off")]
    pub rate_limits: Option<String>,
    /// Only these addresses can open the login page and WP Admin (or `off`)
    #[arg(long, value_name = "CIDR[,CIDR...]|off")]
    pub login_ip: Option<String>,
    /// Hide usernames from visitors who are not logged in
    #[arg(long, value_name = "on|off")]
    pub hide_users: Option<String>,
    /// WordPress application passwords: for everyone, nobody, or only some roles
    #[arg(long, value_name = "on|off|ROLE[,ROLE...]")]
    pub app_passwords: Option<String>,
    /// Administrators and editors must set up two-factor login
    #[arg(long = "require-2fa", value_name = "on|off")]
    pub require_2fa: Option<String>,
    /// Alert when an administrator is added or their email or password changes
    #[arg(long, value_name = "on|off")]
    pub admin_alerts: Option<String>,
    /// Only logged-in users may send batches of requests to the REST API
    #[arg(long, value_name = "on|off")]
    pub lock_batch_api: Option<String>,
    /// Stop PHP from changing the site's code; update with `awxops update` instead of WP Admin
    #[arg(long, value_name = "on|off")]
    pub readonly_code: Option<String>,
    /// More directories below htdocs that PHP can write to with --readonly-code (or `none`)
    #[arg(long, value_name = "DIR[,DIR...]")]
    pub writable: Option<String>,
    /// Keep the site's PHP away from cloud metadata, private networks and local services
    #[arg(long, value_name = "on|off")]
    pub egress_filter: Option<String>,
    /// Give the site its own Redis instance, so other sites can't read its cache
    #[arg(long, value_name = "on|off")]
    pub redis_isolation: Option<String>,
    /// Content Security Policy: only report violations, enforce it, or send none
    #[arg(long, value_name = "report|enforce|off")]
    pub csp: Option<String>,
    /// The policy itself (or `default`)
    #[arg(long, value_name = "POLICY")]
    pub csp_policy: Option<String>,
    /// Refuse visitors who don't come through Cloudflare
    #[arg(long, value_name = "on|off")]
    pub cloudflare_only: Option<String>,
    /// Install updates every night, after a backup
    #[arg(long, value_name = "off|all|core,plugins,themes")]
    pub auto_update: Option<String>,
    /// Plugin or theme slugs that nightly updates leave alone (or `none`)
    #[arg(long, value_name = "SLUG[,SLUG...]")]
    pub auto_update_exclude: Option<String>,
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
