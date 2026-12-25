use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct CollectionArgs {
    #[command(subcommand)]
    pub command: CollectionSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CollectionSubcommand {
    /// List available plugin/theme collections (from /etc/awxops/collections & config.toml)
    List,

    /// Show details of a collection
    Show { name: String },

    /// Add or update a standardized collection from a TOML file/URL or inline flags
    Add(CollectionAddArgs),

    /// Remove a saved collection file from /etc/awxops/collections/
    Remove { name: String },

    /// Apply a collection of plugins and themes to an existing WordPress site (or --all-sites)
    Apply {
        name: String,
        domain: Option<String>,
        #[arg(long)]
        all_sites: bool,
        /// Also import the collection's `imports` XML files (skipped by default on existing sites)
        #[arg(long)]
        with_imports: bool,
        /// Administrator login that receives `admin_caps` (needed only if it cannot be inferred)
        #[arg(long, value_name = "LOGIN")]
        user: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct CollectionAddArgs {
    pub name: String,

    /// Import collection definition from a local TOML path or HTTPS URL
    #[arg(long, value_name = "PATH_OR_URL")]
    pub from: Option<String>,

    /// Comma-separated plugin slugs, .zip paths, or URLs to install and activate
    #[arg(long, value_delimiter = ',')]
    pub plugins: Vec<String>,

    /// Comma-separated plugin slugs, .zip paths, or URLs to install without activating
    #[arg(long, value_delimiter = ',')]
    pub inactive_plugins: Vec<String>,

    /// Comma-separated theme slugs, .zip paths, or URLs to install
    #[arg(long, value_delimiter = ',')]
    pub themes: Vec<String>,

    /// Theme slug to activate after installing
    #[arg(long)]
    pub activate_theme: Option<String>,

    /// Comma-separated WXR .xml HTTPS URLs or absolute paths to import, in order
    #[arg(long, value_delimiter = ',')]
    pub imports: Vec<String>,

    /// Comma-separated capabilities to grant to the site's admin user
    #[arg(long, value_delimiter = ',')]
    pub admin_caps: Vec<String>,

    /// Remove default hello/akismet plugins when applying
    #[arg(long)]
    pub remove_default_plugins: bool,

    /// Set this collection as [wordpress].default_collection in /etc/awxops/config.toml
    #[arg(long)]
    pub set_default: bool,

    /// Optional description for the collection
    #[arg(long)]
    pub description: Option<String>,
}
