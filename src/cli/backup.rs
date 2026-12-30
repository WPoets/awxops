use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub command: BackupSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum BackupSubcommand {
    /// Back up a site, or everything: to a local archive, or off-site with --dest=b2
    Create {
        domain: Option<String>,
        /// local or b2
        #[arg(long, default_value = "local")]
        dest: String,
        /// With --dest=b2: keep this backup for at least 30 days
        #[arg(long)]
        protect: bool,
    },
    /// List backups
    List {
        domain: Option<String>,
        /// local or b2
        #[arg(long, default_value = "local")]
        dest: String,
    },
    /// Restore a site from a local archive, or from off-site with --dest=b2
    Restore(RestoreArgs),
    /// Print the settings that the Backblaze B2 bucket and key need
    B2Template,
    /// Set up encrypted off-site backups. Reads B2_ACCOUNT_ID and B2_ACCOUNT_KEY, or asks for them
    Init {
        /// B2 bucket, used by this server only
        #[arg(long)]
        bucket: String,
        /// New file for the recovery kit, without which lost backups can't be read
        #[arg(long)]
        kit_out: PathBuf,
    },
    /// Confirm that the recovery kit is stored somewhere else
    ConfirmKit,
    /// Show or change how often a site is backed up off-site, and for how long
    Policy(PolicyArgs),
    /// Do whatever is due (started by awxops-backup.timer)
    Run,
    /// Check the off-site backups and restore the newest ones in private
    Verify { domain: Option<String> },
    /// Show the state of the off-site backups
    Status,
    /// Delete expired backups again after a warning paused that
    Resume { domain: Option<String> },
    /// Keep an independent copy of another server's backups on this trusted machine
    Copy(CopyArgs),
    /// Confirm that another machine keeps an independent copy of these backups
    ConfirmCopy,
    /// Rebuild the sites of a lost server on this fresh one
    Recover {
        /// B2 bucket, or absolute path of a folder
        #[arg(long)]
        bucket: String,
        /// The bucket is an independent copy: only read it, and don't send new backups there
        #[arg(long)]
        from_copy: bool,
        /// Only this site
        #[arg(long)]
        site: Option<String>,
        /// Use backups from before this date, such as 2026-12-01: after a break-in, before its first sign
        #[arg(long)]
        before: Option<String>,
        /// Then change the database passwords, salts and administrator passwords of the sites
        #[arg(long)]
        rotate_secrets: bool,
    },
}

#[derive(Debug, Args)]
pub struct CopyArgs {
    #[command(subcommand)]
    pub command: CopySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CopySubcommand {
    /// Print the settings that the B2 buckets and keys need
    B2Template,
    /// Start copying a server's backups. Asks for the keys and the server's repository password,
    /// or reads B2_SOURCE_ACCOUNT_ID, B2_SOURCE_ACCOUNT_KEY, B2_ACCOUNT_ID, B2_ACCOUNT_KEY and
    /// AWXOPS_BACKUP_PASSWORD
    Init {
        /// The server's bucket
        #[arg(long)]
        from: String,
        /// Bucket for the copy, in another account, or absolute path of a folder on this machine
        #[arg(long)]
        to: String,
        /// 180d to 365d
        #[arg(long, default_value = "180d")]
        retention: String,
        /// New file for the recovery kit of the copy
        #[arg(long)]
        kit_out: PathBuf,
    },
    /// Copy what is new, once a day (started by awxops-copy.timer)
    Run {
        /// Only this copy
        #[arg(long)]
        name: Option<String>,
        /// Even if the last copy is less than a day old
        #[arg(long)]
        now: bool,
    },
    /// Show how recent the copies are
    Status,
    /// List the backups in the copy
    List {
        domain: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Put a copied backup in a folder
    Restore {
        domain: String,
        #[arg(long, value_name = "DIR")]
        target: PathBuf,
        /// From `backup copy list`; default: the newest full one
        #[arg(long, value_name = "RUN_ID")]
        snapshot: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Delete expired backups from the copy again after a warning paused that
    Resume {
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    pub domain: String,
    /// Local archive to restore; default: the newest
    #[arg(long, conflicts_with_all = ["snapshot", "before", "files", "db", "target", "force"])]
    pub file: Option<String>,
    /// local or b2
    #[arg(long, default_value = "local")]
    pub dest: String,
    /// Off-site backup to restore, from `backup list --dest=b2`; default: the newest good one
    #[arg(long, value_name = "RUN_ID")]
    pub snapshot: Option<String>,
    /// Off-site: the newest good backup from before this date, such as 2026-12-01
    #[arg(long, value_name = "DATE", conflicts_with = "snapshot")]
    pub before: Option<String>,
    /// Restore only the files
    #[arg(long, conflicts_with = "db")]
    pub files: bool,
    /// Restore only the database
    #[arg(long)]
    pub db: bool,
    /// Only put the backup in this folder; the site doesn't change
    #[arg(long, value_name = "DIR")]
    pub target: Option<PathBuf>,
    /// Restore even if the current state can't be saved first
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    pub domain: String,
    /// 2h, 4h, 6h, 12h, 1d, 7d, 15d or 30d
    #[arg(long)]
    pub every: Option<String>,
    /// 180d to 365d
    #[arg(long)]
    pub retention: Option<String>,
    /// Keep every backup until the retention ends, instead of thinning them out
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub keep_all: Option<bool>,
    /// Name of the variable in /etc/awxops/monitor.env with the URL to call after each good backup
    #[arg(long, value_name = "NAME")]
    pub heartbeat_url_env: Option<String>,
    /// Show the policy (also the default without other options)
    #[arg(long)]
    pub show: bool,
    /// Go back to the server's defaults
    #[arg(long)]
    pub reset: bool,
}
