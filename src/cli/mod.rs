pub mod backup;
pub mod clean;
pub mod collection;
pub mod cron;
pub mod db;
pub mod import;
pub mod info;
pub mod log;
pub mod maintenance;
pub mod monitor;
pub mod secure;
pub mod site;
pub mod ssl;
pub mod stack;
pub mod tune;
pub mod update;
pub mod wp;

use std::path::Path;

use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};

#[derive(Debug, Clone, Args)]
pub struct GlobalOpts {
    /// Output structured JSON response
    #[arg(long, global = true)]
    pub json: bool,

    /// Print execution plan and config diffs without mutating the system
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Skip confirmation prompts
    #[arg(short = 'y', long = "yes", alias = "non-interactive", global = true)]
    pub yes: bool,

    /// Override detected hardware RAM/CPU auto-scaling profile (auto|1gb|2gb|4gb|8gb|16gb)
    #[arg(long, global = true, default_value = "auto")]
    pub profile: String,

    /// Increase log verbosity
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,

    /// Suppress informational output
    #[arg(short = 'q', long, global = true)]
    pub quiet: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "awxops",
    version,
    about = "WordOps-compatible LEMP + WordPress provisioning and monitoring CLI tuned for 1 GB+ VPS"
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalOpts,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Server stack provisioning, removal, status, and tuning
    Stack(stack::StackArgs),

    /// Website lifecycle management
    Site(Box<site::SiteArgs>),

    /// MariaDB optimization and diagnostics
    Db(db::DbArgs),

    /// Recompute and apply RAM/cache tuning (alias for `stack tune`)
    Tune(tune::TuneArgs),

    /// Automated Let's Encrypt certificate renewal
    Ssl(ssl::SslArgs),

    /// System WP-Cron runner
    Cron(cron::CronArgs),

    /// Purge FastCGI, Redis, or OPcache
    Clean(clean::CleanArgs),

    /// Server, SSH, backend, and WordPress hardening
    Secure(secure::SecureArgs),

    /// Non-interactive system updates and repository sync
    Maintenance(maintenance::MaintenanceArgs),

    /// System, stack, architecture, and memory snapshot
    Info(info::InfoArgs),

    /// Inspect Nginx, PHP, MariaDB, and awxops logs
    Log(log::LogArgs),

    /// Synchronize SQLite state with Nginx vhosts and SSL certificates
    Sync,

    /// Lightweight telemetry daemon, live top, and security audit
    Monitor(monitor::MonitorArgs),

    /// Low-I/O local or S3 backups and restores
    Backup(backup::BackupArgs),

    /// Output shell wrapper function enabling `awxops site cd <domain>`
    ShellInit,

    /// Migrate sites from a WordOps server over SSH
    Import(import::ImportArgs),

    /// Update the awxops binary to the latest GitHub Release
    SelfUpdate(SelfUpdateArgs),

    /// Manage standardized WordPress plugin & theme collections
    Collection(collection::CollectionArgs),

    /// Run any WP-CLI command on a site as its own Linux user
    Wp(wp::WpArgs),

    /// Back up, then update WordPress plugins and themes (use `self-update` for awxops itself)
    Update(update::UpdateArgs),
}

#[derive(Debug, Clone, Args)]
pub struct SelfUpdateArgs {
    /// Check if a newer release is available without installing
    #[arg(long)]
    pub check: bool,

    /// Target release tag (e.g. v0.1.2) or latest
    #[arg(long, default_value = "latest")]
    pub version: String,

    /// Reinstall even if already on the target version
    #[arg(long)]
    pub force: bool,
}

/// Normalize WordOps single-dash multi-letter flags (e.g. `-le` -> `--le`, `-le=wildcard` -> `--le=wildcard`).
pub fn normalize_argv<I, S>(args: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    args.into_iter()
        .map(|s| {
            let arg: String = s.into();
            if arg == "-le" {
                "--le".to_string()
            } else if let Some(rest) = arg.strip_prefix("-le=") {
                format!("--le={rest}")
            } else if arg == "-wo-compat" {
                "--wo-compat".to_string()
            } else {
                arg
            }
        })
        .collect()
}

/// Returns true when argv[0] selects WordOps compatibility mode (`wo`).
pub fn is_wo_argv0(argv0: Option<&str>) -> bool {
    argv0
        .and_then(|s| Path::new(s).file_name())
        .and_then(|n| n.to_str())
        == Some("wo")
}

/// Build the clap Command, honoring `argv[0] == wo` for displayed name and usage.
pub fn cli_command(argv0: Option<&str>) -> clap::Command {
    let cmd = Cli::command();
    if is_wo_argv0(argv0) {
        cmd.name("wo").bin_name("wo")
    } else {
        cmd
    }
}

/// Parse normalized argv, reporting `wo` in help/usage when invoked as `wo`.
pub fn parse_cli(args: &[String]) -> std::result::Result<Cli, clap::Error> {
    let mut cmd = cli_command(args.first().map(String::as_str));
    let matches = cmd.try_get_matches_from_mut(args)?;
    Cli::from_arg_matches(&matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_wordops_le_normalization_and_parsing() {
        let raw = vec![
            "wo",
            "site",
            "create",
            "example.com",
            "--wpfc",
            "--php84",
            "-le",
            "--yes",
        ];
        let norm = normalize_argv(raw);
        let cli = parse_cli(&norm).unwrap();
        assert!(cli.global.yes);
        match cli.command {
            Commands::Site(s) => match s.command {
                site::SiteSubcommand::Create(c) => {
                    assert_eq!(c.domain, "example.com");
                    assert!(c.wpfc);
                    assert!(c.php84);
                    assert_eq!(c.letsencrypt, Some(Some(String::new())));
                }
                _ => panic!("expected create"),
            },
            _ => panic!("expected site"),
        }

        let err = parse_cli(&normalize_argv(["wo", "site", "create", "--help"])).unwrap_err();
        let help = err.to_string();
        assert!(help.contains("Usage: wo site create"), "got: {help}");
        assert!(!help.contains("Usage: awxops"), "got: {help}");

        let path_err =
            parse_cli(&normalize_argv(["/usr/local/bin/wo", "--help"])).unwrap_err();
        let path_help = path_err.to_string();
        assert!(path_help.contains("Usage: wo "), "got: {path_help}");
    }

    #[test]
    fn test_wildcard_flag_parsing() {
        let norm = normalize_argv([
            "awxops",
            "site",
            "create",
            "example.com",
            "--wpfc",
            "-le=wildcard",
            "--dns=dns_cf",
        ]);
        let cli = Cli::try_parse_from(norm).unwrap();
        match cli.command {
            Commands::Site(s) => match s.command {
                site::SiteSubcommand::Create(c) => {
                    assert_eq!(c.letsencrypt, Some(Some("wildcard".to_string())));
                    assert_eq!(c.dns.as_deref(), Some("dns_cf"));
                }
                _ => panic!("expected create"),
            },
            _ => panic!("expected site"),
        }
    }
}
