mod backup;
mod cli;
mod config;
mod db;
mod error;
mod monitor;
mod ops;
mod os;
mod security;
mod site;
mod stack;
mod templates;
mod util;
mod wp;

use std::process::ExitCode;

use tracing_subscriber::EnvFilter;

use cli::{normalize_argv, parse_cli, Cli, Commands};
use util::output::OutputContext;

fn main() -> ExitCode {
    let norm_args = normalize_argv(std::env::args());
    let parsed = match parse_cli(&norm_args) {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() { 2 } else { 0 };
            let _ = e.print();
            if code != 0 {
                util::auditlog::log_cli_action(&norm_args, code, Some(&e.to_string()));
            }
            return ExitCode::from(code as u8);
        }
    };

    let filter = if parsed.global.verbose {
        "debug"
    } else if parsed.global.quiet {
        "error"
    } else {
        "info"
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .try_init();

    let mut out = OutputContext {
        json: parsed.global.json,
        quiet: parsed.global.quiet,
        verbose: parsed.global.verbose,
        warnings: Vec::new(),
    };

    // It may change nothing but its archive, and the log is part of the evidence
    let collects_evidence =
        matches!(&parsed.command, Commands::Secure(a) if a.collect_evidence.is_some());
    let log = |code: i32, error: Option<&str>| {
        if !collects_evidence {
            util::auditlog::log_cli_action(&norm_args, code, error);
        }
    };
    let res = if changes_the_server(&parsed) {
        security::host::accept_changes_of(|| dispatch(parsed, &mut out))
    } else {
        dispatch(parsed, &mut out)
    };
    match res {
        Ok(()) => {
            log(0, None);
            ExitCode::SUCCESS
        }
        Err(e) => {
            if out.json {
                out.print_json_err(&e);
            } else {
                let msg = e.to_string();
                eprintln!("Error (code {}): {msg}", e.exit_code());
                if let Some(detail) = e.detail() {
                    if !detail.is_empty() && !msg.contains(detail) {
                        eprintln!("{detail}");
                    }
                }
            }
            let code = e.exit_code();
            log(code, Some(&e.to_string()));
            ExitCode::from(code as u8)
        }
    }
}

/// Commands that add or change users, services or the SSH configuration. The audit of the server
/// accepts what they did.
fn changes_the_server(cli: &Cli) -> bool {
    use cli::backup::{BackupSubcommand, CopySubcommand};
    use cli::site::SiteSubcommand;
    use cli::stack::StackSubcommand;
    if cli.global.dry_run {
        return false;
    }
    match &cli.command {
        Commands::Stack(a) => !matches!(a.command, StackSubcommand::Status),
        Commands::Site(a) => !matches!(
            a.command,
            SiteSubcommand::List
                | SiteSubcommand::Info(_)
                | SiteSubcommand::Show(_)
                | SiteSubcommand::Edit(_)
                | SiteSubcommand::Cd(_)
        ),
        Commands::Secure(a) => a.ssh || a.sshport.is_some() || a.harden.is_some(),
        Commands::Maintenance(a) => !a.daily,
        Commands::Backup(a) => match &a.command {
            BackupSubcommand::Init { .. }
            | BackupSubcommand::Restore(_)
            | BackupSubcommand::Recover { .. } => true,
            BackupSubcommand::Copy(c) => matches!(c.command, CopySubcommand::Init { .. }),
            _ => false,
        },
        Commands::Tune(_) | Commands::Db(_) | Commands::Sync | Commands::Import(_) => true,
        _ => false,
    }
}

fn dispatch(cli: Cli, out: &mut OutputContext) -> error::Result<()> {
    let g = &cli.global;
    match cli.command {
        Commands::Stack(args) => stack::handle_stack(args, g, out),
        Commands::Site(args) => site::handle_site(*args, g, out),
        Commands::Db(args) => stack::db_tools::handle_db(args, g, out),
        Commands::Tune(args) => stack::handle_tune(args, g, out),
        Commands::Ssl(args) => stack::acme::handle_ssl(args, g, out),
        Commands::Cron(args) => site::handle_cron(args, g, out),
        Commands::Clean(args) => site::handle_clean(args, g, out),
        Commands::Secure(args) => security::handle_secure(*args, g, out),
        Commands::Maintenance(args) => ops::handle_maintenance(args, g, out),
        Commands::Info(args) => ops::handle_info(args, g, out),
        Commands::Log(args) => ops::handle_log(args, g, out),
        Commands::Sync => site::handle_sync(g, out),
        Commands::Monitor(args) => monitor::handle_monitor(args, g, out),
        Commands::Backup(args) => ops::handle_backup(args, g, out),
        Commands::ShellInit => ops::handle_shell_init(g, out),
        Commands::Import(args) => site::handle_import(args, g, out),
        Commands::SelfUpdate(args) => ops::handle_self_update(args, g, out),
        Commands::Collection(args) => site::handle_collection(args, g, out),
        Commands::Wp(args) => wp::handle_wp(args, g, out),
        Commands::Update(args) => wp::handle_update(args, g, out),
    }
}
