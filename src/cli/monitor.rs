use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct MonitorArgs {
    #[command(subcommand)]
    pub command: MonitorSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum MonitorSubcommand {
    /// Current health summary, RAM breakdown, SSL countdowns, recent alerts
    Status,
    /// Live terminal resource dashboard
    Top,
    /// Run background telemetry & OOM watchdog daemon
    Daemon,
    /// Send a synthetic test alert to configured channels
    TestAlert,
    /// Audit all WordPress sites: permissions, core files, suspicious PHP (exits 7 if it finds problems)
    Audit,
}
