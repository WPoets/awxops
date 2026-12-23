use clap::{Args, Subcommand};

#[derive(Debug, Args)]
pub struct DbArgs {
    #[command(subcommand)]
    pub command: DbSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum DbSubcommand {
    /// Analyze MariaDB metrics and apply hardware-scaled tuning
    Tune {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        strict_acid: bool,
    },
    /// Optimize WordPress tables, autoload options, and expired transients
    Optimize {
        domain: Option<String>,
        #[arg(long)]
        convert_innodb: bool,
        #[arg(long)]
        clean_transients: bool,
    },
    /// Summarize slowest recurring queries from MariaDB slow query log
    Slowlog {
        domain: Option<String>,
        #[arg(long, default_value_t = 50)]
        lines: usize,
    },
}
