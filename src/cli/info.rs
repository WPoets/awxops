use clap::Args;

#[derive(Debug, Args)]
pub struct InfoArgs {
    #[arg(long)]
    pub nginx: bool,
    #[arg(long)]
    pub php: bool,
    #[arg(long, alias = "mariadb")]
    pub mysql: bool,
    #[arg(long)]
    pub redis: bool,
    #[arg(long)]
    pub ram: bool,
    #[arg(long)]
    pub arch: bool,
}
