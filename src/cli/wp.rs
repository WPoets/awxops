use clap::Args;

#[derive(Debug, Args)]
pub struct WpArgs {
    /// WordPress site to run the command on
    pub domain: String,

    /// WP-CLI command and flags, e.g. `plugin update --all`
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "WP_CLI_ARGS"
    )]
    pub args: Vec<String>,
}
