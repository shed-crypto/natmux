#![warn(missing_docs)]

//! Command-line interface and terminal client runtime for `natmux`.

pub mod cli;
pub mod commands;
pub mod context;
pub mod error;
pub mod output;

use crate::cli::{Cli, Commands};
use crate::context::Context;
use crate::error::CliError;
use crate::output::{OutputFormat, print_error};

/// Executes a parsed [`Cli`] command and returns the desired process exit code.
pub async fn run(cli: Cli) -> i32 {
    let format = OutputFormat::from_flag(cli.json);
    let is_stream_cmd = matches!(cli.command, Commands::Exec(_) | Commands::Shell(_));
    match dispatch(cli, format).await {
        Ok(code) => code,
        Err(err) => {
            print_error(&err, format);
            err.exit_code(is_stream_cmd)
        }
    }
}

async fn dispatch(cli: Cli, format: OutputFormat) -> Result<i32, CliError> {
    let ctx = Context::new(cli.config_dir, format)?;
    match cli.command {
        Commands::Host(args) => commands::host::run(&ctx, args).await,
        Commands::Daemon(args) => commands::daemon::run(&ctx, args).await,
        Commands::Pair(_) => Err(CliError::CommandUnavailable("pair")),
        Commands::Peers(_) => Err(CliError::CommandUnavailable("peers")),
        Commands::Rename(_) => Err(CliError::CommandUnavailable("rename")),
        Commands::Forget(_) => Err(CliError::CommandUnavailable("forget")),
        Commands::Status(_) => Err(CliError::CommandUnavailable("status")),
        Commands::Shell(_) => Err(CliError::CommandUnavailable("shell")),
        Commands::Exec(_) => Err(CliError::CommandUnavailable("exec")),
    }
}
