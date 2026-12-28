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
        Commands::Account(args) => commands::account::run(&ctx, args).await,
        Commands::Host(args) => commands::host::run(&ctx, args).await,
        Commands::Daemon(args) => commands::daemon::run(&ctx, args).await,
        Commands::Pair(args) => commands::peers::pair(&ctx, args).await,
        Commands::Peers(args) => commands::peers::peers(&ctx, args).await,
        Commands::Rename(args) => commands::peers::rename(&ctx, args).await,
        Commands::Forget(args) => commands::peers::forget(&ctx, args).await,
        Commands::Status(args) => commands::peers::status(&ctx, args).await,
        Commands::Shell(args) => commands::shell::run(&ctx, args).await,
        Commands::Exec(args) => commands::exec::run(&ctx, args).await,
        Commands::Sessions(args) => commands::sessions::run(&ctx, args).await,
        Commands::Cp(args) => commands::fs::cp(&ctx, args).await,
        Commands::Ls(args) => commands::fs::ls(&ctx, args).await,
        Commands::Mcp(args) => commands::mcp::run(&ctx, args).await,
        Commands::Upgrade(args) => commands::peers::upgrade(&ctx, args).await,
        Commands::Support(args) => commands::support::run(&ctx, args).await,
        Commands::Rendezvous(args) => commands::support::run_rendezvous(&ctx, args).await,
    }
}
