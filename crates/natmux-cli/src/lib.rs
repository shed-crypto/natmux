#![warn(missing_docs)]

//! Command-line interface and terminal client runtime for `natmux`.

pub mod cli;
pub mod error;
pub mod output;

use std::path::Path;

use natmux_net::ConfigPaths;

use crate::cli::{Cli, Commands};
use crate::error::CliError;
use crate::output::{OutputFormat, print_error};

/// Resolves [`ConfigPaths`] honoring an explicit `--config-dir` override over `NATMUX_CONFIG_DIR`.
pub fn resolve_paths(config_dir: Option<&Path>) -> Result<ConfigPaths, CliError> {
    match config_dir {
        Some(dir) => Ok(ConfigPaths::from_dir(dir)),
        None => Ok(ConfigPaths::resolve()?),
    }
}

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

async fn dispatch(cli: Cli, _format: OutputFormat) -> Result<i32, CliError> {
    let _paths = resolve_paths(cli.config_dir.as_deref())?;
    let name = match cli.command {
        Commands::Host(_) => "host",
        Commands::Daemon(_) => "daemon",
        Commands::Pair(_) => "pair",
        Commands::Peers(_) => "peers",
        Commands::Rename(_) => "rename",
        Commands::Forget(_) => "forget",
        Commands::Status(_) => "status",
        Commands::Shell(_) => "shell",
        Commands::Exec(_) => "exec",
    };
    Err(CliError::CommandUnavailable(name))
}
