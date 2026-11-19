//! Entrypoint for the `natmux` CLI binary.

use std::process::ExitCode;

use clap::Parser;
use natmux_cli::cli::Cli;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    let code = natmux_cli::run(cli).await;
    process_exit(code)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("NATMUX_LOG")
        .or_else(|_| EnvFilter::try_from_default_env())
        .unwrap_or_else(|_| EnvFilter::new("warn"));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

#[cfg(windows)]
fn process_exit(code: i32) -> ExitCode {
    if let Ok(byte) = u8::try_from(code) {
        return ExitCode::from(byte);
    }
    std::process::exit(code);
}

#[cfg(not(windows))]
fn process_exit(code: i32) -> ExitCode {
    let byte = (code as u32 & 0xff) as u8;
    let normalized = if code != 0 && byte == 0 { 1 } else { byte };
    ExitCode::from(normalized)
}
