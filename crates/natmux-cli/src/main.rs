//! Entrypoint for the `natmux` CLI binary.

use std::io::Write;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use natmux_cli::cli::Cli;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    disable_stdio_handle_inheritance();
    init_tracing();
    let cli = Cli::parse();

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize async runtime: {err}");
            return ExitCode::from(1);
        }
    };

    let code = rt.block_on(natmux_cli::run(cli));
    // Avoid blocking process exit on an uncancelled blocking OS stdin read when the caller keeps
    // its write end of stdin open after the remote command has already finished.
    rt.shutdown_timeout(Duration::from_millis(50));
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    process_exit(code)
}

#[cfg(windows)]
fn disable_stdio_handle_inheritance() {
    use windows_sys::Win32::Foundation::{
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    // Prevent detached background children (`host start --background`, auto-spawned `daemon`)
    // from inheriting the caller's piped stdout/stderr handles and blocking `Command::output()`.
    unsafe {
        for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let handle = GetStdHandle(std_id);
            if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                let _ = SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

#[cfg(not(windows))]
fn disable_stdio_handle_inheritance() {}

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
