//! `natmux exec` non-interactive remote command execution handler.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};

use bytes::Bytes;
use natmux_client::{ClientIpcRecv, ClientIpcSend};
use natmux_host::decode_output_with_codepage;
use natmux_net::parse_duration;
use natmux_proto::StreamType;
use natmux_proto::constants::MAX_CONTROL_FRAME;
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use prost::Message;
use serde::Serialize;

use crate::cli::ExecArgs;
use crate::context::Context;
use crate::error::CliError;
use crate::output::{OutputFormat, print_json};

const STDIN_CHUNK_BYTES: usize = MAX_CONTROL_FRAME / 2;

/// Structured `--json` output for `natmux exec` (Section 7.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecJsonReport {
    /// Remote process exit code.
    pub exit_code: i32,
    /// Captured standard output decoded as UTF-8 (with host OEM codepage fallback).
    pub stdout: String,
    /// Captured standard error decoded as UTF-8 (with host OEM codepage fallback).
    pub stderr: String,
    /// Execution duration on the host in milliseconds.
    pub duration_ms: u64,
    /// Whether the remote command exceeded its timeout and was killed.
    pub timed_out: bool,
    /// Whether output exceeded `max_output_bytes` and was truncated.
    pub truncated: bool,
}

/// Executes a remote command over a multiplexed `Exec` stream and returns its exit code.
pub async fn run(ctx: &Context, args: ExecArgs) -> Result<i32, CliError> {
    let open = build_exec_open(&args)?;
    let open_payload = open.encode_to_vec();

    let client = ctx.daemon().await?;
    let (opened, ipc_stream) = client
        .open_stream(&args.host, StreamType::Exec, open_payload)
        .await?;
    let oem_codepage = opened.welcome.as_ref().map_or(0, |w| w.oem_codepage);
    let stream_stdin = open.stream_stdin;

    let (ipc_tx, ipc_rx) = ipc_stream.into_split();
    let stdin_task = if stream_stdin {
        Some(tokio::spawn(forward_local_stdin(ipc_tx)))
    } else {
        drop(ipc_tx);
        None
    };

    let result = collect_or_stream_output(ipc_rx, ctx.format, oem_codepage).await;
    if let Some(handle) = stdin_task {
        handle.abort();
    }
    result
}

/// Validates CLI arguments and constructs an [`ExecOpen`] wire request.
pub fn build_exec_open(args: &ExecArgs) -> Result<ExecOpen, CliError> {
    let shell: ExecShell = args.shell.into();
    let (command, argv) = if shell == ExecShell::None {
        let Some(first) = args.command.first() else {
            return Err(CliError::InvalidArgument(
                "executable argv must not be empty when --shell none is used".to_owned(),
            ));
        };
        if first.trim().is_empty() {
            return Err(CliError::InvalidArgument(
                "executable name must not be empty".to_owned(),
            ));
        }
        (None, args.command.clone())
    } else {
        let joined = args.command.join(" ");
        if joined.trim().is_empty() {
            return Err(CliError::InvalidArgument(
                "command string must not be empty".to_owned(),
            ));
        }
        (Some(joined), Vec::new())
    };

    let timeout_ms = match args.timeout.as_deref() {
        Some(raw) => {
            let dur = parse_duration(raw)?;
            let ms = u64::try_from(dur.as_millis()).unwrap_or(u64::MAX);
            if ms == 0 {
                return Err(CliError::InvalidArgument(
                    "exec timeout must be greater than 0ms".to_owned(),
                ));
            }
            Some(ms)
        }
        None => None,
    };

    let stream_stdin = !std::io::stdin().is_terminal();

    Ok(ExecOpen {
        command,
        argv,
        shell: shell as i32,
        cwd: args.cwd.clone(),
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms,
        max_output_bytes: None,
        stream_stdin,
    })
}

async fn forward_local_stdin(mut ipc_tx: ClientIpcSend) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    // Read stdin on a dedicated OS thread rather than `tokio::io::stdin()` so a still-open pipe
    // never blocks `tokio::runtime::Runtime` teardown once the remote command has exited.
    let _ = std::thread::Builder::new()
        .name("natmux-exec-stdin".to_owned())
        .spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; STDIN_CHUNK_BYTES];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) => {
                        let _ = tx.blocking_send(Vec::new());
                        break;
                    }
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

    while let Some(chunk) = rx.recv().await {
        if chunk.is_empty() {
            if let Ok(eof) = ExecFrame::StdinEof.encode_to_bytes() {
                let _ = ipc_tx.send_encoded(&eof).await;
            }
            break;
        }
        let Ok(frame) = ExecFrame::Stdin(Bytes::from(chunk)).encode_to_bytes() else {
            break;
        };
        if ipc_tx.send_encoded(&frame).await.is_err() {
            break;
        }
    }
}

async fn collect_or_stream_output(
    mut ipc_rx: ClientIpcRecv,
    format: OutputFormat,
    oem_codepage: u32,
) -> Result<i32, CliError> {
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut final_exit: Option<ExecExit> = None;

    while let Some(raw) = ipc_rx.recv_raw().await? {
        match ExecFrame::from_raw(raw)? {
            ExecFrame::Stdout(chunk) => match format {
                OutputFormat::Text => {
                    let mut out = std::io::stdout().lock();
                    out.write_all(&chunk)
                        .map_err(|e| CliError::io("write exec stdout", e))?;
                    out.flush()
                        .map_err(|e| CliError::io("flush exec stdout", e))?;
                }
                OutputFormat::Json => stdout_buf.extend_from_slice(&chunk),
            },
            ExecFrame::Stderr(chunk) => match format {
                OutputFormat::Text => {
                    let mut err = std::io::stderr().lock();
                    err.write_all(&chunk)
                        .map_err(|e| CliError::io("write exec stderr", e))?;
                    err.flush()
                        .map_err(|e| CliError::io("flush exec stderr", e))?;
                }
                OutputFormat::Json => stderr_buf.extend_from_slice(&chunk),
            },
            ExecFrame::Exit(exit) => {
                final_exit = Some(exit);
                break;
            }
            ExecFrame::Rejected(rej) => {
                return Err(CliError::TransportAuth(format!(
                    "remote rejected exec ({}): {}",
                    rej.code, rej.message
                )));
            }
            other => {
                return Err(CliError::TransportAuth(format!(
                    "unexpected frame on exec stream: {other:?}"
                )));
            }
        }
    }

    let Some(exit) = final_exit else {
        return Err(CliError::TransportAuth(
            "remote exec stream closed before sending Exit frame".to_owned(),
        ));
    };

    if format == OutputFormat::Json {
        let report = ExecJsonReport {
            exit_code: exit.code,
            stdout: decode_output_with_codepage(&stdout_buf, oem_codepage),
            stderr: decode_output_with_codepage(&stderr_buf, oem_codepage),
            duration_ms: exit.duration_ms,
            timed_out: exit.timed_out,
            truncated: exit.truncated,
        };
        print_json(&report)?;
    }

    Ok(exit.code)
}
