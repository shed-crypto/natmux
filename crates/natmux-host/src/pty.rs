//! Interactive PTY subsystem backed by `portable-pty` with process-tree cleanup and backpressure.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use bytes::Bytes;
use natmux_net::{FramedRecvStream, FramedSendStream, ShellProfileConfig, ShellsConfig};
use natmux_proto::ErrorCode;
use natmux_proto::constants::MAX_PTY_FRAME;
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::pty::{PtyExit, PtyFrame, PtyOpen};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};

use crate::error::HostError;
use crate::process_tree::ProcessTreeGuard;

const DEFAULT_TERM: &str = "xterm-256color";
const PTY_READ_CHUNK_BYTES: usize = MAX_PTY_FRAME / 2;
const PTY_OUT_CHANNEL_CAPACITY: usize = 16;
const PTY_IN_CHANNEL_CAPACITY: usize = 32;
const CONPTY_PRE_DROP_DRAIN: Duration = Duration::from_millis(30);
const CONPTY_POST_DROP_DRAIN: Duration = Duration::from_millis(500);

/// Interactive terminal subsystem resolving named shell profiles from `HostConfig.shells`.
#[derive(Debug, Clone)]
pub struct PtySubsystem {
    shells: Arc<ShellsConfig>,
}

impl PtySubsystem {
    /// Creates a [`PtySubsystem`] serving the configured shell profiles.
    #[must_use]
    pub fn new(shells: ShellsConfig) -> Self {
        Self {
            shells: Arc::new(shells),
        }
    }

    /// Resolves `requested` against configured shell profile names (never arbitrary paths).
    pub fn resolve_profile<'a>(
        &'a self,
        requested: &str,
    ) -> Result<(&'a str, &'a ShellProfileConfig), (ErrorCode, String)> {
        let trimmed = requested.trim();
        let name = if trimmed.is_empty() {
            self.shells.default_shell.as_deref().ok_or_else(|| {
                (
                    ErrorCode::NotFound,
                    "no default shell profile configured on host".to_owned(),
                )
            })?
        } else {
            trimmed
        };

        let (profile_key, profile) = self.shells.profiles.get_key_value(name).ok_or_else(|| {
            (
                ErrorCode::NotFound,
                format!("unknown shell profile `{name}`"),
            )
        })?;
        Ok((profile_key.as_str(), profile))
    }

    /// Accepts or rejects a `Pty` stream and bridges `PtyFrame`s until exit, close, or shutdown.
    pub async fn handle_stream(
        &self,
        stream_id: u64,
        open: PtyOpen,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let (profile_name, profile) = match self.resolve_profile(&open.shell) {
            Ok(found) => found,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let spawned = match spawn_pty_process(profile, &open) {
            Ok(s) => s,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let accepted = PtyFrame::Accepted(OpenAccepted {
            stream_id,
            detail: profile_name.to_owned(),
        })
        .encode_to_bytes()?;
        send.send_encoded(&accepted).await?;

        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(PTY_OUT_CHANNEL_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(PTY_IN_CHANNEL_CAPACITY);

        let reader_handle = spawn_reader_thread(spawned.reader, out_tx);
        let writer_handle = spawn_writer_thread(spawned.writer, in_rx);
        let mut exit_rx = spawn_exit_waiter(spawned.child);

        let mut master = Some(spawned.master);
        let mut tree_guard = spawned.tree_guard;
        let mut in_tx = Some(in_tx);

        let result = loop {
            tokio::select! {
                biased;

                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        debug!(stream_id, "PTY terminating due to host shutdown/revocation");
                        tree_guard.kill_all();
                        drop(in_tx.take());
                        drop(master.take());
                        break Ok(());
                    }
                }

                exit_res = &mut exit_rx => {
                    let exit_code = match exit_res {
                        Ok(Ok(code)) => code,
                        Ok(Err(err)) => {
                            warn!(stream_id, error = %err, "PTY child wait failed");
                            -1
                        }
                        Err(_) => -1,
                    };

                    drop(in_tx.take());
                    drain_pty_output(&mut out_rx, &mut send, CONPTY_PRE_DROP_DRAIN).await?;
                    // Dropping MasterPty closes ConPTY on Windows, flushing remaining output and
                    // unblocking the reader thread with EOF.
                    drop(master.take());
                    drain_pty_output(&mut out_rx, &mut send, CONPTY_POST_DROP_DRAIN).await?;
                    tree_guard.kill_all();

                    let exit_bytes = PtyFrame::Exit(PtyExit { code: exit_code }).encode_to_bytes()?;
                    send.send_encoded(&exit_bytes).await?;
                    let _ = send.finish();
                    break Ok(());
                }

                maybe_chunk = out_rx.recv() => {
                    match maybe_chunk {
                        Some(chunk) => {
                            if let Err(err) = send_pty_data(&mut send, chunk).await {
                                tree_guard.kill_all();
                                drop(in_tx.take());
                                drop(master.take());
                                break Err(err);
                            }
                        }
                        None => {
                            // Reader reached EOF before exit waiter resolved; wait briefly for exit code.
                            let code = tokio::time::timeout(Duration::from_secs(2), &mut exit_rx)
                                .await
                                .ok()
                                .and_then(Result::ok)
                                .and_then(Result::ok)
                                .unwrap_or(-1);
                            drop(in_tx.take());
                            drop(master.take());
                            tree_guard.kill_all();
                            let exit_bytes = PtyFrame::Exit(PtyExit { code }).encode_to_bytes()?;
                            send.send_encoded(&exit_bytes).await?;
                            let _ = send.finish();
                            break Ok(());
                        }
                    }
                }

                inbound = recv.recv_raw() => {
                    match inbound {
                        Ok(Some(raw)) => {
                            match PtyFrame::from_raw(raw)? {
                                PtyFrame::Data(bytes) => {
                                    if let Some(tx) = &in_tx
                                        && tx.send(bytes).await.is_err()
                                    {
                                        break Ok(());
                                    }
                                }
                                PtyFrame::Resize(resize) => {
                                    if let Some(m) = &master
                                        && let Ok(size) = validate_pty_size(resize.cols, resize.rows)
                                        && let Err(err) = m.resize(size)
                                    {
                                        warn!(stream_id, error = %err, "PTY resize failed");
                                    }
                                }
                                PtyFrame::Close => {
                                    debug!(stream_id, "PTY closed by client");
                                    drop(in_tx.take());
                                    drop(master.take());
                                    tree_guard.kill_all();
                                    let _ = send.finish();
                                    break Ok(());
                                }
                                other => {
                                    warn!(stream_id, frame = ?other, "unexpected frame on active PTY stream");
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            debug!(stream_id, "PTY inbound stream ended; killing process tree");
                            drop(in_tx.take());
                            drop(master.take());
                            tree_guard.kill_all();
                            break Ok(());
                        }
                    }
                }
            }
        };

        drop(in_tx);
        drop(master);
        drop(tree_guard);
        drop(tokio::task::spawn_blocking(move || {
            let _ = reader_handle.join();
            let _ = writer_handle.join();
        }));

        result
    }
}

/// Sends a [`PtyFrame::Rejected`] frame and finishes the send half.
pub async fn send_pty_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let bytes = PtyFrame::Rejected(OpenRejected::new(code, message)).encode_to_bytes()?;
    send.send_encoded(&bytes).await?;
    let _ = send.finish();
    Ok(())
}

struct SpawnedPty {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    tree_guard: ProcessTreeGuard,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
}

fn spawn_pty_process(
    profile: &ShellProfileConfig,
    open: &PtyOpen,
) -> Result<SpawnedPty, (ErrorCode, String)> {
    let size = validate_pty_size(open.cols, open.rows)?;

    if let Some(cwd) = &open.cwd
        && !Path::new(cwd).is_dir()
    {
        return Err((
            ErrorCode::NotFound,
            format!("working directory `{cwd}` does not exist"),
        ));
    }

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(size)
        .map_err(|e| (ErrorCode::Internal, format!("openpty failed: {e}")))?;

    let cmd = build_pty_command(profile, open);

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| (ErrorCode::Internal, format!("failed to spawn shell: {e}")))?;
    drop(pair.slave);

    #[cfg_attr(windows, allow(unused_mut))]
    let mut tree_guard = ProcessTreeGuard::new().map_err(|e| {
        (
            ErrorCode::Internal,
            format!("failed to create process tree guard: {e}"),
        )
    })?;

    #[cfg(windows)]
    {
        let handle = child.as_raw_handle().ok_or_else(|| {
            (
                ErrorCode::Internal,
                "spawned PTY child process handle unavailable".to_owned(),
            )
        })?;
        tree_guard.assign_raw_handle(handle).map_err(|e| {
            (
                ErrorCode::Internal,
                format!("failed to attach PTY child to Job Object: {e}"),
            )
        })?;
    }

    #[cfg(unix)]
    if let Some(pid) = child.process_id() {
        tree_guard.set_pgid(pid);
    }

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| (ErrorCode::Internal, format!("clone PTY reader failed: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| (ErrorCode::Internal, format!("take PTY writer failed: {e}")))?;

    Ok(SpawnedPty {
        master: pair.master,
        child,
        tree_guard,
        reader,
        writer,
    })
}

fn build_pty_command(profile: &ShellProfileConfig, open: &PtyOpen) -> CommandBuilder {
    let mut cmd = CommandBuilder::new(&profile.program);
    let args = effective_profile_args(profile);
    for arg in &args {
        cmd.arg(arg);
    }

    for (key, value) in &open.env {
        cmd.env(key, value);
    }
    if !open.env.contains_key("TERM") {
        cmd.env("TERM", DEFAULT_TERM);
    }
    if let Some(cwd) = &open.cwd {
        cmd.cwd(cwd);
    }
    cmd
}

fn effective_profile_args(profile: &ShellProfileConfig) -> Vec<String> {
    let mut args = profile.args.clone();
    if !profile.utf8_codepage {
        return args;
    }

    let exe_name = Path::new(&profile.program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&profile.program)
        .to_ascii_lowercase();

    match exe_name.as_str() {
        "cmd" | "cmd.exe" => {
            let has_exec_flag = args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"));
            if !has_exec_flag {
                let mut prefixed = vec![
                    "/d".to_owned(),
                    "/k".to_owned(),
                    "chcp 65001 >nul".to_owned(),
                ];
                prefixed.extend(args);
                args = prefixed;
            }
        }
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => {
            let has_command = args.iter().any(|a| {
                a.eq_ignore_ascii_case("-command")
                    || a.eq_ignore_ascii_case("-c")
                    || a.eq_ignore_ascii_case("-file")
                    || a.eq_ignore_ascii_case("-f")
            });
            if !has_command {
                args.push("-NoExit".to_owned());
                args.push("-Command".to_owned());
                args.push(
                    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
                     [Console]::OutputEncoding = [System.Text.Encoding]::UTF8"
                        .to_owned(),
                );
            }
        }
        _ => {}
    }

    args
}

fn validate_pty_size(cols: u32, rows: u32) -> Result<PtySize, (ErrorCode, String)> {
    let cols_u16 = u16::try_from(cols).ok().filter(|&v| v > 0).ok_or_else(|| {
        (
            ErrorCode::InvalidArgument,
            format!("invalid PTY column count {cols}"),
        )
    })?;
    let rows_u16 = u16::try_from(rows).ok().filter(|&v| v > 0).ok_or_else(|| {
        (
            ErrorCode::InvalidArgument,
            format!("invalid PTY row count {rows}"),
        )
    })?;
    Ok(PtySize {
        rows: rows_u16,
        cols: cols_u16,
        pixel_width: 0,
        pixel_height: 0,
    })
}

fn spawn_reader_thread(
    mut reader: Box<dyn Read + Send>,
    out_tx: mpsc::Sender<Bytes>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; PTY_READ_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    // `blocking_send` pauses PTY reads whenever the outbound channel fills,
                    // propagating backpressure from a slow QUIC stream to the child process.
                    if out_tx
                        .blocking_send(Bytes::copy_from_slice(&buf[..n]))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_writer_thread(
    mut writer: Box<dyn Write + Send>,
    mut in_rx: mpsc::Receiver<Bytes>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while let Some(chunk) = in_rx.blocking_recv() {
            if writer.write_all(&chunk).is_err() || writer.flush().is_err() {
                break;
            }
        }
    })
}

fn spawn_exit_waiter(
    mut child: Box<dyn Child + Send + Sync>,
) -> oneshot::Receiver<Result<i32, String>> {
    let (tx, rx) = oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let res = child
            .wait()
            .map(|status| i32::try_from(status.exit_code()).unwrap_or(i32::MAX))
            .map_err(|e| e.to_string());
        let _ = tx.send(res);
    });
    rx
}

async fn send_pty_data(send: &mut FramedSendStream, data: Bytes) -> Result<(), HostError> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(MAX_PTY_FRAME) {
        let frame = PtyFrame::Data(Bytes::copy_from_slice(chunk)).encode_to_bytes()?;
        send.send_encoded(&frame).await?;
    }
    Ok(())
}

async fn drain_pty_output(
    out_rx: &mut mpsc::Receiver<Bytes>,
    send: &mut FramedSendStream,
    timeout: Duration,
) -> Result<(), HostError> {
    let deadline = tokio::time::Instant::now() + timeout;
    while let Ok(Some(chunk)) = tokio::time::timeout_at(deadline, out_rx.recv()).await {
        send_pty_data(send, chunk).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn profile_resolution_enforces_configured_names_only() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "cmd".to_owned(),
            ShellProfileConfig {
                program: "cmd.exe".to_owned(),
                args: Vec::new(),
                utf8_codepage: false,
            },
        );
        let pty = PtySubsystem::new(ShellsConfig {
            default_shell: Some("cmd".to_owned()),
            default_exec_shell: Some("cmd".to_owned()),
            profiles,
        });

        let (name, prof) = pty.resolve_profile("").unwrap();
        assert_eq!(name, "cmd");
        assert_eq!(prof.program, "cmd.exe");

        let (err_code, _) = pty
            .resolve_profile("C:\\Windows\\System32\\calc.exe")
            .unwrap_err();
        assert_eq!(err_code, ErrorCode::NotFound);
    }

    #[test]
    fn utf8_codepage_option_adds_startup_switch_when_enabled() {
        let cmd_plain = ShellProfileConfig {
            program: "cmd.exe".to_owned(),
            args: Vec::new(),
            utf8_codepage: false,
        };
        assert!(effective_profile_args(&cmd_plain).is_empty());

        let cmd_utf8 = ShellProfileConfig {
            program: "cmd.exe".to_owned(),
            args: Vec::new(),
            utf8_codepage: true,
        };
        assert_eq!(
            effective_profile_args(&cmd_utf8),
            vec!["/d", "/k", "chcp 65001 >nul"]
        );

        let ps_utf8 = ShellProfileConfig {
            program: "powershell.exe".to_owned(),
            args: vec!["-NoLogo".to_owned()],
            utf8_codepage: true,
        };
        let ps_args = effective_profile_args(&ps_utf8);
        assert_eq!(ps_args[0], "-NoLogo");
        assert!(ps_args.iter().any(|a| a == "-NoExit"));
        assert!(ps_args.iter().any(|a| a.contains("UTF8")));
    }
}
