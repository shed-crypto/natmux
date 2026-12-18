//! Non-interactive command execution (`exec`) subsystem with streaming I/O, timeouts, and OEM decoding.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use natmux_net::{
    AllowlistRule, ExecPolicyConfig, FramedRecvStream, FramedSendStream, ShellsConfig,
};
use natmux_proto::ErrorCode;
use natmux_proto::constants::{
    DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_EXEC_OUTPUT_BYTES, MAX_CONTROL_FRAME,
};
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};

use crate::error::HostError;
use crate::process_tree::ProcessTreeGuard;

const EXEC_READ_CHUNK_BYTES: usize = MAX_CONTROL_FRAME / 2;
const EXEC_OUT_CHANNEL_CAPACITY: usize = 32;
const POST_KILL_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// Returns the host's active Windows OEM codepage (`GetOEMCP`), or `0` on non-Windows hosts.
#[must_use]
pub fn host_oem_codepage() -> u32 {
    #[cfg(windows)]
    {
        // SAFETY: `GetOEMCP` takes no parameters and returns the current system OEM codepage ID.
        unsafe { windows_sys::Win32::Globalization::GetOEMCP() }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Decodes raw `exec` output bytes as UTF-8, falling back to the host's `oem_codepage`
/// (advertised in `Welcome`) when invalid UTF-8 bytes are present.
#[must_use]
pub fn decode_output_with_codepage(bytes: &[u8], oem_codepage: u32) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return valid.to_owned();
    }

    #[cfg(windows)]
    if oem_codepage != 0
        && let Some(decoded) = decode_windows_codepage(bytes, oem_codepage)
    {
        return decoded;
    }

    #[cfg(not(windows))]
    let _ = oem_codepage;

    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(windows)]
fn decode_windows_codepage(bytes: &[u8], codepage: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;

    let src_len = i32::try_from(bytes.len()).ok()?;
    let wide_len = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            src_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if wide_len <= 0 {
        return None;
    }

    let mut wide = vec![0u16; wide_len as usize];
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            src_len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    if written <= 0 {
        return None;
    }
    wide.truncate(written as usize);
    Some(String::from_utf16_lossy(&wide))
}

/// Non-interactive command execution subsystem.
#[derive(Debug, Clone)]
pub struct ExecSubsystem {
    shells: Arc<ShellsConfig>,
}

impl ExecSubsystem {
    /// Creates an [`ExecSubsystem`] using configured shell paths and `default_exec_shell`.
    #[must_use]
    pub fn new(shells: ShellsConfig) -> Self {
        Self {
            shells: Arc::new(shells),
        }
    }

    /// Resolves `ExecShell::Default` using `HostConfig.shells.default_exec_shell`.
    pub fn resolve_shell(&self, requested: ExecShell) -> Result<ExecShell, (ErrorCode, String)> {
        if requested != ExecShell::Default {
            return Ok(requested);
        }

        match self.shells.default_exec_shell.as_deref() {
            Some("none") => Ok(ExecShell::None),
            Some("powershell") => Ok(ExecShell::PowerShell),
            Some("pwsh") => Ok(ExecShell::Pwsh),
            Some("cmd") => Ok(ExecShell::Cmd),
            Some("sh") => Ok(ExecShell::Sh),
            Some("bash") => Ok(ExecShell::Bash),
            Some(other) => Err((
                ErrorCode::NotFound,
                format!("unsupported default_exec_shell `{other}`"),
            )),
            None => {
                #[cfg(windows)]
                {
                    Ok(ExecShell::PowerShell)
                }
                #[cfg(not(windows))]
                {
                    Ok(ExecShell::Sh)
                }
            }
        }
    }

    /// Accepts or rejects an `Exec` stream under unrestricted execution policy and runs the command.
    pub async fn handle_stream(
        &self,
        stream_id: u64,
        open: ExecOpen,
        send: FramedSendStream,
        recv: FramedRecvStream,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        self.handle_stream_with_policy(
            stream_id,
            open,
            &ExecPolicyConfig::Allow,
            send,
            recv,
            shutdown,
        )
        .await
    }

    /// Accepts or rejects an `Exec` stream enforcing `policy` and runs the command with streaming I/O.
    pub async fn handle_stream_with_policy(
        &self,
        stream_id: u64,
        open: ExecOpen,
        policy: &ExecPolicyConfig,
        mut send: FramedSendStream,
        recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let requested_shell = match open.shell_kind() {
            Ok(shell) => shell,
            Err(err) => {
                send_exec_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string()).await?;
                return Ok(());
            }
        };

        let resolved_shell = match self.resolve_shell(requested_shell) {
            Ok(shell) => shell,
            Err((code, msg)) => {
                send_exec_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        if let Err((code, msg)) = check_exec_policy(policy, resolved_shell, &open) {
            send_exec_rejected(&mut send, code, msg).await?;
            return Ok(());
        }

        let timeout = match parse_exec_timeout(open.timeout_ms) {
            Ok(d) => d,
            Err((code, msg)) => {
                send_exec_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let max_output_bytes = open
            .max_output_bytes
            .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
            .unwrap_or(DEFAULT_MAX_EXEC_OUTPUT_BYTES);

        let mut cmd = match build_exec_command(resolved_shell, &open, &self.shells) {
            Ok(c) => c,
            Err((code, msg)) => {
                send_exec_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let started = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                let code = match err.kind() {
                    std::io::ErrorKind::NotFound => ErrorCode::NotFound,
                    std::io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
                    _ => ErrorCode::Internal,
                };
                send_exec_rejected(&mut send, code, format!("failed to spawn command: {err}"))
                    .await?;
                return Ok(());
            }
        };

        let mut tree_guard = match attach_child_tree_guard(&child) {
            Ok(g) => g,
            Err(msg) => {
                let _ = child.kill().await;
                send_exec_rejected(&mut send, ErrorCode::Internal, msg).await?;
                return Ok(());
            }
        };

        let accepted = ExecFrame::Accepted(OpenAccepted {
            stream_id,
            detail: resolved_shell.as_str().to_owned(),
        })
        .encode_to_bytes()?;
        send.send_encoded(&accepted).await?;

        let child_stdin = child.stdin.take();
        let child_stdout = child.stdout.take().expect("stdout piped");
        let child_stderr = child.stderr.take().expect("stderr piped");

        let truncated = Arc::new(AtomicBool::new(false));
        let (out_tx, mut out_rx) = mpsc::channel::<OutputChunk>(EXEC_OUT_CHANNEL_CAPACITY);

        let stdout_task = tokio::spawn(pump_output_pipe(
            child_stdout,
            OutputKind::Stdout,
            max_output_bytes,
            Arc::clone(&truncated),
            out_tx.clone(),
        ));
        let stderr_task = tokio::spawn(pump_output_pipe(
            child_stderr,
            OutputKind::Stderr,
            max_output_bytes,
            Arc::clone(&truncated),
            out_tx,
        ));

        let (abort_tx, mut abort_rx) = oneshot::channel::<()>();
        let stdin_task = tokio::spawn(pump_stdin_and_watch_abort(
            child_stdin,
            open.stdin,
            open.stream_stdin,
            recv,
            abort_tx,
        ));

        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);

        let mut exit_code: Option<i32> = None;
        let mut timed_out = false;
        let mut aborted = false;
        let mut watch_abort = true;
        let mut out_closed = false;

        loop {
            tokio::select! {
                biased;

                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        debug!(stream_id, "exec terminating due to host shutdown/revocation");
                        aborted = true;
                        break;
                    }
                }

                abort_res = &mut abort_rx, if watch_abort => {
                    match abort_res {
                        Ok(()) => {
                            debug!(stream_id, "exec terminating due to client stream abort");
                            aborted = true;
                            break;
                        }
                        Err(_) => {
                            // Client half-closed stdin cleanly (`Ok(None)`), so stop watching abort_rx.
                            watch_abort = false;
                        }
                    }
                }

                _ = &mut deadline => {
                    debug!(stream_id, timeout_ms = timeout.as_millis() as u64, "exec timed out");
                    timed_out = true;
                    break;
                }

                status_res = child.wait(), if exit_code.is_none() => {
                    exit_code = Some(match status_res {
                        Ok(status) => status.code().unwrap_or(-1),
                        Err(err) => {
                            warn!(stream_id, error = %err, "exec wait failed");
                            -1
                        }
                    });
                    // Wait for stdout and stderr pipes to finish draining before sending Exit.
                    if !out_closed {
                        while let Some(chunk) = out_rx.recv().await {
                            send_output_chunk(&mut send, chunk).await?;
                        }
                    }
                    break;
                }

                maybe_chunk = out_rx.recv(), if !out_closed => {
                    match maybe_chunk {
                        Some(chunk) => send_output_chunk(&mut send, chunk).await?,
                        None => {
                            out_closed = true;
                            if exit_code.is_some() {
                                break;
                            }
                        }
                    }
                }
            }
        }

        if aborted || timed_out {
            tree_guard.kill_all();
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
        } else {
            // Reap any surviving background grandchild spawned by the completed command.
            tree_guard.kill_all();
        }

        if timed_out {
            let drain_deadline = tokio::time::Instant::now() + POST_KILL_DRAIN_TIMEOUT;
            while let Ok(Some(chunk)) = tokio::time::timeout_at(drain_deadline, out_rx.recv()).await
            {
                send_output_chunk(&mut send, chunk).await?;
            }
        }

        stdout_task.abort();
        stderr_task.abort();
        stdin_task.abort();

        if aborted {
            return Ok(());
        }

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let exit_frame = ExecFrame::Exit(ExecExit {
            code: exit_code.unwrap_or(-1),
            duration_ms,
            timed_out,
            truncated: truncated.load(Ordering::Acquire),
        })
        .encode_to_bytes()?;
        send.send_encoded(&exit_frame).await?;
        let _ = send.finish();

        Ok(())
    }
}

/// Sends an [`ExecFrame::Rejected`] frame and finishes the send half.
pub async fn send_exec_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let bytes = ExecFrame::Rejected(OpenRejected::new(code, message)).encode_to_bytes()?;
    send.send_encoded(&bytes).await?;
    let _ = send.finish();
    Ok(())
}

#[derive(Clone, Copy)]
enum OutputKind {
    Stdout,
    Stderr,
}

struct OutputChunk {
    kind: OutputKind,
    data: Bytes,
}

fn parse_exec_timeout(timeout_ms: Option<u64>) -> Result<Duration, (ErrorCode, String)> {
    match timeout_ms {
        Some(0) => Err((
            ErrorCode::InvalidArgument,
            "timeout_ms must be greater than 0".to_owned(),
        )),
        Some(ms) => Ok(Duration::from_millis(ms)),
        None => Ok(Duration::from_millis(DEFAULT_EXEC_TIMEOUT_MS)),
    }
}

fn build_exec_command(
    shell: ExecShell,
    open: &ExecOpen,
    shells: &ShellsConfig,
) -> Result<Command, (ErrorCode, String)> {
    if let Some(cwd) = &open.cwd
        && !Path::new(cwd).is_dir()
    {
        return Err((
            ErrorCode::NotFound,
            format!("working directory `{cwd}` does not exist"),
        ));
    }

    let mut cmd = match shell {
        ExecShell::None => {
            let Some((program, args)) = open.argv.split_first() else {
                return Err((
                    ErrorCode::InvalidArgument,
                    "argv must not be empty when shell = none".to_owned(),
                ));
            };
            if program.trim().is_empty() {
                return Err((
                    ErrorCode::InvalidArgument,
                    "argv[0] must not be empty when shell = none".to_owned(),
                ));
            }
            let mut c = Command::new(program);
            c.args(args);
            c
        }
        ExecShell::PowerShell => {
            let command = require_command_str(open, shell)?;
            let program = resolve_shell_binary(shells, "powershell", "powershell.exe");
            let encoded = encode_powershell_command(command);
            let mut c = Command::new(program);
            c.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encoded,
            ]);
            c
        }
        ExecShell::Pwsh => {
            let command = require_command_str(open, shell)?;
            let fallback = if cfg!(windows) { "pwsh.exe" } else { "pwsh" };
            let program = resolve_shell_binary(shells, "pwsh", fallback);
            let encoded = encode_powershell_command(command);
            let mut c = Command::new(program);
            c.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &encoded,
            ]);
            c
        }
        ExecShell::Cmd => {
            let command = require_command_str(open, shell)?;
            if command.contains('\0') {
                return Err((
                    ErrorCode::InvalidArgument,
                    "command contains NUL byte".to_owned(),
                ));
            }
            let program = resolve_shell_binary(shells, "cmd", "cmd.exe");
            let mut c = Command::new(program);
            #[cfg(windows)]
            {
                c.raw_arg(format!("/d /s /c \"{command}\""));
            }
            #[cfg(not(windows))]
            {
                c.args(["/d", "/s", "/c", command]);
            }
            c
        }
        ExecShell::Sh => {
            let command = require_command_str(open, shell)?;
            let program = resolve_shell_binary(shells, "sh", "sh");
            let mut c = Command::new(program);
            c.args(["-c", command]);
            c
        }
        ExecShell::Bash => {
            let command = require_command_str(open, shell)?;
            let program = resolve_shell_binary(shells, "bash", "bash");
            let mut c = Command::new(program);
            c.args(["-c", command]);
            c
        }
        ExecShell::Default => {
            return Err((
                ErrorCode::Internal,
                "ExecShell::Default must be resolved before building command".to_owned(),
            ));
        }
    };

    if let Some(cwd) = &open.cwd {
        cmd.current_dir(cwd);
    }
    if !open.env.is_empty() {
        cmd.envs(&open.env);
    }

    let stdin_mode = if open.stdin.is_some() || open.stream_stdin {
        Stdio::piped()
    } else {
        Stdio::null()
    };
    cmd.stdin(stdin_mode)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    Ok(cmd)
}

fn require_command_str(open: &ExecOpen, shell: ExecShell) -> Result<&str, (ErrorCode, String)> {
    open.command
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                ErrorCode::InvalidArgument,
                format!("command must be provided when shell = {}", shell.as_str()),
            )
        })
}

fn resolve_shell_binary<'a>(
    shells: &'a ShellsConfig,
    profile_key: &str,
    fallback: &'a str,
) -> &'a str {
    shells
        .profiles
        .get(profile_key)
        .map_or(fallback, |p| p.program.as_str())
}

fn encode_powershell_command(command: &str) -> String {
    use base64::Engine as _;

    // Suppress CLIXML progress records on stderr and force UTF-8 I/O, then encode as
    // UTF-16LE Base64 for `-EncodedCommand` so quotes, backslashes, and `$` are preserved.
    let wrapped = format!(
        "$ProgressPreference = 'SilentlyContinue'; \
         [Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
         [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $OutputEncoding = [System.Text.Encoding]::UTF8\n{command}"
    );
    let utf16le: Vec<u8> = wrapped.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(utf16le)
}

fn attach_child_tree_guard(child: &tokio::process::Child) -> Result<ProcessTreeGuard, String> {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut guard =
        ProcessTreeGuard::new().map_err(|e| format!("failed to create process tree guard: {e}"))?;

    #[cfg(windows)]
    {
        let handle = child
            .raw_handle()
            .ok_or_else(|| "spawned exec child process handle unavailable".to_owned())?;
        guard
            .assign_raw_handle(handle)
            .map_err(|e| format!("failed to attach exec child to Job Object: {e}"))?;
    }

    #[cfg(unix)]
    if let Some(pid) = child.id() {
        guard.set_pgid(pid);
    }

    Ok(guard)
}

async fn pump_output_pipe<R: AsyncRead + Unpin>(
    mut pipe: R,
    kind: OutputKind,
    max_output_bytes: usize,
    truncated: Arc<AtomicBool>,
    out_tx: mpsc::Sender<OutputChunk>,
) {
    let mut buf = vec![0u8; EXEC_READ_CHUNK_BYTES];
    let mut sent_bytes = 0usize;

    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if sent_bytes >= max_output_bytes {
                    truncated.store(true, Ordering::Release);
                    continue;
                }
                let remaining = max_output_bytes - sent_bytes;
                let emit_len = n.min(remaining);
                if n > remaining {
                    truncated.store(true, Ordering::Release);
                }
                sent_bytes += emit_len;

                if emit_len > 0
                    && out_tx
                        .send(OutputChunk {
                            kind,
                            data: Bytes::copy_from_slice(&buf[..emit_len]),
                        })
                        .await
                        .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn pump_stdin_and_watch_abort(
    mut child_stdin: Option<tokio::process::ChildStdin>,
    inline_stdin: Option<Vec<u8>>,
    stream_stdin: bool,
    mut recv: FramedRecvStream,
    abort_tx: oneshot::Sender<()>,
) {
    if let Some(bytes) = inline_stdin
        && let Some(stdin) = child_stdin.as_mut()
    {
        let _ = stdin.write_all(&bytes).await;
        let _ = stdin.flush().await;
    }

    if !stream_stdin {
        drop(child_stdin.take());
    }

    loop {
        match recv.recv_raw().await {
            Ok(Some(raw)) => {
                if !stream_stdin {
                    continue;
                }
                match ExecFrame::from_raw(raw) {
                    Ok(ExecFrame::Stdin(data)) => {
                        if let Some(stdin) = child_stdin.as_mut()
                            && stdin.write_all(&data).await.is_err()
                        {
                            drop(child_stdin.take());
                        }
                    }
                    Ok(ExecFrame::StdinEof) => {
                        if let Some(mut stdin) = child_stdin.take() {
                            let _ = stdin.flush().await;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        let _ = abort_tx.send(());
                        break;
                    }
                }
            }
            Ok(None) => {
                // Normal half-close from the client means no further Stdin frames will arrive.
                if let Some(mut stdin) = child_stdin.take() {
                    let _ = stdin.flush().await;
                }
                break;
            }
            Err(_) => {
                // Stream reset or connection drop aborts the running command.
                let _ = abort_tx.send(());
                break;
            }
        }
    }
}

async fn send_output_chunk(
    send: &mut FramedSendStream,
    chunk: OutputChunk,
) -> Result<(), HostError> {
    if chunk.data.is_empty() {
        return Ok(());
    }
    let frame = match chunk.kind {
        OutputKind::Stdout => ExecFrame::Stdout(chunk.data),
        OutputKind::Stderr => ExecFrame::Stderr(chunk.data),
    }
    .encode_to_bytes()?;
    send.send_encoded(&frame).await?;
    Ok(())
}

/// Validates an [`ExecOpen`] request against a peer's configured [`ExecPolicyConfig`].
pub fn check_exec_policy(
    policy: &ExecPolicyConfig,
    resolved_shell: ExecShell,
    open: &ExecOpen,
) -> Result<(), (ErrorCode, String)> {
    let rules = match policy {
        ExecPolicyConfig::Allow | ExecPolicyConfig::Ask => return Ok(()),
        ExecPolicyConfig::Allowlist(rules) => rules,
    };

    if resolved_shell != ExecShell::None {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "exec allowlist requires direct argv execution (`shell = none`), rejected `{}`",
                resolved_shell.as_str()
            ),
        ));
    }

    let Some((program, args)) = open.argv.split_first() else {
        return Err((
            ErrorCode::InvalidArgument,
            "argv must not be empty when shell = none".to_owned(),
        ));
    };

    if rules.iter().any(|rule| matches_rule(rule, program, args)) {
        return Ok(());
    }

    Err((
        ErrorCode::Forbidden,
        format!("command `{program}` is not permitted by peer exec allowlist"),
    ))
}

fn matches_rule(rule: &AllowlistRule, program: &str, args: &[String]) -> bool {
    let program_matches = if cfg!(windows) {
        program.eq_ignore_ascii_case(&rule.program)
    } else {
        program == rule.program
    };
    if !program_matches {
        return false;
    }
    args.len() >= rule.args_prefix.len() && args[..rule.args_prefix.len()] == rule.args_prefix[..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oem_codepage_decoding_handles_utf8_and_non_utf8() {
        let utf8 = "Привіт UTF-8".as_bytes();
        assert_eq!(decode_output_with_codepage(utf8, 866), "Привіт UTF-8");
        assert_eq!(decode_output_with_codepage(&[], 866), "");

        #[cfg(windows)]
        {
            // "Привет" encoded in CP866.
            let cp866 = [0x8F, 0xE0, 0xA8, 0xA2, 0xA5, 0xE2];
            assert_eq!(decode_output_with_codepage(&cp866, 866), "Привет");
            assert!(host_oem_codepage() > 0);
        }

        // Codepage 0 falls back to lossy UTF-8 replacement.
        let non_utf8 = [0xFF, 0xFE, b'A'];
        assert_eq!(
            decode_output_with_codepage(&non_utf8, 0),
            "\u{FFFD}\u{FFFD}A"
        );
    }

    #[test]
    fn exec_shell_resolution_and_validation() {
        let mut shells = ShellsConfig::detect_defaults();
        shells.default_exec_shell = Some("powershell".to_owned());
        let exec = ExecSubsystem::new(shells.clone());
        assert_eq!(
            exec.resolve_shell(ExecShell::Default).unwrap(),
            ExecShell::PowerShell
        );

        let invalid_none = ExecOpen {
            command: None,
            argv: Vec::new(),
            shell: ExecShell::None as i32,
            cwd: None,
            env: Default::default(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        };
        let (code, _) = build_exec_command(ExecShell::None, &invalid_none, &shells).unwrap_err();
        assert_eq!(code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn allowlist_policy_rejects_shells_and_enforces_program_and_prefix() {
        let policy = ExecPolicyConfig::Allowlist(vec![
            AllowlistRule {
                program: "git".to_owned(),
                args_prefix: vec!["status".to_owned()],
            },
            AllowlistRule {
                program: "cargo".to_owned(),
                args_prefix: vec!["test".to_owned()],
            },
        ]);

        let shell_req = ExecOpen {
            command: Some("git status".to_owned()),
            argv: Vec::new(),
            shell: ExecShell::PowerShell as i32,
            cwd: None,
            env: Default::default(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        };
        assert_eq!(
            check_exec_policy(&policy, ExecShell::PowerShell, &shell_req)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );

        let allowed_req = ExecOpen {
            command: None,
            argv: vec!["git".to_owned(), "status".to_owned(), "--short".to_owned()],
            shell: ExecShell::None as i32,
            cwd: None,
            env: Default::default(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        };
        assert!(check_exec_policy(&policy, ExecShell::None, &allowed_req).is_ok());

        let bad_subcmd = ExecOpen {
            argv: vec!["git".to_owned(), "push".to_owned()],
            ..allowed_req.clone()
        };
        assert_eq!(
            check_exec_policy(&policy, ExecShell::None, &bad_subcmd)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );

        let bad_prog = ExecOpen {
            argv: vec!["rm".to_owned(), "-rf".to_owned(), "/".to_owned()],
            ..allowed_req
        };
        assert_eq!(
            check_exec_policy(&policy, ExecShell::None, &bad_prog)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );
    }
}
