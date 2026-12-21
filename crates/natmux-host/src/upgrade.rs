//! Cross-platform staged remote self-upgrade, preflight verification, and automatic rollback.

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use natmux_net::{ConfigPaths, FramedRecvStream, FramedSendStream, HostConfig};
use natmux_proto::constants::{
    DEFAULT_UPGRADE_IPC_TIMEOUT_SECS, MAX_UPGRADE_BINARY_BYTES, UPGRADE_CHUNK_BYTES,
};
use natmux_proto::types::ErrorCode;
use natmux_proto::wire::{
    HostStopRequest, HostUpgradeStatusRequest, HostUpgradeStatusResponse, LocalRequest,
    OpenAccepted, OpenRejected, UpgradeFrame, UpgradeOpen, UpgradeStage, UpgradeStatus,
    local_request, local_response,
};
use tokio::sync::Mutex;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::audit::{AuditEventKind, AuditLogger};
use crate::error::HostError;
use crate::ipc::send_host_request;

/// Returns the canonical host OS identifier (`"windows"`, `"linux"`, `"macos"`, ...).
#[must_use]
pub const fn host_os() -> &'static str {
    std::env::consts::OS
}

/// Returns the canonical host CPU architecture (`"x86_64"`, `"aarch64"`, ...).
#[must_use]
pub const fn host_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Returns the running host crate version (`CARGO_PKG_VERSION`).
#[must_use]
pub const fn host_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Returns capability/platform feature tags advertised in `Welcome.features`.
#[must_use]
pub fn welcome_features() -> Vec<String> {
    let mut features = vec![
        format!("platform:{}-{}", host_os(), host_arch()),
        format!("version:{}", host_version()),
    ];
    if crate::service::is_running_in_service_session() {
        features.push("service".to_owned());
    }
    features
}

/// Best-effort cleanup of leftover `.staged`, `.bak`, and `.updater.exe` files next to `target_binary`.
pub fn cleanup_upgrade_artifacts(target_binary: &Path) {
    for suffix in ["staged", "bak", "updater.exe", "updater"] {
        let candidate = sibling_with_suffix(target_binary, suffix);
        let _ = fs::remove_file(candidate);
    }
}

/// Returns `target_binary` with `.suffix` appended to its filename (e.g. `natmux.exe.staged`).
#[must_use]
pub fn sibling_with_suffix(target_binary: &Path, suffix: &str) -> PathBuf {
    let mut name = target_binary
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "natmux".into());
    name.push(".");
    name.push(suffix);
    target_binary.with_file_name(name)
}

/// Coordinates staged upgrades, preflight checks, and client confirmation state on the host.
#[derive(Clone, Debug)]
pub struct UpgradeManager {
    inner: Arc<UpgradeInner>,
}

#[derive(Debug)]
struct UpgradeInner {
    target_binary: PathBuf,
    config_dir: PathBuf,
    audit: Arc<AuditLogger>,
    active_lock: Mutex<()>,
    client_confirmed: AtomicBool,
}

impl UpgradeManager {
    /// Creates a new [`UpgradeManager`] targeting `target_binary` and `config_dir`.
    #[must_use]
    pub fn new(target_binary: PathBuf, config_dir: PathBuf, audit: Arc<AuditLogger>) -> Self {
        Self {
            inner: Arc::new(UpgradeInner {
                target_binary,
                config_dir,
                audit,
                active_lock: Mutex::new(()),
                client_confirmed: AtomicBool::new(false),
            }),
        }
    }

    /// Marks that a remote admin client confirmed reachability after an upgrade.
    pub fn mark_client_confirmed(&self) {
        self.inner.client_confirmed.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if a remote client has sent [`UpgradeFrame::Confirm`] during this boot.
    #[must_use]
    pub fn is_client_confirmed(&self) -> bool {
        self.inner.client_confirmed.load(Ordering::SeqCst)
    }

    /// Returns the local [`HostUpgradeStatusResponse`] served over host IPC.
    #[must_use]
    pub fn status_response(&self) -> HostUpgradeStatusResponse {
        HostUpgradeStatusResponse {
            version: host_version().to_owned(),
            client_confirmed: self.is_client_confirmed(),
            os: host_os().to_owned(),
            arch: host_arch().to_owned(),
        }
    }

    /// Handles an inbound `StreamType::Upgrade` stream after `Capability::HostUpgrade` was verified.
    pub async fn handle_stream(
        &self,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        config: &HostConfig,
        peer_name: &str,
        mut cancel_rx: watch::Receiver<bool>,
    ) {
        let first_raw = tokio::select! {
            _ = cancel_rx.changed() => return,
            res = recv.recv_raw() => match res {
                Ok(Some(raw)) => raw,
                _ => return,
            }
        };

        let first = match UpgradeFrame::from_raw(first_raw) {
            Ok(f) => f,
            Err(err) => {
                let _ = send_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string()).await;
                return;
            }
        };

        match first {
            UpgradeFrame::Confirm(confirm) => {
                if !confirm.expected_version.is_empty()
                    && confirm.expected_version != host_version()
                {
                    let _ = send_rejected(
                        &mut send,
                        ErrorCode::InvalidArgument,
                        format!(
                            "version mismatch: expected {}, running {}",
                            confirm.expected_version,
                            host_version()
                        ),
                    )
                    .await;
                    return;
                }
                self.mark_client_confirmed();
                let cleanup_bin = self.inner.target_binary.clone();
                tokio::spawn(async move {
                    for delay in [2_u64, 6] {
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                        cleanup_upgrade_artifacts(&cleanup_bin);
                    }
                });
                info!(peer = %peer_name, version = %host_version(), "remote upgrade confirmed by client");
                let _ = send_status(
                    &mut send,
                    UpgradeStage::Verified,
                    0,
                    format!("confirmed {}", host_version()),
                )
                .await;
                let _ = send_close(&mut send).await;
            }
            UpgradeFrame::Open(open) => {
                if !config.allow_remote_upgrade {
                    let _ = send_rejected(
                        &mut send,
                        ErrorCode::Forbidden,
                        "remote upgrades are disabled in host.toml (allow_remote_upgrade = false)",
                    )
                    .await;
                    return;
                }
                let Ok(_guard) = self.inner.active_lock.try_lock() else {
                    let _ = send_rejected(
                        &mut send,
                        ErrorCode::Busy,
                        "another remote upgrade is already in progress",
                    )
                    .await;
                    return;
                };
                if let Err((code, msg)) = self.validate_open(&open) {
                    let _ = send_rejected(&mut send, code, msg).await;
                    return;
                }
                let acc = match UpgradeFrame::Accepted(OpenAccepted {
                    stream_id: 1,
                    detail: format!(
                        "platform:{}-{},version:{}",
                        host_os(),
                        host_arch(),
                        host_version()
                    ),
                })
                .encode_to_bytes()
                {
                    Ok(b) => b,
                    Err(_) => return,
                };
                if send.send_encoded(&acc).await.is_err() {
                    return;
                }
                self.run_staged_upload(&mut send, &mut recv, open, peer_name, &mut cancel_rx)
                    .await;
            }
            _ => {
                let _ = send_rejected(
                    &mut send,
                    ErrorCode::InvalidArgument,
                    "expected UpgradeOpen or UpgradeConfirm as first frame",
                )
                .await;
            }
        }
    }

    fn validate_open(&self, open: &UpgradeOpen) -> Result<(), (ErrorCode, String)> {
        if open.target_os != host_os() {
            return Err((
                ErrorCode::InvalidArgument,
                format!(
                    "target OS mismatch: package is for '{}', host is '{}'",
                    open.target_os,
                    host_os()
                ),
            ));
        }
        if open.target_arch != host_arch() {
            return Err((
                ErrorCode::InvalidArgument,
                format!(
                    "target architecture mismatch: package is for '{}', host is '{}'",
                    open.target_arch,
                    host_arch()
                ),
            ));
        }
        if open.total_bytes == 0 || open.total_bytes > MAX_UPGRADE_BINARY_BYTES {
            return Err((
                ErrorCode::LimitExceeded,
                format!(
                    "binary size {} exceeds allowed range (1..={MAX_UPGRADE_BINARY_BYTES} bytes)",
                    open.total_bytes
                ),
            ));
        }
        if open.blake3.len() != 32 {
            return Err((
                ErrorCode::InvalidArgument,
                format!(
                    "expected 32-byte BLAKE3 hash, got {} bytes",
                    open.blake3.len()
                ),
            ));
        }
        let parent = self
            .inner
            .target_binary
            .parent()
            .unwrap_or_else(|| Path::new("."));
        let required_bytes = open.total_bytes.saturating_mul(5) / 2;
        if let Ok(free) = available_disk_bytes(parent)
            && free < required_bytes
        {
            return Err((
                ErrorCode::LimitExceeded,
                format!(
                    "insufficient disk space in {}: need {required_bytes} bytes, available {free} bytes",
                    parent.display()
                ),
            ));
        }
        Ok(())
    }

    async fn run_staged_upload(
        &self,
        send: &mut FramedSendStream,
        recv: &mut FramedRecvStream,
        open: UpgradeOpen,
        peer_name: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) {
        let staged_path = sibling_with_suffix(&self.inner.target_binary, "staged");
        let mut file = match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&staged_path)
        {
            Ok(f) => f,
            Err(err) => {
                let _ = send_status(
                    send,
                    UpgradeStage::Error,
                    0,
                    format!("failed to create staging file: {err}"),
                )
                .await;
                return;
            }
        };

        let mut received: u64 = 0;
        loop {
            let raw = tokio::select! {
                _ = cancel_rx.changed() => {
                    let _ = fs::remove_file(&staged_path);
                    return;
                }
                res = recv.recv_raw() => match res {
                    Ok(Some(raw)) => raw,
                    Ok(None) | Err(_) => {
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }
                }
            };

            let frame = match UpgradeFrame::from_raw(raw) {
                Ok(f) => f,
                Err(err) => {
                    let _ = send_status(send, UpgradeStage::Error, received, err.to_string()).await;
                    let _ = fs::remove_file(&staged_path);
                    return;
                }
            };

            match frame {
                UpgradeFrame::Chunk(chunk) => {
                    if chunk.data.len() > UPGRADE_CHUNK_BYTES {
                        let _ = send_status(
                            send,
                            UpgradeStage::Error,
                            received,
                            "chunk exceeds UPGRADE_CHUNK_BYTES",
                        )
                        .await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }
                    if chunk.offset.saturating_add(chunk.data.len() as u64) > open.total_bytes {
                        let _ = send_status(
                            send,
                            UpgradeStage::Error,
                            received,
                            "chunk exceeds declared total_bytes",
                        )
                        .await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }
                    if let Err(err) = write_at(&mut file, chunk.offset, &chunk.data) {
                        let _ = send_status(
                            send,
                            UpgradeStage::Error,
                            received,
                            format!("staging write failed: {err}"),
                        )
                        .await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }
                    received = received.saturating_add(chunk.data.len() as u64);
                }
                UpgradeFrame::Commit => {
                    drop(file);
                    if received != open.total_bytes {
                        let _ = send_status(
                            send,
                            UpgradeStage::Error,
                            received,
                            format!(
                                "incomplete upload: received {received} of {} bytes",
                                open.total_bytes
                            ),
                        )
                        .await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }

                    if let Err(err) = verify_staged_binary(&staged_path, &open.blake3) {
                        let _ = send_status(send, UpgradeStage::Error, received, err).await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }

                    let _ = send_status(
                        send,
                        UpgradeStage::Verified,
                        received,
                        "BLAKE3 and preflight --version verified",
                    )
                    .await;

                    if let Err(err) = self.spawn_detached_updater(&staged_path, &open) {
                        let _ = send_status(
                            send,
                            UpgradeStage::Error,
                            received,
                            format!("failed to spawn detached updater: {err}"),
                        )
                        .await;
                        let _ = fs::remove_file(&staged_path);
                        return;
                    }

                    self.inner.audit.record(
                        None,
                        Some(peer_name),
                        AuditEventKind::StreamOpen {
                            stream_type: "upgrade".to_owned(),
                            detail: format!(
                                "from={} to={} bytes={}",
                                host_version(),
                                open.target_version,
                                open.total_bytes
                            ),
                        },
                    );
                    let _ = send_status(
                        send,
                        UpgradeStage::Switching,
                        received,
                        "detached updater spawned; switching host binary",
                    )
                    .await;
                    let _ = send_close(send).await;
                    return;
                }
                UpgradeFrame::Close => {
                    let _ = fs::remove_file(&staged_path);
                    return;
                }
                _ => {}
            }
        }
    }

    fn spawn_detached_updater(&self, staged_path: &Path, open: &UpgradeOpen) -> Result<(), String> {
        let updater_suffix = if cfg!(windows) {
            "updater.exe"
        } else {
            "updater"
        };
        let updater_path = sibling_with_suffix(&self.inner.target_binary, updater_suffix);
        fs::copy(&self.inner.target_binary, &updater_path)
            .map_err(|e| format!("copy updater helper: {e}"))?;
        set_executable_permissions(&updater_path)?;

        let backup_path = sibling_with_suffix(&self.inner.target_binary, "bak");
        let confirm_secs = if open.rollback_timeout_secs == 0 {
            natmux_proto::constants::DEFAULT_UPGRADE_CONFIRM_TIMEOUT_SECS
        } else {
            open.rollback_timeout_secs
        };

        let mut cmd = Command::new(&updater_path);
        cmd.arg("--config-dir")
            .arg(&self.inner.config_dir)
            .arg("host")
            .arg("apply-upgrade")
            .arg("--target")
            .arg(&self.inner.target_binary)
            .arg("--staged")
            .arg(staged_path)
            .arg("--backup")
            .arg(&backup_path)
            .arg("--old-pid")
            .arg(std::process::id().to_string())
            .arg("--expected-version")
            .arg(&open.target_version)
            .arg("--ipc-timeout-secs")
            .arg(DEFAULT_UPGRADE_IPC_TIMEOUT_SECS.to_string())
            .arg("--confirm-timeout-secs")
            .arg(confirm_secs.to_string());
        if open.require_client_confirm {
            cmd.arg("--require-client-confirm");
        }
        spawn_fully_detached(&mut cmd).map_err(|e| format!("spawn updater: {e}"))?;
        Ok(())
    }
}

/// Parameters for [`run_apply_upgrade`] executed by the detached updater helper process.
#[derive(Debug, Clone)]
pub struct ApplyUpgradeArgs {
    /// Host configuration directory (`--config-dir`).
    pub config_dir: PathBuf,
    /// Path to the active host executable to replace.
    pub target: PathBuf,
    /// Path to the verified staged executable.
    pub staged: PathBuf,
    /// Path to store the backup of the previous executable.
    pub backup: PathBuf,
    /// Process ID of the running host to stop before swapping binaries.
    pub old_pid: u32,
    /// Expected version string returned by [`HostUpgradeStatusResponse::version`].
    pub expected_version: String,
    /// Maximum seconds to wait for local IPC health after starting the new binary.
    pub ipc_timeout_secs: u64,
    /// Maximum seconds to wait for `UpgradeConfirm` over QUIC (when `require_client_confirm` is set).
    pub confirm_timeout_secs: u64,
    /// Whether to require client QUIC confirmation before finalizing the upgrade.
    pub require_client_confirm: bool,
}

/// Executes the detached swap, two-stage watchdog, and automatic rollback if the new binary fails.
pub async fn run_apply_upgrade(args: ApplyUpgradeArgs) -> Result<(), HostError> {
    let paths = ConfigPaths::from_dir(&args.config_dir);
    let is_service = crate::service::query_service_status(&args.config_dir)
        .map(|s| s.installed && s.running)
        .unwrap_or(false);
    let stop_ok = send_host_request(
        &paths,
        LocalRequest::new(local_request::Kind::HostStop(HostStopRequest {})),
    )
    .await
    .is_ok();
    if is_service {
        stop_platform_service();
    }

    if args.old_pid == 0 && stop_ok {
        let ipc_stop_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < ipc_stop_deadline {
            if send_host_request(
                &paths,
                LocalRequest::new(local_request::Kind::HostUpgradeStatus(
                    HostUpgradeStatusRequest {},
                )),
            )
            .await
            .is_err()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    if !wait_for_pid_exit(args.old_pid, Duration::from_secs(6)).await {
        force_terminate_pid(args.old_pid);
        let _ = wait_for_pid_exit(args.old_pid, Duration::from_secs(3)).await;
    }

    // Wait briefly for OS file locks to release after process exit.
    tokio::time::sleep(Duration::from_millis(250)).await;

    if args.backup.exists() {
        let _ = remove_file_with_retry(&args.backup, Duration::from_secs(3)).await;
    }
    replace_binary_safe(&args.target, &args.backup).await?;

    if let Err(err) = replace_binary_safe(&args.staged, &args.target).await {
        let _ = replace_binary_safe(&args.backup, &args.target).await;
        let _ = start_detached_host(&args.target, &args.config_dir);
        return Err(err);
    }

    let mut new_child = match start_upgraded_host(&args.target, &args.config_dir, is_service) {
        Ok(child) => child,
        Err(err) => {
            warn!(error = %err, "failed to launch upgraded host; rolling back");
            rollback_binary(&args, &paths, is_service, None).await;
            return Err(err);
        }
    };

    // Level 1 Watchdog: local IPC health + version match.
    let ipc_deadline = Instant::now() + Duration::from_secs(args.ipc_timeout_secs.max(3));
    let mut level1_ok = false;
    while Instant::now() < ipc_deadline {
        if let Some(child) = new_child.as_mut()
            && let Ok(Some(_exit)) = child.try_wait()
        {
            break;
        }
        if let Ok(resp) = send_host_request(
            &paths,
            LocalRequest::new(local_request::Kind::HostUpgradeStatus(
                HostUpgradeStatusRequest {},
            )),
        )
        .await
            && let Ok(local_response::Kind::HostUpgradeStatus(status)) = resp.kind()
            && (args.expected_version.is_empty() || status.version == args.expected_version)
        {
            level1_ok = true;
            if !args.require_client_confirm || status.client_confirmed {
                let _ = fs::remove_file(&args.backup);
                return Ok(());
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if !level1_ok {
        warn!("upgraded host failed level-1 IPC health-check; rolling back");
        let failed_pid = stop_and_wait_child(&mut new_child).await;
        rollback_binary(&args, &paths, is_service, failed_pid).await;
        return Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: "upgraded host failed local IPC health-check and rolled back".to_owned(),
        });
    }

    // Level 2 Watchdog: wait for client QUIC UpgradeConfirm.
    if args.require_client_confirm {
        let confirm_deadline =
            Instant::now() + Duration::from_secs(args.confirm_timeout_secs.max(5));
        while Instant::now() < confirm_deadline {
            if let Some(child) = new_child.as_mut()
                && let Ok(Some(_exit)) = child.try_wait()
            {
                break;
            }
            if let Ok(resp) = send_host_request(
                &paths,
                LocalRequest::new(local_request::Kind::HostUpgradeStatus(
                    HostUpgradeStatusRequest {},
                )),
            )
            .await
                && let Ok(local_response::Kind::HostUpgradeStatus(status)) = resp.kind()
                && status.client_confirmed
            {
                let _ = fs::remove_file(&args.backup);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }

        warn!("upgraded host did not receive client QUIC confirmation in time; rolling back");
        let failed_pid = stop_and_wait_child(&mut new_child).await;
        rollback_binary(&args, &paths, is_service, failed_pid).await;
        return Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: "upgraded host missed client QUIC confirmation and rolled back".to_owned(),
        });
    }

    let _ = remove_file_with_retry(&args.backup, Duration::from_secs(3)).await;
    Ok(())
}

async fn stop_and_wait_child(child: &mut Option<std::process::Child>) -> Option<u32> {
    let mut ch = child.take()?;
    let pid = ch.id();
    let _ = ch.kill();
    let _ = ch.wait();
    let _ = wait_for_pid_exit(pid, Duration::from_secs(4)).await;
    Some(pid)
}

async fn remove_file_with_retry(path: &Path, max_wait: Duration) -> std::io::Result<()> {
    let deadline = Instant::now() + max_wait;
    loop {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Atomically replaces `dst` with `src`, retrying across Windows file-lock windows and
/// falling back to same-drive staging copy when `src` and `dst` live on different volumes.
async fn replace_binary_safe(src: &Path, dst: &Path) -> Result<(), HostError> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if dst.exists()
            && let Err(err) = remove_file_with_retry(dst, Duration::from_secs(2)).await
        {
            if Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(150)).await;
                continue;
            }
            return Err(HostError::Io {
                context: format!("remove existing {}", dst.display()),
                source: err,
            });
        }
        match fs::rename(src, dst) {
            Ok(()) => {
                let _ = set_executable_permissions(dst);
                return Ok(());
            }
            Err(rename_err) => {
                let tmp = sibling_with_suffix(dst, "swap.tmp");
                if fs::copy(src, &tmp).is_ok() {
                    if dst.exists() {
                        let _ = remove_file_with_retry(dst, Duration::from_secs(2)).await;
                    }
                    if fs::rename(&tmp, dst).is_ok() {
                        let _ = set_executable_permissions(dst);
                        let _ = fs::remove_file(src);
                        return Ok(());
                    }
                    let _ = fs::remove_file(&tmp);
                }
                if Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
                return Err(HostError::Io {
                    context: format!("replace {} with {}", dst.display(), src.display()),
                    source: rename_err,
                });
            }
        }
    }
}

async fn rollback_binary(
    args: &ApplyUpgradeArgs,
    paths: &ConfigPaths,
    is_service: bool,
    failed_pid: Option<u32>,
) {
    let _ = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostStop(HostStopRequest {})),
    )
    .await;
    if is_service {
        stop_platform_service();
    }
    if let Some(pid) = failed_pid
        && !wait_for_pid_exit(pid, Duration::from_secs(4)).await
    {
        force_terminate_pid(pid);
        let _ = wait_for_pid_exit(pid, Duration::from_secs(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    if args.backup.exists() {
        let _ = replace_binary_safe(&args.backup, &args.target).await;
    }
    // Last-resort recovery: updater.exe itself is a verified copy of the previous binary.
    if !args.target.exists()
        && let Ok(self_exe) = std::env::current_exe()
        && self_exe != args.target
    {
        let _ = fs::copy(&self_exe, &args.target);
        let _ = set_executable_permissions(&args.target);
    }
    let _ = start_upgraded_host(&args.target, &args.config_dir, is_service);
    if let Ok(audit) = AuditLogger::open(args.config_dir.join("audit.jsonl")) {
        audit.record(
            None,
            None,
            AuditEventKind::StreamOpen {
                stream_type: "upgrade.rollback".to_owned(),
                detail: format!("expected_version={}", args.expected_version),
            },
        );
    }
}

fn start_upgraded_host(
    binary: &Path,
    config_dir: &Path,
    is_service: bool,
) -> Result<Option<std::process::Child>, HostError> {
    if is_service {
        start_platform_service();
        return Ok(None);
    }
    start_detached_host(binary, config_dir).map(Some)
}

fn stop_platform_service() {
    #[cfg(windows)]
    {
        let _ = Command::new("sc")
            .args(["stop", crate::service::SERVICE_NAME])
            .output();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("systemctl")
            .args(["stop", "natmux.service"])
            .output();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("launchctl")
            .args(["bootout", "system/io.natmux.host"])
            .output();
    }
}

fn start_platform_service() {
    #[cfg(windows)]
    {
        let _ = Command::new("sc")
            .args(["start", crate::service::SERVICE_NAME])
            .output();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("systemctl")
            .args(["start", "natmux.service"])
            .output();
    }
    #[cfg(target_os = "macos")]
    {
        let plist = "/Library/LaunchDaemons/io.natmux.host.plist";
        let _ = Command::new("launchctl")
            .args(["bootstrap", "system", plist])
            .output();
        let _ = Command::new("launchctl")
            .args(["kickstart", "-k", "system/io.natmux.host"])
            .output();
    }
}

fn start_detached_host(binary: &Path, config_dir: &Path) -> Result<std::process::Child, HostError> {
    let mut cmd = Command::new(binary);
    cmd.arg("--config-dir")
        .arg(config_dir)
        .arg("host")
        .arg("start");
    spawn_fully_detached(&mut cmd).map_err(|source| HostError::Io {
        context: format!("start host {}", binary.display()),
        source,
    })
}

/// Verifies `BLAKE3` digest, sets executable permissions on Unix, and runs `--version` preflight.
pub fn verify_staged_binary(staged_path: &Path, expected_blake3: &[u8]) -> Result<(), String> {
    let bytes = fs::read(staged_path).map_err(|e| format!("read staged file: {e}"))?;
    let actual = blake3::hash(&bytes);
    if actual.as_bytes() != expected_blake3 {
        return Err("BLAKE3 digest mismatch on staged binary".to_owned());
    }
    set_executable_permissions(staged_path)?;

    let mut ver_cmd = Command::new(staged_path);
    ver_cmd
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        ver_cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = ver_cmd
        .output()
        .map_err(|e| format!("preflight --version launch failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "preflight --version exited with {}: {}",
            out.status,
            stderr.trim()
        ));
    }
    Ok(())
}

fn set_executable_permissions(_path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(_path)
            .map_err(|e| format!("stat {}: {e}", _path.display()))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(_path, perms)
            .map_err(|e| format!("chmod 0755 {}: {e}", _path.display()))?;
    }
    Ok(())
}

fn write_at(file: &mut File, offset: u64, data: &[u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

async fn send_rejected(send: &mut FramedSendStream, code: ErrorCode, message: impl Into<String>) {
    if let Ok(bytes) = UpgradeFrame::Rejected(OpenRejected {
        code: code.as_u32(),
        message: message.into(),
    })
    .encode_to_bytes()
    {
        let _ = send.send_encoded(&bytes).await;
    }
}

async fn send_status(
    send: &mut FramedSendStream,
    stage: UpgradeStage,
    received_bytes: u64,
    detail: impl Into<String>,
) -> Result<(), HostError> {
    let bytes = UpgradeFrame::Status(UpgradeStatus {
        stage: stage as i32,
        received_bytes,
        detail: detail.into(),
    })
    .encode_to_bytes()?;
    send.send_encoded(&bytes).await.map_err(HostError::from)
}

async fn send_close(send: &mut FramedSendStream) -> Result<(), HostError> {
    let bytes = UpgradeFrame::Close.encode_to_bytes()?;
    send.send_encoded(&bytes).await.map_err(HostError::from)
}

fn spawn_fully_detached(cmd: &mut Command) -> std::io::Result<std::process::Child> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        cmd.creation_flags(
            DETACHED_PROCESS
                | CREATE_NEW_PROCESS_GROUP
                | CREATE_NO_WINDOW
                | CREATE_BREAKAWAY_FROM_JOB,
        );
        match cmd.spawn() {
            Ok(child) => Ok(child),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
                cmd.spawn()
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()
    }
    #[cfg(not(any(windows, unix)))]
    {
        cmd.spawn()
    }
}

fn available_disk_bytes(dir: &Path) -> std::io::Result<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let mut wide: Vec<u16> = dir.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free_avail: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(free_avail)
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(dir.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
}

async fn wait_for_pid_exit(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !is_pid_alive(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    !is_pid_alive(pid)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
        unsafe {
            CloseHandle(handle);
        }
        ok != 0 && code == STILL_ACTIVE as u32
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

fn force_terminate_pid(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !handle.is_null() {
            unsafe {
                let _ = TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
    #[cfg(unix)]
    {
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use natmux_proto::constants::MAX_UPGRADE_BINARY_BYTES;

    #[test]
    fn upgrade_validation_rejects_os_arch_size_and_digest_mismatch() {
        let tmp =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp/natmux_upgrade_unit");
        let _ = fs::create_dir_all(&tmp);
        let target = tmp.join("natmux.exe");
        let _ = fs::write(&target, b"dummy");
        let audit = Arc::new(AuditLogger::open(tmp.join("audit.jsonl")).unwrap());
        let mgr = UpgradeManager::new(target.clone(), tmp.clone(), audit);

        let base = UpgradeOpen {
            target_version: "0.4.0".to_owned(),
            target_os: host_os().to_owned(),
            target_arch: host_arch().to_owned(),
            total_bytes: 1024,
            blake3: vec![0u8; 32],
            rollback_timeout_secs: 35,
            require_client_confirm: true,
        };
        assert!(mgr.validate_open(&base).is_ok());

        let mut bad_os = base.clone();
        bad_os.target_os = "plan9".to_owned();
        assert_eq!(
            mgr.validate_open(&bad_os).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        let mut bad_arch = base.clone();
        bad_arch.target_arch = "riscv64".to_owned();
        assert_eq!(
            mgr.validate_open(&bad_arch).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        let mut too_big = base.clone();
        too_big.total_bytes = MAX_UPGRADE_BINARY_BYTES + 1;
        assert_eq!(
            mgr.validate_open(&too_big).unwrap_err().0,
            ErrorCode::LimitExceeded
        );

        let mut bad_hash = base.clone();
        bad_hash.blake3 = vec![0u8; 16];
        assert_eq!(
            mgr.validate_open(&bad_hash).unwrap_err().0,
            ErrorCode::InvalidArgument
        );

        let staged = tmp.join("staged_bad.bin");
        fs::write(&staged, b"corrupt-binary").unwrap();
        let err = verify_staged_binary(&staged, &[0xFF; 32]).unwrap_err();
        assert!(err.contains("BLAKE3"), "unexpected err: {err}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn replace_binary_safe_and_rollback_restore_original_binary() {
        let tmp = std::env::temp_dir().join(format!("natmux-upgrade-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let target = tmp.join("natmux.exe");
        let staged = tmp.join("natmux.staged.bin");
        let backup = tmp.join("natmux.exe.bak");
        fs::write(&target, b"old-binary-v040").unwrap();
        fs::write(&staged, b"broken-binary-v041").unwrap();

        // 1. Replace target with backup + staged via replace_binary_safe.
        replace_binary_safe(&target, &backup).await.unwrap();
        assert_eq!(fs::read(&backup).unwrap(), b"old-binary-v040");
        replace_binary_safe(&staged, &target).await.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"broken-binary-v041");
        assert!(!staged.exists());

        // 2. Simulate rollback when target is deleted/replaced -> backup must restore target.
        let args = ApplyUpgradeArgs {
            config_dir: tmp.clone(),
            target: target.clone(),
            staged: staged.clone(),
            backup: backup.clone(),
            old_pid: 999_999,
            expected_version: "0.4.1".to_owned(),
            ipc_timeout_secs: 1,
            confirm_timeout_secs: 1,
            require_client_confirm: true,
        };
        let paths = ConfigPaths::from_dir(&tmp);
        rollback_binary(&args, &paths, false, None).await;
        assert!(target.exists(), "target binary must exist after rollback");
        assert_eq!(fs::read(&target).unwrap(), b"old-binary-v040");

        let _ = fs::remove_dir_all(&tmp);
    }
}
