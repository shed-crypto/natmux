//! Host runtime, QUIC connection/stream dispatcher, capability checks, and per-peer limits.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use natmux_net::{
    AclStore, ActiveConnectionRegistry, AuthenticatedPeer, ConfigPaths, EndpointConfig,
    FramedRecvStream, FramedSendStream, HostConfig, HostHandshakeGate, HostState, NatmuxEndpoint,
    PairingManager, host_handshake, init_host_state,
};
use natmux_proto::constants::HELLO_TIMEOUT_SECS;
use natmux_proto::wire::control::{ControlFrame, OpenRejected};
use natmux_proto::wire::exec::ExecFrame;
use natmux_proto::wire::pty::PtyFrame;
use natmux_proto::{Capability, ErrorCode, StreamType};
use tokio::sync::{RwLock, watch};
use tracing::{debug, info, warn};

use crate::error::HostError;
use crate::exec::{ExecSubsystem, host_oem_codepage, send_exec_rejected};
use crate::ipc::{HostIpcContext, HostIpcEndpoint, HostIpcServer};
use crate::pty::{PtySubsystem, send_pty_rejected};

const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(HELLO_TIMEOUT_SECS);

/// Handle allowing external callers or tests to trigger graceful [`HostRuntime`] shutdown.
#[derive(Debug, Clone)]
pub struct HostShutdownHandle {
    tx: watch::Sender<bool>,
}

impl HostShutdownHandle {
    /// Signals the host runtime and all active subsystems to shut down cleanly.
    pub fn shutdown(&self) {
        let _ = self.tx.send(true);
    }

    /// Returns `true` if shutdown has already been signaled.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        *self.tx.borrow()
    }
}

/// Complete v0.1 host runtime owning the QUIC endpoint, handshake gate, IPC server, and subsystems.
pub struct HostRuntime {
    paths: ConfigPaths,
    config: HostConfig,
    endpoint: NatmuxEndpoint,
    gate: HostHandshakeGate,
    acl: Arc<RwLock<AclStore>>,
    pairing: Arc<PairingManager>,
    pty: PtySubsystem,
    exec: ExecSubsystem,
    limits: Arc<PeerLimitTracker>,
    ipc_server: Option<HostIpcServer>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    next_stream_id: Arc<AtomicU64>,
}

impl HostRuntime {
    /// Initializes host state from `paths`, binds the QUIC endpoint and local IPC server.
    pub async fn start_from_paths(paths: &ConfigPaths) -> Result<Self, HostError> {
        let mut state = init_host_state(paths)?;
        state.config.apply_env_overrides()?;
        let endpoint_cfg =
            EndpointConfig::from_host_config(state.secret_key.clone(), &state.config)?;
        Self::bind(state, endpoint_cfg).await
    }

    /// Binds a [`HostRuntime`] using an explicit [`HostState`] and [`EndpointConfig`].
    pub async fn bind(state: HostState, endpoint_cfg: EndpointConfig) -> Result<Self, HostError> {
        let endpoint = NatmuxEndpoint::bind(endpoint_cfg).await?;
        let acl = Arc::new(RwLock::new(state.acl));
        let pairing = Arc::new(PairingManager::new());

        let gate = HostHandshakeGate::from_host_config(
            &state.config,
            Arc::clone(&acl),
            Some(state.paths.acl()),
            Arc::clone(&pairing),
        )
        .with_oem_codepage(host_oem_codepage());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let ipc_server = HostIpcServer::bind(
            &state.paths,
            HostIpcContext {
                endpoint: endpoint.clone(),
                acl: Arc::clone(&acl),
                acl_path: state.paths.acl(),
                pairing: Arc::clone(&pairing),
                shutdown_tx: shutdown_tx.clone(),
            },
        )?;

        let limits = Arc::new(PeerLimitTracker::new(
            state.config.limits.max_pty_per_peer,
            state.config.limits.max_exec_per_peer,
        ));
        let pty = PtySubsystem::new(state.config.shells.clone());
        let exec = ExecSubsystem::new(state.config.shells.clone());

        Ok(Self {
            paths: state.paths,
            config: state.config,
            endpoint,
            gate,
            acl,
            pairing,
            pty,
            exec,
            limits,
            ipc_server: Some(ipc_server),
            shutdown_tx,
            shutdown_rx,
            next_stream_id: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Returns the host's configuration paths.
    #[must_use]
    pub fn paths(&self) -> &ConfigPaths {
        &self.paths
    }

    /// Returns the loaded host configuration.
    #[must_use]
    pub fn config(&self) -> &HostConfig {
        &self.config
    }

    /// Returns the bound [`NatmuxEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &NatmuxEndpoint {
        &self.endpoint
    }

    /// Returns the active connection registry for live revocation checks.
    #[must_use]
    pub fn registry(&self) -> &Arc<ActiveConnectionRegistry> {
        self.endpoint.registry()
    }

    /// Returns the shared host ACL store.
    #[must_use]
    pub fn acl(&self) -> &Arc<RwLock<AclStore>> {
        &self.acl
    }

    /// Returns the shared pairing manager.
    #[must_use]
    pub fn pairing(&self) -> &Arc<PairingManager> {
        &self.pairing
    }

    /// Returns the handshake gate (useful for inspecting or tuning test parameters).
    #[must_use]
    pub fn gate(&self) -> &HostHandshakeGate {
        &self.gate
    }

    /// Returns the bound local IPC endpoint address.
    #[must_use]
    pub fn ipc_endpoint(&self) -> Option<&HostIpcEndpoint> {
        self.ipc_server.as_ref().map(HostIpcServer::endpoint)
    }

    /// Returns a cloneable handle that triggers graceful runtime shutdown.
    #[must_use]
    pub fn shutdown_handle(&self) -> HostShutdownHandle {
        HostShutdownHandle {
            tx: self.shutdown_tx.clone(),
        }
    }

    /// Runs the QUIC accept loop and local IPC server until shutdown is requested.
    pub async fn run(mut self) -> Result<(), HostError> {
        let ipc_task = self.ipc_server.take().map(|server| {
            let rx = self.shutdown_rx.clone();
            tokio::spawn(async move {
                if let Err(err) = server.serve(rx).await {
                    warn!(error = %err, "host local IPC server exited with error");
                }
            })
        });

        info!(
            endpoint_id = %self.endpoint.id(),
            host_name = %self.config.name,
            "natmux host runtime started"
        );

        let mut shutdown_rx = self.shutdown_rx.clone();
        let mut conn_tasks = Vec::new();

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };

                    conn_tasks.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());

                    let endpoint = self.endpoint.clone();
                    let gate = self.gate.clone();
                    let ctx = DispatcherContext {
                        acl: Arc::clone(&self.acl),
                        pty: self.pty.clone(),
                        exec: self.exec.clone(),
                        limits: Arc::clone(&self.limits),
                        host_shutdown: self.shutdown_rx.clone(),
                        next_stream_id: Arc::clone(&self.next_stream_id),
                    };

                    conn_tasks.push(tokio::spawn(async move {
                        let conn = match endpoint.finish_incoming(incoming).await {
                            Ok(conn) => conn,
                            Err(err) => {
                                debug!(error = %err, "incoming QUIC handshake failed");
                                return;
                            }
                        };
                        let peer = match host_handshake(conn, &gate).await {
                            Ok(peer) => peer,
                            Err(err) => {
                                debug!(error = %err, "host control handshake rejected peer");
                                return;
                            }
                        };
                        serve_authenticated_peer(peer, ctx).await;
                    }));
                }
            }
        }

        let _ = self.shutdown_tx.send(true);
        self.endpoint.close().await;

        if let Some(handle) = ipc_task {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
        for handle in conn_tasks {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }

        info!("natmux host runtime stopped");
        Ok(())
    }
}

#[derive(Clone)]
struct DispatcherContext {
    acl: Arc<RwLock<AclStore>>,
    pty: PtySubsystem,
    exec: ExecSubsystem,
    limits: Arc<PeerLimitTracker>,
    host_shutdown: watch::Receiver<bool>,
    next_stream_id: Arc<AtomicU64>,
}

async fn serve_authenticated_peer(peer: AuthenticatedPeer, ctx: DispatcherContext) {
    let peer_name = peer.name.clone();
    let peer_id = peer.endpoint_id;
    let peer_key = *peer_id.as_bytes();
    let conn = peer.connection.clone();
    let _control_keepalive = peer.control_stream;

    info!(peer = %peer_name, endpoint_id = %peer_id, role = %peer.role, "peer authenticated");

    let (conn_cancel_tx, conn_cancel_rx) = watch::channel(false);
    let mut host_shutdown = ctx.host_shutdown.clone();
    let close_conn = conn.clone();
    let cancel_tx_clone = conn_cancel_tx.clone();
    let close_watcher = tokio::spawn(async move {
        tokio::select! {
            _ = close_conn.closed() => {}
            _ = host_shutdown.changed() => {}
        }
        let _ = cancel_tx_clone.send(true);
    });

    let mut stream_tasks = Vec::new();

    loop {
        let mut cancel_wait = conn_cancel_rx.clone();
        let accepted = tokio::select! {
            changed = cancel_wait.changed() => {
                if changed.is_err() || *cancel_wait.borrow() {
                    break;
                }
                continue;
            }
            res = conn.inner().accept_bi() => res,
        };

        let (send, mut recv) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                debug!(peer = %peer_name, error = %err, "peer connection closed");
                break;
            }
        };

        let mut type_byte = [0u8; 1];
        match tokio::time::timeout(STREAM_OPEN_TIMEOUT, recv.read_exact(&mut type_byte)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                debug!(peer = %peer_name, error = %err, "failed to read stream type byte");
                continue;
            }
            Err(_) => {
                debug!(peer = %peer_name, "timed out reading stream type byte");
                continue;
            }
        }

        let stream_type = match StreamType::try_from(type_byte[0]) {
            Ok(st) => st,
            Err(_) => {
                let mut ctrl_send = FramedSendStream::new(send, StreamType::Control);
                let _ = send_control_rejected(
                    &mut ctrl_send,
                    ErrorCode::Unsupported,
                    format!("unsupported stream type 0x{:02x}", type_byte[0]),
                )
                .await;
                continue;
            }
        };

        if let Some(priority) = stream_type.priority() {
            let _ = send.set_priority(priority);
        }

        let framed_send = FramedSendStream::new(send, stream_type);
        let framed_recv = FramedRecvStream::new(recv, stream_type);

        stream_tasks.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());

        match stream_type {
            StreamType::Pty => {
                let ctx = ctx.clone();
                let cancel_rx = conn_cancel_rx.clone();
                let peer_name = peer_name.clone();
                stream_tasks.push(tokio::spawn(async move {
                    dispatch_pty_stream(peer_key, framed_send, framed_recv, &ctx, cancel_rx).await;
                    debug!(peer = %peer_name, "PTY stream task finished");
                }));
            }
            StreamType::Exec => {
                let ctx = ctx.clone();
                let cancel_rx = conn_cancel_rx.clone();
                let peer_name = peer_name.clone();
                stream_tasks.push(tokio::spawn(async move {
                    dispatch_exec_stream(peer_key, framed_send, framed_recv, &ctx, cancel_rx).await;
                    debug!(peer = %peer_name, "Exec stream task finished");
                }));
            }
            StreamType::Control => {
                let mut ctrl_send = framed_send;
                let _ = send_control_rejected(
                    &mut ctrl_send,
                    ErrorCode::Busy,
                    "control stream is already open",
                )
                .await;
            }
            other => {
                let mut ctrl_send = framed_send;
                let _ = send_control_rejected(
                    &mut ctrl_send,
                    ErrorCode::Unsupported,
                    format!("stream type `{other}` is not supported"),
                )
                .await;
            }
        }
    }

    let _ = conn_cancel_tx.send(true);
    conn.unregister_active();
    close_watcher.abort();
    for handle in stream_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
}

async fn dispatch_pty_stream(
    peer_key: [u8; 32],
    mut send: FramedSendStream,
    mut recv: FramedRecvStream,
    ctx: &DispatcherContext,
    cancel_rx: watch::Receiver<bool>,
) {
    if let Err((code, msg)) = check_peer_capability(&ctx.acl, &peer_key, Capability::Pty).await {
        let _ = send_pty_rejected(&mut send, code, msg).await;
        return;
    }

    let Some(_permit) = ctx.limits.try_acquire(peer_key, StreamLimitKind::Pty) else {
        let _ = send_pty_rejected(
            &mut send,
            ErrorCode::LimitExceeded,
            "maximum concurrent PTY sessions per peer exceeded",
        )
        .await;
        return;
    };

    let open = match tokio::time::timeout(STREAM_OPEN_TIMEOUT, recv.recv_raw()).await {
        Ok(Ok(Some(raw))) => match PtyFrame::from_raw(raw) {
            Ok(PtyFrame::Open(open)) => open,
            Ok(_) => {
                let _ = send_pty_rejected(
                    &mut send,
                    ErrorCode::InvalidArgument,
                    "expected PtyOpen as first frame",
                )
                .await;
                return;
            }
            Err(err) => {
                let _ =
                    send_pty_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string()).await;
                return;
            }
        },
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
            let _ = send_pty_rejected(
                &mut send,
                ErrorCode::InvalidArgument,
                "failed or timed out waiting for PtyOpen frame",
            )
            .await;
            return;
        }
    };

    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = ctx
        .pty
        .handle_stream(stream_id, open, send, recv, cancel_rx)
        .await
    {
        warn!(stream_id, error = %err, "PTY stream terminated with error");
    }
}

async fn dispatch_exec_stream(
    peer_key: [u8; 32],
    mut send: FramedSendStream,
    mut recv: FramedRecvStream,
    ctx: &DispatcherContext,
    cancel_rx: watch::Receiver<bool>,
) {
    if let Err((code, msg)) = check_peer_capability(&ctx.acl, &peer_key, Capability::Exec).await {
        let _ = send_exec_rejected(&mut send, code, msg).await;
        return;
    }

    let Some(_permit) = ctx.limits.try_acquire(peer_key, StreamLimitKind::Exec) else {
        let _ = send_exec_rejected(
            &mut send,
            ErrorCode::LimitExceeded,
            "maximum concurrent exec commands per peer exceeded",
        )
        .await;
        return;
    };

    let open = match tokio::time::timeout(STREAM_OPEN_TIMEOUT, recv.recv_raw()).await {
        Ok(Ok(Some(raw))) => match ExecFrame::from_raw(raw) {
            Ok(ExecFrame::Open(open)) => open,
            Ok(_) => {
                let _ = send_exec_rejected(
                    &mut send,
                    ErrorCode::InvalidArgument,
                    "expected ExecOpen as first frame",
                )
                .await;
                return;
            }
            Err(err) => {
                let _ = send_exec_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string())
                    .await;
                return;
            }
        },
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
            let _ = send_exec_rejected(
                &mut send,
                ErrorCode::InvalidArgument,
                "failed or timed out waiting for ExecOpen frame",
            )
            .await;
            return;
        }
    };

    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = ctx
        .exec
        .handle_stream(stream_id, open, send, recv, cancel_rx)
        .await
    {
        warn!(stream_id, error = %err, "Exec stream terminated with error");
    }
}

async fn check_peer_capability(
    acl: &Arc<RwLock<AclStore>>,
    peer_key: &[u8; 32],
    cap: Capability,
) -> Result<(), (ErrorCode, String)> {
    let guard = acl.read().await;
    let Some(entry) = guard
        .peers
        .iter()
        .find(|e| e.endpoint_id.as_bytes() == peer_key)
    else {
        return Err((
            ErrorCode::Unauthorized,
            "peer is no longer authorized in host ACL".to_owned(),
        ));
    };

    if !entry.role.has_capability(cap) {
        return Err((
            ErrorCode::Forbidden,
            format!("role `{}` lacks `{}` capability", entry.role, cap.as_str()),
        ));
    }
    Ok(())
}

async fn send_control_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    send.send_control(&ControlFrame::OpenRejected(OpenRejected::new(
        code, message,
    )))
    .await?;
    let _ = send.finish();
    Ok(())
}

#[derive(Clone, Copy)]
enum StreamLimitKind {
    Pty,
    Exec,
}

#[derive(Debug, Default)]
struct PeerCounts {
    pty: usize,
    exec: usize,
}

#[derive(Debug)]
struct PeerLimitTracker {
    max_pty: usize,
    max_exec: usize,
    counts: Mutex<HashMap<[u8; 32], PeerCounts>>,
}

impl PeerLimitTracker {
    fn new(max_pty: usize, max_exec: usize) -> Self {
        Self {
            max_pty,
            max_exec,
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        self: &Arc<Self>,
        peer_key: [u8; 32],
        kind: StreamLimitKind,
    ) -> Option<StreamPermit> {
        let mut guard = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(peer_key).or_default();
        match kind {
            StreamLimitKind::Pty => {
                if entry.pty >= self.max_pty {
                    return None;
                }
                entry.pty += 1;
            }
            StreamLimitKind::Exec => {
                if entry.exec >= self.max_exec {
                    return None;
                }
                entry.exec += 1;
            }
        }
        Some(StreamPermit {
            tracker: Arc::clone(self),
            peer_key,
            kind,
        })
    }

    fn release(&self, peer_key: [u8; 32], kind: StreamLimitKind) {
        let mut guard = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&peer_key) {
            match kind {
                StreamLimitKind::Pty => entry.pty = entry.pty.saturating_sub(1),
                StreamLimitKind::Exec => entry.exec = entry.exec.saturating_sub(1),
            }
            if entry.pty == 0 && entry.exec == 0 {
                guard.remove(&peer_key);
            }
        }
    }
}

struct StreamPermit {
    tracker: Arc<PeerLimitTracker>,
    peer_key: [u8; 32],
    kind: StreamLimitKind,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        self.tracker.release(self.peer_key, self.kind);
    }
}
