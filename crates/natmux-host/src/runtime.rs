//! Host runtime, QUIC connection/stream dispatcher, capability checks, and per-peer limits.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use natmux_net::{
    AclStore, ActiveConnectionRegistry, AuthenticatedPeer, ConfigPaths, EndpointConfig,
    ExecPolicyConfig, FramedRecvStream, FramedSendStream, HostConfig, HostHandshakeGate, HostState,
    NatmuxConnection, NatmuxEndpoint, PairingManager, PeersStore, PersonalAccount, SupportInvite,
    host_handshake, init_host_state,
};
use natmux_proto::constants::HELLO_TIMEOUT_SECS;
use natmux_proto::wire::control::{ConnError, ControlFrame, OpenAccepted, OpenRejected};
use natmux_proto::wire::exec::{ExecFrame, ExecShell};
use natmux_proto::wire::fs::FsFrame;
use natmux_proto::wire::local_ipc::ConfirmationKind;
use natmux_proto::wire::pty::PtyFrame;
use natmux_proto::wire::screen::ScreenFrame;
use natmux_proto::{Capability, ErrorCode, ProtoError, RawFrame, Role, StreamType};
use tokio::sync::{RwLock, watch};
use tracing::{debug, info, warn};

use crate::audio::AudioSubsystem;
use crate::audit::{AuditEventKind, AuditLogger};
use crate::clipboard::ClipboardSubsystem;
use crate::confirm::{ApprovalRejectReason, ConfirmationGate, DEFAULT_APPROVAL_TIMEOUT};
use crate::error::HostError;
use crate::exec::{ExecSubsystem, check_exec_policy, host_oem_codepage, send_exec_rejected};
use crate::fs::{FsSubsystem, send_fs_rejected};
use crate::ipc::{HostIpcContext, HostIpcEndpoint, HostIpcServer};
use crate::pty::{PtySessionRegistry, PtySubsystem, send_pty_rejected};
use crate::screen::{ScreenSubsystem, enable_per_monitor_dpi_aware_v2, send_screen_rejected};
use crate::tray::HostTrayHandle;
use crate::upgrade::{UpgradeManager, cleanup_upgrade_artifacts, welcome_features};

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

/// Complete v0.2 host runtime owning the QUIC endpoint, handshake gate, IPC server, and subsystems.
pub struct HostRuntime {
    paths: ConfigPaths,
    config: HostConfig,
    shared_config: Arc<RwLock<HostConfig>>,
    endpoint: NatmuxEndpoint,
    gate: HostHandshakeGate,
    acl: Arc<RwLock<AclStore>>,
    pairing: Arc<PairingManager>,
    pty: PtySubsystem,
    exec: ExecSubsystem,
    fs: FsSubsystem,
    screen: ScreenSubsystem,
    audio: AudioSubsystem,
    clipboard: ClipboardSubsystem,
    upgrade: UpgradeManager,
    audit: AuditLogger,
    confirm: Arc<ConfirmationGate>,
    enable_tray: bool,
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
        enable_per_monitor_dpi_aware_v2();
        let endpoint = NatmuxEndpoint::bind(endpoint_cfg).await?;
        let acl = Arc::new(RwLock::new(state.acl));
        let pairing = Arc::new(PairingManager::new());
        let shared_config = Arc::new(RwLock::new(state.config.clone()));
        let audit = AuditLogger::open(state.paths.audit_log())?;
        let detach_grace = state.config.limits.detach_grace_duration()?;

        let account = PersonalAccount::load(&state.paths)?;
        let peers_store = if account.is_some() {
            Some(Arc::new(RwLock::new(PeersStore::load_or_init(
                &state.paths.peers(),
            )?)))
        } else {
            None
        };

        let gate = HostHandshakeGate::from_host_config(
            &state.config,
            Arc::clone(&acl),
            Some(state.paths.acl()),
            Arc::clone(&pairing),
        )
        .with_shared_host_config(Arc::clone(&shared_config))
        .with_account(
            account,
            Some(endpoint.id()),
            peers_store,
            Some(state.paths.peers()),
        )
        .with_oem_codepage(host_oem_codepage())
        .with_features(welcome_features());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let limits = Arc::new(PeerLimitTracker::new(
            state.config.limits.max_pty_per_peer,
            state.config.limits.max_exec_per_peer,
        ));
        let pty_registry = Arc::new(PtySessionRegistry::new(detach_grace));
        let pty = PtySubsystem::with_registry(state.config.shells.clone(), pty_registry)
            .with_config_dir(state.paths.dir().to_path_buf());
        let exec = ExecSubsystem::new(state.config.shells.clone());
        let fs = FsSubsystem::new(state.config.fs.clone()).with_audit(audit.clone());
        let screen = ScreenSubsystem::new(state.config.screen.clone()).with_audit(audit.clone());
        let audio = AudioSubsystem::new().with_audit(audit.clone());
        let clipboard = ClipboardSubsystem::new();
        let target_binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("natmux"));
        cleanup_upgrade_artifacts(&target_binary);
        // On Windows the `.updater.exe` process may still be exiting/verifying health for a few
        // seconds after spawning us, so retry cleanup shortly after startup.
        let cleanup_bin = target_binary.clone();
        tokio::spawn(async move {
            for delay in [1_u64, 3, 8] {
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                cleanup_upgrade_artifacts(&cleanup_bin);
            }
        });
        let upgrade = UpgradeManager::new(
            target_binary,
            state.paths.dir().to_path_buf(),
            Arc::new(audit.clone()),
        );

        let confirm = ConfirmationGate::new();

        let ipc_server = match HostIpcServer::bind(
            &state.paths,
            HostIpcContext {
                endpoint: endpoint.clone(),
                host_config: Arc::clone(&shared_config),
                host_config_path: state.paths.host_config(),
                acl: Arc::clone(&acl),
                acl_path: state.paths.acl(),
                pairing: Arc::clone(&pairing),
                pty: pty.clone(),
                audit: Some(audit.clone()),
                confirm: Arc::clone(&confirm),
                shutdown_tx: shutdown_tx.clone(),
                upgrade: Some(upgrade.clone()),
            },
        ) {
            Ok(server) => server,
            Err(err) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                return Err(err);
            }
        };

        Ok(Self {
            paths: state.paths,
            config: state.config,
            shared_config,
            endpoint,
            gate,
            acl,
            pairing,
            pty,
            exec,
            fs,
            screen,
            audio,
            clipboard,
            upgrade,
            audit,
            confirm,
            enable_tray: false,
            limits,
            ipc_server: Some(ipc_server),
            shutdown_tx,
            shutdown_rx,
            next_stream_id: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Enables or disables the Windows system tray approver/indicator for this runtime.
    #[must_use]
    pub fn with_tray(mut self, enabled: bool) -> Self {
        self.enable_tray = enabled;
        self
    }

    /// Returns a shared reference to the interactive [`ConfirmationGate`].
    #[must_use]
    pub fn confirmation_gate(&self) -> Arc<ConfirmationGate> {
        Arc::clone(&self.confirm)
    }

    /// Returns the shared live host configuration store.
    #[must_use]
    pub fn shared_config(&self) -> &Arc<RwLock<HostConfig>> {
        &self.shared_config
    }

    /// Returns the shared [`PtySubsystem`] and session registry.
    #[must_use]
    pub fn pty(&self) -> &PtySubsystem {
        &self.pty
    }

    /// Returns the structured [`AuditLogger`].
    #[must_use]
    pub fn audit(&self) -> &AuditLogger {
        &self.audit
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

        let _tray = if self.enable_tray {
            let screen_for_tray = self.screen.clone();
            let shutdown_for_tray = self.shutdown_tx.clone();
            Some(HostTrayHandle::spawn(
                Arc::clone(&self.confirm),
                self.screen.active_label_handle(),
                Arc::new(move || screen_for_tray.disconnect_active()),
                Arc::new(move || {
                    let _ = shutdown_for_tray.send(true);
                }),
                self.shutdown_rx.clone(),
            ))
        } else {
            None
        };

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
                        fs: self.fs.clone(),
                        screen: self.screen.clone(),
                        audio: self.audio.clone(),
                        clipboard: self.clipboard.clone(),
                        upgrade: self.upgrade.clone(),
                        shared_config: Arc::clone(&self.shared_config),
                        audit: self.audit.clone(),
                        confirm: Arc::clone(&self.confirm),
                        limits: Arc::clone(&self.limits),
                        host_shutdown: self.shutdown_rx.clone(),
                        next_stream_id: Arc::clone(&self.next_stream_id),
                    };
                    let confirm_connect = self.config.confirm_connect;

                    conn_tasks.push(tokio::spawn(async move {
                        let conn = match endpoint.finish_incoming(incoming).await {
                            Ok(conn) => conn,
                            Err(err) => {
                                debug!(error = %err, "incoming QUIC handshake failed");
                                return;
                            }
                        };
                        let mut peer = match host_handshake(conn, &gate).await {
                            Ok(peer) => peer,
                            Err(err) => {
                                debug!(error = %err, "host control handshake rejected peer");
                                return;
                            }
                        };
                        if confirm_connect
                            && let Err(reason) = ctx
                                .confirm
                                .request_approval(
                                    ConfirmationKind::Connect,
                                    &peer.name,
                                    &peer.endpoint_id.to_string(),
                                    "incoming connection",
                                    DEFAULT_APPROVAL_TIMEOUT,
                                )
                                .await
                        {
                            let msg = format_approval_rejection("connection", reason);
                            ctx.audit.record(
                                Some(&peer.endpoint_id.to_string()),
                                Some(&peer.name),
                                AuditEventKind::Connection {
                                    accepted: false,
                                    detail: msg.clone(),
                                },
                            );
                            let _ = peer
                                .control_stream
                                .send_control(&ControlFrame::ConnError(ConnError {
                                    code: ErrorCode::Forbidden as u32,
                                    message: msg,
                                }))
                                .await;
                            peer.connection.close(b"connection approval denied");
                            return;
                        }
                        ctx.audit.record(
                            Some(&peer.endpoint_id.to_string()),
                            Some(&peer.name),
                            AuditEventKind::Connection {
                                accepted: true,
                                detail: format!("role={} auth={:?}", peer.role, peer.auth_source),
                            },
                        );
                        serve_authenticated_peer(peer, ctx).await;
                    }));
                }
            }
        }

        let _ = self.shutdown_tx.send(true);
        self.pty.registry().shutdown_all();
        if let Some(handle) = ipc_task {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.close()).await;

        for handle in conn_tasks {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }

        info!("natmux host runtime stopped");
        Ok(())
    }
}

/// Connects outbound to an operator/bot described by `invite`, registers the single-use
/// ephemeral secret strictly in memory (never modifying `acl.toml`), sends the opaque
/// `StreamType::Support` routing tag, and serves the authenticated session until disconnect,
/// TTL expiration, or `shutdown_rx`.
pub async fn run_reverse_support(
    paths: &ConfigPaths,
    invite: &SupportInvite,
    loopback: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), HostError> {
    enable_per_monitor_dpi_aware_v2();
    let mut state = init_host_state(paths)?;
    state.config.apply_env_overrides()?;
    let endpoint_cfg = if loopback {
        EndpointConfig::loopback(state.secret_key.clone())
    } else {
        EndpointConfig::from_host_config(state.secret_key.clone(), &state.config)?
    };
    let endpoint = NatmuxEndpoint::bind(endpoint_cfg).await?;
    let acl = Arc::new(RwLock::new(AclStore::default()));
    let pairing = Arc::new(PairingManager::new());
    pairing.create_fixed_ticket_with_options(
        invite.offer_secret,
        invite.role,
        Some(Duration::from_secs(60)),
        true,
        invite.session_ttl_secs.map(Duration::from_secs),
    );
    let shared_config = Arc::new(RwLock::new(state.config.clone()));
    let audit = AuditLogger::open(state.paths.audit_log())?;
    let detach_grace = state.config.limits.detach_grace_duration()?;

    let gate = HostHandshakeGate::from_host_config(
        &state.config,
        Arc::clone(&acl),
        None,
        Arc::clone(&pairing),
    )
    .with_shared_host_config(Arc::clone(&shared_config))
    .with_oem_codepage(host_oem_codepage())
    .with_features(welcome_features());

    let (local_shutdown_tx, local_shutdown_rx) = watch::channel(false);
    let limits = Arc::new(PeerLimitTracker::new(
        state.config.limits.max_pty_per_peer,
        state.config.limits.max_exec_per_peer,
    ));
    let pty_registry = Arc::new(PtySessionRegistry::new(detach_grace));
    let pty = PtySubsystem::with_registry(state.config.shells.clone(), pty_registry)
        .with_config_dir(state.paths.dir().to_path_buf());
    let exec = ExecSubsystem::new(state.config.shells.clone());
    let fs = FsSubsystem::new(state.config.fs.clone()).with_audit(audit.clone());
    let screen = ScreenSubsystem::new(state.config.screen.clone()).with_audit(audit.clone());
    let audio = AudioSubsystem::new().with_audit(audit.clone());
    let clipboard = ClipboardSubsystem::new();
    let target_binary = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("natmux"));
    let upgrade = UpgradeManager::new(
        target_binary,
        state.paths.dir().to_path_buf(),
        Arc::new(audit.clone()),
    );
    let confirm = ConfirmationGate::new();

    let ctx = DispatcherContext {
        acl: Arc::clone(&acl),
        pty: pty.clone(),
        exec,
        fs,
        screen: screen.clone(),
        audio,
        clipboard,
        upgrade,
        shared_config,
        audit: audit.clone(),
        confirm,
        limits,
        host_shutdown: local_shutdown_rx,
        next_stream_id: Arc::new(AtomicU64::new(1)),
    };

    let conn = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                let _ = local_shutdown_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                return Ok(());
            }
            unreachable!()
        }
        res = endpoint.connect(invite.to_endpoint_addr(), Duration::from_secs(20)) => match res {
            Ok(conn) => conn,
            Err(err) => {
                let _ = local_shutdown_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                return Err(err.into());
            }
        },
    };

    let mut support_uni = match conn.open_uni_stream(StreamType::Support).await {
        Ok(u) => u,
        Err(err) => {
            let _ = local_shutdown_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
            let msg = err.to_string();
            if msg.contains("unknown or expired support offer") {
                return Err(HostError::IpcRejected {
                    code: ErrorCode::Unauthorized,
                    message: "unknown or expired support offer".to_owned(),
                });
            }
            return Err(err.into());
        }
    };
    if let Err(err) = support_uni.send_raw(0x01, &invite.offer_tag()).await {
        let _ = local_shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
        return Err(err.into());
    }
    if let Err(err) = support_uni.finish() {
        let _ = local_shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
        return Err(err.into());
    }

    let peer = tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_err() || *shutdown_rx.borrow() {
                conn.close(b"support session cancelled");
                let _ = local_shutdown_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                return Ok(());
            }
            unreachable!()
        }
        res = host_handshake(conn.clone(), &gate) => match res {
            Ok(peer) => peer,
            Err(err) => {
                let _ = local_shutdown_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                let msg = err.to_string();
                if msg.contains("unknown or expired support offer") {
                    return Err(HostError::IpcRejected {
                        code: ErrorCode::Unauthorized,
                        message: "unknown or expired support offer".to_owned(),
                    });
                }
                return Err(err.into());
            }
        },
    };

    audit.record(
        Some(&peer.endpoint_id.to_string()),
        Some(&peer.name),
        AuditEventKind::Connection {
            accepted: true,
            detail: format!("reverse_support role={} label={}", peer.role, invite.label),
        },
    );

    let forward_tx = local_shutdown_tx.clone();
    let cancel_task = tokio::spawn(async move {
        if shutdown_rx.changed().await.is_ok() && *shutdown_rx.borrow() {
            let _ = forward_tx.send(true);
        }
    });

    serve_authenticated_peer(peer, ctx).await;

    cancel_task.abort();
    let _ = local_shutdown_tx.send(true);
    pty.registry().shutdown_all();
    screen.disconnect_active();
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    Ok(())
}

#[derive(Clone)]
struct DispatcherContext {
    acl: Arc<RwLock<AclStore>>,
    pty: PtySubsystem,
    exec: ExecSubsystem,
    fs: FsSubsystem,
    screen: ScreenSubsystem,
    audio: AudioSubsystem,
    clipboard: ClipboardSubsystem,
    upgrade: UpgradeManager,
    shared_config: Arc<RwLock<HostConfig>>,
    audit: AuditLogger,
    confirm: Arc<ConfirmationGate>,
    limits: Arc<PeerLimitTracker>,
    host_shutdown: watch::Receiver<bool>,
    next_stream_id: Arc<AtomicU64>,
}

fn format_approval_rejection(action: &str, reason: ApprovalRejectReason) -> String {
    match reason {
        ApprovalRejectReason::NoApprover => {
            format!("{action} rejected: no interactive approver is running on the host")
        }
        ApprovalRejectReason::Denied => format!("{action} denied by host operator"),
        ApprovalRejectReason::TimedOut => format!("{action} approval timed out on the host"),
    }
}

async fn serve_authenticated_peer(peer: AuthenticatedPeer, ctx: DispatcherContext) {
    let peer_name = peer.name.clone();
    let peer_id = peer.endpoint_id;
    let peer_key = *peer_id.as_bytes();
    let conn = peer.connection.clone();
    let _control_keepalive = peer.control_stream;
    let is_ephemeral = peer.ephemeral;
    let session_ttl = peer.session_ttl;

    info!(
        peer = %peer_name,
        endpoint_id = %peer_id,
        role = %peer.role,
        ephemeral = is_ephemeral,
        session_ttl_secs = session_ttl.map(|d| d.as_secs()),
        "peer authenticated"
    );

    let (conn_cancel_tx, conn_cancel_rx) = watch::channel(false);
    let mut host_shutdown = ctx.host_shutdown.clone();
    let close_conn = conn.clone();
    let cancel_tx_clone = conn_cancel_tx.clone();
    let close_watcher = tokio::spawn(async move {
        match session_ttl {
            Some(ttl) => {
                tokio::select! {
                    _ = close_conn.closed() => {}
                    _ = host_shutdown.changed() => {}
                    _ = tokio::time::sleep(ttl) => {
                        close_conn.close_with_error(
                            ErrorCode::Unauthorized,
                            "ephemeral session TTL expired",
                        );
                    }
                }
            }
            None => {
                tokio::select! {
                    _ = close_conn.closed() => {}
                    _ = host_shutdown.changed() => {}
                }
            }
        }
        let _ = cancel_tx_clone.send(true);
    });

    let mut stream_tasks = Vec::new();

    loop {
        let mut cancel_wait = conn_cancel_rx.clone();
        tokio::select! {
            changed = cancel_wait.changed() => {
                if changed.is_err() || *cancel_wait.borrow() {
                    break;
                }
                continue;
            }
            res = conn.accept_uni_stream() => {
                let mut uni = match res {
                    Ok(uni) => uni,
                    Err(err) => {
                        debug!(peer = %peer_name, error = %err, "peer uni stream accept closed");
                        break;
                    }
                };
                stream_tasks.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
                if uni.stream_type() == StreamType::Input {
                    let ctx = ctx.clone();
                    let cancel_rx = conn_cancel_rx.clone();
                    let peer_name = peer_name.clone();
                    stream_tasks.push(tokio::spawn(async move {
                        if let Err((code, _)) =
                            lookup_peer_capability(&ctx.acl, &peer_key, Capability::ScreenControl)
                                .await
                        {
                            let _ = uni.stop(code);
                            return;
                        }
                        if let Err(err) = ctx.screen.handle_input_stream(uni, cancel_rx).await {
                            debug!(peer = %peer_name, error = %err, "input stream failed");
                        }
                    }));
                } else {
                    let _ = uni.stop(ErrorCode::Unsupported);
                }
            }
            res = conn.read_datagram() => {
                if let Ok(raw) = res
                    && raw.first() == Some(&natmux_proto::wire::INPUT_DATAGRAM_TAG)
                    && let Ok(pkt) = natmux_proto::wire::MouseRelDatagram::decode_datagram(&raw)
                    && lookup_peer_capability(&ctx.acl, &peer_key, Capability::ScreenControl)
                        .await
                        .is_ok()
                {
                    ctx.screen
                        .handle_mouse_rel_datagram(&pkt.session_id, pkt.dx, pkt.dy);
                }
            }
            res = conn.inner().accept_bi() => {
                let (send, mut recv) = match res {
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
                        drop(recv);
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
                    StreamType::Fs => {
                        let ctx = ctx.clone();
                        let cancel_rx = conn_cancel_rx.clone();
                        let peer_name = peer_name.clone();
                        stream_tasks.push(tokio::spawn(async move {
                            dispatch_fs_stream(peer_key, framed_send, framed_recv, &ctx, cancel_rx).await;
                            debug!(peer = %peer_name, "Fs stream task finished");
                        }));
                    }
                    StreamType::Screen => {
                        let ctx = ctx.clone();
                        let conn = conn.clone();
                        let cancel_rx = conn_cancel_rx.clone();
                        let peer_name = peer_name.clone();
                        stream_tasks.push(tokio::spawn(async move {
                            dispatch_screen_stream(
                                peer_key,
                                conn,
                                framed_send,
                                framed_recv,
                                &ctx,
                                cancel_rx,
                            )
                            .await;
                            debug!(peer = %peer_name, "Screen stream task finished");
                        }));
                    }
                    StreamType::Upgrade => {
                        let ctx = ctx.clone();
                        let cancel_rx = conn_cancel_rx.clone();
                        let peer_name = peer_name.clone();
                        stream_tasks.push(tokio::spawn(async move {
                            let mut ctrl_send = framed_send;
                            if let Err((code, msg)) = lookup_peer_capability(
                                &ctx.acl,
                                &peer_key,
                                Capability::HostUpgrade,
                            )
                            .await
                            {
                                if let Ok(bytes) = natmux_proto::wire::UpgradeFrame::Rejected(
                                    natmux_proto::wire::OpenRejected {
                                        code: code.as_u32(),
                                        message: msg,
                                    },
                                )
                                .encode_to_bytes()
                                {
                                    let _ = ctrl_send.send_encoded(&bytes).await;
                                }
                                return;
                            }
                            let cfg = ctx.shared_config.read().await.clone();
                            ctx.upgrade
                                .handle_stream(ctrl_send, framed_recv, &cfg, &peer_name, cancel_rx)
                                .await;
                        }));
                    }
                    StreamType::Clipboard => {
                        let ctx = ctx.clone();
                        let cancel_rx = conn_cancel_rx.clone();
                        let peer_name = peer_name.clone();
                        stream_tasks.push(tokio::spawn(async move {
                            let mut ctrl_send = framed_send;
                            let mut ctrl_recv = framed_recv;
                            if let Err((code, msg)) =
                                lookup_peer_capability(&ctx.acl, &peer_key, Capability::Clipboard).await
                            {
                                let _ = send_control_rejected(&mut ctrl_send, code, msg).await;
                                return;
                            }
                            let Ok(Some(first_raw)) = ctrl_recv.recv_raw().await else {
                                return;
                            };
                            if first_raw.tag != 0x01 {
                                let _ = send_control_rejected(
                                    &mut ctrl_send,
                                    ErrorCode::InvalidArgument,
                                    "expected TAG_OPEN on Clipboard stream",
                                )
                                .await;
                                return;
                            }
                            let Ok(acc_bytes) = PtyFrame::Accepted(OpenAccepted {
                                stream_id: 1,
                                detail: "clipboard".to_owned(),
                            })
                            .encode_to_bytes() else {
                                return;
                            };
                            if ctrl_send.send_encoded(&acc_bytes).await.is_err() {
                                return;
                            }
                            if let Err(err) = ctx
                                .clipboard
                                .handle_stream(ctrl_send, ctrl_recv, cancel_rx)
                                .await
                            {
                                debug!(peer = %peer_name, error = %err, "Clipboard stream ended");
                            }
                        }));
                    }
                    StreamType::Audio => {
                        let ctx = ctx.clone();
                        let cancel_rx = conn_cancel_rx.clone();
                        let peer_name = peer_name.clone();
                        let conn_clone = conn.clone();
                        stream_tasks.push(tokio::spawn(async move {
                            let mut ctrl_send = framed_send;
                            let peer_ctx = match lookup_peer_capability(
                                &ctx.acl,
                                &peer_key,
                                Capability::Audio,
                            )
                            .await
                            {
                                Ok(p) => p,
                                Err((code, msg)) => {
                                    let _ = send_control_rejected(&mut ctrl_send, code, msg).await;
                                    return;
                                }
                            };
                            let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
                            if let Err(err) = ctx
                                .audio
                                .handle_audio_stream(
                                    stream_id,
                                    &peer_ctx.id,
                                    &peer_ctx.name,
                                    conn_clone,
                                    ctrl_send,
                                    framed_recv,
                                    cancel_rx,
                                )
                                .await
                            {
                                debug!(peer = %peer_name, error = %err, "Audio stream ended");
                            }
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
                        drop(framed_recv);
                    }
                    other => {
                        let mut ctrl_send = framed_send;
                        let _ = send_control_rejected(
                            &mut ctrl_send,
                            ErrorCode::Unsupported,
                            format!("stream type `{other}` is not supported"),
                        )
                        .await;
                        drop(framed_recv);
                    }
                }
            }
        }
    }

    let _ = conn_cancel_tx.send(true);
    conn.unregister_active();
    close_watcher.abort();
    for handle in stream_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
    if is_ephemeral {
        let mut acl = ctx.acl.write().await;
        if acl.remove_ephemeral(&peer_id) {
            info!(peer = %peer_name, endpoint_id = %peer_id, "removed ephemeral peer on disconnect");
        }
    }
}

async fn read_open_frame<T>(
    recv: &mut FramedRecvStream,
    expected_name: &str,
    extract: impl FnOnce(RawFrame) -> Result<Option<T>, ProtoError>,
) -> Result<T, (ErrorCode, String)> {
    match tokio::time::timeout(STREAM_OPEN_TIMEOUT, recv.recv_raw()).await {
        Ok(Ok(Some(raw))) => match extract(raw) {
            Ok(Some(open)) => Ok(open),
            Ok(None) => Err((
                ErrorCode::InvalidArgument,
                format!("expected {expected_name} as first frame"),
            )),
            Err(err) => Err((ErrorCode::InvalidArgument, err.to_string())),
        },
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => Err((
            ErrorCode::InvalidArgument,
            format!("failed or timed out waiting for {expected_name} frame"),
        )),
    }
}

async fn dispatch_pty_stream(
    peer_key: [u8; 32],
    mut send: FramedSendStream,
    mut recv: FramedRecvStream,
    ctx: &DispatcherContext,
    cancel_rx: watch::Receiver<bool>,
) {
    // Read first PTY frame (`PtyOpen` or `ListSessions`) before rejecting.
    let first =
        match read_open_frame(
            &mut recv,
            "PtyOpen/ListSessions",
            |raw| match PtyFrame::from_raw(raw)? {
                PtyFrame::Open(open) => Ok(Some(Ok(open))),
                PtyFrame::ListSessions => Ok(Some(Err(()))),
                _ => Ok(None),
            },
        )
        .await
        {
            Ok(frame) => frame,
            Err((code, msg)) => {
                let _ = send_pty_rejected(&mut send, code, msg).await;
                return;
            }
        };

    let peer_ctx = match lookup_peer_capability(&ctx.acl, &peer_key, Capability::Pty).await {
        Ok(p) => p,
        Err((code, msg)) => {
            let _ = send_pty_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    let open = match first {
        Ok(open) => open,
        Err(()) => {
            let accepted = PtyFrame::Accepted(OpenAccepted {
                stream_id,
                detail: "sessions".to_owned(),
            });
            let list = PtyFrame::SessionsList(ctx.pty.registry().list_sessions());
            if let Ok(a_bytes) = accepted.encode_to_bytes()
                && send.send_encoded(&a_bytes).await.is_ok()
                && let Ok(l_bytes) = list.encode_to_bytes()
            {
                let _ = send.send_encoded(&l_bytes).await;
            }
            let _ = send.finish();
            return;
        }
    };

    let Some(_permit) = ctx.limits.try_acquire(peer_key, StreamLimitKind::Pty) else {
        let _ = send_pty_rejected(
            &mut send,
            ErrorCode::LimitExceeded,
            "maximum concurrent PTY sessions per peer exceeded",
        )
        .await;
        return;
    };

    let is_new_session = open
        .attach_session_id
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty);
    if is_new_session && ctx.pty.registry().live_count_for_peer(&peer_key) >= ctx.limits.max_pty {
        let _ = send_pty_rejected(
            &mut send,
            ErrorCode::LimitExceeded,
            "maximum concurrent PTY sessions per peer exceeded",
        )
        .await;
        return;
    }

    ctx.audit.record(
        Some(&peer_ctx.id),
        Some(&peer_ctx.name),
        AuditEventKind::StreamOpen {
            stream_type: "pty".to_owned(),
            detail: open
                .attach_session_id
                .clone()
                .unwrap_or_else(|| open.shell.clone()),
        },
    );

    if let Err(err) = ctx
        .pty
        .handle_stream_for_peer(stream_id, open, Some(peer_key), send, recv, cancel_rx)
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
    // Read `ExecOpen` before sending any rejection so the client's write does not race `STOP_SENDING`.
    let open = match read_open_frame(&mut recv, "ExecOpen", |raw| {
        match ExecFrame::from_raw(raw)? {
            ExecFrame::Open(open) => Ok(Some(open)),
            _ => Ok(None),
        }
    })
    .await
    {
        Ok(open) => open,
        Err((code, msg)) => {
            let _ = send_exec_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let peer_ctx = match lookup_peer_capability(&ctx.acl, &peer_key, Capability::Exec).await {
        Ok(p) => p,
        Err((code, msg)) => {
            let _ = send_exec_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let requested_shell = open.shell_kind().unwrap_or(ExecShell::Default);
    let resolved_shell = ctx
        .exec
        .resolve_shell(requested_shell)
        .unwrap_or(requested_shell);
    let policy_allowed = check_exec_policy(&peer_ctx.exec_policy, resolved_shell, &open).is_ok();
    let command_text = open.command.clone().unwrap_or_else(|| open.argv.join(" "));

    ctx.audit.record(
        Some(&peer_ctx.id),
        Some(&peer_ctx.name),
        AuditEventKind::Exec {
            shell: resolved_shell.as_str().to_owned(),
            command: command_text,
            role: peer_ctx.role.as_str().to_owned(),
            allowed: policy_allowed,
        },
    );

    if let Err((code, msg)) = check_exec_policy(&peer_ctx.exec_policy, resolved_shell, &open) {
        let _ = send_exec_rejected(&mut send, code, msg).await;
        return;
    }

    if matches!(peer_ctx.exec_policy, ExecPolicyConfig::Ask) {
        let detail = open.command.clone().unwrap_or_else(|| open.argv.join(" "));
        if let Err(reason) = ctx
            .confirm
            .request_approval(
                ConfirmationKind::ExecCommand,
                &peer_ctx.name,
                &peer_ctx.id,
                &detail,
                DEFAULT_APPROVAL_TIMEOUT,
            )
            .await
        {
            let _ = send_exec_rejected(
                &mut send,
                ErrorCode::Forbidden,
                format_approval_rejection("exec command", reason),
            )
            .await;
            return;
        }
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

    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = ctx
        .exec
        .handle_stream_with_policy(
            stream_id,
            open,
            &peer_ctx.exec_policy,
            send,
            recv,
            cancel_rx,
        )
        .await
    {
        warn!(stream_id, error = %err, "Exec stream terminated with error");
    }
}

async fn dispatch_screen_stream(
    peer_key: [u8; 32],
    conn: NatmuxConnection,
    mut send: FramedSendStream,
    mut recv: FramedRecvStream,
    ctx: &DispatcherContext,
    cancel_rx: watch::Receiver<bool>,
) {
    let open = match read_open_frame(&mut recv, "ScreenOpen", |raw| match ScreenFrame::from_raw(
        raw,
    )? {
        ScreenFrame::Open(open) => Ok(Some(open)),
        _ => Ok(None),
    })
    .await
    {
        Ok(open) => open,
        Err((code, msg)) => {
            let _ = send_screen_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let peer_ctx = match lookup_peer_capability(&ctx.acl, &peer_key, Capability::ScreenView).await {
        Ok(p) => p,
        Err((code, msg)) => {
            let _ = send_screen_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = ctx
        .screen
        .handle_screen_stream(
            stream_id,
            open,
            &peer_ctx.id,
            &peer_ctx.name,
            peer_ctx.role,
            conn,
            send,
            recv,
            cancel_rx,
        )
        .await
    {
        warn!(stream_id, error = %err, "Screen stream terminated with error");
    }
}

async fn dispatch_fs_stream(
    peer_key: [u8; 32],
    mut send: FramedSendStream,
    mut recv: FramedRecvStream,
    ctx: &DispatcherContext,
    cancel_rx: watch::Receiver<bool>,
) {
    let open = match read_open_frame(&mut recv, "FsOpen", |raw| match FsFrame::from_raw(raw)? {
        FsFrame::Open(open) => Ok(Some(open)),
        _ => Ok(None),
    })
    .await
    {
        Ok(open) => open,
        Err((code, msg)) => {
            let _ = send_fs_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let op = match open.op() {
        Ok(op) => op,
        Err(err) => {
            let _ = send_fs_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string()).await;
            return;
        }
    };
    let req_cap = FsSubsystem::required_capability(op);

    let peer_ctx = match lookup_peer_capability(&ctx.acl, &peer_key, req_cap).await {
        Ok(p) => p,
        Err((code, msg)) => {
            let _ = send_fs_rejected(&mut send, code, msg).await;
            return;
        }
    };

    let policy = ctx.fs.policy_for_audited_peer(
        peer_ctx.role,
        peer_ctx.fs_roots,
        peer_ctx.id,
        peer_ctx.name,
    );
    let stream_id = ctx.next_stream_id.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = ctx
        .fs
        .handle_stream(stream_id, open, &policy, send, recv, cancel_rx)
        .await
    {
        warn!(stream_id, error = %err, "Fs stream terminated with error");
    }
}

struct PeerAclSnapshot {
    id: String,
    name: String,
    role: Role,
    fs_roots: Option<std::collections::BTreeMap<String, std::path::PathBuf>>,
    exec_policy: ExecPolicyConfig,
}

async fn lookup_peer_capability(
    acl: &Arc<RwLock<AclStore>>,
    peer_key: &[u8; 32],
    cap: Capability,
) -> Result<PeerAclSnapshot, (ErrorCode, String)> {
    let guard = acl.read().await;
    let Some(entry) = guard
        .peers
        .iter()
        .chain(guard.ephemeral_peers.iter())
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
    Ok(PeerAclSnapshot {
        id: entry.endpoint_id.to_string(),
        name: entry.name.clone(),
        role: entry.role,
        fs_roots: entry.fs_roots.clone(),
        exec_policy: entry.exec_policy.clone().unwrap_or_default(),
    })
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
