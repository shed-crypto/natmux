//! Host local IPC server and client/offline ACL helpers.
//!
//! Uses a current-user-scoped Named Pipe on Windows and a `0o600` Unix domain socket on Unix,
//! with paths derived deterministically from [`ConfigPaths`] so isolated multi-node tests
//! never collide on a global endpoint.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use natmux_net::{
    AclStore, ConfigPaths, HostConfig, NatmuxEndpoint, PairingManager, PairingTicket,
    clear_host_password as net_clear_host_password, set_host_password as net_set_host_password,
};
use natmux_proto::constants::{MAX_CONTROL_FRAME, MAX_PTY_FRAME};
use natmux_proto::wire::local_ipc::{
    HostAttachPtyRequest, HostClearPasswordRequest, HostListSessionsRequest, HostPairRequest,
    HostPairResponse, HostPeerInfo, HostPeersListRequest, HostPeersListResponse,
    HostPendingConfirmationsRequest, HostPendingConfirmationsResponse, HostPtyEventsRequest,
    HostPtyEventsResponse, HostRespondConfirmationRequest, HostRevokeRequest,
    HostSetPasswordRequest, HostSetRoleRequest, HostStopRequest, HostUpgradeStatusRequest,
    LocalIpcFrame, LocalRequest, LocalResponse, PendingConfirmationInfo, StreamOpenedResponse,
    local_request, local_response,
};
use natmux_proto::wire::pty::{PtyFrame, PtySessionsList, PtySnapshot};
use natmux_proto::{ErrorCode, FrameDecoder, Role};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{RwLock, watch};
use tracing::{debug, warn};

use crate::audit::{AuditEventKind, AuditLogger};
use crate::confirm::ConfirmationGate;
use crate::error::HostError;
use crate::pty::{LocalPtyAttachment, PtySubsystem};
use crate::upgrade::UpgradeManager;

const IPC_READ_BUF_BYTES: usize = 4096;
#[cfg(windows)]
const PIPE_BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
#[cfg(windows)]
const PIPE_BUSY_MAX_RETRIES: usize = 20;

/// Platform-specific local IPC endpoint address derived from [`ConfigPaths`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostIpcEndpoint {
    /// Windows Named Pipe path (`\\.\pipe\natmux-host-<hash>`).
    Pipe(String),
    /// Unix domain socket filesystem path (`0o600`).
    Socket(PathBuf),
}

impl std::fmt::Display for HostIpcEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pipe(name) => f.write_str(name),
            Self::Socket(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Derives a unique, deterministic local IPC endpoint for the given [`ConfigPaths`].
#[must_use]
pub fn host_ipc_endpoint(paths: &ConfigPaths) -> HostIpcEndpoint {
    let normalized =
        std::fs::canonicalize(paths.dir()).unwrap_or_else(|_| paths.dir().to_path_buf());
    let digest = blake3::hash(normalized.as_os_str().as_encoded_bytes());
    let hex = digest.to_hex();
    let short = &hex[..32];

    #[cfg(windows)]
    {
        HostIpcEndpoint::Pipe(format!(r"\\.\pipe\natmux-host-{short}"))
    }
    #[cfg(not(windows))]
    {
        let candidate = paths.dir().join("host.sock");
        if candidate.as_os_str().len() <= 96 {
            HostIpcEndpoint::Socket(candidate)
        } else {
            HostIpcEndpoint::Socket(std::env::temp_dir().join(format!("natmux-host-{short}.sock")))
        }
    }
}

/// Shared host state exposed to the local IPC server.
#[derive(Debug, Clone)]
pub struct HostIpcContext {
    /// Active QUIC endpoint used for ticket construction and live connection revocation.
    pub endpoint: NatmuxEndpoint,
    /// Shared host configuration store.
    pub host_config: Arc<RwLock<HostConfig>>,
    /// Filesystem path to `host.toml`.
    pub host_config_path: PathBuf,
    /// Shared host ACL store.
    pub acl: Arc<RwLock<AclStore>>,
    /// Filesystem path to `acl.toml`.
    pub acl_path: PathBuf,
    /// Shared pairing ticket manager.
    pub pairing: Arc<PairingManager>,
    /// Interactive PTY subsystem and session registry.
    pub pty: PtySubsystem,
    /// Optional structured audit logger.
    pub audit: Option<AuditLogger>,
    /// Interactive confirmation gate (`confirm_connect` / `exec.policy = "ask"`).
    pub confirm: Arc<ConfirmationGate>,
    /// Shutdown signal sender triggered by `HostStop`.
    pub shutdown_tx: watch::Sender<bool>,
    /// Upgrade manager for `HostUpgradeStatus` local IPC queries (`v0.4`).
    pub upgrade: Option<UpgradeManager>,
}

/// Running host local IPC server bound to a per-`ConfigPaths` pipe or Unix socket.
pub struct HostIpcServer {
    endpoint: HostIpcEndpoint,
    ctx: HostIpcContext,
    #[cfg(windows)]
    listener: win::PipeServerListener,
    #[cfg(unix)]
    listener: unix::SocketServerListener,
}

impl HostIpcServer {
    /// Binds the host local IPC endpoint with current-user-only access control.
    pub fn bind(paths: &ConfigPaths, ctx: HostIpcContext) -> Result<Self, HostError> {
        paths.ensure_dir()?;
        let endpoint = host_ipc_endpoint(paths);

        #[cfg(windows)]
        let listener = match &endpoint {
            HostIpcEndpoint::Pipe(name) => win::PipeServerListener::bind(name)?,
            HostIpcEndpoint::Socket(_) => unreachable!("Windows uses Named Pipes"),
        };

        #[cfg(unix)]
        let listener = match &endpoint {
            HostIpcEndpoint::Socket(path) => unix::SocketServerListener::bind(path)?,
            HostIpcEndpoint::Pipe(_) => unreachable!("Unix uses Unix domain sockets"),
        };

        Ok(Self {
            endpoint,
            ctx,
            listener,
        })
    }

    /// Returns the bound local IPC endpoint address.
    #[must_use]
    pub fn endpoint(&self) -> &HostIpcEndpoint {
        &self.endpoint
    }

    /// Serves incoming local IPC connections until `shutdown_rx` becomes `true`.
    pub async fn serve(mut self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), HostError> {
        debug!(endpoint = %self.endpoint, "host local IPC listening");
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok(stream) => {
                            let ctx = self.ctx.clone();
                            tokio::spawn(async move {
                                if let Err(err) = serve_ipc_connection(stream, ctx).await {
                                    warn!(error = %err, "host local IPC connection failed");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "host local IPC accept failed");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn serve_ipc_connection<S>(mut stream: S, ctx: HostIpcContext) -> Result<(), HostError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let decoder = FrameDecoder::new(MAX_CONTROL_FRAME);
    let mut rx_buf = BytesMut::with_capacity(IPC_READ_BUF_BYTES);
    let mut chunk = [0u8; IPC_READ_BUF_BYTES];

    loop {
        while let Some(raw) = decoder.decode(&mut rx_buf)? {
            let frame = LocalIpcFrame::from_raw(raw)?;
            let LocalIpcFrame::Request(req) = frame else {
                let err_resp = LocalResponse::error(
                    ErrorCode::InvalidArgument,
                    "expected LocalRequest frame on host IPC",
                );
                write_ipc_frame(&mut stream, &LocalIpcFrame::Response(err_resp)).await?;
                continue;
            };

            if let Ok(local_request::Kind::HostAttachPty(attach_req)) = req.kind() {
                let attach_req = attach_req.clone();
                return handle_local_pty_attach(stream, rx_buf, attach_req, ctx).await;
            }

            let (resp, trigger_stop) = dispatch_host_request(&req, &ctx).await;
            write_ipc_frame(&mut stream, &LocalIpcFrame::Response(resp)).await?;
            stream
                .flush()
                .await
                .map_err(|e| HostError::io("flush host IPC response", e))?;

            if trigger_stop {
                let _ = ctx.shutdown_tx.send(true);
                return Ok(());
            }
        }

        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| HostError::io("read host IPC request", e))?;
        if n == 0 {
            return Ok(());
        }
        rx_buf.extend_from_slice(&chunk[..n]);
    }
}

async fn dispatch_host_request(req: &LocalRequest, ctx: &HostIpcContext) -> (LocalResponse, bool) {
    let kind = match req.kind() {
        Ok(k) => k,
        Err(err) => {
            return (
                LocalResponse::error(ErrorCode::InvalidArgument, err.to_string()),
                false,
            );
        }
    };

    match kind {
        local_request::Kind::HostPair(pair_req) => {
            let role = match pair_req.parsed_role() {
                Ok(r) => r,
                Err(err) => {
                    return (
                        LocalResponse::error(ErrorCode::InvalidArgument, err.to_string()),
                        false,
                    );
                }
            };
            let ttl = pair_req.ttl_secs.map(Duration::from_secs);
            let session_ttl = pair_req.session_ttl_secs.map(Duration::from_secs);
            let created =
                ctx.pairing
                    .create_ticket_with_options(role, ttl, pair_req.ephemeral, session_ttl);
            let relay_only = ctx.host_config.read().await.relay_only;
            let addr = ctx.endpoint.addr();
            let direct_addrs = if relay_only {
                Vec::new()
            } else {
                addr.ip_addrs().copied().collect()
            };
            let ticket = PairingTicket {
                endpoint_id: ctx.endpoint.id(),
                relay_url: addr.relay_urls().next().cloned(),
                direct_addrs,
                pair_secret: created.secret,
            };
            match ticket.encode() {
                Ok(encoded) => (
                    LocalResponse::new(local_response::Kind::HostTicket(HostPairResponse {
                        ticket: encoded,
                        expires_at_unix_secs: created.expires_at_unix_secs,
                        role: role.as_str().to_owned(),
                    })),
                    false,
                ),
                Err(err) => (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                ),
            }
        }
        local_request::Kind::HostPeersList(_) => {
            let acl = ctx.acl.read().await;
            let peers = acl
                .peers
                .iter()
                .map(|entry| HostPeerInfo {
                    name: entry.name.clone(),
                    endpoint_id: entry.endpoint_id.to_string(),
                    role: entry.role.as_str().to_owned(),
                    connected: ctx.endpoint.registry().is_connected(&entry.endpoint_id),
                })
                .collect();
            (
                LocalResponse::new(local_response::Kind::HostPeers(HostPeersListResponse {
                    peers,
                })),
                false,
            )
        }
        local_request::Kind::HostRevoke(revoke_req) => {
            let mut acl = ctx.acl.write().await;
            let Some(removed) = acl.revoke(&revoke_req.name) else {
                return (
                    LocalResponse::error(
                        ErrorCode::NotFound,
                        format!("peer `{}` not found in ACL", revoke_req.name),
                    ),
                    false,
                );
            };
            if let Err(err) = acl.save(&ctx.acl_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            drop(acl);

            let closed = ctx
                .endpoint
                .revoke_peer(&removed.endpoint_id, "peer revoked");
            if let Some(audit) = &ctx.audit {
                audit.record(
                    Some(&removed.endpoint_id.to_string()),
                    Some(&removed.name),
                    AuditEventKind::Revocation {
                        reason: "manual".to_owned(),
                        closed_connections: closed,
                    },
                );
            }
            (
                LocalResponse::ok(Some(format!(
                    "revoked `{}` (closed {closed} active connection(s))",
                    removed.name
                ))),
                false,
            )
        }
        local_request::Kind::HostSetPassword(pw_req) => {
            let role = match pw_req.parsed_role() {
                Ok(r) => r,
                Err(err) => {
                    return (
                        LocalResponse::error(ErrorCode::InvalidArgument, err.to_string()),
                        false,
                    );
                }
            };
            let mut cfg = ctx.host_config.write().await;
            let mut acl = ctx.acl.write().await;
            let (password_gen, revoked) =
                match net_set_host_password(&mut cfg, &mut acl, &pw_req.password, role) {
                    Ok(res) => res,
                    Err(err) => {
                        return (
                            LocalResponse::error(ErrorCode::InvalidArgument, err.to_string()),
                            false,
                        );
                    }
                };
            if let Err(err) = cfg.save(&ctx.host_config_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            if let Err(err) = acl.save(&ctx.acl_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            drop(acl);
            drop(cfg);

            let mut closed_total = 0usize;
            for peer_id in &revoked {
                closed_total += ctx.endpoint.revoke_peer(peer_id, "host password changed");
            }
            if let Some(audit) = &ctx.audit {
                audit.record(
                    None,
                    None,
                    AuditEventKind::Revocation {
                        reason: "password_rotated".to_owned(),
                        closed_connections: closed_total,
                    },
                );
            }
            (
                LocalResponse::ok(Some(format!(
                    "updated host password (role `{role}`, gen {password_gen}, revoked {} password peer(s))",
                    revoked.len()
                ))),
                false,
            )
        }
        local_request::Kind::HostClearPassword(_) => {
            let mut cfg = ctx.host_config.write().await;
            let mut acl = ctx.acl.write().await;
            let (password_gen, revoked) = net_clear_host_password(&mut cfg, &mut acl);
            if let Err(err) = cfg.save(&ctx.host_config_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            if let Err(err) = acl.save(&ctx.acl_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            drop(acl);
            drop(cfg);

            let mut closed_total = 0usize;
            for peer_id in &revoked {
                closed_total += ctx.endpoint.revoke_peer(peer_id, "host password cleared");
            }
            if let Some(audit) = &ctx.audit {
                audit.record(
                    None,
                    None,
                    AuditEventKind::Revocation {
                        reason: "password_cleared".to_owned(),
                        closed_connections: closed_total,
                    },
                );
            }
            (
                LocalResponse::ok(Some(format!(
                    "cleared host password (gen {password_gen}, revoked {} password peer(s))",
                    revoked.len()
                ))),
                false,
            )
        }
        local_request::Kind::HostListSessions(_) => {
            let list = ctx.pty.registry().list_sessions();
            (
                LocalResponse::new(local_response::Kind::Sessions(list)),
                false,
            )
        }
        local_request::Kind::HostSetRole(role_req) => {
            let role = match role_req.parsed_role() {
                Ok(r) => r,
                Err(err) => {
                    return (
                        LocalResponse::error(ErrorCode::InvalidArgument, err.to_string()),
                        false,
                    );
                }
            };
            let mut acl = ctx.acl.write().await;
            if let Err(err) = acl.set_role(&role_req.name, role) {
                let code = err.error_code().unwrap_or(ErrorCode::NotFound);
                return (LocalResponse::error(code, err.to_string()), false);
            }
            if let Err(err) = acl.save(&ctx.acl_path) {
                return (
                    LocalResponse::error(ErrorCode::Internal, err.to_string()),
                    false,
                );
            }
            (
                LocalResponse::ok(Some(format!(
                    "updated role for `{}` to `{}`",
                    role_req.name, role
                ))),
                false,
            )
        }
        local_request::Kind::HostPendingConfirmations(_) => {
            ctx.confirm.touch_approver_lease(Duration::from_secs(3));
            let items = ctx.confirm.list_pending();
            (
                LocalResponse::new(local_response::Kind::PendingConfirmations(
                    HostPendingConfirmationsResponse { items },
                )),
                false,
            )
        }
        local_request::Kind::HostRespondConfirmation(resp_req) => {
            ctx.confirm.touch_approver_lease(Duration::from_secs(3));
            let ok = ctx.confirm.respond(&resp_req.id, resp_req.allow);
            if ok {
                (
                    LocalResponse::ok(Some(format!("confirmation `{}` recorded", resp_req.id))),
                    false,
                )
            } else {
                (
                    LocalResponse::error(
                        ErrorCode::NotFound,
                        format!("confirmation `{}` is no longer pending", resp_req.id),
                    ),
                    false,
                )
            }
        }
        local_request::Kind::HostPtyEvents(events_req) => {
            let mirror_mode = {
                let cfg = ctx.host_config.read().await;
                cfg.host_ui.mirror_pty_to_gui.as_str()
            };
            let events = ctx
                .pty
                .registry()
                .events_since(events_req.after_seq, mirror_mode);
            (
                LocalResponse::new(local_response::Kind::HostPtyEvents(HostPtyEventsResponse {
                    events,
                })),
                false,
            )
        }
        local_request::Kind::HostUpgradeStatus(_) => {
            let resp = if let Some(upgrade) = &ctx.upgrade {
                upgrade.status_response()
            } else {
                natmux_proto::wire::HostUpgradeStatusResponse {
                    version: crate::upgrade::host_version().to_owned(),
                    client_confirmed: false,
                    os: crate::upgrade::host_os().to_owned(),
                    arch: crate::upgrade::host_arch().to_owned(),
                }
            };
            (
                LocalResponse::new(local_response::Kind::HostUpgradeStatus(resp)),
                false,
            )
        }
        local_request::Kind::HostStop(_) => {
            (LocalResponse::ok(Some("host stopping".to_owned())), true)
        }
        _ => (
            LocalResponse::error(
                ErrorCode::Unsupported,
                "request is only supported by the client daemon",
            ),
            false,
        ),
    }
}

/// Sends a single [`LocalRequest`] to a running host over its local IPC endpoint.
pub async fn send_host_request(
    paths: &ConfigPaths,
    req: LocalRequest,
) -> Result<LocalResponse, HostError> {
    let endpoint = host_ipc_endpoint(paths);
    let mut stream = connect_host_ipc(&endpoint).await?;
    write_ipc_frame(&mut stream, &LocalIpcFrame::Request(req)).await?;
    stream
        .flush()
        .await
        .map_err(|e| HostError::io("flush host IPC request", e))?;
    read_ipc_response(&mut stream).await
}

/// Returns `true` only when a live host answers on its local IPC endpoint.
///
/// Unlike [`host_peers_list`], this never falls back to on-disk state, so it is the
/// correct liveness probe for UI toggles.
pub async fn host_is_running(paths: &ConfigPaths) -> bool {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostUpgradeStatus(
            HostUpgradeStatusRequest {},
        )),
    )
    .await
    {
        Ok(_) => true,
        Err(HostError::HostNotRunning { .. }) => false,
        Err(_) => false,
    }
}

/// Requests a one-time pairing ticket from a running host (`natmux host pair`).
///
/// Fails with [`HostError::HostNotRunning`] when the host is stopped.
pub async fn host_pair(
    paths: &ConfigPaths,
    role: Role,
    ttl_secs: Option<u64>,
) -> Result<HostPairResponse, HostError> {
    host_pair_with_options(paths, role, ttl_secs, false, None).await
}

/// Requests a one-time pairing ticket with optional ephemeral zero-persistence and session TTL.
pub async fn host_pair_with_options(
    paths: &ConfigPaths,
    role: Role,
    ttl_secs: Option<u64>,
    ephemeral: bool,
    session_ttl_secs: Option<u64>,
) -> Result<HostPairResponse, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostPair(HostPairRequest {
            role: role.as_str().to_owned(),
            ttl_secs,
            ephemeral,
            session_ttl_secs,
        })),
    )
    .await?;

    match resp.kind()? {
        local_response::Kind::HostTicket(ticket) => Ok(ticket.clone()),
        local_response::Kind::Error(err) => Err(HostError::IpcRejected {
            code: err.error_code().unwrap_or(ErrorCode::Internal),
            message: err.message.clone(),
        }),
        other => Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: format!("unexpected response to HostPair: {other:?}"),
        }),
    }
}

/// Lists authorized peers from a running host, or falls back to `acl.toml` on disk when stopped.
pub async fn host_peers_list(paths: &ConfigPaths) -> Result<Vec<HostPeerInfo>, HostError> {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostPeersList(HostPeersListRequest {})),
    )
    .await
    {
        Ok(resp) => match resp.kind()? {
            local_response::Kind::HostPeers(list) => Ok(list.peers.clone()),
            local_response::Kind::Error(err) => Err(HostError::IpcRejected {
                code: err.error_code().unwrap_or(ErrorCode::Internal),
                message: err.message.clone(),
            }),
            other => Err(HostError::IpcRejected {
                code: ErrorCode::Internal,
                message: format!("unexpected response to HostPeersList: {other:?}"),
            }),
        },
        Err(HostError::HostNotRunning { .. }) => {
            let acl = AclStore::load_or_init(&paths.acl())?;
            Ok(acl
                .peers
                .into_iter()
                .map(|entry| HostPeerInfo {
                    name: entry.name,
                    endpoint_id: entry.endpoint_id.to_string(),
                    role: entry.role.as_str().to_owned(),
                    connected: false,
                })
                .collect())
        }
        Err(err) => Err(err),
    }
}

/// Revokes a peer via the running host IPC (dropping live connections) or directly in `acl.toml`.
pub async fn host_revoke_peer(paths: &ConfigPaths, name_or_id: &str) -> Result<String, HostError> {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostRevoke(HostRevokeRequest {
            name: name_or_id.to_owned(),
        })),
    )
    .await
    {
        Ok(resp) => expect_ok_response(resp, "HostRevoke"),
        Err(HostError::HostNotRunning { .. }) => {
            let mut acl = AclStore::load_or_init(&paths.acl())?;
            let Some(removed) = acl.revoke(name_or_id) else {
                return Err(HostError::IpcRejected {
                    code: ErrorCode::NotFound,
                    message: format!("peer `{name_or_id}` not found in ACL"),
                });
            };
            acl.save(&paths.acl())?;
            Ok(format!("revoked `{}` in acl.toml", removed.name))
        }
        Err(err) => Err(err),
    }
}

/// Updates a peer's role via the running host IPC or directly in `acl.toml` when stopped.
pub async fn host_set_peer_role(
    paths: &ConfigPaths,
    name_or_id: &str,
    role: Role,
) -> Result<String, HostError> {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostSetRole(HostSetRoleRequest {
            name: name_or_id.to_owned(),
            role: role.as_str().to_owned(),
        })),
    )
    .await
    {
        Ok(resp) => expect_ok_response(resp, "HostSetRole"),
        Err(HostError::HostNotRunning { .. }) => {
            let mut acl = AclStore::load_or_init(&paths.acl())?;
            acl.set_role(name_or_id, role)?;
            acl.save(&paths.acl())?;
            Ok(format!("updated role for `{name_or_id}` to `{role}`"))
        }
        Err(err) => Err(err),
    }
}

/// Sends a graceful shutdown request to a running host over local IPC.
pub async fn host_stop(paths: &ConfigPaths) -> Result<String, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostStop(HostStopRequest {})),
    )
    .await?;
    expect_ok_response(resp, "HostStop")
}

/// Sets or rotates the host password via running host IPC, or updates `host.toml`/`acl.toml` when stopped.
pub async fn host_set_password(
    paths: &ConfigPaths,
    password: &str,
    role: Role,
) -> Result<String, HostError> {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostSetPassword(
            HostSetPasswordRequest {
                password: password.to_owned(),
                role: role.as_str().to_owned(),
            },
        )),
    )
    .await
    {
        Ok(resp) => expect_ok_response(resp, "HostSetPassword"),
        Err(HostError::HostNotRunning { .. }) => {
            let mut cfg = HostConfig::load_or_init(&paths.host_config())?;
            let mut acl = AclStore::load_or_init(&paths.acl())?;
            let (password_gen, revoked) =
                net_set_host_password(&mut cfg, &mut acl, password, role)?;
            cfg.save(&paths.host_config())?;
            acl.save(&paths.acl())?;
            Ok(format!(
                "updated host password in host.toml (role `{role}`, gen {password_gen}, revoked {} password peer(s))",
                revoked.len()
            ))
        }
        Err(err) => Err(err),
    }
}

/// Clears the host password via running host IPC, or updates `host.toml`/`acl.toml` when stopped.
pub async fn host_clear_password(paths: &ConfigPaths) -> Result<String, HostError> {
    match send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostClearPassword(
            HostClearPasswordRequest {},
        )),
    )
    .await
    {
        Ok(resp) => expect_ok_response(resp, "HostClearPassword"),
        Err(HostError::HostNotRunning { .. }) => {
            let mut cfg = HostConfig::load_or_init(&paths.host_config())?;
            let mut acl = AclStore::load_or_init(&paths.acl())?;
            let (password_gen, revoked) = net_clear_host_password(&mut cfg, &mut acl);
            cfg.save(&paths.host_config())?;
            acl.save(&paths.acl())?;
            Ok(format!(
                "cleared host password in host.toml (gen {password_gen}, revoked {} password peer(s))",
                revoked.len()
            ))
        }
        Err(err) => Err(err),
    }
}

/// Queries pending `confirm_connect` / `exec.policy = "ask"` prompts and refreshes the CLI approver lease.
pub async fn host_pending_confirmations(
    paths: &ConfigPaths,
) -> Result<Vec<PendingConfirmationInfo>, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostPendingConfirmations(
            HostPendingConfirmationsRequest {},
        )),
    )
    .await?;
    match resp.kind()? {
        local_response::Kind::PendingConfirmations(list) => Ok(list.items.clone()),
        local_response::Kind::Error(err) => Err(HostError::IpcRejected {
            code: err.error_code().unwrap_or(ErrorCode::Internal),
            message: err.message.clone(),
        }),
        other => Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: format!("unexpected response to HostPendingConfirmations: {other:?}"),
        }),
    }
}

/// Submits an approval or denial decision for a pending host confirmation prompt.
pub async fn host_respond_confirmation(
    paths: &ConfigPaths,
    id: &str,
    allow: bool,
) -> Result<String, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostRespondConfirmation(
            HostRespondConfirmationRequest {
                id: id.to_owned(),
                allow,
            },
        )),
    )
    .await?;
    expect_ok_response(resp, "HostRespondConfirmation")
}

/// Polls host PTY lifecycle events (`Opened` / `Closed`) since `after_seq` for `mirror_pty_to_gui`.
pub async fn host_pty_events(
    paths: &ConfigPaths,
    after_seq: u64,
) -> Result<HostPtyEventsResponse, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostPtyEvents(HostPtyEventsRequest {
            after_seq,
        })),
    )
    .await?;
    match resp.kind()? {
        local_response::Kind::HostPtyEvents(events) => Ok(events.clone()),
        local_response::Kind::Error(err) => Err(HostError::IpcRejected {
            code: err.error_code().unwrap_or(ErrorCode::Internal),
            message: err.message.clone(),
        }),
        other => Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: format!("unexpected response to HostPtyEvents: {other:?}"),
        }),
    }
}

/// Queries active and detached PTY sessions from a running host over local IPC.
pub async fn host_list_sessions(paths: &ConfigPaths) -> Result<PtySessionsList, HostError> {
    let resp = send_host_request(
        paths,
        LocalRequest::new(local_request::Kind::HostListSessions(
            HostListSessionsRequest {},
        )),
    )
    .await?;
    match resp.kind()? {
        local_response::Kind::Sessions(list) => Ok(list.clone()),
        local_response::Kind::Error(err) => Err(HostError::IpcRejected {
            code: err.error_code().unwrap_or(ErrorCode::Internal),
            message: err.message.clone(),
        }),
        other => Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: format!("unexpected response to HostListSessions: {other:?}"),
        }),
    }
}

/// Connected local IPC client handle attached to a live host PTY session.
pub struct LocalAttachedPtyStream {
    stream: IpcClientStream,
    rx_buf: BytesMut,
    decoder: FrameDecoder,
    /// Initial terminal snapshot captured when attaching.
    pub snapshot: Option<PtySnapshot>,
}

impl LocalAttachedPtyStream {
    /// Writes a [`PtyFrame`] (such as `Data`, `Resize`, or `Detach`) to the attached host session.
    pub async fn send_frame(&mut self, frame: &PtyFrame) -> Result<(), HostError> {
        let encoded = frame.encode_to_bytes()?;
        self.stream
            .write_all(&encoded)
            .await
            .map_err(|e| HostError::io("write attached PTY frame", e))?;
        self.stream
            .flush()
            .await
            .map_err(|e| HostError::io("flush attached PTY frame", e))?;
        Ok(())
    }

    /// Reads the next [`PtyFrame`] emitted by the attached host session, returning `None` on EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<PtyFrame>, HostError> {
        let mut chunk = [0u8; IPC_READ_BUF_BYTES];
        loop {
            if let Some(raw) = self.decoder.decode(&mut self.rx_buf)? {
                return PtyFrame::from_raw(raw).map(Some).map_err(HostError::from);
            }
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| HostError::io("read attached PTY frame", e))?;
            if n == 0 {
                return Ok(None);
            }
            self.rx_buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// Attaches directly to a running host PTY session over local IPC (`natmux host attach`).
pub async fn host_attach_pty(
    paths: &ConfigPaths,
    session_id: &str,
    cols: u32,
    rows: u32,
    read_only: bool,
) -> Result<LocalAttachedPtyStream, HostError> {
    let endpoint = host_ipc_endpoint(paths);
    let mut stream = connect_host_ipc(&endpoint).await?;
    let req = LocalRequest::new(local_request::Kind::HostAttachPty(HostAttachPtyRequest {
        session_id: session_id.to_owned(),
        read_only,
        cols,
        rows,
    }));
    write_ipc_frame(&mut stream, &LocalIpcFrame::Request(req)).await?;
    stream
        .flush()
        .await
        .map_err(|e| HostError::io("flush HostAttachPty request", e))?;

    let ctrl_decoder = FrameDecoder::new(MAX_CONTROL_FRAME);
    let mut rx_buf = BytesMut::with_capacity(IPC_READ_BUF_BYTES);
    let mut chunk = [0u8; IPC_READ_BUF_BYTES];

    loop {
        if let Some(raw) = ctrl_decoder.decode(&mut rx_buf)? {
            let frame = LocalIpcFrame::from_raw(raw)?;
            match frame {
                LocalIpcFrame::Response(resp) => match resp.kind()? {
                    local_response::Kind::StreamOpened(_) => break,
                    local_response::Kind::Error(err) => {
                        return Err(HostError::IpcRejected {
                            code: err.error_code().unwrap_or(ErrorCode::Internal),
                            message: err.message.clone(),
                        });
                    }
                    other => {
                        return Err(HostError::IpcRejected {
                            code: ErrorCode::Internal,
                            message: format!("unexpected response to HostAttachPty: {other:?}"),
                        });
                    }
                },
                LocalIpcFrame::Request(_) => {
                    return Err(HostError::IpcRejected {
                        code: ErrorCode::InvalidArgument,
                        message: "expected LocalResponse to HostAttachPty".to_owned(),
                    });
                }
            }
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| HostError::io("read HostAttachPty response", e))?;
        if n == 0 {
            return Err(HostError::IpcRejected {
                code: ErrorCode::Internal,
                message: "host IPC closed before HostAttachPty acknowledgement".to_owned(),
            });
        }
        rx_buf.extend_from_slice(&chunk[..n]);
    }

    let pty_decoder = FrameDecoder::new(MAX_PTY_FRAME);
    let mut client = LocalAttachedPtyStream {
        stream,
        rx_buf,
        decoder: pty_decoder,
        snapshot: None,
    };

    if let Some(PtyFrame::Snapshot(snap)) = client.recv_frame().await? {
        client.snapshot = Some(snap);
    }
    Ok(client)
}

async fn handle_local_pty_attach<S>(
    mut stream: S,
    mut rx_buf: BytesMut,
    req: HostAttachPtyRequest,
    ctx: HostIpcContext,
) -> Result<(), HostError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut attachment: LocalPtyAttachment =
        match ctx
            .pty
            .attach_local(&req.session_id, req.cols, req.rows, req.read_only)
        {
            Ok(att) => att,
            Err((code, msg)) => {
                let err_resp = LocalResponse::error(code, msg);
                write_ipc_frame(&mut stream, &LocalIpcFrame::Response(err_resp)).await?;
                let _ = stream.flush().await;
                return Ok(());
            }
        };

    let opened = LocalResponse::new(local_response::Kind::StreamOpened(StreamOpenedResponse {
        stream_id: 0,
        welcome: None,
        detail: String::new(),
    }));
    write_ipc_frame(&mut stream, &LocalIpcFrame::Response(opened)).await?;

    let snap_bytes = match attachment.snapshot.take() {
        Some(snap) => PtyFrame::Snapshot(snap).encode_to_bytes()?,
        None => PtyFrame::Snapshot(PtySnapshot {
            cols: req.cols,
            rows: req.rows,
            screen_ansi: Vec::new(),
        })
        .encode_to_bytes()?,
    };
    stream
        .write_all(&snap_bytes)
        .await
        .map_err(|e| HostError::io("write initial PTY snapshot to local attach", e))?;
    stream
        .flush()
        .await
        .map_err(|e| HostError::io("flush initial PTY snapshot", e))?;

    let decoder = FrameDecoder::new(MAX_PTY_FRAME);
    let mut chunk = [0u8; IPC_READ_BUF_BYTES];
    let mut shutdown_rx = ctx.shutdown_tx.subscribe();

    loop {
        while let Some(raw) = decoder.decode(&mut rx_buf)? {
            let frame = PtyFrame::from_raw(raw)?;
            if !attachment.handle_inbound(frame).await? {
                return Ok(());
            }
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_out = attachment.next_frame() => {
                match maybe_out {
                    Some(frame) => {
                        let encoded = frame.encode_to_bytes()?;
                        if stream.write_all(&encoded).await.is_err() || stream.flush().await.is_err() {
                            break;
                        }
                        if matches!(frame, PtyFrame::Exit(_) | PtyFrame::Close) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            read_res = stream.read(&mut chunk) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rx_buf.extend_from_slice(&chunk[..n]),
                }
            }
        }
    }

    Ok(())
}

fn expect_ok_response(resp: LocalResponse, op: &str) -> Result<String, HostError> {
    match resp.kind()? {
        local_response::Kind::Ok(ok) => Ok(ok.message.clone().unwrap_or_default()),
        local_response::Kind::Error(err) => Err(HostError::IpcRejected {
            code: err.error_code().unwrap_or(ErrorCode::Internal),
            message: err.message.clone(),
        }),
        other => Err(HostError::IpcRejected {
            code: ErrorCode::Internal,
            message: format!("unexpected response to {op}: {other:?}"),
        }),
    }
}

async fn write_ipc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &LocalIpcFrame,
) -> Result<(), HostError> {
    let encoded = frame.encode_to_bytes()?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|e| HostError::io("write host IPC frame", e))?;
    Ok(())
}

async fn read_ipc_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<LocalResponse, HostError> {
    let decoder = FrameDecoder::new(MAX_CONTROL_FRAME);
    let mut rx_buf = BytesMut::with_capacity(IPC_READ_BUF_BYTES);
    let mut chunk = [0u8; IPC_READ_BUF_BYTES];

    loop {
        if let Some(raw) = decoder.decode(&mut rx_buf)? {
            return match LocalIpcFrame::from_raw(raw)? {
                LocalIpcFrame::Response(resp) => Ok(resp),
                LocalIpcFrame::Request(_) => Err(HostError::IpcRejected {
                    code: ErrorCode::InvalidArgument,
                    message: "expected LocalResponse frame from host IPC".to_owned(),
                }),
            };
        }

        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| HostError::io("read host IPC response", e))?;
        if n == 0 {
            return Err(HostError::IpcRejected {
                code: ErrorCode::Internal,
                message: "host IPC closed before returning a response".to_owned(),
            });
        }
        rx_buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(windows)]
type IpcClientStream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(unix)]
type IpcClientStream = tokio::net::UnixStream;

async fn connect_host_ipc(endpoint: &HostIpcEndpoint) -> Result<IpcClientStream, HostError> {
    #[cfg(windows)]
    {
        let HostIpcEndpoint::Pipe(pipe_name) = endpoint else {
            unreachable!();
        };
        const ERROR_PIPE_BUSY_RAW: i32 = 231;

        for attempt in 0..=PIPE_BUSY_MAX_RETRIES {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
                Ok(client) => return Ok(client),
                Err(err)
                    if err.raw_os_error() == Some(ERROR_PIPE_BUSY_RAW)
                        && attempt < PIPE_BUSY_MAX_RETRIES =>
                {
                    tokio::time::sleep(PIPE_BUSY_RETRY_DELAY).await;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(HostError::HostNotRunning {
                        endpoint: pipe_name.clone(),
                    });
                }
                Err(err) => return Err(HostError::io("connect host Named Pipe", err)),
            }
        }
        Err(HostError::HostNotRunning {
            endpoint: pipe_name.clone(),
        })
    }

    #[cfg(unix)]
    {
        let HostIpcEndpoint::Socket(path) = endpoint else {
            unreachable!();
        };
        match tokio::net::UnixStream::connect(path).await {
            Ok(stream) => Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                Err(HostError::HostNotRunning {
                    endpoint: path.display().to_string(),
                })
            }
            Err(err) => Err(HostError::io("connect host Unix socket", err)),
        }
    }
}

#[cfg(windows)]
mod win {
    use natmux_net::create_owner_only_named_pipe;
    use tokio::net::windows::named_pipe::NamedPipeServer;

    use crate::error::HostError;

    pub struct PipeServerListener {
        pipe_name: String,
        next_server: NamedPipeServer,
    }

    impl PipeServerListener {
        pub fn bind(pipe_name: &str) -> Result<Self, HostError> {
            let next_server = create_owner_only_named_pipe(pipe_name, true).map_err(|e| {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                ) {
                    HostError::IpcRejected {
                        code: natmux_proto::ErrorCode::Busy,
                        message: "host is already running for this config directory".to_owned(),
                    }
                } else {
                    HostError::io(format!("create Named Pipe `{pipe_name}`"), e)
                }
            })?;
            Ok(Self {
                pipe_name: pipe_name.to_owned(),
                next_server,
            })
        }

        pub async fn accept(&mut self) -> Result<NamedPipeServer, HostError> {
            self.next_server
                .connect()
                .await
                .map_err(|e| HostError::io("accept Named Pipe client", e))?;
            let replacement = create_owner_only_named_pipe(&self.pipe_name, false)
                .map_err(|e| HostError::io(format!("create Named Pipe `{}`", self.pipe_name), e))?;
            Ok(std::mem::replace(&mut self.next_server, replacement))
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    use crate::error::HostError;

    pub struct SocketServerListener {
        path: PathBuf,
        listener: UnixListener,
    }

    impl SocketServerListener {
        pub fn bind(path: &Path) -> Result<Self, HostError> {
            if path.exists() {
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(HostError::IpcRejected {
                            code: natmux_proto::ErrorCode::Busy,
                            message: format!(
                                "host IPC socket `{}` is already in use",
                                path.display()
                            ),
                        });
                    }
                    Err(_) => {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }

            let listener = UnixListener::bind(path)
                .map_err(|e| HostError::io(format!("bind Unix socket `{}`", path.display()), e))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| HostError::io(format!("set 0600 permissions on `{}`", path.display()), e),
            )?;

            Ok(Self {
                path: path.to_path_buf(),
                listener,
            })
        }

        pub async fn accept(&mut self) -> Result<UnixStream, HostError> {
            let (stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|e| HostError::io("accept Unix socket client", e))?;
            Ok(stream)
        }
    }

    impl Drop for SocketServerListener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static IPC_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = IPC_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "natmux-host-ipc-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn ipc_endpoint_differs_across_isolated_config_dirs() {
        let d1 = TempDir::new("ep1");
        let d2 = TempDir::new("ep2");
        let p1 = ConfigPaths::from_dir(&d1.path);
        let p2 = ConfigPaths::from_dir(&d2.path);

        assert_ne!(host_ipc_endpoint(&p1), host_ipc_endpoint(&p2));
        assert_eq!(host_ipc_endpoint(&p1), host_ipc_endpoint(&p1));
    }
}
