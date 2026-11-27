//! Client and host `Control` stream handshake (`Hello` / `Welcome`), ACL lookup, and rate limiting.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use natmux_proto::constants::{HELLO_TIMEOUT_SECS, MAX_UNAUTH_CONNS, PAIR_SECRET_LEN, PROTO_MINOR};
use natmux_proto::wire::control::{ConnError, ControlFrame, Hello, ShellProfile, Welcome};
use natmux_proto::{Capability, ErrorCode, Role, StreamType};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};

use crate::config::{AclEntry, AclStore, AuthSource, HostConfig};
use crate::endpoint::{FramedBiStream, NatmuxConnection};
use crate::error::NetError;
use crate::pairing::PairingManager;

const REJECT_CLOSE_GRACE: Duration = Duration::from_millis(250);

/// Shared host handshake state enforcing `Hello` timeout, max unauthenticated connections,
/// ACL lookup, and pairing secret redemption.
#[derive(Debug, Clone)]
pub struct HostHandshakeGate {
    host_name: String,
    shells: Vec<ShellProfile>,
    features: Vec<String>,
    oem_codepage: u32,
    hello_timeout: Duration,
    unauth_semaphore: Arc<Semaphore>,
    acl: Arc<RwLock<AclStore>>,
    acl_path: Option<PathBuf>,
    pairing: Arc<PairingManager>,
}

impl HostHandshakeGate {
    /// Creates a [`HostHandshakeGate`] initialized from a [`HostConfig`], [`AclStore`], and [`PairingManager`].
    #[must_use]
    pub fn from_host_config(
        cfg: &HostConfig,
        acl: Arc<RwLock<AclStore>>,
        acl_path: Option<PathBuf>,
        pairing: Arc<PairingManager>,
    ) -> Self {
        Self {
            host_name: cfg.name.clone(),
            shells: cfg.shells.to_welcome_profiles(),
            features: Vec::new(),
            oem_codepage: 0,
            hello_timeout: Duration::from_secs(HELLO_TIMEOUT_SECS),
            unauth_semaphore: Arc::new(Semaphore::new(MAX_UNAUTH_CONNS)),
            acl,
            acl_path,
            pairing,
        }
    }

    /// Overrides the `Hello` handshake timeout (defaults to [`HELLO_TIMEOUT_SECS`]).
    #[must_use]
    pub fn with_hello_timeout(mut self, timeout: Duration) -> Self {
        self.hello_timeout = timeout;
        self
    }

    /// Overrides the maximum concurrent unauthenticated connections limit (defaults to [`MAX_UNAUTH_CONNS`]).
    #[must_use]
    pub fn with_max_unauth_conns(mut self, max_conns: usize) -> Self {
        self.unauth_semaphore = Arc::new(Semaphore::new(max_conns));
        self
    }

    /// Sets the host OEM codepage advertised in `Welcome`.
    #[must_use]
    pub fn with_oem_codepage(mut self, codepage: u32) -> Self {
        self.oem_codepage = codepage;
        self
    }

    /// Sets optional host feature flags advertised in `Welcome`.
    #[must_use]
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    /// Attempts to acquire one unauthenticated-connection permit without blocking.
    #[must_use]
    pub fn try_acquire_unauth(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.unauth_semaphore).try_acquire_owned().ok()
    }

    /// Returns the number of currently available unauthenticated connection slots.
    #[must_use]
    pub fn available_unauth_permits(&self) -> usize {
        self.unauth_semaphore.available_permits()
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
}

/// Authenticated remote client returned by [`host_handshake`].
#[derive(Debug)]
pub struct AuthenticatedPeer {
    /// Verified Ed25519 identity of the client.
    pub endpoint_id: EndpointId,
    /// Display alias recorded in the host ACL.
    pub name: String,
    /// Assigned authorization role.
    pub role: Role,
    /// Capabilities granted by `role`.
    pub capabilities: Vec<Capability>,
    /// Active `natmux/1` QUIC connection wrapper.
    pub connection: NatmuxConnection,
    /// Open `Control` bidirectional stream ready for post-handshake control traffic.
    pub control_stream: FramedBiStream,
}

/// Result returned to the client upon successful [`client_handshake`].
#[derive(Debug)]
pub struct ClientHandshakeOutcome {
    /// Host metadata and granted capabilities from `Welcome`.
    pub welcome: Welcome,
    /// Open `Control` bidirectional stream ready for post-handshake control traffic.
    pub control_stream: FramedBiStream,
}

/// Executes the host-side `Control` handshake on an accepted [`NatmuxConnection`].
///
/// Enforces:
/// 1. Maximum concurrent unauthenticated connections semaphore ([`MAX_UNAUTH_CONNS`]).
/// 2. `Hello` timeout ([`HELLO_TIMEOUT_SECS`]).
/// 3. One-time pairing secret verification (saving newly paired peers to `acl.toml`) or ACL lookup.
/// 4. Registration of the authenticated connection for live revocation.
pub async fn host_handshake(
    conn: NatmuxConnection,
    gate: &HostHandshakeGate,
) -> Result<AuthenticatedPeer, NetError> {
    let Some(permit) = gate.try_acquire_unauth() else {
        conn.close_with_error(ErrorCode::Busy, "too many unauthenticated connections");
        return Err(NetError::UnauthLimitReached);
    };

    let (mut control, hello) =
        match tokio::time::timeout(gate.hello_timeout, recv_control_hello(&conn)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                let code = err.error_code().unwrap_or(ErrorCode::InvalidArgument);
                conn.close_with_error(code, &err.to_string());
                return Err(err);
            }
            Err(_) => {
                conn.close_with_error(ErrorCode::InvalidArgument, "control hello timed out");
                return Err(NetError::Timeout(gate.hello_timeout));
            }
        };

    if hello.proto_minor == 0 {
        let msg = "unsupported protocol minor version 0";
        send_conn_error_and_close(&conn, &mut control, ErrorCode::Unsupported, msg).await;
        return Err(NetError::RemoteRejected {
            code: ErrorCode::Unsupported,
            message: msg.to_owned(),
        });
    }

    let remote_id = conn.remote_id();
    let (peer_name, role) = if let Some(secret) = hello.pair_secret.as_deref() {
        match gate.pairing.verify_and_consume(secret) {
            Ok(role) => {
                let assigned_name =
                    persist_paired_peer(gate, remote_id, &hello.client_name, role).await?;
                (assigned_name, role)
            }
            Err(pair_err) => {
                let msg = pair_err.to_string();
                send_conn_error_and_close(&conn, &mut control, ErrorCode::Unauthorized, &msg).await;
                return Err(NetError::Pairing(pair_err));
            }
        }
    } else {
        let acl_guard = gate.acl.read().await;
        match acl_guard.find_by_id(&remote_id) {
            Some(entry) => (entry.name.clone(), entry.role),
            None => {
                drop(acl_guard);
                let msg = "peer is not authorized in host ACL";
                send_conn_error_and_close(&conn, &mut control, ErrorCode::Unauthorized, msg).await;
                return Err(NetError::RemoteRejected {
                    code: ErrorCode::Unauthorized,
                    message: msg.to_owned(),
                });
            }
        }
    };

    let capabilities = role.capabilities().to_vec();
    let welcome = Welcome {
        host_name: gate.host_name.clone(),
        caps: capabilities.iter().map(|c| c.as_str().to_owned()).collect(),
        shells: gate.shells.clone(),
        features: gate.features.clone(),
        oem_codepage: gate.oem_codepage,
        proto_minor: hello.proto_minor.min(PROTO_MINOR),
        ..Default::default()
    };

    conn.register_active();
    if let Err(err) = control.send_control(&ControlFrame::Welcome(welcome)).await {
        conn.unregister_active();
        return Err(err);
    }
    drop(permit);

    Ok(AuthenticatedPeer {
        endpoint_id: remote_id,
        name: peer_name,
        role,
        capabilities,
        connection: conn,
        control_stream: control,
    })
}

/// Executes the client-side `Control` handshake (`Hello` -> `Welcome`) within `timeout`.
pub async fn client_handshake(
    conn: &NatmuxConnection,
    client_name: impl Into<String>,
    features: Vec<String>,
    pair_secret: Option<[u8; PAIR_SECRET_LEN]>,
    timeout: Duration,
) -> Result<ClientHandshakeOutcome, NetError> {
    let mut control = conn.open_bi_stream(StreamType::Control).await?;
    let hello = Hello {
        proto_minor: PROTO_MINOR,
        client_name: client_name.into(),
        features,
        pair_secret: pair_secret.map(|s| s.to_vec()),
        ..Default::default()
    };
    control.send_control(&ControlFrame::Hello(hello)).await?;

    let frame = tokio::time::timeout(timeout, control.recv_control())
        .await
        .map_err(|_| NetError::Timeout(timeout))??;

    match frame {
        Some(ControlFrame::Welcome(welcome)) => Ok(ClientHandshakeOutcome {
            welcome,
            control_stream: control,
        }),
        Some(ControlFrame::ConnError(err)) => {
            let code = err.error_code().unwrap_or(ErrorCode::Internal);
            conn.close(b"rejected");
            Err(NetError::RemoteRejected {
                code,
                message: err.message,
            })
        }
        Some(other) => {
            conn.close_with_error(ErrorCode::InvalidArgument, "unexpected control frame");
            Err(NetError::UnexpectedHandshakeFrame(format!("{other:?}")))
        }
        None => Err(NetError::UnexpectedEof),
    }
}

async fn recv_control_hello(conn: &NatmuxConnection) -> Result<(FramedBiStream, Hello), NetError> {
    let mut control = conn.accept_bi_stream().await?;
    if control.stream_type() != StreamType::Control {
        return Err(NetError::UnexpectedHandshakeFrame(format!(
            "expected control stream, got {}",
            control.stream_type()
        )));
    }
    let Some(frame) = control.recv_control().await? else {
        return Err(NetError::UnexpectedEof);
    };
    match frame {
        ControlFrame::Hello(hello) => Ok((control, hello)),
        other => Err(NetError::UnexpectedHandshakeFrame(format!(
            "expected Hello, got {other:?}"
        ))),
    }
}

async fn persist_paired_peer(
    gate: &HostHandshakeGate,
    endpoint_id: EndpointId,
    client_name: &str,
    role: Role,
) -> Result<String, NetError> {
    let mut acl = gate.acl.write().await;
    acl.upsert(AclEntry {
        name: client_name.to_owned(),
        endpoint_id,
        role,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    let assigned_name = acl
        .find_by_id(&endpoint_id)
        .map_or_else(|| client_name.to_owned(), |e| e.name.clone());
    if let Some(path) = &gate.acl_path {
        acl.save(path)?;
    }
    Ok(assigned_name)
}

async fn send_conn_error_and_close(
    conn: &NatmuxConnection,
    control: &mut FramedBiStream,
    code: ErrorCode,
    message: &str,
) {
    let err_frame = ControlFrame::ConnError(ConnError::new(code, message));
    if control.send_control(&err_frame).await.is_ok() {
        let _ = control.finish();
        // Allow the peer to read ConnError and close first before forcing CONNECTION_CLOSE.
        let _ = tokio::time::timeout(REJECT_CLOSE_GRACE, conn.closed()).await;
    }
    conn.close_with_error(code, message);
}
