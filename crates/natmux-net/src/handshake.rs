//! Client and host `Control` stream handshake (`Hello` / `Welcome`), ACL lookup, and rate limiting.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iroh::EndpointId;
use natmux_proto::constants::{HELLO_TIMEOUT_SECS, MAX_UNAUTH_CONNS, PAIR_SECRET_LEN, PROTO_MINOR};
use natmux_proto::wire::control::{
    AccountPeerRecord, ConnError, ControlFrame, Hello, ShellProfile, Welcome,
};
use natmux_proto::{Capability, ErrorCode, Role, StreamType};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};

use crate::account::{PersonalAccount, merge_account_peers, verify_account_proof};
use crate::config::{AclEntry, AclStore, AuthSource, HostConfig, PeersStore};
use crate::endpoint::{FramedBiStream, NatmuxConnection};
use crate::error::NetError;
use crate::pairing::PairingManager;
use crate::password::PasswordAuthManager;

const REJECT_CLOSE_GRACE: Duration = Duration::from_millis(250);

/// Shared host handshake state enforcing `Hello` timeout, max unauthenticated connections,
/// ACL denylist/lookup, ticket redemption, password auth, account proof, and peer sync.
#[derive(Debug, Clone)]
pub struct HostHandshakeGate {
    host_config: Arc<RwLock<HostConfig>>,
    shells_override: Option<Vec<ShellProfile>>,
    features: Vec<String>,
    oem_codepage: u32,
    hello_timeout: Duration,
    unauth_semaphore: Arc<Semaphore>,
    acl: Arc<RwLock<AclStore>>,
    acl_path: Option<PathBuf>,
    pairing: Arc<PairingManager>,
    password_auth: Arc<PasswordAuthManager>,
    account: Option<PersonalAccount>,
    host_id: Option<EndpointId>,
    peers: Option<Arc<RwLock<PeersStore>>>,
    peers_path: Option<PathBuf>,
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
            host_config: Arc::new(RwLock::new(cfg.clone())),
            shells_override: None,
            features: Vec::new(),
            oem_codepage: 0,
            hello_timeout: Duration::from_secs(HELLO_TIMEOUT_SECS),
            unauth_semaphore: Arc::new(Semaphore::new(MAX_UNAUTH_CONNS)),
            acl,
            acl_path,
            pairing,
            password_auth: Arc::new(PasswordAuthManager::new()),
            account: None,
            host_id: None,
            peers: None,
            peers_path: None,
        }
    }

    /// Attaches a live shared [`HostConfig`] handle so runtime password/account changes apply immediately.
    #[must_use]
    pub fn with_shared_host_config(mut self, host_config: Arc<RwLock<HostConfig>>) -> Self {
        self.host_config = host_config;
        self
    }

    /// Overrides the [`PasswordAuthManager`] instance (for example custom test lockout timings).
    #[must_use]
    pub fn with_password_auth(mut self, password_auth: Arc<PasswordAuthManager>) -> Self {
        self.password_auth = password_auth;
        self
    }

    /// Configures personal account authentication and optional peer synchronization stores.
    #[must_use]
    pub fn with_account(
        mut self,
        account: Option<PersonalAccount>,
        host_id: Option<EndpointId>,
        peers: Option<Arc<RwLock<PeersStore>>>,
        peers_path: Option<PathBuf>,
    ) -> Self {
        self.account = account;
        self.host_id = host_id;
        self.peers = peers;
        self.peers_path = peers_path;
        self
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

    /// Returns the shared host configuration store.
    #[must_use]
    pub fn host_config(&self) -> &Arc<RwLock<HostConfig>> {
        &self.host_config
    }

    /// Returns the shared pairing manager.
    #[must_use]
    pub fn pairing(&self) -> &Arc<PairingManager> {
        &self.pairing
    }

    /// Returns the shared password authentication and lockout manager.
    #[must_use]
    pub fn password_auth(&self) -> &Arc<PasswordAuthManager> {
        &self.password_auth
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
    /// Mechanism that authorized this peer for the current session.
    pub auth_source: AuthSource,
    /// Whether this peer is transient (not saved to `acl.toml`, removed on disconnect).
    pub ephemeral: bool,
    /// Optional maximum session lifetime after handshake.
    pub session_ttl: Option<Duration>,
    /// Active `natmux/1` QUIC connection wrapper.
    pub connection: NatmuxConnection,
    /// Open `Control` bidirectional stream ready for post-handshake control traffic.
    pub control_stream: FramedBiStream,
}

/// Optional v0.1/v0.2 authentication and peer-sync parameters supplied by the client handshake.
#[derive(Debug, Clone, Default)]
pub struct ClientHandshakeOptions<'a> {
    /// One-time 128-bit pairing secret redeemed from a `natmux1...` ticket.
    pub pair_secret: Option<[u8; PAIR_SECRET_LEN]>,
    /// Reusable host password for password-based pairing (`v0.2`).
    pub password: Option<String>,
    /// Personal master account identity used to sign proof and sync peer tables (`v0.2`).
    pub account: Option<&'a PersonalAccount>,
    /// Signed peer records offered by the client for bidirectional account sync (`v0.2`).
    pub account_peers: Vec<AccountPeerRecord>,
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
/// 3. Host denylist check prior to any credential check.
/// 4. Authentication via one-time pairing secret, host password, personal account proof, or existing ACL entry.
/// 5. Signed `account_peers` bidirectional merge when both peers belong to the same personal account.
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
    {
        let acl_guard = gate.acl.read().await;
        if acl_guard.is_denied(&remote_id) {
            drop(acl_guard);
            let msg = "peer is explicitly denied by host ACL";
            send_conn_error_and_close(&conn, &mut control, ErrorCode::Unauthorized, msg).await;
            return Err(NetError::RemoteRejected {
                code: ErrorCode::Unauthorized,
                message: msg.to_owned(),
            });
        }
    }

    let host_cfg = gate.host_config.read().await.clone();
    let (peer_name, role, auth_source, account_verified, ephemeral, session_ttl) =
        authenticate_peer(&conn, &mut control, gate, &host_cfg, &hello, remote_id).await?;

    let mut welcome_account_peers = Vec::new();
    if hello.proto_minor >= 2
        && account_verified
        && let Some(host_account) = &gate.account
        && let Some(peers_lock) = &gate.peers
    {
        let mut peers_guard = peers_lock.write().await;
        if !hello.account_peers.is_empty() {
            match merge_account_peers(
                &host_account.account_id(),
                &mut peers_guard,
                &hello.account_peers,
            ) {
                Ok(changed) if changed > 0 => {
                    if let Some(path) = &gate.peers_path {
                        peers_guard.save(path)?;
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    drop(peers_guard);
                    let msg = err.to_string();
                    send_conn_error_and_close(
                        &conn,
                        &mut control,
                        ErrorCode::InvalidArgument,
                        &msg,
                    )
                    .await;
                    return Err(err);
                }
            }
        }
        welcome_account_peers = host_account.export_synced_peers(&peers_guard);
    }

    let capabilities = role.capabilities().to_vec();
    let shells = gate
        .shells_override
        .clone()
        .unwrap_or_else(|| host_cfg.shells.to_welcome_profiles());
    let welcome = Welcome {
        host_name: host_cfg.name,
        caps: capabilities.iter().map(|c| c.as_str().to_owned()).collect(),
        shells,
        features: gate.features.clone(),
        oem_codepage: gate.oem_codepage,
        proto_minor: hello.proto_minor.min(PROTO_MINOR),
        account_peers: welcome_account_peers,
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
        auth_source,
        ephemeral,
        session_ttl,
        connection: conn,
        control_stream: control,
    })
}

fn verify_optional_account_proof(
    conn: &NatmuxConnection,
    gate: &HostHandshakeGate,
    host_cfg: &HostConfig,
    hello: &Hello,
    remote_id: EndpointId,
) -> Result<bool, NetError> {
    let Some(proof) = hello.account_proof.as_ref() else {
        return Ok(false);
    };
    let Some(host_account_id) = resolved_host_account_id(gate, host_cfg)? else {
        return Ok(false);
    };
    let Some(host_id) = gate.host_id.or_else(|| conn.local_id()) else {
        return Ok(false);
    };
    Ok(matches!(
        verify_account_proof(proof, &remote_id, &host_id),
        Ok(claimed) if claimed == host_account_id
    ))
}

async fn authenticate_peer(
    conn: &NatmuxConnection,
    control: &mut FramedBiStream,
    gate: &HostHandshakeGate,
    host_cfg: &HostConfig,
    hello: &Hello,
    remote_id: EndpointId,
) -> Result<(String, Role, AuthSource, bool, bool, Option<Duration>), NetError> {
    if let Some(secret) = hello.pair_secret.as_deref() {
        return match gate.pairing.verify_and_consume_grant(secret) {
            Ok(grant) => {
                let source = AuthSource::Ticket;
                let assigned = if grant.ephemeral {
                    let mut acl = gate.acl.write().await;
                    acl.upsert_ephemeral(remote_id, hello.client_name.clone(), grant.role, source)
                } else {
                    persist_paired_peer(gate, remote_id, &hello.client_name, grant.role, source)
                        .await?
                };
                let account_verified = !grant.ephemeral
                    && verify_optional_account_proof(conn, gate, host_cfg, hello, remote_id)?;
                Ok((
                    assigned,
                    grant.role,
                    source,
                    account_verified,
                    grant.ephemeral,
                    grant.session_ttl,
                ))
            }
            Err(pair_err) => {
                let msg = pair_err.to_string();
                send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, &msg).await;
                Err(NetError::Pairing(pair_err))
            }
        };
    }

    if let Some(password) = hello.password.as_deref() {
        return match gate
            .password_auth
            .verify_attempt(remote_id, password, host_cfg)
        {
            Ok((role, generation)) => {
                let source = AuthSource::Password { generation };
                let assigned =
                    persist_paired_peer(gate, remote_id, &hello.client_name, role, source).await?;
                let account_verified =
                    verify_optional_account_proof(conn, gate, host_cfg, hello, remote_id)?;
                Ok((assigned, role, source, account_verified, false, None))
            }
            Err(pw_err) => {
                let err = NetError::Password(pw_err);
                let code = err.error_code().unwrap_or(ErrorCode::Unauthorized);
                let msg = err.to_string();
                send_conn_error_and_close(conn, control, code, &msg).await;
                Err(err)
            }
        };
    }

    if let Some(proof) = hello.account_proof.as_ref() {
        let has_persistent_acl = {
            let acl_guard = gate.acl.read().await;
            acl_guard.find_persistent_by_id(&remote_id).is_some()
        };
        let host_account_id = resolved_host_account_id(gate, host_cfg)?;
        if let Some(host_account_id) = host_account_id {
            let host_id = match gate.host_id.or_else(|| conn.local_id()) {
                Some(id) => id,
                None => {
                    let msg = "host endpoint identity unavailable for account verification";
                    send_conn_error_and_close(conn, control, ErrorCode::Internal, msg).await;
                    return Err(NetError::RemoteRejected {
                        code: ErrorCode::Internal,
                        message: msg.to_owned(),
                    });
                }
            };
            match verify_account_proof(proof, &remote_id, &host_id) {
                Ok(claimed_account) if claimed_account == host_account_id => {
                    let source = AuthSource::Account;
                    let assigned = persist_paired_peer(
                        gate,
                        remote_id,
                        &hello.client_name,
                        Role::Admin,
                        source,
                    )
                    .await?;
                    return Ok((assigned, Role::Admin, source, true, false, None));
                }
                Ok(_) if has_persistent_acl => {
                    // Client created/switched account, but already holds a valid ticket/password ACL entry.
                }
                Ok(_) => {
                    let msg = "account proof does not match this host's personal account";
                    send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, msg).await;
                    return Err(NetError::RemoteRejected {
                        code: ErrorCode::Unauthorized,
                        message: msg.to_owned(),
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, &msg).await;
                    return Err(err);
                }
            }
        } else if !has_persistent_acl {
            let msg = "host is not linked to any personal account";
            send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, msg).await;
            return Err(NetError::RemoteRejected {
                code: ErrorCode::Unauthorized,
                message: msg.to_owned(),
            });
        }
    }

    let existing = {
        let acl_guard = gate.acl.read().await;
        acl_guard.find_persistent_by_id(&remote_id).cloned()
    };

    let Some(entry) = existing else {
        let msg = "peer is not authorized in host ACL";
        send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, msg).await;
        return Err(NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            message: msg.to_owned(),
        });
    };

    if let AuthSource::Password { generation } = entry.auth_source
        && (host_cfg.password_hash.is_none() || host_cfg.password_gen != generation)
    {
        let msg = "host password has changed; re-authenticate with the current password";
        send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, msg).await;
        return Err(NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            message: msg.to_owned(),
        });
    }

    let same_account = entry.auth_source == AuthSource::Account
        && resolved_host_account_id(gate, host_cfg)?.is_some();
    if entry.auth_source == AuthSource::Account && !same_account {
        let msg = "host personal account was unlinked; peer must re-authenticate";
        send_conn_error_and_close(conn, control, ErrorCode::Unauthorized, msg).await;
        return Err(NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            message: msg.to_owned(),
        });
    }

    Ok((
        entry.name,
        entry.role,
        entry.auth_source,
        same_account,
        false,
        None,
    ))
}

fn resolved_host_account_id(
    gate: &HostHandshakeGate,
    host_cfg: &HostConfig,
) -> Result<Option<EndpointId>, NetError> {
    if let Some(acc) = &gate.account {
        return Ok(Some(acc.account_id()));
    }
    match &host_cfg.account_id {
        Some(raw) => raw
            .parse::<EndpointId>()
            .map(Some)
            .map_err(|err| NetError::InvalidConfig {
                key: "account_id".to_owned(),
                reason: format!("invalid host account_id `{raw}`: {err}"),
            }),
        None => Ok(None),
    }
}

/// Executes the client-side `Control` handshake (`Hello` -> `Welcome`) within `timeout`.
pub async fn client_handshake(
    conn: &NatmuxConnection,
    client_name: impl Into<String>,
    features: Vec<String>,
    pair_secret: Option<[u8; PAIR_SECRET_LEN]>,
    timeout: Duration,
) -> Result<ClientHandshakeOutcome, NetError> {
    client_handshake_with_options(
        conn,
        client_name,
        features,
        ClientHandshakeOptions {
            pair_secret,
            ..Default::default()
        },
        timeout,
    )
    .await
}

/// Executes the client-side `Control` handshake with full `v0.2` authentication and sync options.
pub async fn client_handshake_with_options(
    conn: &NatmuxConnection,
    client_name: impl Into<String>,
    features: Vec<String>,
    options: ClientHandshakeOptions<'_>,
    timeout: Duration,
) -> Result<ClientHandshakeOutcome, NetError> {
    let mut control = conn.open_bi_stream(StreamType::Control).await?;
    let account_proof = match (options.account, conn.local_id()) {
        (Some(acc), Some(client_id)) => Some(acc.sign_proof(&client_id, &conn.remote_id())),
        _ => None,
    };

    let hello = Hello {
        proto_minor: PROTO_MINOR,
        client_name: client_name.into(),
        features,
        pair_secret: options.pair_secret.map(|s| s.to_vec()),
        password: options.password,
        account_proof,
        account_peers: options.account_peers,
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
    auth_source: AuthSource,
) -> Result<String, NetError> {
    let mut acl = gate.acl.write().await;
    acl.upsert(AclEntry {
        name: client_name.to_owned(),
        endpoint_id,
        role,
        auth_source,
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
