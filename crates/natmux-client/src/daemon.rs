//! Client daemon lifecycle, idle-timeout shutdown, and management RPC execution.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use iroh::RelayUrl;
use natmux_net::{
    ClientState, ConfigPaths, EndpointConfig, FramedBiStream, NatmuxEndpoint, PersonalAccount,
    SupportInvite, compute_support_offer_tag, format_short_code, generate_short_code,
    init_client_state, normalize_short_code,
};
use natmux_proto::StreamType;
use natmux_proto::constants::{
    DEFAULT_SUPPORT_OFFER_TTL_SECS, DEFAULT_UPGRADE_CONFIRM_TIMEOUT_SECS, PAIR_SECRET_LEN,
    SUPPORT_OFFER_TAG_LEN, UPGRADE_CHUNK_BYTES,
};
use natmux_proto::types::ErrorCode;
use natmux_proto::wire::control::OpenAccepted;
use natmux_proto::wire::local_ipc::{
    AccountStatusResponse, DaemonStatusResponse, ListPeersResponse, PairByPasswordRequest,
    PairResponse, PeerConnectionStatus, SavedPeerInfo, SupportOfferCancelRequest,
    SupportOfferConnectedResponse, SupportOfferRequest, SupportOfferResponse,
    SupportOfferWaitRequest, UpgradeHostRequest, UpgradeHostResponse,
};
use natmux_proto::wire::pty::PtySessionsList;
use natmux_proto::wire::upgrade::{
    UpgradeChunk, UpgradeConfirm, UpgradeFrame, UpgradeOpen, UpgradeStage,
};
use prost::Message;
use tokio::sync::{Notify, RwLock, watch};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::error::ClientError;
use crate::ipc::handle_ipc_connection;
use crate::ipc_transport::{IpcEndpoint, IpcListener, ipc_endpoint_for_paths};
use crate::pool::{ConnectionPool, PooledHostConn};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Configuration options for starting [`ClientDaemon`].
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    /// Overrides `ClientConfig.idle_timeout` when `Some`.
    pub idle_timeout: Option<Duration>,
    /// Timeout applied to individual QUIC dials and `Control` handshakes.
    pub connect_timeout: Duration,
    /// Overrides the client display name sent in `Hello`.
    pub client_name: Option<String>,
    /// Uses deterministic loopback-only `EndpointConfig::loopback` (for automated tests).
    pub loopback: bool,
    /// Optional full [`EndpointConfig`] override.
    pub endpoint_config: Option<EndpointConfig>,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            idle_timeout: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            client_name: None,
            loopback: false,
            endpoint_config: None,
        }
    }
}

/// Handle to a running [`ClientDaemon`] instance.
#[derive(Debug)]
pub struct DaemonHandle {
    ipc_endpoint: IpcEndpoint,
    client_endpoint_id: iroh::EndpointId,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<Result<(), ClientError>>>,
}

impl DaemonHandle {
    /// Returns the local IPC endpoint (Named Pipe or Unix socket) served by this daemon.
    #[must_use]
    pub fn ipc_endpoint(&self) -> &IpcEndpoint {
        &self.ipc_endpoint
    }

    /// Returns the Ed25519 [`iroh::EndpointId`] of the running client daemon.
    #[must_use]
    pub fn client_endpoint_id(&self) -> iroh::EndpointId {
        self.client_endpoint_id
    }

    /// Signals the daemon to shut down gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Waits for the daemon background task to exit and returns its final result.
    pub async fn wait(&mut self) -> Result<(), ClientError> {
        let Some(handle) = self.task.take() else {
            return Ok(());
        };
        handle
            .await
            .map_err(|err| ClientError::DaemonUnavailable(format!("daemon task panicked: {err}")))?
    }

    /// Requests shutdown and awaits full daemon cleanup (IPC listener + QUIC endpoint close).
    pub async fn stop(mut self) -> Result<(), ClientError> {
        self.shutdown();
        self.wait().await
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Client daemon owning `client.key`, the `NatmuxEndpoint`, connection pool, and local IPC server.
#[derive(Debug)]
pub struct ClientDaemon;

impl ClientDaemon {
    /// Initializes client state from `paths` and starts the daemon with default options.
    pub async fn start(paths: ConfigPaths) -> Result<DaemonHandle, ClientError> {
        Self::start_with_options(paths, DaemonOptions::default()).await
    }

    /// Initializes client state from `paths` and starts the daemon with custom `options`.
    pub async fn start_with_options(
        paths: ConfigPaths,
        options: DaemonOptions,
    ) -> Result<DaemonHandle, ClientError> {
        let state = init_client_state(&paths)?;
        let idle_timeout = match options.idle_timeout {
            Some(d) => d,
            None => state.config.idle_timeout_duration()?,
        };

        let endpoint_cfg = if let Some(cfg) = options.endpoint_config {
            cfg
        } else if options.loopback {
            EndpointConfig::loopback(state.secret_key.clone())
        } else {
            EndpointConfig::from_client_config(state.secret_key.clone(), &state.config)?
        };

        let endpoint = NatmuxEndpoint::bind(endpoint_cfg).await?;
        let client_endpoint_id = endpoint.id();
        let ipc_endpoint = ipc_endpoint_for_paths(&paths);
        let listener = IpcListener::bind(ipc_endpoint.clone()).await?;

        let client_name = options
            .client_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(default_client_name);

        let shared_state = Arc::new(RwLock::new(state));
        let pool = ConnectionPool::new(
            endpoint,
            Arc::clone(&shared_state),
            client_name,
            options.connect_timeout,
        );
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let core = Arc::new(DaemonCore {
            state: shared_state,
            pool,
            started_at: Instant::now(),
            idle_timeout,
            active_count: AtomicUsize::new(0),
            last_activity_ms: AtomicU64::new(0),
            idle_notify: Notify::new(),
            shutdown_tx: shutdown_tx.clone(),
            shutdown_rx,
            upgrade_progress: std::sync::Mutex::new(None),
            pending_offers: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        });

        let task = tokio::spawn(run_daemon_loop(core, listener));

        Ok(DaemonHandle {
            ipc_endpoint,
            client_endpoint_id,
            shutdown_tx,
            task: Some(task),
        })
    }
}

/// Shared state accessed by IPC request handlers and stream proxies.
#[derive(Debug)]
pub(crate) struct DaemonCore {
    state: Arc<RwLock<ClientState>>,
    pool: ConnectionPool,
    started_at: Instant,
    idle_timeout: Duration,
    active_count: AtomicUsize,
    last_activity_ms: AtomicU64,
    idle_notify: Notify,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    upgrade_progress: std::sync::Mutex<Option<UpgradeProgressState>>,
    pending_offers: Arc<
        tokio::sync::Mutex<
            std::collections::HashMap<[u8; SUPPORT_OFFER_TAG_LEN], PendingSupportOffer>,
        >,
    >,
}

#[derive(Debug)]
struct PendingSupportOffer {
    offer_id: String,
    secret: [u8; PAIR_SECRET_LEN],
    alias: String,
    role: natmux_proto::Role,
    expires_at: Instant,
    connected_tx: watch::Sender<Option<SupportOfferConnectedResponse>>,
    connected_rx: watch::Receiver<Option<SupportOfferConnectedResponse>>,
}

#[derive(Debug, Clone)]
struct UpgradeProgressState {
    peer_name: String,
    sent_bytes: u64,
    total_bytes: u64,
    stage: String,
}

/// RAII guard preventing daemon idle shutdown while an RPC or stream proxy is active.
pub(crate) struct ActivityGuard {
    core: Arc<DaemonCore>,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.core.record_activity();
        let prev = self.core.active_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.core.idle_notify.notify_one();
        }
    }
}

impl DaemonCore {
    pub(crate) fn begin_activity(self: &Arc<Self>) -> ActivityGuard {
        self.active_count.fetch_add(1, Ordering::AcqRel);
        self.record_activity();
        self.idle_notify.notify_one();
        ActivityGuard {
            core: Arc::clone(self),
        }
    }

    pub(crate) fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    pub(crate) fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub(crate) async fn handle_status(
        &self,
        target_host: Option<&str>,
    ) -> Result<DaemonStatusResponse, ClientError> {
        let client_endpoint_id = self.pool.client_endpoint_id().to_string();
        let uptime_secs = self.started_at.elapsed().as_secs();

        let Some(host) = target_host else {
            return Ok(DaemonStatusResponse {
                daemon_running: true,
                client_endpoint_id,
                uptime_secs,
                peer: None,
            });
        };

        let (alias, peer) = self.pool.resolve_target(host).await?;
        let pooled = self.pool.get_or_connect(&peer).await?;
        let summary = pooled.stats_summary();
        let saved = {
            let state = self.state.read().await;
            alias
                .as_deref()
                .and_then(|name| state.peers.peers.get(name).cloned())
                .unwrap_or(peer)
        };

        let host_version = pooled
            .welcome()
            .features
            .iter()
            .find_map(|f| f.strip_prefix("version:"))
            .map(str::to_owned);
        let resolved_name = alias.unwrap_or_else(|| host.to_owned());
        let (upgrade_sent_bytes, upgrade_total_bytes, upgrade_stage) = self
            .upgrade_progress
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .filter(|p| p.peer_name == resolved_name || p.peer_name == host)
                    .map(|p| {
                        (
                            Some(p.sent_bytes),
                            Some(p.total_bytes),
                            Some(p.stage.clone()),
                        )
                    })
            })
            .unwrap_or((None, None, None));

        Ok(DaemonStatusResponse {
            daemon_running: true,
            client_endpoint_id,
            uptime_secs,
            peer: Some(PeerConnectionStatus {
                name: resolved_name,
                endpoint_id: saved.endpoint_id.to_string(),
                connected: pooled.is_alive(),
                path_kind: summary.path_kind.to_owned(),
                rtt_ms: summary
                    .rtt
                    .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                relay_url: saved.relay_url,
                direct_addrs: saved
                    .direct_addrs
                    .into_iter()
                    .map(|addr| addr.to_string())
                    .collect(),
                host_version,
                upgrade_sent_bytes,
                upgrade_total_bytes,
                upgrade_stage,
            }),
        })
    }

    pub(crate) async fn handle_list_peers(
        &self,
        _include_lan: bool,
    ) -> Result<ListPeersResponse, ClientError> {
        let entries: Vec<(String, natmux_net::SavedPeer)> = {
            let state = self.state.read().await;
            state
                .peers
                .peers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let mut saved = Vec::with_capacity(entries.len());
        for (name, peer) in entries {
            let connected = self.pool.is_connected(&peer.endpoint_id).await;
            saved.push(SavedPeerInfo {
                name,
                endpoint_id: peer.endpoint_id.to_string(),
                relay_url: peer.relay_url,
                direct_addrs: peer
                    .direct_addrs
                    .into_iter()
                    .map(|addr| addr.to_string())
                    .collect(),
                connected,
            });
        }

        for (alias, endpoint_id) in self.pool.list_ephemeral_peers().await {
            if saved.iter().any(|s| s.name == alias) {
                continue;
            }
            saved.push(SavedPeerInfo {
                name: alias,
                endpoint_id: endpoint_id.to_string(),
                relay_url: None,
                direct_addrs: Vec::new(),
                connected: true,
            });
        }

        Ok(ListPeersResponse {
            saved,
            discovered: Vec::new(),
        })
    }

    pub(crate) async fn handle_support_offer_create(
        &self,
        req: &SupportOfferRequest,
    ) -> Result<SupportOfferResponse, ClientError> {
        let role: natmux_proto::Role = req
            .role
            .parse()
            .map_err(|_| ClientError::InvalidArgument(format!("invalid role `{}`", req.role)))?;
        let ttl_secs = if req.offer_ttl_secs == 0 {
            DEFAULT_SUPPORT_OFFER_TTL_SECS
        } else {
            req.offer_ttl_secs
        };
        let mut secret = [0u8; PAIR_SECRET_LEN];
        use rand::RngCore as _;
        rand::rngs::OsRng.fill_bytes(&mut secret);
        let offer_tag = compute_support_offer_tag(&secret);
        let offer_id = offer_tag
            .iter()
            .fold(String::with_capacity(32), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        let raw_code = generate_short_code();
        let norm_code = normalize_short_code(&raw_code)?;
        let short_code = format_short_code(&norm_code);
        let alias = match req
            .alias
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => {
                natmux_net::validate_peer_alias(explicit)
                    .map_err(|e| ClientError::InvalidArgument(e.to_string()))?;
                explicit.to_owned()
            }
            None => format!("support-{norm_code}"),
        };

        let relay_only = req.relay_only || self.state.read().await.config.relay_only;
        let mut endpoint_addr = self.pool.endpoint().addr();
        if relay_only
            && !endpoint_addr
                .addrs
                .iter()
                .any(|a| matches!(a, iroh::TransportAddr::Relay(_)))
        {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(150)).await;
                endpoint_addr = self.pool.endpoint().addr();
                if endpoint_addr
                    .addrs
                    .iter()
                    .any(|a| matches!(a, iroh::TransportAddr::Relay(_)))
                {
                    break;
                }
            }
        }
        let mut relay_url = None;
        let mut direct_addrs = Vec::new();
        for addr in endpoint_addr.addrs {
            match addr {
                iroh::TransportAddr::Relay(url) if relay_url.is_none() => relay_url = Some(url),
                iroh::TransportAddr::Ip(sock) if !relay_only && !sock.ip().is_unspecified() => {
                    direct_addrs.push(sock);
                }
                _ => {}
            }
        }
        if relay_only && relay_url.is_none() && direct_addrs.is_empty() {
            return Err(ClientError::InvalidArgument(
                "relay-only support offer requires an active relay connection; try again in a moment"
                    .to_owned(),
            ));
        }

        let invite = SupportInvite {
            operator_endpoint_id: self.pool.client_endpoint_id(),
            relay_url,
            direct_addrs,
            offer_secret: secret,
            role,
            session_ttl_secs: req.session_ttl_secs,
            label: req.label.clone(),
        };
        let invite_token = invite.encode()?;
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs);
        let expires_at_unix_secs = std::time::SystemTime::now()
            .checked_add(Duration::from_secs(ttl_secs))
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());

        let (connected_tx, connected_rx) = watch::channel(None);
        {
            let mut offers = self.pending_offers.lock().await;
            let now = Instant::now();
            offers.retain(|_, o| o.expires_at > now);
            offers.insert(
                offer_tag,
                PendingSupportOffer {
                    offer_id: offer_id.clone(),
                    secret,
                    alias: alias.clone(),
                    role,
                    expires_at,
                    connected_tx,
                    connected_rx,
                },
            );
        }
        self.record_activity();
        self.idle_notify.notify_one();

        Ok(SupportOfferResponse {
            offer_id,
            short_code,
            invite_token,
            alias,
            expires_at_unix_secs,
        })
    }

    pub(crate) async fn handle_support_offer_wait(
        &self,
        req: &SupportOfferWaitRequest,
    ) -> Result<SupportOfferConnectedResponse, ClientError> {
        let (mut rx, expires_at) = {
            let offers = self.pending_offers.lock().await;
            let Some((_, offer)) = offers.iter().find(|(_, o)| o.offer_id == req.offer_id) else {
                return Err(ClientError::PeerNotFound(format!(
                    "support offer `{}` not found or already redeemed",
                    req.offer_id
                )));
            };
            if let Some(done) = offer.connected_rx.borrow().clone() {
                return Ok(done);
            }
            (offer.connected_rx.clone(), offer.expires_at)
        };

        let remaining = expires_at.saturating_duration_since(Instant::now());
        let budget = if req.timeout_secs > 0 {
            remaining.min(Duration::from_secs(req.timeout_secs))
        } else {
            remaining
        };
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            if let Some(done) = rx.borrow().clone() {
                return Ok(done);
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => {
                    return Err(ClientError::RemoteRejected {
                        code: ErrorCode::Unauthorized,
                        message: "support offer was cancelled or expired".to_owned(),
                    });
                }
                Err(_) => {
                    return Err(ClientError::Timeout(budget));
                }
            }
        }
    }

    pub(crate) async fn handle_support_offer_cancel(
        &self,
        req: &SupportOfferCancelRequest,
    ) -> Result<(), ClientError> {
        let mut offers = self.pending_offers.lock().await;
        let tag = offers
            .iter()
            .find(|(_, o)| o.offer_id == req.offer_id)
            .map(|(k, _)| *k);
        if let Some(tag) = tag {
            offers.remove(&tag);
        }
        Ok(())
    }

    pub(crate) async fn handle_pair(
        &self,
        ticket: &str,
        name: Option<String>,
    ) -> Result<PairResponse, ClientError> {
        self.pool.pair(ticket, name).await
    }

    pub(crate) async fn handle_pair_by_password(
        &self,
        req: &PairByPasswordRequest,
    ) -> Result<PairResponse, ClientError> {
        self.pool.pair_by_password(req).await
    }

    pub(crate) async fn handle_remote_sessions_list(
        &self,
        peer: &str,
    ) -> Result<PtySessionsList, ClientError> {
        self.pool.list_remote_sessions(peer).await
    }

    pub(crate) async fn handle_account_init(&self) -> Result<AccountStatusResponse, ClientError> {
        let state = self.state.read().await;
        let paths = state.paths.clone();
        let synced_peers = count_synced_peers(&state);
        drop(state);

        let (account, token) = PersonalAccount::init(&paths)?;
        let account_id = account.account_id().to_string();
        self.pool.set_account(Some(account)).await;
        {
            let mut guard = self.state.write().await;
            guard.config.account_id = Some(account_id.clone());
        }
        Ok(AccountStatusResponse {
            initialized: true,
            account_id: Some(account_id),
            key_token: Some(token),
            synced_peers,
        })
    }

    pub(crate) async fn handle_account_login(
        &self,
        key_or_phrase: &str,
    ) -> Result<AccountStatusResponse, ClientError> {
        let state = self.state.read().await;
        let paths = state.paths.clone();
        let synced_peers = count_synced_peers(&state);
        drop(state);

        let account = PersonalAccount::login(&paths, key_or_phrase)?;
        let account_id = account.account_id().to_string();
        let token = account.export_token();
        self.pool.set_account(Some(account)).await;
        {
            let mut guard = self.state.write().await;
            guard.config.account_id = Some(account_id.clone());
        }
        Ok(AccountStatusResponse {
            initialized: true,
            account_id: Some(account_id),
            key_token: Some(token),
            synced_peers,
        })
    }

    pub(crate) async fn handle_account_status(&self) -> Result<AccountStatusResponse, ClientError> {
        let state = self.state.read().await;
        let synced_peers = count_synced_peers(&state);
        let account = PersonalAccount::load(&state.paths)?;
        drop(state);

        match account {
            Some(acc) => Ok(AccountStatusResponse {
                initialized: true,
                account_id: Some(acc.account_id().to_string()),
                key_token: Some(acc.export_token()),
                synced_peers,
            }),
            None => Ok(AccountStatusResponse {
                initialized: false,
                account_id: None,
                key_token: None,
                synced_peers,
            }),
        }
    }

    pub(crate) async fn handle_account_logout(&self) -> Result<(), ClientError> {
        let state = self.state.read().await;
        let paths = state.paths.clone();
        drop(state);

        PersonalAccount::logout(&paths)?;
        self.pool.set_account(None).await;
        {
            let mut guard = self.state.write().await;
            guard.config.account_id = None;
        }
        Ok(())
    }

    pub(crate) async fn handle_forget(&self, name: &str) -> Result<(), ClientError> {
        let (removed, still_referenced) = {
            let mut state = self.state.write().await;
            let removed = state
                .peers
                .forget(name)
                .ok_or_else(|| ClientError::PeerNotFound(name.to_owned()))?;
            state.peers.save(&state.paths.peers())?;
            let still_referenced = state
                .peers
                .peers
                .values()
                .any(|p| p.endpoint_id == removed.endpoint_id);
            (removed, still_referenced)
        };
        if !still_referenced {
            self.pool.disconnect(&removed.endpoint_id).await;
        }
        Ok(())
    }

    pub(crate) async fn handle_rename(
        &self,
        old_name: &str,
        new_name: &str,
    ) -> Result<(), ClientError> {
        let trimmed = new_name.trim();
        natmux_net::validate_peer_alias(trimmed)
            .map_err(|e| ClientError::InvalidArgument(e.to_string()))?;
        let mut state = self.state.write().await;
        state.peers.rename(old_name, trimmed)?;
        state.peers.save(&state.paths.peers())?;
        Ok(())
    }

    pub(crate) async fn handle_set_addr(
        &self,
        name: &str,
        relay_url: Option<String>,
        direct_addrs: Vec<String>,
    ) -> Result<(), ClientError> {
        let parsed_relay = match relay_url {
            Some(raw) if !raw.trim().is_empty() => {
                let trimmed = raw.trim();
                trimmed.parse::<RelayUrl>().map_err(|err| {
                    ClientError::InvalidArgument(format!("invalid relay URL `{trimmed}`: {err}"))
                })?;
                Some(trimmed.to_owned())
            }
            _ => None,
        };

        let mut parsed_addrs = Vec::with_capacity(direct_addrs.len());
        for raw in direct_addrs {
            let trimmed = raw.trim();
            let addr: SocketAddr = trimmed.parse().map_err(|err| {
                ClientError::InvalidArgument(format!("invalid socket address `{trimmed}`: {err}"))
            })?;
            parsed_addrs.push(addr);
        }

        let mut state = self.state.write().await;
        state.peers.set_addrs(name, parsed_relay, parsed_addrs)?;
        state.peers.save(&state.paths.peers())?;
        Ok(())
    }

    pub(crate) async fn open_stream(
        &self,
        target_host: &str,
        stream_type: StreamType,
        open_payload: &[u8],
    ) -> Result<(Arc<PooledHostConn>, FramedBiStream, OpenAccepted), ClientError> {
        let (_, peer) = self.pool.resolve_target(target_host).await?;
        self.pool
            .open_bi_stream_with_retry(&peer, stream_type, open_payload)
            .await
    }

    pub(crate) async fn subscribe_video(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<tokio::sync::mpsc::Receiver<crate::video_bridge::BridgedVideoFrame>, ClientError>
    {
        let (_, peer) = self.pool.resolve_target(target_host).await?;
        let pooled = self.pool.get_or_connect(&peer).await?;
        Ok(pooled.subscribe_video(session_id).await)
    }

    pub(crate) async fn subscribe_audio(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<tokio::sync::mpsc::Receiver<natmux_proto::wire::audio::AudioPacket>, ClientError>
    {
        let (_, peer) = self.pool.resolve_target(target_host).await?;
        let pooled = self.pool.get_or_connect(&peer).await?;
        Ok(pooled.subscribe_audio(session_id).await)
    }

    pub(crate) async fn open_input_stream(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<(Arc<PooledHostConn>, natmux_net::FramedSendStream), ClientError> {
        let (_, peer) = self.pool.resolve_target(target_host).await?;
        let pooled = self.pool.get_or_connect(&peer).await?;
        let send = pooled.open_input_stream(session_id).await?;
        Ok((pooled, send))
    }

    pub(crate) async fn upgrade_host(
        &self,
        req: &UpgradeHostRequest,
    ) -> Result<UpgradeHostResponse, ClientError> {
        let binary_path = match req.binary_path.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => PathBuf::from(p),
            _ => std::env::current_exe().map_err(|source| ClientError::Io {
                context: "resolve current executable for upgrade",
                source,
            })?,
        };
        let bytes = tokio::fs::read(&binary_path).await.map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                ClientError::RemoteRejected {
                    code: ErrorCode::NotFound,
                    message: format!("upgrade binary not found: {}", binary_path.display()),
                }
            } else {
                ClientError::Io {
                    context: "read upgrade binary",
                    source,
                }
            }
        })?;
        if bytes.is_empty() {
            return Err(ClientError::RemoteRejected {
                code: ErrorCode::InvalidArgument,
                message: format!("upgrade binary {} is empty", binary_path.display()),
            });
        }
        let digest = blake3::hash(&bytes);
        let total_bytes = bytes.len() as u64;
        let detected_os = detect_binary_os(&bytes);

        let (peer_name_opt, peer) = self.pool.resolve_target(&req.target_host).await?;
        let peer_name = peer_name_opt.unwrap_or_else(|| req.target_host.clone());
        let pooled = self.pool.get_or_connect(&peer).await?;
        let welcome = pooled.welcome().clone();

        let previous_version = welcome
            .features
            .iter()
            .find_map(|f| f.strip_prefix("version:"))
            .unwrap_or("unknown")
            .to_owned();
        let host_platform = welcome
            .features
            .iter()
            .find_map(|f| f.strip_prefix("platform:"))
            .unwrap_or("");
        let (host_os, host_arch) = host_platform
            .split_once('-')
            .unwrap_or((std::env::consts::OS, std::env::consts::ARCH));

        if !welcome.caps.iter().any(|c| c == "host.upgrade") {
            return Err(ClientError::RemoteRejected {
                code: ErrorCode::Unsupported,
                message: format!(
                    "host '{}' (version {}) does not advertise host.upgrade capability (requires v0.4.0+ admin)",
                    peer_name, previous_version
                ),
            });
        }

        if let Some(bin_os) = detected_os
            && bin_os != host_os
        {
            return Err(ClientError::RemoteRejected {
                code: ErrorCode::InvalidArgument,
                message: format!(
                    "binary {} is for '{}' but host '{}' runs '{}'",
                    binary_path.display(),
                    bin_os,
                    peer_name,
                    host_os
                ),
            });
        }

        let target_version = probe_binary_version(&binary_path)
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        if !req.force && previous_version != "unknown" && previous_version == target_version {
            return Err(ClientError::RemoteRejected {
                code: ErrorCode::InvalidArgument,
                message: format!(
                    "host '{}' is already running version {} (pass --force to reinstall the same version)",
                    peer_name, previous_version
                ),
            });
        }
        let confirm_timeout_secs = if req.rollback_timeout_secs == 0 {
            DEFAULT_UPGRADE_CONFIRM_TIMEOUT_SECS
        } else {
            req.rollback_timeout_secs
        };

        let open = UpgradeOpen {
            target_version: target_version.clone(),
            target_os: host_os.to_owned(),
            target_arch: host_arch.to_owned(),
            total_bytes,
            blake3: digest.as_bytes().to_vec(),
            rollback_timeout_secs: confirm_timeout_secs,
            require_client_confirm: req.require_client_confirm,
        };
        let open_bytes = open.encode_to_vec();
        let (_pooled, bi, _accepted) = self
            .pool
            .open_bi_stream_with_retry(&peer, StreamType::Upgrade, &open_bytes)
            .await?;
        let (mut bi_send, mut bi_recv) = bi.into_split();

        struct UpgradeProgressGuard<'a>(&'a std::sync::Mutex<Option<UpgradeProgressState>>);
        impl Drop for UpgradeProgressGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.0.lock() {
                    *g = None;
                }
            }
        }
        if let Ok(mut g) = self.upgrade_progress.lock() {
            *g = Some(UpgradeProgressState {
                peer_name: peer_name.clone(),
                sent_bytes: 0,
                total_bytes,
                stage: "sending".to_owned(),
            });
        }
        let _progress_guard = UpgradeProgressGuard(&self.upgrade_progress);

        let mut offset = 0u64;
        for chunk in bytes.chunks(UPGRADE_CHUNK_BYTES) {
            let frame_bytes = UpgradeFrame::Chunk(UpgradeChunk {
                offset,
                data: chunk.to_vec(),
            })
            .encode_to_bytes()?;
            bi_send.send_encoded(&frame_bytes).await?;
            offset = offset.saturating_add(chunk.len() as u64);
            if let Ok(mut g) = self.upgrade_progress.lock()
                && let Some(p) = g.as_mut()
            {
                p.sent_bytes = offset;
            }
        }
        if let Ok(mut g) = self.upgrade_progress.lock()
            && let Some(p) = g.as_mut()
        {
            p.stage = "restarting".to_owned();
        }
        let commit_bytes = UpgradeFrame::Commit.encode_to_bytes()?;
        bi_send.send_encoded(&commit_bytes).await?;
        bi_send.finish()?;

        let mut switching = false;
        let mut verified = false;
        loop {
            let raw = match bi_recv.recv_raw().await {
                Ok(Some(raw)) => raw,
                Ok(None) => {
                    if verified {
                        switching = true;
                    }
                    break;
                }
                Err(err) => {
                    if verified {
                        debug!(
                            error = %err,
                            "upgrade stream dropped after host verified staged binary; proceeding to reconnect verification"
                        );
                        switching = true;
                        break;
                    }
                    return Err(err.into());
                }
            };
            let frame = UpgradeFrame::from_raw(raw)?;
            match frame {
                UpgradeFrame::Status(status) => {
                    let stage = UpgradeStage::try_from(status.stage).unwrap_or(UpgradeStage::Error);
                    match stage {
                        UpgradeStage::Switching => {
                            switching = true;
                            break;
                        }
                        UpgradeStage::Error | UpgradeStage::RolledBack => {
                            return Err(ClientError::RemoteRejected {
                                code: ErrorCode::Internal,
                                message: status.detail,
                            });
                        }
                        UpgradeStage::Verified => {
                            verified = true;
                        }
                        UpgradeStage::Staging => {}
                    }
                }
                UpgradeFrame::Close => {
                    if verified {
                        switching = true;
                    }
                    break;
                }
                _ => {}
            }
        }
        if !switching {
            return Err(ClientError::RemoteRejected {
                code: ErrorCode::Internal,
                message: "upgrade stream closed before host entered switching stage".to_owned(),
            });
        }

        // Wait for old host to stop and restart, then force a fresh QUIC connection.
        self.pool.disconnect(&peer.endpoint_id).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;

        let deadline =
            Instant::now() + Duration::from_secs(u64::from(confirm_timeout_secs).max(20));
        while Instant::now() < deadline {
            match self.pool.get_or_connect(&peer).await {
                Ok(new_conn) => {
                    let new_ver = new_conn
                        .welcome()
                        .features
                        .iter()
                        .find_map(|f| f.strip_prefix("version:"))
                        .unwrap_or("unknown")
                        .to_owned();
                    if new_ver == target_version {
                        if req.require_client_confirm {
                            let confirm_bytes = UpgradeFrame::Confirm(UpgradeConfirm {
                                expected_version: target_version.clone(),
                                blake3: digest.as_bytes().to_vec(),
                            })
                            .encode_to_bytes()?;
                            let confirm_bi = new_conn
                                .connection()
                                .open_bi_stream(StreamType::Upgrade)
                                .await?;
                            let (mut c_send, mut c_recv) = confirm_bi.into_split();
                            c_send.send_encoded(&confirm_bytes).await?;
                            let _ = c_send.finish();
                            let _ = c_recv.recv_raw().await;
                        }
                        return Ok(UpgradeHostResponse {
                            previous_version: previous_version.clone(),
                            new_version: new_ver,
                            rolled_back: false,
                            detail: format!(
                                "host '{}' upgraded {} -> {}",
                                peer_name, previous_version, target_version
                            ),
                        });
                    }
                    if new_ver == previous_version && previous_version != target_version {
                        return Ok(UpgradeHostResponse {
                            previous_version: previous_version.clone(),
                            new_version: new_ver,
                            rolled_back: true,
                            detail: format!(
                                "host '{}' rolled back to {}",
                                peer_name, previous_version
                            ),
                        });
                    }
                    self.pool.disconnect(&peer.endpoint_id).await;
                }
                Err(_) => {
                    self.pool.disconnect(&peer.endpoint_id).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        Err(ClientError::RemoteRejected {
            code: ErrorCode::Internal,
            message: format!(
                "timed out waiting for '{}' to reconnect after upgrade",
                peer_name
            ),
        })
    }

    fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn record_activity(&self) {
        self.last_activity_ms
            .store(self.elapsed_ms(), Ordering::Release);
    }
}

fn detect_binary_os(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"MZ") {
        Some("windows")
    } else if bytes.starts_with(b"\x7fELF") {
        Some("linux")
    } else if bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        Some("macos")
    } else {
        None
    }
}

fn probe_binary_version(binary: &PathBuf) -> Option<String> {
    let out = std::process::Command::new(binary)
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace().last().map(str::to_owned)
}

async fn run_daemon_loop(
    core: Arc<DaemonCore>,
    mut listener: IpcListener,
) -> Result<(), ClientError> {
    let idle_task = tokio::spawn(run_idle_monitor(Arc::clone(&core)));
    let mut shutdown_rx = core.subscribe_shutdown();
    let mut clients = JoinSet::new();

    debug!(endpoint = %listener.endpoint(), "client daemon IPC listener ready");

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(stream) => {
                        let c = Arc::clone(&core);
                        clients.spawn(async move {
                            handle_ipc_connection(c, stream).await;
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "client daemon IPC accept failed");
                        break;
                    }
                }
            }
            incoming = core.pool.endpoint().accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let c = Arc::clone(&core);
                clients.spawn(async move {
                    handle_incoming_support_connection(c, incoming).await;
                });
            }
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }

    drop(listener);
    core.request_shutdown();
    while let Some(res) = clients.join_next().await {
        if let Err(err) = res {
            warn!(error = %err, "IPC client handler task terminated abnormally");
        }
    }
    idle_task.abort();
    core.pool.close_all().await;
    Ok(())
}

async fn handle_incoming_support_connection(
    core: Arc<DaemonCore>,
    incoming: iroh::endpoint::Incoming,
) {
    let conn = match core.pool.endpoint().finish_incoming(incoming).await {
        Ok(c) => c,
        Err(err) => {
            debug!(error = %err, "incoming reverse support QUIC handshake failed");
            return;
        }
    };
    let mut uni = match tokio::time::timeout(Duration::from_secs(5), conn.accept_uni_stream()).await
    {
        Ok(Ok(u)) if u.stream_type() == StreamType::Support => u,
        _ => {
            conn.close_with_error(ErrorCode::Unauthorized, "expected support offer tag stream");
            return;
        }
    };
    let tag_bytes = match tokio::time::timeout(Duration::from_secs(5), uni.recv_raw()).await {
        Ok(Ok(Some(raw))) if raw.payload.len() == SUPPORT_OFFER_TAG_LEN => {
            let mut tag = [0u8; SUPPORT_OFFER_TAG_LEN];
            tag.copy_from_slice(&raw.payload);
            tag
        }
        _ => {
            conn.close_with_error(ErrorCode::Unauthorized, "invalid support offer tag");
            return;
        }
    };

    let matched = {
        let mut offers = core.pending_offers.lock().await;
        let now = Instant::now();
        offers.retain(|_, o| o.expires_at > now);
        offers
            .remove(&tag_bytes)
            .map(|o| (o.offer_id, o.secret, o.alias, o.role, o.connected_tx))
    };
    let Some((offer_id, secret, alias, role, connected_tx)) = matched else {
        conn.close_with_error(ErrorCode::Unauthorized, "unknown or expired support offer");
        return;
    };

    match core
        .pool
        .accept_reverse_connection(alias.clone(), conn.clone(), secret)
        .await
    {
        Ok((_pooled, welcome)) => {
            let info = SupportOfferConnectedResponse {
                offer_id,
                alias,
                endpoint_id: conn.remote_id().to_string(),
                host_name: welcome.host_name,
                role: role.as_str().to_owned(),
                caps: welcome.caps,
            };
            let _ = connected_tx.send(Some(info));
            core.record_activity();
        }
        Err(err) => {
            debug!(error = %err, "reverse support handshake failed");
            conn.close_with_error(ErrorCode::Unauthorized, "reverse support handshake failed");
        }
    }
}

async fn run_idle_monitor(core: Arc<DaemonCore>) {
    let mut shutdown_rx = core.subscribe_shutdown();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        if core.active_count.load(Ordering::Acquire) > 0
            || !core.pending_offers.lock().await.is_empty()
        {
            tokio::select! {
                _ = core.idle_notify.notified() => continue,
                _ = tokio::time::sleep(Duration::from_secs(5)) => continue,
                _ = shutdown_rx.changed() => break,
            }
        }
        let elapsed_ms = core.elapsed_ms();
        let last_ms = core.last_activity_ms.load(Ordering::Acquire);
        let idle_for = Duration::from_millis(elapsed_ms.saturating_sub(last_ms));
        if idle_for >= core.idle_timeout {
            if core.active_count.load(Ordering::Acquire) == 0 {
                debug!(idle_timeout = ?core.idle_timeout, "client daemon idle timeout reached");
                core.request_shutdown();
                break;
            }
            continue;
        }
        let remaining = core.idle_timeout.saturating_sub(idle_for);
        tokio::select! {
            _ = tokio::time::sleep(remaining) => {},
            _ = core.idle_notify.notified() => {},
            _ = shutdown_rx.changed() => break,
        }
    }
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("HOSTNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "natmux-client".to_owned())
}

fn count_synced_peers(state: &ClientState) -> u32 {
    let count = state
        .peers
        .peers
        .values()
        .filter(|p| p.account_synced)
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}
