//! Pooled QUIC host connections, transparent lazy reconnect, and pairing state updates.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use natmux_net::{
    ClientHandshakeOptions, ClientState, ConnectionStatsSummary, FramedBiStream, FramedRecvStream,
    FramedSendStream, NatmuxConnection, NatmuxEndpoint, PairingTicket, PersonalAccount, SavedPeer,
    client_handshake_with_options, merge_account_peers,
};
use natmux_proto::wire::audio::{AUDIO_DATAGRAM_TAG, AudioPacket};
use natmux_proto::wire::control::{AccountPeerRecord, OpenAccepted, OpenRejected, Welcome};
use natmux_proto::wire::input::{InputFrame, InputStreamHeader};
use natmux_proto::wire::local_ipc::{PairByPasswordRequest, PairResponse};
use natmux_proto::wire::pty::{PtyFrame, PtySessionsList};
use natmux_proto::wire::video::VideoFrame;

use crate::video_bridge::BridgedVideoFrame;
use natmux_proto::{ErrorCode, ProtoError, StreamType};
use prost::Message;
use tokio::sync::{Mutex, Notify, RwLock, mpsc};
use tracing::debug;

use crate::error::ClientError;

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;

/// Active authenticated QUIC connection to a single remote host.
#[derive(Debug)]
pub struct PooledHostConn {
    connection: NatmuxConnection,
    welcome: Welcome,
    // Keep the Control bidirectional stream open for the connection lifetime; dropping it sends FIN/STOP_SENDING.
    _control_stream: Mutex<FramedBiStream>,
    video_routes: Arc<Mutex<HashMap<String, mpsc::Sender<BridgedVideoFrame>>>>,
    video_routes_notify: Arc<Notify>,
    audio_routes: Arc<Mutex<HashMap<String, mpsc::Sender<AudioPacket>>>>,
}

impl PooledHostConn {
    fn new(connection: NatmuxConnection, welcome: Welcome, control_stream: FramedBiStream) -> Self {
        Self {
            connection,
            welcome,
            _control_stream: Mutex::new(control_stream),
            video_routes: Arc::new(Mutex::new(HashMap::new())),
            video_routes_notify: Arc::new(Notify::new()),
            audio_routes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Registers a bounded (`capacity = 2`) receiver for inbound `Video` frames of `session_id`.
    pub async fn subscribe_video(&self, session_id: &str) -> mpsc::Receiver<BridgedVideoFrame> {
        let (tx, rx) = mpsc::channel(2);
        {
            let mut guard = self.video_routes.lock().await;
            guard.insert(session_id.to_owned(), tx);
        }
        self.video_routes_notify.notify_waiters();
        rx
    }

    /// Registers a bounded (`capacity = 32`) receiver for inbound `Audio` datagrams of `session_id`.
    pub async fn subscribe_audio(&self, session_id: &str) -> mpsc::Receiver<AudioPacket> {
        let (tx, rx) = mpsc::channel(32);
        self.audio_routes
            .lock()
            .await
            .insert(session_id.to_owned(), tx);
        rx
    }

    /// Opens a unidirectional `Input` stream bound to `session_id`.
    pub async fn open_input_stream(
        &self,
        session_id: &str,
    ) -> Result<FramedSendStream, ClientError> {
        let mut send = self.connection.open_uni_stream(StreamType::Input).await?;
        let header = InputFrame::Header(InputStreamHeader {
            session_id: session_id.to_owned(),
        })
        .encode_to_bytes()?;
        send.send_encoded(&header).await?;
        Ok(send)
    }

    /// Returns `true` if the underlying QUIC connection has not closed.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.connection.close_reason().is_none()
    }

    /// Returns the stable identifier for this QUIC connection instance.
    #[must_use]
    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    /// Returns the `Welcome` metadata negotiated during the Control handshake.
    #[must_use]
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }

    /// Returns a snapshot of path, RTT, and bandwidth metrics for this connection.
    #[must_use]
    pub fn stats_summary(&self) -> ConnectionStatsSummary {
        self.connection.stats_summary()
    }

    /// Returns the underlying [`NatmuxConnection`].
    #[must_use]
    pub fn connection(&self) -> &NatmuxConnection {
        &self.connection
    }
}

/// Manages one persistent QUIC connection per remote [`EndpointId`] with lazy reconnect.
#[derive(Debug, Clone)]
pub struct ConnectionPool {
    endpoint: NatmuxEndpoint,
    state: Arc<RwLock<ClientState>>,
    account: Arc<RwLock<Option<PersonalAccount>>>,
    client_name: String,
    connect_timeout: Duration,
    conns: Arc<RwLock<HashMap<EndpointId, Arc<PooledHostConn>>>>,
    ephemeral_aliases: Arc<RwLock<HashMap<String, EndpointId>>>,
    connect_locks: Arc<Mutex<HashMap<EndpointId, Arc<Mutex<()>>>>>,
}

impl ConnectionPool {
    /// Creates a new [`ConnectionPool`] backed by `endpoint` and shared `state`.
    #[must_use]
    pub fn new(
        endpoint: NatmuxEndpoint,
        state: Arc<RwLock<ClientState>>,
        client_name: impl Into<String>,
        connect_timeout: Duration,
    ) -> Self {
        let initial_account = {
            let guard = state.try_read().ok();
            guard
                .and_then(|s| PersonalAccount::load(&s.paths).ok())
                .flatten()
        };
        Self {
            endpoint,
            state,
            account: Arc::new(RwLock::new(initial_account)),
            client_name: client_name.into(),
            connect_timeout,
            conns: Arc::new(RwLock::new(HashMap::new())),
            ephemeral_aliases: Arc::new(RwLock::new(HashMap::new())),
            connect_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Updates the active personal account key used during outgoing `Hello` handshakes.
    pub async fn set_account(&self, account: Option<PersonalAccount>) {
        *self.account.write().await = account;
    }

    /// Returns a cloned snapshot of the currently loaded personal account, if any.
    #[must_use]
    pub async fn account(&self) -> Option<PersonalAccount> {
        self.account.read().await.clone()
    }

    /// Returns the local client [`EndpointId`].
    #[must_use]
    pub fn client_endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns the underlying [`NatmuxEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &NatmuxEndpoint {
        &self.endpoint
    }

    /// Returns `true` if `endpoint_id` currently has a live pooled QUIC connection.
    pub async fn is_connected(&self, endpoint_id: &EndpointId) -> bool {
        let maybe_conn = {
            let guard = self.conns.read().await;
            guard.get(endpoint_id).cloned()
        };
        let Some(conn) = maybe_conn else {
            return false;
        };
        if conn.is_alive() {
            return true;
        }
        self.invalidate_if_same(endpoint_id, conn.stable_id()).await;
        false
    }

    /// Resolves a peer name or stringified [`EndpointId`] from `peers.toml`.
    pub async fn resolve_target(
        &self,
        target_host: &str,
    ) -> Result<(Option<String>, SavedPeer), ClientError> {
        let state = self.state.read().await;
        if let Some((alias, peer)) = state.peers.get(target_host) {
            return Ok((Some(alias.to_owned()), peer.clone()));
        }
        drop(state);
        if let Some(endpoint_id) = self
            .ephemeral_aliases
            .read()
            .await
            .get(target_host)
            .copied()
        {
            return Ok((
                Some(target_host.to_owned()),
                SavedPeer {
                    endpoint_id,
                    relay_url: None,
                    direct_addrs: Vec::new(),
                    updated_at_unix_secs: None,
                    account_synced: false,
                },
            ));
        }
        if let Ok(endpoint_id) = target_host.parse::<EndpointId>() {
            return Ok((
                None,
                SavedPeer {
                    endpoint_id,
                    relay_url: None,
                    direct_addrs: Vec::new(),
                    updated_at_unix_secs: None,
                    account_synced: false,
                },
            ));
        }
        Err(ClientError::PeerNotFound(target_host.to_owned()))
    }

    /// Returns active ephemeral reverse-support peer aliases and their endpoint IDs.
    pub async fn list_ephemeral_peers(&self) -> Vec<(String, EndpointId)> {
        let entries: Vec<(String, EndpointId)> = self
            .ephemeral_aliases
            .read()
            .await
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        let mut live = Vec::with_capacity(entries.len());
        for (alias, id) in entries {
            if self.is_connected(&id).await {
                live.push((alias, id));
            }
        }
        live
    }

    /// Completes the client-side `Hello`/`Welcome` handshake over an inbound reverse-support
    /// QUIC connection and registers it under a transient in-memory alias (never persisted).
    pub async fn accept_reverse_connection(
        &self,
        alias: String,
        conn: NatmuxConnection,
        offer_secret: [u8; natmux_proto::constants::PAIR_SECRET_LEN],
    ) -> Result<(Arc<PooledHostConn>, Welcome), ClientError> {
        let endpoint_id = conn.remote_id();
        let outcome = client_handshake_with_options(
            &conn,
            &self.client_name,
            Vec::new(),
            ClientHandshakeOptions {
                pair_secret: Some(offer_secret),
                ..Default::default()
            },
            self.connect_timeout,
        )
        .await?;
        let welcome = outcome.welcome.clone();
        let pooled = self
            .store_connection(conn.clone(), outcome.welcome, outcome.control_stream)
            .await;
        self.ephemeral_aliases
            .write()
            .await
            .insert(alias.clone(), endpoint_id);
        let aliases = Arc::clone(&self.ephemeral_aliases);
        tokio::spawn(async move {
            let _ = conn.closed().await;
            let mut guard = aliases.write().await;
            if guard.get(&alias) == Some(&endpoint_id) {
                guard.remove(&alias);
            }
        });
        Ok((pooled, welcome))
    }

    /// Returns a live pooled connection for `peer`, transparently dialing and handshaking if needed.
    pub async fn get_or_connect(
        &self,
        peer: &SavedPeer,
    ) -> Result<Arc<PooledHostConn>, ClientError> {
        if let Some(existing) = self.get_live_cached(&peer.endpoint_id).await {
            return Ok(existing);
        }

        let lock = self.connect_lock_for(peer.endpoint_id).await;
        let _serial = lock.lock().await;

        if let Some(existing) = self.get_live_cached(&peer.endpoint_id).await {
            return Ok(existing);
        }

        let relay_only = self.state.read().await.config.relay_only;
        let mut conn = self.dial_peer_conn(peer, relay_only).await?;
        let account = self.account.read().await.clone();
        let account_peers = self.export_account_peers(account.as_ref()).await;

        let (outcome, used_account) = match client_handshake_with_options(
            &conn,
            &self.client_name,
            Vec::new(),
            ClientHandshakeOptions {
                account: account.as_ref(),
                account_peers,
                ..Default::default()
            },
            self.connect_timeout,
        )
        .await
        {
            Ok(outcome) => (outcome, account.is_some()),
            Err(err) if account.is_some() && is_account_mismatch_rejection(&err) => {
                // Backward-compatibility with older hosts that reject mismatched/unlinked
                // account_proof before checking an existing persistent ticket/password ACL entry.
                debug!(
                    endpoint = %peer.endpoint_id,
                    error = %err,
                    "host rejected account proof; retrying handshake via existing ACL"
                );
                conn = self.dial_peer_conn(peer, relay_only).await?;
                let outcome = client_handshake_with_options(
                    &conn,
                    &self.client_name,
                    Vec::new(),
                    ClientHandshakeOptions::default(),
                    self.connect_timeout,
                )
                .await?;
                (outcome, false)
            }
            Err(err) => return Err(err.into()),
        };

        if used_account {
            self.merge_welcome_account_peers(account.as_ref(), &outcome.welcome)
                .await?;
        }

        let pooled = self
            .store_connection(conn, outcome.welcome, outcome.control_stream)
            .await;
        self.refresh_saved_addrs(peer.endpoint_id).await?;
        Ok(pooled)
    }

    async fn dial_peer_conn(
        &self,
        peer: &SavedPeer,
        relay_only: bool,
    ) -> Result<NatmuxConnection, ClientError> {
        let addr = if relay_only {
            let mut addrs = Vec::new();
            if let Some(raw_relay) = &peer.relay_url
                && let Ok(relay) = raw_relay.parse::<iroh::RelayUrl>()
            {
                addrs.push(iroh::TransportAddr::Relay(relay));
            }
            EndpointAddr::from_parts(peer.endpoint_id, addrs)
        } else {
            peer.to_endpoint_addr()?
        };
        if peer.relay_url.is_some() && self.connect_timeout >= Duration::from_secs(4) {
            let (primary_budget, fallback_budget) = split_connect_budgets(self.connect_timeout);
            match self.endpoint.connect(addr, primary_budget).await {
                Ok(c) => Ok(c),
                Err(first_err) => {
                    let local_relays: Vec<RelayUrl> =
                        self.endpoint.addr().relay_urls().cloned().collect();
                    let fallback = build_fallback_endpoint_addr(peer, &local_relays, relay_only);
                    tracing::warn!(
                        endpoint = %peer.endpoint_id,
                        relay = ?peer.relay_url,
                        fallback_relays = ?local_relays,
                        relay_only,
                        error = %first_err,
                        "primary dial failed; retrying without stored relay_url"
                    );
                    Ok(self.endpoint.connect(fallback, fallback_budget).await?)
                }
            }
        } else {
            Ok(self.endpoint.connect(addr, self.connect_timeout).await?)
        }
    }

    async fn export_account_peers(
        &self,
        account: Option<&PersonalAccount>,
    ) -> Vec<AccountPeerRecord> {
        if let Some(acc) = account {
            let state = self.state.read().await;
            acc.export_synced_peers(&state.peers)
        } else {
            Vec::new()
        }
    }

    async fn merge_welcome_account_peers(
        &self,
        account: Option<&PersonalAccount>,
        welcome: &Welcome,
    ) -> Result<(), ClientError> {
        let Some(acc) = account else {
            return Ok(());
        };
        if welcome.account_peers.is_empty() {
            return Ok(());
        }
        let mut state = self.state.write().await;
        let changed =
            merge_account_peers(&acc.account_id(), &mut state.peers, &welcome.account_peers)?;
        if changed > 0 {
            state.peers.save(&state.paths.peers())?;
        }
        Ok(())
    }

    /// Pairs with a host using a `natmux1...` ticket, saves it in `peers.toml`,
    /// and caches the resulting authenticated connection in the pool.
    pub async fn pair(
        &self,
        ticket_str: &str,
        alias_override: Option<String>,
    ) -> Result<PairResponse, ClientError> {
        let ticket = PairingTicket::decode(ticket_str)?;
        let requested_alias = alias_override
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if let Some(ref alias) = requested_alias {
            natmux_net::validate_peer_alias(alias)
                .map_err(|e| ClientError::InvalidArgument(e.to_string()))?;
            let state = self.state.read().await;
            if let Some(existing) = state.peers.peers.get(alias)
                && existing.endpoint_id != ticket.endpoint_id
            {
                return Err(ClientError::InvalidArgument(format!(
                    "peer alias `{alias}` already exists for host {} (choose another --name or remove the existing peer first)",
                    existing.endpoint_id
                )));
            }
        }

        let lock = self.connect_lock_for(ticket.endpoint_id).await;
        let _serial = lock.lock().await;

        let conn = self
            .endpoint
            .connect(ticket.to_endpoint_addr(), self.connect_timeout)
            .await?;
        let account = self.account.read().await.clone();
        let account_peers = self.export_account_peers(account.as_ref()).await;
        let outcome = client_handshake_with_options(
            &conn,
            &self.client_name,
            Vec::new(),
            ClientHandshakeOptions {
                pair_secret: Some(ticket.pair_secret),
                account: account.as_ref(),
                account_peers,
                ..Default::default()
            },
            self.connect_timeout,
        )
        .await?;
        let host_name = outcome.welcome.host_name.clone();

        let alias = {
            let mut state = self.state.write().await;
            let resolved_alias = match requested_alias {
                Some(explicit) => explicit,
                None => unique_alias_for_peer(&state, &host_name, ticket.endpoint_id),
            };
            let saved = SavedPeer {
                endpoint_id: ticket.endpoint_id,
                relay_url: ticket.relay_url.as_ref().map(ToString::to_string),
                direct_addrs: ticket.direct_addrs.clone(),
                updated_at_unix_secs: None,
                account_synced: account.is_some(),
            };
            state.peers.upsert(resolved_alias.clone(), saved);
            state.peers.save(&state.paths.peers())?;
            resolved_alias
        };

        self.merge_welcome_account_peers(account.as_ref(), &outcome.welcome)
            .await?;
        self.store_connection(conn, outcome.welcome, outcome.control_stream)
            .await;
        self.refresh_saved_addrs(ticket.endpoint_id).await?;

        Ok(PairResponse {
            name: alias,
            endpoint_id: ticket.endpoint_id.to_string(),
            host_name,
        })
    }

    /// Pairs with a host using endpoint ID, optional address hints, and reusable host password.
    pub async fn pair_by_password(
        &self,
        req: &PairByPasswordRequest,
    ) -> Result<PairResponse, ClientError> {
        let endpoint_id: EndpointId = req.endpoint_id.trim().parse().map_err(|err| {
            ClientError::InvalidArgument(format!(
                "invalid endpoint id `{}`: {err}",
                req.endpoint_id
            ))
        })?;
        let requested_alias = req
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(ref alias) = requested_alias {
            natmux_net::validate_peer_alias(alias)
                .map_err(|e| ClientError::InvalidArgument(e.to_string()))?;
            let state = self.state.read().await;
            if let Some(existing) = state.peers.peers.get(alias)
                && existing.endpoint_id != endpoint_id
            {
                return Err(ClientError::InvalidArgument(format!(
                    "peer alias `{alias}` already exists for host {} (choose another --name or remove the existing peer first)",
                    existing.endpoint_id
                )));
            }
        }

        let mut addrs = Vec::with_capacity(req.direct_addrs.len() + 1);
        let parsed_relay = match &req.relay_url {
            Some(raw) if !raw.trim().is_empty() => {
                let url: RelayUrl = raw.trim().parse().map_err(|err| {
                    ClientError::InvalidArgument(format!("invalid relay URL `{raw}`: {err}"))
                })?;
                addrs.push(TransportAddr::Relay(url.clone()));
                Some(url.to_string())
            }
            _ => None,
        };
        let mut parsed_ips = Vec::with_capacity(req.direct_addrs.len());
        for raw in &req.direct_addrs {
            let sock: std::net::SocketAddr = raw.trim().parse().map_err(|err| {
                ClientError::InvalidArgument(format!("invalid socket address `{raw}`: {err}"))
            })?;
            parsed_ips.push(sock);
            addrs.push(TransportAddr::Ip(sock));
        }
        let target_addr = EndpointAddr::from_parts(endpoint_id, addrs);

        let lock = self.connect_lock_for(endpoint_id).await;
        let _serial = lock.lock().await;

        let conn = self
            .endpoint
            .connect(target_addr, self.connect_timeout)
            .await?;
        let account = self.account.read().await.clone();
        let account_peers = self.export_account_peers(account.as_ref()).await;
        let outcome = client_handshake_with_options(
            &conn,
            &self.client_name,
            Vec::new(),
            ClientHandshakeOptions {
                password: Some(req.password.clone()),
                account: account.as_ref(),
                account_peers,
                ..Default::default()
            },
            self.connect_timeout,
        )
        .await?;
        let host_name = outcome.welcome.host_name.clone();

        let alias = {
            let mut state = self.state.write().await;
            let resolved_alias = match requested_alias {
                Some(explicit) => explicit,
                None => unique_alias_for_peer(&state, &host_name, endpoint_id),
            };
            let saved = SavedPeer {
                endpoint_id,
                relay_url: parsed_relay,
                direct_addrs: parsed_ips,
                updated_at_unix_secs: None,
                account_synced: account.is_some(),
            };
            state.peers.upsert(resolved_alias.clone(), saved);
            state.peers.save(&state.paths.peers())?;
            resolved_alias
        };

        self.merge_welcome_account_peers(account.as_ref(), &outcome.welcome)
            .await?;
        self.store_connection(conn, outcome.welcome, outcome.control_stream)
            .await;
        self.refresh_saved_addrs(endpoint_id).await?;

        Ok(PairResponse {
            name: alias,
            endpoint_id: endpoint_id.to_string(),
            host_name,
        })
    }

    /// Queries active and detached PTY sessions on a remote host.
    pub async fn list_remote_sessions(
        &self,
        target_host: &str,
    ) -> Result<PtySessionsList, ClientError> {
        let (_, peer) = self.resolve_target(target_host).await?;
        let pooled = self.get_or_connect(&peer).await?;
        let mut stream = pooled.connection().open_bi_stream(StreamType::Pty).await?;
        let list_bytes = PtyFrame::ListSessions.encode_to_bytes()?;
        stream.send_encoded(&list_bytes).await?;

        let accepted_raw = tokio::time::timeout(self.connect_timeout, stream.recv_raw())
            .await
            .map_err(|_| ClientError::Timeout(self.connect_timeout))??
            .ok_or(natmux_net::NetError::UnexpectedEof)?;

        match PtyFrame::from_raw(accepted_raw)? {
            PtyFrame::Accepted(_) => {}
            PtyFrame::Rejected(rej) => {
                let code = rej.error_code().unwrap_or(ErrorCode::Internal);
                return Err(ClientError::RemoteRejected {
                    code,
                    message: rej.message,
                });
            }
            other => {
                return Err(ClientError::UnexpectedIpcResponse(format!(
                    "expected Pty Accepted or Rejected, got {other:?}"
                )));
            }
        }

        let list_raw = tokio::time::timeout(self.connect_timeout, stream.recv_raw())
            .await
            .map_err(|_| ClientError::Timeout(self.connect_timeout))??
            .ok_or(natmux_net::NetError::UnexpectedEof)?;

        match PtyFrame::from_raw(list_raw)? {
            PtyFrame::SessionsList(list) => Ok(list),
            other => Err(ClientError::UnexpectedIpcResponse(format!(
                "expected Pty SessionsList, got {other:?}"
            ))),
        }
    }

    /// Opens a prioritized bidirectional stream on `peer`, sends the initial `Open` payload,
    /// and awaits `OpenAccepted` / `OpenRejected`. Transparently reconnects once if a pooled
    /// connection dropped or timed out before the host answered.
    pub async fn open_bi_stream_with_retry(
        &self,
        peer: &SavedPeer,
        stream_type: StreamType,
        open_payload: &[u8],
    ) -> Result<(Arc<PooledHostConn>, FramedBiStream, OpenAccepted), ClientError> {
        for attempt in 0..2 {
            let (pooled, was_cached) = if attempt == 0 {
                if let Some(cached) = self.get_live_cached(&peer.endpoint_id).await {
                    (cached, true)
                } else {
                    (self.get_or_connect(peer).await?, false)
                }
            } else {
                (self.get_or_connect(peer).await?, false)
            };
            let accept_timeout = if attempt == 0 && was_cached {
                self.connect_timeout.min(Duration::from_secs(5))
            } else {
                self.connect_timeout
            };
            match open_and_await_accept(&pooled, stream_type, open_payload, accept_timeout).await {
                Ok((stream, accepted)) => return Ok((pooled, stream, accepted)),
                Err(err)
                    if attempt == 0
                        && (err.is_connection_lost() || matches!(err, ClientError::Timeout(_))) =>
                {
                    debug!(
                        endpoint_id = %peer.endpoint_id,
                        error = %err,
                        "pooled QUIC connection dropped or timed out before stream accept; reconnecting"
                    );
                    self.invalidate_if_same(&peer.endpoint_id, pooled.stable_id())
                        .await;
                }
                Err(err) => return Err(err),
            }
        }
        Err(ClientError::RemoteRejected {
            code: natmux_proto::ErrorCode::Internal,
            message: "connection retry loop exhausted unexpectedly".to_owned(),
        })
    }

    /// Removes and closes any pooled connection to `endpoint_id`.
    pub async fn disconnect(&self, endpoint_id: &EndpointId) {
        let removed = {
            let mut guard = self.conns.write().await;
            guard.remove(endpoint_id)
        };
        if let Some(conn) = removed {
            conn.connection().close(b"peer forgotten");
        }
    }

    /// Closes all pooled QUIC connections and shuts down the underlying `NatmuxEndpoint`.
    pub async fn close_all(&self) {
        let drained: Vec<Arc<PooledHostConn>> = {
            let mut guard = self.conns.write().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for conn in drained {
            conn.connection().close(b"daemon shutdown");
        }
        self.endpoint.close().await;
    }

    async fn get_live_cached(&self, endpoint_id: &EndpointId) -> Option<Arc<PooledHostConn>> {
        let candidate = {
            let guard = self.conns.read().await;
            guard.get(endpoint_id).cloned()
        }?;
        if candidate.is_alive() {
            return Some(candidate);
        }
        self.invalidate_if_same(endpoint_id, candidate.stable_id())
            .await;
        None
    }

    async fn store_connection(
        &self,
        conn: NatmuxConnection,
        welcome: Welcome,
        control_stream: FramedBiStream,
    ) -> Arc<PooledHostConn> {
        let endpoint_id = conn.remote_id();
        let stable_id = conn.stable_id();
        let pooled = Arc::new(PooledHostConn::new(conn.clone(), welcome, control_stream));
        let video_routes = Arc::clone(&pooled.video_routes);
        let video_notify = Arc::clone(&pooled.video_routes_notify);
        let audio_routes = Arc::clone(&pooled.audio_routes);
        let uni_conn = conn.clone();
        tokio::spawn(async move {
            pump_inbound_uni_streams(uni_conn, video_routes, video_notify).await;
        });
        let dgram_conn = conn.clone();
        tokio::spawn(async move {
            pump_inbound_datagrams(dgram_conn, audio_routes).await;
        });

        let previous = {
            let mut guard = self.conns.write().await;
            guard.insert(endpoint_id, Arc::clone(&pooled))
        };
        if let Some(prev) = previous
            && prev.stable_id() != stable_id
        {
            prev.connection().close(b"replaced by newer connection");
        }

        let conns_map = Arc::clone(&self.conns);
        tokio::spawn(async move {
            let reason = conn.closed().await;
            debug!(%endpoint_id, %stable_id, ?reason, "pooled host connection closed");
            let mut guard = conns_map.write().await;
            if guard
                .get(&endpoint_id)
                .is_some_and(|cur| cur.stable_id() == stable_id)
            {
                guard.remove(&endpoint_id);
            }
        });

        pooled
    }

    async fn invalidate_if_same(&self, endpoint_id: &EndpointId, stable_id: usize) {
        let mut guard = self.conns.write().await;
        if guard
            .get(endpoint_id)
            .is_some_and(|cur| cur.stable_id() == stable_id)
        {
            guard.remove(endpoint_id);
        }
    }

    async fn connect_lock_for(&self, endpoint_id: EndpointId) -> Arc<Mutex<()>> {
        let mut locks = self.connect_locks.lock().await;
        Arc::clone(
            locks
                .entry(endpoint_id)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    async fn refresh_saved_addrs(&self, endpoint_id: EndpointId) -> Result<(), ClientError> {
        let Some(info) = self.endpoint.inner().remote_info(endpoint_id).await else {
            return Ok(());
        };
        let addr = EndpointAddr::from_parts(info.id(), info.into_addrs().map(|a| a.into_addr()));

        let mut state = self.state.write().await;
        let matching_names: Vec<String> = state
            .peers
            .peers
            .iter()
            .filter(|(_, p)| p.endpoint_id == endpoint_id)
            .map(|(name, _)| name.clone())
            .collect();
        if matching_names.is_empty() {
            return Ok(());
        }

        let before = state.peers.clone();
        for name in matching_names {
            state.peers.update_from_addr(&name, &addr);
        }
        if state.peers != before {
            state.peers.save(&state.paths.peers())?;
        }
        Ok(())
    }
}

async fn pump_inbound_uni_streams(
    conn: NatmuxConnection,
    video_routes: Arc<Mutex<HashMap<String, mpsc::Sender<BridgedVideoFrame>>>>,
    video_notify: Arc<Notify>,
) {
    loop {
        let mut recv = match conn.accept_uni_stream().await {
            Ok(stream) => stream,
            Err(_) => break,
        };
        if recv.stream_type() != StreamType::Video {
            let _ = recv.stop(ErrorCode::Unsupported);
            continue;
        }
        let routes = Arc::clone(&video_routes);
        let notify = Arc::clone(&video_notify);
        tokio::spawn(async move {
            let _ = route_video_uni_stream(&mut recv, routes, notify).await;
        });
    }
}

async fn route_video_uni_stream(
    recv: &mut FramedRecvStream,
    video_routes: Arc<Mutex<HashMap<String, mpsc::Sender<BridgedVideoFrame>>>>,
    video_notify: Arc<Notify>,
) -> Result<(), ClientError> {
    let Some(first_raw) = recv.recv_raw().await? else {
        return Ok(());
    };
    let VideoFrame::Header(header) = VideoFrame::from_raw(first_raw)? else {
        let _ = recv.stop(ErrorCode::InvalidArgument);
        return Ok(());
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let tx = loop {
        let notified = video_notify.notified();
        if let Some(tx) = {
            let guard = video_routes.lock().await;
            guard.get(&header.session_id).cloned()
        } {
            break Some(tx);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break None;
        }
        if tokio::time::timeout(deadline - now, notified)
            .await
            .is_err()
        {
            break None;
        }
    };
    let Some(tx) = tx else {
        let _ = recv.stop(ErrorCode::NotFound);
        return Ok(());
    };

    while let Some(raw) = recv.recv_raw().await? {
        match VideoFrame::from_raw(raw)? {
            VideoFrame::Frame(chunk) => match tx.try_send(BridgedVideoFrame::H264(chunk)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Drop frame under backpressure to keep glass-to-glass latency bounded.
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            },
            VideoFrame::Tiles(tiles) => {
                // Tile frames are stateful deltas; wait briefly or drop if full.
                if let Err(mpsc::error::TrySendError::Closed(_)) =
                    tx.try_send(BridgedVideoFrame::Tiles(tiles))
                {
                    break;
                }
            }
            VideoFrame::Close => break,
            VideoFrame::Header(_) => {}
        }
    }
    let mut guard = video_routes.lock().await;
    guard.remove(&header.session_id);
    Ok(())
}

async fn open_and_await_accept(
    pooled: &PooledHostConn,
    stream_type: StreamType,
    open_payload: &[u8],
    timeout: Duration,
) -> Result<(FramedBiStream, OpenAccepted), ClientError> {
    let mut stream = pooled.connection().open_bi_stream(stream_type).await?;
    stream.send_raw(TAG_OPEN, open_payload).await?;

    let first_frame = tokio::time::timeout(timeout, stream.recv_raw())
        .await
        .map_err(|_| ClientError::Timeout(timeout))??
        .ok_or(natmux_net::NetError::UnexpectedEof)?;

    match first_frame.tag {
        TAG_ACCEPTED => {
            let accepted = OpenAccepted::decode(first_frame.payload).map_err(ProtoError::from)?;
            Ok((stream, accepted))
        }
        TAG_REJECTED => {
            let rejected = OpenRejected::decode(first_frame.payload).map_err(ProtoError::from)?;
            let code = rejected.error_code().unwrap_or(ErrorCode::Internal);
            Err(ClientError::RemoteRejected {
                code,
                message: rejected.message,
            })
        }
        other => Err(ClientError::Proto(ProtoError::UnknownFrameTag {
            stream: stream_type,
            tag: other,
        })),
    }
}

async fn pump_inbound_datagrams(
    conn: NatmuxConnection,
    audio_routes: Arc<Mutex<HashMap<String, mpsc::Sender<AudioPacket>>>>,
) {
    while let Ok(raw) = conn.read_datagram().await {
        if raw.first() != Some(&AUDIO_DATAGRAM_TAG) {
            continue;
        }
        let Ok(pkt) = AudioPacket::decode_datagram(&raw) else {
            continue;
        };
        let tx = {
            let guard = audio_routes.lock().await;
            guard.get(&pkt.session_id).cloned()
        };
        if let Some(tx) = tx
            && matches!(tx.try_send(pkt), Err(mpsc::error::TrySendError::Closed(_)))
        {
            audio_routes.lock().await.retain(|_, v| !v.is_closed());
        }
    }
}

fn unique_alias_for_peer(state: &ClientState, base: &str, endpoint_id: EndpointId) -> String {
    let sanitized = if base.trim().is_empty() {
        "host"
    } else {
        base.trim()
    };
    if let Some(existing) = state.peers.peers.get(sanitized) {
        if existing.endpoint_id == endpoint_id {
            return sanitized.to_owned();
        }
    } else {
        return sanitized.to_owned();
    }

    let mut suffix = 2u32;
    loop {
        let candidate = format!("{sanitized}-{suffix}");
        match state.peers.peers.get(&candidate) {
            Some(existing) if existing.endpoint_id == endpoint_id => return candidate,
            Some(_) => suffix += 1,
            None => return candidate,
        }
    }
}

fn split_connect_budgets(total: Duration) -> (Duration, Duration) {
    let primary = (total / 2).min(Duration::from_secs(8));
    let fallback = total.saturating_sub(primary).max(Duration::from_secs(4));
    (primary, fallback)
}

fn build_fallback_endpoint_addr(
    peer: &SavedPeer,
    local_home_relays: &[RelayUrl],
    relay_only: bool,
) -> EndpointAddr {
    let mut addrs = Vec::new();
    if !relay_only {
        for sock in &peer.direct_addrs {
            addrs.push(TransportAddr::Ip(*sock));
        }
    }
    let stale_relay = peer
        .relay_url
        .as_deref()
        .and_then(|s| s.trim().parse::<RelayUrl>().ok());
    for relay in local_home_relays {
        if stale_relay.as_ref() != Some(relay) {
            addrs.push(TransportAddr::Relay(relay.clone()));
        }
    }
    EndpointAddr::from_parts(peer.endpoint_id, addrs)
}

fn is_account_mismatch_rejection(err: &natmux_net::NetError) -> bool {
    matches!(
        err,
        natmux_net::NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            message,
        } if message.contains("not linked to any personal account")
            || message.contains("does not match this host's personal account")
    )
}

#[cfg(test)]
mod tests {
    use super::{build_fallback_endpoint_addr, split_connect_budgets};
    use iroh::{RelayUrl, SecretKey, TransportAddr};
    use natmux_net::SavedPeer;
    use std::net::SocketAddr;
    use std::time::Duration;

    #[test]
    fn split_connect_budgets_reserves_fallback_time() {
        let (p, f) = split_connect_budgets(Duration::from_secs(20));
        assert_eq!(p, Duration::from_secs(8));
        assert_eq!(f, Duration::from_secs(12));

        let (p2, f2) = split_connect_budgets(Duration::from_secs(6));
        assert_eq!(p2, Duration::from_secs(3));
        assert_eq!(f2, Duration::from_secs(4));
    }

    #[test]
    fn build_fallback_endpoint_addr_strips_stale_relay_and_adds_local_home_relay() {
        let endpoint_id = SecretKey::from_bytes(&[7u8; 32]).public();
        let stale: RelayUrl = "https://euc1-1.relay.n0.iroh.link./".parse().unwrap();
        let home: RelayUrl = "https://use1-1.relay.n0.iroh.link./".parse().unwrap();
        let sock: SocketAddr = "192.168.1.5:47800".parse().unwrap();
        let peer = SavedPeer {
            endpoint_id,
            relay_url: Some(stale.to_string()),
            direct_addrs: vec![sock],
            updated_at_unix_secs: None,
            account_synced: false,
        };

        let normal = build_fallback_endpoint_addr(&peer, &[stale.clone(), home.clone()], false);
        assert!(normal.addrs.contains(&TransportAddr::Ip(sock)));
        assert!(normal.addrs.contains(&TransportAddr::Relay(home.clone())));
        assert!(!normal.addrs.contains(&TransportAddr::Relay(stale.clone())));

        let relay_only = build_fallback_endpoint_addr(&peer, &[stale.clone(), home.clone()], true);
        assert!(!relay_only.addrs.contains(&TransportAddr::Ip(sock)));
        assert!(relay_only.addrs.contains(&TransportAddr::Relay(home)));
        assert!(!relay_only.addrs.contains(&TransportAddr::Relay(stale)));
    }
}
