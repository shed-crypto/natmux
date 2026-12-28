//! `iroh` 1.4.1 endpoint, connection, framed stream, path diagnostics, and live revocation wrapper.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BytesMut;
use iroh::address_lookup::DnsAddressLookup;
use iroh::endpoint::{
    Connection, ConnectionError, Incoming, QuicTransportConfig, ReadExactError, RecvStream,
    SendStream, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use natmux_proto::constants::{ALPN, KEEPALIVE_SECS, QUIC_IDLE_TIMEOUT_SECS};
use natmux_proto::wire::control::ControlFrame;
use natmux_proto::{ErrorCode, FrameDecoder, RawFrame, StreamType, encode_frame};

use crate::config::{AddressLookupMode, ClientConfig, HostConfig};
use crate::error::NetError;

const DEFAULT_MAX_BIDI_STREAMS: u32 = 64;
const DEFAULT_MAX_UNI_STREAMS: u32 = 64;
const DEFAULT_DATAGRAM_BUFFER_BYTES: usize = 256 * 1024;

/// Configuration used to bind a [`NatmuxEndpoint`].
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    /// Device Ed25519 identity key.
    pub secret_key: SecretKey,
    /// Accepted/advertised QUIC ALPN (defaults to [`ALPN`]).
    pub alpn: Vec<u8>,
    /// Explicit local socket address override (takes precedence over `listen_port`).
    pub bind_addr: Option<SocketAddr>,
    /// UDP port to bind when `bind_addr` is `None`.
    pub listen_port: Option<u16>,
    /// Relay configuration.
    pub relay_mode: RelayMode,
    /// Address lookup backend (`"dns"` or `"none"`).
    pub address_lookup: AddressLookupMode,
    /// Enables LAN mDNS discovery (`MdnsAddressLookup`).
    pub lan_discovery: bool,
    /// Forces relay-only transport (disables mDNS discovery).
    pub relay_only: bool,
    /// QUIC keep-alive packet interval (defaults to 5s).
    pub keep_alive_interval: Duration,
    /// QUIC connection idle timeout (defaults to 30s).
    pub idle_timeout: Duration,
    /// Maximum concurrent bidirectional QUIC streams per connection.
    pub max_concurrent_bidi_streams: u32,
    /// Maximum concurrent unidirectional QUIC streams per connection.
    pub max_concurrent_uni_streams: u32,
}

impl EndpointConfig {
    /// Builds an [`EndpointConfig`] from a loaded [`HostConfig`].
    pub fn from_host_config(secret_key: SecretKey, cfg: &HostConfig) -> Result<Self, NetError> {
        Ok(Self {
            secret_key,
            alpn: ALPN.to_vec(),
            bind_addr: None,
            listen_port: Some(cfg.listen_port),
            relay_mode: cfg.relay.to_iroh_relay_mode()?,
            address_lookup: cfg.address_lookup,
            lan_discovery: cfg.lan_discovery && !cfg.relay_only,
            relay_only: cfg.relay_only,
            keep_alive_interval: Duration::from_secs(KEEPALIVE_SECS),
            idle_timeout: Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS),
            max_concurrent_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
            max_concurrent_uni_streams: DEFAULT_MAX_UNI_STREAMS,
        })
    }

    /// Builds an [`EndpointConfig`] from a loaded [`ClientConfig`].
    pub fn from_client_config(secret_key: SecretKey, cfg: &ClientConfig) -> Result<Self, NetError> {
        Ok(Self {
            secret_key,
            alpn: ALPN.to_vec(),
            bind_addr: None,
            listen_port: None,
            relay_mode: cfg.effective_relay().to_iroh_relay_mode()?,
            address_lookup: cfg.effective_address_lookup(),
            lan_discovery: cfg.lan_discovery && !cfg.relay_only,
            relay_only: cfg.relay_only,
            keep_alive_interval: Duration::from_secs(KEEPALIVE_SECS),
            idle_timeout: Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS),
            max_concurrent_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
            max_concurrent_uni_streams: DEFAULT_MAX_UNI_STREAMS,
        })
    }

    /// Builds a deterministic loopback-only [`EndpointConfig`] (`127.0.0.1:0`, no relay, no DNS/mDNS)
    /// for isolated automated testing.
    #[must_use]
    pub fn loopback(secret_key: SecretKey) -> Self {
        Self {
            secret_key,
            alpn: ALPN.to_vec(),
            bind_addr: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))),
            listen_port: None,
            relay_mode: RelayMode::Disabled,
            address_lookup: AddressLookupMode::None,
            lan_discovery: false,
            relay_only: false,
            keep_alive_interval: Duration::from_secs(KEEPALIVE_SECS),
            idle_timeout: Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS),
            max_concurrent_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
            max_concurrent_uni_streams: DEFAULT_MAX_UNI_STREAMS,
        }
    }
}

/// Thread-safe registry tracking active QUIC connections by remote [`EndpointId`]
/// so `peers revoke` can terminate live sessions immediately.
#[derive(Debug, Default)]
pub struct ActiveConnectionRegistry {
    connections: Mutex<HashMap<EndpointId, Vec<Connection>>>,
}

impl ActiveConnectionRegistry {
    /// Creates an empty connection registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an active connection under its [`Connection::remote_id`].
    pub fn register(&self, conn: &Connection) {
        let remote_id = conn.remote_id();
        let stable_id = conn.stable_id();
        let mut guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(remote_id).or_default();
        entry.retain(|existing| existing.close_reason().is_none());
        if !entry
            .iter()
            .any(|existing| existing.stable_id() == stable_id)
        {
            entry.push(conn.clone());
        }
    }

    /// Removes a specific connection by `remote_id` and `stable_id`.
    pub fn unregister(&self, remote_id: &EndpointId, stable_id: usize) {
        let mut guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(list) = guard.get_mut(remote_id) {
            list.retain(|c| c.stable_id() != stable_id && c.close_reason().is_none());
            if list.is_empty() {
                guard.remove(remote_id);
            }
        }
    }

    /// Immediately closes all active connections belonging to `remote_id` with [`ErrorCode::Unauthorized`].
    ///
    /// Returns the number of open connections that were closed.
    pub fn revoke_peer(&self, remote_id: &EndpointId, reason: &str) -> usize {
        let removed = {
            let mut guard = self
                .connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(remote_id).unwrap_or_default()
        };

        let code = VarInt::from_u32(ErrorCode::Unauthorized.as_u32());
        let mut closed = 0usize;
        for conn in removed {
            if conn.close_reason().is_none() {
                conn.close(code, reason.as_bytes());
                closed += 1;
            }
        }
        closed
    }

    /// Returns `true` if `remote_id` currently has at least one open registered connection.
    #[must_use]
    pub fn is_connected(&self, remote_id: &EndpointId) -> bool {
        let mut guard = self
            .connections
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(list) = guard.get_mut(remote_id) else {
            return false;
        };
        list.retain(|c| c.close_reason().is_none());
        if list.is_empty() {
            guard.remove(remote_id);
            return false;
        }
        true
    }
}

/// Wrapper around `iroh::Endpoint` with `natmux/1` transport tuning and live revocation tracking.
#[derive(Debug, Clone)]
pub struct NatmuxEndpoint {
    endpoint: Endpoint,
    alpn: Vec<u8>,
    relay_only: bool,
    registry: Arc<ActiveConnectionRegistry>,
}

impl NatmuxEndpoint {
    /// Binds a new [`NatmuxEndpoint`] using `cfg`.
    pub async fn bind(cfg: EndpointConfig) -> Result<Self, NetError> {
        let transport_config = build_transport_config(&cfg)?;
        let mut builder = Endpoint::builder(presets::Minimal)
            .secret_key(cfg.secret_key)
            .alpns(vec![cfg.alpn.clone()])
            .relay_mode(cfg.relay_mode)
            .transport_config(transport_config);

        if cfg.relay_only {
            builder = builder.clear_ip_transports();
        } else if let Some(addr) = cfg.bind_addr {
            builder = builder.bind_addr(addr)?;
        } else if let Some(port) = cfg.listen_port {
            builder = builder.bind_addr(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::UNSPECIFIED,
                port,
            )))?;
        }

        if cfg.address_lookup == AddressLookupMode::Dns {
            builder = builder.address_lookup(DnsAddressLookup::n0_dns());
        }
        if cfg.lan_discovery && !cfg.relay_only {
            builder = builder.address_lookup(MdnsAddressLookup::builder());
        }

        let endpoint = builder.bind().await?;
        Ok(Self {
            endpoint,
            alpn: cfg.alpn,
            relay_only: cfg.relay_only,
            registry: Arc::new(ActiveConnectionRegistry::new()),
        })
    }

    /// Returns this endpoint's Ed25519 [`EndpointId`].
    #[must_use]
    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// Returns this endpoint's current [`EndpointAddr`] (ID, relay URLs, and direct socket addresses).
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Returns the underlying `iroh::Endpoint`.
    #[must_use]
    pub fn inner(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns the shared active connection registry for live revocation.
    #[must_use]
    pub fn registry(&self) -> &Arc<ActiveConnectionRegistry> {
        &self.registry
    }

    /// Immediately terminates all active connections for `peer_id`.
    pub fn revoke_peer(&self, peer_id: &EndpointId, reason: &str) -> usize {
        self.registry.revoke_peer(peer_id, reason)
    }

    /// Dials a remote peer by [`EndpointAddr`] (or [`EndpointId`]) within `timeout`
    /// and registers the resulting connection.
    pub async fn connect(
        &self,
        addr: impl Into<EndpointAddr>,
        timeout: Duration,
    ) -> Result<NatmuxConnection, NetError> {
        let mut addr: EndpointAddr = addr.into();
        if self.relay_only {
            addr = EndpointAddr::from_parts(
                addr.id,
                addr.addrs
                    .into_iter()
                    .filter(|tr| !matches!(tr, iroh::TransportAddr::Ip(_))),
            );
        } else if addr.id != self.endpoint.id() {
            let local_ips: std::collections::HashSet<std::net::IpAddr> =
                self.endpoint.addr().ip_addrs().map(|s| s.ip()).collect();
            if !local_ips.is_empty() {
                addr = EndpointAddr::from_parts(
                    addr.id,
                    addr.addrs.into_iter().filter(|tr| match tr {
                        iroh::TransportAddr::Ip(sock) => {
                            sock.ip().is_loopback() || !local_ips.contains(&sock.ip())
                        }
                        _ => true,
                    }),
                );
            }
        }
        let conn = tokio::time::timeout(timeout, self.endpoint.connect(addr, &self.alpn))
            .await
            .map_err(|_| NetError::Timeout(timeout))??;
        let wrapped =
            NatmuxConnection::with_local_id(conn, self.endpoint.id(), Arc::clone(&self.registry));
        self.registry.register(wrapped.inner());
        Ok(wrapped)
    }

    /// Accepts the next raw incoming `iroh` connection attempt, if the endpoint is still open.
    pub async fn accept(&self) -> Option<Incoming> {
        self.endpoint.accept().await
    }

    /// Completes an accepted [`Incoming`] handshake and wraps it in [`NatmuxConnection`].
    pub async fn finish_incoming(&self, incoming: Incoming) -> Result<NatmuxConnection, NetError> {
        let conn = incoming.await?;
        Ok(NatmuxConnection::with_local_id(
            conn,
            self.endpoint.id(),
            Arc::clone(&self.registry),
        ))
    }

    /// Accepts and finishes one incoming connection within `timeout`.
    pub async fn accept_connection(
        &self,
        timeout: Duration,
    ) -> Result<Option<NatmuxConnection>, NetError> {
        let incoming = tokio::time::timeout(timeout, self.endpoint.accept())
            .await
            .map_err(|_| NetError::Timeout(timeout))?;
        let Some(incoming) = incoming else {
            return Ok(None);
        };
        self.finish_incoming(incoming).await.map(Some)
    }

    /// Gracefully closes the underlying `iroh::Endpoint` and all active connections.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// Builds the canonical `natmux/1` QUIC transport configuration.
pub fn build_transport_config(cfg: &EndpointConfig) -> Result<QuicTransportConfig, NetError> {
    let mut builder = QuicTransportConfig::builder()
        .keep_alive_interval(cfg.keep_alive_interval)
        .max_idle_timeout(Some(cfg.idle_timeout.try_into()?))
        .stream_receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .send_window(32 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(DEFAULT_DATAGRAM_BUFFER_BYTES))
        .datagram_send_buffer_size(DEFAULT_DATAGRAM_BUFFER_BYTES)
        .max_concurrent_bidi_streams(cfg.max_concurrent_bidi_streams.into())
        .max_concurrent_uni_streams(cfg.max_concurrent_uni_streams.into());

    // iroh rejects default_path_keep_alive_interval values above 5s.
    if cfg.keep_alive_interval <= Duration::from_secs(KEEPALIVE_SECS) {
        builder = builder.default_path_keep_alive_interval(cfg.keep_alive_interval);
    }

    Ok(builder.build())
}

/// Snapshot of one QUIC path on an active [`NatmuxConnection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// Whether this path reaches the peer via direct UDP/IP.
    pub is_ip: bool,
    /// Whether this path routes through a relay server.
    pub is_relay: bool,
    /// Whether QUIC currently selects this path for application data.
    pub is_selected: bool,
    /// Formatted remote transport address.
    pub remote_addr: String,
    /// Smoothed round-trip time estimate.
    pub rtt: Duration,
    /// Current congestion window in bytes.
    pub cwnd: u64,
    /// Congestion controller sustainable bandwidth estimate in bits per second, if provided.
    pub bandwidth_estimate_bps: Option<u64>,
    /// Cumulative lost packets observed on this path.
    pub lost_packets: u64,
}

/// Aggregated path, latency, and bandwidth summary for `natmux status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionStatsSummary {
    /// Remote peer [`EndpointId`].
    pub remote_id: EndpointId,
    /// Path classification (`"direct"`, `"relay"`, `"mixed"`, or `"disconnected"`).
    pub path_kind: &'static str,
    /// Smoothed RTT of the selected path (or first open path).
    pub rtt: Option<Duration>,
    /// Estimated sustainable bandwidth in bits per second.
    pub bandwidth_bps: Option<u64>,
    /// Individual QUIC path snapshots.
    pub paths: Vec<PathInfo>,
}

/// Authenticated or pending `natmux/1` QUIC connection wrapper.
#[derive(Debug, Clone)]
pub struct NatmuxConnection {
    conn: Connection,
    local_id: Option<EndpointId>,
    registry: Arc<ActiveConnectionRegistry>,
}

impl NatmuxConnection {
    /// Wraps an `iroh::endpoint::Connection` with a reference to the endpoint's revocation registry.
    #[must_use]
    pub fn new(conn: Connection, registry: Arc<ActiveConnectionRegistry>) -> Self {
        Self {
            conn,
            local_id: None,
            registry,
        }
    }

    /// Wraps an `iroh::endpoint::Connection` together with the owning endpoint's identity.
    #[must_use]
    pub fn with_local_id(
        conn: Connection,
        local_id: EndpointId,
        registry: Arc<ActiveConnectionRegistry>,
    ) -> Self {
        Self {
            conn,
            local_id: Some(local_id),
            registry,
        }
    }

    /// Returns the owning local endpoint identity when created by [`NatmuxEndpoint`].
    #[must_use]
    pub fn local_id(&self) -> Option<EndpointId> {
        self.local_id
    }

    /// Returns the remote peer's verified Ed25519 [`EndpointId`].
    #[must_use]
    pub fn remote_id(&self) -> EndpointId {
        self.conn.remote_id()
    }

    /// Returns a connection identifier stable across path migrations.
    #[must_use]
    pub fn stable_id(&self) -> usize {
        self.conn.stable_id()
    }

    /// Returns the underlying `iroh::endpoint::Connection`.
    #[must_use]
    pub fn inner(&self) -> &Connection {
        &self.conn
    }

    /// Registers this connection as active for live revocation tracking.
    pub fn register_active(&self) {
        self.registry.register(&self.conn);
    }

    /// Removes this connection from the active revocation registry.
    pub fn unregister_active(&self) {
        self.registry
            .unregister(&self.conn.remote_id(), self.conn.stable_id());
    }

    /// Opens a bidirectional QUIC stream, applies `stream_type.priority()`, and writes its
    /// 1-byte [`StreamType`] header.
    pub async fn open_bi_stream(
        &self,
        stream_type: StreamType,
    ) -> Result<FramedBiStream, NetError> {
        let (mut send, recv) = self.conn.open_bi().await?;
        if let Some(priority) = stream_type.priority() {
            send.set_priority(priority)?;
        }
        send.write_all(&[stream_type.as_u8()]).await?;
        Ok(FramedBiStream::new(send, recv, stream_type))
    }

    /// Accepts a bidirectional QUIC stream, reads its 1-byte [`StreamType`] discriminant,
    /// and applies the canonical send priority.
    pub async fn accept_bi_stream(&self) -> Result<FramedBiStream, NetError> {
        let (send, mut recv) = self.conn.accept_bi().await?;
        let stream_type = read_stream_type(&mut recv).await?;
        if let Some(priority) = stream_type.priority() {
            send.set_priority(priority)?;
        }
        Ok(FramedBiStream::new(send, recv, stream_type))
    }

    /// Opens a unidirectional QUIC stream, applies `stream_type.priority()`, and writes its
    /// 1-byte [`StreamType`] header.
    pub async fn open_uni_stream(
        &self,
        stream_type: StreamType,
    ) -> Result<FramedSendStream, NetError> {
        let mut send = self.conn.open_uni().await?;
        if let Some(priority) = stream_type.priority() {
            send.set_priority(priority)?;
        }
        send.write_all(&[stream_type.as_u8()]).await?;
        Ok(FramedSendStream::new(send, stream_type))
    }

    /// Accepts a unidirectional QUIC stream and reads its 1-byte [`StreamType`] discriminant.
    pub async fn accept_uni_stream(&self) -> Result<FramedRecvStream, NetError> {
        let mut recv = self.conn.accept_uni().await?;
        let stream_type = read_stream_type(&mut recv).await?;
        Ok(FramedRecvStream::new(recv, stream_type))
    }

    /// Returns the maximum payload size in bytes for unreliable QUIC datagrams on this connection,
    /// or `None` if datagrams are disabled by the peer.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn.max_datagram_size()
    }

    /// Sends an unreliable QUIC datagram without retransmission or head-of-line blocking.
    pub fn send_datagram(&self, payload: bytes::Bytes) -> Result<(), NetError> {
        self.conn.send_datagram(payload)?;
        Ok(())
    }

    /// Waits for and returns the next incoming unreliable QUIC datagram.
    pub async fn read_datagram(&self) -> Result<bytes::Bytes, NetError> {
        let data = self.conn.read_datagram().await?;
        Ok(data)
    }

    /// Returns path, RTT, and bandwidth diagnostics suitable for `natmux status`.
    #[must_use]
    pub fn stats_summary(&self) -> ConnectionStatsSummary {
        let paths: Vec<PathInfo> = self
            .conn
            .paths()
            .iter()
            .map(|p| {
                let stats = p.stats();
                PathInfo {
                    is_ip: p.is_ip(),
                    is_relay: p.is_relay(),
                    is_selected: p.is_selected(),
                    remote_addr: p.remote_addr().to_string(),
                    rtt: stats.rtt,
                    cwnd: stats.cwnd,
                    bandwidth_estimate_bps: stats.bandwidth_estimate,
                    lost_packets: stats.lost_packets,
                }
            })
            .collect();

        let selected: Vec<&PathInfo> = paths.iter().filter(|p| p.is_selected).collect();
        let active_set = if selected.is_empty() {
            paths.iter().collect::<Vec<_>>()
        } else {
            selected
        };

        let has_ip = active_set.iter().any(|p| p.is_ip);
        let has_relay = active_set.iter().any(|p| p.is_relay);
        let path_kind = match (has_ip, has_relay) {
            (true, true) => "mixed",
            (true, false) => "direct",
            (false, true) => "relay",
            (false, false) => "disconnected",
        };

        let primary = active_set.first().copied();
        let rtt = primary.map(|p| p.rtt);
        let bandwidth_bps = primary.and_then(|p| {
            p.bandwidth_estimate_bps.or_else(|| {
                let nanos = u64::try_from(p.rtt.as_nanos()).ok().filter(|&n| n > 0)?;
                let bits = u128::from(p.cwnd).saturating_mul(8_000_000_000);
                u64::try_from(bits / u128::from(nanos)).ok()
            })
        });

        ConnectionStatsSummary {
            remote_id: self.conn.remote_id(),
            path_kind,
            rtt,
            bandwidth_bps,
            paths,
        }
    }

    /// Closes the QUIC connection immediately with a numeric [`ErrorCode`] and reason text.
    pub fn close_with_error(&self, code: ErrorCode, reason: &str) {
        self.unregister_active();
        self.conn
            .close(VarInt::from_u32(code.as_u32()), reason.as_bytes());
    }

    /// Gracefully closes the connection with code `0`.
    pub fn close(&self, reason: &[u8]) {
        self.unregister_active();
        self.conn.close(0u32.into(), reason);
    }

    /// Returns the close reason if the connection is already closed.
    #[must_use]
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.conn.close_reason()
    }

    /// Waits until the underlying connection closes and returns the [`ConnectionError`].
    pub async fn closed(&self) -> ConnectionError {
        let reason = self.conn.closed().await;
        self.unregister_active();
        reason
    }
}

async fn read_stream_type(recv: &mut RecvStream) -> Result<StreamType, NetError> {
    let mut type_byte = [0u8; 1];
    recv.read_exact(&mut type_byte)
        .await
        .map_err(|err| match err {
            ReadExactError::FinishedEarly(_) => NetError::UnexpectedEof,
            ReadExactError::ReadError(read_err) => NetError::StreamRead(read_err),
        })?;
    StreamType::try_from(type_byte[0]).map_err(Into::into)
}

/// Framed outbound half of a multiplexed QUIC stream enforcing [`StreamType`] size limits.
#[derive(Debug)]
pub struct FramedSendStream {
    send: SendStream,
    stream_type: StreamType,
    max_frame_size: usize,
}

impl FramedSendStream {
    /// Wraps a raw [`SendStream`] using the canonical size limit for `stream_type`.
    #[must_use]
    pub const fn new(send: SendStream, stream_type: StreamType) -> Self {
        Self {
            send,
            stream_type,
            max_frame_size: stream_type.max_frame_size(),
        }
    }

    /// Returns the [`StreamType`] associated with this stream.
    #[must_use]
    pub const fn stream_type(&self) -> StreamType {
        self.stream_type
    }

    /// Encodes and writes a `[tag: u8][len: u32 LE][payload]` frame.
    pub async fn send_raw(&mut self, tag: u8, payload: &[u8]) -> Result<(), NetError> {
        let mut buf = BytesMut::new();
        encode_frame(tag, payload, self.max_frame_size, &mut buf)?;
        self.send.write_all(&buf).await?;
        Ok(())
    }

    /// Writes a pre-encoded wire frame buffer directly to the stream.
    pub async fn send_encoded(&mut self, frame_bytes: &[u8]) -> Result<(), NetError> {
        self.send.write_all(frame_bytes).await?;
        Ok(())
    }

    /// Encodes and writes a [`ControlFrame`] using `natmux-proto`.
    pub async fn send_control(&mut self, frame: &ControlFrame) -> Result<(), NetError> {
        let encoded = frame.encode_to_bytes()?;
        self.send_encoded(&encoded).await
    }

    /// Signals a clean end-of-stream (`FIN`) on the send half.
    pub fn finish(&mut self) -> Result<(), NetError> {
        self.send.finish()?;
        Ok(())
    }

    /// Abruptly resets the send half with a protocol [`ErrorCode`].
    pub fn reset(&mut self, code: ErrorCode) -> Result<(), NetError> {
        self.send.reset(VarInt::from_u32(code.as_u32()))?;
        Ok(())
    }

    /// Returns the underlying [`SendStream`].
    #[must_use]
    pub fn inner_mut(&mut self) -> &mut SendStream {
        &mut self.send
    }

    /// Unwraps the inner [`SendStream`].
    #[must_use]
    pub fn into_inner(self) -> SendStream {
        self.send
    }
}

/// Framed inbound half of a multiplexed QUIC stream enforcing [`StreamType`] size limits.
#[derive(Debug)]
pub struct FramedRecvStream {
    recv: RecvStream,
    stream_type: StreamType,
    decoder: FrameDecoder,
    rx_buf: BytesMut,
}

impl FramedRecvStream {
    /// Wraps a raw [`RecvStream`] with the canonical [`FrameDecoder`] for `stream_type`.
    #[must_use]
    pub fn new(recv: RecvStream, stream_type: StreamType) -> Self {
        Self {
            recv,
            stream_type,
            decoder: FrameDecoder::for_stream(stream_type),
            rx_buf: BytesMut::with_capacity(4096),
        }
    }

    /// Returns the [`StreamType`] associated with this stream.
    #[must_use]
    pub const fn stream_type(&self) -> StreamType {
        self.stream_type
    }

    /// Reads and decodes the next complete [`RawFrame`], returning `Ok(None)` on clean EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<RawFrame>, NetError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(frame) = self.decoder.decode(&mut self.rx_buf)? {
                return Ok(Some(frame));
            }
            match self.recv.read(&mut chunk).await? {
                Some(n) => self.rx_buf.extend_from_slice(&chunk[..n]),
                None => {
                    if self.rx_buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(NetError::UnexpectedEof);
                }
            }
        }
    }

    /// Reads and decodes the next [`ControlFrame`], returning `Ok(None)` on clean EOF.
    pub async fn recv_control(&mut self) -> Result<Option<ControlFrame>, NetError> {
        let Some(raw) = self.recv_raw().await? else {
            return Ok(None);
        };
        Ok(Some(ControlFrame::from_raw(raw)?))
    }

    /// Stops receiving on the stream and sends `STOP_SENDING` with `code`.
    pub fn stop(&mut self, code: ErrorCode) -> Result<(), NetError> {
        self.recv.stop(VarInt::from_u32(code.as_u32()))?;
        Ok(())
    }

    /// Unwraps the inner [`RecvStream`] and any buffered unread bytes.
    #[must_use]
    pub fn into_parts(self) -> (RecvStream, BytesMut) {
        (self.recv, self.rx_buf)
    }
}

/// Framed bidirectional QUIC stream backed by `natmux-proto` framing.
#[derive(Debug)]
pub struct FramedBiStream {
    send: FramedSendStream,
    recv: FramedRecvStream,
}

impl FramedBiStream {
    /// Creates a [`FramedBiStream`] from raw QUIC send/receive halves and a known [`StreamType`].
    #[must_use]
    pub fn new(send: SendStream, recv: RecvStream, stream_type: StreamType) -> Self {
        Self {
            send: FramedSendStream::new(send, stream_type),
            recv: FramedRecvStream::new(recv, stream_type),
        }
    }

    /// Returns the [`StreamType`] associated with this stream.
    #[must_use]
    pub const fn stream_type(&self) -> StreamType {
        self.send.stream_type()
    }

    /// Encodes and sends a raw `[tag: u8][len: u32 LE][payload]` frame.
    pub async fn send_raw(&mut self, tag: u8, payload: &[u8]) -> Result<(), NetError> {
        self.send.send_raw(tag, payload).await
    }

    /// Sends a pre-encoded wire frame buffer.
    pub async fn send_encoded(&mut self, frame_bytes: &[u8]) -> Result<(), NetError> {
        self.send.send_encoded(frame_bytes).await
    }

    /// Encodes and sends a [`ControlFrame`].
    pub async fn send_control(&mut self, frame: &ControlFrame) -> Result<(), NetError> {
        self.send.send_control(frame).await
    }

    /// Receives the next [`RawFrame`], returning `Ok(None)` on clean EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<RawFrame>, NetError> {
        self.recv.recv_raw().await
    }

    /// Receives the next [`ControlFrame`], returning `Ok(None)` on clean EOF.
    pub async fn recv_control(&mut self) -> Result<Option<ControlFrame>, NetError> {
        self.recv.recv_control().await
    }

    /// Signals `FIN` on the outbound half.
    pub fn finish(&mut self) -> Result<(), NetError> {
        self.send.finish()
    }

    /// Resets the outbound half with `code`.
    pub fn reset(&mut self, code: ErrorCode) -> Result<(), NetError> {
        self.send.reset(code)
    }

    /// Stops the inbound half with `code`.
    pub fn stop(&mut self, code: ErrorCode) -> Result<(), NetError> {
        self.recv.stop(code)
    }

    /// Splits this bidirectional stream into independent framed send and receive halves.
    #[must_use]
    pub fn into_split(self) -> (FramedSendStream, FramedRecvStream) {
        (self.send, self.recv)
    }

    /// Reconstructs a [`FramedBiStream`] from its send and receive halves.
    #[must_use]
    pub fn from_split(send: FramedSendStream, recv: FramedRecvStream) -> Self {
        Self { send, recv }
    }
}
