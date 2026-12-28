//! Local IPC Protobuf request/response envelopes for client daemon and host control.

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_CONTROL_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame};
use crate::types::{ErrorCode, Role, StreamType};
use crate::wire::control::Welcome;
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_REQUEST: u8 = 0x01;
const TAG_RESPONSE: u8 = 0x02;

/// Request to open a multiplexed QUIC stream to `target_host` through the client daemon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct OpenStreamRequest {
    /// Saved peer name or endpoint ID string.
    #[prost(string, tag = "1")]
    pub target_host: String,
    /// Numeric [`StreamType`] discriminant.
    #[prost(uint32, tag = "2")]
    pub stream_type: u32,
    /// Serialized stream-specific `Open` Protobuf payload.
    #[prost(bytes = "vec", tag = "3")]
    pub open_payload: Vec<u8>,
}

impl OpenStreamRequest {
    /// Constructs an [`OpenStreamRequest`] from a typed [`StreamType`].
    #[must_use]
    pub fn new(
        target_host: impl Into<String>,
        stream_type: StreamType,
        open_payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            target_host: target_host.into(),
            stream_type: u32::from(stream_type.as_u8()),
            open_payload: open_payload.into(),
        }
    }

    /// Parses [`Self::stream_type`] into a typed [`StreamType`].
    pub fn parsed_stream_type(&self) -> Result<StreamType, ProtoError> {
        let byte =
            u8::try_from(self.stream_type).map_err(|_| ProtoError::UnknownStreamType(u8::MAX))?;
        StreamType::try_from(byte)
    }
}

/// Request for daemon status or connection diagnostics for a specific host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StatusRequest {
    /// Target peer name (when omitted, returns overall daemon status).
    #[prost(string, optional, tag = "1")]
    pub target_host: Option<String>,
}

/// Request to list saved peers and optionally LAN-discovered hosts.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListPeersRequest {
    /// Whether to include live mDNS-discovered hosts on the local network.
    #[prost(bool, tag = "1")]
    pub include_lan: bool,
}

/// Request to pair with a remote host using a `natmux1...` ticket.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PairRequest {
    /// Serialized pairing ticket string.
    #[prost(string, tag = "1")]
    pub ticket: String,
    /// Optional local alias for the newly paired host.
    #[prost(string, optional, tag = "2")]
    pub name: Option<String>,
}

/// Request to remove a saved host from the client's peer store.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ForgetRequest {
    /// Saved host alias to remove.
    #[prost(string, tag = "1")]
    pub name: String,
}

/// Request to rename a saved host alias.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RenameRequest {
    /// Existing saved host alias.
    #[prost(string, tag = "1")]
    pub old_name: String,
    /// New host alias.
    #[prost(string, tag = "2")]
    pub new_name: String,
}

/// Request to update stored relay or direct address hints for a saved host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SetAddrRequest {
    /// Saved host alias.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Optional replacement relay URL.
    #[prost(string, optional, tag = "2")]
    pub relay_url: Option<String>,
    /// Replacement direct socket addresses (`IP:port`).
    #[prost(string, repeated, tag = "3")]
    pub direct_addrs: Vec<String>,
}

/// Request to gracefully shut down the local client daemon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ShutdownRequest {}

/// Host IPC request to generate a one-time pairing ticket.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPairRequest {
    /// Canonical [`Role`] name granted upon successful pairing.
    #[prost(string, tag = "1")]
    pub role: String,
    /// Optional ticket lifetime in seconds (defaults to [`crate::constants::PAIR_TTL_SECS`]).
    #[prost(uint64, optional, tag = "2")]
    pub ttl_secs: Option<u64>,
    /// When `true`, the paired peer is kept only in memory and never saved to `acl.toml`.
    #[prost(bool, tag = "3")]
    pub ephemeral: bool,
    /// Optional maximum session lifetime in seconds after pairing (forces disconnect on expiry).
    #[prost(uint64, optional, tag = "4")]
    pub session_ttl_secs: Option<u64>,
}

impl HostPairRequest {
    /// Parses [`Self::role`] into a typed [`Role`].
    pub fn parsed_role(&self) -> Result<Role, ProtoError> {
        self.role.parse()
    }
}

/// Host IPC request to list authorized clients in the host ACL.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPeersListRequest {}

/// Host IPC request to revoke an authorized client and drop its active connections.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostRevokeRequest {
    /// Client alias or endpoint ID to revoke.
    #[prost(string, tag = "1")]
    pub name: String,
}

/// Host IPC request to change an authorized client's role.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostSetRoleRequest {
    /// Client alias or endpoint ID to update.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Canonical [`Role`] name.
    #[prost(string, tag = "2")]
    pub role: String,
}

impl HostSetRoleRequest {
    /// Parses [`Self::role`] into a typed [`Role`].
    pub fn parsed_role(&self) -> Result<Role, ProtoError> {
        self.role.parse()
    }
}

/// Host IPC request to gracefully stop the running host process.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostStopRequest {}

/// Host IPC request to configure or rotate the host password.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostSetPasswordRequest {
    /// New plaintext password sent over the local host IPC socket.
    #[prost(string, tag = "1")]
    pub password: String,
    /// Canonical [`Role`] name granted to password-paired clients.
    #[prost(string, tag = "2")]
    pub role: String,
}

impl HostSetPasswordRequest {
    /// Parses [`Self::role`] into a typed [`Role`].
    pub fn parsed_role(&self) -> Result<Role, ProtoError> {
        self.role.parse()
    }
}

/// Host IPC request to remove the host password and revoke password-paired clients.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostClearPasswordRequest {}

/// Host IPC request to attach to a running PTY session locally.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostAttachPtyRequest {
    /// Target PTY session identifier.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// When true, input frames from the attached terminal are ignored.
    #[prost(bool, tag = "2")]
    pub read_only: bool,
    /// Initial terminal width in columns.
    #[prost(uint32, tag = "3")]
    pub cols: u32,
    /// Initial terminal height in rows.
    #[prost(uint32, tag = "4")]
    pub rows: u32,
}

/// Host IPC request to list active and detached PTY sessions hosted locally.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostListSessionsRequest {}

/// IPC request to initialize a new personal Ed25519 account identity.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountInitRequest {}

/// IPC request to import an existing personal account key token or mnemonic phrase.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountLoginRequest {
    /// Encoded `natmux-acc1...` account key token or recovery phrase.
    #[prost(string, tag = "1")]
    pub key_or_phrase: String,
}

/// IPC request to inspect the current personal account configuration.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountStatusRequest {}

/// IPC request to remove the local personal account identity.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountLogoutRequest {}

/// Client daemon IPC request to pair with a host using endpoint ID and password.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PairByPasswordRequest {
    /// Target host Ed25519 endpoint ID.
    #[prost(string, tag = "1")]
    pub endpoint_id: String,
    /// Plaintext host password for initial pairing.
    #[prost(string, tag = "2")]
    pub password: String,
    /// Optional local alias override for the host.
    #[prost(string, optional, tag = "3")]
    pub name: Option<String>,
    /// Optional relay URL hint for dialing the host.
    #[prost(string, optional, tag = "4")]
    pub relay_url: Option<String>,
    /// Optional direct socket addresses (`ip:port`) for dialing the host.
    #[prost(string, repeated, tag = "5")]
    pub direct_addrs: Vec<String>,
}

/// Client daemon IPC request to query active and detached PTY sessions on a remote peer.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct RemoteSessionsListRequest {
    /// Saved alias or endpoint ID of the remote host.
    #[prost(string, tag = "1")]
    pub peer: String,
}

/// Client daemon IPC request to subscribe a local GUI viewer to a remote video session.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SubscribeVideoRequest {
    /// Saved alias or endpoint ID of the remote host.
    #[prost(string, tag = "1")]
    pub target_host: String,
    /// Active screen `session_id` returned by `ScreenAccepted`.
    #[prost(string, tag = "2")]
    pub session_id: String,
}

/// Host IPC request to list pending `confirm_connect` or `exec.policy = "ask"` approvals.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPendingConfirmationsRequest {}

/// Kind of host confirmation prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ConfirmationKind {
    /// Unspecified confirmation kind.
    Unspecified = 0,
    /// Incoming peer connection approval (`confirm_connect = true`).
    Connect = 1,
    /// Single `exec` command approval (`exec.policy = "ask"`).
    ExecCommand = 2,
}

/// Host IPC request to approve or deny a pending confirmation prompt.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostRespondConfirmationRequest {
    /// Unique confirmation prompt identifier.
    #[prost(string, tag = "1")]
    pub id: String,
    /// `true` to allow, `false` to reject.
    #[prost(bool, tag = "2")]
    pub allow: bool,
}

/// Host IPC request to poll PTY lifecycle events for `mirror_pty_to_gui`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPtyEventsRequest {
    /// Last event sequence number already observed by the local GUI.
    #[prost(uint64, tag = "1")]
    pub after_seq: u64,
}

/// Request to create a pending reverse support offer on the client daemon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SupportOfferRequest {
    /// Canonical [`Role`] name requested for the support session.
    #[prost(string, tag = "1")]
    pub role: String,
    /// Lifetime of the unredeemed offer in seconds.
    #[prost(uint64, tag = "2")]
    pub offer_ttl_secs: u64,
    /// Optional maximum connected session lifetime in seconds.
    #[prost(uint64, optional, tag = "3")]
    pub session_ttl_secs: Option<u64>,
    /// Human-readable ticket or support label shown in the client consent prompt.
    #[prost(string, tag = "4")]
    pub label: String,
    /// Optional local alias assigned once the remote peer connects.
    #[prost(string, optional, tag = "5")]
    pub alias: Option<String>,
    /// When `true`, omit direct socket addresses from the exported invite token.
    #[prost(bool, tag = "6")]
    pub relay_only: bool,
}

/// Request to wait for a pending reverse support offer to be redeemed.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SupportOfferWaitRequest {
    /// Offer identifier returned by [`SupportOfferResponse`].
    #[prost(string, tag = "1")]
    pub offer_id: String,
    /// Maximum wait duration in seconds (`0` waits until offer expiry).
    #[prost(uint64, tag = "2")]
    pub timeout_secs: u64,
}

/// Request to cancel and discard an unredeemed reverse support offer.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SupportOfferCancelRequest {
    /// Offer identifier returned by [`SupportOfferResponse`].
    #[prost(string, tag = "1")]
    pub offer_id: String,
}

/// Top-level local IPC request envelope shared by client daemon and host control channels.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalRequest {
    /// Concrete RPC payload.
    #[prost(
        oneof = "local_request::Kind",
        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33"
    )]
    pub kind: Option<local_request::Kind>,
}

/// Oneof variants for [`LocalRequest`].
pub mod local_request {
    use super::*;

    /// Concrete RPC request variant.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Kind {
        /// Open a multiplexed QUIC stream through the client daemon.
        #[prost(message, tag = "1")]
        OpenStream(OpenStreamRequest),
        /// Query daemon or peer connection status.
        #[prost(message, tag = "2")]
        Status(StatusRequest),
        /// List saved and discovered hosts.
        #[prost(message, tag = "3")]
        ListPeers(ListPeersRequest),
        /// Pair with a host using a ticket.
        #[prost(message, tag = "4")]
        Pair(PairRequest),
        /// Remove a saved host.
        #[prost(message, tag = "5")]
        Forget(ForgetRequest),
        /// Rename a saved host.
        #[prost(message, tag = "6")]
        Rename(RenameRequest),
        /// Override saved host address hints.
        #[prost(message, tag = "7")]
        SetAddr(SetAddrRequest),
        /// Shut down the client daemon.
        #[prost(message, tag = "8")]
        Shutdown(ShutdownRequest),
        /// Generate a pairing ticket on the running host.
        #[prost(message, tag = "9")]
        HostPair(HostPairRequest),
        /// List ACL peers on the running host.
        #[prost(message, tag = "10")]
        HostPeersList(HostPeersListRequest),
        /// Revoke a client on the running host.
        #[prost(message, tag = "11")]
        HostRevoke(HostRevokeRequest),
        /// Update a client's role on the running host.
        #[prost(message, tag = "12")]
        HostSetRole(HostSetRoleRequest),
        /// Stop the running host process.
        #[prost(message, tag = "13")]
        HostStop(HostStopRequest),
        /// Configure or rotate the host password.
        #[prost(message, tag = "14")]
        HostSetPassword(HostSetPasswordRequest),
        /// Clear the host password and revoke password-paired clients.
        #[prost(message, tag = "15")]
        HostClearPassword(HostClearPasswordRequest),
        /// Attach locally to a running PTY session on the host.
        #[prost(message, tag = "16")]
        HostAttachPty(HostAttachPtyRequest),
        /// List active and detached PTY sessions on the host.
        #[prost(message, tag = "17")]
        HostListSessions(HostListSessionsRequest),
        /// Initialize a new personal account identity.
        #[prost(message, tag = "18")]
        AccountInit(AccountInitRequest),
        /// Import an existing personal account identity.
        #[prost(message, tag = "19")]
        AccountLogin(AccountLoginRequest),
        /// Query local personal account status.
        #[prost(message, tag = "20")]
        AccountStatus(AccountStatusRequest),
        /// Remove the local personal account identity.
        #[prost(message, tag = "21")]
        AccountLogout(AccountLogoutRequest),
        /// Pair with a remote host using endpoint ID and password.
        #[prost(message, tag = "22")]
        PairByPassword(PairByPasswordRequest),
        /// Query active and detached PTY sessions on a remote host.
        #[prost(message, tag = "23")]
        RemoteSessionsList(RemoteSessionsListRequest),
        /// Subscribe GUI to a local WebSocket video bridge for an active screen session.
        #[prost(message, tag = "24")]
        SubscribeVideo(SubscribeVideoRequest),
        /// Query pending host approval prompts (`confirm_connect` / `ask`).
        #[prost(message, tag = "25")]
        HostPendingConfirmations(HostPendingConfirmationsRequest),
        /// Approve or deny a pending host confirmation prompt.
        #[prost(message, tag = "26")]
        HostRespondConfirmation(HostRespondConfirmationRequest),
        /// Poll host PTY lifecycle events for `mirror_pty_to_gui`.
        #[prost(message, tag = "27")]
        HostPtyEvents(HostPtyEventsRequest),
        /// Trigger a staged remote upgrade of a paired host through the client daemon.
        #[prost(message, tag = "28")]
        UpgradeHost(UpgradeHostRequest),
        /// Query local host version and pending upgrade confirmation state over host IPC.
        #[prost(message, tag = "29")]
        HostUpgradeStatus(HostUpgradeStatusRequest),
        /// Subscribe GUI to a local WebSocket audio bridge for an active audio session.
        #[prost(message, tag = "30")]
        SubscribeAudio(SubscribeVideoRequest),
        /// Create a pending reverse support offer on the client daemon.
        #[prost(message, tag = "31")]
        SupportOfferCreate(SupportOfferRequest),
        /// Wait for a pending reverse support offer to be redeemed.
        #[prost(message, tag = "32")]
        SupportOfferWait(SupportOfferWaitRequest),
        /// Cancel a pending reverse support offer.
        #[prost(message, tag = "33")]
        SupportOfferCancel(SupportOfferCancelRequest),
    }
}

impl LocalRequest {
    /// Wraps a [`local_request::Kind`] into a [`LocalRequest`].
    #[must_use]
    pub fn new(kind: local_request::Kind) -> Self {
        Self { kind: Some(kind) }
    }

    /// Unwraps the inner request kind or returns [`ProtoError::MissingField`].
    pub fn kind(&self) -> Result<&local_request::Kind, ProtoError> {
        self.kind
            .as_ref()
            .ok_or(ProtoError::MissingField("LocalRequest.kind"))
    }
}

/// Generic success acknowledgement for local IPC commands without structured output.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalOk {
    /// Optional human-readable confirmation detail.
    #[prost(string, optional, tag = "1")]
    pub message: Option<String>,
}

/// Structured error returned by the client daemon or host over local IPC.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalError {
    /// Numeric [`ErrorCode`] discriminant.
    #[prost(uint32, tag = "1")]
    pub code: u32,
    /// Human-readable error message.
    #[prost(string, tag = "2")]
    pub message: String,
}

impl LocalError {
    /// Constructs a [`LocalError`] from a typed [`ErrorCode`].
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: code.as_u32(),
            message: message.into(),
        }
    }

    /// Converts the numeric [`Self::code`] into [`ErrorCode`].
    pub fn error_code(&self) -> Result<ErrorCode, ProtoError> {
        ErrorCode::try_from(self.code)
    }
}

/// Acknowledgement that the daemon opened the requested remote QUIC stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct StreamOpenedResponse {
    /// Host-assigned stream or session identifier from `OpenAccepted`.
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    /// Host `Welcome` metadata from the underlying connection.
    #[prost(message, optional, tag = "2")]
    pub welcome: Option<Welcome>,
    /// Optional detail string from `OpenAccepted` (e.g. screen session metadata).
    #[prost(string, tag = "3")]
    pub detail: String,
}

/// Connection diagnostics for a specific target host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PeerConnectionStatus {
    /// Saved host alias.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Host Ed25519 endpoint ID.
    #[prost(string, tag = "2")]
    pub endpoint_id: String,
    /// Whether an active QUIC connection is currently open.
    #[prost(bool, tag = "3")]
    pub connected: bool,
    /// Active path classification (`"direct"`, `"relay"`, `"mixed"`, or `"disconnected"`).
    #[prost(string, tag = "4")]
    pub path_kind: String,
    /// Smoothed round-trip time in milliseconds, when connected.
    #[prost(uint64, optional, tag = "5")]
    pub rtt_ms: Option<u64>,
    /// Active or configured relay URL.
    #[prost(string, optional, tag = "6")]
    pub relay_url: Option<String>,
    /// Known direct socket addresses (`IP:port`).
    #[prost(string, repeated, tag = "7")]
    pub direct_addrs: Vec<String>,
    /// Remote host binary version advertised in `HelloOk.features` (`version:<ver>`).
    #[prost(string, optional, tag = "8")]
    pub host_version: Option<String>,
    /// Bytes sent so far for an active remote host upgrade, if any.
    #[prost(uint64, optional, tag = "9")]
    pub upgrade_sent_bytes: Option<u64>,
    /// Total binary bytes for an active remote host upgrade, if any.
    #[prost(uint64, optional, tag = "10")]
    pub upgrade_total_bytes: Option<u64>,
    /// Current upgrade stage (`"sending"`, `"restarting"`, etc.), if any.
    #[prost(string, optional, tag = "11")]
    pub upgrade_stage: Option<String>,
}

/// Daemon status response returned by [`StatusRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DaemonStatusResponse {
    /// Always `true` when answered by a live daemon.
    #[prost(bool, tag = "1")]
    pub daemon_running: bool,
    /// Client's Ed25519 endpoint ID.
    #[prost(string, tag = "2")]
    pub client_endpoint_id: String,
    /// Daemon uptime in seconds.
    #[prost(uint64, tag = "3")]
    pub uptime_secs: u64,
    /// Per-host connection details when [`StatusRequest::target_host`] was specified.
    #[prost(message, optional, tag = "4")]
    pub peer: Option<PeerConnectionStatus>,
}

/// Saved host entry returned by [`ListPeersResponse`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SavedPeerInfo {
    /// Saved local alias.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Host Ed25519 endpoint ID.
    #[prost(string, tag = "2")]
    pub endpoint_id: String,
    /// Stored relay URL hint.
    #[prost(string, optional, tag = "3")]
    pub relay_url: Option<String>,
    /// Stored direct address hints (`IP:port`).
    #[prost(string, repeated, tag = "4")]
    pub direct_addrs: Vec<String>,
    /// Whether the daemon currently holds an active QUIC connection to this host.
    #[prost(bool, tag = "5")]
    pub connected: bool,
}

/// LAN mDNS-discovered host entry returned by [`ListPeersResponse`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct DiscoveredPeerInfo {
    /// Discovered host Ed25519 endpoint ID.
    #[prost(string, tag = "1")]
    pub endpoint_id: String,
    /// Discovered socket addresses.
    #[prost(string, repeated, tag = "2")]
    pub addrs: Vec<String>,
}

/// Response to [`ListPeersRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ListPeersResponse {
    /// Hosts saved in `peers.toml`.
    #[prost(message, repeated, tag = "1")]
    pub saved: Vec<SavedPeerInfo>,
    /// Hosts currently visible via mDNS on the local network.
    #[prost(message, repeated, tag = "2")]
    pub discovered: Vec<DiscoveredPeerInfo>,
}

/// Response confirming a successful client pairing operation.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PairResponse {
    /// Local alias saved for the paired host.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Host Ed25519 endpoint ID.
    #[prost(string, tag = "2")]
    pub endpoint_id: String,
    /// Self-reported host name from `Welcome`.
    #[prost(string, tag = "3")]
    pub host_name: String,
}

/// Response containing a newly minted pairing ticket from the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPairResponse {
    /// Encoded `natmux1...` pairing ticket.
    #[prost(string, tag = "1")]
    pub ticket: String,
    /// Expiration timestamp in Unix epoch seconds.
    #[prost(uint64, tag = "2")]
    pub expires_at_unix_secs: u64,
    /// Canonical role string granted by this ticket.
    #[prost(string, tag = "3")]
    pub role: String,
}

/// Authorized client entry returned by [`HostPeersListResponse`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPeerInfo {
    /// Client display name recorded in the host ACL.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Client Ed25519 endpoint ID.
    #[prost(string, tag = "2")]
    pub endpoint_id: String,
    /// Assigned [`Role`] name.
    #[prost(string, tag = "3")]
    pub role: String,
    /// Whether this client currently has an active connection to the host.
    #[prost(bool, tag = "4")]
    pub connected: bool,
}

/// Response to [`HostPeersListRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPeersListResponse {
    /// Authorized clients from the host ACL.
    #[prost(message, repeated, tag = "1")]
    pub peers: Vec<HostPeerInfo>,
}

/// Response describing the local personal account state.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountStatusResponse {
    /// Whether a personal account identity is currently configured locally.
    #[prost(bool, tag = "1")]
    pub initialized: bool,
    /// Public personal account identifier derived from the account Ed25519 key.
    #[prost(string, optional, tag = "2")]
    pub account_id: Option<String>,
    /// Exportable `natmux-acc1...` account key token when explicitly returned by init/status.
    #[prost(string, optional, tag = "3")]
    pub key_token: Option<String>,
    /// Number of saved peers tagged for synchronization with this account.
    #[prost(uint32, tag = "4")]
    pub synced_peers: u32,
}

/// Response providing a one-time localhost WebSocket endpoint for GUI video streaming.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VideoBridgeResponse {
    /// Localhost WebSocket URL (e.g. `ws://127.0.0.1:<port>`).
    #[prost(string, tag = "1")]
    pub ws_url: String,
    /// One-time authentication token required by the WebSocket bridge.
    #[prost(string, tag = "2")]
    pub token: String,
}

/// Pending confirmation prompt awaiting decision by the host user.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PendingConfirmationInfo {
    /// Unique confirmation prompt identifier.
    #[prost(string, tag = "1")]
    pub id: String,
    /// [`ConfirmationKind`] discriminant.
    #[prost(enumeration = "ConfirmationKind", tag = "2")]
    pub kind: i32,
    /// Peer display name from ACL or Hello.
    #[prost(string, tag = "3")]
    pub peer_name: String,
    /// Peer Ed25519 endpoint ID.
    #[prost(string, tag = "4")]
    pub peer_id: String,
    /// Additional prompt detail (e.g. command line for `exec.policy = "ask"`).
    #[prost(string, tag = "5")]
    pub detail: String,
    /// Creation timestamp in Unix epoch seconds.
    #[prost(uint64, tag = "6")]
    pub created_at_unix_secs: u64,
}

/// Response to [`HostPendingConfirmationsRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPendingConfirmationsResponse {
    /// Currently pending approval requests.
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<PendingConfirmationInfo>,
}

/// Lifecycle kind for a host PTY session event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum HostPtyEventKind {
    /// Unspecified event kind.
    Unspecified = 0,
    /// New remote PTY session opened and ready for mirroring.
    Opened = 1,
    /// Existing PTY session exited or was terminated.
    Closed = 2,
}

/// Host PTY lifecycle event delivered to `natmux-gui` for `mirror_pty_to_gui`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPtyEventInfo {
    /// Monotonic event sequence number.
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    /// [`HostPtyEventKind`] discriminant.
    #[prost(enumeration = "HostPtyEventKind", tag = "2")]
    pub kind: i32,
    /// Target PTY session identifier.
    #[prost(string, tag = "3")]
    pub session_id: String,
    /// Configured shell profile name.
    #[prost(string, tag = "4")]
    pub profile: String,
    /// Configured host mirroring mode (`"off"`, `"view"`, or `"interactive"`).
    #[prost(string, tag = "5")]
    pub mirror_mode: String,
}

/// Response to [`HostPtyEventsRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostPtyEventsResponse {
    /// Ordered events with `seq > after_seq`.
    #[prost(message, repeated, tag = "1")]
    pub events: Vec<HostPtyEventInfo>,
}

/// Request sent to the client daemon to upgrade a remote paired host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeHostRequest {
    /// Saved host alias or endpoint ID.
    #[prost(string, tag = "1")]
    pub target_host: String,
    /// Optional local path to the binary to upload (defaults to current `natmux` executable).
    #[prost(string, optional, tag = "2")]
    pub binary_path: Option<String>,
    /// Whether the detached updater should require `UpgradeConfirm` over QUIC after restart.
    #[prost(bool, tag = "3")]
    pub require_client_confirm: bool,
    /// Network confirmation timeout in seconds before automatic rollback (`0` = default 35s).
    #[prost(uint32, tag = "4")]
    pub rollback_timeout_secs: u32,
    /// Allow reinstalling when target version matches the currently running host version.
    #[prost(bool, tag = "5")]
    pub force: bool,
}

/// Result of a remote host upgrade returned by the client daemon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeHostResponse {
    /// Host version reported before the upgrade (if known).
    #[prost(string, tag = "1")]
    pub previous_version: String,
    /// Host version active after reconnection.
    #[prost(string, tag = "2")]
    pub new_version: String,
    /// `true` if the host rolled back to the previous binary.
    #[prost(bool, tag = "3")]
    pub rolled_back: bool,
    /// Human-readable status summary.
    #[prost(string, tag = "4")]
    pub detail: String,
}

/// Local host IPC query used by `natmux host apply-upgrade` to verify health and client confirmation.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostUpgradeStatusRequest {}

/// Local host IPC response to [`HostUpgradeStatusRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct HostUpgradeStatusResponse {
    /// Running host crate version (`CARGO_PKG_VERSION`).
    #[prost(string, tag = "1")]
    pub version: String,
    /// `true` once a remote client has sent `UpgradeConfirm` over QUIC for this boot.
    #[prost(bool, tag = "2")]
    pub client_confirmed: bool,
    /// Host OS identifier (`"windows"`, `"linux"`, `"macos"`).
    #[prost(string, tag = "3")]
    pub os: String,
    /// Host CPU architecture (`"x86_64"`, `"aarch64"`).
    #[prost(string, tag = "4")]
    pub arch: String,
}

/// Created reverse support offer returned by the client daemon.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SupportOfferResponse {
    /// Unique hex identifier for this pending offer.
    #[prost(string, tag = "1")]
    pub offer_id: String,
    /// Human-friendly formatted short code (`XXX-XXX`).
    #[prost(string, tag = "2")]
    pub short_code: String,
    /// Self-contained `natmux-sup1...` invite token for serverless direct redemption.
    #[prost(string, tag = "3")]
    pub invite_token: String,
    /// Ephemeral alias assigned to the connecting peer once redeemed.
    #[prost(string, tag = "4")]
    pub alias: String,
    /// Expiration timestamp of the offer in Unix epoch seconds.
    #[prost(uint64, tag = "5")]
    pub expires_at_unix_secs: u64,
}

/// Notification returned once a remote peer redeems a reverse support offer.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SupportOfferConnectedResponse {
    /// Offer identifier that was redeemed.
    #[prost(string, tag = "1")]
    pub offer_id: String,
    /// Temporary alias usable in `natmux exec` / `shell` / `status`.
    #[prost(string, tag = "2")]
    pub alias: String,
    /// Connecting peer Ed25519 endpoint ID.
    #[prost(string, tag = "3")]
    pub endpoint_id: String,
    /// Self-reported host name from `Welcome`.
    #[prost(string, tag = "4")]
    pub host_name: String,
    /// Granted [`Role`] name.
    #[prost(string, tag = "5")]
    pub role: String,
    /// Capabilities granted by the remote peer's `Welcome`.
    #[prost(string, repeated, tag = "6")]
    pub caps: Vec<String>,
}

/// Top-level local IPC response envelope shared by client daemon and host control channels.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LocalResponse {
    /// Concrete response payload.
    #[prost(
        oneof = "local_response::Kind",
        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17"
    )]
    pub kind: Option<local_response::Kind>,
}

/// Oneof variants for [`LocalResponse`].
pub mod local_response {
    use super::*;

    /// Concrete RPC response variant.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Kind {
        /// Generic success acknowledgement.
        #[prost(message, tag = "1")]
        Ok(LocalOk),
        /// Structured protocol error.
        #[prost(message, tag = "2")]
        Error(LocalError),
        /// Stream opened and ready for transparent frame relay.
        #[prost(message, tag = "3")]
        StreamOpened(StreamOpenedResponse),
        /// Daemon and optional peer status.
        #[prost(message, tag = "4")]
        Status(DaemonStatusResponse),
        /// Saved and discovered peer lists.
        #[prost(message, tag = "5")]
        Peers(ListPeersResponse),
        /// Successful client pairing result.
        #[prost(message, tag = "6")]
        Paired(PairResponse),
        /// Generated host pairing ticket.
        #[prost(message, tag = "7")]
        HostTicket(HostPairResponse),
        /// Host ACL client list.
        #[prost(message, tag = "8")]
        HostPeers(HostPeersListResponse),
        /// Personal account configuration state.
        #[prost(message, tag = "9")]
        AccountStatus(AccountStatusResponse),
        /// Active and detached PTY session inventory.
        #[prost(message, tag = "10")]
        Sessions(crate::wire::pty::PtySessionsList),
        /// One-time localhost WebSocket bridge info for GUI video streaming.
        #[prost(message, tag = "11")]
        VideoBridge(VideoBridgeResponse),
        /// Pending host confirmation prompts.
        #[prost(message, tag = "12")]
        PendingConfirmations(HostPendingConfirmationsResponse),
        /// Host PTY lifecycle events for `mirror_pty_to_gui`.
        #[prost(message, tag = "13")]
        HostPtyEvents(HostPtyEventsResponse),
        /// Remote host upgrade result from the client daemon.
        #[prost(message, tag = "14")]
        UpgradeHost(UpgradeHostResponse),
        /// Local host version and upgrade confirmation status.
        #[prost(message, tag = "15")]
        HostUpgradeStatus(HostUpgradeStatusResponse),
        /// Created reverse support offer metadata.
        #[prost(message, tag = "16")]
        SupportOffer(SupportOfferResponse),
        /// Remote peer connected to a reverse support offer.
        #[prost(message, tag = "17")]
        SupportOfferConnected(SupportOfferConnectedResponse),
    }
}

impl LocalResponse {
    /// Wraps a [`local_response::Kind`] into a [`LocalResponse`].
    #[must_use]
    pub fn new(kind: local_response::Kind) -> Self {
        Self { kind: Some(kind) }
    }

    /// Constructs a generic success acknowledgement.
    #[must_use]
    pub fn ok(message: Option<String>) -> Self {
        Self::new(local_response::Kind::Ok(LocalOk { message }))
    }

    /// Constructs a structured [`LocalError`] response.
    #[must_use]
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(local_response::Kind::Error(LocalError::new(code, message)))
    }

    /// Unwraps the inner response kind or returns [`ProtoError::MissingField`].
    pub fn kind(&self) -> Result<&local_response::Kind, ProtoError> {
        self.kind
            .as_ref()
            .ok_or(ProtoError::MissingField("LocalResponse.kind"))
    }
}

/// Typed frame envelope for local IPC control messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalIpcFrame {
    /// Client-to-server IPC request.
    Request(LocalRequest),
    /// Server-to-client IPC response.
    Response(LocalResponse),
}

impl LocalIpcFrame {
    /// Encodes this frame into `dst` enforcing [`MAX_CONTROL_FRAME`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Request(msg) => encode_proto_frame(TAG_REQUEST, msg, MAX_CONTROL_FRAME, dst),
            Self::Response(msg) => encode_proto_frame(TAG_RESPONSE, msg, MAX_CONTROL_FRAME, dst),
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Attempts to decode the next [`LocalIpcFrame`] from `src`.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        match decode_frame(src, MAX_CONTROL_FRAME)? {
            Some(raw) => Self::from_raw(raw).map(Some),
            None => Ok(None),
        }
    }

    /// Converts a decoded [`RawFrame`] into a typed [`LocalIpcFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_REQUEST => decode_proto_payload(raw.payload).map(Self::Request),
            TAG_RESPONSE => decode_proto_payload(raw.payload).map(Self::Response),
            tag => Err(ProtoError::UnknownLocalIpcTag(tag)),
        }
    }
}
