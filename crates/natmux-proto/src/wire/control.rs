//! Control stream Protobuf messages and typed frame envelope.

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_CONTROL_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame};
use crate::types::{Capability, ErrorCode, StreamType};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_HELLO: u8 = 0x01;
const TAG_WELCOME: u8 = 0x02;
const TAG_CONN_ERROR: u8 = 0x03;
const TAG_OPEN_ACCEPTED: u8 = 0x04;
const TAG_OPEN_REJECTED: u8 = 0x05;

/// Ed25519 account signature proof sent in [`Hello`] to authenticate a peer under a shared personal account.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountProof {
    /// 32-byte Ed25519 public key of the personal account (`account.key`).
    #[prost(bytes = "vec", tag = "1")]
    pub account_pubkey: Vec<u8>,
    /// 64-byte Ed25519 signature over `natmux-acc-proof-v1 || client_endpoint_id || host_endpoint_id`.
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// Signed peer directory record exchanged between devices sharing a personal account.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AccountPeerRecord {
    /// Friendly alias assigned to the host.
    #[prost(string, tag = "1")]
    pub name: String,
    /// Target host `EndpointId` string.
    #[prost(string, tag = "2")]
    pub endpoint_id: String,
    /// Optional relay URL hint for the host.
    #[prost(string, optional, tag = "3")]
    pub relay_url: Option<String>,
    /// Known direct UDP socket addresses (`IP:port`).
    #[prost(string, repeated, tag = "4")]
    pub direct_addrs: Vec<String>,
    /// Unix epoch timestamp in seconds when this record was signed.
    #[prost(uint64, tag = "5")]
    pub updated_at_unix_secs: u64,
    /// 64-byte Ed25519 signature created by the account key over the canonical record fields.
    #[prost(bytes = "vec", tag = "6")]
    pub signature: Vec<u8>,
}

/// Client-initiated session handshake sent as the first message on the Control stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Hello {
    /// Minor protocol version supported by the client.
    #[prost(uint32, tag = "1")]
    pub proto_minor: u32,
    /// Human-readable client device name.
    #[prost(string, tag = "2")]
    pub client_name: String,
    /// Optional feature flags advertised by the client.
    #[prost(string, repeated, tag = "3")]
    pub features: Vec<String>,
    /// One-time 128-bit pairing secret when authenticating a new device.
    #[prost(bytes = "vec", optional, tag = "4")]
    pub pair_secret: Option<Vec<u8>>,
    /// Optional persistent host password when authenticating via `EndpointId` + password (v0.2).
    #[prost(string, optional, tag = "5")]
    pub password: Option<String>,
    /// Optional personal account signature proof (v0.2).
    #[prost(message, optional, tag = "6")]
    pub account_proof: Option<AccountProof>,
    /// Signed peer records offered by the client for bidirectional account sync (v0.2).
    #[prost(message, repeated, tag = "7")]
    pub account_peers: Vec<AccountPeerRecord>,
}

/// Shell profile advertised by the host in [`Welcome`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ShellProfile {
    /// Profile key passed in [`crate::wire::PtyOpen::shell`].
    #[prost(string, tag = "1")]
    pub name: String,
    /// Human-readable label or executable description.
    #[prost(string, tag = "2")]
    pub display_name: String,
    /// Whether this profile is the host default for interactive PTY sessions.
    #[prost(bool, tag = "3")]
    pub is_default: bool,
    /// Whether this profile is the host default for `exec` requests.
    #[prost(bool, tag = "4")]
    pub is_default_exec: bool,
    /// Whether the profile switches the console codepage to UTF-8 on startup.
    #[prost(bool, tag = "5")]
    pub utf8_codepage: bool,
}

/// Host response accepting a client connection after validating `Hello`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Welcome {
    /// Configured host display name.
    #[prost(string, tag = "1")]
    pub host_name: String,
    /// Canonical capability strings granted to this client (`"pty"`, `"exec"`, ...).
    #[prost(string, repeated, tag = "2")]
    pub caps: Vec<String>,
    /// Available shell profiles configured or detected on the host.
    #[prost(message, repeated, tag = "3")]
    pub shells: Vec<ShellProfile>,
    /// Optional feature flags enabled on the host.
    #[prost(string, repeated, tag = "4")]
    pub features: Vec<String>,
    /// Host OEM codepage for fallback decoding of non-UTF-8 `exec` output (0 on Unix).
    #[prost(uint32, tag = "5")]
    pub oem_codepage: u32,
    /// Minor protocol version negotiated by the host.
    #[prost(uint32, tag = "6")]
    pub proto_minor: u32,
    /// Signed peer records shared by the host when both devices share a personal account (v0.2).
    #[prost(message, repeated, tag = "7")]
    pub account_peers: Vec<AccountPeerRecord>,
}

impl Welcome {
    /// Parses known capabilities from [`Self::caps`], ignoring unrecognized future entries.
    #[must_use]
    pub fn known_capabilities(&self) -> Vec<Capability> {
        self.caps.iter().filter_map(|c| c.parse().ok()).collect()
    }
}

/// Connection-level error sent on the Control stream before closing the QUIC connection.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ConnError {
    /// Numeric [`ErrorCode`] discriminant.
    #[prost(uint32, tag = "1")]
    pub code: u32,
    /// Human-readable error explanation.
    #[prost(string, tag = "2")]
    pub message: String,
}

impl ConnError {
    /// Constructs a [`ConnError`] from a typed [`ErrorCode`].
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

/// Host acknowledgement accepting a newly opened bidirectional stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct OpenAccepted {
    /// Host-assigned stream or session identifier.
    #[prost(uint64, tag = "1")]
    pub stream_id: u64,
    /// Optional human-readable or metadata detail.
    #[prost(string, tag = "2")]
    pub detail: String,
}

/// Host rejection sent before closing a newly opened bidirectional stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct OpenRejected {
    /// Numeric [`ErrorCode`] discriminant.
    #[prost(uint32, tag = "1")]
    pub code: u32,
    /// Human-readable rejection reason.
    #[prost(string, tag = "2")]
    pub message: String,
}

impl OpenRejected {
    /// Constructs an [`OpenRejected`] from a typed [`ErrorCode`].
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

/// Typed frame envelope for the `Control` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlFrame {
    /// Client handshake request.
    Hello(Hello),
    /// Host handshake acceptance.
    Welcome(Welcome),
    /// Fatal connection error.
    ConnError(ConnError),
    /// Stream open acknowledgement.
    OpenAccepted(OpenAccepted),
    /// Stream open rejection.
    OpenRejected(OpenRejected),
}

impl ControlFrame {
    /// Encodes this frame into `dst` enforcing [`MAX_CONTROL_FRAME`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Hello(msg) => encode_proto_frame(TAG_HELLO, msg, MAX_CONTROL_FRAME, dst),
            Self::Welcome(msg) => encode_proto_frame(TAG_WELCOME, msg, MAX_CONTROL_FRAME, dst),
            Self::ConnError(msg) => encode_proto_frame(TAG_CONN_ERROR, msg, MAX_CONTROL_FRAME, dst),
            Self::OpenAccepted(msg) => {
                encode_proto_frame(TAG_OPEN_ACCEPTED, msg, MAX_CONTROL_FRAME, dst)
            }
            Self::OpenRejected(msg) => {
                encode_proto_frame(TAG_OPEN_REJECTED, msg, MAX_CONTROL_FRAME, dst)
            }
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Attempts to decode the next [`ControlFrame`] from `src`.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        match decode_frame(src, MAX_CONTROL_FRAME)? {
            Some(raw) => Self::from_raw(raw).map(Some),
            None => Ok(None),
        }
    }

    /// Converts a decoded [`RawFrame`] into a typed [`ControlFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_HELLO => decode_proto_payload(raw.payload).map(Self::Hello),
            TAG_WELCOME => decode_proto_payload(raw.payload).map(Self::Welcome),
            TAG_CONN_ERROR => decode_proto_payload(raw.payload).map(Self::ConnError),
            TAG_OPEN_ACCEPTED => decode_proto_payload(raw.payload).map(Self::OpenAccepted),
            TAG_OPEN_REJECTED => decode_proto_payload(raw.payload).map(Self::OpenRejected),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Control,
                tag,
            }),
        }
    }
}
