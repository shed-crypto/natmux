//! PTY stream Protobuf messages and typed frame envelope.

use std::collections::BTreeMap;

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_PTY_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_DATA: u8 = 0x04;
const TAG_RESIZE: u8 = 0x05;
const TAG_CLOSE: u8 = 0x06;
const TAG_EXIT: u8 = 0x07;
const TAG_DETACH: u8 = 0x08;
const TAG_SNAPSHOT: u8 = 0x09;
const TAG_LIST_SESSIONS: u8 = 0x0A;
const TAG_SESSIONS_LIST: u8 = 0x0B;

/// Request to open an interactive PTY session using a named host shell profile.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtyOpen {
    /// Named shell profile from [`crate::wire::Welcome::shells`] (empty uses host default).
    #[prost(string, tag = "1")]
    pub shell: String,
    /// Initial terminal width in character columns.
    #[prost(uint32, tag = "2")]
    pub cols: u32,
    /// Initial terminal height in character rows.
    #[prost(uint32, tag = "3")]
    pub rows: u32,
    /// Optional working directory on the host.
    #[prost(string, optional, tag = "4")]
    pub cwd: Option<String>,
    /// Additional environment variables merged into the spawned shell process.
    #[prost(btree_map = "string, string", tag = "5")]
    pub env: BTreeMap<String, String>,
    /// Existing session identifier to attach to instead of spawning a new shell (v0.2).
    #[prost(string, optional, tag = "6")]
    pub attach_session_id: Option<String>,
    /// Whether the attaching subscriber is read-only (v0.2).
    #[prost(bool, tag = "7")]
    pub read_only: bool,
    /// When `true`, the host also opens a visible local terminal window attached to the session (v0.5).
    #[prost(bool, tag = "8")]
    pub visible_on_host: bool,
}

/// Terminal screen state snapshot sent by the host upon attaching to an existing session.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtySnapshot {
    /// Active terminal width in character columns.
    #[prost(uint32, tag = "1")]
    pub cols: u32,
    /// Active terminal height in character rows.
    #[prost(uint32, tag = "2")]
    pub rows: u32,
    /// ANSI escape sequence stream reconstructing the visible screen and cursor position.
    #[prost(bytes = "vec", tag = "3")]
    pub screen_ansi: Vec<u8>,
}

/// Metadata describing an active or detached PTY session on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtySessionInfo {
    /// Unique host-assigned session identifier.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Shell profile name (`pwsh`, `cmd`, `bash`, etc.).
    #[prost(string, tag = "2")]
    pub profile: String,
    /// Current terminal width in columns.
    #[prost(uint32, tag = "3")]
    pub cols: u32,
    /// Current terminal height in rows.
    #[prost(uint32, tag = "4")]
    pub rows: u32,
    /// Number of currently attached clients (remote + local host observers).
    #[prost(uint32, tag = "5")]
    pub attached_clients: u32,
    /// Unix epoch timestamp in milliseconds when the last client detached, if currently detached.
    #[prost(uint64, optional, tag = "6")]
    pub detached_since_unix_ms: Option<u64>,
}

/// Host response listing active and detached PTY sessions.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtySessionsList {
    /// Sessions owned by or visible to the requesting peer.
    #[prost(message, repeated, tag = "1")]
    pub sessions: Vec<PtySessionInfo>,
}

/// Notification that the client terminal viewport was resized.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtyResize {
    /// New terminal width in character columns.
    #[prost(uint32, tag = "1")]
    pub cols: u32,
    /// New terminal height in character rows.
    #[prost(uint32, tag = "2")]
    pub rows: u32,
}

/// Notification sent by the host when the PTY child process exits.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PtyExit {
    /// Exit status code reported by the shell process.
    #[prost(int32, tag = "1")]
    pub code: i32,
}

/// Typed frame envelope for `Pty` streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyFrame {
    /// Initial stream open request (client -> host).
    Open(PtyOpen),
    /// Stream open acceptance (host -> client).
    Accepted(OpenAccepted),
    /// Stream open rejection (host -> client).
    Rejected(OpenRejected),
    /// Raw terminal input or output bytes (bidirectional).
    Data(Bytes),
    /// Terminal dimension change (client -> host).
    Resize(PtyResize),
    /// Graceful terminal close request with empty payload (client -> host).
    Close,
    /// Shell termination status (host -> client).
    Exit(PtyExit),
    /// Client detaches from the PTY session while keeping the remote shell alive during `detach_grace` (v0.2).
    Detach,
    /// Initial screen state snapshot sent by host immediately after accepting an attach request (v0.2).
    Snapshot(PtySnapshot),
    /// One-shot query requesting active and detached PTY sessions on the host (v0.2).
    ListSessions,
    /// One-shot response containing active and detached PTY sessions (v0.2).
    SessionsList(PtySessionsList),
}

impl PtyFrame {
    /// Encodes this frame into `dst` enforcing [`MAX_PTY_FRAME`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Open(msg) => encode_proto_frame(TAG_OPEN, msg, MAX_PTY_FRAME, dst),
            Self::Accepted(msg) => encode_proto_frame(TAG_ACCEPTED, msg, MAX_PTY_FRAME, dst),
            Self::Rejected(msg) => encode_proto_frame(TAG_REJECTED, msg, MAX_PTY_FRAME, dst),
            Self::Data(data) => encode_frame(TAG_DATA, data, MAX_PTY_FRAME, dst),
            Self::Resize(msg) => encode_proto_frame(TAG_RESIZE, msg, MAX_PTY_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_PTY_FRAME, dst),
            Self::Exit(msg) => encode_proto_frame(TAG_EXIT, msg, MAX_PTY_FRAME, dst),
            Self::Detach => encode_frame(TAG_DETACH, &[], MAX_PTY_FRAME, dst),
            Self::Snapshot(msg) => encode_proto_frame(TAG_SNAPSHOT, msg, MAX_PTY_FRAME, dst),
            Self::ListSessions => encode_frame(TAG_LIST_SESSIONS, &[], MAX_PTY_FRAME, dst),
            Self::SessionsList(msg) => {
                encode_proto_frame(TAG_SESSIONS_LIST, msg, MAX_PTY_FRAME, dst)
            }
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Attempts to decode the next [`PtyFrame`] from `src`.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        match decode_frame(src, MAX_PTY_FRAME)? {
            Some(raw) => Self::from_raw(raw).map(Some),
            None => Ok(None),
        }
    }

    /// Converts a decoded [`RawFrame`] into a typed [`PtyFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_OPEN => decode_proto_payload(raw.payload).map(Self::Open),
            TAG_ACCEPTED => decode_proto_payload(raw.payload).map(Self::Accepted),
            TAG_REJECTED => decode_proto_payload(raw.payload).map(Self::Rejected),
            TAG_DATA => Ok(Self::Data(raw.payload)),
            TAG_RESIZE => decode_proto_payload(raw.payload).map(Self::Resize),
            TAG_CLOSE => Ok(Self::Close),
            TAG_EXIT => decode_proto_payload(raw.payload).map(Self::Exit),
            TAG_DETACH => Ok(Self::Detach),
            TAG_SNAPSHOT => decode_proto_payload(raw.payload).map(Self::Snapshot),
            TAG_LIST_SESSIONS => Ok(Self::ListSessions),
            TAG_SESSIONS_LIST => decode_proto_payload(raw.payload).map(Self::SessionsList),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Pty,
                tag,
            }),
        }
    }
}
