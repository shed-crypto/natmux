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
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Pty,
                tag,
            }),
        }
    }
}
