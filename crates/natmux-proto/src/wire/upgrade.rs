//! Remote host self-upgrade stream Protobuf messages and typed frame envelope.

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_UPGRADE_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_CHUNK: u8 = 0x04;
const TAG_COMMIT: u8 = 0x05;
const TAG_STATUS: u8 = 0x06;
const TAG_CONFIRM: u8 = 0x07;
const TAG_CLOSE: u8 = 0x08;

/// Request to initiate a staged remote host binary upgrade.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeOpen {
    /// Target version string advertised by the client (e.g. `"0.4.0"`).
    #[prost(string, tag = "1")]
    pub target_version: String,
    /// Target operating system (`"windows"`, `"linux"`, `"macos"`).
    #[prost(string, tag = "2")]
    pub target_os: String,
    /// Target CPU architecture (`"x86_64"`, `"aarch64"`).
    #[prost(string, tag = "3")]
    pub target_arch: String,
    /// Total expected binary size in bytes.
    #[prost(uint64, tag = "4")]
    pub total_bytes: u64,
    /// Expected 32-byte BLAKE3 digest of the new binary.
    #[prost(bytes = "vec", tag = "5")]
    pub blake3: Vec<u8>,
    /// Network confirmation timeout in seconds before automatic rollback.
    #[prost(uint32, tag = "6")]
    pub rollback_timeout_secs: u32,
    /// Whether the detached updater must wait for [`UpgradeConfirm`] over QUIC.
    #[prost(bool, tag = "7")]
    pub require_client_confirm: bool,
}

/// Binary chunk written to the host staging file.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeChunk {
    /// Byte offset from the start of the staged binary.
    #[prost(uint64, tag = "1")]
    pub offset: u64,
    /// Raw payload bytes (up to [`crate::constants::UPGRADE_CHUNK_BYTES`]).
    #[prost(bytes = "vec", tag = "2")]
    pub data: Vec<u8>,
}

/// Lifecycle stage reported by the host during an upgrade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum UpgradeStage {
    /// Receiving staged binary chunks.
    Staging = 0,
    /// BLAKE3 digest and preflight `--version` check succeeded.
    Verified = 1,
    /// Detached updater spawned; host is about to stop and swap binaries.
    Switching = 2,
    /// Upgrade failed and rolled back to the previous binary.
    RolledBack = 3,
    /// Upgrade rejected or failed before switch.
    Error = 4,
}

/// Progress or status notification sent from host to client on the `Upgrade` stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeStatus {
    /// Current [`UpgradeStage`] discriminant.
    #[prost(enumeration = "UpgradeStage", tag = "1")]
    pub stage: i32,
    /// Total staged bytes written so far.
    #[prost(uint64, tag = "2")]
    pub received_bytes: u64,
    /// Human-readable status or error detail.
    #[prost(string, tag = "3")]
    pub detail: String,
}

/// Client confirmation sent after reconnecting to the upgraded host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct UpgradeConfirm {
    /// Expected version string confirmed by the client.
    #[prost(string, tag = "1")]
    pub expected_version: String,
    /// Expected 32-byte BLAKE3 digest of the active binary (optional).
    #[prost(bytes = "vec", tag = "2")]
    pub blake3: Vec<u8>,
}

/// Typed `Upgrade` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum UpgradeFrame {
    /// Client opens a staged upgrade session.
    Open(UpgradeOpen),
    /// Host accepts the upgrade session.
    Accepted(OpenAccepted),
    /// Host rejects the upgrade session.
    Rejected(OpenRejected),
    /// Client streams a binary chunk.
    Chunk(UpgradeChunk),
    /// Client signals all chunks have been sent and requests verification + switch.
    Commit,
    /// Host reports staging/preflight/switching progress or error.
    Status(UpgradeStatus),
    /// Client confirms the upgraded host is reachable over QUIC after restart.
    Confirm(UpgradeConfirm),
    /// Clean stream close.
    Close,
}

impl UpgradeFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Open(m) => encode_proto_frame(TAG_OPEN, m, MAX_UPGRADE_FRAME, dst),
            Self::Accepted(m) => encode_proto_frame(TAG_ACCEPTED, m, MAX_UPGRADE_FRAME, dst),
            Self::Rejected(m) => encode_proto_frame(TAG_REJECTED, m, MAX_UPGRADE_FRAME, dst),
            Self::Chunk(m) => encode_proto_frame(TAG_CHUNK, m, MAX_UPGRADE_FRAME, dst),
            Self::Commit => encode_frame(TAG_COMMIT, &[], MAX_UPGRADE_FRAME, dst),
            Self::Status(m) => encode_proto_frame(TAG_STATUS, m, MAX_UPGRADE_FRAME, dst),
            Self::Confirm(m) => encode_proto_frame(TAG_CONFIRM, m, MAX_UPGRADE_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_UPGRADE_FRAME, dst),
        }
    }

    /// Encodes this frame into a fresh [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes an [`UpgradeFrame`] from a [`RawFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_OPEN => Ok(Self::Open(decode_proto_payload(raw.payload)?)),
            TAG_ACCEPTED => Ok(Self::Accepted(decode_proto_payload(raw.payload)?)),
            TAG_REJECTED => Ok(Self::Rejected(decode_proto_payload(raw.payload)?)),
            TAG_CHUNK => Ok(Self::Chunk(decode_proto_payload(raw.payload)?)),
            TAG_COMMIT => Ok(Self::Commit),
            TAG_STATUS => Ok(Self::Status(decode_proto_payload(raw.payload)?)),
            TAG_CONFIRM => Ok(Self::Confirm(decode_proto_payload(raw.payload)?)),
            TAG_CLOSE => Ok(Self::Close),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Upgrade,
                tag,
            }),
        }
    }

    /// Decodes an [`UpgradeFrame`] directly from an encoded byte buffer.
    pub fn decode_bytes(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(buf, MAX_UPGRADE_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }
}
