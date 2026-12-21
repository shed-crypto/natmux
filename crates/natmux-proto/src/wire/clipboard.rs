//! Bidirectional `Clipboard` stream wire messages (`client <-> host`).

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_CLIPBOARD_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_TEXT: u8 = 0x01;
const TAG_CLOSE: u8 = 0x02;
const TAG_IMAGE: u8 = 0x03;

/// UTF-8 clipboard text update (up to 1 MiB) with content hash for loop prevention.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ClipboardText {
    /// Monotonic sequence number per sender.
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    /// BLAKE3 hash of `utf8_text` bytes (32 bytes) used to suppress echo loops.
    #[prost(bytes = "vec", tag = "2")]
    pub content_hash: Vec<u8>,
    /// UTF-8 clipboard text payload (must not exceed 1 MiB).
    #[prost(string, tag = "3")]
    pub utf8_text: String,
}

/// PNG clipboard image update (up to 8 MiB) with content hash for loop prevention.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ClipboardImage {
    /// Monotonic sequence number per sender.
    #[prost(uint64, tag = "1")]
    pub seq: u64,
    /// BLAKE3 hash of `png_bytes` (32 bytes) used to suppress echo loops.
    #[prost(bytes = "vec", tag = "2")]
    pub content_hash: Vec<u8>,
    /// Image width in pixels.
    #[prost(uint32, tag = "3")]
    pub width: u32,
    /// Image height in pixels.
    #[prost(uint32, tag = "4")]
    pub height: u32,
    /// Encoded PNG image bytes (must not exceed 8 MiB).
    #[prost(bytes = "vec", tag = "5")]
    pub png_bytes: Vec<u8>,
}

/// Typed `Clipboard` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ClipboardFrame {
    /// Text clipboard synchronization payload.
    Text(ClipboardText),
    /// PNG image clipboard synchronization payload (`v0.6`).
    Image(ClipboardImage),
    /// Clean stream close.
    Close,
}

impl ClipboardFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Text(m) => encode_proto_frame(TAG_TEXT, m, MAX_CLIPBOARD_FRAME, dst),
            Self::Image(m) => encode_proto_frame(TAG_IMAGE, m, MAX_CLIPBOARD_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_CLIPBOARD_FRAME, dst),
        }
    }

    /// Encodes this frame into a fresh [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes a [`ClipboardFrame`] from a [`RawFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_TEXT => Ok(Self::Text(decode_proto_payload(raw.payload)?)),
            TAG_IMAGE => Ok(Self::Image(decode_proto_payload(raw.payload)?)),
            TAG_CLOSE => Ok(Self::Close),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Clipboard,
                tag,
            }),
        }
    }

    /// Decodes a [`ClipboardFrame`] directly from an encoded byte buffer.
    pub fn decode_bytes(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(buf, MAX_CLIPBOARD_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }
}
