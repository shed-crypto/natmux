//! Unidirectional `Video` stream wire messages (`host -> client`).

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_VIDEO_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_HEADER: u8 = 0x01;
const TAG_FRAME: u8 = 0x02;
const TAG_CLOSE: u8 = 0x03;

/// Initial binding frame sent by the host on a unidirectional `Video` stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VideoStreamHeader {
    /// Active screen `session_id` returned by `ScreenAccepted`.
    #[prost(string, tag = "1")]
    pub session_id: String,
}

/// Encoded H.264 Annex B video frame payload.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct VideoFrameChunk {
    /// Monotonic presentation timestamp in microseconds since session start.
    #[prost(uint64, tag = "1")]
    pub pts_us: u64,
    /// Encoded frame width in pixels.
    #[prost(uint32, tag = "2")]
    pub width: u32,
    /// Encoded frame height in pixels.
    #[prost(uint32, tag = "3")]
    pub height: u32,
    /// Whether this access unit is an IDR keyframe (carrying inline SPS/PPS).
    #[prost(bool, tag = "4")]
    pub is_keyframe: bool,
    /// Raw H.264 Annex B access unit bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub annex_b: Vec<u8>,
}

/// Typed `Video` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VideoFrame {
    /// Stream-to-session binding header.
    Header(VideoStreamHeader),
    /// Encoded video frame chunk.
    Frame(VideoFrameChunk),
    /// Clean stream close.
    Close,
}

impl VideoFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Header(m) => encode_proto_frame(TAG_HEADER, m, MAX_VIDEO_FRAME, dst),
            Self::Frame(m) => encode_proto_frame(TAG_FRAME, m, MAX_VIDEO_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_VIDEO_FRAME, dst),
        }
    }

    /// Encodes this frame into a fresh [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes a [`VideoFrame`] from a [`RawFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_HEADER => Ok(Self::Header(decode_proto_payload(raw.payload)?)),
            TAG_FRAME => Ok(Self::Frame(decode_proto_payload(raw.payload)?)),
            TAG_CLOSE => Ok(Self::Close),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Video,
                tag,
            }),
        }
    }

    /// Decodes a [`VideoFrame`] directly from an encoded byte buffer.
    pub fn decode_bytes(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(buf, MAX_VIDEO_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }
}
