//! Bidirectional `Audio` control/fallback stream and QUIC datagram wire messages (`v0.5`).

use bytes::{Bytes, BytesMut};
use prost::Message;

use crate::constants::MAX_CONTROL_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_START: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_PACKET: u8 = 0x04;
const TAG_MUTE: u8 = 0x05;
const TAG_STOP: u8 = 0x06;
const TAG_CLOSE: u8 = 0x07;

/// Datagram discriminator byte identifying an [`AudioPacket`] datagram payload.
pub const AUDIO_DATAGRAM_TAG: u8 = 0xA1;

/// Audio codec identifier negotiated for an audio session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum AudioCodec {
    /// Unspecified codec (host picks default, typically Opus).
    Unspecified = 0,
    /// Opus 48 kHz stereo (10 ms frames).
    Opus = 1,
    /// Uncompressed 16-bit little-endian interleaved PCM fallback.
    PcmI16 = 2,
}

/// Transport mode negotiated for audio packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum AudioTransport {
    /// Use QUIC datagrams when supported and fall back to stream frames.
    Auto = 0,
    /// Require unreliable QUIC datagrams.
    Datagram = 1,
    /// Force reliable unidirectional/bidirectional stream delivery.
    Stream = 2,
}

/// Client request to start host system audio capture (`AudioStart`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AudioStart {
    /// Optional screen session identifier to synchronize A/V timestamps with.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Requested sample rate in Hz (`48000` by default).
    #[prost(uint32, tag = "2")]
    pub sample_rate: u32,
    /// Requested channel count (`2` by default).
    #[prost(uint32, tag = "3")]
    pub channels: u32,
    /// Requested frame duration in milliseconds (`10` by default).
    #[prost(uint32, tag = "4")]
    pub frame_ms: u32,
    /// Preferred [`AudioCodec`] (`Opus` by default).
    #[prost(enumeration = "AudioCodec", tag = "5")]
    pub codec: i32,
    /// Preferred [`AudioTransport`] (`Auto` by default).
    #[prost(enumeration = "AudioTransport", tag = "6")]
    pub transport: i32,
}

/// Host acceptance of an audio capture session.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AudioAccepted {
    /// Assigned audio session identifier.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Active sample rate in Hz.
    #[prost(uint32, tag = "2")]
    pub sample_rate: u32,
    /// Active channel count.
    #[prost(uint32, tag = "3")]
    pub channels: u32,
    /// Active frame duration in milliseconds.
    #[prost(uint32, tag = "4")]
    pub frame_ms: u32,
    /// Active [`AudioCodec`].
    #[prost(enumeration = "AudioCodec", tag = "5")]
    pub codec: i32,
    /// Active [`AudioTransport`].
    #[prost(enumeration = "AudioTransport", tag = "6")]
    pub transport: i32,
}

/// Single encoded audio frame packet (`host -> client`), carried over datagram or stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AudioPacket {
    /// Active audio session identifier.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Monotonic packet sequence number for loss/jitter tracking.
    #[prost(uint32, tag = "2")]
    pub seq: u32,
    /// Monotonic presentation timestamp in microseconds since session start.
    #[prost(uint64, tag = "3")]
    pub pts_us: u64,
    /// [`AudioCodec`] of `payload`.
    #[prost(enumeration = "AudioCodec", tag = "4")]
    pub codec: i32,
    /// Encoded Opus packet or raw PCM-i16 frame bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub payload: Vec<u8>,
}

impl AudioPacket {
    /// Encodes this packet as a compact QUIC datagram prefixed with [`AUDIO_DATAGRAM_TAG`].
    #[must_use]
    pub fn encode_datagram(&self) -> Bytes {
        let len = self.encoded_len();
        let mut buf = BytesMut::with_capacity(1 + len);
        buf.extend_from_slice(&[AUDIO_DATAGRAM_TAG]);
        let _ = self.encode(&mut buf);
        buf.freeze()
    }

    /// Decodes a QUIC datagram payload prefixed with [`AUDIO_DATAGRAM_TAG`].
    pub fn decode_datagram(raw: &[u8]) -> Result<Self, ProtoError> {
        let Some((&tag, rest)) = raw.split_first() else {
            return Err(ProtoError::Incomplete { needed: 1 });
        };
        if tag != AUDIO_DATAGRAM_TAG {
            return Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Audio,
                tag,
            });
        }
        Self::decode(rest).map_err(ProtoError::from)
    }
}

/// Client request to pause/mute or resume host audio transmission.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AudioMute {
    /// `true` to mute/pause capture transmission, `false` to resume.
    #[prost(bool, tag = "1")]
    pub muted: bool,
}

/// Stop notification sent on the `Audio` control stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct AudioStop {
    /// Human-readable stop reason.
    #[prost(string, tag = "1")]
    pub reason: String,
}

/// Typed `Audio` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AudioFrame {
    /// Client request to start audio capture.
    Start(AudioStart),
    /// Host acceptance with negotiated audio parameters in `detail`.
    Accepted(OpenAccepted),
    /// Host rejection with structured error code.
    Rejected(OpenRejected),
    /// Audio packet (used when stream transport is active).
    Packet(AudioPacket),
    /// Mute/unmute toggle from client.
    Mute(AudioMute),
    /// Graceful stop notification.
    Stop(AudioStop),
    /// Clean stream close.
    Close,
}

impl AudioFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Start(msg) => encode_proto_frame(TAG_START, msg, MAX_CONTROL_FRAME, dst),
            Self::Accepted(msg) => encode_proto_frame(TAG_ACCEPTED, msg, MAX_CONTROL_FRAME, dst),
            Self::Rejected(msg) => encode_proto_frame(TAG_REJECTED, msg, MAX_CONTROL_FRAME, dst),
            Self::Packet(msg) => encode_proto_frame(TAG_PACKET, msg, MAX_CONTROL_FRAME, dst),
            Self::Mute(msg) => encode_proto_frame(TAG_MUTE, msg, MAX_CONTROL_FRAME, dst),
            Self::Stop(msg) => encode_proto_frame(TAG_STOP, msg, MAX_CONTROL_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_CONTROL_FRAME, dst),
        }
    }

    /// Encodes this frame into a standalone [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes one `AudioFrame` from `src`, returning `Ok(None)` if more bytes are needed.
    pub fn decode_from(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(src, MAX_CONTROL_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }

    /// Converts an already-framed [`RawFrame`] into a typed [`AudioFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_START => decode_proto_payload(raw.payload).map(Self::Start),
            TAG_ACCEPTED => decode_proto_payload(raw.payload).map(Self::Accepted),
            TAG_REJECTED => decode_proto_payload(raw.payload).map(Self::Rejected),
            TAG_PACKET => decode_proto_payload(raw.payload).map(Self::Packet),
            TAG_MUTE => decode_proto_payload(raw.payload).map(Self::Mute),
            TAG_STOP => decode_proto_payload(raw.payload).map(Self::Stop),
            TAG_CLOSE => Ok(Self::Close),
            other => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Audio,
                tag: other,
            }),
        }
    }
}
