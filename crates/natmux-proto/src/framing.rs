//! Pure, I/O-free frame codec for the `[tag: u8][len: u32 LE][payload]` wire format.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::constants::FRAME_HEADER_LEN;
use crate::error::ProtoError;
use crate::types::StreamType;

/// Owned decoded frame extracted from a `BytesMut` stream buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    /// Stream-specific frame discriminant byte.
    pub tag: u8,
    /// Raw frame payload bytes (Protobuf or raw data depending on `tag`).
    pub payload: Bytes,
}

/// Zero-copy borrowed decoded frame over an immutable byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawFrameSlice<'a> {
    /// Stream-specific frame discriminant byte.
    pub tag: u8,
    /// Borrowed payload slice inside the input buffer.
    pub payload: &'a [u8],
}

/// Stateful frame decoder enforcing a fixed per-stream maximum payload size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDecoder {
    max_payload_len: usize,
}

impl FrameDecoder {
    /// Creates a decoder rejecting any frame larger than `max_payload_len` bytes.
    #[must_use]
    pub const fn new(max_payload_len: usize) -> Self {
        Self { max_payload_len }
    }

    /// Creates a decoder configured with the canonical size limit for `stream_type`.
    #[must_use]
    pub const fn for_stream(stream_type: StreamType) -> Self {
        Self {
            max_payload_len: stream_type.max_frame_size(),
        }
    }

    /// Returns the configured maximum payload length in bytes.
    #[must_use]
    pub const fn max_payload_len(&self) -> usize {
        self.max_payload_len
    }

    /// Attempts to decode the next complete frame from `src`.
    ///
    /// Returns `Ok(None)` without consuming bytes if `src` does not yet contain a full frame.
    /// Rejects oversized declared lengths immediately before waiting for the full payload.
    pub fn decode(&self, src: &mut BytesMut) -> Result<Option<RawFrame>, ProtoError> {
        decode_frame(src, self.max_payload_len)
    }

    /// Decodes a single frame from a contiguous slice, returning the frame and bytes consumed.
    pub fn decode_slice<'a>(
        &self,
        src: &'a [u8],
    ) -> Result<(RawFrameSlice<'a>, usize), ProtoError> {
        decode_frame_slice(src, self.max_payload_len)
    }
}

/// Encodes a `[tag: u8][len: u32 LE][payload]` frame into `dst`.
///
/// Validates `payload.len() <= max_payload_len` before mutating `dst`.
pub fn encode_frame(
    tag: u8,
    payload: &[u8],
    max_payload_len: usize,
    dst: &mut BytesMut,
) -> Result<(), ProtoError> {
    let len_u32 = validate_payload_len(payload.len(), max_payload_len)?;
    dst.reserve(FRAME_HEADER_LEN + payload.len());
    dst.put_u8(tag);
    dst.put_u32_le(len_u32);
    dst.extend_from_slice(payload);
    Ok(())
}

/// Encodes a `[tag: u8][len: u32 LE][payload]` frame into a newly allocated [`Bytes`].
pub fn encode_frame_bytes(
    tag: u8,
    payload: &[u8],
    max_payload_len: usize,
) -> Result<Bytes, ProtoError> {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    encode_frame(tag, payload, max_payload_len, &mut buf)?;
    Ok(buf.freeze())
}

/// Attempts to decode one `[tag: u8][len: u32 LE][payload]` frame from `src`.
///
/// Returns `Ok(None)` when `src` contains a partial frame. If the header's declared length
/// exceeds `max_payload_len`, `Err(ProtoError::LimitExceeded)` is returned immediately so
/// callers never buffer unbounded data.
pub fn decode_frame(
    src: &mut BytesMut,
    max_payload_len: usize,
) -> Result<Option<RawFrame>, ProtoError> {
    let (tag, payload_len, total_len) = match inspect_header(src, max_payload_len)? {
        HeaderStatus::Incomplete { .. } => return Ok(None),
        HeaderStatus::Ready {
            tag,
            payload_len,
            total_len,
        } => (tag, payload_len, total_len),
    };

    if src.len() < total_len {
        src.reserve(total_len - src.len());
        return Ok(None);
    }

    src.advance(FRAME_HEADER_LEN);
    let payload = src.split_to(payload_len).freeze();
    Ok(Some(RawFrame { tag, payload }))
}

/// Decodes one `[tag: u8][len: u32 LE][payload]` frame from an immutable slice.
///
/// Returns the borrowed frame and the total number of bytes consumed (`FRAME_HEADER_LEN + len`),
/// or [`ProtoError::Incomplete`] / [`ProtoError::LimitExceeded`].
pub fn decode_frame_slice(
    src: &[u8],
    max_payload_len: usize,
) -> Result<(RawFrameSlice<'_>, usize), ProtoError> {
    let (tag, total_len) = match inspect_header(src, max_payload_len)? {
        HeaderStatus::Incomplete { needed } => return Err(ProtoError::Incomplete { needed }),
        HeaderStatus::Ready { tag, total_len, .. } => (tag, total_len),
    };

    if src.len() < total_len {
        return Err(ProtoError::Incomplete {
            needed: total_len - src.len(),
        });
    }

    let payload = &src[FRAME_HEADER_LEN..total_len];
    Ok((RawFrameSlice { tag, payload }, total_len))
}

enum HeaderStatus {
    Incomplete {
        needed: usize,
    },
    Ready {
        tag: u8,
        payload_len: usize,
        total_len: usize,
    },
}

fn inspect_header(src: &[u8], max_payload_len: usize) -> Result<HeaderStatus, ProtoError> {
    if src.len() < FRAME_HEADER_LEN {
        return Ok(HeaderStatus::Incomplete {
            needed: FRAME_HEADER_LEN - src.len(),
        });
    }

    let tag = src[0];
    let declared_len = u32::from_le_bytes([src[1], src[2], src[3], src[4]]);
    let payload_len = usize::try_from(declared_len).map_err(|_| ProtoError::LimitExceeded {
        len: usize::MAX,
        max: max_payload_len,
    })?;

    if payload_len > max_payload_len {
        return Err(ProtoError::LimitExceeded {
            len: payload_len,
            max: max_payload_len,
        });
    }

    let total_len = FRAME_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(ProtoError::LimitExceeded {
            len: payload_len,
            max: max_payload_len,
        })?;

    Ok(HeaderStatus::Ready {
        tag,
        payload_len,
        total_len,
    })
}

pub(crate) fn validate_payload_len(len: usize, max_payload_len: usize) -> Result<u32, ProtoError> {
    if len > max_payload_len {
        return Err(ProtoError::LimitExceeded {
            len,
            max: max_payload_len,
        });
    }
    u32::try_from(len).map_err(|_| ProtoError::LimitExceeded {
        len,
        max: max_payload_len,
    })
}
