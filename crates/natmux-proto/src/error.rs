//! Error types returned by framing, conversion, and Protobuf codec operations.

use crate::types::StreamType;

/// Errors produced when validating, encoding, or decoding `natmux-proto` types and frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// Frame payload size exceeds the stream-specific upper bound.
    #[error("frame payload length {len} exceeds maximum allowed {max}")]
    LimitExceeded {
        /// Actual or declared payload length in bytes.
        len: usize,
        /// Maximum allowed payload length in bytes for this stream/frame context.
        max: usize,
    },

    /// Buffer does not yet contain a complete frame header and payload.
    #[error("incomplete frame: need at least {needed} more byte(s)")]
    Incomplete {
        /// Minimum number of additional bytes required to complete the header or payload.
        needed: usize,
    },

    /// Unrecognized stream type identifier byte on a newly opened stream.
    #[error("unknown stream type byte: 0x{0:02x}")]
    UnknownStreamType(u8),

    /// Unrecognized frame tag byte within a known stream type.
    #[error("unknown frame tag 0x{tag:02x} for stream {stream}")]
    UnknownFrameTag {
        /// Stream type where the unexpected tag appeared.
        stream: StreamType,
        /// Unrecognized tag byte.
        tag: u8,
    },

    /// Unrecognized frame tag byte in the local IPC protocol.
    #[error("unknown local IPC frame tag: 0x{0:02x}")]
    UnknownLocalIpcTag(u8),

    /// Numeric error code does not correspond to any known [`crate::ErrorCode`].
    #[error("unknown error code: {0}")]
    UnknownErrorCode(u32),

    /// String capability name does not correspond to any known [`crate::Capability`].
    #[error("unknown capability: {0}")]
    UnknownCapability(String),

    /// String role name does not correspond to any known [`crate::Role`].
    #[error("unknown role: {0}")]
    UnknownRole(String),

    /// Numeric shell variant does not correspond to any known [`crate::wire::ExecShell`].
    #[error("unknown exec shell variant: {0}")]
    UnknownExecShell(i32),

    /// Protobuf message omitted a mandatory field or oneof variant.
    #[error("missing required field `{0}` in protobuf message")]
    MissingField(&'static str),

    /// Underlying Protobuf wire decoding failure.
    #[error("protobuf decode error: {0}")]
    ProtobufDecode(String),

    /// Underlying Protobuf wire encoding failure.
    #[error("protobuf encode error: {0}")]
    ProtobufEncode(String),
}

impl From<prost::DecodeError> for ProtoError {
    fn from(err: prost::DecodeError) -> Self {
        Self::ProtobufDecode(err.to_string())
    }
}

impl From<prost::EncodeError> for ProtoError {
    fn from(err: prost::EncodeError) -> Self {
        Self::ProtobufEncode(err.to_string())
    }
}
