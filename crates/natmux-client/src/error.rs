//! Error types for `natmux-client` daemon, connection pool, and local IPC operations.

use std::time::Duration;

use natmux_net::NetError;
use natmux_proto::{ErrorCode, ProtoError, StreamType};

/// Errors produced by `natmux-client` daemon and IPC client operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Underlying network, configuration, or handshake error from `natmux-net`.
    #[error(transparent)]
    Net(#[from] NetError),

    /// Wire protocol framing or Protobuf codec error from `natmux-proto`.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// Local IPC or process spawn I/O failure.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Short description of the failing operation.
        context: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Remote host or local daemon rejected an operation with a structured protocol error.
    #[error("rejected ({code}): {message}")]
    RemoteRejected {
        /// Canonical protocol error code.
        code: ErrorCode,
        /// Human-readable error detail.
        message: String,
    },

    /// Local IPC peer returned an unexpected response variant or invalid frame.
    #[error("unexpected IPC response: {0}")]
    UnexpectedIpcResponse(String),

    /// Requested stream type cannot be opened via `OpenStream`.
    #[error("unsupported stream type for bidirectional IPC proxy: {0}")]
    UnsupportedStreamType(StreamType),

    /// Caller supplied invalid parameters to a local IPC request.
    #[error("{0}")]
    InvalidArgument(String),

    /// Target host peer was not found in `peers.toml`.
    #[error("peer `{0}` not found")]
    PeerNotFound(String),

    /// Local client daemon is unreachable or failed to start within timeout.
    #[error("client daemon unavailable: {0}")]
    DaemonUnavailable(String),

    /// Operation timed out after `0`.
    #[error("operation timed out after {0:?}")]
    Timeout(Duration),
}

impl ClientError {
    /// Wraps an [`std::io::Error`] with operational context.
    #[must_use]
    pub fn io(context: &'static str, source: std::io::Error) -> Self {
        Self::Io { context, source }
    }

    /// Returns the error detail string without duplicating the `rejected (<code>): ` prefix
    /// when re-emitting a [`Self::RemoteRejected`] error over local IPC.
    #[must_use]
    pub fn wire_message(&self) -> String {
        match self {
            Self::RemoteRejected { message, .. } => message.clone(),
            other => other.to_string(),
        }
    }

    /// Maps this error to a canonical [`ErrorCode`] for local IPC responses.
    #[must_use]
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Net(net) => match net.error_code() {
                Some(code) => code,
                None => match net {
                    NetError::PeerAlreadyExists(_)
                    | NetError::InvalidTicket(_)
                    | NetError::InvalidConfig { .. } => ErrorCode::InvalidArgument,
                    _ => ErrorCode::Internal,
                },
            },
            Self::Proto(ProtoError::LimitExceeded { .. }) => ErrorCode::LimitExceeded,
            Self::Proto(ProtoError::UnknownStreamType(_)) => ErrorCode::Unsupported,
            Self::Proto(_) => ErrorCode::InvalidArgument,
            Self::RemoteRejected { code, .. } => *code,
            Self::UnsupportedStreamType(_) => ErrorCode::Unsupported,
            Self::InvalidArgument(_) => ErrorCode::InvalidArgument,
            Self::PeerNotFound(_) => ErrorCode::NotFound,
            Self::UnexpectedIpcResponse(_)
            | Self::Io { .. }
            | Self::DaemonUnavailable(_)
            | Self::Timeout(_) => ErrorCode::Internal,
        }
    }

    /// Returns `true` if this error indicates an already-established QUIC connection was lost
    /// before an application response arrived (eligible for transparent lazy reconnect).
    #[must_use]
    pub fn is_connection_lost(&self) -> bool {
        match self {
            Self::Net(net) => matches!(
                net,
                NetError::Connection(_)
                    | NetError::StreamWrite(_)
                    | NetError::StreamRead(_)
                    | NetError::StreamClosed(_)
                    | NetError::UnexpectedEof
            ),
            _ => false,
        }
    }
}
