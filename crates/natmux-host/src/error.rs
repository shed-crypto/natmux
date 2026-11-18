//! Error types returned by `natmux-host` runtime, subsystems, IPC, and autostart operations.

use natmux_net::NetError;
use natmux_proto::{ErrorCode, ProtoError};

/// Errors produced by `natmux-host` operations.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    /// Underlying network, configuration, or handshake error.
    #[error(transparent)]
    Net(#[from] NetError),

    /// Wire protocol framing or Protobuf codec error.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// Filesystem, process, or IPC I/O error.
    #[error("I/O error during {context}: {source}")]
    Io {
        /// Short description of the failing operation.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Host local IPC endpoint is not reachable because the host process is stopped.
    #[error(
        "host is not running (IPC endpoint `{endpoint}` unavailable); start it with `natmux host start`"
    )]
    HostNotRunning {
        /// Expected pipe name or Unix socket path.
        endpoint: String,
    },

    /// Local IPC request failed or returned a structured error.
    #[error("host IPC error ({code}): {message}")]
    IpcRejected {
        /// Canonical protocol error code.
        code: ErrorCode,
        /// Human-readable error message from the host.
        message: String,
    },

    /// PTY allocation, spawn, or resize failure.
    #[error("PTY error: {0}")]
    Pty(String),

    /// Non-interactive command execution failure.
    #[error("exec error: {0}")]
    Exec(String),

    /// Background process launch or autostart registration failure.
    #[error("autostart error: {0}")]
    Autostart(String),

    /// Transport connection or stream error reported by the underlying QUIC stack.
    #[error("transport error: {0}")]
    Transport(String),
}

impl HostError {
    /// Wraps an `io::Error` with operation context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Maps this error to a canonical [`ErrorCode`] for wire or IPC error replies.
    #[must_use]
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Net(err) => err.error_code().unwrap_or(ErrorCode::Internal),
            Self::Proto(ProtoError::LimitExceeded { .. }) => ErrorCode::LimitExceeded,
            Self::Proto(ProtoError::UnknownStreamType(_)) => ErrorCode::Unsupported,
            Self::Proto(_) => ErrorCode::InvalidArgument,
            Self::IpcRejected { code, .. } => *code,
            Self::HostNotRunning { .. } => ErrorCode::NotFound,
            Self::Io { source, .. } => match source.kind() {
                std::io::ErrorKind::NotFound => ErrorCode::NotFound,
                std::io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
                std::io::ErrorKind::InvalidInput => ErrorCode::InvalidArgument,
                _ => ErrorCode::Internal,
            },
            Self::Pty(_) | Self::Exec(_) | Self::Autostart(_) | Self::Transport(_) => {
                ErrorCode::Internal
            }
        }
    }
}
