//! CLI error definitions and canonical process exit code mapping.

use natmux_client::ClientError;
use natmux_host::HostError;
use natmux_net::NetError;
use natmux_proto::{ErrorCode, ProtoError};

/// Process exit code returned by `natmux exec` and `natmux shell` on transport,
/// authentication, or protocol failures (matching OpenSSH conventions).
pub const EXIT_TRANSPORT_AUTH_ERROR: i32 = 255;

/// Standard non-zero exit code for local CLI failures.
pub const EXIT_GENERAL_ERROR: i32 = 1;

/// Errors returned by `natmux` CLI commands.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// Host runtime, IPC, or autostart failure.
    #[error(transparent)]
    Host(#[from] HostError),

    /// Client daemon, connection pool, or IPC failure.
    #[error(transparent)]
    Client(#[from] ClientError),

    /// Network, ticket, key, or configuration failure.
    #[error(transparent)]
    Net(#[from] NetError),

    /// Wire framing or Protobuf codec error.
    #[error(transparent)]
    Proto(#[from] ProtoError),

    /// Local terminal, stdio, or process I/O error.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Short operation description.
        context: &'static str,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid CLI flag or argument value.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Transport, authentication, or protocol error reported during stream execution.
    #[error("{0}")]
    TransportAuth(String),

    /// Subcommand module not yet wired into the dispatcher.
    #[error("command `{0}` is not yet wired")]
    CommandUnavailable(&'static str),
}

impl CliError {
    /// Wraps an [`std::io::Error`] with short operational context.
    #[must_use]
    pub fn io(context: &'static str, source: std::io::Error) -> Self {
        Self::Io { context, source }
    }

    /// Returns the canonical [`ErrorCode`] associated with this error, if any.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Host(err) => Some(err.error_code()),
            Self::Client(err) => Some(err.error_code()),
            Self::Net(err) => err.error_code(),
            Self::Proto(ProtoError::LimitExceeded { .. }) => Some(ErrorCode::LimitExceeded),
            Self::Proto(ProtoError::UnknownStreamType(_)) => Some(ErrorCode::Unsupported),
            Self::Proto(_) => Some(ErrorCode::InvalidArgument),
            Self::InvalidArgument(_) => Some(ErrorCode::InvalidArgument),
            Self::TransportAuth(_) => Some(ErrorCode::Internal),
            Self::CommandUnavailable(_) => Some(ErrorCode::Unsupported),
            Self::Io { .. } | Self::Json(_) => None,
        }
    }

    /// Computes the process exit code for this error given whether the command was `exec` or `shell`.
    #[must_use]
    pub fn exit_code(&self, stream_command: bool) -> i32 {
        if stream_command {
            return match self {
                Self::Client(_)
                | Self::Net(_)
                | Self::Proto(_)
                | Self::TransportAuth(_)
                | Self::Host(_) => EXIT_TRANSPORT_AUTH_ERROR,
                Self::InvalidArgument(_) | Self::Io { .. } | Self::Json(_) => {
                    EXIT_TRANSPORT_AUTH_ERROR
                }
                Self::CommandUnavailable(_) => EXIT_GENERAL_ERROR,
            };
        }
        match self {
            Self::TransportAuth(_) => EXIT_TRANSPORT_AUTH_ERROR,
            _ => EXIT_GENERAL_ERROR,
        }
    }
}
