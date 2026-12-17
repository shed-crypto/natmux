//! Error types returned by `natmux-net` configuration, identity, pairing, and transport operations.

use std::path::PathBuf;
use std::time::Duration;

use natmux_proto::{ErrorCode, ProtoError};

/// Errors produced by `natmux-net` operations.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// Failed to resolve a user configuration directory from environment variables.
    #[error("unable to determine natmux configuration directory from environment")]
    ConfigDirUnavailable,

    /// Invalid environment variable or configuration value.
    #[error("invalid configuration for `{key}`: {reason}")]
    InvalidConfig {
        /// Configuration key or environment variable name.
        key: String,
        /// Human-readable reason explaining why the value was rejected.
        reason: String,
    },

    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path associated with the failing I/O operation.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// TOML deserialization failure.
    #[error("failed to parse TOML in {path}: {source}")]
    TomlDecode {
        /// Path of the TOML file being parsed.
        path: PathBuf,
        /// Underlying parser error.
        #[source]
        source: toml::de::Error,
    },

    /// TOML serialization failure.
    #[error("failed to serialize TOML: {0}")]
    TomlEncode(#[from] toml::ser::Error),

    /// Secret key decoding, permission, or platform protection error.
    #[error("key storage error at {path}: {reason}")]
    KeyStorage {
        /// Path to the key file.
        path: PathBuf,
        /// Description of the key error.
        reason: String,
    },

    /// Pairing ticket parsing, validation, or QR encoding failure.
    #[error("invalid pairing ticket: {0}")]
    InvalidTicket(String),

    /// QR code rendering failure.
    #[error("failed to render pairing QR code: {0}")]
    QrRender(String),

    /// Pairing secret verification failure.
    #[error(transparent)]
    Pairing(#[from] PairingError),

    /// Host password authentication or lockout failure.
    #[error(transparent)]
    Password(#[from] PasswordError),

    /// Target peer or alias was not found in the local store or ACL.
    #[error("peer `{0}` not found")]
    PeerNotFound(String),

    /// Target peer alias already exists when renaming or inserting.
    #[error("peer `{0}` already exists")]
    PeerAlreadyExists(String),

    /// Wire protocol framing or Protobuf codec error.
    #[error(transparent)]
    Protocol(#[from] ProtoError),

    /// QUIC idle timeout exceeded `noq` VarInt bounds.
    #[error("idle timeout exceeds QUIC VarInt bounds: {0}")]
    IdleTimeoutBounds(#[from] iroh::endpoint::VarIntBoundsExceeded),

    /// Invalid socket bind address.
    #[error("invalid bind address: {0}")]
    InvalidBindAddr(#[from] iroh::endpoint::InvalidSocketAddr),

    /// Endpoint bind failed.
    #[error("failed to bind QUIC endpoint: {0}")]
    Bind(#[from] iroh::endpoint::BindError),

    /// Address lookup setup failed.
    #[error("failed to configure address lookup: {0}")]
    AddressLookup(#[from] iroh::address_lookup::AddressLookupBuilderError),

    /// Outgoing QUIC connection attempt failed.
    #[error("failed to connect to peer: {0}")]
    Connect(#[from] iroh::endpoint::ConnectError),

    /// Incoming QUIC handshake failed.
    #[error("incoming connection handshake failed: {0}")]
    Connecting(#[from] iroh::endpoint::ConnectingError),

    /// Active QUIC connection failed or closed.
    #[error("connection error: {0}")]
    Connection(#[from] iroh::endpoint::ConnectionError),

    /// Stream write failed.
    #[error("stream write failed: {0}")]
    StreamWrite(#[from] iroh::endpoint::WriteError),

    /// Stream read failed.
    #[error("stream read failed: {0}")]
    StreamRead(#[from] iroh::endpoint::ReadError),

    /// Stream closed before expected bytes were read or written.
    #[error("stream closed unexpectedly: {0}")]
    StreamClosed(#[from] iroh::endpoint::ClosedStream),

    /// Unreliable QUIC datagram send failed.
    #[error("datagram send failed: {0}")]
    DatagramSend(#[from] iroh::endpoint::SendDatagramError),

    /// Stream ended cleanly before a complete frame or handshake message arrived.
    #[error("unexpected end of stream")]
    UnexpectedEof,

    /// Handshake or network operation timed out.
    #[error("operation timed out after {0:?}")]
    Timeout(Duration),

    /// Host rejected the connection because too many unauthenticated connections are pending.
    #[error("too many concurrent unauthenticated connections")]
    UnauthLimitReached,

    /// Remote host rejected the connection or stream with a structured protocol error.
    #[error("remote rejected ({code}): {message}")]
    RemoteRejected {
        /// Canonical `natmux-proto` error code.
        code: ErrorCode,
        /// Human-readable rejection reason from the remote peer.
        message: String,
    },

    /// Remote peer sent an unexpected frame during the Control handshake.
    #[error("unexpected protocol frame during handshake: {0}")]
    UnexpectedHandshakeFrame(String),
}

impl NetError {
    /// Returns the mapped `natmux-proto` [`ErrorCode`] when this error represents a protocol rejection.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::RemoteRejected { code, .. } => Some(*code),
            Self::Pairing(_) => Some(ErrorCode::Unauthorized),
            Self::Password(PasswordError::LockedOut { .. }) => Some(ErrorCode::Busy),
            Self::Password(_) => Some(ErrorCode::Unauthorized),
            Self::UnauthLimitReached => Some(ErrorCode::Busy),
            Self::PeerNotFound(_) => Some(ErrorCode::NotFound),
            Self::Protocol(ProtoError::LimitExceeded { .. }) => Some(ErrorCode::LimitExceeded),
            Self::Protocol(ProtoError::UnknownStreamType(_)) => Some(ErrorCode::Unsupported),
            Self::Protocol(_) => Some(ErrorCode::InvalidArgument),
            _ => None,
        }
    }
}

/// Errors produced during one-time pairing secret validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    /// No active pairing ticket is currently registered on the host.
    #[error("no active pairing ticket")]
    NoActiveTicket,

    /// Active pairing ticket passed its expiration timestamp.
    #[error("pairing ticket expired")]
    Expired,

    /// Supplied pairing secret did not match; ticket remains valid for remaining attempts.
    #[error("invalid pairing secret ({remaining_attempts} attempt(s) remaining)")]
    InvalidSecret {
        /// Remaining attempts before automatic ticket invalidation.
        remaining_attempts: u32,
    },

    /// Active pairing ticket was invalidated after reaching maximum failed attempts.
    #[error("pairing ticket invalidated after too many failed attempts")]
    Invalidated,
}

/// Errors produced during host password verification and brute-force lockout checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordError {
    /// Host has not configured a pairing password.
    #[error("password authentication is not enabled on this host")]
    NotConfigured,

    /// Supplied password did not match; peer has remaining attempts before lockout.
    #[error("invalid host password ({remaining_attempts} attempt(s) remaining)")]
    InvalidPassword {
        /// Remaining failed attempts before temporary lockout.
        remaining_attempts: u32,
    },

    /// Peer reached the failed password limit and is temporarily locked out.
    #[error("too many failed password attempts; try again in {retry_after_secs}s")]
    LockedOut {
        /// Seconds remaining in the current lockout window.
        retry_after_secs: u64,
    },

    /// Stored PHC hash in `host.toml` could not be parsed.
    #[error("invalid stored password hash: {0}")]
    InvalidStoredHash(String),
}
