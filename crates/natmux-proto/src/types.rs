//! Core protocol enumerations: stream types, error codes, capabilities, and roles.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::constants::{
    MAX_CLIPBOARD_FRAME, MAX_CONTROL_FRAME, MAX_FS_CHUNK, MAX_PTY_FRAME, MAX_SCREEN_FRAME,
    MAX_UPGRADE_FRAME, MAX_VIDEO_FRAME, PRIORITY_CLIPBOARD, PRIORITY_CONTROL, PRIORITY_EXEC,
    PRIORITY_FS, PRIORITY_INPUT, PRIORITY_PTY, PRIORITY_SCREEN, PRIORITY_UPGRADE, PRIORITY_VIDEO,
};
use crate::error::ProtoError;

/// Multiplexed QUIC stream types in `natmux/1`.
///
/// Each stream begins with its 1-byte discriminant so the host can route and
/// authorize the stream before parsing any stream-specific `Open` frame.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamType {
    /// Bidirectional session handshake and control channel (1 per connection).
    Control = 1,
    /// Bidirectional interactive terminal stream (1 per terminal).
    Pty = 2,
    /// Bidirectional non-interactive command execution stream (1 per command).
    Exec = 3,
    /// Reserved for v0.2 bidirectional file transfer operations.
    Fs = 4,
    /// Reserved for v0.3 bidirectional screen session control and snapshots.
    Screen = 5,
    /// Reserved for v0.3 bidirectional clipboard synchronization.
    Clipboard = 6,
    /// Reserved for v0.3 unidirectional host-to-client video stream.
    Video = 7,
    /// Reserved for v0.3 unidirectional client-to-host input stream.
    Input = 8,
    /// Reserved for v0.5 audio datagrams and control stream.
    Audio = 9,
    /// Bidirectional remote host self-upgrade stream (v0.4).
    Upgrade = 10,
    /// Unidirectional reverse support offer routing stream (v0.6).
    Support = 11,
}

impl StreamType {
    /// All defined stream types in discriminant order.
    pub const ALL: &'static [Self] = &[
        Self::Control,
        Self::Pty,
        Self::Exec,
        Self::Fs,
        Self::Screen,
        Self::Clipboard,
        Self::Video,
        Self::Input,
        Self::Audio,
        Self::Upgrade,
        Self::Support,
    ];

    /// Returns the wire byte identifier for this stream type.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the canonical lowercase identifier for logging and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Pty => "pty",
            Self::Exec => "exec",
            Self::Fs => "fs",
            Self::Screen => "screen",
            Self::Clipboard => "clipboard",
            Self::Video => "video",
            Self::Input => "input",
            Self::Audio => "audio",
            Self::Upgrade => "upgrade",
            Self::Support => "support",
        }
    }

    /// Returns the QUIC send priority for stream-ordered channels.
    ///
    /// Returns `None` for `Audio`, which bypasses the stream scheduler via datagrams.
    #[must_use]
    pub const fn priority(self) -> Option<i32> {
        match self {
            Self::Control => Some(PRIORITY_CONTROL),
            Self::Input => Some(PRIORITY_INPUT),
            Self::Pty => Some(PRIORITY_PTY),
            Self::Exec => Some(PRIORITY_EXEC),
            Self::Screen => Some(PRIORITY_SCREEN),
            Self::Clipboard => Some(PRIORITY_CLIPBOARD),
            Self::Video => Some(PRIORITY_VIDEO),
            Self::Fs => Some(PRIORITY_FS),
            Self::Audio => None,
            Self::Upgrade => Some(PRIORITY_UPGRADE),
            Self::Support => Some(PRIORITY_CONTROL),
        }
    }

    /// Returns the maximum permitted frame payload size in bytes for this stream type.
    #[must_use]
    pub const fn max_frame_size(self) -> usize {
        match self {
            Self::Control | Self::Exec | Self::Input | Self::Audio | Self::Support => {
                MAX_CONTROL_FRAME
            }
            Self::Pty => MAX_PTY_FRAME,
            Self::Fs => MAX_FS_CHUNK,
            Self::Screen => MAX_SCREEN_FRAME,
            Self::Clipboard => MAX_CLIPBOARD_FRAME,
            Self::Video => MAX_VIDEO_FRAME,
            Self::Upgrade => MAX_UPGRADE_FRAME,
        }
    }

    /// Returns the single capability required to open this stream, if unambiguous.
    ///
    /// Returns `None` for `Control` (open to authenticated peers) and `Fs`
    /// (authorized per operation against `FsRead` / `FsWrite`).
    #[must_use]
    pub const fn required_capability(self) -> Option<Capability> {
        match self {
            Self::Control | Self::Fs | Self::Support => None,
            Self::Pty => Some(Capability::Pty),
            Self::Exec => Some(Capability::Exec),
            Self::Screen | Self::Video => Some(Capability::ScreenView),
            Self::Input => Some(Capability::ScreenControl),
            Self::Clipboard => Some(Capability::Clipboard),
            Self::Audio => Some(Capability::Audio),
            Self::Upgrade => Some(Capability::HostUpgrade),
        }
    }

    /// Returns `true` if this stream type is part of the v0.1 milestone scope.
    #[must_use]
    pub const fn is_v0_1(self) -> bool {
        matches!(self, Self::Control | Self::Pty | Self::Exec)
    }
}

impl TryFrom<u8> for StreamType {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Control),
            2 => Ok(Self::Pty),
            3 => Ok(Self::Exec),
            4 => Ok(Self::Fs),
            5 => Ok(Self::Screen),
            6 => Ok(Self::Clipboard),
            7 => Ok(Self::Video),
            8 => Ok(Self::Input),
            9 => Ok(Self::Audio),
            10 => Ok(Self::Upgrade),
            11 => Ok(Self::Support),
            other => Err(ProtoError::UnknownStreamType(other)),
        }
    }
}

impl From<StreamType> for u8 {
    fn from(value: StreamType) -> Self {
        value.as_u8()
    }
}

impl fmt::Display for StreamType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical protocol error codes used across connection, stream, and local IPC responses.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Peer is not present in the host ACL or failed pairing authentication.
    Unauthorized = 1,
    /// Authenticated peer lacks the capability or confirmation required for this operation.
    Forbidden = 2,
    /// Requested stream type, protocol version, or feature is not supported.
    Unsupported = 3,
    /// Resource is already exclusively held (for example, an active screen session).
    Busy = 4,
    /// Requested target host, session, shell profile, or path does not exist.
    NotFound = 5,
    /// Caller supplied malformed or out-of-range parameters.
    InvalidArgument = 6,
    /// Frame size, concurrency limit, or quota was exceeded.
    LimitExceeded = 7,
    /// Host is running without an active user session (service mode).
    NoUserSession = 8,
    /// No compatible video encoder is available on the host.
    NoEncoder = 9,
    /// Unexpected internal error on the host or daemon.
    Internal = 10,
}

impl ErrorCode {
    /// All defined error codes in numeric order.
    pub const ALL: &'static [Self] = &[
        Self::Unauthorized,
        Self::Forbidden,
        Self::Unsupported,
        Self::Busy,
        Self::NotFound,
        Self::InvalidArgument,
        Self::LimitExceeded,
        Self::NoUserSession,
        Self::NoEncoder,
        Self::Internal,
    ];

    /// Returns the numeric wire representation of this error code.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Returns the canonical PascalCase error code name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::Unsupported => "Unsupported",
            Self::Busy => "Busy",
            Self::NotFound => "NotFound",
            Self::InvalidArgument => "InvalidArgument",
            Self::LimitExceeded => "LimitExceeded",
            Self::NoUserSession => "NoUserSession",
            Self::NoEncoder => "NoEncoder",
            Self::Internal => "Internal",
        }
    }
}

impl TryFrom<u32> for ErrorCode {
    type Error = ProtoError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Unauthorized),
            2 => Ok(Self::Forbidden),
            3 => Ok(Self::Unsupported),
            4 => Ok(Self::Busy),
            5 => Ok(Self::NotFound),
            6 => Ok(Self::InvalidArgument),
            7 => Ok(Self::LimitExceeded),
            8 => Ok(Self::NoUserSession),
            9 => Ok(Self::NoEncoder),
            10 => Ok(Self::Internal),
            other => Err(ProtoError::UnknownErrorCode(other)),
        }
    }
}

impl TryFrom<i32> for ErrorCode {
    type Error = ProtoError;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        let code = u32::try_from(value).map_err(|_| ProtoError::UnknownErrorCode(value as u32))?;
        Self::try_from(code)
    }
}

impl From<ErrorCode> for u32 {
    fn from(value: ErrorCode) -> Self {
        value.as_u32()
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fine-grained authorization capability enforced per stream on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Capability {
    /// Interactive terminal sessions (`pty`).
    #[serde(rename = "pty")]
    Pty,
    /// Non-interactive command execution (`exec`).
    #[serde(rename = "exec")]
    Exec,
    /// Reading files and directory listings inside allowed roots (`fs.read`).
    #[serde(rename = "fs.read")]
    FsRead,
    /// Writing, creating, renaming, and deleting files inside allowed roots (`fs.write`).
    #[serde(rename = "fs.write")]
    FsWrite,
    /// Viewing monitors, windows, and taking snapshots (`screen.view`).
    #[serde(rename = "screen.view")]
    ScreenView,
    /// Injecting mouse and keyboard input (`screen.control`, requires `screen.view`).
    #[serde(rename = "screen.control")]
    ScreenControl,
    /// Bidirectional text clipboard synchronization (`clipboard`).
    #[serde(rename = "clipboard")]
    Clipboard,
    /// Host-to-client audio streaming (`audio`).
    #[serde(rename = "audio")]
    Audio,
    /// Remote host self-upgrade (`host.upgrade`, admin only).
    #[serde(rename = "host.upgrade")]
    HostUpgrade,
}

impl Capability {
    /// All defined capabilities.
    pub const ALL: &'static [Self] = &[
        Self::Pty,
        Self::Exec,
        Self::FsRead,
        Self::FsWrite,
        Self::ScreenView,
        Self::ScreenControl,
        Self::Clipboard,
        Self::Audio,
        Self::HostUpgrade,
    ];

    /// Returns the canonical wire and config string representation (for example `"fs.read"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pty => "pty",
            Self::Exec => "exec",
            Self::FsRead => "fs.read",
            Self::FsWrite => "fs.write",
            Self::ScreenView => "screen.view",
            Self::ScreenControl => "screen.control",
            Self::Clipboard => "clipboard",
            Self::Audio => "audio",
            Self::HostUpgrade => "host.upgrade",
        }
    }
}

impl FromStr for Capability {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pty" => Ok(Self::Pty),
            "exec" => Ok(Self::Exec),
            "fs.read" => Ok(Self::FsRead),
            "fs.write" => Ok(Self::FsWrite),
            "screen.view" => Ok(Self::ScreenView),
            "screen.control" => Ok(Self::ScreenControl),
            "clipboard" => Ok(Self::Clipboard),
            "audio" => Ok(Self::Audio),
            "host.upgrade" => Ok(Self::HostUpgrade),
            other => Err(ProtoError::UnknownCapability(other.to_owned())),
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Predefined authorization role assigned to a paired client in the host ACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Full access to all host capabilities.
    Admin,
    /// Interactive terminal and command execution access (`pty`, `exec`).
    Terminal,
    /// Automation and AI-agent role (`exec`, `fs.read`, `fs.write`).
    Agent,
    /// Read-only support/diagnostics role (`exec`, `fs.read`, `screen.view`).
    Diagnostic,
    /// Read-only screen observation (`screen.view`).
    Viewer,
}

impl Role {
    /// All predefined roles.
    pub const ALL: &'static [Self] = &[
        Self::Admin,
        Self::Terminal,
        Self::Agent,
        Self::Diagnostic,
        Self::Viewer,
    ];

    const TERMINAL_CAPS: &'static [Capability] = &[Capability::Pty, Capability::Exec];
    const AGENT_CAPS: &'static [Capability] =
        &[Capability::Exec, Capability::FsRead, Capability::FsWrite];
    const DIAGNOSTIC_CAPS: &'static [Capability] =
        &[Capability::Exec, Capability::FsRead, Capability::ScreenView];
    const VIEWER_CAPS: &'static [Capability] = &[Capability::ScreenView];

    /// Returns the static slice of capabilities granted by this role.
    #[must_use]
    pub const fn capabilities(self) -> &'static [Capability] {
        match self {
            Self::Admin => Capability::ALL,
            Self::Terminal => Self::TERMINAL_CAPS,
            Self::Agent => Self::AGENT_CAPS,
            Self::Diagnostic => Self::DIAGNOSTIC_CAPS,
            Self::Viewer => Self::VIEWER_CAPS,
        }
    }

    /// Returns `true` if this role grants the given capability.
    #[must_use]
    pub fn has_capability(self, cap: Capability) -> bool {
        self.capabilities().contains(&cap)
    }

    /// Returns the canonical lowercase role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Terminal => "terminal",
            Self::Agent => "agent",
            Self::Diagnostic => "diagnostic",
            Self::Viewer => "viewer",
        }
    }
}

impl FromStr for Role {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "admin" => Ok(Self::Admin),
            "terminal" => Ok(Self::Terminal),
            "agent" => Ok(Self::Agent),
            "diagnostic" => Ok(Self::Diagnostic),
            "viewer" => Ok(Self::Viewer),
            other => Err(ProtoError::UnknownRole(other.to_owned())),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
