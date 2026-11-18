//! Non-interactive command execution (`exec`) Protobuf messages and typed frame envelope.

use std::collections::BTreeMap;

use bytes::{Bytes, BytesMut};
use serde::{Deserialize, Serialize};

use crate::constants::MAX_CONTROL_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_STDOUT: u8 = 0x04;
const TAG_STDERR: u8 = 0x05;
const TAG_STDIN: u8 = 0x06;
const TAG_STDIN_EOF: u8 = 0x07;
const TAG_EXIT: u8 = 0x08;

/// Shell wrapper mode for non-interactive command execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, prost::Enumeration)]
#[serde(rename_all = "lowercase")]
#[repr(i32)]
pub enum ExecShell {
    /// Use the host's configured `default_exec_shell`.
    Default = 0,
    /// Execute `argv[0]` directly with `argv[1..]` without invoking a shell.
    None = 1,
    /// Windows PowerShell (`powershell.exe -NoLogo -NoProfile -NonInteractive -Command`).
    PowerShell = 2,
    /// PowerShell 7+ (`pwsh -NoLogo -NoProfile -NonInteractive -Command`).
    Pwsh = 3,
    /// Windows Command Prompt (`cmd /d /s /c`).
    Cmd = 4,
    /// POSIX shell (`sh -c`).
    Sh = 5,
    /// Bourne-Again shell (`bash -c`).
    Bash = 6,
}

impl ExecShell {
    /// Returns the canonical lowercase identifier for CLI and configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::None => "none",
            Self::PowerShell => "powershell",
            Self::Pwsh => "pwsh",
            Self::Cmd => "cmd",
            Self::Sh => "sh",
            Self::Bash => "bash",
        }
    }
}

/// Request to execute a non-interactive command on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecOpen {
    /// Command string passed to the selected shell when [`Self::shell`] is not [`ExecShell::None`].
    #[prost(string, optional, tag = "1")]
    pub command: Option<String>,
    /// Direct executable and argument vector used when [`Self::shell`] is [`ExecShell::None`].
    #[prost(string, repeated, tag = "2")]
    pub argv: Vec<String>,
    /// Encoded [`ExecShell`] discriminant.
    #[prost(enumeration = "ExecShell", tag = "3")]
    pub shell: i32,
    /// Optional working directory on the host.
    #[prost(string, optional, tag = "4")]
    pub cwd: Option<String>,
    /// Additional environment variables merged into the child process.
    #[prost(btree_map = "string, string", tag = "5")]
    pub env: BTreeMap<String, String>,
    /// Optional inline standard input delivered immediately before closing stdin.
    #[prost(bytes = "vec", optional, tag = "6")]
    pub stdin: Option<Vec<u8>>,
    /// Execution timeout in milliseconds (defaults to [`crate::constants::DEFAULT_EXEC_TIMEOUT_MS`]).
    #[prost(uint64, optional, tag = "7")]
    pub timeout_ms: Option<u64>,
    /// Maximum captured bytes per output stream (defaults to [`crate::constants::DEFAULT_MAX_EXEC_OUTPUT_BYTES`]).
    #[prost(uint64, optional, tag = "8")]
    pub max_output_bytes: Option<u64>,
    /// When `true`, the client will stream `Stdin` frames terminated by `StdinEof`.
    #[prost(bool, tag = "9")]
    pub stream_stdin: bool,
}

impl ExecOpen {
    /// Parses [`Self::shell`] into a typed [`ExecShell`].
    pub fn shell_kind(&self) -> Result<ExecShell, ProtoError> {
        ExecShell::try_from(self.shell).map_err(|_| ProtoError::UnknownExecShell(self.shell))
    }
}

/// Final completion status sent by the host when an `exec` command finishes.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ExecExit {
    /// Process exit code (or non-zero fallback when terminated by signal/timeout).
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// Wall-clock execution duration on the host in milliseconds.
    #[prost(uint64, tag = "2")]
    pub duration_ms: u64,
    /// `true` if the command exceeded its timeout and was killed.
    #[prost(bool, tag = "3")]
    pub timed_out: bool,
    /// `true` if captured output was truncated due to `max_output_bytes`.
    #[prost(bool, tag = "4")]
    pub truncated: bool,
}

/// Typed frame envelope for `Exec` streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecFrame {
    /// Initial command execution request (client -> host).
    Open(ExecOpen),
    /// Stream open acceptance (host -> client).
    Accepted(OpenAccepted),
    /// Stream open rejection (host -> client).
    Rejected(OpenRejected),
    /// Raw stdout chunk (host -> client).
    Stdout(Bytes),
    /// Raw stderr chunk (host -> client).
    Stderr(Bytes),
    /// Raw stdin chunk (client -> host).
    Stdin(Bytes),
    /// Signals end of streamed stdin with empty payload (client -> host).
    StdinEof,
    /// Command completion status (host -> client).
    Exit(ExecExit),
}

impl ExecFrame {
    /// Encodes this frame into `dst` enforcing [`MAX_CONTROL_FRAME`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Open(msg) => encode_proto_frame(TAG_OPEN, msg, MAX_CONTROL_FRAME, dst),
            Self::Accepted(msg) => encode_proto_frame(TAG_ACCEPTED, msg, MAX_CONTROL_FRAME, dst),
            Self::Rejected(msg) => encode_proto_frame(TAG_REJECTED, msg, MAX_CONTROL_FRAME, dst),
            Self::Stdout(data) => encode_frame(TAG_STDOUT, data, MAX_CONTROL_FRAME, dst),
            Self::Stderr(data) => encode_frame(TAG_STDERR, data, MAX_CONTROL_FRAME, dst),
            Self::Stdin(data) => encode_frame(TAG_STDIN, data, MAX_CONTROL_FRAME, dst),
            Self::StdinEof => encode_frame(TAG_STDIN_EOF, &[], MAX_CONTROL_FRAME, dst),
            Self::Exit(msg) => encode_proto_frame(TAG_EXIT, msg, MAX_CONTROL_FRAME, dst),
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Attempts to decode the next [`ExecFrame`] from `src`.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        match decode_frame(src, MAX_CONTROL_FRAME)? {
            Some(raw) => Self::from_raw(raw).map(Some),
            None => Ok(None),
        }
    }

    /// Converts a decoded [`RawFrame`] into a typed [`ExecFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_OPEN => decode_proto_payload(raw.payload).map(Self::Open),
            TAG_ACCEPTED => decode_proto_payload(raw.payload).map(Self::Accepted),
            TAG_REJECTED => decode_proto_payload(raw.payload).map(Self::Rejected),
            TAG_STDOUT => Ok(Self::Stdout(raw.payload)),
            TAG_STDERR => Ok(Self::Stderr(raw.payload)),
            TAG_STDIN => Ok(Self::Stdin(raw.payload)),
            TAG_STDIN_EOF => Ok(Self::StdinEof),
            TAG_EXIT => decode_proto_payload(raw.payload).map(Self::Exit),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Exec,
                tag,
            }),
        }
    }
}
