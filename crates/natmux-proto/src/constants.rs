//! Single Source of Truth (SSOT) for protocol, transport, timeout, and limit constants.

/// QUIC ALPN identifier for `natmux` protocol version 1.
pub const ALPN: &[u8] = b"natmux/1";

/// Minor protocol version advertised in `Hello` and `Welcome`.
pub const PROTO_MINOR: u32 = 4;

/// Human-readable prefix for serialized pairing tickets.
pub const TICKET_PREFIX: &str = "natmux1";

/// Human-readable prefix for exported personal account master tokens.
pub const ACCOUNT_TOKEN_PREFIX: &str = "natmux-acc1";

/// Human-readable prefix for serialized reverse support invite tokens.
pub const SUPPORT_INVITE_PREFIX: &str = "natmux-sup1";

/// Default lifetime in seconds for an unredeemed reverse support offer (2 hours).
pub const DEFAULT_SUPPORT_OFFER_TTL_SECS: u64 = 7200;

/// Default maximum session duration in seconds for a reverse support session (1 hour).
pub const DEFAULT_SUPPORT_SESSION_TTL_SECS: u64 = 3600;

/// Length in bytes of the opaque support offer routing tag derived from `offer_secret`.
pub const SUPPORT_OFFER_TAG_LEN: usize = 16;

/// Default UDP port on which `natmux host` listens for direct QUIC connections.
pub const DEFAULT_LISTEN_PORT: u16 = 47800;

/// Interval in seconds between QUIC keep-alive packets on active connections.
pub const KEEPALIVE_SECS: u64 = 5;

/// QUIC idle connection timeout in seconds when no streams are active.
pub const QUIC_IDLE_TIMEOUT_SECS: u64 = 30;

/// Default client daemon idle shutdown timeout in seconds when no streams are active.
pub const DAEMON_IDLE_TIMEOUT_SECS: u64 = 600;

/// Default grace period in seconds before detached terminal sessions expire.
pub const DETACH_GRACE_SECS: u64 = 600;

/// Maximum seconds a newly accepted QUIC connection may wait for a valid `Hello`.
pub const HELLO_TIMEOUT_SECS: u64 = 5;

/// Maximum concurrent unauthenticated connections accepted by the host.
pub const MAX_UNAUTH_CONNS: usize = 8;

/// Maximum failed pairing secret attempts before an active pairing ticket is invalidated.
pub const MAX_PAIR_ATTEMPTS: u32 = 3;

/// Maximum consecutive failed password attempts before password login is temporarily locked.
pub const MAX_PASSWORD_ATTEMPTS: u32 = 5;

/// Password lockout window in seconds after reaching [`MAX_PASSWORD_ATTEMPTS`].
pub const PASSWORD_LOCKOUT_SECS: u64 = 900;

/// Default time-to-live in seconds for a generated pairing ticket.
pub const PAIR_TTL_SECS: u64 = 600;

/// Length in bytes of the random one-time pairing secret (128 bits).
pub const PAIR_SECRET_LEN: usize = 16;

/// Default execution timeout in milliseconds for `exec` requests.
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 120_000;

/// Default maximum captured output bytes per stream (`stdout`/`stderr`) in `exec`.
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 1_048_576;

/// Default maximum concurrent PTY sessions allowed per authenticated peer.
pub const DEFAULT_MAX_PTY_PER_PEER: usize = 16;

/// Default maximum concurrent `exec` commands allowed per authenticated peer.
pub const DEFAULT_MAX_EXEC_PER_PEER: usize = 16;

/// QUIC stream priority for `Control` streams (highest).
pub const PRIORITY_CONTROL: i32 = 7;

/// QUIC stream priority for `Input` streams.
pub const PRIORITY_INPUT: i32 = 6;

/// QUIC stream priority for `Pty` streams.
pub const PRIORITY_PTY: i32 = 5;

/// QUIC stream priority for `Exec` streams.
pub const PRIORITY_EXEC: i32 = 4;

/// QUIC stream priority for `Screen` control streams.
pub const PRIORITY_SCREEN: i32 = 4;

/// QUIC stream priority for `Clipboard` streams.
pub const PRIORITY_CLIPBOARD: i32 = 4;

/// QUIC stream priority for `Video` streams.
pub const PRIORITY_VIDEO: i32 = 3;

/// QUIC stream priority for `Fs` file transfer streams (lowest).
pub const PRIORITY_FS: i32 = 1;

/// QUIC stream priority for `Upgrade` streams.
pub const PRIORITY_UPGRADE: i32 = 4;

/// Fixed byte length of the `[tag: u8][len: u32 LE]` frame header.
pub const FRAME_HEADER_LEN: usize = 5;

/// Maximum payload size in bytes for control and local IPC frames (64 KiB).
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;

/// Maximum payload size in bytes for PTY data and control frames (64 KiB).
pub const MAX_PTY_FRAME: usize = 64 * 1024;

/// Maximum payload size in bytes for file transfer chunk frames (256 KiB).
pub const MAX_FS_CHUNK: usize = 256 * 1024;

/// Maximum payload size in bytes for encoded video frames (16 MiB).
pub const MAX_VIDEO_FRAME: usize = 16 * 1024 * 1024;

/// Maximum payload size in bytes for remote upgrade stream frames (384 KiB).
pub const MAX_UPGRADE_FRAME: usize = 384 * 1024;

/// Chunk payload size in bytes used when streaming a staged binary during remote upgrade (256 KiB).
pub const UPGRADE_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum permitted binary size in bytes for remote upgrade (128 MiB).
pub const MAX_UPGRADE_BINARY_BYTES: u64 = 128 * 1024 * 1024;

/// Default local IPC health-check timeout in seconds after switching to a new host binary.
pub const DEFAULT_UPGRADE_IPC_TIMEOUT_SECS: u64 = 15;

/// Default network confirmation timeout in seconds before `apply-upgrade` rolls back.
pub const DEFAULT_UPGRADE_CONFIRM_TIMEOUT_SECS: u32 = 35;

/// Maximum payload size in bytes for `Screen` control, snapshot, and cursor frames (16 MiB).
pub const MAX_SCREEN_FRAME: usize = 16 * 1024 * 1024;

/// Maximum UTF-8 clipboard text payload size in bytes (1 MiB).
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 1024 * 1024;

/// Maximum PNG clipboard image payload size in bytes (8 MiB).
pub const MAX_CLIPBOARD_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum payload size in bytes for `Clipboard` frames (8 MiB image + envelope overhead).
pub const MAX_CLIPBOARD_FRAME: usize = MAX_CLIPBOARD_IMAGE_BYTES + 4096;

/// Maximum UTF-8 payload size in bytes for a single `TextInput` ("paste as keystrokes") frame (16 KiB).
pub const MAX_TEXT_INPUT_BYTES: usize = 16 * 1024;

/// Maximum bytes returned by a single MCP `read_file` call (256 KiB).
pub const MCP_MAX_READ_BYTES: usize = 256 * 1024;

/// Maximum bytes accepted by a single MCP `write_file` call (1 MiB).
pub const MCP_MAX_WRITE_BYTES: usize = 1024 * 1024;

/// Maximum directory entries returned by a single MCP `list_dir` page.
pub const MCP_MAX_LIST_ENTRIES: usize = 1000;

/// Maximum audit log file size in bytes before rotating to `audit.jsonl.1` (10 MiB).
pub const AUDIT_MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum concurrent parallel file transfer streams during recursive `cp`.
pub const MAX_PARALLEL_FS_TRANSFERS: usize = 4;

/// Temporary file suffix appended while writing partial file transfers.
pub const FS_PART_SUFFIX: &str = ".natmux-part";
