//! Filesystem stream Protobuf messages and typed frame envelope.

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_FS_CHUNK;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_STAT_RESP: u8 = 0x04;
const TAG_LIST_RESP: u8 = 0x05;
const TAG_HASH_RESP: u8 = 0x06;
const TAG_DATA_CHUNK: u8 = 0x07;
const TAG_DONE: u8 = 0x08;

/// Requests metadata for a single remote path.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsStatRequest {
    /// Canonical remote path (`<root>/<relative>`).
    #[prost(string, tag = "1")]
    pub path: String,
}

/// Requests a paginated directory listing.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsListRequest {
    /// Canonical remote directory path (`<root>/<relative>`).
    #[prost(string, tag = "1")]
    pub path: String,
    /// Optional pagination cursor returned by a previous [`FsListResponse`].
    #[prost(string, optional, tag = "2")]
    pub cursor: Option<String>,
    /// Maximum number of entries to return in one page.
    #[prost(uint32, optional, tag = "3")]
    pub limit: Option<u32>,
}

/// Requests downloading a file (or byte range) from the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsGetRequest {
    /// Canonical remote file path.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Byte offset to begin reading from.
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    /// Optional byte cap for partial/MCP reads; when omitted, reads until EOF.
    #[prost(uint64, optional, tag = "3")]
    pub max_bytes: Option<u64>,
}

/// Requests uploading a file (from scratch or resuming at `offset`) to the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsPutRequest {
    /// Canonical remote destination file path.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Total expected final file size in bytes.
    #[prost(uint64, tag = "2")]
    pub size: u64,
    /// Starting byte offset into the partial file (`0` for fresh upload).
    #[prost(uint64, tag = "3")]
    pub offset: u64,
    /// Optional source file modification time in Unix epoch seconds.
    #[prost(uint64, optional, tag = "4")]
    pub mtime_unix_secs: Option<u64>,
}

/// Requests the BLAKE3 hash of the first `len` bytes of a remote file (or partial upload).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsHashRequest {
    /// Canonical remote file path (or partial upload target path).
    #[prost(string, tag = "1")]
    pub path: String,
    /// Number of prefix bytes to hash (`0` hashes an empty slice).
    #[prost(uint64, tag = "2")]
    pub len: u64,
}

/// Requests creating a directory (including missing parent directories if needed).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsMkdirRequest {
    /// Canonical remote directory path.
    #[prost(string, tag = "1")]
    pub path: String,
}

/// Requests removing a file or directory.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsRemoveRequest {
    /// Canonical remote path to remove.
    #[prost(string, tag = "1")]
    pub path: String,
    /// Whether directories should be removed recursively.
    #[prost(bool, tag = "2")]
    pub recursive: bool,
}

/// Requests renaming or moving a file or directory within permitted roots.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsRenameRequest {
    /// Source canonical remote path.
    #[prost(string, tag = "1")]
    pub from_path: String,
    /// Destination canonical remote path.
    #[prost(string, tag = "2")]
    pub to_path: String,
}

/// Initial stream open request selecting one filesystem operation.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsOpen {
    /// Concrete filesystem operation.
    #[prost(oneof = "fs_open::Op", tags = "1, 2, 3, 4, 5, 6, 7, 8")]
    pub op: Option<fs_open::Op>,
}

/// Oneof variants for [`FsOpen`].
pub mod fs_open {
    use super::*;

    /// Concrete filesystem operation on a `StreamType::Fs` stream.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Op {
        /// Stat metadata for a single path.
        #[prost(message, tag = "1")]
        Stat(FsStatRequest),
        /// Paginated directory listing.
        #[prost(message, tag = "2")]
        List(FsListRequest),
        /// Download file bytes.
        #[prost(message, tag = "3")]
        Get(FsGetRequest),
        /// Upload file bytes.
        #[prost(message, tag = "4")]
        Put(FsPutRequest),
        /// Hash first `len` bytes for resume verification.
        #[prost(message, tag = "5")]
        Hash(FsHashRequest),
        /// Create directory.
        #[prost(message, tag = "6")]
        Mkdir(FsMkdirRequest),
        /// Remove file or directory.
        #[prost(message, tag = "7")]
        Remove(FsRemoveRequest),
        /// Rename or move path.
        #[prost(message, tag = "8")]
        Rename(FsRenameRequest),
    }
}

impl FsOpen {
    /// Wraps an [`fs_open::Op`] into [`FsOpen`].
    #[must_use]
    pub fn new(op: fs_open::Op) -> Self {
        Self { op: Some(op) }
    }

    /// Returns the inner operation or [`ProtoError::MissingField`].
    pub fn op(&self) -> Result<&fs_open::Op, ProtoError> {
        self.op
            .as_ref()
            .ok_or(ProtoError::MissingField("FsOpen.op"))
    }
}

/// File or directory metadata entry.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsEntry {
    /// Entry basename (or full path when returned by `Stat`).
    #[prost(string, tag = "1")]
    pub name: String,
    /// Whether this entry is a directory.
    #[prost(bool, tag = "2")]
    pub is_dir: bool,
    /// Whether this entry is a symbolic link.
    #[prost(bool, tag = "3")]
    pub is_symlink: bool,
    /// File size in bytes (`0` for directories).
    #[prost(uint64, tag = "4")]
    pub size: u64,
    /// Modification timestamp in Unix epoch seconds, if available.
    #[prost(uint64, optional, tag = "5")]
    pub mtime_unix_secs: Option<u64>,
    /// Unix permission mode bits when running on Unix hosts.
    #[prost(uint32, optional, tag = "6")]
    pub unix_mode: Option<u32>,
}

/// Response to [`FsStatRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsStatResponse {
    /// Metadata for the target path.
    #[prost(message, optional, tag = "1")]
    pub entry: Option<FsEntry>,
}

/// Response to [`FsListRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsListResponse {
    /// Directory entries in this page.
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<FsEntry>,
    /// Opaque pagination cursor for fetching subsequent entries, if truncated.
    #[prost(string, optional, tag = "2")]
    pub next_cursor: Option<String>,
}

/// Response to [`FsHashRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsHashResponse {
    /// Lowercase hex-encoded BLAKE3 digest of the hashed bytes.
    #[prost(string, tag = "1")]
    pub blake3_hex: String,
    /// Actual number of bytes hashed (clamped to existing file length).
    #[prost(uint64, tag = "2")]
    pub bytes_hashed: u64,
}

/// Completion acknowledgement sent after `Get`, `Put`, `Mkdir`, `Remove`, or `Rename`.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct FsDone {
    /// Full-file BLAKE3 hex digest for transfers (empty for metadata operations).
    #[prost(string, tag = "1")]
    pub blake3_hex: String,
    /// Total bytes transferred across this operation.
    #[prost(uint64, tag = "2")]
    pub bytes_transferred: u64,
}

/// Typed frame envelope for `Fs` streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsFrame {
    /// Initial filesystem operation request (client -> host).
    Open(FsOpen),
    /// Operation acceptance (host -> client).
    Accepted(OpenAccepted),
    /// Operation rejection (host -> client).
    Rejected(OpenRejected),
    /// Metadata result for `Stat` (host -> client).
    StatResp(FsStatResponse),
    /// Directory entries page for `List` (host -> client).
    ListResp(FsListResponse),
    /// Prefix digest result for `Hash` (host -> client).
    HashResp(FsHashResponse),
    /// Raw file data chunk up to [`MAX_FS_CHUNK`] bytes (bidirectional).
    DataChunk(Bytes),
    /// Transfer or metadata operation completion acknowledgement (bidirectional/host -> client).
    Done(FsDone),
}

impl FsFrame {
    /// Encodes this frame into `dst` enforcing [`MAX_FS_CHUNK`].
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Open(msg) => encode_proto_frame(TAG_OPEN, msg, MAX_FS_CHUNK, dst),
            Self::Accepted(msg) => encode_proto_frame(TAG_ACCEPTED, msg, MAX_FS_CHUNK, dst),
            Self::Rejected(msg) => encode_proto_frame(TAG_REJECTED, msg, MAX_FS_CHUNK, dst),
            Self::StatResp(msg) => encode_proto_frame(TAG_STAT_RESP, msg, MAX_FS_CHUNK, dst),
            Self::ListResp(msg) => encode_proto_frame(TAG_LIST_RESP, msg, MAX_FS_CHUNK, dst),
            Self::HashResp(msg) => encode_proto_frame(TAG_HASH_RESP, msg, MAX_FS_CHUNK, dst),
            Self::DataChunk(data) => encode_frame(TAG_DATA_CHUNK, data, MAX_FS_CHUNK, dst),
            Self::Done(msg) => encode_proto_frame(TAG_DONE, msg, MAX_FS_CHUNK, dst),
        }
    }

    /// Encodes this frame into a newly allocated [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Attempts to decode the next [`FsFrame`] from `src`.
    pub fn decode(src: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        match decode_frame(src, MAX_FS_CHUNK)? {
            Some(raw) => Self::from_raw(raw).map(Some),
            None => Ok(None),
        }
    }

    /// Converts a decoded [`RawFrame`] into a typed [`FsFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_OPEN => decode_proto_payload(raw.payload).map(Self::Open),
            TAG_ACCEPTED => decode_proto_payload(raw.payload).map(Self::Accepted),
            TAG_REJECTED => decode_proto_payload(raw.payload).map(Self::Rejected),
            TAG_STAT_RESP => decode_proto_payload(raw.payload).map(Self::StatResp),
            TAG_LIST_RESP => decode_proto_payload(raw.payload).map(Self::ListResp),
            TAG_HASH_RESP => decode_proto_payload(raw.payload).map(Self::HashResp),
            TAG_DATA_CHUNK => Ok(Self::DataChunk(raw.payload)),
            TAG_DONE => decode_proto_payload(raw.payload).map(Self::Done),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Fs,
                tag,
            }),
        }
    }
}
