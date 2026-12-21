//! Typed Protobuf wire messages and framed stream envelopes.

pub mod audio;
pub mod clipboard;
pub mod control;
pub mod exec;
pub mod fs;
pub mod input;
pub mod local_ipc;
pub mod pty;
pub mod screen;
pub mod upgrade;
pub mod video;

use bytes::{BufMut, Bytes, BytesMut};
use prost::Message;

use crate::constants::FRAME_HEADER_LEN;
use crate::error::ProtoError;
use crate::framing::validate_payload_len;

pub use audio::{
    AUDIO_DATAGRAM_TAG, AudioAccepted, AudioCodec, AudioFrame, AudioMute, AudioPacket, AudioStart,
    AudioStop, AudioTransport,
};
pub use clipboard::{ClipboardFrame, ClipboardImage, ClipboardText};
pub use control::{
    AccountPeerRecord, AccountProof, ConnError, ControlFrame, Hello, OpenAccepted, OpenRejected,
    ShellProfile, Welcome,
};
pub use exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
pub use fs::{
    FsDone, FsEntry, FsFrame, FsGetRequest, FsHashRequest, FsHashResponse, FsListRequest,
    FsListResponse, FsMkdirRequest, FsOpen, FsPutRequest, FsRemoveRequest, FsRenameRequest,
    FsStatRequest, FsStatResponse, fs_open,
};
pub use input::{
    INPUT_DATAGRAM_TAG, InputFrame, InputStreamHeader, KeyEvent, LockStateEvent, MouseAbsEvent,
    MouseButtonEvent, MouseRelDatagram, MouseRelEvent, MouseWheelEvent, TextInputEvent,
};
pub use local_ipc::{
    AccountInitRequest, AccountLoginRequest, AccountLogoutRequest, AccountStatusRequest,
    AccountStatusResponse, ConfirmationKind, DaemonStatusResponse, DiscoveredPeerInfo,
    ForgetRequest, HostAttachPtyRequest, HostClearPasswordRequest, HostListSessionsRequest,
    HostPairRequest, HostPairResponse, HostPeerInfo, HostPeersListRequest, HostPeersListResponse,
    HostPendingConfirmationsRequest, HostPendingConfirmationsResponse, HostPtyEventInfo,
    HostPtyEventKind, HostPtyEventsRequest, HostPtyEventsResponse, HostRespondConfirmationRequest,
    HostRevokeRequest, HostSetPasswordRequest, HostSetRoleRequest, HostStopRequest,
    HostUpgradeStatusRequest, HostUpgradeStatusResponse, ListPeersRequest, ListPeersResponse,
    LocalError, LocalIpcFrame, LocalOk, LocalRequest, LocalResponse, OpenStreamRequest,
    PairByPasswordRequest, PairRequest, PairResponse, PeerConnectionStatus,
    PendingConfirmationInfo, RemoteSessionsListRequest, RenameRequest, SavedPeerInfo,
    SetAddrRequest, ShutdownRequest, StatusRequest, StreamOpenedResponse, SubscribeVideoRequest,
    UpgradeHostRequest, UpgradeHostResponse, VideoBridgeResponse, local_request, local_response,
};
pub use pty::{
    PtyExit, PtyFrame, PtyOpen, PtyResize, PtySessionInfo, PtySessionsList, PtySnapshot,
};
pub use screen::{
    CursorPosition, CursorShape, CursorVisibility, MonitorInfo, ScreenAccepted, ScreenFrame,
    ScreenListSourcesRequest, ScreenMode, ScreenOpen, ScreenSnapshot, ScreenSnapshotRequest,
    ScreenSourceKind, ScreenSourceRef, ScreenSourcesList, ScreenStartRequest, ScreenStop,
    ScreenViewportUpdate, WindowInfo, screen_open,
};
pub use upgrade::{
    UpgradeChunk, UpgradeConfirm, UpgradeFrame, UpgradeOpen, UpgradeStage, UpgradeStatus,
};
pub use video::{TileRect, VideoFrame, VideoFrameChunk, VideoStreamHeader, VideoTileFrame};

/// Encodes a Protobuf message directly into `dst` prefixed with `[tag: u8][len: u32 LE]`.
///
/// Validates the encoded length against `max_payload_len` before mutating `dst`.
pub(crate) fn encode_proto_frame<M: Message>(
    tag: u8,
    msg: &M,
    max_payload_len: usize,
    dst: &mut BytesMut,
) -> Result<(), ProtoError> {
    let encoded_len = msg.encoded_len();
    let len_u32 = validate_payload_len(encoded_len, max_payload_len)?;
    dst.reserve(FRAME_HEADER_LEN + encoded_len);
    dst.put_u8(tag);
    dst.put_u32_le(len_u32);
    msg.encode(dst)?;
    Ok(())
}

/// Decodes a Protobuf message from a frame payload buffer.
pub(crate) fn decode_proto_payload<M: Message + Default>(payload: Bytes) -> Result<M, ProtoError> {
    M::decode(payload).map_err(ProtoError::from)
}

/// Encodes a typed frame into a newly allocated [`Bytes`] buffer using `encode_fn`.
pub(crate) fn frame_to_bytes<F>(encode_fn: F) -> Result<Bytes, ProtoError>
where
    F: FnOnce(&mut BytesMut) -> Result<(), ProtoError>,
{
    let mut buf = BytesMut::new();
    encode_fn(&mut buf)?;
    Ok(buf.freeze())
}
