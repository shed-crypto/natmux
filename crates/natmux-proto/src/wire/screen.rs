//! Screen control, source enumeration, snapshot, and cursor wire messages.

use bytes::{Bytes, BytesMut};

use crate::constants::MAX_SCREEN_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::control::{OpenAccepted, OpenRejected};
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_OPEN: u8 = 0x01;
const TAG_ACCEPTED: u8 = 0x02;
const TAG_REJECTED: u8 = 0x03;
const TAG_SOURCES: u8 = 0x04;
const TAG_SNAPSHOT: u8 = 0x05;
const TAG_VIEWPORT_UPDATE: u8 = 0x06;
const TAG_REQUEST_KEYFRAME: u8 = 0x07;
const TAG_CURSOR_SHAPE: u8 = 0x08;
const TAG_CURSOR_POS: u8 = 0x09;
const TAG_CURSOR_VISIBILITY: u8 = 0x0A;
const TAG_STOP: u8 = 0x0B;
const TAG_CLOSE: u8 = 0x0C;
const TAG_SEND_SAS: u8 = 0x0D;
const TAG_SET_PRIVACY: u8 = 0x0E;
const TAG_PRIVACY_STATE: u8 = 0x0F;

/// Capture source category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ScreenSourceKind {
    /// Unspecified source kind.
    Unspecified = 0,
    /// Physical or virtual monitor captured via DXGI Desktop Duplication.
    Monitor = 1,
    /// Single top-level window captured via Windows.Graphics.Capture (view-only in v0.3).
    Window = 2,
}

/// Screen encoding mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ScreenMode {
    /// Unspecified mode (defaults to `Smooth` in v0.3).
    Unspecified = 0,
    /// Low-latency H.264 Annex B hardware/software video stream (`v0.3`).
    Smooth = 1,
    /// Lossless tile-based mode (`v0.4`).
    Crisp = 2,
    /// Adaptive switching between `Smooth` and `Crisp` (`v0.4`).
    Auto = 3,
}

/// Identifies a capture source on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenSourceRef {
    /// [`ScreenSourceKind`] discriminant.
    #[prost(enumeration = "ScreenSourceKind", tag = "1")]
    pub kind: i32,
    /// Host-assigned opaque source identifier (e.g. `"monitor:0"` or `"hwnd:12345"`).
    #[prost(string, tag = "2")]
    pub id: String,
}

/// Metadata for an available monitor on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MonitorInfo {
    /// Opaque monitor identifier used in [`ScreenSourceRef::id`].
    #[prost(string, tag = "1")]
    pub id: String,
    /// Human-readable display name.
    #[prost(string, tag = "2")]
    pub name: String,
    /// Virtual desktop X coordinate in physical pixels.
    #[prost(int32, tag = "3")]
    pub x: i32,
    /// Virtual desktop Y coordinate in physical pixels.
    #[prost(int32, tag = "4")]
    pub y: i32,
    /// Physical width in pixels.
    #[prost(uint32, tag = "5")]
    pub width: u32,
    /// Physical height in pixels.
    #[prost(uint32, tag = "6")]
    pub height: u32,
    /// DPI scale factor in thousandths (e.g. `1000` = 100%, `1500` = 150%).
    #[prost(uint32, tag = "7")]
    pub scale_milli: u32,
    /// Whether this monitor is the primary display.
    #[prost(bool, tag = "8")]
    pub is_primary: bool,
}

/// Metadata for a capturable top-level window on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct WindowInfo {
    /// Opaque window identifier used in [`ScreenSourceRef::id`].
    #[prost(string, tag = "1")]
    pub id: String,
    /// Window title text.
    #[prost(string, tag = "2")]
    pub title: String,
    /// Owning executable/process name.
    #[prost(string, tag = "3")]
    pub process_name: String,
    /// Client/window width in physical pixels.
    #[prost(uint32, tag = "4")]
    pub width: u32,
    /// Client/window height in physical pixels.
    #[prost(uint32, tag = "5")]
    pub height: u32,
    /// Whether the window is currently minimized.
    #[prost(bool, tag = "6")]
    pub is_minimized: bool,
}

/// Response listing available monitors and windows on the host.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenSourcesList {
    /// Available monitors.
    #[prost(message, repeated, tag = "1")]
    pub monitors: Vec<MonitorInfo>,
    /// Available top-level windows.
    #[prost(message, repeated, tag = "2")]
    pub windows: Vec<WindowInfo>,
    /// Whether a supported signed IddCx virtual display driver is installed on the host (`v0.5`).
    #[prost(bool, tag = "3")]
    pub virtual_display_available: bool,
    /// Detected virtual display driver name when available (`v0.5`).
    #[prost(string, optional, tag = "4")]
    pub virtual_display_driver: Option<String>,
}

/// Request to start an active screen streaming session.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenStartRequest {
    /// Target monitor or window to capture.
    #[prost(message, optional, tag = "1")]
    pub source: Option<ScreenSourceRef>,
    /// Requested [`ScreenMode`].
    #[prost(enumeration = "ScreenMode", tag = "2")]
    pub mode: i32,
    /// Initial client viewport width in physical pixels.
    #[prost(uint32, tag = "3")]
    pub viewport_width: u32,
    /// Initial client viewport height in physical pixels.
    #[prost(uint32, tag = "4")]
    pub viewport_height: u32,
    /// Create a temporary virtual display sized to `viewport_width x viewport_height` (`v0.5`).
    #[prost(bool, tag = "5")]
    pub use_virtual_display: bool,
    /// Temporarily set the created virtual display as the Windows primary monitor (`v0.5`).
    #[prost(bool, tag = "6")]
    pub virtual_make_primary: bool,
    /// Requested refresh rate in Hz for the virtual display (`60` when `0`, `v0.5`).
    #[prost(uint32, tag = "7")]
    pub virtual_fps: u32,
    /// Placement side relative to existing monitors (`""`/`"right"`, `"left"`, `"above"`, `"below"`).
    #[prost(string, tag = "8")]
    pub virtual_placement: String,
}

/// Request to capture a single PNG screenshot of a monitor or window.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenSnapshotRequest {
    /// Target monitor or window to snapshot.
    #[prost(message, optional, tag = "1")]
    pub source: Option<ScreenSourceRef>,
}

/// Request to enumerate available monitors and windows.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenListSourcesRequest {}

/// Request to remove a specific virtual display (or all virtual displays when `monitor_name` is empty).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenRemoveVirtualDisplayRequest {
    /// Windows device name (e.g. `\\.\DISPLAY18`) or empty string to remove all active virtual displays.
    #[prost(string, tag = "1")]
    pub monitor_name: String,
}

/// Initial `Open` frame payload on a `Screen` bidirectional stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenOpen {
    /// Concrete screen request.
    #[prost(oneof = "screen_open::Op", tags = "1, 2, 3, 4")]
    pub op: Option<screen_open::Op>,
}

/// Oneof variants for [`ScreenOpen`].
pub mod screen_open {
    use super::*;

    /// Concrete screen control stream operation.
    #[derive(Clone, PartialEq, Eq, prost::Oneof)]
    pub enum Op {
        /// One-shot query returning [`ScreenSourcesList`].
        #[prost(message, tag = "1")]
        ListSources(ScreenListSourcesRequest),
        /// One-shot query returning [`ScreenSnapshot`].
        #[prost(message, tag = "2")]
        Snapshot(ScreenSnapshotRequest),
        /// Starts a live screen streaming session.
        #[prost(message, tag = "3")]
        Start(ScreenStartRequest),
        /// Removes one virtual display or all active virtual displays (`v0.6`).
        #[prost(message, tag = "4")]
        RemoveVirtualDisplay(ScreenRemoveVirtualDisplayRequest),
    }
}

/// Host acknowledgement when a live screen session starts.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenAccepted {
    /// Unique active screen session identifier used to bind `Video` and `Input` streams.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Initial encoded frame width in pixels.
    #[prost(uint32, tag = "2")]
    pub width: u32,
    /// Initial encoded frame height in pixels.
    #[prost(uint32, tag = "3")]
    pub height: u32,
    /// Whether input control (`Input` stream) is permitted for this session.
    #[prost(bool, tag = "4")]
    pub allow_control: bool,
    /// Active video codec identifier (e.g. `"h264"`).
    #[prost(string, tag = "5")]
    pub codec: String,
}

/// Single PNG screenshot returned for [`ScreenSnapshotRequest`].
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenSnapshot {
    /// Image width in pixels.
    #[prost(uint32, tag = "1")]
    pub width: u32,
    /// Image height in pixels.
    #[prost(uint32, tag = "2")]
    pub height: u32,
    /// PNG-encoded image bytes.
    #[prost(bytes = "vec", tag = "3")]
    pub png_bytes: Vec<u8>,
}

/// Client viewport size hint used by the host for discrete downscale selection.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenViewportUpdate {
    /// Client viewport width in physical pixels.
    #[prost(uint32, tag = "1")]
    pub width: u32,
    /// Client viewport height in physical pixels.
    #[prost(uint32, tag = "2")]
    pub height: u32,
    /// Optional live screen mode override (`0` = keep current mode).
    #[prost(enumeration = "ScreenMode", tag = "3")]
    pub mode: i32,
}

/// Host cursor bitmap update (RGBA8 premultiplied/straight pixels + hotspot).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct CursorShape {
    /// Cache identifier for this cursor shape.
    #[prost(uint64, tag = "1")]
    pub cursor_id: u64,
    /// Cursor width in pixels.
    #[prost(uint32, tag = "2")]
    pub width: u32,
    /// Cursor height in pixels.
    #[prost(uint32, tag = "3")]
    pub height: u32,
    /// Hotspot X coordinate in pixels.
    #[prost(uint32, tag = "4")]
    pub hotspot_x: u32,
    /// Hotspot Y coordinate in pixels.
    #[prost(uint32, tag = "5")]
    pub hotspot_y: u32,
    /// Raw RGBA8 pixel buffer (`width * height * 4` bytes) when not cached by client.
    #[prost(bytes = "vec", tag = "6")]
    pub rgba_bytes: Vec<u8>,
}

/// Host-driven cursor position update (used when the host moves the pointer).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct CursorPosition {
    /// Cursor X coordinate relative to the captured source in physical pixels.
    #[prost(int32, tag = "1")]
    pub x: i32,
    /// Cursor Y coordinate relative to the captured source in physical pixels.
    #[prost(int32, tag = "2")]
    pub y: i32,
}

/// Host cursor visibility update.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct CursorVisibility {
    /// Whether the system cursor is currently visible.
    #[prost(bool, tag = "1")]
    pub visible: bool,
}

/// Notification that the screen session has stopped.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct ScreenStop {
    /// Human-readable stop reason (e.g. `"window closed"`, `"host disconnected"`).
    #[prost(string, tag = "1")]
    pub reason: String,
}

/// Request from an authorized admin client to toggle host privacy mode (black curtain + local input block).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PrivacyModeToggle {
    /// `true` to enable privacy mode, `false` to restore the physical screen and local input.
    #[prost(bool, tag = "1")]
    pub enabled: bool,
}

/// Host status update reporting whether privacy mode is currently active.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct PrivacyModeState {
    /// Whether the privacy curtain and local input lock are currently active.
    #[prost(bool, tag = "1")]
    pub active: bool,
    /// Optional human-readable detail (e.g. denial reason or emergency unlock notice).
    #[prost(string, tag = "2")]
    pub detail: String,
}

/// Typed `Screen` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScreenFrame {
    /// Initial stream open request.
    Open(ScreenOpen),
    /// Generic stream open acknowledgement (used for one-shot requests).
    Accepted(OpenAccepted),
    /// Stream open rejection.
    Rejected(OpenRejected),
    /// Available monitors and windows list.
    Sources(ScreenSourcesList),
    /// PNG snapshot response.
    Snapshot(ScreenSnapshot),
    /// Client viewport dimensions update.
    ViewportUpdate(ScreenViewportUpdate),
    /// Client request for an immediate H.264 IDR keyframe.
    RequestKeyframe,
    /// Cursor shape update or cache reference.
    CursorShape(CursorShape),
    /// Host-side cursor position update.
    CursorPos(CursorPosition),
    /// Cursor visibility change.
    CursorVisibility(CursorVisibility),
    /// Session stop notification or request.
    Stop(ScreenStop),
    /// Request host service to inject Secure Attention Sequence (`Ctrl+Alt+Del`, v0.4).
    SendSas,
    /// Toggle host privacy mode (admin + opt-in host config required, v0.6).
    SetPrivacyMode(PrivacyModeToggle),
    /// Host acknowledgement/notification of privacy mode state (v0.6).
    PrivacyState(PrivacyModeState),
    /// Clean stream close.
    Close,
}

impl ScreenFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Open(m) => encode_proto_frame(TAG_OPEN, m, MAX_SCREEN_FRAME, dst),
            Self::Accepted(m) => encode_proto_frame(TAG_ACCEPTED, m, MAX_SCREEN_FRAME, dst),
            Self::Rejected(m) => encode_proto_frame(TAG_REJECTED, m, MAX_SCREEN_FRAME, dst),
            Self::Sources(m) => encode_proto_frame(TAG_SOURCES, m, MAX_SCREEN_FRAME, dst),
            Self::Snapshot(m) => encode_proto_frame(TAG_SNAPSHOT, m, MAX_SCREEN_FRAME, dst),
            Self::ViewportUpdate(m) => {
                encode_proto_frame(TAG_VIEWPORT_UPDATE, m, MAX_SCREEN_FRAME, dst)
            }
            Self::RequestKeyframe => encode_frame(TAG_REQUEST_KEYFRAME, &[], MAX_SCREEN_FRAME, dst),
            Self::CursorShape(m) => encode_proto_frame(TAG_CURSOR_SHAPE, m, MAX_SCREEN_FRAME, dst),
            Self::CursorPos(m) => encode_proto_frame(TAG_CURSOR_POS, m, MAX_SCREEN_FRAME, dst),
            Self::CursorVisibility(m) => {
                encode_proto_frame(TAG_CURSOR_VISIBILITY, m, MAX_SCREEN_FRAME, dst)
            }
            Self::Stop(m) => encode_proto_frame(TAG_STOP, m, MAX_SCREEN_FRAME, dst),
            Self::SendSas => encode_frame(TAG_SEND_SAS, &[], MAX_SCREEN_FRAME, dst),
            Self::SetPrivacyMode(m) => {
                encode_proto_frame(TAG_SET_PRIVACY, m, MAX_SCREEN_FRAME, dst)
            }
            Self::PrivacyState(m) => {
                encode_proto_frame(TAG_PRIVACY_STATE, m, MAX_SCREEN_FRAME, dst)
            }
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_SCREEN_FRAME, dst),
        }
    }

    /// Encodes this frame into a fresh [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes a [`ScreenFrame`] from a [`RawFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_OPEN => Ok(Self::Open(decode_proto_payload(raw.payload)?)),
            TAG_ACCEPTED => Ok(Self::Accepted(decode_proto_payload(raw.payload)?)),
            TAG_REJECTED => Ok(Self::Rejected(decode_proto_payload(raw.payload)?)),
            TAG_SOURCES => Ok(Self::Sources(decode_proto_payload(raw.payload)?)),
            TAG_SNAPSHOT => Ok(Self::Snapshot(decode_proto_payload(raw.payload)?)),
            TAG_VIEWPORT_UPDATE => Ok(Self::ViewportUpdate(decode_proto_payload(raw.payload)?)),
            TAG_REQUEST_KEYFRAME => Ok(Self::RequestKeyframe),
            TAG_CURSOR_SHAPE => Ok(Self::CursorShape(decode_proto_payload(raw.payload)?)),
            TAG_CURSOR_POS => Ok(Self::CursorPos(decode_proto_payload(raw.payload)?)),
            TAG_CURSOR_VISIBILITY => Ok(Self::CursorVisibility(decode_proto_payload(raw.payload)?)),
            TAG_STOP => Ok(Self::Stop(decode_proto_payload(raw.payload)?)),
            TAG_SEND_SAS => Ok(Self::SendSas),
            TAG_SET_PRIVACY => Ok(Self::SetPrivacyMode(decode_proto_payload(raw.payload)?)),
            TAG_PRIVACY_STATE => Ok(Self::PrivacyState(decode_proto_payload(raw.payload)?)),
            TAG_CLOSE => Ok(Self::Close),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Screen,
                tag,
            }),
        }
    }

    /// Decodes a [`ScreenFrame`] directly from an encoded byte buffer.
    pub fn decode_bytes(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(buf, MAX_SCREEN_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }
}
