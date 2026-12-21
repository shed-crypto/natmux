//! Unidirectional `Input` stream wire messages (`client -> host`).

use bytes::{Bytes, BytesMut};
use prost::Message;

use crate::constants::MAX_CONTROL_FRAME;
use crate::error::ProtoError;
use crate::framing::{RawFrame, decode_frame, encode_frame};
use crate::types::StreamType;
use crate::wire::{decode_proto_payload, encode_proto_frame, frame_to_bytes};

const TAG_HEADER: u8 = 0x01;
const TAG_KEY: u8 = 0x02;
const TAG_MOUSE_ABS: u8 = 0x03;
const TAG_MOUSE_BUTTON: u8 = 0x04;
const TAG_MOUSE_WHEEL: u8 = 0x05;
const TAG_LOCK_STATE: u8 = 0x06;
const TAG_RELEASE_ALL: u8 = 0x07;
const TAG_CLOSE: u8 = 0x08;
const TAG_MOUSE_REL: u8 = 0x09;
const TAG_TEXT_INPUT: u8 = 0x0A;

/// Datagram discriminator byte identifying a [`MouseRelDatagram`] payload (`v0.5`).
pub const INPUT_DATAGRAM_TAG: u8 = 0xB1;

/// Compact relative mouse movement datagram (`client -> host`) bypassing stream head-of-line blocking (`v0.5`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MouseRelDatagram {
    /// Active screen `session_id` returned by `ScreenAccepted`.
    #[prost(string, tag = "1")]
    pub session_id: String,
    /// Relative horizontal delta.
    #[prost(sint32, tag = "2")]
    pub dx: i32,
    /// Relative vertical delta.
    #[prost(sint32, tag = "3")]
    pub dy: i32,
}

impl MouseRelDatagram {
    /// Encodes this message as a QUIC datagram prefixed with [`INPUT_DATAGRAM_TAG`].
    #[must_use]
    pub fn encode_datagram(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(1 + self.encoded_len());
        buf.extend_from_slice(&[INPUT_DATAGRAM_TAG]);
        let _ = self.encode(&mut buf);
        buf.freeze()
    }

    /// Decodes a QUIC datagram payload prefixed with [`INPUT_DATAGRAM_TAG`].
    pub fn decode_datagram(raw: &[u8]) -> Result<Self, ProtoError> {
        let Some((&tag, rest)) = raw.split_first() else {
            return Err(ProtoError::Incomplete { needed: 1 });
        };
        if tag != INPUT_DATAGRAM_TAG {
            return Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Input,
                tag,
            });
        }
        Self::decode(rest).map_err(ProtoError::from)
    }
}

/// Initial binding frame sent by the client on a unidirectional `Input` stream.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct InputStreamHeader {
    /// Active screen `session_id` returned by `ScreenAccepted`.
    #[prost(string, tag = "1")]
    pub session_id: String,
}

/// Physical keyboard key transition (USB HID usage code).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct KeyEvent {
    /// USB HID Keyboard/Keypad page (0x07) usage code.
    #[prost(uint32, tag = "1")]
    pub hid_usage: u32,
    /// `true` for key down (including repeat), `false` for key up.
    #[prost(bool, tag = "2")]
    pub pressed: bool,
}

/// Absolute pointer coordinates normalized to `0..=65535` across the captured source.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MouseAbsEvent {
    /// Normalized X coordinate (`0..=65535`).
    #[prost(uint32, tag = "1")]
    pub x_norm: u32,
    /// Normalized Y coordinate (`0..=65535`).
    #[prost(uint32, tag = "2")]
    pub y_norm: u32,
}

/// Relative mouse movement delta in raw device units (`MOUSEEVENTF_MOVE`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MouseRelEvent {
    /// Relative horizontal delta.
    #[prost(sint32, tag = "1")]
    pub dx: i32,
    /// Relative vertical delta.
    #[prost(sint32, tag = "2")]
    pub dy: i32,
}

/// Mouse button press or release event.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MouseButtonEvent {
    /// 1-based button index (`1` = left, `2` = right, `3` = middle, `4` = back, `5` = forward).
    #[prost(uint32, tag = "1")]
    pub button: u32,
    /// `true` for button down, `false` for button up.
    #[prost(bool, tag = "2")]
    pub pressed: bool,
}

/// Two-axis mouse wheel scroll delta.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct MouseWheelEvent {
    /// Horizontal wheel delta (positive = right).
    #[prost(sint32, tag = "1")]
    pub delta_x: i32,
    /// Vertical wheel delta (positive = up, standard Win32 `WHEEL_DELTA` units).
    #[prost(sint32, tag = "2")]
    pub delta_y: i32,
}

/// Client lock key state synchronization sent on focus regain.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct LockStateEvent {
    /// Whether Caps Lock is active on the client.
    #[prost(bool, tag = "1")]
    pub caps_lock: bool,
    /// Whether Num Lock is active on the client.
    #[prost(bool, tag = "2")]
    pub num_lock: bool,
    /// Whether Scroll Lock is active on the client.
    #[prost(bool, tag = "3")]
    pub scroll_lock: bool,
}

/// Unicode text sequence to inject as keystrokes (`client -> host`, `v0.6`).
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct TextInputEvent {
    /// UTF-8 text to type via Unicode key injection.
    #[prost(string, tag = "1")]
    pub text: String,
}

/// Typed `Input` stream frame envelope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum InputFrame {
    /// Stream-to-session binding header.
    Header(InputStreamHeader),
    /// Physical key press/release.
    Key(KeyEvent),
    /// Normalized absolute pointer position.
    MouseAbs(MouseAbsEvent),
    /// Relative mouse movement delta (`v0.4`).
    MouseRel(MouseRelEvent),
    /// Mouse button press/release.
    MouseButton(MouseButtonEvent),
    /// Mouse wheel scroll event.
    MouseWheel(MouseWheelEvent),
    /// Keyboard lock state synchronization.
    LockState(LockStateEvent),
    /// Unicode text injected as keystrokes (`v0.6`).
    TextInput(TextInputEvent),
    /// Release all currently pressed keys and mouse buttons.
    ReleaseAll,
    /// Clean stream close.
    Close,
}

impl InputFrame {
    /// Encodes this frame into `dst` with `[tag: u8][len: u32 LE][payload]`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), ProtoError> {
        match self {
            Self::Header(m) => encode_proto_frame(TAG_HEADER, m, MAX_CONTROL_FRAME, dst),
            Self::Key(m) => encode_proto_frame(TAG_KEY, m, MAX_CONTROL_FRAME, dst),
            Self::MouseAbs(m) => encode_proto_frame(TAG_MOUSE_ABS, m, MAX_CONTROL_FRAME, dst),
            Self::MouseRel(m) => encode_proto_frame(TAG_MOUSE_REL, m, MAX_CONTROL_FRAME, dst),
            Self::MouseButton(m) => encode_proto_frame(TAG_MOUSE_BUTTON, m, MAX_CONTROL_FRAME, dst),
            Self::MouseWheel(m) => encode_proto_frame(TAG_MOUSE_WHEEL, m, MAX_CONTROL_FRAME, dst),
            Self::LockState(m) => encode_proto_frame(TAG_LOCK_STATE, m, MAX_CONTROL_FRAME, dst),
            Self::TextInput(m) => encode_proto_frame(TAG_TEXT_INPUT, m, MAX_CONTROL_FRAME, dst),
            Self::ReleaseAll => encode_frame(TAG_RELEASE_ALL, &[], MAX_CONTROL_FRAME, dst),
            Self::Close => encode_frame(TAG_CLOSE, &[], MAX_CONTROL_FRAME, dst),
        }
    }

    /// Encodes this frame into a fresh [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes, ProtoError> {
        frame_to_bytes(|dst| self.encode(dst))
    }

    /// Decodes an [`InputFrame`] from a [`RawFrame`].
    pub fn from_raw(raw: RawFrame) -> Result<Self, ProtoError> {
        match raw.tag {
            TAG_HEADER => Ok(Self::Header(decode_proto_payload(raw.payload)?)),
            TAG_KEY => Ok(Self::Key(decode_proto_payload(raw.payload)?)),
            TAG_MOUSE_ABS => Ok(Self::MouseAbs(decode_proto_payload(raw.payload)?)),
            TAG_MOUSE_REL => Ok(Self::MouseRel(decode_proto_payload(raw.payload)?)),
            TAG_MOUSE_BUTTON => Ok(Self::MouseButton(decode_proto_payload(raw.payload)?)),
            TAG_MOUSE_WHEEL => Ok(Self::MouseWheel(decode_proto_payload(raw.payload)?)),
            TAG_LOCK_STATE => Ok(Self::LockState(decode_proto_payload(raw.payload)?)),
            TAG_TEXT_INPUT => Ok(Self::TextInput(decode_proto_payload(raw.payload)?)),
            TAG_RELEASE_ALL => Ok(Self::ReleaseAll),
            TAG_CLOSE => Ok(Self::Close),
            tag => Err(ProtoError::UnknownFrameTag {
                stream: StreamType::Input,
                tag,
            }),
        }
    }

    /// Decodes an [`InputFrame`] directly from an encoded byte buffer.
    pub fn decode_bytes(buf: &mut BytesMut) -> Result<Option<Self>, ProtoError> {
        let Some(raw) = decode_frame(buf, MAX_CONTROL_FRAME)? else {
            return Ok(None);
        };
        Self::from_raw(raw).map(Some)
    }
}
