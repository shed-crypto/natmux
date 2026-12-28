//! Scancode-based keyboard and absolute mouse input injection with stuck-key tracking.

use std::collections::HashSet;

use natmux_proto::wire::input::{InputFrame, KeyEvent, MouseAbsEvent, MouseButtonEvent};

/// Mapped Windows Set-1 hardware scan code and extended-key flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedScanCode {
    /// Hardware scan code passed to `KEYBDINPUT::wScan`.
    pub scan: u16,
    /// Whether `KEYEVENTF_EXTENDEDKEY` must be set.
    pub extended: bool,
}

/// Mapped Windows input key: either a Set-1 hardware scan code or an extended virtual key (media/service keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappedKey {
    /// Hardware scan code passed to `KEYBDINPUT::wScan`.
    ScanCode(MappedScanCode),
    /// Virtual-key code passed to `KEYBDINPUT::wVk` (used for media/volume/browser keys).
    VirtualKey {
        /// Windows virtual-key code (`VK_*`).
        vk: u16,
        /// Whether `KEYEVENTF_EXTENDEDKEY` must be set.
        extended: bool,
    },
}

/// Maps a USB HID usage (or natmux extended media usage) to a [`MappedKey`].
#[must_use]
pub const fn hid_usage_to_mapped_key(hid_usage: u32) -> Option<MappedKey> {
    if let Some(sc) = hid_usage_to_scancode(hid_usage) {
        return Some(MappedKey::ScanCode(sc));
    }
    let vk = match hid_usage {
        0x7F => 0xAD,  // VK_VOLUME_MUTE
        0x80 => 0xAF,  // VK_VOLUME_UP
        0x81 => 0xAE,  // VK_VOLUME_DOWN
        0x100 => 0xB0, // VK_MEDIA_NEXT_TRACK
        0x101 => 0xB1, // VK_MEDIA_PREV_TRACK
        0x102 => 0xB2, // VK_MEDIA_STOP
        0x103 => 0xB3, // VK_MEDIA_PLAY_PAUSE
        0x104 => 0xA6, // VK_BROWSER_BACK
        0x105 => 0xA7, // VK_BROWSER_FORWARD
        0x106 => 0xA8, // VK_BROWSER_REFRESH
        0x107 => 0xAC, // VK_BROWSER_HOME
        0x108 => 0xB4, // VK_LAUNCH_MAIL
        0x109 => 0xB7, // VK_LAUNCH_APP2
        0x10A => 0xB5, // VK_LAUNCH_MEDIA_SELECT
        _ => return None,
    };
    Some(MappedKey::VirtualKey { vk, extended: true })
}

/// Maps a USB HID Keyboard/Keypad page (0x07) usage code to a Windows Set-1 scan code.
#[must_use]
pub const fn hid_usage_to_scancode(hid_usage: u32) -> Option<MappedScanCode> {
    let (scan, extended) = match hid_usage {
        // Letters A..Z (0x04..=0x1D)
        0x04 => (0x1E, false),
        0x05 => (0x30, false),
        0x06 => (0x2E, false),
        0x07 => (0x20, false),
        0x08 => (0x12, false),
        0x09 => (0x21, false),
        0x0A => (0x22, false),
        0x0B => (0x23, false),
        0x0C => (0x17, false),
        0x0D => (0x24, false),
        0x0E => (0x25, false),
        0x0F => (0x26, false),
        0x10 => (0x32, false),
        0x11 => (0x31, false),
        0x12 => (0x18, false),
        0x13 => (0x19, false),
        0x14 => (0x10, false),
        0x15 => (0x13, false),
        0x16 => (0x1F, false),
        0x17 => (0x14, false),
        0x18 => (0x16, false),
        0x19 => (0x2F, false),
        0x1A => (0x11, false),
        0x1B => (0x2D, false),
        0x1C => (0x15, false),
        0x1D => (0x2C, false),
        // Digits 1..0 (0x1E..=0x27)
        0x1E => (0x02, false),
        0x1F => (0x03, false),
        0x20 => (0x04, false),
        0x21 => (0x05, false),
        0x22 => (0x06, false),
        0x23 => (0x07, false),
        0x24 => (0x08, false),
        0x25 => (0x09, false),
        0x26 => (0x0A, false),
        0x27 => (0x0B, false),
        // Editing & punctuation
        0x28 => (0x1C, false),        // Enter
        0x29 => (0x01, false),        // Escape
        0x2A => (0x0E, false),        // Backspace
        0x2B => (0x0F, false),        // Tab
        0x2C => (0x39, false),        // Space
        0x2D => (0x0C, false),        // -
        0x2E => (0x0D, false),        // =
        0x2F => (0x1A, false),        // [
        0x30 => (0x1B, false),        // ]
        0x31 | 0x32 => (0x2B, false), // \ / Non-US #
        0x33 => (0x27, false),        // ;
        0x34 => (0x28, false),        // '
        0x35 => (0x29, false),        // `
        0x36 => (0x33, false),        // ,
        0x37 => (0x34, false),        // .
        0x38 => (0x35, false),        // /
        0x39 => (0x3A, false),        // CapsLock
        // Function keys F1..F12
        0x3A => (0x3B, false),
        0x3B => (0x3C, false),
        0x3C => (0x3D, false),
        0x3D => (0x3E, false),
        0x3E => (0x3F, false),
        0x3F => (0x40, false),
        0x40 => (0x41, false),
        0x41 => (0x42, false),
        0x42 => (0x43, false),
        0x43 => (0x44, false),
        0x44 => (0x57, false),
        0x45 => (0x58, false),
        // System & Navigation (extended)
        0x46 => (0x37, true),  // PrintScreen
        0x47 => (0x46, false), // ScrollLock
        0x49 => (0x52, true),  // Insert
        0x4A => (0x47, true),  // Home
        0x4B => (0x49, true),  // PageUp
        0x4C => (0x53, true),  // Delete
        0x4D => (0x4F, true),  // End
        0x4E => (0x51, true),  // PageDown
        0x4F => (0x4D, true),  // ArrowRight
        0x50 => (0x4B, true),  // ArrowLeft
        0x51 => (0x50, true),  // ArrowDown
        0x52 => (0x48, true),  // ArrowUp
        // Numpad
        0x53 => (0x45, false), // NumLock
        0x54 => (0x35, true),  // Numpad /
        0x55 => (0x37, false), // Numpad *
        0x56 => (0x4A, false), // Numpad -
        0x57 => (0x4E, false), // Numpad +
        0x58 => (0x1C, true),  // Numpad Enter
        0x59 => (0x4F, false), // Numpad 1
        0x5A => (0x50, false), // Numpad 2
        0x5B => (0x51, false), // Numpad 3
        0x5C => (0x4B, false), // Numpad 4
        0x5D => (0x4C, false), // Numpad 5
        0x5E => (0x4D, false), // Numpad 6
        0x5F => (0x47, false), // Numpad 7
        0x60 => (0x48, false), // Numpad 8
        0x61 => (0x49, false), // Numpad 9
        0x62 => (0x52, false), // Numpad 0
        0x63 => (0x53, false), // Numpad .
        0x64 => (0x56, false), // Non-US \
        0x65 => (0x5D, true),  // Application / Menu
        // Modifiers
        0xE0 => (0x1D, false), // Left Ctrl
        0xE1 => (0x2A, false), // Left Shift
        0xE2 => (0x38, false), // Left Alt
        0xE3 => (0x5B, true),  // Left Meta / Win
        0xE4 => (0x1D, true),  // Right Ctrl
        0xE5 => (0x36, false), // Right Shift
        0xE6 => (0x38, true),  // Right Alt
        0xE7 => (0x5C, true),  // Right Meta / Win
        _ => return None,
    };
    Some(MappedScanCode { scan, extended })
}

/// Stateful host input injector that tracks pressed keys/buttons so disconnects never leave stuck input.
#[derive(Debug, Default)]
pub struct InputInjector {
    pressed_keys: HashSet<u32>,
    pressed_buttons: HashSet<u32>,
}

impl InputInjector {
    /// Creates a new [`InputInjector`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies a decoded [`InputFrame`] to the host desktop session.
    pub fn apply(&mut self, frame: InputFrame, monitor_rect: (i32, i32, u32, u32)) {
        #[cfg(windows)]
        {
            let _ = crate::service::switch_to_active_input_desktop();
        }
        match frame {
            InputFrame::Key(ev) => self.inject_key(ev),
            InputFrame::MouseAbs(ev) => self.inject_mouse_abs(ev, monitor_rect),
            InputFrame::MouseRel(ev) => platform::send_mouse_rel(ev.dx, ev.dy),
            InputFrame::MouseButton(ev) => self.inject_mouse_button(ev),
            InputFrame::MouseWheel(ev) => platform::send_mouse_wheel(ev.delta_x, ev.delta_y),
            InputFrame::LockState(ev) => platform::sync_lock_state(ev),
            InputFrame::TextInput(ev) => platform::send_text_input(&ev.text),
            InputFrame::ReleaseAll | InputFrame::Close => self.release_all(),
            InputFrame::Header(_) => {}
        }
    }

    /// Releases every currently held key and mouse button tracked by this injector.
    pub fn release_all(&mut self) {
        for hid in self.pressed_keys.drain() {
            if let Some(mapped) = hid_usage_to_mapped_key(hid) {
                platform::send_mapped_key(mapped, false);
            }
        }
        for button in self.pressed_buttons.drain() {
            platform::send_mouse_button(button, false);
        }
    }

    fn inject_key(&mut self, ev: KeyEvent) {
        let Some(mapped) = hid_usage_to_mapped_key(ev.hid_usage) else {
            return;
        };
        if ev.pressed {
            self.pressed_keys.insert(ev.hid_usage);
        } else {
            self.pressed_keys.remove(&ev.hid_usage);
        }
        platform::send_mapped_key(mapped, ev.pressed);
    }

    fn inject_mouse_abs(&mut self, ev: MouseAbsEvent, monitor_rect: (i32, i32, u32, u32)) {
        platform::send_mouse_abs(ev.x_norm, ev.y_norm, monitor_rect);
    }

    fn inject_mouse_button(&mut self, ev: MouseButtonEvent) {
        if !(1..=5).contains(&ev.button) {
            return;
        }
        if ev.pressed {
            self.pressed_buttons.insert(ev.button);
        } else {
            self.pressed_buttons.remove(&ev.button);
        }
        platform::send_mouse_button(ev.button, ev.pressed);
    }
}

impl Drop for InputInjector {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(windows)]
mod platform {
    use std::mem::size_of;

    use natmux_proto::constants::MAX_TEXT_INPUT_BYTES;
    use natmux_proto::wire::input::LockStateEvent;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE,
        MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP,
        MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
        MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN,
        MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VK_CAPITAL, VK_NUMLOCK, VK_RETURN, VK_SCROLL,
        VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    use super::{MappedKey, MappedScanCode};

    pub fn send_mapped_key(key: MappedKey, pressed: bool) {
        match key {
            MappedKey::ScanCode(sc) => send_key_scancode(sc, pressed),
            MappedKey::VirtualKey { vk, extended } => {
                let mut flags = Default::default();
                if extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                if !pressed {
                    flags |= KEYEVENTF_KEYUP;
                }
                let input = INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: windows_sys::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY::from(
                                vk,
                            ),
                            wScan: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                };
                unsafe {
                    SendInput(1, &input, size_of::<INPUT>() as i32);
                }
            }
        }
    }

    pub fn send_key_scancode(sc: MappedScanCode, pressed: bool) {
        let mut flags = KEYEVENTF_SCANCODE;
        if sc.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if !pressed {
            flags |= KEYEVENTF_KEYUP;
        }
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: sc.scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(1, &input, size_of::<INPUT>() as i32);
        }
    }

    pub fn send_mouse_abs(x_norm: u32, y_norm: u32, monitor_rect: (i32, i32, u32, u32)) {
        let (mon_x, mon_y, mon_w, mon_h) = monitor_rect;
        if mon_w == 0 || mon_h == 0 {
            return;
        }
        let target_px_x =
            mon_x + ((i64::from(x_norm.min(65535)) * i64::from(mon_w)) / 65535) as i32;
        let target_px_y =
            mon_y + ((i64::from(y_norm.min(65535)) * i64::from(mon_h)) / 65535) as i32;

        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
        let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);

        let abs_x =
            (((i64::from(target_px_x - vx) * 65535) / i64::from(vw)).clamp(0, 65535)) as i32;
        let abs_y =
            (((i64::from(target_px_y - vy) * 65535) / i64::from(vh)).clamp(0, 65535)) as i32;

        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: abs_x,
                    dy: abs_y,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(1, &input, size_of::<INPUT>() as i32);
        }
    }

    pub fn send_mouse_rel(dx: i32, dy: i32) {
        if dx == 0 && dy == 0 {
            return;
        }
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx,
                    dy,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(1, &input, size_of::<INPUT>() as i32);
        }
    }

    pub fn send_mouse_button(button: u32, pressed: bool) {
        let (flags, data) = match (button, pressed) {
            (1, true) => (MOUSEEVENTF_LEFTDOWN, 0),
            (1, false) => (MOUSEEVENTF_LEFTUP, 0),
            (2, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
            (2, false) => (MOUSEEVENTF_RIGHTUP, 0),
            (3, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
            (3, false) => (MOUSEEVENTF_MIDDLEUP, 0),
            (4, true) => (MOUSEEVENTF_XDOWN, 1),
            (4, false) => (MOUSEEVENTF_XUP, 1),
            (5, true) => (MOUSEEVENTF_XDOWN, 2),
            (5, false) => (MOUSEEVENTF_XUP, 2),
            _ => return,
        };
        let input = INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: 0,
                    dy: 0,
                    mouseData: data,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe {
            SendInput(1, &input, size_of::<INPUT>() as i32);
        }
    }

    pub fn send_mouse_wheel(delta_x: i32, delta_y: i32) {
        if delta_y != 0 {
            let input = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: delta_y as u32,
                        dwFlags: MOUSEEVENTF_WHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            unsafe {
                SendInput(1, &input, size_of::<INPUT>() as i32);
            }
        }
        if delta_x != 0 {
            let input = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: delta_x as u32,
                        dwFlags: MOUSEEVENTF_HWHEEL,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            unsafe {
                SendInput(1, &input, size_of::<INPUT>() as i32);
            }
        }
    }

    pub fn sync_lock_state(ev: LockStateEvent) {
        toggle_if_needed(VK_CAPITAL as i32, 0x3A, ev.caps_lock);
        toggle_if_needed(VK_NUMLOCK as i32, 0x45, ev.num_lock);
        toggle_if_needed(VK_SCROLL as i32, 0x46, ev.scroll_lock);
    }

    pub fn send_text_input(text: &str) {
        if text.is_empty() || text.len() > MAX_TEXT_INPUT_BYTES {
            return;
        }
        let mut batch: Vec<INPUT> = Vec::with_capacity(64);
        let flush = |buf: &mut Vec<INPUT>| {
            if !buf.is_empty() {
                unsafe {
                    SendInput(buf.len() as u32, buf.as_ptr(), size_of::<INPUT>() as i32);
                }
                buf.clear();
            }
        };
        let push_vk = |buf: &mut Vec<INPUT>, vk: u16| {
            for flags in [Default::default(), KEYEVENTF_KEYUP] {
                buf.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: vk,
                            wScan: 0,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        };
        let push_unicode = |buf: &mut Vec<INPUT>, unit: u16| {
            for flags in [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP] {
                buf.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: 0,
                            wScan: unit,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        };

        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                push_vk(&mut batch, VK_RETURN);
            } else if ch == '\n' {
                push_vk(&mut batch, VK_RETURN);
            } else if ch == '\t' {
                push_vk(&mut batch, VK_TAB);
            } else {
                let mut utf16 = [0u16; 2];
                for &mut unit in ch.encode_utf16(&mut utf16) {
                    push_unicode(&mut batch, unit);
                }
            }
            if batch.len() >= 60 {
                flush(&mut batch);
            }
        }
        flush(&mut batch);
    }

    fn toggle_if_needed(vk: i32, scan: u16, desired: bool) {
        let current = (unsafe { GetKeyState(vk) } & 0x0001) != 0;
        if current != desired {
            let sc = MappedScanCode {
                scan,
                extended: false,
            };
            send_key_scancode(sc, true);
            send_key_scancode(sc, false);
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use natmux_proto::wire::input::LockStateEvent;

    use super::{MappedKey, MappedScanCode};

    pub fn send_mapped_key(_key: MappedKey, _pressed: bool) {}
    #[allow(dead_code)]
    pub fn send_key_scancode(_sc: MappedScanCode, _pressed: bool) {}
    pub fn send_mouse_abs(_x_norm: u32, _y_norm: u32, _monitor_rect: (i32, i32, u32, u32)) {}
    pub fn send_mouse_rel(_dx: i32, _dy: i32) {}
    pub fn send_mouse_button(_button: u32, _pressed: bool) {}
    pub fn send_mouse_wheel(_delta_x: i32, _delta_y: i32) {}
    pub fn sync_lock_state(_ev: LockStateEvent) {}
    pub fn send_text_input(_text: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_mapping_distinguishes_extended_and_regular_scancodes() {
        assert_eq!(
            hid_usage_to_scancode(0x04),
            Some(MappedScanCode {
                scan: 0x1E,
                extended: false
            })
        );
        assert_eq!(
            hid_usage_to_scancode(0x4F),
            Some(MappedScanCode {
                scan: 0x4D,
                extended: true
            })
        );
        assert_eq!(
            hid_usage_to_scancode(0x58),
            Some(MappedScanCode {
                scan: 0x1C,
                extended: true
            })
        );
        assert_eq!(
            hid_usage_to_scancode(0xE4),
            Some(MappedScanCode {
                scan: 0x1D,
                extended: true
            })
        );
        assert_eq!(hid_usage_to_scancode(0xFFFF), None);
    }

    #[test]
    fn hid_mapping_supports_volume_and_media_keys() {
        assert_eq!(
            hid_usage_to_mapped_key(0x7F),
            Some(MappedKey::VirtualKey {
                vk: 0xAD,
                extended: true
            })
        );
        assert_eq!(
            hid_usage_to_mapped_key(0x80),
            Some(MappedKey::VirtualKey {
                vk: 0xAF,
                extended: true
            })
        );
        assert_eq!(
            hid_usage_to_mapped_key(0x81),
            Some(MappedKey::VirtualKey {
                vk: 0xAE,
                extended: true
            })
        );
        assert_eq!(
            hid_usage_to_mapped_key(0x103),
            Some(MappedKey::VirtualKey {
                vk: 0xB3,
                extended: true
            })
        );
    }
}
