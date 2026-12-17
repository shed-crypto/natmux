//! Windows-specific native clipboard access and low-level keyboard capture hook (`WH_KEYBOARD_LL`).

#[cfg(windows)]
mod imp {
    use std::ptr;
    use std::sync::{Mutex, OnceLock};
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, Ordering};

    use tokio::sync::mpsc;
    use windows_sys::Win32::Foundation::{GetLastError, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_CONTROL, VK_MENU, VK_RCONTROL, VK_SHIFT,
    };
    use windows_sys::Win32::UI::Input::{
        GetRawInputData, HRAWINPUT, MOUSE_MOVE_ABSOLUTE, RAWINPUT, RAWINPUTDEVICE, RAWINPUTHEADER,
        RID_INPUT, RIDEV_INPUTSINK, RIM_TYPEMOUSE, RegisterRawInputDevices,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GA_ROOTOWNER, GWLP_WNDPROC, GetAncestor, GetForegroundWindow, GetMessageW, GetWindowRect,
        GetWindowThreadProcessId, HHOOK, HWND_MESSAGE, KBDLLHOOKSTRUCT, LLKHF_EXTENDED, MSG,
        SetCursorPos, SetWindowLongPtrW, SetWindowsHookExW, TranslateMessage,
        UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_INPUT, WM_KEYDOWN, WM_KEYUP,
        WM_MOUSEMOVE, WM_SYSKEYDOWN, WM_SYSKEYUP,
    };

    #[derive(Debug, Clone, Copy)]
    pub enum HookEvent {
        Key { hid_usage: u32, pressed: bool },
        Escaped,
    }

    const ESCAPE_RIGHT_CTRL: u8 = 0;
    const ESCAPE_CTRL_ALT_SHIFT_Z: u8 = 1;

    static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
    static RELATIVE_MOUSE_ACTIVE: AtomicBool = AtomicBool::new(false);
    static ACCUM_DX: AtomicI32 = AtomicI32::new(0);
    static ACCUM_DY: AtomicI32 = AtomicI32::new(0);
    static HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
    static HOOK_ERROR: AtomicU32 = AtomicU32::new(0);
    static ESCAPE_MODE: AtomicU8 = AtomicU8::new(ESCAPE_RIGHT_CTRL);
    static OUR_PID: AtomicU32 = AtomicU32::new(0);
    static WEBVIEW_PIDS: OnceLock<Mutex<Vec<u32>>> = OnceLock::new();
    static OUR_HWNDS: OnceLock<Mutex<Vec<isize>>> = OnceLock::new();
    static EVENT_TX: OnceLock<mpsc::UnboundedSender<HookEvent>> = OnceLock::new();

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    /// Returns the Windows clipboard sequence number without opening the clipboard.
    pub fn clipboard_sequence_number() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    /// Reads current UTF-8 text from the Windows system clipboard, if available.
    pub fn read_clipboard_text() -> Option<String> {
        unsafe {
            if OpenClipboard(ptr::null_mut()) == 0 {
                return None;
            }
            let _guard = ClipboardGuard;
            let handle = GetClipboardData(CF_UNICODETEXT as u32);
            if handle.is_null() {
                return None;
            }
            let ptr = GlobalLock(handle.cast()) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 1024 * 1024 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(handle.cast());
            Some(text)
        }
    }

    /// Writes UTF-8 text into the Windows system clipboard as `CF_UNICODETEXT`.
    pub fn write_clipboard_text(text: &str) -> Result<(), String> {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let bytes_len = wide.len() * std::mem::size_of::<u16>();
        unsafe {
            if OpenClipboard(ptr::null_mut()) == 0 {
                return Err("failed to open Windows clipboard".to_owned());
            }
            let _guard = ClipboardGuard;
            if EmptyClipboard() == 0 {
                return Err("failed to clear Windows clipboard".to_owned());
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes_len);
            if hmem.is_null() {
                return Err("GlobalAlloc failed for clipboard".to_owned());
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                return Err("GlobalLock failed for clipboard".to_owned());
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            let _ = GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT as u32, hmem).is_null() {
                return Err("SetClipboardData failed".to_owned());
            }
        }
        Ok(())
    }

    /// Starts the background `WH_KEYBOARD_LL` pump once and returns the event receiver.
    pub fn init_keyboard_hook() -> mpsc::UnboundedReceiver<HookEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        OUR_PID.store(std::process::id(), Ordering::Relaxed);
        let _ = EVENT_TX.set(tx);
        std::thread::Builder::new()
            .name("natmux-gui-kbd-hook".to_owned())
            .spawn(|| unsafe {
                let hmod = GetModuleHandleW(ptr::null());
                let hook: HHOOK =
                    SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0);
                if hook.is_null() {
                    HOOK_ERROR.store(GetLastError(), Ordering::Release);
                    return;
                }
                HOOK_INSTALLED.store(true, Ordering::Release);
                let mouse_hook: HHOOK =
                    SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), hmod, 0);
                let raw_hwnd = setup_raw_input_window(hmod);
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                if !raw_hwnd.is_null() {
                    let _ = DestroyWindow(raw_hwnd);
                }
                if !mouse_hook.is_null() {
                    let _ = UnhookWindowsHookEx(mouse_hook);
                }
                if !hook.is_null() {
                    let _ = UnhookWindowsHookEx(hook);
                }
            })
            .expect("spawn keyboard hook thread");
        rx
    }

    /// Records a WebView2 browser process ID so fullscreen/session/widget windows are recognized.
    pub fn set_webview_pid(pid: u32) {
        if pid == 0 {
            return;
        }
        let list = WEBVIEW_PIDS.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = list.lock()
            && !guard.contains(&pid)
        {
            guard.push(pid);
        }
    }

    /// Records a Tauri top-level window `HWND` so foreground checks always recognize it.
    pub fn add_window_hwnd(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        let list = OUR_HWNDS.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = list.lock()
            && !guard.contains(&hwnd)
        {
            guard.push(hwnd);
        }
    }

    /// Returns an error when the low-level keyboard hook could not be installed.
    pub fn keyboard_hook_status() -> Result<(), String> {
        if HOOK_INSTALLED.load(Ordering::Acquire) {
            return Ok(());
        }
        let code = HOOK_ERROR.load(Ordering::Acquire);
        if code != 0 {
            Err(format!("keyboard hook install failed (Win32 error {code})"))
        } else {
            Err("keyboard hook is still starting".to_owned())
        }
    }

    /// Updates whether the low-level keyboard hook is actively capturing keys and its escape mode.
    pub fn set_keyboard_capture(enabled: bool, escape_mode: &str) {
        let mode = if escape_mode == "ctrl_alt_shift_z" {
            ESCAPE_CTRL_ALT_SHIFT_Z
        } else {
            ESCAPE_RIGHT_CTRL
        };
        ESCAPE_MODE.store(mode, Ordering::Release);
        HOOK_ACTIVE.store(enabled, Ordering::Release);
    }

    /// Enables or disables Win32 Raw Input relative mouse capture (`MouseRel`).
    pub fn set_relative_mouse(enabled: bool) {
        RELATIVE_MOUSE_ACTIVE.store(enabled, Ordering::Release);
        if enabled {
            // Center the OS cursor inside our foreground window so clicks land on the canvas.
            unsafe {
                let fg = GetForegroundWindow();
                if !fg.is_null() {
                    let mut rc = RECT::default();
                    if GetWindowRect(fg, &mut rc) != 0 {
                        let cx = (rc.left + rc.right) / 2;
                        let cy = (rc.top + rc.bottom) / 2;
                        let _ = SetCursorPos(cx, cy);
                    }
                }
            }
        } else {
            ACCUM_DX.store(0, Ordering::Release);
            ACCUM_DY.store(0, Ordering::Release);
        }
    }

    /// Atomically drains accumulated relative mouse `(dx, dy)` deltas since the last poll.
    pub fn take_relative_mouse_delta() -> (i32, i32) {
        let dx = ACCUM_DX.swap(0, Ordering::AcqRel);
        let dy = ACCUM_DY.swap(0, Ordering::AcqRel);
        (dx, dy)
    }

    unsafe fn setup_raw_input_window(hmod: windows_sys::Win32::Foundation::HINSTANCE) -> HWND {
        let class_name: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                hmod,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            return ptr::null_mut();
        }
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, raw_input_wnd_proc as *const () as isize);
        }
        let rid = RAWINPUTDEVICE {
            usUsagePage: 0x01,
            usUsage: 0x02,
            dwFlags: RIDEV_INPUTSINK,
            hwndTarget: hwnd,
        };
        unsafe {
            let _ = RegisterRawInputDevices(&rid, 1, std::mem::size_of::<RAWINPUTDEVICE>() as u32);
        }
        hwnd
    }

    unsafe extern "system" fn raw_input_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_INPUT
            && RELATIVE_MOUSE_ACTIVE.load(Ordering::Acquire)
            && is_our_window_foreground()
        {
            let mut size: u32 = 0;
            let header_sz = std::mem::size_of::<RAWINPUTHEADER>() as u32;
            unsafe {
                GetRawInputData(
                    lparam as HRAWINPUT,
                    RID_INPUT,
                    ptr::null_mut(),
                    &mut size,
                    header_sz,
                );
            }
            if size > 0 && size <= 256 {
                let mut buf = [0u8; 256];
                let got = unsafe {
                    GetRawInputData(
                        lparam as HRAWINPUT,
                        RID_INPUT,
                        buf.as_mut_ptr().cast(),
                        &mut size,
                        header_sz,
                    )
                };
                if got != u32::MAX && got as usize >= std::mem::size_of::<RAWINPUT>() {
                    let raw = unsafe { &*(buf.as_ptr().cast::<RAWINPUT>()) };
                    if raw.header.dwType == RIM_TYPEMOUSE {
                        let mouse = unsafe { raw.data.mouse };
                        if (mouse.usFlags & MOUSE_MOVE_ABSOLUTE) == 0 {
                            if mouse.lLastX != 0 {
                                ACCUM_DX.fetch_add(mouse.lLastX, Ordering::Relaxed);
                            }
                            if mouse.lLastY != 0 {
                                ACCUM_DY.fetch_add(mouse.lLastY, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            return 0;
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    unsafe extern "system" fn ll_mouse_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0
            && (wparam as u32) == WM_MOUSEMOVE
            && RELATIVE_MOUSE_ACTIVE.load(Ordering::Acquire)
            && is_our_window_foreground()
        {
            return 1;
        }
        unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
    }

    fn pid_is_ours(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        if pid == OUR_PID.load(Ordering::Relaxed) {
            return true;
        }
        if let Some(list) = WEBVIEW_PIDS.get()
            && let Ok(guard) = list.lock()
        {
            return guard.contains(&pid);
        }
        false
    }

    fn hwnd_is_ours(hwnd: HWND) -> bool {
        if hwnd.is_null() {
            return false;
        }
        if let Some(list) = OUR_HWNDS.get()
            && let Ok(guard) = list.lock()
            && guard.contains(&(hwnd as isize))
        {
            return true;
        }
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }
        pid_is_ours(pid)
    }

    fn is_our_window_foreground() -> bool {
        let fg: HWND = unsafe { GetForegroundWindow() };
        if fg.is_null() {
            return false;
        }
        if hwnd_is_ours(fg) {
            return true;
        }
        let root: HWND = unsafe { GetAncestor(fg, GA_ROOTOWNER) };
        if !root.is_null() && root != fg && hwnd_is_ours(root) {
            return true;
        }
        false
    }

    unsafe extern "system" fn ll_keyboard_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && HOOK_ACTIVE.load(Ordering::Acquire) && is_our_window_foreground() {
            let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            let msg = wparam as u32;
            let pressed = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
            let released = matches!(msg, WM_KEYUP | WM_SYSKEYUP);
            if pressed || released {
                let esc_mode = ESCAPE_MODE.load(Ordering::Acquire);
                let extended = (kb.flags & LLKHF_EXTENDED) != 0;
                let is_right_ctrl_escape = esc_mode == ESCAPE_RIGHT_CTRL
                    && (kb.vkCode == VK_RCONTROL as u32
                        || (extended
                            && (kb.vkCode == VK_CONTROL as u32 || kb.scanCode == 0x1D)));
                let is_chord_escape = esc_mode == ESCAPE_CTRL_ALT_SHIFT_Z
                    && kb.vkCode == 0x5A /* 'Z' */
                    && unsafe {
                        GetAsyncKeyState(VK_CONTROL as i32) < 0
                            && GetAsyncKeyState(VK_MENU as i32) < 0
                            && GetAsyncKeyState(VK_SHIFT as i32) < 0
                    };
                if is_right_ctrl_escape || is_chord_escape {
                    if pressed {
                        HOOK_ACTIVE.store(false, Ordering::Release);
                        RELATIVE_MOUSE_ACTIVE.store(false, Ordering::Release);
                        ACCUM_DX.store(0, Ordering::Release);
                        ACCUM_DY.store(0, Ordering::Release);
                        if let Some(tx) = EVENT_TX.get() {
                            let _ = tx.send(HookEvent::Escaped);
                        }
                    }
                    return 1;
                }

                if let Some(hid) = vk_to_hid(kb.vkCode, (kb.flags & LLKHF_EXTENDED) != 0) {
                    if let Some(tx) = EVENT_TX.get() {
                        let _ = tx.send(HookEvent::Key {
                            hid_usage: hid,
                            pressed,
                        });
                    }
                    return 1;
                }
            }
        }
        unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
    }

    const fn vk_to_hid(vk: u32, extended: bool) -> Option<u32> {
        match vk {
            0x41..=0x5A => Some(0x04 + (vk - 0x41)),          // A..Z
            0x31..=0x39 => Some(0x1E + (vk - 0x31)),          // 1..9
            0x30 => Some(0x27),                               // 0
            0x0D => Some(if extended { 0x58 } else { 0x28 }), // Enter / NumpadEnter
            0x1B => Some(0x29),                               // Escape
            0x08 => Some(0x2A),                               // Backspace
            0x09 => Some(0x2B),                               // Tab
            0x20 => Some(0x2C),                               // Space
            0xBD => Some(0x2D),                               // -
            0xBB => Some(0x2E),                               // =
            0xDB => Some(0x2F),                               // [
            0xDD => Some(0x30),                               // ]
            0xDC => Some(0x31),                               // backslash
            0xBA => Some(0x33),                               // ;
            0xDE => Some(0x34),                               // '
            0xC0 => Some(0x35),                               // `
            0xBC => Some(0x36),                               // ,
            0xBE => Some(0x37),                               // .
            0xBF => Some(0x38),                               // /
            0x14 => Some(0x39),                               // CapsLock
            0x70..=0x7B => Some(0x3A + (vk - 0x70)),          // F1..F12
            0x2C => Some(0x46),                               // PrintScreen
            0x91 => Some(0x47),                               // ScrollLock
            0x13 => Some(0x48),                               // Pause
            0x2D => Some(0x49),                               // Insert
            0x24 => Some(0x4A),                               // Home
            0x21 => Some(0x4B),                               // PageUp
            0x2E => Some(0x4C),                               // Delete
            0x23 => Some(0x4D),                               // End
            0x22 => Some(0x4E),                               // PageDown
            0x27 => Some(0x4F),                               // Right
            0x25 => Some(0x50),                               // Left
            0x28 => Some(0x51),                               // Down
            0x26 => Some(0x52),                               // Up
            0x90 => Some(0x53),                               // NumLock
            0x6F => Some(0x54),                               // NumpadDivide
            0x6A => Some(0x55),                               // NumpadMultiply
            0x6D => Some(0x56),                               // NumpadSubtract
            0x6B => Some(0x57),                               // NumpadAdd
            0x61..=0x69 => Some(0x59 + (vk - 0x61)),          // Numpad 1..9
            0x60 => Some(0x62),                               // Numpad 0
            0x6E => Some(0x63),                               // NumpadDecimal
            0xA2 => Some(0xE0),                               // LCtrl
            0xA0 => Some(0xE1),                               // LShift
            0xA4 => Some(0xE2),                               // LAlt
            0x5B => Some(0xE3),                               // LWin
            0xA3 => Some(0xE4),                               // RCtrl
            0xA1 => Some(0xE5),                               // RShift
            0xA5 => Some(0xE6),                               // RAlt
            0x5C => Some(0xE7),                               // RWin
            0xAD => Some(0x7F),                               // VK_VOLUME_MUTE
            0xAF => Some(0x80),                               // VK_VOLUME_UP
            0xAE => Some(0x81),                               // VK_VOLUME_DOWN
            0xB0 => Some(0x100),                              // VK_MEDIA_NEXT_TRACK
            0xB1 => Some(0x101),                              // VK_MEDIA_PREV_TRACK
            0xB2 => Some(0x102),                              // VK_MEDIA_STOP
            0xB3 => Some(0x103),                              // VK_MEDIA_PLAY_PAUSE
            0xA6 => Some(0x104),                              // VK_BROWSER_BACK
            0xA7 => Some(0x105),                              // VK_BROWSER_FORWARD
            0xA8 => Some(0x106),                              // VK_BROWSER_REFRESH
            0xAC => Some(0x107),                              // VK_BROWSER_HOME
            0xB4 => Some(0x108),                              // VK_LAUNCH_MAIL
            0xB7 => Some(0x109),                              // VK_LAUNCH_APP2 (Calculator)
            0xB5 => Some(0x10A),                              // VK_LAUNCH_MEDIA_SELECT
            _ => None,
        }
    }
}

#[cfg(windows)]
pub use imp::{
    HookEvent, clipboard_sequence_number, init_keyboard_hook, keyboard_hook_status,
    read_clipboard_text, set_keyboard_capture, set_relative_mouse, set_webview_pid,
    add_window_hwnd, take_relative_mouse_delta, write_clipboard_text,
};

#[cfg(not(windows))]
mod imp {
    #[derive(Debug, Clone, Copy)]
    pub enum HookEvent {
        Key { hid_usage: u32, pressed: bool },
        Escaped,
    }
    pub fn clipboard_sequence_number() -> u32 {
        0
    }
    pub fn read_clipboard_text() -> Option<String> {
        None
    }
    pub fn write_clipboard_text(_text: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn init_keyboard_hook() -> tokio::sync::mpsc::UnboundedReceiver<HookEvent> {
        tokio::sync::mpsc::unbounded_channel().1
    }
    pub fn set_keyboard_capture(_enabled: bool, _escape_mode: &str) {}
    pub fn set_relative_mouse(_enabled: bool) {}
    pub fn take_relative_mouse_delta() -> (i32, i32) {
        (0, 0)
    }
    pub fn set_webview_pid(_pid: u32) {}
    pub fn add_window_hwnd(_hwnd: isize) {}
    pub fn keyboard_hook_status() -> Result<(), String> {
        Ok(())
    }
}

#[cfg(not(windows))]
pub use imp::{
    HookEvent, clipboard_sequence_number, init_keyboard_hook, keyboard_hook_status,
    read_clipboard_text, set_keyboard_capture, set_relative_mouse, set_webview_pid,
    add_window_hwnd, take_relative_mouse_delta, write_clipboard_text,
};
