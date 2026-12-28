//! Opt-in privacy mode ("black curtain" + local physical input block with emergency unlock).
//!
//! Safety guarantees:
//! - Requires both `Role::Admin` AND `screen.allow_privacy_mode = true` in `host.toml` (`false` by default).
//! - Always passes through injected events (`LLKHF_INJECTED` / `LLMHF_INJECTED`) so the remote admin
//!   never locks themselves out.
//! - Uses `WDA_EXCLUDEFROMCAPTURE` so the black curtain hides the physical screen while remote screen
//!   capture continues unobstructed.
//! - Local operator can always unlock immediately via `Ctrl+Alt+Del`, `Win+L`, or `Ctrl+Alt+Shift+P`.
//! - RAII [`PrivacyModeGuard`] tears down the curtain and hooks automatically on disconnect or exit.

use natmux_proto::{ErrorCode, Role};
use tokio::sync::watch;

/// Verifies whether `role` is permitted to activate privacy mode under `allow_privacy_mode`.
pub fn check_privacy_mode_policy(
    allow_privacy_mode: bool,
    role: Role,
) -> Result<(), (ErrorCode, String)> {
    if !allow_privacy_mode {
        return Err((
            ErrorCode::Forbidden,
            "privacy mode is disabled in host.toml ([screen] allow_privacy_mode = false)"
                .to_owned(),
        ));
    }
    if role != Role::Admin {
        return Err((
            ErrorCode::Forbidden,
            format!("privacy mode requires role `admin` (current role: `{role}`)"),
        ));
    }
    Ok(())
}

/// Returns `true` for the emergency local unlock hotkey `Ctrl+Alt+Shift+P`.
#[must_use]
pub const fn is_emergency_escape_combo(ctrl: bool, alt: bool, shift: bool, vk: u32) -> bool {
    ctrl && alt && shift && vk == 0x50
}

/// RAII handle owning the active privacy curtain window and low-level local input hooks.
pub struct PrivacyModeGuard {
    #[cfg(windows)]
    inner: Option<win::PrivacyHandle>,
}

impl PrivacyModeGuard {
    /// Activates privacy mode and returns the guard alongside a watch channel that turns `true`
    /// if the local operator triggers the emergency unlock shortcut (`Ctrl+Alt+Shift+P`).
    pub fn activate() -> Result<(Self, watch::Receiver<bool>), (ErrorCode, String)> {
        #[cfg(windows)]
        {
            let (inner, escaped_rx) = win::activate()?;
            Ok((Self { inner: Some(inner) }, escaped_rx))
        }
        #[cfg(not(windows))]
        {
            Err((
                ErrorCode::Unsupported,
                "privacy mode is currently supported on Windows hosts".to_owned(),
            ))
        }
    }
}

impl Drop for PrivacyModeGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(handle) = self.inner.take() {
            win::deactivate(handle);
        }
    }
}

#[cfg(windows)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::thread::JoinHandle;

    use natmux_proto::ErrorCode;
    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BLACK_BRUSH, BeginPaint, DT_CENTER, DT_SINGLELINE, DT_VCENTER, DrawTextW, EndPaint,
        GetStockObject, InvalidateRect, PAINTSTRUCT, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetMessageW, GetSystemMetrics, HHOOK, KBDLLHOOKSTRUCT, LLKHF_INJECTED, LLMHF_INJECTED, MSG,
        MSLLHOOKSTRUCT, PostMessageW, PostQuitMessage, PostThreadMessageW, RegisterClassW,
        SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOWNA,
        SetWindowDisplayAffinity, SetWindowsHookExW, ShowWindow, TranslateMessage,
        UnhookWindowsHookEx, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_CLOSE, WM_DESTROY, WM_KEYDOWN,
        WM_PAINT, WM_QUIT, WM_SYSKEYDOWN, WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    const CURTAIN_TEXT: &str =
        "Remote admin session in progress — Press Ctrl+Alt+Del or Ctrl+Alt+Shift+P to unlock";

    static CURTAIN_GEN: AtomicU64 = AtomicU64::new(0);
    static CURTAIN_CLAIMED: AtomicBool = AtomicBool::new(false);
    static HOOK_ACTIVE: AtomicBool = AtomicBool::new(false);
    static CURTAIN_THREAD_ID: AtomicU32 = AtomicU32::new(0);
    static CURTAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static ESCAPE_TX: OnceLock<Mutex<Option<watch::Sender<bool>>>> = OnceLock::new();

    pub struct PrivacyHandle {
        gen_id: u64,
        hwnd: isize,
        thread_id: u32,
        join: Option<JoinHandle<()>>,
    }

    pub fn activate() -> Result<(PrivacyHandle, watch::Receiver<bool>), (ErrorCode, String)> {
        if CURTAIN_CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err((
                ErrorCode::Busy,
                "privacy mode is already active on this host".to_owned(),
            ));
        }
        let gen_id = CURTAIN_GEN.fetch_add(1, Ordering::AcqRel) + 1;

        let (escaped_tx, escaped_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(isize, u32), String>>(1);

        let slot = ESCAPE_TX.get_or_init(|| Mutex::new(None));
        *slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(escaped_tx);

        let join = match std::thread::Builder::new()
            .name("natmux-privacy-curtain".to_owned())
            .spawn(move || run_curtain_thread(ready_tx))
        {
            Ok(j) => j,
            Err(e) => {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                CURTAIN_CLAIMED.store(false, Ordering::Release);
                return Err((
                    ErrorCode::Internal,
                    format!("failed to spawn privacy curtain thread: {e}"),
                ));
            }
        };

        match ready_rx.recv() {
            Ok(Ok((hwnd, thread_id))) => Ok((
                PrivacyHandle {
                    gen_id,
                    hwnd,
                    thread_id,
                    join: Some(join),
                },
                escaped_rx,
            )),
            Ok(Err(msg)) => {
                let _ = join.join();
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                CURTAIN_CLAIMED.store(false, Ordering::Release);
                Err((ErrorCode::Internal, msg))
            }
            Err(_) => {
                let _ = join.join();
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                CURTAIN_CLAIMED.store(false, Ordering::Release);
                Err((
                    ErrorCode::Internal,
                    "privacy curtain thread exited before initialization".to_owned(),
                ))
            }
        }
    }

    pub fn deactivate(mut handle: PrivacyHandle) {
        let is_current = CURTAIN_GEN.load(Ordering::Acquire) == handle.gen_id;
        if is_current {
            HOOK_ACTIVE.store(false, Ordering::Release);
            if handle.hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(handle.hwnd as HWND, WM_CLOSE, 0, 0);
                }
            } else if handle.thread_id != 0 {
                unsafe {
                    let _ = PostThreadMessageW(handle.thread_id, WM_QUIT, 0, 0);
                }
            }
        }
        if let Some(join) = handle.join.take() {
            let _ = join.join();
        }
        if is_current {
            if let Some(slot) = ESCAPE_TX.get() {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
            CURTAIN_CLAIMED.store(false, Ordering::Release);
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn signal_escape() {
        HOOK_ACTIVE.store(false, Ordering::Release);
        if let Some(slot) = ESCAPE_TX.get()
            && let Some(tx) = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
        {
            let _ = tx.send(true);
        }
        let hwnd = CURTAIN_HWND.load(Ordering::Acquire);
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0);
            }
        } else {
            let tid = CURTAIN_THREAD_ID.load(Ordering::Acquire);
            if tid != 0 {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, 0, 0);
                }
            }
        }
    }

    unsafe extern "system" fn keyboard_hook_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && HOOK_ACTIVE.load(Ordering::Acquire) {
            let kb = unsafe { &*(lparam as *const KBDLLHOOKSTRUCT) };
            // Always allow injected (remote admin) keyboard events through.
            if (kb.flags & LLKHF_INJECTED) != 0 {
                return unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) };
            }
            let msg = wparam as u32;
            if msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN {
                let ctrl = unsafe { GetAsyncKeyState(i32::from(VK_CONTROL)) } < 0;
                let alt = unsafe { GetAsyncKeyState(i32::from(VK_MENU)) } < 0;
                let shift = unsafe { GetAsyncKeyState(i32::from(VK_SHIFT)) } < 0;
                if super::is_emergency_escape_combo(ctrl, alt, shift, kb.vkCode) {
                    signal_escape();
                    return 1;
                }
                let win = unsafe { GetAsyncKeyState(i32::from(VK_LWIN)) } < 0
                    || unsafe { GetAsyncKeyState(i32::from(VK_RWIN)) } < 0;
                if win && kb.vkCode == 0x4C {
                    signal_escape();
                    return unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) };
                }
            }
            return 1;
        }
        unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
    }

    unsafe extern "system" fn mouse_hook_proc(
        code: i32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if code >= 0 && HOOK_ACTIVE.load(Ordering::Acquire) {
            let ms = unsafe { &*(lparam as *const MSLLHOOKSTRUCT) };
            // Always allow injected (remote admin) mouse events through.
            if (ms.flags & LLMHF_INJECTED) != 0 {
                return unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) };
            }
            return 1;
        }
        unsafe { CallNextHookEx(ptr::null_mut(), code, wparam, lparam) }
    }

    unsafe extern "system" fn curtain_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
                let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                if !hdc.is_null() {
                    let mut rc: RECT = unsafe { std::mem::zeroed() };
                    rc.right = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
                    rc.bottom = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
                    unsafe {
                        SetBkMode(hdc, TRANSPARENT as i32);
                        SetTextColor(hdc, COLORREF::from(0x0066_6666u32));
                        let mut text = wide(CURTAIN_TEXT);
                        DrawTextW(
                            hdc,
                            text.as_mut_ptr(),
                            (text.len() - 1) as i32,
                            &mut rc,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                    }
                }
                unsafe {
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_CLOSE => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn run_curtain_thread(ready_tx: std::sync::mpsc::SyncSender<Result<(isize, u32), String>>) {
        let thread_id = unsafe { GetCurrentThreadId() };
        CURTAIN_THREAD_ID.store(thread_id, Ordering::Release);

        let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
        let class_name = wide("NatmuxPrivacyCurtainClass");
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(curtain_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: unsafe { GetStockObject(BLACK_BRUSH) },
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        let _ = unsafe { RegisterClassW(&wc) };

        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(640);
        let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(480);

        let title = wide("natmux privacy");
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                vx,
                vy,
                vw,
                vh,
                ptr::null_mut(),
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            let _ = ready_tx.send(Err("CreateWindowExW failed for privacy curtain".to_owned()));
            return;
        }
        CURTAIN_HWND.store(hwnd as isize, Ordering::Release);
        let affinity_ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
        if affinity_ok == 0 {
            CURTAIN_HWND.store(0, Ordering::Release);
            CURTAIN_THREAD_ID.store(0, Ordering::Release);
            CURTAIN_CLAIMED.store(false, Ordering::Release);
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = ready_tx.send(Err(
                "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed; refusing to activate privacy curtain because it would blind the remote stream".to_owned(),
            ));
            return;
        }
        unsafe {
            ShowWindow(hwnd, SW_SHOWNA);
            let _ = InvalidateRect(hwnd, ptr::null(), 1);
        }

        let kb_hook: HHOOK =
            unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hinstance, 0) };
        let ms_hook: HHOOK =
            unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hinstance, 0) };
        if kb_hook.is_null() || ms_hook.is_null() {
            if !kb_hook.is_null() {
                unsafe {
                    let _ = UnhookWindowsHookEx(kb_hook);
                }
            }
            if !ms_hook.is_null() {
                unsafe {
                    let _ = UnhookWindowsHookEx(ms_hook);
                }
            }
            CURTAIN_HWND.store(0, Ordering::Release);
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            let _ = ready_tx.send(Err(
                "SetWindowsHookExW failed to lock local input".to_owned()
            ));
            return;
        }

        HOOK_ACTIVE.store(true, Ordering::Release);
        let _ = ready_tx.send(Ok((hwnd as isize, thread_id)));

        let mut msg: MSG = unsafe { std::mem::zeroed() };
        while unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        HOOK_ACTIVE.store(false, Ordering::Release);
        CURTAIN_HWND.store(0, Ordering::Release);
        CURTAIN_THREAD_ID.store(0, Ordering::Release);
        CURTAIN_CLAIMED.store(false, Ordering::Release);
        unsafe {
            let _ = UnhookWindowsHookEx(kb_hook);
            let _ = UnhookWindowsHookEx(ms_hook);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_mode_policy_requires_admin_and_opt_in_config() {
        assert!(check_privacy_mode_policy(true, Role::Admin).is_ok());
        assert_eq!(
            check_privacy_mode_policy(false, Role::Admin).unwrap_err().0,
            ErrorCode::Forbidden
        );
        assert_eq!(
            check_privacy_mode_policy(true, Role::Terminal)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );
        assert_eq!(
            check_privacy_mode_policy(true, Role::Diagnostic)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );
        assert_eq!(
            check_privacy_mode_policy(true, Role::Viewer).unwrap_err().0,
            ErrorCode::Forbidden
        );
    }

    #[test]
    fn emergency_escape_combo_matches_ctrl_alt_shift_p_only() {
        assert!(is_emergency_escape_combo(true, true, true, 0x50));
        assert!(!is_emergency_escape_combo(true, true, false, 0x50));
        assert!(!is_emergency_escape_combo(true, false, true, 0x50));
        assert!(!is_emergency_escape_combo(true, true, true, 0x41));
    }
}
