//! Windows system tray indicator and interactive approval dialogs for `natmux-host`.

use std::sync::Arc;

use tokio::sync::watch;

use crate::confirm::ConfirmationGate;

/// Callback invoked when the tray user clicks "Disconnect screen".
pub type DisconnectScreenFn = Arc<dyn Fn() + Send + Sync>;
/// Callback invoked when the tray user clicks "Stop host".
pub type StopHostFn = Arc<dyn Fn() + Send + Sync>;

/// Handle to stop and join the host system tray thread cleanly.
#[derive(Debug)]
pub struct HostTrayHandle {
    #[cfg(windows)]
    hwnd: usize,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HostTrayHandle {
    /// Spawns the host system tray thread on Windows (no-op on non-Windows).
    #[must_use]
    pub fn spawn(
        gate: Arc<ConfirmationGate>,
        active_screen_label: Arc<std::sync::Mutex<Option<String>>>,
        on_disconnect_screen: DisconnectScreenFn,
        on_stop_host: StopHostFn,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        #[cfg(windows)]
        {
            win::spawn_tray(
                gate,
                active_screen_label,
                on_disconnect_screen,
                on_stop_host,
                shutdown,
            )
        }
        #[cfg(not(windows))]
        {
            let _ = (
                gate,
                active_screen_label,
                on_disconnect_screen,
                on_stop_host,
                shutdown,
            );
            Self {}
        }
    }

    /// Signals the tray thread to exit and removes the notification icon.
    pub fn shutdown(&mut self) {
        #[cfg(windows)]
        {
            win::shutdown_tray(self.hwnd, self.thread.take());
        }
    }
}

impl Drop for HostTrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
mod win {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use natmux_proto::wire::local_ipc::ConfirmationKind;
    use tokio::sync::watch;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIcon, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
        DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON,
        IDI_APPLICATION, IDYES, LoadIconW, MB_ICONQUESTION, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
        MF_GRAYED, MF_STRING, MSG, MessageBoxW, PostMessageW, PostQuitMessage, RegisterClassW,
        SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage,
        WM_APP, WM_COMMAND, WM_DESTROY, WM_RBUTTONUP, WNDCLASSW,
    };

    use super::{DisconnectScreenFn, HostTrayHandle, StopHostFn};
    use crate::confirm::ConfirmationGate;

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const WM_CHECK_PENDING: u32 = WM_APP + 2;
    const WM_SHUTDOWN_TRAY: u32 = WM_APP + 3;

    const CMD_DISCONNECT_SCREEN: usize = 1001;
    const CMD_STOP_HOST: usize = 1002;

    struct TrayContext {
        gate: Arc<ConfirmationGate>,
        active_screen_label: Arc<Mutex<Option<String>>>,
        on_disconnect_screen: DisconnectScreenFn,
        on_stop_host: StopHostFn,
        prompted_ids: Mutex<HashSet<String>>,
    }

    pub fn spawn_tray(
        gate: Arc<ConfirmationGate>,
        active_screen_label: Arc<Mutex<Option<String>>>,
        on_disconnect_screen: DisconnectScreenFn,
        on_stop_host: StopHostFn,
        mut shutdown: watch::Receiver<bool>,
    ) -> HostTrayHandle {
        let hwnd_slot = Arc::new(AtomicUsize::new(0));
        let hwnd_slot_bg = Arc::clone(&hwnd_slot);
        let ready = Arc::new(std::sync::Condvar::new());
        let ready_lock = Arc::new(Mutex::new(false));
        let ready_bg = Arc::clone(&ready);
        let ready_lock_bg = Arc::clone(&ready_lock);

        let gate_for_thread = Arc::clone(&gate);
        let handle = std::thread::Builder::new()
            .name("natmux-host-tray".to_owned())
            .spawn(move || {
                let _guard = gate_for_thread.register_approver();
                let ctx = Box::new(TrayContext {
                    gate: gate_for_thread,
                    active_screen_label,
                    on_disconnect_screen,
                    on_stop_host,
                    prompted_ids: Mutex::new(HashSet::new()),
                });
                let ctx_ptr = Box::into_raw(ctx);

                let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
                let class_name = to_wide("NatMuxHostTrayClass");
                let custom_icon = create_natmux_tray_icon(hinstance);
                let icon_handle = if !custom_icon.is_null() {
                    custom_icon
                } else {
                    unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) }
                };
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(tray_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: icon_handle,
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                unsafe { RegisterClassW(&wc) };

                let hwnd = unsafe {
                    CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        to_wide("natmux-host").as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        hinstance,
                        ctx_ptr.cast::<c_void>(),
                    )
                };

                hwnd_slot_bg.store(hwnd as usize, Ordering::SeqCst);
                {
                    let mut done = ready_lock_bg
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *done = true;
                    ready_bg.notify_all();
                }

                if hwnd.is_null() {
                    // SAFETY: `CreateWindowExW` failed before storing `ctx_ptr`.
                    unsafe { drop(Box::from_raw(ctx_ptr)) };
                    return;
                }

                let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
                nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
                nid.uCallbackMessage = WM_TRAY_ICON;
                nid.hIcon = icon_handle;
                let tip = to_wide("natmux host");
                let copy_len = tip.len().min(nid.szTip.len());
                nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
                unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };

                let mut msg: MSG = unsafe { std::mem::zeroed() };
                while unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                unsafe {
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    if !custom_icon.is_null() {
                        DestroyIcon(custom_icon);
                    }
                    drop(Box::from_raw(ctx_ptr));
                }
            })
            .ok();

        {
            let mut done = ready_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*done {
                done = ready
                    .wait(done)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }

        let hwnd = hwnd_slot.load(Ordering::SeqCst);
        if hwnd != 0 {
            let gate_watch = Arc::clone(&gate);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => {
                            if *shutdown.borrow() {
                                unsafe { PostMessageW(hwnd as HWND, WM_SHUTDOWN_TRAY, 0, 0) };
                                break;
                            }
                        }
                        _ = gate_watch.wait_for_pending(std::time::Duration::from_secs(2)) => {
                            if !gate_watch.list_pending().is_empty() {
                                unsafe { PostMessageW(hwnd as HWND, WM_CHECK_PENDING, 0, 0) };
                            }
                        }
                    }
                }
            });
        }

        HostTrayHandle {
            hwnd,
            thread: handle,
        }
    }

    pub fn shutdown_tray(hwnd: usize, thread: Option<std::thread::JoinHandle<()>>) {
        if hwnd != 0 {
            unsafe { PostMessageW(hwnd as HWND, WM_SHUTDOWN_TRAY, 0, 0) };
        }
        if let Some(t) = thread {
            let _ = t.join();
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CREATESTRUCTW, GWLP_USERDATA, GetWindowLongPtrW, SetWindowLongPtrW, WM_NCCREATE,
        };

        if msg == WM_NCCREATE {
            let cs = unsafe { &*(lparam as *const CREATESTRUCTW) };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
            return 1;
        }

        let ctx_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut TrayContext;
        if ctx_ptr.is_null() {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        let ctx = unsafe { &*ctx_ptr };

        match msg {
            WM_TRAY_ICON if (lparam as u32) == WM_RBUTTONUP => {
                show_context_menu(hwnd, ctx);
                0
            }
            WM_COMMAND => {
                let cmd_id = wparam & 0xFFFF;
                if cmd_id == CMD_DISCONNECT_SCREEN {
                    (ctx.on_disconnect_screen)();
                } else if cmd_id == CMD_STOP_HOST {
                    (ctx.on_stop_host)();
                }
                0
            }
            WM_CHECK_PENDING => {
                process_pending_prompts(hwnd, ctx);
                0
            }
            WM_SHUTDOWN_TRAY => {
                unsafe { DestroyWindow(hwnd) };
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn show_context_menu(hwnd: HWND, ctx: &TrayContext) {
        let menu = unsafe { CreatePopupMenu() };
        if menu.is_null() {
            return;
        }
        let screen_label = ctx
            .active_screen_label
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(label) = screen_label {
            let status_text = to_wide(&format!("Screen active: {label}"));
            let disconnect_text = to_wide("Disconnect screen");
            unsafe {
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, status_text.as_ptr());
                AppendMenuW(
                    menu,
                    MF_STRING,
                    CMD_DISCONNECT_SCREEN,
                    disconnect_text.as_ptr(),
                );
            }
        } else {
            let idle_text = to_wide("natmux host: idle");
            unsafe { AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, idle_text.as_ptr()) };
        }
        let stop_text = to_wide("Stop host (Exit)");
        unsafe {
            AppendMenuW(menu, MF_STRING, CMD_STOP_HOST, stop_text.as_ptr());
        }

        let mut pt = POINT { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                ptr::null(),
            );
            DestroyMenu(menu);
        }
    }

    fn process_pending_prompts(hwnd: HWND, ctx: &TrayContext) {
        for item in ctx.gate.list_pending() {
            let already_shown = {
                let mut guard = ctx
                    .prompted_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                !guard.insert(item.id.clone())
            };
            if already_shown {
                continue;
            }
            let kind_label = match ConfirmationKind::try_from(item.kind) {
                Ok(ConfirmationKind::Connect) => "Allow incoming connection?",
                Ok(ConfirmationKind::ExecCommand) => "Allow remote exec command?",
                _ => "Allow remote action?",
            };
            let body = if item.detail.is_empty() {
                format!(
                    "{kind_label}\n\nPeer: {} ({})",
                    item.peer_name, item.peer_id
                )
            } else {
                format!(
                    "{kind_label}\n\nPeer: {} ({})\nDetail: {}",
                    item.peer_name, item.peer_id, item.detail
                )
            };
            let title_w = to_wide("natmux host approval");
            let body_w = to_wide(&body);
            let res = unsafe {
                MessageBoxW(
                    hwnd,
                    body_w.as_ptr(),
                    title_w.as_ptr(),
                    MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND,
                )
            };
            ctx.gate.respond(&item.id, res == IDYES);
        }
    }

    fn create_natmux_tray_icon(hinstance: windows_sys::Win32::Foundation::HINSTANCE) -> HICON {
        const SZ: usize = 32;
        let mut bgra = [0u8; SZ * SZ * 4];
        let set_px = |buf: &mut [u8], x: usize, y: usize, b: u8, g: u8, r: u8, a: u8| {
            let i = (y * SZ + x) * 4;
            buf[i] = b;
            buf[i + 1] = g;
            buf[i + 2] = r;
            buf[i + 3] = a;
        };
        for y in 2..30 {
            for x in 2..30 {
                let border = x == 2 || x == 29 || y == 2 || y == 29;
                if border {
                    set_px(&mut bgra, x, y, 68, 68, 68, 255);
                } else {
                    set_px(&mut bgra, x, y, 32, 32, 32, 255);
                }
            }
        }
        // Back screen frame (#0078d4 -> BGR: 212, 120, 0)
        for y in 6..20 {
            for x in 10..26 {
                if !(8..18).contains(&y) || !(12..24).contains(&x) {
                    set_px(&mut bgra, x, y, 212, 120, 0, 255);
                }
            }
        }
        // Front screen frame (#eeeeee)
        for y in 12..26 {
            for x in 6..22 {
                if (14..24).contains(&y) && (8..20).contains(&x) {
                    set_px(&mut bgra, x, y, 32, 32, 32, 255);
                } else {
                    set_px(&mut bgra, x, y, 238, 238, 238, 255);
                }
            }
        }
        // Top accent bar inside front frame (#0078d4)
        for y in 14..16 {
            for x in 8..20 {
                set_px(&mut bgra, x, y, 212, 120, 0, 255);
            }
        }
        let and_mask = [0u8; (SZ * SZ) / 8];
        unsafe {
            CreateIcon(
                hinstance,
                SZ as i32,
                SZ as i32,
                1,
                32,
                and_mask.as_ptr(),
                bgra.as_ptr(),
            )
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}
