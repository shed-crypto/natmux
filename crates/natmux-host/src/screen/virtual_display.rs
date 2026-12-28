//! Windows IddCx virtual display driver discovery, lifecycle, and primary-monitor restoration (`v0.5`).

/// Result of probing the host for a supported signed IddCx virtual display driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDisplayProbe {
    /// Whether a supported virtual display driver interface is active on this host.
    pub available: bool,
    /// Human-readable driver name (for example, `"ParsecVdd"`), if detected.
    pub driver_name: Option<String>,
}

/// Probes whether a supported IddCx virtual display driver is available on the host.
#[must_use]
pub fn probe_virtual_display() -> VirtualDisplayProbe {
    #[cfg(windows)]
    {
        win_vdd::probe()
    }
    #[cfg(not(windows))]
    {
        VirtualDisplayProbe {
            available: false,
            driver_name: None,
        }
    }
}

/// RAII guard for a temporarily created virtual display that restores the previous primary monitor
/// and removes the virtual display when dropped.
pub struct VirtualDisplayGuard {
    #[cfg(windows)]
    inner: Option<win_vdd::ActiveVirtualDisplay>,
    /// Monitor device name (e.g. `\\.\DISPLAY3`) assigned to the virtual display.
    pub monitor_name: String,
}

/// Side relative to existing monitors where a new virtual display is placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VirtualDisplayPlacement {
    /// To the right of all existing monitors (default).
    #[default]
    Right,
    /// To the left of all existing monitors.
    Left,
    /// Above all existing monitors.
    Above,
    /// Below all existing monitors.
    Below,
}

impl VirtualDisplayPlacement {
    /// Parses a placement string (`"right"`, `"left"`, `"above"`, `"below"`), defaulting to [`Self::Right`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "left" => Self::Left,
            "above" | "top" => Self::Above,
            "below" | "bottom" => Self::Below,
            _ => Self::Right,
        }
    }
}

/// Computes the top-left desktop coordinates `(x, y)` for a new virtual display of size
/// `width x height` placed on `placement` relative to `existing` monitor rects `(x, y, w, h)`.
#[must_use]
pub fn compute_virtual_placement_coords(
    existing: &[(i32, i32, u32, u32)],
    width: u32,
    height: u32,
    placement: VirtualDisplayPlacement,
) -> (i32, i32) {
    if existing.is_empty() {
        return (0, 0);
    }
    let min_x = existing.iter().map(|&(x, _, _, _)| x).min().unwrap_or(0);
    let min_y = existing.iter().map(|&(_, y, _, _)| y).min().unwrap_or(0);
    let max_x = existing
        .iter()
        .map(|&(x, _, w, _)| x.saturating_add(w as i32))
        .max()
        .unwrap_or(0);
    let max_y = existing
        .iter()
        .map(|&(_, y, _, h)| y.saturating_add(h as i32))
        .max()
        .unwrap_or(0);
    match placement {
        VirtualDisplayPlacement::Right => (max_x, 0),
        VirtualDisplayPlacement::Left => (min_x.saturating_sub(width as i32), 0),
        VirtualDisplayPlacement::Above => (0, min_y.saturating_sub(height as i32)),
        VirtualDisplayPlacement::Below => (0, max_y),
    }
}

impl VirtualDisplayGuard {
    /// Creates a temporary virtual display sized to `width x height @ fps` Hz placed on the right.
    pub fn create(
        width: u32,
        height: u32,
        fps: u32,
        make_primary: bool,
    ) -> Result<Self, (natmux_proto::ErrorCode, String)> {
        Self::create_with_placement(
            width,
            height,
            fps,
            make_primary,
            VirtualDisplayPlacement::Right,
        )
    }

    /// Creates a temporary virtual display placed relative to existing monitors according to `placement`.
    pub fn create_with_placement(
        width: u32,
        height: u32,
        fps: u32,
        make_primary: bool,
        placement: VirtualDisplayPlacement,
    ) -> Result<Self, (natmux_proto::ErrorCode, String)> {
        #[cfg(windows)]
        {
            let active = win_vdd::create_display(width, height, fps, make_primary, placement)?;
            let monitor_name = active.monitor_name.clone();
            Ok(Self {
                inner: Some(active),
                monitor_name,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (width, height, fps, make_primary, placement);
            Err((
                natmux_proto::ErrorCode::Unsupported,
                "virtual display is only supported on Windows hosts".to_owned(),
            ))
        }
    }
}

impl Drop for VirtualDisplayGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(active) = self.inner.take() {
            win_vdd::destroy_display(active);
        }
    }
}

#[cfg(windows)]
mod win_vdd {
    use std::collections::HashSet;
    use std::ffi::OsStr;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::{Duration, Instant};

    use natmux_proto::ErrorCode;
    use tracing::{info, warn};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        CDS_NORESET, CDS_SET_PRIMARY, CDS_UPDATEREGISTRY, ChangeDisplaySettingsExW, DEVMODEW,
        DISPLAY_DEVICE_ACTIVE, DISPLAY_DEVICE_PRIMARY_DEVICE, DISPLAY_DEVICEW, DM_DISPLAYFREQUENCY,
        DM_PELSHEIGHT, DM_PELSWIDTH, DM_POSITION, ENUM_CURRENT_SETTINGS, EnumDisplayDevicesW,
        EnumDisplaySettingsW,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::core::GUID;

    use super::VirtualDisplayProbe;

    // Parsec Virtual Display Adapter device interface GUID: {00b41627-04c4-429e-a26e-0265cf50c8fa}
    const PARSEC_VDD_GUID: GUID = GUID {
        data1: 0x00b4_1627,
        data2: 0x04c4,
        data3: 0x429e,
        data4: [0xa2, 0x6e, 0x02, 0x65, 0xcf, 0x50, 0xc8, 0xfa],
    };

    const IOCTL_VDD_ADD: u32 = 0x0022_e004;
    const IOCTL_VDD_REMOVE: u32 = 0x0022_a008;
    const IOCTL_VDD_UPDATE: u32 = 0x0022_a00c;

    pub struct ActiveVirtualDisplay {
        handle: HANDLE,
        display_index: u32,
        pub monitor_name: String,
        prev_primary: Option<String>,
        stop_ping: std::sync::Arc<std::sync::atomic::AtomicBool>,
        ping_thread: Option<std::thread::JoinHandle<()>>,
    }

    // SAFETY: HANDLE is an OS kernel object handle safe to transfer across threads.
    unsafe impl Send for ActiveVirtualDisplay {}

    pub fn probe() -> VirtualDisplayProbe {
        match find_device_interface(&PARSEC_VDD_GUID) {
            Some(_) => VirtualDisplayProbe {
                available: true,
                driver_name: Some("ParsecVdd".to_owned()),
            },
            None => VirtualDisplayProbe {
                available: false,
                driver_name: None,
            },
        }
    }

    pub fn create_display(
        width: u32,
        height: u32,
        fps: u32,
        make_primary: bool,
        placement: super::VirtualDisplayPlacement,
    ) -> Result<ActiveVirtualDisplay, (ErrorCode, String)> {
        let Some(dev_path) = find_device_interface(&PARSEC_VDD_GUID) else {
            return Err((
                ErrorCode::Unsupported,
                "virtual display driver (Parsec VDD IddCx) is not installed on this host"
                    .to_owned(),
            ));
        };

        let wide: Vec<u16> = OsStr::new(&dev_path).encode_wide().chain(Some(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err((
                ErrorCode::Internal,
                format!("failed to open Parsec VDD device `{dev_path}`"),
            ));
        }

        let before_monitors = snapshot_active_monitors();
        let prev_primary = if make_primary {
            before_monitors
                .iter()
                .find(|m| m.is_primary)
                .map(|m| m.name.clone())
        } else {
            None
        };

        let mut in_buf = [0u8; 32];
        let mut out_idx = [0u8; 4];
        let mut bytes_ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VDD_ADD,
                in_buf.as_mut_ptr().cast(),
                in_buf.len() as u32,
                out_idx.as_mut_ptr().cast(),
                out_idx.len() as u32,
                &mut bytes_ret,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            unsafe { CloseHandle(handle) };
            return Err((
                ErrorCode::Internal,
                "Parsec VDD failed to add virtual display".to_owned(),
            ));
        }
        let display_index = u32::from_le_bytes(out_idx);

        // Keep the virtual display alive with periodic IOCTL_VDD_UPDATE pings.
        let stop_ping = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_ping_bg = std::sync::Arc::clone(&stop_ping);
        let ping_handle = handle as usize;
        let ping_thread = std::thread::Builder::new()
            .name("natmux-vdd-ping".to_owned())
            .spawn(move || {
                let mut buf = [0u8; 32];
                let mut ret = 0u32;
                while !stop_ping_bg.load(std::sync::atomic::Ordering::Acquire) {
                    unsafe {
                        DeviceIoControl(
                            ping_handle as HANDLE,
                            IOCTL_VDD_UPDATE,
                            buf.as_mut_ptr().cast(),
                            buf.len() as u32,
                            ptr::null_mut(),
                            0,
                            &mut ret,
                            ptr::null_mut(),
                        );
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            })
            .ok();

        let before_names: HashSet<String> = before_monitors.into_iter().map(|m| m.name).collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        let new_monitor = loop {
            if let Some(found) = snapshot_active_monitors()
                .into_iter()
                .find(|m| !before_names.contains(&m.name))
            {
                break Some(found.name);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };

        let Some(monitor_name) = new_monitor else {
            stop_ping.store(true, std::sync::atomic::Ordering::Release);
            if let Some(th) = ping_thread {
                let _ = th.join();
            }
            let _ = remove_vdd_index(handle, display_index);
            unsafe { CloseHandle(handle) };
            return Err((
                ErrorCode::Internal,
                "timed out waiting for Windows to attach virtual display".to_owned(),
            ));
        };

        let target_w = width.clamp(640, 3840);
        let target_h = height.clamp(480, 2160);
        let target_fps = if fps == 0 { 60 } else { fps.clamp(30, 120) };
        apply_display_mode(
            &monitor_name,
            target_w,
            target_h,
            target_fps,
            make_primary,
            placement,
        );
        // Give Windows DWM/DXGI a moment to finish attaching and switching primary before capture starts.
        std::thread::sleep(Duration::from_millis(300));

        info!(
            monitor = %monitor_name,
            display_index,
            width = target_w,
            height = target_h,
            fps = target_fps,
            make_primary,
            "virtual display created"
        );

        Ok(ActiveVirtualDisplay {
            handle,
            display_index,
            monitor_name,
            prev_primary,
            stop_ping,
            ping_thread,
        })
    }

    pub fn destroy_display(mut active: ActiveVirtualDisplay) {
        active
            .stop_ping
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(th) = active.ping_thread.take() {
            let _ = th.join();
        }
        if let Some(prev) = &active.prev_primary {
            set_primary_monitor(prev);
        }
        if !remove_vdd_index(active.handle, active.display_index) {
            tracing::warn!(
                monitor = %active.monitor_name,
                display_index = active.display_index,
                "Parsec VDD IOCTL_VDD_REMOVE returned failure"
            );
        }
        let mut update_buf = [0u8; 32];
        let mut update_ret = 0u32;
        unsafe {
            DeviceIoControl(
                active.handle,
                IOCTL_VDD_UPDATE,
                update_buf.as_mut_ptr().cast(),
                update_buf.len() as u32,
                ptr::null_mut(),
                0,
                &mut update_ret,
                ptr::null_mut(),
            );
        }
        unsafe { CloseHandle(active.handle) };
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            if !snapshot_active_monitors()
                .iter()
                .any(|m| m.name == active.monitor_name)
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        info!(
            monitor = %active.monitor_name,
            display_index = active.display_index,
            "virtual display removed"
        );
    }

    fn remove_vdd_index(handle: HANDLE, index: u32) -> bool {
        let mut buf = [0u8; 32];
        let encoded = super::encode_vdd_remove_index(index);
        buf[0..2].copy_from_slice(&encoded);
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_VDD_REMOVE,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                ptr::null_mut(),
                0,
                &mut ret,
                ptr::null_mut(),
            )
        };
        ok != 0
    }

    struct ActiveMon {
        name: String,
        is_primary: bool,
    }

    fn snapshot_active_monitors() -> Vec<ActiveMon> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut dd: DISPLAY_DEVICEW = unsafe { zeroed() };
            dd.cb = size_of::<DISPLAY_DEVICEW>() as u32;
            if unsafe { EnumDisplayDevicesW(ptr::null(), idx, &mut dd, 0) } == 0 {
                break;
            }
            idx += 1;
            if (dd.StateFlags & DISPLAY_DEVICE_ACTIVE) == 0 {
                continue;
            }
            let len = dd
                .DeviceName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dd.DeviceName.len());
            let name = String::from_utf16_lossy(&dd.DeviceName[..len]);
            out.push(ActiveMon {
                name,
                is_primary: (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) != 0,
            });
        }
        out
    }

    pub fn is_parsec_device(device_name: &str) -> bool {
        let mut idx = 0u32;
        loop {
            let mut enum_dd: DISPLAY_DEVICEW = unsafe { zeroed() };
            enum_dd.cb = size_of::<DISPLAY_DEVICEW>() as u32;
            if unsafe { EnumDisplayDevicesW(ptr::null(), idx, &mut enum_dd, 0) } == 0 {
                return false;
            }
            idx += 1;
            let end = enum_dd
                .DeviceName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(enum_dd.DeviceName.len());
            if String::from_utf16_lossy(&enum_dd.DeviceName[..end]) == device_name {
                let s_end = enum_dd
                    .DeviceString
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(enum_dd.DeviceString.len());
                return String::from_utf16_lossy(&enum_dd.DeviceString[..s_end])
                    .to_ascii_lowercase()
                    .contains("parsec");
            }
        }
    }

    fn pick_best_display_mode(
        wide_name: &[u16],
        target_w: u32,
        target_h: u32,
        target_fps: u32,
    ) -> Option<(u32, u32, u32)> {
        struct BestMode {
            score: (u32, u32),
            mode: (u32, u32, u32),
        }
        let mut best: Option<BestMode> = None;
        let mut mode_idx = 0u32;
        loop {
            let mut cand: DEVMODEW = unsafe { zeroed() };
            cand.dmSize = size_of::<DEVMODEW>() as u16;
            if unsafe { EnumDisplaySettingsW(wide_name.as_ptr(), mode_idx, &mut cand) } == 0 {
                break;
            }
            mode_idx += 1;
            let w = cand.dmPelsWidth;
            let h = cand.dmPelsHeight;
            let fps = cand.dmDisplayFrequency;
            if w < 640 || h < 480 {
                continue;
            }
            let score = (
                w.abs_diff(target_w).saturating_add(h.abs_diff(target_h)),
                fps.abs_diff(target_fps),
            );
            if best.as_ref().is_none_or(|b| score < b.score) {
                best = Some(BestMode {
                    score,
                    mode: (w, h, fps),
                });
            }
        }
        best.map(|b| b.mode)
    }

    fn apply_display_mode(
        monitor_name: &str,
        width: u32,
        height: u32,
        fps: u32,
        make_primary: bool,
        placement: super::VirtualDisplayPlacement,
    ) {
        let wide: Vec<u16> = OsStr::new(monitor_name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut dm: DEVMODEW = unsafe { zeroed() };
        dm.dmSize = size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(wide.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) } == 0 {
            return;
        }
        let (best_w, best_h, best_fps) =
            pick_best_display_mode(&wide, width, height, fps).unwrap_or((width, height, fps));
        dm.dmPelsWidth = best_w;
        dm.dmPelsHeight = best_h;
        dm.dmDisplayFrequency = best_fps;
        dm.dmFields |= DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
        if !make_primary {
            let mut existing_rects = Vec::new();
            for mon in snapshot_active_monitors() {
                if mon.name == monitor_name {
                    continue;
                }
                let mw: Vec<u16> = OsStr::new(&mon.name).encode_wide().chain(Some(0)).collect();
                let mut mdm: DEVMODEW = unsafe { zeroed() };
                mdm.dmSize = size_of::<DEVMODEW>() as u16;
                if unsafe { EnumDisplaySettingsW(mw.as_ptr(), ENUM_CURRENT_SETTINGS, &mut mdm) }
                    != 0
                {
                    let pos = unsafe { mdm.Anonymous1.Anonymous2.dmPosition };
                    existing_rects.push((pos.x, pos.y, mdm.dmPelsWidth, mdm.dmPelsHeight));
                }
            }
            let (tx, ty) =
                super::compute_virtual_placement_coords(&existing_rects, best_w, best_h, placement);
            dm.Anonymous1.Anonymous2.dmPosition.x = tx;
            dm.Anonymous1.Anonymous2.dmPosition.y = ty;
            dm.dmFields |= DM_POSITION;
        }
        let rc = unsafe {
            ChangeDisplaySettingsExW(
                wide.as_ptr(),
                &dm,
                ptr::null_mut(),
                CDS_UPDATEREGISTRY | CDS_NORESET,
                ptr::null(),
            )
        };
        if rc != 0 {
            warn!(monitor = %monitor_name, rc, "ChangeDisplaySettingsExW mode update returned non-zero");
        }
        unsafe {
            ChangeDisplaySettingsExW(ptr::null(), ptr::null(), ptr::null_mut(), 0, ptr::null())
        };
        if make_primary {
            set_primary_monitor(monitor_name);
        }
    }

    fn set_primary_monitor(monitor_name: &str) {
        let wide: Vec<u16> = OsStr::new(monitor_name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut dm: DEVMODEW = unsafe { zeroed() };
        dm.dmSize = size_of::<DEVMODEW>() as u16;
        if unsafe { EnumDisplaySettingsW(wide.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm) } == 0 {
            return;
        }
        let cur_pos = unsafe { dm.Anonymous1.Anonymous2.dmPosition };
        let tx = cur_pos.x;
        let ty = cur_pos.y;
        let others: Vec<String> = snapshot_active_monitors()
            .into_iter()
            .filter(|m| m.name != monitor_name)
            .map(|m| m.name)
            .collect();
        unsafe {
            if tx != 0 || ty != 0 {
                for other in others {
                    let other_wide: Vec<u16> =
                        OsStr::new(&other).encode_wide().chain(Some(0)).collect();
                    let mut other_dm: DEVMODEW = zeroed();
                    other_dm.dmSize = size_of::<DEVMODEW>() as u16;
                    if EnumDisplaySettingsW(
                        other_wide.as_ptr(),
                        ENUM_CURRENT_SETTINGS,
                        &mut other_dm,
                    ) != 0
                    {
                        other_dm.Anonymous1.Anonymous2.dmPosition.x -= tx;
                        other_dm.Anonymous1.Anonymous2.dmPosition.y -= ty;
                        other_dm.dmFields |= DM_POSITION;
                        ChangeDisplaySettingsExW(
                            other_wide.as_ptr(),
                            &other_dm,
                            ptr::null_mut(),
                            CDS_UPDATEREGISTRY | CDS_NORESET,
                            ptr::null(),
                        );
                    }
                }
            }
            dm.Anonymous1.Anonymous2.dmPosition.x = 0;
            dm.Anonymous1.Anonymous2.dmPosition.y = 0;
            dm.dmFields |= DM_POSITION;
            let rc = ChangeDisplaySettingsExW(
                wide.as_ptr(),
                &dm,
                ptr::null_mut(),
                CDS_UPDATEREGISTRY | CDS_SET_PRIMARY | CDS_NORESET,
                ptr::null(),
            );
            if rc != 0 {
                warn!(monitor = %monitor_name, rc, "CDS_SET_PRIMARY returned non-zero");
            }
            ChangeDisplaySettingsExW(ptr::null(), ptr::null(), ptr::null_mut(), 0, ptr::null());
        }
    }

    fn find_device_interface(guid: &GUID) -> Option<String> {
        let dev_info = unsafe {
            SetupDiGetClassDevsW(
                guid,
                ptr::null(),
                ptr::null_mut(),
                DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
            )
        };
        if dev_info == INVALID_HANDLE_VALUE as isize || dev_info == 0 {
            return None;
        }

        let mut iface_data: SP_DEVICE_INTERFACE_DATA = unsafe { zeroed() };
        iface_data.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        let ok =
            unsafe { SetupDiEnumDeviceInterfaces(dev_info, ptr::null(), guid, 0, &mut iface_data) };
        if ok == 0 {
            unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
            return None;
        }

        let mut req_size = 0u32;
        unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                ptr::null_mut(),
                0,
                &mut req_size,
                ptr::null_mut(),
            );
        }
        if req_size < 8 {
            unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
            return None;
        }

        let mut buf = vec![0u8; req_size as usize];
        let detail = buf.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        unsafe {
            (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
        }
        let ok2 = unsafe {
            SetupDiGetDeviceInterfaceDetailW(
                dev_info,
                &iface_data,
                detail,
                req_size,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        unsafe { SetupDiDestroyDeviceInfoList(dev_info) };
        if ok2 == 0 {
            return None;
        }

        let path_ptr = unsafe { (*detail).DevicePath.as_ptr() };
        let mut len = 0usize;
        unsafe {
            while *path_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(path_ptr, len);
            Some(String::from_utf16_lossy(slice))
        }
    }
}

/// Returns `true` if `device_name` (e.g. `\\.\DISPLAY5`) belongs to the Parsec virtual display adapter.
#[must_use]
pub fn is_virtual_monitor_device(device_name: &str) -> bool {
    #[cfg(windows)]
    {
        win_vdd::is_parsec_device(device_name)
    }
    #[cfg(not(windows))]
    {
        let _ = device_name;
        false
    }
}

/// Structured progress update emitted during Parsec VDD driver installation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VddInstallProgress {
    /// Machine-readable phase key: `"checking"`, `"fetching_release"`, `"downloading"`,
    /// `"waiting_uac"`, `"installing"`, `"verifying"`, `"done"`, or `"error"`.
    pub phase: String,
    /// Optional completion percentage (`0..=100`).
    pub percent: Option<u8>,
    /// Optional short status detail (version tag, MB downloaded, or error info).
    pub detail: Option<String>,
}

const VDD_PHASE_PREFIX: &str = "NATMUX_VDD_PHASE:";

/// Parses a structured `NATMUX_VDD_PHASE:<phase>:<percent_or_empty>:<optional_detail>` line.
#[must_use]
pub fn parse_vdd_progress_line(line: &str) -> Option<VddInstallProgress> {
    let rest = line.trim().strip_prefix(VDD_PHASE_PREFIX)?;
    let mut parts = rest.splitn(3, ':');
    let phase = parts.next()?.trim();
    if phase.is_empty() {
        return None;
    }
    let percent = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u16>().ok())
        .map(|v| v.min(100) as u8);
    let detail = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    Some(VddInstallProgress {
        phase: phase.to_owned(),
        percent,
        detail,
    })
}

/// Maps raw PowerShell / Win32 VDD install errors into concise, prefixed messages.
#[must_use]
pub fn classify_vdd_install_error(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("cancelled by user")
        || lower.contains("canceled by the user")
        || lower.contains("exit code 2")
        || lower.contains("error 1223")
        || lower.contains("1223")
    {
        return "UAC_CANCELLED: Installation cancelled by user".to_owned();
    }
    if lower.contains("rate limit") || lower.contains("403") {
        return "RATE_LIMITED: GitHub API rate limit exceeded; try again later".to_owned();
    }
    if lower.contains("unable to connect")
        || lower.contains("could not resolve")
        || lower.contains("name could not be resolved")
        || lower.contains("timed out")
        || lower.contains("network")
    {
        return "NETWORK_ERROR: Cannot reach GitHub to download Parsec VDD".to_owned();
    }
    if lower.contains("reboot") || lower.contains("not yet detected") {
        return "REBOOT_REQUIRED: Driver installed but not yet active; a reboot may be required"
            .to_owned();
    }
    if trimmed.is_empty() {
        "Failed to install Parsec VDD driver".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Downloads and installs the signed Parsec VDD (`IddCx`) driver on Windows (with UAC prompt when needed).
pub fn install_virtual_display_driver() -> Result<VirtualDisplayProbe, String> {
    install_virtual_display_driver_with_progress(|_| {})
}

/// Downloads and installs the signed Parsec VDD (`IddCx`) driver while reporting structured progress.
pub fn install_virtual_display_driver_with_progress<F>(
    mut on_progress: F,
) -> Result<VirtualDisplayProbe, String>
where
    F: FnMut(VddInstallProgress),
{
    on_progress(VddInstallProgress {
        phase: "checking".to_owned(),
        percent: None,
        detail: None,
    });
    let current = probe_virtual_display();
    if current.available {
        on_progress(VddInstallProgress {
            phase: "done".to_owned(),
            percent: Some(100),
            detail: current.driver_name.clone(),
        });
        return Ok(current);
    }

    #[cfg(not(windows))]
    {
        let msg = "Automatic Parsec VDD installation is only supported on Windows".to_owned();
        on_progress(VddInstallProgress {
            phase: "error".to_owned(),
            percent: None,
            detail: Some(msg.clone()),
        });
        Err(msg)
    }

    #[cfg(windows)]
    {
        use std::io::{BufRead, BufReader};
        use std::os::windows::process::CommandExt;
        use std::path::PathBuf;
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const INSTALL_TIMEOUT: Duration = Duration::from_secs(180);

        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let driver_dir = local_app_data.join("natmux").join("drivers");
        std::fs::create_dir_all(&driver_dir).map_err(|e| e.to_string())?;
        let driver_dir_escaped = driver_dir.display().to_string().replace('\'', "''");
        let installer_path = driver_dir.join("parsec-vdd-setup.exe");
        let installer_escaped = installer_path.display().to_string().replace('\'', "''");

        let ps_script = format!(
            "$ErrorActionPreference = 'Stop'; \
             [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
             function Emit-Phase([string]$p, [string]$pct, [string]$d) {{ [Console]::Out.WriteLine('{VDD_PHASE_PREFIX}' + $p + ':' + $pct + ':' + $d); [Console]::Out.Flush() }}; \
             function Download-WithProgress([string]$url, [string]$dst) {{ \
                 $req = [Net.HttpWebRequest]::Create($url); \
                 $req.UserAgent = 'natmux'; \
                 $req.Timeout = 30000; \
                 $resp = $req.GetResponse(); \
                 $total = $resp.ContentLength; \
                 $inStream = $resp.GetResponseStream(); \
                 $outStream = [IO.File]::Create($dst); \
                 try {{ \
                     $buf = New-Object byte[] 65536; \
                     $read = 0; $done = 0L; $lastPct = -10; \
                     while (($read = $inStream.Read($buf, 0, $buf.Length)) -gt 0) {{ \
                         $outStream.Write($buf, 0, $read); \
                         $done += $read; \
                         if ($total -gt 0) {{ \
                             $pct = [int](($done * 100) / $total); \
                             if ($pct -ge ($lastPct + 5) -or $pct -eq 100) {{ \
                                 $lastPct = $pct; \
                                 $doneMb = [Math]::Round($done / 1MB, 1); \
                                 $totMb = [Math]::Round($total / 1MB, 1); \
                                 Emit-Phase 'downloading' ([string]$pct) ($doneMb.ToString() + '/' + $totMb.ToString() + ' MB'); \
                             }} \
                         }} \
                     }} \
                 }} finally {{ \
                     $outStream.Close(); \
                     $inStream.Close(); \
                     $resp.Close(); \
                 }} \
             }}; \
             $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); \
             Emit-Phase 'fetching_release' '' ''; \
             $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/nomi-san/parsec-vdd/releases/latest' -Headers @{{ 'User-Agent' = 'natmux' }}; \
             $tag = if ($rel.tag_name) {{ [string]$rel.tag_name }} else {{ '' }}; \
             $driverZip = $rel.assets | Where-Object {{ $_.name -match 'driver.*\\.zip$' }} | Select-Object -First 1; \
             if ($driverZip) {{ \
                 $zipPath = Join-Path '{driver_dir_escaped}' 'parsec-vdd-driver.zip'; \
                 $extractDir = Join-Path '{driver_dir_escaped}' 'parsec-vdd-driver'; \
                 Emit-Phase 'downloading' '0' $tag; \
                 Download-WithProgress $driverZip.browser_download_url $zipPath; \
                 if (Test-Path $extractDir) {{ Remove-Item -Recurse -Force $extractDir }}; \
                 Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force; \
                 $inf = Get-ChildItem -Path $extractDir -Recurse -Filter '*.inf' | Select-Object -First 1; \
                 if (-not $inf) {{ throw 'Driver archive did not contain an INF file' }}; \
                 if ($isAdmin) {{ \
                     Emit-Phase 'installing' '' 'pnputil'; \
                     $p = Start-Process -FilePath 'pnputil.exe' -ArgumentList '/add-driver', $inf.FullName, '/install' -Wait -PassThru -NoNewWindow; \
                 }} else {{ \
                     Emit-Phase 'waiting_uac' '' 'pnputil'; \
                     $p = Start-Process -FilePath 'pnputil.exe' -ArgumentList '/add-driver', $inf.FullName, '/install' -Verb RunAs -Wait -PassThru; \
                 }} \
                 if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {{ throw ('pnputil exited with code ' + $p.ExitCode) }}; \
                 Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue; \
             }} else {{ \
                 $asset = $rel.assets | Where-Object {{ $_.name -match '-setup\\.exe$' }} | Select-Object -First 1; \
                 if (-not $asset) {{ $asset = $rel.assets | Where-Object {{ $_.name -match '\\.exe$' }} | Select-Object -First 1 }}; \
                 if (-not $asset) {{ throw 'Could not find parsec-vdd installer in GitHub releases' }}; \
                 $dst = '{installer_escaped}'; \
                 Emit-Phase 'downloading' '0' $tag; \
                 Download-WithProgress $asset.browser_download_url $dst; \
                 if ($isAdmin) {{ \
                     Emit-Phase 'installing' '' $tag; \
                     $p = Start-Process -FilePath $dst -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru -NoNewWindow; \
                 }} else {{ \
                     Emit-Phase 'waiting_uac' '' $tag; \
                     $p = Start-Process -FilePath $dst -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Verb RunAs -Wait -PassThru; \
                 }} \
                 if ($p.ExitCode -eq 2) {{ throw 'Installation cancelled by user' }}; \
                 if ($p.ExitCode -ne 0) {{ throw ('Installer exited with code ' + $p.ExitCode) }}; \
             }}; \
             Emit-Phase 'installing' '' 'cleanup'; \
             Stop-Process -Name 'ParsecVDisplay' -Force -ErrorAction SilentlyContinue; \
             Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'ParsecVDisplay' -ErrorAction SilentlyContinue; \
             Remove-ItemProperty -Path 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'ParsecVDisplay' -ErrorAction SilentlyContinue; \
             $shortcut = Join-Path ([Environment]::GetFolderPath('Desktop')) 'Parsec Virtual Display.lnk'; \
             if (Test-Path $shortcut) {{ Remove-Item -Path $shortcut -Force -ErrorAction SilentlyContinue }}"
        );

        let mut child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                let msg = classify_vdd_install_error(&e.to_string());
                on_progress(VddInstallProgress {
                    phase: "error".to_owned(),
                    percent: None,
                    detail: Some(msg.clone()),
                });
                msg
            })?;

        let stderr_handle = child.stderr.take().map(|err_pipe| {
            std::thread::spawn(move || {
                use std::io::Read;
                let mut buf = String::new();
                let mut reader = BufReader::new(err_pipe);
                let _ = reader.read_to_string(&mut buf);
                buf
            })
        });

        let start = Instant::now();
        let mut timed_out = false;
        let mut plain_stdout = Vec::new();
        if let Some(stdout_pipe) = child.stdout.take() {
            let reader = BufReader::new(stdout_pipe);
            for line in reader.lines().map_while(Result::ok) {
                if start.elapsed() > INSTALL_TIMEOUT {
                    let _ = child.kill();
                    timed_out = true;
                    break;
                }
                if let Some(progress) = parse_vdd_progress_line(&line) {
                    on_progress(progress);
                } else if !line.trim().is_empty() {
                    plain_stdout.push(line);
                }
            }
        }

        let status = child.wait().map_err(|e| e.to_string())?;
        let stderr_text = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        if timed_out {
            let msg = "NETWORK_ERROR: Installation timed out after 180s".to_owned();
            on_progress(VddInstallProgress {
                phase: "error".to_owned(),
                percent: None,
                detail: Some(msg.clone()),
            });
            return Err(msg);
        }

        if !status.success() {
            let raw = if !stderr_text.trim().is_empty() {
                stderr_text
            } else {
                plain_stdout.join("\n")
            };
            let classified = classify_vdd_install_error(&raw);
            on_progress(VddInstallProgress {
                phase: "error".to_owned(),
                percent: None,
                detail: Some(classified.clone()),
            });
            return Err(classified);
        }

        on_progress(VddInstallProgress {
            phase: "verifying".to_owned(),
            percent: Some(95),
            detail: None,
        });
        let mut after = probe_virtual_display();
        for _ in 0..6 {
            if after.available {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
            after = probe_virtual_display();
        }
        if !after.available {
            let msg = classify_vdd_install_error(
                "Installer finished, but Parsec VDD driver is not yet detected (a reboot may be required)",
            );
            on_progress(VddInstallProgress {
                phase: "error".to_owned(),
                percent: None,
                detail: Some(msg.clone()),
            });
            return Err(msg);
        }

        on_progress(VddInstallProgress {
            phase: "done".to_owned(),
            percent: Some(100),
            detail: after.driver_name.clone(),
        });
        Ok(after)
    }
}

/// Uninstalls the Parsec VDD driver, stops its companion app, and removes its autostart entry.
pub fn uninstall_virtual_display_driver() -> Result<String, String> {
    #[cfg(not(windows))]
    {
        Err("Parsec VDD is only supported on Windows".to_owned())
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::path::PathBuf;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let installer_path = local_app_data
            .join("natmux")
            .join("drivers")
            .join("parsec-vdd-setup.exe");
        let installer_escaped = installer_path.display().to_string().replace('\'', "''");

        let ps_script = format!(
            "$ErrorActionPreference = 'Stop'; \
             Stop-Process -Name 'ParsecVDisplay' -Force -ErrorAction SilentlyContinue; \
             Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name 'ParsecVDisplay' -ErrorAction SilentlyContinue; \
             $candidates = @(\
                 (Join-Path $env:ProgramFiles 'ParsecVDisplay\\unins000.exe'), \
                 (Join-Path ${{env:ProgramFiles(x86)}} 'ParsecVDisplay\\unins000.exe')\
             ); \
             $unins = $candidates | Where-Object {{ $_ -and (Test-Path $_) }} | Select-Object -First 1; \
             $ran = $false; \
             if ($unins) {{ \
                 $p = Start-Process -FilePath $unins -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Verb RunAs -Wait -PassThru; \
                 if ($p.ExitCode -eq 2) {{ throw 'Uninstallation cancelled by user' }}; \
                 if ($p.ExitCode -ne 0) {{ throw ('Uninstaller exited with code ' + $p.ExitCode) }}; \
                 $ran = $true; \
             }}; \
             $cached = '{installer_escaped}'; \
             if (Test-Path $cached) {{ Remove-Item -Path $cached -Force -ErrorAction SilentlyContinue }}; \
             if ($ran) {{ Write-Output 'UNINSTALLED' }} else {{ Write-Output 'NOT_FOUND' }}"
        );

        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let msg = if !stderr.is_empty() { stderr } else { stdout };
            return Err(if msg.is_empty() {
                "Failed to uninstall Parsec VDD driver".to_owned()
            } else {
                msg
            });
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let ran_uninstaller = stdout.contains("UNINSTALLED");
        let after = probe_virtual_display();
        if ran_uninstaller {
            if after.available {
                Ok("Parsec VDD uninstaller finished; autostart removed (a reboot may be required to unload the adapter)".to_owned())
            } else {
                Ok("Parsec VDD uninstalled and autostart entry removed".to_owned())
            }
        } else if after.available {
            Ok("Parsec VDD companion stopped and autostart entry removed, but unins000.exe was not found (remove adapter manually via Device Manager if needed)".to_owned())
        } else {
            Ok("Parsec VDD is not installed (cleaned up any leftover autostart entry and cached installer)".to_owned())
        }
    }
}

/// Encodes a Parsec VDD display index as big-endian `u16` for `IOCTL_VDD_REMOVE`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const fn encode_vdd_remove_index(index: u32) -> [u8; 2] {
    ((index & 0xffff) as u16).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_vdd_remove_index_uses_big_endian_u16() {
        assert_eq!(encode_vdd_remove_index(0), [0x00, 0x00]);
        assert_eq!(encode_vdd_remove_index(1), [0x00, 0x01]);
        assert_eq!(encode_vdd_remove_index(0x0102), [0x01, 0x02]);
    }

    #[test]
    fn probe_virtual_display_is_safe_without_driver() {
        let probe = probe_virtual_display();
        if !probe.available {
            assert!(probe.driver_name.is_none());
            let err = VirtualDisplayGuard::create(1920, 1080, 60, false)
                .err()
                .expect("should return Unsupported when driver is absent");
            assert_eq!(err.0, natmux_proto::ErrorCode::Unsupported);
        }
    }

    #[test]
    fn parse_vdd_progress_line_parses_phases_percent_and_detail() {
        assert_eq!(
            parse_vdd_progress_line("NATMUX_VDD_PHASE:fetching_release::"),
            Some(VddInstallProgress {
                phase: "fetching_release".to_owned(),
                percent: None,
                detail: None,
            })
        );
        assert_eq!(
            parse_vdd_progress_line("NATMUX_VDD_PHASE:downloading:45:1.2/2.7 MB"),
            Some(VddInstallProgress {
                phase: "downloading".to_owned(),
                percent: Some(45),
                detail: Some("1.2/2.7 MB".to_owned()),
            })
        );
        assert_eq!(
            parse_vdd_progress_line("NATMUX_VDD_PHASE:done:150:Parsec Virtual Display"),
            Some(VddInstallProgress {
                phase: "done".to_owned(),
                percent: Some(100),
                detail: Some("Parsec Virtual Display".to_owned()),
            })
        );
        assert!(parse_vdd_progress_line("unrelated log output").is_none());
        assert!(parse_vdd_progress_line("NATMUX_VDD_PHASE::10:").is_none());
    }

    #[test]
    fn classify_vdd_install_error_maps_known_causes() {
        assert!(
            classify_vdd_install_error("Installation cancelled by user")
                .starts_with("UAC_CANCELLED:")
        );
        assert!(
            classify_vdd_install_error("The operation was canceled by the user. (1223)")
                .starts_with("UAC_CANCELLED:")
        );
        assert!(
            classify_vdd_install_error("HTTP 403 API rate limit exceeded")
                .starts_with("RATE_LIMITED:")
        );
        assert!(
            classify_vdd_install_error("The remote name could not be resolved")
                .starts_with("NETWORK_ERROR:")
        );
        assert!(
            classify_vdd_install_error("not yet detected (a reboot may be required)")
                .starts_with("REBOOT_REQUIRED:")
        );
        assert_eq!(
            classify_vdd_install_error("custom failure"),
            "custom failure"
        );
    }

    #[test]
    fn placement_parse_and_coord_math_cover_all_sides() {
        assert_eq!(
            VirtualDisplayPlacement::parse("left"),
            VirtualDisplayPlacement::Left
        );
        assert_eq!(
            VirtualDisplayPlacement::parse("above"),
            VirtualDisplayPlacement::Above
        );
        assert_eq!(
            VirtualDisplayPlacement::parse("below"),
            VirtualDisplayPlacement::Below
        );
        assert_eq!(
            VirtualDisplayPlacement::parse("unknown"),
            VirtualDisplayPlacement::Right
        );
        assert_eq!(
            compute_virtual_placement_coords(&[], 1920, 1080, VirtualDisplayPlacement::Left),
            (0, 0)
        );
        let mons = [(0, 0, 1920, 1080), (1920, 0, 2560, 1440)];
        assert_eq!(
            compute_virtual_placement_coords(&mons, 1920, 1080, VirtualDisplayPlacement::Right),
            (4480, 0)
        );
        assert_eq!(
            compute_virtual_placement_coords(&mons, 1920, 1080, VirtualDisplayPlacement::Left),
            (-1920, 0)
        );
        assert_eq!(
            compute_virtual_placement_coords(&mons, 1920, 1080, VirtualDisplayPlacement::Above),
            (0, -1080)
        );
        assert_eq!(
            compute_virtual_placement_coords(&mons, 1920, 1080, VirtualDisplayPlacement::Below),
            (0, 1440)
        );
    }
}
