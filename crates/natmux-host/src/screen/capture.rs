//! Windows screen/window enumeration, DXGI & WGC capture, PNG snapshots, and cursor sampling.

#[cfg(windows)]
pub use win::{
    CapturedCursorState, DesktopCapturer, WindowCapturer, capture_snapshot_png, list_sources,
    parse_hwnd, parse_monitor_index, sample_cursor,
};

#[cfg(not(windows))]
pub use stub::{
    CapturedCursorState, DesktopCapturer, WindowCapturer, capture_snapshot_png, list_sources,
};

#[cfg(windows)]
mod win {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::mem::{ManuallyDrop, size_of};
    use std::ptr;
    use std::sync::{Arc, Mutex};

    use natmux_proto::ErrorCode;
    use natmux_proto::wire::screen::{
        MonitorInfo, ScreenSnapshot, ScreenSourceKind, ScreenSourceRef, ScreenSourcesList,
        WindowInfo,
    };
    use windows::Graphics::Capture::{
        Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
    };
    use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11_BIND_RENDER_TARGET, D3D11_BIND_VIDEO_ENCODER, D3D11_CPU_ACCESS_READ,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_MAP_READ,
        D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_SUBRESOURCE_DATA, D3D11_TEX2D_VPIV,
        D3D11_TEX2D_VPOV, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT, D3D11_USAGE_STAGING,
        D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE, D3D11_VIDEO_PROCESSOR_CONTENT_DESC,
        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0,
        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC, D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0,
        D3D11_VIDEO_PROCESSOR_STREAM, D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
        D3D11_VPIV_DIMENSION_TEXTURE2D, D3D11_VPOV_DIMENSION_TEXTURE2D, D3D11CreateDevice,
        ID3D11Device, ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D, ID3D11VideoContext,
        ID3D11VideoDevice, ID3D11VideoProcessor, ID3D11VideoProcessorEnumerator,
        ID3D11VideoProcessorInputView, ID3D11VideoProcessorOutputView,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12, DXGI_RATIONAL, DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
        DXGI_OUTDUPL_FRAME_INFO, IDXGIDevice, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication,
        IDXGIResource,
    };
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
        DeleteObject, GetDIBits, GetMonitorInfoW, MONITORINFO,
    };
    use windows::Win32::System::WinRT::Direct3D11::{
        CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
    };
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    use windows::core::Interface;
    use windows_sys::Win32::Foundation::{CloseHandle, HWND as SysHwnd, MAX_PATH, RECT};
    use windows_sys::Win32::Graphics::Gdi as sys_gdi;
    use windows_sys::Win32::Storage::Xps::PrintWindow;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CURSOR_SHOWING, CURSORINFO, DestroyIcon, EnumWindows, GWL_EXSTYLE, GetCursorInfo,
        GetIconInfo, GetSystemMetrics, GetWindowLongW, GetWindowRect, GetWindowTextLengthW,
        GetWindowTextW, GetWindowThreadProcessId, ICONINFO, IsIconic, IsWindow, IsWindowVisible,
        SM_CXSCREEN, SM_CYSCREEN, WS_EX_TOOLWINDOW,
    };

    /// Sampled host cursor state.
    #[derive(Debug, Clone)]
    pub struct CapturedCursorState {
        /// Opaque cursor handle ID for client-side shape caching.
        pub cursor_id: u64,
        /// Whether the cursor is currently visible.
        pub visible: bool,
        /// Cursor X position relative to the captured monitor origin (physical pixels).
        pub x: i32,
        /// Cursor Y position relative to the captured monitor origin (physical pixels).
        pub y: i32,
        /// Optional newly sampled RGBA8 cursor bitmap (`(width, height, hotspot_x, hotspot_y, rgba)`).
        pub shape: Option<(u32, u32, u32, u32, Vec<u8>)>,
    }

    pub fn ensure_winrt_init() {
        unsafe {
            let _ = RoInitialize(RO_INIT_MULTITHREADED);
        }
    }

    pub fn create_d3d11_device() -> windows::core::Result<(ID3D11Device, ID3D11DeviceContext)> {
        let mut device = None;
        let mut ctx = None;
        let flags = D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                windows::Win32::Foundation::HMODULE::default(),
                flags,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut ctx),
            )?;
        }
        let Some(device) = device else {
            return Err(windows::core::Error::from(
                windows::Win32::Foundation::E_POINTER,
            ));
        };
        let Some(ctx) = ctx else {
            return Err(windows::core::Error::from(
                windows::Win32::Foundation::E_POINTER,
            ));
        };
        if let Ok(mt) = device.cast::<ID3D11Multithread>() {
            unsafe {
                let _ = mt.SetMultithreadProtected(true);
            }
        }
        Ok((device, ctx))
    }

    /// Enumerates physical monitors and visible top-level windows on the host.
    pub fn list_sources() -> Result<ScreenSourcesList, (ErrorCode, String)> {
        let monitors = enumerate_monitors().map_err(|e| (ErrorCode::Internal, e.to_string()))?;
        let windows = enumerate_windows();
        let vdd = crate::screen::virtual_display::probe_virtual_display();
        Ok(ScreenSourcesList {
            monitors,
            windows,
            virtual_display_available: vdd.available,
            virtual_display_driver: vdd.driver_name,
        })
    }

    fn enumerate_monitors() -> windows::core::Result<Vec<MonitorInfo>> {
        let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1()? };
        let mut out = Vec::new();
        let mut mon_idx = 0usize;
        let mut adapter_idx = 0u32;
        while let Ok(adapter) = unsafe { factory.EnumAdapters1(adapter_idx) } {
            adapter_idx += 1;
            let mut output_idx = 0u32;
            while let Ok(output) = unsafe { adapter.EnumOutputs(output_idx) } {
                output_idx += 1;
                let desc = unsafe { output.GetDesc()? };
                let rect = desc.DesktopCoordinates;
                let width = (rect.right - rect.left).max(0) as u32;
                let height = (rect.bottom - rect.top).max(0) as u32;
                if width == 0 || height == 0 {
                    continue;
                }
                let end = desc
                    .DeviceName
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(desc.DeviceName.len());
                let mut name = String::from_utf16_lossy(&desc.DeviceName[..end]);
                if crate::screen::virtual_display::is_virtual_monitor_device(&name) {
                    name.push_str(" [VDD]");
                }

                let mut is_primary = rect.left == 0 && rect.top == 0;
                let mut mi = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                if unsafe { GetMonitorInfoW(desc.Monitor, &mut mi) }.as_bool() {
                    is_primary = (mi.dwFlags & 1) != 0;
                }

                let mut dpi_x = 96u32;
                let mut dpi_y = 96u32;
                let _ = unsafe {
                    GetDpiForMonitor(desc.Monitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y)
                };
                let scale_milli = (dpi_x * 1000) / 96;

                out.push(MonitorInfo {
                    id: format!("monitor:{mon_idx}"),
                    name,
                    x: rect.left,
                    y: rect.top,
                    width,
                    height,
                    scale_milli,
                    is_primary,
                });
                mon_idx += 1;
            }
        }
        Ok(out)
    }

    fn enumerate_windows() -> Vec<WindowInfo> {
        unsafe extern "system" fn enum_proc(
            hwnd: windows_sys::Win32::Foundation::HWND,
            lparam: isize,
        ) -> i32 {
            if unsafe { IsWindowVisible(hwnd) } == 0 {
                return 1;
            }
            let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
            if (ex_style & WS_EX_TOOLWINDOW) != 0 {
                return 1;
            }
            let title_len = unsafe { GetWindowTextLengthW(hwnd) };
            if title_len <= 0 {
                return 1;
            }
            let mut buf = vec![0u16; (title_len + 1) as usize];
            let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if copied <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&buf[..copied as usize]);
            if title.trim().is_empty() {
                return 1;
            }

            let mut rect = windows_sys::Win32::Foundation::RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if unsafe { GetWindowRect(hwnd, &mut rect) } == 0 {
                return 1;
            }
            let width = (rect.right - rect.left).max(0) as u32;
            let height = (rect.bottom - rect.top).max(0) as u32;
            let is_minimized = unsafe { IsIconic(hwnd) } != 0;
            if !is_minimized && (width == 0 || height == 0) {
                return 1;
            }

            let mut pid = 0u32;
            unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
            let process_name = query_process_name(pid).unwrap_or_default();

            let list = unsafe { &mut *(lparam as *mut Vec<WindowInfo>) };
            list.push(WindowInfo {
                id: format!("hwnd:{}", hwnd as usize),
                title,
                process_name,
                width,
                height,
                is_minimized,
            });
            1
        }

        let mut list = Vec::new();
        unsafe {
            EnumWindows(Some(enum_proc), (&raw mut list) as isize);
        }
        list
    }

    fn query_process_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; MAX_PATH as usize];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe { CloseHandle(handle) };
        if ok == 0 || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        std::path::Path::new(&full)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
    }

    /// Parses a monitor source identifier (`"monitor:<idx>"`).
    pub fn parse_monitor_index(id: &str) -> Result<usize, (ErrorCode, String)> {
        let raw = id.strip_prefix("monitor:").unwrap_or(id);
        raw.parse::<usize>().map_err(|_| {
            (
                ErrorCode::InvalidArgument,
                format!("invalid monitor id `{id}`"),
            )
        })
    }

    /// Parses a window source identifier (`"hwnd:<ptr>"`) and verifies it is still open.
    pub fn parse_hwnd(id: &str) -> Result<usize, (ErrorCode, String)> {
        let raw = id.strip_prefix("hwnd:").unwrap_or(id);
        let val = raw.parse::<usize>().map_err(|_| {
            (
                ErrorCode::InvalidArgument,
                format!("invalid window id `{id}`"),
            )
        })?;
        if unsafe { IsWindow(val as windows_sys::Win32::Foundation::HWND) } == 0 {
            return Err((
                ErrorCode::NotFound,
                format!("window `{id}` is no longer open"),
            ));
        }
        Ok(val)
    }

    struct VideoConverter {
        bgra_copy: ID3D11Texture2D,
        nv12_tex: ID3D11Texture2D,
        nv12_desc: D3D11_TEXTURE2D_DESC,
        _video_dev: ID3D11VideoDevice,
        video_ctx: ID3D11VideoContext,
        _vp_enum: ID3D11VideoProcessorEnumerator,
        vp: ID3D11VideoProcessor,
        vp_in: ID3D11VideoProcessorInputView,
        vp_out: ID3D11VideoProcessorOutputView,
        src_w: u32,
        src_h: u32,
        out_w: u32,
        out_h: u32,
    }

    impl VideoConverter {
        fn new(
            device: &ID3D11Device,
            ctx: &ID3D11DeviceContext,
            src_w: u32,
            src_h: u32,
            out_w: u32,
            out_h: u32,
        ) -> windows::core::Result<Self> {
            let bgra_desc = D3D11_TEXTURE2D_DESC {
                Width: src_w,
                Height: src_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut bgra_copy = None;
            unsafe { device.CreateTexture2D(&bgra_desc, None, Some(&mut bgra_copy))? };
            let Some(bgra_copy) = bgra_copy else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_POINTER,
                ));
            };

            let nv12_desc = D3D11_TEXTURE2D_DESC {
                Width: out_w,
                Height: out_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_VIDEO_ENCODER.0) as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut nv12_tex = None;
            unsafe { device.CreateTexture2D(&nv12_desc, None, Some(&mut nv12_tex))? };
            let Some(nv12_tex) = nv12_tex else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_POINTER,
                ));
            };

            let video_dev: ID3D11VideoDevice = device.cast()?;
            let video_ctx: ID3D11VideoContext = ctx.cast()?;

            let content_desc = D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                InputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                InputWidth: src_w,
                InputHeight: src_h,
                OutputFrameRate: DXGI_RATIONAL {
                    Numerator: 60,
                    Denominator: 1,
                },
                OutputWidth: out_w,
                OutputHeight: out_h,
                Usage: D3D11_VIDEO_USAGE_OPTIMAL_SPEED,
            };
            let vp_enum = unsafe { video_dev.CreateVideoProcessorEnumerator(&content_desc)? };
            let vp = unsafe { video_dev.CreateVideoProcessor(&vp_enum, 0)? };

            let in_view_desc = D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                FourCC: 0,
                ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPIV {
                        MipSlice: 0,
                        ArraySlice: 0,
                    },
                },
            };
            let mut vp_in = None;
            unsafe {
                video_dev.CreateVideoProcessorInputView(
                    &bgra_copy,
                    &vp_enum,
                    &in_view_desc,
                    Some(&mut vp_in),
                )?
            };
            let Some(vp_in) = vp_in else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_POINTER,
                ));
            };

            let out_view_desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_VPOV { MipSlice: 0 },
                },
            };
            let mut vp_out = None;
            unsafe {
                video_dev.CreateVideoProcessorOutputView(
                    &nv12_tex,
                    &vp_enum,
                    &out_view_desc,
                    Some(&mut vp_out),
                )?
            };
            let Some(vp_out) = vp_out else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_POINTER,
                ));
            };

            Ok(Self {
                bgra_copy,
                nv12_tex,
                nv12_desc,
                _video_dev: video_dev,
                video_ctx,
                _vp_enum: vp_enum,
                vp,
                vp_in,
                vp_out,
                src_w,
                src_h,
                out_w,
                out_h,
            })
        }

        fn convert_bgra_to_nv12(
            &self,
            ctx: &ID3D11DeviceContext,
            src_bgra: &ID3D11Texture2D,
        ) -> windows::core::Result<()> {
            unsafe {
                ctx.CopyResource(&self.bgra_copy, src_bgra);
            }
            let stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                OutputIndex: 0,
                InputFrameOrField: 0,
                PastFrames: 0,
                FutureFrames: 0,
                ppPastSurfaces: ptr::null_mut(),
                pInputSurface: ManuallyDrop::new(Some(self.vp_in.clone())),
                ppFutureSurfaces: ptr::null_mut(),
                ppPastSurfacesRight: ptr::null_mut(),
                pInputSurfaceRight: ManuallyDrop::new(None),
                ppFutureSurfacesRight: ptr::null_mut(),
            };
            unsafe {
                self.video_ctx
                    .VideoProcessorBlt(&self.vp, &self.vp_out, 0, &[stream])
            }
        }
    }

    /// DXGI Desktop Duplication monitor capturer with GPU BGRA->NV12 conversion
    /// and live GDI polling fallback for closed-lid / headless displays.
    pub struct DesktopCapturer {
        device: ID3D11Device,
        ctx: ID3D11DeviceContext,
        dupl: Option<IDXGIOutputDuplication>,
        monitor_rect: (i32, i32, u32, u32),
        converter: VideoConverter,
        has_frame: bool,
        dxgi_ever_succeeded: bool,
        last_gdi_poll: Option<std::time::Instant>,
        last_gdi_hash: Option<[u8; 32]>,
        staging_bgra: Option<(ID3D11Texture2D, u32, u32)>,
        last_tex: Option<ID3D11Texture2D>,
    }

    impl DesktopCapturer {
        /// Opens DXGI Desktop Duplication for `monitor_idx` with initial output dimensions `out_w x out_h`.
        /// Falls back to live GDI polling when DXGI duplication is unavailable (e.g. `0x80070057`).
        pub fn new(monitor_idx: usize, out_w: u32, out_h: u32) -> windows::core::Result<Self> {
            let (device, ctx) = create_d3d11_device()?;
            let dxgi_dev: IDXGIDevice = device.cast()?;
            let adapter = unsafe { dxgi_dev.GetAdapter()? };
            let (rect_left, rect_top, src_w, src_h, dupl) = match unsafe {
                adapter.EnumOutputs(monitor_idx as u32)
            } {
                Ok(output) => {
                    let output_desc = unsafe { output.GetDesc()? };
                    let rect = output_desc.DesktopCoordinates;
                    let sw = (rect.right - rect.left).max(2) as u32;
                    let sh = (rect.bottom - rect.top).max(2) as u32;
                    let dupl_opt = match output.cast::<IDXGIOutput1>() {
                        Ok(output1) => match unsafe { output1.DuplicateOutput(&device) } {
                            Ok(d) => Some(d),
                            Err(err) => {
                                tracing::warn!(
                                    monitor_idx,
                                    error = %err,
                                    "DXGI DuplicateOutput failed; falling back to live GDI capture"
                                );
                                None
                            }
                        },
                        Err(err) => {
                            tracing::warn!(
                                monitor_idx,
                                error = %err,
                                "IDXGIOutput1 cast failed; falling back to live GDI capture"
                            );
                            None
                        }
                    };
                    (rect.left, rect.top, sw, sh, dupl_opt)
                }
                Err(err) => {
                    let sw = unsafe { GetSystemMetrics(SM_CXSCREEN) }.max(2) as u32;
                    let sh = unsafe { GetSystemMetrics(SM_CYSCREEN) }.max(2) as u32;
                    tracing::warn!(
                        monitor_idx,
                        width = sw,
                        height = sh,
                        error = %err,
                        "DXGI EnumOutputs failed; falling back to primary screen GDI capture"
                    );
                    (0, 0, sw, sh, None)
                }
            };

            let target_w = if out_w == 0 { src_w & !1 } else { out_w & !1 };
            let target_h = if out_h == 0 { src_h & !1 } else { out_h & !1 };
            let converter = VideoConverter::new(&device, &ctx, src_w, src_h, target_w, target_h)?;

            Ok(Self {
                device,
                ctx,
                dupl,
                monitor_rect: (rect_left, rect_top, src_w, src_h),
                converter,
                has_frame: false,
                dxgi_ever_succeeded: false,
                last_gdi_poll: None,
                last_gdi_hash: None,
                staging_bgra: None,
                last_tex: None,
            })
        }

        fn poll_gdi_if_due(&mut self) -> Option<Vec<u8>> {
            if self.has_frame
                && self
                    .last_gdi_poll
                    .is_some_and(|t| t.elapsed() < std::time::Duration::from_millis(66))
            {
                return None;
            }
            let (x, y, w, h) = self.monitor_rect;
            let bgra = capture_rect_gdi_bgra(x, y, w, h).ok()?;
            self.last_gdi_poll = Some(std::time::Instant::now());
            let hash = *blake3::hash(&bgra).as_bytes();
            if self.has_frame && self.last_gdi_hash == Some(hash) {
                return None;
            }
            self.last_gdi_hash = Some(hash);
            self.has_frame = true;
            Some(bgra)
        }

        fn upload_bgra_to_nv12(&self, bgra: &[u8], w: u32, h: u32) -> windows::core::Result<()> {
            let tex_desc = D3D11_TEXTURE2D_DESC {
                Width: w,
                Height: h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: 0,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let init = D3D11_SUBRESOURCE_DATA {
                pSysMem: bgra.as_ptr().cast(),
                SysMemPitch: w * 4,
                SysMemSlicePitch: 0,
            };
            let mut tex = None;
            unsafe {
                self.device
                    .CreateTexture2D(&tex_desc, Some(&init), Some(&mut tex))?
            };
            if let Some(tex) = tex {
                self.converter.convert_bgra_to_nv12(&self.ctx, &tex)?;
            }
            Ok(())
        }

        /// Returns `(x, y, width, height)` of the captured monitor in virtual desktop coordinates.
        #[must_use]
        pub const fn monitor_rect(&self) -> (i32, i32, u32, u32) {
            self.monitor_rect
        }

        /// Returns the D3D11 device, context, and NV12 output texture descriptor.
        #[must_use]
        pub fn encoder_target(
            &self,
        ) -> (
            &ID3D11Device,
            &ID3D11DeviceContext,
            &D3D11_TEXTURE2D_DESC,
            &ID3D11Texture2D,
        ) {
            (
                &self.device,
                &self.ctx,
                &self.converter.nv12_desc,
                &self.converter.nv12_tex,
            )
        }

        /// Updates the downscaled output resolution when viewport stabilizes.
        pub fn resize_output(&mut self, out_w: u32, out_h: u32) -> windows::core::Result<()> {
            let w = out_w.max(2) & !1;
            let h = out_h.max(2) & !1;
            if w == self.converter.out_w && h == self.converter.out_h {
                return Ok(());
            }
            self.converter = VideoConverter::new(
                &self.device,
                &self.ctx,
                self.converter.src_w,
                self.converter.src_h,
                w,
                h,
            )?;
            Ok(())
        }

        /// Waits up to `timeout_ms` for a new desktop frame. Returns `Ok(true)` if a new frame
        /// arrived (or changed under GDI fallback), `Ok(false)` when the screen is idle.
        pub fn capture_nv12(&mut self, timeout_ms: u32) -> windows::core::Result<bool> {
            let Some(dupl) = self.dupl.as_ref() else {
                if self.has_frame {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(
                        timeout_ms.min(33),
                    )));
                }
                if let Some(bgra) = self.poll_gdi_if_due() {
                    let (_, _, w, h) = self.monitor_rect;
                    self.upload_bgra_to_nv12(&bgra, w, h)?;
                    return Ok(true);
                }
                return Ok(false);
            };

            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut desktop_res: Option<IDXGIResource> = None;

            match unsafe { dupl.AcquireNextFrame(timeout_ms, &mut frame_info, &mut desktop_res) } {
                Ok(()) => {
                    let Some(res) = desktop_res else {
                        unsafe {
                            let _ = dupl.ReleaseFrame();
                        }
                        return Err(windows::core::Error::from(
                            windows::Win32::Foundation::E_POINTER,
                        ));
                    };
                    let tex: ID3D11Texture2D = res.cast()?;
                    let conv_res = self.converter.convert_bgra_to_nv12(&self.ctx, &tex);
                    self.last_tex = Some(tex);
                    unsafe {
                        let _ = dupl.ReleaseFrame();
                    }
                    conv_res?;
                    if frame_info.LastPresentTime > 0 {
                        self.dxgi_ever_succeeded = true;
                    }
                    self.has_frame = true;
                    Ok(true)
                }
                Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    if !self.dxgi_ever_succeeded
                        && let Some(bgra) = self.poll_gdi_if_due()
                    {
                        let (_, _, w, h) = self.monitor_rect;
                        self.upload_bgra_to_nv12(&bgra, w, h)?;
                        return Ok(true);
                    }
                    Ok(false)
                }
                Err(err) if err.code() == DXGI_ERROR_ACCESS_LOST => Err(err),
                Err(err) => Err(err),
            }
        }

        /// Captures the next desktop frame into tightly packed `BGRA8` (`dst`).
        /// Returns `Ok(Some((width, height)))` on a new frame or `Ok(None)` on timeout.
        pub fn capture_bgra(
            &mut self,
            timeout_ms: u32,
            dst: &mut Vec<u8>,
        ) -> windows::core::Result<Option<(u32, u32)>> {
            let (_, _, w, h) = self.monitor_rect;
            let Some(dupl) = self.dupl.as_ref() else {
                if self.has_frame {
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(
                        timeout_ms.min(33),
                    )));
                }
                if let Some(bgra) = self.poll_gdi_if_due() {
                    *dst = bgra;
                    return Ok(Some((w, h)));
                }
                return Ok(None);
            };

            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut desktop_res: Option<IDXGIResource> = None;

            match unsafe { dupl.AcquireNextFrame(timeout_ms, &mut frame_info, &mut desktop_res) } {
                Ok(()) => {
                    let Some(res) = desktop_res else {
                        unsafe {
                            let _ = dupl.ReleaseFrame();
                        }
                        return Err(windows::core::Error::from(
                            windows::Win32::Foundation::E_POINTER,
                        ));
                    };
                    let tex: ID3D11Texture2D = res.cast()?;
                    let rb_res = readback_texture_bgra(
                        &self.device,
                        &self.ctx,
                        &mut self.staging_bgra,
                        &tex,
                        w,
                        h,
                        dst,
                    );
                    self.last_tex = Some(tex);
                    unsafe {
                        let _ = dupl.ReleaseFrame();
                    }
                    rb_res?;
                    if frame_info.LastPresentTime > 0 {
                        self.dxgi_ever_succeeded = true;
                    }
                    self.has_frame = true;
                    Ok(Some((w, h)))
                }
                Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => {
                    if !self.dxgi_ever_succeeded
                        && let Some(bgra) = self.poll_gdi_if_due()
                    {
                        *dst = bgra;
                        return Ok(Some((w, h)));
                    }
                    Ok(None)
                }
                Err(err) => Err(err),
            }
        }

        /// Reads back the most recently captured frame into `dst` (for `Auto` crisp settling).
        pub fn readback_last_bgra(
            &mut self,
            dst: &mut Vec<u8>,
        ) -> windows::core::Result<(u32, u32)> {
            let (x, y, w, h) = self.monitor_rect;
            if let Some(tex) = &self.last_tex {
                readback_texture_bgra(
                    &self.device,
                    &self.ctx,
                    &mut self.staging_bgra,
                    tex,
                    w,
                    h,
                    dst,
                )?;
                return Ok((w, h));
            }
            let bgra = capture_rect_gdi_bgra(x, y, w, h)?;
            *dst = bgra;
            Ok((w, h))
        }
    }

    /// `Windows.Graphics.Capture` single-window capturer (view-only in v0.3).
    pub struct WindowCapturer {
        hwnd: usize,
        device: ID3D11Device,
        ctx: ID3D11DeviceContext,
        _item: GraphicsCaptureItem,
        frame_pool: Direct3D11CaptureFramePool,
        session: GraphicsCaptureSession,
        latest_tex: Arc<Mutex<Option<(ID3D11Texture2D, u32, u32)>>>,
        converter: VideoConverter,
        staging_bgra: Option<(ID3D11Texture2D, u32, u32)>,
        last_tex: Option<(ID3D11Texture2D, u32, u32)>,
    }

    impl WindowCapturer {
        /// Starts WGC capture for the specified `HWND`.
        pub fn new(hwnd: usize, out_w: u32, out_h: u32) -> windows::core::Result<Self> {
            ensure_winrt_init();
            let (device, ctx) = create_d3d11_device()?;
            let dxgi_dev: IDXGIDevice = device.cast()?;
            let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi_dev)? };
            let winrt_dev: IDirect3DDevice = inspectable.cast()?;

            let interop =
                windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()?;
            let item: GraphicsCaptureItem =
                unsafe { interop.CreateForWindow(HWND(hwnd as *mut c_void))? };
            let size = item.Size()?;
            let src_w = size.Width.max(2) as u32;
            let src_h = size.Height.max(2) as u32;

            let frame_pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
                &winrt_dev,
                DirectXPixelFormat::B8G8R8A8UIntNormalized,
                2,
                size,
            )?;
            let latest_tex: Arc<Mutex<Option<(ID3D11Texture2D, u32, u32)>>> =
                Arc::new(Mutex::new(None));
            let latest_cb = Arc::clone(&latest_tex);
            frame_pool.FrameArrived(&windows::Foundation::TypedEventHandler::new(
                move |pool: windows::core::Ref<Direct3D11CaptureFramePool>, _| {
                    if let Some(pool) = pool.as_ref()
                        && let Ok(frame) = pool.TryGetNextFrame()
                        && let Ok(surface) = frame.Surface()
                        && let Ok(access) = surface.cast::<IDirect3DDxgiInterfaceAccess>()
                        && let Ok(tex) = unsafe { access.GetInterface::<ID3D11Texture2D>() }
                        && let Ok(sz) = frame.ContentSize()
                    {
                        let mut guard = latest_cb
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        *guard = Some((tex, sz.Width.max(2) as u32, sz.Height.max(2) as u32));
                    }
                    Ok(())
                },
            ))?;

            let session = frame_pool.CreateCaptureSession(&item)?;
            let _ = session.SetIsBorderRequired(false);
            let _ = session.SetIsCursorCaptureEnabled(false);
            session.StartCapture()?;

            let target_w = if out_w == 0 { src_w & !1 } else { out_w & !1 };
            let target_h = if out_h == 0 { src_h & !1 } else { out_h & !1 };
            let converter = VideoConverter::new(&device, &ctx, src_w, src_h, target_w, target_h)?;

            Ok(Self {
                hwnd,
                device,
                ctx,
                _item: item,
                frame_pool,
                session,
                latest_tex,
                converter,
                staging_bgra: None,
                last_tex: None,
            })
        }

        /// Returns `true` if the target window has been closed.
        #[must_use]
        pub fn is_window_closed(&self) -> bool {
            unsafe { IsWindow(self.hwnd as windows_sys::Win32::Foundation::HWND) == 0 }
        }

        /// Returns `(src_w, src_h)` of the current converter input.
        #[must_use]
        pub const fn source_size(&self) -> (u32, u32) {
            (self.converter.src_w, self.converter.src_h)
        }

        /// Returns the D3D11 device, context, and NV12 output texture descriptor.
        #[must_use]
        pub fn encoder_target(
            &self,
        ) -> (
            &ID3D11Device,
            &ID3D11DeviceContext,
            &D3D11_TEXTURE2D_DESC,
            &ID3D11Texture2D,
        ) {
            (
                &self.device,
                &self.ctx,
                &self.converter.nv12_desc,
                &self.converter.nv12_tex,
            )
        }

        /// Rebuilds internal textures and frame pool when source or downscale dimensions change.
        pub fn rebuild_sizes(
            &mut self,
            src_w: u32,
            src_h: u32,
            out_w: u32,
            out_h: u32,
        ) -> windows::core::Result<()> {
            let sw = src_w.max(2);
            let sh = src_h.max(2);
            let ow = out_w.max(2) & !1;
            let oh = out_h.max(2) & !1;
            if sw == self.converter.src_w
                && sh == self.converter.src_h
                && ow == self.converter.out_w
                && oh == self.converter.out_h
            {
                return Ok(());
            }
            self.converter = VideoConverter::new(&self.device, &self.ctx, sw, sh, ow, oh)?;
            Ok(())
        }

        /// Consumes the latest WGC frame if available. Returns `Ok(Some((src_w, src_h)))` when a
        /// new frame arrived, or `Ok(None)` when unchanged.
        pub fn try_capture_nv12(&mut self) -> windows::core::Result<Option<(u32, u32)>> {
            let next = {
                let mut guard = self
                    .latest_tex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.take()
            };
            let Some((tex, w, h)) = next else {
                return Ok(None);
            };
            if w != self.converter.src_w || h != self.converter.src_h {
                return Ok(Some((w, h)));
            }
            self.converter.convert_bgra_to_nv12(&self.ctx, &tex)?;
            self.last_tex = Some((tex, w, h));
            Ok(Some((w, h)))
        }

        /// Consumes the latest WGC frame into tightly packed `BGRA8` (`dst`).
        pub fn try_capture_bgra(
            &mut self,
            dst: &mut Vec<u8>,
        ) -> windows::core::Result<Option<(u32, u32)>> {
            let next = {
                let mut guard = self
                    .latest_tex
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.take()
            };
            let Some((tex, w, h)) = next else {
                return Ok(None);
            };
            readback_texture_bgra(
                &self.device,
                &self.ctx,
                &mut self.staging_bgra,
                &tex,
                w,
                h,
                dst,
            )?;
            self.last_tex = Some((tex, w, h));
            Ok(Some((w, h)))
        }

        /// Reads back the most recently captured WGC frame into `dst`.
        pub fn readback_last_bgra(
            &mut self,
            dst: &mut Vec<u8>,
        ) -> windows::core::Result<Option<(u32, u32)>> {
            if let Some((tex, w, h)) = &self.last_tex {
                readback_texture_bgra(
                    &self.device,
                    &self.ctx,
                    &mut self.staging_bgra,
                    tex,
                    *w,
                    *h,
                    dst,
                )?;
                return Ok(Some((*w, *h)));
            }
            if let Ok((bgra, w, h)) = capture_window_gdi_bgra(self.hwnd) {
                *dst = bgra;
                return Ok(Some((w, h)));
            }
            Ok(None)
        }
    }

    impl Drop for WindowCapturer {
        fn drop(&mut self) {
            let _ = self.session.Close();
            let _ = self.frame_pool.Close();
        }
    }

    /// Captures a single PNG screenshot of the requested monitor or window.
    pub fn capture_snapshot_png(
        source: Option<&ScreenSourceRef>,
    ) -> Result<ScreenSnapshot, (ErrorCode, String)> {
        let (kind, id) = match source {
            Some(s) => (
                ScreenSourceKind::try_from(s.kind).unwrap_or(ScreenSourceKind::Monitor),
                s.id.as_str(),
            ),
            None => (ScreenSourceKind::Monitor, "monitor:0"),
        };

        match kind {
            ScreenSourceKind::Monitor | ScreenSourceKind::Unspecified => {
                let idx = parse_monitor_index(id)?;
                capture_monitor_png(idx).map_err(|e| (ErrorCode::Internal, e.to_string()))
            }
            ScreenSourceKind::Window => {
                let hwnd = parse_hwnd(id)?;
                capture_window_png(hwnd).map_err(|e| (ErrorCode::Internal, e.to_string()))
            }
        }
    }

    fn capture_monitor_png(monitor_idx: usize) -> windows::core::Result<ScreenSnapshot> {
        let (device, ctx) = create_d3d11_device()?;
        let dxgi_dev: IDXGIDevice = device.cast()?;
        let adapter = unsafe { dxgi_dev.GetAdapter()? };
        let output = unsafe { adapter.EnumOutputs(monitor_idx as u32)? };
        let desc = unsafe { output.GetDesc()? };
        let w = (desc.DesktopCoordinates.right - desc.DesktopCoordinates.left).max(1) as u32;
        let h = (desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top).max(1) as u32;
        let output1: IDXGIOutput1 = output.cast()?;
        let dupl = unsafe { output1.DuplicateOutput(&device)? };

        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut res: Option<IDXGIResource> = None;
        for _ in 0..5 {
            match unsafe { dupl.AcquireNextFrame(150, &mut frame_info, &mut res) } {
                Ok(()) => {
                    if frame_info.LastPresentTime == 0 {
                        res = None;
                        unsafe {
                            let _ = dupl.ReleaseFrame();
                        }
                        continue;
                    }
                    break;
                }
                Err(err) if err.code() == DXGI_ERROR_WAIT_TIMEOUT => continue,
                Err(err) => return Err(err),
            }
        }
        if let Some(res) = res {
            let tex: ID3D11Texture2D = res.cast()?;
            let snap = encode_bgra_texture_to_png(&device, &ctx, &tex, w, h);
            unsafe {
                let _ = dupl.ReleaseFrame();
            }
            return snap;
        }
        drop(dupl);
        let bgra = capture_rect_gdi_bgra(
            desc.DesktopCoordinates.left,
            desc.DesktopCoordinates.top,
            w,
            h,
        )?;
        unsafe { encode_bgra_rows_to_png(bgra.as_ptr(), (w * 4) as usize, w, h) }
    }

    fn capture_window_png(hwnd: usize) -> windows::core::Result<ScreenSnapshot> {
        if let Ok(cap) = WindowCapturer::new(hwnd, 0, 0) {
            for _ in 0..25 {
                if let Some((tex, w, h)) = {
                    let mut guard = cap
                        .latest_tex
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.take()
                } {
                    return encode_bgra_texture_to_png(&cap.device, &cap.ctx, &tex, w, h);
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
        let (bgra, w, h) = capture_window_gdi_bgra(hwnd)?;
        unsafe { encode_bgra_rows_to_png(bgra.as_ptr(), (w * 4) as usize, w, h) }
    }

    struct GdiDcGuard(sys_gdi::HDC, bool);
    impl Drop for GdiDcGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() {
                    if self.1 {
                        sys_gdi::DeleteDC(self.0);
                    } else {
                        sys_gdi::ReleaseDC(ptr::null_mut(), self.0);
                    }
                }
            }
        }
    }

    struct GdiObjGuard(sys_gdi::HGDIOBJ);
    impl Drop for GdiObjGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() {
                    sys_gdi::DeleteObject(self.0);
                }
            }
        }
    }

    struct GdiSelectGuard(sys_gdi::HDC, sys_gdi::HGDIOBJ);
    impl Drop for GdiSelectGuard {
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() && !self.1.is_null() {
                    sys_gdi::SelectObject(self.0, self.1);
                }
            }
        }
    }

    fn create_top_down_dib(
        mem_dc: sys_gdi::HDC,
        width: u32,
        height: u32,
    ) -> windows::core::Result<(sys_gdi::HBITMAP, *mut u8)> {
        let bmi = sys_gdi::BITMAPINFO {
            bmiHeader: sys_gdi::BITMAPINFOHEADER {
                biSize: size_of::<sys_gdi::BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: sys_gdi::BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [sys_gdi::RGBQUAD {
                rgbBlue: 0,
                rgbGreen: 0,
                rgbRed: 0,
                rgbReserved: 0,
            }],
        };
        let mut bits: *mut c_void = ptr::null_mut();
        let hbm = unsafe {
            sys_gdi::CreateDIBSection(
                mem_dc,
                &bmi,
                sys_gdi::DIB_RGB_COLORS,
                &mut bits,
                ptr::null_mut(),
                0,
            )
        };
        if hbm.is_null() || bits.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        Ok((hbm, bits.cast::<u8>()))
    }

    fn capture_rect_gdi_bgra(
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    ) -> windows::core::Result<Vec<u8>> {
        if width == 0 || height == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let screen_dc = unsafe { sys_gdi::GetDC(ptr::null_mut()) };
        if screen_dc.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        let _screen_guard = GdiDcGuard(screen_dc, false);

        let mem_dc = unsafe { sys_gdi::CreateCompatibleDC(screen_dc) };
        if mem_dc.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        let _mem_guard = GdiDcGuard(mem_dc, true);

        let (hbm, bits) = create_top_down_dib(mem_dc, width, height)?;
        let _hbm_guard = GdiObjGuard(hbm);

        let prev = unsafe { sys_gdi::SelectObject(mem_dc, hbm) };
        let _sel_guard = GdiSelectGuard(mem_dc, prev);

        let ok = unsafe {
            sys_gdi::BitBlt(
                mem_dc,
                0,
                0,
                width as i32,
                height as i32,
                screen_dc,
                x,
                y,
                sys_gdi::SRCCOPY,
            )
        };
        if ok == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let len = (width as usize) * (height as usize) * 4;
        let slice = unsafe { std::slice::from_raw_parts(bits, len) };
        Ok(slice.to_vec())
    }

    fn capture_window_gdi_bgra(hwnd: usize) -> windows::core::Result<(Vec<u8>, u32, u32)> {
        let sys_hwnd = hwnd as SysHwnd;
        let mut rect = RECT::default();
        if unsafe { GetWindowRect(sys_hwnd, &mut rect) } == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let width = (rect.right - rect.left).max(0) as u32;
        let height = (rect.bottom - rect.top).max(0) as u32;
        if width == 0 || height == 0 {
            return Err(windows::core::Error::from_thread());
        }

        let screen_dc = unsafe { sys_gdi::GetDC(ptr::null_mut()) };
        if screen_dc.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        let _screen_guard = GdiDcGuard(screen_dc, false);

        let mem_dc = unsafe { sys_gdi::CreateCompatibleDC(screen_dc) };
        if mem_dc.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        let _mem_guard = GdiDcGuard(mem_dc, true);

        let (hbm, bits) = create_top_down_dib(mem_dc, width, height)?;
        let _hbm_guard = GdiObjGuard(hbm);

        let prev = unsafe { sys_gdi::SelectObject(mem_dc, hbm) };
        let _sel_guard = GdiSelectGuard(mem_dc, prev);

        let mut ok = unsafe { PrintWindow(sys_hwnd, mem_dc, 2) };
        if ok == 0 {
            ok = unsafe { PrintWindow(sys_hwnd, mem_dc, 0) };
        }
        if ok == 0 {
            return Err(windows::core::Error::from_thread());
        }
        let len = (width as usize) * (height as usize) * 4;
        let slice = unsafe { std::slice::from_raw_parts(bits, len) };
        Ok((slice.to_vec(), width, height))
    }

    unsafe fn encode_bgra_rows_to_png(
        src: *const u8,
        pitch: usize,
        width: u32,
        height: u32,
    ) -> windows::core::Result<ScreenSnapshot> {
        let mut rgba = vec![0u8; (width * height * 4) as usize];
        for y in 0..height as usize {
            let row_src =
                unsafe { std::slice::from_raw_parts(src.add(y * pitch), width as usize * 4) };
            let row_dst = &mut rgba[y * width as usize * 4..(y + 1) * width as usize * 4];
            for (d, s) in row_dst
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(row_src.as_chunks::<4>().0.iter())
            {
                d[0] = s[2];
                d[1] = s[1];
                d[2] = s[0];
                d[3] = 255;
            }
        }

        let mut png_bytes = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder
                .write_header()
                .map_err(|_| windows::core::Error::from_thread())?;
            writer
                .write_image_data(&rgba)
                .map_err(|_| windows::core::Error::from_thread())?;
        }

        Ok(ScreenSnapshot {
            width,
            height,
            png_bytes,
        })
    }

    fn encode_bgra_texture_to_png(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        tex: &ID3D11Texture2D,
        width: u32,
        height: u32,
    ) -> windows::core::Result<ScreenSnapshot> {
        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging = None;
        unsafe { device.CreateTexture2D(&staging_desc, None, Some(&mut staging))? };
        let Some(staging) = staging else {
            return Err(windows::core::Error::from(
                windows::Win32::Foundation::E_POINTER,
            ));
        };
        unsafe { ctx.CopyResource(&staging, tex) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe { ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))? };
        let snap = unsafe {
            encode_bgra_rows_to_png(
                mapped.pData as *const u8,
                mapped.RowPitch as usize,
                width,
                height,
            )
        };
        unsafe { ctx.Unmap(&staging, 0) };
        snap
    }

    fn readback_texture_bgra(
        device: &ID3D11Device,
        ctx: &ID3D11DeviceContext,
        staging_slot: &mut Option<(ID3D11Texture2D, u32, u32)>,
        tex: &ID3D11Texture2D,
        width: u32,
        height: u32,
        dst: &mut Vec<u8>,
    ) -> windows::core::Result<()> {
        let need_new = match staging_slot {
            Some((_, sw, sh)) => *sw != width || *sh != height,
            None => true,
        };
        if need_new {
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging = None;
            unsafe { device.CreateTexture2D(&staging_desc, None, Some(&mut staging))? };
            let Some(staging) = staging else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_POINTER,
                ));
            };
            *staging_slot = Some((staging, width, height));
        }
        let Some((staging, _, _)) = staging_slot.as_ref() else {
            return Err(windows::core::Error::from(
                windows::Win32::Foundation::E_POINTER,
            ));
        };
        unsafe { ctx.CopyResource(staging, tex) };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe { ctx.Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))? };
        let row_bytes = (width as usize) * 4;
        let total = row_bytes * (height as usize);
        dst.resize(total, 0);
        let pitch = mapped.RowPitch as usize;
        let src_ptr = mapped.pData as *const u8;
        unsafe {
            for r in 0..(height as usize) {
                let src_row = std::slice::from_raw_parts(src_ptr.add(r * pitch), row_bytes);
                let dst_off = r * row_bytes;
                dst[dst_off..dst_off + row_bytes].copy_from_slice(src_row);
            }
            ctx.Unmap(staging, 0);
        }
        Ok(())
    }

    /// Samples current cursor visibility, position, and RGBA8 shape (caching seen `HCURSOR` IDs).
    pub fn sample_cursor(
        monitor_rect: (i32, i32, u32, u32),
        cached_ids: &mut HashSet<u64>,
    ) -> Option<CapturedCursorState> {
        let mut ci = CURSORINFO {
            cbSize: size_of::<CURSORINFO>() as u32,
            flags: 0,
            hCursor: ptr::null_mut(),
            ptScreenPos: windows_sys::Win32::Foundation::POINT { x: 0, y: 0 },
        };
        if unsafe { GetCursorInfo(&mut ci) } == 0 {
            return None;
        }
        let visible = (ci.flags & CURSOR_SHOWING) != 0;
        let cursor_id = ci.hCursor as usize as u64;
        let shape = if visible && cursor_id != 0 && cached_ids.insert(cursor_id) {
            extract_cursor_rgba(ci.hCursor)
        } else {
            None
        };

        Some(CapturedCursorState {
            cursor_id,
            visible,
            x: ci.ptScreenPos.x - monitor_rect.0,
            y: ci.ptScreenPos.y - monitor_rect.1,
            shape,
        })
    }

    fn extract_cursor_rgba(
        hcursor: windows_sys::Win32::UI::WindowsAndMessaging::HCURSOR,
    ) -> Option<(u32, u32, u32, u32, Vec<u8>)> {
        let mut ii = unsafe { std::mem::zeroed::<ICONINFO>() };
        if unsafe { GetIconInfo(hcursor, &mut ii) } == 0 {
            return None;
        }
        struct IconGuard(ICONINFO);
        impl Drop for IconGuard {
            fn drop(&mut self) {
                unsafe {
                    if !self.0.hbmColor.is_null() {
                        let _ =
                            DeleteObject(windows::Win32::Graphics::Gdi::HGDIOBJ(self.0.hbmColor));
                    }
                    if !self.0.hbmMask.is_null() {
                        let _ =
                            DeleteObject(windows::Win32::Graphics::Gdi::HGDIOBJ(self.0.hbmMask));
                    }
                }
            }
        }
        let _guard = IconGuard(ii);

        let w = 32u32;
        let h = 32u32;
        let hdc = unsafe { CreateCompatibleDC(None) };
        if hdc.is_invalid() {
            return None;
        }
        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut buf = vec![0u8; (w * h * 4) as usize];
        let target_bm = if !ii.hbmColor.is_null() {
            ii.hbmColor
        } else {
            ii.hbmMask
        };
        let rows = unsafe {
            GetDIBits(
                hdc,
                windows::Win32::Graphics::Gdi::HBITMAP(target_bm),
                0,
                h,
                Some(buf.as_mut_ptr().cast()),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        unsafe {
            let _ = DeleteDC(hdc);
        }
        if rows == 0 {
            return None;
        }
        let mono = ii.hbmColor.is_null();
        for px in buf.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
            if mono {
                // Monochrome cursor AND-mask: 0 = opaque black pixel, 255 = transparent background.
                px[3] = if px[0] == 0 && px[1] == 0 && px[2] == 0 {
                    255
                } else {
                    0
                };
            }
        }
        let _ = DestroyIcon;
        Some((w, h, ii.xHotspot, ii.yHotspot, buf))
    }
}

#[cfg(not(windows))]
#[allow(missing_docs)]
mod stub {
    use natmux_proto::ErrorCode;
    use natmux_proto::wire::screen::{ScreenSnapshot, ScreenSourceRef, ScreenSourcesList};

    #[derive(Debug, Clone)]
    pub struct CapturedCursorState {
        pub cursor_id: u64,
        pub visible: bool,
        pub x: i32,
        pub y: i32,
        pub shape: Option<(u32, u32, u32, u32, Vec<u8>)>,
    }

    pub struct DesktopCapturer;
    pub struct WindowCapturer;

    pub fn list_sources() -> Result<ScreenSourcesList, (ErrorCode, String)> {
        Err((
            ErrorCode::Unsupported,
            "screen capture is only supported on Windows hosts".to_owned(),
        ))
    }

    pub fn capture_snapshot_png(
        _source: Option<&ScreenSourceRef>,
    ) -> Result<ScreenSnapshot, (ErrorCode, String)> {
        Err((
            ErrorCode::Unsupported,
            "screen capture is only supported on Windows hosts".to_owned(),
        ))
    }
}
