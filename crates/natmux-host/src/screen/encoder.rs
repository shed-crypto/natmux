//! Low-latency H.264 Annex B encoder (Media Foundation HW/SW) and adaptive bitrate/scale control.

use std::time::{Duration, Instant};

const MIN_BITRATE_BPS: u32 = 250_000;
const MAX_BITRATE_BPS: u32 = 30_000_000;
const BASE_1080P_BITRATE_BPS: u64 = 8_000_000;
/// Starting bitrate at 1080p on a direct (non-relay) path; adaptive control lowers it on pressure.
const DIRECT_1080P_BITRATE_BPS: u64 = 20_000_000;
const PIXELS_1080P: u64 = 1920 * 1080;

/// Selects the largest discrete downscale (`1`, `3/4`, `1/2`, `1/3`) whose resulting dimensions
/// remain at least as large as the client viewport, aligned to even pixel boundaries.
#[must_use]
pub fn select_downscale_dimensions(
    src_w: u32,
    src_h: u32,
    viewport_w: u32,
    viewport_h: u32,
) -> (u32, u32) {
    let safe_w = (src_w.max(2)) & !1;
    let safe_h = (src_h.max(2)) & !1;
    if viewport_w == 0 || viewport_h == 0 {
        return (safe_w, safe_h);
    }

    // Check smallest-to-largest scale factors: 1/3, 1/2, 3/4, 1/1.
    const SCALES: [(u32, u32); 4] = [(1, 3), (1, 2), (3, 4), (1, 1)];
    for (num, den) in SCALES {
        let cand_w = ((safe_w * num) / den).max(2) & !1;
        let cand_h = ((safe_h * num) / den).max(2) & !1;
        if cand_w >= viewport_w && cand_h >= viewport_h {
            return (cand_w, cand_h);
        }
    }
    (safe_w, safe_h)
}

/// Adaptive CBR bitrate controller (`x0.8` on transport pressure drop, `x1.1` after 5s stable).
#[derive(Debug, Clone)]
pub struct BitrateController {
    current_bps: u32,
    max_bps: u32,
    last_drop_or_bump: Instant,
    last_drop: Option<Instant>,
}

impl BitrateController {
    /// Computes initial bitrate scaled by pixel count (`8 Mbps` at `1920x1080`) within `[0.25, 30] Mbps`
    /// and capped at `relay_max_mbps` when connected via relay.
    #[must_use]
    pub fn new(width: u32, height: u32, is_relay: bool, relay_max_mbps: u32) -> Self {
        let pixels = u64::from(width.max(2)) * u64::from(height.max(2));
        let base = if is_relay {
            BASE_1080P_BITRATE_BPS
        } else {
            DIRECT_1080P_BITRATE_BPS
        };
        let scaled = ((base * pixels) / PIXELS_1080P)
            .clamp(u64::from(MIN_BITRATE_BPS), u64::from(MAX_BITRATE_BPS))
            as u32;
        let max_bps = if is_relay {
            relay_max_mbps
                .saturating_mul(1_000_000)
                .clamp(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
        } else {
            MAX_BITRATE_BPS
        };
        Self {
            current_bps: scaled.min(max_bps),
            max_bps,
            last_drop_or_bump: Instant::now(),
            last_drop: None,
        }
    }

    /// Returns the current target bitrate in bits per second.
    #[must_use]
    pub const fn bitrate_bps(&self) -> u32 {
        self.current_bps
    }

    /// Reduces bitrate by `20%` (`x0.8`) when a frame had to be dropped due to transport pressure,
    /// rate-limited to at most once per second so brief Wi-Fi micro-bursts do not collapse quality.
    /// Returns `Some(new_bps)` if the bitrate changed.
    pub fn on_frame_dropped(&mut self) -> Option<u32> {
        let now = Instant::now();
        self.last_drop_or_bump = now;
        if let Some(prev) = self.last_drop
            && now.duration_since(prev) < Duration::from_secs(1)
        {
            return None;
        }
        self.last_drop = Some(now);
        let next = ((u64::from(self.current_bps) * 8) / 10).max(u64::from(MIN_BITRATE_BPS)) as u32;
        if next != self.current_bps {
            self.current_bps = next;
            Some(next)
        } else {
            None
        }
    }

    /// Increases bitrate by `15%` (`x1.15`) if `3s` have elapsed without transport drops.
    /// Returns `Some(new_bps)` if the bitrate changed.
    pub fn maybe_step_up(&mut self, now: Instant) -> Option<u32> {
        if now.duration_since(self.last_drop_or_bump) < Duration::from_secs(3) {
            return None;
        }
        self.last_drop_or_bump = now;
        let next = ((u64::from(self.current_bps) * 115) / 100).min(u64::from(self.max_bps)) as u32;
        if next != self.current_bps {
            self.current_bps = next;
            Some(next)
        } else {
            None
        }
    }
}

#[cfg(windows)]
pub use win::H264Encoder;

#[cfg(not(windows))]
/// Non-Windows stub H.264 encoder.
pub struct H264Encoder;

#[cfg(not(windows))]
impl H264Encoder {
    /// Non-Windows stub returning `NoEncoder`.
    pub fn unsupported_reason() -> &'static str {
        "H.264 screen encoding is only supported on Windows hosts in v0.3"
    }
}

#[cfg(windows)]
mod win {
    use std::mem::ManuallyDrop;
    use std::ptr;

    use windows::Win32::Graphics::Direct3D11::{
        D3D11_CPU_ACCESS_READ, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_TEXTURE2D_DESC,
        D3D11_USAGE_STAGING, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    };
    use windows::Win32::Media::MediaFoundation::{
        CLSID_MSH264EncoderMFT, CODECAPI_AVEncCommonLowLatency, CODECAPI_AVEncCommonMeanBitRate,
        CODECAPI_AVEncCommonRateControlMode, CODECAPI_AVEncMPVDefaultBPictureCount,
        CODECAPI_AVEncVideoForceKeyFrame, ICodecAPI, IMFActivate, IMFAttributes,
        IMFDXGIDeviceManager, IMFMediaBuffer, IMFMediaEventGenerator, IMFMediaType, IMFSample,
        IMFTransform, METransformHaveOutput, METransformNeedInput, MF_E_TRANSFORM_NEED_MORE_INPUT,
        MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NONE, MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE,
        MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MPEG_SEQUENCE_HEADER,
        MF_MT_MPEG2_PROFILE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE,
        MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, MF_SA_D3D11_AWARE, MF_TRANSFORM_ASYNC,
        MF_TRANSFORM_ASYNC_UNLOCK, MF_TRANSFORM_FLAGS_Attribute, MFCreateDXGIDeviceManager,
        MFCreateDXGISurfaceBuffer, MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample,
        MFMediaType_Video, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ASYNCMFT,
        MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_ENUM_FLAG_SYNCMFT,
        MFT_FRIENDLY_NAME_Attribute, MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
        MFT_MESSAGE_NOTIFY_END_OF_STREAM, MFT_MESSAGE_NOTIFY_START_OF_STREAM,
        MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER, MFT_REGISTER_TYPE_INFO, MFTEnumEx,
        MFVideoFormat_H264, MFVideoFormat_NV12, MFVideoInterlace_Progressive,
        eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile_Base, eAVEncH264VProfile_High,
        eAVEncH264VProfile_Main,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoTaskMemFree};
    use windows::Win32::System::Variant::VARIANT;
    use windows::core::{Interface, PWSTR};

    /// Encoded H.264 Annex B packet produced by [`H264Encoder`].
    pub struct EncodedPacket {
        pub annex_b: Vec<u8>,
        pub is_keyframe: bool,
    }

    /// Configured Media Foundation H.264 Annex B encoder (hardware preferred, software fallback).
    pub struct H264Encoder {
        mft: IMFTransform,
        name: String,
        is_hardware: bool,
        using_d3d11: bool,
        mft_allocates_out: bool,
        out_buf_min: u32,
        ev_gen: Option<IMFMediaEventGenerator>,
        _dev_mgr: Option<IMFDXGIDeviceManager>,
        seq_header: Vec<u8>,
        cpu_nv12: Vec<u8>,
        nv12_staging: ID3D11Texture2D,
        width: u32,
        height: u32,
    }

    impl H264Encoder {
        /// Picks and initializes the best available H.264 encoder for `width x height`.
        pub fn new(
            device: &ID3D11Device,
            nv12_desc: &D3D11_TEXTURE2D_DESC,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> windows::core::Result<Self> {
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
                ..*nv12_desc
            };
            let mut nv12_staging = None;
            unsafe { device.CreateTexture2D(&staging_desc, None, Some(&mut nv12_staging))? };
            let Some(nv12_staging) = nv12_staging else {
                return Err(windows::core::Error::from(
                    windows::Win32::Foundation::E_FAIL,
                ));
            };

            let encoders = enumerate_h264_encoders()?;
            for (act, name, is_hw, is_async) in encoders {
                if let Ok(mft) = unsafe { act.ActivateObject::<IMFTransform>() }
                    && let Ok(enc) = Self::setup(
                        device,
                        nv12_staging.clone(),
                        mft,
                        name,
                        is_hw,
                        is_async,
                        width,
                        height,
                        fps,
                        bitrate_bps,
                    )
                {
                    return Ok(enc);
                }
            }

            let sw_mft: IMFTransform =
                unsafe { CoCreateInstance(&CLSID_MSH264EncoderMFT, None, CLSCTX_INPROC_SERVER)? };
            Self::setup(
                device,
                nv12_staging,
                sw_mft,
                "CLSID_MSH264EncoderMFT (software fallback)".to_owned(),
                false,
                false,
                width,
                height,
                fps,
                bitrate_bps,
            )
        }

        /// Returns the active encoder friendly name.
        #[must_use]
        pub fn name(&self) -> &str {
            &self.name
        }

        /// Returns `true` if a hardware MFT is active.
        #[must_use]
        pub const fn is_hardware(&self) -> bool {
            self.is_hardware
        }

        /// Requests an immediate IDR keyframe on the next encoded frame.
        pub fn force_idr(&self) {
            if let Ok(codec) = self.mft.cast::<ICodecAPI>() {
                unsafe {
                    let _ = codec.SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(1u32));
                }
            }
        }

        /// Updates the target CBR bitrate at runtime.
        pub fn set_bitrate(&self, bitrate_bps: u32) {
            if let Ok(codec) = self.mft.cast::<ICodecAPI>() {
                unsafe {
                    let _ = codec.SetValue(
                        &CODECAPI_AVEncCommonMeanBitRate,
                        &VARIANT::from(bitrate_bps),
                    );
                }
            }
        }

        /// Encodes a single NV12 GPU texture and returns zero or more Annex B packets.
        pub fn encode_nv12(
            &mut self,
            ctx: &ID3D11DeviceContext,
            nv12_tex: &ID3D11Texture2D,
            seq: u64,
            fps: u32,
        ) -> windows::core::Result<Vec<EncodedPacket>> {
            let mut outs = Vec::new();
            if let Some(ev_gen) = self.ev_gen.clone() {
                loop {
                    let ev = unsafe { ev_gen.GetEvent(MF_EVENT_FLAG_NONE)? };
                    let ev_type = unsafe { ev.GetType()? };
                    if ev_type == METransformNeedInput.0 as u32 {
                        let sample = self.build_input_sample(ctx, nv12_tex, seq, fps)?;
                        unsafe { self.mft.ProcessInput(0, &sample, 0)? };
                        break;
                    } else if ev_type == METransformHaveOutput.0 as u32
                        && let Some(pkt) = self.pull_one_output()?
                    {
                        outs.push(pkt);
                    }
                }
            } else {
                let sample = self.build_input_sample(ctx, nv12_tex, seq, fps)?;
                unsafe { self.mft.ProcessInput(0, &sample, 0)? };
                while let Some(pkt) = self.pull_one_output()? {
                    outs.push(pkt);
                }
            }
            Ok(outs)
        }

        #[allow(clippy::too_many_arguments)]
        fn setup(
            device: &ID3D11Device,
            nv12_staging: ID3D11Texture2D,
            mft: IMFTransform,
            name: String,
            is_hardware: bool,
            is_async: bool,
            width: u32,
            height: u32,
            fps: u32,
            bitrate_bps: u32,
        ) -> windows::core::Result<Self> {
            let attrs: IMFAttributes = unsafe { mft.GetAttributes()? };
            if is_async {
                unsafe {
                    let _ = attrs.SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1);
                }
            }
            let _ = unsafe { attrs.SetUINT32(&MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, 1) };
            let d3d11_aware = unsafe { attrs.GetUINT32(&MF_SA_D3D11_AWARE).unwrap_or(0) != 0 };

            let mut reset_token = 0u32;
            let mut dev_mgr: Option<IMFDXGIDeviceManager> = None;
            let mut using_d3d11 = false;
            if d3d11_aware {
                unsafe {
                    MFCreateDXGIDeviceManager(&mut reset_token, &mut dev_mgr)?;
                }
                if let Some(ref mgr) = dev_mgr {
                    unsafe {
                        mgr.ResetDevice(device, reset_token)?;
                        if mft
                            .ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, mgr.as_raw() as usize)
                            .is_ok()
                        {
                            using_d3d11 = true;
                        }
                    }
                }
            }

            if let Ok(codec) = mft.cast::<ICodecAPI>() {
                unsafe {
                    let _ = codec.SetValue(&CODECAPI_AVEncCommonLowLatency, &VARIANT::from(true));
                    let _ = codec.SetValue(
                        &CODECAPI_AVEncCommonRateControlMode,
                        &VARIANT::from(eAVEncCommonRateControlMode_CBR.0 as u32),
                    );
                    let _ = codec.SetValue(
                        &CODECAPI_AVEncCommonMeanBitRate,
                        &VARIANT::from(bitrate_bps),
                    );
                    let _ = codec
                        .SetValue(&CODECAPI_AVEncMPVDefaultBPictureCount, &VARIANT::from(0u32));
                }
            }

            let out_type: IMFMediaType = unsafe { MFCreateMediaType()? };
            unsafe {
                out_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                out_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)?;
                out_type.SetUINT32(&MF_MT_AVG_BITRATE, bitrate_bps)?;
                out_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                out_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))?;
                out_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps.max(1), 1))?;
                out_type.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack_u32_pair(1, 1))?;
                let _ = out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_High.0 as u32);
            }
            if unsafe { mft.SetOutputType(0, &out_type, 0) }.is_err() {
                unsafe {
                    out_type.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main.0 as u32)?;
                    if mft.SetOutputType(0, &out_type, 0).is_err() {
                        out_type
                            .SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)?;
                        mft.SetOutputType(0, &out_type, 0)?;
                    }
                }
            }

            let in_type: IMFMediaType = unsafe { MFCreateMediaType()? };
            unsafe {
                in_type.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                in_type.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
                in_type.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                in_type.SetUINT64(&MF_MT_FRAME_SIZE, pack_u32_pair(width, height))?;
                in_type.SetUINT64(&MF_MT_FRAME_RATE, pack_u32_pair(fps.max(1), 1))?;
                in_type.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack_u32_pair(1, 1))?;
                mft.SetInputType(0, &in_type, 0)?;
            }

            let mut seq_header = Vec::new();
            if let Ok(cur_out) = unsafe { mft.GetOutputCurrentType(0) }
                && let Ok(blob_len) = unsafe { cur_out.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) }
                && blob_len > 0
            {
                seq_header.resize(blob_len as usize, 0);
                if unsafe { cur_out.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut seq_header, None) }
                    .is_err()
                {
                    seq_header.clear();
                }
            }

            let out_info = unsafe { mft.GetOutputStreamInfo(0)? };
            let mft_allocates_out = (out_info.dwFlags & 0x0000_0100) != 0;

            unsafe {
                let _ = mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
                mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)?;
            }

            let ev_gen = if is_async { mft.cast().ok() } else { None };
            Ok(Self {
                mft,
                name,
                is_hardware,
                using_d3d11,
                mft_allocates_out,
                out_buf_min: out_info.cbSize.max(1024 * 1024),
                ev_gen,
                _dev_mgr: dev_mgr,
                seq_header,
                cpu_nv12: Vec::new(),
                nv12_staging,
                width,
                height,
            })
        }

        fn build_input_sample(
            &mut self,
            ctx: &ID3D11DeviceContext,
            nv12_tex: &ID3D11Texture2D,
            seq: u64,
            fps: u32,
        ) -> windows::core::Result<IMFSample> {
            let sample = unsafe { MFCreateSample()? };
            let buffer: IMFMediaBuffer = if self.using_d3d11 {
                unsafe { MFCreateDXGISurfaceBuffer(&ID3D11Texture2D::IID, nv12_tex, 0, false)? }
            } else {
                self.read_nv12_cpu_bytes(ctx, nv12_tex)?;
                let buf = unsafe { MFCreateMemoryBuffer(self.cpu_nv12.len() as u32)? };
                let mut ptr_dst: *mut u8 = ptr::null_mut();
                unsafe {
                    buf.Lock(&mut ptr_dst, None, None)?;
                    ptr::copy_nonoverlapping(self.cpu_nv12.as_ptr(), ptr_dst, self.cpu_nv12.len());
                    buf.Unlock()?;
                    buf.SetCurrentLength(self.cpu_nv12.len() as u32)?;
                }
                buf
            };
            let dur_100ns = 10_000_000i64 / i64::from(fps.max(1));
            unsafe {
                sample.AddBuffer(&buffer)?;
                sample.SetSampleTime((seq as i64) * dur_100ns)?;
                sample.SetSampleDuration(dur_100ns)?;
            }
            Ok(sample)
        }

        fn read_nv12_cpu_bytes(
            &mut self,
            ctx: &ID3D11DeviceContext,
            nv12_tex: &ID3D11Texture2D,
        ) -> windows::core::Result<()> {
            unsafe {
                ctx.CopyResource(&self.nv12_staging, nv12_tex);
            }
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            unsafe {
                ctx.Map(&self.nv12_staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            }
            let w = self.width as usize;
            let h = self.height as usize;
            let total_rows = h + h / 2;
            self.cpu_nv12.resize(w * total_rows, 0);
            let pitch = mapped.RowPitch as usize;
            let src_ptr = mapped.pData as *const u8;
            for row in 0..total_rows {
                unsafe {
                    ptr::copy_nonoverlapping(
                        src_ptr.add(row * pitch),
                        self.cpu_nv12.as_mut_ptr().add(row * w),
                        w,
                    );
                }
            }
            unsafe {
                ctx.Unmap(&self.nv12_staging, 0);
            }
            Ok(())
        }

        fn pull_one_output(&mut self) -> windows::core::Result<Option<EncodedPacket>> {
            let mut out_sample = if self.mft_allocates_out {
                None
            } else {
                let s = unsafe { MFCreateSample()? };
                let b = unsafe { MFCreateMemoryBuffer(self.out_buf_min)? };
                unsafe { s.AddBuffer(&b)? };
                Some(s)
            };
            let mut buf = MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(out_sample.take()),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            };
            let mut status = 0u32;
            let res = unsafe {
                self.mft
                    .ProcessOutput(0, std::slice::from_mut(&mut buf), &mut status)
            };
            let produced = unsafe { ManuallyDrop::take(&mut buf.pSample) };
            match res {
                Ok(()) => {
                    if let Some(sample) = produced {
                        let mbuf = unsafe { sample.ConvertToContiguousBuffer()? };
                        let mut ptr_src: *mut u8 = ptr::null_mut();
                        let mut len = 0u32;
                        let bytes = unsafe {
                            mbuf.Lock(&mut ptr_src, None, Some(&mut len))?;
                            let slice = std::slice::from_raw_parts(ptr_src, len as usize);
                            let copy = slice.to_vec();
                            mbuf.Unlock()?;
                            copy
                        };
                        let (has_sps, has_pps, has_idr) = scan_nals(&bytes);
                        let annex_b =
                            if has_idr && (!has_sps || !has_pps) && !self.seq_header.is_empty() {
                                let mut full =
                                    Vec::with_capacity(self.seq_header.len() + bytes.len());
                                full.extend_from_slice(&self.seq_header);
                                full.extend_from_slice(&bytes);
                                full
                            } else {
                                bytes
                            };
                        return Ok(Some(EncodedPacket {
                            annex_b,
                            is_keyframe: has_idr,
                        }));
                    }
                    Ok(None)
                }
                Err(err) if err.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => Ok(None),
                Err(err) if err.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    let new_out = unsafe { self.mft.GetOutputAvailableType(0, 0)? };
                    unsafe { self.mft.SetOutputType(0, &new_out, 0)? };
                    Ok(None)
                }
                Err(err) => Err(err),
            }
        }
    }

    impl Drop for H264Encoder {
        fn drop(&mut self) {
            unsafe {
                let _ = self.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            }
        }
    }

    fn pack_u32_pair(high: u32, low: u32) -> u64 {
        ((u64::from(high)) << 32) | u64::from(low)
    }

    #[allow(clippy::type_complexity)]
    fn enumerate_h264_encoders() -> windows::core::Result<Vec<(IMFActivate, String, bool, bool)>> {
        let out_type = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_H264,
        };
        let in_type = MFT_REGISTER_TYPE_INFO {
            guidMajorType: MFMediaType_Video,
            guidSubtype: MFVideoFormat_NV12,
        };
        let flags = MFT_ENUM_FLAG_HARDWARE
            | MFT_ENUM_FLAG_SYNCMFT
            | MFT_ENUM_FLAG_ASYNCMFT
            | MFT_ENUM_FLAG_SORTANDFILTER;

        let mut pp_activate: *mut Option<IMFActivate> = ptr::null_mut();
        let mut count = 0u32;
        unsafe {
            MFTEnumEx(
                MFT_CATEGORY_VIDEO_ENCODER,
                flags,
                Some(&in_type),
                Some(&out_type),
                &mut pp_activate,
                &mut count,
            )?;
        }

        let mut list = Vec::new();
        let slice = unsafe { std::slice::from_raw_parts_mut(pp_activate, count as usize) };
        for slot in slice {
            if let Some(act) = slot.take() {
                let name = unsafe {
                    let mut pwstr = PWSTR::null();
                    let mut pch = 0u32;
                    act.GetAllocatedString(&MFT_FRIENDLY_NAME_Attribute, &mut pwstr, &mut pch)
                        .map(|()| {
                            let s = pwstr.to_string().unwrap_or_default();
                            CoTaskMemFree(Some(pwstr.as_ptr() as *const _));
                            s
                        })
                        .unwrap_or_else(|_| "Unknown MFT".to_owned())
                };
                let is_async = unsafe { act.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) != 0 };
                let flags_val =
                    unsafe { act.GetUINT32(&MF_TRANSFORM_FLAGS_Attribute).unwrap_or(0) };
                let is_hardware = (flags_val & (MFT_ENUM_FLAG_HARDWARE.0 as u32)) != 0;
                list.push((act, name, is_hardware, is_async));
            }
        }
        unsafe {
            CoTaskMemFree(Some(pp_activate as *const _));
        }
        Ok(list)
    }

    fn scan_nals(annex_b: &[u8]) -> (bool, bool, bool) {
        let mut has_sps = false;
        let mut has_pps = false;
        let mut has_idr = false;
        let mut i = 0usize;
        while i + 4 < annex_b.len() {
            if annex_b[i] == 0 && annex_b[i + 1] == 0 {
                let (sc, ok) = if annex_b[i + 2] == 1 {
                    (3, true)
                } else if annex_b[i + 2] == 0 && i + 4 < annex_b.len() && annex_b[i + 3] == 1 {
                    (4, true)
                } else {
                    (0, false)
                };
                if ok {
                    let nal = annex_b[i + sc] & 0x1F;
                    match nal {
                        7 => has_sps = true,
                        8 => has_pps = true,
                        5 => has_idr = true,
                        _ => {}
                    }
                    i += sc;
                    continue;
                }
            }
            i += 1;
        }
        (has_sps, has_pps, has_idr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downscale_picks_largest_reduction_fitting_viewport() {
        // 1920x1080 viewed in 600x340 fits 1/3 (640x360).
        assert_eq!(
            select_downscale_dimensions(1920, 1080, 600, 340),
            (640, 360)
        );
        // 1920x1080 viewed in 1280x720 fits 3/4 (1440x810).
        assert_eq!(
            select_downscale_dimensions(1920, 1080, 1280, 720),
            (1440, 810)
        );
        // 1920x1080 viewed in 1920x1080 stays 1:1.
        assert_eq!(
            select_downscale_dimensions(1920, 1080, 1920, 1080),
            (1920, 1080)
        );
    }

    #[test]
    fn bitrate_controller_adapts_and_respects_relay_cap() {
        let mut ctrl = BitrateController::new(1920, 1080, true, 4);
        assert_eq!(ctrl.bitrate_bps(), 4_000_000);
        let dropped = ctrl.on_frame_dropped().unwrap();
        assert_eq!(dropped, 3_200_000);
        assert!(ctrl.maybe_step_up(Instant::now()).is_none());
    }
}
