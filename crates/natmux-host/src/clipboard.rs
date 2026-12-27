//! Bidirectional UTF-8 text and PNG image clipboard synchronization subsystem.

use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use natmux_net::{FramedRecvStream, FramedSendStream};
use natmux_proto::constants::{MAX_CLIPBOARD_IMAGE_BYTES, MAX_CLIPBOARD_TEXT_BYTES};
use natmux_proto::wire::clipboard::{ClipboardFrame, ClipboardImage, ClipboardText};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::error::HostError;

const CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_CLIPBOARD_IMAGE_DIM: u32 = 8192;
const BITMAPINFOHEADER_SIZE: usize = 40;
const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

/// Supported clipboard payload read from or written to the OS clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardContent {
    /// UTF-8 plain text (up to [`MAX_CLIPBOARD_TEXT_BYTES`]).
    Text(String),
    /// Encoded PNG image (up to [`MAX_CLIPBOARD_IMAGE_BYTES`]).
    Image {
        /// Image width in pixels.
        width: u32,
        /// Image height in pixels.
        height: u32,
        /// PNG bytes.
        png_bytes: Vec<u8>,
    },
}

/// Returns the OS clipboard sequence number (changes whenever clipboard content changes).
#[must_use]
pub fn clipboard_sequence_number() -> u32 {
    platform::clipboard_sequence_number()
}

/// Reads current UTF-8 text from the OS clipboard, if available.
pub fn read_clipboard_text() -> std::io::Result<Option<String>> {
    platform::read_clipboard_text()
}

/// Reads current UTF-8 text or image (encoded as PNG) from the OS clipboard, if available.
pub fn read_clipboard_content() -> std::io::Result<Option<ClipboardContent>> {
    platform::read_clipboard_content()
}

/// Writes UTF-8 text to the OS clipboard.
pub fn write_clipboard_text(text: &str) -> std::io::Result<()> {
    platform::write_clipboard_text(text)
}

/// Writes a PNG image to the OS clipboard (converted to `CF_DIB` on Windows).
pub fn write_clipboard_image_png(png_bytes: &[u8]) -> std::io::Result<Option<[u8; 32]>> {
    platform::write_clipboard_image_png(png_bytes)
}

/// Converts a Windows DIB (`BITMAPINFOHEADER` / `BITMAPV4HEADER` / `BITMAPV5HEADER` + pixels)
/// into `(width, height, png_bytes)`.
pub fn dib_to_png(dib: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    if dib.len() < BITMAPINFOHEADER_SIZE {
        return Err("DIB buffer smaller than BITMAPINFOHEADER".to_owned());
    }
    let header_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]) as usize;
    if header_size < BITMAPINFOHEADER_SIZE || header_size > dib.len() {
        return Err(format!("invalid DIB header size: {header_size}"));
    }
    let raw_width = i32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]);
    let raw_height = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]);
    let bit_count = u16::from_le_bytes([dib[14], dib[15]]);
    let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);

    if raw_width <= 0 || raw_height == 0 {
        return Err(format!("invalid DIB dimensions: {raw_width}x{raw_height}"));
    }
    let width = raw_width as u32;
    let top_down = raw_height < 0;
    let height = raw_height.unsigned_abs();
    if width == 0
        || width > MAX_CLIPBOARD_IMAGE_DIM
        || height == 0
        || height > MAX_CLIPBOARD_IMAGE_DIM
    {
        return Err(format!("DIB dimensions out of range: {width}x{height}"));
    }
    if bit_count != 24 && bit_count != 32 {
        return Err(format!("unsupported DIB bit count: {bit_count}"));
    }
    if compression != BI_RGB && compression != BI_BITFIELDS {
        return Err(format!("unsupported DIB compression: {compression}"));
    }

    let extra_masks = if header_size == BITMAPINFOHEADER_SIZE && compression == BI_BITFIELDS {
        12
    } else {
        0
    };
    let pixel_offset = header_size
        .checked_add(extra_masks)
        .ok_or_else(|| "DIB pixel offset overflow".to_owned())?;
    let bytes_per_pixel = (bit_count / 8) as usize;
    let stride = (width as usize)
        .checked_mul(bytes_per_pixel)
        .and_then(|row| row.checked_add(3))
        .map(|row| row & !3)
        .ok_or_else(|| "DIB row stride overflow".to_owned())?;
    let needed = stride
        .checked_mul(height as usize)
        .and_then(|n| n.checked_add(pixel_offset))
        .ok_or_else(|| "DIB buffer size overflow".to_owned())?;
    if dib.len() < needed {
        return Err(format!(
            "DIB buffer truncated: got {}, need {needed}",
            dib.len()
        ));
    }

    let pixels = &dib[pixel_offset..];
    let mut rgba = vec![0u8; (width as usize) * (height as usize) * 4];
    for y in 0..height as usize {
        let src_y = if top_down { y } else { height as usize - 1 - y };
        let src_row = &pixels[src_y * stride..src_y * stride + (width as usize) * bytes_per_pixel];
        let dst_row = &mut rgba[y * (width as usize) * 4..(y + 1) * (width as usize) * 4];
        if bytes_per_pixel == 4 {
            for (src, dst) in src_row
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
        } else {
            for (src, dst) in src_row
                .as_chunks::<3>()
                .0
                .iter()
                .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
                dst[3] = 255;
            }
        }
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header encode failed: {e}"))?;
        writer
            .write_image_data(&rgba)
            .map_err(|e| format!("PNG pixel encode failed: {e}"))?;
    }
    Ok((width, height, out))
}

/// Converts a PNG image into a bottom-up 32-bit `BI_RGB` Windows DIB (`BITMAPINFOHEADER` + BGRA pixels).
pub fn png_to_dib(png_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("PNG decode header failed: {e}"))?;
    let info = reader.info();
    let width = info.width;
    let height = info.height;
    if width == 0
        || width > MAX_CLIPBOARD_IMAGE_DIM
        || height == 0
        || height > MAX_CLIPBOARD_IMAGE_DIM
    {
        return Err(format!("PNG dimensions out of range: {width}x{height}"));
    }
    let buf_size = reader.output_buffer_size();
    let mut raw = vec![0u8; buf_size];
    let frame_info = reader
        .next_frame(&mut raw)
        .map_err(|e| format!("PNG decode frame failed: {e}"))?;
    let src = &raw[..frame_info.buffer_size()];
    let stride = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "DIB row stride overflow".to_owned())?;
    let pixel_bytes = stride
        .checked_mul(height as usize)
        .ok_or_else(|| "DIB pixel buffer overflow".to_owned())?;
    let mut dib = vec![0u8; BITMAPINFOHEADER_SIZE + pixel_bytes];

    // Write 40-byte BITMAPINFOHEADER (bottom-up 32-bit BI_RGB).
    dib[0..4].copy_from_slice(&(BITMAPINFOHEADER_SIZE as u32).to_le_bytes());
    dib[4..8].copy_from_slice(&(width as i32).to_le_bytes());
    dib[8..12].copy_from_slice(&(height as i32).to_le_bytes());
    dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib[16..20].copy_from_slice(&BI_RGB.to_le_bytes()); // biCompression
    dib[20..24].copy_from_slice(&(pixel_bytes as u32).to_le_bytes()); // biSizeImage

    let color_type = frame_info.color_type;
    let dst_pixels = &mut dib[BITMAPINFOHEADER_SIZE..];
    for y in 0..height as usize {
        let dst_y = height as usize - 1 - y;
        let dst_row = &mut dst_pixels[dst_y * stride..(dst_y + 1) * stride];
        match color_type {
            png::ColorType::Rgba => {
                let src_row = &src[y * width as usize * 4..(y + 1) * width as usize * 4];
                for (px, dst) in src_row
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
                {
                    dst[0] = px[2];
                    dst[1] = px[1];
                    dst[2] = px[0];
                    dst[3] = px[3];
                }
            }
            png::ColorType::Rgb => {
                let src_row = &src[y * width as usize * 3..(y + 1) * width as usize * 3];
                for (px, dst) in src_row
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
                {
                    dst[0] = px[2];
                    dst[1] = px[1];
                    dst[2] = px[0];
                    dst[3] = 255;
                }
            }
            png::ColorType::GrayscaleAlpha => {
                let src_row = &src[y * width as usize * 2..(y + 1) * width as usize * 2];
                for (px, dst) in src_row
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
                {
                    dst[0] = px[0];
                    dst[1] = px[0];
                    dst[2] = px[0];
                    dst[3] = px[1];
                }
            }
            png::ColorType::Grayscale => {
                let src_row = &src[y * width as usize..(y + 1) * width as usize];
                for (&g, dst) in src_row
                    .iter()
                    .zip(dst_row.as_chunks_mut::<4>().0.iter_mut())
                {
                    dst[0] = g;
                    dst[1] = g;
                    dst[2] = g;
                    dst[3] = 255;
                }
            }
            other => return Err(format!("unsupported decoded PNG color type: {other:?}")),
        }
    }
    Ok(dib)
}

/// Handles a single bidirectional `Clipboard` stream on the host.
#[derive(Debug, Default, Clone)]
pub struct ClipboardSubsystem {
    last_remote_hash: Arc<Mutex<Option<[u8; 32]>>>,
}

impl ClipboardSubsystem {
    /// Creates a new [`ClipboardSubsystem`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs bidirectional clipboard synchronization until stream close or shutdown.
    pub async fn handle_stream(
        &self,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let mut seq: u64 = 1;
        let mut last_sent_hash: Option<[u8; 32]> = None;
        let mut last_seq_num: u32 = platform::clipboard_sequence_number();
        let mut interval = tokio::time::interval(CLIPBOARD_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;

                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        let _ = send.send_encoded(&ClipboardFrame::Close.encode_to_bytes()?).await;
                        let _ = send.finish();
                        break;
                    }
                }
                frame_res = recv.recv_raw() => {
                    match frame_res {
                        Ok(Some(raw)) => {
                            match ClipboardFrame::from_raw(raw)? {
                                ClipboardFrame::Text(item) => {
                                    if item.utf8_text.len() > MAX_CLIPBOARD_TEXT_BYTES {
                                        warn!(len = item.utf8_text.len(), "ignoring oversized clipboard text update");
                                        continue;
                                    }
                                    let hash: [u8; 32] = *blake3::hash(item.utf8_text.as_bytes()).as_bytes();
                                    {
                                        let mut guard = self.last_remote_hash.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                        *guard = Some(hash);
                                    }
                                    last_sent_hash = Some(hash);
                                    if let Err(err) = platform::write_clipboard_text(&item.utf8_text) {
                                        debug!(error = %err, "failed to write clipboard text");
                                    } else {
                                        last_seq_num = platform::clipboard_sequence_number();
                                    }
                                }
                                ClipboardFrame::Image(img) => {
                                    if img.png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
                                        warn!(len = img.png_bytes.len(), "ignoring oversized clipboard image update");
                                        continue;
                                    }
                                    let initial_hash: [u8; 32] = *blake3::hash(&img.png_bytes).as_bytes();
                                    {
                                        let mut guard = self.last_remote_hash.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                        *guard = Some(initial_hash);
                                    }
                                    last_sent_hash = Some(initial_hash);
                                    match platform::write_clipboard_image_png(&img.png_bytes) {
                                        Ok(maybe_canonical_hash) => {
                                            if let Some(canonical_hash) = maybe_canonical_hash {
                                                let mut guard = self.last_remote_hash.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                                *guard = Some(canonical_hash);
                                                last_sent_hash = Some(canonical_hash);
                                            }
                                            last_seq_num = platform::clipboard_sequence_number();
                                        }
                                        Err(err) => {
                                            debug!(error = %err, "failed to write clipboard image");
                                        }
                                    }
                                }
                                ClipboardFrame::Close => {
                                    let _ = send.finish();
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(err) => return Err(HostError::Net(err)),
                    }
                }
                _ = interval.tick() => {
                    let current_seq = platform::clipboard_sequence_number();
                    if current_seq == last_seq_num {
                        continue;
                    }
                    last_seq_num = current_seq;

                    match platform::read_clipboard_content() {
                        Ok(Some(ClipboardContent::Text(text))) => {
                            if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
                                continue;
                            }
                            let hash: [u8; 32] = *blake3::hash(text.as_bytes()).as_bytes();
                            let is_echo = {
                                let guard = self.last_remote_hash.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.as_ref() == Some(&hash)
                            };
                            if is_echo || last_sent_hash.as_ref() == Some(&hash) {
                                continue;
                            }
                            last_sent_hash = Some(hash);
                            let frame = ClipboardFrame::Text(ClipboardText {
                                seq,
                                content_hash: hash.to_vec(),
                                utf8_text: text,
                            });
                            seq = seq.saturating_add(1);
                            send.send_encoded(&frame.encode_to_bytes()?).await?;
                        }
                        Ok(Some(ClipboardContent::Image { width, height, png_bytes })) => {
                            if png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
                                continue;
                            }
                            let hash: [u8; 32] = *blake3::hash(&png_bytes).as_bytes();
                            let is_echo = {
                                let guard = self.last_remote_hash.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.as_ref() == Some(&hash)
                            };
                            if is_echo || last_sent_hash.as_ref() == Some(&hash) {
                                continue;
                            }
                            last_sent_hash = Some(hash);
                            let frame = ClipboardFrame::Image(ClipboardImage {
                                seq,
                                content_hash: hash.to_vec(),
                                width,
                                height,
                                png_bytes,
                            });
                            seq = seq.saturating_add(1);
                            send.send_encoded(&frame.encode_to_bytes()?).await?;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            debug!(error = %err, "clipboard read skipped");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use std::ptr;
    use std::sync::OnceLock;

    use natmux_proto::constants::MAX_CLIPBOARD_IMAGE_BYTES;
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };

    use super::{ClipboardContent, dib_to_png, png_to_dib};

    const CF_DIB: u32 = 8;
    const CF_UNICODETEXT: u32 = 13;
    const CF_DIBV5: u32 = 17;

    struct ClipGuard;
    impl Drop for ClipGuard {
        fn drop(&mut self) {
            unsafe {
                CloseClipboard();
            }
        }
    }

    fn exclude_monitor_format() -> u32 {
        static FMT: OnceLock<u32> = OnceLock::new();
        *FMT.get_or_init(|| {
            let name: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing\0"
                .encode_utf16()
                .collect();
            unsafe { RegisterClipboardFormatW(name.as_ptr()) }
        })
    }

    pub fn clipboard_sequence_number() -> u32 {
        unsafe { GetClipboardSequenceNumber() }
    }

    pub fn read_clipboard_text() -> std::io::Result<Option<String>> {
        let exclude_fmt = exclude_monitor_format();
        if exclude_fmt != 0 && unsafe { IsClipboardFormatAvailable(exclude_fmt) } != 0 {
            return Ok(None);
        }
        if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT) } == 0 {
            return Ok(None);
        }
        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let _guard = ClipGuard;

        if exclude_fmt != 0 && unsafe { IsClipboardFormatAvailable(exclude_fmt) } != 0 {
            return Ok(None);
        }

        let handle: HANDLE = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle.is_null() {
            return Ok(None);
        }
        let ptr = unsafe { GlobalLock(handle as HGLOBAL) } as *const u16;
        if ptr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = String::from_utf16_lossy(slice);
        unsafe { GlobalUnlock(handle as HGLOBAL) };
        Ok(Some(text))
    }

    pub fn read_clipboard_content() -> std::io::Result<Option<ClipboardContent>> {
        let exclude_fmt = exclude_monitor_format();
        if exclude_fmt != 0 && unsafe { IsClipboardFormatAvailable(exclude_fmt) } != 0 {
            return Ok(None);
        }
        // Prefer image formats over text when both are present (e.g. copying an image from a
        // browser often populates both CF_DIB/CF_DIBV5 and CF_UNICODETEXT with its URL/alt text).
        let format = if unsafe { IsClipboardFormatAvailable(CF_DIBV5) } != 0 {
            Some(CF_DIBV5)
        } else if unsafe { IsClipboardFormatAvailable(CF_DIB) } != 0 {
            Some(CF_DIB)
        } else {
            None
        };
        if let Some(format) = format {
            if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let _guard = ClipGuard;
            if exclude_fmt != 0 && unsafe { IsClipboardFormatAvailable(exclude_fmt) } != 0 {
                return Ok(None);
            }
            let handle: HANDLE = unsafe { GetClipboardData(format) };
            if !handle.is_null() {
                let size = unsafe { GlobalSize(handle as HGLOBAL) };
                if size > 0 && size <= MAX_CLIPBOARD_IMAGE_BYTES * 8 {
                    let ptr = unsafe { GlobalLock(handle as HGLOBAL) } as *const u8;
                    if !ptr.is_null() {
                        let dib = unsafe { std::slice::from_raw_parts(ptr, size).to_vec() };
                        unsafe { GlobalUnlock(handle as HGLOBAL) };
                        if let Ok((width, height, png_bytes)) = dib_to_png(&dib)
                            && png_bytes.len() <= MAX_CLIPBOARD_IMAGE_BYTES
                        {
                            return Ok(Some(ClipboardContent::Image {
                                width,
                                height,
                                png_bytes,
                            }));
                        }
                    }
                }
            }
        }
        if let Some(text) = read_clipboard_text()? {
            return Ok(Some(ClipboardContent::Text(text)));
        }
        Ok(None)
    }

    pub fn write_clipboard_text(text: &str) -> std::io::Result<()> {
        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = utf16.len() * std::mem::size_of::<u16>();
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let dst = unsafe { GlobalLock(hmem) } as *mut u16;
        if dst.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        unsafe {
            ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            GlobalUnlock(hmem);
        }

        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        let ok = unsafe {
            EmptyClipboard();
            let res = SetClipboardData(CF_UNICODETEXT, hmem as HANDLE);
            CloseClipboard();
            !res.is_null()
        };
        if !ok {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn write_clipboard_image_png(png_bytes: &[u8]) -> std::io::Result<Option<[u8; 32]>> {
        let dib = png_to_dib(png_bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let canonical_hash = dib_to_png(&dib)
            .ok()
            .map(|(_, _, p)| *blake3::hash(&p).as_bytes());
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, dib.len()) };
        if hmem.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let dst = unsafe { GlobalLock(hmem) } as *mut u8;
        if dst.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        unsafe {
            ptr::copy_nonoverlapping(dib.as_ptr(), dst, dib.len());
            GlobalUnlock(hmem);
        }
        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        let ok = unsafe {
            EmptyClipboard();
            let res = SetClipboardData(CF_DIB, hmem as HANDLE);
            CloseClipboard();
            !res.is_null()
        };
        if !ok {
            let err = std::io::Error::last_os_error();
            unsafe {
                GlobalFree(hmem);
            }
            return Err(err);
        }
        Ok(canonical_hash)
    }
}

#[cfg(not(windows))]
mod platform {
    use super::ClipboardContent;

    pub fn clipboard_sequence_number() -> u32 {
        0
    }

    pub fn read_clipboard_text() -> std::io::Result<Option<String>> {
        Ok(None)
    }

    pub fn read_clipboard_content() -> std::io::Result<Option<ClipboardContent>> {
        Ok(None)
    }

    pub fn write_clipboard_text(_text: &str) -> std::io::Result<()> {
        Ok(())
    }

    pub fn write_clipboard_image_png(_png_bytes: &[u8]) -> std::io::Result<Option<[u8; 32]>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::{BI_RGB, BITMAPINFOHEADER_SIZE, dib_to_png, png_to_dib};

    fn make_test_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(rgba).unwrap();
        }
        out
    }

    fn decode_png_rgba(png_bytes: &[u8]) -> (u32, u32, Vec<u8>) {
        let decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size()];
        let info = reader.next_frame(&mut buf).unwrap();
        (info.width, info.height, buf[..info.buffer_size()].to_vec())
    }

    #[test]
    fn png_to_dib_and_dib_to_png_roundtrip_32bit_bottom_up() {
        let src_rgba = vec![
            255, 0, 0, 255, // top-left: red
            0, 255, 0, 255, // top-right: green
            0, 0, 255, 255, // bottom-left: blue
            255, 255, 0, 255, // bottom-right: yellow
        ];
        let png = make_test_png(2, 2, &src_rgba);
        let dib = png_to_dib(&png).unwrap();
        assert_eq!(dib.len(), BITMAPINFOHEADER_SIZE + 2 * 2 * 4);
        let (w, h, out_png) = dib_to_png(&dib).unwrap();
        assert_eq!((w, h), (2, 2));
        let (dw, dh, dst_rgba) = decode_png_rgba(&out_png);
        assert_eq!((dw, dh), (2, 2));
        assert_eq!(dst_rgba, src_rgba);
    }

    #[test]
    fn dib_to_png_handles_top_down_32bit_and_24bit_bgr() {
        // Top-down 32-bit BGRA (height = -2)
        let mut dib32 = vec![0u8; BITMAPINFOHEADER_SIZE + 2 * 2 * 4];
        dib32[0..4].copy_from_slice(&(BITMAPINFOHEADER_SIZE as u32).to_le_bytes());
        dib32[4..8].copy_from_slice(&2i32.to_le_bytes());
        dib32[8..12].copy_from_slice(&(-2i32).to_le_bytes());
        dib32[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib32[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib32[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
        // Row 0: red, green (in BGRA)
        dib32[BITMAPINFOHEADER_SIZE..BITMAPINFOHEADER_SIZE + 16].copy_from_slice(&[
            0, 0, 255, 255, // red
            0, 255, 0, 255, // green
            255, 0, 0, 255, // blue
            0, 255, 255, 255, // yellow
        ]);
        let (w, h, png32) = dib_to_png(&dib32).unwrap();
        assert_eq!((w, h), (2, 2));
        let (_, _, rgba32) = decode_png_rgba(&png32);
        assert_eq!(
            rgba32,
            vec![
                255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255
            ]
        );

        // Bottom-up 24-bit BGR with 4-byte row padding (1x2 -> 4-byte stride)
        let mut dib24 = vec![0u8; BITMAPINFOHEADER_SIZE + 2 * 4];
        dib24[0..4].copy_from_slice(&(BITMAPINFOHEADER_SIZE as u32).to_le_bytes());
        dib24[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib24[8..12].copy_from_slice(&2i32.to_le_bytes());
        dib24[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib24[14..16].copy_from_slice(&24u16.to_le_bytes());
        dib24[16..20].copy_from_slice(&BI_RGB.to_le_bytes());
        // Bottom row (y=1): blue (BGR) + pad
        dib24[BITMAPINFOHEADER_SIZE..BITMAPINFOHEADER_SIZE + 4].copy_from_slice(&[255, 0, 0, 0]);
        // Top row (y=0): red (BGR) + pad
        dib24[BITMAPINFOHEADER_SIZE + 4..BITMAPINFOHEADER_SIZE + 8]
            .copy_from_slice(&[0, 0, 255, 0]);
        let (w24, h24, png24) = dib_to_png(&dib24).unwrap();
        assert_eq!((w24, h24), (1, 2));
        let (_, _, rgba24) = decode_png_rgba(&png24);
        assert_eq!(rgba24, vec![255, 0, 0, 255, 0, 0, 255, 255]);
    }

    #[test]
    fn dib_to_png_rejects_invalid_headers() {
        assert!(dib_to_png(&[]).is_err());
        assert!(dib_to_png(&[0u8; 40]).is_err());
        let mut bad = vec![0u8; 40];
        bad[0..4].copy_from_slice(&40u32.to_le_bytes());
        bad[4..8].copy_from_slice(&1i32.to_le_bytes());
        bad[8..12].copy_from_slice(&1i32.to_le_bytes());
        bad[14..16].copy_from_slice(&16u16.to_le_bytes());
        assert!(dib_to_png(&bad).is_err());
    }
}
