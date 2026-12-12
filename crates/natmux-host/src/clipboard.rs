//! Bidirectional UTF-8 clipboard synchronization subsystem (up to 1 MiB).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use natmux_net::{FramedRecvStream, FramedSendStream};
use natmux_proto::constants::MAX_CLIPBOARD_TEXT_BYTES;
use natmux_proto::wire::clipboard::{ClipboardFrame, ClipboardText};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::error::HostError;

const CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(250);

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
                                        warn!(len = item.utf8_text.len(), "ignoring oversized clipboard update");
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

                    match platform::read_clipboard_text() {
                        Ok(Some(text)) => {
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

    use windows_sys::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
        IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock,
    };

    const CF_UNICODETEXT: u32 = 13;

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
        struct ClipGuard;
        impl Drop for ClipGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseClipboard();
                }
            }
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

    pub fn write_clipboard_text(text: &str) -> std::io::Result<()> {
        let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = utf16.len() * std::mem::size_of::<u16>();
        let hmem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
        if hmem.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let dst = unsafe { GlobalLock(hmem) } as *mut u16;
        if dst.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        unsafe {
            ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
            GlobalUnlock(hmem);
        }

        if unsafe { OpenClipboard(ptr::null_mut()) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ok = unsafe {
            EmptyClipboard();
            let res = SetClipboardData(CF_UNICODETEXT, hmem as HANDLE);
            CloseClipboard();
            !res.is_null()
        };
        if !ok {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    pub fn clipboard_sequence_number() -> u32 {
        0
    }

    pub fn read_clipboard_text() -> std::io::Result<Option<String>> {
        Ok(None)
    }

    pub fn write_clipboard_text(_text: &str) -> std::io::Result<()> {
        Ok(())
    }
}
