//! Host system audio loopback capture and `Audio` stream/datagram coordination (`v0.5`).

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use natmux_net::{FramedRecvStream, FramedSendStream, NatmuxConnection};
use natmux_proto::ErrorCode;
#[cfg(any(windows, test))]
use natmux_proto::wire::AudioCodec;
use natmux_proto::wire::{AudioFrame, AudioStart, AudioTransport, OpenRejected};
#[cfg(windows)]
use natmux_proto::wire::{AudioPacket, AudioStop, OpenAccepted};
#[cfg(windows)]
use tokio::sync::mpsc;
use tokio::sync::watch;
#[cfg(windows)]
use tracing::{debug, info, warn};

#[cfg(windows)]
use crate::audit::AuditEventKind;
use crate::audit::AuditLogger;
use crate::error::HostError;

const DEFAULT_SAMPLE_RATE: u32 = 48_000;
const DEFAULT_CHANNELS: u32 = 2;
const DATAGRAM_FRAME_MS: u32 = 5;
const STREAM_FRAME_MS: u32 = 10;
const MIN_DATAGRAM_PAYLOAD_BYTES: usize = 1024;

#[derive(Debug, Clone)]
struct ActiveAudioSession {
    session_id: String,
    peer_id: String,
    stop_tx: watch::Sender<bool>,
}

/// Host audio subsystem enforcing a single active audio capture session per host.
#[derive(Clone, Default)]
pub struct AudioSubsystem {
    active: Arc<Mutex<Option<ActiveAudioSession>>>,
    audit: Option<AuditLogger>,
}

impl AudioSubsystem {
    /// Creates a new audio subsystem.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches an audit logger to record audio stream lifecycle events.
    #[must_use]
    pub fn with_audit(mut self, audit: AuditLogger) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Handles an inbound bidirectional `Audio` stream (`Start`, `Mute`, `Stop`, `Close`).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_audio_stream(
        &self,
        stream_id: u64,
        peer_id: &str,
        peer_name: &str,
        conn: NatmuxConnection,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        #[cfg_attr(not(windows), allow(unused_mut, unused_variables))]
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let Some(first_raw) = recv.recv_raw().await? else {
            return Ok(());
        };
        let AudioFrame::Start(start_req) = AudioFrame::from_raw(first_raw)? else {
            send_audio_rejected(
                &mut send,
                ErrorCode::InvalidArgument,
                "expected AudioStart as first Audio frame",
            )
            .await?;
            return Ok(());
        };

        let session_id = format!("aud-{stream_id}");
        let (stop_tx, stop_rx) = watch::channel(false);

        let mut already_active = true;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
        loop {
            let same_peer_stop = {
                let mut guard = self
                    .active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match guard.as_ref() {
                    None => {
                        *guard = Some(ActiveAudioSession {
                            session_id: session_id.clone(),
                            peer_id: peer_id.to_owned(),
                            stop_tx: stop_tx.clone(),
                        });
                        already_active = false;
                        None
                    }
                    Some(existing) if existing.peer_id == peer_id => Some(existing.stop_tx.clone()),
                    Some(_) => None,
                }
            };
            if !already_active {
                break;
            }
            let Some(prev_stop) = same_peer_stop else {
                break;
            };
            let _ = prev_stop.send(true);
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        if already_active {
            send_audio_rejected(
                &mut send,
                ErrorCode::Busy,
                "an active audio session is already running on this host",
            )
            .await?;
            return Ok(());
        }

        struct SessionCleanup<'a> {
            subsystem: &'a AudioSubsystem,
            session_id: String,
        }
        impl Drop for SessionCleanup<'_> {
            fn drop(&mut self) {
                let mut guard = self
                    .subsystem
                    .active
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard
                    .as_ref()
                    .is_some_and(|s| s.session_id == self.session_id)
                {
                    *guard = None;
                }
            }
        }
        let _cleanup = SessionCleanup {
            subsystem: self,
            session_id: session_id.clone(),
        };

        let (sample_rate, channels, frame_ms, transport) =
            negotiate_audio_params(&start_req, conn.max_datagram_size());

        #[cfg(not(windows))]
        {
            let _ = (
                sample_rate,
                channels,
                frame_ms,
                transport,
                stop_rx,
                peer_name,
            );
            send_audio_rejected(
                &mut send,
                ErrorCode::Unsupported,
                "WASAPI loopback audio capture is only supported on Windows hosts in v0.5",
            )
            .await?;
            Ok(())
        }

        #[cfg(windows)]
        {
            let muted = Arc::new(AtomicBool::new(false));
            let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(64);
            let (init_tx, init_rx) =
                tokio::sync::oneshot::channel::<Result<(), (ErrorCode, String)>>();

            let stop_rx_bg = stop_rx.clone();
            let stop_tx_bg = stop_tx.clone();
            let muted_bg = Arc::clone(&muted);
            std::thread::Builder::new()
                .name(format!("natmux-audio-{session_id}"))
                .spawn(move || {
                    win_wasapi::run_capture_loop(
                        sample_rate,
                        channels,
                        frame_ms,
                        stop_rx_bg,
                        stop_tx_bg,
                        muted_bg,
                        init_tx,
                        pkt_tx,
                    );
                })
                .map_err(|e| HostError::io("spawn audio capture thread", e))?;

            let mut stop_watch = stop_tx.subscribe();
            tokio::pin!(init_rx);
            let init_res = loop {
                if *stop_watch.borrow() {
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    _ = stop_watch.changed() => {
                        if *stop_watch.borrow() {
                            return Ok(());
                        }
                    }
                    res = &mut init_rx => break res,
                }
            };

            match init_res {
                Ok(Ok(())) => {}
                Ok(Err((code, msg))) => {
                    send_audio_rejected(&mut send, code, msg).await?;
                    return Ok(());
                }
                Err(_) => {
                    send_audio_rejected(
                        &mut send,
                        ErrorCode::Internal,
                        "audio capture thread exited unexpectedly",
                    )
                    .await?;
                    return Ok(());
                }
            }

            let transport_label = if transport == AudioTransport::Datagram {
                "datagram"
            } else {
                "stream"
            };
            send.send_encoded(
                &AudioFrame::Accepted(OpenAccepted {
                    stream_id,
                    detail: format!(
                        "{session_id}:{sample_rate}:{channels}:{frame_ms}:{transport_label}"
                    ),
                })
                .encode_to_bytes()?,
            )
            .await?;

            if let Some(audit) = &self.audit {
                audit.record(
                    Some(peer_id),
                    Some(peer_name),
                    AuditEventKind::StreamOpen {
                        stream_type: "audio".to_owned(),
                        detail: format!("{session_id}:{sample_rate}Hz:{channels}ch:{transport:?}"),
                    },
                );
            }
            info!(
                session_id = %session_id,
                sample_rate,
                channels,
                frame_ms,
                transport = ?transport,
                "audio loopback session started"
            );

            let start_instant = Instant::now();
            let mut seq: u32 = 0;
            loop {
                if *stop_watch.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            let _ = stop_tx.send(true);
                            break;
                        }
                    }
                    changed = stop_watch.changed() => {
                        if changed.is_err() || *stop_watch.borrow() {
                            break;
                        }
                    }
                    Some(pcm) = pkt_rx.recv() => {
                        seq = seq.wrapping_add(1);
                        let pts_us = u64::try_from(start_instant.elapsed().as_micros()).unwrap_or(u64::MAX);
                        let packet = AudioPacket {
                            session_id: session_id.clone(),
                            seq,
                            pts_us,
                            codec: AudioCodec::PcmI16 as i32,
                            payload: pcm,
                        };
                        if transport == AudioTransport::Datagram {
                            if let Err(err) = conn.send_datagram(packet.encode_datagram()) {
                                debug!(error = %err, "audio datagram send failed");
                            }
                        } else {
                            let encoded = AudioFrame::Packet(packet).encode_to_bytes()?;
                            let send_res = tokio::time::timeout(
                                Duration::from_secs(2),
                                send.send_encoded(&encoded),
                            )
                            .await;
                            if !matches!(send_res, Ok(Ok(()))) {
                                let _ = stop_tx.send(true);
                                break;
                            }
                        }
                    }
                    frame_res = recv.recv_raw() => {
                        match frame_res {
                            Ok(Some(raw)) => match AudioFrame::from_raw(raw)? {
                                AudioFrame::Mute(m) => {
                                    muted.store(m.muted, Ordering::Release);
                                }
                                AudioFrame::Stop(_) | AudioFrame::Close => {
                                    let _ = stop_tx.send(true);
                                    break;
                                }
                                _ => {}
                            },
                            Ok(None) => {
                                let _ = stop_tx.send(true);
                                break;
                            }
                            Err(err) => {
                                warn!(error = %err, "audio control stream error");
                                let _ = stop_tx.send(true);
                                break;
                            }
                        }
                    }
                }
            }

            let close_timeout = Duration::from_millis(250);
            let _ = tokio::time::timeout(
                close_timeout,
                send.send_encoded(
                    &AudioFrame::Stop(AudioStop {
                        reason: "audio session ended".to_owned(),
                    })
                    .encode_to_bytes()?,
                ),
            )
            .await;
            let _ = tokio::time::timeout(
                close_timeout,
                send.send_encoded(&AudioFrame::Close.encode_to_bytes()?),
            )
            .await;
            let _ = send.finish();
            Ok(())
        }
    }
}

fn negotiate_audio_params(
    req: &AudioStart,
    max_dgram: Option<usize>,
) -> (u32, u32, u32, AudioTransport) {
    let sample_rate = if req.sample_rate == 0 {
        DEFAULT_SAMPLE_RATE
    } else {
        req.sample_rate.clamp(16_000, 48_000)
    };
    let channels = if req.channels == 0 {
        DEFAULT_CHANNELS
    } else {
        req.channels.clamp(1, 2)
    };
    let requested_transport =
        AudioTransport::try_from(req.transport).unwrap_or(AudioTransport::Auto);
    let can_dgram = max_dgram.is_some_and(|m| m >= MIN_DATAGRAM_PAYLOAD_BYTES);
    let transport = match requested_transport {
        AudioTransport::Datagram if can_dgram => AudioTransport::Datagram,
        AudioTransport::Auto if can_dgram => AudioTransport::Datagram,
        _ => AudioTransport::Stream,
    };
    let frame_ms = if transport == AudioTransport::Datagram {
        DATAGRAM_FRAME_MS
    } else {
        STREAM_FRAME_MS
    };
    (sample_rate, channels, frame_ms, transport)
}

#[cfg(any(windows, test))]
fn is_silent_pcm16(bytes: &[u8]) -> bool {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .all(|c| i16::from_le_bytes(*c).abs() <= 2)
}

async fn send_audio_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let rej = AudioFrame::Rejected(OpenRejected {
        code: code as u32,
        message: message.into(),
    });
    send.send_encoded(&rej.encode_to_bytes()?).await?;
    let _ = send.finish();
    Ok(())
}

#[cfg(windows)]
mod win_wasapi {
    use super::*;
    use std::ptr;
    use windows::Win32::Media::Audio::{
        AUDCLNT_BUFFERFLAGS_SILENT, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
        AUDCLNT_STREAMFLAGS_LOOPBACK, AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, IAudioCaptureClient,
        IAudioClient, IMMDeviceEnumerator, MMDeviceEnumerator, WAVE_FORMAT_PCM, WAVEFORMATEX,
        eConsole, eRender,
    };
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    };

    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_capture_loop(
        sample_rate: u32,
        channels: u32,
        frame_ms: u32,
        stop_rx: watch::Receiver<bool>,
        stop_tx: watch::Sender<bool>,
        muted: Arc<AtomicBool>,
        init_tx: tokio::sync::oneshot::Sender<Result<(), (ErrorCode, String)>>,
        pkt_tx: mpsc::Sender<Vec<u8>>,
    ) {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            if hr.is_err() {
                let _ = init_tx.send(Err((
                    ErrorCode::Internal,
                    format!("CoInitializeEx failed: {hr:?}"),
                )));
                return;
            }
        }
        let _com = ComGuard;

        let setup = unsafe { init_wasapi_client(sample_rate, channels) };
        let (audio_client, capture_client) = match setup {
            Ok(pair) => {
                let _ = init_tx.send(Ok(()));
                pair
            }
            Err(msg) => {
                let _ = init_tx.send(Err((ErrorCode::Internal, msg)));
                return;
            }
        };

        let bytes_per_sample = 2 * usize::try_from(channels).unwrap_or(2);
        let chunk_frames = ((sample_rate * frame_ms) / 1000).max(1) as usize;
        let chunk_bytes = chunk_frames * bytes_per_sample;
        let mut accum = Vec::<u8>::with_capacity(chunk_bytes * 2);
        let mut silent_streak = 0_u32;

        while !*stop_rx.borrow() {
            let mut next_packet_frames = unsafe { capture_client.GetNextPacketSize() }.unwrap_or(0);
            if next_packet_frames == 0 {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }

            while next_packet_frames > 0 && !*stop_rx.borrow() {
                let mut data_ptr: *mut u8 = ptr::null_mut();
                let mut num_frames = 0_u32;
                let mut flags = 0_u32;
                let res = unsafe {
                    capture_client.GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                };
                if res.is_err() {
                    let _ = stop_tx.send(true);
                    break;
                }
                let byte_len = (num_frames as usize) * bytes_per_sample;
                if (flags & (AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)) != 0 || data_ptr.is_null() {
                    accum.resize(accum.len() + byte_len, 0);
                } else {
                    let slice = unsafe { std::slice::from_raw_parts(data_ptr, byte_len) };
                    accum.extend_from_slice(slice);
                }
                let _ = unsafe { capture_client.ReleaseBuffer(num_frames) };

                while accum.len() >= chunk_bytes {
                    let chunk: Vec<u8> = accum.drain(..chunk_bytes).collect();
                    if muted.load(Ordering::Acquire) {
                        continue;
                    }
                    if is_silent_pcm16(&chunk) {
                        silent_streak = silent_streak.saturating_add(1);
                        if !silent_streak.is_multiple_of(50) {
                            continue;
                        }
                    } else {
                        silent_streak = 0;
                    }
                    if pkt_tx.try_send(chunk).is_err() {
                        // Drop oldest pressure cleanly; audio prioritizes low latency.
                    }
                }

                next_packet_frames = unsafe { capture_client.GetNextPacketSize() }.unwrap_or(0);
            }
        }

        let _ = unsafe { audio_client.Stop() };
    }

    unsafe fn init_wasapi_client(
        sample_rate: u32,
        channels: u32,
    ) -> Result<(IAudioClient, IAudioCaptureClient), String> {
        let enumerator: IMMDeviceEnumerator =
            unsafe { CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL) }
                .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
        let device = unsafe { enumerator.GetDefaultAudioEndpoint(eRender, eConsole) }
            .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?;
        let audio_client: IAudioClient = unsafe { device.Activate(CLSCTX_ALL, None) }
            .map_err(|e| format!("Activate IAudioClient: {e}"))?;

        let block_align = u16::try_from(channels * 2).unwrap_or(4);
        let format = WAVEFORMATEX {
            wFormatTag: u16::try_from(WAVE_FORMAT_PCM).unwrap_or(1),
            nChannels: u16::try_from(channels).unwrap_or(2),
            nSamplesPerSec: sample_rate,
            nAvgBytesPerSec: sample_rate * u32::from(block_align),
            nBlockAlign: block_align,
            wBitsPerSample: 16,
            cbSize: 0,
        };

        let flags = AUDCLNT_STREAMFLAGS_LOOPBACK
            | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        // 50 ms buffer in 100-ns units
        let buffer_duration_hns: i64 = 500_000;
        unsafe {
            audio_client.Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                flags,
                buffer_duration_hns,
                0,
                &format,
                None,
            )
        }
        .map_err(|e| format!("IAudioClient::Initialize: {e}"))?;

        let capture_client: IAudioCaptureClient = unsafe { audio_client.GetService() }
            .map_err(|e| format!("GetService IAudioCaptureClient: {e}"))?;
        unsafe { audio_client.Start() }.map_err(|e| format!("IAudioClient::Start: {e}"))?;
        Ok((audio_client, capture_client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_picks_datagram_when_mtu_allows_and_falls_back_to_stream() {
        let req = AudioStart {
            session_id: String::new(),
            sample_rate: 48_000,
            channels: 2,
            frame_ms: 10,
            codec: AudioCodec::Opus as i32,
            transport: AudioTransport::Auto as i32,
        };
        let (sr, ch, fms, tr) = negotiate_audio_params(&req, Some(1200));
        assert_eq!((sr, ch, fms, tr), (48_000, 2, 5, AudioTransport::Datagram));

        let (_, _, fms2, tr2) = negotiate_audio_params(&req, None);
        assert_eq!((fms2, tr2), (10, AudioTransport::Stream));
    }

    #[test]
    fn silence_detector_flags_near_zero_pcm_only() {
        assert!(is_silent_pcm16(&[0, 0, 1, 0, 255, 255]));
        assert!(!is_silent_pcm16(&[0, 0, 50, 0]));
    }
}
