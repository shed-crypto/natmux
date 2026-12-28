//! Screen capture, H.264 `smooth` streaming, cursor updates, and input injection subsystem.

pub mod capture;
pub mod crisp;
pub mod encoder;
pub mod input;
pub mod privacy;
pub mod virtual_display;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use natmux_net::{FramedRecvStream, FramedSendStream, NatmuxConnection, ScreenConfig};
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::input::InputFrame;
use natmux_proto::wire::screen::{
    ScreenFrame, ScreenOpen, ScreenSnapshot, ScreenSourceRef, ScreenSourcesList, screen_open,
};
use natmux_proto::{ErrorCode, Role};
use tokio::sync::watch;
use tracing::{debug, warn};

use self::capture::{capture_snapshot_png, list_sources};
use self::input::InputInjector;
use crate::audit::{AuditEventKind, AuditLogger};
use crate::error::HostError;

/// Enables Per-Monitor DPI Awareness v2 on Windows so capture and mouse coordinates use physical pixels.
pub fn enable_per_monitor_dpi_aware_v2() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::HiDpi::{
            DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
        };
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
    }
}

const MAX_CONCURRENT_SCREEN_SESSIONS: usize = 16;
#[cfg(windows)]
const MAX_VIRTUAL_DISPLAYS: usize = 16;

struct ActiveVddSlot {
    #[allow(dead_code)]
    guard: virtual_display::VirtualDisplayGuard,
    owner_peer: String,
}

#[derive(Debug, Clone)]
struct ActiveScreenSession {
    session_id: String,
    #[allow(dead_code)]
    peer_id: String,
    peer_name: String,
    allow_control: bool,
    monitor_rect: (i32, i32, u32, u32),
    stop_tx: watch::Sender<bool>,
}

/// Host screen subsystem supporting concurrent screen sessions and multiple virtual displays.
#[derive(Clone)]
pub struct ScreenSubsystem {
    #[cfg_attr(not(windows), allow(dead_code))]
    config: ScreenConfig,
    audit: Option<AuditLogger>,
    sessions: Arc<Mutex<HashMap<String, ActiveScreenSession>>>,
    active_label: Arc<Mutex<Option<String>>>,
    active_vdds: Arc<Mutex<Vec<ActiveVddSlot>>>,
    vdd_grace_gen: Arc<Mutex<HashMap<String, u64>>>,
    next_session_seq: Arc<AtomicU64>,
}

impl ScreenSubsystem {
    /// Creates a new [`ScreenSubsystem`] with the given [`ScreenConfig`].
    #[must_use]
    pub fn new(config: ScreenConfig) -> Self {
        Self {
            config,
            audit: None,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            active_label: Arc::new(Mutex::new(None)),
            active_vdds: Arc::new(Mutex::new(Vec::new())),
            vdd_grace_gen: Arc::new(Mutex::new(HashMap::new())),
            next_session_seq: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Attaches an [`AuditLogger`] to record screen session start/stop events.
    #[must_use]
    pub fn with_audit(mut self, audit: AuditLogger) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Returns a shared handle to the active screen label displayed in the host tray menu.
    #[must_use]
    pub fn active_label_handle(&self) -> Arc<Mutex<Option<String>>> {
        Arc::clone(&self.active_label)
    }

    /// Returns the number of currently active screen streaming sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns the number of currently active virtual displays held by this subsystem.
    #[must_use]
    pub fn active_vdd_count(&self) -> usize {
        self.active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn refresh_active_label(&self) {
        let next = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.len() {
                0 => None,
                1 => guard
                    .values()
                    .next()
                    .map(|s| format!("{} ({})", s.peer_name, s.session_id)),
                n => Some(format!("{n} active sessions")),
            }
        };
        let mut label = self
            .active_label
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *label = next;
    }

    /// Forces all active screen sessions to stop (invoked from the Windows tray "Disconnect screen").
    pub fn disconnect_active(&self) {
        let senders: Vec<watch::Sender<bool>> = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.values().map(|s| s.stop_tx.clone()).collect()
        };
        for tx in senders {
            let _ = tx.send(true);
        }
        self.clear_virtual_display();
    }

    /// Removes a specific virtual display owned by `peer_id` by its Windows device name.
    pub fn remove_virtual_display_for_peer(&self, peer_id: &str, monitor_name: &str) -> bool {
        let mut slots = self
            .active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = slots
            .iter()
            .position(|s| s.guard.monitor_name == monitor_name && s.owner_peer == peer_id)
        {
            slots.remove(pos);
            true
        } else {
            false
        }
    }

    /// Destroys all active virtual displays owned by `peer_id`, returning how many were removed.
    pub fn clear_virtual_displays_for_peer(&self, peer_id: &str) -> usize {
        let mut slots = self
            .active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = slots.len();
        slots.retain(|slot| slot.owner_peer != peer_id);
        before - slots.len()
    }

    /// Removes a specific virtual display by its Windows device name (e.g. `\\.\DISPLAY3`).
    pub fn remove_virtual_display(&self, monitor_name: &str) -> bool {
        let mut slots = self
            .active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = slots
            .iter()
            .position(|s| s.guard.monitor_name == monitor_name)
        {
            slots.remove(pos);
            true
        } else {
            false
        }
    }

    fn bump_vdd_grace_gen(&self, peer_id: &str) -> u64 {
        let mut guard = self
            .vdd_grace_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entry(peer_id.to_owned()).or_insert(0);
        *entry = entry.wrapping_add(1);
        *entry
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    fn current_vdd_grace_gen(&self, peer_id: &str) -> u64 {
        self.vdd_grace_gen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .copied()
            .unwrap_or(0)
    }

    /// Releases virtual displays owned by `peer_id` if that peer has no other active screen
    /// sessions besides `excluding_session_id`.
    pub fn release_virtual_displays_for_peer(&self, peer_id: &str, excluding_session_id: &str) {
        let has_other_session = {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            sessions
                .values()
                .any(|s| s.peer_id == peer_id && s.session_id != excluding_session_id)
        };
        if has_other_session {
            return;
        }
        let mut slots = self
            .active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.retain(|slot| slot.owner_peer != peer_id);
    }

    /// Destroys all active virtual displays held by this subsystem.
    pub fn clear_virtual_display(&self) {
        let mut slots = self
            .active_vdds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.clear();
    }

    /// Enumerates monitors and windows on the host.
    pub fn list_sources(&self) -> Result<ScreenSourcesList, (ErrorCode, String)> {
        list_sources()
    }

    /// Captures a single PNG screenshot of the specified monitor or window.
    pub fn snapshot(
        &self,
        source: Option<&ScreenSourceRef>,
    ) -> Result<ScreenSnapshot, (ErrorCode, String)> {
        capture_snapshot_png(source)
    }

    /// Handles a bidirectional `Screen` control stream (`ListSources`, `Snapshot`, or `Start`).
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_screen_stream(
        &self,
        stream_id: u64,
        open: ScreenOpen,
        peer_id: &str,
        peer_name: &str,
        peer_role: Role,
        conn: NatmuxConnection,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let Some(op) = open.op else {
            send_screen_rejected(
                &mut send,
                ErrorCode::InvalidArgument,
                "missing ScreenOpen.op",
            )
            .await?;
            return Ok(());
        };

        match op {
            screen_open::Op::ListSources(_) => {
                match tokio::task::spawn_blocking(list_sources).await {
                    Ok(Ok(sources)) => {
                        send.send_encoded(
                            &ScreenFrame::Accepted(OpenAccepted {
                                stream_id,
                                detail: "list_sources".to_owned(),
                            })
                            .encode_to_bytes()?,
                        )
                        .await?;
                        send.send_encoded(&ScreenFrame::Sources(sources).encode_to_bytes()?)
                            .await?;
                        let _ = send.finish();
                    }
                    Ok(Err((code, msg))) => send_screen_rejected(&mut send, code, msg).await?,
                    Err(err) => {
                        send_screen_rejected(&mut send, ErrorCode::Internal, err.to_string())
                            .await?;
                    }
                }
                Ok(())
            }
            screen_open::Op::Snapshot(req) => {
                let source = req.source;
                match tokio::task::spawn_blocking(move || capture_snapshot_png(source.as_ref()))
                    .await
                {
                    Ok(Ok(snap)) => {
                        send.send_encoded(
                            &ScreenFrame::Accepted(OpenAccepted {
                                stream_id,
                                detail: "snapshot".to_owned(),
                            })
                            .encode_to_bytes()?,
                        )
                        .await?;
                        send.send_encoded(&ScreenFrame::Snapshot(snap).encode_to_bytes()?)
                            .await?;
                        let _ = send.finish();
                    }
                    Ok(Err((code, msg))) => send_screen_rejected(&mut send, code, msg).await?,
                    Err(err) => {
                        send_screen_rejected(&mut send, ErrorCode::Internal, err.to_string())
                            .await?;
                    }
                }
                Ok(())
            }
            screen_open::Op::RemoveVirtualDisplay(req) => {
                if !peer_role.has_capability(natmux_proto::Capability::ScreenControl) {
                    send_screen_rejected(
                        &mut send,
                        ErrorCode::Forbidden,
                        "screen control capability required to remove virtual displays".to_owned(),
                    )
                    .await?;
                    return Ok(());
                }
                let raw_name = req.monitor_name.trim();
                let clean_name = raw_name.split(' ').next().unwrap_or("").to_owned();
                let owner_peer = peer_id.to_owned();
                let sub = self.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if clean_name.is_empty() {
                        sub.clear_virtual_displays_for_peer(&owner_peer);
                    } else {
                        sub.remove_virtual_display_for_peer(&owner_peer, &clean_name);
                    }
                })
                .await;
                send.send_encoded(
                    &ScreenFrame::Accepted(OpenAccepted {
                        stream_id,
                        detail: "removed".to_owned(),
                    })
                    .encode_to_bytes()?,
                )
                .await?;
                let _ = send.finish();
                Ok(())
            }
            screen_open::Op::Start(start_req) => {
                self.run_live_screen_session(
                    stream_id,
                    start_req,
                    peer_id,
                    peer_name,
                    peer_role,
                    conn,
                    &mut send,
                    &mut recv,
                    &mut shutdown,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_live_screen_session(
        &self,
        stream_id: u64,
        start_req: natmux_proto::wire::screen::ScreenStartRequest,
        peer_id: &str,
        peer_name: &str,
        peer_role: Role,
        conn: NatmuxConnection,
        send: &mut FramedSendStream,
        recv: &mut FramedRecvStream,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let session_seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        let session_id = format!("scr-{session_seq}");
        let (stop_tx, stop_rx) = watch::channel(false);
        let keyframe_requested = Arc::new(AtomicBool::new(false));

        let source_kind = start_req
            .source
            .as_ref()
            .and_then(|s| natmux_proto::wire::screen::ScreenSourceKind::try_from(s.kind).ok())
            .unwrap_or(natmux_proto::wire::screen::ScreenSourceKind::Monitor);
        let allow_control = source_kind != natmux_proto::wire::screen::ScreenSourceKind::Window;

        // Allow up to MAX_CONCURRENT_SCREEN_SESSIONS parallel screen streams per host.
        let at_limit = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.len() >= MAX_CONCURRENT_SCREEN_SESSIONS {
                true
            } else {
                guard.insert(
                    session_id.clone(),
                    ActiveScreenSession {
                        session_id: session_id.clone(),
                        peer_id: peer_id.to_owned(),
                        peer_name: peer_name.to_owned(),
                        allow_control,
                        monitor_rect: (0, 0, 1920, 1080),
                        stop_tx: stop_tx.clone(),
                    },
                );
                false
            }
        };
        if !at_limit {
            self.bump_vdd_grace_gen(peer_id);
        }
        if at_limit {
            send_screen_rejected(
                send,
                ErrorCode::Busy,
                format!(
                    "maximum concurrent screen sessions reached ({MAX_CONCURRENT_SCREEN_SESSIONS})"
                ),
            )
            .await?;
            return Ok(());
        }
        self.refresh_active_label();

        struct SessionCleanup<'a> {
            subsystem: &'a ScreenSubsystem,
            session_id: String,
            peer_id: String,
            peer_name: String,
        }
        impl Drop for SessionCleanup<'_> {
            fn drop(&mut self) {
                {
                    let mut guard = self
                        .subsystem
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.remove(&self.session_id);
                }
                self.subsystem.refresh_active_label();
                if let Some(audit) = &self.subsystem.audit {
                    audit.record(
                        Some(&self.peer_id),
                        Some(&self.peer_name),
                        AuditEventKind::StreamOpen {
                            stream_type: "screen_stop".to_owned(),
                            detail: self.session_id.clone(),
                        },
                    );
                }
            }
        }
        let _cleanup = SessionCleanup {
            subsystem: self,
            session_id: session_id.clone(),
            peer_id: peer_id.to_owned(),
            peer_name: peer_name.to_owned(),
        };

        #[cfg(not(windows))]
        {
            let _ = (
                stream_id,
                start_req,
                peer_role,
                conn,
                recv,
                shutdown,
                stop_rx,
                keyframe_requested,
            );
            send_screen_rejected(
                send,
                ErrorCode::NoEncoder,
                "live screen streaming is only supported on Windows hosts",
            )
            .await?;
            Ok(())
        }

        #[cfg(windows)]
        {
            win_session::run_windows_session(
                self,
                stream_id,
                &session_id,
                start_req,
                allow_control,
                peer_id,
                peer_name,
                peer_role,
                conn,
                send,
                recv,
                shutdown,
                stop_tx,
                stop_rx,
                keyframe_requested,
            )
            .await
        }
    }

    /// Handles an inbound unidirectional `Input` stream bound to an active screen `session_id`.
    pub async fn handle_input_stream(
        &self,
        mut recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let Some(first_raw) = recv.recv_raw().await? else {
            return Ok(());
        };
        let InputFrame::Header(header) = InputFrame::from_raw(first_raw)? else {
            warn!("Input stream rejected: missing InputStreamHeader");
            let _ = recv.stop(ErrorCode::InvalidArgument);
            return Ok(());
        };

        let (allow_control, monitor_rect) = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.get(&header.session_id) {
                Some(active) => (active.allow_control, active.monitor_rect),
                None => {
                    warn!(session_id = %header.session_id, "Input stream rejected: unknown or inactive screen session");
                    let _ = recv.stop(ErrorCode::NotFound);
                    return Ok(());
                }
            }
        };

        if !allow_control {
            warn!(session_id = %header.session_id, "Input stream rejected: capture source is view-only");
            let _ = recv.stop(ErrorCode::Forbidden);
            return Ok(());
        }

        let mut injector = InputInjector::new();
        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                frame_res = recv.recv_raw() => {
                    match frame_res {
                        Ok(Some(raw)) => {
                            let still_active = {
                                let guard = self.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                                guard.contains_key(&header.session_id)
                            };
                            if !still_active {
                                break;
                            }
                            let frame = InputFrame::from_raw(raw)?;
                            let close = matches!(frame, InputFrame::Close);
                            injector.apply(frame, monitor_rect);
                            if close {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            debug!(error = %err, "Input stream ended");
                            break;
                        }
                    }
                }
            }
        }
        injector.release_all();
        Ok(())
    }

    /// Applies an unreliable `MouseRel` QUIC datagram when bound to an active controllable session.
    pub fn handle_mouse_rel_datagram(&self, session_id: &str, dx: i32, dy: i32) {
        let active_rect = {
            let guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(session_id)
                .filter(|s| s.allow_control)
                .map(|s| s.monitor_rect)
        };
        if let Some(monitor_rect) = active_rect {
            let mut injector = InputInjector::new();
            injector.apply(
                InputFrame::MouseRel(natmux_proto::wire::input::MouseRelEvent { dx, dy }),
                monitor_rect,
            );
        }
    }
}

/// Sends a typed `ScreenFrame::Rejected` frame.
pub async fn send_screen_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let rej = ScreenFrame::Rejected(OpenRejected {
        code: code as u32,
        message: message.into(),
    });
    send.send_encoded(&rej.encode_to_bytes()?).await?;
    let _ = send.finish();
    Ok(())
}

#[cfg(windows)]
mod win_session {
    use std::collections::HashSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use natmux_net::{FramedRecvStream, FramedSendStream, NatmuxConnection};
    use natmux_proto::ErrorCode;
    use natmux_proto::StreamType;
    use natmux_proto::wire::control::OpenAccepted;
    use natmux_proto::wire::screen::{
        CursorPosition, ScreenFrame, ScreenSourceKind, ScreenStartRequest, ScreenStop,
    };
    use natmux_proto::wire::video::{VideoFrame, VideoFrameChunk, VideoStreamHeader};
    use tokio::sync::{mpsc, watch};
    use tracing::{debug, info, warn};
    use windows::Win32::Media::MediaFoundation::{MF_VERSION, MFShutdown, MFStartup};

    use super::capture::{
        DesktopCapturer, WindowCapturer, parse_hwnd, parse_monitor_index, sample_cursor,
    };
    use super::encoder::{BitrateController, H264Encoder, select_downscale_dimensions};
    use super::{ScreenSubsystem, send_screen_rejected};
    use crate::audit::AuditEventKind;
    use crate::error::HostError;

    struct MfGuard;
    impl MfGuard {
        fn init() -> Result<Self, String> {
            unsafe { MFStartup(MF_VERSION, 0) }.map_err(|e| e.to_string())?;
            Ok(Self)
        }
    }
    impl Drop for MfGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = MFShutdown();
            }
        }
    }

    use super::crisp::{ActiveCodec, AutoModeController, CRISP_MAX_FPS, CrispTileEncoder};
    use natmux_proto::wire::screen::ScreenMode;
    use natmux_proto::wire::video::VideoTileFrame;

    enum OutgoingVideo {
        H264(VideoFrameChunk),
        Tiles(VideoTileFrame),
    }

    enum CaptureSource {
        Desktop(DesktopCapturer),
        Window(WindowCapturer),
    }

    type CaptureInitResult = Result<(u32, u32, (i32, i32, u32, u32), String), (ErrorCode, String)>;

    #[allow(clippy::too_many_arguments)]
    pub async fn run_windows_session(
        subsystem: &ScreenSubsystem,
        stream_id: u64,
        session_id: &str,
        start_req: ScreenStartRequest,
        allow_control: bool,
        peer_id: &str,
        peer_name: &str,
        peer_role: natmux_proto::Role,
        conn: NatmuxConnection,
        send: &mut FramedSendStream,
        recv: &mut FramedRecvStream,
        shutdown: &mut watch::Receiver<bool>,
        stop_tx: watch::Sender<bool>,
        stop_rx: watch::Receiver<bool>,
        keyframe_requested: Arc<AtomicBool>,
    ) -> Result<(), HostError> {
        let is_relay = conn
            .stats_summary()
            .paths
            .iter()
            .any(|p| p.is_selected && p.is_relay);
        let relay_max_mbps = subsystem.config.relay_max_bitrate_mbps;
        let max_fps = subsystem.config.max_fps.clamp(1, 60);

        let initial_mode = match ScreenMode::try_from(start_req.mode).unwrap_or(ScreenMode::Auto) {
            ScreenMode::Unspecified => ScreenMode::Auto,
            m => m,
        };
        let (viewport_tx, viewport_rx) = watch::channel((
            start_req.viewport_width,
            start_req.viewport_height,
            initial_mode,
        ));
        let (screen_ev_tx, mut screen_ev_rx) = mpsc::channel::<ScreenFrame>(32);
        let (video_tx, mut video_rx) = mpsc::channel::<OutgoingVideo>(6);
        let (init_tx, init_rx) = tokio::sync::oneshot::channel::<CaptureInitResult>();

        let is_monitor_request = start_req.source.as_ref().is_none_or(|s| {
            ScreenSourceKind::try_from(s.kind).unwrap_or(ScreenSourceKind::Monitor)
                == ScreenSourceKind::Monitor
        });
        let headless_auto_vdd = !start_req.use_virtual_display
            && is_monitor_request
            && super::list_sources()
                .map(|s| s.monitors.is_empty())
                .unwrap_or(false)
            && super::virtual_display::probe_virtual_display().available;

        let mut auto_created_vdd_name: Option<String> = None;
        let vdd_monitor_name = if start_req.use_virtual_display || headless_auto_vdd {
            let vdd_w = if start_req.viewport_width > 0 {
                start_req.viewport_width
            } else {
                1920
            };
            let vdd_h = if start_req.viewport_height > 0 {
                start_req.viewport_height
            } else {
                1080
            };
            let vdd_fps = if start_req.virtual_fps > 0 {
                start_req.virtual_fps
            } else {
                60
            };
            let make_primary = start_req.virtual_make_primary || headless_auto_vdd;
            let requested_existing_vdd = if start_req.use_virtual_display && !headless_auto_vdd {
                start_req.source.as_ref().and_then(|src| {
                    super::list_sources().ok().and_then(|list| {
                        list.monitors
                            .into_iter()
                            .find(|m| {
                                m.id == src.id
                                    && super::virtual_display::is_virtual_monitor_device(&m.name)
                            })
                            .map(|m| m.name)
                    })
                })
            } else {
                None
            };
            let res: Result<Option<String>, (ErrorCode, String)> = {
                let mut vdd_slots = subsystem
                    .active_vdds
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(existing_slot) = requested_existing_vdd.and_then(|name| {
                    vdd_slots.iter_mut().find(|s| {
                        name == s.guard.monitor_name
                            || name.starts_with(&format!("{} ", s.guard.monitor_name))
                    })
                }) {
                    existing_slot.owner_peer = peer_id.to_owned();
                    Ok(Some(existing_slot.guard.monitor_name.clone()))
                } else if vdd_slots.len() >= super::MAX_VIRTUAL_DISPLAYS {
                    Err((
                        ErrorCode::Busy,
                        format!(
                            "maximum virtual displays reached ({})",
                            super::MAX_VIRTUAL_DISPLAYS
                        ),
                    ))
                } else {
                    if headless_auto_vdd {
                        info!(
                            width = vdd_w,
                            height = vdd_h,
                            fps = vdd_fps,
                            "0 active monitors detected on host; auto-enabling temporary virtual display"
                        );
                    }
                    match super::virtual_display::VirtualDisplayGuard::create_with_placement(
                        vdd_w,
                        vdd_h,
                        vdd_fps,
                        make_primary,
                        super::virtual_display::VirtualDisplayPlacement::parse(
                            &start_req.virtual_placement,
                        ),
                    ) {
                        Ok(guard) => {
                            let mon_name = guard.monitor_name.clone();
                            if headless_auto_vdd {
                                auto_created_vdd_name = Some(mon_name.clone());
                            }
                            vdd_slots.push(super::ActiveVddSlot {
                                guard,
                                owner_peer: peer_id.to_owned(),
                            });
                            Ok(Some(mon_name))
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            match res {
                Ok(name) => name,
                Err((code, msg)) => {
                    send_screen_rejected(send, code, msg).await?;
                    return Ok(());
                }
            }
        } else {
            None
        };

        struct AutoVddCleanup<'a> {
            subsystem: &'a ScreenSubsystem,
            peer_id: String,
            session_id: String,
            monitor_name: Option<String>,
            release_on_drop: bool,
        }
        impl Drop for AutoVddCleanup<'_> {
            fn drop(&mut self) {
                if let Some(name) = self.monitor_name.take() {
                    info!(monitor = %name, "cleaning up auto-created headless virtual display");
                }
                if self.release_on_drop {
                    self.subsystem
                        .release_virtual_displays_for_peer(&self.peer_id, &self.session_id);
                }
            }
        }
        let mut _auto_vdd_cleanup = AutoVddCleanup {
            subsystem,
            peer_id: peer_id.to_owned(),
            session_id: session_id.to_owned(),
            monitor_name: auto_created_vdd_name,
            release_on_drop: true,
        };

        let source_ref = if let Some(ref mon_name) = vdd_monitor_name {
            let resolved_id = super::list_sources()
                .ok()
                .and_then(|s| {
                    s.monitors
                        .into_iter()
                        .find(|m| {
                            m.name == *mon_name || m.name.starts_with(&format!("{mon_name} "))
                        })
                        .map(|m| m.id)
                })
                .unwrap_or_else(|| "monitor:0".to_owned());
            Some(super::ScreenSourceRef {
                kind: natmux_proto::wire::screen::ScreenSourceKind::Monitor as i32,
                id: resolved_id,
            })
        } else {
            start_req.source.clone()
        };
        let session_id_bg = session_id.to_owned();
        let stop_tx_bg = stop_tx.clone();
        let kf_bg = Arc::clone(&keyframe_requested);

        std::thread::Builder::new()
            .name(format!("natmux-screen-{session_id}"))
            .spawn(move || {
                capture_encode_loop(
                    source_ref,
                    is_relay,
                    relay_max_mbps,
                    max_fps,
                    viewport_rx,
                    stop_rx,
                    stop_tx_bg,
                    kf_bg,
                    init_tx,
                    screen_ev_tx,
                    video_tx,
                );
            })
            .map_err(|e| HostError::io("spawn screen capture thread", e))?;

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
        let (enc_w, enc_h, monitor_rect, enc_name) = match init_res {
            Ok(Ok(info)) => info,
            Ok(Err((code, msg))) => {
                send_screen_rejected(send, code, msg).await?;
                return Ok(());
            }
            Err(_) => {
                send_screen_rejected(send, ErrorCode::Internal, "screen capture thread exited")
                    .await?;
                return Ok(());
            }
        };

        {
            let mut guard = subsystem
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(active) = guard.get_mut(session_id) {
                active.monitor_rect = monitor_rect;
            }
        }

        if let Some(audit) = &subsystem.audit {
            audit.record(
                Some(peer_id),
                Some(peer_name),
                AuditEventKind::StreamOpen {
                    stream_type: "screen".to_owned(),
                    detail: format!("{session_id} {enc_w}x{enc_h} ({enc_name})"),
                },
            );
        }
        info!(session_id = %session_id_bg, width = enc_w, height = enc_h, encoder = %enc_name, "screen session started");

        // Open unidirectional Video stream and bind it to `session_id`.
        let mut video_send = conn.open_uni_stream(StreamType::Video).await?;
        video_send
            .send_encoded(
                &VideoFrame::Header(VideoStreamHeader {
                    session_id: session_id.to_owned(),
                })
                .encode_to_bytes()?,
            )
            .await?;

        send.send_encoded(
            &ScreenFrame::Accepted(OpenAccepted {
                stream_id,
                detail: format!("{session_id}:{enc_w}x{enc_h}:control={allow_control}"),
            })
            .encode_to_bytes()?,
        )
        .await?;

        const VIDEO_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
        const STOP_REASON_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

        let mut privacy_guard: Option<super::privacy::PrivacyModeGuard> = None;
        let mut privacy_escaped_rx: Option<watch::Receiver<bool>> = None;

        loop {
            if *stop_watch.borrow() {
                while let Ok(ev) = screen_ev_rx.try_recv() {
                    if matches!(ev, ScreenFrame::Stop(_)) {
                        let _ = tokio::time::timeout(
                            STOP_REASON_SEND_TIMEOUT,
                            send.send_encoded(&ev.encode_to_bytes()?),
                        )
                        .await;
                        break;
                    }
                }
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
                        while let Ok(ev) = screen_ev_rx.try_recv() {
                            if matches!(ev, ScreenFrame::Stop(_)) {
                                let _ = tokio::time::timeout(
                                    STOP_REASON_SEND_TIMEOUT,
                                    send.send_encoded(&ev.encode_to_bytes()?),
                                )
                                .await;
                                break;
                            }
                        }
                        break;
                    }
                }
                esc = async {
                    match privacy_escaped_rx.as_mut() {
                        Some(rx) => rx.changed().await.ok().map(|()| *rx.borrow()),
                        None => std::future::pending().await,
                    }
                } => {
                    if esc == Some(true) {
                        privacy_guard = None;
                        privacy_escaped_rx = None;
                        if let Some(audit) = &subsystem.audit {
                            audit.record(
                                Some(peer_id),
                                Some(peer_name),
                                AuditEventKind::StreamOpen {
                                    stream_type: "screen.privacy".to_owned(),
                                    detail: format!("{session_id} unlocked_by_local_operator"),
                                },
                            );
                        }
                        let _ = send
                            .send_encoded(
                                &ScreenFrame::PrivacyState(
                                    natmux_proto::wire::screen::PrivacyModeState {
                                        active: false,
                                        detail: "unlocked by local operator".to_owned(),
                                    },
                                )
                                .encode_to_bytes()?,
                            )
                            .await;
                    }
                }
                Some(item) = video_rx.recv() => {
                    let bytes = match item {
                        OutgoingVideo::H264(chunk) => VideoFrame::Frame(chunk).encode_to_bytes()?,
                        OutgoingVideo::Tiles(tiles) => VideoFrame::Tiles(tiles).encode_to_bytes()?,
                    };
                    let send_res = tokio::select! {
                        biased;
                        changed = stop_watch.changed() => {
                            if changed.is_err() || *stop_watch.borrow() {
                                break;
                            }
                            Ok(Ok(()))
                        }
                        res = tokio::time::timeout(
                            VIDEO_SEND_TIMEOUT,
                            video_send.send_encoded(&bytes),
                        ) => res,
                    };
                    match send_res {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            debug!(error = %err, "video stream send failed");
                            let _ = stop_tx.send(true);
                            break;
                        }
                        Err(_) => {
                            warn!("video stream send timed out; stopping screen session");
                            let _ = tokio::time::timeout(
                                STOP_REASON_SEND_TIMEOUT,
                                send.send_encoded(
                                    &ScreenFrame::Stop(ScreenStop {
                                        reason: "video stream timed out".to_owned(),
                                    })
                                    .encode_to_bytes()?,
                                ),
                            )
                            .await;
                            let _ = stop_tx.send(true);
                            break;
                        }
                    }
                }
                Some(ev) = screen_ev_rx.recv() => {
                    let is_stop = matches!(ev, ScreenFrame::Stop(_));
                    let _ = send.send_encoded(&ev.encode_to_bytes()?).await;
                    if is_stop {
                        let _ = stop_tx.send(true);
                        break;
                    }
                }
                frame_res = recv.recv_raw() => {
                    match frame_res {
                        Ok(Some(raw)) => {
                            match ScreenFrame::from_raw(raw)? {
                                ScreenFrame::ViewportUpdate(vp) => {
                                    let mode = ScreenMode::try_from(vp.mode)
                                        .unwrap_or(ScreenMode::Unspecified);
                                    let _ = viewport_tx.send((vp.width, vp.height, mode));
                                }
                                ScreenFrame::RequestKeyframe => {
                                    keyframe_requested.store(true, Ordering::Release);
                                }
                                ScreenFrame::SendSas => {
                                    if allow_control {
                                        if let Some(audit) = &subsystem.audit {
                                            audit.record(
                                                Some(peer_id),
                                                Some(peer_name),
                                                AuditEventKind::StreamOpen {
                                                    stream_type: "screen.sas".to_owned(),
                                                    detail: session_id.to_owned(),
                                                },
                                            );
                                        }
                                        let _ = crate::service::send_sas();
                                    }
                                }
                                ScreenFrame::SetPrivacyMode(toggle) => {
                                    let (active, detail) = if toggle.enabled {
                                        if privacy_guard.is_some() {
                                            (true, String::new())
                                        } else if let Err((_, msg)) =
                                            super::privacy::check_privacy_mode_policy(
                                                subsystem.config.allow_privacy_mode,
                                                peer_role,
                                            )
                                        {
                                            (false, msg)
                                        } else {
                                            match super::privacy::PrivacyModeGuard::activate() {
                                                Ok((guard, rx)) => {
                                                    privacy_guard = Some(guard);
                                                    privacy_escaped_rx = Some(rx);
                                                    if let Some(audit) = &subsystem.audit {
                                                        audit.record(
                                                            Some(peer_id),
                                                            Some(peer_name),
                                                            AuditEventKind::StreamOpen {
                                                                stream_type: "screen.privacy"
                                                                    .to_owned(),
                                                                detail: format!(
                                                                    "{session_id} enabled"
                                                                ),
                                                            },
                                                        );
                                                    }
                                                    (true, String::new())
                                                }
                                                Err((_, msg)) => (false, msg),
                                            }
                                        }
                                    } else {
                                        privacy_guard = None;
                                        privacy_escaped_rx = None;
                                        if let Some(audit) = &subsystem.audit {
                                            audit.record(
                                                Some(peer_id),
                                                Some(peer_name),
                                                AuditEventKind::StreamOpen {
                                                    stream_type: "screen.privacy".to_owned(),
                                                    detail: format!("{session_id} disabled"),
                                                },
                                            );
                                        }
                                        (false, "disabled".to_owned())
                                    };
                                    let _ = send
                                        .send_encoded(
                                            &ScreenFrame::PrivacyState(
                                                natmux_proto::wire::screen::PrivacyModeState {
                                                    active,
                                                    detail,
                                                },
                                            )
                                            .encode_to_bytes()?,
                                        )
                                        .await;
                                }
                                ScreenFrame::Stop(stop) => {
                                    if stop.reason == "switch" {
                                        _auto_vdd_cleanup.release_on_drop = false;
                                        let sub = subsystem.clone();
                                        let peer_owned = peer_id.to_owned();
                                        let stale_sid = session_id.to_owned();
                                        let expected_gen = sub.bump_vdd_grace_gen(&peer_owned);
                                        tokio::spawn(async move {
                                            tokio::time::sleep(Duration::from_secs(5)).await;
                                            if sub.current_vdd_grace_gen(&peer_owned)
                                                == expected_gen
                                            {
                                                sub.release_virtual_displays_for_peer(
                                                    &peer_owned,
                                                    &stale_sid,
                                                );
                                            }
                                        });
                                    } else {
                                        subsystem
                                            .release_virtual_displays_for_peer(peer_id, session_id);
                                    }
                                    let _ = stop_tx.send(true);
                                    break;
                                }
                                ScreenFrame::Close => {
                                    subsystem
                                        .release_virtual_displays_for_peer(peer_id, session_id);
                                    let _ = stop_tx.send(true);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Ok(None) => {
                            subsystem.release_virtual_displays_for_peer(peer_id, session_id);
                            let _ = stop_tx.send(true);
                            break;
                        }
                        Err(err) => {
                            warn!(error = %err, "Screen control stream error");
                            subsystem.release_virtual_displays_for_peer(peer_id, session_id);
                            let _ = stop_tx.send(true);
                            break;
                        }
                    }
                }
            }
        }

        // Bound Close writes so an abruptly disconnected client with a full QUIC send buffer
        // cannot block SessionCleanup from releasing `self.active`.
        let close_timeout = std::time::Duration::from_millis(250);
        let _ = tokio::time::timeout(
            close_timeout,
            video_send.send_encoded(&VideoFrame::Close.encode_to_bytes()?),
        )
        .await;
        let _ = video_send.finish();
        let _ = tokio::time::timeout(
            close_timeout,
            send.send_encoded(&ScreenFrame::Close.encode_to_bytes()?),
        )
        .await;
        let _ = send.finish();
        Ok(())
    }

    fn recover_desktop_capture(
        monitor_idx: usize,
        out_w: u32,
        out_h: u32,
        max_fps: u32,
        bitrate_bps: u32,
        stop_rx: &watch::Receiver<bool>,
    ) -> Option<(DesktopCapturer, Option<H264Encoder>)> {
        // Handle Default <-> Winlogon/UAC desktop switches seamlessly (up to 5s).
        for _ in 0..25 {
            if *stop_rx.borrow() {
                return None;
            }
            let _ = crate::service::switch_to_active_input_desktop();
            if let Ok(mut cap) = DesktopCapturer::new(monitor_idx, out_w, out_h) {
                let _ = cap.resize_output(out_w, out_h);
                let (dev, _, nv12_desc, _) = cap.encoder_target();
                let new_enc =
                    H264Encoder::new(dev, nv12_desc, out_w, out_h, max_fps, bitrate_bps).ok();
                return Some((cap, new_enc));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn capture_encode_loop(
        source: Option<natmux_proto::wire::screen::ScreenSourceRef>,
        is_relay: bool,
        relay_max_mbps: u32,
        max_fps: u32,
        viewport_rx: watch::Receiver<(u32, u32, ScreenMode)>,
        stop_rx: watch::Receiver<bool>,
        stop_tx: watch::Sender<bool>,
        keyframe_requested: Arc<AtomicBool>,
        init_tx: tokio::sync::oneshot::Sender<CaptureInitResult>,
        screen_ev_tx: mpsc::Sender<ScreenFrame>,
        video_tx: mpsc::Sender<OutgoingVideo>,
    ) {
        unsafe {
            use windows_sys::Win32::System::Threading::{
                ABOVE_NORMAL_PRIORITY_CLASS, GetCurrentProcess, GetCurrentThread, SetPriorityClass,
                SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
            };
            let _ = SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
        }

        let _mf = match MfGuard::init() {
            Ok(g) => g,
            Err(err) => {
                let _ = init_tx.send(Err((ErrorCode::NoEncoder, err)));
                return;
            }
        };

        let (vp_w, vp_h, initial_mode) = *viewport_rx.borrow();
        let (kind, id) = match source.as_ref() {
            Some(s) => (
                ScreenSourceKind::try_from(s.kind).unwrap_or(ScreenSourceKind::Monitor),
                s.id.as_str(),
            ),
            None => (ScreenSourceKind::Monitor, "monitor:0"),
        };

        let (mut capturer, src_w, src_h, monitor_rect, monitor_idx_opt) = match kind {
            ScreenSourceKind::Monitor | ScreenSourceKind::Unspecified => {
                let idx = match parse_monitor_index(id) {
                    Ok(i) => i,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                let _ = crate::service::switch_to_active_input_desktop();
                match DesktopCapturer::new(idx, vp_w, vp_h) {
                    Ok(cap) => {
                        let rect = cap.monitor_rect();
                        let (ow, oh) = select_downscale_dimensions(rect.2, rect.3, vp_w, vp_h);
                        let mut cap = cap;
                        let _ = cap.resize_output(ow, oh);
                        (CaptureSource::Desktop(cap), ow, oh, rect, Some(idx))
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err((ErrorCode::Internal, err.to_string())));
                        return;
                    }
                }
            }
            ScreenSourceKind::Window => {
                let hwnd = match parse_hwnd(id) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                match WindowCapturer::new(hwnd, vp_w, vp_h) {
                    Ok(mut cap) => {
                        let (sw, sh) = cap.source_size();
                        let (ow, oh) = select_downscale_dimensions(sw, sh, vp_w, vp_h);
                        let _ = cap.rebuild_sizes(sw, sh, ow, oh);
                        (CaptureSource::Window(cap), ow, oh, (0, 0, sw, sh), None)
                    }
                    Err(err) => {
                        let _ = init_tx.send(Err((ErrorCode::Internal, err.to_string())));
                        return;
                    }
                }
            }
        };

        let mut bitrate_ctrl = BitrateController::new(src_w, src_h, is_relay, relay_max_mbps);
        let mut encoder = {
            let (dev, _, nv12_desc, _) = match &capturer {
                CaptureSource::Desktop(c) => c.encoder_target(),
                CaptureSource::Window(c) => c.encoder_target(),
            };
            match H264Encoder::new(
                dev,
                nv12_desc,
                src_w,
                src_h,
                max_fps,
                bitrate_ctrl.bitrate_bps(),
            ) {
                Ok(enc) => Some(enc),
                Err(err) if initial_mode == ScreenMode::Smooth => {
                    let _ = init_tx.send(Err((ErrorCode::NoEncoder, err.to_string())));
                    return;
                }
                Err(err) => {
                    warn!(error = %err, "no H.264 encoder available; falling back to crisp tile mode");
                    None
                }
            }
        };

        let enc_name = encoder
            .as_ref()
            .map_or_else(|| "crisp-zstd".to_owned(), |e| e.name().to_owned());
        let _ = init_tx.send(Ok((src_w, src_h, monitor_rect, enc_name)));

        let frame_interval = Duration::from_nanos(1_000_000_000 / u64::from(max_fps.max(1)));
        let crisp_interval = Duration::from_nanos(1_000_000_000 / u64::from(CRISP_MAX_FPS));
        let start = Instant::now();
        let mut seq: u64 = 0;
        let mut emitted_first_frame = false;
        let mut cur_out_w = src_w;
        let mut cur_out_h = src_h;
        let mut last_vp = (vp_w, vp_h);
        let mut vp_changed_at: Option<Instant> = None;
        let mut last_enc_restart = Instant::now();
        let mut cached_cursor_ids = HashSet::new();
        let mut last_cursor_pos = (i32::MIN, i32::MIN);
        let mut last_cursor_vis = true;
        let mut last_cursor_id: u64 = 0;
        let effective_initial_mode = if encoder.is_none() {
            ScreenMode::Crisp
        } else {
            initial_mode
        };
        let mut auto_ctrl = AutoModeController::new(effective_initial_mode, start);
        let mut crisp_enc = CrispTileEncoder::new();
        let mut bgra_buf = Vec::new();
        let mut last_mode_sent = effective_initial_mode;
        let mut pending_full_crisp = true;

        while !*stop_rx.borrow() {
            let loop_t0 = Instant::now();

            // 1. Check viewport resize debounce (1s) and live mode override.
            let (cur_vp_w, cur_vp_h, cur_mode) = *viewport_rx.borrow();
            let cur_vp = (cur_vp_w, cur_vp_h);
            if cur_mode != ScreenMode::Unspecified && cur_mode != last_mode_sent {
                let target_mode = if encoder.is_none() {
                    ScreenMode::Crisp
                } else {
                    cur_mode
                };
                last_mode_sent = target_mode;
                let d = auto_ctrl.set_mode(target_mode, loop_t0);
                if d.force_idr
                    && let Some(enc) = &encoder
                {
                    enc.force_idr();
                }
                if d.force_full_crisp || d.codec == ActiveCodec::Crisp {
                    crisp_enc.reset();
                    pending_full_crisp = true;
                }
            }
            if cur_vp != last_vp {
                last_vp = cur_vp;
                vp_changed_at = Some(loop_t0);
            }
            if let Some(changed_at) = vp_changed_at
                && loop_t0.duration_since(changed_at) >= Duration::from_secs(1)
                && loop_t0.duration_since(last_enc_restart) >= Duration::from_secs(1)
            {
                vp_changed_at = None;
                let (sw, sh) = match &capturer {
                    CaptureSource::Desktop(c) => (c.monitor_rect().2, c.monitor_rect().3),
                    CaptureSource::Window(c) => c.source_size(),
                };
                let (nw, nh) = select_downscale_dimensions(sw, sh, cur_vp.0, cur_vp.1);
                if (nw, nh) != (cur_out_w, cur_out_h) {
                    let ok = match &mut capturer {
                        CaptureSource::Desktop(c) => c.resize_output(nw, nh).is_ok(),
                        CaptureSource::Window(c) => c.rebuild_sizes(sw, sh, nw, nh).is_ok(),
                    };
                    if ok {
                        let (dev, _, nv12_desc, _) = match &capturer {
                            CaptureSource::Desktop(c) => c.encoder_target(),
                            CaptureSource::Window(c) => c.encoder_target(),
                        };
                        if encoder.is_some()
                            && let Ok(new_enc) = H264Encoder::new(
                                dev,
                                nv12_desc,
                                nw,
                                nh,
                                max_fps,
                                bitrate_ctrl.bitrate_bps(),
                            )
                        {
                            encoder = Some(new_enc);
                            cur_out_w = nw;
                            cur_out_h = nh;
                            last_enc_restart = Instant::now();
                        }
                    }
                }
            }

            // 2. Sample cursor state for monitor sessions.
            if matches!(capturer, CaptureSource::Desktop(_))
                && let Some(cur) = sample_cursor(monitor_rect, &mut cached_cursor_ids)
            {
                if cur.visible != last_cursor_vis {
                    last_cursor_vis = cur.visible;
                    let _ = screen_ev_tx.try_send(ScreenFrame::CursorVisibility(
                        natmux_proto::wire::screen::CursorVisibility {
                            visible: cur.visible,
                        },
                    ));
                }
                if let Some((cw, ch, hx, hy, rgba)) = cur.shape {
                    let sent = screen_ev_tx.try_send(ScreenFrame::CursorShape(
                        natmux_proto::wire::screen::CursorShape {
                            cursor_id: cur.cursor_id,
                            width: cw,
                            height: ch,
                            hotspot_x: hx,
                            hotspot_y: hy,
                            rgba_bytes: rgba,
                        },
                    ));
                    if sent.is_ok() {
                        last_cursor_id = cur.cursor_id;
                    } else {
                        // Event queue was full: forget the id so the full shape is resent next tick.
                        cached_cursor_ids.remove(&cur.cursor_id);
                    }
                } else if cur.visible && cur.cursor_id != 0 && cur.cursor_id != last_cursor_id {
                    // Switched back to an already-sent cursor: announce the id with an empty body so
                    // the client selects its cached image instead of keeping the previous shape.
                    let sent = screen_ev_tx.try_send(ScreenFrame::CursorShape(
                        natmux_proto::wire::screen::CursorShape {
                            cursor_id: cur.cursor_id,
                            width: 0,
                            height: 0,
                            hotspot_x: 0,
                            hotspot_y: 0,
                            rgba_bytes: Vec::new(),
                        },
                    ));
                    if sent.is_ok() {
                        last_cursor_id = cur.cursor_id;
                    }
                }
                if (cur.x, cur.y) != last_cursor_pos {
                    last_cursor_pos = (cur.x, cur.y);
                    let _ = screen_ev_tx.try_send(ScreenFrame::CursorPos(CursorPosition {
                        x: cur.x,
                        y: cur.y,
                    }));
                }
            }

            // 3. Only capture & encode when transport channel has room (zero stale-frame queue).
            if video_tx.capacity() == 0 {
                if let Some(next_bps) = bitrate_ctrl.on_frame_dropped()
                    && let Some(enc) = &encoder
                {
                    enc.set_bitrate(next_bps);
                }
                std::thread::sleep(Duration::from_millis(8));
                continue;
            }
            if let Some(next_bps) = bitrate_ctrl.maybe_step_up(loop_t0)
                && let Some(enc) = &encoder
            {
                enc.set_bitrate(next_bps);
            }

            let low_bandwidth = bitrate_ctrl.bitrate_bps() < 900_000
                || (is_relay
                    && last_mode_sent == ScreenMode::Auto
                    && bitrate_ctrl.bitrate_bps() < 1_500_000);
            let use_crisp = encoder.is_none()
                || (auto_ctrl.active() == ActiveCodec::Crisp
                    && !(last_mode_sent == ScreenMode::Auto && (low_bandwidth || is_relay)));
            if use_crisp {
                let got_bgra = match &mut capturer {
                    CaptureSource::Desktop(c) => match c.capture_bgra(30, &mut bgra_buf) {
                        Ok(got) => got,
                        Err(_) => {
                            if let Some(idx) = monitor_idx_opt
                                && let Some((new_cap, new_enc)) = recover_desktop_capture(
                                    idx,
                                    cur_out_w,
                                    cur_out_h,
                                    max_fps,
                                    bitrate_ctrl.bitrate_bps(),
                                    &stop_rx,
                                )
                            {
                                capturer = CaptureSource::Desktop(new_cap);
                                encoder = new_enc;
                                crisp_enc.reset();
                                pending_full_crisp = true;
                                continue;
                            }
                            let _ = screen_ev_tx.try_send(ScreenFrame::Stop(ScreenStop {
                                reason: "desktop duplication lost".to_owned(),
                            }));
                            let _ = stop_tx.send(true);
                            break;
                        }
                    },
                    CaptureSource::Window(w) => {
                        if w.is_window_closed() {
                            let _ = screen_ev_tx.try_send(ScreenFrame::Stop(ScreenStop {
                                reason: "captured window closed".to_owned(),
                            }));
                            let _ = stop_tx.send(true);
                            break;
                        }
                        w.try_capture_bgra(&mut bgra_buf).ok().flatten()
                    }
                };
                if let Some((bw, bh)) = got_bgra {
                    let force_full = std::mem::take(&mut pending_full_crisp);
                    let pts_us = start.elapsed().as_micros() as u64;
                    if let Ok((maybe_tile, changed_frac)) =
                        crisp_enc.encode_bgra(&bgra_buf, bw, bh, pts_us, force_full)
                    {
                        if let Some(tf) = maybe_tile {
                            let _ = video_tx.try_send(OutgoingVideo::Tiles(tf));
                        }
                        let d = auto_ctrl.evaluate(changed_frac, true, loop_t0);
                        if d.force_idr
                            && let Some(enc) = &encoder
                        {
                            enc.force_idr();
                        }
                    }
                } else {
                    let d = auto_ctrl.evaluate(0.0, false, loop_t0);
                    if d.force_idr
                        && let Some(enc) = &encoder
                    {
                        enc.force_idr();
                    }
                }
                let elapsed = loop_t0.elapsed();
                if elapsed < crisp_interval {
                    std::thread::sleep(crisp_interval - elapsed);
                }
                continue;
            }

            if keyframe_requested.swap(false, Ordering::AcqRel)
                && let Some(enc) = &encoder
            {
                enc.force_idr();
            }

            let got_frame = match &mut capturer {
                CaptureSource::Desktop(c) => match c.capture_nv12(30) {
                    Ok(got) => got,
                    Err(_) => {
                        if let Some(idx) = monitor_idx_opt
                            && let Some((new_cap, new_enc)) = recover_desktop_capture(
                                idx,
                                cur_out_w,
                                cur_out_h,
                                max_fps,
                                bitrate_ctrl.bitrate_bps(),
                                &stop_rx,
                            )
                        {
                            capturer = CaptureSource::Desktop(new_cap);
                            if let Some(e) = new_enc {
                                encoder = Some(e);
                            }
                            crisp_enc.reset();
                            pending_full_crisp = true;
                            continue;
                        }
                        let _ = screen_ev_tx.try_send(ScreenFrame::Stop(ScreenStop {
                            reason: "desktop duplication lost".to_owned(),
                        }));
                        let _ = stop_tx.send(true);
                        break;
                    }
                },
                CaptureSource::Window(w) => {
                    if w.is_window_closed() {
                        let _ = screen_ev_tx.try_send(ScreenFrame::Stop(ScreenStop {
                            reason: "captured window closed".to_owned(),
                        }));
                        let _ = stop_tx.send(true);
                        break;
                    }
                    match w.try_capture_nv12() {
                        Ok(Some((nw, nh))) => {
                            let (cur_sw, cur_sh) = w.source_size();
                            if (nw, nh) != (cur_sw, cur_sh) {
                                let (ow, oh) =
                                    select_downscale_dimensions(nw, nh, cur_vp.0, cur_vp.1);
                                if w.rebuild_sizes(nw, nh, ow, oh).is_ok() {
                                    let (dev, _, nv12_desc, _) = w.encoder_target();
                                    if let Ok(new_enc) = H264Encoder::new(
                                        dev,
                                        nv12_desc,
                                        ow,
                                        oh,
                                        max_fps,
                                        bitrate_ctrl.bitrate_bps(),
                                    ) {
                                        encoder = Some(new_enc);
                                        cur_out_w = ow;
                                        cur_out_h = oh;
                                    }
                                }
                            }
                            true
                        }
                        Ok(None) => false,
                        Err(_) => false,
                    }
                }
            };

            if got_frame && let Some(enc) = &mut encoder {
                let (_, ctx, _, nv12_tex) = match &capturer {
                    CaptureSource::Desktop(c) => c.encoder_target(),
                    CaptureSource::Window(c) => c.encoder_target(),
                };
                if let Ok(mut packets) = enc.encode_nv12(ctx, nv12_tex, seq, max_fps) {
                    if !emitted_first_frame && packets.is_empty() {
                        // Async/pipelined H.264 MFTs (e.g. NVIDIA) buffer frame 0 until another
                        // input arrives; prime with duplicates so a static monitor emits IDR at once.
                        for _ in 0..4 {
                            seq += 1;
                            match enc.encode_nv12(ctx, nv12_tex, seq, max_fps) {
                                Ok(more) if !more.is_empty() => {
                                    packets = more;
                                    break;
                                }
                                Ok(_) => std::thread::sleep(Duration::from_millis(5)),
                                Err(_) => break,
                            }
                        }
                    }
                    for pkt in packets {
                        emitted_first_frame = true;
                        let pts_us = start.elapsed().as_micros() as u64;
                        let chunk = VideoFrameChunk {
                            pts_us,
                            width: cur_out_w,
                            height: cur_out_h,
                            is_keyframe: pkt.is_keyframe,
                            annex_b: pkt.annex_b,
                        };
                        if video_tx.try_send(OutgoingVideo::H264(chunk)).is_err() {
                            enc.force_idr();
                            if let Some(next_bps) = bitrate_ctrl.on_frame_dropped() {
                                enc.set_bitrate(next_bps);
                            }
                        }
                    }
                }
                seq += 1;
            }

            let d = auto_ctrl.evaluate(if got_frame { 1.0 } else { 0.0 }, got_frame, loop_t0);
            if d.force_full_crisp {
                crisp_enc.reset();
                let last_bgra = match &mut capturer {
                    CaptureSource::Desktop(c) => c.readback_last_bgra(&mut bgra_buf).ok(),
                    CaptureSource::Window(w) => w.readback_last_bgra(&mut bgra_buf).ok().flatten(),
                };
                if let Some((bw, bh)) = last_bgra {
                    let pts_us = start.elapsed().as_micros() as u64;
                    if let Ok((Some(tf), _)) =
                        crisp_enc.encode_bgra(&bgra_buf, bw, bh, pts_us, true)
                    {
                        let _ = video_tx.try_send(OutgoingVideo::Tiles(tf));
                    }
                } else {
                    pending_full_crisp = true;
                }
            }

            let elapsed = loop_t0.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_subsystem_pool_tracks_multiple_sessions_and_disconnects_all() {
        let sub = ScreenSubsystem::new(ScreenConfig::default());
        assert_eq!(sub.active_session_count(), 0);
        assert_eq!(sub.active_vdd_count(), 0);
        assert!(sub.active_label_handle().lock().unwrap().is_none());

        let (tx1, rx1) = watch::channel(false);
        let (tx2, rx2) = watch::channel(false);
        {
            let mut guard = sub.sessions.lock().unwrap();
            guard.insert(
                "scr-1".to_owned(),
                ActiveScreenSession {
                    session_id: "scr-1".to_owned(),
                    peer_id: "p1".to_owned(),
                    peer_name: "Alice".to_owned(),
                    allow_control: true,
                    monitor_rect: (0, 0, 1920, 1080),
                    stop_tx: tx1,
                },
            );
            guard.insert(
                "scr-2".to_owned(),
                ActiveScreenSession {
                    session_id: "scr-2".to_owned(),
                    peer_id: "p2".to_owned(),
                    peer_name: "Bob".to_owned(),
                    allow_control: false,
                    monitor_rect: (1920, 0, 1920, 1080),
                    stop_tx: tx2,
                },
            );
        }
        sub.refresh_active_label();
        assert_eq!(sub.active_session_count(), 2);
        assert_eq!(
            sub.active_label_handle().lock().unwrap().as_deref(),
            Some("2 active sessions")
        );

        sub.disconnect_active();
        assert!(*rx1.borrow());
        assert!(*rx2.borrow());
    }
}
