//! Tauri 2 command handlers bridging the React UI to `natmux-client` and `natmux-host`.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use natmux_client::{
    CopyOptions, cp_download, cp_upload, remote_ls, remote_mkdir, remote_remove, remote_rename,
};
use natmux_host::clipboard::{
    ClipboardContent, clipboard_sequence_number, read_clipboard_content, read_clipboard_text,
    write_clipboard_image_png, write_clipboard_text,
};
use natmux_host::{
    host_attach_pty, host_is_running, host_list_sessions, host_peers_list,
    host_pending_confirmations, host_pty_events, host_respond_confirmation, host_revoke_peer,
    host_set_password,
};
use natmux_proto::Role;
use natmux_proto::StreamType;
use natmux_proto::constants::{
    MAX_CLIPBOARD_IMAGE_BYTES, MAX_CLIPBOARD_TEXT_BYTES, MAX_TEXT_INPUT_BYTES,
};
use natmux_proto::wire::audio::{
    AudioCodec, AudioFrame, AudioMute, AudioStart, AudioStop, AudioTransport,
};
use natmux_proto::wire::clipboard::{ClipboardFrame, ClipboardImage, ClipboardText};
use natmux_proto::wire::exec::{ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::input::{
    InputFrame, KeyEvent, LockStateEvent, MouseAbsEvent, MouseButtonEvent, MouseWheelEvent,
    TextInputEvent,
};
use natmux_proto::wire::pty::{PtyFrame, PtyOpen, PtyResize};
use natmux_proto::wire::screen::{
    ScreenFrame, ScreenMode, ScreenOpen, ScreenSourceKind, ScreenSourceRef, ScreenStartRequest,
    ScreenStop, ScreenViewportUpdate, screen_open,
};
use prost::Message;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::mpsc;

use crate::state::{ActiveClipboardSync, ActiveGuiScreen, GuiState, err_str};

#[derive(Debug, Serialize)]
pub struct SavedPeerDto {
    pub name: String,
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
    pub connected: bool,
}

#[derive(Debug, Serialize)]
pub struct DiscoveredPeerDto {
    pub endpoint_id: String,
    pub addrs: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PeersListDto {
    pub saved: Vec<SavedPeerDto>,
    pub discovered: Vec<DiscoveredPeerDto>,
}

#[derive(Debug, Serialize)]
pub struct PeerStatusDto {
    pub connected: bool,
    pub path_kind: String,
    pub remote_addr: Option<String>,
    pub rtt_ms: Option<f64>,
    pub host_name: Option<String>,
    pub host_version: Option<String>,
    pub upgrade_sent_bytes: Option<u64>,
    pub upgrade_total_bytes: Option<u64>,
    pub upgrade_stage: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AccountStatusDto {
    pub initialized: bool,
    pub account_id: Option<String>,
    pub key_token: Option<String>,
    pub synced_peers: u32,
}

#[derive(Debug, Serialize)]
pub struct MonitorDto {
    pub id: String,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_milli: u32,
    pub is_primary: bool,
    pub is_virtual: bool,
}

#[derive(Debug, Serialize)]
pub struct WindowDto {
    pub id: String,
    pub title: String,
    pub process_name: String,
    pub width: u32,
    pub height: u32,
    pub is_minimized: bool,
}

#[derive(Debug, Serialize)]
pub struct ScreenSourcesDto {
    pub monitors: Vec<MonitorDto>,
    pub windows: Vec<WindowDto>,
    pub virtual_display_available: bool,
    pub virtual_display_driver: Option<String>,
    pub virtual_display_supported: bool,
}

#[derive(Debug, Serialize)]
pub struct ScreenSessionDto {
    pub session_id: String,
    pub width: u32,
    pub height: u32,
    pub allow_control: bool,
    pub ws_url: String,
    pub token: String,
}

#[derive(Debug, Serialize, Clone)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScreenEventPayload {
    CursorShape {
        cursor_id: u64,
        width: u32,
        height: u32,
        hotspot_x: u32,
        hotspot_y: u32,
        rgba_base64: String,
    },
    CursorPos {
        x: i32,
        y: i32,
    },
    CursorVisibility {
        visible: bool,
    },
    Stopped {
        reason: String,
    },
    PrivacyState {
        active: bool,
        detail: String,
    },
}

#[derive(Debug, Serialize, Clone)]
pub struct PtyOutputPayload {
    pub tab_id: String,
    pub data_base64: String,
    pub exited_code: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct OpenedPtyDto {
    pub tab_id: String,
    pub session_id: String,
    pub snapshot_base64: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RemoteSessionDto {
    pub session_id: String,
    pub profile: String,
    pub cols: u32,
    pub rows: u32,
    pub attached_clients: u32,
    pub detached_since_unix_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct FsEntryDto {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
}

#[derive(Debug, Serialize)]
pub struct LocalDirDto {
    pub path: String,
    pub entries: Vec<FsEntryDto>,
}

#[derive(Debug, Serialize)]
pub struct HostPeerDto {
    pub name: String,
    pub endpoint_id: String,
    pub role: String,
    pub connected: bool,
}

#[derive(Debug, Serialize)]
pub struct PendingConfirmationDto {
    pub id: String,
    pub kind: String,
    pub peer_name: String,
    pub peer_id: String,
    pub detail: String,
    pub created_at_unix_secs: u64,
}

#[derive(Debug, Serialize)]
pub struct HostPtyEventDto {
    pub seq: u64,
    pub kind: String,
    pub session_id: String,
    pub profile: String,
    pub mirror_mode: String,
}

#[derive(Debug, Serialize)]
pub struct HostOverviewDto {
    pub running: bool,
    pub endpoint_id: Option<String>,
    pub autostart_enabled: bool,
    pub peers: Vec<HostPeerDto>,
    pub sessions: Vec<RemoteSessionDto>,
    pub pending_confirmations: Vec<PendingConfirmationDto>,
    pub pty_events: Vec<HostPtyEventDto>,
}

#[derive(Debug, Serialize)]
pub struct HostTicketDto {
    pub ticket: String,
    pub expires_at_unix_secs: u64,
    pub role: String,
}

#[tauri::command]
pub async fn list_peers(
    state: State<'_, GuiState>,
    include_lan: bool,
) -> Result<PeersListDto, String> {
    let client = state.ensure_daemon().await?;
    let resp = client.list_peers(include_lan).await.map_err(err_str)?;
    Ok(PeersListDto {
        saved: resp
            .saved
            .into_iter()
            .map(|p| SavedPeerDto {
                name: p.name,
                endpoint_id: p.endpoint_id,
                relay_url: p.relay_url,
                direct_addrs: p.direct_addrs,
                connected: p.connected,
            })
            .collect(),
        discovered: resp
            .discovered
            .into_iter()
            .map(|d| DiscoveredPeerDto {
                endpoint_id: d.endpoint_id,
                addrs: d.addrs,
            })
            .collect(),
    })
}

#[tauri::command]
pub async fn peer_status(
    state: State<'_, GuiState>,
    target_host: String,
) -> Result<PeerStatusDto, String> {
    let client = state.ensure_daemon().await?;
    let resp = client.status(&target_host).await.map_err(err_str)?;
    let Some(peer) = resp.peer else {
        return Ok(PeerStatusDto {
            connected: false,
            path_kind: "disconnected".to_owned(),
            remote_addr: None,
            rtt_ms: None,
            host_name: None,
            host_version: None,
            upgrade_sent_bytes: None,
            upgrade_total_bytes: None,
            upgrade_stage: None,
        });
    };
    Ok(PeerStatusDto {
        connected: peer.connected,
        path_kind: peer.path_kind,
        remote_addr: peer.direct_addrs.into_iter().next().or(peer.relay_url),
        rtt_ms: peer.rtt_ms.map(|v| v as f64),
        host_name: Some(peer.name),
        host_version: peer.host_version,
        upgrade_sent_bytes: peer.upgrade_sent_bytes,
        upgrade_total_bytes: peer.upgrade_total_bytes,
        upgrade_stage: peer.upgrade_stage,
    })
}

#[tauri::command]
pub async fn pair_ticket(
    state: State<'_, GuiState>,
    ticket: String,
    alias: Option<String>,
) -> Result<String, String> {
    let client = state.ensure_daemon().await?;
    let resp = client
        .pair(&ticket, alias.as_deref().filter(|s| !s.trim().is_empty()))
        .await
        .map_err(err_str)?;
    Ok(resp.name)
}

#[tauri::command]
pub async fn pair_password(
    state: State<'_, GuiState>,
    endpoint_id: String,
    password: String,
    alias: Option<String>,
) -> Result<String, String> {
    let client = state.ensure_daemon().await?;
    let resp = client
        .pair_by_password(
            &endpoint_id,
            &password,
            alias.as_deref().filter(|s| !s.trim().is_empty()),
            None,
            Vec::new(),
        )
        .await
        .map_err(err_str)?;
    Ok(resp.name)
}

#[tauri::command]
pub async fn forget_peer(state: State<'_, GuiState>, name: String) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    client.forget(&name).await.map_err(err_str)
}

#[tauri::command]
pub async fn rename_peer(
    state: State<'_, GuiState>,
    old_name: String,
    new_name: String,
) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    client.rename(&old_name, &new_name).await.map_err(err_str)
}

#[tauri::command]
pub async fn account_status(state: State<'_, GuiState>) -> Result<AccountStatusDto, String> {
    let client = state.ensure_daemon().await?;
    let s = client.account_status().await.map_err(err_str)?;
    Ok(AccountStatusDto {
        initialized: s.initialized,
        account_id: s.account_id,
        key_token: s.key_token,
        synced_peers: s.synced_peers,
    })
}

#[tauri::command]
pub async fn account_init(state: State<'_, GuiState>) -> Result<AccountStatusDto, String> {
    let client = state.ensure_daemon().await?;
    let s = client.account_init().await.map_err(err_str)?;
    Ok(AccountStatusDto {
        initialized: s.initialized,
        account_id: s.account_id,
        key_token: s.key_token,
        synced_peers: s.synced_peers,
    })
}

#[tauri::command]
pub async fn account_login(
    state: State<'_, GuiState>,
    key_or_phrase: String,
) -> Result<AccountStatusDto, String> {
    let client = state.ensure_daemon().await?;
    let s = client
        .account_login(&key_or_phrase)
        .await
        .map_err(err_str)?;
    Ok(AccountStatusDto {
        initialized: s.initialized,
        account_id: s.account_id,
        key_token: s.key_token,
        synced_peers: s.synced_peers,
    })
}

#[tauri::command]
pub async fn account_logout(state: State<'_, GuiState>) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    client.account_logout().await.map_err(err_str)
}

#[tauri::command]
pub async fn list_screen_sources(
    state: State<'_, GuiState>,
    target_host: String,
) -> Result<ScreenSourcesDto, String> {
    let client = state.ensure_daemon().await?;
    let list = client
        .list_screen_sources(&target_host)
        .await
        .map_err(err_str)?;
    let virtual_display_supported = list.virtual_display_available
        || list
            .monitors
            .iter()
            .any(|m| m.name.starts_with(r"\\.\DISPLAY"));
    Ok(ScreenSourcesDto {
        monitors: list
            .monitors
            .into_iter()
            .map(|m| MonitorDto {
                id: m.id,
                name: m.name.trim_end_matches(" [VDD]").to_owned(),
                x: m.x,
                y: m.y,
                width: m.width,
                height: m.height,
                scale_milli: m.scale_milli,
                is_primary: m.is_primary,
                is_virtual: m.name.contains("[VDD]"),
            })
            .collect(),
        windows: list
            .windows
            .into_iter()
            .map(|w| WindowDto {
                id: w.id,
                title: w.title,
                process_name: w.process_name,
                width: w.width,
                height: w.height,
                is_minimized: w.is_minimized,
            })
            .collect(),
        virtual_display_available: list.virtual_display_available,
        virtual_display_supported,
        virtual_display_driver: list.virtual_display_driver,
    })
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn start_screen_session(
    app: AppHandle,
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    target_host: String,
    source_kind: String,
    source_id: String,
    viewport_width: u32,
    viewport_height: u32,
    mode: Option<String>,
    use_virtual_display: Option<bool>,
    virtual_make_primary: Option<bool>,
    virtual_fps: Option<u32>,
    virtual_placement: Option<String>,
) -> Result<ScreenSessionDto, String> {
    let win_label = window.label().to_owned();
    stop_screen_session_for_window(&state, &win_label, true).await;
    let client = state.ensure_daemon().await?;
    let kind = if source_kind == "window" {
        ScreenSourceKind::Window
    } else {
        ScreenSourceKind::Monitor
    };
    let screen_mode = parse_screen_mode(mode.as_deref(), ScreenMode::Auto);
    let open = ScreenOpen {
        op: Some(screen_open::Op::Start(ScreenStartRequest {
            source: Some(ScreenSourceRef {
                kind: kind as i32,
                id: source_id,
            }),
            mode: screen_mode as i32,
            viewport_width,
            viewport_height,
            use_virtual_display: use_virtual_display.unwrap_or(false),
            virtual_make_primary: virtual_make_primary.unwrap_or(false),
            virtual_fps: virtual_fps.unwrap_or(60),
            virtual_placement: virtual_placement.unwrap_or_default(),
        })),
    };
    let (opened, screen_stream) = client
        .open_screen_stream(&target_host, open)
        .await
        .map_err(err_str)?;
    let gen_id = state
        .screen_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;

    // detail format: `<session_id>:<w>x<h>:control=<bool>`
    let mut parts = opened.detail.split(':');
    let session_id = parts.next().unwrap_or("scr-1").to_owned();
    let dims = parts.next().unwrap_or("1920x1080");
    let mut dim_parts = dims.split('x');
    let width = dim_parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1920);
    let height = dim_parts
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1080);
    let allow_control = parts
        .next()
        .and_then(|s| s.strip_prefix("control="))
        .is_some_and(|v| v == "true");

    let bridge = client
        .subscribe_video(&target_host, &session_id)
        .await
        .map_err(err_str)?;

    let input_send = if allow_control {
        let (_, input_ipc) = client
            .open_input_stream(&target_host, &session_id)
            .await
            .map_err(err_str)?;
        Some(input_ipc.into_split().0)
    } else {
        None
    };

    let (screen_send, mut screen_recv) = screen_stream.into_split();
    {
        let mut guard = state.active_screens.lock().await;
        guard.insert(
            win_label.clone(),
            ActiveGuiScreen {
                screen_send,
                input_send,
                gen_id,
            },
        );
    }

    let app_events = app.clone();
    let event_win_label = win_label.clone();
    tokio::spawn(async move {
        let mut cursor_shapes: HashMap<u64, (u32, u32, u32, u32, String)> = HashMap::new();
        let mut stopped_emitted = false;
        while let Ok(Some(raw)) = screen_recv.recv_raw().await {
            let Ok(frame) = ScreenFrame::from_raw(raw) else {
                break;
            };
            let payload = match frame {
                ScreenFrame::CursorShape(cs) => {
                    if !cs.rgba_bytes.is_empty() {
                        let b64 = STANDARD.encode(&cs.rgba_bytes);
                        cursor_shapes.insert(
                            cs.cursor_id,
                            (cs.width, cs.height, cs.hotspot_x, cs.hotspot_y, b64.clone()),
                        );
                        Some(ScreenEventPayload::CursorShape {
                            cursor_id: cs.cursor_id,
                            width: cs.width,
                            height: cs.height,
                            hotspot_x: cs.hotspot_x,
                            hotspot_y: cs.hotspot_y,
                            rgba_base64: b64,
                        })
                    } else if let Some((w, h, hx, hy, b64)) = cursor_shapes.get(&cs.cursor_id) {
                        Some(ScreenEventPayload::CursorShape {
                            cursor_id: cs.cursor_id,
                            width: *w,
                            height: *h,
                            hotspot_x: *hx,
                            hotspot_y: *hy,
                            rgba_base64: b64.clone(),
                        })
                    } else {
                        Some(ScreenEventPayload::CursorShape {
                            cursor_id: cs.cursor_id,
                            width: cs.width,
                            height: cs.height,
                            hotspot_x: cs.hotspot_x,
                            hotspot_y: cs.hotspot_y,
                            rgba_base64: String::new(),
                        })
                    }
                }
                ScreenFrame::CursorPos(cp) => {
                    Some(ScreenEventPayload::CursorPos { x: cp.x, y: cp.y })
                }
                ScreenFrame::CursorVisibility(cv) => Some(ScreenEventPayload::CursorVisibility {
                    visible: cv.visible,
                }),
                ScreenFrame::Stop(st) => Some(ScreenEventPayload::Stopped { reason: st.reason }),
                ScreenFrame::PrivacyState(ps) => Some(ScreenEventPayload::PrivacyState {
                    active: ps.active,
                    detail: ps.detail,
                }),
                ScreenFrame::Close => Some(ScreenEventPayload::Stopped {
                    reason: "session closed".to_owned(),
                }),
                _ => None,
            };
            if let Some(p) = payload {
                let stop = matches!(p, ScreenEventPayload::Stopped { .. });
                if stop {
                    let is_current = app_events
                        .state::<GuiState>()
                        .active_screens
                        .lock()
                        .await
                        .get(&event_win_label)
                        .is_some_and(|s| s.gen_id == gen_id);
                    if !is_current {
                        stopped_emitted = true;
                        break;
                    }
                    stopped_emitted = true;
                }
                let _ = app_events.emit_to(&event_win_label, "screen-event", p);
                if stop {
                    break;
                }
            }
        }
        if !stopped_emitted {
            let is_current = app_events
                .state::<GuiState>()
                .active_screens
                .lock()
                .await
                .get(&event_win_label)
                .is_some_and(|s| s.gen_id == gen_id);
            if is_current {
                let _ = app_events.emit_to(
                    &event_win_label,
                    "screen-event",
                    ScreenEventPayload::Stopped {
                        reason: "stream disconnected".to_owned(),
                    },
                );
            }
        }
    });

    Ok(ScreenSessionDto {
        session_id,
        width,
        height,
        allow_control,
        ws_url: bridge.ws_url,
        token: bridge.token,
    })
}

#[tauri::command]
pub async fn stop_screen_session(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    keep_vdd: Option<bool>,
) -> Result<(), String> {
    stop_screen_session_for_window(&state, window.label(), keep_vdd.unwrap_or(false)).await;
    Ok(())
}

pub(crate) async fn stop_screen_session_for_window(
    state: &GuiState,
    window_label: &str,
    keep_vdd: bool,
) {
    let should_release_hook = {
        let mut focused = state
            .focused_screen_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if focused.as_deref() == Some(window_label) {
            *focused = None;
            true
        } else {
            false
        }
    };
    if should_release_hook {
        crate::win32::set_keyboard_capture(false, "right_ctrl");
        crate::win32::set_relative_mouse(false);
    }
    let prev = state.active_screens.lock().await.remove(window_label);
    if let Some(mut active) = prev {
        close_active_gui_screen(&mut active, keep_vdd).await;
    }
}

pub(crate) async fn stop_all_screen_sessions(state: &GuiState) {
    *state
        .focused_screen_window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    crate::win32::set_keyboard_capture(false, "right_ctrl");
    crate::win32::set_relative_mouse(false);
    let drained: Vec<ActiveGuiScreen> = state
        .active_screens
        .lock()
        .await
        .drain()
        .map(|(_, v)| v)
        .collect();
    for mut active in drained {
        close_active_gui_screen(&mut active, false).await;
    }
}

async fn close_active_gui_screen(active: &mut ActiveGuiScreen, keep_vdd: bool) {
    if let Some(mut inp) = active.input_send.take() {
        if let Ok(bytes) = InputFrame::ReleaseAll.encode_to_bytes() {
            let _ = inp.send_encoded(&bytes).await;
        }
        if let Ok(bytes) = InputFrame::Close.encode_to_bytes() {
            let _ = inp.send_encoded(&bytes).await;
        }
        let _ = inp.finish().await;
    }
    if let Ok(bytes) = ScreenFrame::Stop(ScreenStop {
        reason: if keep_vdd {
            "switch".to_owned()
        } else {
            "client closed".to_owned()
        },
    })
    .encode_to_bytes()
    {
        let _ = active.screen_send.send_encoded(&bytes).await;
    }
    let _ = active.screen_send.finish().await;
}

#[tauri::command]
pub async fn screen_viewport_update(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    width: u32,
    height: u32,
    mode: Option<String>,
) -> Result<(), String> {
    let mut guard = state.active_screens.lock().await;
    if let Some(active) = guard.get_mut(window.label()) {
        let mode_val = match mode.as_deref() {
            Some(m) => parse_screen_mode(Some(m), ScreenMode::Unspecified) as i32,
            None => 0,
        };
        let bytes = ScreenFrame::ViewportUpdate(ScreenViewportUpdate {
            width,
            height,
            mode: mode_val,
        })
        .encode_to_bytes()
        .map_err(err_str)?;
        active
            .screen_send
            .send_encoded(&bytes)
            .await
            .map_err(err_str)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn screen_request_keyframe(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
) -> Result<(), String> {
    let mut guard = state.active_screens.lock().await;
    if let Some(active) = guard.get_mut(window.label()) {
        let bytes = ScreenFrame::RequestKeyframe
            .encode_to_bytes()
            .map_err(err_str)?;
        active
            .screen_send
            .send_encoded(&bytes)
            .await
            .map_err(err_str)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn screen_send_sas(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
) -> Result<(), String> {
    let mut guard = state.active_screens.lock().await;
    if let Some(active) = guard.get_mut(window.label()) {
        let bytes = ScreenFrame::SendSas.encode_to_bytes().map_err(err_str)?;
        active
            .screen_send
            .send_encoded(&bytes)
            .await
            .map_err(err_str)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn screen_set_privacy_mode(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    enabled: bool,
) -> Result<(), String> {
    let mut guard = state.active_screens.lock().await;
    if let Some(active) = guard.get_mut(window.label()) {
        let bytes =
            ScreenFrame::SetPrivacyMode(natmux_proto::wire::screen::PrivacyModeToggle { enabled })
                .encode_to_bytes()
                .map_err(err_str)?;
        active
            .screen_send
            .send_encoded(&bytes)
            .await
            .map_err(err_str)?;
    }
    Ok(())
}

async fn send_input_frame_for_window(
    state: &GuiState,
    window_label: &str,
    frame: InputFrame,
) -> Result<(), String> {
    let mut guard = state.active_screens.lock().await;
    if let Some(active) = guard.get_mut(window_label)
        && let Some(inp) = active.input_send.as_mut()
    {
        let bytes = frame.encode_to_bytes().map_err(err_str)?;
        inp.send_encoded(&bytes).await.map_err(err_str)?;
    }
    Ok(())
}

async fn send_input_frame_focused(state: &GuiState, frame: InputFrame) -> Result<(), String> {
    let target = state
        .focused_screen_window
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let mut guard = state.active_screens.lock().await;
    let active = match target.as_deref() {
        Some(lbl) => guard.get_mut(lbl),
        None if guard.len() == 1 => guard.values_mut().next(),
        None => None,
    };
    if let Some(active) = active
        && let Some(inp) = active.input_send.as_mut()
    {
        let bytes = frame.encode_to_bytes().map_err(err_str)?;
        inp.send_encoded(&bytes).await.map_err(err_str)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn send_input_key(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    hid_usage: u32,
    pressed: bool,
) -> Result<(), String> {
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::Key(KeyEvent { hid_usage, pressed }),
    )
    .await
}

#[tauri::command]
pub async fn send_input_mouse_abs(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    x_norm: u32,
    y_norm: u32,
) -> Result<(), String> {
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::MouseAbs(MouseAbsEvent { x_norm, y_norm }),
    )
    .await
}

#[tauri::command]
pub async fn send_input_mouse_button(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    button: u32,
    pressed: bool,
) -> Result<(), String> {
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::MouseButton(MouseButtonEvent { button, pressed }),
    )
    .await
}

#[tauri::command]
pub async fn send_input_mouse_wheel(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::MouseWheel(MouseWheelEvent { delta_x, delta_y }),
    )
    .await
}

#[tauri::command]
pub async fn send_input_lock_state(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    caps_lock: bool,
    num_lock: bool,
    scroll_lock: bool,
) -> Result<(), String> {
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::LockState(LockStateEvent {
            caps_lock,
            num_lock,
            scroll_lock,
        }),
    )
    .await
}

#[tauri::command]
pub async fn send_input_release_all(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
) -> Result<(), String> {
    send_input_frame_for_window(&state, window.label(), InputFrame::ReleaseAll).await
}

#[tauri::command]
pub async fn set_keyboard_capture(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    enabled: bool,
    escape_mode: String,
) -> Result<(), String> {
    crate::win32::set_keyboard_capture(enabled, &escape_mode);
    if !enabled {
        {
            let mut focused = state
                .focused_screen_window
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if focused.as_deref() == Some(window.label()) {
                *focused = None;
            }
        }
        let _ = send_input_frame_for_window(&state, window.label(), InputFrame::ReleaseAll).await;
    } else {
        *state
            .focused_screen_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(window.label().to_owned());
        crate::win32::keyboard_hook_status()?;
    }
    Ok(())
}

#[tauri::command]
pub async fn set_relative_mouse(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    enabled: bool,
) -> Result<(), String> {
    if enabled {
        *state
            .focused_screen_window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(window.label().to_owned());
    }
    crate::win32::set_relative_mouse(enabled);
    Ok(())
}

pub async fn forward_hook_key(state: &GuiState, hid_usage: u32, pressed: bool) {
    let _ =
        send_input_frame_focused(state, InputFrame::Key(KeyEvent { hid_usage, pressed })).await;
}

pub async fn forward_relative_mouse(state: &GuiState, dx: i32, dy: i32) {
    let _ = send_input_frame_focused(
        state,
        InputFrame::MouseRel(natmux_proto::wire::MouseRelEvent { dx, dy }),
    )
    .await;
}

pub async fn forward_hook_release_all(state: &GuiState) {
    let _ = send_input_frame_focused(state, InputFrame::ReleaseAll).await;
}

async fn send_clipboard_text_inner(
    state: &GuiState,
    win_label: &str,
    text: String,
) -> Result<(), String> {
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        tracing::warn!(
            bytes = text.len(),
            "skipping clipboard sync: text exceeds 1 MiB limit"
        );
        return Ok(());
    }
    let hash = *blake3::hash(text.as_bytes()).as_bytes();
    {
        let mut last = state
            .last_remote_clip_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.as_ref() == Some(&hash) {
            return Ok(());
        }
        *last = Some(hash);
    }

    let mut guard = state.active_clipboard.lock().await;
    if let Some(active) = guard.get_mut(win_label) {
        let seq = active.next_seq;
        active.next_seq = seq.saturating_add(1);
        let bytes = ClipboardFrame::Text(ClipboardText {
            seq,
            content_hash: hash.to_vec(),
            utf8_text: text,
        })
        .encode_to_bytes()
        .map_err(err_str)?;
        active.send.send_encoded(&bytes).await.map_err(err_str)?;
    }
    Ok(())
}

async fn send_clipboard_image_inner(
    state: &GuiState,
    win_label: &str,
    width: u32,
    height: u32,
    png_bytes: Vec<u8>,
) -> Result<(), String> {
    if png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
        tracing::warn!(
            bytes = png_bytes.len(),
            "skipping clipboard sync: image exceeds 8 MiB limit"
        );
        return Ok(());
    }
    let hash = *blake3::hash(&png_bytes).as_bytes();
    {
        let mut last = state
            .last_remote_clip_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.as_ref() == Some(&hash) {
            return Ok(());
        }
        *last = Some(hash);
    }

    let mut guard = state.active_clipboard.lock().await;
    if let Some(active) = guard.get_mut(win_label) {
        let seq = active.next_seq;
        active.next_seq = seq.saturating_add(1);
        let bytes = ClipboardFrame::Image(ClipboardImage {
            seq,
            content_hash: hash.to_vec(),
            width,
            height,
            png_bytes,
        })
        .encode_to_bytes()
        .map_err(err_str)?;
        active.send.send_encoded(&bytes).await.map_err(err_str)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn send_input_text(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
    text: String,
) -> Result<(), String> {
    if text.len() > MAX_TEXT_INPUT_BYTES {
        return Err(format!(
            "text exceeds maximum input length ({MAX_TEXT_INPUT_BYTES} bytes)"
        ));
    }
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::TextInput(TextInputEvent { text }),
    )
    .await
}

#[tauri::command]
pub async fn paste_clipboard_as_keystrokes(
    window: tauri::WebviewWindow,
    state: State<'_, GuiState>,
) -> Result<usize, String> {
    let text = read_clipboard_text().map_err(err_str)?;
    let Some(text) = text else {
        return Ok(0);
    };
    if text.is_empty() {
        return Ok(0);
    }
    if text.len() > MAX_TEXT_INPUT_BYTES {
        return Err(format!(
            "clipboard text exceeds maximum typing limit ({MAX_TEXT_INPUT_BYTES} bytes)"
        ));
    }
    let char_count = text.chars().count();
    send_input_frame_for_window(
        &state,
        window.label(),
        InputFrame::TextInput(TextInputEvent { text }),
    )
    .await?;
    Ok(char_count)
}

#[derive(Debug, Serialize)]
pub struct DroppedUploadResult {
    pub uploaded: usize,
    pub bytes: u64,
    pub destination: String,
}

#[tauri::command]
pub async fn upload_dropped_paths(
    state: State<'_, GuiState>,
    target_host: String,
    local_paths: Vec<String>,
) -> Result<DroppedUploadResult, String> {
    if local_paths.is_empty() {
        return Ok(DroppedUploadResult {
            uploaded: 0,
            bytes: 0,
            destination: ".".to_owned(),
        });
    }
    let client = state.ensure_daemon().await?;
    let dest_dir = if remote_ls(client, &target_host, "~/Desktop", None, None)
        .await
        .is_ok()
    {
        "~/Desktop"
    } else {
        "~"
    };

    let mut uploaded = 0usize;
    let mut total_bytes = 0u64;
    for raw_path in local_paths {
        let local = PathBuf::from(&raw_path);
        let Some(file_name) = local.file_name().and_then(|n| n.to_str()) else {
            return Err(format!("invalid dropped path: {raw_path}"));
        };
        let remote_path = format!("{dest_dir}/{file_name}");
        let report = cp_upload(
            client,
            &local,
            &target_host,
            &remote_path,
            CopyOptions {
                recursive: true,
                ..CopyOptions::default()
            },
        )
        .await
        .map_err(err_str)?;
        uploaded += 1;
        total_bytes = total_bytes.saturating_add(report.bytes_transferred);
    }

    Ok(DroppedUploadResult {
        uploaded,
        bytes: total_bytes,
        destination: dest_dir.to_owned(),
    })
}

#[tauri::command]
pub async fn stop_clipboard_sync(
    window: tauri::Window,
    state: State<'_, GuiState>,
) -> Result<(), String> {
    let win_label = window.label().to_owned();
    let prev = state.active_clipboard.lock().await.remove(&win_label);
    if let Some(mut p) = prev {
        if let Ok(bytes) = ClipboardFrame::Close.encode_to_bytes() {
            let _ = p.send.send_encoded(&bytes).await;
        }
        let _ = p.send.finish().await;
    }
    Ok(())
}

#[tauri::command]
pub async fn start_clipboard_sync(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, GuiState>,
    target_host: String,
) -> Result<(), String> {
    let win_label = window.label().to_owned();
    let gen_id = state
        .clipboard_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let prev = state.active_clipboard.lock().await.remove(&win_label);
    if let Some(mut p) = prev {
        if let Ok(bytes) = ClipboardFrame::Close.encode_to_bytes() {
            let _ = p.send.send_encoded(&bytes).await;
        }
        let _ = p.send.finish().await;
    }

    let client = state.ensure_daemon().await?;
    let (_, stream) = client
        .open_clipboard_stream(&target_host)
        .await
        .map_err(err_str)?;
    let (send, mut recv) = stream.into_split();
    state.active_clipboard.lock().await.insert(
        win_label.clone(),
        ActiveClipboardSync {
            send,
            next_seq: 1,
            gen_id,
        },
    );

    // Seed hash with current local clipboard so opening a session does not push stale local data unless changed.
    if let Ok(Some(initial)) = read_clipboard_content() {
        let hash = match &initial {
            ClipboardContent::Text(text) => *blake3::hash(text.as_bytes()).as_bytes(),
            ClipboardContent::Image { png_bytes, .. } => *blake3::hash(png_bytes).as_bytes(),
        };
        *state
            .last_remote_clip_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hash);
    }

    let app_ev = app.clone();
    let ev_label = win_label.clone();
    tokio::spawn(async move {
        while let Ok(Some(raw)) = recv.recv_raw().await {
            let Ok(frame) = ClipboardFrame::from_raw(raw) else {
                break;
            };
            match frame {
                ClipboardFrame::Text(item) => {
                    let gui_state = app_ev.state::<GuiState>();
                    let hash = *blake3::hash(item.utf8_text.as_bytes()).as_bytes();
                    *gui_state
                        .last_remote_clip_hash
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hash);
                    if let Err(err) = write_clipboard_text(&item.utf8_text) {
                        tracing::warn!(error = %err, "failed to write remote clipboard text");
                        let _ = app_ev.emit_to(&ev_label, "clipboard-error", err.to_string());
                    } else {
                        let _ = app_ev.emit_to(&ev_label, "clipboard-text", item.utf8_text);
                    }
                }
                ClipboardFrame::Image(img) => {
                    if img.png_bytes.len() > MAX_CLIPBOARD_IMAGE_BYTES {
                        continue;
                    }
                    let gui_state = app_ev.state::<GuiState>();
                    let hash = *blake3::hash(&img.png_bytes).as_bytes();
                    *gui_state
                        .last_remote_clip_hash
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hash);
                    let byte_len = img.png_bytes.len();
                    match write_clipboard_image_png(&img.png_bytes) {
                        Ok(maybe_canonical_hash) => {
                            if let Some(canonical_hash) = maybe_canonical_hash {
                                *gui_state
                                    .last_remote_clip_hash
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(canonical_hash);
                            }
                            let _ = app_ev.emit_to(
                                &ev_label,
                                "clipboard-image",
                                serde_json::json!({
                                    "width": img.width,
                                    "height": img.height,
                                    "bytes": byte_len,
                                }),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to write remote clipboard image");
                            let _ = app_ev.emit_to(&ev_label, "clipboard-error", err.to_string());
                        }
                    }
                }
                ClipboardFrame::Close => break,
            }
        }
    });

    let app_poll = app.clone();
    let poll_label = win_label;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        let mut last_seq = clipboard_sequence_number();
        loop {
            interval.tick().await;
            let gui_state = app_poll.state::<GuiState>();
            let is_current = gui_state
                .active_clipboard
                .lock()
                .await
                .get(&poll_label)
                .is_some_and(|c| c.gen_id == gen_id);
            if !is_current {
                break;
            }
            let cur_seq = clipboard_sequence_number();
            if cur_seq == last_seq {
                continue;
            }
            last_seq = cur_seq;
            match read_clipboard_content() {
                Ok(Some(ClipboardContent::Text(text))) => {
                    if let Err(err) = send_clipboard_text_inner(&gui_state, &poll_label, text).await
                    {
                        tracing::warn!(error = %err, "failed to send local clipboard text");
                        let _ = app_poll.emit_to(&poll_label, "clipboard-error", err);
                    }
                }
                Ok(Some(ClipboardContent::Image {
                    width,
                    height,
                    png_bytes,
                })) => {
                    if let Err(err) =
                        send_clipboard_image_inner(&gui_state, &poll_label, width, height, png_bytes)
                            .await
                    {
                        tracing::warn!(error = %err, "failed to send local clipboard image");
                        let _ = app_poll.emit_to(&poll_label, "clipboard-error", err);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::debug!(error = %err, "local clipboard read skipped");
                }
            }
        }
    });
    Ok(())
}

#[tauri::command]
pub async fn send_clipboard_text(
    window: tauri::Window,
    state: State<'_, GuiState>,
    text: String,
) -> Result<(), String> {
    send_clipboard_text_inner(&state, window.label(), text).await
}

#[derive(Debug, Serialize)]
pub struct StartedAudioDto {
    pub session_id: String,
    pub ws_url: Option<String>,
    pub token: Option<String>,
    pub sample_rate: u32,
    pub channels: u32,
    pub frame_ms: u32,
    pub transport: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioPacketPayload {
    pub pts_us: u64,
    pub seq: u32,
    pub pcm_base64: String,
}

#[tauri::command]
pub async fn start_audio_session(
    app: AppHandle,
    window: tauri::Window,
    state: State<'_, GuiState>,
    target_host: String,
    transport: Option<String>,
) -> Result<StartedAudioDto, String> {
    let win_label = window.label().to_owned();
    stop_audio_session_inner(&state, &win_label).await;
    let client = state.ensure_daemon().await?;
    let req_transport = match transport.as_deref() {
        Some("datagram") => AudioTransport::Datagram,
        Some("stream") => AudioTransport::Stream,
        _ => AudioTransport::Auto,
    };
    let start = AudioStart {
        session_id: String::new(),
        sample_rate: 48_000,
        channels: 2,
        frame_ms: 10,
        codec: AudioCodec::PcmI16 as i32,
        transport: req_transport as i32,
    };

    let (accepted, stream) = client
        .open_stream(&target_host, StreamType::Audio, start.encode_to_vec())
        .await
        .map_err(err_str)?;

    let mut parts = accepted.detail.split(':');
    let session_id = parts.next().unwrap_or("aud-1").to_owned();
    let sample_rate = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(48_000);
    let channels = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(2);
    let frame_ms = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(10);
    let transport_str = parts.next().unwrap_or("stream").to_owned();
    let active_transport = if transport_str == "datagram" {
        AudioTransport::Datagram
    } else {
        AudioTransport::Stream
    };
    let (ws_url, token) = if active_transport == AudioTransport::Datagram {
        let bridge = client
            .subscribe_audio(&target_host, &session_id)
            .await
            .map_err(err_str)?;
        (Some(bridge.ws_url), Some(bridge.token))
    } else {
        (None, None)
    };

    let (mut send, mut recv) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<AudioFrame>(16);
    state.active_audio.lock().await.insert(win_label.clone(), tx);

    let app_ev = app.clone();
    let ev_label = win_label;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_out = rx.recv() => {
                    let Some(frame) = maybe_out else {
                        break;
                    };
                    let is_stop = matches!(frame, AudioFrame::Stop(_) | AudioFrame::Close);
                    if let Ok(encoded) = frame.encode_to_bytes() {
                        let _ = send.send_encoded(&encoded).await;
                    }
                    if is_stop {
                        let _ = send.finish().await;
                        break;
                    }
                }
                recv_res = recv.recv_raw() => {
                    match recv_res {
                        Ok(Some(raw)) => {
                            let Ok(frame) = AudioFrame::from_raw(raw) else {
                                break;
                            };
                            match frame {
                                AudioFrame::Packet(pkt) => {
                                    let _ = app_ev.emit_to(
                                        &ev_label,
                                        "audio-packet",
                                        AudioPacketPayload {
                                            pts_us: pkt.pts_us,
                                            seq: pkt.seq,
                                            pcm_base64: STANDARD.encode(&pkt.payload),
                                        },
                                    );
                                }
                                AudioFrame::Stop(_) | AudioFrame::Close => break,
                                _ => {}
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(StartedAudioDto {
        session_id,
        ws_url,
        token,
        sample_rate,
        channels,
        frame_ms,
        transport: transport_str,
    })
}

async fn stop_audio_session_inner(state: &GuiState, win_label: &str) {
    if let Some(tx) = state.active_audio.lock().await.remove(win_label) {
        let _ = tx
            .send(AudioFrame::Stop(AudioStop {
                reason: "client stopped audio".to_owned(),
            }))
            .await;
    }
}

#[tauri::command]
pub async fn stop_audio_session(
    window: tauri::Window,
    state: State<'_, GuiState>,
) -> Result<(), String> {
    stop_audio_session_inner(&state, window.label()).await;
    Ok(())
}

#[tauri::command]
pub async fn set_audio_muted(
    window: tauri::Window,
    state: State<'_, GuiState>,
    muted: bool,
) -> Result<(), String> {
    let tx = state.active_audio.lock().await.get(window.label()).cloned();
    if let Some(tx) = tx {
        tx.send(AudioFrame::Mute(AudioMute { muted }))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn open_remote_pty(
    app: AppHandle,
    state: State<'_, GuiState>,
    target_host: String,
    shell: String,
    cols: u32,
    rows: u32,
    attach_session_id: Option<String>,
    visible_on_host: Option<bool>,
) -> Result<OpenedPtyDto, String> {
    let client = state.ensure_daemon().await?;
    let open = PtyOpen {
        shell,
        cols,
        rows,
        cwd: None,
        env: BTreeMap::new(),
        attach_session_id: attach_session_id.filter(|s| !s.trim().is_empty()),
        read_only: false,
        visible_on_host: visible_on_host.unwrap_or(false),
    };
    let (accepted, mut stream) = client
        .open_stream(&target_host, StreamType::Pty, open.encode_to_vec())
        .await
        .map_err(err_str)?;

    let first_raw = stream
        .recv_raw()
        .await
        .map_err(err_str)?
        .ok_or_else(|| "PTY stream closed before accept".to_owned())?;
    let mut snapshot_base64 = None;
    let mut initial_has_dsr = false;
    let session_id = match PtyFrame::from_raw(first_raw).map_err(err_str)? {
        PtyFrame::Accepted(acc) => acc.detail,
        PtyFrame::Snapshot(snap) => {
            snapshot_base64 = Some(STANDARD.encode(&snap.screen_ansi));
            if accepted.detail.is_empty() {
                "pty".to_owned()
            } else {
                accepted.detail
            }
        }
        PtyFrame::Data(bytes) => {
            initial_has_dsr = bytes.windows(4).any(|w| w == b"\x1b[6n");
            snapshot_base64 = Some(STANDARD.encode(&bytes));
            if accepted.detail.is_empty() {
                "pty".to_owned()
            } else {
                accepted.detail
            }
        }
        PtyFrame::Rejected(rej) => return Err(rej.message),
        other => return Err(format!("unexpected PTY frame: {other:?}")),
    };

    let tab_id = state.next_tab_id();
    let (mut send, mut recv) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<PtyFrame>(64);
    state.remote_ptys.lock().await.insert(tab_id.clone(), tx);

    let tab_ev = tab_id.clone();
    let app_ev = app.clone();
    tokio::spawn(async move {
        let mut dsr_replied = initial_has_dsr;
        if initial_has_dsr
            && let Ok(reply) = PtyFrame::Data(Bytes::from_static(b"\x1b[1;1R")).encode_to_bytes()
        {
            let _ = send.send_encoded(&reply).await;
        }
        loop {
            tokio::select! {
                biased;
                maybe_out = rx.recv() => {
                    let Some(frame) = maybe_out else {
                        break;
                    };
                    let is_end = matches!(frame, PtyFrame::Detach | PtyFrame::Close);
                    if let Ok(encoded) = frame.encode_to_bytes()
                        && send.send_encoded(&encoded).await.is_err()
                    {
                        break;
                    }
                    if is_end {
                        let _ = send.finish().await;
                        break;
                    }
                }
                recv_res = recv.recv_raw() => {
                    match recv_res {
                        Ok(Some(raw)) => {
                            let Ok(frame) = PtyFrame::from_raw(raw) else {
                                break;
                            };
                            match frame {
                                PtyFrame::Data(bytes) => {
                                    if !dsr_replied && bytes.windows(4).any(|w| w == b"\x1b[6n") {
                                        if let Ok(reply) = PtyFrame::Data(Bytes::from_static(b"\x1b[1;1R")).encode_to_bytes() {
                                            let _ = send.send_encoded(&reply).await;
                                        }
                                        dsr_replied = true;
                                    }
                                    let _ = app_ev.emit(
                                        "pty-output",
                                        PtyOutputPayload {
                                            tab_id: tab_ev.clone(),
                                            data_base64: STANDARD.encode(&bytes),
                                            exited_code: None,
                                        },
                                    );
                                }
                                PtyFrame::Snapshot(snap) => {
                                    let _ = app_ev.emit(
                                        "pty-output",
                                        PtyOutputPayload {
                                            tab_id: tab_ev.clone(),
                                            data_base64: STANDARD.encode(&snap.screen_ansi),
                                            exited_code: None,
                                        },
                                    );
                                }
                                PtyFrame::Exit(exit) => {
                                    let _ = app_ev.emit(
                                        "pty-output",
                                        PtyOutputPayload {
                                            tab_id: tab_ev.clone(),
                                            data_base64: String::new(),
                                            exited_code: Some(exit.code),
                                        },
                                    );
                                    break;
                                }
                                PtyFrame::Close => break,
                                _ => {}
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(OpenedPtyDto {
        tab_id,
        session_id,
        snapshot_base64,
    })
}

#[tauri::command]
pub async fn pty_write(
    state: State<'_, GuiState>,
    tab_id: String,
    data_base64: String,
) -> Result<(), String> {
    let bytes = STANDARD.decode(data_base64).map_err(err_str)?;
    let tx = state.remote_ptys.lock().await.get(&tab_id).cloned();
    if let Some(tx) = tx {
        tx.send(PtyFrame::Data(Bytes::from(bytes)))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn pty_resize(
    state: State<'_, GuiState>,
    tab_id: String,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    let tx = state.remote_ptys.lock().await.get(&tab_id).cloned();
    if let Some(tx) = tx {
        tx.send(PtyFrame::Resize(PtyResize { cols, rows }))
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn pty_detach(state: State<'_, GuiState>, tab_id: String) -> Result<(), String> {
    if let Some(tx) = state.remote_ptys.lock().await.remove(&tab_id) {
        let _ = tx.send(PtyFrame::Detach).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn pty_close(state: State<'_, GuiState>, tab_id: String) -> Result<(), String> {
    if let Some(tx) = state.remote_ptys.lock().await.remove(&tab_id) {
        let _ = tx.send(PtyFrame::Close).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn open_external_terminal(
    state: State<'_, GuiState>,
    target_host: String,
    session_id: String,
) -> Result<(), String> {
    let _ = state.ensure_daemon().await?;
    let mut cmd = std::process::Command::new(&state.daemon_bin);
    cmd.arg("--config-dir")
        .arg(state.paths.dir())
        .arg("shell")
        .arg(&target_host)
        .arg("--attach")
        .arg(&session_id);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        cmd.creation_flags(CREATE_NEW_CONSOLE);
    }
    cmd.spawn().map_err(err_str)?;
    Ok(())
}

#[tauri::command]
pub async fn list_remote_sessions(
    state: State<'_, GuiState>,
    target_host: String,
) -> Result<Vec<RemoteSessionDto>, String> {
    let client = state.ensure_daemon().await?;
    let list = client
        .remote_sessions_list(&target_host)
        .await
        .map_err(err_str)?;
    Ok(list
        .sessions
        .into_iter()
        .map(|s| RemoteSessionDto {
            session_id: s.session_id,
            profile: s.profile,
            cols: s.cols,
            rows: s.rows,
            attached_clients: s.attached_clients,
            detached_since_unix_ms: s.detached_since_unix_ms,
        })
        .collect())
}

#[tauri::command]
pub async fn list_local_dir(path: Option<String>) -> Result<LocalDirDto, String> {
    let trimmed = path.as_deref().map(str::trim).filter(|p| !p.is_empty());
    #[cfg(windows)]
    if matches!(trimmed, Some("/") | Some("\\")) {
        let mut entries = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            if std::path::Path::new(&format!("{drive}\\")).exists() {
                entries.push(FsEntryDto {
                    name: drive,
                    is_dir: true,
                    is_symlink: false,
                    size: 0,
                });
            }
        }
        return Ok(LocalDirDto {
            path: "/".to_owned(),
            entries,
        });
    }

    let target = match trimmed {
        Some(p) => PathBuf::from(p),
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let canon = std::fs::canonicalize(&target).unwrap_or(target);
    let mut entries = Vec::new();
    let rd = std::fs::read_dir(&canon).map_err(err_str)?;
    for item in rd.flatten() {
        let meta = std::fs::symlink_metadata(item.path());
        let (is_dir, is_symlink, size) = match meta {
            Ok(m) => {
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const DIRECTORY: u32 = 0x10;
                    const REPARSE_POINT: u32 = 0x400;
                    let attrs = m.file_attributes();
                    let dir = m.is_dir() || (attrs & DIRECTORY) != 0;
                    let link = m.file_type().is_symlink() || (attrs & REPARSE_POINT) != 0;
                    (dir, link, if dir { 0 } else { m.len() })
                }
                #[cfg(not(windows))]
                {
                    let dir = m.is_dir();
                    (dir, m.file_type().is_symlink(), if dir { 0 } else { m.len() })
                }
            }
            Err(_) => (false, false, 0),
        };
        entries.push(FsEntryDto {
            name: item.file_name().to_string_lossy().into_owned(),
            is_dir,
            is_symlink,
            size,
        });
    }
    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    let display_path = canon.display().to_string();
    let clean_path = display_path
        .strip_prefix(r"\\?\")
        .map(str::to_owned)
        .unwrap_or(display_path);
    Ok(LocalDirDto {
        path: clean_path,
        entries,
    })
}

#[tauri::command]
pub async fn list_remote_dir(
    state: State<'_, GuiState>,
    target_host: String,
    path: String,
) -> Result<Vec<FsEntryDto>, String> {
    let client = state.ensure_daemon().await?;
    let resp = remote_ls(client, &target_host, &path, None, Some(500))
        .await
        .map_err(err_str)?;
    Ok(resp
        .entries
        .into_iter()
        .map(|e| FsEntryDto {
            name: e.name,
            is_dir: e.is_dir,
            is_symlink: e.is_symlink,
            size: e.size,
        })
        .collect())
}

#[tauri::command]
pub async fn upload_file(
    state: State<'_, GuiState>,
    target_host: String,
    local_path: String,
    remote_path: String,
) -> Result<u64, String> {
    let client = state.ensure_daemon().await?;
    let report = cp_upload(
        client,
        &PathBuf::from(local_path),
        &target_host,
        &remote_path,
        CopyOptions::default(),
    )
    .await
    .map_err(err_str)?;
    Ok(report.bytes_transferred)
}

#[tauri::command]
pub async fn download_file(
    state: State<'_, GuiState>,
    target_host: String,
    remote_path: String,
    local_path: String,
) -> Result<u64, String> {
    let client = state.ensure_daemon().await?;
    let report = cp_download(
        client,
        &target_host,
        &remote_path,
        &PathBuf::from(local_path),
        CopyOptions::default(),
    )
    .await
    .map_err(err_str)?;
    Ok(report.bytes_transferred)
}

#[tauri::command]
pub async fn remote_mkdir_cmd(
    state: State<'_, GuiState>,
    target_host: String,
    path: String,
) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    remote_mkdir(client, &target_host, &path)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn remote_remove_cmd(
    state: State<'_, GuiState>,
    target_host: String,
    path: String,
    recursive: bool,
) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    remote_remove(client, &target_host, &path, recursive)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn remote_rename_cmd(
    state: State<'_, GuiState>,
    target_host: String,
    from_path: String,
    to_path: String,
) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    remote_rename(client, &target_host, &from_path, &to_path)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn host_overview(
    state: State<'_, GuiState>,
    after_pty_seq: u64,
) -> Result<HostOverviewDto, String> {
    let autostart_enabled = natmux_host::AutostartTarget::default_for_os()
        .and_then(|t| natmux_host::is_autostart_enabled(&t))
        .unwrap_or(false);
    let local_endpoint_id = natmux_net::init_host_state(&state.paths)
        .ok()
        .map(|s| s.secret_key.public().to_string());

    if !host_is_running(&state.paths).await {
        return Ok(HostOverviewDto {
            running: false,
            endpoint_id: local_endpoint_id,
            autostart_enabled,
            peers: Vec::new(),
            sessions: Vec::new(),
            pending_confirmations: Vec::new(),
            pty_events: Vec::new(),
        });
    }
    let peers_resp = host_peers_list(&state.paths).await.unwrap_or_default();
    let sessions = host_list_sessions(&state.paths)
        .await
        .map(|s| {
            s.sessions
                .into_iter()
                .map(|x| RemoteSessionDto {
                    session_id: x.session_id,
                    profile: x.profile,
                    cols: x.cols,
                    rows: x.rows,
                    attached_clients: x.attached_clients,
                    detached_since_unix_ms: x.detached_since_unix_ms,
                })
                .collect()
        })
        .unwrap_or_default();
    let pending_confirmations = host_pending_confirmations(&state.paths)
        .await
        .map(|items| {
            items
                .into_iter()
                .map(|p| PendingConfirmationDto {
                    id: p.id,
                    kind: if p.kind == 1 {
                        "connect".to_owned()
                    } else {
                        "exec".to_owned()
                    },
                    peer_name: p.peer_name,
                    peer_id: p.peer_id,
                    detail: p.detail,
                    created_at_unix_secs: p.created_at_unix_secs,
                })
                .collect()
        })
        .unwrap_or_default();
    let pty_events = host_pty_events(&state.paths, after_pty_seq)
        .await
        .map(|resp| {
            resp.events
                .into_iter()
                .map(|e| HostPtyEventDto {
                    seq: e.seq,
                    kind: if e.kind == 1 {
                        "opened".to_owned()
                    } else {
                        "closed".to_owned()
                    },
                    session_id: e.session_id,
                    profile: e.profile,
                    mirror_mode: e.mirror_mode,
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(HostOverviewDto {
        running: true,
        endpoint_id: local_endpoint_id,
        autostart_enabled,
        peers: peers_resp
            .into_iter()
            .map(|p| HostPeerDto {
                name: p.name,
                endpoint_id: p.endpoint_id,
                role: p.role,
                connected: p.connected,
            })
            .collect(),
        sessions,
        pending_confirmations,
        pty_events,
    })
}

#[tauri::command]
pub async fn host_start_cmd(state: State<'_, GuiState>) -> Result<(), String> {
    if host_is_running(&state.paths).await {
        return Ok(());
    }
    let spec = natmux_host::BackgroundSpawnSpec {
        program: state.daemon_bin.clone(),
        args: vec![
            "--config-dir".to_owned(),
            state.paths.dir().to_string_lossy().into_owned(),
            "host".to_owned(),
            "start".to_owned(),
        ],
        env: Vec::new(),
        current_dir: None,
    };
    natmux_host::spawn_background(&spec).map_err(err_str)?;
    for _ in 0..20 {
        if host_is_running(&state.paths).await {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn host_stop_cmd(state: State<'_, GuiState>) -> Result<(), String> {
    match natmux_host::host_stop(&state.paths).await {
        Ok(_) => {}
        Err(e) => {
            let msg = err_str(e);
            if !msg.contains("host is not running") {
                return Err(msg);
            }
        }
    }
    for _ in 0..20 {
        if !host_is_running(&state.paths).await {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn host_set_autostart_cmd(
    state: State<'_, GuiState>,
    enabled: bool,
) -> Result<(), String> {
    let target = natmux_host::AutostartTarget::default_for_os().map_err(err_str)?;
    let spec = natmux_host::AutostartSpec {
        entry_name: "natmux-host".to_owned(),
        executable: state.daemon_bin.clone(),
        args: vec![
            "--config-dir".to_owned(),
            state.paths.dir().to_string_lossy().into_owned(),
            "host".to_owned(),
            "start".to_owned(),
        ],
    };
    if enabled {
        natmux_host::enable_autostart(&spec, &target).map_err(err_str)?;
    } else {
        natmux_host::disable_autostart(&target).map_err(err_str)?;
    }
    Ok(())
}

fn fit_session_window_size(mon_log_w: f64, mon_log_h: f64, aspect_w: f64, aspect_h: f64) -> (f64, f64) {
    const TOP_CHROME_PX: f64 = 136.0;
    const SIDE_PAD_PX: f64 = 16.0;
    let max_h = (mon_log_h * 0.82).clamp(460.0, 720.0);
    let max_w = (mon_log_w * 0.94).max(720.0);
    let aspect = (aspect_w / aspect_h.max(1.0)).clamp(0.5, 4.0);
    let stage_h = (max_h - TOP_CHROME_PX).max(320.0);
    let ideal_w = stage_h * aspect + SIDE_PAD_PX;
    if ideal_w > max_w {
        let clamped_h = ((max_w - SIDE_PAD_PX) / aspect + TOP_CHROME_PX).clamp(460.0, max_h);
        (max_w, clamped_h)
    } else {
        (ideal_w.max(720.0), max_h)
    }
}

#[tauri::command]
pub async fn open_session_window(
    app: AppHandle,
    state: State<'_, GuiState>,
    host: String,
    new_window: Option<bool>,
    source_id: Option<String>,
) -> Result<(), String> {
    let is_new = new_window.unwrap_or(false);
    if !is_new && let Some(win) = app.get_webview_window("session") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        let _ = app.emit_to("session", "session-open-host", host);
        return Ok(());
    }
    let encode_q = |raw: &str| -> String {
        raw.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let mut url = format!("index.html?window=session&host={}", encode_q(&host));
    if let Some(src) = source_id.as_deref().filter(|s| !s.is_empty()) {
        url.push_str("&source=");
        url.push_str(&encode_q(src));
    }
    let label = if is_new {
        state.next_session_window_label()
    } else {
        "session".to_owned()
    };
    let title = if let Some(src) = source_id.as_deref().filter(|s| !s.is_empty()) {
        format!("natmux — {host} ({src})")
    } else {
        format!("natmux — {host}")
    };
    let (mut win_w, mut win_h) = (984.0_f64, 680.0_f64);
    if let Ok(Some(mon)) = app.primary_monitor() {
        let scale = mon.scale_factor().max(1.0);
        let log_w = mon.size().width as f64 / scale;
        let log_h = mon.size().height as f64 / scale;
        (win_w, win_h) = fit_session_window_size(log_w, log_h, 16.0, 9.0);
    }
    let mut builder =
        tauri::WebviewWindowBuilder::new(&app, &label, tauri::WebviewUrl::App(url.into()))
            .title(&title)
            .inner_size(win_w, win_h)
            .min_inner_size(720.0, 460.0)
            .center();
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon).map_err(err_str)?;
    }
    let win = builder.build().map_err(err_str)?;
    crate::configure_webview_window(&win);
    Ok(())
}

#[tauri::command]
pub async fn fit_session_window_aspect(
    app: AppHandle,
    window: tauri::WebviewWindow,
    width: u32,
    height: u32,
) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Ok(());
    }
    if window.is_maximized().unwrap_or(false) || window.is_fullscreen().unwrap_or(false) {
        return Ok(());
    }
    let mon = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| app.primary_monitor().ok().flatten());
    if let Some(mon) = mon {
        let scale = mon.scale_factor().max(1.0);
        let log_w = mon.size().width as f64 / scale;
        let log_h = mon.size().height as f64 / scale;
        let (win_w, win_h) = fit_session_window_size(log_w, log_h, width as f64, height as f64);
        let _ = window.set_size(tauri::LogicalSize::new(win_w, win_h));
    }
    Ok(())
}

#[tauri::command]
pub async fn focus_main_window(app: AppHandle) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
        return Ok(());
    }
    let mut builder =
        tauri::WebviewWindowBuilder::new(&app, "main", tauri::WebviewUrl::App("index.html".into()))
            .title("natmux")
            .inner_size(780.0, 540.0)
            .min_inner_size(660.0, 460.0)
            .center();
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon).map_err(err_str)?;
    }
    let win = builder.build().map_err(err_str)?;
    crate::configure_webview_window(&win);
    let _ = win.show();
    let _ = win.set_focus();
    Ok(())
}

#[tauri::command]
pub fn set_window_theme(app: AppHandle, theme: String) -> Result<(), String> {
    let target = if theme == "light" {
        Some(tauri::Theme::Light)
    } else {
        Some(tauri::Theme::Dark)
    };
    for win in app.webview_windows().values() {
        let _ = win.set_theme(target);
    }
    Ok(())
}

#[tauri::command]
pub async fn host_pair_ticket(
    state: State<'_, GuiState>,
    role: String,
    ttl_secs: Option<u64>,
    ephemeral: Option<bool>,
    session_ttl_secs: Option<u64>,
) -> Result<HostTicketDto, String> {
    let parsed: Role = role.parse().map_err(err_str)?;
    let resp = natmux_host::host_pair_with_options(
        &state.paths,
        parsed,
        ttl_secs,
        ephemeral.unwrap_or(false),
        session_ttl_secs,
    )
    .await
    .map_err(err_str)?;
    Ok(HostTicketDto {
        ticket: resp.ticket,
        expires_at_unix_secs: resp.expires_at_unix_secs,
        role: resp.role,
    })
}

#[tauri::command]
pub async fn host_respond_confirmation_cmd(
    state: State<'_, GuiState>,
    id: String,
    allow: bool,
) -> Result<(), String> {
    host_respond_confirmation(&state.paths, &id, allow)
        .await
        .map(|_| ())
        .map_err(err_str)
}

#[tauri::command]
pub async fn host_revoke_peer_cmd(
    state: State<'_, GuiState>,
    name: String,
) -> Result<String, String> {
    host_revoke_peer(&state.paths, &name).await.map_err(err_str)
}

#[tauri::command]
pub async fn host_set_password_cmd(
    state: State<'_, GuiState>,
    password: String,
    role: String,
) -> Result<String, String> {
    let parsed: Role = role.parse().map_err(err_str)?;
    host_set_password(&state.paths, &password, parsed)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn host_attach_local_pty(
    app: AppHandle,
    state: State<'_, GuiState>,
    session_id: String,
    cols: u32,
    rows: u32,
    read_only: bool,
) -> Result<Option<String>, String> {
    if state.local_ptys.lock().await.contains_key(&session_id) {
        return Ok(None);
    }

    let mut attached = host_attach_pty(&state.paths, &session_id, cols, rows, read_only)
        .await
        .map_err(err_str)?;
    let snap = attached
        .snapshot
        .take()
        .map(|s| STANDARD.encode(&s.screen_ansi));

    let (tx, mut rx) = mpsc::channel::<PtyFrame>(64);
    state.local_ptys.lock().await.insert(session_id.clone(), tx);

    let sid_ev = session_id.clone();
    let app_ev = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_out = rx.recv() => {
                    let Some(frame) = maybe_out else {
                        break;
                    };
                    let is_detach = matches!(frame, PtyFrame::Detach);
                    if attached.send_frame(&frame).await.is_err() || is_detach {
                        break;
                    }
                }
                recv_res = attached.recv_frame() => {
                    match recv_res {
                        Ok(Some(PtyFrame::Data(bytes))) => {
                            let _ = app_ev.emit(
                                "host-pty-output",
                                PtyOutputPayload {
                                    tab_id: sid_ev.clone(),
                                    data_base64: STANDARD.encode(&bytes),
                                    exited_code: None,
                                },
                            );
                        }
                        Ok(Some(PtyFrame::Exit(exit))) => {
                            let _ = app_ev.emit(
                                "host-pty-output",
                                PtyOutputPayload {
                                    tab_id: sid_ev.clone(),
                                    data_base64: String::new(),
                                    exited_code: Some(exit.code),
                                },
                            );
                            break;
                        }
                        Ok(Some(PtyFrame::Close)) | Ok(None) | Err(_) => break,
                        _ => {}
                    }
                }
            }
        }
    });

    Ok(snap)
}

#[tauri::command]
pub async fn local_pty_write(
    state: State<'_, GuiState>,
    session_id: String,
    data_base64: String,
) -> Result<(), String> {
    let bytes = STANDARD.decode(data_base64).map_err(err_str)?;
    if let Some(tx) = state.local_ptys.lock().await.get(&session_id).cloned() {
        let _ = tx.send(PtyFrame::Data(Bytes::from(bytes))).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn local_pty_resize(
    state: State<'_, GuiState>,
    session_id: String,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    if let Some(tx) = state.local_ptys.lock().await.get(&session_id).cloned() {
        let _ = tx.send(PtyFrame::Resize(PtyResize { cols, rows })).await;
    }
    Ok(())
}

#[tauri::command]
pub async fn local_pty_detach(
    state: State<'_, GuiState>,
    session_id: String,
) -> Result<(), String> {
    if let Some(tx) = state.local_ptys.lock().await.remove(&session_id) {
        let _ = tx.send(PtyFrame::Detach).await;
    }
    Ok(())
}

fn parse_screen_mode(mode: Option<&str>, default: ScreenMode) -> ScreenMode {
    match mode.map(str::trim) {
        Some("smooth") => ScreenMode::Smooth,
        Some("crisp") => ScreenMode::Crisp,
        Some("auto") => ScreenMode::Auto,
        _ => default,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpgradeHostResult {
    pub previous_version: String,
    pub new_version: String,
    pub rolled_back: bool,
    pub detail: String,
}

#[tauri::command]
pub async fn upgrade_host(
    state: State<'_, GuiState>,
    host: String,
    binary_path: Option<String>,
    force: Option<bool>,
) -> Result<UpgradeHostResult, String> {
    let client = state.ensure_daemon().await?;
    let resp = client
        .upgrade_host(&host, binary_path, true, 60, force.unwrap_or(false))
        .await
        .map_err(err_str)?;
    Ok(UpgradeHostResult {
        previous_version: resp.previous_version,
        new_version: resp.new_version,
        rolled_back: resp.rolled_back,
        detail: resp.detail,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct VirtualDisplayStatusDto {
    pub supported: bool,
    pub available: bool,
    pub driver_name: Option<String>,
}

#[tauri::command]
pub async fn probe_virtual_display() -> Result<VirtualDisplayStatusDto, String> {
    let cap = natmux_host::screen::virtual_display::probe_virtual_display();
    Ok(VirtualDisplayStatusDto {
        supported: cfg!(windows),
        available: cap.available,
        driver_name: cap.driver_name,
    })
}

#[tauri::command]
pub async fn install_virtual_display_driver(
    app: AppHandle,
) -> Result<VirtualDisplayStatusDto, String> {
    let app_ev = app.clone();
    let cap = tokio::task::spawn_blocking(move || {
        natmux_host::screen::virtual_display::install_virtual_display_driver_with_progress(
            |progress| {
                let _ = app_ev.emit("vdd-install-progress", progress);
            },
        )
    })
    .await
    .map_err(err_str)??;
    Ok(VirtualDisplayStatusDto {
        supported: cfg!(windows),
        available: cap.available,
        driver_name: cap.driver_name,
    })
}

#[tauri::command]
pub async fn uninstall_virtual_display_driver() -> Result<String, String> {
    tokio::task::spawn_blocking(
        natmux_host::screen::virtual_display::uninstall_virtual_display_driver,
    )
    .await
    .map_err(err_str)?
}

#[tauri::command]
pub async fn remove_remote_virtual_display(
    state: State<'_, GuiState>,
    target_host: String,
    monitor_name: String,
) -> Result<(), String> {
    let client = state.ensure_daemon().await?;
    client
        .remove_virtual_display(&target_host, &monitor_name)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn install_remote_virtual_display(
    state: State<'_, GuiState>,
    target_host: String,
) -> Result<String, String> {
    let client = state.ensure_daemon().await?;
    let open = ExecOpen {
        command: Some(
            "$exe = (Get-Process natmux -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path); \
             if (-not $exe) { $exe = 'natmux' }; \
             & $exe host install-vdd"
                .to_owned(),
        ),
        argv: Vec::new(),
        shell: ExecShell::PowerShell as i32,
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: Some(180_000),
        max_output_bytes: Some(64 * 1024),
        stdin: None,
        stream_stdin: false,
    };
    let (_accepted, mut stream) = client
        .open_stream(&target_host, StreamType::Exec, open.encode_to_vec())
        .await
        .map_err(err_str)?;

    let mut out = String::new();
    let mut err_out = String::new();
    let mut exit_code: Option<i32> = None;
    while let Some(raw) = stream.recv_raw().await.map_err(err_str)? {
        match ExecFrame::from_raw(raw).map_err(err_str)? {
            ExecFrame::Stdout(b) => out.push_str(&String::from_utf8_lossy(&b)),
            ExecFrame::Stderr(b) => err_out.push_str(&String::from_utf8_lossy(&b)),
            ExecFrame::Exit(ex) => {
                exit_code = Some(ex.code);
                break;
            }
            ExecFrame::Rejected(rej) => return Err(rej.message),
            _ => {}
        }
    }
    if exit_code.unwrap_or(-1) != 0 {
        let msg = if !err_out.trim().is_empty() {
            err_out.trim().to_owned()
        } else {
            out.trim().to_owned()
        };
        return Err(if msg.is_empty() {
            "Помилка встановлення драйвера на віддаленому ПК".to_owned()
        } else {
            msg
        });
    }
    Ok(out.trim().to_owned())
}

#[derive(Debug, Serialize)]
pub struct SupportInviteDto {
    pub operator_id: String,
    pub role: String,
    pub label: String,
    pub session_ttl_secs: Option<u64>,
    pub invite_token: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct SupportStatusDto {
    pub active: bool,
    pub label: String,
    pub operator_id: String,
    pub role: String,
    pub session_ttl_secs: Option<u64>,
}

#[tauri::command]
pub async fn inspect_support_code(
    code_or_invite: String,
    rendezvous_url: Option<String>,
) -> Result<SupportInviteDto, String> {
    let raw = code_or_invite.trim();
    if raw.is_empty() {
        return Err("Support code or invite token is empty".to_owned());
    }
    let invite_token = if natmux_net::is_short_code(raw) {
        let rv = rendezvous_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Short code requires a rendezvous server URL".to_owned())?;
        let bytes = natmux_net::rendezvous_get(rv, raw, true)
            .await
            .map_err(err_str)?;
        String::from_utf8(bytes)
            .map_err(|_| "Rendezvous returned invalid UTF-8 invite".to_owned())?
    } else {
        raw.to_owned()
    };
    let invite = natmux_net::SupportInvite::decode(&invite_token).map_err(err_str)?;
    Ok(SupportInviteDto {
        operator_id: invite.operator_endpoint_id.to_string(),
        role: invite.role.as_str().to_owned(),
        label: invite.label,
        session_ttl_secs: invite.session_ttl_secs,
        invite_token,
    })
}

#[tauri::command]
pub async fn join_support_session(
    app: AppHandle,
    state: State<'_, GuiState>,
    code_or_invite: String,
    rendezvous_url: Option<String>,
) -> Result<SupportStatusDto, String> {
    stop_support_session_inner(&state).await;
    let raw = code_or_invite.trim();
    let invite_token = if natmux_net::is_short_code(raw) {
        let rv = rendezvous_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Short code requires a rendezvous server URL".to_owned())?;
        let bytes = natmux_net::rendezvous_get(rv, raw, false)
            .await
            .map_err(err_str)?;
        String::from_utf8(bytes)
            .map_err(|_| "Rendezvous returned invalid UTF-8 invite".to_owned())?
    } else {
        raw.to_owned()
    };
    let invite = natmux_net::SupportInvite::decode(&invite_token).map_err(err_str)?;
    let status = SupportStatusDto {
        active: true,
        label: invite.label.clone(),
        operator_id: invite.operator_endpoint_id.to_string(),
        role: invite.role.as_str().to_owned(),
        session_ttl_secs: invite.session_ttl_secs,
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    *state.active_support.lock().await = Some(crate::state::ActiveSupportSession {
        shutdown_tx: shutdown_tx.clone(),
        label: status.label.clone(),
        operator_id: status.operator_id.clone(),
        role: status.role.clone(),
        session_ttl_secs: status.session_ttl_secs,
    });
    let paths = state.paths.clone();
    let app_handle = app.clone();
    tokio::spawn(async move {
        let res = natmux_host::run_reverse_support(&paths, &invite, false, shutdown_rx).await;
        let gui_state = app_handle.state::<GuiState>();
        let mut guard = gui_state.active_support.lock().await;
        if guard
            .as_ref()
            .is_some_and(|s| s.shutdown_tx.same_channel(&shutdown_tx))
        {
            *guard = None;
        }
        drop(guard);
        let reason = match res {
            Ok(()) => "closed".to_owned(),
            Err(e) => e.to_string(),
        };
        let _ = app_handle.emit("support-session-ended", reason);
    });
    Ok(status)
}

pub(crate) async fn stop_support_session_inner(state: &GuiState) {
    if let Some(session) = state.active_support.lock().await.take() {
        let _ = session.shutdown_tx.send(true);
    }
}

#[tauri::command]
pub async fn stop_support_session(state: State<'_, GuiState>) -> Result<(), String> {
    stop_support_session_inner(&state).await;
    Ok(())
}

#[tauri::command]
pub async fn support_session_status(
    state: State<'_, GuiState>,
) -> Result<Option<SupportStatusDto>, String> {
    let guard = state.active_support.lock().await;
    Ok(guard.as_ref().map(|s| SupportStatusDto {
        active: true,
        label: s.label.clone(),
        operator_id: s.operator_id.clone(),
        role: s.role.clone(),
        session_ttl_secs: s.session_ttl_secs,
    }))
}
