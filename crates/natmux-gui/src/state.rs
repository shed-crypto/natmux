//! Shared Tauri application state managing daemon IPC, active PTY tabs, screen, and clipboard.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};

use natmux_client::{ClientIpcSend, DaemonClient, ensure_daemon_running};
use natmux_net::{ConfigPaths, resolve_config_dir};
use natmux_proto::wire::audio::AudioFrame;
use natmux_proto::wire::pty::PtyFrame;
use tokio::sync::{Mutex, mpsc};

/// Active remote screen session state held by a GUI viewer window.
pub struct ActiveGuiScreen {
    /// Write half of the `Screen` bidirectional control stream.
    pub screen_send: ClientIpcSend,
    /// Optional write half of the `Input` unidirectional stream (when `allow_control` is true).
    pub input_send: Option<ClientIpcSend>,
    /// Monotonic generation ID to ignore stale `stopped` events after restart/switch.
    pub gen_id: u64,
}

/// Active clipboard synchronization stream handle.
pub struct ActiveClipboardSync {
    /// Outbound `Clipboard` stream writer.
    pub send: ClientIpcSend,
    /// Monotonic sequence number for outbound clipboard updates.
    pub next_seq: u64,
    /// Monotonic generation ID to stop replaced polling tasks for this window.
    pub gen_id: u64,
}

/// Active temporary reverse-support session initiated by this PC.
pub struct ActiveSupportSession {
    /// Shutdown signal cancelling the outbound reverse-support session immediately.
    pub shutdown_tx: tokio::sync::watch::Sender<bool>,
    /// Human-readable ticket label shown in the red active-session banner.
    pub label: String,
    /// Remote operator Ed25519 endpoint ID.
    pub operator_id: String,
    /// Role granted to the operator for this ephemeral session.
    pub role: String,
    /// Optional session TTL in seconds.
    pub session_ttl_secs: Option<u64>,
}

/// Shared Tauri state injected across all `#[tauri::command]` handlers.
pub struct GuiState {
    /// Resolved configuration paths (`NATMUX_CONFIG_DIR` or platform default).
    pub paths: ConfigPaths,
    /// Path to the `natmux` CLI/daemon binary used for auto-starting the client daemon.
    pub daemon_bin: PathBuf,
    /// Client daemon IPC connector.
    pub client: DaemonClient,
    /// Active remote PTY writers keyed by GUI tab ID.
    pub remote_ptys: Mutex<HashMap<String, mpsc::Sender<PtyFrame>>>,
    /// Active local host-attached PTY writers (`mirror_pty_to_gui`) keyed by `session_id`.
    pub local_ptys: Mutex<HashMap<String, mpsc::Sender<PtyFrame>>>,
    /// Active remote screen control + input streams keyed by Tauri window label.
    pub active_screens: Mutex<HashMap<String, ActiveGuiScreen>>,
    /// Window label that currently owns global keyboard/mouse hook forwarding.
    pub focused_screen_window: StdMutex<Option<String>>,
    /// Active remote audio control channels keyed by Tauri window label.
    pub active_audio: Mutex<HashMap<String, mpsc::Sender<AudioFrame>>>,
    /// Active clipboard synchronization streams keyed by Tauri window label.
    pub active_clipboard: Mutex<HashMap<String, ActiveClipboardSync>>,
    /// Active temporary reverse-support session initiated by this PC.
    pub active_support: Mutex<Option<ActiveSupportSession>>,
    /// Last clipboard hash received from the remote host (echo suppression).
    pub last_remote_clip_hash: StdMutex<Option<[u8; 32]>>,
    /// Generation counter to cancel stale clipboard polling tasks.
    pub clipboard_gen: AtomicU64,
    /// Generation counter to ignore `stopped` events from replaced screen sessions.
    pub screen_gen: AtomicU64,
    next_window_seq: AtomicU64,
    next_tab_seq: AtomicU64,
}

impl GuiState {
    /// Initializes [`GuiState`] from the environment's resolved `natmux` config directory.
    pub fn initialize() -> Result<Self, String> {
        let dir = resolve_config_dir().map_err(|e| e.to_string())?;
        let paths = ConfigPaths::from_dir(dir);
        let exe_name = if cfg!(windows) {
            "natmux.exe"
        } else {
            "natmux"
        };
        let current_exe = std::env::current_exe().ok();
        let daemon_bin = current_exe
            .as_deref()
            .and_then(|exe| {
                let exe_dir = exe.parent()?;
                let sibling = exe_dir.join(exe_name);
                if sibling.exists() {
                    return Some(sibling);
                }
                for ancestor in exe_dir.ancestors() {
                    for profile in ["release", "debug"] {
                        let candidate = ancestor.join("target").join(profile).join(exe_name);
                        if candidate.exists() {
                            return Some(candidate);
                        }
                    }
                }
                None
            })
            .or_else(|| find_in_path(exe_name))
            .or(current_exe)
            .unwrap_or_else(|| PathBuf::from(exe_name));
        let client = DaemonClient::new(paths.clone());
        Ok(Self {
            paths,
            daemon_bin,
            client,
            remote_ptys: Mutex::new(HashMap::new()),
            local_ptys: Mutex::new(HashMap::new()),
            active_screens: Mutex::new(HashMap::new()),
            focused_screen_window: StdMutex::new(None),
            active_audio: Mutex::new(HashMap::new()),
            active_clipboard: Mutex::new(HashMap::new()),
            active_support: Mutex::new(None),
            last_remote_clip_hash: StdMutex::new(None),
            clipboard_gen: AtomicU64::new(0),
            screen_gen: AtomicU64::new(0),
            next_window_seq: AtomicU64::new(2),
            next_tab_seq: AtomicU64::new(1),
        })
    }

    /// Allocates a unique GUI terminal tab identifier.
    pub fn next_tab_id(&self) -> String {
        let seq = self.next_tab_seq.fetch_add(1, Ordering::Relaxed);
        format!("tab-{seq}")
    }

    /// Allocates a unique label for an additional simultaneous viewer window.
    pub fn next_session_window_label(&self) -> String {
        let seq = self.next_window_seq.fetch_add(1, Ordering::Relaxed);
        format!("session-{seq}")
    }

    /// Ensures the local `natmux` client daemon is running and returns a [`DaemonClient`] reference.
    pub async fn ensure_daemon(&self) -> Result<&DaemonClient, String> {
        ensure_daemon_running(self.paths.dir(), &self.daemon_bin)
            .await
            .map_err(|e| e.to_string())?;
        Ok(&self.client)
    }
}

/// Returns an [`Arc`]-friendly error string for Tauri command results.
pub fn err_str(err: impl std::fmt::Display) -> String {
    err.to_string()
}

fn find_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}
