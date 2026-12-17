//! Interactive PTY subsystem with `vt100` screen tracking, `detach_grace`, and multi-subscriber broadcast.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use natmux_net::{FramedRecvStream, FramedSendStream, ShellProfileConfig, ShellsConfig};
use natmux_proto::ErrorCode;
use natmux_proto::constants::{DETACH_GRACE_SECS, MAX_PTY_FRAME};
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::local_ipc::{HostPtyEventInfo, HostPtyEventKind};
use natmux_proto::wire::pty::{
    PtyExit, PtyFrame, PtyOpen, PtySessionInfo, PtySessionsList, PtySnapshot,
};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};

use crate::error::HostError;
use crate::process_tree::ProcessTreeGuard;

const DEFAULT_TERM: &str = "xterm-256color";
const PTY_READ_CHUNK_BYTES: usize = MAX_PTY_FRAME / 2;
const PTY_RAW_CHANNEL_CAPACITY: usize = 32;
const PTY_SUBSCRIBER_CHANNEL_CAPACITY: usize = 256;
const PTY_IN_CHANNEL_CAPACITY: usize = 32;
const CONPTY_PRE_DROP_DRAIN: Duration = Duration::from_millis(30);
const CONPTY_POST_DROP_DRAIN: Duration = Duration::from_millis(500);

#[derive(Debug, Clone)]
enum PtyBroadcast {
    Data(Bytes),
    Exit(i32),
    Closed,
}

struct Subscription {
    sub_id: u64,
    snapshot: Option<PtySnapshot>,
    rx: mpsc::Receiver<PtyBroadcast>,
}

#[derive(Debug)]
struct SubscriberEntry {
    tx: mpsc::Sender<PtyBroadcast>,
    read_only: bool,
    cols: u16,
    rows: u16,
}

struct PtySessionState {
    parser: vt100::Parser,
    cols: u16,
    rows: u16,
    subscribers: HashMap<u64, SubscriberEntry>,
    next_sub_id: u64,
    detached_since_unix_ms: Option<u64>,
    detach_timer: Option<tokio::task::JoinHandle<()>>,
    exited: Option<i32>,
    killed: bool,
}

/// Live PTY session supporting multiple subscribers, `vt100` snapshots, and detach grace retention.
pub struct PtySession {
    session_id: String,
    profile: String,
    owner_peer_key: Option<[u8; 32]>,
    state: Mutex<PtySessionState>,
    in_tx: Mutex<Option<mpsc::Sender<Bytes>>>,
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    tree_guard: Mutex<Option<ProcessTreeGuard>>,
}

impl std::fmt::Debug for PtySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("PtySession")
            .field("session_id", &self.session_id)
            .field("profile", &self.profile)
            .field("cols", &guard.cols)
            .field("rows", &guard.rows)
            .field("subscribers", &guard.subscribers.len())
            .field("exited", &guard.exited)
            .finish()
    }
}

impl PtySession {
    /// Returns the unique host-assigned session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the shell profile name backing this PTY session.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Returns current session metadata for session listing queries.
    #[must_use]
    pub fn info(&self) -> PtySessionInfo {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        PtySessionInfo {
            session_id: self.session_id.clone(),
            profile: self.profile.clone(),
            cols: u32::from(guard.cols),
            rows: u32::from(guard.rows),
            attached_clients: u32::try_from(guard.subscribers.len()).unwrap_or(u32::MAX),
            detached_since_unix_ms: guard.detached_since_unix_ms,
        }
    }

    /// Returns `true` if the underlying process has exited or been terminated.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.exited.is_some() || guard.killed
    }

    /// Subscribes to output broadcasts, cancelling any active detach-grace timer.
    ///
    /// When `with_snapshot` is true, returns an atomic [`PtySnapshot`] captured under the same
    /// state lock as subscriber registration so no output bytes are missed or duplicated.
    fn subscribe(
        &self,
        cols: u16,
        rows: u16,
        read_only: bool,
        with_snapshot: bool,
    ) -> Result<Subscription, (ErrorCode, String)> {
        let (tx, rx) = mpsc::channel(PTY_SUBSCRIBER_CHANNEL_CAPACITY);
        let resize_target: Option<(u16, u16)>;
        let sub_id: u64;
        let snapshot: Option<PtySnapshot>;

        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.killed || guard.exited.is_some() {
                return Err((
                    ErrorCode::NotFound,
                    format!("PTY session `{}` has already exited", self.session_id),
                ));
            }
            if let Some(handle) = guard.detach_timer.take() {
                handle.abort();
            }
            guard.detached_since_unix_ms = None;

            snapshot = if with_snapshot {
                Some(PtySnapshot {
                    cols: u32::from(guard.cols),
                    rows: u32::from(guard.rows),
                    screen_ansi: guard.parser.screen().state_formatted(),
                })
            } else {
                None
            };

            guard.next_sub_id = guard.next_sub_id.saturating_add(1);
            sub_id = guard.next_sub_id;
            guard.subscribers.insert(
                sub_id,
                SubscriberEntry {
                    tx,
                    read_only,
                    cols,
                    rows,
                },
            );

            resize_target = recompute_effective_size(&mut guard);
        }

        if let Some((new_cols, new_rows)) = resize_target {
            self.apply_master_resize(new_cols, new_rows);
        }

        Ok(Subscription {
            sub_id,
            snapshot,
            rx,
        })
    }

    /// Updates a writable subscriber's viewport dimensions and applies minimum-intersection resize.
    fn resize_subscriber(&self, sub_id: u64, cols: u16, rows: u16) {
        let resize_target = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.subscribers.get_mut(&sub_id) else {
                return;
            };
            if entry.read_only {
                return;
            }
            entry.cols = cols;
            entry.rows = rows;
            recompute_effective_size(&mut guard)
        };
        if let Some((new_cols, new_rows)) = resize_target {
            self.apply_master_resize(new_cols, new_rows);
        }
    }

    /// Writes interactive input bytes when the caller is not read-only.
    async fn send_input(&self, bytes: Bytes) -> Result<(), HostError> {
        let tx = {
            let guard = self
                .in_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.send(bytes).await;
        }
        Ok(())
    }

    fn apply_master_resize(&self, cols: u16, rows: u16) {
        let guard = self
            .master
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(master) = guard.as_ref()
            && let Err(err) = master.resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
        {
            warn!(session_id = %self.session_id, error = %err, "PTY resize failed");
        }
    }

    fn process_output_chunk(&self, chunk: Bytes) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.parser.process(&chunk);
        broadcast_locked(&mut guard.subscribers, PtyBroadcast::Data(chunk));
    }

    fn finish_with_exit(&self, code: i32) {
        self.drop_process_handles(false);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.exited.is_none() {
            guard.exited = Some(code);
        }
        if let Some(handle) = guard.detach_timer.take() {
            handle.abort();
        }
        broadcast_locked(&mut guard.subscribers, PtyBroadcast::Exit(code));
        guard.subscribers.clear();
    }

    /// Terminates the underlying PTY child process tree and notifies all subscribers.
    pub fn kill(&self) {
        self.drop_process_handles(true);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.killed = true;
        if let Some(handle) = guard.detach_timer.take() {
            handle.abort();
        }
        broadcast_locked(&mut guard.subscribers, PtyBroadcast::Closed);
        guard.subscribers.clear();
    }

    fn drop_process_handles(&self, kill_tree: bool) {
        drop(
            self.in_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        drop(
            self.master
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        if kill_tree
            && let Some(mut tree) = self
                .tree_guard
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        {
            tree.kill_all();
        }
    }
}

fn recompute_effective_size(state: &mut PtySessionState) -> Option<(u16, u16)> {
    let mut min_cols: Option<u16> = None;
    let mut min_rows: Option<u16> = None;
    for entry in state.subscribers.values() {
        if entry.read_only {
            continue;
        }
        min_cols = Some(min_cols.map_or(entry.cols, |c| c.min(entry.cols)));
        min_rows = Some(min_rows.map_or(entry.rows, |r| r.min(entry.rows)));
    }
    let (target_cols, target_rows) = (min_cols?, min_rows?);
    if target_cols == state.cols && target_rows == state.rows {
        return None;
    }
    state.cols = target_cols;
    state.rows = target_rows;
    state.parser.set_size(target_rows, target_cols);
    Some((target_cols, target_rows))
}

fn broadcast_locked(subscribers: &mut HashMap<u64, SubscriberEntry>, msg: PtyBroadcast) {
    subscribers.retain(|_, entry| match entry.tx.try_send(msg.clone()) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
        Err(mpsc::error::TrySendError::Full(_)) => {
            warn!("dropping stalled PTY subscriber after output queue filled");
            false
        }
    });
}

#[derive(Debug, Clone)]
struct RecordedPtyEvent {
    seq: u64,
    kind: HostPtyEventKind,
    session_id: String,
    profile: String,
}

const MAX_PTY_EVENT_HISTORY: usize = 256;

/// Shared registry of active and detached PTY sessions with configurable `detach_grace`.
#[derive(Debug)]
pub struct PtySessionRegistry {
    sessions: Mutex<HashMap<String, Arc<PtySession>>>,
    events: Mutex<VecDeque<RecordedPtyEvent>>,
    next_event_seq: AtomicU64,
    next_session_seq: AtomicU64,
    detach_grace: Duration,
}

impl PtySessionRegistry {
    /// Creates an empty [`PtySessionRegistry`] with the given detach grace timeout.
    #[must_use]
    pub fn new(detach_grace: Duration) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::new()),
            next_event_seq: AtomicU64::new(1),
            next_session_seq: AtomicU64::new(1),
            detach_grace,
        }
    }

    /// Returns the configured detach grace period.
    #[must_use]
    pub fn detach_grace(&self) -> Duration {
        self.detach_grace
    }

    /// Lists all active and detached live PTY sessions.
    #[must_use]
    pub fn list_sessions(&self) -> PtySessionsList {
        let sessions = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.retain(|_, s| !s.is_finished());
            guard.values().cloned().collect::<Vec<_>>()
        };
        let mut infos: Vec<PtySessionInfo> = sessions.into_iter().map(|s| s.info()).collect();
        infos.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        PtySessionsList { sessions: infos }
    }

    /// Looks up a live PTY session by identifier.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<Arc<PtySession>> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, s| !s.is_finished());
        guard.get(session_id).cloned()
    }

    /// Returns the number of live sessions currently tracked.
    #[must_use]
    pub fn live_count(&self) -> usize {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, s| !s.is_finished());
        guard.len()
    }

    /// Returns the number of live (active or detached) sessions owned by `peer_key`.
    #[must_use]
    pub fn live_count_for_peer(&self, peer_key: &[u8; 32]) -> usize {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.retain(|_, s| !s.is_finished());
        guard
            .values()
            .filter(|s| s.owner_peer_key.as_ref() == Some(peer_key))
            .count()
    }

    /// Terminates every active or detached PTY session immediately (used on host shutdown).
    pub fn shutdown_all(&self) {
        let drained = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().map(|(_, s)| s).collect::<Vec<_>>()
        };
        for session in drained {
            session.kill();
        }
    }

    /// Returns recorded PTY lifecycle events with `seq > after_seq`.
    #[must_use]
    pub fn events_since(&self, after_seq: u64, mirror_mode: &str) -> Vec<HostPtyEventInfo> {
        let guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .filter(|ev| ev.seq > after_seq)
            .map(|ev| HostPtyEventInfo {
                seq: ev.seq,
                kind: ev.kind as i32,
                session_id: ev.session_id.clone(),
                profile: ev.profile.clone(),
                mirror_mode: mirror_mode.to_owned(),
            })
            .collect()
    }

    fn record_event(&self, kind: HostPtyEventKind, session_id: &str, profile: &str) {
        let seq = self.next_event_seq.fetch_add(1, Ordering::Relaxed);
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_PTY_EVENT_HISTORY {
            guard.pop_front();
        }
        guard.push_back(RecordedPtyEvent {
            seq,
            kind,
            session_id: session_id.to_owned(),
            profile: profile.to_owned(),
        });
    }

    fn allocate_session_id(&self) -> String {
        let seq = self.next_session_seq.fetch_add(1, Ordering::Relaxed);
        format!("pty-{seq}")
    }

    fn insert(&self, session: Arc<PtySession>) {
        let session_id = session.session_id.clone();
        let profile = session.profile.clone();
        {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.insert(session_id.clone(), session);
        }
        self.record_event(HostPtyEventKind::Opened, &session_id, &profile);
    }

    fn remove(&self, session_id: &str) {
        let removed = {
            let mut guard = self
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(session_id)
        };
        if let Some(session) = removed {
            self.record_event(
                HostPtyEventKind::Closed,
                &session.session_id,
                &session.profile,
            );
        }
    }

    fn unsubscribe(self: &Arc<Self>, session: &Arc<PtySession>, sub_id: u64, kill_session: bool) {
        if kill_session {
            session.kill();
            self.remove(&session.session_id);
            return;
        }

        let resize_target;
        {
            let mut guard = session
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.subscribers.remove(&sub_id);
            resize_target = recompute_effective_size(&mut guard);

            if guard.subscribers.is_empty() && !guard.killed && guard.exited.is_none() {
                if self.detach_grace.is_zero() {
                    drop(guard);
                    session.kill();
                    self.remove(&session.session_id);
                    return;
                }
                guard.detached_since_unix_ms = Some(now_unix_ms());
                let weak_session: Weak<PtySession> = Arc::downgrade(session);
                let weak_registry: Weak<PtySessionRegistry> = Arc::downgrade(self);
                let grace = self.detach_grace;
                guard.detach_timer = Some(tokio::spawn(async move {
                    tokio::time::sleep(grace).await;
                    let (Some(sess), Some(reg)) = (weak_session.upgrade(), weak_registry.upgrade())
                    else {
                        return;
                    };
                    let still_empty = {
                        let s_guard = sess
                            .state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        s_guard.subscribers.is_empty()
                            && !s_guard.killed
                            && s_guard.exited.is_none()
                    };
                    if still_empty {
                        debug!(
                            session_id = %sess.session_id,
                            "PTY detach grace expired; terminating session"
                        );
                        sess.kill();
                        reg.remove(&sess.session_id);
                    }
                }));
            }
        }

        if let Some((new_cols, new_rows)) = resize_target {
            session.apply_master_resize(new_cols, new_rows);
        }
    }
}

/// Interactive terminal subsystem resolving named shell profiles and managing shared PTY sessions.
#[derive(Debug, Clone)]
pub struct PtySubsystem {
    shells: Arc<ShellsConfig>,
    registry: Arc<PtySessionRegistry>,
    config_dir: Option<std::path::PathBuf>,
}

impl PtySubsystem {
    /// Creates a [`PtySubsystem`] with default [`DETACH_GRACE_SECS`] session retention.
    #[must_use]
    pub fn new(shells: ShellsConfig) -> Self {
        Self::with_registry(
            shells,
            Arc::new(PtySessionRegistry::new(Duration::from_secs(
                DETACH_GRACE_SECS,
            ))),
        )
    }

    /// Creates a [`PtySubsystem`] backed by an explicit [`PtySessionRegistry`].
    #[must_use]
    pub fn with_registry(shells: ShellsConfig, registry: Arc<PtySessionRegistry>) -> Self {
        Self {
            shells: Arc::new(shells),
            registry,
            config_dir: None,
        }
    }

    /// Sets the host configuration directory passed to spawned `host attach` windows.
    #[must_use]
    pub fn with_config_dir(mut self, config_dir: std::path::PathBuf) -> Self {
        self.config_dir = Some(config_dir);
        self
    }

    /// Returns the shared [`PtySessionRegistry`] tracking active and detached sessions.
    #[must_use]
    pub fn registry(&self) -> &Arc<PtySessionRegistry> {
        &self.registry
    }

    /// Resolves `requested` against configured shell profile names (never arbitrary paths).
    pub fn resolve_profile<'a>(
        &'a self,
        requested: &str,
    ) -> Result<(&'a str, &'a ShellProfileConfig), (ErrorCode, String)> {
        let trimmed = requested.trim();
        let name = if trimmed.is_empty() {
            self.shells.default_shell.as_deref().ok_or_else(|| {
                (
                    ErrorCode::NotFound,
                    "no default shell profile configured on host".to_owned(),
                )
            })?
        } else {
            trimmed
        };

        let (profile_key, profile) = self.shells.profiles.get_key_value(name).ok_or_else(|| {
            (
                ErrorCode::NotFound,
                format!("unknown shell profile `{name}`"),
            )
        })?;
        Ok((profile_key.as_str(), profile))
    }

    /// Accepts or rejects a `Pty` stream (spawning a new session or reattaching to an existing one)
    /// and bridges `PtyFrame`s until exit, close, detach, or connection shutdown.
    /// Handles a single bidirectional PTY stream until EOF or shutdown.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if framing fails or the PTY backend encounters an unrecoverable I/O error.
    pub async fn handle_stream(
        &self,
        stream_id: u64,
        open: PtyOpen,
        send: FramedSendStream,
        recv: FramedRecvStream,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        self.handle_stream_for_peer(stream_id, open, None, send, recv, shutdown)
            .await
    }

    /// Handles a single bidirectional PTY stream on behalf of an optional peer key.
    ///
    /// # Errors
    ///
    /// Returns [`HostError`] if framing fails or the PTY backend encounters an unrecoverable I/O error.
    pub async fn handle_stream_for_peer(
        &self,
        stream_id: u64,
        open: PtyOpen,
        owner_peer_key: Option<[u8; 32]>,
        mut send: FramedSendStream,
        recv: FramedRecvStream,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let size = match validate_pty_size(open.cols, open.rows) {
            Ok(s) => s,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        if let Some(target_session_id) = open
            .attach_session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(session) = self.registry.get(target_session_id) else {
                send_pty_rejected(
                    &mut send,
                    ErrorCode::NotFound,
                    format!("PTY session `{target_session_id}` not found"),
                )
                .await?;
                return Ok(());
            };
            let sub = match session.subscribe(size.cols, size.rows, open.read_only, true) {
                Ok(sub) => sub,
                Err((code, msg)) => {
                    send_pty_rejected(&mut send, code, msg).await?;
                    return Ok(());
                }
            };

            let accepted = PtyFrame::Accepted(OpenAccepted {
                stream_id,
                detail: session.session_id.clone(),
            })
            .encode_to_bytes()?;
            send.send_encoded(&accepted).await?;
            if let Some(snap) = sub.snapshot {
                let snap_bytes = PtyFrame::Snapshot(snap).encode_to_bytes()?;
                send.send_encoded(&snap_bytes).await?;
            }

            return bridge_subscriber(
                &self.registry,
                &session,
                sub.sub_id,
                open.read_only,
                sub.rx,
                &mut send,
                recv,
                shutdown,
            )
            .await;
        }

        let (profile_name, profile) = match self.resolve_profile(&open.shell) {
            Ok(found) => found,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let spawned = match spawn_pty_process(profile, &open, size) {
            Ok(s) => s,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let session = self.start_session(profile_name, size, spawned, owner_peer_key);
        let sub = match session.subscribe(size.cols, size.rows, open.read_only, false) {
            Ok(sub) => sub,
            Err((code, msg)) => {
                send_pty_rejected(&mut send, code, msg).await?;
                return Ok(());
            }
        };

        let accepted = PtyFrame::Accepted(OpenAccepted {
            stream_id,
            detail: session.session_id.clone(),
        })
        .encode_to_bytes()?;
        send.send_encoded(&accepted).await?;

        if open.visible_on_host {
            spawn_visible_host_console(&session.session_id, self.config_dir.as_deref());
        }

        bridge_subscriber(
            &self.registry,
            &session,
            sub.sub_id,
            open.read_only,
            sub.rx,
            &mut send,
            recv,
            shutdown,
        )
        .await
    }

    /// Attaches a local subscriber (e.g. `natmux host attach`) directly to an existing PTY session
    /// without opening a QUIC stream, returning an initial screen snapshot and broadcast channel.
    pub fn attach_local(
        &self,
        session_id: &str,
        cols: u32,
        rows: u32,
        read_only: bool,
    ) -> Result<LocalPtyAttachment, (ErrorCode, String)> {
        let size = validate_pty_size(cols, rows)?;
        let Some(session) = self.registry.get(session_id) else {
            return Err((
                ErrorCode::NotFound,
                format!("PTY session `{session_id}` not found"),
            ));
        };
        let sub = session.subscribe(size.cols, size.rows, read_only, true)?;
        Ok(LocalPtyAttachment {
            registry: Arc::clone(&self.registry),
            session,
            sub_id: sub.sub_id,
            read_only,
            snapshot: sub.snapshot,
            rx: sub.rx,
        })
    }

    fn start_session(
        &self,
        profile_name: &str,
        size: PtySize,
        spawned: SpawnedPty,
        owner_peer_key: Option<[u8; 32]>,
    ) -> Arc<PtySession> {
        let session_id = self.registry.allocate_session_id();
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(PTY_RAW_CHANNEL_CAPACITY);
        let (in_tx, in_rx) = mpsc::channel::<Bytes>(PTY_IN_CHANNEL_CAPACITY);

        let reader_handle = spawn_reader_thread(spawned.reader, out_tx);
        let writer_handle = spawn_writer_thread(spawned.writer, in_rx);
        let mut exit_rx = spawn_exit_waiter(spawned.child);

        let session = Arc::new(PtySession {
            session_id,
            profile: profile_name.to_owned(),
            owner_peer_key,
            state: Mutex::new(PtySessionState {
                parser: vt100::Parser::new(size.rows, size.cols, 0),
                cols: size.cols,
                rows: size.rows,
                subscribers: HashMap::new(),
                next_sub_id: 0,
                detached_since_unix_ms: None,
                detach_timer: None,
                exited: None,
                killed: false,
            }),
            in_tx: Mutex::new(Some(in_tx)),
            master: Mutex::new(Some(spawned.master)),
            tree_guard: Mutex::new(Some(spawned.tree_guard)),
        });

        self.registry.insert(Arc::clone(&session));

        let session_pump = Arc::clone(&session);
        let registry_pump = Arc::clone(&self.registry);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;

                    exit_res = &mut exit_rx => {
                        let exit_code = match exit_res {
                            Ok(Ok(code)) => code,
                            Ok(Err(err)) => {
                                warn!(session_id = %session_pump.session_id, error = %err, "PTY child wait failed");
                                -1
                            }
                            Err(_) => -1,
                        };
                        drop(session_pump.in_tx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take());
                        drain_raw_to_session(&mut out_rx, &session_pump, CONPTY_PRE_DROP_DRAIN).await;
                        drop(session_pump.master.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take());
                        drain_raw_to_session(&mut out_rx, &session_pump, CONPTY_POST_DROP_DRAIN).await;
                        if let Some(mut tree) = session_pump.tree_guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
                            tree.kill_all();
                        }
                        session_pump.finish_with_exit(exit_code);
                        break;
                    }

                    maybe_chunk = out_rx.recv() => {
                        match maybe_chunk {
                            Some(chunk) => session_pump.process_output_chunk(chunk),
                            None => {
                                let code = tokio::time::timeout(Duration::from_secs(2), &mut exit_rx)
                                    .await
                                    .ok()
                                    .and_then(Result::ok)
                                    .and_then(Result::ok)
                                    .unwrap_or(-1);
                                if let Some(mut tree) = session_pump.tree_guard.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
                                    tree.kill_all();
                                }
                                session_pump.finish_with_exit(code);
                                break;
                            }
                        }
                    }
                }
            }

            registry_pump.remove(&session_pump.session_id);
            drop(tokio::task::spawn_blocking(move || {
                let _ = reader_handle.join();
                let _ = writer_handle.join();
            }));
        });

        session
    }
}

/// Active local IPC subscription handle to a [`PtySession`] for `natmux host attach`.
pub struct LocalPtyAttachment {
    registry: Arc<PtySessionRegistry>,
    session: Arc<PtySession>,
    sub_id: u64,
    read_only: bool,
    /// Snapshot of the terminal screen captured at attach time.
    pub snapshot: Option<PtySnapshot>,
    rx: mpsc::Receiver<PtyBroadcast>,
}

impl LocalPtyAttachment {
    /// Returns the attached session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session.session_id
    }

    /// Receives the next frame for this local subscriber (`Data`, `Exit`, or `Close`).
    pub async fn next_frame(&mut self) -> Option<PtyFrame> {
        match self.rx.recv().await? {
            PtyBroadcast::Data(bytes) => Some(PtyFrame::Data(bytes)),
            PtyBroadcast::Exit(code) => Some(PtyFrame::Exit(PtyExit { code })),
            PtyBroadcast::Closed => Some(PtyFrame::Close),
        }
    }

    /// Handles an inbound [`PtyFrame`] coming from the local attached terminal.
    pub async fn handle_inbound(&self, frame: PtyFrame) -> Result<bool, HostError> {
        match frame {
            PtyFrame::Data(bytes) => {
                if !self.read_only {
                    self.session.send_input(bytes).await?;
                }
                Ok(true)
            }
            PtyFrame::Resize(resize) => {
                if !self.read_only
                    && let Ok(size) = validate_pty_size(resize.cols, resize.rows)
                {
                    self.session
                        .resize_subscriber(self.sub_id, size.cols, size.rows);
                }
                Ok(true)
            }
            PtyFrame::Detach | PtyFrame::Close => Ok(false),
            _ => Ok(true),
        }
    }
}

impl Drop for LocalPtyAttachment {
    fn drop(&mut self) {
        self.registry.unsubscribe(&self.session, self.sub_id, false);
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_subscriber(
    registry: &Arc<PtySessionRegistry>,
    session: &Arc<PtySession>,
    sub_id: u64,
    read_only: bool,
    mut sub_rx: mpsc::Receiver<PtyBroadcast>,
    send: &mut FramedSendStream,
    mut recv: FramedRecvStream,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), HostError> {
    let mut kill_session = false;
    let mut res = Ok(());

    loop {
        tokio::select! {
            biased;

            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    debug!(session_id = %session.session_id, "PTY subscriber detached due to connection/host shutdown");
                    break;
                }
            }

            maybe_msg = sub_rx.recv() => {
                match maybe_msg {
                    Some(PtyBroadcast::Data(chunk)) => {
                        if let Err(err) = send_pty_data(send, chunk).await {
                            res = Err(err);
                            break;
                        }
                    }
                    Some(PtyBroadcast::Exit(code)) => {
                        let exit_bytes = PtyFrame::Exit(PtyExit { code }).encode_to_bytes()?;
                        send.send_encoded(&exit_bytes).await?;
                        let _ = send.finish();
                        break;
                    }
                    Some(PtyBroadcast::Closed) | None => {
                        let close_bytes = PtyFrame::Close.encode_to_bytes()?;
                        let _ = send.send_encoded(&close_bytes).await;
                        let _ = send.finish();
                        break;
                    }
                }
            }

            inbound = recv.recv_raw() => {
                match inbound {
                    Ok(Some(raw)) => {
                        match PtyFrame::from_raw(raw)? {
                            PtyFrame::Data(bytes) => {
                                if !read_only {
                                    session.send_input(bytes).await?;
                                }
                            }
                            PtyFrame::Resize(resize) => {
                                if !read_only
                                    && let Ok(size) = validate_pty_size(resize.cols, resize.rows)
                                {
                                    session.resize_subscriber(sub_id, size.cols, size.rows);
                                }
                            }
                            PtyFrame::Detach => {
                                debug!(session_id = %session.session_id, "subscriber detached cleanly");
                                let _ = send.finish();
                                break;
                            }
                            PtyFrame::Close => {
                                debug!(session_id = %session.session_id, read_only, "subscriber requested Close");
                                kill_session = !read_only;
                                let _ = send.finish();
                                break;
                            }
                            other => {
                                warn!(session_id = %session.session_id, frame = ?other, "unexpected frame on active PTY stream");
                            }
                        }
                    }
                    Ok(None) | Err(_) => {
                        debug!(session_id = %session.session_id, "PTY inbound stream ended; preserving session for detach_grace");
                        break;
                    }
                }
            }
        }
    }

    registry.unsubscribe(session, sub_id, kill_session);
    res
}

/// Sends a [`PtyFrame::Rejected`] frame and finishes the send half.
pub async fn send_pty_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let bytes = PtyFrame::Rejected(OpenRejected::new(code, message)).encode_to_bytes()?;
    send.send_encoded(&bytes).await?;
    let _ = send.finish();
    Ok(())
}

struct SpawnedPty {
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
    tree_guard: ProcessTreeGuard,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
}

fn spawn_pty_process(
    profile: &ShellProfileConfig,
    open: &PtyOpen,
    size: PtySize,
) -> Result<SpawnedPty, (ErrorCode, String)> {
    if let Some(cwd) = &open.cwd
        && !Path::new(cwd).is_dir()
    {
        return Err((
            ErrorCode::NotFound,
            format!("working directory `{cwd}` does not exist"),
        ));
    }

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(size)
        .map_err(|e| (ErrorCode::Internal, format!("openpty failed: {e}")))?;

    let cmd = build_pty_command(profile, open);

    let child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| (ErrorCode::Internal, format!("failed to spawn shell: {e}")))?;
    drop(pair.slave);

    #[cfg_attr(windows, allow(unused_mut))]
    let mut tree_guard = ProcessTreeGuard::new().map_err(|e| {
        (
            ErrorCode::Internal,
            format!("failed to create process tree guard: {e}"),
        )
    })?;

    #[cfg(windows)]
    {
        let handle = child.as_raw_handle().ok_or_else(|| {
            (
                ErrorCode::Internal,
                "spawned PTY child process handle unavailable".to_owned(),
            )
        })?;
        tree_guard.assign_raw_handle(handle).map_err(|e| {
            (
                ErrorCode::Internal,
                format!("failed to attach PTY child to Job Object: {e}"),
            )
        })?;
    }

    #[cfg(unix)]
    if let Some(pid) = child.process_id() {
        tree_guard.set_pgid(pid);
    }

    let reader = pair
        .master
        .try_clone_reader()
        .map_err(|e| (ErrorCode::Internal, format!("clone PTY reader failed: {e}")))?;
    let writer = pair
        .master
        .take_writer()
        .map_err(|e| (ErrorCode::Internal, format!("take PTY writer failed: {e}")))?;

    Ok(SpawnedPty {
        master: pair.master,
        child,
        tree_guard,
        reader,
        writer,
    })
}

fn build_pty_command(profile: &ShellProfileConfig, open: &PtyOpen) -> CommandBuilder {
    let mut cmd = CommandBuilder::new(&profile.program);
    let args = effective_profile_args(profile);
    for arg in &args {
        cmd.arg(arg);
    }

    for (key, value) in &open.env {
        cmd.env(key, value);
    }
    if !open.env.contains_key("TERM") {
        cmd.env("TERM", DEFAULT_TERM);
    }
    if let Some(cwd) = &open.cwd {
        cmd.cwd(cwd);
    }
    cmd
}

fn effective_profile_args(profile: &ShellProfileConfig) -> Vec<String> {
    let mut args = profile.args.clone();
    if !profile.utf8_codepage {
        return args;
    }

    let exe_name = Path::new(&profile.program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&profile.program)
        .to_ascii_lowercase();

    match exe_name.as_str() {
        "cmd" | "cmd.exe" => {
            let has_exec_flag = args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"));
            if !has_exec_flag {
                let mut prefixed = vec![
                    "/d".to_owned(),
                    "/k".to_owned(),
                    "chcp 65001 >nul".to_owned(),
                ];
                prefixed.extend(args);
                args = prefixed;
            }
        }
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" => {
            let has_command = args.iter().any(|a| {
                a.eq_ignore_ascii_case("-command")
                    || a.eq_ignore_ascii_case("-c")
                    || a.eq_ignore_ascii_case("-file")
                    || a.eq_ignore_ascii_case("-f")
            });
            if !has_command {
                args.push("-NoExit".to_owned());
                args.push("-Command".to_owned());
                args.push(
                    "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
                     [Console]::OutputEncoding = [System.Text.Encoding]::UTF8"
                        .to_owned(),
                );
            }
        }
        _ => {}
    }

    args
}

fn validate_pty_size(cols: u32, rows: u32) -> Result<PtySize, (ErrorCode, String)> {
    let cols_u16 = u16::try_from(cols).ok().filter(|&v| v > 0).ok_or_else(|| {
        (
            ErrorCode::InvalidArgument,
            format!("invalid PTY column count {cols}"),
        )
    })?;
    let rows_u16 = u16::try_from(rows).ok().filter(|&v| v > 0).ok_or_else(|| {
        (
            ErrorCode::InvalidArgument,
            format!("invalid PTY row count {rows}"),
        )
    })?;
    Ok(PtySize {
        rows: rows_u16,
        cols: cols_u16,
        pixel_width: 0,
        pixel_height: 0,
    })
}

fn spawn_reader_thread(
    mut reader: Box<dyn Read + Send>,
    out_tx: mpsc::Sender<Bytes>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; PTY_READ_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_tx
                        .blocking_send(Bytes::copy_from_slice(&buf[..n]))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_writer_thread(
    mut writer: Box<dyn Write + Send>,
    mut in_rx: mpsc::Receiver<Bytes>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        while let Some(chunk) = in_rx.blocking_recv() {
            if writer.write_all(&chunk).is_err() || writer.flush().is_err() {
                break;
            }
        }
    })
}

fn spawn_exit_waiter(
    mut child: Box<dyn Child + Send + Sync>,
) -> oneshot::Receiver<Result<i32, String>> {
    let (tx, rx) = oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let res = child
            .wait()
            .map(|status| i32::try_from(status.exit_code()).unwrap_or(i32::MAX))
            .map_err(|e| e.to_string());
        let _ = tx.send(res);
    });
    rx
}

async fn send_pty_data(send: &mut FramedSendStream, data: Bytes) -> Result<(), HostError> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(MAX_PTY_FRAME) {
        let frame = PtyFrame::Data(Bytes::copy_from_slice(chunk)).encode_to_bytes()?;
        send.send_encoded(&frame).await?;
    }
    Ok(())
}

async fn drain_raw_to_session(
    out_rx: &mut mpsc::Receiver<Bytes>,
    session: &PtySession,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    while let Ok(Some(chunk)) = tokio::time::timeout_at(deadline, out_rx.recv()).await {
        session.process_output_chunk(chunk);
    }
}

fn spawn_visible_host_console(session_id: &str, config_dir: Option<&std::path::Path>) {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = std::process::Command::new(&exe);
    if let Some(dir) = config_dir {
        cmd.arg("--config-dir").arg(dir);
    }
    cmd.args(["host", "attach", session_id]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        cmd.creation_flags(CREATE_NEW_CONSOLE);
    }
    #[cfg(not(windows))]
    {
        let _ = (session_id, config_dir);
    }
    if let Err(err) = cmd.spawn() {
        warn!(session_id = %session_id, error = %err, "failed to spawn visible host console");
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn profile_resolution_enforces_configured_names_only() {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "cmd".to_owned(),
            ShellProfileConfig {
                program: "cmd.exe".to_owned(),
                args: Vec::new(),
                utf8_codepage: false,
            },
        );
        let pty = PtySubsystem::new(ShellsConfig {
            default_shell: Some("cmd".to_owned()),
            default_exec_shell: Some("cmd".to_owned()),
            profiles,
        });

        let (name, prof) = pty.resolve_profile("").unwrap();
        assert_eq!(name, "cmd");
        assert_eq!(prof.program, "cmd.exe");

        let (err_code, _) = pty
            .resolve_profile("C:\\Windows\\System32\\calc.exe")
            .unwrap_err();
        assert_eq!(err_code, ErrorCode::NotFound);
    }

    #[test]
    fn utf8_codepage_option_adds_startup_switch_when_enabled() {
        let cmd_plain = ShellProfileConfig {
            program: "cmd.exe".to_owned(),
            args: Vec::new(),
            utf8_codepage: false,
        };
        assert!(effective_profile_args(&cmd_plain).is_empty());

        let cmd_utf8 = ShellProfileConfig {
            program: "cmd.exe".to_owned(),
            args: Vec::new(),
            utf8_codepage: true,
        };
        assert_eq!(
            effective_profile_args(&cmd_utf8),
            vec!["/d", "/k", "chcp 65001 >nul"]
        );

        let ps_utf8 = ShellProfileConfig {
            program: "powershell.exe".to_owned(),
            args: vec!["-NoLogo".to_owned()],
            utf8_codepage: true,
        };
        let ps_args = effective_profile_args(&ps_utf8);
        assert_eq!(ps_args[0], "-NoLogo");
        assert!(ps_args.iter().any(|a| a == "-NoExit"));
        assert!(ps_args.iter().any(|a| a.contains("UTF8")));
    }

    #[test]
    fn vt100_resize_arbitration_uses_minimum_of_writable_subscribers() {
        let (in_tx, _in_rx) = mpsc::channel(1);
        let session = PtySession {
            session_id: "pty-1".to_owned(),
            profile: "pwsh".to_owned(),
            owner_peer_key: None,
            state: Mutex::new(PtySessionState {
                parser: vt100::Parser::new(40, 120, 0),
                cols: 120,
                rows: 40,
                subscribers: HashMap::new(),
                next_sub_id: 0,
                detached_since_unix_ms: None,
                detach_timer: None,
                exited: None,
                killed: false,
            }),
            in_tx: Mutex::new(Some(in_tx)),
            master: Mutex::new(None),
            tree_guard: Mutex::new(None),
        };

        let sub_rw = session.subscribe(120, 40, false, false).unwrap();
        let sub_small = session.subscribe(80, 24, false, true).unwrap();
        let _sub_ro = session.subscribe(50, 15, true, true).unwrap();

        let info = session.info();
        assert_eq!(info.cols, 80);
        assert_eq!(info.rows, 24);
        assert_eq!(info.attached_clients, 3);

        session.process_output_chunk(Bytes::from_static(b"hello-vt100"));
        let snap = {
            let guard = session.state.lock().unwrap();
            guard.parser.screen().contents()
        };
        assert!(snap.contains("hello-vt100"));

        // Expanding small subscriber or removing it restores larger size; read-only observer is ignored.
        session.resize_subscriber(sub_small.sub_id, 140, 50);
        assert_eq!(session.info().cols, 120);
        assert_eq!(session.info().rows, 40);
        let _ = sub_rw.sub_id;
    }
}
