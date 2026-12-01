//! Append-only rotating JSON Lines security audit logger (`audit.jsonl`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use natmux_proto::constants::AUDIT_MAX_FILE_BYTES;
use serde::Serialize;
use tracing::warn;

use crate::error::HostError;

/// Structured audit event kinds emitted by the host daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuditEventKind {
    /// Authenticated QUIC peer connection established or rejected.
    Connection {
        /// Whether the connection was accepted.
        accepted: bool,
        /// Authentication mechanism or rejection reason.
        detail: String,
    },
    /// New peer paired via ticket, host password, or personal account.
    Pairing {
        /// Authentication source (`ticket`, `password`, or `account`).
        auth_source: String,
        /// Assigned authorization role.
        role: String,
    },
    /// Peer revoked or password-rotated.
    Revocation {
        /// Reason or mechanism (`manual`, `denylist`, `password_rotated`).
        reason: String,
        /// Number of active connections dropped.
        closed_connections: usize,
    },
    /// Remote stream opened (`pty`, `exec`, `fs`).
    StreamOpen {
        /// Canonical stream type (`pty`, `exec`, `fs`).
        stream_type: String,
        /// Additional metadata (e.g. shell profile or attach session id).
        detail: String,
    },
    /// Command execution request metadata (omits stdout/stderr and stdin secrets).
    Exec {
        /// Shell kind used (`powershell`, `pwsh`, `cmd`, `sh`, `bash`, `none`).
        shell: String,
        /// Command line or program invoked.
        command: String,
        /// Assigned authorization role.
        role: String,
        /// Whether policy checks permitted execution.
        allowed: bool,
    },
    /// Filesystem operation metadata (`stat`, `list`, `get`, `put`, `hash`, `mkdir`, `remove`, `rename`).
    Fs {
        /// Filesystem operation name.
        op: String,
        /// Target canonical host path.
        path: String,
        /// Transfer direction (`upload`, `download`, or `metadata`).
        direction: String,
        /// Bytes transferred or affected.
        bytes: u64,
        /// Whether operation was permitted and succeeded.
        allowed: bool,
    },
}

/// Timestamped audit log entry serialized as one JSON object per line in `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEvent {
    /// Event timestamp in Unix epoch milliseconds.
    pub ts_unix_ms: u64,
    /// Client endpoint identifier when associated with a remote peer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Client alias when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// Event-specific structured payload.
    #[serde(flatten)]
    pub kind: AuditEventKind,
}

#[derive(Debug)]
struct AuditInner {
    path: PathBuf,
    rotated_path: PathBuf,
    max_file_bytes: u64,
    current_bytes: u64,
    file: Option<File>,
}

/// Thread-safe append-only JSONL audit logger with automatic single-backup rotation (`audit.jsonl.1`).
#[derive(Debug, Clone)]
pub struct AuditLogger {
    inner: Arc<Mutex<AuditInner>>,
}

impl AuditLogger {
    /// Opens or creates `path` for append-only audit logging, rotating at [`AUDIT_MAX_FILE_BYTES`].
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, HostError> {
        Self::open_with_max_bytes(path, AUDIT_MAX_FILE_BYTES)
    }

    /// Opens or creates `path` with an explicit byte rotation threshold.
    pub fn open_with_max_bytes(
        path: impl Into<PathBuf>,
        max_file_bytes: u64,
    ) -> Result<Self, HostError> {
        let path = path.into();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|err| HostError::io("create audit log directory", err))?;
        }
        let rotated_path = rotated_audit_path(&path);
        let file = open_append_file(&path)?;
        let current_bytes = file
            .metadata()
            .map_err(|err| HostError::io("stat audit log file", err))?
            .len();
        Ok(Self {
            inner: Arc::new(Mutex::new(AuditInner {
                path,
                rotated_path,
                max_file_bytes: max_file_bytes.max(128),
                current_bytes,
                file: Some(file),
            })),
        })
    }

    /// Returns the primary `audit.jsonl` path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .path
            .clone()
    }

    /// Serializes and appends `event` to `audit.jsonl`, rotating to `.1` when full.
    pub fn log_event(&self, event: AuditEvent) -> Result<(), HostError> {
        let mut line = serde_json::to_string(&event)
            .map_err(|err| HostError::Exec(format!("failed to serialize audit event: {err}")))?;
        line.push('\n');
        let line_bytes = line.as_bytes();
        let line_len = line_bytes.len() as u64;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.current_bytes > 0
            && guard.current_bytes.saturating_add(line_len) > guard.max_file_bytes
        {
            rotate_audit_file(&mut guard)?;
        }

        if guard.file.is_none() {
            guard.file = Some(open_append_file(&guard.path)?);
        }
        let file = guard.file.as_mut().expect("opened audit file");
        file.write_all(line_bytes)
            .and_then(|()| file.flush())
            .map_err(|err| HostError::io("write audit event", err))?;
        guard.current_bytes = guard.current_bytes.saturating_add(line_len);
        Ok(())
    }

    /// Best-effort audit logging helper that emits a tracing warning on I/O error.
    pub fn record(&self, peer_id: Option<&str>, peer_name: Option<&str>, kind: AuditEventKind) {
        let event = AuditEvent {
            ts_unix_ms: now_unix_ms(),
            peer_id: peer_id.map(ToOwned::to_owned),
            peer_name: peer_name.map(ToOwned::to_owned),
            kind,
        };
        if let Err(err) = self.log_event(event) {
            warn!(error = %err, "failed to append audit event");
        }
    }
}

fn rotated_audit_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "audit.jsonl".to_owned());
    name.push_str(".1");
    path.with_file_name(name)
}

fn open_append_file(path: &Path) -> Result<File, HostError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|err| HostError::io("open audit log", err))
}

fn rotate_audit_file(inner: &mut AuditInner) -> Result<(), HostError> {
    inner.file.take();
    if inner.rotated_path.exists() {
        let _ = std::fs::remove_file(&inner.rotated_path);
    }
    if inner.path.exists() {
        std::fs::rename(&inner.path, &inner.rotated_path)
            .map_err(|err| HostError::io("rotate audit log", err))?;
    }
    inner.file = Some(open_append_file(&inner.path)?);
    inner.current_bytes = 0;
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static AUDIT_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn audit_logger_writes_jsonl_and_rotates_on_max_bytes() {
        let seq = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("natmux-audit-test-{}-{seq}", std::process::id()));
        let log_path = dir.join("audit.jsonl");

        let logger = AuditLogger::open_with_max_bytes(&log_path, 220).unwrap();
        for idx in 0..5 {
            logger
                .log_event(AuditEvent {
                    ts_unix_ms: 1_750_000_000_000 + idx,
                    peer_id: Some("peer-1".to_owned()),
                    peer_name: Some("laptop".to_owned()),
                    kind: AuditEventKind::Exec {
                        shell: "none".to_owned(),
                        command: format!("git status #{idx}"),
                        role: "agent".to_owned(),
                        allowed: true,
                    },
                })
                .unwrap();
        }

        let rotated = rotated_audit_path(&log_path);
        assert!(log_path.is_file(), "active audit.jsonl exists");
        assert!(rotated.is_file(), "rotated audit.jsonl.1 exists");

        let active_text = std::fs::read_to_string(&log_path).unwrap();
        let rotated_text = std::fs::read_to_string(&rotated).unwrap();
        assert!(!active_text.is_empty());
        assert!(!rotated_text.is_empty());
        for line in active_text.lines().chain(rotated_text.lines()) {
            let parsed: serde_json::Value = serde_json::from_str(line).expect("valid json line");
            assert_eq!(parsed["kind"], "exec");
            assert_eq!(parsed["peer_name"], "laptop");
        }

        drop(logger);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
