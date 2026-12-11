//! Interactive host approval gate for `confirm_connect` and `exec.policy = "ask"`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use natmux_proto::wire::local_ipc::{ConfirmationKind, PendingConfirmationInfo};
use tokio::sync::{Notify, oneshot};

/// Default timeout waiting for a human approver decision.
pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Reason an approval request could not be granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalRejectReason {
    /// No interactive approver (tray or `natmux host approve`) is currently active.
    NoApprover,
    /// The operator explicitly denied the request.
    Denied,
    /// The approval prompt timed out without a response.
    TimedOut,
}

#[derive(Debug)]
struct PendingEntry {
    info: PendingConfirmationInfo,
    responder: oneshot::Sender<bool>,
}

/// Shared registry coordinating `confirm_connect` and `exec.policy = "ask"` approvals.
#[derive(Debug, Default)]
pub struct ConfirmationGate {
    active_approvers: AtomicUsize,
    cli_approver_until: Mutex<Option<Instant>>,
    next_id: AtomicU64,
    pending: Mutex<HashMap<String, PendingEntry>>,
    notify: Notify,
}

impl ConfirmationGate {
    /// Creates an empty [`ConfirmationGate`] with zero active approvers.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Registers an active approver (tray UI, GUI, or `natmux host approve`) and returns an RAII guard.
    #[must_use]
    pub fn register_approver(self: &Arc<Self>) -> ApproverGuard {
        self.active_approvers.fetch_add(1, Ordering::SeqCst);
        ApproverGuard {
            gate: Arc::clone(self),
        }
    }

    /// Refreshes a short-lived CLI/IPC polling approver lease.
    pub fn touch_approver_lease(&self, ttl: Duration) {
        let mut guard = self
            .cli_approver_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(Instant::now() + ttl);
    }

    /// Returns `true` if at least one approver is currently active.
    #[must_use]
    pub fn has_active_approver(&self) -> bool {
        if self.active_approvers.load(Ordering::SeqCst) > 0 {
            return true;
        }
        let guard = self
            .cli_approver_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.is_some_and(|deadline| Instant::now() < deadline)
    }

    /// Returns a snapshot of all currently pending approval prompts, oldest first.
    #[must_use]
    pub fn list_pending(&self) -> Vec<PendingConfirmationInfo> {
        let guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut items: Vec<_> = guard.values().map(|e| e.info.clone()).collect();
        items.sort_by_key(|item| (item.created_at_unix_secs, item.id.clone()));
        items
    }

    /// Submits an operator decision for `id`. Returns `true` if the prompt was still pending.
    pub fn respond(&self, id: &str, allow: bool) -> bool {
        let entry = {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(id)
        };
        if let Some(entry) = entry {
            let _ = entry.responder.send(allow);
            true
        } else {
            false
        }
    }

    /// Waits for human approval if an approver is active; otherwise rejects immediately.
    pub async fn request_approval(
        &self,
        kind: ConfirmationKind,
        peer_name: &str,
        peer_id: &str,
        detail: &str,
        timeout: Duration,
    ) -> Result<(), ApprovalRejectReason> {
        if !self.has_active_approver() {
            return Err(ApprovalRejectReason::NoApprover);
        }

        let seq = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("apr-{seq}");
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Re-check inside lock in case the last approver dropped concurrently.
            if !self.has_active_approver() {
                return Err(ApprovalRejectReason::NoApprover);
            }
            guard.insert(
                id.clone(),
                PendingEntry {
                    info: PendingConfirmationInfo {
                        id: id.clone(),
                        kind: kind as i32,
                        peer_name: peer_name.to_owned(),
                        peer_id: peer_id.to_owned(),
                        detail: detail.to_owned(),
                        created_at_unix_secs: now_secs,
                    },
                    responder: tx,
                },
            );
        }
        self.notify.notify_waiters();

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(ApprovalRejectReason::Denied),
            Ok(Err(_)) => Err(ApprovalRejectReason::NoApprover),
            Err(_) => {
                let mut guard = self
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.remove(&id);
                Err(ApprovalRejectReason::TimedOut)
            }
        }
    }

    /// Waits until a new pending confirmation arrives or `timeout` elapses.
    pub async fn wait_for_pending(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.notify.notified()).await;
    }

    fn reject_all_pending(&self) {
        let drained: Vec<PendingEntry> = {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            let _ = entry.responder.send(false);
        }
    }
}

/// RAII guard keeping an interactive approver registered in [`ConfirmationGate`].
#[derive(Debug)]
pub struct ApproverGuard {
    gate: Arc<ConfirmationGate>,
}

impl Drop for ApproverGuard {
    fn drop(&mut self) {
        let prev = self.gate.active_approvers.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.gate.reject_all_pending();
        }
    }
}
