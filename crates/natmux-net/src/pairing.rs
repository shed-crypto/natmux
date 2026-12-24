//! Host one-time pairing secret lifecycle and constant-time verification.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use natmux_proto::Role;
use natmux_proto::constants::{MAX_PAIR_ATTEMPTS, PAIR_SECRET_LEN, PAIR_TTL_SECS};
use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;

use crate::error::PairingError;

/// Newly created pairing token returned by [`PairingManager::create_ticket`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedPairing {
    /// Raw 128-bit one-time pairing secret embedded into the exported ticket.
    pub secret: [u8; PAIR_SECRET_LEN],
    /// Role granted to the peer that redeems this ticket.
    pub role: Role,
    /// Expiration timestamp in Unix epoch seconds.
    pub expires_at_unix_secs: u64,
}

/// Verified grant returned when consuming a one-time pairing secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingGrant {
    /// Role granted to the peer that redeemed the ticket.
    pub role: Role,
    /// Whether the peer should be kept in memory only (never persisted to `acl.toml`).
    pub ephemeral: bool,
    /// Optional maximum session lifetime enforced after connection.
    pub session_ttl: Option<Duration>,
}

#[derive(Debug, Clone)]
struct ActivePairing {
    secret_hash: [u8; 32],
    role: Role,
    ephemeral: bool,
    session_ttl: Option<Duration>,
    expires_at: Instant,
    failed_attempts: u32,
}

/// Thread-safe host pairing state enforcing TTL, constant-time secret verification,
/// single-use burn, and 3-strike invalidation.
#[derive(Debug, Default)]
pub struct PairingManager {
    active: Mutex<Option<ActivePairing>>,
}

impl PairingManager {
    /// Creates an empty [`PairingManager`] with no active pairing ticket.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generates a new one-time pairing secret with the given `role` and optional `ttl`.
    ///
    /// Replaces any previously unredeemed pairing ticket. Defaults to [`PAIR_TTL_SECS`].
    pub fn create_ticket(&self, role: Role, ttl: Option<Duration>) -> CreatedPairing {
        self.create_ticket_with_options(role, ttl, false, None)
    }

    /// Generates a new one-time pairing secret with optional ephemeral zero-persistence
    /// and post-pairing session TTL enforcement.
    pub fn create_ticket_with_options(
        &self,
        role: Role,
        ttl: Option<Duration>,
        ephemeral: bool,
        session_ttl: Option<Duration>,
    ) -> CreatedPairing {
        let mut secret = [0u8; PAIR_SECRET_LEN];
        OsRng.fill_bytes(&mut secret);
        self.create_fixed_ticket_with_options(secret, role, ttl, ephemeral, session_ttl)
    }

    /// Registers a caller-supplied 128-bit pairing secret (used for reverse support offers)
    /// so it reuses the same constant-time verification, TTL, and single-use burn rules.
    pub fn create_fixed_ticket_with_options(
        &self,
        secret: [u8; PAIR_SECRET_LEN],
        role: Role,
        ttl: Option<Duration>,
        ephemeral: bool,
        session_ttl: Option<Duration>,
    ) -> CreatedPairing {
        let ttl = ttl.unwrap_or_else(|| Duration::from_secs(PAIR_TTL_SECS));

        let now_instant = Instant::now();
        let expires_at = now_instant + ttl;
        let expires_at_unix_secs = SystemTime::now()
            .checked_add(ttl)
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());

        let secret_hash = *blake3::hash(&secret).as_bytes();

        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(ActivePairing {
            secret_hash,
            role,
            ephemeral,
            session_ttl,
            expires_at,
            failed_attempts: 0,
        });

        CreatedPairing {
            secret,
            role,
            expires_at_unix_secs,
        }
    }

    /// Returns `true` if a non-expired pairing ticket is currently active.
    #[must_use]
    pub fn has_active_ticket(&self) -> bool {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(active) = guard.as_ref()
            && Instant::now() >= active.expires_at
        {
            *guard = None;
            return false;
        }
        guard.is_some()
    }

    /// Clears any active pairing ticket immediately.
    pub fn cancel(&self) {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = None;
    }

    /// Verifies `candidate_secret` in constant time against the active ticket.
    ///
    /// - Consumes (burns) the ticket on success and returns the granted [`Role`].
    /// - Invalidates the ticket immediately after [`MAX_PAIR_ATTEMPTS`] failed attempts.
    pub fn verify_and_consume(&self, candidate_secret: &[u8]) -> Result<Role, PairingError> {
        self.verify_and_consume_grant(candidate_secret)
            .map(|g| g.role)
    }

    /// Verifies `candidate_secret` in constant time and returns the full [`PairingGrant`].
    pub fn verify_and_consume_grant(
        &self,
        candidate_secret: &[u8],
    ) -> Result<PairingGrant, PairingError> {
        let mut guard = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(active) = guard.as_mut() else {
            return Err(PairingError::NoActiveTicket);
        };

        if Instant::now() >= active.expires_at {
            *guard = None;
            return Err(PairingError::Expired);
        }

        let candidate_hash = blake3::hash(candidate_secret);
        let hash_matches = bool::from(candidate_hash.as_bytes().ct_eq(&active.secret_hash));
        let len_matches = candidate_secret.len() == PAIR_SECRET_LEN;

        if hash_matches && len_matches {
            let grant = PairingGrant {
                role: active.role,
                ephemeral: active.ephemeral,
                session_ttl: active.session_ttl,
            };
            *guard = None;
            return Ok(grant);
        }

        active.failed_attempts += 1;
        if active.failed_attempts >= MAX_PAIR_ATTEMPTS {
            *guard = None;
            return Err(PairingError::Invalidated);
        }

        Err(PairingError::InvalidSecret {
            remaining_attempts: MAX_PAIR_ATTEMPTS - active.failed_attempts,
        })
    }
}
