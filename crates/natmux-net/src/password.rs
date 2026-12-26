//! Host password hashing (`Argon2id`), per-peer lockout enforcement, and password rotation.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use iroh::EndpointId;
use natmux_proto::Role;
use natmux_proto::constants::{MAX_PASSWORD_ATTEMPTS, PASSWORD_LOCKOUT_SECS};
use rand::RngCore;
use rand::rngs::OsRng;

use crate::config::{AclStore, HostConfig};
use crate::error::{NetError, PasswordError};

const SALT_BYTES_LEN: usize = 16;

/// Hashes a host password using `Argon2id` and a cryptographically random 128-bit salt.
pub fn hash_password(password: &str) -> Result<String, NetError> {
    if password.is_empty() {
        return Err(NetError::InvalidConfig {
            key: "password".to_owned(),
            reason: "host password must not be empty".to_owned(),
        });
    }
    let mut salt_bytes = [0u8; SALT_BYTES_LEN];
    OsRng.fill_bytes(&mut salt_bytes);
    let salt = SaltString::encode_b64(&salt_bytes).map_err(|err| NetError::InvalidConfig {
        key: "password".to_owned(),
        reason: format!("failed to encode salt: {err}"),
    })?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| NetError::InvalidConfig {
            key: "password".to_owned(),
            reason: format!("failed to hash password: {err}"),
        })?;
    Ok(hash.to_string())
}

/// Verifies `candidate` against a stored `Argon2id` PHC password hash.
pub fn verify_password(candidate: &str, phc_hash: &str) -> Result<bool, NetError> {
    let parsed = PasswordHash::new(phc_hash).map_err(|err| NetError::InvalidConfig {
        key: "password_hash".to_owned(),
        reason: format!("corrupted stored password hash: {err}"),
    })?;
    Ok(Argon2::default()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok())
}

/// Configures or rotates the host password, increments `password_gen`, and revokes
/// existing `AuthSource::Password` ACL entries.
pub fn set_host_password(
    cfg: &mut HostConfig,
    acl: &mut AclStore,
    password: &str,
    role: Role,
) -> Result<(u64, Vec<EndpointId>), NetError> {
    let hash = hash_password(password)?;
    cfg.password_hash = Some(hash);
    cfg.password_role = role;
    cfg.password_gen = cfg.password_gen.saturating_add(1);
    let revoked = acl.revoke_password_peers(Some(cfg.password_gen));
    Ok((cfg.password_gen, revoked))
}

/// Clears the host password, increments `password_gen`, and revokes all
/// `AuthSource::Password` ACL entries while keeping `Ticket` and `Account` peers intact.
pub fn clear_host_password(cfg: &mut HostConfig, acl: &mut AclStore) -> (u64, Vec<EndpointId>) {
    let was_set = cfg.password_hash.take().is_some();
    let revoked = acl.revoke_password_peers(None);
    if was_set || !revoked.is_empty() {
        cfg.password_gen = cfg.password_gen.saturating_add(1);
    }
    (cfg.password_gen, revoked)
}

#[derive(Debug, Clone, Default)]
struct AttemptState {
    failures: u32,
    locked_until: Option<Instant>,
}

/// Thread-safe per-peer password verification and brute-force lockout state.
#[derive(Debug)]
pub struct PasswordAuthManager {
    max_attempts: u32,
    lockout_duration: Duration,
    attempts: Mutex<HashMap<EndpointId, AttemptState>>,
}

impl Default for PasswordAuthManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordAuthManager {
    /// Creates a [`PasswordAuthManager`] using [`MAX_PASSWORD_ATTEMPTS`] and [`PASSWORD_LOCKOUT_SECS`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_attempts: MAX_PASSWORD_ATTEMPTS,
            lockout_duration: Duration::from_secs(PASSWORD_LOCKOUT_SECS),
            attempts: Mutex::new(HashMap::new()),
        }
    }

    /// Overrides the maximum consecutive failed attempts before lockout.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = max_attempts.max(1);
        self
    }

    /// Overrides the lockout window duration.
    #[must_use]
    pub fn with_lockout_duration(mut self, duration: Duration) -> Self {
        self.lockout_duration = duration;
        self
    }

    /// Clears all tracked failure and lockout records (for example after password rotation).
    pub fn clear_lockouts(&self) {
        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }

    /// Returns the remaining lockout duration for `peer` if currently locked out.
    #[must_use]
    pub fn remaining_lockout(&self, peer: &EndpointId) -> Option<Duration> {
        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = guard.get_mut(peer)?;
        let until = state.locked_until?;
        let now = Instant::now();
        if now < until {
            Some(until.duration_since(now))
        } else {
            state.failures = 0;
            state.locked_until = None;
            None
        }
    }

    /// Verifies a password authentication attempt for `peer` against `cfg`, enforcing lockout.
    pub fn verify_attempt(
        &self,
        peer: EndpointId,
        candidate: &str,
        cfg: &HostConfig,
    ) -> Result<(Role, u64), PasswordError> {
        let Some(phc_hash) = cfg.password_hash.as_deref() else {
            return Err(PasswordError::NotConfigured);
        };

        let now = Instant::now();
        {
            let mut guard = self
                .attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(state) = guard.get_mut(&peer)
                && let Some(until) = state.locked_until
            {
                if now < until {
                    return Err(PasswordError::LockedOut {
                        retry_after_secs: until.duration_since(now).as_secs().max(1),
                    });
                }
                state.failures = 0;
                state.locked_until = None;
            }
        }

        let valid = verify_password(candidate, phc_hash)
            .map_err(|err| PasswordError::InvalidStoredHash(err.to_string()))?;

        let mut guard = self
            .attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if valid {
            guard.remove(&peer);
            return Ok((cfg.password_role, cfg.password_gen));
        }

        let state = guard.entry(peer).or_default();
        state.failures = state.failures.saturating_add(1);
        if state.failures >= self.max_attempts {
            state.locked_until = Some(Instant::now() + self.lockout_duration);
            return Err(PasswordError::LockedOut {
                retry_after_secs: self.lockout_duration.as_secs().max(1),
            });
        }

        Err(PasswordError::InvalidPassword {
            remaining_attempts: self.max_attempts.saturating_sub(state.failures),
        })
    }
}
