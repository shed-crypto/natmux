//! Personal Ed25519 account identity (`account.key`), proof signing, and signed peer sync.

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointId, PublicKey, SecretKey, Signature};
use natmux_proto::constants::ACCOUNT_TOKEN_PREFIX;
use natmux_proto::wire::control::{AccountPeerRecord, AccountProof};

use crate::config::{ClientConfig, ConfigPaths, HostConfig, PeersStore, SavedPeer};
use crate::error::NetError;
use crate::keys::{generate_secret_key, load_key, save_key};

const ACCOUNT_TOKEN_VERSION: u8 = 1;
const ACCOUNT_CHECKSUM_LEN: usize = 4;
const ACCOUNT_PROOF_DOMAIN: &[u8] = b"natmux/v2/account-proof\0";
const ACCOUNT_PEER_DOMAIN: &[u8] = b"natmux/v2/account-peer\0";

/// Loaded personal master Ed25519 account identity (`account.key`).
#[derive(Debug, Clone)]
pub struct PersonalAccount {
    secret_key: SecretKey,
}

impl PersonalAccount {
    /// Wraps an existing Ed25519 [`SecretKey`] as a personal account identity.
    #[must_use]
    pub fn from_secret_key(secret_key: SecretKey) -> Self {
        Self { secret_key }
    }

    /// Returns the underlying Ed25519 public [`EndpointId`] identifying this account.
    #[must_use]
    pub fn account_id(&self) -> EndpointId {
        self.secret_key.public()
    }

    /// Returns the underlying Ed25519 [`SecretKey`].
    #[must_use]
    pub fn secret_key(&self) -> &SecretKey {
        &self.secret_key
    }

    /// Encodes the private account seed as an exportable `natmux-acc1...` token with checksum.
    #[must_use]
    pub fn export_token(&self) -> String {
        let mut buf = Vec::with_capacity(1 + 32 + ACCOUNT_CHECKSUM_LEN);
        buf.push(ACCOUNT_TOKEN_VERSION);
        buf.extend_from_slice(&self.secret_key.to_bytes());
        let checksum = blake3::hash(&buf);
        buf.extend_from_slice(&checksum.as_bytes()[..ACCOUNT_CHECKSUM_LEN]);
        let encoded = URL_SAFE_NO_PAD.encode(&buf);
        format!("{ACCOUNT_TOKEN_PREFIX}{encoded}")
    }

    /// Parses either a `natmux-acc1...` token or a >=12-word recovery phrase into a [`SecretKey`].
    pub fn parse_key_or_phrase(input: &str) -> Result<Self, NetError> {
        let trimmed = input.trim();
        if let Some(encoded) = trimmed.strip_prefix(ACCOUNT_TOKEN_PREFIX) {
            let raw = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|err| NetError::InvalidConfig {
                    key: "account_key".to_owned(),
                    reason: format!("invalid account token base64 payload: {err}"),
                })?;
            if raw.len() != 1 + 32 + ACCOUNT_CHECKSUM_LEN {
                return Err(NetError::InvalidConfig {
                    key: "account_key".to_owned(),
                    reason: "invalid account token payload length".to_owned(),
                });
            }
            let (body, tag) = raw.split_at(raw.len() - ACCOUNT_CHECKSUM_LEN);
            let expected = blake3::hash(body);
            if tag != &expected.as_bytes()[..ACCOUNT_CHECKSUM_LEN] {
                return Err(NetError::InvalidConfig {
                    key: "account_key".to_owned(),
                    reason: "account token checksum mismatch".to_owned(),
                });
            }
            if body[0] != ACCOUNT_TOKEN_VERSION {
                return Err(NetError::InvalidConfig {
                    key: "account_key".to_owned(),
                    reason: format!("unsupported account token version {}", body[0]),
                });
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&body[1..33]);
            return Ok(Self::from_secret_key(SecretKey::from_bytes(&seed)));
        }

        let words: Vec<String> = trimmed
            .split_whitespace()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        if words.len() < 12 {
            return Err(NetError::InvalidConfig {
                key: "account_key".to_owned(),
                reason: "expected `natmux-acc1...` token or a recovery phrase of at least 12 words"
                    .to_owned(),
            });
        }
        let normalized = words.join(" ");
        let seed = blake3::derive_key("natmux account phrase v1", normalized.as_bytes());
        Ok(Self::from_secret_key(SecretKey::from_bytes(&seed)))
    }

    /// Generates and persists a fresh `account.key` in `paths` and records `account_id` in configs.
    pub fn init(paths: &ConfigPaths) -> Result<(Self, String), NetError> {
        paths.ensure_dir()?;
        if paths.account_key().exists() {
            return Err(NetError::InvalidConfig {
                key: "account".to_owned(),
                reason: "account is already initialized; run `natmux account logout` first"
                    .to_owned(),
            });
        }
        let account = Self::from_secret_key(generate_secret_key());
        save_key(&paths.account_key(), &account.secret_key)?;
        set_account_id_in_configs(paths, Some(account.account_id().to_string()))?;
        let token = account.export_token();
        Ok((account, token))
    }

    /// Imports an existing `natmux-acc1...` token or recovery phrase into `paths`.
    pub fn login(paths: &ConfigPaths, key_or_phrase: &str) -> Result<Self, NetError> {
        paths.ensure_dir()?;
        let account = Self::parse_key_or_phrase(key_or_phrase)?;
        save_key(&paths.account_key(), &account.secret_key)?;
        set_account_id_in_configs(paths, Some(account.account_id().to_string()))?;
        Ok(account)
    }

    /// Loads `account.key` if present on disk, returning `Ok(None)` when not configured.
    pub fn load(paths: &ConfigPaths) -> Result<Option<Self>, NetError> {
        let key_path = paths.account_key();
        if !key_path.exists() {
            return Ok(None);
        }
        let secret_key = load_key(&key_path)?;
        Ok(Some(Self::from_secret_key(secret_key)))
    }

    /// Removes `account.key` and clears `account_id` from local host and client configs.
    pub fn logout(paths: &ConfigPaths) -> Result<(), NetError> {
        let key_path = paths.account_key();
        if key_path.exists() {
            std::fs::remove_file(&key_path).map_err(|source| NetError::Io {
                path: key_path,
                source,
            })?;
        }
        set_account_id_in_configs(paths, None)?;
        Ok(())
    }

    /// Signs a proof binding `client_id` and `host_id` under this personal account key.
    #[must_use]
    pub fn sign_proof(&self, client_id: &EndpointId, host_id: &EndpointId) -> AccountProof {
        let msg = proof_signing_bytes(client_id, host_id);
        let sig = self.secret_key.sign(&msg);
        AccountProof {
            account_pubkey: self.secret_key.public().as_bytes().to_vec(),
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Signs a saved peer address record for synchronization across devices in this account.
    #[must_use]
    pub fn sign_peer_record(
        &self,
        name: &str,
        peer: &SavedPeer,
        updated_at_unix_secs: u64,
    ) -> AccountPeerRecord {
        let direct_addrs: Vec<String> = peer.direct_addrs.iter().map(ToString::to_string).collect();
        let endpoint_id = peer.endpoint_id.to_string();
        let payload = peer_record_signing_bytes(
            name,
            &endpoint_id,
            peer.relay_url.as_deref(),
            &direct_addrs,
            updated_at_unix_secs,
        );
        let sig = self.secret_key.sign(&payload);
        AccountPeerRecord {
            name: name.to_owned(),
            endpoint_id,
            relay_url: peer.relay_url.clone(),
            direct_addrs,
            updated_at_unix_secs,
            signature: sig.to_bytes().to_vec(),
        }
    }

    /// Exports all peers marked `account_synced` in `store` as signed [`AccountPeerRecord`] entries.
    #[must_use]
    pub fn export_synced_peers(&self, store: &PeersStore) -> Vec<AccountPeerRecord> {
        let fallback_now = unix_now_secs();
        store
            .peers
            .iter()
            .filter(|(_, peer)| peer.account_synced)
            .map(|(name, peer)| {
                self.sign_peer_record(
                    name,
                    peer,
                    peer.updated_at_unix_secs.unwrap_or(fallback_now),
                )
            })
            .collect()
    }
}

/// Verifies an [`AccountProof`] over `client_id || host_id` and returns the signer's account [`EndpointId`].
pub fn verify_account_proof(
    proof: &AccountProof,
    client_id: &EndpointId,
    host_id: &EndpointId,
) -> Result<EndpointId, NetError> {
    let pubkey_bytes: [u8; 32] =
        proof
            .account_pubkey
            .as_slice()
            .try_into()
            .map_err(|_| NetError::RemoteRejected {
                code: natmux_proto::ErrorCode::Unauthorized,
                message: "invalid account public key length".to_owned(),
            })?;
    let account_id =
        PublicKey::from_bytes(&pubkey_bytes).map_err(|err| NetError::RemoteRejected {
            code: natmux_proto::ErrorCode::Unauthorized,
            message: format!("invalid account public key: {err}"),
        })?;
    let sig_bytes: [u8; 64] =
        proof
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetError::RemoteRejected {
                code: natmux_proto::ErrorCode::Unauthorized,
                message: "invalid account proof signature length".to_owned(),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = proof_signing_bytes(client_id, host_id);
    account_id
        .verify(&msg, &signature)
        .map_err(|err| NetError::RemoteRejected {
            code: natmux_proto::ErrorCode::Unauthorized,
            message: format!("invalid account signature proof: {err}"),
        })?;
    Ok(account_id)
}

/// Verifies a signed [`AccountPeerRecord`] against `account_id` and parses its [`SavedPeer`].
pub fn verify_peer_record(
    record: &AccountPeerRecord,
    account_id: &EndpointId,
) -> Result<(String, SavedPeer, u64), NetError> {
    let sig_bytes: [u8; 64] =
        record
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| NetError::InvalidConfig {
                key: "account_peers".to_owned(),
                reason: format!("invalid signature length on peer record `{}`", record.name),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);
    let payload = peer_record_signing_bytes(
        &record.name,
        &record.endpoint_id,
        record.relay_url.as_deref(),
        &record.direct_addrs,
        record.updated_at_unix_secs,
    );
    account_id
        .verify(&payload, &signature)
        .map_err(|err| NetError::InvalidConfig {
            key: "account_peers".to_owned(),
            reason: format!("invalid signature on account peer `{}`: {err}", record.name),
        })?;

    let endpoint_id: EndpointId =
        record
            .endpoint_id
            .parse()
            .map_err(|err| NetError::InvalidConfig {
                key: "account_peers".to_owned(),
                reason: format!("invalid endpoint id `{}`: {err}", record.endpoint_id),
            })?;
    let mut direct_addrs = Vec::with_capacity(record.direct_addrs.len());
    for raw in &record.direct_addrs {
        let addr: SocketAddr = raw.parse().map_err(|err| NetError::InvalidConfig {
            key: "account_peers".to_owned(),
            reason: format!("invalid direct socket address `{raw}`: {err}"),
        })?;
        direct_addrs.push(addr);
    }

    let peer = SavedPeer {
        endpoint_id,
        relay_url: record.relay_url.clone(),
        direct_addrs,
        updated_at_unix_secs: Some(record.updated_at_unix_secs),
        account_synced: true,
    };
    Ok((record.name.clone(), peer, record.updated_at_unix_secs))
}

/// Verifies incoming signed [`AccountPeerRecord`]s and merges newer entries into `local`.
///
/// Returns the number of peers added or updated.
pub fn merge_account_peers(
    account_id: &EndpointId,
    local: &mut PeersStore,
    incoming: &[AccountPeerRecord],
) -> Result<usize, NetError> {
    let mut changed = 0usize;
    for record in incoming {
        let (remote_name, parsed_peer, remote_ts) = verify_peer_record(record, account_id)?;

        let existing_key = local
            .peers
            .iter()
            .find(|(_, p)| p.endpoint_id == parsed_peer.endpoint_id)
            .map(|(k, _)| k.clone());

        if let Some(key) = existing_key {
            let current = local.peers.get_mut(&key).expect("existing peer key");
            let local_ts = current.updated_at_unix_secs.unwrap_or(0);
            if remote_ts > local_ts
                || (remote_ts == local_ts
                    && !parsed_peer.direct_addrs.is_empty()
                    && current.direct_addrs.is_empty())
            {
                current.relay_url = parsed_peer.relay_url;
                current.direct_addrs = parsed_peer.direct_addrs;
                current.updated_at_unix_secs = Some(remote_ts);
                current.account_synced = true;
                changed += 1;
            }
        } else {
            let alias = unique_peer_alias(local, &remote_name);
            local.upsert(alias, parsed_peer);
            changed += 1;
        }
    }
    Ok(changed)
}

fn unique_peer_alias(store: &PeersStore, base: &str) -> String {
    let sanitized = if base.trim().is_empty() {
        "host"
    } else {
        base.trim()
    };
    if !store.peers.contains_key(sanitized) {
        return sanitized.to_owned();
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{sanitized}-{suffix}");
        if !store.peers.contains_key(&candidate) {
            return candidate;
        }
        suffix += 1;
    }
}

fn set_account_id_in_configs(
    paths: &ConfigPaths,
    account_id: Option<String>,
) -> Result<(), NetError> {
    if paths.host_config().exists() {
        let mut host_cfg = HostConfig::load_or_init(&paths.host_config())?;
        host_cfg.account_id.clone_from(&account_id);
        host_cfg.save(&paths.host_config())?;
    }
    if paths.client_config().exists() {
        let mut client_cfg = ClientConfig::load_or_init(&paths.client_config())?;
        client_cfg.account_id = account_id;
        client_cfg.save(&paths.client_config())?;
    }
    Ok(())
}

fn proof_signing_bytes(client_id: &EndpointId, host_id: &EndpointId) -> Vec<u8> {
    let mut out = Vec::with_capacity(ACCOUNT_PROOF_DOMAIN.len() + 64);
    out.extend_from_slice(ACCOUNT_PROOF_DOMAIN);
    out.extend_from_slice(client_id.as_bytes());
    out.extend_from_slice(host_id.as_bytes());
    out
}

fn peer_record_signing_bytes(
    name: &str,
    endpoint_id: &str,
    relay_url: Option<&str>,
    direct_addrs: &[String],
    updated_at_unix_secs: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ACCOUNT_PEER_DOMAIN.len() + 128);
    out.extend_from_slice(ACCOUNT_PEER_DOMAIN);
    push_len_prefixed(&mut out, name.as_bytes());
    push_len_prefixed(&mut out, endpoint_id.as_bytes());
    match relay_url {
        Some(url) => {
            out.push(1);
            push_len_prefixed(&mut out, url.as_bytes());
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(direct_addrs.len() as u32).to_le_bytes());
    for addr in direct_addrs {
        push_len_prefixed(&mut out, addr.as_bytes());
    }
    out.extend_from_slice(&updated_at_unix_secs.to_le_bytes());
    out
}

fn push_len_prefixed(dst: &mut Vec<u8>, bytes: &[u8]) {
    dst.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    dst.extend_from_slice(bytes);
}

#[must_use]
pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
