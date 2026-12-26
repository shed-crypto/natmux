//! Reverse support invite tokens (`natmux-sup1...`), short numeric codes, zero-knowledge
//! encrypted rendezvous envelopes, and minimal HTTP/1.1 rendezvous server/client.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::Argon2;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use natmux_proto::Role;
use natmux_proto::constants::{
    DEFAULT_SUPPORT_OFFER_TTL_SECS, PAIR_SECRET_LEN, SUPPORT_INVITE_PREFIX, SUPPORT_OFFER_TAG_LEN,
};
use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::error::NetError;

const INVITE_VERSION: u8 = 1;
const CHECKSUM_LEN: usize = 4;
const RV_VERSION: u8 = 1;
const RV_SALT_LEN: usize = 16;
const RV_MAC_LEN: usize = 32;
const RV_MAX_BODY_BYTES: usize = 16 * 1024;
const RV_MAX_ENTRIES: usize = 1024;
const RV_CLIENT_TIMEOUT: Duration = Duration::from_secs(10);
const RV_SERVER_IO_TIMEOUT: Duration = Duration::from_secs(10);
const RV_SLOT_SALT: &[u8; 16] = b"natmux-rv-slotv2";

/// Self-contained reverse support invite token (`natmux-sup1...`) allowing a client PC to
/// dial out to an operator/bot without modifying `acl.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportInvite {
    /// Target operator/bot Ed25519 identity.
    pub operator_endpoint_id: EndpointId,
    /// Optional relay URL hint for dialing the operator.
    pub relay_url: Option<RelayUrl>,
    /// Direct socket address hints (omitted when operator enables `relay_only`).
    pub direct_addrs: Vec<SocketAddr>,
    /// Single-use 128-bit secret used to route and authenticate the reverse connection.
    pub offer_secret: [u8; PAIR_SECRET_LEN],
    /// Role requested by the operator for this ephemeral session.
    pub role: Role,
    /// Optional maximum connected session duration in seconds.
    pub session_ttl_secs: Option<u64>,
    /// Human-readable ticket or request label shown in the client consent prompt.
    pub label: String,
}

impl SupportInvite {
    /// Encodes this invite into a `natmux-sup1...` string protected by a truncated BLAKE3 checksum.
    pub fn encode(&self) -> Result<String, NetError> {
        let mut buf = Vec::with_capacity(96 + self.label.len());
        buf.push(INVITE_VERSION);
        buf.extend_from_slice(self.operator_endpoint_id.as_bytes());
        buf.extend_from_slice(&self.offer_secret);

        let role_bytes = self.role.as_str().as_bytes();
        let role_len = u8::try_from(role_bytes.len())
            .map_err(|_| NetError::InvalidTicket("role name exceeds 255 bytes".to_owned()))?;
        buf.push(role_len);
        buf.extend_from_slice(role_bytes);

        match self.session_ttl_secs {
            Some(secs) => {
                buf.push(1);
                buf.extend_from_slice(&secs.to_le_bytes());
            }
            None => buf.push(0),
        }

        let label_bytes = self.label.as_bytes();
        let label_len = u16::try_from(label_bytes.len())
            .map_err(|_| NetError::InvalidTicket("support label exceeds 65535 bytes".to_owned()))?;
        buf.extend_from_slice(&label_len.to_le_bytes());
        buf.extend_from_slice(label_bytes);

        match &self.relay_url {
            Some(url) => {
                let url_str = url.as_str();
                let url_len = u16::try_from(url_str.len()).map_err(|_| {
                    NetError::InvalidTicket("relay URL exceeds 65535 bytes".to_owned())
                })?;
                buf.extend_from_slice(&url_len.to_le_bytes());
                buf.extend_from_slice(url_str.as_bytes());
            }
            None => buf.extend_from_slice(&0u16.to_le_bytes()),
        }

        let addr_count = u16::try_from(self.direct_addrs.len())
            .map_err(|_| NetError::InvalidTicket("too many direct addresses".to_owned()))?;
        buf.extend_from_slice(&addr_count.to_le_bytes());
        for addr in &self.direct_addrs {
            match addr {
                SocketAddr::V4(v4) => {
                    buf.push(4);
                    buf.extend_from_slice(&v4.ip().octets());
                    buf.extend_from_slice(&v4.port().to_le_bytes());
                }
                SocketAddr::V6(v6) => {
                    buf.push(6);
                    buf.extend_from_slice(&v6.ip().octets());
                    buf.extend_from_slice(&v6.port().to_le_bytes());
                }
            }
        }

        let checksum = blake3::hash(&buf);
        buf.extend_from_slice(&checksum.as_bytes()[..CHECKSUM_LEN]);
        Ok(format!(
            "{SUPPORT_INVITE_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(&buf)
        ))
    }

    /// Parses and validates a `natmux-sup1...` invite token string.
    pub fn decode(raw_token: &str) -> Result<Self, NetError> {
        let trimmed = raw_token.trim();
        let Some(encoded) = trimmed.strip_prefix(SUPPORT_INVITE_PREFIX) else {
            return Err(NetError::InvalidTicket(format!(
                "support invite must start with `{SUPPORT_INVITE_PREFIX}`"
            )));
        };

        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| NetError::InvalidTicket(format!("invalid base64 invite payload: {e}")))?;
        if raw.len() < 1 + 32 + PAIR_SECRET_LEN + 1 + 1 + 2 + 2 + 2 + CHECKSUM_LEN {
            return Err(NetError::InvalidTicket(
                "support invite payload too short".to_owned(),
            ));
        }

        let (body, tag) = raw.split_at(raw.len() - CHECKSUM_LEN);
        let expected_tag = blake3::hash(body);
        if tag != &expected_tag.as_bytes()[..CHECKSUM_LEN] {
            return Err(NetError::InvalidTicket(
                "support invite checksum mismatch".to_owned(),
            ));
        }

        let mut cursor = body;
        let version = read_u8(&mut cursor)?;
        if version != INVITE_VERSION {
            return Err(NetError::InvalidTicket(format!(
                "unsupported support invite version {version}"
            )));
        }

        let id_bytes: [u8; 32] = read_array(&mut cursor)?;
        let operator_endpoint_id = EndpointId::from_bytes(&id_bytes)
            .map_err(|e| NetError::InvalidTicket(format!("invalid operator endpoint id: {e}")))?;
        let offer_secret: [u8; PAIR_SECRET_LEN] = read_array(&mut cursor)?;

        let role_len = usize::from(read_u8(&mut cursor)?);
        let role_str = std::str::from_utf8(read_slice(&mut cursor, role_len)?)
            .map_err(|e| NetError::InvalidTicket(format!("invalid UTF-8 role: {e}")))?;
        let role: Role = role_str
            .parse()
            .map_err(|e| NetError::InvalidTicket(format!("invalid role `{role_str}`: {e}")))?;

        let has_ttl = read_u8(&mut cursor)?;
        let session_ttl_secs = match has_ttl {
            0 => None,
            1 => {
                let bytes: [u8; 8] = read_array(&mut cursor)?;
                Some(u64::from_le_bytes(bytes))
            }
            other => {
                return Err(NetError::InvalidTicket(format!(
                    "invalid session_ttl flag {other}"
                )));
            }
        };

        let label_len = usize::from(read_u16_le(&mut cursor)?);
        let label = std::str::from_utf8(read_slice(&mut cursor, label_len)?)
            .map_err(|e| NetError::InvalidTicket(format!("invalid UTF-8 label: {e}")))?
            .to_owned();

        let relay_len = usize::from(read_u16_le(&mut cursor)?);
        let relay_url = if relay_len == 0 {
            None
        } else {
            let url_str = std::str::from_utf8(read_slice(&mut cursor, relay_len)?)
                .map_err(|e| NetError::InvalidTicket(format!("invalid UTF-8 relay URL: {e}")))?;
            let parsed: RelayUrl = url_str
                .parse()
                .map_err(|e| NetError::InvalidTicket(format!("invalid relay URL: {e}")))?;
            Some(parsed)
        };

        let addr_count = usize::from(read_u16_le(&mut cursor)?);
        let mut direct_addrs = Vec::with_capacity(addr_count);
        for _ in 0..addr_count {
            let family = read_u8(&mut cursor)?;
            let addr = match family {
                4 => {
                    let octets: [u8; 4] = read_array(&mut cursor)?;
                    let port = read_u16_le(&mut cursor)?;
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port))
                }
                6 => {
                    let octets: [u8; 16] = read_array(&mut cursor)?;
                    let port = read_u16_le(&mut cursor)?;
                    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
                }
                other => {
                    return Err(NetError::InvalidTicket(format!(
                        "unknown address family tag {other}"
                    )));
                }
            };
            direct_addrs.push(addr);
        }

        if !cursor.is_empty() {
            return Err(NetError::InvalidTicket(
                "unexpected trailing bytes in support invite".to_owned(),
            ));
        }

        Ok(Self {
            operator_endpoint_id,
            relay_url,
            direct_addrs,
            offer_secret,
            role,
            session_ttl_secs,
            label,
        })
    }

    /// Converts the operator identity and address hints into an `iroh::EndpointAddr`.
    #[must_use]
    pub fn to_endpoint_addr(&self) -> EndpointAddr {
        let mut addrs = Vec::with_capacity(self.direct_addrs.len() + 1);
        if let Some(relay) = &self.relay_url {
            addrs.push(TransportAddr::Relay(relay.clone()));
        }
        for sock in &self.direct_addrs {
            if !sock.ip().is_unspecified() {
                addrs.push(TransportAddr::Ip(*sock));
            }
        }
        EndpointAddr::from_parts(self.operator_endpoint_id, addrs)
    }

    /// Computes the opaque routing tag sent on the `StreamType::Support` uni-stream.
    #[must_use]
    pub fn offer_tag(&self) -> [u8; SUPPORT_OFFER_TAG_LEN] {
        compute_support_offer_tag(&self.offer_secret)
    }
}

/// Derives the 16-byte opaque offer routing tag from a 128-bit `offer_secret`.
#[must_use]
pub fn compute_support_offer_tag(
    offer_secret: &[u8; PAIR_SECRET_LEN],
) -> [u8; SUPPORT_OFFER_TAG_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"natmux-support-offer-tag-v1");
    hasher.update(offer_secret);
    let digest = hasher.finalize();
    let mut tag = [0u8; SUPPORT_OFFER_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..SUPPORT_OFFER_TAG_LEN]);
    tag
}

/// Generates a random 6-digit human-friendly short code formatted as `XXX-XXX`.
#[must_use]
pub fn generate_short_code() -> String {
    let mut raw = [0u8; 4];
    OsRng.fill_bytes(&mut raw);
    let value = u32::from_le_bytes(raw) % 1_000_000;
    format!("{:03}-{:03}", value / 1000, value % 1000)
}

/// Normalizes a short numeric code by stripping spaces/dashes and validating 6..=9 ASCII digits.
pub fn normalize_short_code(raw: &str) -> Result<String, NetError> {
    let digits: String = raw
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t' | '\r' | '\n'))
        .collect();
    if !(6..=9).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetError::InvalidTicket(
            "short code must contain 6 to 9 digits (e.g. 482-917)".to_owned(),
        ));
    }
    Ok(digits)
}

/// Formats a normalized 6-digit code as `XXX-XXX`, or inserts dashes every 3 digits.
#[must_use]
pub fn format_short_code(normalized: &str) -> String {
    let mut out = String::with_capacity(normalized.len() + 2);
    for (i, ch) in normalized.chars().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push('-');
        }
        out.push(ch);
    }
    out
}

/// Returns `true` if `raw` parses as a valid 6..=9 digit short support code.
#[must_use]
pub fn is_short_code(raw: &str) -> bool {
    normalize_short_code(raw).is_ok()
}

/// Derives the opaque rendezvous slot ID (32 hex chars) from a normalized short code using
/// Argon2id with a fixed domain-separation salt to resist offline rainbow-table recovery.
#[must_use]
pub fn rendezvous_slot_id(normalized_code: &str) -> String {
    let mut raw_id = [0u8; 16];
    if Argon2::default()
        .hash_password_into(normalized_code.as_bytes(), RV_SLOT_SALT, &mut raw_id)
        .is_err()
    {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RV_SLOT_SALT);
        hasher.update(normalized_code.as_bytes());
        raw_id.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    }
    let mut out = String::with_capacity(32);
    for byte in &raw_id {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Encrypts `plaintext` into a zero-knowledge rendezvous envelope using Argon2id + BLAKE3 XOF + MAC.
pub fn encrypt_rendezvous_payload(
    normalized_code: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, NetError> {
    let code = normalize_short_code(normalized_code)?;
    let mut salt = [0u8; RV_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let (enc_key, mac_key) = derive_rv_keys(&code, &salt)?;

    let mut ciphertext = vec![0u8; plaintext.len()];
    apply_keystream(&enc_key, &salt, plaintext, &mut ciphertext);

    let mut envelope = Vec::with_capacity(1 + RV_SALT_LEN + ciphertext.len() + RV_MAC_LEN);
    envelope.push(RV_VERSION);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&ciphertext);

    let mac = compute_rv_mac(&mac_key, &envelope);
    envelope.extend_from_slice(&mac);
    Ok(envelope)
}

/// Verifies and decrypts a zero-knowledge rendezvous envelope using the matching short code.
pub fn decrypt_rendezvous_payload(
    normalized_code: &str,
    envelope: &[u8],
) -> Result<Vec<u8>, NetError> {
    let code = normalize_short_code(normalized_code)?;
    if envelope.len() < 1 + RV_SALT_LEN + RV_MAC_LEN {
        return Err(NetError::InvalidTicket(
            "rendezvous payload too short".to_owned(),
        ));
    }
    if envelope[0] != RV_VERSION {
        return Err(NetError::InvalidTicket(format!(
            "unsupported rendezvous envelope version {}",
            envelope[0]
        )));
    }
    let (body, mac_bytes) = envelope.split_at(envelope.len() - RV_MAC_LEN);
    let salt: [u8; RV_SALT_LEN] = body[1..1 + RV_SALT_LEN]
        .try_into()
        .map_err(|_| NetError::InvalidTicket("invalid rendezvous salt".to_owned()))?;
    let (enc_key, mac_key) = derive_rv_keys(&code, &salt)?;
    let expected_mac = compute_rv_mac(&mac_key, body);
    if !bool::from(mac_bytes.ct_eq(&expected_mac)) {
        return Err(NetError::InvalidTicket(
            "invalid short code or corrupted rendezvous payload".to_owned(),
        ));
    }

    let ciphertext = &body[1 + RV_SALT_LEN..];
    let mut plaintext = vec![0u8; ciphertext.len()];
    apply_keystream(&enc_key, &salt, ciphertext, &mut plaintext);
    Ok(plaintext)
}

fn derive_rv_keys(code: &str, salt: &[u8; RV_SALT_LEN]) -> Result<([u8; 32], [u8; 32]), NetError> {
    let mut derived = [0u8; 64];
    Argon2::default()
        .hash_password_into(code.as_bytes(), salt, &mut derived)
        .map_err(|e| NetError::InvalidTicket(format!("argon2 key derivation failed: {e}")))?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&derived[..32]);
    mac_key.copy_from_slice(&derived[32..]);
    Ok((enc_key, mac_key))
}

fn apply_keystream(enc_key: &[u8; 32], salt: &[u8; RV_SALT_LEN], input: &[u8], output: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(enc_key);
    hasher.update(b"natmux-rv-stream-v1");
    hasher.update(salt);
    let mut reader = hasher.finalize_xof();
    let mut stream = vec![0u8; input.len()];
    reader.fill(&mut stream);
    for ((out, inp), key_byte) in output.iter_mut().zip(input.iter()).zip(stream.iter()) {
        *out = inp ^ key_byte;
    }
}

fn compute_rv_mac(mac_key: &[u8; 32], body: &[u8]) -> [u8; RV_MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(b"natmux-rv-mac-v1");
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

struct SlotEntry {
    body: Vec<u8>,
    expires_at: Instant,
}

/// Minimal in-memory HTTP/1.1 zero-knowledge rendezvous server storing encrypted invite envelopes.
pub struct RendezvousServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    slots: Arc<Mutex<HashMap<String, SlotEntry>>>,
}

impl RendezvousServer {
    /// Binds a new [`RendezvousServer`] on `bind_addr`.
    pub async fn bind(bind_addr: SocketAddr) -> Result<Self, NetError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| NetError::Io {
                path: std::path::PathBuf::from("rendezvous:bind"),
                source: e,
            })?;
        let local_addr = listener.local_addr().map_err(|e| NetError::Io {
            path: std::path::PathBuf::from("rendezvous:local_addr"),
            source: e,
        })?;
        Ok(Self {
            listener,
            local_addr,
            slots: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Returns the bound local socket address of this server.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves HTTP/1.1 rendezvous requests until `shutdown_rx` becomes `true`.
    pub async fn serve(self, mut shutdown_rx: watch::Receiver<bool>) -> Result<(), NetError> {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let slots = Arc::clone(&self.slots);
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            RV_SERVER_IO_TIMEOUT,
                            handle_rv_conn(stream, slots),
                        )
                        .await;
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_rv_conn(
    mut stream: TcpStream,
    slots: Arc<Mutex<HashMap<String, SlotEntry>>>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 8192 {
            return write_http_response(&mut stream, 431, "Header Too Large", b"").await;
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return write_http_response(&mut stream, 400, "Bad Request", b"").await;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method_s), Some(target_s)) = (parts.next(), parts.next()) else {
        return write_http_response(&mut stream, 400, "Bad Request", b"").await;
    };
    let method = method_s.to_owned();
    let target = target_s.to_owned();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = val.trim().parse().unwrap_or(0);
        }
    }
    if content_len > RV_MAX_BODY_BYTES {
        return write_http_response(&mut stream, 413, "Payload Too Large", b"").await;
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > body_start + RV_MAX_BODY_BYTES {
            return write_http_response(&mut stream, 413, "Payload Too Large", b"").await;
        }
    }
    let body = if buf.len() >= body_start + content_len {
        &buf[body_start..body_start + content_len]
    } else {
        return write_http_response(&mut stream, 400, "Bad Request", b"").await;
    };

    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    if path == "/health" && method == "GET" {
        return write_http_response(&mut stream, 200, "OK", b"ok").await;
    }
    let Some(slot_id) = path.strip_prefix("/v1/slots/") else {
        return write_http_response(&mut stream, 404, "Not Found", b"").await;
    };
    if slot_id.is_empty() || slot_id.len() > 64 || !slot_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return write_http_response(&mut stream, 400, "Bad Request", b"").await;
    }

    match method.as_str() {
        "PUT" => {
            let ttl_secs = parse_query_param(query, "ttl")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(DEFAULT_SUPPORT_OFFER_TTL_SECS)
                .clamp(1, DEFAULT_SUPPORT_OFFER_TTL_SECS);
            let now = Instant::now();
            let status = {
                let mut map = slots
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.retain(|_, v| v.expires_at > now);
                if map.contains_key(slot_id) {
                    409
                } else if map.len() >= RV_MAX_ENTRIES {
                    503
                } else {
                    map.insert(
                        slot_id.to_owned(),
                        SlotEntry {
                            body: body.to_vec(),
                            expires_at: now + Duration::from_secs(ttl_secs),
                        },
                    );
                    201
                }
            };
            match status {
                409 => write_http_response(&mut stream, 409, "Conflict", b"").await,
                503 => write_http_response(&mut stream, 503, "Service Unavailable", b"").await,
                _ => write_http_response(&mut stream, 201, "Created", b"").await,
            }
        }
        "GET" => {
            let peek = parse_query_param(query, "peek").is_some_and(|v| v == "1" || v == "true");
            let now = Instant::now();
            let found = {
                let mut map = slots
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.retain(|_, v| v.expires_at > now);
                if peek {
                    map.get(slot_id).map(|entry| entry.body.clone())
                } else {
                    map.remove(slot_id).map(|entry| entry.body)
                }
            };
            match found {
                Some(payload) => write_http_response(&mut stream, 200, "OK", &payload).await,
                None => write_http_response(&mut stream, 404, "Not Found", b"").await,
            }
        }
        "DELETE" => {
            {
                let mut map = slots
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.remove(slot_id);
            }
            write_http_response(&mut stream, 204, "No Content", b"").await
        }
        _ => write_http_response(&mut stream, 405, "Method Not Allowed", b"").await,
    }
}

/// Encrypts and uploads an invite payload to a `RendezvousServer` under `short_code`.
pub async fn rendezvous_put(
    base_url: &str,
    short_code: &str,
    plaintext: &[u8],
    ttl_secs: u64,
) -> Result<(), NetError> {
    let code = normalize_short_code(short_code)?;
    let slot = rendezvous_slot_id(&code);
    let envelope = encrypt_rendezvous_payload(&code, plaintext)?;
    let (host_port, prefix) = parse_http_base_url(base_url)?;
    let path = format!("{prefix}/v1/slots/{slot}?ttl={ttl_secs}");
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        envelope.len()
    );
    let (status, _) = http_roundtrip(&host_port, req.as_bytes(), &envelope).await?;
    if !(200..300).contains(&status) {
        return Err(NetError::InvalidTicket(format!(
            "rendezvous PUT failed with HTTP {status}"
        )));
    }
    Ok(())
}

/// Fetches and decrypts an invite payload from a `RendezvousServer` using `short_code`.
///
/// When `peek` is `true`, the server keeps the slot intact so a user can preview consent
/// before committing to the session.
pub async fn rendezvous_get(
    base_url: &str,
    short_code: &str,
    peek: bool,
) -> Result<Vec<u8>, NetError> {
    let code = normalize_short_code(short_code)?;
    let slot = rendezvous_slot_id(&code);
    let (host_port, prefix) = parse_http_base_url(base_url)?;
    let suffix = if peek { "?peek=1" } else { "" };
    let path = format!("{prefix}/v1/slots/{slot}{suffix}");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    let (status, body) = http_roundtrip(&host_port, req.as_bytes(), &[]).await?;
    if status == 404 {
        return Err(NetError::InvalidTicket(
            "support code not found or already used/expired".to_owned(),
        ));
    }
    if status != 200 {
        return Err(NetError::InvalidTicket(format!(
            "rendezvous GET failed with HTTP {status}"
        )));
    }
    decrypt_rendezvous_payload(&code, &body)
}

fn parse_http_base_url(base_url: &str) -> Result<(String, String), NetError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        NetError::InvalidTicket(format!(
            "unsupported rendezvous URL `{trimmed}` (expected http://host:port)"
        ))
    })?;
    let (host_port, prefix) = match rest.split_once('/') {
        Some((hp, path)) => (hp.to_owned(), format!("/{path}")),
        None => (rest.to_owned(), String::new()),
    };
    if host_port.is_empty() {
        return Err(NetError::InvalidTicket(
            "missing rendezvous host".to_owned(),
        ));
    }
    Ok((host_port, prefix))
}

async fn http_roundtrip(
    host_port: &str,
    headers: &[u8],
    body: &[u8],
) -> Result<(u16, Vec<u8>), NetError> {
    let mut stream = tokio::time::timeout(RV_CLIENT_TIMEOUT, TcpStream::connect(host_port))
        .await
        .map_err(|_| NetError::Timeout(RV_CLIENT_TIMEOUT))?
        .map_err(|e| NetError::Io {
            path: std::path::PathBuf::from("rendezvous:connect"),
            source: e,
        })?;
    stream.write_all(headers).await.map_err(|e| NetError::Io {
        path: std::path::PathBuf::from("rendezvous:write_headers"),
        source: e,
    })?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|e| NetError::Io {
            path: std::path::PathBuf::from("rendezvous:write_body"),
            source: e,
        })?;
    }
    stream.flush().await.map_err(|e| NetError::Io {
        path: std::path::PathBuf::from("rendezvous:flush"),
        source: e,
    })?;

    let mut resp = Vec::new();
    tokio::time::timeout(RV_CLIENT_TIMEOUT, stream.read_to_end(&mut resp))
        .await
        .map_err(|_| NetError::Timeout(RV_CLIENT_TIMEOUT))?
        .map_err(|e| NetError::Io {
            path: std::path::PathBuf::from("rendezvous:read"),
            source: e,
        })?;

    let header_end = find_header_end(&resp).ok_or_else(|| {
        NetError::InvalidTicket("malformed HTTP response from rendezvous server".to_owned())
    })?;
    let head = std::str::from_utf8(&resp[..header_end]).unwrap_or("");
    let status_line = head.lines().next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status, resp[header_end + 4..].to_vec()))
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, "1"));
        (k == key).then_some(v)
    })
}

fn read_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], NetError> {
    if cursor.len() < len {
        return Err(NetError::InvalidTicket(
            "truncated support invite payload".to_owned(),
        ));
    }
    let (head, rest) = cursor.split_at(len);
    *cursor = rest;
    Ok(head)
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8, NetError> {
    Ok(read_slice(cursor, 1)?[0])
}

fn read_u16_le(cursor: &mut &[u8]) -> Result<u16, NetError> {
    let bytes: [u8; 2] = read_array(cursor)?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_array<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], NetError> {
    let slice = read_slice(cursor, N)?;
    slice
        .try_into()
        .map_err(|_| NetError::InvalidTicket("truncated fixed field".to_owned()))
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    #[test]
    fn support_invite_roundtrip_and_tamper_rejected() {
        let key = SecretKey::generate();
        let invite = SupportInvite {
            operator_endpoint_id: key.public(),
            relay_url: Some("https://use1-1.relay.n0.iroh.link./".parse().unwrap()),
            direct_addrs: vec!["127.0.0.1:47800".parse().unwrap()],
            offer_secret: [0x42; PAIR_SECRET_LEN],
            role: Role::Diagnostic,
            session_ttl_secs: Some(3600),
            label: "Ticket #1042".to_owned(),
        };
        let encoded = invite.encode().unwrap();
        assert!(encoded.starts_with(SUPPORT_INVITE_PREFIX));
        let decoded = SupportInvite::decode(&encoded).unwrap();
        assert_eq!(decoded, invite);
        assert_eq!(decoded.offer_tag(), invite.offer_tag());

        let mut tampered = encoded.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(SupportInvite::decode(&tampered).is_err());
    }

    #[test]
    fn short_code_normalization_and_formatting() {
        let code = generate_short_code();
        let norm = normalize_short_code(&code).unwrap();
        assert_eq!(norm.len(), 6);
        assert_eq!(format_short_code(&norm), code);
        assert!(is_short_code("482 917"));
        assert!(is_short_code("123-456-789"));
        assert!(!is_short_code("12345"));
        assert!(!is_short_code("abc-def"));
    }

    #[test]
    fn rendezvous_envelope_roundtrip_wrong_code_and_tamper() {
        let plaintext = b"natmux-sup1-test-payload";
        let env = encrypt_rendezvous_payload("482-917", plaintext).unwrap();
        let dec = decrypt_rendezvous_payload("482917", &env).unwrap();
        assert_eq!(dec, plaintext);
        assert!(decrypt_rendezvous_payload("482918", &env).is_err());
        let mut bad = env.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(decrypt_rendezvous_payload("482917", &bad).is_err());
    }

    #[tokio::test]
    async fn rendezvous_server_put_peek_get_and_burn() {
        let server = RendezvousServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let base_url = format!("http://{}", server.local_addr());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(server.serve(rx));

        let payload = b"natmux-sup1hello";
        rendezvous_put(&base_url, "123-456", payload, 60)
            .await
            .unwrap();
        let conflict = rendezvous_put(&base_url, "123-456", b"overwrite-attempt", 60)
            .await
            .unwrap_err();
        assert!(
            conflict.to_string().contains("409"),
            "expected 409 Conflict, got: {conflict}"
        );
        let peeked = rendezvous_get(&base_url, "123-456", true).await.unwrap();
        assert_eq!(peeked, payload);
        let fetched = rendezvous_get(&base_url, "123456", false).await.unwrap();
        assert_eq!(fetched, payload);
        assert!(rendezvous_get(&base_url, "123-456", false).await.is_err());
        // Slot can be reused once burned.
        rendezvous_put(&base_url, "123-456", payload, 60)
            .await
            .unwrap();

        let _ = tx.send(true);
        let _ = task.await;
    }
}
