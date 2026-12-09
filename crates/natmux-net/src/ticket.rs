//! Pairing ticket (`natmux1...`) encoding, integrity verification, and ASCII QR rendering.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use natmux_proto::constants::{PAIR_SECRET_LEN, TICKET_PREFIX};
use qrcode::QrCode;

use crate::error::NetError;

const TICKET_VERSION: u8 = 1;
const CHECKSUM_LEN: usize = 4;

/// Decoded pairing ticket (`natmux1...`) containing host identity, address hints, and 128-bit secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingTicket {
    /// Target host Ed25519 identity.
    pub endpoint_id: EndpointId,
    /// Optional home relay URL hint.
    pub relay_url: Option<RelayUrl>,
    /// Direct UDP socket address hints for LAN or public IP dialing.
    pub direct_addrs: Vec<SocketAddr>,
    /// One-time 128-bit pairing secret.
    pub pair_secret: [u8; PAIR_SECRET_LEN],
}

impl PairingTicket {
    /// Encodes this ticket into a `natmux1...` string protected by a truncated BLAKE3 checksum.
    pub fn encode(&self) -> Result<String, NetError> {
        let mut buf = Vec::with_capacity(64);
        buf.push(TICKET_VERSION);
        buf.extend_from_slice(self.endpoint_id.as_bytes());
        buf.extend_from_slice(&self.pair_secret);

        match &self.relay_url {
            Some(url) => {
                let url_str = url.as_str();
                let url_len = u16::try_from(url_str.len()).map_err(|_| {
                    NetError::InvalidTicket("relay URL exceeds 65535 bytes".to_owned())
                })?;
                buf.extend_from_slice(&url_len.to_le_bytes());
                buf.extend_from_slice(url_str.as_bytes());
            }
            None => {
                buf.extend_from_slice(&0u16.to_le_bytes());
            }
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

        let encoded = URL_SAFE_NO_PAD.encode(&buf);
        Ok(format!("{TICKET_PREFIX}{encoded}"))
    }

    /// Parses and validates a `natmux1...` pairing ticket string.
    pub fn decode(ticket: &str) -> Result<Self, NetError> {
        let trimmed = ticket.trim();
        let Some(encoded) = trimmed.strip_prefix(TICKET_PREFIX) else {
            return Err(NetError::InvalidTicket(format!(
                "ticket must start with `{TICKET_PREFIX}`"
            )));
        };

        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| NetError::InvalidTicket(format!("invalid base64 payload: {e}")))?;

        if raw.len() < 1 + 32 + PAIR_SECRET_LEN + 2 + 2 + CHECKSUM_LEN {
            return Err(NetError::InvalidTicket(
                "ticket payload too short".to_owned(),
            ));
        }

        let (body, tag) = raw.split_at(raw.len() - CHECKSUM_LEN);
        let expected_tag = blake3::hash(body);
        if tag != &expected_tag.as_bytes()[..CHECKSUM_LEN] {
            return Err(NetError::InvalidTicket(
                "ticket checksum mismatch".to_owned(),
            ));
        }

        let mut cursor = body;
        let version = read_u8(&mut cursor)?;
        if version != TICKET_VERSION {
            return Err(NetError::InvalidTicket(format!(
                "unsupported ticket version {version}"
            )));
        }

        let id_bytes: [u8; 32] = read_array(&mut cursor)?;
        let endpoint_id = EndpointId::from_bytes(&id_bytes)
            .map_err(|e| NetError::InvalidTicket(format!("invalid endpoint id: {e}")))?;

        let pair_secret: [u8; PAIR_SECRET_LEN] = read_array(&mut cursor)?;

        let relay_len = usize::from(read_u16_le(&mut cursor)?);
        let relay_url = if relay_len == 0 {
            None
        } else {
            let url_bytes = read_slice(&mut cursor, relay_len)?;
            let url_str = std::str::from_utf8(url_bytes)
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
                "unexpected trailing bytes in ticket".to_owned(),
            ));
        }

        Ok(Self {
            endpoint_id,
            relay_url,
            direct_addrs,
            pair_secret,
        })
    }

    /// Converts this ticket's identity and address hints into an `iroh::EndpointAddr`.
    #[must_use]
    pub fn to_endpoint_addr(&self) -> EndpointAddr {
        let mut addrs = Vec::with_capacity(self.direct_addrs.len() + 1);
        if let Some(relay) = &self.relay_url {
            addrs.push(TransportAddr::Relay(relay.clone()));
        }
        for sock in &self.direct_addrs {
            if !is_unspecified_addr(sock.ip()) {
                addrs.push(TransportAddr::Ip(*sock));
            }
        }
        EndpointAddr::from_parts(self.endpoint_id, addrs)
    }

    /// Encodes the ticket and renders an ASCII QR code suitable for terminal output.
    pub fn to_qr_ascii(&self) -> Result<String, NetError> {
        let encoded = self.encode()?;
        render_qr_ascii(&encoded)
    }

    /// Encodes the ticket and renders a compact Unicode half-block QR code for terminal output.
    pub fn to_qr_compact(&self) -> Result<String, NetError> {
        let encoded = self.encode()?;
        render_qr_compact(&encoded)
    }
}

/// Renders an ASCII QR code for any ticket string using `#` and space characters.
pub fn render_qr_ascii(ticket: &str) -> Result<String, NetError> {
    let code = QrCode::new(ticket.as_bytes()).map_err(|e| NetError::QrRender(e.to_string()))?;
    let rendered = code
        .render::<char>()
        .light_color(' ')
        .dark_color('#')
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .build();
    Ok(rendered)
}

/// Renders a compact terminal QR code using Unicode half-blocks (`▀`, `▄`, `█`, ` `),
/// reducing height and width roughly by half compared to [`render_qr_ascii`].
pub fn render_qr_compact(ticket: &str) -> Result<String, NetError> {
    use qrcode::render::unicode::Dense1x2;

    let code = QrCode::new(ticket.as_bytes()).map_err(|e| NetError::QrRender(e.to_string()))?;
    let rendered = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Dark)
        .light_color(Dense1x2::Light)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}

fn is_unspecified_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

fn read_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8], NetError> {
    if cursor.len() < len {
        return Err(NetError::InvalidTicket(
            "truncated ticket payload".to_owned(),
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
