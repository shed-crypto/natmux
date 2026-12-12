//! Localhost WebSocket bridge forwarding H.264 `VideoFrameChunk` payloads to `natmux-gui`.

use std::time::Duration;

use futures_util::SinkExt;
use natmux_proto::wire::local_ipc::VideoBridgeResponse;
use natmux_proto::wire::video::VideoFrameChunk;
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tracing::debug;

use crate::error::ClientError;

const BRIDGE_ACCEPT_TIMEOUT: Duration = Duration::from_secs(15);

/// Binds a one-time localhost WebSocket endpoint forwarding `rx` frames to the first
/// authenticated GUI client presenting `?token=<token>`.
pub async fn spawn_video_bridge(
    mut rx: mpsc::Receiver<VideoFrameChunk>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<VideoBridgeResponse, ClientError> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| ClientError::io("bind localhost video WebSocket bridge", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| ClientError::io("read localhost video WebSocket address", e))?;

    let mut raw_tok = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut raw_tok);
    let token: String = raw_tok.iter().map(|b| format!("{b:02x}")).collect();
    let expected_token = token.clone();
    let ws_url = format!("ws://127.0.0.1:{}/", addr.port());

    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + BRIDGE_ACCEPT_TIMEOUT;
        let mut ws = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let accept_res = tokio::select! {
                _ = shutdown.changed() => return,
                res = tokio::time::timeout(remaining, listener.accept()) => res,
            };
            let Ok(Ok((stream, _peer))) = accept_res else {
                return;
            };

            let expected = expected_token.clone().into_bytes();
            #[allow(clippy::result_large_err)]
            let ws_res = accept_hdr_async(stream, move |req: &Request, resp: Response| {
                let query = req.uri().query().unwrap_or("");
                let provided = query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("token="))
                    .unwrap_or("");
                let ok = provided.len() == expected.len()
                    && bool::from(provided.as_bytes().ct_eq(&expected));
                if ok {
                    Ok(resp)
                } else {
                    let mut err =
                        ErrorResponse::new(Some("unauthorized video bridge token".to_owned()));
                    *err.status_mut() =
                        tokio_tungstenite::tungstenite::http::StatusCode::UNAUTHORIZED;
                    Err(err)
                }
            })
            .await;

            match ws_res {
                Ok(ws) => break ws,
                Err(_) => {
                    debug!("video bridge rejected unauthorized or failed WebSocket handshake");
                }
            }
        };

        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                chunk = rx.recv() => {
                    let Some(chunk) = chunk else {
                        break;
                    };
                    let mut packet = Vec::with_capacity(17 + chunk.annex_b.len());
                    packet.extend_from_slice(&chunk.pts_us.to_le_bytes());
                    packet.extend_from_slice(&chunk.width.to_le_bytes());
                    packet.extend_from_slice(&chunk.height.to_le_bytes());
                    packet.push(u8::from(chunk.is_keyframe));
                    packet.extend_from_slice(&chunk.annex_b);
                    if ws.send(Message::Binary(packet.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws.close(None).await;
    });

    Ok(VideoBridgeResponse { ws_url, token })
}
