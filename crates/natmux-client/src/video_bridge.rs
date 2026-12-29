//! Localhost WebSocket bridge forwarding H.264 `VideoFrameChunk` payloads to `natmux-gui`.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use natmux_proto::wire::audio::AudioPacket;
use natmux_proto::wire::local_ipc::VideoBridgeResponse;
use natmux_proto::wire::video::{VideoFrameChunk, VideoTileFrame};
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

/// Video payload forwarded from the QUIC `Video` stream to the localhost WebSocket bridge.
#[derive(Debug, Clone)]
pub enum BridgedVideoFrame {
    /// H.264 Annex B frame (`flags & 0x02 == 0`).
    H264(VideoFrameChunk),
    /// Lossless `zstd`-compressed tile frame (`flags & 0x02 != 0`).
    Tiles(VideoTileFrame),
}

/// Binds a one-time localhost WebSocket endpoint forwarding `rx` frames to the first
/// authenticated GUI client presenting `?token=<token>`.
pub async fn spawn_video_bridge(
    rx: mpsc::Receiver<BridgedVideoFrame>,
    shutdown: watch::Receiver<bool>,
) -> Result<VideoBridgeResponse, ClientError> {
    spawn_ws_bridge(rx, shutdown, |item| match item {
        BridgedVideoFrame::H264(chunk) => {
            let mut packet = Vec::with_capacity(17 + chunk.annex_b.len());
            packet.extend_from_slice(&chunk.pts_us.to_le_bytes());
            packet.extend_from_slice(&chunk.width.to_le_bytes());
            packet.extend_from_slice(&chunk.height.to_le_bytes());
            packet.push(u8::from(chunk.is_keyframe));
            packet.extend_from_slice(&chunk.annex_b);
            packet
        }
        BridgedVideoFrame::Tiles(tf) => {
            let mut packet = Vec::with_capacity(21 + tf.tiles.len() * 64 * 64 * 4);
            packet.extend_from_slice(&tf.pts_us.to_le_bytes());
            packet.extend_from_slice(&tf.frame_width.to_le_bytes());
            packet.extend_from_slice(&tf.frame_height.to_le_bytes());
            let mut flags = 0x02u8;
            if tf.is_full_frame {
                flags |= 0x01;
            }
            packet.push(flags);
            let mut valid_tiles: Vec<(u32, u32, u32, u32, Vec<u8>)> =
                Vec::with_capacity(tf.tiles.len());
            for t in tf.tiles {
                let expected = (t.width as usize)
                    .saturating_mul(t.height as usize)
                    .saturating_mul(4);
                if expected == 0 {
                    continue;
                }
                if let Ok(raw) = zstd::bulk::decompress(&t.zstd_rgba, expected)
                    && raw.len() == expected
                {
                    valid_tiles.push((t.x, t.y, t.width, t.height, raw));
                }
            }
            packet.extend_from_slice(&(valid_tiles.len() as u32).to_le_bytes());
            for (x, y, tw, th, raw) in valid_tiles {
                packet.extend_from_slice(&x.to_le_bytes());
                packet.extend_from_slice(&y.to_le_bytes());
                packet.extend_from_slice(&tw.to_le_bytes());
                packet.extend_from_slice(&th.to_le_bytes());
                packet.extend_from_slice(&raw);
            }
            packet
        }
    })
    .await
}

/// Binds a one-time localhost WebSocket endpoint forwarding [`AudioPacket`] PCM payloads
/// (`[pts_us: u64 LE][seq: u32 LE][pcm_i16...]`) to `natmux-gui`.
pub async fn spawn_audio_bridge(
    rx: mpsc::Receiver<AudioPacket>,
    shutdown: watch::Receiver<bool>,
) -> Result<VideoBridgeResponse, ClientError> {
    spawn_ws_bridge(rx, shutdown, |pkt| {
        let mut frame = Vec::with_capacity(12 + pkt.payload.len());
        frame.extend_from_slice(&pkt.pts_us.to_le_bytes());
        frame.extend_from_slice(&pkt.seq.to_le_bytes());
        frame.extend_from_slice(&pkt.payload);
        frame
    })
    .await
}

async fn spawn_ws_bridge<T, F>(
    mut rx: mpsc::Receiver<T>,
    mut shutdown: watch::Receiver<bool>,
    mut encode_fn: F,
) -> Result<VideoBridgeResponse, ClientError>
where
    T: Send + 'static,
    F: FnMut(T) -> Vec<u8> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| ClientError::io("bind localhost media WebSocket bridge", e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| ClientError::io("read localhost media WebSocket address", e))?;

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
                        ErrorResponse::new(Some("unauthorized media bridge token".to_owned()));
                    *err.status_mut() =
                        tokio_tungstenite::tungstenite::http::StatusCode::UNAUTHORIZED;
                    Err(err)
                }
            })
            .await;

            match ws_res {
                Ok(ws) => break ws,
                Err(_) => {
                    debug!("media bridge rejected unauthorized or failed WebSocket handshake");
                }
            }
        };

        let mut ping_interval = tokio::time::interval(Duration::from_secs(15));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;

        loop {
            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                incoming = ws.next() => {
                    match incoming {
                        Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                        Some(Ok(Message::Ping(payload))) => {
                            if ws.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                _ = ping_interval.tick() => {
                    if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                item = rx.recv() => {
                    let Some(item) = item else {
                        break;
                    };
                    let packet = encode_fn(item);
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
