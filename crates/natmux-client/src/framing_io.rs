//! Async `tokio::io` framing helpers reusing `natmux-proto` codecs.

use bytes::BytesMut;
use natmux_proto::constants::MAX_CONTROL_FRAME;
use natmux_proto::wire::LocalIpcFrame;
use natmux_proto::{FrameDecoder, RawFrame, encode_frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ClientError;

const READ_CHUNK_SIZE: usize = 4096;

/// Reads and decodes one `[tag: u8][len: u32 LE][payload]` frame from `reader`,
/// returning `Ok(None)` on clean EOF when `rx_buf` is empty.
pub(crate) async fn read_raw_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &FrameDecoder,
    rx_buf: &mut BytesMut,
) -> Result<Option<RawFrame>, ClientError> {
    let mut chunk = [0u8; READ_CHUNK_SIZE];
    loop {
        if let Some(frame) = decoder.decode(rx_buf)? {
            return Ok(Some(frame));
        }
        let n = reader
            .read(&mut chunk)
            .await
            .map_err(|e| ClientError::io("read framed stream", e))?;
        if n == 0 {
            if rx_buf.is_empty() {
                return Ok(None);
            }
            return Err(ClientError::UnexpectedIpcResponse(
                "unexpected EOF with partial frame buffered".to_owned(),
            ));
        }
        rx_buf.extend_from_slice(&chunk[..n]);
    }
}

/// Encodes and writes one [`RawFrame`] to `writer`, enforcing `max_payload_len`.
pub(crate) async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
    max_payload_len: usize,
) -> Result<(), ClientError> {
    let mut buf = BytesMut::new();
    encode_frame(tag, payload, max_payload_len, &mut buf)?;
    writer
        .write_all(&buf)
        .await
        .map_err(|e| ClientError::io("write framed stream", e))?;
    Ok(())
}

/// Writes a [`LocalIpcFrame`] to `writer` and flushes it.
pub(crate) async fn write_ipc_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &LocalIpcFrame,
) -> Result<(), ClientError> {
    let encoded = frame.encode_to_bytes()?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|e| ClientError::io("write local IPC frame", e))?;
    writer
        .flush()
        .await
        .map_err(|e| ClientError::io("flush local IPC frame", e))?;
    Ok(())
}

/// Reads the next [`LocalIpcFrame`] from `reader`, returning `Ok(None)` on clean EOF.
pub(crate) async fn read_ipc_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    rx_buf: &mut BytesMut,
) -> Result<Option<LocalIpcFrame>, ClientError> {
    let decoder = FrameDecoder::new(MAX_CONTROL_FRAME);
    let Some(raw) = read_raw_frame(reader, &decoder, rx_buf).await? else {
        return Ok(None);
    };
    Ok(Some(LocalIpcFrame::from_raw(raw)?))
}
