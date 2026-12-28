//! Local IPC request dispatcher and bidirectional stream frame proxy.

use std::sync::Arc;

use bytes::BytesMut;
use natmux_net::FramedBiStream;
use natmux_proto::wire::local_ipc::{
    LocalIpcFrame, LocalRequest, LocalResponse, OpenStreamRequest, StreamOpenedResponse,
    local_request, local_response,
};
use natmux_proto::{ErrorCode, FrameDecoder, StreamType, encode_frame_bytes};
use tokio::io::AsyncWriteExt;
use tracing::debug;

use crate::daemon::DaemonCore;
use crate::error::ClientError;
use crate::framing_io::{read_ipc_frame, read_raw_frame, write_ipc_frame, write_raw_frame};
use crate::ipc_transport::IpcStream;

/// Handles one incoming local IPC connection from request header through optional stream proxy.
pub(crate) async fn handle_ipc_connection(core: Arc<DaemonCore>, mut stream: IpcStream) {
    let _activity = core.begin_activity();
    let mut rx_buf = BytesMut::with_capacity(4096);

    let frame = match read_ipc_frame(&mut stream, &mut rx_buf).await {
        Ok(Some(frame)) => frame,
        Ok(None) => return,
        Err(err) => {
            let _ = send_error(&mut stream, err.error_code(), err.wire_message()).await;
            return;
        }
    };

    let LocalIpcFrame::Request(req) = frame else {
        let _ = send_error(
            &mut stream,
            ErrorCode::InvalidArgument,
            "expected LocalRequest frame",
        )
        .await;
        return;
    };

    dispatch_request(core, stream, rx_buf, req).await;
}

async fn dispatch_request(
    core: Arc<DaemonCore>,
    mut stream: IpcStream,
    rx_buf: BytesMut,
    req: LocalRequest,
) {
    let kind = match req.kind() {
        Ok(kind) => kind.clone(),
        Err(err) => {
            let _ = send_error(&mut stream, ErrorCode::InvalidArgument, err.to_string()).await;
            return;
        }
    };

    match kind {
        local_request::Kind::OpenStream(open_req) => {
            handle_open_stream(core, stream, rx_buf, open_req).await;
        }
        local_request::Kind::Shutdown(_) => {
            let resp = LocalResponse::ok(Some("shutting down".to_owned()));
            let _ = write_ipc_frame(&mut stream, &LocalIpcFrame::Response(resp)).await;
            let _ = stream.shutdown().await;
            core.request_shutdown();
        }
        other => {
            let resp = match execute_management_rpc(&core, other).await {
                Ok(resp) => resp,
                Err(err) => LocalResponse::error(err.error_code(), err.wire_message()),
            };
            let _ = write_ipc_frame(&mut stream, &LocalIpcFrame::Response(resp)).await;
            let _ = stream.shutdown().await;
        }
    }
}

async fn execute_management_rpc(
    core: &DaemonCore,
    kind: local_request::Kind,
) -> Result<LocalResponse, ClientError> {
    match kind {
        local_request::Kind::Status(req) => {
            let status = core.handle_status(req.target_host.as_deref()).await?;
            Ok(LocalResponse::new(local_response::Kind::Status(status)))
        }
        local_request::Kind::ListPeers(req) => {
            let peers = core.handle_list_peers(req.include_lan).await?;
            Ok(LocalResponse::new(local_response::Kind::Peers(peers)))
        }
        local_request::Kind::Pair(req) => {
            let paired = core.handle_pair(&req.ticket, req.name).await?;
            Ok(LocalResponse::new(local_response::Kind::Paired(paired)))
        }
        local_request::Kind::Forget(req) => {
            core.handle_forget(&req.name).await?;
            Ok(LocalResponse::ok(Some(format!("forgot `{}`", req.name))))
        }
        local_request::Kind::Rename(req) => {
            core.handle_rename(&req.old_name, &req.new_name).await?;
            Ok(LocalResponse::ok(Some(format!(
                "renamed `{}` to `{}`",
                req.old_name, req.new_name
            ))))
        }
        local_request::Kind::SetAddr(req) => {
            core.handle_set_addr(&req.name, req.relay_url, req.direct_addrs)
                .await?;
            Ok(LocalResponse::ok(Some(format!(
                "updated addresses for `{}`",
                req.name
            ))))
        }
        local_request::Kind::HostPair(_)
        | local_request::Kind::HostPeersList(_)
        | local_request::Kind::HostRevoke(_)
        | local_request::Kind::HostSetRole(_)
        | local_request::Kind::HostStop(_)
        | local_request::Kind::HostSetPassword(_)
        | local_request::Kind::HostClearPassword(_)
        | local_request::Kind::HostAttachPty(_)
        | local_request::Kind::HostListSessions(_) => Ok(LocalResponse::error(
            ErrorCode::Unsupported,
            "host control command is not supported by client daemon",
        )),
        local_request::Kind::AccountInit(_) => {
            let status = core.handle_account_init().await?;
            Ok(LocalResponse::new(local_response::Kind::AccountStatus(
                status,
            )))
        }
        local_request::Kind::AccountLogin(req) => {
            let status = core.handle_account_login(&req.key_or_phrase).await?;
            Ok(LocalResponse::new(local_response::Kind::AccountStatus(
                status,
            )))
        }
        local_request::Kind::AccountStatus(_) => {
            let status = core.handle_account_status().await?;
            Ok(LocalResponse::new(local_response::Kind::AccountStatus(
                status,
            )))
        }
        local_request::Kind::AccountLogout(_) => {
            core.handle_account_logout().await?;
            Ok(LocalResponse::ok(Some(
                "logged out of personal account".to_owned(),
            )))
        }
        local_request::Kind::PairByPassword(req) => {
            let paired = core.handle_pair_by_password(&req).await?;
            Ok(LocalResponse::new(local_response::Kind::Paired(paired)))
        }
        local_request::Kind::RemoteSessionsList(req) => {
            let list = core.handle_remote_sessions_list(&req.peer).await?;
            Ok(LocalResponse::new(local_response::Kind::Sessions(list)))
        }
        local_request::Kind::SubscribeVideo(req) => {
            let rx = core
                .subscribe_video(&req.target_host, &req.session_id)
                .await?;
            let bridge =
                crate::video_bridge::spawn_video_bridge(rx, core.subscribe_shutdown()).await?;
            Ok(LocalResponse::new(local_response::Kind::VideoBridge(
                bridge,
            )))
        }
        local_request::Kind::SubscribeAudio(req) => {
            let rx = core
                .subscribe_audio(&req.target_host, &req.session_id)
                .await?;
            let bridge =
                crate::video_bridge::spawn_audio_bridge(rx, core.subscribe_shutdown()).await?;
            Ok(LocalResponse::new(local_response::Kind::VideoBridge(
                bridge,
            )))
        }
        local_request::Kind::UpgradeHost(req) => {
            let resp = core.upgrade_host(&req).await?;
            Ok(LocalResponse::new(local_response::Kind::UpgradeHost(resp)))
        }
        local_request::Kind::SupportOfferCreate(req) => {
            let resp = core.handle_support_offer_create(&req).await?;
            Ok(LocalResponse::new(local_response::Kind::SupportOffer(resp)))
        }
        local_request::Kind::SupportOfferWait(req) => {
            let resp = core.handle_support_offer_wait(&req).await?;
            Ok(LocalResponse::new(
                local_response::Kind::SupportOfferConnected(resp),
            ))
        }
        local_request::Kind::SupportOfferCancel(req) => {
            core.handle_support_offer_cancel(&req).await?;
            Ok(LocalResponse::ok(Some(
                "support offer cancelled".to_owned(),
            )))
        }
        local_request::Kind::HostPendingConfirmations(_)
        | local_request::Kind::HostRespondConfirmation(_)
        | local_request::Kind::HostPtyEvents(_)
        | local_request::Kind::HostUpgradeStatus(_) => Ok(LocalResponse::error(
            ErrorCode::Unsupported,
            "host confirmation, PTY event, and upgrade status RPCs are served by the host IPC endpoint",
        )),
        local_request::Kind::OpenStream(_) | local_request::Kind::Shutdown(_) => {
            unreachable!("handled before execute_management_rpc")
        }
    }
}

async fn handle_open_stream(
    core: Arc<DaemonCore>,
    mut ipc_stream: IpcStream,
    rx_buf: BytesMut,
    req: OpenStreamRequest,
) {
    let stream_type = match req.parsed_stream_type() {
        Ok(StreamType::Input) => {
            handle_open_input_stream(core, ipc_stream, rx_buf, req).await;
            return;
        }
        Ok(st) if is_bidirectional_proxy_stream(st) => st,
        Ok(st) => {
            let err = ClientError::UnsupportedStreamType(st);
            let _ = send_error(&mut ipc_stream, err.error_code(), err.to_string()).await;
            return;
        }
        Err(err) => {
            let _ = send_error(&mut ipc_stream, ErrorCode::Unsupported, err.to_string()).await;
            return;
        }
    };

    let (pooled, quic_stream, accepted) = match core
        .open_stream(&req.target_host, stream_type, &req.open_payload)
        .await
    {
        Ok(opened) => opened,
        Err(err) => {
            let _ = send_error(&mut ipc_stream, err.error_code(), err.wire_message()).await;
            return;
        }
    };

    let opened_resp =
        LocalResponse::new(local_response::Kind::StreamOpened(StreamOpenedResponse {
            stream_id: accepted.stream_id,
            welcome: Some(pooled.welcome().clone()),
            detail: accepted.detail,
        }));
    if write_ipc_frame(&mut ipc_stream, &LocalIpcFrame::Response(opened_resp))
        .await
        .is_err()
    {
        return;
    }

    proxy_bidirectional_stream(core, stream_type, ipc_stream, rx_buf, quic_stream).await;
}

async fn handle_open_input_stream(
    core: Arc<DaemonCore>,
    mut ipc_stream: IpcStream,
    mut rx_buf: BytesMut,
    req: OpenStreamRequest,
) {
    use prost::Message;
    let Ok(header) =
        natmux_proto::wire::input::InputStreamHeader::decode(req.open_payload.as_slice())
    else {
        let _ = send_error(
            &mut ipc_stream,
            ErrorCode::InvalidArgument,
            "invalid InputStreamHeader payload",
        )
        .await;
        return;
    };

    let (pooled, mut quic_send) = match core
        .open_input_stream(&req.target_host, &header.session_id)
        .await
    {
        Ok(pair) => pair,
        Err(err) => {
            let _ = send_error(&mut ipc_stream, err.error_code(), err.wire_message()).await;
            return;
        }
    };

    let opened_resp =
        LocalResponse::new(local_response::Kind::StreamOpened(StreamOpenedResponse {
            stream_id: 0,
            welcome: Some(pooled.welcome().clone()),
            detail: String::new(),
        }));
    if write_ipc_frame(&mut ipc_stream, &LocalIpcFrame::Response(opened_resp))
        .await
        .is_err()
    {
        return;
    }

    let max_frame_size = StreamType::Input.max_frame_size();
    let decoder = FrameDecoder::for_stream(StreamType::Input);
    let mut shutdown_rx = core.subscribe_shutdown();
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            frame_res = read_raw_frame(&mut ipc_stream, &decoder, &mut rx_buf) => {
                match frame_res {
                    Ok(Some(frame)) => {
                        let Ok(encoded) = encode_frame_bytes(frame.tag, &frame.payload, max_frame_size) else {
                            break;
                        };
                        if quic_send.send_encoded(&encoded).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    let _ = quic_send.finish();
}

async fn proxy_bidirectional_stream(
    core: Arc<DaemonCore>,
    stream_type: StreamType,
    ipc_stream: IpcStream,
    mut rx_buf: BytesMut,
    quic_stream: FramedBiStream,
) {
    let (mut ipc_read, mut ipc_write) = tokio::io::split(ipc_stream);
    let (mut quic_send, mut quic_recv) = quic_stream.into_split();
    let max_frame_size = stream_type.max_frame_size();
    let mut shutdown_rx = core.subscribe_shutdown();

    let ipc_to_quic = async {
        let decoder = FrameDecoder::for_stream(stream_type);
        loop {
            match read_raw_frame(&mut ipc_read, &decoder, &mut rx_buf).await? {
                Some(frame) => {
                    let encoded = encode_frame_bytes(frame.tag, &frame.payload, max_frame_size)?;
                    quic_send.send_encoded(&encoded).await?;
                }
                None => {
                    quic_send.finish()?;
                    return Ok::<(), ClientError>(());
                }
            }
        }
    };

    let quic_to_ipc = async {
        loop {
            match quic_recv.recv_raw().await? {
                Some(frame) => {
                    write_raw_frame(&mut ipc_write, frame.tag, &frame.payload, max_frame_size)
                        .await?;
                    ipc_write
                        .flush()
                        .await
                        .map_err(|e| ClientError::io("flush ipc proxy stream", e))?;
                }
                None => {
                    ipc_write
                        .shutdown()
                        .await
                        .map_err(|e| ClientError::io("shutdown ipc proxy write", e))?;
                    return Ok::<(), ClientError>(());
                }
            }
        }
    };

    tokio::pin!(ipc_to_quic);
    tokio::pin!(quic_to_ipc);
    let mut ipc_done = false;

    loop {
        tokio::select! {
            res = &mut ipc_to_quic, if !ipc_done => {
                ipc_done = true;
                if let Err(err) = res {
                    // Do not abort `quic_to_ipc`: the host may have closed its recv half
                    // (e.g. fast `exec` exit) while `Exit`/output frames are still in flight.
                    debug!(%stream_type, error = %err, "ipc-to-quic proxy ended with error");
                }
            }
            res = &mut quic_to_ipc => {
                if let Err(err) = res {
                    debug!(%stream_type, error = %err, "quic-to-ipc proxy ended with error");
                }
                // Drop the IPC handle once the host closes its send half so Windows Named Pipe
                // clients (which lack half-close) observe clean EOF after reading buffered frames.
                break;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

const fn is_bidirectional_proxy_stream(stream_type: StreamType) -> bool {
    matches!(
        stream_type,
        StreamType::Pty
            | StreamType::Exec
            | StreamType::Fs
            | StreamType::Screen
            | StreamType::Clipboard
            | StreamType::Upgrade
            | StreamType::Audio
    )
}

async fn send_error(
    stream: &mut IpcStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), ClientError> {
    let resp = LocalResponse::error(code, message);
    write_ipc_frame(stream, &LocalIpcFrame::Response(resp)).await?;
    let _ = stream.shutdown().await;
    Ok(())
}
