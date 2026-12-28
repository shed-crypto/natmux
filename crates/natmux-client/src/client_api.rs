//! Client-side local IPC connector (`DaemonClient`), stream handle, and daemon auto-spawn.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use natmux_net::ConfigPaths;
use natmux_proto::wire::input::InputStreamHeader;
use natmux_proto::wire::local_ipc::{
    AccountInitRequest, AccountLoginRequest, AccountLogoutRequest, AccountStatusRequest,
    AccountStatusResponse, DaemonStatusResponse, ForgetRequest, ListPeersRequest,
    ListPeersResponse, LocalIpcFrame, LocalRequest, LocalResponse, OpenStreamRequest,
    PairByPasswordRequest, PairRequest, PairResponse, RemoteSessionsListRequest, RenameRequest,
    SetAddrRequest, ShutdownRequest, StatusRequest, StreamOpenedResponse, SubscribeVideoRequest,
    SupportOfferCancelRequest, SupportOfferConnectedResponse, SupportOfferRequest,
    SupportOfferResponse, SupportOfferWaitRequest, UpgradeHostRequest, UpgradeHostResponse,
    VideoBridgeResponse, local_request, local_response,
};
use natmux_proto::wire::pty::PtySessionsList;
use natmux_proto::wire::screen::{
    ScreenFrame, ScreenListSourcesRequest, ScreenOpen, ScreenSnapshot, ScreenSnapshotRequest,
    ScreenSourceRef, ScreenSourcesList, screen_open,
};
use natmux_proto::{ErrorCode, FrameDecoder, RawFrame, StreamType};
use prost::Message;
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};

use crate::error::ClientError;
use crate::framing_io::{read_ipc_frame, read_raw_frame, write_ipc_frame, write_raw_frame};
use crate::ipc_transport::{IpcEndpoint, IpcStream, connect_ipc, ipc_endpoint_for_paths};

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_BACKOFF: Duration = Duration::from_millis(100);

/// Thin client connector for communicating with a running `ClientDaemon` over local IPC.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    paths: ConfigPaths,
    endpoint: IpcEndpoint,
}

impl DaemonClient {
    /// Creates a [`DaemonClient`] targeting the local IPC endpoint derived from `paths`.
    #[must_use]
    pub fn new(paths: ConfigPaths) -> Self {
        let endpoint = ipc_endpoint_for_paths(&paths);
        Self { paths, endpoint }
    }

    /// Returns the resolved [`ConfigPaths`] for this client.
    #[must_use]
    pub fn paths(&self) -> &ConfigPaths {
        &self.paths
    }

    /// Returns the local IPC endpoint path or pipe name.
    #[must_use]
    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Queries overall daemon status without dialing any remote host.
    pub async fn daemon_status(&self) -> Result<DaemonStatusResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::Status(StatusRequest {
            target_host: None,
        }));
        match self.rpc(req).await? {
            local_response::Kind::Status(status) => Ok(status),
            other => Err(unexpected_kind("Status", &other)),
        }
    }

    /// Queries connection status for `host`, lazily connecting if needed.
    pub async fn status(&self, host: &str) -> Result<DaemonStatusResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::Status(StatusRequest {
            target_host: Some(host.to_owned()),
        }));
        match self.rpc(req).await? {
            local_response::Kind::Status(status) => Ok(status),
            other => Err(unexpected_kind("Status", &other)),
        }
    }

    /// Lists saved peers and optional LAN-discovered peers.
    pub async fn list_peers(&self, include_lan: bool) -> Result<ListPeersResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::ListPeers(ListPeersRequest {
            include_lan,
        }));
        match self.rpc(req).await? {
            local_response::Kind::Peers(peers) => Ok(peers),
            other => Err(unexpected_kind("Peers", &other)),
        }
    }

    /// Pairs with a remote host using a `natmux1...` ticket and optional local alias.
    pub async fn pair(
        &self,
        ticket: &str,
        name: Option<&str>,
    ) -> Result<PairResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::Pair(PairRequest {
            ticket: ticket.to_owned(),
            name: name.map(ToOwned::to_owned),
        }));
        match self.rpc(req).await? {
            local_response::Kind::Paired(paired) => Ok(paired),
            other => Err(unexpected_kind("Paired", &other)),
        }
    }

    /// Pairs with a remote host using its endpoint ID and reusable host password.
    pub async fn pair_by_password(
        &self,
        endpoint_id: &str,
        password: &str,
        name: Option<&str>,
        relay_url: Option<&str>,
        direct_addrs: Vec<String>,
    ) -> Result<PairResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::PairByPassword(PairByPasswordRequest {
            endpoint_id: endpoint_id.to_owned(),
            password: password.to_owned(),
            name: name.map(ToOwned::to_owned),
            relay_url: relay_url.map(ToOwned::to_owned),
            direct_addrs,
        }));
        match self.rpc(req).await? {
            local_response::Kind::Paired(paired) => Ok(paired),
            other => Err(unexpected_kind("Paired", &other)),
        }
    }

    /// Initializes a new personal Ed25519 account identity via the running client daemon.
    pub async fn account_init(&self) -> Result<AccountStatusResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::AccountInit(AccountInitRequest {}));
        match self.rpc(req).await? {
            local_response::Kind::AccountStatus(status) => Ok(status),
            other => Err(unexpected_kind("AccountStatus", &other)),
        }
    }

    /// Imports an existing `natmux-acc1...` token or recovery phrase into the daemon's state.
    pub async fn account_login(
        &self,
        key_or_phrase: &str,
    ) -> Result<AccountStatusResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::AccountLogin(AccountLoginRequest {
            key_or_phrase: key_or_phrase.to_owned(),
        }));
        match self.rpc(req).await? {
            local_response::Kind::AccountStatus(status) => Ok(status),
            other => Err(unexpected_kind("AccountStatus", &other)),
        }
    }

    /// Queries the current personal account configuration status.
    pub async fn account_status(&self) -> Result<AccountStatusResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::AccountStatus(AccountStatusRequest {}));
        match self.rpc(req).await? {
            local_response::Kind::AccountStatus(status) => Ok(status),
            other => Err(unexpected_kind("AccountStatus", &other)),
        }
    }

    /// Removes the local personal account identity.
    pub async fn account_logout(&self) -> Result<(), ClientError> {
        let req = LocalRequest::new(local_request::Kind::AccountLogout(AccountLogoutRequest {}));
        expect_ok(self.rpc(req).await?)
    }

    /// Lists active and detached PTY sessions on a saved or explicit remote host.
    pub async fn remote_sessions_list(&self, peer: &str) -> Result<PtySessionsList, ClientError> {
        let req = LocalRequest::new(local_request::Kind::RemoteSessionsList(
            RemoteSessionsListRequest {
                peer: peer.to_owned(),
            },
        ));
        match self.rpc(req).await? {
            local_response::Kind::Sessions(list) => Ok(list),
            other => Err(unexpected_kind("Sessions", &other)),
        }
    }

    /// Removes a saved host alias from `peers.toml`.
    pub async fn forget(&self, name: &str) -> Result<(), ClientError> {
        let req = LocalRequest::new(local_request::Kind::Forget(ForgetRequest {
            name: name.to_owned(),
        }));
        expect_ok(self.rpc(req).await?)
    }

    /// Renames a saved host alias in `peers.toml`.
    pub async fn rename(&self, old_name: &str, new_name: &str) -> Result<(), ClientError> {
        let req = LocalRequest::new(local_request::Kind::Rename(RenameRequest {
            old_name: old_name.to_owned(),
            new_name: new_name.to_owned(),
        }));
        expect_ok(self.rpc(req).await?)
    }

    /// Updates stored relay and direct address hints for a saved host alias.
    pub async fn set_addr(
        &self,
        name: &str,
        relay_url: Option<&str>,
        direct_addrs: Vec<String>,
    ) -> Result<(), ClientError> {
        let req = LocalRequest::new(local_request::Kind::SetAddr(SetAddrRequest {
            name: name.to_owned(),
            relay_url: relay_url.map(ToOwned::to_owned),
            direct_addrs,
        }));
        expect_ok(self.rpc(req).await?)
    }

    /// Requests graceful shutdown of the running client daemon.
    pub async fn shutdown(&self) -> Result<(), ClientError> {
        let req = LocalRequest::new(local_request::Kind::Shutdown(ShutdownRequest {}));
        expect_ok(self.rpc(req).await?)
    }

    /// Subscribes to a localhost WebSocket video bridge for an active remote screen session.
    pub async fn subscribe_video(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<VideoBridgeResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::SubscribeVideo(SubscribeVideoRequest {
            target_host: target_host.to_owned(),
            session_id: session_id.to_owned(),
        }));
        match self.rpc(req).await? {
            local_response::Kind::VideoBridge(resp) => Ok(resp),
            other => Err(unexpected_kind("VideoBridge", &other)),
        }
    }

    /// Subscribes to a local WebSocket audio bridge for an active `aud-*` session.
    pub async fn subscribe_audio(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<VideoBridgeResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::SubscribeAudio(SubscribeVideoRequest {
            target_host: target_host.to_owned(),
            session_id: session_id.to_owned(),
        }));
        match self.rpc(req).await? {
            local_response::Kind::VideoBridge(resp) => Ok(resp),
            other => Err(unexpected_kind("VideoBridge", &other)),
        }
    }

    /// Performs a staged remote self-upgrade of `target_host` with automatic rollback.
    pub async fn upgrade_host(
        &self,
        target_host: &str,
        binary_path: Option<String>,
        require_client_confirm: bool,
        rollback_timeout_secs: u32,
        force: bool,
    ) -> Result<UpgradeHostResponse, ClientError> {
        let req = LocalRequest::new(local_request::Kind::UpgradeHost(UpgradeHostRequest {
            target_host: target_host.to_owned(),
            binary_path,
            require_client_confirm,
            rollback_timeout_secs,
            force,
        }));
        match self.rpc(req).await? {
            local_response::Kind::UpgradeHost(resp) => Ok(resp),
            other => Err(unexpected_kind("UpgradeHost", &other)),
        }
    }

    /// Creates a pending reverse support offer on the client daemon.
    pub async fn support_offer_create(
        &self,
        req: SupportOfferRequest,
    ) -> Result<SupportOfferResponse, ClientError> {
        let local_req = LocalRequest::new(local_request::Kind::SupportOfferCreate(req));
        match self.rpc(local_req).await? {
            local_response::Kind::SupportOffer(resp) => Ok(resp),
            other => Err(unexpected_kind("SupportOffer", &other)),
        }
    }

    /// Waits for a remote peer to redeem a pending reverse support offer.
    pub async fn support_offer_wait(
        &self,
        offer_id: &str,
        timeout_secs: u64,
    ) -> Result<SupportOfferConnectedResponse, ClientError> {
        let local_req = LocalRequest::new(local_request::Kind::SupportOfferWait(
            SupportOfferWaitRequest {
                offer_id: offer_id.to_owned(),
                timeout_secs,
            },
        ));
        match self.rpc(local_req).await? {
            local_response::Kind::SupportOfferConnected(resp) => Ok(resp),
            other => Err(unexpected_kind("SupportOfferConnected", &other)),
        }
    }

    /// Cancels an unredeemed reverse support offer on the client daemon.
    pub async fn support_offer_cancel(&self, offer_id: &str) -> Result<(), ClientError> {
        let local_req = LocalRequest::new(local_request::Kind::SupportOfferCancel(
            SupportOfferCancelRequest {
                offer_id: offer_id.to_owned(),
            },
        ));
        expect_ok(self.rpc(local_req).await?)
    }

    /// Opens a proxied bidirectional `Screen` control stream to `target_host`.
    pub async fn open_screen_stream(
        &self,
        target_host: &str,
        open: ScreenOpen,
    ) -> Result<(StreamOpenedResponse, ClientIpcStream), ClientError> {
        self.open_stream(target_host, StreamType::Screen, open.encode_to_vec())
            .await
    }

    /// Opens a proxied unidirectional `Input` stream bound to `session_id` on `target_host`.
    pub async fn open_input_stream(
        &self,
        target_host: &str,
        session_id: &str,
    ) -> Result<(StreamOpenedResponse, ClientIpcStream), ClientError> {
        let header = InputStreamHeader {
            session_id: session_id.to_owned(),
        };
        self.open_stream(target_host, StreamType::Input, header.encode_to_vec())
            .await
    }

    /// Opens a proxied bidirectional `Clipboard` stream to `target_host`.
    pub async fn open_clipboard_stream(
        &self,
        target_host: &str,
    ) -> Result<(StreamOpenedResponse, ClientIpcStream), ClientError> {
        self.open_stream(target_host, StreamType::Clipboard, Vec::new())
            .await
    }

    /// Enumerates monitors and windows available on `target_host`.
    pub async fn list_screen_sources(
        &self,
        target_host: &str,
    ) -> Result<ScreenSourcesList, ClientError> {
        let open = ScreenOpen {
            op: Some(screen_open::Op::ListSources(ScreenListSourcesRequest {})),
        };
        let (_opened, mut stream) = self.open_screen_stream(target_host, open).await?;
        stream.finish_write().await?;
        while let Some(raw) = stream.recv_raw().await? {
            match ScreenFrame::from_raw(raw)? {
                ScreenFrame::Sources(sources) => return Ok(sources),
                ScreenFrame::Rejected(rej) => {
                    return Err(ClientError::RemoteRejected {
                        code: rej.error_code().unwrap_or(ErrorCode::Internal),
                        message: rej.message,
                    });
                }
                ScreenFrame::Close => break,
                _ => {}
            }
        }
        Err(ClientError::UnexpectedIpcResponse(
            "screen stream closed before returning sources".to_owned(),
        ))
    }

    /// Removes one virtual display on `target_host`, or all virtual displays when `monitor_name` is empty.
    pub async fn remove_virtual_display(
        &self,
        target_host: &str,
        monitor_name: &str,
    ) -> Result<(), ClientError> {
        let open = ScreenOpen {
            op: Some(screen_open::Op::RemoveVirtualDisplay(
                natmux_proto::wire::screen::ScreenRemoveVirtualDisplayRequest {
                    monitor_name: monitor_name.to_owned(),
                },
            )),
        };
        let (_opened, mut stream) = self.open_screen_stream(target_host, open).await?;
        let _ = stream.finish_write().await;
        Ok(())
    }

    /// Captures a single PNG screenshot of a monitor or window on `target_host`.
    pub async fn screenshot(
        &self,
        target_host: &str,
        source: Option<ScreenSourceRef>,
    ) -> Result<ScreenSnapshot, ClientError> {
        let open = ScreenOpen {
            op: Some(screen_open::Op::Snapshot(ScreenSnapshotRequest { source })),
        };
        let (_opened, mut stream) = self.open_screen_stream(target_host, open).await?;
        stream.finish_write().await?;
        while let Some(raw) = stream.recv_raw().await? {
            match ScreenFrame::from_raw(raw)? {
                ScreenFrame::Snapshot(snap) => return Ok(snap),
                ScreenFrame::Rejected(rej) => {
                    return Err(ClientError::RemoteRejected {
                        code: rej.error_code().unwrap_or(ErrorCode::Internal),
                        message: rej.message,
                    });
                }
                ScreenFrame::Close => break,
                _ => {}
            }
        }
        Err(ClientError::UnexpectedIpcResponse(
            "screen stream closed before returning snapshot".to_owned(),
        ))
    }

    /// Opens a proxied bidirectional stream of `stream_type` to `target_host` with `open_payload`.
    pub async fn open_stream(
        &self,
        target_host: &str,
        stream_type: StreamType,
        open_payload: Vec<u8>,
    ) -> Result<(StreamOpenedResponse, ClientIpcStream), ClientError> {
        let mut stream = connect_ipc(&self.endpoint).await?;
        let req = LocalRequest::new(local_request::Kind::OpenStream(OpenStreamRequest::new(
            target_host,
            stream_type,
            open_payload,
        )));
        write_ipc_frame(&mut stream, &LocalIpcFrame::Request(req)).await?;

        let mut rx_buf = BytesMut::with_capacity(4096);
        let resp = read_ipc_response(&mut stream, &mut rx_buf).await?;
        match extract_response_kind(resp)? {
            local_response::Kind::StreamOpened(opened) => Ok((
                opened,
                ClientIpcStream {
                    stream,
                    stream_type,
                    rx_buf,
                },
            )),
            other => Err(unexpected_kind("StreamOpened", &other)),
        }
    }

    async fn rpc(&self, req: LocalRequest) -> Result<local_response::Kind, ClientError> {
        let mut stream = connect_ipc(&self.endpoint).await?;
        write_ipc_frame(&mut stream, &LocalIpcFrame::Request(req)).await?;
        let mut rx_buf = BytesMut::with_capacity(4096);
        let resp = read_ipc_response(&mut stream, &mut rx_buf).await?;
        extract_response_kind(resp)
    }
}

/// Proxied bidirectional stream tunnel between a client caller and the daemon's QUIC stream.
#[derive(Debug)]
pub struct ClientIpcStream {
    stream: IpcStream,
    stream_type: StreamType,
    rx_buf: BytesMut,
}

impl ClientIpcStream {
    /// Returns the [`StreamType`] enforced on this proxied stream.
    #[must_use]
    pub const fn stream_type(&self) -> StreamType {
        self.stream_type
    }

    /// Encodes and sends a raw `[tag: u8][len: u32 LE][payload]` frame to the remote host.
    pub async fn send_raw(&mut self, tag: u8, payload: &[u8]) -> Result<(), ClientError> {
        write_raw_frame(
            &mut self.stream,
            tag,
            payload,
            self.stream_type.max_frame_size(),
        )
        .await?;
        self.stream
            .flush()
            .await
            .map_err(|e| ClientError::io("flush client IPC stream", e))
    }

    /// Writes a pre-encoded wire frame directly to the proxied IPC stream.
    pub async fn send_encoded(&mut self, frame_bytes: &[u8]) -> Result<(), ClientError> {
        self.stream
            .write_all(frame_bytes)
            .await
            .map_err(|e| ClientError::io("write client IPC stream", e))?;
        self.stream
            .flush()
            .await
            .map_err(|e| ClientError::io("flush client IPC stream", e))
    }

    /// Reads and decodes the next [`RawFrame`] from the remote host, returning `Ok(None)` on EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<RawFrame>, ClientError> {
        let decoder = FrameDecoder::for_stream(self.stream_type);
        read_raw_frame(&mut self.stream, &decoder, &mut self.rx_buf).await
    }

    /// Closes the write direction of the local IPC stream to signal EOF to the daemon.
    pub async fn finish_write(&mut self) -> Result<(), ClientError> {
        self.stream
            .shutdown()
            .await
            .map_err(|e| ClientError::io("shutdown client IPC write", e))
    }

    /// Splits this stream into independent send and receive halves for concurrent terminal/exec I/O.
    #[must_use]
    pub fn into_split(self) -> (ClientIpcSend, ClientIpcRecv) {
        let (read, write) = tokio::io::split(self.stream);
        (
            ClientIpcSend {
                write,
                max_frame_size: self.stream_type.max_frame_size(),
            },
            ClientIpcRecv {
                read,
                decoder: FrameDecoder::for_stream(self.stream_type),
                rx_buf: self.rx_buf,
            },
        )
    }
}

/// Outbound write half of a split [`ClientIpcStream`].
#[derive(Debug)]
pub struct ClientIpcSend {
    write: WriteHalf<IpcStream>,
    max_frame_size: usize,
}

impl ClientIpcSend {
    /// Encodes and sends one frame to the remote host.
    pub async fn send_raw(&mut self, tag: u8, payload: &[u8]) -> Result<(), ClientError> {
        write_raw_frame(&mut self.write, tag, payload, self.max_frame_size).await?;
        self.write
            .flush()
            .await
            .map_err(|e| ClientError::io("flush client IPC write half", e))
    }

    /// Writes a pre-encoded wire frame directly to the remote host.
    pub async fn send_encoded(&mut self, frame_bytes: &[u8]) -> Result<(), ClientError> {
        self.write
            .write_all(frame_bytes)
            .await
            .map_err(|e| ClientError::io("write client IPC write half", e))?;
        self.write
            .flush()
            .await
            .map_err(|e| ClientError::io("flush client IPC write half", e))
    }

    /// Signals EOF on the outbound direction.
    pub async fn finish(&mut self) -> Result<(), ClientError> {
        self.write
            .shutdown()
            .await
            .map_err(|e| ClientError::io("shutdown client IPC write half", e))
    }
}

/// Inbound read half of a split [`ClientIpcStream`].
#[derive(Debug)]
pub struct ClientIpcRecv {
    read: ReadHalf<IpcStream>,
    decoder: FrameDecoder,
    rx_buf: BytesMut,
}

impl ClientIpcRecv {
    /// Reads and decodes the next [`RawFrame`], returning `Ok(None)` on clean EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<RawFrame>, ClientError> {
        read_raw_frame(&mut self.read, &self.decoder, &mut self.rx_buf).await
    }
}

/// Ensures a background client daemon is running for `config_dir`, spawning
/// `<exe_path> daemon --background` (detached without console window on Windows)
/// if necessary and waiting with backoff until its local IPC endpoint is ready.
pub async fn ensure_daemon_running(
    config_dir: &Path,
    exe_path: &Path,
) -> Result<DaemonClient, ClientError> {
    ensure_daemon_running_with_timeout(config_dir, exe_path, DEFAULT_STARTUP_TIMEOUT).await
}

/// Same as [`ensure_daemon_running`] with an explicit startup wait budget.
pub async fn ensure_daemon_running_with_timeout(
    config_dir: &Path,
    exe_path: &Path,
    startup_timeout: Duration,
) -> Result<DaemonClient, ClientError> {
    let client = DaemonClient::new(ConfigPaths::from_dir(config_dir));
    if client.daemon_status().await.is_ok() {
        return Ok(client);
    }

    // Fail fast with exact TOML parse errors instead of waiting 5s for a crashing daemon.
    let paths = ConfigPaths::from_dir(config_dir);
    if paths.client_config().exists() {
        natmux_net::ClientConfig::load_or_init(&paths.client_config())?;
    }
    if paths.peers().exists() {
        natmux_net::PeersStore::load_or_init(&paths.peers())?;
    }

    let mut child = spawn_detached_daemon(config_dir, exe_path)?;
    let deadline = Instant::now() + startup_timeout;
    let mut backoff = INITIAL_BACKOFF;

    loop {
        if client.daemon_status().await.is_ok() {
            return Ok(client);
        }

        if let Some(status) = child
            .try_wait()
            .map_err(|e| ClientError::io("poll spawned daemon process", e))?
        {
            // Another concurrent caller may have won the pipe/socket race while our child exited.
            if client.daemon_status().await.is_ok() {
                return Ok(client);
            }
            return Err(ClientError::DaemonUnavailable(format!(
                "background daemon exited prematurely with status {status}"
            )));
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(ClientError::DaemonUnavailable(format!(
                "timed out after {startup_timeout:?} waiting for {}",
                client.endpoint()
            )));
        }

        let sleep_for = backoff.min(deadline - now);
        tokio::time::sleep(sleep_for).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

fn spawn_detached_daemon(
    config_dir: &Path,
    exe_path: &Path,
) -> Result<std::process::Child, ClientError> {
    let mut cmd = Command::new(exe_path);
    cmd.args(["daemon", "--background"])
        .env(natmux_net::config::CONFIG_DIR_ENV, config_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, DETACHED_PROCESS};
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    cmd.spawn()
        .map_err(|e| ClientError::io("spawn background client daemon", e))
}

async fn read_ipc_response(
    stream: &mut IpcStream,
    rx_buf: &mut BytesMut,
) -> Result<LocalResponse, ClientError> {
    let Some(frame) = read_ipc_frame(stream, rx_buf).await? else {
        return Err(ClientError::UnexpectedIpcResponse(
            "daemon closed local IPC connection before sending response".to_owned(),
        ));
    };
    match frame {
        LocalIpcFrame::Response(resp) => Ok(resp),
        LocalIpcFrame::Request(_) => Err(ClientError::UnexpectedIpcResponse(
            "expected LocalResponse frame, received LocalRequest".to_owned(),
        )),
    }
}

fn extract_response_kind(resp: LocalResponse) -> Result<local_response::Kind, ClientError> {
    let kind = resp.kind()?.clone();
    if let local_response::Kind::Error(err) = kind {
        let code = err.error_code().unwrap_or(ErrorCode::Internal);
        return Err(ClientError::RemoteRejected {
            code,
            message: err.message,
        });
    }
    Ok(kind)
}

fn expect_ok(kind: local_response::Kind) -> Result<(), ClientError> {
    match kind {
        local_response::Kind::Ok(_) => Ok(()),
        other => Err(unexpected_kind("Ok", &other)),
    }
}

fn unexpected_kind(expected: &str, actual: &local_response::Kind) -> ClientError {
    let actual_name = match actual {
        local_response::Kind::Ok(_) => "Ok",
        local_response::Kind::Error(_) => "Error",
        local_response::Kind::StreamOpened(_) => "StreamOpened",
        local_response::Kind::Status(_) => "Status",
        local_response::Kind::Peers(_) => "Peers",
        local_response::Kind::Paired(_) => "Paired",
        local_response::Kind::HostTicket(_) => "HostTicket",
        local_response::Kind::HostPeers(_) => "HostPeers",
        local_response::Kind::AccountStatus(_) => "AccountStatus",
        local_response::Kind::Sessions(_) => "Sessions",
        local_response::Kind::VideoBridge(_) => "VideoBridge",
        local_response::Kind::PendingConfirmations(_) => "PendingConfirmations",
        local_response::Kind::HostPtyEvents(_) => "HostPtyEvents",
        local_response::Kind::UpgradeHost(_) => "UpgradeHost",
        local_response::Kind::HostUpgradeStatus(_) => "HostUpgradeStatus",
        local_response::Kind::SupportOffer(_) => "SupportOffer",
        local_response::Kind::SupportOfferConnected(_) => "SupportOfferConnected",
    };
    ClientError::UnexpectedIpcResponse(format!(
        "expected `{expected}` response, got `{actual_name}`"
    ))
}
