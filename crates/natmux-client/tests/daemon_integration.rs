use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use natmux_client::{
    ClientDaemon, ClientError, DaemonClient, DaemonOptions, ensure_daemon_running_with_timeout,
    ipc_endpoint_for_paths,
};
use natmux_net::{
    ConfigPaths, EndpointConfig, HostHandshakeGate, NatmuxEndpoint, PairingManager, PairingTicket,
    PeersStore, SavedPeer, host_handshake, init_host_state,
};
use natmux_proto::constants::MAX_PTY_FRAME;
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::pty::{PtyExit, PtyFrame, PtyOpen};
use natmux_proto::{ErrorCode, Role, StreamType};
use prost::Message;
use tokio::sync::{Mutex, Notify, RwLock};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

struct NodeDir {
    path: PathBuf,
}

impl NodeDir {
    fn new(name: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "natmux-client-test-{name}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create isolated node temp dir");
        Self { path: dir }
    }

    fn paths(&self) -> ConfigPaths {
        ConfigPaths::from_dir(&self.path)
    }
}

impl Drop for NodeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_ipc_management_roundtrip_and_multi_node_isolation() {
    let dir_a = NodeDir::new("ipc-a");
    let dir_b = NodeDir::new("ipc-b");

    assert_ne!(
        ipc_endpoint_for_paths(&dir_a.paths()),
        ipc_endpoint_for_paths(&dir_b.paths())
    );

    let mut daemon_a = ClientDaemon::start_with_options(
        dir_a.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start daemon A");

    let mut daemon_b = ClientDaemon::start_with_options(
        dir_b.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start daemon B");

    let client_a = DaemonClient::new(dir_a.paths());
    let client_b = DaemonClient::new(dir_b.paths());

    let status_a = client_a.daemon_status().await.expect("status A");
    let status_b = client_b.daemon_status().await.expect("status B");
    assert!(status_a.daemon_running);
    assert!(status_b.daemon_running);
    assert_eq!(
        status_a.client_endpoint_id,
        daemon_a.client_endpoint_id().to_string()
    );
    assert_ne!(status_a.client_endpoint_id, status_b.client_endpoint_id);
    assert!(status_a.peer.is_none());

    // ensure_daemon_running must connect immediately when daemon is already live.
    let ensured = ensure_daemon_running_with_timeout(
        dir_a.paths().dir(),
        Path::new("nonexistent-natmux-exe"),
        Duration::from_millis(500),
    )
    .await
    .expect("attach to running daemon");
    assert!(ensured.daemon_status().await.unwrap().daemon_running);

    // Populate a peer in daemon B's peers.toml before starting? Wait: daemon A is running,
    // so verify empty list first, then test error paths and management RPCs via a seeded peer.
    let initial_peers = client_a.list_peers(false).await.expect("list empty peers");
    assert!(initial_peers.saved.is_empty());

    // Seed a peer into a third daemon's store before start to test Rename, SetAddr, Forget.
    let dir_c = NodeDir::new("ipc-c");
    let fake_host_id = natmux_net::generate_secret_key().public();
    let other_host_id = natmux_net::generate_secret_key().public();
    let mut store = PeersStore::default();
    store.upsert(
        "old-box".to_owned(),
        SavedPeer {
            endpoint_id: fake_host_id,
            relay_url: None,
            direct_addrs: vec![],
            updated_at_unix_secs: None,
            account_synced: false,
        },
    );
    store.upsert(
        "keep-box".to_owned(),
        SavedPeer {
            endpoint_id: other_host_id,
            relay_url: None,
            direct_addrs: vec![],
            updated_at_unix_secs: None,
            account_synced: false,
        },
    );
    store.save(&dir_c.paths().peers()).unwrap();

    let mut daemon_c = ClientDaemon::start_with_options(
        dir_c.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start daemon C");
    let client_c = DaemonClient::new(dir_c.paths());

    let peers = client_c.list_peers(false).await.unwrap();
    assert_eq!(peers.saved.len(), 2);
    assert!(!peers.saved[0].connected);

    // Rename succeeds and persists to peers.toml.
    client_c.rename("old-box", "new-box").await.unwrap();
    let err = client_c.rename("new-box", "keep-box").await.unwrap_err();
    assert!(matches!(
        err,
        ClientError::RemoteRejected {
            code: ErrorCode::InvalidArgument,
            ..
        }
    ));

    // SetAddr validates inputs and updates saved addresses.
    let bad_addr = client_c
        .set_addr("new-box", None, vec!["not-an-ip".to_owned()])
        .await
        .unwrap_err();
    assert!(matches!(
        bad_addr,
        ClientError::RemoteRejected {
            code: ErrorCode::InvalidArgument,
            ..
        }
    ));
    client_c
        .set_addr(
            "new-box",
            Some("https://relay.example.com"),
            vec!["127.0.0.1:47800".to_owned()],
        )
        .await
        .unwrap();

    let updated = client_c.list_peers(false).await.unwrap();
    let renamed_peer = updated
        .saved
        .iter()
        .find(|p| p.name == "new-box")
        .expect("renamed peer present");
    assert_eq!(
        renamed_peer.relay_url.as_deref(),
        Some("https://relay.example.com")
    );
    assert_eq!(renamed_peer.direct_addrs, vec!["127.0.0.1:47800"]);

    // Forget removes the entry and returns NotFound on repeat.
    client_c.forget("new-box").await.unwrap();
    let not_found = client_c.forget("new-box").await.unwrap_err();
    assert!(matches!(
        not_found,
        ClientError::RemoteRejected {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    let disk_peers = PeersStore::load_or_init(&dir_c.paths().peers()).unwrap();
    assert!(disk_peers.get("new-box").is_none());
    assert!(disk_peers.get("keep-box").is_some());

    // Shutdown RPC exits cleanly.
    client_a.shutdown().await.unwrap();
    client_b.shutdown().await.unwrap();
    client_c.shutdown().await.unwrap();
    tokio::time::timeout(TEST_TIMEOUT, daemon_a.wait())
        .await
        .expect("daemon A exits")
        .unwrap();
    tokio::time::timeout(TEST_TIMEOUT, daemon_b.wait())
        .await
        .expect("daemon B exits")
        .unwrap();
    tokio::time::timeout(TEST_TIMEOUT, daemon_c.wait())
        .await
        .expect("daemon C exits")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_exits_after_idle_timeout_when_no_activity() {
    let dir = NodeDir::new("idle");
    let mut daemon = ClientDaemon::start_with_options(
        dir.paths(),
        DaemonOptions {
            idle_timeout: Some(Duration::from_millis(150)),
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start idle-timed daemon");

    let client = DaemonClient::new(dir.paths());
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(client.daemon_status().await.unwrap().daemon_running);

    let after_rpc = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), daemon.wait())
        .await
        .expect("daemon must shut down after idle timeout")
        .expect("daemon exits cleanly");

    assert!(
        after_rpc.elapsed() >= Duration::from_millis(100),
        "idle timer must reset on RPC activity"
    );
    assert!(client.daemon_status().await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_stream_prevents_idle_shutdown_until_closed() {
    let host_dir = NodeDir::new("idle-stream-host");
    let client_dir = NodeDir::new("idle-stream-client");

    let pairing = Arc::new(PairingManager::new());
    let created = pairing.create_ticket(Role::Terminal, None);
    let (host_ep, _mock_host, host_task) = spawn_mock_host(&host_dir, Arc::clone(&pairing)).await;

    let ticket = PairingTicket {
        endpoint_id: host_ep.id(),
        relay_url: None,
        direct_addrs: host_ep.addr().ip_addrs().copied().collect(),
        pair_secret: created.secret,
    }
    .encode()
    .unwrap();

    let mut daemon = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            idle_timeout: Some(Duration::from_millis(150)),
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start idle-timed daemon");
    let client = DaemonClient::new(client_dir.paths());
    client.pair(&ticket, Some("host")).await.unwrap();

    let pty_open = PtyOpen {
        shell: "pwsh".to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let (_, ipc_stream) = client
        .open_stream("host", StreamType::Pty, pty_open)
        .await
        .unwrap();
    let (mut ipc_tx, mut ipc_rx) = ipc_stream.into_split();

    // Hold the stream open longer than idle_timeout (150ms) and verify it stays alive.
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert!(client.daemon_status().await.unwrap().daemon_running);

    let data = PtyFrame::Data(Bytes::from_static(b"still-alive"))
        .encode_to_bytes()
        .unwrap();
    ipc_tx.send_encoded(&data).await.unwrap();
    let reply = PtyFrame::from_raw(ipc_rx.recv_raw().await.unwrap().unwrap()).unwrap();
    assert!(matches!(reply, PtyFrame::Data(_)));

    let close = PtyFrame::Close.encode_to_bytes().unwrap();
    ipc_tx.send_encoded(&close).await.unwrap();
    assert!(matches!(
        PtyFrame::from_raw(ipc_rx.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Exit(PtyExit { code: 0 })
    ));
    ipc_tx.finish().await.unwrap();
    drop(ipc_tx);
    drop(ipc_rx);

    let closed_at = Instant::now();
    tokio::time::timeout(Duration::from_secs(3), daemon.wait())
        .await
        .expect("daemon shuts down after stream closes")
        .unwrap();
    assert!(closed_at.elapsed() >= Duration::from_millis(100));

    host_ep.close().await;
    host_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ensure_daemon_running_fails_cleanly_for_missing_binary() {
    let dir = NodeDir::new("missing-bin");
    let err = ensure_daemon_running_with_timeout(
        dir.paths().dir(),
        Path::new("nonexistent-natmux-binary-12345"),
        Duration::from_millis(300),
    )
    .await
    .expect_err("missing binary must fail");
    assert!(matches!(err, ClientError::Io { .. }));
}

struct MockHostState {
    accepted_connections: AtomicUsize,
    connection_stable_ids: Mutex<Vec<usize>>,
    active_connections: Mutex<Vec<natmux_net::NatmuxConnection>>,
    conn_dropped_notify: Notify,
}

async fn spawn_mock_host(
    host_dir: &NodeDir,
    pairing: Arc<PairingManager>,
) -> (
    NatmuxEndpoint,
    Arc<MockHostState>,
    tokio::task::JoinHandle<()>,
) {
    let host_state = init_host_state(&host_dir.paths()).unwrap();
    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .expect("bind mock host");

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::new(RwLock::new(host_state.acl)),
        Some(host_state.paths.acl()),
        pairing,
    );

    let mock_state = Arc::new(MockHostState {
        accepted_connections: AtomicUsize::new(0),
        connection_stable_ids: Mutex::new(Vec::new()),
        active_connections: Mutex::new(Vec::new()),
        conn_dropped_notify: Notify::new(),
    });

    let ep_clone = host_ep.clone();
    let ms_clone = Arc::clone(&mock_state);
    let task = tokio::spawn(async move {
        let next_stream_id = Arc::new(AtomicU64::new(1));
        while let Some(incoming) = ep_clone.accept().await {
            let ep = ep_clone.clone();
            let g = gate.clone();
            let ms = Arc::clone(&ms_clone);
            let sid_counter = Arc::clone(&next_stream_id);
            tokio::spawn(async move {
                let Ok(conn) = ep.finish_incoming(incoming).await else {
                    return;
                };
                let Ok(peer) = host_handshake(conn, &g).await else {
                    return;
                };

                ms.accepted_connections.fetch_add(1, Ordering::SeqCst);
                let conn_id = peer.connection.stable_id();
                ms.connection_stable_ids.lock().await.push(conn_id);
                ms.active_connections
                    .lock()
                    .await
                    .push(peer.connection.clone());

                let _keep_control = peer.control_stream;
                loop {
                    let Ok(mut stream) = peer.connection.accept_bi_stream().await else {
                        ms.conn_dropped_notify.notify_waiters();
                        break;
                    };
                    let stream_id = sid_counter.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        handle_mock_host_stream(&mut stream, conn_id, stream_id).await;
                    });
                }
            });
        }
    });

    (host_ep, mock_state, task)
}

async fn handle_mock_host_stream(
    stream: &mut natmux_net::FramedBiStream,
    conn_id: usize,
    stream_id: u64,
) {
    match stream.stream_type() {
        StreamType::Pty => {
            let Some(raw) = stream.recv_raw().await.ok().flatten() else {
                return;
            };
            let Ok(PtyFrame::Open(open)) = PtyFrame::from_raw(raw) else {
                return;
            };
            let accepted = PtyFrame::Accepted(OpenAccepted {
                stream_id,
                detail: format!("conn:{conn_id}:{}", open.shell),
            })
            .encode_to_bytes()
            .unwrap();
            if stream.send_encoded(&accepted).await.is_err() {
                return;
            }
            while let Ok(Some(raw)) = stream.recv_raw().await {
                match PtyFrame::from_raw(raw) {
                    Ok(PtyFrame::Data(data)) => {
                        let mut reply = format!("c{conn_id}/s{stream_id}:").into_bytes();
                        reply.extend_from_slice(&data);
                        let frame = PtyFrame::Data(Bytes::from(reply))
                            .encode_to_bytes()
                            .unwrap();
                        if stream.send_encoded(&frame).await.is_err() {
                            break;
                        }
                    }
                    Ok(PtyFrame::Close) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let exit = PtyFrame::Exit(PtyExit { code: 0 })
                .encode_to_bytes()
                .unwrap();
            let _ = stream.send_encoded(&exit).await;
            let _ = stream.finish();
        }
        StreamType::Exec => {
            let Some(raw) = stream.recv_raw().await.ok().flatten() else {
                return;
            };
            let Ok(ExecFrame::Open(open)) = ExecFrame::from_raw(raw) else {
                return;
            };
            if open.command.as_deref() == Some("forbidden-cmd") {
                let rejected = ExecFrame::Rejected(OpenRejected::new(
                    ErrorCode::Forbidden,
                    "missing exec capability",
                ))
                .encode_to_bytes()
                .unwrap();
                let _ = stream.send_encoded(&rejected).await;
                let _ = stream.finish();
                return;
            }
            let accepted = ExecFrame::Accepted(OpenAccepted {
                stream_id,
                detail: format!("conn:{conn_id}"),
            })
            .encode_to_bytes()
            .unwrap();
            if stream.send_encoded(&accepted).await.is_err() {
                return;
            }
            let out = format!(
                "exec:conn={conn_id}:cmd={}",
                open.command.unwrap_or_default()
            );
            let stdout = ExecFrame::Stdout(Bytes::from(out))
                .encode_to_bytes()
                .unwrap();
            let exit = ExecFrame::Exit(ExecExit {
                code: 42,
                duration_ms: 1,
                timed_out: false,
                truncated: false,
            })
            .encode_to_bytes()
            .unwrap();
            let _ = stream.send_encoded(&stdout).await;
            let _ = stream.send_encoded(&exit).await;
            let _ = stream.finish();
        }
        _ => {}
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_pair_multiplexed_streams_and_lazy_reconnect() {
    let host_dir = NodeDir::new("e2e-host");
    let client_dir = NodeDir::new("e2e-client");

    let pairing = Arc::new(PairingManager::new());
    let created = pairing.create_ticket(Role::Terminal, None);
    let (host_ep, mock_host, host_task) = spawn_mock_host(&host_dir, Arc::clone(&pairing)).await;

    let ticket = PairingTicket {
        endpoint_id: host_ep.id(),
        relay_url: None,
        direct_addrs: host_ep.addr().ip_addrs().copied().collect(),
        pair_secret: created.secret,
    }
    .encode()
    .unwrap();

    let mut daemon = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            idle_timeout: Some(Duration::from_secs(30)),
            loopback: true,
            client_name: Some("dev-laptop".to_owned()),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start client daemon");
    let client = DaemonClient::new(client_dir.paths());

    // 1. Pair via ticket and verify peers.toml persistence.
    let paired = client
        .pair(&ticket, Some("home-pc"))
        .await
        .expect("pair via daemon");
    assert_eq!(paired.name, "home-pc");
    assert_eq!(paired.endpoint_id, host_ep.id().to_string());

    let disk_peers = PeersStore::load_or_init(&client_dir.paths().peers()).unwrap();
    assert!(disk_peers.get("home-pc").is_some());

    // 2. Status reuses the warm pooled connection.
    let status = client.status("home-pc").await.expect("peer status");
    let peer_status = status.peer.expect("peer status present");
    assert!(peer_status.connected);
    assert_eq!(peer_status.path_kind, "direct");
    assert!(peer_status.rtt_ms.is_some());
    assert_eq!(mock_host.accepted_connections.load(Ordering::SeqCst), 1);

    // 3. Multiple concurrent streams share ONE NatmuxConnection.
    let pty_open_a = PtyOpen {
        shell: "pwsh".to_owned(),
        cols: 120,
        rows: 40,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let pty_open_b = PtyOpen {
        shell: "cmd".to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let exec_open = ExecOpen {
        command: Some("whoami".to_owned()),
        argv: Vec::new(),
        shell: ExecShell::PowerShell as i32,
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms: None,
        max_output_bytes: None,
        stream_stdin: false,
    }
    .encode_to_vec();

    let (
        (opened_pty_a, mut stream_pty_a),
        (opened_pty_b, mut stream_pty_b),
        (_opened_exec, mut stream_exec),
    ) = tokio::try_join!(
        client.open_stream("home-pc", StreamType::Pty, pty_open_a),
        client.open_stream("home-pc", StreamType::Pty, pty_open_b),
        client.open_stream("home-pc", StreamType::Exec, exec_open),
    )
    .expect("concurrent streams open");

    assert_ne!(opened_pty_a.stream_id, opened_pty_b.stream_id);
    assert_eq!(
        mock_host.accepted_connections.load(Ordering::SeqCst),
        1,
        "all concurrent streams must reuse one pooled QUIC connection"
    );

    // Verify bidirectional frame exchange on both PTY streams and Exec stream.
    let data_a = PtyFrame::Data(Bytes::from_static(b"hello-a"))
        .encode_to_bytes()
        .unwrap();
    let data_b = PtyFrame::Data(Bytes::from_static(b"hello-b"))
        .encode_to_bytes()
        .unwrap();
    stream_pty_a.send_encoded(&data_a).await.unwrap();
    stream_pty_b.send_encoded(&data_b).await.unwrap();

    let reply_a = PtyFrame::from_raw(stream_pty_a.recv_raw().await.unwrap().unwrap()).unwrap();
    let reply_b = PtyFrame::from_raw(stream_pty_b.recv_raw().await.unwrap().unwrap()).unwrap();
    let first_conn_id = mock_host.connection_stable_ids.lock().await[0];
    assert_eq!(
        reply_a,
        PtyFrame::Data(Bytes::from(format!(
            "c{first_conn_id}/s{}:hello-a",
            opened_pty_a.stream_id
        )))
    );
    assert_eq!(
        reply_b,
        PtyFrame::Data(Bytes::from(format!(
            "c{first_conn_id}/s{}:hello-b",
            opened_pty_b.stream_id
        )))
    );

    let exec_stdout = ExecFrame::from_raw(stream_exec.recv_raw().await.unwrap().unwrap()).unwrap();
    assert_eq!(
        exec_stdout,
        ExecFrame::Stdout(Bytes::from(format!("exec:conn={first_conn_id}:cmd=whoami")))
    );
    let exec_exit = ExecFrame::from_raw(stream_exec.recv_raw().await.unwrap().unwrap()).unwrap();
    assert!(matches!(
        exec_exit,
        ExecFrame::Exit(ExecExit { code: 42, .. })
    ));
    assert!(stream_exec.recv_raw().await.unwrap().is_none());

    // Close PTY streams cleanly.
    let close_frame = PtyFrame::Close.encode_to_bytes().unwrap();
    stream_pty_a.send_encoded(&close_frame).await.unwrap();
    stream_pty_b.send_encoded(&close_frame).await.unwrap();
    assert!(matches!(
        PtyFrame::from_raw(stream_pty_a.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Exit(PtyExit { code: 0 })
    ));
    assert!(matches!(
        PtyFrame::from_raw(stream_pty_b.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Exit(PtyExit { code: 0 })
    ));
    drop(stream_pty_a);
    drop(stream_pty_b);
    drop(stream_exec);

    // 4. OpenRejected propagates cleanly from host through daemon to DaemonClient.
    let rejected_open = ExecOpen {
        command: Some("forbidden-cmd".to_owned()),
        argv: Vec::new(),
        shell: ExecShell::Default as i32,
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms: None,
        max_output_bytes: None,
        stream_stdin: false,
    }
    .encode_to_vec();
    let reject_err = client
        .open_stream("home-pc", StreamType::Exec, rejected_open)
        .await
        .expect_err("rejected stream must return error");
    assert!(matches!(
        reject_err,
        ClientError::RemoteRejected {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 5. Oversized frame payload is rejected with LimitExceeded before hitting the wire.
    let oversized_open = vec![0u8; MAX_PTY_FRAME + 1];
    let limit_err = client
        .open_stream("home-pc", StreamType::Pty, oversized_open)
        .await
        .expect_err("oversized open payload must fail");
    assert_eq!(limit_err.error_code(), ErrorCode::LimitExceeded);

    // 6. Simulate QUIC idle-timeout / connection drop on the host side.
    {
        let conns = mock_host.active_connections.lock().await;
        for c in conns.iter() {
            c.close(b"simulated idle timeout");
        }
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let peers = client.list_peers(false).await.unwrap();
            if peers
                .saved
                .iter()
                .any(|p| p.name == "home-pc" && !p.connected)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("daemon pool detects dropped connection");

    // 7. Next OpenStream transparently reconnects without restarting the daemon!
    let reconnect_exec = ExecOpen {
        command: Some("after-drop".to_owned()),
        argv: Vec::new(),
        shell: ExecShell::Default as i32,
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms: None,
        max_output_bytes: None,
        stream_stdin: false,
    }
    .encode_to_vec();
    let (_, mut stream_reconnected) = client
        .open_stream("home-pc", StreamType::Exec, reconnect_exec)
        .await
        .expect("lazy reconnect succeeds transparently");

    assert_eq!(mock_host.accepted_connections.load(Ordering::SeqCst), 2);
    let second_conn_id = mock_host.connection_stable_ids.lock().await[1];
    assert_ne!(first_conn_id, second_conn_id);

    let reconnected_stdout =
        ExecFrame::from_raw(stream_reconnected.recv_raw().await.unwrap().unwrap()).unwrap();
    assert_eq!(
        reconnected_stdout,
        ExecFrame::Stdout(Bytes::from(format!(
            "exec:conn={second_conn_id}:cmd=after-drop"
        )))
    );
    drop(stream_reconnected);

    // 8. Drop connection again and verify `status` also transparently reconnects.
    {
        let conns = mock_host.active_connections.lock().await;
        for c in conns.iter() {
            c.close(b"simulated idle timeout 2");
        }
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    let reconnected_status = client
        .status("home-pc")
        .await
        .expect("status triggers lazy reconnect");
    assert!(reconnected_status.peer.unwrap().connected);
    assert_eq!(mock_host.accepted_connections.load(Ordering::SeqCst), 3);

    // Clean shutdown.
    client.shutdown().await.unwrap();
    tokio::time::timeout(TEST_TIMEOUT, daemon.wait())
        .await
        .expect("daemon shuts down cleanly")
        .unwrap();

    host_ep.close().await;
    host_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn video_websocket_bridge_and_input_uni_stream_proxy_work() {
    use futures_util::StreamExt;
    use natmux_proto::wire::input::{InputFrame, InputStreamHeader, KeyEvent};
    use natmux_proto::wire::video::{VideoFrame, VideoFrameChunk, VideoStreamHeader};
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;

    let host_dir = NodeDir::new("v03-host");
    let client_dir = NodeDir::new("v03-client");
    let host_paths = host_dir.paths();
    let client_paths = client_dir.paths();

    let host_state = init_host_state(&host_paths).unwrap();
    let _client_state = natmux_net::init_client_state(&client_paths).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pairing = Arc::new(PairingManager::new());
    let ticket = pairing.create_ticket(Role::Admin, None);
    let ticket_str = PairingTicket {
        endpoint_id: host_ep.id(),
        relay_url: None,
        direct_addrs: host_ep.addr().ip_addrs().copied().collect(),
        pair_secret: ticket.secret,
    }
    .encode()
    .unwrap();

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    );

    let (got_input_tx, got_input_rx) = tokio::sync::oneshot::channel();
    let (send_video_tx, send_video_rx) = tokio::sync::oneshot::channel::<()>();
    let host_ep_bg = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = host_ep_bg
            .accept_connection(TEST_TIMEOUT)
            .await
            .unwrap()
            .unwrap();
        let peer = host_handshake(conn.clone(), &gate).await.unwrap();

        // Wait until client has subscribed to `scr-1` before pushing Video uni-stream.
        let _ = send_video_rx.await;
        let mut video_send = conn.open_uni_stream(StreamType::Video).await.unwrap();
        video_send
            .send_encoded(
                &VideoFrame::Header(VideoStreamHeader {
                    session_id: "scr-1".to_owned(),
                })
                .encode_to_bytes()
                .unwrap(),
            )
            .await
            .unwrap();
        video_send
            .send_encoded(
                &VideoFrame::Frame(VideoFrameChunk {
                    pts_us: 42_000,
                    width: 1280,
                    height: 720,
                    is_keyframe: true,
                    annex_b: vec![0, 0, 0, 1, 0x65, 0x88],
                })
                .encode_to_bytes()
                .unwrap(),
            )
            .await
            .unwrap();

        // Accept inbound Input uni-stream from daemon.
        let mut input_recv = conn.accept_uni_stream().await.unwrap();
        assert_eq!(input_recv.stream_type(), StreamType::Input);
        let h = InputFrame::from_raw(input_recv.recv_raw().await.unwrap().unwrap()).unwrap();
        assert_eq!(
            h,
            InputFrame::Header(InputStreamHeader {
                session_id: "scr-1".to_owned()
            })
        );
        let k = InputFrame::from_raw(input_recv.recv_raw().await.unwrap().unwrap()).unwrap();
        let _ = got_input_tx.send(k);
        drop(peer);
    });

    let mut daemon = ClientDaemon::start_with_options(
        client_paths.clone(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let client = DaemonClient::new(client_paths);
    let paired = client.pair(&ticket_str, Some("gui-host")).await.unwrap();
    assert_eq!(paired.name, "gui-host");

    let bridge = client.subscribe_video("gui-host", "scr-1").await.unwrap();
    let _ = send_video_tx.send(());

    // Wrong token must be rejected during WebSocket handshake.
    let bad_url = format!("{}?token=wrong", bridge.ws_url);
    assert!(connect_async(&bad_url).await.is_err());

    // Valid token receives the encoded binary video packet.
    let good_url = format!("{}?token={}", bridge.ws_url, bridge.token);
    let (mut ws, _) = connect_async(&good_url).await.unwrap();
    let msg = tokio::time::timeout(TEST_TIMEOUT, ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Binary(bin) = msg else {
        panic!("expected binary WebSocket video message");
    };
    assert_eq!(u64::from_le_bytes(bin[0..8].try_into().unwrap()), 42_000);
    assert_eq!(u32::from_le_bytes(bin[8..12].try_into().unwrap()), 1280);
    assert_eq!(u32::from_le_bytes(bin[12..16].try_into().unwrap()), 720);
    assert_eq!(bin[16], 1); // keyframe
    assert_eq!(&bin[17..], &[0, 0, 0, 1, 0x65, 0x88]);

    // Input uni-stream proxy forwards KeyEvent end-to-end.
    let (_opened, mut input_stream) = client.open_input_stream("gui-host", "scr-1").await.unwrap();
    input_stream
        .send_encoded(
            &InputFrame::Key(KeyEvent {
                hid_usage: 0x2C,
                pressed: true,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    input_stream.finish_write().await.unwrap();

    let got_key = tokio::time::timeout(TEST_TIMEOUT, got_input_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        got_key,
        InputFrame::Key(KeyEvent {
            hid_usage: 0x2C,
            pressed: true,
        })
    );

    client.shutdown().await.unwrap();
    tokio::time::timeout(TEST_TIMEOUT, daemon.wait())
        .await
        .unwrap()
        .unwrap();
    host_ep.close().await;
    host_task.abort();
}
