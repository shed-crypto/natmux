#![cfg(windows)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use natmux_client::{ClientDaemon, DaemonClient, DaemonOptions};
use natmux_host::HostRuntime;
use natmux_net::{ConfigPaths, EndpointConfig, init_host_state};
use natmux_proto::Role;
use natmux_proto::wire::input::{InputFrame, KeyEvent};
use natmux_proto::wire::screen::{
    ScreenFrame, ScreenMode, ScreenOpen, ScreenSourceKind, ScreenSourceRef, ScreenStartRequest,
    ScreenViewportUpdate, screen_open,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TempNode {
    path: std::path::PathBuf,
}

impl TempNode {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "natmux-v03-e2e-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn paths(&self) -> ConfigPaths {
        ConfigPaths::from_dir(&self.path)
    }
}

impl Drop for TempNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_v03_daemon_client_screen_start_subscribe_video_and_input() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("natmux_host=debug,natmux_client=debug")
        .with_test_writer()
        .try_init();
    let host_dir = TempNode::new("host");
    let client_dir = TempNode::new("client");

    let host_paths = host_dir.paths();
    let host_state = init_host_state(&host_paths).unwrap();
    let host_secret = host_state.secret_key.clone();
    let rt = HostRuntime::bind(host_state, EndpointConfig::loopback(host_secret))
        .await
        .unwrap();
    let shutdown = rt.shutdown_handle();
    let host_task = tokio::spawn(async move { rt.run().await });

    // Issue pairing ticket via host IPC
    let ticket = natmux_host::host_pair(&host_paths, Role::Admin, Some(60))
        .await
        .unwrap();

    let mut daemon = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            idle_timeout: Some(Duration::from_secs(30)),
            loopback: true,
            client_name: Some("v03-gui-test".to_owned()),
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let client = DaemonClient::new(client_dir.paths());
    client.pair(&ticket.ticket, Some("local-pc")).await.unwrap();

    // 1. List sources
    let sources = client.list_screen_sources("local-pc").await.unwrap();
    assert!(!sources.monitors.is_empty());

    // 2. Open screen session exactly like natmux-gui commands.rs
    let open = ScreenOpen {
        op: Some(screen_open::Op::Start(ScreenStartRequest {
            source: Some(ScreenSourceRef {
                kind: ScreenSourceKind::Monitor as i32,
                id: "monitor:0".to_owned(),
            }),
            mode: ScreenMode::Smooth as i32,
            viewport_width: 1280,
            viewport_height: 720,
        })),
    };
    let (opened, screen_stream) = client.open_screen_stream("local-pc", open).await.unwrap();
    eprintln!("OPENED DETAIL: {:?}", opened.detail);
    let session_id = opened.detail.split(':').next().unwrap().to_owned();
    assert!(session_id.starts_with("scr-"));

    // 3. Subscribe to localhost video WebSocket bridge
    let bridge = client
        .subscribe_video("local-pc", &session_id)
        .await
        .unwrap();
    eprintln!("BRIDGE: {} token={}", bridge.ws_url, bridge.token);

    // 4. Open Input uni-stream
    let (_in_opened, mut input_stream) = client
        .open_input_stream("local-pc", &session_id)
        .await
        .unwrap();

    // 5. Split screen_stream like commands.rs
    let (mut screen_send, mut screen_recv) = screen_stream.into_split();

    // 6. Connect raw WebSocket client to bridge.ws_url?token=... and read 1 binary frame
    let addr = bridge
        .ws_url
        .strip_prefix("ws://")
        .unwrap()
        .trim_end_matches('/');
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /?token={} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        bridge.token
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut hdr_buf = vec![0u8; 1024];
    let n = tcp.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.contains("101 Switching Protocols"),
        "ws handshake failed: {hdr_str}"
    );

    // 7. Send ViewportUpdate, RequestKeyframe, and Input ReleaseAll
    screen_send
        .send_encoded(
            &ScreenFrame::ViewportUpdate(ScreenViewportUpdate {
                width: 1280,
                height: 720,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    screen_send
        .send_encoded(&ScreenFrame::RequestKeyframe.encode_to_bytes().unwrap())
        .await
        .unwrap();
    input_stream
        .send_encoded(
            &InputFrame::Key(KeyEvent {
                hid_usage: 0x04,
                pressed: false,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();

    // 8. Verify screen_recv stays open and does NOT emit Close/Stop
    for _ in 0..3 {
        match tokio::time::timeout(Duration::from_millis(250), screen_recv.recv_raw()).await {
            Ok(Ok(Some(raw))) => {
                let frame = ScreenFrame::from_raw(raw).unwrap();
                eprintln!("SCREEN RECV: {frame:?}");
                assert!(
                    !matches!(frame, ScreenFrame::Close | ScreenFrame::Stop(_)),
                    "screen session stopped unexpectedly: {frame:?}"
                );
            }
            Ok(Ok(None)) => panic!("screen_recv hit EOF unexpectedly!"),
            Ok(Err(e)) => panic!("screen_recv error: {e}"),
            Err(_) => break,
        }
    }

    drop(tcp);
    drop(input_stream);
    drop(screen_send);
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), daemon.wait())
        .await
        .unwrap()
        .unwrap();
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}
