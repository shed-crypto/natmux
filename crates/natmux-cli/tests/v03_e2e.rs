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
            ..Default::default()
        })),
    };
    let (opened, screen_stream) = match client.open_screen_stream("local-pc", open).await {
        Ok(res) => res,
        Err(err)
            if std::env::var_os("CI").is_some() && format!("{err:?}").contains("0x80004002") =>
        {
            eprintln!("skipping live DXGI screen capture assertions on headless CI runner: {err}");
            client.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), daemon.wait())
                .await
                .unwrap()
                .unwrap();
            shutdown.shutdown();
            host_task.await.unwrap().unwrap();
            return;
        }
        Err(err) => panic!("open_screen_stream failed: {err:?}"),
    };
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
                mode: 0,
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

#[ignore = "requires NATMUX_WAN_TEST_DIR env var pointing to a paired WAN client config"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_v03_live_remote_monitor_switch_cursor_and_stability() {
    use natmux_proto::wire::input::MouseAbsEvent;
    use natmux_proto::wire::screen::ScreenStop;

    let cfg_dir =
        std::env::var("NATMUX_WAN_TEST_DIR").expect("set NATMUX_WAN_TEST_DIR to run live WAN test");
    let peer_name =
        std::env::var("NATMUX_WAN_TEST_PEER").unwrap_or_else(|_| "remote-personal".to_owned());
    let client = DaemonClient::new(ConfigPaths::from_dir(cfg_dir));
    let sources = client.list_screen_sources(&peer_name).await.unwrap();
    eprintln!(
        "MONITORS: {:?}",
        sources
            .monitors
            .iter()
            .map(|m| (&m.id, &m.name, m.width, m.height))
            .collect::<Vec<_>>()
    );
    assert!(
        sources.monitors.len() >= 2,
        "expected 2 monitors on remote-personal"
    );

    let sequence = [
        "monitor:0",
        "monitor:1",
        "monitor:0",
        "monitor:1",
        "monitor:0",
    ];
    for (idx, mon_id) in sequence.iter().enumerate() {
        let t0 = std::time::Instant::now();
        let open = ScreenOpen {
            op: Some(screen_open::Op::Start(ScreenStartRequest {
                source: Some(ScreenSourceRef {
                    kind: ScreenSourceKind::Monitor as i32,
                    id: (*mon_id).to_owned(),
                }),
                mode: ScreenMode::Smooth as i32,
                viewport_width: 3840,
                viewport_height: 2160,
                ..Default::default()
            })),
        };
        let (opened, screen_stream) = client
            .open_screen_stream("remote-personal", open)
            .await
            .expect("open_screen_stream");
        let t_open = t0.elapsed();
        let session_id = opened.detail.split(':').next().unwrap().to_owned();
        let bridge = client
            .subscribe_video("remote-personal", &session_id)
            .await
            .unwrap();
        let (_in_opened, mut input_stream) = client
            .open_input_stream("remote-personal", &session_id)
            .await
            .unwrap();
        let (mut screen_send, mut screen_recv) = screen_stream.into_split();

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
        let mut hdr = vec![0u8; 1024];
        let n = tcp.read(&mut hdr).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr[..n]).contains("101 Switching Protocols"));

        // Read first binary WebSocket frame header (FIN+binary=0x82) to measure first-frame latency.
        let mut ws_buf = vec![0u8; 64];
        let first_n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut ws_buf))
            .await
            .expect("first WS video frame timeout")
            .unwrap();
        let t_first_frame = t0.elapsed();
        assert!(first_n > 17, "expected video frame bytes, got {first_n}");

        // On final monitor:0, move mouse slightly across screen/edge and log cursor events.
        if idx == sequence.len() - 1 {
            for (xn, yn) in [(32768, 32768), (500, 32768), (32768, 32768)] {
                input_stream
                    .send_encoded(
                        &InputFrame::MouseAbs(MouseAbsEvent {
                            x_norm: xn,
                            y_norm: yn,
                        })
                        .encode_to_bytes()
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
            for _ in 0..10 {
                match tokio::time::timeout(Duration::from_millis(120), screen_recv.recv_raw()).await
                {
                    Ok(Ok(Some(raw))) => {
                        let f = ScreenFrame::from_raw(raw).unwrap();
                        match &f {
                            ScreenFrame::CursorShape(cs) => eprintln!(
                                "  CURSOR SHAPE id={} {}x{} bytes={}",
                                cs.cursor_id,
                                cs.width,
                                cs.height,
                                cs.rgba_bytes.len()
                            ),
                            ScreenFrame::CursorVisibility(cv) => {
                                eprintln!("  CURSOR VIS {}", cv.visible)
                            }
                            ScreenFrame::CursorPos(cp) => {
                                eprintln!("  CURSOR POS ({}, {})", cp.x, cp.y)
                            }
                            other => eprintln!("  OTHER SCREEN EV: {other:?}"),
                        }
                        assert!(!matches!(f, ScreenFrame::Close | ScreenFrame::Stop(_)));
                    }
                    _ => break,
                }
            }
        }

        eprintln!(
            "SWITCH #{idx} ({mon_id}): detail={:?} open={}ms first_video={}ms",
            opened.detail,
            t_open.as_millis(),
            t_first_frame.as_millis()
        );

        let _ = input_stream
            .send_encoded(&InputFrame::ReleaseAll.encode_to_bytes().unwrap())
            .await;
        let _ = input_stream
            .send_encoded(&InputFrame::Close.encode_to_bytes().unwrap())
            .await;
        let _ = input_stream.finish_write().await;
        let _ = screen_send
            .send_encoded(
                &ScreenFrame::Stop(ScreenStop {
                    reason: "switch".to_owned(),
                })
                .encode_to_bytes()
                .unwrap(),
            )
            .await;
        let _ = screen_send.finish().await;
        drop(tcp);
        // Wait briefly for host cleanup before next switch (same as rapid GUI clicks)
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[ignore = "requires NATMUX_WAN_TEST_DIR env var pointing to a paired WAN client config"]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_v03_live_remote_clipboard_key_latency_and_bitrate() {
    use natmux_proto::StreamType;
    use natmux_proto::wire::clipboard::{ClipboardFrame, ClipboardText};
    use natmux_proto::wire::exec::{ExecOpen, ExecShell};
    use natmux_proto::wire::screen::ScreenStop;
    use prost::Message;

    let cfg_dir =
        std::env::var("NATMUX_WAN_TEST_DIR").expect("set NATMUX_WAN_TEST_DIR to run live WAN test");
    let peer_name =
        std::env::var("NATMUX_WAN_TEST_PEER").unwrap_or_else(|_| "remote-personal".to_owned());
    let client = DaemonClient::new(ConfigPaths::from_dir(cfg_dir));

    // 1. Test Clipboard client -> host and host -> client
    let (_, clip_stream) = client
        .open_clipboard_stream(&peer_name)
        .await
        .expect("open_clipboard_stream");
    let (mut clip_send, mut clip_recv) = clip_stream.into_split();

    let marker = "NATMUX_CLIP_VERIFY_12345";
    let t_clip = std::time::Instant::now();
    clip_send
        .send_encoded(
            &ClipboardFrame::Text(ClipboardText {
                seq: 1,
                content_hash: vec![1u8; 32],
                utf8_text: marker.to_owned(),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(350)).await;

    // Read remote clipboard via exec (non-destructive)
    let exec_open = ExecOpen {
        command: Some("powershell -NoProfile -Command \"Get-Clipboard\"".to_owned()),
        argv: Vec::new(),
        shell: ExecShell::Default as i32,
        cwd: None,
        env: std::collections::BTreeMap::new(),
        stdin: None,
        timeout_ms: Some(5000),
        max_output_bytes: None,
        stream_stdin: false,
    };
    let (_, mut ex_stream) = client
        .open_stream(
            "remote-personal",
            StreamType::Exec,
            exec_open.encode_to_vec(),
        )
        .await
        .unwrap();
    let mut remote_clip_out = Vec::new();
    while let Some(raw) = ex_stream.recv_raw().await.unwrap() {
        if let natmux_proto::wire::exec::ExecFrame::Stdout(b) =
            natmux_proto::wire::exec::ExecFrame::from_raw(raw).unwrap()
        {
            remote_clip_out.extend_from_slice(&b);
        }
    }
    let remote_clip = String::from_utf8_lossy(&remote_clip_out).trim().to_owned();
    eprintln!(
        "CLIPBOARD client->host ({}ms): remote Get-Clipboard = {:?}",
        t_clip.elapsed().as_millis(),
        remote_clip
    );

    // Now test host -> client
    let back_marker = "NATMUX_CLIP_BACK_67890";
    let exec_set = ExecOpen {
        command: Some(format!(
            "powershell -NoProfile -Command \"Set-Clipboard -Value '{back_marker}'\""
        )),
        argv: Vec::new(),
        shell: ExecShell::Default as i32,
        cwd: None,
        env: std::collections::BTreeMap::new(),
        stdin: None,
        timeout_ms: Some(5000),
        max_output_bytes: None,
        stream_stdin: false,
    };
    let (_, mut ex_set) = client
        .open_stream(
            "remote-personal",
            StreamType::Exec,
            exec_set.encode_to_vec(),
        )
        .await
        .unwrap();
    while ex_set.recv_raw().await.unwrap().is_some() {}

    let mut got_back = None;
    for _ in 0..8 {
        if let Ok(Ok(Some(raw))) =
            tokio::time::timeout(Duration::from_millis(250), clip_recv.recv_raw()).await
            && let Ok(ClipboardFrame::Text(t)) = ClipboardFrame::from_raw(raw)
        {
            got_back = Some(t.utf8_text);
            break;
        }
    }
    eprintln!("CLIPBOARD host->client: got = {:?}", got_back);

    let _ = clip_send
        .send_encoded(&ClipboardFrame::Close.encode_to_bytes().unwrap())
        .await;
    let _ = clip_send.finish().await;

    // 2. Measure Input key send latency + H.264 frame stats over 1.2s
    let open = ScreenOpen {
        op: Some(screen_open::Op::Start(ScreenStartRequest {
            source: Some(ScreenSourceRef {
                kind: ScreenSourceKind::Monitor as i32,
                id: "monitor:0".to_owned(),
            }),
            mode: ScreenMode::Smooth as i32,
            viewport_width: 3840,
            viewport_height: 2160,
            ..Default::default()
        })),
    };
    let (opened, screen_stream) = client
        .open_screen_stream("remote-personal", open)
        .await
        .unwrap();
    let session_id = opened.detail.split(':').next().unwrap().to_owned();
    let bridge = client
        .subscribe_video("remote-personal", &session_id)
        .await
        .unwrap();
    let (_in_opened, mut input_stream) = client
        .open_input_stream("remote-personal", &session_id)
        .await
        .unwrap();
    let (mut screen_send, _screen_recv) = screen_stream.into_split();

    let mut latencies_us = Vec::new();
    for code in [
        0xe0u32, 0xe0, 0xe1, 0xe1, 0xe0, 0xe0, 0xe1, 0xe1, 0xe0, 0xe0,
    ] {
        let pressed = latencies_us.len() % 2 == 0;
        let t0 = std::time::Instant::now();
        input_stream
            .send_encoded(
                &InputFrame::Key(KeyEvent {
                    hid_usage: code,
                    pressed,
                })
                .encode_to_bytes()
                .unwrap(),
            )
            .await
            .unwrap();
        latencies_us.push(t0.elapsed().as_micros());
    }
    eprintln!("KEY IPC send_encoded latencies (us): {:?}", latencies_us);
    eprintln!("BRIDGE URL: {} (session {})", bridge.ws_url, opened.detail);

    // Measure live H.264 WebSocket video stream over 2.5s while jittering mouse.
    let ws_full_url = if bridge.ws_url.contains('?') {
        format!("{}&token={}", bridge.ws_url, bridge.token)
    } else {
        format!("{}?token={}", bridge.ws_url, bridge.token)
    };
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_full_url)
        .await
        .expect("connect video ws");
    use futures_util::StreamExt;
    let measure_start = std::time::Instant::now();
    let measure_dur = std::time::Duration::from_millis(2500);
    let mut frames = 0u64;
    let mut keyframes = 0u64;
    let mut total_bytes = 0u64;
    let mut min_bytes = usize::MAX;
    let mut max_bytes = 0usize;
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(33));
    let mut step = 0u32;
    loop {
        let elapsed = measure_start.elapsed();
        if elapsed >= measure_dur {
            break;
        }
        tokio::select! {
            _ = tick.tick() => {
                step += 1;
                let x = 20000 + ((step * 733) % 25000);
                let y = 20000 + ((step * 419) % 20000);
                let _ = input_stream
                    .send_encoded(
                        &InputFrame::MouseAbs(natmux_proto::wire::MouseAbsEvent {
                            x_norm: x,
                            y_norm: y,
                        })
                        .encode_to_bytes()
                        .unwrap(),
                    )
                    .await;
            }
            msg = ws.next() => {
                match msg {
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(data))) => {
                        frames += 1;
                        let n = data.len();
                        total_bytes += n as u64;
                        if n < min_bytes { min_bytes = n; }
                        if n > max_bytes { max_bytes = n; }
                        // WS video frame format: 1-byte flags (bit 0 = keyframe) + 8-byte ts + payload, or Annex-B
                        if n > 9 && (data[0] & 0x01) != 0 {
                            keyframes += 1;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => panic!("video ws error: {e}"),
                    None => break,
                }
            }
        }
    }
    let secs = measure_start.elapsed().as_secs_f64();
    let fps = frames as f64 / secs;
    let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
    eprintln!(
        "LIVE VIDEO STATS ({secs:.2}s): frames={frames}, fps={fps:.1}, total_bytes={total_bytes}, mbps={mbps:.2}, min_bytes={min_bytes}, max_bytes={max_bytes}, keyframes={keyframes}"
    );
    assert!(
        frames > 10,
        "expected >10 video frames in 2.5s, got {frames}"
    );

    let _ = input_stream
        .send_encoded(&InputFrame::ReleaseAll.encode_to_bytes().unwrap())
        .await;
    let _ = input_stream
        .send_encoded(&InputFrame::Close.encode_to_bytes().unwrap())
        .await;
    let _ = input_stream.finish_write().await;
    let _ = screen_send
        .send_encoded(
            &ScreenFrame::Stop(ScreenStop {
                reason: "done".to_owned(),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await;
    let _ = screen_send.finish().await;

    assert_eq!(remote_clip, marker, "client->host clipboard failed");
    assert_eq!(
        got_back.as_deref(),
        Some(back_marker),
        "host->client clipboard failed"
    );
}
