use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use natmux_host::{
    BackgroundSpawnSpec, HostError, HostRuntime, decode_output_with_codepage, host_attach_pty,
    host_clear_password, host_list_sessions, host_oem_codepage, host_pair, host_peers_list,
    host_pending_confirmations, host_pty_events, host_respond_confirmation, host_revoke_peer,
    host_set_password, host_set_peer_role, host_stop, is_process_alive, spawn_background,
    wait_until_process_exits,
};
use natmux_net::{
    AclEntry, AclStore, AllowlistRule, AuthSource, ConfigPaths, EndpointConfig, ExecPolicyConfig,
    NatmuxConnection, NatmuxEndpoint, PairingTicket, client_handshake, init_client_state,
    init_host_state,
};
use natmux_proto::wire::control::ControlFrame;
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::fs::{
    FsDone, FsFrame, FsGetRequest, FsHashRequest, FsListRequest, FsMkdirRequest, FsOpen,
    FsPutRequest, FsRemoveRequest, FsRenameRequest, FsStatRequest, fs_open,
};
use natmux_proto::wire::pty::{PtyFrame, PtyOpen, PtyResize};
use natmux_proto::wire::screen::{ScreenFrame, ScreenListSourcesRequest, ScreenOpen, screen_open};
use natmux_proto::{Capability, ErrorCode, Role, StreamType};

static HOST_TEST_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct NodeDir {
    path: PathBuf,
}

impl NodeDir {
    fn new(label: &str) -> Self {
        let seq = HOST_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "natmux-host-it-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create isolated node temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for NodeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn start_loopback_host(
    dir: &NodeDir,
    max_pty_per_peer: usize,
    max_exec_per_peer: usize,
) -> (ConfigPaths, HostRuntime) {
    let paths = ConfigPaths::from_dir(dir.path());
    let mut state = init_host_state(&paths).expect("init host state");
    state.config.limits.max_pty_per_peer = max_pty_per_peer;
    state.config.limits.max_exec_per_peer = max_exec_per_peer;
    state
        .config
        .save(&paths.host_config())
        .expect("save host config");

    let ep_cfg = EndpointConfig::loopback(state.secret_key.clone());
    let runtime = HostRuntime::bind(state, ep_cfg)
        .await
        .expect("bind host runtime");
    (paths, runtime)
}

async fn connect_client(dir: &NodeDir) -> (ConfigPaths, NatmuxEndpoint) {
    let paths = ConfigPaths::from_dir(dir.path());
    let state = init_client_state(&paths).expect("init client state");
    let ep = NatmuxEndpoint::bind(EndpointConfig::loopback(state.secret_key))
        .await
        .expect("bind client endpoint");
    (paths, ep)
}

async fn run_exec_and_collect(
    conn: &NatmuxConnection,
    open: ExecOpen,
) -> Result<(Vec<u8>, Vec<u8>, ExecExit), (ErrorCode, String)> {
    let mut stream = conn
        .open_bi_stream(StreamType::Exec)
        .await
        .expect("open exec bi stream");
    let open_bytes = ExecFrame::Open(open).encode_to_bytes().unwrap();
    stream.send_encoded(&open_bytes).await.unwrap();
    stream.finish().unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    let reply = tokio::time::timeout(TEST_TIMEOUT, stream.recv_raw())
        .await
        .expect("exec open reply timeout")
        .expect("exec open reply read")
        .expect("exec open reply eof");
    match ExecFrame::from_raw(reply).unwrap() {
        ExecFrame::Accepted(_) => {}
        ExecFrame::Rejected(rej) => {
            return Err((rej.error_code().unwrap_or(ErrorCode::Internal), rej.message));
        }
        other => panic!("unexpected exec open reply: {other:?}"),
    }

    loop {
        let raw = tokio::time::timeout(TEST_TIMEOUT, stream.recv_raw())
            .await
            .expect("exec output timeout")
            .expect("exec output read")
            .expect("exec stream closed without Exit");
        match ExecFrame::from_raw(raw).unwrap() {
            ExecFrame::Stdout(chunk) => stdout.extend_from_slice(&chunk),
            ExecFrame::Stderr(chunk) => stderr.extend_from_slice(&chunk),
            ExecFrame::Exit(exit) => return Ok((stdout, stderr, exit)),
            other => panic!("unexpected exec frame: {other:?}"),
        }
    }
}

fn strip_vt_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\x1b' {
            out.push(ch);
            continue;
        }
        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                let mut final_byte = None;
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        final_byte = Some(c);
                        break;
                    }
                }
                if matches!(final_byte, Some('H' | 'f')) {
                    out.push('\n');
                }
            }
            Some(']') => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            Some(_) => {
                chars.next();
            }
            None => {}
        }
    }
    out
}

async fn read_pty_until(
    recv: &mut natmux_net::FramedRecvStream,
    send: &mut natmux_net::FramedSendStream,
    dsr_replied: &mut bool,
    acc: &mut Vec<u8>,
    timeout: Duration,
    mut pred: impl FnMut(&str) -> bool,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let text = String::from_utf8_lossy(acc);
        if pred(&strip_vt_sequences(&text)) {
            return true;
        }
        let Ok(res) = tokio::time::timeout_at(deadline, recv.recv_raw()).await else {
            return false;
        };
        let Ok(Some(raw)) = res else {
            return false;
        };
        match PtyFrame::from_raw(raw).unwrap() {
            PtyFrame::Data(chunk) => {
                acc.extend_from_slice(&chunk);
                if !*dsr_replied && acc.windows(4).any(|w| w == b"\x1b[6n") {
                    // Respond to ConPTY's initial DSR probe in headless tests.
                    let reply = PtyFrame::Data(Bytes::from_static(b"\x1b[1;1R"))
                        .encode_to_bytes()
                        .unwrap();
                    send.send_encoded(&reply).await.unwrap();
                    *dsr_replied = true;
                }
            }
            PtyFrame::Exit(_) => {
                let text = String::from_utf8_lossy(acc);
                return pred(&strip_vt_sequences(&text));
            }
            other => panic!("unexpected PTY frame while reading: {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_loopback_pair_pty_cyrillic_resize_and_exec() {
    let host_dir = NodeDir::new("main-host");
    let client_dir = NodeDir::new("main-client");

    let (host_paths, runtime) = start_loopback_host(&host_dir, 8, 8).await;
    let host_ep_addr = runtime.endpoint().addr();
    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    // Generate pairing ticket over local IPC.
    let pair_resp = host_pair(&host_paths, Role::Terminal, Some(300))
        .await
        .expect("host_pair via local IPC");
    let ticket = PairingTicket::decode(&pair_resp.ticket).expect("decode ticket");

    let (_client_paths, client_ep) = connect_client(&client_dir).await;
    let client_conn = client_ep
        .connect(host_ep_addr, TEST_TIMEOUT)
        .await
        .expect("connect to host");
    let outcome = client_handshake(
        &client_conn,
        "test-workstation",
        vec![],
        Some(ticket.pair_secret),
        TEST_TIMEOUT,
    )
    .await
    .expect("pair handshake succeeds");

    assert_eq!(outcome.welcome.oem_codepage, host_oem_codepage());
    assert_eq!(
        outcome.welcome.known_capabilities(),
        vec![Capability::Pty, Capability::Exec]
    );

    let peers = host_peers_list(&host_paths)
        .await
        .expect("list peers via IPC");
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].name, "test-workstation");
    assert!(peers[0].connected);

    // 1. PTY Cyrillic UTF-8 roundtrip + dynamic resize.
    {
        let pty_stream = client_conn
            .open_bi_stream(StreamType::Pty)
            .await
            .expect("open pty stream");
        let (mut pty_send, mut pty_recv) = pty_stream.into_split();

        let shell_profile = if cfg!(windows) { "powershell" } else { "sh" };
        let open_bytes = PtyFrame::Open(PtyOpen {
            shell: shell_profile.to_owned(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            ..Default::default()
        })
        .encode_to_bytes()
        .unwrap();
        pty_send.send_encoded(&open_bytes).await.unwrap();

        let first = tokio::time::timeout(TEST_TIMEOUT, pty_recv.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            PtyFrame::from_raw(first).unwrap(),
            PtyFrame::Accepted(_)
        ));

        let mut dsr_replied = false;
        let mut pty_acc = Vec::new();
        let sample = "Привіт_Кирилиця_ҐЄІЇ";

        #[cfg(windows)]
        let cyr_cmd = format!(
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
             [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
             $s = '{sample}'; Write-Output ('CYR_OUT:' + $s)\r\n"
        );
        #[cfg(not(windows))]
        let cyr_cmd = format!("printf 'CYR_OUT:%s\\n' '{sample}'\n");

        pty_send
            .send_encoded(
                &PtyFrame::Data(Bytes::from(cyr_cmd.into_bytes()))
                    .encode_to_bytes()
                    .unwrap(),
            )
            .await
            .unwrap();

        let expected_cyr = format!("CYR_OUT:{sample}");
        let got_cyr = read_pty_until(
            &mut pty_recv,
            &mut pty_send,
            &mut dsr_replied,
            &mut pty_acc,
            TEST_TIMEOUT,
            |clean| {
                clean.lines().any(|l| {
                    l.trim() == expected_cyr || l.trim().ends_with(&format!(" {expected_cyr}"))
                })
            },
        )
        .await;
        assert!(
            got_cyr,
            "PTY Cyrillic roundtrip failed; output:\n{}",
            strip_vt_sequences(&String::from_utf8_lossy(&pty_acc))
        );

        // Resize PTY and verify dimension change inside the shell.
        pty_send
            .send_encoded(
                &PtyFrame::Resize(PtyResize {
                    cols: 120,
                    rows: 40,
                })
                .encode_to_bytes()
                .unwrap(),
            )
            .await
            .unwrap();

        #[cfg(windows)]
        let size_cmd =
            b"Write-Output ('RESIZED:' + [Console]::WindowWidth + 'x' + [Console]::WindowHeight)\r\n"
                .as_slice();
        #[cfg(not(windows))]
        let size_cmd = b"printf 'RESIZED:%sx%s\\n' \"$(tput cols)\" \"$(tput lines)\"\n".as_slice();

        pty_send
            .send_encoded(
                &PtyFrame::Data(Bytes::copy_from_slice(size_cmd))
                    .encode_to_bytes()
                    .unwrap(),
            )
            .await
            .unwrap();

        let got_resize = read_pty_until(
            &mut pty_recv,
            &mut pty_send,
            &mut dsr_replied,
            &mut pty_acc,
            TEST_TIMEOUT,
            |clean| {
                clean
                    .lines()
                    .any(|l| l.trim() == "RESIZED:120x40" || l.trim().ends_with(" RESIZED:120x40"))
            },
        )
        .await;
        assert!(
            got_resize,
            "PTY resize failed; output:\n{}",
            strip_vt_sequences(&String::from_utf8_lossy(&pty_acc))
        );

        pty_send
            .send_encoded(
                &PtyFrame::Data(Bytes::from_static(b"exit\r\n"))
                    .encode_to_bytes()
                    .unwrap(),
            )
            .await
            .unwrap();

        let mut saw_exit = false;
        while let Ok(Some(raw)) = tokio::time::timeout(TEST_TIMEOUT, pty_recv.recv_raw())
            .await
            .unwrap()
        {
            if let PtyFrame::Exit(exit) = PtyFrame::from_raw(raw).unwrap() {
                assert_eq!(exit.code, 0);
                saw_exit = true;
                break;
            }
        }
        assert!(saw_exit, "expected PtyFrame::Exit after `exit`");
    }

    // 2. Exec: streaming stdout + stderr + exact non-zero exit code + Cyrillic UTF-8.
    {
        #[cfg(windows)]
        let (shell, cmd) = (
            ExecShell::PowerShell,
            "Write-Output 'OUT_Привіт'; [Console]::Error.WriteLine('ERR_LINE'); exit 7".to_owned(),
        );
        #[cfg(not(windows))]
        let (shell, cmd) = (
            ExecShell::Sh,
            "printf 'OUT_Привіт\\n'; printf 'ERR_LINE\\n' >&2; exit 7".to_owned(),
        );

        let (stdout, stderr, exit) = run_exec_and_collect(
            &client_conn,
            ExecOpen {
                command: Some(cmd),
                argv: Vec::new(),
                shell: shell as i32,
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: None,
                max_output_bytes: None,
                stream_stdin: false,
            },
        )
        .await
        .expect("exec succeeds");

        assert_eq!(exit.code, 7);
        assert!(!exit.timed_out);
        assert!(!exit.truncated);
        assert!(
            decode_output_with_codepage(&stdout, outcome.welcome.oem_codepage)
                .contains("OUT_Привіт")
        );
        assert!(
            decode_output_with_codepage(&stderr, outcome.welcome.oem_codepage).contains("ERR_LINE")
        );
    }

    // 3. Exec: `--shell none` direct argv + inline stdin.
    {
        #[cfg(windows)]
        let argv = vec![
            "cmd.exe".to_owned(),
            "/d".to_owned(),
            "/c".to_owned(),
            "echo DIRECT_ARGV_OK".to_owned(),
        ];
        #[cfg(not(windows))]
        let argv = vec!["echo".to_owned(), "DIRECT_ARGV_OK".to_owned()];

        let (stdout, _stderr, exit) = run_exec_and_collect(
            &client_conn,
            ExecOpen {
                command: None,
                argv,
                shell: ExecShell::None as i32,
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: None,
                max_output_bytes: None,
                stream_stdin: false,
            },
        )
        .await
        .expect("exec shell=none succeeds");

        assert_eq!(exit.code, 0);
        assert!(String::from_utf8_lossy(&stdout).contains("DIRECT_ARGV_OK"));
    }

    // 3b. Exec: streamed Stdin + StdinEof roundtrip.
    {
        let mut stream = client_conn.open_bi_stream(StreamType::Exec).await.unwrap();
        #[cfg(windows)]
        let (shell, cmd) = (
            ExecShell::PowerShell,
            "$line = [Console]::In.ReadToEnd(); Write-Output ('STDIN_GOT:' + $line.Trim())"
                .to_owned(),
        );
        #[cfg(not(windows))]
        let (shell, cmd) = (
            ExecShell::Sh,
            "val=$(cat); printf 'STDIN_GOT:%s\\n' \"$val\"".to_owned(),
        );

        let open_bytes = ExecFrame::Open(ExecOpen {
            command: Some(cmd),
            argv: Vec::new(),
            shell: shell as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: true,
        })
        .encode_to_bytes()
        .unwrap();
        stream.send_encoded(&open_bytes).await.unwrap();

        let reply = tokio::time::timeout(TEST_TIMEOUT, stream.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            ExecFrame::from_raw(reply).unwrap(),
            ExecFrame::Accepted(_)
        ));

        stream
            .send_encoded(
                &ExecFrame::Stdin(Bytes::from_static(b"hello-stdin"))
                    .encode_to_bytes()
                    .unwrap(),
            )
            .await
            .unwrap();
        stream
            .send_encoded(&ExecFrame::StdinEof.encode_to_bytes().unwrap())
            .await
            .unwrap();
        stream.finish().unwrap();

        let mut stdout = Vec::new();
        while let Some(raw) = tokio::time::timeout(TEST_TIMEOUT, stream.recv_raw())
            .await
            .unwrap()
            .unwrap()
        {
            match ExecFrame::from_raw(raw).unwrap() {
                ExecFrame::Stdout(chunk) => stdout.extend_from_slice(&chunk),
                ExecFrame::Exit(exit) => {
                    assert_eq!(exit.code, 0);
                    break;
                }
                _ => {}
            }
        }
        assert!(String::from_utf8_lossy(&stdout).contains("STDIN_GOT:hello-stdin"));
    }

    // 4. Exec: max_output_bytes truncation.
    {
        #[cfg(windows)]
        let (shell, cmd) = (ExecShell::PowerShell, "Write-Output ('A' * 512)".to_owned());
        #[cfg(not(windows))]
        let (shell, cmd) = (ExecShell::Sh, "printf '%0512d\\n' 0".to_owned());

        let (stdout, _stderr, exit) = run_exec_and_collect(
            &client_conn,
            ExecOpen {
                command: Some(cmd),
                argv: Vec::new(),
                shell: shell as i32,
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: None,
                max_output_bytes: Some(64),
                stream_stdin: false,
            },
        )
        .await
        .expect("exec truncation test");

        assert!(exit.truncated);
        assert_eq!(stdout.len(), 64);
    }

    // 5. Exec: timeout kills entire process tree (including grandchild).
    {
        #[cfg(windows)]
        let (shell, cmd) = (
            ExecShell::PowerShell,
            "$gc = Start-Process -FilePath powershell.exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Write-Output ('GC_PID:' + $gc.Id); Start-Sleep -Seconds 60".to_owned(),
        );
        #[cfg(not(windows))]
        let (shell, cmd) = (ExecShell::Sh, "sleep 60 & echo GC_PID:$!; wait".to_owned());

        let (stdout, _stderr, exit) = run_exec_and_collect(
            &client_conn,
            ExecOpen {
                command: Some(cmd),
                argv: Vec::new(),
                shell: shell as i32,
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: Some(1_500),
                max_output_bytes: None,
                stream_stdin: false,
            },
        )
        .await
        .expect("exec timeout test");

        assert!(exit.timed_out);
        let out_str = String::from_utf8_lossy(&stdout);
        let gc_pid: u32 = out_str
            .lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("GC_PID:")
                    .and_then(|s| s.parse().ok())
            })
            .expect("expected GC_PID in timed-out stdout");
        assert!(
            wait_until_process_exits(gc_pid, Duration::from_secs(5)),
            "grandchild PID {gc_pid} survived exec timeout"
        );
        assert!(!is_process_alive(gc_pid));
    }

    client_conn.close(b"done");
    client_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_enforces_capabilities_limits_unknown_streams_and_live_revocation() {
    let host_dir = NodeDir::new("authz-host");
    let viewer_dir = NodeDir::new("viewer-client");
    let terminal_dir = NodeDir::new("terminal-client");

    let (host_paths, runtime) = start_loopback_host(&host_dir, 1, 1).await;
    let host_ep_addr = runtime.endpoint().addr();

    let (_viewer_paths, viewer_ep) = connect_client(&viewer_dir).await;
    let (_term_paths, term_ep) = connect_client(&terminal_dir).await;

    {
        let mut acl = runtime.acl().write().await;
        acl.upsert(AclEntry {
            name: "viewer-box".to_owned(),
            endpoint_id: viewer_ep.id(),
            role: Role::Viewer,
            auth_source: natmux_net::AuthSource::Ticket,
            fs_roots: None,
            exec_policy: None,
        });
        acl.upsert(AclEntry {
            name: "term-box".to_owned(),
            endpoint_id: term_ep.id(),
            role: Role::Terminal,
            auth_source: natmux_net::AuthSource::Ticket,
            fs_roots: None,
            exec_policy: None,
        });
        acl.save(&host_paths.acl()).unwrap();
    }

    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    // 1. Viewer lacks Exec and Pty capabilities -> Rejected { Forbidden }.
    let viewer_conn = viewer_ep
        .connect(host_ep_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    let _viewer_welcome = client_handshake(&viewer_conn, "viewer-box", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    let (code, _) = run_exec_and_collect(
        &viewer_conn,
        ExecOpen {
            command: Some("echo hi".to_owned()),
            argv: Vec::new(),
            shell: ExecShell::Default as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        },
    )
    .await
    .expect_err("viewer must be forbidden from Exec");
    assert_eq!(code, ErrorCode::Forbidden);

    let mut pty_stream = viewer_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    let open_bytes = PtyFrame::Open(PtyOpen {
        shell: String::new(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    })
    .encode_to_bytes()
    .unwrap();
    pty_stream.send_encoded(&open_bytes).await.unwrap();
    let reply = pty_stream.recv_raw().await.unwrap().unwrap();
    match PtyFrame::from_raw(reply).unwrap() {
        PtyFrame::Rejected(rej) => assert_eq!(rej.error_code().unwrap(), ErrorCode::Forbidden),
        other => panic!("expected PtyFrame::Rejected, got {other:?}"),
    }

    // 2. Unknown stream type byte -> OpenRejected { Unsupported }.
    {
        let (mut send, recv) = viewer_conn.inner().open_bi().await.unwrap();
        send.write_all(&[0x7Fu8]).await.unwrap();
        send.finish().unwrap();
        let mut ctrl_recv = natmux_net::FramedRecvStream::new(recv, StreamType::Control);
        match ctrl_recv.recv_control().await.unwrap().unwrap() {
            ControlFrame::OpenRejected(rej) => {
                assert_eq!(rej.error_code().unwrap(), ErrorCode::Unsupported);
            }
            other => panic!("expected OpenRejected(Unsupported), got {other:?}"),
        }
    }

    // 3. Per-peer max_pty_per_peer = 1 and max_exec_per_peer = 1 enforcement.
    let term_conn = term_ep
        .connect(host_ep_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    let _term_welcome = client_handshake(&term_conn, "term-box", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    // Hold 1 PTY open, verify 2nd fails with LimitExceeded.
    let mut pty1 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    let shell_profile = if cfg!(windows) { "cmd" } else { "sh" };
    pty1.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: shell_profile.to_owned(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            ..Default::default()
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    let session_id = match PtyFrame::from_raw(pty1.recv_raw().await.unwrap().unwrap()).unwrap() {
        PtyFrame::Accepted(acc) => acc.detail,
        other => panic!("expected Pty Accepted, got {other:?}"),
    };

    let mut pty2 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    pty2.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: shell_profile.to_owned(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            ..Default::default()
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    match PtyFrame::from_raw(pty2.recv_raw().await.unwrap().unwrap()).unwrap() {
        PtyFrame::Rejected(rej) => assert_eq!(rej.error_code().unwrap(), ErrorCode::LimitExceeded),
        other => panic!("expected Pty LimitExceeded, got {other:?}"),
    }

    // Detaching pty1 must still count toward max_pty_per_peer for new sessions,
    // while reattaching to the detached session remains allowed.
    pty1.send_encoded(&PtyFrame::Detach.encode_to_bytes().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut pty3 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    pty3.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: shell_profile.to_owned(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            ..Default::default()
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    match PtyFrame::from_raw(pty3.recv_raw().await.unwrap().unwrap()).unwrap() {
        PtyFrame::Rejected(rej) => assert_eq!(rej.error_code().unwrap(), ErrorCode::LimitExceeded),
        other => panic!("expected detached Pty LimitExceeded, got {other:?}"),
    }

    let mut pty4 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    pty4.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: String::new(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            attach_session_id: Some(session_id),
            read_only: false,
            visible_on_host: false,
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        PtyFrame::from_raw(pty4.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Accepted(_)
    ));

    // Hold 1 Exec open, verify 2nd fails with LimitExceeded.
    let mut exec1 = term_conn.open_bi_stream(StreamType::Exec).await.unwrap();
    #[cfg(windows)]
    let (sleep_shell, sleep_cmd) = (ExecShell::PowerShell, "Start-Sleep -Seconds 30".to_owned());
    #[cfg(not(windows))]
    let (sleep_shell, sleep_cmd) = (ExecShell::Sh, "sleep 30".to_owned());

    exec1
        .send_encoded(
            &ExecFrame::Open(ExecOpen {
                command: Some(sleep_cmd.clone()),
                argv: Vec::new(),
                shell: sleep_shell as i32,
                cwd: None,
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: None,
                max_output_bytes: None,
                stream_stdin: false,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(
        ExecFrame::from_raw(exec1.recv_raw().await.unwrap().unwrap()).unwrap(),
        ExecFrame::Accepted(_)
    ));

    let (exec2_code, _) = run_exec_and_collect(
        &term_conn,
        ExecOpen {
            command: Some("echo blocked".to_owned()),
            argv: Vec::new(),
            shell: ExecShell::Default as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        },
    )
    .await
    .expect_err("2nd concurrent exec must hit LimitExceeded");
    assert_eq!(exec2_code, ErrorCode::LimitExceeded);

    // 4. Live revocation via local IPC drops active QUIC connection and blocks reconnect.
    host_revoke_peer(&host_paths, "term-box")
        .await
        .expect("revoke term-box via IPC");

    let closed_err = tokio::time::timeout(Duration::from_secs(3), term_conn.closed())
        .await
        .expect("revoked connection closes immediately");
    let closed_desc = format!("{closed_err:?}");
    assert!(
        closed_desc.contains("ApplicationClosed"),
        "expected ApplicationClosed after revoke, got {closed_desc}"
    );

    let reconnect_conn = term_ep.connect(host_ep_addr, TEST_TIMEOUT).await.unwrap();
    let reconnect_err = client_handshake(&reconnect_conn, "term-box", vec![], None, TEST_TIMEOUT)
        .await
        .expect_err("revoked peer reconnect must fail");
    assert_eq!(reconnect_err.error_code(), Some(ErrorCode::Unauthorized));

    // Also test HostSetRole via IPC on viewer-box (Viewer -> Terminal).
    host_set_peer_role(&host_paths, "viewer-box", Role::Terminal)
        .await
        .expect("set role via IPC");
    let (_, _, exit) = run_exec_and_collect(
        &viewer_conn,
        ExecOpen {
            command: Some("echo NOW_ALLOWED".to_owned()),
            argv: Vec::new(),
            shell: ExecShell::Default as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        },
    )
    .await
    .expect("upgraded viewer role can now run exec");
    assert_eq!(exit.code, 0);

    viewer_conn.close(b"done");
    viewer_ep.close().await;
    term_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_ipc_offline_acl_fallback_host_stop_and_background_spawn() {
    let host_dir = NodeDir::new("offline-host");
    let client_dir = NodeDir::new("offline-client");
    let host_paths = ConfigPaths::from_dir(host_dir.path());

    let _ = init_host_state(&host_paths).unwrap();
    let client_state = init_client_state(&ConfigPaths::from_dir(client_dir.path())).unwrap();
    let client_id = client_state.secret_key.public();

    // host pair must fail with HostNotRunning when host is stopped.
    let pair_err = host_pair(&host_paths, Role::Terminal, None)
        .await
        .expect_err("host_pair must reject when host is stopped");
    assert!(matches!(pair_err, HostError::HostNotRunning { .. }));

    // Seed acl.toml on disk and test offline list / set-role / revoke.
    let mut acl = AclStore::load_or_init(&host_paths.acl()).unwrap();
    acl.upsert(AclEntry {
        name: "offline-peer".to_owned(),
        endpoint_id: client_id,
        role: Role::Viewer,
        auth_source: natmux_net::AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    acl.save(&host_paths.acl()).unwrap();

    let listed = host_peers_list(&host_paths).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].role, "viewer");
    assert!(!listed[0].connected);

    host_set_peer_role(&host_paths, "offline-peer", Role::Agent)
        .await
        .unwrap();
    let listed_after = host_peers_list(&host_paths).await.unwrap();
    assert_eq!(listed_after[0].role, "agent");

    host_revoke_peer(&host_paths, "offline-peer").await.unwrap();
    assert!(host_peers_list(&host_paths).await.unwrap().is_empty());

    // Start HostRuntime and stop it cleanly via HostStop IPC.
    let (_paths, runtime) = start_loopback_host(&host_dir, 4, 4).await;
    let host_task = tokio::spawn(async move { runtime.run().await });
    host_stop(&host_paths).await.expect("host_stop succeeds");
    tokio::time::timeout(TEST_TIMEOUT, host_task)
        .await
        .expect("host runtime stops promptly after HostStop")
        .unwrap()
        .unwrap();

    // Background spawn helper launches detached process cleanly.
    #[cfg(windows)]
    let spec = BackgroundSpawnSpec {
        program: PathBuf::from("cmd.exe"),
        args: vec!["/d".to_owned(), "/c".to_owned(), "exit 0".to_owned()],
        env: Vec::new(),
        current_dir: None,
    };
    #[cfg(not(windows))]
    let spec = BackgroundSpawnSpec {
        program: PathBuf::from("true"),
        args: Vec::new(),
        env: Vec::new(),
        current_dir: None,
    };
    let pid = spawn_background(&spec).expect("spawn detached background process");
    assert!(pid > 0);
    assert!(wait_until_process_exits(pid, Duration::from_secs(5)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_fs_stream_upload_blake3_resume_download_and_security() {
    let host_dir = NodeDir::new("fs-host");
    let agent_dir = NodeDir::new("fs-agent");
    let viewer_dir = NodeDir::new("fs-viewer");

    let proj_root = host_dir.path().join("proj-root");
    let outside_dir = host_dir.path().join("outside-secret");
    std::fs::create_dir_all(&proj_root).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("secret.txt"), b"top-secret").unwrap();

    let (host_paths, runtime) = start_loopback_host(&host_dir, 4, 4).await;
    let (_agent_paths, agent_ep) = connect_client(&agent_dir).await;
    let (_viewer_paths, viewer_ep) = connect_client(&viewer_dir).await;

    let mut roots = BTreeMap::new();
    roots.insert("proj".to_owned(), proj_root.clone());
    {
        let mut acl = runtime.acl().write().await;
        acl.upsert(AclEntry {
            name: "agent-box".to_owned(),
            endpoint_id: agent_ep.id(),
            role: Role::Agent,
            auth_source: AuthSource::Ticket,
            fs_roots: Some(roots),
            exec_policy: None,
        });
        acl.upsert(AclEntry {
            name: "viewer-box".to_owned(),
            endpoint_id: viewer_ep.id(),
            role: Role::Viewer,
            auth_source: AuthSource::Ticket,
            fs_roots: None,
            exec_policy: None,
        });
        acl.save(&host_paths.acl()).unwrap();
    }

    let host_addr = runtime.endpoint().addr();
    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    let agent_conn = agent_ep
        .connect(host_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    client_handshake(&agent_conn, "agent-box", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    let viewer_conn = viewer_ep.connect(host_addr, TEST_TIMEOUT).await.unwrap();
    client_handshake(&viewer_conn, "viewer-box", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    // 1. Viewer lacks FsRead -> Rejected(Forbidden).
    {
        let mut s = viewer_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Stat(FsStatRequest {
                path: "proj".to_owned(),
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        match FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap() {
            FsFrame::Rejected(rej) => assert_eq!(rej.error_code().unwrap(), ErrorCode::Forbidden),
            other => panic!("expected Forbidden, got {other:?}"),
        }
    }

    // 2. Agent path traversal / reserved names are rejected with Forbidden.
    for bad in [
        "proj/../outside-secret/secret.txt",
        "proj/NUL",
        "proj/a:ads",
    ] {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Stat(FsStatRequest {
                path: bad.to_owned(),
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        match FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap() {
            FsFrame::Rejected(rej) => assert_eq!(
                rej.error_code().unwrap(),
                ErrorCode::Forbidden,
                "expected Forbidden for {bad}"
            ),
            other => panic!("expected Rejected for {bad}, got {other:?}"),
        }
    }

    // 3. Interrupted Put followed by Hash check and resumed Put + atomic rename.
    let payload: Vec<u8> = (0..120_000usize).map(|i| ((i * 31) % 251) as u8).collect();
    let split = 48_000usize;
    let full_hash = blake3::hash(&payload).to_hex().to_string();
    let partial_hash = blake3::hash(&payload[..split]).to_hex().to_string();

    {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Put(FsPutRequest {
                path: "proj/sub/blob.bin".to_owned(),
                size: payload.len() as u64,
                offset: 0,
                mtime_unix_secs: None,
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap(),
            FsFrame::Accepted(_)
        ));
        s.send_encoded(
            &FsFrame::DataChunk(Bytes::copy_from_slice(&payload[..split]))
                .encode_to_bytes()
                .unwrap(),
        )
        .await
        .unwrap();
        s.finish().unwrap();
        // Wait for host to detect EOF cleanly and flush .natmux-part.
        let _ = s.recv_raw().await;
    }

    let part_on_disk = proj_root.join("sub").join("blob.bin.natmux-part");
    assert!(part_on_disk.is_file());
    assert!(!proj_root.join("sub").join("blob.bin").exists());

    // Verify prefix hash over FsHashRequest.
    {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Hash(FsHashRequest {
                path: "proj/sub/blob.bin.natmux-part".to_owned(),
                len: split as u64,
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap(),
            FsFrame::Accepted(_)
        ));
        match FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap() {
            FsFrame::HashResp(resp) => {
                assert_eq!(resp.bytes_hashed, split as u64);
                assert_eq!(resp.blake3_hex, partial_hash);
            }
            other => panic!("expected HashResp, got {other:?}"),
        }
    }

    // Resume upload from offset = split.
    {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Put(FsPutRequest {
                path: "proj/sub/blob.bin".to_owned(),
                size: payload.len() as u64,
                offset: split as u64,
                mtime_unix_secs: None,
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap(),
            FsFrame::Accepted(_)
        ));
        s.send_encoded(
            &FsFrame::DataChunk(Bytes::copy_from_slice(&payload[split..]))
                .encode_to_bytes()
                .unwrap(),
        )
        .await
        .unwrap();
        s.send_encoded(
            &FsFrame::Done(FsDone {
                blake3_hex: full_hash.clone(),
                bytes_transferred: (payload.len() - split) as u64,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        match FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap() {
            FsFrame::Done(done) => {
                assert_eq!(done.blake3_hex, full_hash);
                assert_eq!(done.bytes_transferred, (payload.len() - split) as u64);
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    assert!(!part_on_disk.exists());
    assert_eq!(
        std::fs::read(proj_root.join("sub").join("blob.bin")).unwrap(),
        payload
    );

    // 4. Download via Get, list, mkdir, rename, remove.
    {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(
            &FsFrame::Open(FsOpen::new(fs_open::Op::Get(FsGetRequest {
                path: "proj/sub/blob.bin".to_owned(),
                offset: 0,
                max_bytes: None,
            })))
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap(),
            FsFrame::Accepted(_)
        ));
        let mut downloaded = Vec::new();
        loop {
            match FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap() {
                FsFrame::DataChunk(c) => downloaded.extend_from_slice(&c),
                FsFrame::Done(done) => {
                    assert_eq!(done.blake3_hex, full_hash);
                    break;
                }
                other => panic!("unexpected Get frame: {other:?}"),
            }
        }
        assert_eq!(downloaded, payload);
    }

    for op in [
        fs_open::Op::Mkdir(FsMkdirRequest {
            path: "proj/extra".to_owned(),
        }),
        fs_open::Op::List(FsListRequest {
            path: "proj/sub".to_owned(),
            cursor: None,
            limit: Some(100),
        }),
        fs_open::Op::Rename(FsRenameRequest {
            from_path: "proj/sub/blob.bin".to_owned(),
            to_path: "proj/extra/blob.bin".to_owned(),
        }),
        fs_open::Op::Remove(FsRemoveRequest {
            path: "proj/extra".to_owned(),
            recursive: true,
        }),
    ] {
        let mut s = agent_conn.open_bi_stream(StreamType::Fs).await.unwrap();
        s.send_encoded(&FsFrame::Open(FsOpen::new(op)).encode_to_bytes().unwrap())
            .await
            .unwrap();
        assert!(matches!(
            FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap(),
            FsFrame::Accepted(_)
        ));
        let second = FsFrame::from_raw(s.recv_raw().await.unwrap().unwrap()).unwrap();
        assert!(matches!(second, FsFrame::Done(_) | FsFrame::ListResp(_)));
    }

    let audit_text = std::fs::read_to_string(host_paths.audit_log()).unwrap();
    assert!(audit_text.contains("\"kind\":\"fs\""));

    viewer_conn.close(b"done");
    agent_conn.close(b"done");
    viewer_ep.close().await;
    agent_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_pty_detach_reattach_local_attach_exec_allowlist_and_password_ipc() {
    let host_dir = NodeDir::new("pty2-host");
    let term_dir = NodeDir::new("pty2-term");
    let agent_dir = NodeDir::new("pty2-agent");

    let (host_paths, runtime) = start_loopback_host(&host_dir, 4, 4).await;
    let (_term_paths, term_ep) = connect_client(&term_dir).await;
    let (_agent_paths, agent_ep) = connect_client(&agent_dir).await;

    #[cfg(windows)]
    let allowlist_rule = AllowlistRule {
        program: "cmd.exe".to_owned(),
        args_prefix: vec!["/d".to_owned(), "/c".to_owned(), "echo".to_owned()],
    };
    #[cfg(not(windows))]
    let allowlist_rule = AllowlistRule {
        program: "echo".to_owned(),
        args_prefix: Vec::new(),
    };

    {
        let mut acl = runtime.acl().write().await;
        acl.upsert(AclEntry {
            name: "term-box".to_owned(),
            endpoint_id: term_ep.id(),
            role: Role::Terminal,
            auth_source: AuthSource::Ticket,
            fs_roots: None,
            exec_policy: None,
        });
        acl.upsert(AclEntry {
            name: "restricted-agent".to_owned(),
            endpoint_id: agent_ep.id(),
            role: Role::Agent,
            auth_source: AuthSource::Ticket,
            fs_roots: None,
            exec_policy: Some(ExecPolicyConfig::Allowlist(vec![allowlist_rule])),
        });
        acl.save(&host_paths.acl()).unwrap();
    }

    let host_addr = runtime.endpoint().addr();
    let default_shell = runtime
        .config()
        .shells
        .default_shell
        .clone()
        .expect("default shell");
    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    // 1. Live IPC password set/clear works while host runs.
    let set_msg = host_set_password(&host_paths, "live-pass-99", Role::Terminal)
        .await
        .unwrap();
    assert!(set_msg.contains("gen 1"));
    let clear_msg = host_clear_password(&host_paths).await.unwrap();
    assert!(clear_msg.contains("gen 2"));

    // 2. Allowlist policy blocks shell exec and disallowed argv, permits allowlisted argv,
    //    and writes audit.jsonl entries without command stdout.
    let agent_conn = agent_ep
        .connect(host_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    client_handshake(&agent_conn, "restricted-agent", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    let (shell_code, _) = run_exec_and_collect(
        &agent_conn,
        ExecOpen {
            command: Some("echo NOPE".to_owned()),
            argv: Vec::new(),
            shell: ExecShell::Default as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        },
    )
    .await
    .unwrap_err();
    assert_eq!(shell_code, ErrorCode::Forbidden);

    #[cfg(windows)]
    let allowed_argv = vec![
        "cmd.exe".to_owned(),
        "/d".to_owned(),
        "/c".to_owned(),
        "echo".to_owned(),
        "ALLOWLIST_SECRET_OUT".to_owned(),
    ];
    #[cfg(not(windows))]
    let allowed_argv = vec!["echo".to_owned(), "ALLOWLIST_SECRET_OUT".to_owned()];

    let (out, _, exit) = run_exec_and_collect(
        &agent_conn,
        ExecOpen {
            command: None,
            argv: allowed_argv,
            shell: ExecShell::None as i32,
            cwd: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: None,
            max_output_bytes: None,
            stream_stdin: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(exit.code, 0);
    assert!(String::from_utf8_lossy(&out).contains("ALLOWLIST_SECRET_OUT"));

    let audit_log = std::fs::read_to_string(host_paths.audit_log()).unwrap();
    assert!(audit_log.contains("\"kind\":\"exec\""));
    assert!(audit_log.contains("\"allowed\":false"));

    // 3. Open PTY, write command, detach via PtyDetach, attach locally via host_attach_pty,
    //    and reattach remotely, observing simultaneous multi-subscriber broadcast.
    let term_conn = term_ep.connect(host_addr, TEST_TIMEOUT).await.unwrap();
    client_handshake(&term_conn, "term-box", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    let pty1 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    let (mut pty1_send, mut pty1_recv) = pty1.into_split();
    pty1_send
        .send_encoded(
            &PtyFrame::Open(PtyOpen {
                shell: default_shell,
                cols: 100,
                rows: 30,
                cwd: None,
                env: BTreeMap::new(),
                ..Default::default()
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    let session_id = match PtyFrame::from_raw(pty1_recv.recv_raw().await.unwrap().unwrap()).unwrap()
    {
        PtyFrame::Accepted(acc) => acc.detail,
        other => panic!("expected Pty Accepted, got {other:?}"),
    };

    let mut dsr_replied = false;
    let mut pty1_acc = Vec::new();
    // Drain ConPTY DSR before/during command execution.
    pty1_send
        .send_encoded(
            &PtyFrame::Data(Bytes::from_static(b"echo BEFORE_DETACH\r\n"))
                .encode_to_bytes()
                .unwrap(),
        )
        .await
        .unwrap();
    let got_before = read_pty_until(
        &mut pty1_recv,
        &mut pty1_send,
        &mut dsr_replied,
        &mut pty1_acc,
        TEST_TIMEOUT,
        |clean| clean.contains("BEFORE_DETACH"),
    )
    .await;
    assert!(
        got_before,
        "expected BEFORE_DETACH in PTY output, got:\n{}",
        strip_vt_sequences(&String::from_utf8_lossy(&pty1_acc))
    );

    // Detach cleanly (session remains alive during detach_grace).
    pty1_send
        .send_encoded(&PtyFrame::Detach.encode_to_bytes().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let listed = host_list_sessions(&host_paths).await.unwrap();
    assert_eq!(listed.sessions.len(), 1);
    assert_eq!(listed.sessions[0].session_id, session_id);
    assert_eq!(listed.sessions[0].attached_clients, 0);
    assert!(listed.sessions[0].detached_since_unix_ms.is_some());

    // Local read-only attach receives vt100 snapshot and broadcasts.
    let mut local_obs = host_attach_pty(&host_paths, &session_id, 100, 30, true)
        .await
        .unwrap();
    assert!(local_obs.snapshot.is_some());

    // Remote reattach via PtyOpen { attach_session_id: Some(session_id) } receives Snapshot and
    // triggers resize arbitration + shared live output.
    let mut pty2 = term_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    pty2.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: String::new(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            attach_session_id: Some(session_id.clone()),
            read_only: false,
            visible_on_host: false,
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        PtyFrame::from_raw(pty2.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Accepted(_)
    ));
    assert!(matches!(
        PtyFrame::from_raw(pty2.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Snapshot(_)
    ));

    pty2.send_encoded(
        &PtyFrame::Data(Bytes::from_static(b"echo SHARED_MULTI_SUB\r\n"))
            .encode_to_bytes()
            .unwrap(),
    )
    .await
    .unwrap();

    let mut obs_out = String::new();
    let deadline2 = tokio::time::Instant::now() + TEST_TIMEOUT;
    while tokio::time::Instant::now() < deadline2
        && !strip_vt_sequences(&obs_out).contains("SHARED_MULTI_SUB")
    {
        if let Ok(Ok(Some(PtyFrame::Data(bytes)))) =
            tokio::time::timeout(Duration::from_secs(2), local_obs.recv_frame()).await
        {
            obs_out.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    assert!(
        strip_vt_sequences(&obs_out).contains("SHARED_MULTI_SUB"),
        "expected SHARED_MULTI_SUB on local observer, got:\n{}",
        strip_vt_sequences(&obs_out)
    );

    pty2.send_encoded(&PtyFrame::Close.encode_to_bytes().unwrap())
        .await
        .unwrap();
    drop(local_obs);

    term_conn.close(b"done");
    agent_conn.close(b"done");
    term_ep.close().await;
    agent_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_v03_confirmation_gate_pty_events_and_screen_caps() {
    use natmux_net::MirrorPtyMode;
    use natmux_proto::wire::local_ipc::{ConfirmationKind, HostPtyEventKind};

    let host_dir = NodeDir::new("v03-host");
    let client_dir = NodeDir::new("v03-client");
    let term_dir = NodeDir::new("v03-term");

    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let mut host_state = init_host_state(&host_paths).unwrap();
    host_state.config.confirm_connect = true;
    host_state.config.host_ui.mirror_pty_to_gui = MirrorPtyMode::Interactive;
    host_state.config.save(&host_paths.host_config()).unwrap();

    let (_client_paths, client_ep) = connect_client(&client_dir).await;
    let (_term_paths, term_ep) = connect_client(&term_dir).await;

    host_state.acl.upsert(AclEntry {
        name: "ask-admin".to_owned(),
        endpoint_id: client_ep.id(),
        role: Role::Admin,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: Some(ExecPolicyConfig::Ask),
    });
    host_state.acl.upsert(AclEntry {
        name: "no-screen-term".to_owned(),
        endpoint_id: term_ep.id(),
        role: Role::Terminal,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.acl.save(&host_paths.acl()).unwrap();

    let endpoint_cfg = EndpointConfig::loopback(host_state.secret_key.clone());
    let runtime = HostRuntime::bind(host_state, endpoint_cfg).await.unwrap();
    let host_ep_addr = runtime.endpoint().addr();
    let shutdown = runtime.shutdown_handle();
    let gate = runtime.confirmation_gate();
    let host_task = tokio::spawn(async move { runtime.run().await });

    // 1. Without any active approver, confirm_connect rejects immediately.
    let conn_unapproved = client_ep
        .connect(host_ep_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    if client_handshake(&conn_unapproved, "ask-admin", vec![], None, TEST_TIMEOUT)
        .await
        .is_ok()
    {
        let _closed_reason = tokio::time::timeout(TEST_TIMEOUT, conn_unapproved.closed())
            .await
            .expect("connection should close when no approver is active");
    }

    // 2. With an active IPC approver lease (`host_pending_confirmations` + `host_respond_confirmation`),
    //    `confirm_connect` succeeds and `ExecPolicyConfig::Ask` prompts and executes when allowed.
    let _ = host_pending_confirmations(&host_paths).await.unwrap();
    let hp_for_connect = host_paths.clone();
    let approve_connect_task = tokio::spawn(async move {
        for _ in 0..40 {
            let items = host_pending_confirmations(&hp_for_connect).await.unwrap();
            if let Some(item) = items
                .into_iter()
                .find(|i| i.kind == ConfirmationKind::Connect as i32)
            {
                host_respond_confirmation(&hp_for_connect, &item.id, true)
                    .await
                    .unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("did not observe pending connect confirmation");
    });

    let client_conn = client_ep
        .connect(host_ep_addr.clone(), TEST_TIMEOUT)
        .await
        .unwrap();
    let _welcome = client_handshake(&client_conn, "ask-admin", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();
    approve_connect_task.await.unwrap();

    // ExecPolicyConfig::Ask: approve via IPC and verify command runs.
    let _approver_guard = gate.register_approver();
    let hp_for_exec = host_paths.clone();
    let approve_exec_task = tokio::spawn(async move {
        for _ in 0..40 {
            let items = host_pending_confirmations(&hp_for_exec).await.unwrap();
            if let Some(item) = items
                .into_iter()
                .find(|i| i.kind == ConfirmationKind::ExecCommand as i32)
            {
                host_respond_confirmation(&hp_for_exec, &item.id, true)
                    .await
                    .unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("did not observe pending exec confirmation");
    });

    let exec_open = ExecOpen {
        command: Some("echo ASK_OK".to_owned()),
        argv: Vec::new(),
        shell: ExecShell::Default as i32,
        cwd: None,
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms: None,
        max_output_bytes: None,
        stream_stdin: false,
    };
    let (out, _err, exit) = run_exec_and_collect(&client_conn, exec_open).await.unwrap();
    approve_exec_task.await.unwrap();
    assert_eq!(exit.code, 0);
    assert!(String::from_utf8_lossy(&out).contains("ASK_OK"));

    // 3. `mirror_pty_to_gui` IPC events record PTY Opened and Closed.
    let shell_profile = if cfg!(windows) { "cmd" } else { "sh" };
    let mut pty = client_conn.open_bi_stream(StreamType::Pty).await.unwrap();
    pty.send_encoded(
        &PtyFrame::Open(PtyOpen {
            shell: shell_profile.to_owned(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            ..Default::default()
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        PtyFrame::from_raw(pty.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Accepted(_)
    ));
    let ev_open = host_pty_events(&host_paths, 0).await.unwrap();
    assert!(
        ev_open
            .events
            .iter()
            .any(|e| e.kind == HostPtyEventKind::Opened as i32 && e.mirror_mode == "interactive")
    );
    let last_seq = ev_open.events.last().map_or(0, |e| e.seq);
    pty.send_encoded(&PtyFrame::Close.encode_to_bytes().unwrap())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let ev_close = host_pty_events(&host_paths, last_seq).await.unwrap();
    assert!(
        ev_close
            .events
            .iter()
            .any(|e| e.kind == HostPtyEventKind::Closed as i32)
    );

    // 4. `ScreenOpen::ListSources` works for Admin, and is Forbidden for Terminal role.
    let mut scr_admin = client_conn
        .open_bi_stream(StreamType::Screen)
        .await
        .unwrap();
    scr_admin
        .send_encoded(
            &ScreenFrame::Open(ScreenOpen {
                op: Some(screen_open::Op::ListSources(ScreenListSourcesRequest {})),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    let scr_first = ScreenFrame::from_raw(scr_admin.recv_raw().await.unwrap().unwrap()).unwrap();
    #[cfg(windows)]
    {
        assert!(matches!(scr_first, ScreenFrame::Accepted(_)));
        let scr_sources =
            ScreenFrame::from_raw(scr_admin.recv_raw().await.unwrap().unwrap()).unwrap();
        assert!(matches!(scr_sources, ScreenFrame::Sources(_)));
    }
    #[cfg(not(windows))]
    {
        assert!(matches!(scr_first, ScreenFrame::Rejected(_)));
    }

    // Terminal peer without `screen.view` gets `Forbidden`.
    let hp_for_term = host_paths.clone();
    let approve_term_task = tokio::spawn(async move {
        for _ in 0..40 {
            let items = host_pending_confirmations(&hp_for_term).await.unwrap();
            if let Some(item) = items
                .into_iter()
                .find(|i| i.kind == ConfirmationKind::Connect as i32)
            {
                host_respond_confirmation(&hp_for_term, &item.id, true)
                    .await
                    .unwrap();
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("did not observe terminal peer connect confirmation");
    });
    let term_conn = term_ep.connect(host_ep_addr, TEST_TIMEOUT).await.unwrap();
    let _term_welcome = client_handshake(&term_conn, "no-screen-term", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();
    approve_term_task.await.unwrap();

    let mut scr_term = term_conn.open_bi_stream(StreamType::Screen).await.unwrap();
    scr_term
        .send_encoded(
            &ScreenFrame::Open(ScreenOpen {
                op: Some(screen_open::Op::ListSources(ScreenListSourcesRequest {})),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    match ScreenFrame::from_raw(scr_term.recv_raw().await.unwrap().unwrap()).unwrap() {
        ScreenFrame::Rejected(rej) => assert_eq!(rej.error_code().unwrap(), ErrorCode::Forbidden),
        other => panic!("expected Screen Forbidden for terminal role, got {other:?}"),
    }

    drop(_approver_guard);
    term_conn.close(b"done");
    client_conn.close(b"done");
    term_ep.close().await;
    client_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_v03_screen_start_video_and_input_stream_work() {
    use natmux_proto::wire::input::{InputFrame, InputStreamHeader};
    use natmux_proto::wire::screen::{
        ScreenMode, ScreenOpen, ScreenSourceKind, ScreenSourceRef, ScreenStartRequest,
        ScreenViewportUpdate, screen_open,
    };
    use natmux_proto::wire::video::VideoFrame;

    let host_dir = NodeDir::new("v03-screen-host");
    let client_dir = NodeDir::new("v03-screen-client");
    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let mut host_state = init_host_state(&host_paths).unwrap();
    let (_client_paths, client_ep) = connect_client(&client_dir).await;

    host_state.acl.upsert(AclEntry {
        name: "screen-client".to_owned(),
        endpoint_id: client_ep.id(),
        role: Role::Admin,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.acl.save(&host_paths.acl()).unwrap();

    let host_secret = host_state.secret_key.clone();
    let rt = HostRuntime::bind(host_state, EndpointConfig::loopback(host_secret))
        .await
        .unwrap();
    let host_addr = rt.endpoint().addr();
    let shutdown = rt.shutdown_handle();
    let host_task = tokio::spawn(async move { rt.run().await });

    let conn = client_ep.connect(host_addr, TEST_TIMEOUT).await.unwrap();
    let _welcome = client_handshake(&conn, "screen-client", vec![], None, TEST_TIMEOUT)
        .await
        .unwrap();

    let mut scr = conn.open_bi_stream(StreamType::Screen).await.unwrap();
    scr.send_encoded(
        &ScreenFrame::Open(ScreenOpen {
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
        })
        .encode_to_bytes()
        .unwrap(),
    )
    .await
    .unwrap();

    let accepted = match ScreenFrame::from_raw(scr.recv_raw().await.unwrap().unwrap()).unwrap() {
        ScreenFrame::Accepted(acc) => acc,
        ScreenFrame::Rejected(rej)
            if std::env::var_os("CI").is_some() && rej.message.contains("0x80004002") =>
        {
            eprintln!("skipping live DXGI screen assertions on headless CI runner: {rej:?}");
            conn.close(b"done");
            client_ep.close().await;
            shutdown.shutdown();
            host_task.await.unwrap().unwrap();
            return;
        }
        other => panic!("expected ScreenFrame::Accepted, got {other:?}"),
    };
    eprintln!("ACCEPTED: {:?}", accepted.detail);
    let session_id = accepted.detail.split(':').next().unwrap().to_owned();

    // Accept the Video uni-stream from host
    let mut video_rx = tokio::time::timeout(TEST_TIMEOUT, conn.accept_uni_stream())
        .await
        .unwrap()
        .unwrap();
    let hdr = VideoFrame::from_raw(video_rx.recv_raw().await.unwrap().unwrap()).unwrap();
    eprintln!("VIDEO HEADER: {hdr:?}");
    let first_video = tokio::time::timeout(TEST_TIMEOUT, video_rx.recv_raw())
        .await
        .unwrap()
        .unwrap()
        .expect("video frame after header");
    match VideoFrame::from_raw(first_video).unwrap() {
        VideoFrame::Frame(chunk) => {
            eprintln!(
                "VIDEO FRAME: {}x{} key={} bytes={}",
                chunk.width,
                chunk.height,
                chunk.is_keyframe,
                chunk.annex_b.len()
            );
            assert!(chunk.is_keyframe);
            assert!(!chunk.annex_b.is_empty());
        }
        other => panic!("expected VideoFrame::Frame, got {other:?}"),
    }

    // Open Input uni-stream and send ViewportUpdate + ReleaseAll
    let mut input_tx = conn.open_uni_stream(StreamType::Input).await.unwrap();
    input_tx
        .send_encoded(
            &InputFrame::Header(InputStreamHeader {
                session_id: session_id.clone(),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    input_tx
        .send_encoded(&InputFrame::ReleaseAll.encode_to_bytes().unwrap())
        .await
        .unwrap();
    scr.send_encoded(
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

    // Ensure Screen stream stays open (does not immediately return Close)
    match tokio::time::timeout(Duration::from_millis(300), scr.recv_raw()).await {
        Ok(Ok(Some(raw))) => {
            let f = ScreenFrame::from_raw(raw).unwrap();
            eprintln!("SCREEN EVENT: {f:?}");
            assert!(
                !matches!(f, ScreenFrame::Close | ScreenFrame::Stop(_)),
                "unexpected stop: {f:?}"
            );
        }
        Ok(Ok(None)) => panic!("screen stream closed unexpectedly"),
        Ok(Err(e)) => panic!("screen stream error: {e}"),
        Err(_) => {}
    }

    let _ = scr
        .send_encoded(&ScreenFrame::Close.encode_to_bytes().unwrap())
        .await;
    conn.close(b"done");
    client_ep.close().await;
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}
