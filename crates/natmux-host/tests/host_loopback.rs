use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use natmux_host::{
    BackgroundSpawnSpec, HostError, HostRuntime, decode_output_with_codepage, host_oem_codepage,
    host_pair, host_peers_list, host_revoke_peer, host_set_peer_role, host_stop, is_process_alive,
    spawn_background, wait_until_process_exits,
};
use natmux_net::{
    AclEntry, AclStore, ConfigPaths, EndpointConfig, NatmuxConnection, NatmuxEndpoint,
    PairingTicket, client_handshake, init_client_state, init_host_state,
};
use natmux_proto::wire::control::ControlFrame;
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::pty::{PtyFrame, PtyOpen, PtyResize};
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
            |clean| clean.lines().any(|l| l.trim() == expected_cyr),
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
            |clean| clean.lines().any(|l| l.trim() == "RESIZED:120x40"),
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
    assert!(matches!(
        PtyFrame::from_raw(pty1.recv_raw().await.unwrap().unwrap()).unwrap(),
        PtyFrame::Accepted(_)
    ));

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
