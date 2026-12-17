use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use natmux_cli::commands::shell::{ShellInputEvent, encode_key_event, run_pty_bridge};
use natmux_cli::error::EXIT_TRANSPORT_AUTH_ERROR;
use natmux_client::{ClientDaemon, DaemonClient, DaemonOptions};
use natmux_host::{HostRuntime, is_process_alive, wait_until_process_exits};
use natmux_net::{ConfigPaths, EndpointConfig, init_host_state};
use natmux_proto::StreamType;
use natmux_proto::wire::pty::PtyOpen;
use prost::Message;
use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, mpsc};

static E2E_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(20);

struct NodeDir {
    path: PathBuf,
}

impl NodeDir {
    fn new(label: &str) -> Self {
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "natmux-cli-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp node directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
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

fn natmux_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_natmux"))
}

fn run_natmux(config_dir: &Path, args: &[&str]) -> Output {
    Command::new(natmux_bin())
        .arg("--config-dir")
        .arg(config_dir)
        .args(args)
        .env("NATMUX_LOOPBACK", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn natmux binary")
}

async fn run_natmux_async(config_dir: PathBuf, args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        let str_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_natmux(&config_dir, &str_refs)
    })
    .await
    .expect("join natmux subprocess task")
}

fn parse_stdout_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "failed to parse stdout JSON ({err}); status={}\nstdout:\n{stdout}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    })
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

async fn start_inproc_loopback_host(dir: &NodeDir) -> HostRuntime {
    let state = init_host_state(&dir.paths()).expect("init host state");
    let ep_cfg = EndpointConfig::loopback(state.secret_key.clone());
    HostRuntime::bind(state, ep_cfg)
        .await
        .expect("bind loopback HostRuntime")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_cli_binary_pair_peers_status_and_secretless_reconnect() {
    let host_dir = NodeDir::new("bin-host");
    let client_dir = NodeDir::new("bin-client");

    // 1. Start host in background via the CLI binary.
    let start_out = run_natmux(
        host_dir.path(),
        &["--json", "host", "start", "--background", "--loopback"],
    );
    assert!(
        start_out.status.success(),
        "host start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let start_json = parse_stdout_json(&start_out);
    assert_eq!(start_json["event"], "started");
    assert!(start_json["pid"].as_u64().unwrap_or(0) > 0);

    // 2. Generate a pairing ticket via `natmux host pair`.
    let pair_ticket_out = run_natmux(
        host_dir.path(),
        &[
            "--json", "host", "pair", "--role", "terminal", "--ttl", "5m",
        ],
    );
    assert!(pair_ticket_out.status.success());
    let ticket_json = parse_stdout_json(&pair_ticket_out);
    let ticket = ticket_json["ticket"]
        .as_str()
        .expect("ticket string")
        .to_owned();
    assert!(ticket.starts_with("natmux1"));
    assert_eq!(ticket_json["role"], "terminal");

    // 3. Pair from client CLI (auto-spawns background client daemon via ensure_daemon_running).
    let client_pair_out = run_natmux(
        client_dir.path(),
        &["--json", "pair", &ticket, "--name", "office-host"],
    );
    assert!(
        client_pair_out.status.success(),
        "client pair failed: {}",
        String::from_utf8_lossy(&client_pair_out.stderr)
    );
    let paired_json = parse_stdout_json(&client_pair_out);
    assert_eq!(paired_json["name"], "office-host");
    let host_endpoint_id = paired_json["endpoint_id"]
        .as_str()
        .expect("host endpoint_id")
        .to_owned();

    // 4. Verify `natmux peers` and `natmux status` on the client and `host peers list` on the host.
    let peers_out = run_natmux(client_dir.path(), &["--json", "peers"]);
    assert!(peers_out.status.success());
    let peers_json = parse_stdout_json(&peers_out);
    let saved = peers_json["saved"].as_array().expect("saved array");
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0]["name"], "office-host");
    assert_eq!(saved[0]["connected"], true);

    let status_out = run_natmux(client_dir.path(), &["--json", "status", "office-host"]);
    assert!(status_out.status.success());
    let status_json = parse_stdout_json(&status_out);
    assert_eq!(status_json["connected"], true);
    assert_eq!(status_json["path"], "direct");
    assert!(status_json["rtt_ms"].is_number());

    let host_peers_out = run_natmux(host_dir.path(), &["--json", "host", "peers", "list"]);
    assert!(host_peers_out.status.success());
    let host_peers_json = parse_stdout_json(&host_peers_out);
    let host_peers = host_peers_json.as_array().expect("host peers array");
    assert_eq!(host_peers.len(), 1);
    assert_eq!(host_peers[0]["role"], "terminal");
    assert_eq!(host_peers[0]["connected"], true);

    // 5. Stop the client daemon, verify `daemon status` reports not running (exit 1),
    // then run `natmux status office-pc` (after rename) to verify secretless reconnect!
    let stop_daemon_out = run_natmux(client_dir.path(), &["daemon", "stop"]);
    assert!(stop_daemon_out.status.success());

    let stopped_status = run_natmux(client_dir.path(), &["--json", "daemon", "status"]);
    assert_eq!(stopped_status.status.code(), Some(1));
    assert_eq!(parse_stdout_json(&stopped_status)["running"], false);

    // Rename saved peer (`office-host` -> `office-pc`), auto-spawning the daemon again.
    let rename_out = run_natmux(client_dir.path(), &["rename", "office-host", "office-pc"]);
    assert!(rename_out.status.success());

    // Reconnect by saved name without any pairing secret.
    let reconnect_status = run_natmux(client_dir.path(), &["--json", "status", "office-pc"]);
    assert!(
        reconnect_status.status.success(),
        "secretless reconnect status failed: {}",
        String::from_utf8_lossy(&reconnect_status.stderr)
    );
    let reconnect_json = parse_stdout_json(&reconnect_status);
    assert_eq!(reconnect_json["name"], "office-pc");
    assert_eq!(reconnect_json["endpoint_id"], host_endpoint_id);
    assert_eq!(reconnect_json["connected"], true);

    // Exercise `peers set-addr` preserving direct_addrs when only `--relay` is updated, then `forget`.
    let set_addr_out = run_natmux(
        client_dir.path(),
        &[
            "peers",
            "set-addr",
            "office-pc",
            "--relay",
            "https://relay.example.com",
        ],
    );
    assert!(set_addr_out.status.success());
    let after_addr = parse_stdout_json(&run_natmux(client_dir.path(), &["--json", "peers"]));
    assert_eq!(
        after_addr["saved"][0]["relay_url"],
        "https://relay.example.com"
    );
    assert!(
        !after_addr["saved"][0]["direct_addrs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "omitting --addr must preserve existing direct_addrs"
    );

    let forget_out = run_natmux(client_dir.path(), &["forget", "office-pc"]);
    assert!(forget_out.status.success());
    let after_forget = parse_stdout_json(&run_natmux(client_dir.path(), &["--json", "peers"]));
    assert!(after_forget["saved"].as_array().unwrap().is_empty());

    // Cleanly stop both background processes.
    let _ = run_natmux(client_dir.path(), &["daemon", "stop"]);
    let host_stop_out = run_natmux(host_dir.path(), &["host", "stop"]);
    assert!(host_stop_out.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_cli_concurrent_exec_and_shell_json_timeout_forbidden_and_revoke() {
    let host_dir = NodeDir::new("mux-host");
    let term_dir = NodeDir::new("mux-term-client");
    let viewer_dir = NodeDir::new("mux-viewer-client");

    let runtime = start_inproc_loopback_host(&host_dir).await;
    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    let term_daemon = ClientDaemon::start_with_options(
        term_dir.paths(),
        DaemonOptions {
            loopback: true,
            client_name: Some("term-node".to_owned()),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start term daemon");

    let viewer_daemon = ClientDaemon::start_with_options(
        viewer_dir.paths(),
        DaemonOptions {
            loopback: true,
            client_name: Some("viewer-node".to_owned()),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start viewer daemon");

    // Pair `term-node` with role `terminal` and `viewer-node` with role `viewer`.
    let term_ticket = parse_stdout_json(&run_natmux(
        host_dir.path(),
        &["--json", "host", "pair", "--role", "terminal"],
    ))["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        run_natmux(term_dir.path(), &["pair", &term_ticket, "--name", "host"])
            .status
            .success()
    );

    let viewer_ticket = parse_stdout_json(&run_natmux(
        host_dir.path(),
        &["--json", "host", "pair", "--role", "viewer"],
    ))["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        run_natmux(
            viewer_dir.path(),
            &["pair", &viewer_ticket, "--name", "host"]
        )
        .status
        .success()
    );

    // 1. Concurrent `shell` streams + `exec` over a single pooled connection.
    let term_client = DaemonClient::new(term_dir.paths());
    let shell_profile = if cfg!(windows) { "cmd" } else { "sh" };
    let pty_open = PtyOpen {
        shell: shell_profile.to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    }
    .encode_to_vec();

    let ((_, pty_stream_1), (_, pty_stream_2)) = tokio::try_join!(
        term_client.open_stream("host", StreamType::Pty, pty_open.clone()),
        term_client.open_stream("host", StreamType::Pty, pty_open),
    )
    .expect("open 2 concurrent PTY streams");

    let (in_tx_1, in_rx_1) = mpsc::channel(16);
    let (in_tx_2, in_rx_2) = mpsc::channel(16);

    let mut bridge_1 = tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        run_pty_bridge(pty_stream_1, in_rx_1, &mut sink, true).await
    });
    let mut bridge_2 = tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        run_pty_bridge(pty_stream_2, in_rx_2, &mut sink, true).await
    });

    // Run `natmux exec` concurrently while both PTY sessions are active on the same connection.
    #[cfg(windows)]
    let exec_cmd =
        "Write-Output 'EXEC_Привіт'; [Console]::Error.WriteLine('EXEC_ERR'); exit 17".to_owned();
    #[cfg(not(windows))]
    let exec_cmd = "printf 'EXEC_Привіт\\n'; printf 'EXEC_ERR\\n' >&2; exit 17".to_owned();

    let exec_out = run_natmux_async(
        term_dir.path().to_path_buf(),
        vec![
            "exec".to_owned(),
            "host".to_owned(),
            "--json".to_owned(),
            exec_cmd,
        ],
    )
    .await;
    assert_eq!(exec_out.status.code(), Some(17));
    let exec_json = parse_stdout_json(&exec_out);
    assert_eq!(exec_json["exit_code"], 17);
    assert_eq!(exec_json["timed_out"], false);
    assert_eq!(exec_json["truncated"], false);
    assert!(
        exec_json["stdout"]
            .as_str()
            .unwrap()
            .contains("EXEC_Привіт")
    );
    assert!(exec_json["stderr"].as_str().unwrap().contains("EXEC_ERR"));

    // Detach both concurrent PTY bridges via `Enter ~ .`.
    in_tx_1
        .send(ShellInputEvent::Data(b"\r~.".to_vec()))
        .await
        .unwrap();
    in_tx_2
        .send(ShellInputEvent::Data(b"\r~.".to_vec()))
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, &mut bridge_1)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        tokio::time::timeout(TEST_TIMEOUT, &mut bridge_2)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        0
    );

    // 2. Direct argv (`--shell none -- ...`) execution.
    #[cfg(windows)]
    let direct_args = vec![
        "exec".to_owned(),
        "host".to_owned(),
        "--shell".to_owned(),
        "none".to_owned(),
        "--".to_owned(),
        "cmd.exe".to_owned(),
        "/d".to_owned(),
        "/c".to_owned(),
        "echo".to_owned(),
        "ARGV_DIRECT_OK".to_owned(),
    ];
    #[cfg(not(windows))]
    let direct_args = vec![
        "exec".to_owned(),
        "host".to_owned(),
        "--shell".to_owned(),
        "none".to_owned(),
        "--".to_owned(),
        "echo".to_owned(),
        "ARGV_DIRECT_OK".to_owned(),
    ];
    let direct_out = run_natmux_async(term_dir.path().to_path_buf(), direct_args).await;
    assert!(direct_out.status.success());
    assert!(
        String::from_utf8_lossy(&direct_out.stdout).contains("ARGV_DIRECT_OK"),
        "unexpected direct argv stdout: {}",
        String::from_utf8_lossy(&direct_out.stdout)
    );

    // 3. `exec --json --timeout` kills the entire child + grandchild process tree.
    #[cfg(windows)]
    let timeout_cmd = "$gc = Start-Process -FilePath powershell.exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep -Seconds 60' -WindowStyle Hidden -PassThru; Write-Output ('GC_PID:' + $gc.Id); Start-Sleep -Seconds 60".to_owned();
    #[cfg(not(windows))]
    let timeout_cmd = "sleep 60 & echo GC_PID:$!; wait".to_owned();

    let timeout_out = run_natmux_async(
        term_dir.path().to_path_buf(),
        vec![
            "exec".to_owned(),
            "host".to_owned(),
            "--json".to_owned(),
            "--timeout".to_owned(),
            "1500ms".to_owned(),
            timeout_cmd,
        ],
    )
    .await;
    let timeout_json = parse_stdout_json(&timeout_out);
    assert_eq!(timeout_json["timed_out"], true);
    let timeout_stdout = timeout_json["stdout"].as_str().unwrap_or("");
    let gc_pid: u32 = timeout_stdout
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("GC_PID:")
                .and_then(|s| s.parse().ok())
        })
        .expect("GC_PID in timed out exec stdout");
    assert!(
        wait_until_process_exits(gc_pid, Duration::from_secs(5)),
        "grandchild PID {gc_pid} survived exec timeout"
    );
    assert!(!is_process_alive(gc_pid));

    // 4. Missing `exec` capability on `viewer-node` returns exit code 255 / Forbidden.
    let forbidden_out = run_natmux_async(
        viewer_dir.path().to_path_buf(),
        vec![
            "exec".to_owned(),
            "host".to_owned(),
            "echo blocked".to_owned(),
        ],
    )
    .await;
    assert_eq!(forbidden_out.status.code(), Some(EXIT_TRANSPORT_AUTH_ERROR));
    let forbidden_stderr = String::from_utf8_lossy(&forbidden_out.stderr);
    assert!(
        forbidden_stderr.contains("Forbidden"),
        "expected Forbidden in stderr, got: {forbidden_stderr}"
    );

    // 5. `host peers revoke` immediately drops active client connection and running streams.
    let open_for_revoke = PtyOpen {
        shell: shell_profile.to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    }
    .encode_to_vec();
    let (_, revoke_pty_stream) = term_client
        .open_stream("host", StreamType::Pty, open_for_revoke)
        .await
        .expect("open PTY before revocation");
    let (_rev_in_tx, rev_in_rx) = mpsc::channel(8);
    let mut rev_bridge = tokio::spawn(async move {
        let mut sink = tokio::io::sink();
        run_pty_bridge(revoke_pty_stream, rev_in_rx, &mut sink, true).await
    });

    let revoke_out = run_natmux_async(
        host_dir.path().to_path_buf(),
        vec![
            "host".to_owned(),
            "peers".to_owned(),
            "revoke".to_owned(),
            "term-node".to_owned(),
        ],
    )
    .await;
    assert!(revoke_out.status.success());

    let bridge_res = tokio::time::timeout(Duration::from_secs(5), &mut rev_bridge)
        .await
        .expect("active PTY bridge terminates promptly on peer revocation")
        .expect("bridge task join");
    assert!(
        bridge_res.is_err(),
        "expected error when active PTY stream is revoked"
    );
    assert_eq!(
        bridge_res.unwrap_err().exit_code(true),
        EXIT_TRANSPORT_AUTH_ERROR
    );

    // Subsequent `exec` from the revoked client also fails with exit code 255.
    let post_revoke_exec = run_natmux_async(
        term_dir.path().to_path_buf(),
        vec![
            "exec".to_owned(),
            "host".to_owned(),
            "echo after-revoke".to_owned(),
        ],
    )
    .await;
    assert_eq!(
        post_revoke_exec.status.code(),
        Some(EXIT_TRANSPORT_AUTH_ERROR)
    );

    term_daemon.stop().await.unwrap();
    viewer_daemon.stop().await.unwrap();
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_interactive_pty_shell_bridge_cyrillic_resize_ctrl_c_and_detach() {
    let host_dir = NodeDir::new("pty-host");
    let client_dir = NodeDir::new("pty-client");

    let runtime = start_inproc_loopback_host(&host_dir).await;
    let shutdown = runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { runtime.run().await });

    let daemon = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            loopback: true,
            client_name: Some("pty-client".to_owned()),
            ..DaemonOptions::default()
        },
    )
    .await
    .expect("start client daemon");

    let ticket = parse_stdout_json(&run_natmux(
        host_dir.path(),
        &["--json", "host", "pair", "--role", "terminal"],
    ))["ticket"]
        .as_str()
        .unwrap()
        .to_owned();

    let client = DaemonClient::new(client_dir.paths());
    client.pair(&ticket, Some("pty-host")).await.unwrap();

    let shell_profile = if cfg!(windows) { "powershell" } else { "sh" };
    let open = PtyOpen {
        shell: shell_profile.to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        ..Default::default()
    };
    let (_, ipc_stream) = client
        .open_stream("pty-host", StreamType::Pty, open.encode_to_vec())
        .await
        .expect("open PTY stream via daemon");

    let (in_tx, in_rx) = mpsc::channel::<ShellInputEvent>(32);
    let (mut pipe_writer, mut pipe_reader) = tokio::io::duplex(64 * 1024);
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);

    let reader_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match pipe_reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    captured_clone.lock().await.extend_from_slice(&buf[..n]);
                }
            }
        }
    });

    let mut bridge_task =
        tokio::spawn(
            async move { run_pty_bridge(ipc_stream, in_rx, &mut pipe_writer, true).await },
        );

    let wait_for_output = |needle: String| {
        let cap = Arc::clone(&captured);
        async move {
            let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
            loop {
                {
                    let bytes = cap.lock().await;
                    let clean = strip_vt_sequences(&String::from_utf8_lossy(&bytes));
                    if clean
                        .lines()
                        .any(|l| l.trim() == needle || l.trim().ends_with(&format!(" {needle}")))
                    {
                        return true;
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    };

    // Wait for the remote shell (especially PowerShell ConPTY on loaded CI VMs)
    // to emit its initial prompt before sending commands.
    let ready_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < ready_deadline {
        if !captured.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Cyrillic UTF-8 roundtrip through the shell bridge.
    let sample = "Привіт_Термінал_ЇЄҐ";
    #[cfg(windows)]
    let cyr_cmd = format!(
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; \
         [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $s = '{sample}'; Write-Output ('BRIDGE_CYR:' + $s)\r\n"
    );
    #[cfg(not(windows))]
    let cyr_cmd = format!("printf 'BRIDGE_CYR:%s\\n' '{sample}'\n");

    in_tx
        .send(ShellInputEvent::Data(cyr_cmd.into_bytes()))
        .await
        .unwrap();
    assert!(
        wait_for_output(format!("BRIDGE_CYR:{sample}")).await,
        "failed waiting for Cyrillic output; captured:\n{}",
        strip_vt_sequences(&String::from_utf8_lossy(&captured.lock().await))
    );

    // 2. Dynamic `Resize` event forwarding.
    in_tx
        .send(ShellInputEvent::Resize {
            cols: 132,
            rows: 42,
        })
        .await
        .unwrap();

    #[cfg(windows)]
    let size_cmd = b"Write-Output ('BRIDGE_SIZE:' + [Console]::WindowWidth + 'x' + [Console]::WindowHeight)\r\n".to_vec();
    #[cfg(not(windows))]
    let size_cmd = b"printf 'BRIDGE_SIZE:%sx%s\\n' \"$(tput cols)\" \"$(tput lines)\"\n".to_vec();

    in_tx.send(ShellInputEvent::Data(size_cmd)).await.unwrap();
    assert!(
        wait_for_output("BRIDGE_SIZE:132x42".to_owned()).await,
        "failed waiting for resized dimensions; captured:\n{}",
        strip_vt_sequences(&String::from_utf8_lossy(&captured.lock().await))
    );

    // 3. Forward `Ctrl+C` (`0x03`) without killing the local client, and verify mid-line `~.` does not detach.
    let ctrl_c_bytes =
        encode_key_event(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)).unwrap();
    assert_eq!(ctrl_c_bytes, vec![0x03]);
    in_tx
        .send(ShellInputEvent::Data(ctrl_c_bytes))
        .await
        .unwrap();

    #[cfg(windows)]
    let after_ctrl_c = b"\r\nWrite-Output ('MID_TILDE:' + '~.' + '_OK')\r\n".to_vec();
    #[cfg(not(windows))]
    let after_ctrl_c = b"\nprintf 'MID_TILDE:~._OK\\n'\n".to_vec();

    in_tx
        .send(ShellInputEvent::Data(after_ctrl_c))
        .await
        .unwrap();
    assert!(
        wait_for_output("MID_TILDE:~._OK".to_owned()).await,
        "session did not survive Ctrl+C + mid-line `~.`; captured:\n{}",
        strip_vt_sequences(&String::from_utf8_lossy(&captured.lock().await))
    );

    // 4. Trigger `Enter ~ .` detach sequence across two chunks and verify clean exit 0.
    in_tx
        .send(ShellInputEvent::Data(b"\r~".to_vec()))
        .await
        .unwrap();
    in_tx
        .send(ShellInputEvent::Data(b".".to_vec()))
        .await
        .unwrap();

    let exit_code = tokio::time::timeout(TEST_TIMEOUT, &mut bridge_task)
        .await
        .expect("bridge exits on Enter ~ .")
        .expect("bridge task join")
        .expect("bridge returns Ok(0)");
    assert_eq!(exit_code, 0);

    reader_task.abort();
    daemon.stop().await.unwrap();
    shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}
