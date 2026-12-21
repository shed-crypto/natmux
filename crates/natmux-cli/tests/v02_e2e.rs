use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use natmux_cli::commands::shell::{ShellInputEvent, run_pty_bridge};
use natmux_cli::error::EXIT_TRANSPORT_AUTH_ERROR;
use natmux_client::DaemonClient;
use natmux_net::{ConfigPaths, PairingTicket};
use natmux_proto::StreamType;
use natmux_proto::wire::pty::PtyOpen;
use prost::Message;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, mpsc};

static E2E_V02_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(25);

enum NodeKind {
    Host,
    Daemon,
}

struct ManagedNode {
    path: PathBuf,
    kind: NodeKind,
}

impl ManagedNode {
    fn new(label: &str, kind: NodeKind) -> Self {
        let seq = E2E_V02_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "natmux-v02-e2e-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp node directory");
        Self { path, kind }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn paths(&self) -> ConfigPaths {
        ConfigPaths::from_dir(&self.path)
    }

    fn run(&self, args: &[&str]) -> Output {
        run_natmux(&self.path, args)
    }

    fn run_ok_json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "natmux {:?} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        parse_stdout_json(&out)
    }
}

impl Drop for ManagedNode {
    fn drop(&mut self) {
        match self.kind {
            NodeKind::Host => {
                let _ = run_natmux(&self.path, &["host", "stop"]);
            }
            NodeKind::Daemon => {
                let _ = run_natmux(&self.path, &["daemon", "stop"]);
            }
        }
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
                let mut params = String::new();
                let mut cmd = '\0';
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        cmd = c;
                        break;
                    }
                    params.push(c);
                }
                if cmd == 'C' {
                    let count = params.parse::<usize>().unwrap_or(1).max(1);
                    for _ in 0..count {
                        out.push(' ');
                    }
                } else if cmd == 'H' || cmd == 'J' {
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

fn start_loopback_host_and_probe(
    host: &ManagedNode,
    ticket_role: &str,
) -> (String, String, String) {
    let started = host.run_ok_json(&["--json", "host", "start", "--background", "--loopback"]);
    assert_eq!(started["event"], "started");
    let pair_json = host.run_ok_json(&["--json", "host", "pair", "--role", ticket_role]);
    let ticket = pair_json["ticket"]
        .as_str()
        .expect("ticket string")
        .to_owned();
    let decoded = PairingTicket::decode(&ticket).expect("decode generated ticket");
    let addr = decoded
        .direct_addrs
        .first()
        .expect("ticket includes loopback direct addr")
        .to_string();
    (decoded.endpoint_id.to_string(), addr, ticket)
}

#[test]
fn e2e_v02_password_pairing_rotation_and_clear_revocation() {
    let host = ManagedNode::new("pw-host", NodeKind::Host);
    let ticket_client = ManagedNode::new("pw-ticket-client", NodeKind::Daemon);
    let pw_client = ManagedNode::new("pw-pass-client", NodeKind::Daemon);

    // 1. Start loopback host, configure a pairing password, and create one ticket peer.
    let (host_id, host_addr, ticket) = start_loopback_host_and_probe(&host, "terminal");
    let set_pw = host.run_ok_json(&[
        "--json",
        "host",
        "set-password",
        "--role",
        "admin",
        "--password",
        "SecretPass-1",
    ]);
    assert_eq!(set_pw["ok"], true);

    ticket_client.run_ok_json(&["--json", "pair", &ticket, "--name", "ticket-box"]);

    // 2. Wrong password is rejected.
    let wrong = pw_client.run(&[
        "--json",
        "pair",
        "--id",
        &host_id,
        "--password",
        "WrongPass!",
        "--addr",
        &host_addr,
        "--name",
        "pw-box",
    ]);
    assert!(!wrong.status.success(), "wrong password must be rejected");

    // 3. Valid password pairs and authorizes exec.
    let paired = pw_client.run_ok_json(&[
        "--json",
        "pair",
        "--id",
        &host_id,
        "--password",
        "SecretPass-1",
        "--addr",
        &host_addr,
        "--name",
        "pw-box",
    ]);
    assert_eq!(paired["name"], "pw-box");

    let ok_pw_exec = pw_client.run_ok_json(&[
        "--json",
        "exec",
        "pw-box",
        "--shell",
        "none",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo PW_PAIR_OK",
    ]);
    assert_eq!(ok_pw_exec["exit_code"], 0);
    assert!(
        ok_pw_exec["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("PW_PAIR_OK")
    );

    // 4. Rotate password: password-paired client is revoked while ticket-paired client stays working.
    host.run_ok_json(&[
        "--json",
        "host",
        "set-password",
        "--role",
        "admin",
        "--password",
        "SecretPass-2",
    ]);

    let revoked_exec = pw_client.run(&[
        "--json",
        "exec",
        "pw-box",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo SHOULD_FAIL",
    ]);
    assert_eq!(
        revoked_exec.status.code(),
        Some(EXIT_TRANSPORT_AUTH_ERROR),
        "revoked password client must fail after password rotation"
    );

    let ticket_still_ok = ticket_client.run_ok_json(&[
        "--json",
        "exec",
        "ticket-box",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo TICKET_STILL_OK",
    ]);
    assert_eq!(ticket_still_ok["exit_code"], 0);

    // 5. Re-pair with rotated password, then clear-password revokes again.
    pw_client.run_ok_json(&[
        "--json",
        "pair",
        "--id",
        &host_id,
        "--password",
        "SecretPass-2",
        "--addr",
        &host_addr,
        "--name",
        "pw-box",
    ]);
    let repaired_exec = pw_client.run_ok_json(&[
        "--json",
        "exec",
        "pw-box",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo REPAIRED_OK",
    ]);
    assert_eq!(repaired_exec["exit_code"], 0);

    let cleared = host.run_ok_json(&["--json", "host", "clear-password"]);
    assert_eq!(cleared["ok"], true);
    let after_clear = pw_client.run(&[
        "--json",
        "exec",
        "pw-box",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo AFTER_CLEAR",
    ]);
    assert_eq!(after_clear.status.code(), Some(EXIT_TRANSPORT_AUTH_ERROR));
}

#[test]
fn e2e_v02_account_init_login_and_cross_device_peer_sync() {
    let host1 = ManagedNode::new("acc-host1", NodeKind::Host);
    let host2 = ManagedNode::new("acc-host2", NodeKind::Host);
    let client_a = ManagedNode::new("acc-client-a", NodeKind::Daemon);
    let client_b = ManagedNode::new("acc-client-b", NodeKind::Daemon);

    // 1. Initialize personal account on host1 and log into the same account across host2, client_a, client_b.
    let init = host1.run_ok_json(&["--json", "account", "init"]);
    assert_eq!(init["initialized"], true);
    let account_id = init["account_id"].as_str().expect("account_id").to_owned();
    let token = init["key_token"].as_str().expect("key_token").to_owned();
    assert!(token.starts_with("natmux-acc1"));

    for node in [&host2, &client_a, &client_b] {
        let login = node.run_ok_json(&["--json", "account", "login", &token]);
        assert_eq!(login["account_id"], account_id);
        let status = node.run_ok_json(&["--json", "account", "status"]);
        assert_eq!(status["initialized"], true);
        assert_eq!(status["account_id"], account_id);
    }

    // 2. Start host1 & host2 under the shared account.
    let (_h1_id, _h1_addr, ticket1_a) = start_loopback_host_and_probe(&host1, "admin");
    let (_h2_id, _h2_addr, ticket2_a) = start_loopback_host_and_probe(&host2, "admin");

    // 3. client_a pairs with both hosts, restarts its daemon so connect_fresh authenticates
    //    via account_proof and pushes `beta` in Hello.account_peers to host1.
    client_a.run_ok_json(&["--json", "pair", &ticket1_a, "--name", "alpha"]);
    client_a.run_ok_json(&["--json", "pair", &ticket2_a, "--name", "beta"]);
    let stop_a = client_a.run(&["daemon", "stop"]);
    assert!(stop_a.status.success(), "stop client_a daemon");
    client_a.run_ok_json(&[
        "--json",
        "exec",
        "alpha",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo PUSH_SYNC",
    ]);

    // 4. client_b pairs with host1, restarts daemon so account_proof reconnect pulls `beta`
    //    from host1's Welcome, and immediately connects to `beta` (host2) via shared PersonalAccount!
    let ticket1_b = host1.run_ok_json(&["--json", "host", "pair", "--role", "admin"])["ticket"]
        .as_str()
        .unwrap()
        .to_owned();
    client_b.run_ok_json(&["--json", "pair", &ticket1_b, "--name", "alpha"]);
    let stop_b = client_b.run(&["daemon", "stop"]);
    assert!(stop_b.status.success(), "stop client_b daemon");
    client_b.run_ok_json(&[
        "--json",
        "exec",
        "alpha",
        "--shell",
        "none",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo PULL_SYNC",
    ]);

    let b_peers = client_b.run_ok_json(&["--json", "peers"]);
    let peers_arr = b_peers["saved"].as_array().expect("saved peers list");
    assert!(
        peers_arr.iter().any(|p| p["name"] == "beta"),
        "expected client_b to receive synced peer `beta`, got: {b_peers}"
    );

    let b_exec_beta = client_b.run_ok_json(&[
        "--json",
        "exec",
        "beta",
        "--shell",
        "none",
        "--",
        if cfg!(windows) { "cmd" } else { "sh" },
        if cfg!(windows) { "/C" } else { "-c" },
        "echo ACCOUNT_SYNC_OK",
    ]);
    assert_eq!(b_exec_beta["exit_code"], 0);
    assert!(
        b_exec_beta["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("ACCOUNT_SYNC_OK")
    );
}

#[test]
fn e2e_v02_cp_resume_download_ls_and_traversal_rejection() {
    let host = ManagedNode::new("fs-host", NodeKind::Host);
    let client = ManagedNode::new("fs-client", NodeKind::Daemon);
    let (_host_id, _host_addr, ticket) = start_loopback_host_and_probe(&host, "admin");
    client.run_ok_json(&["--json", "pair", &ticket, "--name", "fs-box"]);

    let sandbox = host.path().join("sandbox");
    let remote_dir = sandbox.join("remote");
    let local_dir = sandbox.join("local");
    std::fs::create_dir_all(&remote_dir).unwrap();
    std::fs::create_dir_all(&local_dir).unwrap();

    // 1. Build a 196 KiB deterministic payload and pre-seed a 64 KiB `.natmux-part` prefix on remote.
    let payload: Vec<u8> = (0..(196 * 1024usize))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let local_src = local_dir.join("bundle.bin");
    std::fs::write(&local_src, &payload).unwrap();

    let remote_file = remote_dir.join("bundle.bin");
    let remote_part = remote_dir.join("bundle.bin.natmux-part");
    std::fs::write(&remote_part, &payload[..65_536]).unwrap();

    let remote_file_spec = format!(
        "fs-box:{}",
        remote_file.to_string_lossy().replace('\\', "/")
    );
    let remote_dir_spec = format!("fs-box:{}", remote_dir.to_string_lossy().replace('\\', "/"));

    // 2. Upload with resume -> verifies partial prefix and transfers only remaining 132 KiB.
    let upload = client.run_ok_json(&[
        "--json",
        "cp",
        local_src.to_str().unwrap(),
        &remote_file_spec,
    ]);
    assert_eq!(upload["direction"], "upload");
    assert_eq!(upload["files_transferred"], 1);
    assert_eq!(
        upload["bytes_transferred"].as_u64(),
        Some((payload.len() - 65_536) as u64)
    );
    assert!(!remote_part.exists(), ".natmux-part must be finalized away");
    assert_eq!(std::fs::read(&remote_file).unwrap(), payload);

    // 3. List remote directory and verify `bundle.bin` is reported.
    let ls_json = client.run_ok_json(&["--json", "ls", &remote_dir_spec]);
    let entries = ls_json["entries"].as_array().expect("ls entries");
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "bundle.bin" && e["size"] == payload.len() as u64),
        "missing bundle.bin in ls output: {ls_json}"
    );

    // 4. Download back and compare exact bytes.
    let local_dst = local_dir.join("downloaded.bin");
    let download = client.run_ok_json(&[
        "--json",
        "cp",
        &remote_file_spec,
        local_dst.to_str().unwrap(),
    ]);
    assert_eq!(download["direction"], "download");
    assert_eq!(download["files_transferred"], 1);
    assert_eq!(std::fs::read(&local_dst).unwrap(), payload);

    // 5. Reject path traversal.
    let escape = client.run(&["--json", "ls", "fs-box:~/../escape"]);
    assert!(!escape.status.success(), "traversal must be rejected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_v02_pty_detach_sessions_reattach_and_host_attach() {
    let host = ManagedNode::new("pty-host", NodeKind::Host);
    let client_dir = ManagedNode::new("pty-client", NodeKind::Daemon);
    let (_host_id, _host_addr, ticket) = start_loopback_host_and_probe(&host, "admin");

    client_dir.run_ok_json(&["--json", "pair", &ticket, "--name", "pty-box"]);
    let daemon = DaemonClient::new(client_dir.paths());

    // 1. Open PTY session, set a marker in shell state, then detach via `Enter ~ .`.
    let shell_profile = if cfg!(windows) { "powershell" } else { "sh" };
    let open = PtyOpen {
        shell: shell_profile.to_owned(),
        cols: 80,
        rows: 24,
        cwd: None,
        env: BTreeMap::new(),
        attach_session_id: None,
        read_only: false,
        visible_on_host: false,
    };
    let (_, ipc_stream) = daemon
        .open_stream("pty-box", StreamType::Pty, open.encode_to_vec())
        .await
        .expect("open persistent PTY");

    let (in_tx, in_rx) = mpsc::channel::<ShellInputEvent>(16);
    let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let cap_clone = Arc::clone(&captured);
    let reader_task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => cap_clone.lock().await.extend_from_slice(&buf[..n]),
            }
        }
    });

    let mut bridge =
        tokio::spawn(async move { run_pty_bridge(ipc_stream, in_rx, &mut writer, true).await });

    let init_cmd = if cfg!(windows) {
        "$env:NATMUX_PERSIST = 'V02_KEEPALIVE_OK'; Write-Output 'READY_MARK'\r\n"
    } else {
        "export NATMUX_PERSIST=V02_KEEPALIVE_OK; printf 'READY_MARK\\n'\n"
    };
    in_tx
        .send(ShellInputEvent::Data(init_cmd.as_bytes().to_vec()))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + TEST_TIMEOUT;
    loop {
        let clean = strip_vt_sequences(&String::from_utf8_lossy(&captured.lock().await));
        if clean
            .lines()
            .any(|l| l.trim() == "READY_MARK" || l.trim().ends_with(" READY_MARK"))
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for READY_MARK; captured:\n{clean}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Trigger `Enter ~ .` detach.
    in_tx
        .send(ShellInputEvent::Data(b"\r~.".to_vec()))
        .await
        .unwrap();
    let exit_code = tokio::time::timeout(TEST_TIMEOUT, &mut bridge)
        .await
        .expect("bridge detach")
        .unwrap()
        .unwrap();
    assert_eq!(exit_code, 0);
    reader_task.abort();

    // 2. Inspect `natmux --json sessions pty-box` and confirm session is alive and detached.
    let host_path = host.path().to_path_buf();
    let client_path = client_dir.path().to_path_buf();
    let sessions_out = tokio::task::spawn_blocking(move || {
        let out = run_natmux(&client_path, &["--json", "sessions", "pty-box"]);
        assert!(out.status.success());
        parse_stdout_json(&out)
    })
    .await
    .unwrap();
    let sessions = sessions_out.as_array().expect("sessions array");
    assert_eq!(
        sessions.len(),
        1,
        "expected 1 detached session: {sessions_out}"
    );
    let session_id = sessions[0]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    assert!(sessions[0]["detached_since_unix_ms"].as_u64().is_some());

    // 3. Attach locally via `natmux host attach <id> --read-only` and detach cleanly via piped stdin.
    let sid_clone = session_id.clone();
    let host_attach_status = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(natmux_bin())
            .arg("--config-dir")
            .arg(&host_path)
            .args(["host", "attach", &sid_clone, "--read-only"])
            .env("NATMUX_LOOPBACK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn host attach");
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"\r~.").unwrap();
            stdin.flush().unwrap();
        }
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(
        host_attach_status.status.success(),
        "host attach failed: {}",
        String::from_utf8_lossy(&host_attach_status.stderr)
    );

    // 4. Reattach remotely via `natmux shell pty-box --attach <id>`, confirm preserved env marker,
    //    and exit the shell cleanly.
    let client_path = client_dir.path().to_path_buf();
    let reattach_out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(natmux_bin())
            .arg("--config-dir")
            .arg(&client_path)
            .args(["shell", "pty-box", "--attach", &session_id])
            .env("NATMUX_LOOPBACK", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn remote shell reattach");
        {
            let mut stdin = child.stdin.take().unwrap();
            let check = if cfg!(windows) {
                b"Write-Output ('ATTACH:' + $env:NATMUX_PERSIST); exit 0\r\n".as_slice()
            } else {
                b"printf 'ATTACH:%s\\n' \"$NATMUX_PERSIST\"; exit 0\n".as_slice()
            };
            std::thread::sleep(Duration::from_millis(250));
            stdin.write_all(check).unwrap();
            stdin.flush().unwrap();
        }
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();

    assert!(
        reattach_out.status.success(),
        "remote reattach failed: {}",
        String::from_utf8_lossy(&reattach_out.stderr)
    );
    let clean_out = strip_vt_sequences(&String::from_utf8_lossy(&reattach_out.stdout));
    assert!(
        clean_out.contains("ATTACH:V02_KEEPALIVE_OK"),
        "reattached session did not retain shell state; captured:\n{clean_out}"
    );
}

#[test]
fn e2e_v02_mcp_stdio_child_process() {
    let host = ManagedNode::new("mcp-host", NodeKind::Host);
    let client = ManagedNode::new("mcp-client", NodeKind::Daemon);
    let (_host_id, _host_addr, ticket) = start_loopback_host_and_probe(&host, "admin");
    client.run_ok_json(&["--json", "pair", &ticket, "--name", "mcp-box"]);

    let sandbox = host.path().join("mcp-sandbox");
    std::fs::create_dir_all(&sandbox).unwrap();
    let sandbox_slash = sandbox.to_string_lossy().replace('\\', "/");
    let target_file = format!("{sandbox_slash}/hello.txt");

    let mut child = Command::new(natmux_bin())
        .arg("--config-dir")
        .arg(client.path())
        .args(["mcp", "mcp-box"])
        .env("NATMUX_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn natmux mcp stdio server");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    fn send_rpc(stdin: &mut ChildStdin, reader: &mut BufReader<ChildStdout>, req: Value) -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid JSON-RPC `{line}`: {e}"))
    }

    // 1. Initialize & list tools.
    let init_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "e2e", "version": "0.1" }
            }
        }),
    );
    assert_eq!(init_resp["id"], 1);
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .unwrap();
    stdin.flush().unwrap();

    let tools_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    let tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "exec",
            "read_file",
            "write_file",
            "list_dir",
            "list_windows",
            "screenshot"
        ]
    );

    // 2. Call `write_file`, `read_file`, `list_dir`, and `exec`.
    let write_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": target_file,
                    "content": "hello from mcp e2e"
                }
            }
        }),
    );
    assert_ne!(write_resp["result"]["isError"], true);

    let read_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": target_file }
            }
        }),
    );
    let read_text = read_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(read_text.contains("hello from mcp e2e"), "got: {read_text}");

    let list_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "list_dir",
                "arguments": { "path": sandbox_slash }
            }
        }),
    );
    let list_text = list_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(list_text.contains("hello.txt"), "got: {list_text}");

    let exec_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": {
                    "argv": if cfg!(windows) { vec!["cmd", "/C", "echo MCP_EXEC_OK"] } else { vec!["sh", "-c", "echo MCP_EXEC_OK"] },
                    "shell": "none"
                }
            }
        }),
    );
    let exec_text = exec_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert!(exec_text.contains("MCP_EXEC_OK"), "got: {exec_text}");

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp server exited with {status}");
}

#[test]
fn e2e_v02_exec_exits_with_open_stdin_pipe_and_host_pair_qr_flags() {
    let host = ManagedNode::new("qr-stdin-host", NodeKind::Host);
    let client = ManagedNode::new("qr-stdin-client", NodeKind::Daemon);
    let (_host_id, _host_addr, ticket) = start_loopback_host_and_probe(&host, "terminal");
    client.run_ok_json(&["--json", "pair", &ticket, "--name", "open-stdin-box"]);

    // 1. Default text `host pair` emits a compact QR code and `--no-qr` omits it completely.
    let qr_out = host.run(&["host", "pair"]);
    assert!(qr_out.status.success());
    let qr_text = String::from_utf8_lossy(&qr_out.stdout);
    let qr_lines = qr_text.lines().count();
    assert!(
        qr_lines <= 38,
        "expected compact QR output <= 38 lines, got {qr_lines}:\n{qr_text}"
    );

    let no_qr_out = host.run(&["host", "pair", "--no-qr"]);
    assert!(no_qr_out.status.success());
    let no_qr_text = String::from_utf8_lossy(&no_qr_out.stdout);
    assert!(
        no_qr_text.lines().count() <= 4,
        "expected `--no-qr` to omit QR block, got:\n{no_qr_text}"
    );

    // 2. `natmux exec` must exit immediately after the remote command completes even when the
    // caller keeps the write end of stdin open without sending EOF.
    let mut cmd = Command::new(natmux_bin());
    cmd.arg("--config-dir")
        .arg(client.path())
        .args([
            "--json",
            "exec",
            "open-stdin-box",
            "--shell",
            "none",
            "--",
            if cfg!(windows) { "cmd" } else { "sh" },
            if cfg!(windows) { "/C" } else { "-c" },
            "echo OPEN_STDIN_OK",
        ])
        .env("NATMUX_LOOPBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn natmux exec");
    let _open_stdin = child.stdin.take().expect("keep stdin open");

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll natmux exec child") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "natmux exec hung waiting on open stdin after remote command finished"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(status.success(), "natmux exec exited with {status}");
    drop(_open_stdin);
    let out = child.wait_with_output().expect("collect exec output");
    let json = parse_stdout_json(&out);
    assert_eq!(json["exit_code"], 0);
    assert!(
        json["stdout"]
            .as_str()
            .unwrap_or_default()
            .contains("OPEN_STDIN_OK")
    );
}
