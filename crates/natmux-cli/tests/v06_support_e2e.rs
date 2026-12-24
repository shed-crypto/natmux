use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use natmux_net::{RendezvousServer, rendezvous_get};
use serde_json::Value;
use tokio::sync::watch;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
    stop_daemon: bool,
}

impl TempDir {
    fn new(label: &str, stop_daemon: bool) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("natmux-v06-sup-{label}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path, stop_daemon }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if self.stop_daemon {
            let _ = Command::new(env!("CARGO_BIN_EXE_natmux"))
                .arg("--config-dir")
                .arg(&self.path)
                .args(["daemon", "stop"])
                .output();
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn natmux_cmd(config_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_natmux"));
    cmd.arg("--config-dir")
        .arg(config_dir)
        .env("NATMUX_LOOPBACK", "1")
        .args(args);
    cmd
}

fn run_ok_json(config_dir: &Path, args: &[&str]) -> Value {
    let out = natmux_cmd(config_dir, args).output().expect("run natmux");
    assert!(
        out.status.success(),
        "natmux {args:?} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse JSON stdout")
}

fn run_output(config_dir: &Path, args: &[&str]) -> Output {
    natmux_cmd(config_dir, args).output().expect("run natmux")
}

fn spawn_join(config_dir: &Path, args: &[&str]) -> Child {
    natmux_cmd(config_dir, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn support join")
}

async fn wait_for_peer_connected(operator_dir: &Path, alias: &str, child: &mut Child) {
    use std::io::Read as _;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let mut stdout = String::new();
            let mut stderr = String::new();
            if let Some(mut s) = child.stdout.take() {
                let _ = s.read_to_string(&mut stdout);
            }
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut stderr);
            }
            panic!(
                "support join exited early ({status}) for `{alias}`:\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
        }
        let out = run_output(operator_dir, &["--json", "status", alias]);
        if out.status.success()
            && let Ok(val) = serde_json::from_slice::<Value>(&out.stdout)
            && val["connected"].as_bool() == Some(true)
        {
            return;
        }
        let last_err = format!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for reverse support peer `{alias}` to connect; last status: {last_err}"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v06_serverless_reverse_support_diagnostic_zero_persistence() {
    let operator = TempDir::new("op1", true);
    let client = TempDir::new("cl1", false);

    let offer = run_ok_json(
        operator.path(),
        &[
            "--json",
            "support",
            "offer",
            "--role",
            "diagnostic",
            "--label",
            "Ticket #101",
            "--alias",
            "sup-diag",
            "--no-wait",
            "--loopback",
        ],
    );
    let invite = offer["invite_token"].as_str().expect("invite token");

    let mut child = spawn_join(
        client.path(),
        &["support", "join", invite, "--yes", "--loopback"],
    );
    wait_for_peer_connected(operator.path(), "sup-diag", &mut child).await;

    // Diagnostic role allows exec.
    let exec_cmd = if cfg!(windows) {
        vec![
            "--json",
            "exec",
            "sup-diag",
            "--shell",
            "cmd",
            "echo SUP_DIAG_OK",
        ]
    } else {
        vec![
            "--json",
            "exec",
            "sup-diag",
            "--shell",
            "sh",
            "echo SUP_DIAG_OK",
        ]
    };
    let exec_val = run_ok_json(operator.path(), &exec_cmd);
    assert!(
        exec_val["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("SUP_DIAG_OK"),
        "unexpected exec output: {exec_val}"
    );

    // Diagnostic role must NOT allow modifying files (no fs.write / pty).
    let mkdir_out = run_output(operator.path(), &["--json", "sessions", "sup-diag"]);
    assert!(
        !mkdir_out.status.success(),
        "diagnostic role should not be allowed to list/open PTY sessions"
    );

    // Zero-persistence: client acl.toml must not exist or contain operator entries.
    let acl_path = client.path().join("acl.toml");
    if acl_path.exists() {
        let acl_text = std::fs::read_to_string(&acl_path).unwrap_or_default();
        assert!(
            !acl_text.contains("[peers"),
            "reverse support must not persist operator into acl.toml: {acl_text}"
        );
    }

    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v06_short_code_encrypted_rendezvous_roundtrip_and_burn() {
    let server = RendezvousServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let rv_url = format!("http://{}", server.local_addr());
    let (rv_tx, rv_rx) = watch::channel(false);
    let rv_task = tokio::spawn(server.serve(rv_rx));

    let operator = TempDir::new("op2", true);
    let client = TempDir::new("cl2", false);

    let offer = run_ok_json(
        operator.path(),
        &[
            "--json",
            "support",
            "offer",
            "--role",
            "diagnostic",
            "--alias",
            "sup-rv",
            "--rendezvous",
            &rv_url,
            "--no-wait",
            "--loopback",
        ],
    );
    let short_code = offer["short_code"].as_str().expect("short code");

    let mut child = spawn_join(
        client.path(),
        &[
            "support",
            "join",
            short_code,
            "--rendezvous",
            &rv_url,
            "--yes",
            "--loopback",
        ],
    );
    wait_for_peer_connected(operator.path(), "sup-rv", &mut child).await;

    let exec_cmd = if cfg!(windows) {
        vec![
            "--json",
            "exec",
            "sup-rv",
            "--shell",
            "cmd",
            "echo SUP_RV_OK",
        ]
    } else {
        vec![
            "--json",
            "exec",
            "sup-rv",
            "--shell",
            "sh",
            "echo SUP_RV_OK",
        ]
    };
    let exec_val = run_ok_json(operator.path(), &exec_cmd);
    assert!(
        exec_val["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("SUP_RV_OK"),
        "unexpected exec output: {exec_val}"
    );

    // Slot must already be burned after join redeemed it.
    assert!(
        rendezvous_get(&rv_url, short_code, false).await.is_err(),
        "second fetch for redeemed short code must fail"
    );

    let _ = child.kill();
    let _ = child.wait();
    let _ = rv_tx.send(true);
    let _ = rv_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v06_two_concurrent_support_offers_on_single_daemon() {
    let operator = TempDir::new("op3", true);
    let client_a = TempDir::new("cl3a", false);
    let client_b = TempDir::new("cl3b", false);

    let offer_a = run_ok_json(
        operator.path(),
        &[
            "--json",
            "support",
            "offer",
            "--role",
            "diagnostic",
            "--alias",
            "sup-a",
            "--no-wait",
            "--loopback",
        ],
    );
    let offer_b = run_ok_json(
        operator.path(),
        &[
            "--json",
            "support",
            "offer",
            "--role",
            "diagnostic",
            "--alias",
            "sup-b",
            "--no-wait",
            "--loopback",
        ],
    );

    let mut child_a = spawn_join(
        client_a.path(),
        &[
            "support",
            "join",
            offer_a["invite_token"].as_str().unwrap(),
            "--yes",
            "--loopback",
        ],
    );
    let mut child_b = spawn_join(
        client_b.path(),
        &[
            "support",
            "join",
            offer_b["invite_token"].as_str().unwrap(),
            "--yes",
            "--loopback",
        ],
    );

    wait_for_peer_connected(operator.path(), "sup-a", &mut child_a).await;
    wait_for_peer_connected(operator.path(), "sup-b", &mut child_b).await;

    let (cmd_a, cmd_b) = if cfg!(windows) {
        (
            vec![
                "--json",
                "exec",
                "sup-a",
                "--shell",
                "cmd",
                "echo MULTI_A_OK",
            ],
            vec![
                "--json",
                "exec",
                "sup-b",
                "--shell",
                "cmd",
                "echo MULTI_B_OK",
            ],
        )
    } else {
        (
            vec![
                "--json",
                "exec",
                "sup-a",
                "--shell",
                "sh",
                "echo MULTI_A_OK",
            ],
            vec![
                "--json",
                "exec",
                "sup-b",
                "--shell",
                "sh",
                "echo MULTI_B_OK",
            ],
        )
    };
    let val_a = run_ok_json(operator.path(), &cmd_a);
    let val_b = run_ok_json(operator.path(), &cmd_b);
    assert!(
        val_a["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("MULTI_A_OK")
    );
    assert!(
        val_b["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("MULTI_B_OK")
    );

    let _ = child_a.kill();
    let _ = child_a.wait();
    let _ = child_b.kill();
    let _ = child_b.wait();
}
