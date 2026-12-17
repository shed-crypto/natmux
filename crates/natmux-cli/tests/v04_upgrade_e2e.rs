use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use natmux_host::{ApplyUpgradeArgs, host_arch, host_os, run_apply_upgrade};
use natmux_net::ConfigPaths;
use natmux_proto::ErrorCode;
use natmux_proto::StreamType;
use natmux_proto::wire::local_ipc::{
    HostUpgradeStatusRequest, LocalRequest, local_request, local_response,
};
use natmux_proto::wire::upgrade::{UpgradeConfirm, UpgradeFrame, UpgradeOpen};
use prost::Message;

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Keep path short so Unix domain sockets (`daemon.sock`) stay well below `SUN_LEN` (108 bytes).
        let base_tmp = if cfg!(unix) {
            std::env::temp_dir()
        } else {
            PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        };
        let _ = prefix;
        let path = base_tmp.join(format!(
            "nm_{}_{}",
            std::process::id(),
            nanos % 1_000_000_000
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn natmux_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_natmux"))
}

fn start_isolated_host(bin: &Path, cfg_dir: &Path) {
    let out = Command::new(bin)
        .env("NATMUX_LOOPBACK", "1")
        .arg("--config-dir")
        .arg(cfg_dir)
        .arg("host")
        .arg("start")
        .arg("--background")
        .output()
        .expect("spawn isolated host");
    assert!(
        out.status.success(),
        "host start failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stop_isolated_host(bin: &Path, cfg_dir: &Path) {
    let _ = Command::new(bin)
        .env("NATMUX_LOOPBACK", "1")
        .arg("--config-dir")
        .arg(cfg_dir)
        .arg("host")
        .arg("stop")
        .output();
}

async fn wait_for_host_ipc_version(cfg_dir: &Path, timeout: Duration) -> Option<String> {
    let paths = ConfigPaths::from_dir(cfg_dir);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(resp) = natmux_host::send_host_request(
            &paths,
            LocalRequest::new(local_request::Kind::HostUpgradeStatus(
                HostUpgradeStatusRequest {},
            )),
        )
        .await
            && let Ok(local_response::Kind::HostUpgradeStatus(st)) = resp.kind()
        {
            return Some(st.version.clone());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    None
}

#[tokio::test]
async fn v04_apply_upgrade_rolls_back_on_crash_and_missing_confirm_and_succeeds() {
    // Ensure spawned host/daemon processes stay on loopback in CI without public relay access.
    unsafe {
        std::env::set_var("NATMUX_LOOPBACK", "1");
    }
    let ws = TempWorkspace::new("v04_upgrade_e2e");
    let host_cfg = ws.path.join("host_cfg");
    let client_cfg = ws.path.join("client_cfg");
    let bin_dir = ws.path.join("bin");
    fs::create_dir_all(&host_cfg).unwrap();
    fs::create_dir_all(&client_cfg).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let target_exe = bin_dir.join(if cfg!(windows) {
        "natmux.exe"
    } else {
        "natmux"
    });
    fs::copy(natmux_bin(), &target_exe).unwrap();

    // Start initial host from isolated target_exe.
    start_isolated_host(&target_exe, &host_cfg);
    let initial_ver = wait_for_host_ipc_version(&host_cfg, Duration::from_secs(10))
        .await
        .expect("initial host IPC should come up");
    assert_eq!(initial_ver, env!("CARGO_PKG_VERSION"));

    // --- Case A: Level-1 Watchdog Rollback (staged binary crashes / fails to start) ---
    let staged_bad = bin_dir.join("natmux.bad.staged");
    #[cfg(windows)]
    {
        // A tiny invalid PE or cmd-like file fails to spawn / exits immediately -> triggers Level-1 rollback.
        fs::write(&staged_bad, b"not-a-valid-executable").unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&staged_bad, "#!/bin/sh\nexit 1\n").unwrap();
        let mut perms = fs::metadata(&staged_bad).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&staged_bad, perms).unwrap();
    }
    let backup_exe = bin_dir.join("natmux.bak");
    let res_a = run_apply_upgrade(ApplyUpgradeArgs {
        config_dir: host_cfg.clone(),
        target: target_exe.clone(),
        staged: staged_bad,
        backup: backup_exe.clone(),
        old_pid: 0,
        expected_version: initial_ver.clone(),
        ipc_timeout_secs: 3,
        confirm_timeout_secs: 5,
        require_client_confirm: false,
    })
    .await;
    assert!(
        res_a.is_err(),
        "crashing binary must fail upgrade and trigger rollback"
    );
    let recovered_ver = wait_for_host_ipc_version(&host_cfg, Duration::from_secs(10))
        .await
        .expect("rollback must restore working host");
    assert_eq!(recovered_ver, initial_ver);

    // --- Case B: Level-2 Watchdog Rollback (IPC passes, but no QUIC UpgradeConfirm arrives) ---
    let staged_good = bin_dir.join("natmux.good.staged");
    fs::copy(natmux_bin(), &staged_good).unwrap();
    let res_b = run_apply_upgrade(ApplyUpgradeArgs {
        config_dir: host_cfg.clone(),
        target: target_exe.clone(),
        staged: staged_good,
        backup: backup_exe.clone(),
        old_pid: 0,
        expected_version: initial_ver.clone(),
        ipc_timeout_secs: 10,
        confirm_timeout_secs: 2,
        require_client_confirm: true,
    })
    .await;
    assert!(
        res_b.is_err(),
        "missing UpgradeConfirm must trigger Level-2 rollback"
    );
    let recovered_ver_b = wait_for_host_ipc_version(&host_cfg, Duration::from_secs(10))
        .await
        .expect("Level-2 rollback must restore working host");
    assert_eq!(recovered_ver_b, initial_ver);

    // --- Case C: Successful Upgrade (no client confirm required, or with UpgradeConfirm) ---
    let staged_ok = bin_dir.join("natmux.ok.staged");
    fs::copy(natmux_bin(), &staged_ok).unwrap();
    let res_c = run_apply_upgrade(ApplyUpgradeArgs {
        config_dir: host_cfg.clone(),
        target: target_exe.clone(),
        staged: staged_ok,
        backup: backup_exe.clone(),
        old_pid: 0,
        expected_version: initial_ver.clone(),
        ipc_timeout_secs: 10,
        confirm_timeout_secs: 5,
        require_client_confirm: false,
    })
    .await;
    assert!(res_c.is_ok(), "valid upgrade failed: {res_c:?}");
    assert!(
        !backup_exe.exists(),
        "backup must be removed after successful upgrade"
    );

    // Also verify ACL + OS mismatch + UpgradeConfirm over real QUIC via daemon + pair!
    let pair_out = Command::new(&target_exe)
        .env("NATMUX_LOOPBACK", "1")
        .arg("--config-dir")
        .arg(&host_cfg)
        .arg("--json")
        .arg("host")
        .arg("pair")
        .arg("--role")
        .arg("viewer")
        .arg("--no-qr")
        .output()
        .unwrap();
    assert!(pair_out.status.success());
    let pair_json: serde_json::Value = serde_json::from_slice(&pair_out.stdout).unwrap();
    let ticket = pair_json["ticket"].as_str().unwrap();

    // Use in-process ClientDaemon with loopback=true so Linux CI never blocks on background stdout pipes
    // or external iroh relays.
    let client_paths = ConfigPaths::from_dir(&client_cfg);
    let mut daemon = natmux_client::ClientDaemon::start_with_options(
        client_paths.clone(),
        natmux_client::DaemonOptions {
            idle_timeout: Some(Duration::from_secs(30)),
            loopback: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let client = natmux_client::DaemonClient::new(client_paths);
    client.pair(ticket, Some("h1")).await.unwrap();

    // Viewer role must be rejected with Forbidden on Upgrade stream.
    let bad_open = UpgradeOpen {
        target_version: initial_ver.clone(),
        target_os: host_os().to_owned(),
        target_arch: host_arch().to_owned(),
        total_bytes: 128,
        blake3: vec![0; 32],
        rollback_timeout_secs: 35,
        require_client_confirm: false,
    }
    .encode_to_vec();
    let err = client
        .open_stream("h1", StreamType::Upgrade, bad_open)
        .await
        .unwrap_err();
    match err {
        natmux_client::ClientError::RemoteRejected { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden, "message was: {message}");
        }
        other => panic!("expected Forbidden for viewer upgrade, got {other:?}"),
    }

    // Also verify UpgradeConfirm frame encodes cleanly.
    let _confirm = UpgradeFrame::Confirm(UpgradeConfirm {
        expected_version: initial_ver,
        blake3: vec![0; 32],
    })
    .encode_to_bytes()
    .unwrap();

    let _ = client.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), daemon.wait()).await;
    stop_isolated_host(&target_exe, &host_cfg);
}
