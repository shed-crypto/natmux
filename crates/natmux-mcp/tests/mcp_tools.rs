use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use natmux_client::{
    ClientDaemon, CopyOptions, DaemonClient, DaemonOptions, cp_download, cp_upload,
};
use natmux_host::HostRuntime;
use natmux_net::{
    AclEntry, AuthSource, ConfigPaths, EndpointConfig, SavedPeer, init_client_state,
    init_host_state, set_host_password,
};
use natmux_proto::Role;
use natmux_proto::constants::{MCP_MAX_LIST_ENTRIES, MCP_MAX_READ_BYTES, MCP_MAX_WRITE_BYTES};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

static MCP_TEST_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct TempNode {
    path: PathBuf,
}

impl TempNode {
    fn new(label: &str) -> Self {
        let seq = MCP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "natmux-mcp-it-{label}-{}-{seq}",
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

async fn send_rpc<W, R>(writer: &mut W, reader: &mut R, msg: &Value) -> Value
where
    W: AsyncWriteExt + Unpin,
    R: AsyncBufReadExt + Unpin,
{
    let mut line = serde_json::to_string(msg).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();

    let mut resp_line = String::new();
    let n = tokio::time::timeout(TEST_TIMEOUT, reader.read_line(&mut resp_line))
        .await
        .expect("MCP JSON-RPC response timeout")
        .unwrap();
    assert!(n > 0, "MCP server closed stream unexpectedly");
    serde_json::from_str(&resp_line).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_stdio_tools_limits_and_permissions_work_end_to_end() {
    let host_dir = TempNode::new("host");
    let client_dir = TempNode::new("client");
    let viewer_dir = TempNode::new("viewer");

    let sandbox = host_dir.path.join("sandbox");
    let outside = host_dir.path.join("outside");
    std::fs::create_dir_all(&sandbox).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"top-secret").unwrap();

    let mut host_state = init_host_state(&host_dir.paths()).unwrap();
    let client_state = init_client_state(&client_dir.paths()).unwrap();
    let viewer_state = init_client_state(&viewer_dir.paths()).unwrap();

    host_state
        .config
        .fs
        .roots
        .insert("box".to_owned(), sandbox.clone());
    host_state
        .config
        .save(&host_dir.paths().host_config())
        .unwrap();

    let mut roots = BTreeMap::new();
    roots.insert("box".to_owned(), sandbox.clone());
    host_state.acl.upsert(AclEntry {
        name: "agent-client".to_owned(),
        endpoint_id: client_state.secret_key.public(),
        role: Role::Agent,
        auth_source: AuthSource::Ticket,
        fs_roots: Some(roots),
        exec_policy: None,
    });
    host_state.acl.upsert(AclEntry {
        name: "viewer-client".to_owned(),
        endpoint_id: viewer_state.secret_key.public(),
        role: Role::Viewer,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.acl.save(&host_dir.paths().acl()).unwrap();

    let host_runtime = HostRuntime::bind(
        host_state,
        EndpointConfig::loopback(init_host_state(&host_dir.paths()).unwrap().secret_key),
    )
    .await
    .unwrap();
    let host_addr = host_runtime.endpoint().addr();
    let host_shutdown = host_runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { host_runtime.run().await });

    // Seed peers.toml on both agent client and viewer client.
    for dir_paths in [client_dir.paths(), viewer_dir.paths()] {
        let mut st = init_client_state(&dir_paths).unwrap();
        st.peers.upsert(
            "target".to_owned(),
            SavedPeer {
                endpoint_id: host_addr.id,
                relay_url: None,
                direct_addrs: host_addr.ip_addrs().copied().collect(),
                updated_at_unix_secs: None,
                account_synced: false,
            },
        );
        st.peers.save(&dir_paths.peers()).unwrap();
    }

    let daemon_agent = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let agent_client = DaemonClient::new(client_dir.paths());

    let (client_to_srv_tx, client_to_srv_rx) = tokio::io::duplex(64 * 1024);
    let (srv_to_client_tx, srv_to_client_rx) = tokio::io::duplex(64 * 1024);

    let mcp_client = agent_client.clone();
    let server_task = tokio::spawn(async move {
        natmux_mcp::serve_reader_writer(
            BufReader::new(client_to_srv_rx),
            srv_to_client_tx,
            mcp_client,
            "target".to_owned(),
        )
        .await
    });

    let mut writer = client_to_srv_tx;
    let mut reader = BufReader::new(srv_to_client_rx);

    // 1. Initialize & notifications/initialized & tools/list.
    let init_resp = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
    )
    .await;
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "natmux-mcp");

    let notif = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n";
    writer.write_all(notif.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();

    let list_resp = send_rpc(
        &mut writer,
        &mut reader,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);

    // 2. write_file UTF-8 and base64.
    let wr_text = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": "box/hello.txt",
                    "content": "hello-mcp"
                }
            }
        }),
    )
    .await;
    assert_eq!(wr_text["result"]["isError"], false);

    let bin_bytes = [0xFFu8, 0x00, 0xFE, 0x42];
    let wr_bin = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": {
                    "path": "box/bin.dat",
                    "content": STANDARD.encode(bin_bytes),
                    "encoding": "base64"
                }
            }
        }),
    )
    .await;
    assert_eq!(wr_bin["result"]["isError"], false);

    // 3. read_file UTF-8 and base64.
    let rd_text = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "box/hello.txt" }
            }
        }),
    )
    .await;
    assert_eq!(
        rd_text["result"]["structuredContent"]["content"],
        "hello-mcp"
    );

    let rd_bin_utf8 = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "box/bin.dat" }
            }
        }),
    )
    .await;
    assert_eq!(rd_bin_utf8["result"]["isError"], true);

    let rd_bin_b64 = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "box/bin.dat", "encoding": "base64" }
            }
        }),
    )
    .await;
    assert_eq!(
        rd_bin_b64["result"]["structuredContent"]["content"],
        STANDARD.encode(bin_bytes)
    );

    // 4. list_dir pagination.
    let ls_page1 = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "list_dir",
                "arguments": { "path": "box", "limit": 1 }
            }
        }),
    )
    .await;
    assert_eq!(
        ls_page1["result"]["structuredContent"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let cursor = ls_page1["result"]["structuredContent"]["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let ls_page2 = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "list_dir",
                "arguments": { "path": "box", "cursor": cursor, "limit": 10 }
            }
        }),
    )
    .await;
    assert_eq!(
        ls_page2["result"]["structuredContent"]["entries"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 5. exec tool.
    let exec_resp = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": { "command": "echo MCP_EXEC_OK" }
            }
        }),
    )
    .await;
    assert_eq!(exec_resp["result"]["isError"], false);
    assert_eq!(exec_resp["result"]["structuredContent"]["exit_code"], 0);
    assert!(
        exec_resp["result"]["structuredContent"]["stdout"]
            .as_str()
            .unwrap()
            .contains("MCP_EXEC_OK")
    );

    // 6. Enforce exact MCP read_file (256 KiB), write_file (1 MiB), list_dir (1000) caps and traversal block.
    let over_read = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "box/hello.txt", "length": MCP_MAX_READ_BYTES + 1 }
            }
        }),
    )
    .await;
    assert_eq!(over_read["result"]["isError"], true);

    let oversized_payload = "a".repeat(MCP_MAX_WRITE_BYTES + 1);
    let over_write = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "write_file",
                "arguments": { "path": "box/too-big.txt", "content": oversized_payload }
            }
        }),
    )
    .await;
    assert_eq!(over_write["result"]["isError"], true);

    let over_list = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "list_dir",
                "arguments": { "path": "box", "limit": MCP_MAX_LIST_ENTRIES + 1 }
            }
        }),
    )
    .await;
    assert_eq!(over_list["result"]["isError"], true);

    let traversal = send_rpc(
        &mut writer,
        &mut reader,
        &json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "box/../outside/secret.txt" }
            }
        }),
    )
    .await;
    assert_eq!(traversal["result"]["isError"], true);

    drop(writer);
    server_task.await.unwrap().unwrap();

    // 7. Viewer peer cannot invoke exec or fs tools.
    let daemon_viewer = ClientDaemon::start_with_options(
        viewer_dir.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let viewer_client = DaemonClient::new(viewer_dir.paths());
    let err_out = natmux_mcp::call_tool(
        &viewer_client,
        "target",
        "read_file",
        json!({ "path": "box/hello.txt" }),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err_out.protocol_code(),
        Some(natmux_proto::ErrorCode::Forbidden)
    );

    daemon_viewer.stop().await.unwrap();
    daemon_agent.stop().await.unwrap();
    host_shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_daemon_password_pair_account_rpcs_and_cp_resume_work() {
    let host_dir = TempNode::new("cp-host");
    let client_dir = TempNode::new("cp-client");
    let upload_src_dir = host_dir.path.join("local-upload");
    let remote_root = host_dir.path.join("remote-root");
    let download_dst_dir = client_dir.path.join("local-download");
    std::fs::create_dir_all(&upload_src_dir).unwrap();
    std::fs::create_dir_all(&remote_root).unwrap();
    std::fs::create_dir_all(&download_dst_dir).unwrap();

    let mut host_state = init_host_state(&host_dir.paths()).unwrap();
    host_state
        .config
        .fs
        .roots
        .insert("data".to_owned(), remote_root.clone());
    set_host_password(
        &mut host_state.config,
        &mut host_state.acl,
        "cp-pass-77",
        Role::Admin,
    )
    .unwrap();
    host_state
        .config
        .save(&host_dir.paths().host_config())
        .unwrap();
    host_state.acl.save(&host_dir.paths().acl()).unwrap();

    let host_key = host_state.secret_key.clone();
    let host_runtime = HostRuntime::bind(host_state, EndpointConfig::loopback(host_key))
        .await
        .unwrap();
    let host_addr = host_runtime.endpoint().addr();
    let host_shutdown = host_runtime.shutdown_handle();
    let host_task = tokio::spawn(async move { host_runtime.run().await });

    let daemon = ClientDaemon::start_with_options(
        client_dir.paths(),
        DaemonOptions {
            loopback: true,
            ..DaemonOptions::default()
        },
    )
    .await
    .unwrap();
    let client = DaemonClient::new(client_dir.paths());

    // Account init / status / logout / login.
    let acc_status = client.account_init().await.unwrap();
    assert!(acc_status.initialized);
    let token = acc_status.key_token.unwrap();
    client.account_logout().await.unwrap();
    assert!(!client.account_status().await.unwrap().initialized);
    assert!(client.account_login(&token).await.unwrap().initialized);

    // Pair by endpoint ID + password.
    let addrs: Vec<String> = host_addr.ip_addrs().map(ToString::to_string).collect();
    let paired = client
        .pair_by_password(
            &host_addr.id.to_string(),
            "cp-pass-77",
            Some("storage"),
            None,
            addrs,
        )
        .await
        .unwrap();
    assert_eq!(paired.name, "storage");

    // Pre-seed a .natmux-part prefix on host to verify resume skips already-hashed bytes!
    let big_data: Vec<u8> = (0..180_000usize).map(|i| ((i * 17) % 253) as u8).collect();
    let src_file = upload_src_dir.join("bundle.bin");
    std::fs::write(&src_file, &big_data).unwrap();
    std::fs::write(
        remote_root.join("bundle.bin.natmux-part"),
        &big_data[..65_536],
    )
    .unwrap();

    let up_report = cp_upload(
        &client,
        Path::new(&src_file),
        "storage",
        "data/bundle.bin",
        CopyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(up_report.files_transferred, 1);
    assert_eq!(
        up_report.bytes_transferred,
        (big_data.len() - 65_536) as u64
    );
    assert_eq!(
        std::fs::read(remote_root.join("bundle.bin")).unwrap(),
        big_data
    );

    // -n no_clobber skips existing destination.
    let skip_report = cp_upload(
        &client,
        Path::new(&src_file),
        "storage",
        "data/bundle.bin",
        CopyOptions {
            no_clobber: true,
            ..CopyOptions::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(skip_report.files_skipped, 1);
    assert_eq!(skip_report.files_transferred, 0);

    // Recursive download with local .natmux-part resume.
    let dst_file = download_dst_dir.join("bundle.bin");
    std::fs::write(
        download_dst_dir.join("bundle.bin.natmux-part"),
        &big_data[..32_768],
    )
    .unwrap();
    let dl_report = cp_download(
        &client,
        "storage",
        "data/bundle.bin",
        &dst_file,
        CopyOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(dl_report.files_transferred, 1);
    assert_eq!(
        dl_report.bytes_transferred,
        (big_data.len() - 32_768) as u64
    );
    assert_eq!(std::fs::read(&dst_file).unwrap(), big_data);

    // Remote sessions list RPC returns cleanly.
    let sessions = client.remote_sessions_list("storage").await.unwrap();
    assert!(sessions.sessions.is_empty());

    daemon.stop().await.unwrap();
    host_shutdown.shutdown();
    host_task.await.unwrap().unwrap();
}
