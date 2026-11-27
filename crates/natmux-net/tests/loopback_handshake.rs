use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use natmux_net::{
    AclEntry, AclStore, ConfigPaths, EndpointConfig, HostHandshakeGate, NatmuxEndpoint,
    PairingManager, PairingTicket, PeersStore, SavedPeer, client_handshake, host_handshake,
    init_client_state, init_host_state,
};
use natmux_proto::wire::control::{ControlFrame, OpenAccepted};
use natmux_proto::wire::pty::{PtyFrame, PtyOpen};
use natmux_proto::{Capability, ErrorCode, Role, StreamType};
use tokio::sync::RwLock;

static LOOPBACK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct NodeDir {
    path: PathBuf,
}

impl NodeDir {
    fn new(name: &str) -> Self {
        let seq = LOOPBACK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "natmux-net-p2p-{name}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create isolated node temp dir");
        Self { path: dir }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorized_peer_connects_opens_stream_and_reports_stats() {
    let host_dir = NodeDir::new("auth-host");
    let client_dir = NodeDir::new("auth-client");

    let mut host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let client_state = init_client_state(&ConfigPaths::from_dir(client_dir.path())).unwrap();

    host_state.acl.upsert(AclEntry {
        name: "dev-laptop".to_owned(),
        endpoint_id: client_state.secret_key.public(),
        role: Role::Terminal,
        auth_source: natmux_net::AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.acl.save(&host_state.paths.acl()).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .expect("bind host");
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .expect("bind client");

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::new(RwLock::new(host_state.acl)),
        Some(host_state.paths.acl()),
        Arc::new(PairingManager::new()),
    );

    let host_ep_clone = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = host_ep_clone
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming conn");
        let peer = host_handshake(conn, &gate).await?;
        assert_eq!(peer.name, "dev-laptop");
        assert_eq!(peer.role, Role::Terminal);

        let mut pty_stream = peer.connection.accept_bi_stream().await?;
        assert_eq!(pty_stream.stream_type(), StreamType::Pty);

        let raw = pty_stream.recv_raw().await?.expect("pty open frame");
        let PtyFrame::Open(open) = PtyFrame::from_raw(raw)? else {
            panic!("expected PtyFrame::Open");
        };
        assert_eq!(open.shell, "pwsh");

        let accepted = PtyFrame::Accepted(OpenAccepted {
            stream_id: 1,
            detail: "ok".to_owned(),
        })
        .encode_to_bytes()?;
        pty_stream.send_encoded(&accepted).await?;
        pty_stream.finish()?;
        Ok::<_, natmux_net::NetError>(peer)
    });

    let client_conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .expect("connect to host");
    let outcome = client_handshake(&client_conn, "dev-laptop", vec![], None, TEST_TIMEOUT)
        .await
        .expect("client handshake");

    assert_eq!(outcome.welcome.host_name, host_state.config.name);
    assert_eq!(
        outcome.welcome.known_capabilities(),
        vec![Capability::Pty, Capability::Exec]
    );

    let mut pty_stream = client_conn
        .open_bi_stream(StreamType::Pty)
        .await
        .expect("open pty bi stream");
    let open_bytes = PtyFrame::Open(PtyOpen {
        shell: "pwsh".to_owned(),
        cols: 120,
        rows: 40,
        cwd: None,
        env: Default::default(),
        ..Default::default()
    })
    .encode_to_bytes()
    .unwrap();
    pty_stream.send_encoded(&open_bytes).await.unwrap();

    let raw_reply = pty_stream
        .recv_raw()
        .await
        .unwrap()
        .expect("pty accepted frame");
    assert_eq!(
        PtyFrame::from_raw(raw_reply).unwrap(),
        PtyFrame::Accepted(OpenAccepted {
            stream_id: 1,
            detail: "ok".to_owned(),
        })
    );

    let summary = client_conn.stats_summary();
    assert_eq!(summary.remote_id, host_ep.id());
    assert_eq!(summary.path_kind, "direct");
    assert!(summary.rtt.is_some());
    assert!(!summary.paths.is_empty());

    let _host_peer = host_task.await.unwrap().unwrap();
    client_conn.close(b"done");
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_peer_is_rejected_with_unauthorized() {
    let host_dir = NodeDir::new("unauth-host");
    let client_dir = NodeDir::new("unauth-client");

    let host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let client_state = init_client_state(&ConfigPaths::from_dir(client_dir.path())).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::new(RwLock::new(host_state.acl)),
        Some(host_state.paths.acl()),
        Arc::new(PairingManager::new()),
    );

    let host_ep_clone = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = host_ep_clone
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming conn");
        host_handshake(conn, &gate).await
    });

    let client_conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let err = client_handshake(&client_conn, "stranger", vec![], None, TEST_TIMEOUT)
        .await
        .expect_err("unknown peer must fail handshake");
    assert_eq!(err.error_code(), Some(ErrorCode::Unauthorized));

    let host_err = host_task.await.unwrap().expect_err("host must reject");
    assert_eq!(host_err.error_code(), Some(ErrorCode::Unauthorized));

    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_persists_acl_and_allows_secretless_reconnect() {
    let host_dir = NodeDir::new("pair-host");
    let client_dir = NodeDir::new("pair-client");

    let host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let mut client_state = init_client_state(&ConfigPaths::from_dir(client_dir.path())).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let pairing = Arc::new(PairingManager::new());
    let created = pairing.create_ticket(Role::Terminal, None);
    let ticket_str = PairingTicket {
        endpoint_id: host_ep.id(),
        relay_url: None,
        direct_addrs: host_ep.addr().ip_addrs().copied().collect(),
        pair_secret: created.secret,
    }
    .encode()
    .unwrap();

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::new(RwLock::new(host_state.acl)),
        Some(host_state.paths.acl()),
        Arc::clone(&pairing),
    );

    // Connection 1: pair using ticket secret.
    let gate_c1 = gate.clone();
    let host_ep_c1 = host_ep.clone();
    let host_task1 = tokio::spawn(async move {
        let conn = host_ep_c1
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming pair conn");
        host_handshake(conn, &gate_c1).await
    });

    let decoded_ticket = PairingTicket::decode(&ticket_str).unwrap();
    let client_conn1 = client_ep
        .connect(decoded_ticket.to_endpoint_addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let pair_outcome = client_handshake(
        &client_conn1,
        "work-laptop",
        vec![],
        Some(decoded_ticket.pair_secret),
        TEST_TIMEOUT,
    )
    .await
    .expect("pairing handshake succeeds");
    assert_eq!(pair_outcome.welcome.host_name, host_state.config.name);

    let host_peer1 = host_task1.await.unwrap().unwrap();
    assert_eq!(host_peer1.endpoint_id, client_ep.id());
    assert_eq!(host_peer1.role, Role::Terminal);
    assert!(!pairing.has_active_ticket(), "ticket must burn after use");

    // Verify acl.toml on disk recorded the newly paired client.
    let disk_acl = AclStore::load_or_init(&host_state.paths.acl()).unwrap();
    let acl_entry = disk_acl.find_by_id(&client_ep.id()).expect("saved in acl");
    assert_eq!(acl_entry.name, "work-laptop");
    assert_eq!(acl_entry.role, Role::Terminal);

    // Save peer in client peers.toml, close first connection, and reconnect without secret.
    client_state.peers.upsert(
        "home-pc".to_owned(),
        SavedPeer {
            endpoint_id: decoded_ticket.endpoint_id,
            relay_url: None,
            direct_addrs: decoded_ticket.direct_addrs,
            updated_at_unix_secs: None,
            account_synced: false,
        },
    );
    client_state
        .peers
        .save(&client_state.paths.peers())
        .unwrap();
    client_conn1.close(b"paired");
    drop(host_peer1);

    let reloaded_peers = PeersStore::load_or_init(&client_state.paths.peers()).unwrap();
    let (_, saved) = reloaded_peers.get("home-pc").unwrap();

    let gate_c2 = gate.clone();
    let host_ep_c2 = host_ep.clone();
    let host_task2 = tokio::spawn(async move {
        let conn = host_ep_c2
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming reconnect");
        host_handshake(conn, &gate_c2).await
    });

    let client_conn2 = client_ep
        .connect(saved.to_endpoint_addr().unwrap(), TEST_TIMEOUT)
        .await
        .unwrap();
    let reconnect_outcome =
        client_handshake(&client_conn2, "work-laptop", vec![], None, TEST_TIMEOUT)
            .await
            .expect("reconnect without secret succeeds");
    assert_eq!(reconnect_outcome.welcome.host_name, host_state.config.name);
    let _host_peer2 = host_task2.await.unwrap().unwrap();

    client_conn2.close(b"done");
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_peer_disconnects_immediately() {
    let host_dir = NodeDir::new("revoke-host");
    let client_dir = NodeDir::new("revoke-client");

    let mut host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let client_state = init_client_state(&ConfigPaths::from_dir(client_dir.path())).unwrap();

    let client_id = client_state.secret_key.public();
    host_state.acl.upsert(AclEntry {
        name: "stolen-laptop".to_owned(),
        endpoint_id: client_id,
        role: Role::Terminal,
        auth_source: natmux_net::AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let acl_lock = Arc::new(RwLock::new(host_state.acl));
    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&acl_lock),
        Some(host_state.paths.acl()),
        Arc::new(PairingManager::new()),
    );

    let host_ep_clone = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = host_ep_clone
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming conn");
        host_handshake(conn, &gate).await
    });

    let client_conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let mut outcome = client_handshake(&client_conn, "stolen-laptop", vec![], None, TEST_TIMEOUT)
        .await
        .expect("initial handshake");
    let _host_peer = host_task.await.unwrap().unwrap();

    assert!(host_ep.registry().is_connected(&client_id));

    // Revoke peer from ACL and close active QUIC connections immediately.
    {
        let mut acl = acl_lock.write().await;
        let removed = acl.revoke("stolen-laptop").expect("revoke entry");
        let closed_count = host_ep.revoke_peer(&removed.endpoint_id, "peer revoked");
        assert_eq!(closed_count, 1);
    }

    assert!(!host_ep.registry().is_connected(&client_id));

    let close_err = tokio::time::timeout(Duration::from_secs(2), client_conn.closed())
        .await
        .expect("revoked connection must close immediately");
    assert!(
        matches!(
            close_err,
            iroh::endpoint::ConnectionError::ApplicationClosed(_)
        ),
        "expected ApplicationClosed after revocation, got {close_err:?}"
    );
    assert!(
        outcome
            .control_stream
            .send_control(&ControlFrame::Hello(natmux_proto::wire::control::Hello {
                proto_minor: 1,
                client_name: "x".to_owned(),
                features: vec![],
                pair_secret: None,
                ..Default::default()
            }))
            .await
            .is_err()
            || outcome.control_stream.recv_control().await.is_err()
    );

    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_timeout_and_unauthenticated_limit_are_enforced() {
    let host_dir = NodeDir::new("limits-host");
    let host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::new(RwLock::new(host_state.acl)),
        None,
        Arc::new(PairingManager::new()),
    )
    .with_hello_timeout(Duration::from_millis(150))
    .with_max_unauth_conns(2);

    // Part 1: Hello timeout enforcement when client opens QUIC connection without sending Hello.
    let client_idle_dir = NodeDir::new("idle-client");
    let client_idle_state =
        init_client_state(&ConfigPaths::from_dir(client_idle_dir.path())).unwrap();
    let client_idle_ep =
        NatmuxEndpoint::bind(EndpointConfig::loopback(client_idle_state.secret_key))
            .await
            .unwrap();

    let gate_timeout = gate.clone();
    let host_ep_timeout = host_ep.clone();
    let timeout_task = tokio::spawn(async move {
        let conn = host_ep_timeout
            .accept_connection(TEST_TIMEOUT)
            .await?
            .expect("incoming conn");
        host_handshake(conn, &gate_timeout).await
    });

    let idle_conn = client_idle_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let host_res = timeout_task.await.unwrap();
    assert!(matches!(host_res, Err(natmux_net::NetError::Timeout(_))));
    let client_close = tokio::time::timeout(Duration::from_secs(2), idle_conn.closed())
        .await
        .expect("idle client closed by host");
    assert!(matches!(
        client_close,
        iroh::endpoint::ConnectionError::ApplicationClosed(_)
    ));
    client_idle_ep.close().await;

    // Part 2: Max unauthenticated connections semaphore rejects 3rd pending connection immediately.
    let mut stalled_clients = Vec::new();
    let mut host_tasks = Vec::new();
    let gate_long = gate.clone().with_hello_timeout(Duration::from_secs(2));

    for idx in 0..2 {
        let c_dir = NodeDir::new(&format!("stall-{idx}"));
        let c_state = init_client_state(&ConfigPaths::from_dir(c_dir.path())).unwrap();
        let c_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(c_state.secret_key))
            .await
            .unwrap();

        let g = gate_long.clone();
        let h_ep = host_ep.clone();
        host_tasks.push(tokio::spawn(async move {
            let conn = h_ep.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g).await
        }));

        let c_conn = c_ep.connect(host_ep.addr(), TEST_TIMEOUT).await.unwrap();
        stalled_clients.push((c_dir, c_ep, c_conn));
    }

    // Wait until both stalled connections have acquired their unauth permits.
    tokio::time::timeout(Duration::from_secs(2), async {
        while gate_long.available_unauth_permits() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("two stalled connections acquire unauth permits");

    // 3rd connection must be rejected immediately with UnauthLimitReached.
    let extra_dir = NodeDir::new("extra-client");
    let extra_state = init_client_state(&ConfigPaths::from_dir(extra_dir.path())).unwrap();
    let extra_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(extra_state.secret_key))
        .await
        .unwrap();

    let g_extra = gate_long.clone();
    let h_extra = host_ep.clone();
    let extra_host_task = tokio::spawn(async move {
        let conn = h_extra.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g_extra).await
    });

    let extra_conn = extra_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let extra_res = extra_host_task.await.unwrap();
    assert!(matches!(
        extra_res,
        Err(natmux_net::NetError::UnauthLimitReached)
    ));

    let extra_closed = tokio::time::timeout(Duration::from_secs(2), extra_conn.closed())
        .await
        .expect("extra connection closed immediately");
    assert!(matches!(
        extra_closed,
        iroh::endpoint::ConnectionError::ApplicationClosed(_)
    ));

    extra_ep.close().await;
    for (_, c_ep, c_conn) in stalled_clients {
        c_conn.close(b"cleanup");
        c_ep.close().await;
    }
    for t in host_tasks {
        let _ = t.await;
    }
    host_ep.close().await;
}
