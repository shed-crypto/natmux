use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use natmux_net::{
    AclEntry, AclStore, AuthSource, ClientHandshakeOptions, ConfigPaths, EndpointConfig,
    HostHandshakeGate, NatmuxEndpoint, PairingManager, PairingTicket, PasswordAuthManager,
    PeersStore, PersonalAccount, SavedPeer, client_handshake, client_handshake_with_options,
    host_handshake, init_client_state, init_host_state, merge_account_peers, set_host_password,
};
use natmux_proto::wire::control::{ControlFrame, Hello, OpenAccepted};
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_auth_lockout_and_rotation_revokes_only_password_peers() {
    let host_dir = NodeDir::new("pw-host");
    let pw_client_dir = NodeDir::new("pw-client");
    let ticket_client_dir = NodeDir::new("pw-ticket-client");
    let account_client_dir = NodeDir::new("pw-account-client");
    let attacker_dir = NodeDir::new("pw-attacker");

    let mut host_state = init_host_state(&ConfigPaths::from_dir(host_dir.path())).unwrap();
    let pw_client_state = init_client_state(&ConfigPaths::from_dir(pw_client_dir.path())).unwrap();
    let ticket_client_state =
        init_client_state(&ConfigPaths::from_dir(ticket_client_dir.path())).unwrap();
    let account_client_state =
        init_client_state(&ConfigPaths::from_dir(account_client_dir.path())).unwrap();
    let attacker_state = init_client_state(&ConfigPaths::from_dir(attacker_dir.path())).unwrap();

    let (gen1, _) = set_host_password(
        &mut host_state.config,
        &mut host_state.acl,
        "initial-pass-123",
        Role::Terminal,
    )
    .unwrap();
    assert_eq!(gen1, 1);

    host_state.acl.upsert(AclEntry {
        name: "ticket-box".to_owned(),
        endpoint_id: ticket_client_state.secret_key.public(),
        role: Role::Terminal,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.acl.upsert(AclEntry {
        name: "account-box".to_owned(),
        endpoint_id: account_client_state.secret_key.public(),
        role: Role::Admin,
        auth_source: AuthSource::Account,
        fs_roots: None,
        exec_policy: None,
    });
    host_state.config.account_id = Some(natmux_net::generate_secret_key().public().to_string());
    host_state
        .config
        .save(&host_state.paths.host_config())
        .unwrap();
    host_state.acl.save(&host_state.paths.acl()).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let pw_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(pw_client_state.secret_key))
        .await
        .unwrap();
    let ticket_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(ticket_client_state.secret_key))
        .await
        .unwrap();
    let account_ep =
        NatmuxEndpoint::bind(EndpointConfig::loopback(account_client_state.secret_key))
            .await
            .unwrap();
    let attacker_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(attacker_state.secret_key))
        .await
        .unwrap();

    let shared_cfg = Arc::new(RwLock::new(host_state.config));
    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pw_mgr = Arc::new(PasswordAuthManager::new());

    let gate = HostHandshakeGate::from_host_config(
        &*shared_cfg.read().await,
        Arc::clone(&shared_acl),
        Some(host_state.paths.acl()),
        Arc::new(PairingManager::new()),
    )
    .with_shared_host_config(Arc::clone(&shared_cfg))
    .with_password_auth(Arc::clone(&pw_mgr));

    // 1. Pair pw-client via initial password.
    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task1 = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g1).await
    });
    let pw_conn1 = pw_ep.connect(host_ep.addr(), TEST_TIMEOUT).await.unwrap();
    let pw_out1 = client_handshake_with_options(
        &pw_conn1,
        "pw-laptop",
        vec![],
        ClientHandshakeOptions {
            password: Some("initial-pass-123".to_owned()),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .expect("password pair succeeds");
    assert!(pw_out1.welcome.caps.contains(&"pty".to_owned()));
    let host_peer1 = host_task1.await.unwrap().unwrap();
    assert_eq!(
        host_peer1.auth_source,
        AuthSource::Password { generation: 1 }
    );
    pw_conn1.close(b"done");
    drop(host_peer1);

    // 2. Attacker tries wrong password 5 times -> 5th locks out with ErrorCode::Busy.
    for attempt in 1..=5u32 {
        let g = gate.clone();
        let h = host_ep.clone();
        let t = tokio::spawn(async move {
            let conn = h.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g).await
        });
        let conn = attacker_ep
            .connect(host_ep.addr(), TEST_TIMEOUT)
            .await
            .unwrap();
        let candidate = if attempt < 5 {
            "wrong-pass"
        } else {
            "wrong-fifth"
        };
        let err = client_handshake_with_options(
            &conn,
            "attacker",
            vec![],
            ClientHandshakeOptions {
                password: Some(candidate.to_owned()),
                ..Default::default()
            },
            TEST_TIMEOUT,
        )
        .await
        .unwrap_err();
        let _ = t.await;
        match attempt {
            1..=4 => assert!(matches!(
                err,
                natmux_net::NetError::RemoteRejected {
                    code: ErrorCode::Unauthorized,
                    ..
                }
            )),
            5 => assert!(matches!(
                err,
                natmux_net::NetError::RemoteRejected {
                    code: ErrorCode::Busy,
                    ..
                }
            )),
            _ => unreachable!(),
        }
    }

    // Even sending the correct password while locked out must fail with Busy.
    {
        let g = gate.clone();
        let h = host_ep.clone();
        let t = tokio::spawn(async move {
            let conn = h.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g).await
        });
        let conn = attacker_ep
            .connect(host_ep.addr(), TEST_TIMEOUT)
            .await
            .unwrap();
        let err = client_handshake_with_options(
            &conn,
            "attacker",
            vec![],
            ClientHandshakeOptions {
                password: Some("initial-pass-123".to_owned()),
                ..Default::default()
            },
            TEST_TIMEOUT,
        )
        .await
        .unwrap_err();
        let _ = t.await;
        assert!(matches!(
            err,
            natmux_net::NetError::RemoteRejected {
                code: ErrorCode::Busy,
                ..
            }
        ));
    }

    // 3. Rotate host password -> revokes pw-client, leaves ticket-box & account-box valid.
    {
        let mut cfg_guard = shared_cfg.write().await;
        let mut acl_guard = shared_acl.write().await;
        let (gen2, revoked) = set_host_password(
            &mut cfg_guard,
            &mut acl_guard,
            "rotated-pass-456",
            Role::Terminal,
        )
        .unwrap();
        assert_eq!(gen2, 2);
        assert_eq!(revoked, vec![pw_ep.id()]);
        acl_guard.save(&host_state.paths.acl()).unwrap();
    }

    // pw-client secretless reconnect must now be rejected.
    {
        let g = gate.clone();
        let h = host_ep.clone();
        let t = tokio::spawn(async move {
            let conn = h.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g).await
        });
        let conn = pw_ep.connect(host_ep.addr(), TEST_TIMEOUT).await.unwrap();
        let err = client_handshake(&conn, "pw-laptop", vec![], None, TEST_TIMEOUT)
            .await
            .unwrap_err();
        let _ = t.await;
        assert!(matches!(
            err,
            natmux_net::NetError::RemoteRejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ));
    }

    // ticket-box and account-box reconnect cleanly without needing passwords.
    for (ep, label) in [(&ticket_ep, "ticket-box"), (&account_ep, "account-box")] {
        let g = gate.clone();
        let h = host_ep.clone();
        let t = tokio::spawn(async move {
            let conn = h.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g).await
        });
        let conn = ep.connect(host_ep.addr(), TEST_TIMEOUT).await.unwrap();
        let out = client_handshake(&conn, label, vec![], None, TEST_TIMEOUT)
            .await
            .expect("non-password peers stay authorized");
        assert!(!out.welcome.host_name.is_empty());
        let peer = t.await.unwrap().unwrap();
        conn.close(b"ok");
        drop(peer);
    }

    attacker_ep.close().await;
    account_ep.close().await;
    ticket_ep.close().await;
    pw_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn account_proof_auto_auth_bidirectional_peer_sync_and_v01_compat() {
    let host_dir = NodeDir::new("acc-sync-host");
    let client_dir = NodeDir::new("acc-sync-client");
    let legacy_dir = NodeDir::new("acc-legacy-client");

    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let client_paths = ConfigPaths::from_dir(client_dir.path());
    let legacy_paths = ConfigPaths::from_dir(legacy_dir.path());

    let host_state = init_host_state(&host_paths).unwrap();
    let mut client_state = init_client_state(&client_paths).unwrap();
    let legacy_state = init_client_state(&legacy_paths).unwrap();

    let (host_account, token) = PersonalAccount::init(&host_paths).unwrap();
    let client_account = PersonalAccount::login(&client_paths, &token).unwrap();

    // Seed host's PeersStore with "lab-box" and client's PeersStore with "build-server".
    let lab_id = natmux_net::generate_secret_key().public();
    let build_id = natmux_net::generate_secret_key().public();

    let mut host_peers_store = PeersStore::load_or_init(&host_paths.peers()).unwrap();
    host_peers_store.upsert(
        "lab-box".to_owned(),
        SavedPeer {
            endpoint_id: lab_id,
            relay_url: Some("https://relay.example.com".to_owned()),
            direct_addrs: vec!["10.0.0.10:47800".parse().unwrap()],
            updated_at_unix_secs: Some(100),
            account_synced: true,
        },
    );

    client_state.peers.upsert(
        "build-server".to_owned(),
        SavedPeer {
            endpoint_id: build_id,
            relay_url: None,
            direct_addrs: vec!["10.0.0.20:47800".parse().unwrap()],
            updated_at_unix_secs: Some(200),
            account_synced: true,
        },
    );

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();
    let legacy_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(legacy_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let shared_host_peers = Arc::new(RwLock::new(host_peers_store));
    let pairing = Arc::new(PairingManager::new());

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    )
    .with_account(
        Some(host_account.clone()),
        Some(host_ep.id()),
        Some(Arc::clone(&shared_host_peers)),
        Some(host_paths.peers()),
    );

    // 1. Account auto-auth + bidirectional peer sync.
    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g1).await
    });

    let exported_from_client = client_account.export_synced_peers(&client_state.peers);
    let client_conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let outcome = client_handshake_with_options(
        &client_conn,
        "my-tablet",
        vec![],
        ClientHandshakeOptions {
            account: Some(&client_account),
            account_peers: exported_from_client,
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .expect("account proof auto-auth succeeds");

    let host_peer = host_task.await.unwrap().unwrap();
    assert_eq!(host_peer.role, Role::Admin);
    assert_eq!(host_peer.auth_source, AuthSource::Account);

    // Client merges host's signed records into client's PeersStore.
    let client_merged = merge_account_peers(
        &client_account.account_id(),
        &mut client_state.peers,
        &outcome.welcome.account_peers,
    )
    .unwrap();
    assert!(client_merged >= 1);
    assert!(client_state.peers.get("lab-box").is_some());

    // Host must now contain "build-server" in its shared PeersStore.
    assert!(shared_host_peers.read().await.get("build-server").is_some());

    client_conn.close(b"synced");
    drop(host_peer);

    // 2. Denylist blocks even a device holding the shared PersonalAccount key.
    {
        let mut acl = shared_acl.write().await;
        acl.deny(client_ep.id());
    }
    {
        let g2 = gate.clone();
        let h2 = host_ep.clone();
        let host_task2 = tokio::spawn(async move {
            let conn = h2.accept_connection(TEST_TIMEOUT).await?.unwrap();
            host_handshake(conn, &g2).await
        });
        let conn2 = client_ep
            .connect(host_ep.addr(), TEST_TIMEOUT)
            .await
            .unwrap();
        let err = client_handshake_with_options(
            &conn2,
            "my-tablet",
            vec![],
            ClientHandshakeOptions {
                account: Some(&client_account),
                ..Default::default()
            },
            TEST_TIMEOUT,
        )
        .await
        .unwrap_err();
        let _ = host_task2.await;
        assert!(matches!(
            err,
            natmux_net::NetError::RemoteRejected {
                code: ErrorCode::Unauthorized,
                ..
            }
        ));
    }

    // 3. v0.1 client (proto_minor: 1, ticket-only Hello) receives proto_minor: 1 Welcome.
    let ticket = pairing.create_ticket(Role::Terminal, None);
    let g3 = gate.clone();
    let h3 = host_ep.clone();
    let host_task3 = tokio::spawn(async move {
        let conn = h3.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g3).await
    });
    let legacy_conn = legacy_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let mut ctrl = legacy_conn
        .open_bi_stream(StreamType::Control)
        .await
        .unwrap();
    ctrl.send_control(&ControlFrame::Hello(Hello {
        proto_minor: 1,
        client_name: "v01-device".to_owned(),
        features: vec![],
        pair_secret: Some(ticket.secret.to_vec()),
        ..Default::default()
    }))
    .await
    .unwrap();
    let frame = ctrl.recv_control().await.unwrap().unwrap();
    match frame {
        ControlFrame::Welcome(w) => {
            assert_eq!(w.proto_minor, 1);
            assert!(w.account_peers.is_empty());
        }
        other => panic!("expected Welcome, got {other:?}"),
    }
    let _legacy_peer = host_task3.await.unwrap().unwrap();

    legacy_conn.close(b"done");
    legacy_ep.close().await;
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ticket_and_password_pair_with_matching_account_syncs_peers_immediately() {
    let host_dir = NodeDir::new("first-pair-sync-host");
    let client_dir = NodeDir::new("first-pair-sync-client");
    let client2_dir = NodeDir::new("first-pair-sync-client2");

    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let client_paths = ConfigPaths::from_dir(client_dir.path());
    let client2_paths = ConfigPaths::from_dir(client2_dir.path());

    let mut host_state = init_host_state(&host_paths).unwrap();
    let mut client_state = init_client_state(&client_paths).unwrap();
    let client2_state = init_client_state(&client2_paths).unwrap();

    set_host_password(
        &mut host_state.config,
        &mut host_state.acl,
        "first-pair-pass",
        Role::Terminal,
    )
    .unwrap();

    let (host_account, token) = PersonalAccount::init(&host_paths).unwrap();
    let client_account = PersonalAccount::login(&client_paths, &token).unwrap();

    let lab_id = natmux_net::generate_secret_key().public();
    let build_id = natmux_net::generate_secret_key().public();

    let mut host_peers_store = PeersStore::load_or_init(&host_paths.peers()).unwrap();
    host_peers_store.upsert(
        "lab-box".to_owned(),
        SavedPeer {
            endpoint_id: lab_id,
            relay_url: Some("https://relay.example.com".to_owned()),
            direct_addrs: vec!["10.0.0.10:47800".parse().unwrap()],
            updated_at_unix_secs: Some(100),
            account_synced: true,
        },
    );

    client_state.peers.upsert(
        "build-server".to_owned(),
        SavedPeer {
            endpoint_id: build_id,
            relay_url: None,
            direct_addrs: vec!["10.0.0.20:47800".parse().unwrap()],
            updated_at_unix_secs: Some(200),
            account_synced: true,
        },
    );

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();
    let client2_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client2_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let shared_host_peers = Arc::new(RwLock::new(host_peers_store));
    let pairing = Arc::new(PairingManager::new());

    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    )
    .with_account(
        Some(host_account.clone()),
        Some(host_ep.id()),
        Some(Arc::clone(&shared_host_peers)),
        Some(host_paths.peers()),
    );

    // 1. First pair via ticket + matching PersonalAccount proof/peers syncs immediately.
    let ticket = pairing.create_ticket(Role::Terminal, None);
    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task1 = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g1).await
    });

    let exported = client_account.export_synced_peers(&client_state.peers);
    let conn1 = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let outcome1 = client_handshake_with_options(
        &conn1,
        "client-ticket",
        vec![],
        ClientHandshakeOptions {
            pair_secret: Some(ticket.secret),
            account: Some(&client_account),
            account_peers: exported.clone(),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();
    let host_peer1 = host_task1.await.unwrap().unwrap();
    assert_eq!(host_peer1.auth_source, AuthSource::Ticket);
    assert!(shared_host_peers.read().await.get("build-server").is_some());
    assert!(
        outcome1
            .welcome
            .account_peers
            .iter()
            .any(|p| p.name == "lab-box")
    );
    conn1.close(b"done1");
    drop(host_peer1);

    // 2. First pair via password + matching PersonalAccount proof/peers also syncs immediately.
    let g2 = gate.clone();
    let h2 = host_ep.clone();
    let host_task2 = tokio::spawn(async move {
        let conn = h2.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g2).await
    });

    let conn2 = client2_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let outcome2 = client_handshake_with_options(
        &conn2,
        "client-password",
        vec![],
        ClientHandshakeOptions {
            password: Some("first-pair-pass".to_owned()),
            account: Some(&client_account),
            account_peers: exported,
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();
    let host_peer2 = host_task2.await.unwrap().unwrap();
    assert!(matches!(
        host_peer2.auth_source,
        AuthSource::Password { .. }
    ));
    assert!(
        outcome2
            .welcome
            .account_peers
            .iter()
            .any(|p| p.name == "lab-box")
    );

    conn2.close(b"done2");
    drop(host_peer2);
    client2_ep.close().await;
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uni_directional_video_and_input_streams_roundtrip_on_loopback() {
    use natmux_proto::wire::input::{InputFrame, InputStreamHeader, KeyEvent};
    use natmux_proto::wire::video::{VideoFrame, VideoFrameChunk, VideoStreamHeader};

    let host_dir = NodeDir::new("uni-host");
    let client_dir = NodeDir::new("uni-client");

    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let client_paths = ConfigPaths::from_dir(client_dir.path());

    let host_state = init_host_state(&host_paths).unwrap();
    let client_state = init_client_state(&client_paths).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pairing = Arc::new(PairingManager::new());
    let ticket = pairing.create_ticket(Role::Admin, None);
    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    );

    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        let peer = host_handshake(conn.clone(), &g1).await?;

        // Host opens unidirectional Video stream to client.
        let mut video_send = conn.open_uni_stream(StreamType::Video).await?;
        video_send
            .send_encoded(
                &VideoFrame::Header(VideoStreamHeader {
                    session_id: "scr-1".to_owned(),
                })
                .encode_to_bytes()?,
            )
            .await?;
        video_send
            .send_encoded(
                &VideoFrame::Frame(VideoFrameChunk {
                    pts_us: 1000,
                    width: 1280,
                    height: 720,
                    is_keyframe: true,
                    annex_b: vec![0, 0, 0, 1, 0x67],
                })
                .encode_to_bytes()?,
            )
            .await?;
        video_send.finish()?;

        // Host accepts unidirectional Input stream from client.
        let mut input_recv = conn.accept_uni_stream().await?;
        assert_eq!(input_recv.stream_type(), StreamType::Input);
        let f1 = InputFrame::from_raw(input_recv.recv_raw().await?.unwrap())?;
        let f2 = InputFrame::from_raw(input_recv.recv_raw().await?.unwrap())?;
        assert_eq!(
            f1,
            InputFrame::Header(InputStreamHeader {
                session_id: "scr-1".to_owned(),
            })
        );
        assert_eq!(
            f2,
            InputFrame::Key(KeyEvent {
                hid_usage: 0x04,
                pressed: true,
            })
        );
        drop(peer);
        Ok::<(), natmux_net::NetError>(())
    });

    let conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let _outcome = client_handshake_with_options(
        &conn,
        "uni-client",
        vec![],
        ClientHandshakeOptions {
            pair_secret: Some(ticket.secret),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();

    let mut video_recv = conn.accept_uni_stream().await.unwrap();
    assert_eq!(video_recv.stream_type(), StreamType::Video);
    let vf1 = VideoFrame::from_raw(video_recv.recv_raw().await.unwrap().unwrap()).unwrap();
    let vf2 = VideoFrame::from_raw(video_recv.recv_raw().await.unwrap().unwrap()).unwrap();
    assert!(matches!(vf1, VideoFrame::Header(_)));
    assert!(matches!(vf2, VideoFrame::Frame(_)));
    assert!(video_recv.recv_raw().await.unwrap().is_none());

    let mut input_send = conn.open_uni_stream(StreamType::Input).await.unwrap();
    input_send
        .send_encoded(
            &InputFrame::Header(InputStreamHeader {
                session_id: "scr-1".to_owned(),
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    input_send
        .send_encoded(
            &InputFrame::Key(KeyEvent {
                hid_usage: 0x04,
                pressed: true,
            })
            .encode_to_bytes()
            .unwrap(),
        )
        .await
        .unwrap();
    input_send.finish().unwrap();

    host_task.await.unwrap().unwrap();
    conn.close(b"done");
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_datagram_roundtrip_on_loopback() {
    let host_dir = NodeDir::new("dgram-host");
    let client_dir = NodeDir::new("dgram-client");
    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let client_paths = ConfigPaths::from_dir(client_dir.path());

    let host_state = init_host_state(&host_paths).unwrap();
    let client_state = init_client_state(&client_paths).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pairing = Arc::new(PairingManager::new());
    let ticket = pairing.create_ticket(Role::Admin, None);
    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    );

    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        let peer = host_handshake(conn.clone(), &g1).await?;
        assert!(conn.max_datagram_size().unwrap_or(0) >= 512);
        conn.send_datagram(bytes::Bytes::from_static(b"audio-dgram-ok"))?;
        let echo = tokio::time::timeout(TEST_TIMEOUT, conn.read_datagram())
            .await
            .expect("datagram echo timeout")?;
        assert_eq!(echo.as_ref(), b"mouse-dgram-ok");
        drop(peer);
        Ok::<(), natmux_net::NetError>(())
    });

    let conn = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let _outcome = client_handshake_with_options(
        &conn,
        "dgram-client",
        vec![],
        ClientHandshakeOptions {
            pair_secret: Some(ticket.secret),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();

    assert!(conn.max_datagram_size().unwrap_or(0) >= 512);
    let msg = tokio::time::timeout(TEST_TIMEOUT, conn.read_datagram())
        .await
        .expect("read_datagram timeout")
        .unwrap();
    assert_eq!(msg.as_ref(), b"audio-dgram-ok");
    conn.send_datagram(bytes::Bytes::from_static(b"mouse-dgram-ok"))
        .unwrap();

    host_task.await.unwrap().unwrap();
    conn.close(b"done");
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ephemeral_ticket_peer_cannot_open_second_secretless_connection() {
    let host_dir = NodeDir::new("eph-host");
    let client_dir = NodeDir::new("eph-client");
    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let client_paths = ConfigPaths::from_dir(client_dir.path());

    let host_state = init_host_state(&host_paths).unwrap();
    let client_state = init_client_state(&client_paths).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let client_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(client_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pairing = Arc::new(PairingManager::new());
    let ticket = pairing.create_ticket_with_options(
        Role::Diagnostic,
        None,
        true,
        Some(Duration::from_secs(60)),
    );
    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    );

    // First connection using ephemeral ticket succeeds.
    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task1 = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g1).await
    });
    let conn1 = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    client_handshake_with_options(
        &conn1,
        "eph-client",
        vec![],
        ClientHandshakeOptions {
            pair_secret: Some(ticket.secret),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();
    let peer1 = host_task1.await.unwrap().unwrap();
    assert!(peer1.ephemeral);
    assert_eq!(peer1.session_ttl, Some(Duration::from_secs(60)));

    // Second secretless connection while first is active MUST be rejected.
    let g2 = gate.clone();
    let h2 = host_ep.clone();
    let host_task2 = tokio::spawn(async move {
        let conn = h2.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g2).await
    });
    let conn2 = client_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let err = client_handshake_with_options(
        &conn2,
        "eph-client",
        vec![],
        ClientHandshakeOptions::default(),
        TEST_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        natmux_net::NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    let _ = host_task2.await;

    conn1.close(b"done");
    client_ep.close().await;
    host_ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_ticket_acl_peer_survives_client_account_creation_on_unlinked_host() {
    let host_dir = NodeDir::new("acc-fallback-host");
    let paired_dir = NodeDir::new("acc-fallback-paired");
    let stranger_dir = NodeDir::new("acc-fallback-stranger");
    let host_paths = ConfigPaths::from_dir(host_dir.path());
    let paired_paths = ConfigPaths::from_dir(paired_dir.path());
    let stranger_paths = ConfigPaths::from_dir(stranger_dir.path());

    let host_state = init_host_state(&host_paths).unwrap();
    let paired_state = init_client_state(&paired_paths).unwrap();
    let stranger_state = init_client_state(&stranger_paths).unwrap();

    let host_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(host_state.secret_key))
        .await
        .unwrap();
    let paired_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(paired_state.secret_key))
        .await
        .unwrap();
    let stranger_ep = NatmuxEndpoint::bind(EndpointConfig::loopback(stranger_state.secret_key))
        .await
        .unwrap();

    let shared_acl = Arc::new(RwLock::new(host_state.acl));
    let pairing = Arc::new(PairingManager::new());
    let ticket =
        pairing.create_ticket_with_options(Role::Admin, None, false, Some(Duration::from_secs(60)));
    let gate = HostHandshakeGate::from_host_config(
        &host_state.config,
        Arc::clone(&shared_acl),
        Some(host_paths.acl()),
        Arc::clone(&pairing),
    );

    // 1. Pair client via ticket while neither side has a personal account.
    let g1 = gate.clone();
    let h1 = host_ep.clone();
    let host_task1 = tokio::spawn(async move {
        let conn = h1.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g1).await
    });
    let conn1 = paired_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    client_handshake_with_options(
        &conn1,
        "paired-client",
        vec![],
        ClientHandshakeOptions {
            pair_secret: Some(ticket.secret),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap();
    let _ = host_task1.await.unwrap().unwrap();
    conn1.close(b"done");

    // 2. Client creates a personal account and reconnects with account_proof to the unlinked host.
    let account = PersonalAccount::from_secret_key(iroh::SecretKey::from_bytes(&[42u8; 32]));
    let g2 = gate.clone();
    let h2 = host_ep.clone();
    let host_task2 = tokio::spawn(async move {
        let conn = h2.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g2).await
    });
    let conn2 = paired_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let outcome = client_handshake_with_options(
        &conn2,
        "paired-client",
        vec![],
        ClientHandshakeOptions {
            account: Some(&account),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .expect("existing ticket ACL peer must still connect after creating a personal account");
    assert!(outcome.welcome.account_peers.is_empty());
    let peer2 = host_task2.await.unwrap().unwrap();
    assert_eq!(peer2.role, Role::Admin);
    assert_eq!(peer2.auth_source, AuthSource::Ticket);
    conn2.close(b"done");

    // 3. An unpaired stranger presenting the same account proof must still be rejected.
    let g3 = gate.clone();
    let h3 = host_ep.clone();
    let host_task3 = tokio::spawn(async move {
        let conn = h3.accept_connection(TEST_TIMEOUT).await?.unwrap();
        host_handshake(conn, &g3).await
    });
    let conn3 = stranger_ep
        .connect(host_ep.addr(), TEST_TIMEOUT)
        .await
        .unwrap();
    let err = client_handshake_with_options(
        &conn3,
        "stranger",
        vec![],
        ClientHandshakeOptions {
            account: Some(&account),
            ..Default::default()
        },
        TEST_TIMEOUT,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        natmux_net::NetError::RemoteRejected {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
    let _ = host_task3.await;

    stranger_ep.close().await;
    paired_ep.close().await;
    host_ep.close().await;
}
