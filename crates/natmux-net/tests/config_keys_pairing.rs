use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use natmux_net::{
    AclEntry, AclStore, AddressLookupMode, AuthSource, ConfigPaths, HostConfig, PairingError,
    PairingManager, PairingTicket, PeersStore, PersonalAccount, RelayConfig, RelayModePreset,
    SavedPeer, generate_secret_key, init_client_state, init_host_state, load_key,
    load_or_generate_key, parse_duration, render_qr_ascii,
};
use natmux_proto::Role;
use natmux_proto::constants::PAIR_SECRET_LEN;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempConfigDir {
    path: PathBuf,
}

impl TempConfigDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "natmux-net-test-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn zero_config_init_and_key_persistence_roundtrip() {
    let dir = TempConfigDir::new("zero-cfg");
    let paths = ConfigPaths::from_dir(dir.path());

    let host1 = init_host_state(&paths).expect("first host init");
    assert!(paths.host_key().is_file());
    assert!(paths.host_config().is_file());
    assert!(paths.acl().is_file());

    let host2 = init_host_state(&paths).expect("second host init");
    assert_eq!(host1.secret_key.to_bytes(), host2.secret_key.to_bytes());
    assert_eq!(host1.secret_key.public(), host2.secret_key.public());
    assert_eq!(host1.config, host2.config);
    assert_eq!(host1.acl, host2.acl);

    let client1 = init_client_state(&paths).expect("first client init");
    assert!(paths.client_key().is_file());
    assert!(paths.client_config().is_file());
    assert!(paths.peers().is_file());
    assert_ne!(
        host1.secret_key.public(),
        client1.secret_key.public(),
        "host and client keys must remain distinct"
    );

    let client2 = init_client_state(&paths).expect("second client init");
    assert_eq!(client1.secret_key.to_bytes(), client2.secret_key.to_bytes());
    assert_eq!(client1.config, client2.config);
    assert_eq!(client1.peers, client2.peers);

    // Reload standalone key via load_or_generate_key and load_key.
    let extra_key_path = dir.path().join("extra.key");
    let generated = load_or_generate_key(&extra_key_path).expect("generate extra key");
    let reloaded = load_key(&extra_key_path).expect("reload extra key");
    assert_eq!(generated.to_bytes(), reloaded.to_bytes());

    #[cfg(windows)]
    {
        let raw_bytes = std::fs::read(paths.host_key()).expect("read raw host.key");
        assert!(raw_bytes.starts_with(b"NMXK1"));
        assert!(
            !raw_bytes
                .windows(32)
                .any(|w| w == host1.secret_key.to_bytes().as_slice()),
            "DPAPI key file must not contain plaintext seed"
        );
        let protected =
            natmux_net::keys::dpapi_protect(b"natmux-dpapi-test").expect("dpapi protect");
        assert_ne!(protected.as_slice(), b"natmux-dpapi-test");
        let unprotected = natmux_net::keys::dpapi_unprotect(&protected).expect("dpapi unprotect");
        assert_eq!(unprotected.as_slice(), b"natmux-dpapi-test");
        let mut tampered = protected;
        tampered[0] ^= 0xFF;
        assert!(natmux_net::keys::dpapi_unprotect(&tampered).is_err());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(paths.host_key())
            .expect("host.key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        std::fs::set_permissions(&extra_key_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen permissions");
        assert!(
            load_key(&extra_key_path).is_err(),
            "key with 0644 permissions must be rejected"
        );
    }
}

#[test]
fn host_and_peers_toml_schemas_match_plan_sections_4_5_and_4_6() {
    let host_toml = r#"
name = "home-pc"
listen_port = 47800
lan_discovery = true
relay = "default"
address_lookup = "dns"

[shells]
cmd = { program = "cmd.exe" }
powershell = { program = "powershell.exe", args = ["-NoLogo"] }
pwsh = { program = "pwsh.exe", args = ["-NoLogo"] }
default_shell = "pwsh"
default_exec_shell = "powershell"

[fs.roots]
projects = "D:\\Projects"

[limits]
max_pty_per_peer = 16
max_exec_per_peer = 16
detach_grace = "10m"
"#;

    let parsed: HostConfig = toml::from_str(host_toml).expect("parse section 4.5 host.toml");
    assert_eq!(parsed.name, "home-pc");
    assert_eq!(parsed.listen_port, 47800);
    assert!(parsed.lan_discovery);
    assert_eq!(parsed.relay, RelayConfig::Mode(RelayModePreset::Default));
    assert_eq!(parsed.address_lookup, AddressLookupMode::Dns);
    assert_eq!(parsed.shells.default_shell.as_deref(), Some("pwsh"));
    assert_eq!(
        parsed.shells.default_exec_shell.as_deref(),
        Some("powershell")
    );
    assert_eq!(parsed.shells.profiles["powershell"].args, vec!["-NoLogo"]);
    assert_eq!(
        parsed.fs.roots.get("projects"),
        Some(&PathBuf::from("D:\\Projects"))
    );
    assert_eq!(
        parsed.limits.detach_grace_duration().unwrap(),
        Duration::from_secs(600)
    );

    let custom_relay_toml = r#"
name = "relay-host"
relay = ["https://relay.example.com"]
address_lookup = "none"
"#;
    let custom_cfg: HostConfig =
        toml::from_str(custom_relay_toml).expect("parse custom relay host.toml");
    assert_eq!(
        custom_cfg.relay,
        RelayConfig::Custom(vec!["https://relay.example.com".to_owned()])
    );
    assert!(custom_cfg.relay.to_iroh_relay_mode().is_ok());
    assert_eq!(custom_cfg.address_lookup, AddressLookupMode::None);

    // Verify peers.toml store operations and ACL store operations.
    let key = generate_secret_key();
    let dir = TempConfigDir::new("stores");
    let peers_path = dir.path().join("peers.toml");
    let mut peers = PeersStore::load_or_init(&peers_path).expect("init peers");
    peers.upsert(
        "home-pc".to_owned(),
        SavedPeer {
            endpoint_id: key.public(),
            relay_url: Some("https://relay.example.com".to_owned()),
            direct_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                47800,
            )],
            updated_at_unix_secs: None,
            account_synced: false,
        },
    );
    peers.save(&peers_path).expect("save peers");
    let reloaded = PeersStore::load_or_init(&peers_path).expect("reload peers");
    let (name, entry) = reloaded.get("home-pc").expect("lookup by alias");
    assert_eq!(name, "home-pc");
    assert_eq!(entry.endpoint_id, key.public());
    assert!(entry.to_endpoint_addr().is_ok());

    let mut acl = AclStore::default();
    acl.upsert(AclEntry {
        name: "laptop".to_owned(),
        endpoint_id: key.public(),
        role: Role::Terminal,
        auth_source: AuthSource::Ticket,
        fs_roots: Some(BTreeMap::new()),
        exec_policy: None,
    });
    let key2 = generate_secret_key();
    acl.upsert(AclEntry {
        name: "laptop".to_owned(),
        endpoint_id: key2.public(),
        role: Role::Viewer,
        auth_source: AuthSource::Ticket,
        fs_roots: None,
        exec_policy: None,
    });
    assert_eq!(acl.find_by_id(&key2.public()).unwrap().name, "laptop-2");
    acl.set_role("laptop-2", Role::Agent).unwrap();
    assert_eq!(acl.find_by_id(&key2.public()).unwrap().role, Role::Agent);
    assert!(acl.revoke("laptop-2").is_some());
    assert!(acl.find_by_id(&key2.public()).is_none());

    assert_eq!(parse_duration("10m").unwrap(), Duration::from_secs(600));
    assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
}

#[test]
fn ticket_roundtrip_corruption_rejection_and_ascii_qr() {
    let key = generate_secret_key();
    let ticket = PairingTicket {
        endpoint_id: key.public(),
        relay_url: Some("https://relay.example.com/".parse().expect("valid url")),
        direct_addrs: vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 47800),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                47800,
            ),
        ],
        pair_secret: [0x5A; PAIR_SECRET_LEN],
    };

    let encoded = ticket.encode().expect("encode ticket");
    assert!(encoded.starts_with("natmux1"));

    let decoded = PairingTicket::decode(&encoded).expect("decode ticket");
    assert_eq!(decoded, ticket);

    let endpoint_addr = decoded.to_endpoint_addr();
    assert_eq!(endpoint_addr.id, key.public());
    assert_eq!(endpoint_addr.ip_addrs().count(), 2);
    assert_eq!(endpoint_addr.relay_urls().count(), 1);

    // Corrupted tickets must fail decoding cleanly.
    assert!(PairingTicket::decode("wrong1abc").is_err());
    assert!(PairingTicket::decode("natmux1").is_err());
    assert!(PairingTicket::decode(&encoded[..encoded.len() - 3]).is_err());

    let mut mutated = encoded.clone().into_bytes();
    let last_idx = mutated.len() - 1;
    mutated[last_idx] = if mutated[last_idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let corrupted = String::from_utf8(mutated).unwrap();
    assert!(PairingTicket::decode(&corrupted).is_err());

    let qr = ticket.to_qr_ascii().expect("render QR ascii");
    assert!(!qr.trim().is_empty());
    assert!(qr.contains('#'));
    assert!(qr.contains('\n'));
    assert!(!render_qr_ascii(&encoded).unwrap().is_empty());

    let compact = ticket.to_qr_compact().expect("render compact QR");
    assert!(!compact.trim().is_empty());
    assert!(compact.lines().count() * 2 <= qr.lines().count() + 1);
}

#[test]
fn pairing_manager_single_use_three_strikes_and_ttl_expiry() {
    let mgr = PairingManager::new();
    assert!(!mgr.has_active_ticket());
    assert_eq!(
        mgr.verify_and_consume(&[0u8; PAIR_SECRET_LEN]).unwrap_err(),
        PairingError::NoActiveTicket
    );

    // Single-use burn on success.
    let created = mgr.create_ticket(Role::Terminal, None);
    assert!(mgr.has_active_ticket());
    let role = mgr
        .verify_and_consume(&created.secret)
        .expect("valid secret");
    assert_eq!(role, Role::Terminal);
    assert!(!mgr.has_active_ticket());
    assert_eq!(
        mgr.verify_and_consume(&created.secret).unwrap_err(),
        PairingError::NoActiveTicket
    );

    // Immediate invalidation after 3 failed attempts.
    let created2 = mgr.create_ticket(Role::Admin, None);
    let mut wrong = created2.secret;
    wrong[0] ^= 0x01;
    assert_eq!(
        mgr.verify_and_consume(&wrong).unwrap_err(),
        PairingError::InvalidSecret {
            remaining_attempts: 2
        }
    );
    assert_eq!(
        mgr.verify_and_consume(&wrong).unwrap_err(),
        PairingError::InvalidSecret {
            remaining_attempts: 1
        }
    );
    assert_eq!(
        mgr.verify_and_consume(&wrong).unwrap_err(),
        PairingError::Invalidated
    );
    assert!(!mgr.has_active_ticket());
    assert_eq!(
        mgr.verify_and_consume(&created2.secret).unwrap_err(),
        PairingError::NoActiveTicket
    );

    // TTL expiry.
    let created3 = mgr.create_ticket(Role::Viewer, Some(Duration::from_millis(20)));
    std::thread::sleep(Duration::from_millis(45));
    assert_eq!(
        mgr.verify_and_consume(&created3.secret).unwrap_err(),
        PairingError::Expired
    );
    assert!(!mgr.has_active_ticket());
}

#[test]
fn personal_account_key_export_phrase_and_denylist() {
    let dir1 = TempConfigDir::new("acc1");
    let paths1 = ConfigPaths::from_dir(dir1.path());
    init_host_state(&paths1).unwrap();
    init_client_state(&paths1).unwrap();

    let (acc1, token) = PersonalAccount::init(&paths1).expect("init account");
    assert!(token.starts_with("natmux-acc1"));
    assert!(paths1.account_key().is_file());
    assert!(PersonalAccount::init(&paths1).is_err());

    let host_cfg = HostConfig::load_or_init(&paths1.host_config()).unwrap();
    assert_eq!(
        host_cfg.account_id.as_deref(),
        Some(acc1.account_id().to_string()).as_deref()
    );

    let dir2 = TempConfigDir::new("acc2");
    let paths2 = ConfigPaths::from_dir(dir2.path());
    let acc2 = PersonalAccount::login(&paths2, &token).expect("login with token");
    assert_eq!(acc1.account_id(), acc2.account_id());
    assert_eq!(acc2.export_token(), token);

    let phrase = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima";
    let phrase_acc1 = PersonalAccount::parse_key_or_phrase(phrase).unwrap();
    let phrase_acc2 = PersonalAccount::parse_key_or_phrase(phrase).unwrap();
    assert_eq!(phrase_acc1.account_id(), phrase_acc2.account_id());
    assert!(PersonalAccount::parse_key_or_phrase("too short phrase").is_err());
    assert!(PersonalAccount::parse_key_or_phrase("natmux-acc1corrupted").is_err());

    PersonalAccount::logout(&paths1).unwrap();
    assert!(!paths1.account_key().exists());
    let cleared_host_cfg = HostConfig::load_or_init(&paths1.host_config()).unwrap();
    assert!(cleared_host_cfg.account_id.is_none());

    let denied_id = generate_secret_key().public();
    let mut acl = AclStore::default();
    acl.upsert(AclEntry {
        name: "bad-device".to_owned(),
        endpoint_id: denied_id,
        role: Role::Terminal,
        auth_source: AuthSource::Account,
        fs_roots: None,
        exec_policy: None,
    });
    assert!(acl.deny(denied_id));
    assert!(!acl.deny(denied_id));
    assert!(acl.is_denied(&denied_id));
    assert!(acl.find_by_id(&denied_id).is_none());
}
