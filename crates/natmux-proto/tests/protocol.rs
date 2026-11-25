use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};
use natmux_proto::constants::*;
use natmux_proto::wire::control::{
    ConnError, ControlFrame, Hello, OpenAccepted, OpenRejected, ShellProfile, Welcome,
};
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::local_ipc::{
    DaemonStatusResponse, DiscoveredPeerInfo, ForgetRequest, HostPairRequest, HostPairResponse,
    HostPeerInfo, HostPeersListRequest, HostPeersListResponse, HostRevokeRequest,
    HostSetRoleRequest, HostStopRequest, ListPeersRequest, ListPeersResponse, LocalIpcFrame,
    LocalRequest, LocalResponse, OpenStreamRequest, PairRequest, PairResponse,
    PeerConnectionStatus, RenameRequest, SavedPeerInfo, SetAddrRequest, ShutdownRequest,
    StatusRequest, StreamOpenedResponse, local_request, local_response,
};
use natmux_proto::wire::pty::{PtyExit, PtyFrame, PtyOpen, PtyResize};
use natmux_proto::{
    Capability, ErrorCode, FrameDecoder, ProtoError, Role, StreamType, decode_frame,
    decode_frame_slice, encode_frame, encode_frame_bytes,
};

#[test]
fn constants_match_protocol_spec() {
    assert_eq!(ALPN, b"natmux/1");
    assert_eq!(PROTO_MINOR, 2);
    assert_eq!(ACCOUNT_TOKEN_PREFIX, "natmux-acc1");
    assert_eq!(DEFAULT_LISTEN_PORT, 47800);
    assert_eq!(KEEPALIVE_SECS, 5);
    assert_eq!(QUIC_IDLE_TIMEOUT_SECS, 30);
    assert_eq!(DAEMON_IDLE_TIMEOUT_SECS, 600);
    assert_eq!(DETACH_GRACE_SECS, 600);
    assert_eq!(HELLO_TIMEOUT_SECS, 5);
    assert_eq!(MAX_UNAUTH_CONNS, 8);
    assert_eq!(MAX_PAIR_ATTEMPTS, 3);
    assert_eq!(MAX_PASSWORD_ATTEMPTS, 5);
    assert_eq!(PASSWORD_LOCKOUT_SECS, 900);
    assert_eq!(PAIR_TTL_SECS, 600);
    assert_eq!(DEFAULT_EXEC_TIMEOUT_MS, 120_000);
    assert_eq!(DEFAULT_MAX_EXEC_OUTPUT_BYTES, 1_048_576);
    assert_eq!(PRIORITY_CONTROL, 7);
    assert_eq!(PRIORITY_INPUT, 6);
    assert_eq!(PRIORITY_PTY, 5);
    assert_eq!(PRIORITY_EXEC, 4);
    assert_eq!(PRIORITY_SCREEN, 4);
    assert_eq!(PRIORITY_CLIPBOARD, 4);
    assert_eq!(PRIORITY_VIDEO, 3);
    assert_eq!(PRIORITY_FS, 1);
    assert_eq!(MAX_CONTROL_FRAME, 64 * 1024);
    assert_eq!(MAX_PTY_FRAME, 64 * 1024);
    assert_eq!(MAX_FS_CHUNK, 256 * 1024);
    assert_eq!(MAX_VIDEO_FRAME, 16 * 1024 * 1024);
    assert_eq!(MCP_MAX_READ_BYTES, 256 * 1024);
    assert_eq!(MCP_MAX_WRITE_BYTES, 1024 * 1024);
    assert_eq!(MCP_MAX_LIST_ENTRIES, 1000);
    assert_eq!(AUDIT_MAX_FILE_BYTES, 10 * 1024 * 1024);
    assert_eq!(MAX_PARALLEL_FS_TRANSFERS, 4);
    assert_eq!(FS_PART_SUFFIX, ".natmux-part");
}

#[test]
fn frame_boundary_sizes_zero_exact_and_overflow() {
    let mut buf = BytesMut::new();

    // 0-byte payload roundtrip.
    encode_frame(0x42, &[], 128, &mut buf).unwrap();
    assert_eq!(buf.len(), FRAME_HEADER_LEN);
    assert_eq!(&buf[..], &[0x42, 0, 0, 0, 0]);
    let decoded = decode_frame(&mut buf, 128).unwrap().unwrap();
    assert_eq!(decoded.tag, 0x42);
    assert!(decoded.payload.is_empty());
    assert!(buf.is_empty());

    // Exact maximum payload roundtrip for each canonical limit.
    for &(limit, tag) in &[
        (128usize, 0x01u8),
        (MAX_CONTROL_FRAME, 0x02),
        (MAX_PTY_FRAME, 0x03),
        (MAX_FS_CHUNK, 0x04),
    ] {
        let payload = vec![0xABu8; limit];
        let encoded = encode_frame_bytes(tag, &payload, limit).unwrap();
        assert_eq!(encoded.len(), FRAME_HEADER_LEN + limit);

        let (slice_frame, consumed) = decode_frame_slice(&encoded, limit).unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(slice_frame.tag, tag);
        assert_eq!(slice_frame.payload.len(), limit);

        let mut stream_buf = BytesMut::from(&encoded[..]);
        let owned = decode_frame(&mut stream_buf, limit).unwrap().unwrap();
        assert_eq!(owned.tag, tag);
        assert_eq!(owned.payload.len(), limit);
        assert!(stream_buf.is_empty());
    }

    // max + 1 must fail without mutating dst on encode.
    let mut untouched = BytesMut::from(&b"prefix"[..]);
    let oversized = vec![0x11u8; MAX_CONTROL_FRAME + 1];
    let err = encode_frame(0x01, &oversized, MAX_CONTROL_FRAME, &mut untouched).unwrap_err();
    assert_eq!(
        err,
        ProtoError::LimitExceeded {
            len: MAX_CONTROL_FRAME + 1,
            max: MAX_CONTROL_FRAME,
        }
    );
    assert_eq!(&untouched[..], b"prefix");

    // Header declaring max + 1 must be rejected immediately without full payload buffered.
    let mut header_only = BytesMut::new();
    header_only.put_u8(0x04);
    header_only.put_u32_le((MAX_PTY_FRAME + 1) as u32);
    let err = FrameDecoder::for_stream(StreamType::Pty)
        .decode(&mut header_only)
        .unwrap_err();
    assert_eq!(
        err,
        ProtoError::LimitExceeded {
            len: MAX_PTY_FRAME + 1,
            max: MAX_PTY_FRAME,
        }
    );

    // Header declaring u32::MAX must not overflow FRAME_HEADER_LEN + len.
    let mut max_u32_header = [0u8; FRAME_HEADER_LEN];
    max_u32_header[0] = 0x01;
    max_u32_header[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    let err = decode_frame_slice(&max_u32_header, MAX_VIDEO_FRAME).unwrap_err();
    assert_eq!(
        err,
        ProtoError::LimitExceeded {
            len: u32::MAX as usize,
            max: MAX_VIDEO_FRAME,
        }
    );
}

#[test]
fn frame_partial_and_split_buffer_decoding() {
    let f1 = ControlFrame::Hello(Hello {
        proto_minor: PROTO_MINOR,
        client_name: "laptop".to_owned(),
        features: vec!["vt".to_owned()],
        pair_secret: Some(vec![7u8; PAIR_SECRET_LEN]),
        ..Default::default()
    });
    let f2 = PtyFrame::Data(Bytes::from_static(
        b"echo \xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD1\x96\xD1\x82\n",
    ));
    let f3 = PtyFrame::Close;

    let mut wire = BytesMut::new();
    f1.encode(&mut wire).unwrap();
    let f1_end = wire.len();
    f2.encode(&mut wire).unwrap();
    let f2_end = wire.len();
    f3.encode(&mut wire).unwrap();
    let total = wire.len();

    // Verify slice decoder reports exact missing byte counts on partial inputs.
    assert_eq!(
        decode_frame_slice(&[], MAX_CONTROL_FRAME).unwrap_err(),
        ProtoError::Incomplete {
            needed: FRAME_HEADER_LEN
        }
    );
    assert_eq!(
        decode_frame_slice(&wire[..3], MAX_CONTROL_FRAME).unwrap_err(),
        ProtoError::Incomplete { needed: 2 }
    );
    assert_eq!(
        decode_frame_slice(&wire[..f1_end - 1], MAX_CONTROL_FRAME).unwrap_err(),
        ProtoError::Incomplete { needed: 1 }
    );

    // Feed 1 byte at a time into BytesMut decoder.
    let decoder = FrameDecoder::for_stream(StreamType::Pty);
    let mut rx = BytesMut::new();
    let mut decoded_frames = Vec::new();
    for (idx, &byte) in wire.iter().enumerate() {
        rx.put_u8(byte);
        if let Some(raw) = decoder.decode(&mut rx).unwrap() {
            decoded_frames.push((idx + 1, raw));
        }
    }

    assert!(rx.is_empty());
    assert_eq!(decoded_frames.len(), 3);
    assert_eq!(decoded_frames[0].0, f1_end);
    assert_eq!(decoded_frames[1].0, f2_end);
    assert_eq!(decoded_frames[2].0, total);

    assert_eq!(
        ControlFrame::from_raw(decoded_frames[0].1.clone()).unwrap(),
        f1
    );
    assert_eq!(PtyFrame::from_raw(decoded_frames[1].1.clone()).unwrap(), f2);
    assert_eq!(PtyFrame::from_raw(decoded_frames[2].1.clone()).unwrap(), f3);
}

#[test]
fn unknown_protobuf_fields_and_future_variants_are_tolerated() {
    let hello = Hello {
        proto_minor: PROTO_MINOR,
        client_name: "workstation".to_owned(),
        features: vec!["f1".to_owned()],
        pair_secret: None,
        ..Default::default()
    };
    let mut payload = prost::Message::encode_to_vec(&hello);
    // Append unknown Protobuf field 100 (wire type 0 = varint, tag = (100 << 3) | 0 = 800 = 0xA0 0x06)
    payload.extend_from_slice(&[0xA0, 0x06, 0x2A]);
    // Append unknown Protobuf field 101 (wire type 2 = length-delimited, tag = (101 << 3) | 2 = 810 = 0xAA 0x06)
    payload.extend_from_slice(&[0xAA, 0x06, 0x06]);
    payload.extend_from_slice(b"future");

    let encoded = encode_frame_bytes(0x01, &payload, MAX_CONTROL_FRAME).unwrap();
    let mut frame_bytes = BytesMut::from(encoded.as_ref());
    let decoded = ControlFrame::decode(&mut frame_bytes).unwrap().unwrap();
    assert_eq!(decoded, ControlFrame::Hello(hello));

    // Unknown future capability strings in Welcome are ignored by known_capabilities().
    let welcome = Welcome {
        host_name: "home-pc".to_owned(),
        caps: vec!["pty".to_owned(), "future.cap".to_owned(), "exec".to_owned()],
        shells: vec![],
        features: vec![],
        oem_codepage: 866,
        proto_minor: PROTO_MINOR,
        ..Default::default()
    };
    assert_eq!(
        welcome.known_capabilities(),
        vec![Capability::Pty, Capability::Exec]
    );

    // Unknown stream type bytes and frame tags return typed errors.
    for invalid in [0u8, 10, 255] {
        assert_eq!(
            StreamType::try_from(invalid).unwrap_err(),
            ProtoError::UnknownStreamType(invalid)
        );
    }

    let bad_ctrl_bytes = encode_frame_bytes(0xFE, b"x", MAX_CONTROL_FRAME).unwrap();
    let mut bad_ctrl = BytesMut::from(bad_ctrl_bytes.as_ref());
    assert_eq!(
        ControlFrame::decode(&mut bad_ctrl).unwrap_err(),
        ProtoError::UnknownFrameTag {
            stream: StreamType::Control,
            tag: 0xFE,
        }
    );

    let bad_ipc_bytes = encode_frame_bytes(0x99, b"x", MAX_CONTROL_FRAME).unwrap();
    let mut bad_ipc = BytesMut::from(bad_ipc_bytes.as_ref());
    assert_eq!(
        LocalIpcFrame::decode(&mut bad_ipc).unwrap_err(),
        ProtoError::UnknownLocalIpcTag(0x99)
    );
}

#[test]
fn stream_types_capabilities_roles_and_error_codes_mappings() {
    // StreamType roundtrip and metadata.
    for &st in StreamType::ALL {
        let raw = st.as_u8();
        assert_eq!(u8::from(st), raw);
        assert_eq!(StreamType::try_from(raw).unwrap(), st);
    }
    assert_eq!(StreamType::Control.priority(), Some(PRIORITY_CONTROL));
    assert_eq!(StreamType::Input.priority(), Some(PRIORITY_INPUT));
    assert_eq!(StreamType::Pty.priority(), Some(PRIORITY_PTY));
    assert_eq!(StreamType::Exec.priority(), Some(PRIORITY_EXEC));
    assert_eq!(StreamType::Screen.priority(), Some(PRIORITY_SCREEN));
    assert_eq!(StreamType::Clipboard.priority(), Some(PRIORITY_CLIPBOARD));
    assert_eq!(StreamType::Video.priority(), Some(PRIORITY_VIDEO));
    assert_eq!(StreamType::Fs.priority(), Some(PRIORITY_FS));
    assert_eq!(StreamType::Audio.priority(), None);

    assert_eq!(StreamType::Control.max_frame_size(), MAX_CONTROL_FRAME);
    assert_eq!(StreamType::Pty.max_frame_size(), MAX_PTY_FRAME);
    assert_eq!(StreamType::Fs.max_frame_size(), MAX_FS_CHUNK);
    assert_eq!(StreamType::Video.max_frame_size(), MAX_VIDEO_FRAME);

    assert!(StreamType::Control.is_v0_1());
    assert!(StreamType::Pty.is_v0_1());
    assert!(StreamType::Exec.is_v0_1());
    assert!(!StreamType::Fs.is_v0_1());
    assert!(!StreamType::Screen.is_v0_1());
    assert!(!StreamType::Video.is_v0_1());

    assert_eq!(StreamType::Pty.required_capability(), Some(Capability::Pty));
    assert_eq!(
        StreamType::Exec.required_capability(),
        Some(Capability::Exec)
    );
    assert_eq!(
        StreamType::Input.required_capability(),
        Some(Capability::ScreenControl)
    );
    assert_eq!(StreamType::Control.required_capability(), None);
    assert_eq!(StreamType::Fs.required_capability(), None);

    // Role -> Capability mapping matches Section 5.3.
    for &cap in Capability::ALL {
        assert!(Role::Admin.has_capability(cap));
        assert_eq!(cap.as_str().parse::<Capability>().unwrap(), cap);
    }
    assert_eq!(
        Role::Terminal.capabilities(),
        &[Capability::Pty, Capability::Exec]
    );
    assert!(Role::Terminal.has_capability(Capability::Pty));
    assert!(!Role::Terminal.has_capability(Capability::FsRead));

    assert_eq!(
        Role::Agent.capabilities(),
        &[Capability::Exec, Capability::FsRead, Capability::FsWrite]
    );
    assert!(!Role::Agent.has_capability(Capability::Pty));

    assert_eq!(Role::Viewer.capabilities(), &[Capability::ScreenView]);
    assert!(!Role::Viewer.has_capability(Capability::ScreenControl));

    for &role in Role::ALL {
        assert_eq!(role.as_str().parse::<Role>().unwrap(), role);
    }
    assert!("superadmin".parse::<Role>().is_err());
    assert!("fs.execute".parse::<Capability>().is_err());

    // ErrorCode roundtrip.
    for &code in ErrorCode::ALL {
        let num = code.as_u32();
        assert_eq!(ErrorCode::try_from(num).unwrap(), code);
        assert_eq!(ErrorCode::try_from(num as i32).unwrap(), code);
    }
    assert!(ErrorCode::try_from(0u32).is_err());
    assert!(ErrorCode::try_from(-1i32).is_err());
}

#[test]
fn control_pty_and_exec_frame_roundtrips() {
    let control_frames = vec![
        ControlFrame::Hello(Hello {
            proto_minor: PROTO_MINOR,
            client_name: "dev-box".to_owned(),
            features: vec!["pty".to_owned(), "exec".to_owned()],
            pair_secret: Some(vec![0xAA; PAIR_SECRET_LEN]),
            ..Default::default()
        }),
        ControlFrame::Welcome(Welcome {
            host_name: "win-host".to_owned(),
            caps: vec!["pty".to_owned(), "exec".to_owned()],
            shells: vec![
                ShellProfile {
                    name: "pwsh".to_owned(),
                    display_name: "PowerShell 7".to_owned(),
                    is_default: true,
                    is_default_exec: false,
                    utf8_codepage: false,
                },
                ShellProfile {
                    name: "cmd".to_owned(),
                    display_name: "Command Prompt".to_owned(),
                    is_default: false,
                    is_default_exec: true,
                    utf8_codepage: true,
                },
            ],
            features: vec![],
            oem_codepage: 866,
            proto_minor: PROTO_MINOR,
            ..Default::default()
        }),
        ControlFrame::ConnError(ConnError::new(ErrorCode::Unauthorized, "peer not in ACL")),
        ControlFrame::OpenAccepted(OpenAccepted {
            stream_id: 42,
            detail: "ready".to_owned(),
        }),
        ControlFrame::OpenRejected(OpenRejected::new(
            ErrorCode::Forbidden,
            "missing exec capability",
        )),
    ];

    let mut buf = BytesMut::new();
    for frame in &control_frames {
        frame.encode(&mut buf).unwrap();
    }
    for expected in &control_frames {
        let got = ControlFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(&got, expected);
    }
    assert!(ControlFrame::decode(&mut buf).unwrap().is_none());

    // PTY roundtrips.
    let mut env = BTreeMap::new();
    env.insert("TERM".to_owned(), "xterm-256color".to_owned());
    let pty_frames = vec![
        PtyFrame::Open(PtyOpen {
            shell: "pwsh".to_owned(),
            cols: 120,
            rows: 40,
            cwd: Some("D:\\Projects".to_owned()),
            env: env.clone(),
            ..Default::default()
        }),
        PtyFrame::Accepted(OpenAccepted {
            stream_id: 1,
            detail: String::new(),
        }),
        PtyFrame::Rejected(OpenRejected::new(ErrorCode::NotFound, "unknown shell")),
        PtyFrame::Data(Bytes::from_static(b"\x1b[32mhello\x1b[0m")),
        PtyFrame::Resize(PtyResize {
            cols: 160,
            rows: 50,
        }),
        PtyFrame::Close,
        PtyFrame::Exit(PtyExit { code: -1 }),
    ];

    for frame in &pty_frames {
        frame.encode(&mut buf).unwrap();
    }
    for expected in &pty_frames {
        let got = PtyFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(&got, expected);
    }
    assert!(PtyFrame::decode(&mut buf).unwrap().is_none());

    // Exec roundtrips.
    let exec_open_argv = ExecOpen {
        command: None,
        argv: vec!["git".to_owned(), "status".to_owned(), "-s".to_owned()],
        shell: ExecShell::None as i32,
        cwd: Some("/srv/app".to_owned()),
        env,
        stdin: Some(b"input\n".to_vec()),
        timeout_ms: Some(DEFAULT_EXEC_TIMEOUT_MS),
        max_output_bytes: Some(DEFAULT_MAX_EXEC_OUTPUT_BYTES as u64),
        stream_stdin: false,
    };
    assert_eq!(exec_open_argv.shell_kind().unwrap(), ExecShell::None);

    let exec_frames = vec![
        ExecFrame::Open(exec_open_argv),
        ExecFrame::Accepted(OpenAccepted {
            stream_id: 9,
            detail: String::new(),
        }),
        ExecFrame::Rejected(OpenRejected::new(
            ErrorCode::LimitExceeded,
            "too many execs",
        )),
        ExecFrame::Stdin(Bytes::from_static(b"chunk")),
        ExecFrame::StdinEof,
        ExecFrame::Stdout(Bytes::from_static(b" M Cargo.toml\n")),
        ExecFrame::Stderr(Bytes::from_static(b"warning\n")),
        ExecFrame::Exit(ExecExit {
            code: 0,
            duration_ms: 412,
            timed_out: false,
            truncated: true,
        }),
    ];

    for frame in &exec_frames {
        frame.encode(&mut buf).unwrap();
    }
    for expected in &exec_frames {
        let got = ExecFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(&got, expected);
    }
    assert!(ExecFrame::decode(&mut buf).unwrap().is_none());
}

#[test]
fn local_ipc_requests_and_responses_roundtrip() {
    let open_stream = OpenStreamRequest::new("home-pc", StreamType::Pty, vec![1, 2, 3]);
    assert_eq!(open_stream.parsed_stream_type().unwrap(), StreamType::Pty);

    let host_pair = HostPairRequest {
        role: "terminal".to_owned(),
        ttl_secs: Some(PAIR_TTL_SECS),
    };
    assert_eq!(host_pair.parsed_role().unwrap(), Role::Terminal);

    let host_set_role = HostSetRoleRequest {
        name: "laptop".to_owned(),
        role: "agent".to_owned(),
    };
    assert_eq!(host_set_role.parsed_role().unwrap(), Role::Agent);

    let requests = vec![
        LocalRequest::new(local_request::Kind::OpenStream(open_stream)),
        LocalRequest::new(local_request::Kind::Status(StatusRequest {
            target_host: Some("home-pc".to_owned()),
        })),
        LocalRequest::new(local_request::Kind::Status(StatusRequest {
            target_host: None,
        })),
        LocalRequest::new(local_request::Kind::ListPeers(ListPeersRequest {
            include_lan: true,
        })),
        LocalRequest::new(local_request::Kind::Pair(PairRequest {
            ticket: "natmux1abc".to_owned(),
            name: Some("home-pc".to_owned()),
        })),
        LocalRequest::new(local_request::Kind::Forget(ForgetRequest {
            name: "old-pc".to_owned(),
        })),
        LocalRequest::new(local_request::Kind::Rename(RenameRequest {
            old_name: "home-pc".to_owned(),
            new_name: "workstation".to_owned(),
        })),
        LocalRequest::new(local_request::Kind::SetAddr(SetAddrRequest {
            name: "workstation".to_owned(),
            relay_url: Some("https://relay.example.com".to_owned()),
            direct_addrs: vec!["192.168.1.42:47800".to_owned()],
        })),
        LocalRequest::new(local_request::Kind::Shutdown(ShutdownRequest {})),
        LocalRequest::new(local_request::Kind::HostPair(host_pair)),
        LocalRequest::new(local_request::Kind::HostPeersList(HostPeersListRequest {})),
        LocalRequest::new(local_request::Kind::HostRevoke(HostRevokeRequest {
            name: "stolen-laptop".to_owned(),
        })),
        LocalRequest::new(local_request::Kind::HostSetRole(host_set_role)),
        LocalRequest::new(local_request::Kind::HostStop(HostStopRequest {})),
    ];

    let responses = vec![
        LocalResponse::ok(Some("done".to_owned())),
        LocalResponse::error(ErrorCode::NotFound, "unknown host"),
        LocalResponse::new(local_response::Kind::StreamOpened(StreamOpenedResponse {
            stream_id: 7,
            welcome: Some(Welcome {
                host_name: "home-pc".to_owned(),
                caps: vec!["pty".to_owned(), "exec".to_owned()],
                shells: vec![],
                features: vec![],
                oem_codepage: 65001,
                proto_minor: PROTO_MINOR,
                ..Default::default()
            }),
        })),
        LocalResponse::new(local_response::Kind::Status(DaemonStatusResponse {
            daemon_running: true,
            client_endpoint_id: "client-id".to_owned(),
            uptime_secs: 90,
            peer: Some(PeerConnectionStatus {
                name: "home-pc".to_owned(),
                endpoint_id: "host-id".to_owned(),
                connected: true,
                path_kind: "direct".to_owned(),
                rtt_ms: Some(3),
                relay_url: Some("https://relay.example.com".to_owned()),
                direct_addrs: vec!["192.168.1.42:47800".to_owned()],
            }),
        })),
        LocalResponse::new(local_response::Kind::Peers(ListPeersResponse {
            saved: vec![SavedPeerInfo {
                name: "home-pc".to_owned(),
                endpoint_id: "host-id".to_owned(),
                relay_url: None,
                direct_addrs: vec!["192.168.1.42:47800".to_owned()],
                connected: true,
            }],
            discovered: vec![DiscoveredPeerInfo {
                endpoint_id: "lan-id".to_owned(),
                addrs: vec!["192.168.1.55:47800".to_owned()],
            }],
        })),
        LocalResponse::new(local_response::Kind::Paired(PairResponse {
            name: "home-pc".to_owned(),
            endpoint_id: "host-id".to_owned(),
            host_name: "DESKTOP-123".to_owned(),
        })),
        LocalResponse::new(local_response::Kind::HostTicket(HostPairResponse {
            ticket: "natmux1ticket".to_owned(),
            expires_at_unix_secs: 1_800_000_000,
            role: "terminal".to_owned(),
        })),
        LocalResponse::new(local_response::Kind::HostPeers(HostPeersListResponse {
            peers: vec![HostPeerInfo {
                name: "laptop".to_owned(),
                endpoint_id: "client-id".to_owned(),
                role: "terminal".to_owned(),
                connected: true,
            }],
        })),
    ];

    let mut frames = Vec::new();
    for req in requests {
        frames.push(LocalIpcFrame::Request(req));
    }
    for resp in responses {
        frames.push(LocalIpcFrame::Response(resp));
    }

    let mut buf = BytesMut::new();
    for frame in &frames {
        let single = frame.encode_to_bytes().unwrap();
        buf.extend_from_slice(&single);
    }

    for expected in &frames {
        let got = LocalIpcFrame::decode(&mut buf).unwrap().unwrap();
        assert_eq!(&got, expected);
    }
    assert!(LocalIpcFrame::decode(&mut buf).unwrap().is_none());
}
