use std::collections::BTreeMap;

use bytes::{BufMut, Bytes, BytesMut};
use natmux_proto::constants::*;
use natmux_proto::wire::clipboard::{ClipboardFrame, ClipboardImage, ClipboardText};
use natmux_proto::wire::control::{
    AccountPeerRecord, AccountProof, ConnError, ControlFrame, Hello, OpenAccepted, OpenRejected,
    ShellProfile, Welcome,
};
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::fs::{
    FsDone, FsEntry, FsFrame, FsGetRequest, FsHashRequest, FsHashResponse, FsListRequest,
    FsListResponse, FsMkdirRequest, FsOpen, FsPutRequest, FsRemoveRequest, FsRenameRequest,
    FsStatRequest, FsStatResponse, fs_open,
};
use natmux_proto::wire::input::{
    InputFrame, InputStreamHeader, KeyEvent, LockStateEvent, MouseAbsEvent, MouseButtonEvent,
    MouseWheelEvent,
};
use natmux_proto::wire::local_ipc::{
    AccountInitRequest, AccountLoginRequest, AccountLogoutRequest, AccountStatusRequest,
    AccountStatusResponse, ConfirmationKind, DaemonStatusResponse, DiscoveredPeerInfo,
    ForgetRequest, HostAttachPtyRequest, HostClearPasswordRequest, HostListSessionsRequest,
    HostPairRequest, HostPairResponse, HostPeerInfo, HostPeersListRequest, HostPeersListResponse,
    HostPendingConfirmationsRequest, HostPendingConfirmationsResponse, HostPtyEventInfo,
    HostPtyEventKind, HostPtyEventsRequest, HostPtyEventsResponse, HostRespondConfirmationRequest,
    HostRevokeRequest, HostSetPasswordRequest, HostSetRoleRequest, HostStopRequest,
    ListPeersRequest, ListPeersResponse, LocalIpcFrame, LocalRequest, LocalResponse,
    OpenStreamRequest, PairByPasswordRequest, PairRequest, PairResponse, PeerConnectionStatus,
    PendingConfirmationInfo, RemoteSessionsListRequest, RenameRequest, SavedPeerInfo,
    SetAddrRequest, ShutdownRequest, StatusRequest, StreamOpenedResponse, SubscribeVideoRequest,
    VideoBridgeResponse, local_request, local_response,
};
use natmux_proto::wire::pty::{
    PtyExit, PtyFrame, PtyOpen, PtyResize, PtySessionInfo, PtySessionsList, PtySnapshot,
};
use natmux_proto::wire::screen::{
    CursorPosition, CursorShape, CursorVisibility, MonitorInfo, PrivacyModeState,
    PrivacyModeToggle, ScreenFrame, ScreenMode, ScreenOpen, ScreenSnapshot, ScreenSnapshotRequest,
    ScreenSourceKind, ScreenSourceRef, ScreenSourcesList, ScreenStartRequest, ScreenStop,
    ScreenViewportUpdate, WindowInfo, screen_open,
};
use natmux_proto::wire::video::{VideoFrame, VideoFrameChunk, VideoStreamHeader};
use natmux_proto::{
    Capability, ErrorCode, FrameDecoder, ProtoError, Role, StreamType, decode_frame,
    decode_frame_slice, encode_frame, encode_frame_bytes,
};

#[test]
fn constants_match_protocol_spec() {
    assert_eq!(ALPN, b"natmux/1");
    assert_eq!(PROTO_MINOR, 4);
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
    assert_eq!(MAX_SCREEN_FRAME, 16 * 1024 * 1024);
    assert_eq!(MAX_CLIPBOARD_TEXT_BYTES, 1024 * 1024);
    assert_eq!(MAX_CLIPBOARD_IMAGE_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_CLIPBOARD_FRAME, 8 * 1024 * 1024 + 4096);
    assert_eq!(MAX_TEXT_INPUT_BYTES, 16 * 1024);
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
    for invalid in [0u8, 12, 255] {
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

    assert_eq!(
        Role::Diagnostic.capabilities(),
        &[Capability::Exec, Capability::FsRead, Capability::ScreenView]
    );
    assert!(!Role::Diagnostic.has_capability(Capability::FsWrite));
    assert!(!Role::Diagnostic.has_capability(Capability::ScreenControl));
    assert!(!Role::Diagnostic.has_capability(Capability::Pty));
    assert!(!Role::Diagnostic.has_capability(Capability::HostUpgrade));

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
        ephemeral: true,
        session_ttl_secs: Some(1800),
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
            detail: "scr-1:1920x1080:control=true".to_owned(),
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
                host_version: Some("0.4.0".to_owned()),
                upgrade_sent_bytes: None,
                upgrade_total_bytes: None,
                upgrade_stage: None,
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

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct V01Hello {
    #[prost(uint32, tag = "1")]
    proto_minor: u32,
    #[prost(string, tag = "2")]
    client_name: String,
    #[prost(string, repeated, tag = "3")]
    features: Vec<String>,
    #[prost(bytes = "vec", optional, tag = "4")]
    pair_secret: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct V01Welcome {
    #[prost(string, tag = "1")]
    host_name: String,
    #[prost(string, repeated, tag = "2")]
    caps: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    shells: Vec<ShellProfile>,
    #[prost(string, repeated, tag = "4")]
    features: Vec<String>,
    #[prost(uint32, tag = "5")]
    oem_codepage: u32,
    #[prost(uint32, tag = "6")]
    proto_minor: u32,
}

#[derive(Clone, PartialEq, Eq, prost::Message)]
struct V01PtyOpen {
    #[prost(string, tag = "1")]
    shell: String,
    #[prost(uint32, tag = "2")]
    cols: u32,
    #[prost(uint32, tag = "3")]
    rows: u32,
    #[prost(string, optional, tag = "4")]
    cwd: Option<String>,
    #[prost(btree_map = "string, string", tag = "5")]
    env: BTreeMap<String, String>,
}

#[test]
fn v01_and_v02_control_and_pty_backward_compatibility() {
    use prost::Message as _;

    let v01_hello = V01Hello {
        proto_minor: 1,
        client_name: "legacy-client".to_owned(),
        features: vec!["pty".to_owned(), "exec".to_owned()],
        pair_secret: Some(vec![0x11; 16]),
    };
    let hello_v01_bytes = v01_hello.encode_to_vec();
    let decoded_v02_hello = Hello::decode(hello_v01_bytes.as_slice()).unwrap();
    assert_eq!(decoded_v02_hello.proto_minor, 1);
    assert_eq!(decoded_v02_hello.client_name, "legacy-client");
    assert!(decoded_v02_hello.password.is_none());
    assert!(decoded_v02_hello.account_proof.is_none());
    assert!(decoded_v02_hello.account_peers.is_empty());

    let peer_record = AccountPeerRecord {
        name: "workstation".to_owned(),
        endpoint_id: "peer-endpoint".to_owned(),
        relay_url: Some("https://relay.example.com".to_owned()),
        direct_addrs: vec!["10.0.0.5:47800".to_owned()],
        updated_at_unix_secs: 1_750_000_000,
        signature: vec![0x22; 64],
    };
    let v02_hello = Hello {
        proto_minor: PROTO_MINOR,
        client_name: "modern-client".to_owned(),
        features: vec!["pty".to_owned(), "fs".to_owned()],
        pair_secret: None,
        password: Some("s3cret-pass".to_owned()),
        account_proof: Some(AccountProof {
            account_pubkey: vec![0x33; 32],
            signature: vec![0x44; 64],
        }),
        account_peers: vec![peer_record.clone()],
    };
    let v02_hello_bytes = ControlFrame::Hello(v02_hello.clone())
        .encode_to_bytes()
        .unwrap();
    let mut hello_buf = BytesMut::from(v02_hello_bytes.as_ref());
    assert_eq!(
        ControlFrame::decode(&mut hello_buf).unwrap().unwrap(),
        ControlFrame::Hello(v02_hello.clone())
    );
    let legacy_decoded_hello = V01Hello::decode(&v02_hello_bytes[FRAME_HEADER_LEN..]).unwrap();
    assert_eq!(legacy_decoded_hello.proto_minor, PROTO_MINOR);
    assert_eq!(legacy_decoded_hello.client_name, "modern-client");

    let v01_welcome = V01Welcome {
        host_name: "legacy-host".to_owned(),
        caps: vec!["pty".to_owned()],
        shells: vec![],
        features: vec![],
        oem_codepage: 65001,
        proto_minor: 1,
    };
    let decoded_v02_welcome = Welcome::decode(v01_welcome.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded_v02_welcome.proto_minor, 1);
    assert!(decoded_v02_welcome.account_peers.is_empty());

    let v02_welcome = Welcome {
        host_name: "modern-host".to_owned(),
        caps: vec!["pty".to_owned(), "fs.read".to_owned()],
        shells: vec![],
        features: vec!["pty-reattach".to_owned()],
        oem_codepage: 65001,
        proto_minor: PROTO_MINOR,
        account_peers: vec![peer_record],
    };
    let v02_welcome_bytes = ControlFrame::Welcome(v02_welcome.clone())
        .encode_to_bytes()
        .unwrap();
    let legacy_decoded_welcome =
        V01Welcome::decode(&v02_welcome_bytes[FRAME_HEADER_LEN..]).unwrap();
    assert_eq!(legacy_decoded_welcome.host_name, "modern-host");
    assert_eq!(legacy_decoded_welcome.proto_minor, PROTO_MINOR);

    let v01_pty_open = V01PtyOpen {
        shell: "pwsh".to_owned(),
        cols: 100,
        rows: 30,
        cwd: Some("D:/Work".to_owned()),
        env: BTreeMap::new(),
    };
    let decoded_v02_pty = PtyOpen::decode(v01_pty_open.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded_v02_pty.shell, "pwsh");
    assert!(decoded_v02_pty.attach_session_id.is_none());
    assert!(!decoded_v02_pty.read_only);

    let v02_pty_open = PtyOpen {
        shell: String::new(),
        cols: 120,
        rows: 40,
        cwd: None,
        env: BTreeMap::new(),
        attach_session_id: Some("sess-01".to_owned()),
        read_only: true,
        visible_on_host: false,
    };
    let legacy_decoded_pty = V01PtyOpen::decode(v02_pty_open.encode_to_vec().as_slice()).unwrap();
    assert_eq!(legacy_decoded_pty.cols, 120);
    assert_eq!(legacy_decoded_pty.rows, 40);
}

#[test]
fn pty_v02_fs_and_local_ipc_v02_roundtrips() {
    let pty_frames = vec![
        PtyFrame::Open(PtyOpen {
            shell: "pwsh".to_owned(),
            cols: 120,
            rows: 40,
            cwd: None,
            env: BTreeMap::new(),
            attach_session_id: Some("sess-42".to_owned()),
            read_only: true,
            visible_on_host: true,
        }),
        PtyFrame::Detach,
        PtyFrame::Snapshot(PtySnapshot {
            cols: 120,
            rows: 40,
            screen_ansi: b"\x1b[2Jprompt> ".to_vec(),
        }),
        PtyFrame::ListSessions,
        PtyFrame::SessionsList(PtySessionsList {
            sessions: vec![PtySessionInfo {
                session_id: "sess-42".to_owned(),
                profile: "pwsh".to_owned(),
                cols: 120,
                rows: 40,
                attached_clients: 2,
                detached_since_unix_ms: Some(1_750_000_001_000),
            }],
        }),
    ];
    let mut pty_buf = BytesMut::new();
    for frame in &pty_frames {
        frame.encode(&mut pty_buf).unwrap();
    }
    for expected in &pty_frames {
        assert_eq!(&PtyFrame::decode(&mut pty_buf).unwrap().unwrap(), expected);
    }
    assert!(PtyFrame::decode(&mut pty_buf).unwrap().is_none());

    let sample_entry = FsEntry {
        name: "main.rs".to_owned(),
        is_dir: false,
        is_symlink: false,
        size: 1280,
        mtime_unix_secs: Some(1_750_000_000),
        unix_mode: Some(0o644),
    };
    let fs_frames = vec![
        FsFrame::Open(FsOpen::new(fs_open::Op::Stat(FsStatRequest {
            path: "~/docs/readme.md".to_owned(),
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::List(FsListRequest {
            path: "D:/Projects".to_owned(),
            cursor: Some("cursor-1".to_owned()),
            limit: Some(500),
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Get(FsGetRequest {
            path: "file.bin".to_owned(),
            offset: 1024,
            max_bytes: Some(65536),
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Put(FsPutRequest {
            path: "upload.bin".to_owned(),
            size: 4096,
            offset: 512,
            mtime_unix_secs: Some(1_750_000_000),
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Hash(FsHashRequest {
            path: "upload.bin.natmux-part".to_owned(),
            len: 512,
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Mkdir(FsMkdirRequest {
            path: "D:/Projects/new".to_owned(),
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Remove(FsRemoveRequest {
            path: "D:/Projects/old".to_owned(),
            recursive: true,
        }))),
        FsFrame::Open(FsOpen::new(fs_open::Op::Rename(FsRenameRequest {
            from_path: "a.part".to_owned(),
            to_path: "a.bin".to_owned(),
        }))),
        FsFrame::Accepted(OpenAccepted {
            stream_id: 9,
            detail: String::new(),
        }),
        FsFrame::Rejected(OpenRejected {
            code: ErrorCode::Forbidden.as_u32(),
            message: "path outside root".to_owned(),
        }),
        FsFrame::StatResp(FsStatResponse {
            entry: Some(sample_entry.clone()),
        }),
        FsFrame::ListResp(FsListResponse {
            entries: vec![sample_entry],
            next_cursor: None,
        }),
        FsFrame::DataChunk(Bytes::from_static(b"chunk-payload")),
        FsFrame::HashResp(FsHashResponse {
            blake3_hex: "deadbeef".to_owned(),
            bytes_hashed: 512,
        }),
        FsFrame::Done(FsDone {
            blake3_hex: "cafebabe".to_owned(),
            bytes_transferred: 4096,
        }),
    ];
    let mut fs_buf = BytesMut::new();
    for frame in &fs_frames {
        frame.encode(&mut fs_buf).unwrap();
    }
    for expected in &fs_frames {
        assert_eq!(&FsFrame::decode(&mut fs_buf).unwrap().unwrap(), expected);
    }
    assert!(FsFrame::decode(&mut fs_buf).unwrap().is_none());

    let oversized_chunk = FsFrame::DataChunk(Bytes::from(vec![0u8; MAX_FS_CHUNK + 1]));
    assert!(matches!(
        oversized_chunk.encode_to_bytes(),
        Err(ProtoError::LimitExceeded { .. })
    ));

    let set_pw = HostSetPasswordRequest {
        password: "secret".to_owned(),
        role: "terminal".to_owned(),
    };
    assert_eq!(set_pw.parsed_role().unwrap(), Role::Terminal);

    let v02_ipc_frames = vec![
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostSetPassword(
            set_pw,
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostClearPassword(
            HostClearPasswordRequest {},
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostAttachPty(
            HostAttachPtyRequest {
                session_id: "sess-1".to_owned(),
                read_only: true,
                cols: 120,
                rows: 40,
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostListSessions(
            HostListSessionsRequest {},
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::AccountInit(
            AccountInitRequest {},
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::AccountLogin(
            AccountLoginRequest {
                key_or_phrase: "natmux-acc1-test".to_owned(),
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::AccountStatus(
            AccountStatusRequest {},
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::AccountLogout(
            AccountLogoutRequest {},
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::PairByPassword(
            PairByPasswordRequest {
                endpoint_id: "host-id".to_owned(),
                password: "secret".to_owned(),
                name: Some("home".to_owned()),
                relay_url: Some("https://relay.example.com".to_owned()),
                direct_addrs: vec!["127.0.0.1:47800".to_owned()],
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::RemoteSessionsList(
            RemoteSessionsListRequest {
                peer: "home".to_owned(),
            },
        ))),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::AccountStatus(
            AccountStatusResponse {
                initialized: true,
                account_id: Some("acc-id".to_owned()),
                key_token: Some("natmux-acc1-test".to_owned()),
                synced_peers: 3,
            },
        ))),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::Sessions(
            PtySessionsList {
                sessions: vec![PtySessionInfo {
                    session_id: "sess-1".to_owned(),
                    profile: "pwsh".to_owned(),
                    cols: 120,
                    rows: 40,
                    attached_clients: 1,
                    detached_since_unix_ms: None,
                }],
            },
        ))),
    ];
    let mut ipc_buf = BytesMut::new();
    for frame in &v02_ipc_frames {
        frame.encode(&mut ipc_buf).unwrap();
    }
    for expected in &v02_ipc_frames {
        assert_eq!(
            &LocalIpcFrame::decode(&mut ipc_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(LocalIpcFrame::decode(&mut ipc_buf).unwrap().is_none());
}

#[test]
fn screen_video_input_clipboard_and_v03_local_ipc_roundtrips() {
    let screen_frames = vec![
        ScreenFrame::Open(ScreenOpen {
            op: Some(screen_open::Op::Start(ScreenStartRequest {
                source: Some(ScreenSourceRef {
                    kind: ScreenSourceKind::Monitor as i32,
                    id: "monitor:0".to_owned(),
                }),
                mode: ScreenMode::Smooth as i32,
                viewport_width: 1920,
                viewport_height: 1080,
                use_virtual_display: true,
                virtual_make_primary: true,
                virtual_fps: 60,
                virtual_placement: "left".to_owned(),
            })),
        }),
        ScreenFrame::Open(ScreenOpen {
            op: Some(screen_open::Op::Snapshot(ScreenSnapshotRequest {
                source: Some(ScreenSourceRef {
                    kind: ScreenSourceKind::Window as i32,
                    id: "hwnd:42".to_owned(),
                }),
            })),
        }),
        ScreenFrame::Sources(ScreenSourcesList {
            monitors: vec![MonitorInfo {
                id: "monitor:0".to_owned(),
                name: "Primary".to_owned(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                scale_milli: 1000,
                is_primary: true,
            }],
            windows: vec![WindowInfo {
                id: "hwnd:42".to_owned(),
                title: "Editor".to_owned(),
                process_name: "code.exe".to_owned(),
                width: 1280,
                height: 800,
                is_minimized: false,
            }],
            virtual_display_available: true,
            virtual_display_driver: Some("ParsecVdd".to_owned()),
        }),
        ScreenFrame::Snapshot(ScreenSnapshot {
            width: 1280,
            height: 800,
            png_bytes: vec![0x89, 0x50, 0x4E, 0x47],
        }),
        ScreenFrame::ViewportUpdate(ScreenViewportUpdate {
            width: 1280,
            height: 720,
            mode: ScreenMode::Auto as i32,
        }),
        ScreenFrame::RequestKeyframe,
        ScreenFrame::SendSas,
        ScreenFrame::SetPrivacyMode(PrivacyModeToggle { enabled: true }),
        ScreenFrame::PrivacyState(PrivacyModeState {
            active: true,
            detail: String::new(),
        }),
        ScreenFrame::CursorShape(CursorShape {
            cursor_id: 7,
            width: 32,
            height: 32,
            hotspot_x: 4,
            hotspot_y: 4,
            rgba_bytes: vec![255; 16],
        }),
        ScreenFrame::CursorPos(CursorPosition { x: 400, y: 300 }),
        ScreenFrame::CursorVisibility(CursorVisibility { visible: false }),
        ScreenFrame::Stop(ScreenStop {
            reason: "window closed".to_owned(),
        }),
        ScreenFrame::Close,
    ];
    let mut screen_buf = BytesMut::new();
    for frame in &screen_frames {
        frame.encode(&mut screen_buf).unwrap();
    }
    for expected in &screen_frames {
        assert_eq!(
            &ScreenFrame::decode_bytes(&mut screen_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(
        ScreenFrame::decode_bytes(&mut screen_buf)
            .unwrap()
            .is_none()
    );

    let video_frames = vec![
        VideoFrame::Header(VideoStreamHeader {
            session_id: "scr-1".to_owned(),
        }),
        VideoFrame::Frame(VideoFrameChunk {
            pts_us: 16_666,
            width: 1920,
            height: 1080,
            is_keyframe: true,
            annex_b: vec![0, 0, 0, 1, 0x67, 0x64],
        }),
        VideoFrame::Close,
    ];
    let mut video_buf = BytesMut::new();
    for frame in &video_frames {
        frame.encode(&mut video_buf).unwrap();
    }
    for expected in &video_frames {
        assert_eq!(
            &VideoFrame::decode_bytes(&mut video_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(VideoFrame::decode_bytes(&mut video_buf).unwrap().is_none());

    let input_frames = vec![
        InputFrame::Header(InputStreamHeader {
            session_id: "scr-1".to_owned(),
        }),
        InputFrame::Key(KeyEvent {
            hid_usage: 0x04,
            pressed: true,
        }),
        InputFrame::MouseAbs(MouseAbsEvent {
            x_norm: 32768,
            y_norm: 16384,
        }),
        InputFrame::MouseRel(natmux_proto::wire::MouseRelEvent { dx: -42, dy: 17 }),
        InputFrame::MouseButton(MouseButtonEvent {
            button: 1,
            pressed: true,
        }),
        InputFrame::MouseWheel(MouseWheelEvent {
            delta_x: 0,
            delta_y: 120,
        }),
        InputFrame::LockState(LockStateEvent {
            caps_lock: true,
            num_lock: true,
            scroll_lock: false,
        }),
        InputFrame::TextInput(natmux_proto::wire::TextInputEvent {
            text: "Привіт!\nHello\t123".to_owned(),
        }),
        InputFrame::ReleaseAll,
        InputFrame::Close,
    ];
    let mut input_buf = BytesMut::new();
    for frame in &input_frames {
        frame.encode(&mut input_buf).unwrap();
    }
    for expected in &input_frames {
        assert_eq!(
            &InputFrame::decode_bytes(&mut input_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(InputFrame::decode_bytes(&mut input_buf).unwrap().is_none());

    let clip_frames = vec![
        ClipboardFrame::Text(ClipboardText {
            seq: 1,
            content_hash: vec![0xAA; 32],
            utf8_text: "Привіт, natmux v0.3!".to_owned(),
        }),
        ClipboardFrame::Image(ClipboardImage {
            seq: 2,
            content_hash: vec![0xBB; 32],
            width: 2,
            height: 2,
            png_bytes: vec![0x89, 0x50, 0x4E, 0x47],
        }),
        ClipboardFrame::Close,
    ];
    let mut clip_buf = BytesMut::new();
    for frame in &clip_frames {
        frame.encode(&mut clip_buf).unwrap();
    }
    for expected in &clip_frames {
        assert_eq!(
            &ClipboardFrame::decode_bytes(&mut clip_buf)
                .unwrap()
                .unwrap(),
            expected
        );
    }
    assert!(
        ClipboardFrame::decode_bytes(&mut clip_buf)
            .unwrap()
            .is_none()
    );

    let v03_ipc_frames = vec![
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::SubscribeVideo(
            SubscribeVideoRequest {
                target_host: "workstation".to_owned(),
                session_id: "scr-1".to_owned(),
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(
            local_request::Kind::HostPendingConfirmations(HostPendingConfirmationsRequest {}),
        )),
        LocalIpcFrame::Request(LocalRequest::new(
            local_request::Kind::HostRespondConfirmation(HostRespondConfirmationRequest {
                id: "req-1".to_owned(),
                allow: true,
            }),
        )),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostPtyEvents(
            HostPtyEventsRequest { after_seq: 4 },
        ))),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::VideoBridge(
            VideoBridgeResponse {
                ws_url: "ws://127.0.0.1:49152".to_owned(),
                token: "one-time-tok".to_owned(),
            },
        ))),
        LocalIpcFrame::Response(LocalResponse::new(
            local_response::Kind::PendingConfirmations(HostPendingConfirmationsResponse {
                items: vec![PendingConfirmationInfo {
                    id: "req-1".to_owned(),
                    kind: ConfirmationKind::ExecCommand as i32,
                    peer_name: "laptop".to_owned(),
                    peer_id: "peer-123".to_owned(),
                    detail: "git status".to_owned(),
                    created_at_unix_secs: 1_765_000_000,
                }],
            }),
        )),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::HostPtyEvents(
            HostPtyEventsResponse {
                events: vec![HostPtyEventInfo {
                    seq: 5,
                    kind: HostPtyEventKind::Opened as i32,
                    session_id: "pty-2".to_owned(),
                    profile: "pwsh".to_owned(),
                    mirror_mode: "interactive".to_owned(),
                }],
            },
        ))),
    ];
    let mut ipc_buf = BytesMut::new();
    for frame in &v03_ipc_frames {
        frame.encode(&mut ipc_buf).unwrap();
    }
    for expected in &v03_ipc_frames {
        assert_eq!(
            &LocalIpcFrame::decode(&mut ipc_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(LocalIpcFrame::decode(&mut ipc_buf).unwrap().is_none());
}

#[test]
fn upgrade_and_v04_local_ipc_roundtrips() {
    use natmux_proto::wire::{
        HostUpgradeStatusRequest, HostUpgradeStatusResponse, OpenAccepted, OpenRejected,
        UpgradeChunk, UpgradeConfirm, UpgradeFrame, UpgradeHostRequest, UpgradeHostResponse,
        UpgradeOpen, UpgradeStage, UpgradeStatus,
    };

    let frames = vec![
        UpgradeFrame::Open(UpgradeOpen {
            target_version: "0.4.0".to_owned(),
            target_os: "windows".to_owned(),
            target_arch: "x86_64".to_owned(),
            total_bytes: 22_000_000,
            blake3: vec![0xAA; 32],
            rollback_timeout_secs: 35,
            require_client_confirm: true,
        }),
        UpgradeFrame::Accepted(OpenAccepted {
            stream_id: 9,
            detail: "ready".to_owned(),
        }),
        UpgradeFrame::Rejected(OpenRejected {
            code: ErrorCode::InvalidArgument.as_u32(),
            message: "os mismatch".to_owned(),
        }),
        UpgradeFrame::Chunk(UpgradeChunk {
            offset: 262_144,
            data: vec![1, 2, 3, 4],
        }),
        UpgradeFrame::Commit,
        UpgradeFrame::Status(UpgradeStatus {
            stage: UpgradeStage::Verified as i32,
            received_bytes: 22_000_000,
            detail: "preflight ok".to_owned(),
        }),
        UpgradeFrame::Confirm(UpgradeConfirm {
            expected_version: "0.4.0".to_owned(),
            blake3: vec![0xAA; 32],
        }),
        UpgradeFrame::Close,
    ];
    let mut buf = BytesMut::new();
    for frame in &frames {
        frame.encode(&mut buf).unwrap();
    }
    for expected in &frames {
        assert_eq!(
            UpgradeFrame::decode_bytes(&mut buf).unwrap().unwrap(),
            *expected
        );
    }
    assert!(UpgradeFrame::decode_bytes(&mut buf).unwrap().is_none());

    let ipc_frames = vec![
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::UpgradeHost(
            UpgradeHostRequest {
                target_host: "remote-personal".to_owned(),
                binary_path: Some("D:/My/natmux/natmux.exe".to_owned()),
                require_client_confirm: true,
                rollback_timeout_secs: 35,
                force: true,
            },
        ))),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::UpgradeHost(
            UpgradeHostResponse {
                previous_version: "0.3.0".to_owned(),
                new_version: "0.4.0".to_owned(),
                rolled_back: false,
                detail: "upgraded cleanly".to_owned(),
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::HostUpgradeStatus(
            HostUpgradeStatusRequest {},
        ))),
        LocalIpcFrame::Response(LocalResponse::new(local_response::Kind::HostUpgradeStatus(
            HostUpgradeStatusResponse {
                version: "0.4.0".to_owned(),
                client_confirmed: true,
                os: "windows".to_owned(),
                arch: "x86_64".to_owned(),
            },
        ))),
        LocalIpcFrame::Request(LocalRequest::new(local_request::Kind::SubscribeAudio(
            SubscribeVideoRequest {
                target_host: "remote-personal".to_owned(),
                session_id: "aud-1".to_owned(),
            },
        ))),
    ];
    let mut ipc_buf = BytesMut::new();
    for frame in &ipc_frames {
        frame.encode(&mut ipc_buf).unwrap();
    }
    for expected in &ipc_frames {
        assert_eq!(
            &LocalIpcFrame::decode(&mut ipc_buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(LocalIpcFrame::decode(&mut ipc_buf).unwrap().is_none());
}

#[test]
fn audio_frames_and_datagram_roundtrip() {
    use natmux_proto::wire::{
        AudioCodec, AudioFrame, AudioMute, AudioPacket, AudioStart, AudioStop, AudioTransport,
        OpenAccepted, OpenRejected,
    };

    let packet = AudioPacket {
        session_id: "aud-1".to_owned(),
        seq: 42,
        pts_us: 420_000,
        codec: AudioCodec::Opus as i32,
        payload: vec![1, 2, 3, 4, 5],
    };

    let frames = vec![
        AudioFrame::Start(AudioStart {
            session_id: "scr-1".to_owned(),
            sample_rate: 48_000,
            channels: 2,
            frame_ms: 10,
            codec: AudioCodec::Opus as i32,
            transport: AudioTransport::Auto as i32,
        }),
        AudioFrame::Accepted(OpenAccepted {
            stream_id: 1,
            detail: "aud-1:48000:2:5:datagram".to_owned(),
        }),
        AudioFrame::Rejected(OpenRejected {
            code: ErrorCode::Busy as u32,
            message: "audio already active".to_owned(),
        }),
        AudioFrame::Packet(packet.clone()),
        AudioFrame::Mute(AudioMute { muted: true }),
        AudioFrame::Stop(AudioStop {
            reason: "client stopped".to_owned(),
        }),
        AudioFrame::Close,
    ];

    let mut buf = BytesMut::new();
    for f in &frames {
        f.encode(&mut buf).unwrap();
    }
    for expected in &frames {
        assert_eq!(
            &AudioFrame::decode_from(&mut buf).unwrap().unwrap(),
            expected
        );
    }
    assert!(AudioFrame::decode_from(&mut buf).unwrap().is_none());

    let dgram = packet.encode_datagram();
    let decoded = AudioPacket::decode_datagram(&dgram).unwrap();
    assert_eq!(decoded, packet);
    assert!(AudioPacket::decode_datagram(&[]).is_err());
    assert!(AudioPacket::decode_datagram(&[0x01]).is_err());

    let mouse_dgram = natmux_proto::wire::MouseRelDatagram {
        session_id: "scr-1".to_owned(),
        dx: -14,
        dy: 27,
    };
    let encoded_m = mouse_dgram.encode_datagram();
    assert_eq!(
        natmux_proto::wire::MouseRelDatagram::decode_datagram(&encoded_m).unwrap(),
        mouse_dgram
    );
    assert!(natmux_proto::wire::MouseRelDatagram::decode_datagram(&[]).is_err());
}
