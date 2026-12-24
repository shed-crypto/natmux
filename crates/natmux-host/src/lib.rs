#![warn(missing_docs)]

//! Host runtime, stream dispatcher, PTY/exec subsystems, local IPC, and autostart for `natmux`.

pub mod audio;
pub mod audit;
pub mod autostart;
pub mod clipboard;
pub mod confirm;
pub mod error;
pub mod exec;
pub mod fs;
pub mod ipc;
pub mod process_tree;
pub mod pty;
pub mod runtime;
pub mod screen;
pub mod service;
pub mod tray;
pub mod upgrade;

pub use audio::AudioSubsystem;
pub use audit::{AuditEvent, AuditEventKind, AuditLogger};
pub use autostart::{
    AutostartSpec, AutostartTarget, BackgroundSpawnSpec, disable_autostart, enable_autostart,
    is_autostart_enabled, spawn_background,
};
pub use clipboard::ClipboardSubsystem;
pub use confirm::{
    ApprovalRejectReason, ApproverGuard, ConfirmationGate, DEFAULT_APPROVAL_TIMEOUT,
};
pub use error::HostError;
pub use exec::{ExecSubsystem, decode_output_with_codepage, host_oem_codepage};
pub use fs::{FsPeerPolicy, FsSubsystem};
pub use ipc::{
    HostIpcContext, HostIpcEndpoint, HostIpcServer, LocalAttachedPtyStream, host_attach_pty,
    host_clear_password, host_ipc_endpoint, host_is_running, host_list_sessions, host_pair,
    host_pair_with_options, host_peers_list, host_pending_confirmations, host_pty_events,
    host_respond_confirmation, host_revoke_peer, host_set_password, host_set_peer_role, host_stop,
    send_host_request,
};
pub use process_tree::{ProcessTreeGuard, is_process_alive, wait_until_process_exits};
pub use pty::{PtySession, PtySessionRegistry, PtySubsystem};
pub use runtime::{HostRuntime, HostShutdownHandle, run_reverse_support};
pub use screen::ScreenSubsystem;
pub use service::{
    SERVICE_DISPLAY_NAME, SERVICE_NAME, ServiceStatusInfo, default_service_config_dir,
    install_service, is_running_in_service_session, migrate_portable_config, query_service_status,
    render_launchd_system_plist, render_systemd_system_unit, run_service_main, send_sas,
    switch_to_active_input_desktop, uninstall_service,
};
pub use tray::HostTrayHandle;
pub use upgrade::{
    ApplyUpgradeArgs, UpgradeManager, cleanup_upgrade_artifacts, host_arch, host_os, host_version,
    run_apply_upgrade, verify_staged_binary, welcome_features,
};
