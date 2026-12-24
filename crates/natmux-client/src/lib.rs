#![warn(missing_docs)]

//! Client daemon, connection pool, transparent lazy QUIC reconnect, and local IPC for `natmux`.

pub mod client_api;
pub mod daemon;
pub mod error;
mod framing_io;
pub mod fs_transfer;
mod ipc;
pub mod ipc_transport;
pub mod pool;
pub mod video_bridge;

pub use client_api::{
    ClientIpcRecv, ClientIpcSend, ClientIpcStream, DaemonClient, ensure_daemon_running,
    ensure_daemon_running_with_timeout,
};
pub use daemon::{ClientDaemon, DaemonHandle, DaemonOptions};
pub use error::ClientError;
pub use fs_transfer::{
    CopyOptions, ProgressCallback, TransferProgress, TransferReport, cp_download,
    cp_download_with_progress, cp_upload, cp_upload_with_progress, remote_ls, remote_mkdir,
    remote_read_bytes, remote_remove, remote_rename, remote_stat, remote_write_bytes,
};
pub use ipc_transport::{IpcEndpoint, IpcStream, connect_ipc, ipc_endpoint_for_paths};
pub use pool::{ConnectionPool, PooledHostConn};
