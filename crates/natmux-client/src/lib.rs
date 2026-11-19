#![warn(missing_docs)]

//! Client daemon, connection pool, transparent lazy QUIC reconnect, and local IPC for `natmux`.

pub mod daemon;
pub mod error;
mod framing_io;
mod ipc;
pub mod ipc_transport;
pub mod pool;

pub use daemon::{ClientDaemon, DaemonHandle, DaemonOptions};
pub use error::ClientError;
pub use ipc_transport::{IpcEndpoint, IpcStream, connect_ipc, ipc_endpoint_for_paths};
pub use pool::{ConnectionPool, PooledHostConn};
