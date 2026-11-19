#![warn(missing_docs)]

//! Client daemon, connection pool, transparent lazy QUIC reconnect, and local IPC for `natmux`.

pub mod error;
pub mod pool;

pub use error::ClientError;
pub use pool::{ConnectionPool, PooledHostConn};
