#![warn(missing_docs)]

//! Client daemon, connection pool, transparent lazy QUIC reconnect, and local IPC for `natmux`.

pub mod error;

pub use error::ClientError;
