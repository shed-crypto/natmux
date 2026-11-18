#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Wire protocol definitions, constants, framing, and IPC envelopes for `natmux`.
//!
//! This crate is intentionally I/O-free so that framing, serialization, and protocol
//! state types can be shared across the host, client daemon, CLI, and future GUI
//! without duplicating constants or wire logic.

pub mod constants;
pub mod error;
pub mod types;

pub use error::ProtoError;
pub use types::{Capability, ErrorCode, Role, StreamType};
