#![warn(missing_docs)]

//! Host runtime, stream dispatcher, PTY/exec subsystems, local IPC, and autostart for `natmux`.

pub mod error;

pub use error::HostError;
