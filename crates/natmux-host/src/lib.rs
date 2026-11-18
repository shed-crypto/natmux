#![warn(missing_docs)]

//! Host runtime, stream dispatcher, PTY/exec subsystems, local IPC, and autostart for `natmux`.

pub mod error;
pub mod exec;
pub mod process_tree;
pub mod pty;

pub use error::HostError;
pub use exec::{ExecSubsystem, decode_output_with_codepage, host_oem_codepage};
pub use process_tree::{ProcessTreeGuard, is_process_alive, wait_until_process_exits};
pub use pty::PtySubsystem;
