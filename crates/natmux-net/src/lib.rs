#![warn(missing_docs)]

//! Network transport, identity key management, pairing tickets, ACL stores,
//! and configuration management for `natmux`.

pub mod error;

pub use error::{NetError, PairingError};
