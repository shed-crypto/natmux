#![warn(missing_docs)]

//! MCP JSON-RPC 2.0 stdio server exposing `natmux` remote `exec` and `fs` capabilities to AI agents.

pub mod error;
pub mod server;
pub mod tools;

pub use error::McpError;
pub use server::{serve_reader_writer, serve_stdio};
pub use tools::{ToolOutput, call_tool, tool_definitions};
