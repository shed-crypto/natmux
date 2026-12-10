//! Error types for the `natmux-mcp` JSON-RPC 2.0 server and tool handlers.

use natmux_client::ClientError;
use natmux_proto::ErrorCode;

/// Errors returned while running the MCP server or executing remote tools.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    /// Underlying `natmux-client` daemon or stream failure.
    #[error(transparent)]
    Client(#[from] ClientError),

    /// Wire framing or Protobuf codec error.
    #[error(transparent)]
    Proto(#[from] natmux_proto::ProtoError),

    /// Standard input/output failure on the JSON-RPC transport.
    #[error("stdio transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Invalid or out-of-bounds tool arguments.
    #[error("{0}")]
    InvalidParams(String),

    /// Unknown MCP tool name.
    #[error("unknown tool `{0}`")]
    UnknownTool(String),
}

impl McpError {
    /// Returns the JSON-RPC / natmux semantic classification for tool error payloads.
    #[must_use]
    pub fn protocol_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Client(err) => match err {
                ClientError::RemoteRejected { code, .. } => Some(*code),
                _ => Some(err.error_code()),
            },
            Self::Proto(_) | Self::InvalidParams(_) => Some(ErrorCode::InvalidArgument),
            Self::UnknownTool(_) => Some(ErrorCode::NotFound),
            Self::Io(_) | Self::Json(_) => None,
        }
    }
}
