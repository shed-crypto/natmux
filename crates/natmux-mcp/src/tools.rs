//! MCP tool definitions and dispatcher (`exec`, `read_file`, `write_file`, `list_dir`).

use natmux_client::DaemonClient;
use serde_json::{Value, json};

use crate::error::McpError;

/// Text and optional structured JSON returned from one MCP `tools/call` invocation.
#[derive(Debug, Clone)]
pub struct ToolOutput {
    /// Human/LLM-readable JSON text representation placed in `content[0].text`.
    pub text: String,
    /// Structured JSON result object attached as `structuredContent`.
    pub structured: Value,
}

/// Returns the JSON Schema definitions for all `natmux` MCP tools.
#[must_use]
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "exec",
            "description": "Execute a non-interactive command or shell command on the remote host (default timeout 120s, output cap 1 MiB).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command string (when shell != none)." },
                    "argv": { "type": "array", "items": { "type": "string" }, "description": "Direct executable argv when shell = none." },
                    "shell": { "type": "string", "enum": ["default", "powershell", "pwsh", "cmd", "sh", "bash", "none"] },
                    "cwd": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 1 }
                }
            }
        },
        {
            "name": "read_file",
            "description": "Read up to 256 KiB of a remote file starting at offset.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "offset": { "type": "integer", "minimum": 0 },
                    "length": { "type": "integer", "minimum": 0, "maximum": 262144 },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"] }
                },
                "required": ["path"]
            }
        },
        {
            "name": "write_file",
            "description": "Atomically write up to 1 MiB to a remote file.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "encoding": { "type": "string", "enum": ["utf8", "base64"] }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "list_dir",
            "description": "List entries in a remote directory (up to 1000 entries per page).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "cursor": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                },
                "required": ["path"]
            }
        }
    ])
}

/// Dispatches one MCP `tools/call` invocation against `target_host` via `client`.
pub async fn call_tool(
    _client: &DaemonClient,
    _target_host: &str,
    name: &str,
    _arguments: Value,
) -> Result<ToolOutput, McpError> {
    Err(McpError::UnknownTool(name.to_owned()))
}
