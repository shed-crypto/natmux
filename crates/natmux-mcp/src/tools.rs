//! MCP tool definitions and execution handlers (`exec`, `read_file`, `write_file`, `list_dir`).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use natmux_client::{ClientError, DaemonClient, remote_ls, remote_read_bytes, remote_write_bytes};
use natmux_host::decode_output_with_codepage;
use natmux_proto::ErrorCode;
use natmux_proto::StreamType;
use natmux_proto::constants::{
    DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_EXEC_OUTPUT_BYTES, MCP_MAX_LIST_ENTRIES,
    MCP_MAX_READ_BYTES, MCP_MAX_WRITE_BYTES,
};
use natmux_proto::wire::exec::{ExecExit, ExecFrame, ExecOpen, ExecShell};
use natmux_proto::wire::screen::{
    ScreenFrame, ScreenListSourcesRequest, ScreenOpen, ScreenSnapshotRequest, ScreenSourceKind,
    ScreenSourceRef, screen_open,
};
use prost::Message;
use serde::Deserialize;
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

impl ToolOutput {
    fn from_value(structured: Value) -> Result<Self, McpError> {
        let text = serde_json::to_string_pretty(&structured)?;
        Ok(Self { text, structured })
    }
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
                    "length": { "type": "integer", "minimum": 1, "maximum": 262144 },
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
        },
        {
            "name": "list_windows",
            "description": "List available monitors and visible top-level windows on the remote host.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "screenshot",
            "description": "Capture a single PNG screenshot of a remote monitor or window (returned as base64 PNG).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["monitor", "window"], "description": "Source kind (defaults to monitor)." },
                    "id": { "type": "string", "description": "Opaque monitor or window ID from list_windows (defaults to monitor:0)." }
                }
            }
        }
    ])
}

#[derive(Debug, Deserialize)]
struct ExecToolArgs {
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ReadFileToolArgs {
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    length: Option<u64>,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WriteFileToolArgs {
    path: String,
    content: String,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ListDirToolArgs {
    path: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

/// Dispatches one MCP `tools/call` invocation against `target_host` via `client`.
pub async fn call_tool(
    client: &DaemonClient,
    target_host: &str,
    name: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    match name {
        "exec" => call_exec(client, target_host, arguments).await,
        "read_file" => call_read_file(client, target_host, arguments).await,
        "write_file" => call_write_file(client, target_host, arguments).await,
        "list_dir" => call_list_dir(client, target_host, arguments).await,
        "list_windows" => call_list_windows(client, target_host).await,
        "screenshot" => call_screenshot(client, target_host, arguments).await,
        _ => Err(McpError::UnknownTool(name.to_owned())),
    }
}

async fn call_exec(
    client: &DaemonClient,
    target_host: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    let args: ExecToolArgs = serde_json::from_value(arguments)?;
    let shell = match args.shell.as_deref() {
        Some(raw) => parse_exec_shell(raw)?,
        None if !args.argv.is_empty() && args.command.is_none() => ExecShell::None,
        None => ExecShell::Default,
    };

    if shell == ExecShell::None {
        if args.argv.is_empty() || args.argv[0].trim().is_empty() {
            return Err(McpError::InvalidParams(
                "argv must be non-empty when shell is `none`".to_owned(),
            ));
        }
    } else if args.command.as_deref().is_none_or(|c| c.trim().is_empty()) {
        return Err(McpError::InvalidParams(
            "command must be non-empty when using a shell".to_owned(),
        ));
    }

    let max_out_cap = DEFAULT_MAX_EXEC_OUTPUT_BYTES as u64;
    let max_output_bytes = args
        .max_output_bytes
        .unwrap_or(max_out_cap)
        .clamp(1, max_out_cap);
    let timeout_ms = args.timeout_ms.unwrap_or(DEFAULT_EXEC_TIMEOUT_MS).max(1);

    let open = ExecOpen {
        command: if shell == ExecShell::None {
            None
        } else {
            args.command
        },
        argv: if shell == ExecShell::None {
            args.argv
        } else {
            Vec::new()
        },
        shell: shell as i32,
        cwd: args.cwd,
        env: BTreeMap::new(),
        stdin: None,
        timeout_ms: Some(timeout_ms),
        max_output_bytes: Some(max_output_bytes),
        stream_stdin: false,
    };

    let (opened, mut stream) = client
        .open_stream(target_host, StreamType::Exec, open.encode_to_vec())
        .await?;
    let oem_codepage = opened.welcome.as_ref().map_or(0, |w| w.oem_codepage);
    stream.finish_write().await?;

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut final_exit: Option<ExecExit> = None;

    while let Some(raw) = stream.recv_raw().await? {
        match ExecFrame::from_raw(raw)? {
            ExecFrame::Stdout(chunk) => stdout_buf.extend_from_slice(&chunk),
            ExecFrame::Stderr(chunk) => stderr_buf.extend_from_slice(&chunk),
            ExecFrame::Exit(exit) => {
                final_exit = Some(exit);
                break;
            }
            ExecFrame::Rejected(rej) => {
                return Err(McpError::InvalidParams(format!(
                    "remote rejected exec ({}): {}",
                    rej.code, rej.message
                )));
            }
            other => {
                return Err(McpError::InvalidParams(format!(
                    "unexpected exec frame: {other:?}"
                )));
            }
        }
    }

    let exit = final_exit.ok_or_else(|| {
        McpError::InvalidParams("exec stream closed before Exit frame arrived".to_owned())
    })?;

    ToolOutput::from_value(json!({
        "exit_code": exit.code,
        "stdout": decode_output_with_codepage(&stdout_buf, oem_codepage),
        "stderr": decode_output_with_codepage(&stderr_buf, oem_codepage),
        "duration_ms": exit.duration_ms,
        "timed_out": exit.timed_out,
        "truncated": exit.truncated,
    }))
}

async fn call_read_file(
    client: &DaemonClient,
    target_host: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    let args: ReadFileToolArgs = serde_json::from_value(arguments)?;
    let max_read = MCP_MAX_READ_BYTES as u64;
    let length = args.length.unwrap_or(max_read);
    if length > max_read {
        return Err(McpError::InvalidParams(format!(
            "read_file length {length} exceeds maximum {max_read} bytes"
        )));
    }
    let encoding = args.encoding.as_deref().unwrap_or("utf8");
    if encoding != "utf8" && encoding != "base64" {
        return Err(McpError::InvalidParams(format!(
            "unsupported encoding `{encoding}` (expected `utf8` or `base64`)"
        )));
    }

    let bytes = remote_read_bytes(client, target_host, &args.path, args.offset, length).await?;
    let encoded = match encoding {
        "utf8" => std::str::from_utf8(&bytes)
            .map_err(|_| {
                McpError::InvalidParams(
                    "file slice is not valid UTF-8; retry with encoding=\"base64\"".to_owned(),
                )
            })?
            .to_owned(),
        "base64" => STANDARD.encode(&bytes),
        _ => unreachable!(),
    };

    ToolOutput::from_value(json!({
        "path": args.path,
        "offset": args.offset,
        "bytes_read": bytes.len(),
        "encoding": encoding,
        "content": encoded,
    }))
}

async fn call_write_file(
    client: &DaemonClient,
    target_host: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    let args: WriteFileToolArgs = serde_json::from_value(arguments)?;
    let encoding = args.encoding.as_deref().unwrap_or("utf8");
    let raw_bytes: Vec<u8> = match encoding {
        "utf8" => args.content.into_bytes(),
        "base64" => STANDARD
            .decode(args.content.as_bytes())
            .map_err(|err| McpError::InvalidParams(format!("invalid base64 content: {err}")))?,
        other => {
            return Err(McpError::InvalidParams(format!(
                "unsupported encoding `{other}` (expected `utf8` or `base64`)"
            )));
        }
    };

    if raw_bytes.len() > MCP_MAX_WRITE_BYTES {
        return Err(McpError::InvalidParams(format!(
            "write_file payload of {} bytes exceeds maximum {MCP_MAX_WRITE_BYTES} bytes",
            raw_bytes.len()
        )));
    }

    remote_write_bytes(client, target_host, &args.path, &raw_bytes).await?;

    ToolOutput::from_value(json!({
        "path": args.path,
        "bytes_written": raw_bytes.len(),
    }))
}

async fn call_list_dir(
    client: &DaemonClient,
    target_host: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    let args: ListDirToolArgs = serde_json::from_value(arguments)?;
    let max_entries = u32::try_from(MCP_MAX_LIST_ENTRIES).unwrap_or(1000);
    let limit = args.limit.unwrap_or(max_entries);
    if limit == 0 || limit > max_entries {
        return Err(McpError::InvalidParams(format!(
            "list_dir limit {limit} must be in 1..={max_entries}"
        )));
    }

    let resp = remote_ls(client, target_host, &args.path, args.cursor, Some(limit)).await?;
    let entries: Vec<Value> = resp
        .entries
        .into_iter()
        .map(|e| {
            json!({
                "name": e.name,
                "is_dir": e.is_dir,
                "is_symlink": e.is_symlink,
                "size": e.size,
                "mtime_unix_secs": e.mtime_unix_secs,
                "unix_mode": e.unix_mode,
            })
        })
        .collect();

    ToolOutput::from_value(json!({
        "path": args.path,
        "entries": entries,
        "next_cursor": resp.next_cursor,
    }))
}

#[derive(Debug, Deserialize, Default)]
struct ScreenshotToolArgs {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

async fn call_list_windows(
    client: &DaemonClient,
    target_host: &str,
) -> Result<ToolOutput, McpError> {
    let open = ScreenOpen {
        op: Some(screen_open::Op::ListSources(ScreenListSourcesRequest {})),
    };
    let (_opened, mut stream) = client
        .open_stream(target_host, StreamType::Screen, open.encode_to_vec())
        .await?;
    stream.finish_write().await?;

    while let Some(raw) = stream.recv_raw().await? {
        match ScreenFrame::from_raw(raw)? {
            ScreenFrame::Sources(sources) => {
                let monitors: Vec<Value> = sources
                    .monitors
                    .into_iter()
                    .map(|m| {
                        json!({
                            "id": m.id,
                            "name": m.name,
                            "x": m.x,
                            "y": m.y,
                            "width": m.width,
                            "height": m.height,
                            "scale_milli": m.scale_milli,
                            "is_primary": m.is_primary,
                        })
                    })
                    .collect();
                let windows: Vec<Value> = sources
                    .windows
                    .into_iter()
                    .map(|w| {
                        json!({
                            "id": w.id,
                            "title": w.title,
                            "process_name": w.process_name,
                            "width": w.width,
                            "height": w.height,
                            "is_minimized": w.is_minimized,
                        })
                    })
                    .collect();
                return ToolOutput::from_value(json!({
                    "monitors": monitors,
                    "windows": windows,
                }));
            }
            ScreenFrame::Rejected(rej) => {
                return Err(McpError::Client(ClientError::RemoteRejected {
                    code: rej.error_code().unwrap_or(ErrorCode::Internal),
                    message: rej.message,
                }));
            }
            ScreenFrame::Close => break,
            _ => {}
        }
    }
    Err(McpError::Client(ClientError::UnexpectedIpcResponse(
        "screen stream closed before returning sources".to_owned(),
    )))
}

async fn call_screenshot(
    client: &DaemonClient,
    target_host: &str,
    arguments: Value,
) -> Result<ToolOutput, McpError> {
    let args: ScreenshotToolArgs = serde_json::from_value(arguments)?;
    let kind = match args.kind.as_deref().map(str::trim) {
        None | Some("") | Some("monitor") => ScreenSourceKind::Monitor,
        Some("window") => ScreenSourceKind::Window,
        Some(other) => {
            return Err(McpError::InvalidParams(format!(
                "unsupported screenshot source kind `{other}`"
            )));
        }
    };
    let source = ScreenSourceRef {
        kind: kind as i32,
        id: args.id.unwrap_or_else(|| "monitor:0".to_owned()),
    };
    let open = ScreenOpen {
        op: Some(screen_open::Op::Snapshot(ScreenSnapshotRequest {
            source: Some(source),
        })),
    };
    let (_opened, mut stream) = client
        .open_stream(target_host, StreamType::Screen, open.encode_to_vec())
        .await?;
    stream.finish_write().await?;

    while let Some(raw) = stream.recv_raw().await? {
        match ScreenFrame::from_raw(raw)? {
            ScreenFrame::Snapshot(snap) => {
                let png_base64 = STANDARD.encode(&snap.png_bytes);
                return ToolOutput::from_value(json!({
                    "width": snap.width,
                    "height": snap.height,
                    "mime_type": "image/png",
                    "png_base64": png_base64,
                }));
            }
            ScreenFrame::Rejected(rej) => {
                return Err(McpError::Client(ClientError::RemoteRejected {
                    code: rej.error_code().unwrap_or(ErrorCode::Internal),
                    message: rej.message,
                }));
            }
            ScreenFrame::Close => break,
            _ => {}
        }
    }
    Err(McpError::Client(ClientError::UnexpectedIpcResponse(
        "screen stream closed before returning snapshot".to_owned(),
    )))
}

fn parse_exec_shell(raw: &str) -> Result<ExecShell, McpError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "default" => Ok(ExecShell::Default),
        "powershell" => Ok(ExecShell::PowerShell),
        "pwsh" => Ok(ExecShell::Pwsh),
        "cmd" => Ok(ExecShell::Cmd),
        "sh" => Ok(ExecShell::Sh),
        "bash" => Ok(ExecShell::Bash),
        "none" => Ok(ExecShell::None),
        other => Err(McpError::InvalidParams(format!(
            "unsupported exec shell `{other}`"
        ))),
    }
}
