//! Line-delimited JSON-RPC 2.0 stdio transport implementing the MCP server lifecycle.

use natmux_client::DaemonClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tracing::debug;

use crate::error::McpError;
use crate::tools::{call_tool, tool_definitions};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

#[derive(Debug, Serialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ToolsCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

/// Runs the MCP JSON-RPC 2.0 server for `target_host` over process `stdin`/`stdout`.
pub async fn serve_stdio(client: DaemonClient, target_host: String) -> Result<(), McpError> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    serve_reader_writer(BufReader::new(stdin), stdout, client, target_host).await
}

/// Runs the MCP JSON-RPC 2.0 loop over arbitrary async buffered reader and writer streams.
pub async fn serve_reader_writer<R, W>(
    mut reader: R,
    mut writer: W,
    client: DaemonClient,
    target_host: String,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcErrorObj {
                        code: -32700,
                        message: format!("parse error: {err}"),
                    }),
                };
                write_json_line(&mut writer, &resp).await?;
                continue;
            }
        };

        // Notifications have no `id` and must not emit a JSON-RPC response.
        let Some(req_id) = req.id.clone() else {
            debug!(method = %req.method, "received MCP notification");
            continue;
        };

        if req.jsonrpc.as_deref() != Some("2.0") {
            let resp = error_response(req_id, -32600, "invalid request: jsonrpc must be `2.0`");
            write_json_line(&mut writer, &resp).await?;
            continue;
        }

        let resp = dispatch_request(req_id, &req.method, req.params, &client, &target_host).await;
        write_json_line(&mut writer, &resp).await?;
    }
    Ok(())
}

async fn dispatch_request(
    id: Value,
    method: &str,
    params: Value,
    client: &DaemonClient,
    target_host: &str,
) -> JsonRpcResponse {
    match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "natmux-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "tools": tool_definitions()
            })),
            error: None,
        },
        "tools/call" => {
            let parsed: ToolsCallParams = match serde_json::from_value(params) {
                Ok(p) => p,
                Err(err) => {
                    return error_response(id, -32602, format!("invalid tools/call params: {err}"));
                }
            };
            match call_tool(client, target_host, &parsed.name, parsed.arguments).await {
                Ok(out) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": out.text
                        }],
                        "structuredContent": out.structured,
                        "isError": false
                    })),
                    error: None,
                },
                Err(McpError::UnknownTool(name)) => {
                    error_response(id, -32602, format!("unknown tool `{name}`"))
                }
                Err(err) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": err.to_string()
                        }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        other => error_response(id, -32601, format!("method `{other}` not found")),
    }
}

fn error_response(id: Value, code: i64, message: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcErrorObj {
            code,
            message: message.into(),
        }),
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &JsonRpcResponse,
) -> Result<(), McpError> {
    let mut encoded = serde_json::to_string(resp)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
