//! MCP stdio JSON-RPC server command handler (`natmux mcp <host>`).

use crate::cli::McpArgs;
use crate::context::Context;
use crate::error::CliError;

/// Exposes remote host `exec` and `fs` capabilities as a stdio MCP JSON-RPC 2.0 server.
pub async fn run(ctx: &Context, args: McpArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    natmux_mcp::serve_stdio(client, args.host).await?;
    Ok(0)
}
