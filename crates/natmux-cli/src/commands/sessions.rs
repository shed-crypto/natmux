//! Remote PTY session listing command (`natmux sessions <host>`).

use serde::Serialize;

use crate::cli::SessionsArgs;
use crate::context::Context;
use crate::error::CliError;
use crate::output::emit;

#[derive(Debug, Serialize)]
struct SessionSummary {
    session_id: String,
    profile: String,
    cols: u32,
    rows: u32,
    attached_clients: u32,
    detached_since_unix_ms: Option<u64>,
}

/// Queries active and detached PTY sessions on a paired remote host.
pub async fn run(ctx: &Context, args: SessionsArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    let list = client.remote_sessions_list(&args.host).await?;

    let summaries: Vec<SessionSummary> = list
        .sessions
        .into_iter()
        .map(|s| SessionSummary {
            session_id: s.session_id,
            profile: s.profile,
            cols: s.cols,
            rows: s.rows,
            attached_clients: s.attached_clients,
            detached_since_unix_ms: s.detached_since_unix_ms,
        })
        .collect();

    let text = if summaries.is_empty() {
        format!("no active PTY sessions on {}", args.host)
    } else {
        summaries
            .iter()
            .map(|s| {
                let state = match s.detached_since_unix_ms {
                    Some(ts) => format!("detached_since_ms={ts}"),
                    None => format!("attached={}", s.attached_clients),
                };
                format!(
                    "{}\t{}\t{}x{}\t{}",
                    s.session_id, s.profile, s.cols, s.rows, state
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    emit(ctx.format, &summaries, text)?;
    Ok(0)
}
