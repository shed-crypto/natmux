//! Remote PTY session listing and termination command (`natmux sessions <host>`).

use std::collections::BTreeMap;

use natmux_proto::StreamType;
use natmux_proto::wire::pty::{PtyFrame, PtyOpen};
use prost::Message;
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

#[derive(Debug, Serialize)]
struct KillSessionReport {
    ok: bool,
    host: String,
    session_id: String,
    message: String,
}

/// Queries active/detached PTY sessions on a paired remote host, or kills one when `--kill` is set.
pub async fn run(ctx: &Context, args: SessionsArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    if let Some(session_id) = args.kill {
        let open = PtyOpen {
            shell: String::new(),
            cols: 80,
            rows: 24,
            cwd: None,
            env: BTreeMap::new(),
            attach_session_id: Some(session_id.clone()),
            read_only: false,
            visible_on_host: false,
        };
        let (_accepted, mut stream) = client
            .open_stream(&args.host, StreamType::Pty, open.encode_to_vec())
            .await?;
        let close_bytes = PtyFrame::Close.encode_to_bytes()?;
        stream.send_encoded(&close_bytes).await?;
        let _ = stream.finish_write().await;
        let msg = format!("killed PTY session `{session_id}` on {}", args.host);
        emit(
            ctx.format,
            &KillSessionReport {
                ok: true,
                host: args.host,
                session_id,
                message: msg.clone(),
            },
            msg,
        )?;
        return Ok(0);
    }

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
