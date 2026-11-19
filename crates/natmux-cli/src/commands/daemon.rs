//! `natmux daemon` runtime and control handlers.

use natmux_client::{ClientDaemon, DaemonClient, DaemonOptions};
use natmux_host::spawn_background;
use natmux_net::parse_duration;
use serde::Serialize;

use crate::cli::{DaemonArgs, DaemonCommand};
use crate::context::{Context, path_arg, wait_ready};
use crate::error::CliError;
use crate::output::emit;

/// Dispatches a parsed `natmux daemon` invocation.
pub async fn run(ctx: &Context, args: DaemonArgs) -> Result<i32, CliError> {
    match args.command {
        Some(DaemonCommand::Status) => daemon_status(ctx).await,
        Some(DaemonCommand::Stop) => daemon_stop(ctx).await,
        None if args.background => spawn_detached_daemon(ctx, &args).await,
        None => run_foreground_daemon(ctx, &args).await,
    }
}

#[derive(Serialize)]
struct DaemonEvent<'a> {
    event: &'a str,
    pid: Option<u32>,
    client_endpoint_id: Option<String>,
}

async fn run_foreground_daemon(ctx: &Context, args: &DaemonArgs) -> Result<i32, CliError> {
    let idle_timeout = args
        .idle_timeout
        .as_deref()
        .map(parse_duration)
        .transpose()?;
    let mut handle = ClientDaemon::start_with_options(
        ctx.paths.clone(),
        DaemonOptions {
            idle_timeout,
            loopback: args.loopback,
            ..DaemonOptions::default()
        },
    )
    .await?;

    let endpoint_id = handle.client_endpoint_id().to_string();
    emit(
        ctx.format,
        &DaemonEvent {
            event: "started",
            pid: None,
            client_endpoint_id: Some(endpoint_id.clone()),
        },
        format!("natmux daemon started (client endpoint {endpoint_id})"),
    )?;

    // The handle owns the task join state, so interruption is routed through the daemon's own
    // local IPC shutdown request instead of racing a second borrow of the handle.
    let client = DaemonClient::new(ctx.paths.clone());
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = client.shutdown().await;
        }
    });
    handle.wait().await?;
    Ok(0)
}

async fn spawn_detached_daemon(ctx: &Context, args: &DaemonArgs) -> Result<i32, CliError> {
    let client = DaemonClient::new(ctx.paths.clone());
    if client.daemon_status().await.is_ok() {
        emit(
            ctx.format,
            &DaemonEvent {
                event: "already_running",
                pid: None,
                client_endpoint_id: None,
            },
            "natmux daemon is already running",
        )?;
        return Ok(0);
    }

    let mut child_args = vec!["daemon".to_owned()];
    if args.loopback {
        child_args.push("--loopback".to_owned());
    }
    if let Some(idle) = &args.idle_timeout {
        child_args.push("--idle-timeout".to_owned());
        child_args.push(idle.clone());
    }
    child_args.push("--config-dir".to_owned());
    child_args.push(path_arg(ctx.paths.dir()));

    let pid = spawn_background(&ctx.background_spec(child_args)?)?;
    let status = wait_ready(|| client.daemon_status()).await?;
    emit(
        ctx.format,
        &DaemonEvent {
            event: "started",
            pid: Some(pid),
            client_endpoint_id: Some(status.client_endpoint_id),
        },
        format!("natmux daemon started in background (pid {pid})"),
    )?;
    Ok(0)
}

#[derive(Serialize)]
struct DaemonStatusReport {
    running: bool,
    client_endpoint_id: Option<String>,
    uptime_secs: Option<u64>,
}

async fn daemon_status(ctx: &Context) -> Result<i32, CliError> {
    let client = DaemonClient::new(ctx.paths.clone());
    match client.daemon_status().await {
        Ok(status) => {
            emit(
                ctx.format,
                &DaemonStatusReport {
                    running: true,
                    client_endpoint_id: Some(status.client_endpoint_id.clone()),
                    uptime_secs: Some(status.uptime_secs),
                },
                format!(
                    "daemon running (client endpoint {}, uptime {}s)",
                    status.client_endpoint_id, status.uptime_secs
                ),
            )?;
            Ok(0)
        }
        Err(_) => {
            emit(
                ctx.format,
                &DaemonStatusReport {
                    running: false,
                    client_endpoint_id: None,
                    uptime_secs: None,
                },
                "daemon is not running",
            )?;
            Ok(1)
        }
    }
}

#[derive(Serialize)]
struct DaemonStopReport {
    stopped: bool,
}

async fn daemon_stop(ctx: &Context) -> Result<i32, CliError> {
    let client = DaemonClient::new(ctx.paths.clone());
    let was_running = client.daemon_status().await.is_ok();
    if was_running {
        client.shutdown().await?;
    }
    emit(
        ctx.format,
        &DaemonStopReport {
            stopped: was_running,
        },
        if was_running {
            "daemon stopping"
        } else {
            "daemon is not running"
        },
    )?;
    Ok(0)
}
