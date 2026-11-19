//! `natmux host` lifecycle, pairing, and ACL management handlers.

use natmux_host::{
    AutostartSpec, AutostartTarget, HostRuntime, disable_autostart, enable_autostart, host_pair,
    host_peers_list, host_revoke_peer, host_set_peer_role, host_stop, spawn_background,
};
use natmux_net::{EndpointConfig, init_host_state, parse_duration, render_qr_ascii};
use natmux_proto::constants::PAIR_TTL_SECS;
use natmux_proto::wire::local_ipc::LocalRequest;
use natmux_proto::wire::local_ipc::{HostPeersListRequest, local_request};
use serde::Serialize;

use crate::cli::{
    HostArgs, HostAutostartCommand, HostCommand, HostPairArgs, HostPeersCommand, HostStartArgs,
};
use crate::context::{Context, current_exe, path_arg, wait_ready};
use crate::error::CliError;
use crate::output::emit;

/// Dispatches a parsed `natmux host` subcommand.
pub async fn run(ctx: &Context, args: HostArgs) -> Result<i32, CliError> {
    match args.command {
        HostCommand::Start(start) => start_host(ctx, start).await?,
        HostCommand::Stop => stop_host(ctx).await?,
        HostCommand::Autostart(auto) => match auto.command {
            HostAutostartCommand::Enable => set_autostart(ctx, true)?,
            HostAutostartCommand::Disable => set_autostart(ctx, false)?,
        },
        HostCommand::Pair(pair) => pair_host(ctx, pair).await?,
        HostCommand::Peers(peers) => match peers.command {
            HostPeersCommand::List => list_peers(ctx).await?,
            HostPeersCommand::Revoke { name } => revoke_peer(ctx, &name).await?,
            HostPeersCommand::SetRole { name, role } => {
                set_role(ctx, &name, role.into()).await?;
            }
        },
    }
    Ok(0)
}

#[derive(Serialize)]
struct StartedEvent<'a> {
    event: &'a str,
    pid: Option<u32>,
    endpoint_id: Option<String>,
    ipc_endpoint: Option<String>,
}

async fn start_host(ctx: &Context, args: HostStartArgs) -> Result<(), CliError> {
    if args.background {
        return spawn_detached_host(ctx, args.loopback).await;
    }
    run_foreground_host(ctx, args.loopback).await
}

async fn run_foreground_host(ctx: &Context, loopback: bool) -> Result<(), CliError> {
    let runtime = if loopback {
        let state = init_host_state(&ctx.paths)?;
        let endpoint_cfg = EndpointConfig::loopback(state.secret_key.clone());
        HostRuntime::bind(state, endpoint_cfg).await?
    } else {
        HostRuntime::start_from_paths(&ctx.paths).await?
    };

    let endpoint_id = runtime.endpoint().id().to_string();
    let ipc_endpoint = runtime.ipc_endpoint().map(ToString::to_string);
    emit(
        ctx.format,
        &StartedEvent {
            event: "started",
            pid: None,
            endpoint_id: Some(endpoint_id.clone()),
            ipc_endpoint: ipc_endpoint.clone(),
        },
        format!(
            "natmux host started (endpoint {endpoint_id}, ipc {})",
            ipc_endpoint.as_deref().unwrap_or("none")
        ),
    )?;

    let shutdown = runtime.shutdown_handle();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown.shutdown();
        }
    });
    runtime.run().await?;
    Ok(())
}

async fn spawn_detached_host(ctx: &Context, loopback: bool) -> Result<(), CliError> {
    let mut args = vec!["host".to_owned(), "start".to_owned()];
    if loopback {
        args.push("--loopback".to_owned());
    }
    args.push("--config-dir".to_owned());
    args.push(path_arg(ctx.paths.dir()));

    let pid = spawn_background(&ctx.background_spec(args)?)?;
    let paths = ctx.paths.clone();
    wait_ready(|| {
        let paths = paths.clone();
        async move {
            natmux_host::send_host_request(
                &paths,
                LocalRequest::new(local_request::Kind::HostPeersList(HostPeersListRequest {})),
            )
            .await
        }
    })
    .await?;

    emit(
        ctx.format,
        &StartedEvent {
            event: "started",
            pid: Some(pid),
            endpoint_id: None,
            ipc_endpoint: None,
        },
        format!("natmux host started in background (pid {pid})"),
    )
}

#[derive(Serialize)]
struct MessageResult {
    ok: bool,
    message: String,
}

async fn stop_host(ctx: &Context) -> Result<(), CliError> {
    let message = host_stop(&ctx.paths).await?;
    let message = if message.is_empty() {
        "host stopping".to_owned()
    } else {
        message
    };
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.clone(),
        },
        message,
    )
}

fn set_autostart(ctx: &Context, enable: bool) -> Result<(), CliError> {
    let target = AutostartTarget::default_for_os()?;
    let message = if enable {
        let spec = AutostartSpec::for_host(current_exe()?, ctx.config_dir_override.as_deref());
        enable_autostart(&spec, &target)?;
        "host autostart enabled"
    } else {
        disable_autostart(&target)?;
        "host autostart disabled"
    };
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.to_owned(),
        },
        message,
    )
}

#[derive(Serialize)]
struct PairTicket {
    ticket: String,
    role: String,
    expires_at_unix_secs: u64,
}

async fn pair_host(ctx: &Context, args: HostPairArgs) -> Result<(), CliError> {
    let ttl_secs = match args.ttl.as_deref() {
        Some(raw) => {
            let secs = parse_duration(raw)?.as_secs();
            if secs == 0 {
                return Err(CliError::InvalidArgument(
                    "pairing ttl must be at least one second".to_owned(),
                ));
            }
            secs
        }
        None => PAIR_TTL_SECS,
    };

    let response = host_pair(&ctx.paths, args.role.into(), Some(ttl_secs)).await?;
    let text = format!(
        "{}\n{}\nRole: {} (single use, expires in {ttl_secs}s)\nPair on the client with: natmux pair {}",
        render_qr_ascii(&response.ticket)?,
        response.ticket,
        response.role,
        response.ticket
    );
    emit(
        ctx.format,
        &PairTicket {
            ticket: response.ticket,
            role: response.role,
            expires_at_unix_secs: response.expires_at_unix_secs,
        },
        text,
    )
}

#[derive(Serialize)]
struct PeerRow {
    name: String,
    endpoint_id: String,
    role: String,
    connected: bool,
}

async fn list_peers(ctx: &Context) -> Result<(), CliError> {
    let rows: Vec<PeerRow> = host_peers_list(&ctx.paths)
        .await?
        .into_iter()
        .map(|p| PeerRow {
            name: p.name,
            endpoint_id: p.endpoint_id,
            role: p.role,
            connected: p.connected,
        })
        .collect();

    let mut text = String::from("NAME\tROLE\tCONNECTED\tENDPOINT");
    for row in &rows {
        text.push_str(&format!(
            "\n{}\t{}\t{}\t{}",
            row.name, row.role, row.connected, row.endpoint_id
        ));
    }
    if rows.is_empty() {
        text = "no authorized peers".to_owned();
    }
    emit(ctx.format, &rows, text)
}

async fn revoke_peer(ctx: &Context, name: &str) -> Result<(), CliError> {
    let message = host_revoke_peer(&ctx.paths, name).await?;
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.clone(),
        },
        message,
    )
}

async fn set_role(ctx: &Context, name: &str, role: natmux_proto::Role) -> Result<(), CliError> {
    let message = host_set_peer_role(&ctx.paths, name, role).await?;
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.clone(),
        },
        message,
    )
}
