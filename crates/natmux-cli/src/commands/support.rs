//! `natmux support offer|join` and `natmux rendezvous serve` command handlers.

use std::io::{self, Write};
use std::net::SocketAddr;

use natmux_host::{run_reverse_support, spawn_background};
use natmux_net::{
    RendezvousServer, SupportInvite, is_short_code, parse_duration, rendezvous_get, rendezvous_put,
};
use natmux_proto::constants::{DEFAULT_SUPPORT_OFFER_TTL_SECS, DEFAULT_SUPPORT_SESSION_TTL_SECS};
use natmux_proto::wire::local_ipc::SupportOfferRequest;
use serde::Serialize;
use tokio::sync::watch;

use crate::cli::{
    RendezvousArgs, RendezvousCommand, SupportArgs, SupportCommand, SupportJoinArgs,
    SupportOfferArgs,
};
use crate::context::{Context, path_arg, wait_ready};
use crate::error::CliError;
use crate::output::emit;

/// Dispatches `natmux support` subcommands.
pub async fn run(ctx: &Context, args: SupportArgs) -> Result<i32, CliError> {
    match args.command {
        SupportCommand::Offer(offer) => run_offer(ctx, offer).await,
        SupportCommand::Join(join) => run_join(ctx, join).await,
    }
}

/// Dispatches `natmux rendezvous` subcommands.
pub async fn run_rendezvous(ctx: &Context, args: RendezvousArgs) -> Result<i32, CliError> {
    match args.command {
        RendezvousCommand::Serve(serve) => {
            let addr: SocketAddr = serve.listen.parse().map_err(|e| {
                CliError::InvalidArgument(format!(
                    "invalid --listen address `{}`: {e}",
                    serve.listen
                ))
            })?;
            let server = RendezvousServer::bind(addr).await?;
            let bound = server.local_addr();
            let (tx, rx) = watch::channel(false);
            let task = tokio::spawn(server.serve(rx));
            #[derive(Serialize)]
            struct Started<'a> {
                event: &'a str,
                listen: String,
            }
            emit(
                ctx.format,
                &Started {
                    event: "rendezvous_started",
                    listen: bound.to_string(),
                },
                format!("natmux rendezvous server listening on http://{bound}"),
            )?;
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
            let _ = task.await;
            Ok(0)
        }
    }
}

async fn ensure_daemon_for_offer(
    ctx: &Context,
    loopback: bool,
) -> Result<natmux_client::DaemonClient, CliError> {
    let client = natmux_client::DaemonClient::new(ctx.paths.clone());
    if client.daemon_status().await.is_ok() {
        return Ok(client);
    }
    if !loopback {
        return ctx.daemon().await;
    }
    let child_args = vec![
        "daemon".to_owned(),
        "--loopback".to_owned(),
        "--config-dir".to_owned(),
        path_arg(ctx.paths.dir()),
    ];
    let _pid = spawn_background(&ctx.background_spec(child_args)?)?;
    wait_ready(|| client.daemon_status()).await?;
    Ok(client)
}

async fn run_offer(ctx: &Context, args: SupportOfferArgs) -> Result<i32, CliError> {
    let role: natmux_proto::Role = args.role.into();
    let offer_ttl_secs = args
        .ttl
        .as_deref()
        .map(parse_duration)
        .transpose()?
        .map_or(DEFAULT_SUPPORT_OFFER_TTL_SECS, |d| d.as_secs().max(1));
    let session_ttl_secs = args
        .session_ttl
        .as_deref()
        .map(parse_duration)
        .transpose()?
        .map_or(Some(DEFAULT_SUPPORT_SESSION_TTL_SECS), |d| {
            Some(d.as_secs().max(1))
        });

    let daemon = ensure_daemon_for_offer(ctx, args.loopback).await?;
    let offer = daemon
        .support_offer_create(SupportOfferRequest {
            role: role.as_str().to_owned(),
            offer_ttl_secs,
            session_ttl_secs,
            label: args.label.clone(),
            alias: args.alias.clone(),
            relay_only: args.relay_only,
        })
        .await?;

    let rendezvous_url = args
        .rendezvous
        .clone()
        .or_else(|| std::env::var("NATMUX_RENDEZVOUS_URL").ok())
        .filter(|s| !s.trim().is_empty());
    if let Some(ref rv_url) = rendezvous_url {
        rendezvous_put(
            rv_url,
            &offer.short_code,
            offer.invite_token.as_bytes(),
            offer_ttl_secs,
        )
        .await?;
    }

    #[derive(Serialize)]
    struct OfferCreated<'a> {
        event: &'a str,
        offer_id: &'a str,
        short_code: &'a str,
        invite_token: &'a str,
        alias: &'a str,
        role: &'a str,
        expires_at_unix_secs: u64,
        rendezvous_url: Option<&'a str>,
    }

    emit(
        ctx.format,
        &OfferCreated {
            event: "offer_created",
            offer_id: &offer.offer_id,
            short_code: &offer.short_code,
            invite_token: &offer.invite_token,
            alias: &offer.alias,
            role: role.as_str(),
            expires_at_unix_secs: offer.expires_at_unix_secs,
            rendezvous_url: rendezvous_url.as_deref(),
        },
        format!(
            "Support offer created\n  Code:   {}\n  Alias:  {}\n  Role:   {}\n  Invite: {}",
            offer.short_code, offer.alias, role, offer.invite_token
        ),
    )?;
    let _ = io::stdout().flush();

    if args.no_wait {
        return Ok(0);
    }

    let connected = daemon
        .support_offer_wait(&offer.offer_id, offer_ttl_secs)
        .await?;

    #[derive(Serialize)]
    struct OfferConnected<'a> {
        event: &'a str,
        offer_id: &'a str,
        alias: &'a str,
        endpoint_id: &'a str,
        host_name: &'a str,
        role: &'a str,
        caps: &'a [String],
    }

    emit(
        ctx.format,
        &OfferConnected {
            event: "connected",
            offer_id: &connected.offer_id,
            alias: &connected.alias,
            endpoint_id: &connected.endpoint_id,
            host_name: &connected.host_name,
            role: &connected.role,
            caps: &connected.caps,
        },
        format!(
            "Support peer connected: {} ({}) as `{}` [role={}]",
            connected.host_name, connected.endpoint_id, connected.alias, connected.role
        ),
    )?;
    Ok(0)
}

async fn run_join(ctx: &Context, args: SupportJoinArgs) -> Result<i32, CliError> {
    let raw = args.code_or_invite.trim();
    let invite_token = if is_short_code(raw) {
        let rv_url = args
            .rendezvous
            .clone()
            .or_else(|| std::env::var("NATMUX_RENDEZVOUS_URL").ok())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                CliError::InvalidArgument(
                    "short code requires --rendezvous URL or NATMUX_RENDEZVOUS_URL".to_owned(),
                )
            })?;
        let bytes = rendezvous_get(&rv_url, raw, false).await?;
        String::from_utf8(bytes)
            .map_err(|_| {
                CliError::InvalidArgument("rendezvous returned invalid UTF-8 invite".to_owned())
            })?
    } else {
        raw.to_owned()
    };

    let invite = SupportInvite::decode(&invite_token)?;
    if !args.yes {
        println!(
            "Incoming support request:\n  Label:    {}\n  Operator: {}\n  Role:     {}\n  TTL:      {}\n  Storage:  Temporary only (never saved to acl.toml)",
            invite.label,
            invite.operator_endpoint_id,
            invite.role,
            invite
                .session_ttl_secs
                .map_or_else(|| "until closed".to_owned(), |s| format!("{s}s"))
        );
        print!("Allow temporary support connection? [y/N]: ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(|e| CliError::io("read consent confirmation", e))?;
        let norm = answer.trim().to_ascii_lowercase();
        if norm != "y" && norm != "yes" {
            println!("Support connection cancelled.");
            return Ok(0);
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let ctrl_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = ctrl_tx.send(true);
        }
    });

    #[derive(Serialize)]
    struct Joined<'a> {
        event: &'a str,
        operator_endpoint_id: String,
        role: &'a str,
        label: &'a str,
    }
    emit(
        ctx.format,
        &Joined {
            event: "support_joining",
            operator_endpoint_id: invite.operator_endpoint_id.to_string(),
            role: invite.role.as_str(),
            label: &invite.label,
        },
        format!(
            "Connecting temporary support session ({}) — press Ctrl+C to disconnect",
            invite.label
        ),
    )?;
    run_reverse_support(&ctx.paths, &invite, args.loopback, shutdown_rx).await?;
    Ok(0)
}
