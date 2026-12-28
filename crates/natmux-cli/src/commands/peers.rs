//! `natmux pair`, `peers`, `rename`, `forget`, and `status` handlers backed by the client daemon.

use natmux_proto::wire::local_ipc::{DaemonStatusResponse, ListPeersResponse};
use serde::Serialize;

use crate::cli::{
    ForgetArgs, PairArgs, PeersArgs, PeersCommand, RenameArgs, StatusArgs, UpgradeArgs,
};
use crate::commands::host::read_password_prompt;
use crate::context::Context;
use crate::error::CliError;
use crate::output::emit;

/// Pairs with a host using a one-time ticket or endpoint ID + password and saves a local alias.
pub async fn pair(ctx: &Context, args: PairArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    let paired = if let Some(ticket) = args.ticket {
        client.pair(&ticket, args.name.as_deref()).await?
    } else if let Some(endpoint_id) = args.id {
        let password = match args.password {
            Some(pw) if !pw.is_empty() => pw,
            Some(_) | None => {
                if ctx.format == crate::output::OutputFormat::Json {
                    return Err(CliError::InvalidArgument(
                        "missing --password for `pair --id` in --json mode".to_owned(),
                    ));
                }
                read_password_prompt("Host password: ")?
            }
        };
        client
            .pair_by_password(
                &endpoint_id,
                &password,
                args.name.as_deref(),
                args.relay.as_deref(),
                args.addrs,
            )
            .await?
    } else {
        return Err(CliError::InvalidArgument(
            "provide either a `natmux1...` pairing ticket or `--id <ENDPOINT_ID>`".to_owned(),
        ));
    };
    emit(
        ctx.format,
        &PairReport {
            name: &paired.name,
            endpoint_id: &paired.endpoint_id,
            host_name: &paired.host_name,
        },
        format!(
            "paired with `{}` (host name {}, endpoint {})",
            paired.name, paired.host_name, paired.endpoint_id
        ),
    )?;
    Ok(0)
}

#[derive(Serialize)]
struct PairReport<'a> {
    name: &'a str,
    endpoint_id: &'a str,
    host_name: &'a str,
}

/// Lists saved hosts or applies a `peers` subcommand.
pub async fn peers(ctx: &Context, args: PeersArgs) -> Result<i32, CliError> {
    match args.command {
        None => list(ctx).await?,
        Some(PeersCommand::SetAddr {
            name,
            relay,
            clear_relay,
            addrs,
        }) => {
            let effective_relay = if clear_relay {
                Some(String::new())
            } else {
                relay
            };
            set_addr(ctx, &name, effective_relay, addrs).await?;
        }
    }
    Ok(0)
}

#[derive(Serialize)]
struct SavedRow {
    name: String,
    endpoint_id: String,
    relay_url: Option<String>,
    direct_addrs: Vec<String>,
    connected: bool,
}

#[derive(Serialize)]
struct DiscoveredRow {
    endpoint_id: String,
    addrs: Vec<String>,
}

#[derive(Serialize)]
struct PeersReport {
    saved: Vec<SavedRow>,
    discovered: Vec<DiscoveredRow>,
}

impl From<ListPeersResponse> for PeersReport {
    fn from(value: ListPeersResponse) -> Self {
        Self {
            saved: value
                .saved
                .into_iter()
                .map(|p| SavedRow {
                    name: p.name,
                    endpoint_id: p.endpoint_id,
                    relay_url: p.relay_url,
                    direct_addrs: p.direct_addrs,
                    connected: p.connected,
                })
                .collect(),
            discovered: value
                .discovered
                .into_iter()
                .map(|p| DiscoveredRow {
                    endpoint_id: p.endpoint_id,
                    addrs: p.addrs,
                })
                .collect(),
        }
    }
}

impl PeersReport {
    fn render(&self) -> String {
        if self.saved.is_empty() && self.discovered.is_empty() {
            return "no saved hosts".to_owned();
        }
        let mut lines = Vec::new();
        if !self.saved.is_empty() {
            lines.push("NAME\tCONNECTED\tRELAY\tADDRS\tENDPOINT".to_owned());
            for p in &self.saved {
                lines.push(format!(
                    "{}\t{}\t{}\t{}\t{}",
                    p.name,
                    p.connected,
                    p.relay_url.as_deref().unwrap_or("-"),
                    if p.direct_addrs.is_empty() {
                        "-".to_owned()
                    } else {
                        p.direct_addrs.join(",")
                    },
                    p.endpoint_id
                ));
            }
        }
        if !self.discovered.is_empty() {
            lines.push("DISCOVERED ON LAN".to_owned());
            for p in &self.discovered {
                lines.push(format!("{}\t{}", p.endpoint_id, p.addrs.join(",")));
            }
        }
        lines.join("\n")
    }
}

async fn fetch_peers(ctx: &Context) -> Result<PeersReport, CliError> {
    let client = ctx.daemon().await?;
    Ok(client.list_peers(true).await?.into())
}

async fn list(ctx: &Context) -> Result<(), CliError> {
    let report = fetch_peers(ctx).await?;
    emit(ctx.format, &report, report.render())
}

#[derive(Serialize)]
struct UpdateReport<'a> {
    ok: bool,
    message: &'a str,
}

/// Replaces relay and direct address hints; omitted values keep their stored counterpart
/// because the daemon request overwrites both fields at once.
async fn set_addr(
    ctx: &Context,
    name: &str,
    relay: Option<String>,
    addrs: Vec<String>,
) -> Result<(), CliError> {
    if relay.is_none() && addrs.is_empty() {
        return Err(CliError::InvalidArgument(
            "provide at least one of --relay or --addr".to_owned(),
        ));
    }
    let client = ctx.daemon().await?;
    let current = client
        .list_peers(false)
        .await?
        .saved
        .into_iter()
        .find(|p| p.name == name)
        .ok_or_else(|| CliError::InvalidArgument(format!("saved host `{name}` not found")))?;

    let relay_url = relay.or(current.relay_url);
    let direct_addrs = if addrs.is_empty() {
        current.direct_addrs
    } else {
        addrs
    };
    client
        .set_addr(name, relay_url.as_deref(), direct_addrs)
        .await?;

    let message = format!("updated addresses for `{name}`");
    emit(
        ctx.format,
        &UpdateReport {
            ok: true,
            message: &message,
        },
        &message,
    )
}

/// Renames a saved host alias.
pub async fn rename(ctx: &Context, args: RenameArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    client.rename(&args.old, &args.new).await?;
    let message = format!("renamed `{}` to `{}`", args.old, args.new);
    emit(
        ctx.format,
        &UpdateReport {
            ok: true,
            message: &message,
        },
        &message,
    )?;
    Ok(0)
}

/// Removes a saved host.
pub async fn forget(ctx: &Context, args: ForgetArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    client.forget(&args.name).await?;
    let message = format!("forgot `{}`", args.name);
    emit(
        ctx.format,
        &UpdateReport {
            ok: true,
            message: &message,
        },
        &message,
    )?;
    Ok(0)
}

#[derive(Serialize)]
struct StatusReport {
    name: String,
    endpoint_id: String,
    connected: bool,
    path: String,
    rtt_ms: Option<u64>,
    relay_url: Option<String>,
    direct_addrs: Vec<String>,
    client_endpoint_id: String,
    daemon_uptime_secs: u64,
}

impl StatusReport {
    fn from_response(resp: DaemonStatusResponse) -> Result<Self, CliError> {
        let peer = resp.peer.ok_or_else(|| {
            CliError::TransportAuth("daemon returned no peer status for the requested host".into())
        })?;
        Ok(Self {
            name: peer.name,
            endpoint_id: peer.endpoint_id,
            connected: peer.connected,
            path: peer.path_kind,
            rtt_ms: peer.rtt_ms,
            relay_url: peer.relay_url,
            direct_addrs: peer.direct_addrs,
            client_endpoint_id: resp.client_endpoint_id,
            daemon_uptime_secs: resp.uptime_secs,
        })
    }

    fn render(&self) -> String {
        format!(
            "host {} ({})\nconnected: {}\npath: {}\nrtt: {}\nrelay: {}\ndirect addrs: {}",
            self.name,
            self.endpoint_id,
            self.connected,
            self.path,
            self.rtt_ms
                .map_or_else(|| "n/a".to_owned(), |ms| format!("{ms} ms")),
            self.relay_url.as_deref().unwrap_or("-"),
            if self.direct_addrs.is_empty() {
                "-".to_owned()
            } else {
                self.direct_addrs.join(", ")
            }
        )
    }
}

/// Connects (lazily) to a saved host and reports path kind, latency, and address hints.
pub async fn status(ctx: &Context, args: StatusArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    let resp = match args.timeout.as_deref() {
        Some(raw) => {
            let dur = natmux_net::parse_duration(raw)?;
            tokio::time::timeout(dur, client.status(&args.host))
                .await
                .map_err(|_| CliError::Client(natmux_client::ClientError::Timeout(dur)))??
        }
        None => client.status(&args.host).await?,
    };
    let report = StatusReport::from_response(resp)?;
    emit(ctx.format, &report, report.render())?;
    Ok(0)
}

/// Remotely upgrades a paired admin host binary with automatic rollback on failure.
pub async fn upgrade(ctx: &Context, args: UpgradeArgs) -> Result<i32, CliError> {
    let client = ctx.daemon().await?;
    let resp = client
        .upgrade_host(
            &args.host,
            args.binary_path,
            !args.no_confirm,
            args.timeout_secs,
            args.force,
        )
        .await?;
    #[derive(Serialize)]
    struct UpgradeOut {
        previous_version: String,
        new_version: String,
        rolled_back: bool,
        detail: String,
    }
    let out = UpgradeOut {
        previous_version: resp.previous_version,
        new_version: resp.new_version,
        rolled_back: resp.rolled_back,
        detail: resp.detail.clone(),
    };
    emit(ctx.format, &out, resp.detail)?;
    Ok(if resp.rolled_back { 1 } else { 0 })
}
