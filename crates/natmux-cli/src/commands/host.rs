//! `natmux host` lifecycle, pairing, and ACL management handlers.

use std::io::{IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use natmux_host::{
    ApplyUpgradeArgs, AutostartSpec, AutostartTarget, HostRuntime, LocalAttachedPtyStream,
    default_service_config_dir, disable_autostart, enable_autostart, host_attach_pty,
    host_clear_password, host_peers_list, host_pending_confirmations, host_respond_confirmation,
    host_revoke_peer, host_set_password, host_set_peer_role, host_stop, install_service,
    query_service_status, run_apply_upgrade, run_service_main, spawn_background, uninstall_service,
};
use natmux_net::{EndpointConfig, init_host_state, parse_duration, render_qr_compact};
use natmux_proto::constants::{MAX_PTY_FRAME, PAIR_TTL_SECS};
use natmux_proto::wire::local_ipc::{
    ConfirmationKind, HostPeersListRequest, LocalRequest, local_request,
};
use natmux_proto::wire::pty::{PtyFrame, PtyResize};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::cli::{
    HostApplyUpgradeArgs, HostArgs, HostAttachArgs, HostAutostartCommand, HostCommand,
    HostPairArgs, HostPeersCommand, HostServiceCommand, HostSetPasswordArgs, HostStartArgs,
};
use crate::commands::shell::{
    DetachDetector, RawTerminalGuard, ShellInputEvent, initial_terminal_size,
    spawn_crossterm_reader, spawn_piped_stdin_reader,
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
        HostCommand::SetPassword(pw) => set_password_host(ctx, pw).await?,
        HostCommand::ClearPassword => clear_password_host(ctx).await?,
        HostCommand::Attach(attach) => return attach_host_pty(ctx, attach).await,
        HostCommand::Approve => approve_host(ctx).await?,
        HostCommand::Peers(peers) => match peers.command {
            HostPeersCommand::List => list_peers(ctx).await?,
            HostPeersCommand::Revoke { name } => revoke_peer(ctx, &name).await?,
            HostPeersCommand::SetRole { name, role } => {
                set_role(ctx, &name, role.into()).await?;
            }
        },
        HostCommand::ApplyUpgrade(apply) => apply_upgrade_host(ctx, apply).await?,
        HostCommand::Service(svc) => run_service_cmd(ctx, svc.command)?,
        HostCommand::InstallVdd => {
            let probe = tokio::task::spawn_blocking(
                natmux_host::screen::virtual_display::install_virtual_display_driver,
            )
            .await
            .map_err(|e| natmux_host::HostError::Io {
                context: "install-vdd".to_owned(),
                source: std::io::Error::other(format!("task failed: {e}")),
            })?
            .map_err(|e| natmux_host::HostError::Io {
                context: "install-vdd".to_owned(),
                source: std::io::Error::other(e),
            })?;
            println!(
                "Parsec VDD installed: {}",
                probe.driver_name.as_deref().unwrap_or("IddCx")
            );
        }
        HostCommand::UninstallVdd => {
            let msg = tokio::task::spawn_blocking(
                natmux_host::screen::virtual_display::uninstall_virtual_display_driver,
            )
            .await
            .map_err(|e| natmux_host::HostError::Io {
                context: "uninstall-vdd".to_owned(),
                source: std::io::Error::other(format!("task failed: {e}")),
            })?
            .map_err(|e| natmux_host::HostError::Io {
                context: "uninstall-vdd".to_owned(),
                source: std::io::Error::other(e),
            })?;
            emit(
                ctx.format,
                &MessageResult {
                    ok: true,
                    message: msg.clone(),
                },
                msg,
            )?;
        }
    }
    Ok(0)
}

fn run_service_cmd(ctx: &Context, cmd: HostServiceCommand) -> Result<(), CliError> {
    let svc_cfg = if ctx.paths.dir() != natmux_net::ConfigPaths::resolve()?.dir() {
        ctx.paths.dir().to_path_buf()
    } else {
        default_service_config_dir()
    };
    match cmd {
        HostServiceCommand::Install { migrate_from } => {
            let exe = current_exe()?;
            let src = migrate_from.unwrap_or_else(|| ctx.paths.dir().to_path_buf());
            let msg = install_service(&exe, &svc_cfg, Some(&src))?;
            emit(
                ctx.format,
                &serde_json::json!({ "status": "installed", "message": msg }),
                msg,
            )?;
        }
        HostServiceCommand::Uninstall => {
            let msg = uninstall_service()?;
            emit(
                ctx.format,
                &serde_json::json!({ "status": "uninstalled", "message": msg }),
                msg,
            )?;
        }
        HostServiceCommand::Status => {
            let st = query_service_status(&svc_cfg)?;
            let human = format!(
                "service: {} (installed={}, running={}, config={})",
                st.state,
                st.installed,
                st.running,
                st.config_dir.display()
            );
            emit(ctx.format, &st, human)?;
        }
        HostServiceCommand::Run => {
            run_service_main(ctx.paths.dir().to_path_buf())?;
        }
    }
    Ok(())
}

async fn apply_upgrade_host(ctx: &Context, args: HostApplyUpgradeArgs) -> Result<(), CliError> {
    run_apply_upgrade(ApplyUpgradeArgs {
        config_dir: ctx.paths.dir().to_path_buf(),
        target: args.target,
        staged: args.staged,
        backup: args.backup,
        old_pid: args.old_pid,
        expected_version: args.expected_version,
        ipc_timeout_secs: args.ipc_timeout_secs,
        confirm_timeout_secs: args.confirm_timeout_secs,
        require_client_confirm: args.require_client_confirm,
    })
    .await?;
    Ok(())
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
        HostRuntime::start_from_paths(&ctx.paths)
            .await?
            .with_tray(cfg!(windows))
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

async fn approve_host(ctx: &Context) -> Result<(), CliError> {
    use std::collections::HashSet;
    use tokio::io::AsyncBufReadExt;

    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "natmux host approve active (waiting for prompts; press Ctrl+C to exit)"
    );

    let mut seen = HashSet::new();
    let mut stdin_lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();

    loop {
        let items = host_pending_confirmations(&ctx.paths).await?;
        for item in items {
            if !seen.insert(item.id.clone()) {
                continue;
            }
            let kind_str = match ConfirmationKind::try_from(item.kind) {
                Ok(ConfirmationKind::Connect) => "connect",
                Ok(ConfirmationKind::ExecCommand) => "exec",
                _ => "action",
            };
            let _ = writeln!(
                stderr,
                "\n[{}] Peer `{}` ({}) requests approval{}",
                kind_str,
                item.peer_name,
                item.peer_id,
                if item.detail.is_empty() {
                    String::new()
                } else {
                    format!(": {}", item.detail)
                }
            );
            let _ = write!(stderr, "Allow? [y/N]: ");
            let _ = stderr.flush();

            let allow = match stdin_lines.next_line().await {
                Ok(Some(line)) => matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
                _ => false,
            };
            host_respond_confirmation(&ctx.paths, &item.id, allow).await?;
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(std::time::Duration::from_millis(400)) => {}
        }
    }
    Ok(())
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

    let session_ttl_secs = match args.session_ttl.as_deref() {
        Some(raw) => {
            let secs = parse_duration(raw)?.as_secs();
            if secs == 0 {
                return Err(CliError::InvalidArgument(
                    "session ttl must be at least one second".to_owned(),
                ));
            }
            Some(secs)
        }
        None => None,
    };

    let response = natmux_host::host_pair_with_options(
        &ctx.paths,
        args.role.into(),
        Some(ttl_secs),
        args.ephemeral,
        session_ttl_secs,
    )
    .await?;
    let text = if args.no_qr {
        format!(
            "{}\nRole: {} (single use, expires in {ttl_secs}s)\nPair on the client with: natmux pair {}",
            response.ticket, response.role, response.ticket
        )
    } else {
        format!(
            "{}\n{}\nRole: {} (single use, expires in {ttl_secs}s)\nPair on the client with: natmux pair {}",
            render_qr_compact(&response.ticket)?,
            response.ticket,
            response.role,
            response.ticket
        )
    };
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

async fn set_password_host(ctx: &Context, args: HostSetPasswordArgs) -> Result<(), CliError> {
    let password = match args.password {
        Some(pw) if !pw.is_empty() => pw,
        _ => read_password_prompt("New host password: ")?,
    };
    if password.chars().count() < 8 {
        return Err(CliError::InvalidArgument(
            "host password must be at least 8 characters".to_owned(),
        ));
    }
    let message = host_set_password(&ctx.paths, &password, args.role.into()).await?;
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.clone(),
        },
        message,
    )
}

async fn clear_password_host(ctx: &Context) -> Result<(), CliError> {
    let message = host_clear_password(&ctx.paths).await?;
    emit(
        ctx.format,
        &MessageResult {
            ok: true,
            message: message.clone(),
        },
        message,
    )
}

pub(crate) fn read_password_prompt(prompt: &str) -> Result<String, CliError> {
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::io("read password input", e))?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
    if trimmed.is_empty() {
        return Err(CliError::InvalidArgument(
            "password must not be empty".to_owned(),
        ));
    }
    Ok(trimmed)
}

async fn attach_host_pty(ctx: &Context, args: HostAttachArgs) -> Result<i32, CliError> {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (cols, rows) = initial_terminal_size(is_tty);
    let mut stream = host_attach_pty(
        &ctx.paths,
        &args.id,
        u32::from(cols),
        u32::from(rows),
        args.read_only,
    )
    .await?;

    let _raw_guard = RawTerminalGuard::enter(is_tty)?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = mpsc::channel::<ShellInputEvent>(64);
    if is_tty {
        spawn_crossterm_reader(input_tx, Arc::clone(&stop_flag));
    } else {
        spawn_piped_stdin_reader(input_tx);
    }

    let mut stdout = tokio::io::stdout();
    if let Some(snap) = stream.snapshot.take()
        && !snap.screen_ansi.is_empty()
    {
        stdout
            .write_all(&snap.screen_ansi)
            .await
            .map_err(|e| CliError::io("write initial PTY snapshot", e))?;
        stdout
            .flush()
            .await
            .map_err(|e| CliError::io("flush initial PTY snapshot", e))?;
    }

    let res = bridge_local_attached(&mut stream, input_rx, &mut stdout, args.read_only).await;
    stop_flag.store(true, Ordering::Release);
    res
}

async fn bridge_local_attached<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut LocalAttachedPtyStream,
    mut input_rx: mpsc::Receiver<ShellInputEvent>,
    output: &mut W,
    read_only: bool,
) -> Result<i32, CliError> {
    let mut detector = DetachDetector::new();
    let mut input_open = true;

    loop {
        tokio::select! {
            biased;

            inbound = stream.recv_frame() => {
                match inbound? {
                    Some(PtyFrame::Data(data)) => {
                        if !data.is_empty() {
                            output
                                .write_all(&data)
                                .await
                                .map_err(|e| CliError::io("write attached terminal output", e))?;
                            output
                                .flush()
                                .await
                                .map_err(|e| CliError::io("flush attached terminal output", e))?;
                        }
                    }
                    Some(PtyFrame::Exit(exit)) => return Ok(exit.code),
                    Some(PtyFrame::Close) | None => return Ok(0),
                    Some(_) => {}
                }
            }

            maybe_ev = input_rx.recv(), if input_open => {
                match maybe_ev {
                    Some(ShellInputEvent::Data(bytes)) => {
                        let outcome = detector.feed(&bytes);
                        if !read_only && !outcome.forward.is_empty() {
                            for chunk in outcome.forward.chunks(MAX_PTY_FRAME) {
                                stream
                                    .send_frame(&PtyFrame::Data(Bytes::copy_from_slice(chunk)))
                                    .await?;
                            }
                        }
                        if outcome.detach {
                            let _ = stream.send_frame(&PtyFrame::Detach).await;
                            return Ok(0);
                        }
                    }
                    Some(ShellInputEvent::Resize { cols, rows }) => {
                        if !read_only && cols > 0 && rows > 0 {
                            stream
                                .send_frame(&PtyFrame::Resize(PtyResize {
                                    cols: u32::from(cols),
                                    rows: u32::from(rows),
                                }))
                                .await?;
                        }
                    }
                    Some(ShellInputEvent::Eof) | None => {
                        input_open = false;
                    }
                }
            }
        }
    }
}
