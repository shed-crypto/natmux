//! `natmux account` personal master key initialization, login, status, and logout handlers.

use natmux_client::{ClientError, DaemonClient};
use natmux_net::{ConfigPaths, PeersStore, PersonalAccount};
use serde::Serialize;

use crate::cli::{AccountArgs, AccountCommand};
use crate::context::Context;
use crate::error::CliError;
use crate::output::emit;

#[derive(Serialize)]
struct AccountStatusReport {
    initialized: bool,
    account_id: Option<String>,
    key_token: Option<String>,
    synced_peers: u32,
}

#[derive(Serialize)]
struct LogoutReport {
    ok: bool,
    message: String,
}

/// Dispatches a parsed `natmux account` subcommand.
pub async fn run(ctx: &Context, args: AccountArgs) -> Result<i32, CliError> {
    match args.command {
        AccountCommand::Init => init_account(ctx).await?,
        AccountCommand::Login { key } => login_account(ctx, &key.join(" ")).await?,
        AccountCommand::Status => status_account(ctx).await?,
        AccountCommand::Logout => logout_account(ctx).await?,
    }
    Ok(0)
}

async fn init_account(ctx: &Context) -> Result<(), CliError> {
    let daemon = DaemonClient::new(ctx.paths.clone());
    let report = match daemon.account_init().await {
        Ok(resp) => AccountStatusReport {
            initialized: resp.initialized,
            account_id: resp.account_id,
            key_token: resp.key_token,
            synced_peers: resp.synced_peers,
        },
        Err(err) if is_daemon_offline(&err) => {
            let (account, token) = PersonalAccount::init(&ctx.paths)?;
            AccountStatusReport {
                initialized: true,
                account_id: Some(account.account_id().to_string()),
                key_token: Some(token),
                synced_peers: count_synced_offline(&ctx.paths)?,
            }
        }
        Err(err) => return Err(err.into()),
    };

    let id = report.account_id.as_deref().unwrap_or("-");
    let tok = report.key_token.as_deref().unwrap_or("-");
    let text = format!(
        "account initialized\naccount id: {id}\nbackup key: {tok}\nImport on another device with: natmux account login {tok}"
    );
    emit(ctx.format, &report, text)
}

async fn login_account(ctx: &Context, key_or_phrase: &str) -> Result<(), CliError> {
    let daemon = DaemonClient::new(ctx.paths.clone());
    let report = match daemon.account_login(key_or_phrase).await {
        Ok(resp) => AccountStatusReport {
            initialized: resp.initialized,
            account_id: resp.account_id,
            key_token: resp.key_token,
            synced_peers: resp.synced_peers,
        },
        Err(err) if is_daemon_offline(&err) => {
            let account = PersonalAccount::login(&ctx.paths, key_or_phrase)?;
            AccountStatusReport {
                initialized: true,
                account_id: Some(account.account_id().to_string()),
                key_token: Some(account.export_token()),
                synced_peers: count_synced_offline(&ctx.paths)?,
            }
        }
        Err(err) => return Err(err.into()),
    };

    let id = report.account_id.as_deref().unwrap_or("-");
    emit(
        ctx.format,
        &report,
        format!("logged in to personal account {id}"),
    )
}

async fn status_account(ctx: &Context) -> Result<(), CliError> {
    let daemon = DaemonClient::new(ctx.paths.clone());
    let report = match daemon.account_status().await {
        Ok(resp) => AccountStatusReport {
            initialized: resp.initialized,
            account_id: resp.account_id,
            key_token: resp.key_token,
            synced_peers: resp.synced_peers,
        },
        Err(err) if is_daemon_offline(&err) => match PersonalAccount::load(&ctx.paths)? {
            Some(acc) => AccountStatusReport {
                initialized: true,
                account_id: Some(acc.account_id().to_string()),
                key_token: Some(acc.export_token()),
                synced_peers: count_synced_offline(&ctx.paths)?,
            },
            None => AccountStatusReport {
                initialized: false,
                account_id: None,
                key_token: None,
                synced_peers: count_synced_offline(&ctx.paths)?,
            },
        },
        Err(err) => return Err(err.into()),
    };

    let text = if report.initialized {
        format!(
            "account initialized\naccount id: {}\nkey token: {}\nsynced peers: {}",
            report.account_id.as_deref().unwrap_or("-"),
            report.key_token.as_deref().unwrap_or("-"),
            report.synced_peers
        )
    } else {
        "no personal account configured (run `natmux account init` or `natmux account login <key>`)"
            .to_owned()
    };
    emit(ctx.format, &report, text)
}

async fn logout_account(ctx: &Context) -> Result<(), CliError> {
    let existed = ctx.paths.account_key().exists();
    let daemon = DaemonClient::new(ctx.paths.clone());
    match daemon.account_logout().await {
        Ok(()) => {}
        Err(err) if is_daemon_offline(&err) => {
            PersonalAccount::logout(&ctx.paths)?;
        }
        Err(err) => return Err(err.into()),
    }

    let msg = if existed {
        "logged out of personal account (removed account.key)".to_owned()
    } else {
        "no personal account is currently logged in".to_owned()
    };
    emit(
        ctx.format,
        &LogoutReport {
            ok: true,
            message: msg.clone(),
        },
        msg,
    )
}

fn is_daemon_offline(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::DaemonUnavailable(_) | ClientError::Io { .. }
    )
}

fn count_synced_offline(paths: &ConfigPaths) -> Result<u32, CliError> {
    if !paths.peers().exists() {
        return Ok(0);
    }
    let store = PeersStore::load_or_init(&paths.peers())?;
    let count = store.peers.values().filter(|p| p.account_synced).count();
    Ok(u32::try_from(count).unwrap_or(u32::MAX))
}
