//! Clap command-line interface definitions for the `natmux` binary.

use std::path::PathBuf;

use clap::builder::BoolishValueParser;
use clap::{Args, Parser, Subcommand, ValueEnum};
use natmux_proto::Role;
use natmux_proto::wire::exec::ExecShell;

/// Environment variable enabling deterministic loopback-only networking for host and daemon
/// processes, inherited by auto-spawned background children.
pub const LOOPBACK_ENV: &str = "NATMUX_LOOPBACK";

/// P2P remote terminal, command execution, and multiplexer CLI.
#[derive(Debug, Parser)]
#[command(name = "natmux", version, about = "P2P remote multiplexer over QUIC")]
pub struct Cli {
    /// Emit machine-readable JSON output on stdout (and JSON errors on stderr).
    #[arg(long, global = true)]
    pub json: bool,

    /// Override configuration and key storage directory (takes precedence over NATMUX_CONFIG_DIR).
    #[arg(long, global = true, value_name = "PATH")]
    pub config_dir: Option<PathBuf>,

    /// Top-level command to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Top-level `natmux` subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage personal master Ed25519 account identity and peer sync.
    Account(AccountArgs),
    /// Manage and run the local host agent.
    Host(HostArgs),
    /// Run or control the background client daemon.
    Daemon(DaemonArgs),
    /// Pair with a remote host using a ticket or endpoint ID + password.
    Pair(PairArgs),
    /// List saved and discovered hosts, or update stored host addresses.
    Peers(PeersArgs),
    /// Rename a saved host alias.
    Rename(RenameArgs),
    /// Remove a saved host from local peer storage.
    Forget(ForgetArgs),
    /// Show connection path, latency, and address diagnostics for a saved host.
    Status(StatusArgs),
    /// Open an interactive raw-mode remote terminal session.
    Shell(ShellArgs),
    /// Execute a non-interactive command on a remote host.
    Exec(ExecArgs),
    /// List active and detached PTY sessions on a remote host.
    Sessions(SessionsArgs),
    /// Copy files or directories between the local machine and a remote host.
    Cp(CpArgs),
    /// List remote directory entries on a paired host.
    Ls(LsArgs),
    /// Start an MCP JSON-RPC 2.0 stdio server proxying to a remote host.
    Mcp(McpArgs),
    /// Remotely upgrade a paired admin host with automatic rollback on failure.
    Upgrade(UpgradeArgs),
    /// Reverse support offers and temporary client-initiated support sessions.
    Support(SupportArgs),
    /// Self-hosted zero-knowledge HTTP rendezvous server for short support codes.
    Rendezvous(RendezvousArgs),
}

/// Arguments for `natmux account`.
#[derive(Debug, Args)]
pub struct AccountArgs {
    /// Personal account action to perform.
    #[command(subcommand)]
    pub command: AccountCommand,
}

/// Subcommands under `natmux account`.
#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// Generate a new personal master Ed25519 key (`account.key`).
    Init,
    /// Import an existing `natmux-acc1...` account key token or 12+ word phrase.
    Login {
        /// Account token (`natmux-acc1...`) or space-separated recovery words.
        #[arg(required = true, num_args = 1..)]
        key: Vec<String>,
    },
    /// Show current local personal account status and exportable token.
    Status,
    /// Remove the local personal account identity (`account.key`).
    Logout,
}

/// Arguments for `natmux host`.
#[derive(Debug, Args)]
pub struct HostArgs {
    /// Host management operation to perform.
    #[command(subcommand)]
    pub command: HostCommand,
}

/// Subcommands under `natmux host`.
#[derive(Debug, Subcommand)]
pub enum HostCommand {
    /// Start the host runtime and local IPC server.
    Start(HostStartArgs),
    /// Gracefully stop the running local host process.
    Stop,
    /// Configure user-level login autostart for the host.
    Autostart(HostAutostartArgs),
    /// Generate a single-use pairing ticket and ASCII QR code.
    Pair(HostPairArgs),
    /// Set or rotate the reusable host pairing password.
    SetPassword(HostSetPasswordArgs),
    /// Clear the host pairing password and revoke password-paired clients.
    ClearPassword,
    /// Attach locally to a running host PTY session (`Ctrl+~ .` / `Enter ~ .` to detach).
    Attach(HostAttachArgs),
    /// Wait for and interactively approve/deny incoming `confirm_connect` or `ask` prompts.
    Approve,
    /// Inspect or modify authorized peers in the host ACL.
    Peers(HostPeersArgs),
    /// Install, uninstall, or inspect the system-level background service.
    Service(HostServiceArgs),
    /// Download and install the signed Parsec VDD virtual display driver (Windows).
    InstallVdd,
    /// Uninstall the Parsec VDD virtual display driver and remove its autostart entry (Windows).
    UninstallVdd,
    /// Internal detached helper used during staged remote host self-upgrade.
    #[command(hide = true)]
    ApplyUpgrade(HostApplyUpgradeArgs),
}

/// Arguments for `natmux host set-password`.
#[derive(Debug, Args)]
pub struct HostSetPasswordArgs {
    /// Authorization role assigned to password-paired clients.
    #[arg(long, value_enum, default_value_t = RoleArg::Terminal)]
    pub role: RoleArg,

    /// Explicit password value (prompts interactively if omitted).
    #[arg(long, value_name = "PASSWORD")]
    pub password: Option<String>,
}

/// Arguments for `natmux host attach`.
#[derive(Debug, Args)]
pub struct HostAttachArgs {
    /// Target PTY session identifier (e.g. `pty-1`).
    pub id: String,

    /// Observe session output without sending keyboard input or resize events.
    #[arg(long)]
    pub read_only: bool,
}

/// Arguments for `natmux host start`.
#[derive(Debug, Args)]
pub struct HostStartArgs {
    /// Detach the host into a background process without blocking the terminal.
    #[arg(long)]
    pub background: bool,

    /// Bind strictly to 127.0.0.1 with relays, DNS, and mDNS disabled.
    #[arg(long, env = LOOPBACK_ENV, value_parser = BoolishValueParser::new())]
    pub loopback: bool,
}

/// Arguments for `natmux host autostart`.
#[derive(Debug, Args)]
pub struct HostAutostartArgs {
    /// Autostart action to perform.
    #[command(subcommand)]
    pub command: HostAutostartCommand,
}

/// Subcommands under `natmux host autostart`.
#[derive(Debug, Subcommand)]
pub enum HostAutostartCommand {
    /// Register user-level autostart on login.
    Enable,
    /// Remove user-level autostart registration.
    Disable,
}

/// Arguments for `natmux host pair`.
#[derive(Debug, Args)]
pub struct HostPairArgs {
    /// Authorization role granted to the paired client.
    #[arg(long, value_enum, default_value_t = RoleArg::Terminal)]
    pub role: RoleArg,

    /// Ticket lifetime (e.g. `10m`, `300s`, `1h`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Keep the paired client only in memory (never persist to `acl.toml`).
    #[arg(long)]
    pub ephemeral: bool,

    /// Maximum session lifetime after pairing (e.g. `30m`, `2h`).
    #[arg(long, value_name = "DURATION")]
    pub session_ttl: Option<String>,

    /// Suppress QR code output and print only the pairing ticket string.
    #[arg(long)]
    pub no_qr: bool,
}

/// Arguments for `natmux host peers`.
#[derive(Debug, Args)]
pub struct HostPeersArgs {
    /// ACL peer management action.
    #[command(subcommand)]
    pub command: HostPeersCommand,
}

/// Subcommands under `natmux host peers`.
#[derive(Debug, Subcommand)]
pub enum HostPeersCommand {
    /// List authorized peers from the host ACL.
    List,
    /// Revoke an authorized peer and disconnect its active sessions immediately.
    Revoke {
        /// Peer alias or endpoint ID.
        name: String,
    },
    /// Change an authorized peer's role.
    SetRole {
        /// Peer alias or endpoint ID.
        name: String,
        /// New role to assign.
        #[arg(value_enum)]
        role: RoleArg,
    },
}

/// Arguments for `natmux daemon`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct DaemonArgs {
    /// Optional daemon control subcommand (`status` or `stop`).
    #[command(subcommand)]
    pub command: Option<DaemonCommand>,

    /// Spawn the client daemon detached in the background.
    #[arg(long)]
    pub background: bool,

    /// Bind strictly to 127.0.0.1 with relays, DNS, and mDNS disabled.
    #[arg(long, env = LOOPBACK_ENV, value_parser = BoolishValueParser::new())]
    pub loopback: bool,

    /// Override daemon idle shutdown timeout (e.g. `10m`, `30s`).
    #[arg(long, value_name = "DURATION")]
    pub idle_timeout: Option<String>,
}

/// Subcommands under `natmux daemon`.
#[derive(Debug, Subcommand)]
pub enum DaemonCommand {
    /// Query status of the running client daemon.
    Status,
    /// Gracefully shut down the running client daemon.
    Stop,
}

/// Arguments for `natmux pair`.
#[derive(Debug, Args)]
pub struct PairArgs {
    /// One-time `natmux1...` pairing ticket generated by the host.
    #[arg(required_unless_present = "id")]
    pub ticket: Option<String>,

    /// Target host Ed25519 endpoint ID for password or direct pairing.
    #[arg(long, value_name = "ENDPOINT_ID", conflicts_with = "ticket")]
    pub id: Option<String>,

    /// Reusable host password (prompts interactively if `--password` is passed without a value).
    #[arg(long, value_name = "PASSWORD", num_args = 0..=1, default_missing_value = "", requires = "id")]
    pub password: Option<String>,

    /// Optional relay URL hint for dialing `--id`.
    #[arg(long, value_name = "URL", requires = "id")]
    pub relay: Option<String>,

    /// Direct socket address hint (`IP:port`) for dialing `--id`; may be repeated.
    #[arg(long = "addr", value_name = "IP:PORT", requires = "id")]
    pub addrs: Vec<String>,

    /// Local alias to save for the paired host.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
}

/// Arguments for `natmux peers`.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct PeersArgs {
    /// Optional peer address management subcommand.
    #[command(subcommand)]
    pub command: Option<PeersCommand>,
}

/// Subcommands under `natmux peers`.
#[derive(Debug, Subcommand)]
pub enum PeersCommand {
    /// Update stored relay URL or direct socket address hints for a saved host.
    SetAddr {
        /// Saved host alias.
        name: String,
        /// Replacement relay URL.
        #[arg(long, value_name = "URL", conflicts_with = "clear_relay")]
        relay: Option<String>,
        /// Clear the stored relay URL hint so fresh DNS discovery is used.
        #[arg(long, conflicts_with = "relay")]
        clear_relay: bool,
        /// Direct socket address hint (`IP:port`); may be repeated.
        #[arg(long = "addr", value_name = "IP:PORT")]
        addrs: Vec<String>,
    },
}

/// Arguments for `natmux rename`.
#[derive(Debug, Args)]
pub struct RenameArgs {
    /// Existing saved host alias.
    pub old: String,
    /// New host alias.
    pub new: String,
}

/// Arguments for `natmux forget`.
#[derive(Debug, Args)]
pub struct ForgetArgs {
    /// Saved host alias to remove.
    pub name: String,
}

/// Arguments for `natmux status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Target saved host alias or endpoint ID.
    pub host: String,

    /// Optional status check timeout (e.g. `5s`, `15s`).
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,
}

/// Arguments for `natmux shell`.
#[derive(Debug, Args)]
pub struct ShellArgs {
    /// Target saved host alias or endpoint ID.
    pub host: String,

    /// Named shell profile configured on the host (e.g. `pwsh`, `cmd`, `wsl`, `bash`).
    #[arg(long = "type", value_name = "PROFILE")]
    pub shell_type: Option<String>,

    /// Existing remote PTY session ID to reattach to instead of spawning a new shell.
    #[arg(long, value_name = "SESSION_ID")]
    pub attach: Option<String>,

    /// Observe session output without sending keyboard input or resize events.
    #[arg(long)]
    pub read_only: bool,
}

/// Arguments for `natmux sessions`.
#[derive(Debug, Args)]
pub struct SessionsArgs {
    /// Target saved host alias or endpoint ID.
    pub host: String,

    /// Terminate the specified remote PTY session ID instead of listing sessions.
    #[arg(long, value_name = "SESSION_ID")]
    pub kill: Option<String>,
}

/// Arguments for `natmux cp`.
#[derive(Debug, Args)]
pub struct CpArgs {
    /// Copy directories recursively.
    #[arg(short = 'r', long)]
    pub recursive: bool,

    /// Do not overwrite existing destination files.
    #[arg(short = 'n', long)]
    pub no_clobber: bool,

    /// Follow symbolic links while copying directories recursively.
    #[arg(short = 'L', long)]
    pub follow_symlinks: bool,

    /// Source local path or `<host>:<remote_path>`.
    pub src: String,

    /// Destination local path or `<host>:<remote_path>`.
    pub dst: String,
}

/// Arguments for `natmux ls`.
#[derive(Debug, Args)]
pub struct LsArgs {
    /// Remote target in `<host>:<remote_path>` form.
    pub target: String,

    /// Pagination cursor returned by a previous listing response.
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,

    /// Maximum number of directory entries to return.
    #[arg(long, value_name = "LIMIT")]
    pub limit: Option<u32>,
}

/// Arguments for `natmux mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// Target saved host alias or endpoint ID.
    pub host: String,
}

/// Arguments for `natmux exec`.
#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Target saved host alias or endpoint ID.
    pub host: String,

    /// Shell wrapper used to run the command (`default`, `none`, `powershell`, `pwsh`, `cmd`, `sh`, `bash`).
    #[arg(long, value_enum, default_value_t = ExecShellArg::Default)]
    pub shell: ExecShellArg,

    /// Working directory on the remote host.
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<String>,

    /// Execution timeout duration (e.g. `30s`, `2m`, `500ms`).
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,

    /// Command string or executable argv (after `--` when using `--shell none`).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    pub command: Vec<String>,
}

/// CLI value enum mapping cleanly to [`Role`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    /// Full access to all host capabilities.
    Admin,
    /// Interactive terminal and command execution (`pty`, `exec`).
    Terminal,
    /// Non-interactive execution and scoped filesystem access (`exec`, `fs.*`).
    Agent,
    /// Read-only support/diagnostics access (`exec`, `fs.read`, `screen.view`).
    Diagnostic,
    /// Read-only screen viewing (`screen.view`).
    Viewer,
}

impl From<RoleArg> for Role {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Admin => Self::Admin,
            RoleArg::Terminal => Self::Terminal,
            RoleArg::Agent => Self::Agent,
            RoleArg::Diagnostic => Self::Diagnostic,
            RoleArg::Viewer => Self::Viewer,
        }
    }
}

/// CLI value enum mapping cleanly to [`ExecShell`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExecShellArg {
    /// Use the host's configured `default_exec_shell`.
    Default,
    /// Run `argv[0]` directly with `argv[1..]` without invoking a shell.
    None,
    /// Windows PowerShell.
    #[value(name = "powershell")]
    PowerShell,
    /// PowerShell 7+.
    Pwsh,
    /// Windows Command Prompt.
    Cmd,
    /// POSIX `sh`.
    Sh,
    /// Bourne-Again shell.
    Bash,
}

impl From<ExecShellArg> for ExecShell {
    fn from(value: ExecShellArg) -> Self {
        match value {
            ExecShellArg::Default => Self::Default,
            ExecShellArg::None => Self::None,
            ExecShellArg::PowerShell => Self::PowerShell,
            ExecShellArg::Pwsh => Self::Pwsh,
            ExecShellArg::Cmd => Self::Cmd,
            ExecShellArg::Sh => Self::Sh,
            ExecShellArg::Bash => Self::Bash,
        }
    }
}

/// Arguments for `natmux host service`.
#[derive(Debug, Args)]
pub struct HostServiceArgs {
    /// Service lifecycle operation.
    #[command(subcommand)]
    pub command: HostServiceCommand,
}

/// Subcommands under `natmux host service`.
#[derive(Debug, Subcommand)]
pub enum HostServiceCommand {
    /// Install and start the system service (Windows SCM / systemd / launchd).
    Install {
        /// Optional portable config directory to migrate keys and paired peers from.
        #[arg(long, value_name = "PATH")]
        migrate_from: Option<std::path::PathBuf>,
    },
    /// Stop and uninstall the system service.
    Uninstall,
    /// Query installation and running status of the system service.
    Status,
    /// Internal SCM service dispatcher entrypoint.
    #[command(hide = true)]
    Run,
}

/// Arguments for `natmux upgrade`.
#[derive(Debug, Args)]
pub struct UpgradeArgs {
    /// Target host alias or endpoint ID.
    pub host: String,

    /// Optional local path to the binary to upload (defaults to current `natmux` executable).
    pub binary_path: Option<String>,

    /// Do not require `UpgradeConfirm` over QUIC after restart (only local IPC health-check).
    #[arg(long)]
    pub no_confirm: bool,

    /// Network confirmation timeout in seconds before automatic rollback.
    #[arg(long, default_value_t = 35)]
    pub timeout_secs: u32,

    /// Reinstall even if the host already runs the same version.
    #[arg(long)]
    pub force: bool,
}

/// Internal arguments for `natmux host apply-upgrade`.
#[derive(Debug, Args)]
pub struct HostApplyUpgradeArgs {
    /// Active executable path to replace.
    #[arg(long)]
    pub target: std::path::PathBuf,
    /// Staged verified executable path.
    #[arg(long)]
    pub staged: std::path::PathBuf,
    /// Backup executable path for rollback.
    #[arg(long)]
    pub backup: std::path::PathBuf,
    /// PID of the running host process to stop before swapping.
    #[arg(long)]
    pub old_pid: u32,
    /// Expected version string of the new host binary.
    #[arg(long)]
    pub expected_version: String,
    /// Local IPC health-check timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub ipc_timeout_secs: u64,
    /// Network confirmation timeout in seconds.
    #[arg(long, default_value_t = 35)]
    pub confirm_timeout_secs: u64,
    /// Require `UpgradeConfirm` over QUIC before finalizing.
    #[arg(long)]
    pub require_client_confirm: bool,
}

/// Arguments for `natmux support`.
#[derive(Debug, Args)]
pub struct SupportArgs {
    /// Support action to perform.
    #[command(subcommand)]
    pub command: SupportCommand,
}

/// Subcommands under `natmux support`.
#[derive(Debug, Subcommand)]
pub enum SupportCommand {
    /// Create a temporary reverse support offer and wait for a remote peer to join.
    Offer(SupportOfferArgs),
    /// Join a remote operator's temporary reverse support offer using a short code or invite token.
    Join(SupportJoinArgs),
}

/// Arguments for `natmux support offer`.
#[derive(Debug, Args)]
pub struct SupportOfferArgs {
    /// Authorization role requested for the temporary session.
    #[arg(long, value_enum, default_value_t = RoleArg::Diagnostic)]
    pub role: RoleArg,

    /// Lifetime of the unredeemed offer (e.g. `2h`, `30m`).
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Maximum connected session lifetime (e.g. `1h`, `30m`).
    #[arg(long, value_name = "DURATION")]
    pub session_ttl: Option<String>,

    /// Human-readable label shown to the client in the consent prompt.
    #[arg(long, default_value = "Support Session")]
    pub label: String,

    /// Optional temporary alias assigned once the peer connects.
    #[arg(long)]
    pub alias: Option<String>,

    /// Omit direct socket addresses from the exported invite token.
    #[arg(long)]
    pub relay_only: bool,

    /// Optional HTTP rendezvous server URL to publish the encrypted short code.
    #[arg(long, env = "NATMUX_RENDEZVOUS_URL")]
    pub rendezvous: Option<String>,

    /// Print offer details and exit immediately without waiting for connection.
    #[arg(long)]
    pub no_wait: bool,

    /// Use deterministic loopback-only networking when auto-starting the daemon.
    #[arg(long, env = LOOPBACK_ENV, value_parser = BoolishValueParser::new())]
    pub loopback: bool,
}

/// Arguments for `natmux support join`.
#[derive(Debug, Args)]
pub struct SupportJoinArgs {
    /// Short numeric support code (`482-917`) or full `natmux-sup1...` invite token.
    pub code_or_invite: String,

    /// HTTP rendezvous server URL used to resolve short codes.
    #[arg(long, env = "NATMUX_RENDEZVOUS_URL")]
    pub rendezvous: Option<String>,

    /// Skip the interactive consent confirmation prompt.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Use deterministic loopback-only networking (for isolated automated tests).
    #[arg(long, env = LOOPBACK_ENV, value_parser = BoolishValueParser::new())]
    pub loopback: bool,
}

/// Arguments for `natmux rendezvous`.
#[derive(Debug, Args)]
pub struct RendezvousArgs {
    /// Rendezvous subcommand.
    #[command(subcommand)]
    pub command: RendezvousCommand,
}

/// Subcommands under `natmux rendezvous`.
#[derive(Debug, Subcommand)]
pub enum RendezvousCommand {
    /// Run an in-memory zero-knowledge HTTP rendezvous server.
    Serve(RendezvousServeArgs),
}

/// Arguments for `natmux rendezvous serve`.
#[derive(Debug, Args)]
pub struct RendezvousServeArgs {
    /// Local socket address to bind the HTTP server on.
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub listen: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_and_daemon_commands() {
        let cli = Cli::try_parse_from([
            "natmux",
            "--config-dir",
            "/tmp/nm",
            "--json",
            "host",
            "pair",
            "--role",
            "agent",
            "--ttl",
            "5m",
        ])
        .unwrap();
        assert!(cli.json);
        assert_eq!(cli.config_dir, Some(PathBuf::from("/tmp/nm")));
        match cli.command {
            Commands::Host(HostArgs {
                command: HostCommand::Pair(pair),
            }) => {
                assert_eq!(pair.role, RoleArg::Agent);
                assert_eq!(pair.ttl.as_deref(), Some("5m"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["natmux", "host", "start", "--background", "--loopback"]).unwrap();
        match cli.command {
            Commands::Host(HostArgs {
                command: HostCommand::Start(start),
            }) => {
                assert!(start.background);
                assert!(start.loopback);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "host", "uninstall-vdd"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Host(HostArgs {
                command: HostCommand::UninstallVdd
            })
        ));

        let cli = Cli::try_parse_from(["natmux", "upgrade", "home-pc", "--force"]).unwrap();
        match cli.command {
            Commands::Upgrade(u) => {
                assert_eq!(u.host, "home-pc");
                assert!(u.force);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "daemon", "status", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Commands::Daemon(DaemonArgs {
                command: Some(DaemonCommand::Status),
                ..
            })
        ));
    }

    #[test]
    fn parses_peer_management_and_shell_commands() {
        let cli = Cli::try_parse_from([
            "natmux",
            "peers",
            "set-addr",
            "home-pc",
            "--relay",
            "https://relay.example.com",
            "--addr",
            "192.168.1.42:47800",
            "--addr",
            "10.0.0.5:47800",
        ])
        .unwrap();
        match cli.command {
            Commands::Peers(PeersArgs {
                command:
                    Some(PeersCommand::SetAddr {
                        name,
                        relay,
                        clear_relay,
                        addrs,
                    }),
            }) => {
                assert_eq!(name, "home-pc");
                assert_eq!(relay.as_deref(), Some("https://relay.example.com"));
                assert!(!clear_relay);
                assert_eq!(addrs, vec!["192.168.1.42:47800", "10.0.0.5:47800"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "peers"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Peers(PeersArgs { command: None })
        ));

        let cli = Cli::try_parse_from(["natmux", "shell", "home-pc", "--type", "pwsh"]).unwrap();
        match cli.command {
            Commands::Shell(shell) => {
                assert_eq!(shell.host, "home-pc");
                assert_eq!(shell.shell_type.as_deref(), Some("pwsh"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn parses_exec_shell_and_direct_argv_forms() {
        let cli =
            Cli::try_parse_from(["natmux", "exec", "home-pc", "--json", "docker ps"]).unwrap();
        assert!(cli.json);
        match cli.command {
            Commands::Exec(exec) => {
                assert_eq!(exec.host, "home-pc");
                assert_eq!(exec.shell, ExecShellArg::Default);
                assert_eq!(exec.command, vec!["docker ps"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "exec",
            "home-pc",
            "--shell",
            "none",
            "--cwd",
            "/repo",
            "--timeout",
            "15s",
            "--",
            "git",
            "status",
            "-s",
        ])
        .unwrap();
        match cli.command {
            Commands::Exec(exec) => {
                assert_eq!(exec.host, "home-pc");
                assert_eq!(exec.shell, ExecShellArg::None);
                assert_eq!(exec.cwd.as_deref(), Some("/repo"));
                assert_eq!(exec.timeout.as_deref(), Some("15s"));
                assert_eq!(exec.command, vec!["git", "status", "-s"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn parses_account_host_password_attach_and_pair_id_commands() {
        let cli = Cli::try_parse_from(["natmux", "account", "init"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Account(AccountArgs {
                command: AccountCommand::Init
            })
        ));

        let cli = Cli::try_parse_from(["natmux", "account", "login", "seed-words"]).unwrap();
        match cli.command {
            Commands::Account(AccountArgs {
                command: AccountCommand::Login { key },
            }) => assert_eq!(key, vec!["seed-words"]),
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "host",
            "set-password",
            "--role",
            "admin",
            "--password",
            "secret123",
        ])
        .unwrap();
        match cli.command {
            Commands::Host(HostArgs {
                command: HostCommand::SetPassword(HostSetPasswordArgs { role, password }),
            }) => {
                assert_eq!(role, RoleArg::Admin);
                assert_eq!(password.as_deref(), Some("secret123"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["natmux", "host", "attach", "pty-1", "--read-only"]).unwrap();
        match cli.command {
            Commands::Host(HostArgs {
                command: HostCommand::Attach(HostAttachArgs { id, read_only }),
            }) => {
                assert_eq!(id, "pty-1");
                assert!(read_only);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "pair",
            "--id",
            "node-abc",
            "--password",
            "pw",
            "--name",
            "box",
            "--relay",
            "https://relay.example.com",
            "--addr",
            "127.0.0.1:47800",
        ])
        .unwrap();
        match cli.command {
            Commands::Pair(args) => {
                assert!(args.ticket.is_none());
                assert_eq!(args.id.as_deref(), Some("node-abc"));
                assert_eq!(args.password.as_deref(), Some("pw"));
                assert_eq!(args.name.as_deref(), Some("box"));
                assert_eq!(args.relay.as_deref(), Some("https://relay.example.com"));
                assert_eq!(args.addrs, vec!["127.0.0.1:47800"]);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }

    #[test]
    fn parses_sessions_shell_attach_cp_ls_and_mcp_commands() {
        let cli = Cli::try_parse_from(["natmux", "sessions", "home-pc"]).unwrap();
        match cli.command {
            Commands::Sessions(args) => assert_eq!(args.host, "home-pc"),
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "shell",
            "home-pc",
            "--attach",
            "pty-4",
            "--read-only",
        ])
        .unwrap();
        match cli.command {
            Commands::Shell(args) => {
                assert_eq!(args.host, "home-pc");
                assert_eq!(args.attach.as_deref(), Some("pty-4"));
                assert!(args.read_only);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "cp",
            "-r",
            "-n",
            "-L",
            "./local-dir",
            "home-pc:workspace/dir",
        ])
        .unwrap();
        match cli.command {
            Commands::Cp(args) => {
                assert!(args.recursive);
                assert!(args.no_clobber);
                assert!(args.follow_symlinks);
                assert_eq!(args.src, "./local-dir");
                assert_eq!(args.dst, "home-pc:workspace/dir");
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "ls",
            "home-pc:workspace",
            "--cursor",
            "next-1",
            "--limit",
            "50",
        ])
        .unwrap();
        match cli.command {
            Commands::Ls(args) => {
                assert_eq!(args.target, "home-pc:workspace");
                assert_eq!(args.cursor.as_deref(), Some("next-1"));
                assert_eq!(args.limit, Some(50));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "mcp", "home-pc"]).unwrap();
        match cli.command {
            Commands::Mcp(args) => assert_eq!(args.host, "home-pc"),
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["natmux", "host", "pair", "--no-qr", "--ttl", "10m"]).unwrap();
        match cli.command {
            Commands::Host(HostArgs {
                command: HostCommand::Pair(pair),
            }) => {
                assert!(pair.no_qr);
                assert_eq!(pair.ttl.as_deref(), Some("10m"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "host", "approve"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Host(HostArgs {
                command: HostCommand::Approve
            })
        ));
    }

    #[test]
    fn parses_support_and_rendezvous_commands() {
        let cli = Cli::try_parse_from([
            "natmux",
            "support",
            "offer",
            "--role",
            "diagnostic",
            "--ttl",
            "2h",
            "--relay-only",
            "--label",
            "Ticket #42",
        ])
        .unwrap();
        match cli.command {
            Commands::Support(SupportArgs {
                command: SupportCommand::Offer(offer),
            }) => {
                assert_eq!(offer.role, RoleArg::Diagnostic);
                assert_eq!(offer.ttl.as_deref(), Some("2h"));
                assert!(offer.relay_only);
                assert_eq!(offer.label, "Ticket #42");
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "support",
            "join",
            "482-917",
            "--rendezvous",
            "http://127.0.0.1:8787",
            "--yes",
        ])
        .unwrap();
        match cli.command {
            Commands::Support(SupportArgs {
                command: SupportCommand::Join(join),
            }) => {
                assert_eq!(join.code_or_invite, "482-917");
                assert!(join.yes);
                assert_eq!(join.rendezvous.as_deref(), Some("http://127.0.0.1:8787"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["natmux", "status", "home-pc", "--timeout", "5s"]).unwrap();
        match cli.command {
            Commands::Status(args) => {
                assert_eq!(args.host, "home-pc");
                assert_eq!(args.timeout.as_deref(), Some("5s"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["natmux", "sessions", "home-pc", "--kill", "pty-1"]).unwrap();
        match cli.command {
            Commands::Sessions(args) => {
                assert_eq!(args.host, "home-pc");
                assert_eq!(args.kill.as_deref(), Some("pty-1"));
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "natmux",
            "rendezvous",
            "serve",
            "--listen",
            "127.0.0.1:9999",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Rendezvous(RendezvousArgs {
                command: RendezvousCommand::Serve(_)
            })
        ));
    }
}
