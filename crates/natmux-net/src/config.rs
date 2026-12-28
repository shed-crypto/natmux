//! Configuration schemas, zero-config directory resolution, and atomic TOML state stores.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use natmux_proto::Role;
use natmux_proto::constants::{
    DAEMON_IDLE_TIMEOUT_SECS, DEFAULT_LISTEN_PORT, DEFAULT_MAX_EXEC_PER_PEER,
    DEFAULT_MAX_PTY_PER_PEER, DETACH_GRACE_SECS,
};
use natmux_proto::wire::control::ShellProfile;
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::keys::load_or_generate_key;

/// Environment variable overriding the configuration and key storage directory.
pub const CONFIG_DIR_ENV: &str = "NATMUX_CONFIG_DIR";

/// Subdirectory name under platform config/app-data roots.
pub const APP_DIR_NAME: &str = "natmux";

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolves the `natmux` configuration directory using precedence:
/// `NATMUX_CONFIG_DIR` > `%LOCALAPPDATA%\natmux` (Windows) / `$XDG_CONFIG_HOME/natmux` or `$HOME/.config/natmux` (Unix).
pub fn resolve_config_dir() -> Result<PathBuf, NetError> {
    resolve_config_dir_with(non_empty_env)
}

fn resolve_config_dir_with<F>(get_env: F) -> Result<PathBuf, NetError>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(dir) = get_env(CONFIG_DIR_ENV) {
        return Ok(PathBuf::from(dir));
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = get_env("LOCALAPPDATA") {
            return Ok(PathBuf::from(local_app_data).join(APP_DIR_NAME));
        }
        if let Some(profile) = get_env("USERPROFILE") {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join(APP_DIR_NAME));
        }
        Err(NetError::ConfigDirUnavailable)
    }

    #[cfg(not(windows))]
    {
        if let Some(xdg) = get_env("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(xdg).join(APP_DIR_NAME));
        }
        if let Some(home) = get_env("HOME") {
            return Ok(PathBuf::from(home).join(".config").join(APP_DIR_NAME));
        }
        Err(NetError::ConfigDirUnavailable)
    }
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// Canonical paths for host and client config, keys, and state files within one directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPaths {
    dir: PathBuf,
}

impl ConfigPaths {
    /// Creates a [`ConfigPaths`] rooted at an explicit directory.
    #[must_use]
    pub fn from_dir(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Resolves the default configuration directory via [`resolve_config_dir`].
    pub fn resolve() -> Result<Self, NetError> {
        Ok(Self::from_dir(resolve_config_dir()?))
    }

    /// Returns the base configuration directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Path to `host.toml`.
    #[must_use]
    pub fn host_config(&self) -> PathBuf {
        self.dir.join("host.toml")
    }

    /// Path to `host.key`.
    #[must_use]
    pub fn host_key(&self) -> PathBuf {
        self.dir.join("host.key")
    }

    /// Path to `acl.toml`.
    #[must_use]
    pub fn acl(&self) -> PathBuf {
        self.dir.join("acl.toml")
    }

    /// Path to `client.toml`.
    #[must_use]
    pub fn client_config(&self) -> PathBuf {
        self.dir.join("client.toml")
    }

    /// Path to `client.key`.
    #[must_use]
    pub fn client_key(&self) -> PathBuf {
        self.dir.join("client.key")
    }

    /// Path to `peers.toml`.
    #[must_use]
    pub fn peers(&self) -> PathBuf {
        self.dir.join("peers.toml")
    }

    /// Path to `account.key` storing the personal master Ed25519 key.
    #[must_use]
    pub fn account_key(&self) -> PathBuf {
        self.dir.join("account.key")
    }

    /// Path to `audit.jsonl` storing structured host security audit events.
    #[must_use]
    pub fn audit_log(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }

    /// Ensures the base configuration directory exists on disk.
    pub fn ensure_dir(&self) -> Result<(), NetError> {
        ensure_dir_exists(&self.dir)
    }
}

fn ensure_dir_exists(dir: &Path) -> Result<(), NetError> {
    std::fs::create_dir_all(dir).map_err(|source| NetError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

/// Atomically writes `contents` to `path` by writing and syncing a sibling temporary file
/// before renaming it into place.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), NetError> {
    write_atomic_with_mode(path, contents, None)
}

/// Atomically writes `contents` to `path`, applying `unix_mode` on Unix before the rename.
pub(crate) fn write_atomic_with_mode(
    path: &Path,
    contents: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), NetError> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_dir_exists(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("natmux");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = unix_mode;

        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(NetError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

/// Parses human-readable duration strings (`"10m"`, `"30s"`, `"1h"`, `"500ms"`, or integer seconds).
pub fn parse_duration(raw: &str) -> Result<Duration, NetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidConfig {
            key: "duration".to_owned(),
            reason: "empty duration string".to_owned(),
        });
    }

    let (num_str, multiplier_ms) = if let Some(prefix) = trimmed.strip_suffix("ms") {
        (prefix, 1u64)
    } else if let Some(prefix) = trimmed.strip_suffix('s') {
        (prefix, 1_000u64)
    } else if let Some(prefix) = trimmed.strip_suffix('m') {
        (prefix, 60_000u64)
    } else if let Some(prefix) = trimmed.strip_suffix('h') {
        (prefix, 3_600_000u64)
    } else {
        (trimmed, 1_000u64)
    };

    let value = num_str
        .trim()
        .parse::<u64>()
        .map_err(|_| NetError::InvalidConfig {
            key: "duration".to_owned(),
            reason: format!("invalid duration `{raw}`"),
        })?;
    let millis = value
        .checked_mul(multiplier_ms)
        .ok_or_else(|| NetError::InvalidConfig {
            key: "duration".to_owned(),
            reason: format!("duration overflow `{raw}`"),
        })?;
    Ok(Duration::from_millis(millis))
}

/// Named relay preset (`"default"` or `"disabled"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayModePreset {
    /// Use iroh's default relay servers.
    #[default]
    Default,
    /// Disable relays completely (LAN / direct IP only).
    Disabled,
}

/// Host or client relay selection (`"default"`, `"disabled"`, or list of custom relay URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RelayConfig {
    /// Named preset (`"default"` or `"disabled"`).
    Mode(RelayModePreset),
    /// Explicit list of custom `iroh-relay` HTTPS URLs.
    Custom(Vec<String>),
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self::Mode(RelayModePreset::Default)
    }
}

impl RelayConfig {
    /// Parses this configuration into an `iroh::RelayMode`.
    pub fn to_iroh_relay_mode(&self) -> Result<RelayMode, NetError> {
        match self {
            Self::Mode(RelayModePreset::Default) => Ok(RelayMode::Default),
            Self::Mode(RelayModePreset::Disabled) => Ok(RelayMode::Disabled),
            Self::Custom(urls) => {
                if urls.is_empty() {
                    return Err(NetError::InvalidConfig {
                        key: "relay".to_owned(),
                        reason: "custom relay URL list must not be empty".to_owned(),
                    });
                }
                let mut parsed = Vec::with_capacity(urls.len());
                for raw in urls {
                    let url: RelayUrl = raw.parse().map_err(|e| NetError::InvalidConfig {
                        key: "relay".to_owned(),
                        reason: format!("invalid relay URL `{raw}`: {e}"),
                    })?;
                    parsed.push(url);
                }
                let map = RelayMap::from_iter(parsed);
                Ok(RelayMode::Custom(map))
            }
        }
    }
}

/// Endpoint address lookup backend selection (`"dns"` or `"none"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressLookupMode {
    /// Publish/resolve relay hints via n0 DNS lookup.
    #[default]
    Dns,
    /// Disable external DNS lookup (rely on ticket/saved hints or mDNS).
    None,
}

/// Configured interactive shell profile entry under `[shells]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellProfileConfig {
    /// Executable name or path.
    pub program: String,
    /// Optional command-line arguments passed when spawning the shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Whether the PTY profile configures UTF-8 console codepage on startup.
    #[serde(default)]
    pub utf8_codepage: bool,
}

/// `[shells]` section in `host.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShellsConfig {
    /// Default shell profile key for interactive `pty` sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_shell: Option<String>,
    /// Default shell profile key for `exec` commands when `ExecShell::Default` is requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_exec_shell: Option<String>,
    /// Map of profile name -> shell command definition.
    #[serde(flatten)]
    pub profiles: BTreeMap<String, ShellProfileConfig>,
}

impl ShellsConfig {
    /// Detects standard shell profiles available on the current OS for zero-config first run.
    #[must_use]
    pub fn detect_defaults() -> Self {
        let mut profiles = BTreeMap::new();

        #[cfg(windows)]
        {
            profiles.insert(
                "cmd".to_owned(),
                ShellProfileConfig {
                    program: "cmd.exe".to_owned(),
                    args: Vec::new(),
                    utf8_codepage: false,
                },
            );
            profiles.insert(
                "powershell".to_owned(),
                ShellProfileConfig {
                    program: "powershell.exe".to_owned(),
                    args: vec!["-NoLogo".to_owned()],
                    utf8_codepage: false,
                },
            );
            if command_exists("pwsh.exe") {
                profiles.insert(
                    "pwsh".to_owned(),
                    ShellProfileConfig {
                        program: "pwsh.exe".to_owned(),
                        args: vec!["-NoLogo".to_owned()],
                        utf8_codepage: false,
                    },
                );
            }
            if command_exists("wsl.exe") {
                profiles.insert(
                    "wsl".to_owned(),
                    ShellProfileConfig {
                        program: "wsl.exe".to_owned(),
                        args: Vec::new(),
                        utf8_codepage: false,
                    },
                );
            }
            let default_shell = if profiles.contains_key("pwsh") {
                "pwsh"
            } else {
                "powershell"
            };
            Self {
                default_shell: Some(default_shell.to_owned()),
                default_exec_shell: Some("powershell".to_owned()),
                profiles,
            }
        }

        #[cfg(not(windows))]
        {
            profiles.insert(
                "sh".to_owned(),
                ShellProfileConfig {
                    program: "sh".to_owned(),
                    args: Vec::new(),
                    utf8_codepage: false,
                },
            );
            if command_exists("bash") {
                profiles.insert(
                    "bash".to_owned(),
                    ShellProfileConfig {
                        program: "bash".to_owned(),
                        args: Vec::new(),
                        utf8_codepage: false,
                    },
                );
            }
            if command_exists("zsh") {
                profiles.insert(
                    "zsh".to_owned(),
                    ShellProfileConfig {
                        program: "zsh".to_owned(),
                        args: Vec::new(),
                        utf8_codepage: false,
                    },
                );
            }
            let default_shell = if profiles.contains_key("bash") {
                "bash"
            } else {
                "sh"
            };
            Self {
                default_shell: Some(default_shell.to_owned()),
                default_exec_shell: Some(default_shell.to_owned()),
                profiles,
            }
        }
    }

    /// Converts configured shell profiles into wire [`ShellProfile`] entries for `Welcome`.
    #[must_use]
    pub fn to_welcome_profiles(&self) -> Vec<ShellProfile> {
        self.profiles
            .iter()
            .map(|(name, cfg)| ShellProfile {
                name: name.clone(),
                display_name: cfg.program.clone(),
                is_default: self.default_shell.as_deref() == Some(name.as_str()),
                is_default_exec: self.default_exec_shell.as_deref() == Some(name.as_str()),
                utf8_codepage: cfg.utf8_codepage,
            })
            .collect()
    }
}

fn command_exists(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join(program).is_file())
}

/// `[fs]` section in `host.toml` defining named filesystem roots for `fs.*` roles.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FsConfig {
    /// Named root aliases mapped to local host directories.
    #[serde(default)]
    pub roots: BTreeMap<String, PathBuf>,
}

/// `[limits]` section in `host.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLimits {
    /// Maximum concurrent interactive PTY sessions per peer.
    #[serde(default = "default_max_pty")]
    pub max_pty_per_peer: usize,
    /// Maximum concurrent `exec` invocations per peer.
    #[serde(default = "default_max_exec")]
    pub max_exec_per_peer: usize,
    /// Grace period before detached PTY sessions are terminated.
    #[serde(default = "default_detach_grace")]
    pub detach_grace: String,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_pty_per_peer: default_max_pty(),
            max_exec_per_peer: default_max_exec(),
            detach_grace: default_detach_grace(),
        }
    }
}

impl HostLimits {
    /// Parses [`Self::detach_grace`] into a [`Duration`].
    pub fn detach_grace_duration(&self) -> Result<Duration, NetError> {
        parse_duration(&self.detach_grace)
    }
}

/// Host daemon configuration loaded from `host.toml` (Section 4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConfig {
    /// Human-readable host name advertised in `Welcome`.
    #[serde(default = "default_host_name")]
    pub name: String,
    /// Fixed UDP port for direct QUIC connections (`0` selects an ephemeral OS port).
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    /// Enables mDNS discovery on the local network.
    #[serde(default = "default_true")]
    pub lan_discovery: bool,
    /// Forces relay-only transport (disables mDNS and omits direct IPs from tickets).
    #[serde(default)]
    pub relay_only: bool,
    /// Relay usage policy (`"default"`, `"disabled"`, or custom URLs).
    #[serde(default)]
    pub relay: RelayConfig,
    /// External address lookup service (`"dns"` or `"none"`).
    #[serde(default)]
    pub address_lookup: AddressLookupMode,
    /// Configured shell profiles and defaults.
    #[serde(default)]
    pub shells: ShellsConfig,
    /// Filesystem root aliases.
    #[serde(default)]
    pub fs: FsConfig,
    /// Per-peer resource limits.
    #[serde(default)]
    pub limits: HostLimits,
    /// Optional Argon2id PHC string hash for host password pairing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    /// Role assigned to clients that authenticate using the host password.
    #[serde(default = "default_password_role")]
    pub password_role: Role,
    /// Monotonic generation incremented on password change/clear to revoke old password peers.
    #[serde(default)]
    pub password_gen: u64,
    /// Optional linked personal account identifier (public key string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Require explicit human approval on the host before accepting peer connections (`v0.3`).
    #[serde(default)]
    pub confirm_connect: bool,
    /// Host-side UI mirroring configuration (`v0.3`).
    #[serde(default)]
    pub host_ui: HostUiConfig,
    /// Screen capture and streaming settings (`v0.3`).
    #[serde(default)]
    pub screen: ScreenConfig,
    /// Allow admin peers to remotely upgrade the host binary (`v0.4`).
    #[serde(default = "default_true")]
    pub allow_remote_upgrade: bool,
}

/// Host-side PTY mirroring mode in `natmux-gui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MirrorPtyMode {
    /// Do not open remote PTY sessions in `natmux-gui` automatically.
    #[default]
    Off,
    /// Mirror remote PTY sessions read-only in `natmux-gui` tabs.
    View,
    /// Mirror remote PTY sessions interactively in `natmux-gui` tabs.
    Interactive,
}

impl MirrorPtyMode {
    /// Returns the canonical lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::View => "view",
            Self::Interactive => "interactive",
        }
    }
}

/// Host UI configuration section (`[host_ui]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostUiConfig {
    /// Controls automatic tab mirroring of remote PTY sessions in `natmux-gui`.
    #[serde(default)]
    pub mirror_pty_to_gui: MirrorPtyMode,
}

/// Screen streaming configuration section (`[screen]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenConfig {
    /// Upper bitrate cap in Mbps when streaming over a relay connection.
    #[serde(default = "default_relay_max_bitrate_mbps")]
    pub relay_max_bitrate_mbps: u32,
    /// Maximum target capture/encode framerate.
    #[serde(default = "default_screen_max_fps")]
    pub max_fps: u32,
    /// Opt-in permission allowing `admin` peers to enable host privacy mode
    /// (black curtain + local input block with emergency unlock). Disabled by default.
    #[serde(default)]
    pub allow_privacy_mode: bool,
}

impl Default for ScreenConfig {
    fn default() -> Self {
        Self {
            relay_max_bitrate_mbps: default_relay_max_bitrate_mbps(),
            max_fps: default_screen_max_fps(),
            allow_privacy_mode: false,
        }
    }
}

const fn default_relay_max_bitrate_mbps() -> u32 {
    4
}

const fn default_screen_max_fps() -> u32 {
    60
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            name: default_host_name(),
            listen_port: default_listen_port(),
            lan_discovery: true,
            relay_only: false,
            relay: RelayConfig::default(),
            address_lookup: AddressLookupMode::default(),
            shells: ShellsConfig::detect_defaults(),
            fs: FsConfig::default(),
            limits: HostLimits::default(),
            password_hash: None,
            password_role: default_password_role(),
            password_gen: 0,
            account_id: None,
            confirm_connect: false,
            host_ui: HostUiConfig::default(),
            screen: ScreenConfig::default(),
            allow_remote_upgrade: true,
        }
    }
}

impl HostConfig {
    /// Loads `host.toml` from `path`, or writes default configuration on first run.
    pub fn load_or_init(path: &Path) -> Result<Self, NetError> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }
        let content = std::fs::read_to_string(path).map_err(|source| NetError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| NetError::TomlDecode {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Saves this configuration atomically to `path`.
    pub fn save(&self, path: &Path) -> Result<(), NetError> {
        let encoded = toml::to_string_pretty(self)?;
        write_atomic(path, encoded.as_bytes())
    }

    /// Applies environment variable overrides (`NATMUX_HOST_NAME`, `NATMUX_LISTEN_PORT`,
    /// `NATMUX_LAN_DISCOVERY`, `NATMUX_RELAY`, `NATMUX_ADDRESS_LOOKUP`).
    pub fn apply_env_overrides(&mut self) -> Result<(), NetError> {
        if let Some(name) = non_empty_env("NATMUX_HOST_NAME") {
            self.name = name;
        }
        if let Some(port) = non_empty_env("NATMUX_LISTEN_PORT") {
            self.listen_port = port.parse::<u16>().map_err(|_| NetError::InvalidConfig {
                key: "NATMUX_LISTEN_PORT".to_owned(),
                reason: format!("invalid port `{port}`"),
            })?;
        }
        if let Some(lan) = non_empty_env("NATMUX_LAN_DISCOVERY") {
            self.lan_discovery = parse_bool_env("NATMUX_LAN_DISCOVERY", &lan)?;
        }
        if let Some(relay_only) = non_empty_env("NATMUX_RELAY_ONLY") {
            self.relay_only = parse_bool_env("NATMUX_RELAY_ONLY", &relay_only)?;
        }
        if let Some(relay) = non_empty_env("NATMUX_RELAY") {
            self.relay = parse_relay_env(&relay);
        }
        if let Some(lookup) = non_empty_env("NATMUX_ADDRESS_LOOKUP") {
            self.address_lookup = parse_lookup_env(&lookup)?;
        }
        Ok(())
    }
}

/// Client daemon configuration loaded from `client.toml` (Section 4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Idle shutdown timeout for the background client daemon (default `"10m"`).
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: String,
    /// Optional relay override (`"default"`, `"disabled"`, or custom URLs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<RelayConfig>,
    /// Optional address lookup override (`"dns"` or `"none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_lookup: Option<AddressLookupMode>,
    /// Enables mDNS discovery on the client daemon (defaults to `true`).
    #[serde(default = "default_true")]
    pub lan_discovery: bool,
    /// Forces relay-only transport on the client daemon (omits direct IPs and disables mDNS).
    #[serde(default)]
    pub relay_only: bool,
    /// Optional linked personal account identifier (public key string).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            idle_timeout: default_idle_timeout(),
            relay: None,
            address_lookup: None,
            lan_discovery: true,
            relay_only: false,
            account_id: None,
        }
    }
}

impl ClientConfig {
    /// Loads `client.toml` from `path`, or writes default configuration on first run.
    pub fn load_or_init(path: &Path) -> Result<Self, NetError> {
        if !path.exists() {
            let cfg = Self::default();
            cfg.save(path)?;
            return Ok(cfg);
        }
        let content = std::fs::read_to_string(path).map_err(|source| NetError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| NetError::TomlDecode {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Saves this configuration atomically to `path`.
    pub fn save(&self, path: &Path) -> Result<(), NetError> {
        let encoded = toml::to_string_pretty(self)?;
        write_atomic(path, encoded.as_bytes())
    }

    /// Parses [`Self::idle_timeout`] into a [`Duration`].
    pub fn idle_timeout_duration(&self) -> Result<Duration, NetError> {
        parse_duration(&self.idle_timeout)
    }

    /// Resolves the effective [`RelayConfig`], defaulting to [`RelayModePreset::Default`].
    #[must_use]
    pub fn effective_relay(&self) -> RelayConfig {
        self.relay.clone().unwrap_or_default()
    }

    /// Resolves the effective [`AddressLookupMode`], defaulting to [`AddressLookupMode::Dns`].
    #[must_use]
    pub fn effective_address_lookup(&self) -> AddressLookupMode {
        self.address_lookup.unwrap_or_default()
    }

    /// Applies environment variable overrides (`NATMUX_RELAY_ONLY`, `NATMUX_RELAY`,
    /// `NATMUX_LAN_DISCOVERY`, `NATMUX_ADDRESS_LOOKUP`).
    pub fn apply_env_overrides(&mut self) -> Result<(), NetError> {
        if let Some(lan) = non_empty_env("NATMUX_LAN_DISCOVERY") {
            self.lan_discovery = parse_bool_env("NATMUX_LAN_DISCOVERY", &lan)?;
        }
        if let Some(relay_only) = non_empty_env("NATMUX_RELAY_ONLY") {
            self.relay_only = parse_bool_env("NATMUX_RELAY_ONLY", &relay_only)?;
        }
        if let Some(relay) = non_empty_env("NATMUX_RELAY") {
            self.relay = Some(parse_relay_env(&relay));
        }
        if let Some(lookup) = non_empty_env("NATMUX_ADDRESS_LOOKUP") {
            self.address_lookup = Some(parse_lookup_env(&lookup)?);
        }
        Ok(())
    }
}

/// Authentication mechanism that originally authorized an [`AclEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthSource {
    /// One-time ticket pairing (`natmux pair natmux1...`).
    #[default]
    Ticket,
    /// Reusable host password pairing tied to a monotonic generation counter.
    Password {
        /// Host `password_gen` active when this entry was authorized.
        generation: u64,
    },
    /// Personal Ed25519 master account signature proof.
    Account,
}

/// Single allowed command rule enforced when [`ExecPolicyConfig::Allowlist`] is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistRule {
    /// Executable name or exact path allowed to run (`ExecShell::None`).
    pub program: String,
    /// Required leading argument prefix (`args.starts_with(&args_prefix)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args_prefix: Vec<String>,
}

/// Per-client `exec` command execution policy stored in `acl.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "rules", rename_all = "lowercase")]
pub enum ExecPolicyConfig {
    /// Unrestricted command execution (within the peer's [`Role`] capabilities).
    #[default]
    Allow,
    /// Restrict execution to `ExecShell::None` matching one of the allowlist rules.
    Allowlist(Vec<AllowlistRule>),
    /// Prompt the host operator (`tray` / `natmux host approve`) before executing each command.
    Ask,
}

/// Authorized client record stored in `acl.toml` (Section 4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    /// Human-readable client display alias.
    pub name: String,
    /// Client Ed25519 identity.
    pub endpoint_id: EndpointId,
    /// Assigned authorization [`Role`].
    pub role: Role,
    /// Authentication mechanism that authorized this peer.
    #[serde(default)]
    pub auth_source: AuthSource,
    /// Optional per-client filesystem root overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_roots: Option<BTreeMap<String, PathBuf>>,
    /// Optional per-client `exec` policy override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec_policy: Option<ExecPolicyConfig>,
}

/// Host access control list stored in `acl.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclStore {
    /// Authorized client entries.
    #[serde(default)]
    pub peers: Vec<AclEntry>,
    /// Explicitly denied client endpoint IDs rejected before any authentication check.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denylist: Vec<EndpointId>,
    /// Transient in-memory authorized clients (never persisted to `acl.toml`).
    #[serde(skip)]
    pub ephemeral_peers: Vec<AclEntry>,
}

impl AclStore {
    /// Loads `acl.toml` from `path`, or writes an empty ACL store on first run.
    pub fn load_or_init(path: &Path) -> Result<Self, NetError> {
        if !path.exists() {
            let store = Self::default();
            store.save(path)?;
            return Ok(store);
        }
        let content = std::fs::read_to_string(path).map_err(|source| NetError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| NetError::TomlDecode {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Saves this ACL store atomically to `path`.
    pub fn save(&self, path: &Path) -> Result<(), NetError> {
        let encoded = toml::to_string_pretty(self)?;
        write_atomic(path, encoded.as_bytes())
    }

    /// Looks up an authorized client by [`EndpointId`] (persistent or ephemeral).
    #[must_use]
    pub fn find_by_id(&self, endpoint_id: &EndpointId) -> Option<&AclEntry> {
        self.peers
            .iter()
            .chain(self.ephemeral_peers.iter())
            .find(|e| &e.endpoint_id == endpoint_id)
    }

    /// Looks up a persistent authorized client in `acl.toml` by [`EndpointId`], excluding
    /// transient ephemeral entries so they cannot bypass `session_ttl` via secretless reconnect.
    #[must_use]
    pub fn find_persistent_by_id(&self, endpoint_id: &EndpointId) -> Option<&AclEntry> {
        self.peers.iter().find(|e| &e.endpoint_id == endpoint_id)
    }

    /// Looks up an authorized client by display alias (persistent or ephemeral).
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<&AclEntry> {
        self.peers
            .iter()
            .chain(self.ephemeral_peers.iter())
            .find(|e| e.name == name)
    }

    /// Inserts or updates a transient in-memory ACL entry that is never written to `acl.toml`.
    pub fn upsert_ephemeral(
        &mut self,
        endpoint_id: EndpointId,
        name: String,
        role: Role,
        auth_source: AuthSource,
    ) -> String {
        if let Some(existing) = self
            .ephemeral_peers
            .iter_mut()
            .find(|e| e.endpoint_id == endpoint_id)
        {
            existing.role = role;
            existing.auth_source = auth_source;
            return existing.name.clone();
        }
        let assigned = self.unique_name(&name);
        self.ephemeral_peers.push(AclEntry {
            name: assigned.clone(),
            endpoint_id,
            role,
            auth_source,
            fs_roots: None,
            exec_policy: None,
        });
        assigned
    }

    /// Removes a transient in-memory ACL entry by [`EndpointId`].
    pub fn remove_ephemeral(&mut self, endpoint_id: &EndpointId) -> bool {
        let before = self.ephemeral_peers.len();
        self.ephemeral_peers
            .retain(|e| &e.endpoint_id != endpoint_id);
        self.ephemeral_peers.len() != before
    }

    /// Inserts or updates a client entry keyed by `endpoint_id`, ensuring unique display names.
    pub fn upsert(&mut self, mut entry: AclEntry) {
        if let Some(existing) = self
            .peers
            .iter_mut()
            .find(|e| e.endpoint_id == entry.endpoint_id)
        {
            existing.role = entry.role;
            existing.auth_source = entry.auth_source;
            if entry.fs_roots.is_some() {
                existing.fs_roots = entry.fs_roots;
            }
            if entry.exec_policy.is_some() {
                existing.exec_policy = entry.exec_policy;
            }
            return;
        }

        entry.name = self.unique_name(&entry.name);
        self.peers.push(entry);
    }

    /// Returns `true` if `endpoint_id` is present on the host denylist.
    #[must_use]
    pub fn is_denied(&self, endpoint_id: &EndpointId) -> bool {
        self.denylist.contains(endpoint_id)
    }

    /// Adds `endpoint_id` to the denylist (if absent) and removes any active ACL entry.
    pub fn deny(&mut self, endpoint_id: EndpointId) -> bool {
        self.peers.retain(|e| e.endpoint_id != endpoint_id);
        if self.denylist.contains(&endpoint_id) {
            return false;
        }
        self.denylist.push(endpoint_id);
        true
    }

    /// Removes all password-paired ACL entries whose generation does not match `keep_gen`
    /// and returns the revoked client endpoint IDs.
    pub fn revoke_password_peers(&mut self, keep_gen: Option<u64>) -> Vec<EndpointId> {
        let mut revoked = Vec::new();
        self.peers.retain(|entry| {
            let remove = match entry.auth_source {
                AuthSource::Password { generation } => {
                    keep_gen.is_none_or(|current| generation != current)
                }
                AuthSource::Ticket | AuthSource::Account => false,
            };
            if remove {
                revoked.push(entry.endpoint_id);
                false
            } else {
                true
            }
        });
        revoked
    }

    /// Revokes a client matching either its alias or stringified [`EndpointId`].
    pub fn revoke(&mut self, name_or_id: &str) -> Option<AclEntry> {
        let idx = self.find_index(name_or_id)?;
        Some(self.peers.remove(idx))
    }

    /// Updates the [`Role`] of an authorized client matching `name_or_id`.
    pub fn set_role(&mut self, name_or_id: &str, role: Role) -> Result<(), NetError> {
        let idx = self
            .find_index(name_or_id)
            .ok_or_else(|| NetError::PeerNotFound(name_or_id.to_owned()))?;
        self.peers[idx].role = role;
        Ok(())
    }

    fn find_index(&self, name_or_id: &str) -> Option<usize> {
        let parsed_id = name_or_id.parse::<EndpointId>().ok();
        self.peers
            .iter()
            .position(|e| e.name == name_or_id || parsed_id.is_some_and(|id| e.endpoint_id == id))
    }

    fn unique_name(&self, base: &str) -> String {
        let sanitized = if base.trim().is_empty() {
            "peer"
        } else {
            base.trim()
        };
        if self.find_by_name(sanitized).is_none() {
            return sanitized.to_owned();
        }
        let mut suffix = 2u32;
        loop {
            let candidate = format!("{sanitized}-{suffix}");
            if self.find_by_name(&candidate).is_none() {
                return candidate;
            }
            suffix += 1;
        }
    }
}

/// Saved remote host address hints stored under `[peers.<name>]` in `peers.toml` (Section 4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedPeer {
    /// Target host Ed25519 identity.
    pub endpoint_id: EndpointId,
    /// Optional relay URL hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    /// Direct socket address hints (`IP:port`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_addrs: Vec<SocketAddr>,
    /// Unix epoch timestamp in seconds when this peer record was last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_unix_secs: Option<u64>,
    /// Whether this record participates in personal-account peer synchronization.
    #[serde(default)]
    pub account_synced: bool,
}

impl SavedPeer {
    /// Converts this peer record into an `iroh::EndpointAddr` suitable for dialing.
    pub fn to_endpoint_addr(&self) -> Result<EndpointAddr, NetError> {
        let mut addrs = Vec::with_capacity(self.direct_addrs.len() + 1);
        if let Some(raw_relay) = &self.relay_url {
            let relay: RelayUrl = raw_relay.parse().map_err(|e| NetError::InvalidConfig {
                key: "relay_url".to_owned(),
                reason: format!("invalid stored relay URL `{raw_relay}`: {e}"),
            })?;
            addrs.push(TransportAddr::Relay(relay));
        }
        for sock in &self.direct_addrs {
            addrs.push(TransportAddr::Ip(*sock));
        }
        Ok(EndpointAddr::from_parts(self.endpoint_id, addrs))
    }

    /// Converts this peer record into a fallback `iroh::EndpointAddr` omitting the stored
    /// `relay_url` so `iroh` can locate a host whose home relay changed via DNS/mDNS/direct IPs.
    #[must_use]
    pub fn to_fallback_endpoint_addr(&self) -> EndpointAddr {
        let addrs = self.direct_addrs.iter().copied().map(TransportAddr::Ip);
        EndpointAddr::from_parts(self.endpoint_id, addrs)
    }
}

/// Client saved-hosts store persisted in `peers.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersStore {
    /// Map of local host alias -> saved peer metadata.
    #[serde(default)]
    pub peers: BTreeMap<String, SavedPeer>,
}

impl PeersStore {
    /// Loads `peers.toml` from `path`, or writes an empty peer store on first run.
    pub fn load_or_init(path: &Path) -> Result<Self, NetError> {
        if !path.exists() {
            let store = Self::default();
            store.save(path)?;
            return Ok(store);
        }
        let content = std::fs::read_to_string(path).map_err(|source| NetError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| NetError::TomlDecode {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Saves this peer store atomically to `path`.
    pub fn save(&self, path: &Path) -> Result<(), NetError> {
        let encoded = toml::to_string_pretty(self)?;
        write_atomic(path, encoded.as_bytes())
    }

    /// Inserts or replaces a saved host entry under `name`.
    pub fn upsert(&mut self, name: String, peer: SavedPeer) {
        self.peers.insert(name, peer);
    }

    /// Looks up a saved host by local alias or stringified [`EndpointId`].
    #[must_use]
    pub fn get(&self, name_or_id: &str) -> Option<(&str, &SavedPeer)> {
        if let Some((k, v)) = self.peers.get_key_value(name_or_id) {
            return Some((k.as_str(), v));
        }
        let parsed_id = name_or_id.parse::<EndpointId>().ok()?;
        self.peers
            .iter()
            .find(|(_, v)| v.endpoint_id == parsed_id)
            .map(|(k, v)| (k.as_str(), v))
    }

    /// Removes a saved host by local alias.
    pub fn forget(&mut self, name: &str) -> Option<SavedPeer> {
        self.peers.remove(name)
    }

    /// Renames a saved host alias.
    pub fn rename(&mut self, old_name: &str, new_name: &str) -> Result<(), NetError> {
        if self.peers.contains_key(new_name) {
            return Err(NetError::PeerAlreadyExists(new_name.to_owned()));
        }
        let entry = self
            .peers
            .remove(old_name)
            .ok_or_else(|| NetError::PeerNotFound(old_name.to_owned()))?;
        self.peers.insert(new_name.to_owned(), entry);
        Ok(())
    }

    /// Replaces stored relay and direct address hints for `name`.
    pub fn set_addrs(
        &mut self,
        name: &str,
        relay_url: Option<String>,
        direct_addrs: Vec<SocketAddr>,
    ) -> Result<(), NetError> {
        let entry = self
            .peers
            .get_mut(name)
            .ok_or_else(|| NetError::PeerNotFound(name.to_owned()))?;
        entry.relay_url = relay_url;
        entry.direct_addrs = direct_addrs;
        Ok(())
    }

    /// Updates stored relay and direct IP hints for `name` from a live [`EndpointAddr`].
    pub fn update_from_addr(&mut self, name: &str, addr: &EndpointAddr) {
        let Some(entry) = self.peers.get_mut(name) else {
            return;
        };
        if let Some(relay) = addr.relay_urls().next() {
            entry.relay_url = Some(relay.to_string());
        }
        let ips: Vec<SocketAddr> = addr.ip_addrs().copied().collect();
        if !ips.is_empty() {
            entry.direct_addrs = ips;
        }
    }
}

/// Complete host state loaded or initialized on first run.
#[derive(Debug, Clone)]
pub struct HostState {
    /// Resolved configuration file paths.
    pub paths: ConfigPaths,
    /// Host Ed25519 secret key.
    pub secret_key: SecretKey,
    /// Host daemon configuration.
    pub config: HostConfig,
    /// Host client ACL store.
    pub acl: AclStore,
}

/// Complete client daemon state loaded or initialized on first run.
#[derive(Debug, Clone)]
pub struct ClientState {
    /// Resolved configuration file paths.
    pub paths: ConfigPaths,
    /// Client Ed25519 secret key.
    pub secret_key: SecretKey,
    /// Client daemon configuration.
    pub config: ClientConfig,
    /// Saved remote host store.
    pub peers: PeersStore,
}

/// Validates a user-supplied peer alias so it cannot collide with `cp`/`ls` `<host>:<path>`
/// syntax or Windows drive-letter prefixes (e.g. `c:~`).
pub fn validate_peer_alias(alias: &str) -> Result<(), NetError> {
    if alias.is_empty() || alias.trim() != alias {
        return Err(NetError::InvalidConfig {
            key: "alias".to_owned(),
            reason: "peer alias must not be empty or have leading/trailing whitespace".to_owned(),
        });
    }
    if alias
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ':' | '/' | '\\'))
    {
        return Err(NetError::InvalidConfig {
            key: "alias".to_owned(),
            reason: format!("peer alias `{alias}` must not contain whitespace, `:`, `/`, or `\\`"),
        });
    }
    if alias.len() == 1 && alias.as_bytes()[0].is_ascii_alphabetic() {
        return Err(NetError::InvalidConfig {
            key: "alias".to_owned(),
            reason: format!(
                "single-letter peer alias `{alias}` collides with Windows drive letters"
            ),
        });
    }
    Ok(())
}

/// Initializes host directories, identity key (`host.key`), `host.toml`, and `acl.toml`.
pub fn init_host_state(paths: &ConfigPaths) -> Result<HostState, NetError> {
    paths.ensure_dir()?;
    let secret_key = load_or_generate_key(&paths.host_key())?;
    let mut config = HostConfig::load_or_init(&paths.host_config())?;
    config.apply_env_overrides()?;
    let acl = AclStore::load_or_init(&paths.acl())?;
    Ok(HostState {
        paths: paths.clone(),
        secret_key,
        config,
        acl,
    })
}

/// Initializes client directories, identity key (`client.key`), `client.toml`, and `peers.toml`.
pub fn init_client_state(paths: &ConfigPaths) -> Result<ClientState, NetError> {
    paths.ensure_dir()?;
    let secret_key = load_or_generate_key(&paths.client_key())?;
    let mut config = ClientConfig::load_or_init(&paths.client_config())?;
    config.apply_env_overrides()?;
    let peers = PeersStore::load_or_init(&paths.peers())?;
    Ok(ClientState {
        paths: paths.clone(),
        secret_key,
        config,
        peers,
    })
}

fn default_host_name() -> String {
    non_empty_env("COMPUTERNAME")
        .or_else(|| non_empty_env("HOSTNAME"))
        .unwrap_or_else(|| "natmux-host".to_owned())
}

const fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}

const fn default_true() -> bool {
    true
}

const fn default_max_pty() -> usize {
    DEFAULT_MAX_PTY_PER_PEER
}

const fn default_max_exec() -> usize {
    DEFAULT_MAX_EXEC_PER_PEER
}

fn default_detach_grace() -> String {
    format!("{DETACH_GRACE_SECS}s")
}

fn default_idle_timeout() -> String {
    format!("{DAEMON_IDLE_TIMEOUT_SECS}s")
}

const fn default_password_role() -> Role {
    Role::Terminal
}

fn parse_bool_env(key: &str, raw: &str) -> Result<bool, NetError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(NetError::InvalidConfig {
            key: key.to_owned(),
            reason: format!("expected boolean value, got `{raw}`"),
        }),
    }
}

fn parse_relay_env(raw: &str) -> RelayConfig {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "default" => RelayConfig::Mode(RelayModePreset::Default),
        "disabled" | "none" => RelayConfig::Mode(RelayModePreset::Disabled),
        _ => RelayConfig::Custom(
            trimmed
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
        ),
    }
}

fn parse_lookup_env(raw: &str) -> Result<AddressLookupMode, NetError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "dns" => Ok(AddressLookupMode::Dns),
        "none" | "disabled" => Ok(AddressLookupMode::None),
        _ => Err(NetError::InvalidConfig {
            key: "NATMUX_ADDRESS_LOOKUP".to_owned(),
            reason: format!("expected `dns` or `none`, got `{raw}`"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_config_dir_precedence() {
        let custom = resolve_config_dir_with(|k| match k {
            CONFIG_DIR_ENV => Some("/custom/natmux".to_owned()),
            "LOCALAPPDATA" => Some("C:\\Users\\alice\\AppData\\Local".to_owned()),
            "XDG_CONFIG_HOME" => Some("/home/alice/.xdg".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(custom, PathBuf::from("/custom/natmux"));

        #[cfg(windows)]
        {
            let local = resolve_config_dir_with(|k| match k {
                "LOCALAPPDATA" => Some("C:\\Users\\alice\\AppData\\Local".to_owned()),
                "USERPROFILE" => Some("C:\\Users\\alice".to_owned()),
                _ => None,
            })
            .unwrap();
            assert_eq!(
                local,
                PathBuf::from("C:\\Users\\alice\\AppData\\Local\\natmux")
            );
        }

        #[cfg(not(windows))]
        {
            let xdg = resolve_config_dir_with(|k| match k {
                "XDG_CONFIG_HOME" => Some("/home/alice/.xdg".to_owned()),
                "HOME" => Some("/home/alice".to_owned()),
                _ => None,
            })
            .unwrap();
            assert_eq!(xdg, PathBuf::from("/home/alice/.xdg/natmux"));
        }

        assert!(resolve_config_dir_with(|_| None).is_err());
    }

    #[test]
    fn saved_peer_fallback_addr_strips_stale_relay_and_keeps_direct_addrs() {
        let secret = iroh::SecretKey::from_bytes(&[7u8; 32]);
        let direct: SocketAddr = "192.168.1.17:47800".parse().unwrap();
        let peer = SavedPeer {
            endpoint_id: secret.public(),
            relay_url: Some("https://euc1-1.relay.n0.iroh.link./".to_owned()),
            direct_addrs: vec![direct],
            updated_at_unix_secs: None,
            account_synced: false,
        };
        let primary = peer.to_endpoint_addr().unwrap();
        assert_eq!(primary.relay_urls().count(), 1);
        assert_eq!(
            primary.ip_addrs().copied().collect::<Vec<_>>(),
            vec![direct]
        );

        let fallback = peer.to_fallback_endpoint_addr();
        assert_eq!(fallback.relay_urls().count(), 0);
        assert_eq!(
            fallback.ip_addrs().copied().collect::<Vec<_>>(),
            vec![direct]
        );
    }

    #[test]
    fn acl_store_ephemeral_peers_are_never_persisted_to_disk() {
        let secret = iroh::SecretKey::from_bytes(&[9u8; 32]);
        let id = secret.public();
        let mut acl = AclStore::default();
        let assigned = acl.upsert_ephemeral(
            id,
            "temp-bot".to_owned(),
            Role::Diagnostic,
            AuthSource::Ticket,
        );
        assert_eq!(assigned, "temp-bot");
        assert!(acl.find_by_id(&id).is_some());
        assert!(acl.find_by_name("temp-bot").is_some());

        let encoded = toml::to_string_pretty(&acl).unwrap();
        assert!(!encoded.contains("temp-bot"));
        assert!(!encoded.contains(&id.to_string()));

        assert!(acl.remove_ephemeral(&id));
        assert!(acl.find_by_id(&id).is_none());
    }

    #[test]
    fn validate_peer_alias_rejects_ambiguous_names() {
        for ok in ["office-pc", "laptop_2", "host.local", "домашній-пк"] {
            assert!(validate_peer_alias(ok).is_ok(), "alias `{ok}` should pass");
        }
        for bad in ["", "  ", "bad name", "bad:name", "a/b", "a\\b", "c", "Z"] {
            assert!(
                validate_peer_alias(bad).is_err(),
                "alias `{bad}` should fail"
            );
        }
    }
}
