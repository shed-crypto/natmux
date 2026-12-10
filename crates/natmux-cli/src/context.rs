//! Shared command execution context and background-process helpers.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use natmux_client::{DaemonClient, ensure_daemon_running};
use natmux_host::BackgroundSpawnSpec;
use natmux_net::ConfigPaths;
use natmux_net::config::CONFIG_DIR_ENV;

use crate::error::CliError;
use crate::output::OutputFormat;

/// Maximum time a freshly spawned background host or daemon may take to expose its local IPC.
const BACKGROUND_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Delay between readiness probes of a freshly spawned background process.
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Resolved configuration location and output mode shared by every command handler.
#[derive(Debug, Clone)]
pub struct Context {
    /// Canonical key, config, and state file paths.
    pub paths: ConfigPaths,
    /// Explicit `--config-dir` value, when supplied, forwarded to spawned children.
    pub config_dir_override: Option<PathBuf>,
    /// Selected stdout formatting mode.
    pub format: OutputFormat,
}

impl Context {
    /// Builds a [`Context`] honoring `--config-dir` over `NATMUX_CONFIG_DIR` and platform defaults.
    pub fn new(config_dir: Option<PathBuf>, format: OutputFormat) -> Result<Self, CliError> {
        let paths = match config_dir.as_deref() {
            Some(dir) => ConfigPaths::from_dir(dir),
            None => ConfigPaths::resolve()?,
        };
        Ok(Self {
            paths,
            config_dir_override: config_dir,
            format,
        })
    }

    /// Returns a client connected to the local daemon, auto-spawning it detached when absent.
    pub async fn daemon(&self) -> Result<DaemonClient, CliError> {
        Ok(ensure_daemon_running(self.paths.dir(), &current_exe()?).await?)
    }

    /// Builds a detached-process specification re-invoking this executable with `args`.
    ///
    /// The configuration directory is pinned through the environment so the child resolves the
    /// same state files regardless of its own working directory.
    pub fn background_spec(&self, args: Vec<String>) -> Result<BackgroundSpawnSpec, CliError> {
        Ok(BackgroundSpawnSpec {
            program: current_exe()?,
            args,
            env: vec![(
                CONFIG_DIR_ENV.to_owned(),
                self.paths.dir().display().to_string(),
            )],
            current_dir: None,
        })
    }
}

/// Returns the path of the running `natmux` executable.
pub fn current_exe() -> Result<PathBuf, CliError> {
    std::env::current_exe().map_err(|e| CliError::io("resolve current executable", e))
}

/// Formats a path argument for forwarding to a child process command line.
#[must_use]
pub fn path_arg(path: &Path) -> String {
    path.display().to_string()
}

/// Repeatedly runs `probe` until it succeeds or [`BACKGROUND_STARTUP_TIMEOUT`] elapses,
/// returning the last probe error on timeout.
pub async fn wait_ready<T, E, F, Fut>(mut probe: F) -> Result<T, E>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let deadline = Instant::now() + BACKGROUND_STARTUP_TIMEOUT;
    loop {
        match probe().await {
            Ok(value) => return Ok(value),
            Err(err) if Instant::now() >= deadline => return Err(err),
            Err(_) => tokio::time::sleep(STARTUP_POLL_INTERVAL).await,
        }
    }
}
