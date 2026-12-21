//! Platform-specific local IPC listener and connector derived from `ConfigPaths`.

use std::path::PathBuf;
#[cfg(windows)]
use std::path::{Component, Path};
use std::pin::Pin;
use std::task::{Context, Poll};

use natmux_net::ConfigPaths;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::ClientError;

/// Canonical local IPC endpoint identifier derived deterministically from [`ConfigPaths`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcEndpoint {
    /// Windows Named Pipe path (`\\.\pipe\natmux-client-<hash>`).
    #[cfg(windows)]
    NamedPipe(String),
    /// Unix domain socket path (`<config_dir>/daemon.sock`).
    #[cfg(unix)]
    UnixSocket(PathBuf),
}

impl std::fmt::Display for IpcEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(windows)]
            Self::NamedPipe(name) => f.write_str(name),
            #[cfg(unix)]
            Self::UnixSocket(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Computes the isolated local IPC endpoint for `paths` without global hardcoding.
#[must_use]
pub fn ipc_endpoint_for_paths(paths: &ConfigPaths) -> IpcEndpoint {
    #[cfg(windows)]
    {
        let normalized = normalize_path_lexically(paths.dir());
        let key = normalized.to_string_lossy().to_ascii_lowercase();
        let hash = blake3::hash(key.as_bytes());
        let hex = &hash.to_hex()[..32];
        IpcEndpoint::NamedPipe(format!(r"\\.\pipe\natmux-client-{hex}"))
    }

    #[cfg(unix)]
    {
        IpcEndpoint::UnixSocket(paths.dir().join("daemon.sock"))
    }
}

#[cfg(windows)]
fn normalize_path_lexically(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Platform-independent local IPC bidirectional byte stream.
#[derive(Debug)]
pub enum IpcStream {
    /// Connected Windows Named Pipe server instance.
    #[cfg(windows)]
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    /// Connected Windows Named Pipe client instance.
    #[cfg(windows)]
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
    /// Connected Unix domain socket stream.
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for IpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            Self::PipeClient(c) => Pin::new(c).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(u) => Pin::new(u).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for IpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            Self::PipeClient(c) => Pin::new(c).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(u) => Pin::new(u).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            Self::PipeClient(c) => Pin::new(c).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(u) => Pin::new(u).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            #[cfg(windows)]
            Self::PipeServer(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            Self::PipeClient(c) => Pin::new(c).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(u) => Pin::new(u).poll_shutdown(cx),
        }
    }
}

/// Connects to an existing local IPC server endpoint.
pub async fn connect_ipc(endpoint: &IpcEndpoint) -> Result<IpcStream, ClientError> {
    #[cfg(windows)]
    {
        use std::time::Duration;
        use tokio::net::windows::named_pipe::ClientOptions;

        const ERROR_PIPE_BUSY: i32 = 231;
        let IpcEndpoint::NamedPipe(pipe_name) = endpoint;

        let mut retries = 0u32;
        loop {
            match ClientOptions::new().open(pipe_name) {
                Ok(client) => return Ok(IpcStream::PipeClient(client)),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && retries < 20 => {
                    retries += 1;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => return Err(ClientError::io("connect named pipe", err)),
            }
        }
    }

    #[cfg(unix)]
    {
        let IpcEndpoint::UnixSocket(path) = endpoint;
        let stream = tokio::net::UnixStream::connect(path)
            .await
            .map_err(|e| ClientError::io("connect unix socket", e))?;
        Ok(IpcStream::Unix(stream))
    }
}

/// Local IPC listener accepting authenticated current-user client connections.
pub(crate) struct IpcListener {
    endpoint: IpcEndpoint,
    #[cfg(windows)]
    current_pipe: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
}

impl IpcListener {
    /// Binds a new current-user-only local IPC listener for `endpoint`.
    pub(crate) async fn bind(endpoint: IpcEndpoint) -> Result<Self, ClientError> {
        #[cfg(windows)]
        {
            let IpcEndpoint::NamedPipe(ref pipe_name) = endpoint;
            let first = natmux_net::create_owner_only_named_pipe(pipe_name, true)
                .map_err(|e| ClientError::io("create secure named pipe", e))?;
            Ok(Self {
                endpoint,
                current_pipe: Some(first),
            })
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let IpcEndpoint::UnixSocket(ref path) = endpoint;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| ClientError::io("create unix socket parent dir", e))?;
            }
            if path.exists() {
                match tokio::net::UnixStream::connect(path).await {
                    Ok(_) => {
                        return Err(ClientError::DaemonUnavailable(format!(
                            "IPC socket {} is already active",
                            path.display()
                        )));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        return Err(ClientError::DaemonUnavailable(format!(
                            "IPC socket {} is owned by another user (permission denied)",
                            path.display()
                        )));
                    }
                    Err(_) => {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
            let listener = tokio::net::UnixListener::bind(path)
                .map_err(|e| ClientError::io("bind unix socket", e))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| ClientError::io("chmod unix socket 0600", e))?;
            Ok(Self { endpoint, listener })
        }
    }

    /// Returns the bound [`IpcEndpoint`].
    pub(crate) fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }

    /// Accepts the next incoming local IPC stream (cancel-safe).
    pub(crate) async fn accept(&mut self) -> Result<IpcStream, ClientError> {
        #[cfg(windows)]
        {
            let IpcEndpoint::NamedPipe(ref pipe_name) = self.endpoint;
            let connect_res = {
                let server = self.current_pipe.as_ref().ok_or_else(|| {
                    ClientError::DaemonUnavailable("named pipe listener exhausted".to_owned())
                })?;
                server.connect().await
            };
            if let Err(err) = connect_res {
                // Replace the failed instance before returning so the listener stays usable.
                self.current_pipe = natmux_net::create_owner_only_named_pipe(pipe_name, false).ok();
                return Err(ClientError::io("accept named pipe client", err));
            }
            let connected = self
                .current_pipe
                .take()
                .ok_or_else(|| ClientError::DaemonUnavailable("named pipe missing".to_owned()))?;
            // Create the next listening instance immediately so concurrent clients do not race.
            self.current_pipe = Some(
                natmux_net::create_owner_only_named_pipe(pipe_name, false)
                    .map_err(|e| ClientError::io("create secure named pipe", e))?,
            );
            Ok(IpcStream::PipeServer(connected))
        }

        #[cfg(unix)]
        {
            let (stream, _) = self
                .listener
                .accept()
                .await
                .map_err(|e| ClientError::io("accept unix socket client", e))?;
            Ok(IpcStream::Unix(stream))
        }
    }
}

#[cfg(unix)]
impl Drop for IpcListener {
    fn drop(&mut self) {
        let IpcEndpoint::UnixSocket(ref path) = self.endpoint;
        let _ = std::fs::remove_file(path);
    }
}
