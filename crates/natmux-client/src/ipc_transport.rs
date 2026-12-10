//! Platform-specific local IPC listener and connector derived from `ConfigPaths`.

use std::path::{Component, Path, PathBuf};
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
            let first = create_secure_pipe_instance(pipe_name, true)?;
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
                self.current_pipe = create_secure_pipe_instance(pipe_name, false).ok();
                return Err(ClientError::io("accept named pipe client", err));
            }
            let connected = self
                .current_pipe
                .take()
                .ok_or_else(|| ClientError::DaemonUnavailable("named pipe missing".to_owned()))?;
            // Create the next listening instance immediately so concurrent clients do not race.
            self.current_pipe = Some(create_secure_pipe_instance(pipe_name, false)?);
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

#[cfg(windows)]
fn create_secure_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, ClientError> {
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sd = build_current_user_security_descriptor()
        .map_err(|e| ClientError::io("build named pipe security descriptor", e))?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr(),
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.pipe_mode(PipeMode::Byte)
        .reject_remote_clients(true)
        .first_pipe_instance(first_instance);

    // Safety: `sa` points to a valid `SECURITY_ATTRIBUTES` whose descriptor outlives this call.
    unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast::<c_void>()) }
        .map_err(|e| ClientError::io("create secure named pipe", e))
}

#[cfg(windows)]
struct LocalAllocGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl LocalAllocGuard {
    fn ptr(&self) -> *mut std::ffi::c_void {
        self.0
    }
}

#[cfg(windows)]
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn build_current_user_security_descriptor() -> Result<LocalAllocGuard, std::io::Error> {
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed = 0u32;
    let ok = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(err);
        }
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Safety: `GetTokenInformation(TokenUser)` initializes a `TOKEN_USER` at the start of `buf`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wstr: windows_sys::core::PWSTR = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let _sid_guard = LocalAllocGuard(sid_wstr.cast());

    let sid_len = unsafe {
        let mut len = 0usize;
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        len
    };
    let sid_slice = unsafe { std::slice::from_raw_parts(sid_wstr, sid_len) };
    let sid_str = String::from_utf16(sid_slice)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid user SID"))?;

    // Protected DACL granting Generic All exclusively to the current user SID.
    let sddl = format!("D:P(A;;GA;;;{sid_str})\0");
    let sddl_w: Vec<u16> = sddl.encode_utf16().collect();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error());
    }

    Ok(LocalAllocGuard(sd))
}
