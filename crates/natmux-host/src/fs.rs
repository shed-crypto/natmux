//! Filesystem subsystem (`fs`) with canonical root containment, handle verification, and `BLAKE3` resume.

use std::collections::BTreeMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use bytes::Bytes;
use natmux_net::{FramedRecvStream, FramedSendStream, FsConfig};
use natmux_proto::constants::{FS_PART_SUFFIX, MAX_FS_CHUNK, MCP_MAX_LIST_ENTRIES};
use natmux_proto::wire::control::{OpenAccepted, OpenRejected};
use natmux_proto::wire::fs::{
    FsDone, FsEntry, FsFrame, FsGetRequest, FsHashRequest, FsHashResponse, FsListRequest,
    FsListResponse, FsMkdirRequest, FsOpen, FsPutRequest, FsRemoveRequest, FsRenameRequest,
    FsStatRequest, FsStatResponse, fs_open,
};
use natmux_proto::{Capability, ErrorCode, Role};
use tokio::sync::watch;

use crate::audit::{AuditEventKind, AuditLogger};
use crate::error::HostError;

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Effective peer filesystem root resolution policy.
#[derive(Debug, Clone)]
pub struct FsPeerPolicy {
    /// Peer role (used to distinguish unrestricted `Admin` vs restricted root access).
    pub role: Role,
    /// Optional peer-specific root overrides from `acl.toml`.
    pub peer_roots: Option<BTreeMap<String, PathBuf>>,
    /// Global host `[fs.roots]` map from `host.toml`.
    pub host_roots: BTreeMap<String, PathBuf>,
    /// Optional peer endpoint identifier for audit logging.
    pub peer_id: Option<String>,
    /// Optional peer alias for audit logging.
    pub peer_name: Option<String>,
}

/// Host filesystem subsystem executing `FsFrame` operations safely within permitted roots.
#[derive(Debug, Clone)]
pub struct FsSubsystem {
    host_roots: Arc<FsConfig>,
    audit: Option<AuditLogger>,
}

impl FsSubsystem {
    /// Creates an [`FsSubsystem`] backed by `host.toml` `[fs]` configuration.
    #[must_use]
    pub fn new(host_roots: FsConfig) -> Self {
        Self {
            host_roots: Arc::new(host_roots),
            audit: None,
        }
    }

    /// Attaches an optional [`AuditLogger`] to record `fs` metadata events.
    #[must_use]
    pub fn with_audit(mut self, audit: AuditLogger) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Builds a [`FsPeerPolicy`] from this host's configured roots and an optional peer override.
    #[must_use]
    pub fn policy_for_peer(
        &self,
        role: Role,
        peer_roots: Option<BTreeMap<String, PathBuf>>,
    ) -> FsPeerPolicy {
        FsPeerPolicy {
            role,
            peer_roots,
            host_roots: self.host_roots.roots.clone(),
            peer_id: None,
            peer_name: None,
        }
    }

    /// Attaches peer identity metadata to a policy for audit logging.
    #[must_use]
    pub fn policy_for_audited_peer(
        &self,
        role: Role,
        peer_roots: Option<BTreeMap<String, PathBuf>>,
        peer_id: impl Into<String>,
        peer_name: impl Into<String>,
    ) -> FsPeerPolicy {
        FsPeerPolicy {
            role,
            peer_roots,
            host_roots: self.host_roots.roots.clone(),
            peer_id: Some(peer_id.into()),
            peer_name: Some(peer_name.into()),
        }
    }

    /// Returns the required [`Capability`] for an [`FsOpen`] operation.
    #[must_use]
    pub fn required_capability(op: &fs_open::Op) -> Capability {
        match op {
            fs_open::Op::Stat(_)
            | fs_open::Op::List(_)
            | fs_open::Op::Get(_)
            | fs_open::Op::Hash(_) => Capability::FsRead,
            fs_open::Op::Put(_)
            | fs_open::Op::Mkdir(_)
            | fs_open::Op::Remove(_)
            | fs_open::Op::Rename(_) => Capability::FsWrite,
        }
    }

    /// Handles an accepted `Fs` stream and dispatches the single requested filesystem operation.
    pub async fn handle_stream(
        &self,
        stream_id: u64,
        open: FsOpen,
        policy: &FsPeerPolicy,
        mut send: FramedSendStream,
        mut recv: FramedRecvStream,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), HostError> {
        let peer_id = policy.peer_id.as_deref();
        let peer_name = policy.peer_name.as_deref();
        let op = match open.op() {
            Ok(op) => op.clone(),
            Err(err) => {
                send_fs_rejected(&mut send, ErrorCode::InvalidArgument, err.to_string()).await?;
                return Ok(());
            }
        };

        let result = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = send_fs_rejected(&mut send, ErrorCode::Internal, "connection closed").await;
                    return Ok(());
                }
                unreachable!()
            }
            res = self.execute_op(stream_id, op.clone(), policy, &mut send, &mut recv) => res,
        };

        match result {
            Ok((op_name, path, direction, bytes)) => {
                if let Some(audit) = &self.audit {
                    audit.record(
                        peer_id,
                        peer_name,
                        AuditEventKind::Fs {
                            op: op_name,
                            path,
                            direction,
                            bytes,
                            allowed: true,
                        },
                    );
                }
                let _ = send.finish();
                Ok(())
            }
            Err(err) => {
                if let Some(audit) = &self.audit {
                    audit.record(
                        peer_id,
                        peer_name,
                        AuditEventKind::Fs {
                            op: err.op,
                            path: err.path,
                            direction: "rejected".to_owned(),
                            bytes: 0,
                            allowed: false,
                        },
                    );
                }
                send_fs_rejected(&mut send, err.code, err.message).await?;
                Ok(())
            }
        }
    }

    async fn execute_op(
        &self,
        stream_id: u64,
        op: fs_open::Op,
        policy: &FsPeerPolicy,
        send: &mut FramedSendStream,
        recv: &mut FramedRecvStream,
    ) -> Result<(String, String, String, u64), FsOpError> {
        match op {
            fs_open::Op::Stat(req) => execute_stat(stream_id, req, policy, send).await,
            fs_open::Op::List(req) => execute_list(stream_id, req, policy, send).await,
            fs_open::Op::Get(req) => execute_get(stream_id, req, policy, send).await,
            fs_open::Op::Hash(req) => execute_hash(stream_id, req, policy, send).await,
            fs_open::Op::Put(req) => execute_put(stream_id, req, policy, send, recv).await,
            fs_open::Op::Mkdir(req) => execute_mkdir(stream_id, req, policy, send).await,
            fs_open::Op::Remove(req) => execute_remove(stream_id, req, policy, send).await,
            fs_open::Op::Rename(req) => execute_rename(stream_id, req, policy, send).await,
        }
    }
}

struct FsOpError {
    code: ErrorCode,
    message: String,
    op: String,
    path: String,
}

impl FsOpError {
    fn new(code: ErrorCode, message: impl Into<String>, op: &str, path: &str) -> Self {
        Self {
            code,
            message: message.into(),
            op: op.to_owned(),
            path: path.to_owned(),
        }
    }

    fn from_net(err: natmux_net::NetError, op: &str, path: &str) -> Self {
        Self::new(
            err.error_code().unwrap_or(ErrorCode::Internal),
            err.to_string(),
            op,
            path,
        )
    }
}

async fn send_frame_checked(
    send: &mut FramedSendStream,
    bytes: &[u8],
    op: &str,
    path: &str,
) -> Result<(), FsOpError> {
    send.send_encoded(bytes)
        .await
        .map_err(|e| FsOpError::from_net(e, op, path))
}

fn encode_checked(frame: &FsFrame, op: &str, path: &str) -> Result<Bytes, FsOpError> {
    frame
        .encode_to_bytes()
        .map_err(|e| FsOpError::new(ErrorCode::Internal, e.to_string(), op, path))
}

async fn join_blocking<T>(
    handle: tokio::task::JoinHandle<Result<T, (ErrorCode, String)>>,
    op: &str,
    path: &str,
) -> Result<T, FsOpError> {
    match handle.await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err((code, msg))) => Err(FsOpError::new(code, msg, op, path)),
        Err(err) => Err(FsOpError::new(
            ErrorCode::Internal,
            err.to_string(),
            op,
            path,
        )),
    }
}
/// Sends a [`FsFrame::Rejected`] frame and finishes the send half.
pub async fn send_fs_rejected(
    send: &mut FramedSendStream,
    code: ErrorCode,
    message: impl Into<String>,
) -> Result<(), HostError> {
    let bytes = FsFrame::Rejected(OpenRejected::new(code, message)).encode_to_bytes()?;
    send.send_encoded(&bytes).await?;
    let _ = send.finish();
    Ok(())
}

#[derive(Debug, Clone)]
struct ResolvedTarget {
    canonical_root: PathBuf,
    candidate_path: PathBuf,
    rel_components: Vec<String>,
}

fn resolve_policy_roots(policy: &FsPeerPolicy) -> (bool, BTreeMap<String, PathBuf>) {
    if let Some(peer_roots) = &policy.peer_roots {
        return (false, peer_roots.clone());
    }
    let unrestricted = policy.role == Role::Admin || policy.host_roots.is_empty();
    (unrestricted, policy.host_roots.clone())
}

/// Resolves a client-provided wire path against the peer's root policy and rejects
/// `..`, `\`, NUL bytes, Windows reserved names, and NTFS alternate data streams (`:`).
fn resolve_target_path(
    raw_path: &str,
    policy: &FsPeerPolicy,
) -> Result<ResolvedTarget, (ErrorCode, String)> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err((
            ErrorCode::InvalidArgument,
            "path must be non-empty and free of NUL bytes".to_owned(),
        ));
    }
    if raw_path.contains('\\') {
        return Err((
            ErrorCode::InvalidArgument,
            "path must use canonical `/` separators rather than `\\`".to_owned(),
        ));
    }

    let (unrestricted, named_roots) = resolve_policy_roots(policy);

    let (raw_root, rel_slice): (PathBuf, &str) = if let Some(rest) = raw_path.strip_prefix("~/") {
        if !unrestricted {
            return Err((
                ErrorCode::Forbidden,
                "home shortcut `~/` requires unrestricted filesystem access".to_owned(),
            ));
        }
        (resolve_home_dir()?, rest)
    } else if raw_path == "~" {
        if !unrestricted {
            return Err((
                ErrorCode::Forbidden,
                "home shortcut `~` requires unrestricted filesystem access".to_owned(),
            ));
        }
        (resolve_home_dir()?, "")
    } else if let Some(rest) = raw_path.strip_prefix('/') {
        if !unrestricted {
            return Err((
                ErrorCode::Forbidden,
                "absolute paths are forbidden for restricted filesystem peers".to_owned(),
            ));
        }
        if cfg!(windows) {
            if is_drive_prefix(rest) {
                let drive = &rest[..2];
                if rest.len() > 2 && !rest[2..].starts_with('/') {
                    return Err((
                        ErrorCode::InvalidArgument,
                        format!(
                            "drive-relative path `{raw_path}` is not allowed; use `{drive}/...`"
                        ),
                    ));
                }
                let drive_rest = rest[2..].strip_prefix('/').unwrap_or(&rest[2..]);
                (PathBuf::from(format!("{drive}\\")), drive_rest)
            } else {
                return Err((
                    ErrorCode::InvalidArgument,
                    "bare `/` paths are ambiguous on Windows; use `C:/...` or `~/...`".to_owned(),
                ));
            }
        } else {
            (PathBuf::from("/"), rest)
        }
    } else if is_drive_prefix(raw_path) {
        if !unrestricted {
            return Err((
                ErrorCode::Forbidden,
                "drive-letter paths are forbidden for restricted filesystem peers".to_owned(),
            ));
        }
        let drive = &raw_path[..2];
        if raw_path.len() > 2 && !raw_path[2..].starts_with('/') {
            return Err((
                ErrorCode::InvalidArgument,
                format!("drive-relative path `{raw_path}` is not allowed; use `{drive}/...`"),
            ));
        }
        let rest = raw_path[2..].strip_prefix('/').unwrap_or(&raw_path[2..]);
        let root_str = if cfg!(windows) {
            format!("{drive}\\")
        } else {
            format!("{drive}/")
        };
        (PathBuf::from(root_str), rest)
    } else {
        let (root_name, rest) = match raw_path.split_once('/') {
            Some((head, tail)) => (head, tail),
            None => (raw_path, ""),
        };
        validate_segment(root_name)?;
        let Some(mapped) = named_roots.get(root_name) else {
            return Err((
                ErrorCode::Forbidden,
                format!("unknown or unpermitted filesystem root `{root_name}`"),
            ));
        };
        (mapped.clone(), rest)
    };

    let rel_components = parse_relative_segments(rel_slice)?;
    let canonical_root = std::fs::canonicalize(&raw_root).map_err(|err| {
        (
            map_io_error_code(&err),
            format!(
                "failed to resolve filesystem root `{}`: {err}",
                raw_root.display()
            ),
        )
    })?;

    let mut candidate_path = canonical_root.clone();
    for seg in &rel_components {
        candidate_path.push(seg);
    }

    Ok(ResolvedTarget {
        canonical_root,
        candidate_path,
        rel_components,
    })
}

fn resolve_home_dir() -> Result<PathBuf, (ErrorCode, String)> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            (
                ErrorCode::NotFound,
                "unable to resolve home directory for `~`".to_owned(),
            )
        })
}

fn is_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/')
}

fn parse_relative_segments(rel: &str) -> Result<Vec<String>, (ErrorCode, String)> {
    let mut segments = Vec::new();
    for part in rel.split('/') {
        if part.is_empty() {
            continue;
        }
        validate_segment(part)?;
        segments.push(part.to_owned());
    }
    Ok(segments)
}

fn validate_segment(seg: &str) -> Result<(), (ErrorCode, String)> {
    if seg == "." || seg == ".." {
        return Err((
            ErrorCode::Forbidden,
            format!("path traversal segment `{seg}` is forbidden"),
        ));
    }
    if seg.contains(':') {
        return Err((
            ErrorCode::Forbidden,
            format!("colon in path segment `{seg}` is forbidden"),
        ));
    }
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Err((
            ErrorCode::Forbidden,
            format!("trailing whitespace or dot in `{seg}` is forbidden"),
        ));
    }
    let stem = seg.split('.').next().unwrap_or(seg);
    if WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err((
            ErrorCode::Forbidden,
            format!("reserved device name `{seg}` is forbidden"),
        ));
    }
    Ok(())
}

/// Verifies that an opened OS file handle resolves inside `canonical_root`.
fn verify_open_file_in_root(
    file: &File,
    canonical_root: &Path,
) -> Result<PathBuf, (ErrorCode, String)> {
    let resolved = final_path_from_handle(file)?;
    if !resolved.starts_with(canonical_root) {
        return Err((
            ErrorCode::Forbidden,
            "opened handle resolved outside permitted filesystem root".to_owned(),
        ));
    }
    Ok(resolved)
}

/// Verifies an existing filesystem path canonicalizes inside `canonical_root`.
fn verify_existing_path_in_root(
    path: &Path,
    canonical_root: &Path,
) -> Result<PathBuf, (ErrorCode, String)> {
    let canonical =
        std::fs::canonicalize(path).map_err(|err| (map_io_error_code(&err), err.to_string()))?;
    if !canonical.starts_with(canonical_root) {
        return Err((
            ErrorCode::Forbidden,
            "target path escaped permitted filesystem root".to_owned(),
        ));
    }
    Ok(canonical)
}

#[cfg(windows)]
fn final_path_from_handle(file: &File) -> Result<PathBuf, (ErrorCode, String)> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW,
    };

    let handle = file.as_raw_handle() as HANDLE;
    // VOLUME_NAME_DOS (`0`) matches `std::fs::canonicalize` `\\?\...` prefix formatting on Windows.
    let flags = FILE_NAME_NORMALIZED;
    let needed = unsafe { GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        let err = std::io::Error::last_os_error();
        return Err((map_io_error_code(&err), err.to_string()));
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, flags) };
    if written == 0 || written as usize > buf.len() {
        let err = std::io::Error::last_os_error();
        return Err((map_io_error_code(&err), err.to_string()));
    }
    buf.truncate(written as usize);
    Ok(PathBuf::from(OsString::from_wide(&buf)))
}

#[cfg(not(windows))]
fn final_path_from_handle(file: &File) -> Result<PathBuf, (ErrorCode, String)> {
    use std::os::unix::io::AsRawFd;

    let fd = file.as_raw_fd();
    let proc_path = PathBuf::from(format!("/proc/self/fd/{fd}"));
    if let Ok(resolved) = std::fs::canonicalize(&proc_path) {
        return Ok(resolved);
    }
    Err((
        ErrorCode::Internal,
        "unable to resolve file descriptor canonical path".to_owned(),
    ))
}

fn open_verified_file(
    path: &Path,
    canonical_root: &Path,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
) -> Result<File, (ErrorCode, String)> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(write)
        .append(append)
        .truncate(truncate)
        .create(create);
    let file = opts
        .open(path)
        .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
    verify_open_file_in_root(&file, canonical_root)?;
    Ok(file)
}

fn verify_and_prepare_parent(target: &ResolvedTarget) -> Result<PathBuf, (ErrorCode, String)> {
    if target.rel_components.is_empty() {
        return Err((
            ErrorCode::InvalidArgument,
            "destination path must name a file inside a root".to_owned(),
        ));
    }
    let mut current = target.canonical_root.clone();
    for seg in &target.rel_components[..target.rel_components.len() - 1] {
        current.push(seg);
        if !current.exists() {
            std::fs::create_dir(&current)
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
        }
        current = verify_existing_path_in_root(&current, &target.canonical_root)?;
    }
    Ok(current.join(&target.rel_components[target.rel_components.len() - 1]))
}

async fn execute_stat(
    stream_id: u64,
    req: FsStatRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "stat", &req.path))?;
    let path_for_task = req.path.clone();

    let entry = join_blocking(
        tokio::task::spawn_blocking(move || -> Result<Option<FsEntry>, (ErrorCode, String)> {
            let sym_meta = match std::fs::symlink_metadata(&target.candidate_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err((map_io_error_code(&err), err.to_string())),
            };
            if !sym_meta.file_type().is_symlink() {
                verify_existing_path_in_root(&target.candidate_path, &target.canonical_root)?;
            } else if let Ok(canon) = std::fs::canonicalize(&target.candidate_path)
                && !canon.starts_with(&target.canonical_root)
            {
                return Err((
                    ErrorCode::Forbidden,
                    "symlink target points outside permitted root".to_owned(),
                ));
            }
            let name = target
                .candidate_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(path_for_task);
            Ok(Some(metadata_to_fs_entry(name, &sym_meta)))
        }),
        "stat",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "stat", &req.path, send).await?;
    let resp = encode_checked(
        &FsFrame::StatResp(FsStatResponse { entry }),
        "stat",
        &req.path,
    )?;
    send_frame_checked(send, &resp, "stat", &req.path).await?;
    Ok(("stat".to_owned(), req.path, "metadata".to_owned(), 0))
}

async fn execute_list(
    stream_id: u64,
    req: FsListRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let limit = req
        .limit
        .map(|l| usize::try_from(l).unwrap_or(MCP_MAX_LIST_ENTRIES))
        .unwrap_or(MCP_MAX_LIST_ENTRIES)
        .clamp(1, MCP_MAX_LIST_ENTRIES);

    #[cfg(windows)]
    if req.path == "/" && resolve_policy_roots(policy).0 {
        let cursor = req.cursor.clone();
        let mut collected = Vec::new();
        for letter in b'A'..=b'Z' {
            let name = format!("{}:", letter as char);
            if let Some(after) = cursor.as_deref()
                && name.as_str() <= after
            {
                continue;
            }
            if Path::new(&format!("{name}\\")).exists() {
                collected.push(FsEntry {
                    name,
                    is_dir: true,
                    is_symlink: false,
                    size: 0,
                    mtime_unix_secs: None,
                    unix_mode: None,
                });
            }
        }
        let next_cursor = if collected.len() > limit {
            collected.truncate(limit);
            collected.last().map(|e| e.name.clone())
        } else {
            None
        };
        let count = u64::try_from(collected.len()).unwrap_or(0);
        send_accepted(stream_id, "list", &req.path, send).await?;
        let resp = encode_checked(
            &FsFrame::ListResp(FsListResponse {
                entries: collected,
                next_cursor,
            }),
            "list",
            &req.path,
        )?;
        send_frame_checked(send, &resp, "list", &req.path).await?;
        return Ok(("list".to_owned(), req.path, "metadata".to_owned(), count));
    }

    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "list", &req.path))?;
    let cursor = req.cursor.clone();

    let (entries, next_cursor) = join_blocking(
        tokio::task::spawn_blocking(
            move || -> Result<(Vec<FsEntry>, Option<String>), (ErrorCode, String)> {
                verify_existing_path_in_root(&target.candidate_path, &target.canonical_root)?;
                let meta = std::fs::metadata(&target.candidate_path)
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                if !meta.is_dir() {
                    return Err((
                        ErrorCode::InvalidArgument,
                        format!("`{}` is not a directory", target.candidate_path.display()),
                    ));
                }
                let dir_iter = std::fs::read_dir(&target.candidate_path)
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                let mut collected = Vec::new();
                for item in dir_iter {
                    let item = item.map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                    let name = item.file_name().to_string_lossy().into_owned();
                    if let Some(after) = cursor.as_deref()
                        && name.as_str() <= after
                    {
                        continue;
                    }
                    let meta = match std::fs::symlink_metadata(item.path()) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    collected.push(metadata_to_fs_entry(name, &meta));
                }
                collected.sort_by(|a, b| a.name.cmp(&b.name));
                let next_cursor = if collected.len() > limit {
                    collected.truncate(limit);
                    collected.last().map(|e| e.name.clone())
                } else {
                    None
                };
                Ok((collected, next_cursor))
            },
        ),
        "list",
        &req.path,
    )
    .await?;

    let count = u64::try_from(entries.len()).unwrap_or(0);
    send_accepted(stream_id, "list", &req.path, send).await?;
    let resp = encode_checked(
        &FsFrame::ListResp(FsListResponse {
            entries,
            next_cursor,
        }),
        "list",
        &req.path,
    )?;
    send_frame_checked(send, &resp, "list", &req.path).await?;
    Ok(("list".to_owned(), req.path, "metadata".to_owned(), count))
}

async fn execute_get(
    stream_id: u64,
    req: FsGetRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "get", &req.path))?;

    let mut file = join_blocking(
        tokio::task::spawn_blocking(move || -> Result<File, (ErrorCode, String)> {
            let mut f = open_verified_file(
                &target.candidate_path,
                &target.canonical_root,
                false,
                false,
                false,
                false,
            )?;
            let meta = f
                .metadata()
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            if meta.is_dir() {
                return Err((
                    ErrorCode::InvalidArgument,
                    "target path is a directory".to_owned(),
                ));
            }
            if req.offset > meta.len() {
                return Err((
                    ErrorCode::InvalidArgument,
                    format!("offset {} exceeds file size {}", req.offset, meta.len()),
                ));
            }
            f.seek(SeekFrom::Start(req.offset))
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            Ok(f)
        }),
        "get",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "get", &req.path, send).await?;

    let mut remaining = req.max_bytes.unwrap_or(u64::MAX);
    let mut hasher = blake3::Hasher::new();
    let mut transferred = 0u64;
    let mut buf = vec![0u8; MAX_FS_CHUNK];

    loop {
        if remaining == 0 {
            break;
        }
        let max_read = usize::try_from(remaining)
            .unwrap_or(MAX_FS_CHUNK)
            .min(MAX_FS_CHUNK);
        let (chunk, next_file, recycled) = join_blocking(
            tokio::task::spawn_blocking(move || {
                let mut n_read = 0usize;
                while n_read < max_read {
                    match file.read(&mut buf[n_read..max_read]) {
                        Ok(0) => break,
                        Ok(n) => n_read += n,
                        Err(err) => return Err((map_io_error_code(&err), err.to_string())),
                    }
                }
                let bytes = Bytes::copy_from_slice(&buf[..n_read]);
                Ok((bytes, file, buf))
            }),
            "get",
            &req.path,
        )
        .await?;
        file = next_file;
        buf = recycled;

        if chunk.is_empty() {
            break;
        }
        let len_u64 = chunk.len() as u64;
        hasher.update(&chunk);
        transferred = transferred.saturating_add(len_u64);
        remaining = remaining.saturating_sub(len_u64);

        let frame = encode_checked(&FsFrame::DataChunk(chunk), "get", &req.path)?;
        send_frame_checked(send, &frame, "get", &req.path).await?;
    }

    let done = encode_checked(
        &FsFrame::Done(FsDone {
            blake3_hex: hasher.finalize().to_hex().to_string(),
            bytes_transferred: transferred,
        }),
        "get",
        &req.path,
    )?;
    send_frame_checked(send, &done, "get", &req.path).await?;

    Ok((
        "get".to_owned(),
        req.path,
        "download".to_owned(),
        transferred,
    ))
}

async fn execute_hash(
    stream_id: u64,
    req: FsHashRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "hash", &req.path))?;

    let (blake3_hex, bytes_hashed) = join_blocking(
        tokio::task::spawn_blocking(move || -> Result<(String, u64), (ErrorCode, String)> {
            let mut file = open_verified_file(
                &target.candidate_path,
                &target.canonical_root,
                false,
                false,
                false,
                false,
            )?;
            let mut hasher = blake3::Hasher::new();
            let mut hashed = 0u64;
            let mut buf = vec![0u8; MAX_FS_CHUNK];
            while hashed < req.len {
                let to_read = usize::try_from(req.len - hashed)
                    .unwrap_or(MAX_FS_CHUNK)
                    .min(MAX_FS_CHUNK);
                let n = file
                    .read(&mut buf[..to_read])
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                hashed = hashed.saturating_add(n as u64);
            }
            Ok((hasher.finalize().to_hex().to_string(), hashed))
        }),
        "hash",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "hash", &req.path, send).await?;
    let resp = encode_checked(
        &FsFrame::HashResp(FsHashResponse {
            blake3_hex,
            bytes_hashed,
        }),
        "hash",
        &req.path,
    )?;
    send_frame_checked(send, &resp, "hash", &req.path).await?;
    Ok((
        "hash".to_owned(),
        req.path,
        "metadata".to_owned(),
        bytes_hashed,
    ))
}

async fn execute_put(
    stream_id: u64,
    req: FsPutRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
    recv: &mut FramedRecvStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "put", &req.path))?;
    if req.offset > req.size {
        return Err(FsOpError::new(
            ErrorCode::InvalidArgument,
            format!(
                "put offset {} exceeds declared size {}",
                req.offset, req.size
            ),
            "put",
            &req.path,
        ));
    }

    let (dest_path, part_path, mut part_file, canonical_root) = join_blocking(
        tokio::task::spawn_blocking(
            move || -> Result<(PathBuf, PathBuf, File, PathBuf), (ErrorCode, String)> {
                let canonical_root = target.canonical_root.clone();
                let dest_path = verify_and_prepare_parent(&target)?;
                if dest_path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    return Err((
                        ErrorCode::Forbidden,
                        "cannot overwrite symbolic link destination".to_owned(),
                    ));
                }
                let mut part_name = dest_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "upload".to_owned());
                part_name.push_str(FS_PART_SUFFIX);
                let part_path = dest_path.with_file_name(part_name);

                let truncate = req.offset == 0;
                let mut file =
                    open_verified_file(&part_path, &canonical_root, true, false, truncate, true)?;
                let cur_len = file
                    .metadata()
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?
                    .len();
                if req.offset > cur_len {
                    return Err((
                        ErrorCode::InvalidArgument,
                        format!(
                            "resume offset {} exceeds partial file size {}",
                            req.offset, cur_len
                        ),
                    ));
                }
                if req.offset < cur_len {
                    file.set_len(req.offset)
                        .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                }
                file.seek(SeekFrom::Start(req.offset))
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                Ok((dest_path, part_path, file, canonical_root))
            },
        ),
        "put",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "put", &req.path, send).await?;

    let mut written_this_transfer = 0u64;
    let client_done: FsDone;

    loop {
        let Some(raw) = recv
            .recv_raw()
            .await
            .map_err(|e| FsOpError::from_net(e, "put", &req.path))?
        else {
            return Err(FsOpError::new(
                ErrorCode::InvalidArgument,
                "upload stream ended before FsFrame::Done",
                "put",
                &req.path,
            ));
        };

        match FsFrame::from_raw(raw).map_err(|e| {
            FsOpError::new(ErrorCode::InvalidArgument, e.to_string(), "put", &req.path)
        })? {
            FsFrame::DataChunk(chunk) => {
                let chunk_len = chunk.len() as u64;
                if req.offset + written_this_transfer + chunk_len > req.size {
                    return Err(FsOpError::new(
                        ErrorCode::LimitExceeded,
                        "uploaded bytes exceed declared FsPutRequest.size",
                        "put",
                        &req.path,
                    ));
                }
                part_file = join_blocking(
                    tokio::task::spawn_blocking(move || -> Result<File, (ErrorCode, String)> {
                        part_file
                            .write_all(&chunk)
                            .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                        Ok(part_file)
                    }),
                    "put",
                    &req.path,
                )
                .await?;
                written_this_transfer = written_this_transfer.saturating_add(chunk_len);
            }
            FsFrame::Done(done) => {
                client_done = done;
                break;
            }
            other => {
                return Err(FsOpError::new(
                    ErrorCode::InvalidArgument,
                    format!("unexpected frame during upload: {other:?}"),
                    "put",
                    &req.path,
                ));
            }
        }
    }

    let total_expected = req.size;
    let actual_hash = join_blocking(
        tokio::task::spawn_blocking(move || -> Result<String, (ErrorCode, String)> {
            part_file
                .sync_all()
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            let actual_len = part_file
                .metadata()
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?
                .len();
            if actual_len != total_expected {
                return Err((
                    ErrorCode::InvalidArgument,
                    format!("upload incomplete: got {actual_len} bytes, expected {total_expected}"),
                ));
            }

            part_file
                .seek(SeekFrom::Start(0))
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; MAX_FS_CHUNK];
            loop {
                let n = part_file
                    .read(&mut buf)
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            let digest = hasher.finalize().to_hex().to_string();
            if !client_done.blake3_hex.is_empty()
                && !client_done.blake3_hex.eq_ignore_ascii_case(&digest)
            {
                return Err((
                    ErrorCode::InvalidArgument,
                    format!(
                        "upload BLAKE3 checksum mismatch: expected {}, computed {digest}",
                        client_done.blake3_hex
                    ),
                ));
            }

            drop(part_file);
            verify_existing_path_in_root(&part_path, &canonical_root)?;
            std::fs::rename(&part_path, &dest_path)
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            Ok(digest)
        }),
        "put",
        &req.path,
    )
    .await?;

    let host_done = encode_checked(
        &FsFrame::Done(FsDone {
            blake3_hex: actual_hash,
            bytes_transferred: written_this_transfer,
        }),
        "put",
        &req.path,
    )?;
    send_frame_checked(send, &host_done, "put", &req.path).await?;

    Ok((
        "put".to_owned(),
        req.path,
        "upload".to_owned(),
        written_this_transfer,
    ))
}

async fn execute_mkdir(
    stream_id: u64,
    req: FsMkdirRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "mkdir", &req.path))?;

    join_blocking(
        tokio::task::spawn_blocking(move || -> Result<(), (ErrorCode, String)> {
            let mut current = target.canonical_root.clone();
            for seg in &target.rel_components {
                current.push(seg);
                if !current.exists() {
                    std::fs::create_dir(&current)
                        .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                }
                current = verify_existing_path_in_root(&current, &target.canonical_root)?;
            }
            Ok(())
        }),
        "mkdir",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "mkdir", &req.path, send).await?;
    send_meta_done(send, "mkdir", &req.path).await?;
    Ok(("mkdir".to_owned(), req.path, "metadata".to_owned(), 0))
}

async fn execute_remove(
    stream_id: u64,
    req: FsRemoveRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let target = resolve_target_path(&req.path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "remove", &req.path))?;
    if target.rel_components.is_empty() {
        return Err(FsOpError::new(
            ErrorCode::Forbidden,
            "cannot remove filesystem root itself",
            "remove",
            &req.path,
        ));
    }

    join_blocking(
        tokio::task::spawn_blocking(move || -> Result<(), (ErrorCode, String)> {
            let meta = std::fs::symlink_metadata(&target.candidate_path)
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            if meta.file_type().is_symlink() {
                if let Some(parent) = target.candidate_path.parent() {
                    verify_existing_path_in_root(parent, &target.canonical_root)?;
                }
                std::fs::remove_file(&target.candidate_path)
                    .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
                return Ok(());
            }
            verify_existing_path_in_root(&target.candidate_path, &target.canonical_root)?;
            if meta.is_dir() {
                if req.recursive {
                    std::fs::remove_dir_all(&target.candidate_path)
                } else {
                    std::fs::remove_dir(&target.candidate_path)
                }
            } else {
                std::fs::remove_file(&target.candidate_path)
            }
            .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            Ok(())
        }),
        "remove",
        &req.path,
    )
    .await?;

    send_accepted(stream_id, "remove", &req.path, send).await?;
    send_meta_done(send, "remove", &req.path).await?;
    Ok(("remove".to_owned(), req.path, "metadata".to_owned(), 0))
}

async fn execute_rename(
    stream_id: u64,
    req: FsRenameRequest,
    policy: &FsPeerPolicy,
    send: &mut FramedSendStream,
) -> Result<(String, String, String, u64), FsOpError> {
    let from = resolve_target_path(&req.from_path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "rename", &req.from_path))?;
    let to = resolve_target_path(&req.to_path, policy)
        .map_err(|(c, m)| FsOpError::new(c, m, "rename", &req.to_path))?;
    if from.rel_components.is_empty() || to.rel_components.is_empty() {
        return Err(FsOpError::new(
            ErrorCode::Forbidden,
            "cannot rename filesystem root directory",
            "rename",
            &req.from_path,
        ));
    }

    join_blocking(
        tokio::task::spawn_blocking(move || -> Result<(), (ErrorCode, String)> {
            verify_existing_path_in_root(&from.candidate_path, &from.canonical_root)?;
            let dest_path = verify_and_prepare_parent(&to)?;
            std::fs::rename(&from.candidate_path, &dest_path)
                .map_err(|err| (map_io_error_code(&err), err.to_string()))?;
            Ok(())
        }),
        "rename",
        &req.from_path,
    )
    .await?;

    send_accepted(stream_id, "rename", &req.to_path, send).await?;
    send_meta_done(send, "rename", &req.to_path).await?;
    Ok(("rename".to_owned(), req.to_path, "metadata".to_owned(), 0))
}

async fn send_accepted(
    stream_id: u64,
    op_name: &str,
    path: &str,
    send: &mut FramedSendStream,
) -> Result<(), FsOpError> {
    let frame = encode_checked(
        &FsFrame::Accepted(OpenAccepted {
            stream_id,
            detail: op_name.to_owned(),
        }),
        op_name,
        path,
    )?;
    send_frame_checked(send, &frame, op_name, path).await
}

async fn send_meta_done(
    send: &mut FramedSendStream,
    op_name: &str,
    path: &str,
) -> Result<(), FsOpError> {
    let frame = encode_checked(
        &FsFrame::Done(FsDone {
            blake3_hex: String::new(),
            bytes_transferred: 0,
        }),
        op_name,
        path,
    )?;
    send_frame_checked(send, &frame, op_name, path).await
}

#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

#[cfg(windows)]
fn classify_windows_attrs(meta_is_dir: bool, meta_is_symlink: bool, attrs: u32) -> (bool, bool) {
    (
        meta_is_dir || (attrs & WIN_FILE_ATTRIBUTE_DIRECTORY) != 0,
        meta_is_symlink || (attrs & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0,
    )
}

fn metadata_to_fs_entry(name: String, meta: &Metadata) -> FsEntry {
    let mtime_unix_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());

    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode())
    };
    #[cfg(not(unix))]
    let unix_mode = None;

    #[cfg(windows)]
    let (is_dir, is_symlink) = {
        use std::os::windows::fs::MetadataExt;
        classify_windows_attrs(
            meta.is_dir(),
            meta.file_type().is_symlink(),
            meta.file_attributes(),
        )
    };
    #[cfg(not(windows))]
    let (is_dir, is_symlink) = (meta.is_dir(), meta.file_type().is_symlink());

    FsEntry {
        name,
        is_dir,
        is_symlink,
        size: if is_dir { 0 } else { meta.len() },
        mtime_unix_secs,
        unix_mode,
    }
}

fn map_io_error_code(err: &std::io::Error) -> ErrorCode {
    match err.kind() {
        std::io::ErrorKind::NotFound => ErrorCode::NotFound,
        std::io::ErrorKind::PermissionDenied => ErrorCode::Forbidden,
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::AlreadyExists => {
            ErrorCode::InvalidArgument
        }
        _ => ErrorCode::Internal,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static FS_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn path_resolution_enforces_roots_and_blocks_traversal_reserved_and_ads() {
        let seq = FS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root_dir =
            std::env::temp_dir().join(format!("natmux-fs-root-{}-{seq}", std::process::id()));
        let outside_dir =
            std::env::temp_dir().join(format!("natmux-fs-outside-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let mut roots = BTreeMap::new();
        roots.insert("proj".to_owned(), root_dir.clone());
        let restricted = FsPeerPolicy {
            role: Role::Agent,
            peer_roots: Some(roots),
            host_roots: BTreeMap::new(),
            peer_id: None,
            peer_name: None,
        };

        let ok = resolve_target_path("proj/src/main.rs", &restricted).unwrap();
        assert!(ok.candidate_path.starts_with(&ok.canonical_root));

        for bad in [
            "proj/../outside",
            "proj\\src\\main.rs",
            "proj/file.txt:ads",
            "proj/NUL",
            "proj/com1.txt",
            "proj/trailing.",
            "proj/trailing ",
            "D:/Windows/System32",
            "~/secret",
            "/etc/passwd",
            "other_root/file",
        ] {
            assert!(
                resolve_target_path(bad, &restricted).is_err(),
                "path `{bad}` must be rejected"
            );
        }

        // Open handle containment rejects files outside canonical root even if requested directly.
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&outside_file, b"secret").unwrap();
        let f = File::open(&outside_file).unwrap();
        assert_eq!(
            verify_open_file_in_root(&f, &ok.canonical_root)
                .unwrap_err()
                .0,
            ErrorCode::Forbidden
        );
        drop(f);

        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn unrestricted_path_resolution_rejects_drive_relative_and_windows_bare_root() {
        let admin = FsPeerPolicy {
            role: Role::Admin,
            peer_roots: None,
            host_roots: BTreeMap::new(),
            peer_id: None,
            peer_name: None,
        };
        let err = resolve_target_path("C:relative.txt", &admin).unwrap_err();
        assert_eq!(err.0, ErrorCode::Forbidden);

        #[cfg(windows)]
        {
            let err = resolve_target_path("/Windows", &admin).unwrap_err();
            assert_eq!(err.0, ErrorCode::InvalidArgument);
            let ok = resolve_target_path("/C:/", &admin).unwrap();
            assert!(ok.candidate_path.starts_with(&ok.canonical_root));
        }
    }

    #[test]
    fn metadata_to_fs_entry_reports_dir_and_file_sizes_accurately() {
        let seq = FS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("natmux-fs-meta-{}-{seq}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hello.bin");
        std::fs::write(&file, b"12345").unwrap();

        let dir_meta = std::fs::symlink_metadata(&dir).unwrap();
        let dir_entry = metadata_to_fs_entry("dir".to_owned(), &dir_meta);
        assert!(dir_entry.is_dir);
        assert_eq!(dir_entry.size, 0);

        let file_meta = std::fs::symlink_metadata(&file).unwrap();
        let file_entry = metadata_to_fs_entry("hello.bin".to_owned(), &file_meta);
        assert!(!file_entry.is_dir);
        assert_eq!(file_entry.size, 5);

        #[cfg(windows)]
        {
            assert_eq!(
                classify_windows_attrs(
                    false,
                    false,
                    WIN_FILE_ATTRIBUTE_DIRECTORY | WIN_FILE_ATTRIBUTE_REPARSE_POINT
                ),
                (true, true)
            );
            assert_eq!(
                classify_windows_attrs(false, false, WIN_FILE_ATTRIBUTE_REPARSE_POINT),
                (false, true)
            );
            assert_eq!(classify_windows_attrs(false, false, 0), (false, false));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
