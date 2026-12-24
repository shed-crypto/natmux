//! High-level remote filesystem and resumable transfer helpers built on `StreamType::Fs`.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use natmux_proto::constants::{FS_PART_SUFFIX, MAX_FS_CHUNK, MAX_PARALLEL_FS_TRANSFERS};
use natmux_proto::wire::fs::{
    FsDone, FsEntry, FsFrame, FsGetRequest, FsHashRequest, FsHashResponse, FsListRequest,
    FsListResponse, FsMkdirRequest, FsOpen, FsPutRequest, FsRemoveRequest, FsRenameRequest,
    FsStatRequest, fs_open,
};
use natmux_proto::{ErrorCode, StreamType};
use prost::Message;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::client_api::DaemonClient;
use crate::error::ClientError;

/// Options controlling recursive and non-clobbering file transfer behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct CopyOptions {
    /// Copy directories recursively (`natmux cp -r`).
    pub recursive: bool,
    /// Skip overwriting existing destination files (`natmux cp -n`).
    pub no_clobber: bool,
    /// Follow symbolic links during recursive traversal (`natmux cp -L`).
    pub follow_symlinks: bool,
}

/// Summary metrics returned by [`cp_upload`] and [`cp_download`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransferReport {
    /// Number of files transferred to completion.
    pub files_transferred: usize,
    /// Number of files skipped due to `no_clobber` or unfollowed symlinks.
    pub files_skipped: usize,
    /// Total file payload bytes transmitted over QUIC during this run.
    pub bytes_transferred: u64,
}

/// Incremental progress snapshot reported during `cp` uploads and downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    /// Cumulative bytes transferred so far (including resumed offsets when applicable).
    pub transferred_bytes: u64,
    /// Total expected payload size in bytes, when known.
    pub total_bytes: Option<u64>,
}

/// Callback invoked as file chunks are sent or received during `cp`.
pub type ProgressCallback = Arc<dyn Fn(TransferProgress) + Send + Sync>;

struct ProgressTracker {
    transferred: AtomicU64,
    total_bytes: Option<u64>,
    callback: Option<ProgressCallback>,
}

impl ProgressTracker {
    fn new(total_bytes: Option<u64>, callback: Option<ProgressCallback>) -> Arc<Self> {
        Arc::new(Self {
            transferred: AtomicU64::new(0),
            total_bytes,
            callback,
        })
    }

    fn add(&self, delta: u64) {
        let now = self.transferred.fetch_add(delta, Ordering::Relaxed) + delta;
        if let Some(cb) = &self.callback {
            cb(TransferProgress {
                transferred_bytes: now,
                total_bytes: self.total_bytes,
            });
        }
    }
}

/// Queries metadata for `remote_path` on `peer`, returning `Ok(None)` when absent.
pub async fn remote_stat(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
) -> Result<Option<FsEntry>, ClientError> {
    let op = fs_open::Op::Stat(FsStatRequest {
        path: remote_path.to_owned(),
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;
    let raw = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(raw)? {
        FsFrame::StatResp(resp) => Ok(resp.entry),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("StatResp", &other)),
    }
}

/// Lists one page of directory entries at `remote_path` on `peer`.
pub async fn remote_ls(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    cursor: Option<String>,
    limit: Option<u32>,
) -> Result<FsListResponse, ClientError> {
    let op = fs_open::Op::List(FsListRequest {
        path: remote_path.to_owned(),
        cursor,
        limit,
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;
    let raw = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(raw)? {
        FsFrame::ListResp(resp) => Ok(resp),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("ListResp", &other)),
    }
}

/// Creates directory `remote_path` (including parents) on `peer`.
pub async fn remote_mkdir(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
) -> Result<(), ClientError> {
    simple_fs_meta_op(
        client,
        peer,
        fs_open::Op::Mkdir(FsMkdirRequest {
            path: remote_path.to_owned(),
        }),
    )
    .await
}

/// Removes a file or directory at `remote_path` on `peer`.
pub async fn remote_remove(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    recursive: bool,
) -> Result<(), ClientError> {
    simple_fs_meta_op(
        client,
        peer,
        fs_open::Op::Remove(FsRemoveRequest {
            path: remote_path.to_owned(),
            recursive,
        }),
    )
    .await
}

/// Renames or moves a remote file or directory within permitted roots.
pub async fn remote_rename(
    client: &DaemonClient,
    peer: &str,
    from_path: &str,
    to_path: &str,
) -> Result<(), ClientError> {
    simple_fs_meta_op(
        client,
        peer,
        fs_open::Op::Rename(FsRenameRequest {
            from_path: from_path.to_owned(),
            to_path: to_path.to_owned(),
        }),
    )
    .await
}

/// Downloads up to `max_bytes` starting at `offset` from a remote file into memory (for MCP `read_file`).
pub async fn remote_read_bytes(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    offset: u64,
    max_bytes: u64,
) -> Result<Vec<u8>, ClientError> {
    let op = fs_open::Op::Get(FsGetRequest {
        path: remote_path.to_owned(),
        offset,
        max_bytes: Some(max_bytes),
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;

    let mut out = Vec::with_capacity(usize::try_from(max_bytes).unwrap_or(0).min(65536));
    loop {
        let raw = stream
            .recv_raw()
            .await?
            .ok_or(natmux_net::NetError::UnexpectedEof)?;
        match FsFrame::from_raw(raw)? {
            FsFrame::DataChunk(chunk) => out.extend_from_slice(&chunk),
            FsFrame::Done(_) => return Ok(out),
            FsFrame::Rejected(rej) => return Err(rejected_err(rej.code, rej.message)),
            other => return Err(unexpected_fs_frame("DataChunk/Done", &other)),
        }
    }
}

/// Atomically writes an in-memory buffer to `remote_path` via `.natmux-part` + `BLAKE3` verification.
pub async fn remote_write_bytes(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    data: &[u8],
) -> Result<(), ClientError> {
    let digest = blake3::hash(data).to_hex().to_string();
    let op = fs_open::Op::Put(FsPutRequest {
        path: remote_path.to_owned(),
        size: data.len() as u64,
        offset: 0,
        mtime_unix_secs: None,
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;

    for chunk in data.chunks(MAX_FS_CHUNK) {
        let frame = FsFrame::DataChunk(Bytes::copy_from_slice(chunk)).encode_to_bytes()?;
        stream.send_encoded(&frame).await?;
    }
    let done = FsFrame::Done(FsDone {
        blake3_hex: digest,
        bytes_transferred: data.len() as u64,
    })
    .encode_to_bytes()?;
    stream.send_encoded(&done).await?;

    let reply = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(reply)? {
        FsFrame::Done(_) => Ok(()),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("Done", &other)),
    }
}

/// Uploads a local file or directory (`opts.recursive`) to `peer:remote_path` with `.natmux-part` resume.
pub async fn cp_upload(
    client: &DaemonClient,
    local_path: &Path,
    peer: &str,
    remote_path: &str,
    opts: CopyOptions,
) -> Result<TransferReport, ClientError> {
    cp_upload_with_progress(client, local_path, peer, remote_path, opts, None).await
}

/// Uploads a local file or directory while reporting incremental byte progress via `on_progress`.
pub async fn cp_upload_with_progress(
    client: &DaemonClient,
    local_path: &Path,
    peer: &str,
    remote_path: &str,
    opts: CopyOptions,
    on_progress: Option<ProgressCallback>,
) -> Result<TransferReport, ClientError> {
    let meta = std::fs::symlink_metadata(local_path)
        .map_err(|e| ClientError::io("stat local upload source", e))?;
    if meta.is_dir() {
        if !opts.recursive {
            return Err(ClientError::InvalidArgument(format!(
                "`{}` is a directory; pass `-r` to copy directories",
                local_path.display()
            )));
        }
        return upload_directory(client, local_path, peer, remote_path, opts, on_progress).await;
    }

    let final_remote = match remote_stat(client, peer, remote_path).await? {
        Some(entry) if entry.is_dir => {
            let name = local_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    ClientError::InvalidArgument("local source has no file name".to_owned())
                })?;
            join_remote_path(remote_path, &name)
        }
        _ => remote_path.to_owned(),
    };

    let tracker = ProgressTracker::new(Some(meta.len()), on_progress);
    upload_single_file(client, local_path, peer, &final_remote, opts, tracker).await
}

/// Downloads a remote file or directory (`opts.recursive`) from `peer:remote_path` to `local_path`
/// with `.natmux-part` `BLAKE3` prefix verification and resume.
pub async fn cp_download(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    local_path: &Path,
    opts: CopyOptions,
) -> Result<TransferReport, ClientError> {
    cp_download_with_progress(client, peer, remote_path, local_path, opts, None).await
}

/// Downloads a remote file or directory while reporting incremental byte progress via `on_progress`.
pub async fn cp_download_with_progress(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    local_path: &Path,
    opts: CopyOptions,
    on_progress: Option<ProgressCallback>,
) -> Result<TransferReport, ClientError> {
    let Some(entry) = remote_stat(client, peer, remote_path).await? else {
        return Err(ClientError::RemoteRejected {
            code: ErrorCode::NotFound,
            message: format!("remote path `{remote_path}` not found"),
        });
    };

    if entry.is_dir {
        if !opts.recursive {
            return Err(ClientError::InvalidArgument(format!(
                "remote `{remote_path}` is a directory; pass `-r` to copy directories"
            )));
        }
        return download_directory(client, peer, remote_path, local_path, opts, on_progress).await;
    }

    let final_local = if local_path.is_dir() {
        let name = remote_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("downloaded");
        local_path.join(name)
    } else {
        local_path.to_path_buf()
    };

    let tracker = ProgressTracker::new(Some(entry.size), on_progress);
    download_single_file(
        client,
        peer,
        remote_path,
        entry.size,
        &final_local,
        opts,
        tracker,
    )
    .await
}

async fn upload_directory(
    client: &DaemonClient,
    local_root: &Path,
    peer: &str,
    remote_root: &str,
    opts: CopyOptions,
    on_progress: Option<ProgressCallback>,
) -> Result<TransferReport, ClientError> {
    remote_mkdir(client, peer, remote_root).await?;
    let mut dirs = vec![(local_root.to_path_buf(), remote_root.to_owned())];
    let mut file_tasks = Vec::new();
    let mut skipped = 0usize;

    while let Some((dir_local, dir_remote)) = dirs.pop() {
        let entries = std::fs::read_dir(&dir_local)
            .map_err(|e| ClientError::io("read local directory", e))?;
        for item in entries {
            let item = item.map_err(|e| ClientError::io("read local dir entry", e))?;
            let path = item.path();
            let sym_meta = std::fs::symlink_metadata(&path)
                .map_err(|e| ClientError::io("stat local dir entry", e))?;
            let eff_meta = if sym_meta.file_type().is_symlink() {
                if !opts.follow_symlinks {
                    skipped += 1;
                    continue;
                }
                std::fs::metadata(&path).map_err(|e| ClientError::io("stat symlink target", e))?
            } else {
                sym_meta
            };
            let name = item.file_name().to_string_lossy().into_owned();
            let child_remote = join_remote_path(&dir_remote, &name);
            if eff_meta.is_dir() {
                remote_mkdir(client, peer, &child_remote).await?;
                dirs.push((path, child_remote));
            } else {
                file_tasks.push((path, child_remote));
            }
        }
    }

    let total_bytes: u64 = file_tasks
        .iter()
        .filter_map(|(src, _)| std::fs::metadata(src).ok().map(|m| m.len()))
        .sum();
    let tracker = ProgressTracker::new(Some(total_bytes), on_progress);
    let sem = Arc::new(Semaphore::new(MAX_PARALLEL_FS_TRANSFERS));
    let mut join_set = JoinSet::new();
    for (src, dst) in file_tasks {
        let client_cloned = client.clone();
        let peer_owned = peer.to_owned();
        let sem_cloned = Arc::clone(&sem);
        let tracker_cloned = Arc::clone(&tracker);
        join_set.spawn(async move {
            let _permit = sem_cloned
                .acquire_owned()
                .await
                .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))?;
            upload_single_file(
                &client_cloned,
                &src,
                &peer_owned,
                &dst,
                opts,
                tracker_cloned,
            )
            .await
        });
    }

    let mut report = TransferReport {
        files_skipped: skipped,
        ..TransferReport::default()
    };
    while let Some(res) = join_set.join_next().await {
        let sub = res.map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??;
        report.files_transferred += sub.files_transferred;
        report.files_skipped += sub.files_skipped;
        report.bytes_transferred += sub.bytes_transferred;
    }
    Ok(report)
}

async fn download_directory(
    client: &DaemonClient,
    peer: &str,
    remote_root: &str,
    local_root: &Path,
    opts: CopyOptions,
    on_progress: Option<ProgressCallback>,
) -> Result<TransferReport, ClientError> {
    std::fs::create_dir_all(local_root)
        .map_err(|e| ClientError::io("create local download dir", e))?;

    let mut dirs = vec![(remote_root.to_owned(), local_root.to_path_buf())];
    let mut files = Vec::new();
    let mut skipped = 0usize;

    while let Some((dir_remote, dir_local)) = dirs.pop() {
        let mut cursor = None;
        loop {
            let page = remote_ls(client, peer, &dir_remote, cursor, None).await?;
            for entry in page.entries {
                if entry.is_symlink && !opts.follow_symlinks {
                    skipped += 1;
                    continue;
                }
                let child_remote = join_remote_path(&dir_remote, &entry.name);
                let child_local = dir_local.join(&entry.name);
                if entry.is_dir {
                    std::fs::create_dir_all(&child_local)
                        .map_err(|e| ClientError::io("create local subdir", e))?;
                    dirs.push((child_remote, child_local));
                } else {
                    files.push((child_remote, entry.size, child_local));
                }
            }
            if page.next_cursor.is_none() {
                break;
            }
            cursor = page.next_cursor;
        }
    }

    let total_bytes: u64 = files.iter().map(|(_, size, _)| *size).sum();
    let tracker = ProgressTracker::new(Some(total_bytes), on_progress);
    let sem = Arc::new(Semaphore::new(MAX_PARALLEL_FS_TRANSFERS));
    let mut join_set = JoinSet::new();
    for (src, size, dst) in files {
        let client_cloned = client.clone();
        let peer_owned = peer.to_owned();
        let sem_cloned = Arc::clone(&sem);
        let tracker_cloned = Arc::clone(&tracker);
        join_set.spawn(async move {
            let _permit = sem_cloned
                .acquire_owned()
                .await
                .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))?;
            download_single_file(
                &client_cloned,
                &peer_owned,
                &src,
                size,
                &dst,
                opts,
                tracker_cloned,
            )
            .await
        });
    }

    let mut report = TransferReport {
        files_skipped: skipped,
        ..TransferReport::default()
    };
    while let Some(res) = join_set.join_next().await {
        let sub = res.map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??;
        report.files_transferred += sub.files_transferred;
        report.files_skipped += sub.files_skipped;
        report.bytes_transferred += sub.bytes_transferred;
    }
    Ok(report)
}

async fn upload_single_file(
    client: &DaemonClient,
    local_path: &Path,
    peer: &str,
    remote_path: &str,
    opts: CopyOptions,
    tracker: Arc<ProgressTracker>,
) -> Result<TransferReport, ClientError> {
    if opts.no_clobber && remote_stat(client, peer, remote_path).await?.is_some() {
        return Ok(TransferReport {
            files_skipped: 1,
            ..TransferReport::default()
        });
    }

    let (total_size, full_hash, part_remote_check) = {
        let p = local_path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(u64, String, PathBuf), ClientError> {
            let mut file = File::open(&p).map_err(|e| ClientError::io("open upload source", e))?;
            let size = file
                .metadata()
                .map_err(|e| ClientError::io("stat upload source", e))?
                .len();
            let digest = hash_reader(&mut file, size)?;
            Ok((size, digest, p))
        })
        .await
        .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??
    };

    let part_remote = format!("{remote_path}{FS_PART_SUFFIX}");
    let mut resume_offset = 0u64;
    if let Some(part_entry) = remote_stat(client, peer, &part_remote).await?
        && part_entry.size > 0
        && part_entry.size <= total_size
    {
        let remote_prefix = remote_hash_prefix(client, peer, &part_remote, part_entry.size).await?;
        let local_prefix = {
            let p = part_remote_check.clone();
            let prefix_len = part_entry.size;
            tokio::task::spawn_blocking(move || -> Result<String, ClientError> {
                let mut f = File::open(&p).map_err(|e| ClientError::io("open upload prefix", e))?;
                hash_reader(&mut f, prefix_len)
            })
            .await
            .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??
        };
        if remote_prefix.bytes_hashed == part_entry.size
            && remote_prefix.blake3_hex.eq_ignore_ascii_case(&local_prefix)
        {
            resume_offset = part_entry.size;
        }
    }

    let op = fs_open::Op::Put(FsPutRequest {
        path: remote_path.to_owned(),
        size: total_size,
        offset: resume_offset,
        mtime_unix_secs: None,
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;

    let mut file = {
        let p = local_path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<File, ClientError> {
            let mut f = File::open(&p).map_err(|e| ClientError::io("open upload file", e))?;
            f.seek(SeekFrom::Start(resume_offset))
                .map_err(|e| ClientError::io("seek upload offset", e))?;
            Ok(f)
        })
        .await
        .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??
    };

    let mut sent = 0u64;
    let mut buf = vec![0u8; MAX_FS_CHUNK];
    loop {
        let (n_read, next_file, recycled) = tokio::task::spawn_blocking(move || {
            let n = file.read(&mut buf)?;
            Ok::<_, std::io::Error>((n, file, buf))
        })
        .await
        .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))?
        .map_err(|e| ClientError::io("read upload chunk", e))?;
        file = next_file;
        buf = recycled;

        if n_read == 0 {
            break;
        }
        if resume_offset > 0 {
            tracker.add(resume_offset);
        }
        let chunk = Bytes::copy_from_slice(&buf[..n_read]);
        let frame = FsFrame::DataChunk(chunk).encode_to_bytes()?;
        stream.send_encoded(&frame).await?;
        sent = sent.saturating_add(n_read as u64);
        tracker.add(n_read as u64);
    }

    let done = FsFrame::Done(FsDone {
        blake3_hex: full_hash,
        bytes_transferred: sent,
    })
    .encode_to_bytes()?;
    stream.send_encoded(&done).await?;

    let reply = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(reply)? {
        FsFrame::Done(host_done) => Ok(TransferReport {
            files_transferred: 1,
            files_skipped: 0,
            bytes_transferred: host_done.bytes_transferred,
        }),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("Done", &other)),
    }
}

async fn download_single_file(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    remote_size: u64,
    local_path: &Path,
    opts: CopyOptions,
    tracker: Arc<ProgressTracker>,
) -> Result<TransferReport, ClientError> {
    if opts.no_clobber && local_path.exists() {
        return Ok(TransferReport {
            files_skipped: 1,
            ..TransferReport::default()
        });
    }

    if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| ClientError::io("create local parent directory", e))?;
    }

    let mut part_name = local_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".to_owned());
    part_name.push_str(FS_PART_SUFFIX);
    let part_path = local_path.with_file_name(part_name);

    let mut resume_offset = 0u64;
    if part_path.is_file() {
        let local_part_len = std::fs::metadata(&part_path)
            .map_err(|e| ClientError::io("stat local .natmux-part", e))?
            .len();
        if local_part_len > 0 && local_part_len <= remote_size {
            let remote_prefix =
                remote_hash_prefix(client, peer, remote_path, local_part_len).await?;
            let p_clone = part_path.clone();
            let local_prefix =
                tokio::task::spawn_blocking(move || -> Result<String, ClientError> {
                    let mut f = File::open(&p_clone)
                        .map_err(|e| ClientError::io("open local .natmux-part", e))?;
                    hash_reader(&mut f, local_part_len)
                })
                .await
                .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??;
            if remote_prefix.bytes_hashed == local_part_len
                && remote_prefix.blake3_hex.eq_ignore_ascii_case(&local_prefix)
            {
                resume_offset = local_part_len;
            }
        }
    }

    let op = fs_open::Op::Get(FsGetRequest {
        path: remote_path.to_owned(),
        offset: resume_offset,
        max_bytes: None,
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;

    let mut part_file = {
        let p = part_path.clone();
        tokio::task::spawn_blocking(move || -> Result<File, ClientError> {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            if resume_offset == 0 {
                opts.truncate(true);
            }
            let mut f = opts
                .open(&p)
                .map_err(|e| ClientError::io("open local .natmux-part for write", e))?;
            f.seek(SeekFrom::Start(resume_offset))
                .map_err(|e| ClientError::io("seek local .natmux-part", e))?;
            Ok(f)
        })
        .await
        .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??
    };

    if resume_offset > 0 {
        tracker.add(resume_offset);
    }
    let mut received = 0u64;
    let remote_done: FsDone;
    loop {
        let raw = stream
            .recv_raw()
            .await?
            .ok_or(natmux_net::NetError::UnexpectedEof)?;
        match FsFrame::from_raw(raw)? {
            FsFrame::DataChunk(chunk) => {
                let chunk_len = chunk.len() as u64;
                received = received.saturating_add(chunk_len);
                tracker.add(chunk_len);
                part_file = tokio::task::spawn_blocking(move || -> Result<File, ClientError> {
                    part_file
                        .write_all(&chunk)
                        .map_err(|e| ClientError::io("write downloaded chunk", e))?;
                    Ok(part_file)
                })
                .await
                .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??;
            }
            FsFrame::Done(done) => {
                remote_done = done;
                break;
            }
            FsFrame::Rejected(rej) => return Err(rejected_err(rej.code, rej.message)),
            other => return Err(unexpected_fs_frame("DataChunk/Done", &other)),
        }
    }

    let p_final = part_path.clone();
    let dst_final = local_path.to_path_buf();
    let (local_full_hash, total_len) =
        tokio::task::spawn_blocking(move || -> Result<(String, u64), ClientError> {
            part_file
                .sync_all()
                .map_err(|e| ClientError::io("sync local .natmux-part", e))?;
            let actual_len = part_file
                .metadata()
                .map_err(|e| ClientError::io("stat local .natmux-part", e))?
                .len();
            part_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| ClientError::io("rewind local .natmux-part", e))?;
            let full_digest = hash_reader(&mut part_file, actual_len)?;
            drop(part_file);
            Ok((full_digest, actual_len))
        })
        .await
        .map_err(|e| ClientError::DaemonUnavailable(e.to_string()))??;

    let expected_hash = if resume_offset == 0 {
        remote_done.blake3_hex
    } else {
        remote_hash_prefix(client, peer, remote_path, total_len)
            .await?
            .blake3_hex
    };
    if !expected_hash.eq_ignore_ascii_case(&local_full_hash) {
        return Err(ClientError::InvalidArgument(format!(
            "downloaded BLAKE3 mismatch for `{}`: expected {expected_hash}, got {local_full_hash}",
            local_path.display()
        )));
    }

    std::fs::rename(&p_final, &dst_final)
        .map_err(|e| ClientError::io("finalize downloaded file rename", e))?;

    Ok(TransferReport {
        files_transferred: 1,
        files_skipped: 0,
        bytes_transferred: received,
    })
}

async fn remote_hash_prefix(
    client: &DaemonClient,
    peer: &str,
    remote_path: &str,
    len: u64,
) -> Result<FsHashResponse, ClientError> {
    let op = fs_open::Op::Hash(FsHashRequest {
        path: remote_path.to_owned(),
        len,
    });
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;
    let raw = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(raw)? {
        FsFrame::HashResp(resp) => Ok(resp),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("HashResp", &other)),
    }
}

async fn simple_fs_meta_op(
    client: &DaemonClient,
    peer: &str,
    op: fs_open::Op,
) -> Result<(), ClientError> {
    let (_, mut stream) = client
        .open_stream(peer, StreamType::Fs, FsOpen::new(op).encode_to_vec())
        .await?;
    let raw = stream
        .recv_raw()
        .await?
        .ok_or(natmux_net::NetError::UnexpectedEof)?;
    match FsFrame::from_raw(raw)? {
        FsFrame::Done(_) => Ok(()),
        FsFrame::Rejected(rej) => Err(rejected_err(rej.code, rej.message)),
        other => Err(unexpected_fs_frame("Done", &other)),
    }
}

fn hash_reader<R: Read>(reader: &mut R, limit: u64) -> Result<String, ClientError> {
    let mut hasher = blake3::Hasher::new();
    let mut remaining = limit;
    let mut buf = vec![0u8; MAX_FS_CHUNK];
    while remaining > 0 {
        let to_read = usize::try_from(remaining)
            .unwrap_or(MAX_FS_CHUNK)
            .min(MAX_FS_CHUNK);
        let n = reader
            .read(&mut buf[..to_read])
            .map_err(|e| ClientError::io("hash local file bytes", e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining = remaining.saturating_sub(n as u64);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn join_remote_path(base: &str, name: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{name}")
    } else {
        format!("{trimmed}/{name}")
    }
}

fn rejected_err(code: u32, message: String) -> ClientError {
    ClientError::RemoteRejected {
        code: ErrorCode::try_from(code).unwrap_or(ErrorCode::Internal),
        message,
    }
}

fn unexpected_fs_frame(expected: &str, actual: &FsFrame) -> ClientError {
    ClientError::UnexpectedIpcResponse(format!("expected Fs {expected} frame, got {actual:?}"))
}
