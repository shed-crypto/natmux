//! Remote file transfer (`natmux cp`) and directory listing (`natmux ls`) commands.

use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use natmux_client::{
    CopyOptions, ProgressCallback, cp_download_with_progress, cp_upload_with_progress, remote_ls,
};
use serde::Serialize;

use crate::cli::{CpArgs, LsArgs};
use crate::context::Context;
use crate::error::CliError;
use crate::output::{OutputFormat, emit};

#[derive(Debug, Serialize)]
struct CpJsonReport {
    direction: &'static str,
    peer: String,
    remote_path: String,
    local_path: String,
    files_transferred: usize,
    files_skipped: usize,
    bytes_transferred: u64,
}

#[derive(Debug, Serialize)]
struct LsEntryJson {
    name: String,
    is_dir: bool,
    is_symlink: bool,
    size: u64,
    mtime_unix_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct LsJsonReport {
    peer: String,
    path: String,
    entries: Vec<LsEntryJson>,
    next_cursor: Option<String>,
}

/// Parses a `<host>:<remote_path>` specification without misidentifying Windows drive letters
/// (`C:\...`, `C:/...`, `C:file`) as a 1-letter host name.
#[must_use]
pub fn parse_remote_spec(spec: &str) -> Option<(&str, &str)> {
    if spec.starts_with('/') || spec.starts_with('\\') || spec.starts_with('.') {
        return None;
    }
    let colon_idx = spec.find(':')?;
    let host = &spec[..colon_idx];
    if host.is_empty() || host.contains('/') || host.contains('\\') {
        return None;
    }
    if host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let path = &spec[colon_idx + 1..];
    let remote_path = if path.is_empty() { "~" } else { path };
    Some((host, remote_path))
}

/// Normalizes Windows-style backslash separators (`\`) to canonical forward slashes (`/`).
#[must_use]
pub fn normalize_remote_path(path: &str) -> String {
    path.replace('\\', "/")
}

fn make_stderr_progress(format: OutputFormat) -> (Option<ProgressCallback>, Arc<Mutex<bool>>) {
    let printed = Arc::new(Mutex::new(false));
    if format != OutputFormat::Text || !std::io::stderr().is_terminal() {
        return (None, printed);
    }
    let started = Instant::now();
    let last_draw = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(1)));
    let printed_cb = Arc::clone(&printed);
    let cb: ProgressCallback = Arc::new(move |p| {
        let is_done = p.total_bytes.is_some_and(|t| p.transferred_bytes >= t);
        let mut last = last_draw
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !is_done && last.elapsed() < Duration::from_millis(150) {
            return;
        }
        *last = Instant::now();
        drop(last);

        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let done_mib = p.transferred_bytes as f64 / (1024.0 * 1024.0);
        let speed_mib = done_mib / elapsed;
        let line = if let Some(total) = p.total_bytes.filter(|&t| t > 0) {
            let pct = ((p.transferred_bytes as f64 / total as f64) * 100.0).min(100.0);
            let total_mib = total as f64 / (1024.0 * 1024.0);
            let eta_secs = if speed_mib > 0.01 && total > p.transferred_bytes {
                ((total - p.transferred_bytes) as f64 / (1024.0 * 1024.0)) / speed_mib
            } else {
                0.0
            };
            format!(
                "\r[cp] {pct:5.1}% ({done_mib:.1} / {total_mib:.1} MiB, {speed_mib:.1} MiB/s, ETA {eta_secs:.0}s)   "
            )
        } else {
            format!("\r[cp] {done_mib:.1} MiB ({speed_mib:.1} MiB/s)   ")
        };
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(line.as_bytes());
        let _ = stderr.flush();
        *printed_cb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
    });
    (Some(cb), printed)
}

fn finish_stderr_progress(printed: &Arc<Mutex<bool>>) {
    if *printed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        let mut stderr = std::io::stderr();
        let _ = stderr.write_all(b"\n");
        let _ = stderr.flush();
    }
}

/// Copies files or directories between the local filesystem and a paired remote host.
pub async fn cp(ctx: &Context, args: CpArgs) -> Result<i32, CliError> {
    let opts = CopyOptions {
        recursive: args.recursive,
        no_clobber: args.no_clobber,
        follow_symlinks: args.follow_symlinks,
    };

    match (
        parse_remote_spec(&args.src),
        parse_remote_spec(&args.dst),
    ) {
        (Some(_), Some(_)) => Err(CliError::InvalidArgument(
            "copying directly between two remote hosts is not supported; one endpoint must be local"
                .to_owned(),
        )),
        (None, None) => Err(CliError::InvalidArgument(
            "at least one of <src> or <dst> must use `<host>:<path>` syntax".to_owned(),
        )),
        (None, Some((peer, raw_remote_path))) => {
            let remote_path = normalize_remote_path(raw_remote_path);
            let client = ctx.daemon().await?;
            let (progress, printed) = make_stderr_progress(ctx.format);
            let report = cp_upload_with_progress(
                &client,
                Path::new(&args.src),
                peer,
                &remote_path,
                opts,
                progress,
            )
            .await;
            finish_stderr_progress(&printed);
            let report = report?;
            let json = CpJsonReport {
                direction: "upload",
                peer: peer.to_owned(),
                remote_path: remote_path.clone(),
                local_path: args.src.clone(),
                files_transferred: report.files_transferred,
                files_skipped: report.files_skipped,
                bytes_transferred: report.bytes_transferred,
            };
            let text = format!(
                "uploaded {} file(s), skipped {} ({} bytes) -> {}:{}",
                report.files_transferred,
                report.files_skipped,
                report.bytes_transferred,
                peer,
                remote_path
            );
            emit(ctx.format, &json, text)?;
            Ok(0)
        }
        (Some((peer, raw_remote_path)), None) => {
            let remote_path = normalize_remote_path(raw_remote_path);
            let client = ctx.daemon().await?;
            let (progress, printed) = make_stderr_progress(ctx.format);
            let report = cp_download_with_progress(
                &client,
                peer,
                &remote_path,
                Path::new(&args.dst),
                opts,
                progress,
            )
            .await;
            finish_stderr_progress(&printed);
            let report = report?;
            let json = CpJsonReport {
                direction: "download",
                peer: peer.to_owned(),
                remote_path: remote_path.clone(),
                local_path: args.dst.clone(),
                files_transferred: report.files_transferred,
                files_skipped: report.files_skipped,
                bytes_transferred: report.bytes_transferred,
            };
            let text = format!(
                "downloaded {} file(s), skipped {} ({} bytes) <- {}:{}",
                report.files_transferred,
                report.files_skipped,
                report.bytes_transferred,
                peer,
                remote_path
            );
            emit(ctx.format, &json, text)?;
            Ok(0)
        }
    }
}

/// Lists directory entries on a paired remote host (`natmux ls <host>:<path>`).
pub async fn ls(ctx: &Context, args: LsArgs) -> Result<i32, CliError> {
    let (peer, raw_remote_path) = parse_remote_spec(&args.target).ok_or_else(|| {
        CliError::InvalidArgument(format!(
            "target `{}` must be in `<host>:<path>` form",
            args.target
        ))
    })?;
    let remote_path = normalize_remote_path(raw_remote_path);

    let client = ctx.daemon().await?;
    let resp = remote_ls(&client, peer, &remote_path, args.cursor, args.limit).await?;

    let entries: Vec<LsEntryJson> = resp
        .entries
        .into_iter()
        .map(|e| LsEntryJson {
            name: e.name,
            is_dir: e.is_dir,
            is_symlink: e.is_symlink,
            size: e.size,
            mtime_unix_secs: e.mtime_unix_secs,
        })
        .collect();

    let mut lines: Vec<String> = entries
        .iter()
        .map(|e| {
            let kind = if e.is_dir {
                "dir "
            } else if e.is_symlink {
                "link"
            } else {
                "file"
            };
            let suffix = if e.is_dir { "/" } else { "" };
            format!("{kind}\t{:>10}\t{}{suffix}", e.size, e.name)
        })
        .collect();
    if let Some(cursor) = &resp.next_cursor {
        lines.push(format!("# next_cursor: {cursor}"));
    }
    let text = if lines.is_empty() {
        format!("(empty directory `{remote_path}` on {peer})")
    } else {
        lines.join("\n")
    };

    let json = LsJsonReport {
        peer: peer.to_owned(),
        path: remote_path.to_owned(),
        entries,
        next_cursor: resp.next_cursor,
    };
    emit(ctx.format, &json, text)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_remote_spec_distinguishes_hosts_from_windows_drives() {
        assert_eq!(
            parse_remote_spec("home-pc:~/docs/notes.txt"),
            Some(("home-pc", "~/docs/notes.txt"))
        );
        assert_eq!(parse_remote_spec("box:"), Some(("box", "~")));
        assert_eq!(
            parse_remote_spec("box:C:/Users/dev/app.log"),
            Some(("box", "C:/Users/dev/app.log"))
        );
        assert_eq!(parse_remote_spec(r"C:\Users\dev\app.log"), None);
        assert_eq!(parse_remote_spec("D:/data/out.bin"), None);
        assert_eq!(parse_remote_spec("./local.txt"), None);
        assert_eq!(parse_remote_spec("/var/log/syslog"), None);
    }

    #[test]
    fn normalize_remote_path_replaces_backslashes() {
        assert_eq!(
            normalize_remote_path(r"F:\wtr_export.zip"),
            "F:/wtr_export.zip"
        );
        assert_eq!(
            normalize_remote_path(r"~/Desktop\sub\file.txt"),
            "~/Desktop/sub/file.txt"
        );
        assert_eq!(normalize_remote_path("a/b/c"), "a/b/c");
    }
}
