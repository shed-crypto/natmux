//! Remote file transfer (`natmux cp`) and directory listing (`natmux ls`) commands.

use std::path::Path;

use natmux_client::{CopyOptions, cp_download, cp_upload, remote_ls};
use serde::Serialize;

use crate::cli::{CpArgs, LsArgs};
use crate::context::Context;
use crate::error::CliError;
use crate::output::emit;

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
        (None, Some((peer, remote_path))) => {
            let client = ctx.daemon().await?;
            let report =
                cp_upload(&client, Path::new(&args.src), peer, remote_path, opts).await?;
            let json = CpJsonReport {
                direction: "upload",
                peer: peer.to_owned(),
                remote_path: remote_path.to_owned(),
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
        (Some((peer, remote_path)), None) => {
            let client = ctx.daemon().await?;
            let report =
                cp_download(&client, peer, remote_path, Path::new(&args.dst), opts).await?;
            let json = CpJsonReport {
                direction: "download",
                peer: peer.to_owned(),
                remote_path: remote_path.to_owned(),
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
    let (peer, remote_path) = parse_remote_spec(&args.target).ok_or_else(|| {
        CliError::InvalidArgument(format!(
            "target `{}` must be in `<host>:<path>` form",
            args.target
        ))
    })?;

    let client = ctx.daemon().await?;
    let resp = remote_ls(&client, peer, remote_path, args.cursor, args.limit).await?;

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
}
