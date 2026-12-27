//! Human-readable and `--json` output formatting helpers for `natmux`.

use std::io::Write;

use serde::Serialize;

use crate::error::CliError;

/// Output mode selected by global `--json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Human-readable terminal text.
    Text,
    /// Structured JSON output.
    Json,
}

impl OutputFormat {
    /// Selects [`Self::Json`] when `json` is `true`, otherwise [`Self::Text`].
    #[must_use]
    pub const fn from_flag(json: bool) -> Self {
        if json { Self::Json } else { Self::Text }
    }
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
}

/// Serializes `value` as pretty-printed JSON followed by a newline to stdout.
pub fn print_json<T: Serialize>(value: &T) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, value)?;
    stdout
        .write_all(b"\n")
        .map_err(|e| CliError::io("write stdout", e))?;
    stdout
        .flush()
        .map_err(|e| CliError::io("flush stdout", e))?;
    Ok(())
}

/// Emits `value` as JSON in [`OutputFormat::Json`] mode, otherwise prints `text` followed by a newline.
pub fn emit<T: Serialize>(
    format: OutputFormat,
    value: &T,
    text: impl AsRef<str>,
) -> Result<(), CliError> {
    match format {
        OutputFormat::Json => print_json(value),
        OutputFormat::Text => {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{}", text.as_ref()).map_err(|e| CliError::io("write stdout", e))?;
            stdout.flush().map_err(|e| CliError::io("flush stdout", e))
        }
    }
}

/// Prints `err` to stderr in either human text or JSON format.
pub fn print_error(err: &CliError, format: OutputFormat) {
    match format {
        OutputFormat::Text => {
            eprintln!("error: {err}");
        }
        OutputFormat::Json => {
            let code = match err {
                CliError::Client(natmux_client::ClientError::Timeout(_))
                | CliError::Net(natmux_net::NetError::Timeout(_)) => Some("Timeout"),
                CliError::Client(natmux_client::ClientError::RemoteRejected {
                    code: natmux_proto::ErrorCode::Internal,
                    message,
                }) if message.contains("timed out") => Some("Timeout"),
                _ => err.error_code().map(|c| c.as_str()),
            };
            let envelope = ErrorEnvelope {
                error: err.to_string(),
                code,
            };
            if let Ok(encoded) = serde_json::to_string(&envelope) {
                eprintln!("{encoded}");
            } else {
                eprintln!("error: {err}");
            }
        }
    }
}
