//! `natmux shell` interactive raw-mode terminal client and `Enter ~ .` detach state machine.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use natmux_client::ClientIpcStream;
use natmux_proto::StreamType;
use natmux_proto::constants::MAX_PTY_FRAME;
use natmux_proto::wire::pty::{PtyFrame, PtyOpen, PtyResize};
use prost::Message;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::cli::ShellArgs;
use crate::context::Context;
use crate::error::CliError;

const DEFAULT_COLS: u16 = 80;
const DEFAULT_ROWS: u16 = 24;
const EVENT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const STDIN_READ_BUF_BYTES: usize = 4096;

/// State machine detecting the OpenSSH-compatible `Enter ~ .` terminal detach sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachDetector {
    state: DetachState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetachState {
    AtLineStart,
    AfterTilde,
    MidLine,
}

/// Output produced by feeding input bytes into [`DetachDetector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachOutcome {
    /// Bytes to forward to the remote PTY stream.
    pub forward: Vec<u8>,
    /// `true` when `Enter ~ .` was recognized and the client should detach immediately.
    pub detach: bool,
}

impl Default for DetachDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl DetachDetector {
    /// Creates a new detector positioned at the start of a line.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: DetachState::AtLineStart,
        }
    }

    /// Processes `input` bytes, returning the bytes to forward and whether `Enter ~ .` occurred.
    pub fn feed(&mut self, input: &[u8]) -> DetachOutcome {
        let mut forward = Vec::with_capacity(input.len() + 1);
        for &byte in input {
            match self.state {
                DetachState::AtLineStart => match byte {
                    b'~' => {
                        self.state = DetachState::AfterTilde;
                    }
                    b'\r' | b'\n' => {
                        forward.push(byte);
                    }
                    _ => {
                        self.state = DetachState::MidLine;
                        forward.push(byte);
                    }
                },
                DetachState::AfterTilde => match byte {
                    b'.' => {
                        self.state = DetachState::AtLineStart;
                        return DetachOutcome {
                            forward,
                            detach: true,
                        };
                    }
                    b'~' => {
                        self.state = DetachState::MidLine;
                        forward.push(b'~');
                    }
                    b'\r' | b'\n' => {
                        self.state = DetachState::AtLineStart;
                        forward.push(b'~');
                        forward.push(byte);
                    }
                    _ => {
                        self.state = DetachState::MidLine;
                        forward.push(b'~');
                        forward.push(byte);
                    }
                },
                DetachState::MidLine => {
                    if byte == b'\r' || byte == b'\n' {
                        self.state = DetachState::AtLineStart;
                    }
                    forward.push(byte);
                }
            }
        }
        DetachOutcome {
            forward,
            detach: false,
        }
    }
}

/// Local terminal input event fed into [`run_pty_bridge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellInputEvent {
    /// Raw terminal input bytes (UTF-8 characters, VT sequences, or control bytes).
    Data(Vec<u8>),
    /// Local terminal viewport resize notification.
    Resize {
        /// New width in character columns.
        cols: u16,
        /// New height in character rows.
        rows: u16,
    },
    /// Local standard input reached EOF.
    Eof,
}

/// Opens a remote PTY session and bridges terminal I/O in raw mode until exit or `Enter ~ .` detach.
pub async fn run(ctx: &Context, args: ShellArgs) -> Result<i32, CliError> {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (cols, rows) = initial_terminal_size(is_tty);

    let open = PtyOpen {
        shell: args.shell_type.unwrap_or_default(),
        cols: u32::from(cols),
        rows: u32::from(rows),
        cwd: None,
        env: BTreeMap::new(),
        attach_session_id: args.attach,
        read_only: args.read_only,
        visible_on_host: false,
    };

    let client = ctx.daemon().await?;
    let (_opened, ipc_stream) = client
        .open_stream(&args.host, StreamType::Pty, open.encode_to_vec())
        .await?;

    let _raw_guard = RawTerminalGuard::enter(is_tty)?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let (input_tx, input_rx) = mpsc::channel::<ShellInputEvent>(64);

    if is_tty {
        spawn_crossterm_reader(input_tx, Arc::clone(&stop_flag));
    } else {
        spawn_piped_stdin_reader(input_tx);
    }

    let mut stdout = tokio::io::stdout();
    // Always answer ConPTY's initial ESC[6n DSR query because crossterm's Win32 event reader
    // does not forward local console DSR responses back into input events.
    let res =
        run_pty_bridge_with_options(ipc_stream, input_rx, &mut stdout, true, args.read_only).await;
    stop_flag.store(true, Ordering::Release);
    res
}

/// Bridges an opened `Pty` [`ClientIpcStream`] with `input_rx` and `output`, enforcing
/// [`DetachDetector`] (`Enter ~ .`) and forwarding [`PtyResize`] frames.
pub async fn run_pty_bridge<W>(
    ipc_stream: ClientIpcStream,
    input_rx: mpsc::Receiver<ShellInputEvent>,
    output: &mut W,
    auto_reply_dsr: bool,
) -> Result<i32, CliError>
where
    W: AsyncWrite + Unpin,
{
    run_pty_bridge_with_options(ipc_stream, input_rx, output, auto_reply_dsr, false).await
}

/// Bridges an opened `Pty` [`ClientIpcStream`] with `input_rx` and `output`, optionally
/// suppressing keyboard input and resize events when `read_only` is true.
pub async fn run_pty_bridge_with_options<W>(
    ipc_stream: ClientIpcStream,
    mut input_rx: mpsc::Receiver<ShellInputEvent>,
    output: &mut W,
    auto_reply_dsr: bool,
    read_only: bool,
) -> Result<i32, CliError>
where
    W: AsyncWrite + Unpin,
{
    let (mut ipc_tx, mut ipc_rx) = ipc_stream.into_split();
    let mut detector = DetachDetector::new();
    let mut input_open = true;
    let mut dsr_replied = false;

    loop {
        tokio::select! {
            biased;

            inbound = ipc_rx.recv_raw() => {
                let Some(raw) = inbound? else {
                    return Err(CliError::TransportAuth(
                        "remote PTY stream closed unexpectedly".to_owned(),
                    ));
                };
                match PtyFrame::from_raw(raw)? {
                    PtyFrame::Data(data) => {
                        let to_write = if auto_reply_dsr && !dsr_replied && contains_dsr_query(&data)
                        {
                            let reply =
                                PtyFrame::Data(Bytes::from(cursor_position_report())).encode_to_bytes()?;
                            ipc_tx.send_encoded(&reply).await?;
                            dsr_replied = true;
                            strip_dsr_query(&data)
                        } else {
                            data.to_vec()
                        };

                        if !to_write.is_empty() {
                            output
                                .write_all(&to_write)
                                .await
                                .map_err(|e| CliError::io("write terminal output", e))?;
                            output
                                .flush()
                                .await
                                .map_err(|e| CliError::io("flush terminal output", e))?;
                        }
                    }
                    PtyFrame::Snapshot(snap) => {
                        if !snap.screen_ansi.is_empty() {
                            output
                                .write_all(&snap.screen_ansi)
                                .await
                                .map_err(|e| CliError::io("write PTY snapshot", e))?;
                            output
                                .flush()
                                .await
                                .map_err(|e| CliError::io("flush PTY snapshot", e))?;
                        }
                    }
                    PtyFrame::Exit(exit) => {
                        return Ok(exit.code);
                    }
                    PtyFrame::Close => {
                        return Ok(0);
                    }
                    PtyFrame::Rejected(rej) => {
                        return Err(CliError::TransportAuth(format!(
                            "remote rejected PTY ({}): {}",
                            rej.code, rej.message
                        )));
                    }
                    other => {
                        return Err(CliError::TransportAuth(format!(
                            "unexpected frame on PTY stream: {other:?}"
                        )));
                    }
                }
            }

            maybe_ev = input_rx.recv(), if input_open => {
                match maybe_ev {
                    Some(ShellInputEvent::Data(bytes)) => {
                        let outcome = detector.feed(&bytes);
                        if !read_only && !outcome.forward.is_empty() {
                            for chunk in outcome.forward.chunks(MAX_PTY_FRAME) {
                                let frame = PtyFrame::Data(Bytes::copy_from_slice(chunk))
                                    .encode_to_bytes()?;
                                ipc_tx.send_encoded(&frame).await?;
                            }
                        }
                        if outcome.detach {
                            let detach = PtyFrame::Detach.encode_to_bytes()?;
                            let _ = ipc_tx.send_encoded(&detach).await;
                            return Ok(0);
                        }
                    }
                    Some(ShellInputEvent::Resize { cols, rows }) => {
                        if !read_only && cols > 0 && rows > 0 {
                            let frame = PtyFrame::Resize(PtyResize {
                                cols: u32::from(cols),
                                rows: u32::from(rows),
                            })
                            .encode_to_bytes()?;
                            ipc_tx.send_encoded(&frame).await?;
                        }
                    }
                    Some(ShellInputEvent::Eof) | None => {
                        input_open = false;
                    }
                }
            }
        }
    }
}

pub(crate) fn contains_dsr_query(bytes: &[u8]) -> bool {
    bytes.windows(4).any(|w| w == b"\x1b[6n")
}

pub(crate) fn strip_dsr_query(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"\x1b[6n") {
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn cursor_position_report() -> Vec<u8> {
    if std::io::stdout().is_terminal()
        && let Ok((col, row)) = crossterm::cursor::position()
    {
        return format!("\x1b[{};{}R", row.saturating_add(1), col.saturating_add(1)).into_bytes();
    }
    b"\x1b[1;1R".to_vec()
}

pub(crate) fn initial_terminal_size(is_tty: bool) -> (u16, u16) {
    if is_tty
        && let Ok((cols, rows)) = crossterm::terminal::size()
        && cols > 0
        && rows > 0
    {
        return (cols, rows);
    }
    (DEFAULT_COLS, DEFAULT_ROWS)
}

pub(crate) fn spawn_crossterm_reader(tx: mpsc::Sender<ShellInputEvent>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match event::poll(EVENT_POLL_INTERVAL) {
                Ok(true) => match event::read() {
                    Ok(Event::Key(key)) => {
                        if let Some(bytes) = encode_key_event(key)
                            && tx.blocking_send(ShellInputEvent::Data(bytes)).is_err()
                        {
                            break;
                        }
                    }
                    Ok(Event::Resize(cols, rows)) => {
                        if tx
                            .blocking_send(ShellInputEvent::Resize { cols, rows })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Event::Paste(text)) => {
                        if !text.is_empty()
                            && tx
                                .blocking_send(ShellInputEvent::Data(text.into_bytes()))
                                .is_err()
                        {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(_) => break,
                },
                Ok(false) => {}
                Err(_) => break,
            }
        }
    });
}

pub(crate) fn spawn_piped_stdin_reader(tx: mpsc::Sender<ShellInputEvent>) {
    // Use an OS thread rather than `tokio::io::stdin()` so a still-open stdin pipe does not
    // stall async runtime shutdown after the remote shell detaches or exits.
    let _ = std::thread::Builder::new()
        .name("natmux-shell-stdin".to_owned())
        .spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; STDIN_READ_BUF_BYTES];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = tx.blocking_send(ShellInputEvent::Eof);
                        break;
                    }
                    Ok(n) => {
                        if tx
                            .blocking_send(ShellInputEvent::Data(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
}

/// Converts a `crossterm` [`KeyEvent`] into raw VT100/xterm terminal input bytes.
#[must_use]
pub fn encode_key_event(key: KeyEvent) -> Option<Vec<u8>> {
    // Ignore key-release notifications emitted by the Windows console input reader.
    if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
        return None;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);

    match key.code {
        KeyCode::Char(ch) => {
            if ctrl && let Some(ctrl_byte) = control_char_byte(ch) {
                return Some(if alt {
                    vec![0x1b, ctrl_byte]
                } else {
                    vec![ctrl_byte]
                });
            }
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf).as_bytes();
            if alt && !ctrl {
                let mut out = Vec::with_capacity(1 + encoded.len());
                out.push(0x1b);
                out.extend_from_slice(encoded);
                Some(out)
            } else {
                Some(encoded.to_vec())
            }
        }
        KeyCode::Enter => Some(if alt { vec![0x1b, b'\r'] } else { vec![b'\r'] }),
        KeyCode::Backspace => {
            let b = if ctrl { 0x08 } else { 0x7f };
            Some(if alt { vec![0x1b, b] } else { vec![b] })
        }
        KeyCode::Tab => Some(if alt { vec![0x1b, b'\t'] } else { vec![b'\t'] }),
        KeyCode::BackTab => Some(b"\x1b[Z".to_vec()),
        KeyCode::Esc => Some(vec![0x1b]),
        KeyCode::Up => Some(csi_cursor_key(b'A', key.modifiers)),
        KeyCode::Down => Some(csi_cursor_key(b'B', key.modifiers)),
        KeyCode::Right => Some(csi_cursor_key(b'C', key.modifiers)),
        KeyCode::Left => Some(csi_cursor_key(b'D', key.modifiers)),
        KeyCode::Home => Some(csi_cursor_key(b'H', key.modifiers)),
        KeyCode::End => Some(csi_cursor_key(b'F', key.modifiers)),
        KeyCode::Insert => Some(csi_tilde_key(2, key.modifiers)),
        KeyCode::Delete => Some(csi_tilde_key(3, key.modifiers)),
        KeyCode::PageUp => Some(csi_tilde_key(5, key.modifiers)),
        KeyCode::PageDown => Some(csi_tilde_key(6, key.modifiers)),
        KeyCode::F(1) => Some(ss3_or_csi_func_key(b'P', key.modifiers)),
        KeyCode::F(2) => Some(ss3_or_csi_func_key(b'Q', key.modifiers)),
        KeyCode::F(3) => Some(ss3_or_csi_func_key(b'R', key.modifiers)),
        KeyCode::F(4) => Some(ss3_or_csi_func_key(b'S', key.modifiers)),
        KeyCode::F(5) => Some(csi_tilde_key(15, key.modifiers)),
        KeyCode::F(6) => Some(csi_tilde_key(17, key.modifiers)),
        KeyCode::F(7) => Some(csi_tilde_key(18, key.modifiers)),
        KeyCode::F(8) => Some(csi_tilde_key(19, key.modifiers)),
        KeyCode::F(9) => Some(csi_tilde_key(20, key.modifiers)),
        KeyCode::F(10) => Some(csi_tilde_key(21, key.modifiers)),
        KeyCode::F(11) => Some(csi_tilde_key(23, key.modifiers)),
        KeyCode::F(12) => Some(csi_tilde_key(24, key.modifiers)),
        _ => None,
    }
}

fn control_char_byte(ch: char) -> Option<u8> {
    match ch {
        'a'..='z' => Some((ch as u8) - b'a' + 1),
        'A'..='Z' => Some((ch as u8) - b'A' + 1),
        '@' | ' ' => Some(0x00),
        '[' => Some(0x1b),
        '\\' => Some(0x1c),
        ']' => Some(0x1d),
        '^' => Some(0x1e),
        '_' => Some(0x1f),
        '?' => Some(0x7f),
        _ => None,
    }
}

fn xterm_modifier_param(mods: KeyModifiers) -> Option<u8> {
    let mut param = 1u8;
    if mods.contains(KeyModifiers::SHIFT) {
        param += 1;
    }
    if mods.contains(KeyModifiers::ALT) {
        param += 2;
    }
    if mods.contains(KeyModifiers::CONTROL) {
        param += 4;
    }
    (param > 1).then_some(param)
}

fn csi_cursor_key(final_byte: u8, mods: KeyModifiers) -> Vec<u8> {
    match xterm_modifier_param(mods) {
        Some(m) => format!("\x1b[1;{m}{}", char::from(final_byte)).into_bytes(),
        None => vec![0x1b, b'[', final_byte],
    }
}

fn ss3_or_csi_func_key(final_byte: u8, mods: KeyModifiers) -> Vec<u8> {
    match xterm_modifier_param(mods) {
        Some(m) => format!("\x1b[1;{m}{}", char::from(final_byte)).into_bytes(),
        None => vec![0x1b, b'O', final_byte],
    }
}

fn csi_tilde_key(code: u8, mods: KeyModifiers) -> Vec<u8> {
    match xterm_modifier_param(mods) {
        Some(m) => format!("\x1b[{code};{m}~").into_bytes(),
        None => format!("\x1b[{code}~").into_bytes(),
    }
}

pub(crate) struct RawTerminalGuard {
    enabled: bool,
    #[cfg(windows)]
    win_state: Option<win_vt::ConsoleModeState>,
}

impl RawTerminalGuard {
    pub(crate) fn enter(is_tty: bool) -> Result<Self, CliError> {
        if !is_tty {
            return Ok(Self {
                enabled: false,
                #[cfg(windows)]
                win_state: None,
            });
        }

        crossterm::terminal::enable_raw_mode()
            .map_err(|e| CliError::io("enable terminal raw mode", e))?;

        #[cfg(windows)]
        let win_state = win_vt::enable_vt_and_utf8();

        Ok(Self {
            enabled: true,
            #[cfg(windows)]
            win_state,
        })
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Some(state) = self.win_state.take() {
            state.restore();
        }
        if self.enabled {
            let _ = crossterm::terminal::disable_raw_mode();
        }
    }
}

#[cfg(windows)]
mod win_vt {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleCP, GetConsoleMode, GetConsoleOutputCP,
        GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleCP, SetConsoleMode, SetConsoleOutputCP,
    };

    const CP_UTF8: u32 = 65001;

    pub struct ConsoleModeState {
        out_mode: Option<u32>,
        in_cp: u32,
        out_cp: u32,
    }

    pub fn enable_vt_and_utf8() -> Option<ConsoleModeState> {
        unsafe {
            let in_cp = GetConsoleCP();
            let out_cp = GetConsoleOutputCP();
            let _ = SetConsoleCP(CP_UTF8);
            let _ = SetConsoleOutputCP(CP_UTF8);

            let out_handle = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut out_mode = 0u32;
            let saved_out = if !out_handle.is_null()
                && out_handle != INVALID_HANDLE_VALUE
                && GetConsoleMode(out_handle, &mut out_mode) != 0
            {
                let _ = SetConsoleMode(out_handle, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                Some(out_mode)
            } else {
                None
            };

            Some(ConsoleModeState {
                out_mode: saved_out,
                in_cp,
                out_cp,
            })
        }
    }

    impl ConsoleModeState {
        pub fn restore(self) {
            unsafe {
                if let Some(mode) = self.out_mode {
                    let h = GetStdHandle(STD_OUTPUT_HANDLE);
                    if !h.is_null() && h != INVALID_HANDLE_VALUE {
                        let _ = SetConsoleMode(h, mode);
                    }
                }
                if self.in_cp != 0 {
                    let _ = SetConsoleCP(self.in_cp);
                }
                if self.out_cp != 0 {
                    let _ = SetConsoleOutputCP(self.out_cp);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_detector_recognizes_enter_tilde_dot_and_preserves_normal_tilde() {
        let mut det = DetachDetector::new();

        // Mid-line `~.` must NOT trigger detach.
        let out = det.feed(b"echo ~. still running\r\n");
        assert!(!out.detach);
        assert_eq!(out.forward, b"echo ~. still running\r\n");

        // At line start (after `\n`), `~` followed by non-`.` flushes both bytes.
        let out = det.feed(b"~/projects\r");
        assert!(!out.detach);
        assert_eq!(out.forward, b"~/projects\r");

        // Escaped `~~` at line start sends a single literal `~`.
        let out = det.feed(b"~~literal\n");
        assert!(!out.detach);
        assert_eq!(out.forward, b"~literal\n");

        // Split across multiple feed calls: `~` then `.` after newline triggers detach.
        let out1 = det.feed(b"~");
        assert!(!out1.detach);
        assert!(out1.forward.is_empty());

        let out2 = det.feed(b".ignored-after-detach");
        assert!(out2.detach);
        assert!(out2.forward.is_empty());
    }

    #[test]
    fn detach_detector_handles_cyrillic_utf8_and_inline_detach() {
        let mut det = DetachDetector::new();
        let input = "Привіт\r~.".as_bytes();
        let out = det.feed(input);
        assert!(out.detach);
        assert_eq!(out.forward, "Привіт\r".as_bytes());
    }

    #[test]
    fn key_event_encoding_forwards_ctrl_c_and_utf8_and_ignores_release() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(encode_key_event(ctrl_c), Some(vec![0x03]));

        let release = KeyEvent::new_with_kind(
            KeyCode::Char('a'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        );
        assert_eq!(encode_key_event(release), None);

        let cyr = KeyEvent::new(KeyCode::Char('Ї'), KeyModifiers::NONE);
        assert_eq!(encode_key_event(cyr), Some("Ї".as_bytes().to_vec()));
    }

    #[test]
    fn strip_dsr_query_removes_esc_6n_and_preserves_surrounding_bytes() {
        let raw = b"\x1b[?9001h\x1b[6n\x1b[2JHello \x1b[6n\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd1\x96\xd1\x82";
        assert_eq!(
            strip_dsr_query(raw),
            b"\x1b[?9001h\x1b[2JHello \xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd1\x96\xd1\x82"
        );
    }
}
