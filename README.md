# natmux

[![CI](https://github.com/shed-crypto/natmux/actions/workflows/ci.yml/badge.svg)](https://github.com/shed-crypto/natmux/actions/workflows/ci.yml)
[![Release](https://github.com/shed-crypto/natmux/actions/workflows/release.yml/badge.svg)](https://github.com/shed-crypto/natmux/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/shed-crypto/natmux)](https://github.com/shed-crypto/natmux/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/Rust-2024%20edition-orange?logo=rust)](https://www.rust-lang.org/)
[![iroh QUIC](https://img.shields.io/badge/P2P-iroh%20QUIC-6c5ce7)](https://iroh.computer/)
[![Tauri 2](https://img.shields.io/badge/GUI-Tauri%202%20%2B%20React-24c8db?logo=tauri)](https://tauri.app/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20(CLI)-lightgrey)](#)

Zero-config peer-to-peer remote desktop, terminal multiplexer, file manager, and headless agent toolset built over encrypted QUIC streams (`iroh`).

## Architecture

`natmux` runs a single multiplexed `iroh` QUIC connection per host-client pair with prioritized bidirectional and unidirectional streams:

```text
+-----------------------+         Encrypted QUIC (iroh)          +------------------------+
|  natmux-gui / cli     | <====================================> |  natmux host / service |
|  (natmux-client pool) |   P0: Input, Control & QUIC Datagrams  |  (natmux-host)         |
+-----------------------+   P1: Video (H.264 / Crisp tiles)      +------------------------+
                            P1: Audio (Opus 48 kHz / PcmI16)
                            P2: Interactive PTY / Exec
                            P3: Chunked File Transfer / Upgrade
```

| Crate | Purpose |
| --- | --- |
| `natmux-proto` | Wire protocol (`prost` protobufs, length-prefixed framing, stream types, capabilities) |
| `natmux-net` | `iroh` QUIC endpoint, ticket/password/Ed25519 account auth, connection & stream multiplexing |
| `natmux-host` | Host daemon, ConPTY/PTY, file service, DXGI/H.264/Crisp screen capture, self-upgrade, OS service |
| `natmux-client` | Background client daemon, connection pool, local IPC, stream proxies, upgrade orchestrator |
| `natmux-mcp` | Model Context Protocol (MCP) stdio server exposing remote exec/files/screen tools |
| `natmux-cli` | Unified `natmux` CLI binary (client + host + service + upgrade) |
| `natmux-gui` | Tauri 2 + React + WebGL2/WebCodecs desktop GUI (dark & light themes, `UA` / `EN` i18n) |

## Codecs, Screen Modes & Audio

| Mode / Codec | Technology | Best For |
| --- | --- | --- |
| **`Auto`** *(default)* | Adaptive **`Crisp`** ↔ **`Smooth`** switching | General desktop work: crisp text when idle, smooth motion when scrolling/video |
| **`Crisp`** | Lossless `64×64` dirty-tile RGBA8 + `zstd` | Coding, IDEs, terminals, spreadsheets, pixel-exact UI |
| **`Smooth`** | Continuous **H.264 Annex B** + adaptive CBR | Games, video playback, 3D apps, low-bitrate `relay` links (`250 kbps` floor) |
| **`1:1` Scale** | Native remote resolution (up to `3840×2160`) | Sharpest rendering without server-side downscaling (toggle in `Settings`) |
| **Audio (`Opus` / `PcmI16`)** | 48 kHz stereo (10 ms frames), `Auto` / `Datagram` / `Stream` | Low-latency system audio via QUIC datagrams (`Datagram`) or reliable `Stream` |

- **`Auto` switching thresholds:** Promotes to 60 FPS **H.264 (`Smooth`)** during motion (`10/30` frames >40% changed), settles back to lossless **`Crisp`** after `1500 ms` idle, and stays in low-bitrate `Smooth` over slow `relay` links.
- **Input & Media Keys:** Supports absolute mouse, Win32 Raw Input relative mouse (`Game / Raw` via `MouseRelDatagram`), full keyboard hook (`Win`, `Alt+Tab`), and media/service keys (`Volume Up/Down/Mute`, `Play/Pause`, `Next/Prev`, `Browser` keys) when input capture is active (`Right Ctrl` or `Ctrl+Alt+Shift+Z` to release).
- **Virtual Display (Windows):** Supports temporary virtual monitors via signed **Parsec VDD** (`IddCx`) with `+ Virt` in the viewer toolbar and 1-click installation in GUI settings or `natmux host install-vdd` (hidden on non-Windows hosts).

## Terminals & File Manager

- **Terminals:** Interactive remote PTY (`shell`, `attach`), optional `visible_on_host` shared host console, and external window pop-out (closing the external window keeps the session alive on the host for reattach).
- **File Manager:** Dual-pane local/remote browser with Windows drive-root navigation (`/`), inline folder creation, drag-and-drop upload, and BLAKE3 integrity verification & resume.

## CLI Examples

### 1. Start Host & Pair
```powershell
# Start host in background, install Parsec VDD (Windows), and print a one-time pairing ticket + QR
natmux host start --background
natmux host install-vdd
natmux host pair

# Pair from client
natmux pair natmux1...
natmux status remote-pc
```

### 2. Interactive Terminal (`shell`)
```powershell
# Open an interactive remote shell (detach with ~.)
natmux shell remote-pc

# List & reattach to detached PTY sessions
natmux sessions remote-pc
natmux attach remote-pc <session-id>
```

### 3. One-Shot Command Execution (`exec`)
```powershell
natmux exec remote-pc -- powershell -NoProfile -Command "Get-Process | Select-Object -First 5"
natmux exec --json remote-pc -- uname -a
```

### 4. File Transfer (`cp` & `ls`)
```powershell
# List remote home directory or drive
natmux ls remote-pc:~
natmux ls remote-pc:D:/Projects

# Upload / download with BLAKE3 verification & resume
natmux cp ./archive.zip remote-pc:~/Downloads/archive.zip
natmux cp remote-pc:~/logs/app.log ./app.log
```

### 5. Remote Self-Upgrade (`upgrade`)
```powershell
# Stages binary, verifies BLAKE3 + --version preflight, swaps with automatic rollback
natmux upgrade remote-pc
```

### 6. Headless AI Agent MCP Server (`mcp`)
```powershell
# Launch stdio MCP server for AI clients (Claude, Cursor, Antigravity, etc.)
natmux mcp
```

## Build & CI

```powershell
# Build CLI + Host binary
cargo build --release -p natmux-cli

# Build Desktop GUI (Node.js 20+ & Rust)
npm --prefix crates/natmux-gui/ui ci
npm --prefix crates/natmux-gui/ui run build
cargo build --release --manifest-path crates/natmux-gui/Cargo.toml

# Run CI checks locally
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

GitHub Actions CI is configured in `.github/workflows/ci.yml` (`cargo fmt --check`, `cargo clippy`, `cargo test --workspace` on Windows & Ubuntu, plus GUI TypeScript/Vite build).

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
