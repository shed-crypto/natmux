# natmux

[![CI](https://github.com/shed-crypto/natmux/actions/workflows/ci.yml/badge.svg)](https://github.com/shed-crypto/natmux/actions/workflows/ci.yml)
[![Release](https://github.com/shed-crypto/natmux/actions/workflows/release.yml/badge.svg)](https://github.com/shed-crypto/natmux/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/shed-crypto/natmux)](https://github.com/shed-crypto/natmux/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Rust](https://img.shields.io/badge/Rust-2024%20edition-orange?logo=rust)](https://www.rust-lang.org/)
[![iroh QUIC](https://img.shields.io/badge/P2P-iroh%20QUIC-6c5ce7)](https://iroh.computer/)
[![Tauri 2](https://img.shields.io/badge/GUI-Tauri%202%20%2B%20React-24c8db?logo=tauri)](https://tauri.app/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20(CLI)-lightgrey)](#system-requirements)

Zero-config peer-to-peer remote desktop, interactive terminal multiplexer, file manager, and headless MCP server for AI agents — built in Rust over encrypted `iroh` QUIC connections.

> **Status:** Active beta (`v0.6.x`). Windows has full CLI + Host + Desktop GUI support; Linux (`x86_64`) supports CLI + Host + Daemon + MCP.

## Screenshots

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/gui-screen-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/gui-screen-light.png">
    <img alt="natmux Remote Session viewer (simulated demo data)" src="docs/assets/gui-screen-dark.png" width="100%">
  </picture>
</p>

| Computers & Pairing | Host & Reverse Support |
| --- | --- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/gui-computers-dark.png"><source media="(prefers-color-scheme: light)" srcset="docs/assets/gui-computers-light.png"><img alt="natmux Computers view (simulated demo data)" src="docs/assets/gui-computers-dark.png"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/gui-host-dark.png"><source media="(prefers-color-scheme: light)" srcset="docs/assets/gui-host-light.png"><img alt="natmux Host and Support view (simulated demo data)" src="docs/assets/gui-host-dark.png"></picture> |

| Multi-PTY Terminals | Dual-Pane File Transfer |
| --- | --- |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/gui-terminals-dark.png"><source media="(prefers-color-scheme: light)" srcset="docs/assets/gui-terminals-light.png"><img alt="natmux Multi-PTY Terminals view (simulated demo data)" src="docs/assets/gui-terminals-dark.png"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/gui-files-dark.png"><source media="(prefers-color-scheme: light)" srcset="docs/assets/gui-files-light.png"><img alt="natmux Dual-Pane File Transfer view (simulated demo data)" src="docs/assets/gui-files-dark.png"></picture> |

*Screenshots automatically adapt to your GitHub Dark/Light theme and were captured from an isolated demo environment with simulated data (zero personal data).*

## Why natmux?

Most remote workflows stitch together several separate tools: a remote desktop app, SSH + tmux, a file transfer utility, and a custom agent bridge. `natmux` combines all four over a single zero-config encrypted QUIC session with no port forwarding required.

| Capability | `natmux` | RustDesk | SSH + tmux | croc / LocalSend | Local MCP Servers |
| --- | --- | --- | --- | --- | --- |
| Zero-config P2P NAT traversal | Yes (`iroh` QUIC) | Self-host / public | Manual / VPN | Relay / LAN | N/A |
| Adaptive desktop (`Crisp` <-> `H.264`) | Yes | Video-only | No | No | No |
| Detachable PTY multiplexer | Yes (ConPTY / PTY) | No | Yes | No | Partial |
| Dual-pane files + BLAKE3 resume | Yes | Basic | `scp`/`sftp` | Yes | Basic |
| Remote MCP server for AI agents | Built-in (`6` tools) | No | Manual bridge | No | Local only |
| Reverse support (ephemeral code) | Yes (zero-persistence) | Separate ID | Reverse SSH | No | No |

## Quick Start (60 Seconds)

### Option A — Desktop GUI (Windows)
1. Download `natmux-gui.exe` from [GitHub Releases](https://github.com/shed-crypto/natmux/releases/latest) (verify with `SHA256SUMS.txt`).
2. On the target PC, open **This PC (Host)** -> **Start host** -> generate a one-time pairing ticket or QR code.
3. On your PC, open **Computers**, paste the `natmux1...` ticket, click **Pair**, and double-click the saved PC to connect.

### Option B — CLI (Windows & Linux)
```powershell
# On the host PC: start background host and print a single-use ticket + QR
natmux host start --background
natmux host pair

# On the client PC: pair, check connection path/RTT, and open a shell
natmux pair natmux1...
natmux status remote-pc
natmux shell remote-pc
```

### System Requirements
- **Windows 10/11 (`x86_64`):** Full CLI, Host, Windows Service (`NatMuxHost`), and Desktop GUI (requires Microsoft Edge WebView2 runtime, preinstalled on Windows 11).
- **Linux (`x86_64`):** CLI, Host, Client Daemon, PTY, File Transfer, and MCP Server. (Linux host screen capture and GUI are tracked on [ROADMAP.md](ROADMAP.md).)
- **Updates:** `natmux upgrade` remotely upgrades paired host/service binaries with BLAKE3 verification and automatic rollback; the Windows desktop GUI is currently updated manually from GitHub Releases (GUI auto-update is planned for `v0.9.0`).

## Security Overview

`natmux` is built with defense-in-depth defaults and documented trust boundaries:

- **Transport:** End-to-end encrypted `iroh` QUIC (TLS 1.3) with mutual Ed25519 peer authentication. Relays see only encrypted traffic metadata (IPs, timing, size).
- **Keys & Credentials:** Ed25519 seeds protected with **Windows DPAPI** (or `0600` on Unix); **Argon2id** host passwords with per-peer lockout and rotation revocation; single-use 128-bit pairing tickets with TTL (`600 s`), constant-time checks, and 3-strike invalidation.
- **Authorization & Auditing:** Role-based ACL (`admin`, `terminal`, `diagnostic`, `view_only`), deny-list, interactive `confirm_connect` / `exec.policy = "ask"` approval gates, and rotated append-only `audit.jsonl` (without command output payloads).
- **Integrity:** BLAKE3 verification on file transfers and host self-upgrades (with `--version` preflight and automatic rollback). The optional Parsec VDD installer (`v0.45.1`) is pinned and verified via **SHA-256** before execution.
- **Windows Service:** `NatMuxHost` restricts its Named Pipe SDDL to `LocalSystem` and Built-in Administrators, and configures SCM automatic crash recovery.

See [SECURITY.md](SECURITY.md) (vulnerability reporting and known limitations, including currently unsigned Windows binaries) and [docs/threat-model.md](docs/threat-model.md).

## MCP Integration (AI Agents)

`natmux mcp` runs a stdio [Model Context Protocol](https://modelcontextprotocol.io/) server that lets AI agents interact with an authorized remote host through your local client daemon.

### Claude Desktop / Cursor Configuration
```json
{
  "mcpServers": {
    "natmux": {
      "command": "natmux",
      "args": ["mcp"]
    }
  }
}
```

### Exposed Tools (6)
| Tool | Purpose |
| --- | --- |
| `exec` | Execute a non-interactive command on a remote host (default timeout `120 s`, `1 MiB` output cap) |
| `read_file` | Read up to `256 KiB` from a remote file starting at an offset |
| `write_file` | Atomically write up to `1 MiB` to a remote file |
| `list_dir` | List entries in a remote directory (up to `1000` entries per page) |
| `list_windows` | List remote monitors and visible top-level windows |
| `screenshot` | Capture a PNG screenshot of a remote monitor or window (base64 PNG) |

All MCP actions respect the paired peer's ACL role, configured filesystem root containment, and host approval gates (`exec.policy = "ask"` fails closed when no interactive approver is available).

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
| `natmux-net` | `iroh` QUIC endpoint, ticket/password/Ed25519 account auth, reverse-support rendezvous |
| `natmux-host` | Host daemon, ConPTY/PTY, file service, DXGI/GDI/H.264/Crisp screen capture, self-upgrade, OS service |
| `natmux-client` | Background client daemon, connection pool, local IPC, media WebSocket bridge, upgrade orchestrator |
| `natmux-mcp` | Model Context Protocol (MCP) stdio server exposing remote exec/files/screen tools |
| `natmux-cli` | Unified `natmux` CLI binary (client + host + service + support + rendezvous + upgrade) |
| `natmux-gui` | Tauri 2 + React + WebGL2/WebCodecs desktop GUI (dark & light themes, `UA` / `EN` i18n) |

## Codecs, Screen Modes & Audio

| Mode / Codec | Technology | Best For |
| --- | --- | --- |
| **`Auto`** *(default)* | Adaptive **`Crisp`** <-> **`Smooth`** switching | General desktop work: crisp text when idle, smooth motion when scrolling/video |
| **`Crisp`** | Lossless `64x64` dirty-tile RGBA8 + `zstd` | Coding, IDEs, terminals, spreadsheets, pixel-exact UI |
| **`Smooth`** | Continuous **H.264 Annex B** + adaptive CBR | Games, video playback, 3D apps, low-bitrate `relay` links (`250 kbps` floor) |
| **`1:1` Scale** | Native remote resolution (up to `3840x2160`) | Sharpest rendering without server-side downscaling (toggle in `Settings`) |
| **Audio (`Opus` / `PcmI16`)** | 48 kHz stereo (10 ms frames), `Auto` / `Datagram` / `Stream` | Low-latency system audio via QUIC datagrams (`Datagram`) or reliable `Stream` |

- **`Auto` switching thresholds:** Promotes to 60 FPS **H.264 (`Smooth`)** during motion (`10/30` frames >40% changed), settles back to lossless **`Crisp`** after `1500 ms` idle, and stays in low-bitrate `Smooth` over slow `relay` links.
- **Input & Media Keys:** Absolute mouse, Win32 Raw Input relative mouse (`Game / Raw` via `MouseRelDatagram`), full keyboard hook (`Win`, `Alt+Tab`), and media/service keys (`Volume`, `Play/Pause`, `Next/Prev`, `Browser`). Release capture with `Right Ctrl` or `Ctrl+Alt+Shift+Z`.
- **Virtual Display (Windows):** Supports up to 16 temporary virtual monitors via pinned **Parsec VDD `v0.45.1`** (`IddCx`, SHA-256 verified) with per-VDD close (`×`), remove-all, placement selector, and custom resolution presets. Closed-lid laptops fall back to live GDI capture when DXGI duplication is unavailable.

## Terminals & File Manager

- **Terminals:** Interactive remote PTY (`shell`, `attach`), optional `visible_on_host` shared host console, and external window pop-out (closing the external window keeps the session alive on the host for reattach).
- **File Manager:** Dual-pane local/remote browser with Windows drive-root navigation (`/`), inline folder creation, drag-and-drop upload, `Show hidden` toggle (dotfiles and Windows junctions classified accurately), and BLAKE3 integrity verification & resume.

## CLI Examples

```powershell
# Start host in background, install Parsec VDD (Windows), and mint a one-time pairing ticket + QR
natmux host start --background
natmux host install-vdd
natmux host pair

# Pair and inspect connection status
natmux pair natmux1...
natmux status remote-pc

# Interactive remote shell (detach with ~.) and reattach
natmux shell remote-pc
natmux sessions remote-pc
natmux attach remote-pc <session-id>

# One-shot command execution
natmux exec remote-pc -- powershell -NoProfile -Command "Get-Process | Select-Object -First 5"
natmux exec --json remote-pc -- uname -a

# File listing and transfer with BLAKE3 verification & resume
natmux ls remote-pc:~
natmux cp ./archive.zip remote-pc:~/Downloads/archive.zip
natmux cp remote-pc:~/logs/app.log ./app.log

# Remote self-upgrade (BLAKE3 + --version preflight + automatic rollback)
natmux upgrade remote-pc

# Reverse support session with encrypted short code (ephemeral, zero-persistence)
natmux support offer --role diagnostic --ttl 1800
natmux support join 482-917

# Start MCP stdio server for AI agents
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

GitHub Actions CI (`.github/workflows/ci.yml`) runs formatting, clippy (`-D warnings`), workspace tests on Windows and Ubuntu, GUI TypeScript/Vite build, GUI Rust clippy, and `rustsec/audit-check`. Releases (`.github/workflows/release.yml`) are gated by a cross-platform `verify` job and binary `--version` smoke checks.

## Documentation & Community

- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md) & [Threat Model](docs/threat-model.md)
- [Contributing](CONTRIBUTING.md)

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
