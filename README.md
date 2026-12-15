# natmux

Zero-config peer-to-peer remote desktop, terminal multiplexer, file manager, and headless agent toolset built over encrypted QUIC streams (`iroh`).

## Features

- **P2P Encrypted Transport (`iroh` QUIC):** Automatic NAT traversal with direct hole-punching and relay fallback, authenticated with Ed25519 keys.
- **Remote Desktop (`natmux-gui`):**
  - Low-latency DXGI Desktop Duplication + Media Foundation H.264 (`Smooth`) & lossless `64×64` dirty-tile `zstd` (`Crisp`) adaptive streaming.
  - Multi-monitor switching, 1:1 pixel-exact mode, dynamic aspect-ratio window sizing, clipboard sync, Win32 `WH_KEYBOARD_LL` + Raw Input relative mouse capture (`Right Ctrl` escape).
  - Multi-tabbed TeamViewer-style session window + compact launcher window with 1-click local host toggle.
- **Remote Terminals & File Manager:** Multi-tabbed ConPTY/PTY sessions (with local host mirror) and chunked `BLAKE3`-verified file transfers.
- **Fault-Tolerant Remote Self-Upgrade:** Staged binary upload (`BLAKE3` + `--version` preflight), detached swap with Windows file-lock retry & cross-drive fallback, two-stage watchdog + automatic rollback, and automatic client stream re-attachment.
- **Headless CLI & Agent Mode (`natmux-cli`, `natmux-mcp`):** Scriptable CLI, screen snapshot/input commands, and MCP server tools.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `natmux-proto` | Wire protocol (`prost` protobufs, framing, stream types, capabilities) |
| `natmux-net` | `iroh` QUIC endpoint, ticket/Ed25519 auth, prioritized stream multiplexing |
| `natmux-host` | Host daemon, PTY/ConPTY, file service, DXGI/H.264/Crisp screen capture, self-upgrade, OS service |
| `natmux-client` | Client daemon, connection pool, stream proxies, upgrade orchestrator |
| `natmux-mcp` | MCP server exposing remote exec/files/screen tools for AI agents |
| `natmux-cli` | Unified `natmux` CLI binary (client + host + service + upgrade) |
| `natmux-gui` | Tauri 2 + React + WebGL2/WebCodecs desktop GUI |

## Quick Start

### Build from source
```powershell
# CLI + Host daemon
cargo build --release -p natmux-cli

# Desktop GUI (requires Node.js 20+ and Rust)
npm --prefix crates/natmux-gui/ui ci
npm --prefix crates/natmux-gui/ui run build
cargo build --release --manifest-path crates/natmux-gui/Cargo.toml
```

### Run Host & Pair
```powershell
# Start host in background and generate a one-time pairing ticket
natmux.exe host start --background
natmux.exe host pair-ticket

# On client: pair and connect
natmux.exe pair <ticket>
natmux.exe status <host-name>
natmux.exe upgrade <host-name>
```

### Run Tests & Checks
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Dual-licensed under MIT or Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
