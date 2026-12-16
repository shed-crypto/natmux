# natmux

Zero-config peer-to-peer remote desktop, terminal multiplexer, file manager, and headless agent toolset built over encrypted QUIC streams (`iroh`).

## Architecture

`natmux` runs a single multiplexed `iroh` QUIC connection per host-client pair with prioritized bidirectional and unidirectional streams:

```text
+-----------------------+         Encrypted QUIC (iroh)          +------------------------+
|  natmux-gui / cli     | <====================================> |  natmux host / service |
|  (natmux-client pool) |   P0: Input & Control                  |  (natmux-host)         |
+-----------------------+   P1: Video (H.264 / Crisp tiles)      +------------------------+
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
| `natmux-gui` | Tauri 2 + React + WebGL2/WebCodecs desktop GUI (dark & light themes) |

## Screen Modes & Input

- **`Auto` (Default):** Automatically promotes to 60 FPS hardware/software **H.264 (`Smooth`)** during motion (`10/30` frames >40% changed), settles back to lossless **64×64 `zstd` tiles (`Crisp`)** after `1500 ms` idle, and stays in low-bitrate `Smooth` H.264 (`250 kbps` floor) over slow `relay` links.
- **`Crisp`:** Pixel-exact `64×64` dirty-tile RGBA8 + `zstd` updates (only changed tiles are transmitted).
- **`Smooth`:** Continuous low-latency H.264 Annex B stream with adaptive CBR bitrate control.
- **Input & Escape:** Supports absolute mouse, Win32 Raw Input relative mouse (`Game / Raw`), and full keyboard hook (`Win`, `Alt+Tab`) with configurable escape (`Right Ctrl` or `Ctrl+Alt+Shift+Z`).

## CLI Examples

### 1. Start Host & Pair
```powershell
# Start host in background and print a one-time pairing ticket + QR
natmux host start --background
natmux host pair-ticket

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
