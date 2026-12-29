# Changelog

All notable changes to `natmux` are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased] — v0.6.1

### Fixed
- Eliminated spurious `Video stream disconnected` errors during rapid monitor switching by tearing down previous WebSockets before stopping the backend session and guarding transitions with a generation counter.
- Recreated the closed `main` window when clicking `+` in a session window after the launcher window was closed.
- Added 15 s WebSocket keepalive `Ping` handling in the local media bridge and transparent frontend auto-reconnect (up to 5 attempts with backoff) for idle or transient screen drops.
- Suppressed video disconnect errors and premature reconnect loops during planned remote host upgrades, automatically resuming the screen after restart.
- Allowed previously paired ticket/password clients to keep connecting via existing `acl.toml` entries after creating or switching a personal account (both host-side fix and client-side fallback for older hosts).
- Fixed the toolbar close-all virtual display (`×`) button so it removes all active virtual displays via `removeVirtualDisplay("")` instead of only restarting the screen stream on `monitor:0`.

### Security & CI
- Pinned Parsec VDD installer download to `v0.45.1` and verified its SHA-256 digest before execution.
- Configured Windows Service Control Manager (SCM) failure recovery actions to automatically restart `NatMuxHost` on unexpected crashes.
- Added a full cross-platform `verify` test gate and binary `--version` smoke checks to `release.yml`.
- Added a `security-audit` job (`rustsec/audit-check`) to `ci.yml` and weekly `.github/dependabot.yml` updates.
- Started tracking `crates/natmux-gui/Cargo.lock` for reproducible GUI dependency resolution.
- Replaced hardcoded local test paths in ignored WAN tests with `NATMUX_WAN_TEST_DIR` / `NATMUX_WAN_TEST_PEER`.

### Documentation
- Added `SECURITY.md`, `docs/threat-model.md`, `ROADMAP.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, issue/PR templates, simulated GUI screenshots, MCP configuration guide, and security overview in `README.md`.

## [0.6.0] — 2026-12-28

### Added
- Reverse support sessions (`natmux support offer/join`) with short encrypted codes and self-hostable `natmux rendezvous serve`.
- Ephemeral zero-persistence sessions with configurable TTL, `Diagnostic` role, and true `relay-only` transport enforcement.
- Multi-session screen pool and multi-virtual-display support (up to 16 Parsec VDD monitors) with per-VDD removal (`×`), remove-all control, placement selector, and custom resolution presets.
- View-Only icon toggle, clipboard image sync (PNG/DIB) with echo suppression, drag-and-drop uploads onto the screen viewer, and Unicode "paste as keystrokes".
- Opt-in Privacy Mode with emergency escape shortcut and Winlogon/UAC desktop recovery.
- Closed-lid laptop GDI live capture fallback when DXGI duplication fails or never presents.
- Standalone `natmux-gui` with embedded daemon and host fallback, 2D monitor layout map, and Force Upgrade UI.
- Built-in Administrators (`BA`) access to the `LocalSystem` `NatMuxHost` Named Pipe.
- Automatic local home-relay fallback when a peer's stored `relay_url` becomes stale, plus `peers set-addr --clear-relay`.

### Fixed
- Fixed Parsec VDD unplugging bug (`IOCTL_VDD_REMOVE` big-endian `u16` index) and ping thread cleanup.
- Fixed stale pooled stream retries and screen video send timeout handling with explicit stop reasons.
- Fixed peer online indicator synchronization, sidebar header layout, attached terminal button filtering, and Windows junction classification with a `Show hidden` toggle in Files.

## [0.5.1] — 2026-12-21

### Fixed
- Fixed `sh` prompt handling in `v02_e2e` PTY tests.
- Added automated changelog generation in `release.yml`.
- Added CI, release, license, and tech stack badges to `README.md`.

## [0.5.0] — 2026-12-17

### Added
- Initial public release with encrypted `iroh` QUIC P2P transport, adaptive `Auto` (`Crisp` <-> `Smooth` H.264) screen streaming, Opus audio, interactive ConPTY/PTY sessions, chunked BLAKE3 file transfers, remote self-upgrade with rollback, stdio MCP server, and Tauri 2 desktop GUI (Windows).
