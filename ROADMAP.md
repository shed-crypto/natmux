# Roadmap

This roadmap tracks the planned evolution of `natmux` from `v0.6.x` to `v1.0.0`. Timelines and priorities may evolve based on testing and community feedback.

## v0.6.x (Current)
- Encrypted P2P transport (`iroh` QUIC), NAT traversal, LAN discovery, and relay fallback.
- Adaptive screen streaming (`Auto`: lossless `Crisp` tiles <-> H.264 `Smooth`), 1:1 4K scaling, Opus audio, relative/raw input, clipboard sync (text & images), Privacy Mode, and multi-VDD support (Windows Parsec VDD pinned with SHA-256 verification).
- Interactive PTY terminals (detach/reattach, shared host mirror), dual-pane file manager with BLAKE3 resume, remote self-upgrade with rollback, Windows Service with SCM crash recovery, and stdio MCP server (6 tools).
- Reverse support sessions with encrypted rendezvous short codes and ephemeral zero-persistence TTL.
- Tauri 2 desktop GUI (Windows, `UA` / `EN`, dark & light themes).

## v0.7.0 — Admin Networking, Release Signing & Cross-Platform Start
- **Release Security:** Ed25519 release signing with anti-downgrade verification and host-to-client pull upgrades.
- **Direct Short Codes:** Temporary TeamViewer-style one-time host codes over encrypted rendezvous, plus in-session `RoleUpgrade` for reverse support.
- **Admin Tools:** TCP port forwarding (`natmux tunnel -L / -R`), Wake-on-LAN + reboot auto-reconnect, pre-connect host health telemetry (CPU/RAM/disks/processes), `Run-As` PTY/exec, and live resolution/FPS updates on existing virtual displays.
- **Diagnostics & AI:** `natmux doctor`, fullscreen/WGC black-frame mitigation, baseline UI Accessibility Tree, and Remote MCP over HTTP/SSE.
- **Cross-Platform Host:** Linux screen/input/clipboard (X11/Wayland, `uinput`, `clipboard-rs`), initial macOS host support, and macOS CI builds.

## v0.8.0 — Collaboration, Web Viewer & Multimodal AI
- Browser-based Web viewer (WebSocket + WebCodecs).
- Read-only spectator viewers, voice/microphone uplink (Opus), in-session chat, screen annotations, and session recording.
- Linux headless multi-user GUI support.
- Expanded event-driven MCP tooling and multi-agent arbitration.

## v0.9.0 — Pure-Rust GUI, Mobile & Packaging
- Migration to a pure-Rust native GUI (removing WebView2/TypeScript dependency for broader OS and stripped-image compatibility).
- Mobile client (viewer first, then touch input).
- Fleet/RMM overview panel, optional 2FA (TOTP), AV1/HDR/4:4:4 codecs, GUI auto-update, and package managers (`winget`, `scoop`, `brew`).

## v1.0.0 — Stabilization & Production Readiness
- Feature freeze focused on end-to-end testing across Windows, Linux, macOS, and mobile.
- Protocol fuzzing, security review, network stress/soak tests, and latency/bitrate benchmarks.
