# Threat Model

This document outlines the assets, trust boundaries, adversary model, and deliberate trade-offs in `natmux` (`v0.6.x`).

## 1. Assets

- Host execution authority (`exec`, interactive PTY shells).
- Host filesystem contents within permitted roots.
- Live screen contents, system audio, clipboard contents, and keyboard/mouse input.
- Peer Ed25519 private keys, host password hash (Argon2id), and ACL configuration (`acl.toml`).
- Personal account key (grants mutual access across linked user devices).

## 2. Trust Boundaries

| Boundary | What crosses it | Protection |
| --- | --- | --- |
| Client <-> Host (WAN / LAN) | Multiplexed control, input, video, audio, PTY, files, upgrade | `iroh` QUIC (TLS 1.3), mutual Ed25519 identity, ACL capability checks |
| Peer <-> `iroh` Relay | Encrypted QUIC packets | Relay sees IP addresses, connection timing, and ciphertext volume only; cannot read payloads or forge peer keys |
| Operator <-> Rendezvous Server | Short-code encrypted support envelopes | Envelope is AEAD-encrypted with a key derived from the short code; slot is burned on read and expires via TTL |
| Local UI/CLI <-> Local Daemon/Host | Management RPC and media bridge | Windows Named Pipe with owner/SYSTEM+Administrators SDDL (or Unix socket); localhost WebSocket bridge protected by random 128-bit per-stream token |
| Host <-> Filesystem | Read/write/list/delete operations | Canonical root containment, handle verification, traversal/ADS/reserved-name rejection |

## 3. What Relays & Rendezvous Servers See

- **`iroh` Relay Servers:** When direct UDP hole-punching cannot succeed, traffic passes through a relay. The relay observes source/destination endpoint IDs, IP addresses, packet sizes, and timing. It **cannot** decrypt QUIC payloads, screen frames, terminal output, or files.
- **Reverse Support Rendezvous:** Self-hostable via `natmux rendezvous serve`. Stores only encrypted envelopes keyed by a derived slot hash, enforces body size limits (`16 KiB`), entry caps (`1024`), TTL (`<= 7200 s`), and burn-on-read deletion. Deploy behind HTTPS/TLS when exposed to the public internet.

## 4. Key Storage & Windows Service (`LocalSystem`)

- User-mode CLI/GUI stores Ed25519 key seeds encrypted with **DPAPI** (`CryptProtectData`) under the current user's profile on Windows, or with mode `0600` on Unix.
- When installed as the Windows Service (`NatMuxHost`), the host runs as `LocalSystem` with configuration migrated to `C:\ProgramData\NatMux`. The host's Named Pipe SDDL explicitly restricts access to `LocalSystem` (`S-1-5-18`) and Built-in Administrators (`BA`).
- Windows Service Control Manager (SCM) failure recovery actions are configured to automatically restart `NatMuxHost` after unexpected crashes (`5 s`, `15 s`, `30 s`, reset period `24 h`).

## 5. Known Trade-Offs & Planned Hardening

- **Unsigned Binaries:** Release executables currently rely on `SHA256SUMS.txt` published via GitHub Releases rather than Authenticode or detached Ed25519 signatures. Ed25519 release signing with anti-downgrade protection is planned for `v0.7.0`.
- **Self-Upgrade Trust:** `natmux upgrade` verifies BLAKE3 integrity and runs a `--version` preflight with automatic rollback, but currently trusts the connected authorized `admin` client supplying the binary. Desktop GUI updates are currently manual downloads from GitHub Releases (`SHA256SUMS.txt`).
- **Stream & Payload Caps:** Post-authentication RPC/stream handlers enforce explicit frame, output, and directory limits (e.g., `1 MiB` exec/write caps, `256 KiB` read chunks, `1000` directory entries per page, `16 KiB` rendezvous envelopes) and bounded session pools.
- **Win32 FFI Surface:** `natmux-host` contains `unsafe` blocks for Windows APIs (DXGI, Media Foundation, ConPTY, Raw Input, clipboard, SCM, Parsec VDD IOCTL). Non-platform protocol/auth/framing crates remain safe Rust.
- **Third-Party Virtual Display Driver:** Parsec VDD is pinned to `v0.45.1` (`ParsecVDisplay-v0.45-setup.exe`) and checked against its expected SHA-256 digest before execution.
- **Fuzzing & Audits:** Fuzzing the length-prefixed protobuf framer and external security review remain open milestones prior to `v1.0.0`.
