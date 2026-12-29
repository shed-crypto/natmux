# Contributing to natmux

Thank you for your interest in contributing to `natmux`.

## Prerequisites

- **Rust** (stable toolchain, Edition 2024) with `rustfmt` and `clippy`.
- **Node.js 20+** and `npm` (required for building `crates/natmux-gui/ui`).
- **Windows 10/11** for full desktop host/GUI features; **Linux (Ubuntu)** for CLI/host/network development (`libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`, `patchelf` if inspecting Tauri dependencies).

## Development Workflow

1. Fork the repository and create a branch off `develop`:
   - `feature/<short-name>` for new capabilities.
   - `fix/<short-name>` for bug fixes.
   - `docs/<short-name>` for documentation updates.
2. Make focused, atomic commits using **Conventional Commits**:
   - Format: `<type>(<scope>): <imperative summary>` (max 72 chars, lowercase, no trailing period).
   - Allowed types: `feat`, `fix`, `refactor`, `perf`, `test`, `build`, `ci`, `docs`, `style`, `chore`.
3. Keep all code, comments, commit messages, and documentation in **English**.

## Pre-Commit Verification

Run the native checks for everything you touch before opening a PR:

```powershell
# Rust workspace
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Desktop GUI (when touching crates/natmux-gui)
npm --prefix crates/natmux-gui/ui ci
npm --prefix crates/natmux-gui/ui run build
cargo clippy --manifest-path crates/natmux-gui/Cargo.toml --all-targets -- -D warnings
```

## Guidelines

- Reuse existing helpers in `natmux-proto` and `natmux-net` rather than duplicating logic.
- Avoid `unwrap()` / `panic!` in production paths; return typed errors.
- Guard platform-specific code cleanly with `#[cfg(windows)]` / `#[cfg(not(windows))]` so Linux CI remains warning-free.
- Never commit secrets, personal hostnames/paths, or `.env` / `*.key` files.
- `crates/natmux-gui` is intentionally excluded from the root Cargo workspace so CLI and Linux-only builds do not pull Tauri, WebView2, or GTK dependencies; its `Cargo.lock` is tracked separately.
- Merge feature and fix branches into `develop` via pull request (`--no-ff` topology).
