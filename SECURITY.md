# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.6.x` | Yes |
| `< 0.6.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories** on this repository (`Security` -> `Report a vulnerability`). If you cannot access GitHub Security Advisories, contact the repository maintainer privately via GitHub.

Include:
- Affected version/commit and operating system.
- Steps to reproduce or a minimal proof of concept.
- Potential impact and any suggested mitigation.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Implemented Security Controls

`natmux` applies defense-in-depth across transport, identity, authorization, and filesystem boundaries:

- **End-to-End Encrypted Transport:** All traffic runs over `iroh` QUIC (TLS 1.3) with mutual peer identity authentication via Ed25519 keys.
- **Key Storage:** Peer private keys are Ed25519; on Windows the seed is encrypted at rest using DPAPI (`CryptProtectData`), and on Unix key files use `0600` permissions with atomic writes.
- **Pairing & Credentials:**
  - Pairing tickets carry a single-use 128-bit secret with TTL (`600 s` default), constant-time verification (`subtle`), burn-on-use semantics, and 3-strike invalidation.
  - Host passwords are hashed with **Argon2id** and a 128-bit random salt, protected by per-peer lockout, and rotation revokes password-paired ACL entries.
  - Personal accounts authenticate via Ed25519 proofs bound to both client and host endpoint IDs without breaking existing ticket/password ACL entries.
- **Authorization & Consent:** Role-based ACL (`admin`, `terminal`, `diagnostic`, `view_only`) with explicit deny-list support, optional interactive `confirm_connect`, and `exec.policy = "ask"` approval gate (fails closed when no interactive approver is available).
- **Reverse Support Sessions:** Encrypted zero-knowledge rendezvous envelopes, short one-time codes (`7200 s` max TTL, burn-on-read), explicit client-side consent modal, and optional ephemeral zero-persistence sessions.
- **Filesystem Containment:** Canonical root resolution, open-handle containment checks, path traversal rejection, and accurate Windows junction/reparse point classification.
- **Audit Logging:** Append-only JSONL audit log (`audit.jsonl`) with size-based rotation; command stdout/stderr payloads are never written to the audit log.
- **Integrity Verification:** Chunked file transfers and host self-upgrades verify **BLAKE3** digests; self-upgrade performs a `--version` preflight check and automatically rolls back on failure. The Windows virtual display installer (**Parsec VDD `v0.45.1`**) is version-pinned and verified against its expected **SHA-256** digest before execution.

See [docs/threat-model.md](docs/threat-model.md) for assets, trust boundaries, and trade-offs.

## Known Limitations

- **Release Signing:** Windows release executables are currently **not** Authenticode-signed, so SmartScreen or antivirus heuristics may warn on first run. Verify downloaded archives against `SHA256SUMS.txt`. Cryptographic release signing (Ed25519 / anti-downgrade) is planned for `v0.7.0`.
- **Independent Audit:** `natmux` has not yet undergone a formal third-party security audit. Review the source code and test in non-critical environments before deploying to sensitive systems.
