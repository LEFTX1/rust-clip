# Contributing to `rust-clip`

Thank you for helping improve **RustClip**! Please follow these guidelines so the workspace remains fast, modular, and strictly privacy-safe.

## Prerequisites

- **OS**: 64-bit Windows 10 / 11
- **Toolchain**: Rust (`stable`, Edition 2024) + MSVC Build Tools (`x86_64-pc-windows-msvc`)
- **Optional (isolated tests)**: Python `>= 3.10` (`scripts/test_private_clipboard.py`, `scripts/test_scroll_edge.py`)

## Workspace Architecture

- `crates/clip-win32` — Low-level Win32 clipboard, DWM acrylic/mica, hotkeys, paste driver, tray, file drag, and scrolling long-screenshot (`longshot`)
- `crates/clip-store` — SQLite WAL + FTS5 trigram index, BLAKE3/Zstd CAS, file snapshots, DPAPI/ChaCha20Poly1305 vault crypto, and smart text transforms
- `crates/clip-core` — Core resident engine, privacy firewall, Paste Stack, Named Pipe IPC, read-only MCP stdio server, local DPAPI/PBKDF2 account vault, and hot-plug quota plugins
- `crates/clip-ui-gpui` — GPU-accelerated GPUI 0.3.0 transient popup UI (feed, multi-select, preview, longshot stitcher, accounts, quota dashboard, custom menu)
- `crates/clip-app` — Single-process tray daemon & CLI entrypoint (`rust-clip`)

## Development & Verification

```powershell
# 1. Run all workspace unit & integration tests
cargo test --workspace --locked

# 2. Verify release build
cargo build --release --locked -p clip-app

# 3. Optional: run isolated Windows clipboard test on a private window station
python scripts/test_private_clipboard.py
```

## Privacy & Security Hygiene (Mandatory)

- **Never commit real credentials, accounts, emails, or local data**: All unit tests, examples, and documentation MUST use RFC 2606 synthetic domains (`@example.com`, `@example.org`, `@example.test`) and public RFC 6238 test vectors (`GEZDGNBVGY3TQOJQ...` / `JBSWY3DPEHPK3PXP`).
- **Never commit local data files**: `accounts.v1`, `*.state.json`, `*.quota.json`, `*.db`, and browser CSV exports are blocked by `.gitignore`.
- **Keep MCP strictly read-only & vault-isolated**: Any change to `crates/clip-core/src/mcp.rs` must preserve hard exclusion of encrypted Vault items, independent Accounts vault, and secret redaction.

## Pull Request Checklist

- [ ] `cargo test --workspace --locked` passes with 0 failures
- [ ] `cargo check --release --locked -p clip-app` succeeds cleanly
- [ ] Zero real personal paths, emails, passwords, tokens, or secrets in diffs
- [ ] `docs/CHANGELOG.md` updated for user-facing changes
