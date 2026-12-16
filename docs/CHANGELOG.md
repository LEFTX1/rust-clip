# Changelog

All notable changes to **RustClip** are documented in this file.

## [0.1.0] - 2026-12-16

### Added
- **Native Rust + GPUI Windows `Win+V` Replacement**: Single-process resident tray daemon with Fluent 2 Acrylic / Mica / Solid glass UI, adaptive dark/light/system themes, resizable & multi-monitor-aware transient popup, and caret-anchored positioning.
- **High-Performance Local Storage & Search**: SQLite WAL + FTS5 trigram + in-memory posting index (`~3 µs` common search on 50k items), BLAKE3 + Zstd CAS deduplication, automatic small-file content snapshot backup, and zero-OCR Chinese/English natural-language time/app/type filters.
- **Multi-Select, Batch Save-As & AI Agent Multi-Image Paste**: Tap `Ctrl` (or long-press 0.32s / `Ctrl+M`) for multi-select & sweep selection, batch paste/drag multiple screenshots into AI Agent chat boxes, or copy quoted temporary upload paths for web file pickers.
- **Scrolling Long Screenshot & Vertical Stitcher (`longshot`)**: Native Win32 scroll-capture engine with overlap alignment, interactive crop editor, line guides, and tiled GPU preview.
- **Encrypted Local Account Vault & Live TOTP 2FA**: Zero-resident-memory DPAPI auto-unlock vault with optional PBKDF2-HMAC-SHA256 (600,000 rounds) master password, RAM scrubbing on drop/lock, flexible paste & targeted Edge/Chrome CSV matcher, RFC 6238 TOTP generator, and RAM-only 3-in-1 `Win+V` Quick-Login staging.
- **Hot-Pluggable Multi-Account Quota Plugins**: Native `Codex` (`codex app-server --stdio`) and `Antigravity` (`agy usage --json`) dual-window (`5h` + `1w`) quota panels, earliest-unlock sorting, manual weekly exclusions, and static `*.quota.json` snapshot compatibility.
- **Smart Transforms, Paste Stack, Privacy Firewall & Read-Only MCP Server**: URL tracker cleaner, HTML → Markdown, JSON formatter, Windows ↔ WSL path converter, JWT offline decoder, password-manager blacklist, Stealth Paste, DPAPI + ChaCha20Poly1305 clipboard vault, and opt-in read-only MCP stdio server (`rust-clip mcp`).
