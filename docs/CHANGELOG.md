# Changelog

All notable changes to **RustClip** are documented in this file.

## [Unreleased] - v0.2 Enhancements

### Added & Improved
- **Direct File Absolute-Path Paste, Copy & Multi-Format Path Transforms**: Updated `CoreEngine::load_item_text` and added `item_absolute_paths` / `collect_merged_absolute_paths` so `ItemKind::Files` entries (single files, multi-file batches, and `>10` bulk batches) resolve their full original absolute paths rather than falling back to summary labels like `"foo.mp4 等 9 个文件"`. Pressing `Shift+Enter` or opening a file card's `...` drawer now offers a path preview and one-click actions for **粘贴绝对路径**, **复制路径**, **带引号路径** (`TransformKind::QuotedPaths`), **路径 → 正斜杠 (`/`)**, and multi-line **路径 ↔ WSL (`/mnt/`)**, while multi-select `选项与预览` also supports merging, deduplicating, pasting, and copying selected files' absolute paths.
- **URL-Wrapped TOTP & Credential Line Recognition (`https://2fa.live/tok/<BASE32>`)**: Extended `clip-store::auth_preview` and `clip-core::accounts` to recognize URL-wrapped Base32 TOTP links (such as `https://2fa.live/tok/<BASE32>`, `https://totp.*/...`, `/{tok,totp,2fa}/<BASE32>`, and `?secret=<BASE32>`) while cleanly distinguishing inbox/OTP retrieval URLs (`?token=...`). Automatically extracts Base32 TOTP keys during batch import (`email----pass----https://2fa.live/tok/...`), computes live RFC 6238 TOTP codes, auto-normalizes legacy vaults and Account Editor inputs, masks standalone URLs in clipboard history with a clickable live 2FA card, and redacts credential lines containing embedded 2FA links from FTS5, `HotSearchIndex`, and MCP.
- **True Non-Activating `Win+V` Popup, Zero-Overlap Chat-Box Positioning & On-Demand IME Handoff**: Enforced `WS_EX_NOACTIVATE` + `MA_NOACTIVATE` (`WM_MOUSEACTIVATE` subclass) + `SW_SHOWNOACTIVATE` so opening `Win+V`, switching tabs, or clicking cards preserves caret focus in external editors, browsers, WeChat, and QQ. Upgraded `crates/clip-win32/src/caret.rs` with pre-warmed 12 ms-capped UIA `CacheRequest` + `<0.1 ms` `GetGUIThreadInfo` focused chat/input-box detection and size sanity filtering: places the popup **Above** the focused input box first (`Below` for top bars, `Right`/`Left` when neither fits vertically, zero overlap), and otherwise opens to the right of the cursor (`+10` logical px gap, flipping left near the right screen edge) aligned vertically at `152` logical px (first card height, DPI-scaled). Added non-activated low-level keyboard navigation (`Up`/`Down`/`Enter`/`Shift+Enter`/`Esc`/`Ctrl-tap`/`Ctrl+M`/`Ctrl+F`/`Ctrl+P`/`Ctrl+C`/`Ctrl+L`/`Ctrl+S`/`1-9`/`Alt+1-9`) and automatic foreground Windows Chinese IME activation when entering Search (`Ctrl+F`), Accounts, or Settings inputs, restoring `WS_EX_NOACTIVATE` and target focus on `Esc` or close.
- **Phased Heterogeneous Merge Paste & Reliable Sequential Paste**: Added `CoreEngine::build_merge_plan` to decompose pure text, multi-image, Text + Image, and Text + File + Image selections (in any order) into ordered compatible paste phases with per-app delivery profiles (`Chromium/Edge`, `Electron/Antigravity/Codex`, `WeChat`, `QQ`, `Explorer`). Added delayed-render inter-phase consumption synchronization (`WM_RENDERFORMAT` + `WM_NULL`), zero-focus-loss fast-path pasting with scan-code modifier cleanup, concrete eager clipboard writes on final phases to prevent Chromium `OpenClipboard` collisions, `ClipboardBusy` retries, and `PasteStack::session_restore` for Stealth Paste.
- **Persona-Driven Microsecond Smart Search**: Added pure-Rust Simplified Chinese Pinyin & initials recall (`clip-store/src/pinyin.rs`, 6,770 chars), formatted currency/numeric normalization and range queries (`>1000`, `100..500`, `>1.5万`), phone tail matching, 27 semantic/image-geometry filters (`代码`/`sql`/`json`/`ip`/`报错`/`金额`/`手机`/`色号`/`横图`/`4k`), HSL perceptual color family queries (`橙色 色号`, `暖色`), app aliases with smart text fallback (`设计`/`文档`/`浏览器`/`微信`), richer natural time (`刚才`/`半小时内`/`今天上午`/`近3天`/`周一`), typo/subsequence fallback, clickable quick-recall chips, and redacted match-reason badges — preserving strict Vault/2FA isolation and microsecond search latency on 50k items.
- **Check-for-Updates, Cloud Pull Self-Update & GitHub Release Workflow**: Added `clip-core/src/updater.rs`, `clip-ui-gpui/src/popup/updater.rs`, CLI commands (`rust-clip update check [--cached]` and `rust-clip update apply [--force] [--no-relaunch]`), and `.github/workflows/release.yml` (`rust-clip-windows-x86_64.exe`/`.zip` + `SHA256SUMS.txt`). Enforces strict `LEFTX1/rust-clip` HTTPS & redirect allowlists, mandatory pure-Rust FIPS 180-4 SHA-256 verification when `SHA256SUMS.txt` exists, PE `MZ` validation, atomic `.old` swap + startup cleanup, and safe git/source-zip rebuilds while strictly preserving `%LOCALAPPDATA%\rust-clip` data.
- **Quota & Account Vault Visual Showcase**: Added isolated synthetic `quota_preview` example and Dark/Light screenshots (`docs/assets/preview-quota-dark.png`, `docs/assets/preview-quota-light.png`) in `README.md`.

## [0.1.3] - 2026-12-25

- 新增本地 MCP 额度查询与状态工具（`list_quota_accounts`、`refresh_quota`、`get_switch_status`），返回脱敏后的 5h/1w 剩余额度、重置时间、推荐账号及是否可自动切号标识，绝不返回密码、令牌、2FA 密钥或验证码链接。
- 新增可选的受控 Codex 自动切号 MCP 工具（`switch_codex_account`、`cancel_codex_switch`）及后台 IPC 控制命令，并支持通过 `SyncAutoLogin` 同步弹窗状态。默认关闭，需在 `config.json` 设置 `mcp_allow_account_switch: true` 或启动时传 `--allow-switch` 才可调用；凭证仅在 RustClip 进程内存中使用，不经 IPC 或 MCP 传输。
- 自动切号登录浏览器窗口新增紧凑角落贴边布局（`auto_login_window_corner`，支持 `top_right` / `top_left` / `off`，默认右上角，按系统 DPI 缩放约 `500×560` DIP）。

Windows 10 / 11 x64 用户可下载 `rust-clip-windows-x86_64.zip` 解压运行，或下载独立的 `rust-clip-windows-x86_64.exe`。已有用户可在设置中检查更新。

## [0.1.2] - 2026-12-24

- 修复 Chrome 登录完成后仍留着标签页的问题。桌面端收到登录结果后，RustClip 会识别原生「打开 ChatGPT」提示，取消多余的提示并重新核对登录页。即使保存密码气泡还在，窗口标题也不会被误判为弹窗。程序不会替你保存密码或授予打开应用的权限。
- 改进多标签窗口的关闭确认。只对目标标签发送一次关闭快捷键，并结合标签数量变化确认结果。
- 改进邮箱验证码识别，支持更多邮件格式，并优化 Chrome、Edge 登录窗口的选择与定位。
- 调整 Win + V 浮窗位置，优先在输入框和图片附件上方居中。没有聚焦输入框时跟随鼠标。
- 设置页和命令行默认从 GitHub 正式版下载 Windows 程序并校验 SHA-256。普通用户无需安装 Rust 或 Cargo。

Windows 10 / 11 x64 用户可下载 `rust-clip-windows-x86_64.zip` 解压运行，或下载独立的 `rust-clip-windows-x86_64.exe`。已有用户可在设置中检查更新。

## [0.1.1] - 2026-12-21

- 切号时单独打开无痕登录窗口。遇到「打开 ChatGPT」提示时，请在浏览器中自行确认。程序会等待处理结果，再检查原登录页是否关闭。
- 若无法确认关闭，程序会提示手动检查。多标签页只发送一次关闭快捷键，避免误关其他页面。
- 编辑已有账号时默认显示已保存的 2FA 密钥及动态验证码。共享屏幕前请先隐藏密钥。复制和剪切密钥会使用剪贴板隐私标记。

## [0.1.0] - 2026-12-16

### Added
- **Native Rust + GPUI Windows `Win+V` Replacement**: Single-process resident tray daemon with Fluent 2 Acrylic / Mica / Solid glass UI, adaptive dark/light/system themes, resizable & multi-monitor-aware transient popup, and caret-anchored positioning.
- **High-Performance Local Storage & Search**: SQLite WAL + FTS5 trigram + in-memory posting index (`~3 µs` common search on 50k items), BLAKE3 + Zstd CAS deduplication, automatic small-file content snapshot backup, and zero-OCR Chinese/English natural-language time/app/type filters.
- **Multi-Select, Batch Save-As & AI Agent Multi-Image Paste**: Tap `Ctrl` (or long-press 0.32s / `Ctrl+M`) for multi-select & sweep selection, batch paste/drag multiple screenshots into AI Agent chat boxes, or copy quoted temporary upload paths for web file pickers.
- **Scrolling Long Screenshot & Vertical Stitcher (`longshot`)**: Native Win32 scroll-capture engine with overlap alignment, interactive crop editor, line guides, and tiled GPU preview.
- **Encrypted Local Account Vault & Live TOTP 2FA**: Zero-resident-memory DPAPI auto-unlock vault with optional PBKDF2-HMAC-SHA256 (600,000 rounds) master password, RAM scrubbing on drop/lock, flexible paste & targeted Edge/Chrome CSV matcher, RFC 6238 TOTP generator, and RAM-only 3-in-1 `Win+V` Quick-Login staging.
- **Hot-Pluggable Multi-Account Quota Plugins**: Native `Codex` (`codex app-server --stdio`) and `Antigravity` (`agy usage --json`) dual-window (`5h` + `1w`) quota panels, earliest-unlock sorting, manual weekly exclusions, and static `*.quota.json` snapshot compatibility.
- **Smart Transforms, Paste Stack, Privacy Firewall & Read-Only MCP Server**: URL tracker cleaner, HTML → Markdown, JSON formatter, Windows ↔ WSL path converter, JWT offline decoder, password-manager blacklist, Stealth Paste, DPAPI + ChaCha20Poly1305 clipboard vault, and opt-in read-only MCP stdio server (`rust-clip mcp`).
