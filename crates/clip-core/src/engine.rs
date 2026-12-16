use crate::config::AppConfig;
use crate::ipc::{CONTROL_PIPE_NAME, IpcCommand, IpcResponse, run_ipc_server};
use crate::paste_stack::{PasteStack, PasteStackEntry};
use clip_store::{
    ClipItem, ClipStore, FileSnapshotConfig, IngestItemRequest, ItemKind, MasterKeyProtector,
    NewPayloadInput, SnippetRecord, StoreError, StoreStats, TransformKind, apply_transform,
    expand_snippet_variables, looks_like_secret,
};
use clip_win32::clipboard::{
    ClipboardMonitor, DEFAULT_MAX_FORMAT_BYTES, snapshot_clipboard_for_restore, write_clipboard,
    write_plain_text,
};
use clip_win32::hotkey::{HotkeyHook, set_sequential_paste_armed};
use clip_win32::paste::{LocalPasteDriver, PasteDriver};
use clip_win32::{
    CapturedClipboard, ClipboardFormatKind, ClipboardPayload, HotkeyEvent, PasteOutcome,
    WindowSnapshot,
};
use crossbeam_channel::{Receiver, Sender, bounded};
use parking_lot::RwLock;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Store error: {0}")]
    Store(#[from] StoreError),
    #[error("Win32 error: {0}")]
    Win32(#[from] clip_win32::Win32Error),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Operation error: {0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// Outcome summary of a multi-select merge operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeResult {
    Text {
        chars: usize,
        lines: usize,
        omitted_duplicates: usize,
    },
    Files {
        count: usize,
    },
    LongImage {
        width: u32,
        height: u32,
        count: usize,
    },
}

/// Events pushed from `CoreEngine` to the GPUI UI layer (zero polling!).
#[derive(Debug, Clone)]
pub enum CoreEvent {
    TogglePopup,
    ShowPopup,
    HidePopup,
    HistoryChanged,
    PasteStackChanged { len: usize },
    Toast { message: String, is_warning: bool },
    Quit,
}

/// Bridges `clip_store::MasterKeyProtector` to real Windows DPAPI + CNG CSPRNG.
pub struct Win32DpapiProtector;

impl MasterKeyProtector for Win32DpapiProtector {
    fn protect(&self, plaintext: &[u8]) -> clip_store::Result<Vec<u8>> {
        clip_win32::crypto::dpapi_protect(plaintext, Some(b"RustClip-DPAPI-v1"))
            .map_err(|e| StoreError::Crypto(e.to_string()))
    }

    fn unprotect(&self, ciphertext: &[u8]) -> clip_store::Result<Vec<u8>> {
        clip_win32::crypto::dpapi_unprotect(ciphertext, Some(b"RustClip-DPAPI-v1"))
            .map_err(|e| StoreError::Crypto(e.to_string()))
    }

    fn fill_random(&self, buf: &mut [u8]) -> clip_store::Result<()> {
        clip_win32::crypto::fill_random(buf).map_err(|e| StoreError::Crypto(e.to_string()))
    }
}

struct SnapshotJob {
    id: i64,
    paths: Vec<String>,
    settings: FileSnapshotConfig,
    generation: u64,
}

#[derive(Debug, Clone)]
struct RecentSelfWrite {
    written_at: Instant,
    text_hash: Option<[u8; 32]>,
    file_paths_lower: Option<Vec<String>>,
    /// `(width, height, png_bytes_hash, decoded_rgba_pixel_hash)` so even if a target
    /// app strips `RustClip.InternalWrite` and re-encodes the pasted image (e.g. DIB <-> PNG),
    /// we still detect and suppress the duplicate echo cleanly.
    image_sig: Option<(u32, u32, [u8; 32], Option<[u8; 32]>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritebackMode {
    /// Context-aware default: single static image files write as bitmap (`PNG`+`CF_DIB`)
    /// when pasting into non-file-manager apps (browsers/chat/IDEs/editors) and as `CF_HDROP`
    /// when pasting into Explorer/file managers or copying generically.
    Default,
    /// Always write image bitmap (`PNG` + `CF_DIB`), converting single image files via GDI+.
    ForceImageBitmap,
    /// Always write `CF_HDROP` file list for file items.
    ForceFileList,
}

fn is_file_manager_app(process_name: &str) -> bool {
    matches!(
        process_name.to_ascii_lowercase().as_str(),
        "explorer.exe"
            | "dopus.exe"
            | "totalcmd.exe"
            | "totalcmd64.exe"
            | "files.exe"
            | "xyplorer.exe"
            | "onecommander.exe"
            | "q-dir.exe"
            | "doublecmd.exe"
            | "everything.exe"
    )
}

mod image_batch;
mod save_as;

/// Central headless engine owning the store, config, Paste Stack, async workers, and IPC.
pub struct CoreEngine {
    data_dir: PathBuf,
    store: Arc<ClipStore>,
    config: RwLock<AppConfig>,
    paste_stack: PasteStack,
    paste_driver: Arc<dyn PasteDriver>,
    event_tx: Sender<CoreEvent>,
    event_rx: Receiver<CoreEvent>,
    ingest_counter: AtomicU64,
    snapshots: Sender<SnapshotJob>,
    snapshot_generation: Arc<AtomicU64>,
    last_external_target: RwLock<Option<WindowSnapshot>>,
    last_self_write: parking_lot::Mutex<Option<RecentSelfWrite>>,
    runtime: tokio::runtime::Runtime,
}

/// Holds live OS hooks/monitors so dropping it cleanly uninstalls everything.
pub struct LiveSystemServices {
    pub hotkey: HotkeyHook,
    pub clipboard: ClipboardMonitor,
}

impl CoreEngine {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Arc<Self>> {
        Self::open_with_driver(
            data_dir,
            Some(Arc::new(Win32DpapiProtector)),
            Arc::new(LocalPasteDriver),
        )
    }

    pub fn open_with_driver(
        data_dir: impl AsRef<Path>,
        protector: Option<Arc<dyn MasterKeyProtector>>,
        paste_driver: Arc<dyn PasteDriver>,
    ) -> Result<Arc<Self>> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let config = AppConfig::load_or_default(&data_dir);
        let store = Arc::new(ClipStore::open(&data_dir, protector)?);
        let (event_tx, event_rx) = bounded::<CoreEvent>(256);
        image_batch::discard_expired_exports(store.restore_dir());

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rust-clip-bg")
            .enable_all()
            .build()?;

        // One file reader, at most two waiting jobs. Backpressure only drops
        // optional backups; the complete path list is already durable.
        let (snapshots, pending) = bounded::<SnapshotJob>(2);
        let snapshot_generation = Arc::new(AtomicU64::new(0));
        let generation = snapshot_generation.clone();
        let worker_store = store.clone();
        let events = event_tx.clone();
        std::thread::Builder::new()
            .name("clip-file-backup".into())
            .spawn(move || {
                while let Ok(job) = pending.recv() {
                    let active = || generation.load(Ordering::Acquire) == job.generation;
                    if !active() {
                        continue;
                    }
                    if worker_store
                        .snapshot_files(job.id, &job.paths, job.settings, active)
                        .is_ok()
                    {
                        let _ = events.try_send(CoreEvent::HistoryChanged);
                    }
                }
            })?;
        Ok(Arc::new(Self {
            snapshots,
            snapshot_generation,
            data_dir,
            store,
            config: RwLock::new(config),
            paste_stack: PasteStack::new(),
            paste_driver,
            event_tx,
            event_rx,
            ingest_counter: AtomicU64::new(0),
            last_external_target: RwLock::new(None),
            last_self_write: parking_lot::Mutex::new(None),
            runtime,
        }))
    }

    /// Record the most recent external (non-RustClip) foreground window so global
    /// `Ctrl+Shift+Alt+V` still has a valid paste target even if the popup is visible.
    pub fn set_last_external_target(&self, win: Option<WindowSnapshot>) {
        if let Some(w) = win {
            if w.pid != 0 && w.pid != std::process::id() {
                *self.last_external_target.write() = Some(w);
            }
        }
    }

    pub fn last_external_target(&self) -> Option<WindowSnapshot> {
        self.last_external_target.read().clone()
    }

    fn resolve_hotkey_paste_target(&self) -> Option<WindowSnapshot> {
        let fg = clip_win32::process::capture_foreground_window();
        match fg {
            Some(win) if win.pid != 0 && win.pid != std::process::id() => {
                *self.last_external_target.write() = Some(win.clone());
                Some(win)
            }
            _ => {
                // Popup itself is currently focused: hide it and fall back to the previous external app.
                self.emit(CoreEvent::HidePopup);
                std::thread::sleep(Duration::from_millis(25));
                self.last_external_target()
            }
        }
    }

    fn record_self_write_echo(
        &self,
        payloads: &[ClipboardPayload],
        extra_file_paths: Option<&[String]>,
    ) {
        let mut text_hash = None;
        let mut file_paths_lower: Option<Vec<String>> = extra_file_paths
            .map(|paths| paths.iter().map(|p| p.to_ascii_lowercase()).collect());
        let mut image_sig = None;

        for p in payloads {
            match &p.kind {
                ClipboardFormatKind::PlainText => {
                    text_hash = Some(clip_store::blake3_bytes(&p.bytes));
                }
                ClipboardFormatKind::FileList => {
                    let text = String::from_utf8_lossy(&p.bytes);
                    let list: Vec<String> = text
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.to_ascii_lowercase())
                        .collect();
                    if !list.is_empty() {
                        file_paths_lower = Some(list);
                    }
                }
                ClipboardFormatKind::ImagePng { width, height } => {
                    let png_hash = clip_store::blake3_bytes(&p.bytes);
                    let (w, h) = if *width > 0 && *height > 0 {
                        (*width, *height)
                    } else {
                        clip_win32::dib::read_png_dimensions(&p.bytes).unwrap_or((0, 0))
                    };
                    // Decode pixel digest for images up to ~20MP so re-encoded DIB/PNG echoes
                    // from target apps are caught even if PNG bytes differ.
                    let pixel_hash = if (w as u64) * (h as u64) <= 20_000_000 {
                        clip_win32::dib::decode_png_to_rgba(&p.bytes)
                            .ok()
                            .map(|(rgba, _, _)| clip_store::blake3_bytes(&rgba))
                    } else {
                        None
                    };
                    image_sig = Some((w, h, png_hash, pixel_hash));
                }
                _ => {}
            }
        }

        *self.last_self_write.lock() = Some(RecentSelfWrite {
            written_at: Instant::now(),
            text_hash,
            file_paths_lower,
            image_sig,
        });
    }

    fn is_recent_self_write_echo(&self, captured: &CapturedClipboard) -> bool {
        const ECHO_WINDOW: Duration = Duration::from_millis(2500);
        let guard = self.last_self_write.lock();
        let Some(ref last) = *guard else {
            return false;
        };
        if last.written_at.elapsed() > ECHO_WINDOW {
            return false;
        }
        if !captured.file_paths.is_empty() {
            if let Some(ref prev_files) = last.file_paths_lower {
                let cap_lower: Vec<String> = captured
                    .file_paths
                    .iter()
                    .map(|p| p.to_ascii_lowercase())
                    .collect();
                if &cap_lower == prev_files {
                    return true;
                }
            }
        }
        if let Some((png_bytes, w, h)) = captured.image_png() {
            if let Some((ew, eh, e_png_hash, e_px_hash)) = last.image_sig {
                if w == ew && h == eh {
                    if clip_store::blake3_bytes(png_bytes) == e_png_hash {
                        return true;
                    }
                    if let Some(expected_px) = e_px_hash {
                        if let Ok((rgba, _, _)) = clip_win32::dib::decode_png_to_rgba(png_bytes) {
                            if clip_store::blake3_bytes(&rgba) == expected_px {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        if captured.file_paths.is_empty() && captured.image_png().is_none() {
            if let (Some(txt), Some(e_txt)) = (captured.plain_text(), last.text_hash) {
                if clip_store::blake3_bytes(txt.as_bytes()) == e_txt {
                    return true;
                }
            }
        }
        false
    }

    pub fn store(&self) -> &Arc<ClipStore> {
        &self.store
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn events(&self) -> &Receiver<CoreEvent> {
        &self.event_rx
    }

    pub fn emit(&self, ev: CoreEvent) {
        let _ = self.event_tx.try_send(ev);
    }

    pub fn config(&self) -> AppConfig {
        self.config.read().clone()
    }

    pub fn update_config(&self, f: impl FnOnce(&mut AppConfig)) {
        let cfg = {
            let mut guard = self.config.write();
            let prev = (
                guard.capture_paused,
                guard.file_snapshot_enabled,
                guard.file_snapshot_max_mb,
                guard.file_snapshot_budget_mb,
            );
            f(&mut guard);
            if prev
                != (
                    guard.capture_paused,
                    guard.file_snapshot_enabled,
                    guard.file_snapshot_max_mb,
                    guard.file_snapshot_budget_mb,
                )
            {
                self.snapshot_generation.fetch_add(1, Ordering::AcqRel);
            }
            guard.clone()
        };
        let _ = cfg.save(&self.data_dir);
    }

    pub fn paste_stack_entries(&self) -> Vec<PasteStackEntry> {
        self.paste_stack.snapshot()
    }

    pub fn paste_stack_len(&self) -> usize {
        self.paste_stack.len()
    }

    pub fn remove_paste_entry(&self, index: usize) {
        self.paste_stack.remove_at(index);
        let len = self.paste_stack.len();
        set_sequential_paste_armed(len > 0);
        self.emit(CoreEvent::PasteStackChanged { len });
    }
    pub fn clear_paste_stack(&self) {
        self.paste_stack.clear();
        set_sequential_paste_armed(false);
        self.emit(CoreEvent::PasteStackChanged { len: 0 });
    }

    pub fn enqueue_paste_stack(&self, item_id: i64, preview: String) {
        self.paste_stack.push(
            item_id,
            clip_store::auth_preview::redact(&preview).into_owned(),
        );
        let len = self.paste_stack.len();
        set_sequential_paste_armed(len > 0);
        self.emit(CoreEvent::PasteStackChanged { len });
    }

    /// Arm a temporary on-demand sequential paste session from explicit multi-select IDs.
    pub fn start_sequential_paste(&self, item_ids: &[i64]) -> Result<usize> {
        let mut entries = Vec::with_capacity(item_ids.len());
        for &id in item_ids {
            if let Ok(item) = self.store.get_item(id) {
                let raw_label = if item.kind == ItemKind::Files
                    && item.file_entries.len() == 1
                    && !item.file_entries[0].file_name.is_empty()
                {
                    item.file_entries[0].file_name.clone()
                } else {
                    clip_store::auth_preview::redact(&item.preview_text).into_owned()
                };
                let short: String = raw_label.chars().take(48).collect();
                entries.push(PasteStackEntry {
                    item_id: item.id,
                    preview: short,
                });
            }
        }
        self.paste_stack.replace_all(entries);
        let len = self.paste_stack.len();
        set_sequential_paste_armed(len > 0);
        self.emit(CoreEvent::PasteStackChanged { len });
        Ok(len)
    }

    /// Start live Windows hotkey hook, clipboard listener, and Named Pipe control server.
    pub fn start_live_services(self: &Arc<Self>) -> Result<LiveSystemServices> {
        let cfg = self.config();
        let hotkey = HotkeyHook::start(cfg.intercept_win_v)?;
        let clipboard = ClipboardMonitor::start(DEFAULT_MAX_FORMAT_BYTES)?;
        clipboard.set_paused(cfg.capture_paused);

        // 1. Hotkey event bridge thread
        let hk_rx = hotkey.receiver().clone();
        let engine_hk = Arc::clone(self);
        std::thread::Builder::new()
            .name("rust-clip-hk-bridge".into())
            .spawn(move || {
                while let Ok(ev) = hk_rx.recv() {
                    match ev {
                        HotkeyEvent::TogglePopup => {
                            engine_hk.emit(CoreEvent::TogglePopup);
                        }
                        HotkeyEvent::PasteStackPop => {
                            let target = engine_hk.resolve_hotkey_paste_target();
                            if let Err(e) = engine_hk.pop_and_paste_stack(target.as_ref()) {
                                engine_hk.emit(CoreEvent::Toast {
                                    message: format!("队列粘贴失败  {e}"),
                                    is_warning: true,
                                });
                            }
                        }
                        HotkeyEvent::OutsideClickDismiss => {
                            engine_hk.emit(CoreEvent::HidePopup);
                        }
                    }
                }
            })?;

        // 2. Clipboard event consumer thread
        let cb_rx = clipboard.receiver().clone();
        let engine_cb = Arc::clone(self);
        std::thread::Builder::new()
            .name("rust-clip-cb-bridge".into())
            .spawn(move || {
                while let Ok(captured) = cb_rx.recv() {
                    if let Err(e) = engine_cb.handle_captured_clipboard(captured) {
                        tracing::warn!(error = %e, "failed to ingest clipboard capture");
                    }
                }
            })?;

        // 3. Named Pipe control plane server
        let engine_ipc = Arc::clone(self);
        self.runtime.spawn(async move {
            run_ipc_server(CONTROL_PIPE_NAME.to_string(), move |cmd| {
                engine_ipc.handle_ipc_command(cmd)
            })
            .await;
        });

        Ok(LiveSystemServices { hotkey, clipboard })
    }

    pub fn handle_ipc_command(&self, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::Ping => IpcResponse::ok("pong"),
            IpcCommand::ShowPopup => {
                self.emit(CoreEvent::ShowPopup);
                IpcResponse::ok("shown")
            }
            IpcCommand::HidePopup => {
                self.emit(CoreEvent::HidePopup);
                IpcResponse::ok("hidden")
            }
            IpcCommand::TogglePopup => {
                self.emit(CoreEvent::TogglePopup);
                IpcResponse::ok("toggled")
            }
            IpcCommand::PasteStackPop => {
                let target = self.resolve_hotkey_paste_target();
                match self.pop_and_paste_stack(target.as_ref()) {
                    Ok(Some(_)) => IpcResponse::ok("popped"),
                    Ok(None) => IpcResponse::ok("stack_empty"),
                    Err(e) => IpcResponse::err(e.to_string()),
                }
            }
            IpcCommand::Status => {
                let stats = self.store.stats().unwrap_or_default();
                let cfg = self.config();
                IpcResponse {
                    ok: true,
                    message: "running".into(),
                    data: Some(serde_json::json!({
                        "stats": stats,
                        "intercept_win_v": cfg.intercept_win_v,
                        "capture_paused": cfg.capture_paused || clip_win32::clipboard::accounts_active(),
                        "accounts_active":clip_win32::clipboard::accounts_active(),
                        "file_snapshot_enabled":cfg.file_snapshot_enabled,
                        "file_snapshot_max_mb":cfg.file_snapshot_max_mb,
                        "file_snapshot_budget_mb":cfg.file_snapshot_budget_mb,
                        "paste_stack_mode": cfg.paste_stack_mode,
                        "paste_stack_len": self.paste_stack.len(),
                        "stealth_paste": cfg.stealth_paste,
                        "mcp_enabled": cfg.mcp_enabled,
                    })),
                }
            }
            IpcCommand::Quit => {
                self.emit(CoreEvent::Quit);
                IpcResponse::ok("quitting")
            }
        }
    }

    /// Process a newly captured Windows clipboard snapshot through privacy firewall,
    /// deduplication, hybrid storage, Paste Stack and async file snapshot workers.
    pub fn handle_captured_clipboard(
        self: &Arc<Self>,
        captured: CapturedClipboard,
    ) -> Result<Option<ClipItem>> {
        let generation = self.snapshot_generation.load(Ordering::Acquire);
        let cfg = self.config();
        if cfg.capture_paused {
            return Ok(None);
        }

        // 1. Privacy firewall: OS clipboard privacy markers
        if captured.privacy.should_skip_history() {
            tracing::debug!(
                app = ?captured.source_app.as_ref().map(|a| &a.process_name),
                "skipped clipboard capture due to privacy marker"
            );
            return Ok(None);
        }

        // 2. Privacy firewall: application blacklist
        if let Some(app) = &captured.source_app {
            if cfg.is_app_blacklisted(&app.process_name) {
                tracing::debug!(app = %app.process_name, "skipped clipboard capture from blacklisted app");
                return Ok(None);
            }
        }

        if captured.is_empty() {
            return Ok(None);
        }

        // 2b. Self-write echo suppression: if a target app stripped `RustClip.InternalWrite`
        // and re-wrote our own pasted image/file/text within 2.5s, never re-ingest a duplicate!
        if self.is_recent_self_write_echo(&captured) {
            tracing::debug!("suppressed duplicate clipboard echo of recent RustClip write");
            return Ok(None);
        }

        // 3. Optional secret skip rule
        if cfg.skip_detected_secrets {
            if let Some(txt) = captured.plain_text() {
                if looks_like_secret(txt) {
                    tracing::debug!("skipped detected secret per skip_detected_secrets config");
                    return Ok(None);
                }
            }
        }

        // Classify item kind & build preview text
        let has_files = !captured.file_paths.is_empty();
        let has_image = captured.image_png().is_some();
        let has_rich = captured
            .payloads
            .iter()
            .any(|p| matches!(p.kind, ClipboardFormatKind::Html | ClipboardFormatKind::Rtf));

        let (kind, preview_text) = if has_files {
            let summary = if captured.file_paths.len() == 1 {
                captured.file_paths[0].clone()
            } else {
                let first = std::path::Path::new(&captured.file_paths[0])
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&captured.file_paths[0]);
                format!("{} 等 {} 个文件", first, captured.file_paths.len())
            };
            (ItemKind::Files, summary)
        } else if has_image && captured.plain_text().is_none() {
            let (_, w, h) = captured.image_png().unwrap();
            (ItemKind::Image, format!("[图片 {w}×{h}]"))
        } else if has_rich {
            let preview = captured
                .plain_text()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "[富文本内容]".to_string());
            (ItemKind::RichText, preview)
        } else if let Some(txt) = captured.plain_text() {
            (ItemKind::Text, txt.to_string())
        } else if let Some((_, w, h)) = captured.image_png() {
            (ItemKind::Image, format!("[图片 {w}×{h}]"))
        } else {
            return Ok(None);
        };

        let mut payloads = Vec::with_capacity(captured.payloads.len());
        for p in captured.payloads {
            let (width, height) = match p.kind {
                ClipboardFormatKind::ImagePng { width, height } => (Some(width), Some(height)),
                _ => (None, None),
            };
            payloads.push(NewPayloadInput {
                format_kind: p.kind.tag().to_string(),
                bytes: p.bytes,
                width,
                height,
            });
        }

        // No filesystem access during capture, even for a disconnected share.
        let bulk = captured.file_paths.len() > FileSnapshotConfig::default().max_files_per_copy;
        let initial_files = captured
            .file_paths
            .iter()
            .take(if bulk { 3 } else { usize::MAX })
            .map(|p| clip_store::snapshot::path_entry(p))
            .collect();

        let (item, was_dup) = self.store.ingest(IngestItemRequest {
            kind,
            preview_text,
            source_app: captured.source_app.as_ref().map(|a| a.process_name.clone()),
            source_path: captured
                .source_app
                .as_ref()
                .and_then(|a| a.process_path.clone()),
            window_title: captured.source_app.as_ref().map(|a| a.window_title.clone()),
            payloads,
            file_entries: initial_files,
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })?;

        // Daily clipboard copies never auto-enqueue into sequential paste.
        // Sequential paste is strictly on-demand from explicit history multi-select.
        self.emit(CoreEvent::HistoryChanged);

        if !was_dup && has_files && !bulk && cfg.file_snapshot_enabled {
            let settings = FileSnapshotConfig {
                max_single_file_bytes: cfg.file_snapshot_max_mb.min(30) << 20,
                budget_bytes: cfg.file_snapshot_budget_mb.saturating_mul(1 << 20),
                ..Default::default()
            };
            let _ = self.snapshots.try_send(SnapshotJob {
                id: item.id,
                paths: captured.file_paths,
                settings,
                generation,
            });
        }

        // Periodic LRU hot-ring retention cleanup every 50 captures
        let count = self.ingest_counter.fetch_add(1, Ordering::Relaxed) + 1;
        if count % 50 == 0 {
            let store = Arc::clone(&self.store);
            let policy = cfg.retention_policy();
            self.runtime.spawn_blocking(move || {
                if let Ok(removed) = store.enforce_retention(policy) {
                    if removed > 0 {
                        let _ = store.gc_cas();
                    }
                }
            });
        }

        Ok(Some(item))
    }

    /// Write a historical item back to Windows clipboard (optionally transformed) and paste into `target`.
    pub fn paste_item(
        &self,
        item_id: i64,
        target: Option<&WindowSnapshot>,
        transform: Option<TransformKind>,
        stealth_override: Option<bool>,
    ) -> Result<PasteOutcome> {
        self.paste_item_with_mode(
            item_id,
            target,
            transform,
            stealth_override,
            WritebackMode::Default,
        )
    }

    pub fn paste_item_with_mode(
        &self,
        item_id: i64,
        target: Option<&WindowSnapshot>,
        transform: Option<TransformKind>,
        stealth_override: Option<bool>,
        mode: WritebackMode,
    ) -> Result<PasteOutcome> {
        let item = self.store.get_item(item_id)?;
        let cfg = self.config();
        let use_stealth = stealth_override.unwrap_or(cfg.stealth_paste);

        // Snapshot current user clipboard BEFORE overwriting if Stealth Paste is enabled
        let prev_clipboard = if use_stealth && target.is_some() {
            snapshot_clipboard_for_restore()
        } else {
            None
        };

        // Build payloads to write back (target-aware for single image files!)
        let payloads = self.build_writeback_payloads_for(&item, transform, target, mode)?;
        if payloads.is_empty() {
            return Err(CoreError::Other(
                "条目无可用回写内容（源文件可能已删除且未开启快照）".into(),
            ));
        }

        let extra_paths: Option<Vec<String>> = if item.kind == ItemKind::Files {
            Some(
                item.file_entries
                    .iter()
                    .map(|f| f.original_path.clone())
                    .collect(),
            )
        } else {
            None
        };
        self.record_self_write_echo(&payloads, extra_paths.as_deref());
        let written_seq = write_clipboard(&payloads, true)?;
        let _ = self.store.bump_use_count(item_id);

        let outcome = if let Some(win) = target {
            self.paste_driver.restore_and_paste(win, None)?
        } else {
            PasteOutcome::ClipboardWriteOnly
        };

        // Restore original clipboard asynchronously after target app consumes Ctrl+V
        if let Some(orig) = prev_clipboard {
            if matches!(outcome, PasteOutcome::Pasted { .. }) {
                let delay = Duration::from_millis(cfg.stealth_restore_delay_ms);
                self.runtime.spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = clip_win32::clipboard::restore_if_unchanged(&orig, written_seq);
                    })
                    .await;
                });
            }
        }

        if let PasteOutcome::CopiedOnlyElevatedTarget { ref process_name } = outcome {
            self.emit(CoreEvent::Toast {
                message: format!(
                    "已复制（目标 {process_name} 为管理员窗口，请按 Ctrl+V 手动粘贴）"
                ),
                is_warning: true,
            });
        }

        Ok(outcome)
    }

    /// Expand a dynamic snippet (`{{date}}`, `{{uuid}}`, `{{clipboard}}`) and paste it.
    pub fn paste_snippet(
        &self,
        snippet: &SnippetRecord,
        target: Option<&WindowSnapshot>,
    ) -> Result<PasteOutcome> {
        let current_clip = clip_win32::clipboard::read_current_clipboard(1024 * 1024)
            .ok()
            .flatten()
            .and_then(|c| c.plain_text().map(|s| s.to_string()));
        let expanded = expand_snippet_variables(&snippet.template, current_clip.as_deref());
        self.record_self_write_echo(
            &[ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: expanded.as_bytes().to_vec(),
            }],
            None,
        );
        write_plain_text(&expanded, true)?;

        if let Some(win) = target {
            Ok(self.paste_driver.restore_and_paste(win, None)?)
        } else {
            Ok(PasteOutcome::ClipboardWriteOnly)
        }
    }

    /// Pop the head of the FIFO Paste Stack and paste it into `target`.
    pub fn pop_and_paste_stack(
        &self,
        target: Option<&WindowSnapshot>,
    ) -> Result<Option<PasteOutcome>> {
        let Some(outcome) = self
            .paste_stack
            .try_consume(|entry| self.paste_item(entry.item_id, target, None, Some(false)))?
        else {
            self.emit(CoreEvent::Toast {
                message: "队列已为空".into(),
                is_warning: false,
            });
            return Ok(None);
        };
        let remaining = self.paste_stack.len();
        set_sequential_paste_armed(remaining > 0);
        self.emit(CoreEvent::PasteStackChanged { len: remaining });
        match &outcome {
            PasteOutcome::Pasted { .. } => {
                self.emit(CoreEvent::Toast {
                    message: if remaining == 0 {
                        "已粘贴最后一项，依次粘贴已完成".into()
                    } else {
                        format!("已依次粘贴（剩余 {remaining} 项 · Ctrl+Shift+Alt+V 下一项）")
                    },
                    is_warning: false,
                });
            }
            PasteOutcome::ClipboardWriteOnly => {
                self.emit(CoreEvent::Toast {
                    message: if target.is_some() {
                        format!(
                            "已写入剪贴板但未能切回目标窗口，请按 Ctrl+V（剩余 {remaining} 项）"
                        )
                    } else {
                        format!("已写入下一项，请按 Ctrl+V（剩余 {remaining} 项）")
                    },
                    is_warning: target.is_some(),
                });
            }
            PasteOutcome::CopiedOnlyElevatedTarget { .. } => {
                // `paste_item` already emitted the elevated-target warning toast.
            }
        }
        Ok(Some(outcome))
    }

    /// Build merged text preview from ordered item IDs (on demand, zero background cost).
    pub fn build_merged_text(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
    ) -> Result<(String, usize)> {
        let mut parts: Vec<String> = Vec::with_capacity(item_ids.len());
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut omitted = 0usize;

        for &id in item_ids {
            let Ok(item) = self.store.get_item(id) else {
                continue;
            };
            let piece = match item.kind {
                ItemKind::Image => continue,
                ItemKind::Files => {
                    let paths = self.resolve_merge_file_paths(&item)?;
                    if paths.is_empty() {
                        item.preview_text.clone()
                    } else {
                        paths.join("\n")
                    }
                }
                _ => self.load_item_text(&item)?,
            };
            if dedup && !seen.insert(piece.clone()) {
                omitted += 1;
                continue;
            }
            parts.push(piece);
        }

        Ok((parts.join(separator), omitted))
    }

    fn resolve_merge_file_paths(&self, item: &ClipItem) -> Result<Vec<String>> {
        if item.meta.bulk_count == 0 && item.file_entries.iter().any(|f| f.snapshotted) {
            let paths = self.store.resolve_item_files(item)?;
            if !paths.is_empty() {
                return Ok(paths
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect());
            }
        }
        let orig = self.store.original_paths(item)?;
        if !orig.is_empty() {
            return Ok(orig);
        }
        Ok(item
            .file_entries
            .iter()
            .map(|f| f.original_path.clone())
            .collect())
    }

    /// Build merged clipboard payloads from ordered item IDs:
    /// - All files -> single merged CF_HDROP path list (zero file copying)
    /// - All images -> vertical lossless long PNG stitched on demand
    /// - Text / mixed -> joined text with chosen separator & optional dedup
    pub fn build_merged_payloads(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<&str>,
    ) -> Result<(Vec<ClipboardPayload>, MergeResult)> {
        if let Some(custom) = text_override {
            let lines = custom.lines().count().max(1);
            let chars = custom.chars().count();
            return Ok((
                vec![ClipboardPayload {
                    kind: ClipboardFormatKind::PlainText,
                    bytes: custom.as_bytes().to_vec(),
                }],
                MergeResult::Text {
                    chars,
                    lines,
                    omitted_duplicates: 0,
                },
            ));
        }

        let mut items = Vec::with_capacity(item_ids.len());
        for &id in item_ids {
            if let Ok(item) = self.store.get_item(id) {
                items.push(item);
            }
        }
        if items.is_empty() {
            return Err(CoreError::Other("未选中可合并的记录".into()));
        }

        // 1. All-Files selection -> merge path lists into one FileList (no file body copy)
        if items.iter().all(|it| it.kind == ItemKind::Files) {
            let mut merged_paths: Vec<String> = Vec::new();
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for it in &items {
                for p in self.resolve_merge_file_paths(it)? {
                    let key = p.to_ascii_lowercase();
                    if seen.insert(key) {
                        merged_paths.push(p);
                    }
                }
            }
            if merged_paths.is_empty() {
                return Err(CoreError::Other("所选文件记录无可用路径".into()));
            }
            let count = merged_paths.len();
            return Ok((
                vec![ClipboardPayload {
                    kind: ClipboardFormatKind::FileList,
                    bytes: merged_paths.join("\n").into_bytes(),
                }],
                MergeResult::Files { count },
            ));
        }

        // 2. All-Images selection -> stitch vertically into one lossless long PNG on demand
        if items.iter().all(|it| it.kind == ItemKind::Image) {
            let output = self.compose_long_image(item_ids, clip_win32::longshot::Mode::Smart, false)?;
            let (stitched, width, height) = (output.png, output.width, output.height);
            let count = output.pages;
            return Ok((
                vec![ClipboardPayload {
                    kind: ClipboardFormatKind::ImagePng { width, height },
                    bytes: stitched,
                }],
                MergeResult::LongImage {
                    width,
                    height,
                    count,
                },
            ));
        }

        // 3. Text / RichText / Mixed -> merged plain text
        let (merged, omitted_duplicates) = self.build_merged_text(item_ids, separator, dedup)?;
        if merged.is_empty() {
            return Err(CoreError::Other(
                "所选记录没有可合并的文本内容，图片与文字混选请使用「依次粘贴」".into(),
            ));
        }
        let lines = merged.lines().count().max(1);
        let chars = merged.chars().count();
        Ok((
            vec![ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: merged.into_bytes(),
            }],
            MergeResult::Text {
                chars,
                lines,
                omitted_duplicates,
            },
        ))
    }

    /// Merge selected items and either paste into `target` or copy to clipboard.
    pub fn merge_and_paste_items(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<String>,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<(MergeResult, PasteOutcome)> {
        let (payloads, summary) =
            self.build_merged_payloads(item_ids, separator, dedup, text_override.as_deref())?;
        let outcome = self.deliver_merged(&payloads, target, copy_only)?;
        Ok((summary, outcome))
    }

    pub fn compose_long_image(
        &self,
        ids: &[i64],
        mode: clip_win32::longshot::Mode,
        gap: bool,
    ) -> Result<clip_win32::longshot::Output> {
        let mut sources = Vec::new();
        let mut size = 0;
        for &id in ids {
            let item = self.store.get_item_arc(id)?;
            let (png, _, _) = self.load_item_preview_png(&item, None)?
                .ok_or_else(|| CoreError::Other("原图已失效，请检查所选图片".into()))?;
            size += png.len();
            if size > 128 * 1024 * 1024 {
                return Err(CoreError::Other("原图超过 128 MB，请分组拼接".into()));
            }
            sources.push(png);
        }
        let slices = sources.iter().map(Vec::as_slice).collect::<Vec<_>>();
        Ok(clip_win32::longshot::compose(&slices, mode, gap)?)
    }

    pub fn deliver_long_image(
        &self,
        out: &clip_win32::longshot::Output,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<PasteOutcome> {
        self.deliver_merged(&[ClipboardPayload {
            kind: ClipboardFormatKind::ImagePng { width: out.width, height: out.height },
            bytes: out.png.clone(),
        }], target, copy_only)
    }

    fn deliver_merged(
        &self,
        payloads: &[ClipboardPayload],
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<PasteOutcome> {
        let cfg = self.config();
        let use_stealth = !copy_only && cfg.stealth_paste && target.is_some();
        let prev_clipboard = if use_stealth {
            snapshot_clipboard_for_restore()
        } else {
            None
        };

        self.record_self_write_echo(payloads, None);
        let written_seq = write_clipboard(payloads, true)?;
        let outcome = if !copy_only {
            if let Some(win) = target {
                self.paste_driver.restore_and_paste(win, None)?
            } else {
                PasteOutcome::ClipboardWriteOnly
            }
        } else {
            PasteOutcome::ClipboardWriteOnly
        };

        if let Some(orig) = prev_clipboard {
            if matches!(outcome, PasteOutcome::Pasted { .. }) {
                let delay = Duration::from_millis(cfg.stealth_restore_delay_ms);
                self.runtime.spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = clip_win32::clipboard::restore_if_unchanged(&orig, written_seq);
                    })
                    .await;
                });
            }
        }

        if let PasteOutcome::CopiedOnlyElevatedTarget { ref process_name } = outcome {
            self.emit(CoreEvent::Toast {
                message: format!(
                    "已合并复制（目标 {process_name} 为管理员窗口，请按 Ctrl+V 手动粘贴）"
                ),
                is_warning: true,
            });
        }

        Ok(outcome)
    }

    /// Copy raw item or transformed text to clipboard without pasting (e.g., Ctrl+C inside popup).
    pub fn copy_only(&self, item_id: i64, transform: Option<TransformKind>) -> Result<()> {
        let _ = self.paste_item_with_mode(
            item_id,
            None,
            transform,
            Some(false),
            WritebackMode::Default,
        )?;
        Ok(())
    }

    /// Explicitly copy an image or single image-file item as clipboard image bitmap (`PNG` + `CF_DIB`),
    /// so manual `Ctrl+V` works in every chat/browser/AI input box.
    pub fn copy_item_as_image(&self, item_id: i64) -> Result<()> {
        let _ = self.paste_item_with_mode(
            item_id,
            None,
            None,
            Some(false),
            WritebackMode::ForceImageBitmap,
        )?;
        Ok(())
    }

    /// Explicitly copy a file item as `CF_HDROP` file list (for Explorer / file upload targets).
    pub fn copy_item_as_files(&self, item_id: i64) -> Result<()> {
        let _ = self.paste_item_with_mode(
            item_id,
            None,
            None,
            Some(false),
            WritebackMode::ForceFileList,
        )?;
        Ok(())
    }

    /// Save a text item directly into the encrypted DPAPI Vault (never indexed in FTS5).
    pub fn save_to_vault(&self, text: &str, group_name: Option<String>) -> Result<ClipItem> {
        let (item, _) = self.store.ingest(IngestItemRequest {
            kind: ItemKind::Text,
            preview_text: text.to_string(),
            source_app: Some("RustClip Vault".into()),
            source_path: None,
            window_title: Some("Encrypted Vault".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "text".into(),
                bytes: text.as_bytes().to_vec(),
                width: None,
                height: None,
            }],
            file_entries: Vec::new(),
            pinned: true,
            group_name,
            tags: vec!["vault".into()],
            hotkey_slot: None,
            encrypt_in_vault: true,
            expires_at: None,
        })?;
        self.emit(CoreEvent::HistoryChanged);
        Ok(item)
    }

    pub fn collect_unused(&self) {
        let store = self.store.clone();
        let tx = self.event_tx.clone();
        self.runtime.spawn_blocking(move || {
            let (message, is_warning) = match store.gc_cas() {
                Ok((n, b)) => (
                    format!("已回收 {n} 个对象 · {:.1} MB", b as f64 / 1048576.),
                    false,
                ),
                Err(_) => ("回收失败，请稍后重试".to_owned(), true),
            };
            let _ = tx.try_send(CoreEvent::HistoryChanged);
            let _ = tx.try_send(CoreEvent::Toast {
                message,
                is_warning,
            });
        });
    }

    pub fn stats(&self) -> Result<StoreStats> {
        Ok(self.store.stats()?)
    }

    /// Whether an item is a single non-directory image file (e.g. WeChat `.jpg` or Explorer `.png`).
    pub fn is_single_image_file(item: &ClipItem) -> bool {
        item.kind == ItemKind::Files
            && item.meta.bulk_count == 0
            && item.file_entries.len() == 1
            && !item.file_entries[0].is_dir
            && clip_win32::dib::is_supported_image_ext(Path::new(&item.file_entries[0].file_name))
    }

    /// Resolve the readable disk path (original file or materialized CAS snapshot) of a single image-file item.
    pub fn resolve_single_image_file_path(&self, item: &ClipItem) -> Option<PathBuf> {
        if !Self::is_single_image_file(item) {
            return None;
        }
        let entry = &item.file_entries[0];
        let orig = PathBuf::from(&entry.original_path);
        if orig.is_file() {
            return Some(orig);
        }
        if entry.snapshotted {
            if let Ok(paths) = self.store.resolve_item_files(item) {
                if let Some(first) = paths.into_iter().find(|p| p.is_file()) {
                    return Some(first);
                }
            }
        }
        None
    }

    /// Load preview PNG bytes + original `(width, height)` for EITHER an `ItemKind::Image`
    /// OR a single-image `ItemKind::Files` item (e.g. WeChat `.jpg`).
    pub fn load_item_preview_png(
        &self,
        item: &ClipItem,
        max_edge: Option<u32>,
    ) -> Result<Option<(Vec<u8>, u32, u32)>> {
        if item.kind == ItemKind::Image {
            let Some(bytes) = self.load_item_png_bytes(item)? else {
                return Ok(None);
            };
            let dims = item
                .formats
                .iter()
                .find(|f| f.format_kind == "image")
                .and_then(|f| Some((f.width?, f.height?)))
                .or_else(|| clip_win32::dib::read_png_dimensions(&bytes).ok())
                .unwrap_or((0, 0));
            return Ok(Some((bytes, dims.0, dims.1)));
        }
        if let Some(path) = self.resolve_single_image_file_path(item) {
            if let Ok((png, w, h)) = clip_win32::dib::load_image_file_as_png(&path, max_edge) {
                return Ok(Some((png, w, h)));
            }
        }
        Ok(None)
    }

    #[cfg(test)]
    fn build_writeback_payloads(
        &self,
        item: &ClipItem,
        transform: Option<TransformKind>,
    ) -> Result<Vec<ClipboardPayload>> {
        self.build_writeback_payloads_for(item, transform, None, WritebackMode::Default)
    }

    fn build_writeback_payloads_for(
        &self,
        item: &ClipItem,
        transform: Option<TransformKind>,
        target: Option<&WindowSnapshot>,
        mode: WritebackMode,
    ) -> Result<Vec<ClipboardPayload>> {
        // Transformed text writeback
        if let Some(tf) = transform {
            let plain = self.load_item_text(item)?;
            let html = item
                .formats
                .iter()
                .find(|f| f.format_kind == "html")
                .and_then(|f| self.store.load_payload_bytes(item, f).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            let out = apply_transform(tf, &plain, html.as_deref())?;
            return Ok(vec![ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: out.into_bytes(),
            }]);
        }

        // Single static image file -> write PNG + CF_DIB when pasting into chat/browser/IDE/editor
        // input boxes (or when user explicitly clicks "复制图片"), while keeping CF_HDROP for Explorer!
        let want_image_bitmap = match mode {
            WritebackMode::ForceImageBitmap => Self::is_single_image_file(item),
            WritebackMode::ForceFileList => false,
            WritebackMode::Default => {
                Self::is_single_image_file(item)
                    && clip_win32::dib::is_static_image_ext(Path::new(
                        &item.file_entries[0].file_name,
                    ))
                    && target.is_some_and(|w| !is_file_manager_app(&w.process_name))
            }
        };
        if want_image_bitmap {
            if let Some(path) = self.resolve_single_image_file_path(item) {
                if let Ok((png_bytes, width, height)) =
                    clip_win32::dib::load_image_file_as_png(&path, None)
                {
                    return Ok(vec![ClipboardPayload {
                        kind: ClipboardFormatKind::ImagePng { width, height },
                        bytes: png_bytes,
                    }]);
                }
            }
        }

        // Files writeback (materializes CAS snapshots for deleted originals automatically!)
        if item.kind == ItemKind::Files
            && item.meta.bulk_count == 0
            && item.file_entries.iter().any(|f| f.snapshotted)
        {
            let paths = self.store.resolve_item_files(item)?;
            if !paths.is_empty() {
                let joined = paths
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("\n");
                return Ok(vec![ClipboardPayload {
                    kind: ClipboardFormatKind::FileList,
                    bytes: joined.into_bytes(),
                }]);
            }
        }

        // Lossless multi-format replay
        let mut out = Vec::with_capacity(item.formats.len());
        for f in &item.formats {
            let bytes = self.store.load_payload_bytes(item, f)?;
            let kind = match f.format_kind.as_str() {
                "text" => ClipboardFormatKind::PlainText,
                "html" => ClipboardFormatKind::Html,
                "rtf" => ClipboardFormatKind::Rtf,
                "image" => ClipboardFormatKind::ImagePng {
                    width: f.width.unwrap_or(0),
                    height: f.height.unwrap_or(0),
                },
                "file" => ClipboardFormatKind::FileList,
                _ => continue,
            };
            out.push(ClipboardPayload { kind, bytes });
        }
        Ok(out)
    }

    pub fn load_item_text(&self, item: &ClipItem) -> Result<String> {
        if let Some(f) = item.formats.iter().find(|f| f.format_kind == "text") {
            let bytes = self.store.load_payload_bytes(item, f)?;
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        if item.is_encrypted {
            return Ok(self.store.reveal_vault_preview(item.id)?);
        }
        Ok(item.preview_text.clone())
    }

    pub fn load_item_png_bytes(&self, item: &ClipItem) -> Result<Option<Vec<u8>>> {
        let Some(f) = item.formats.iter().find(|f| f.format_kind == "image") else {
            return Ok(None);
        };
        Ok(Some(self.store.load_payload_bytes(item, f)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::handle_mcp_request;
    use clip_win32::{PasteKeyChord, PrivacyFlags, SourceAppInfo};
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    struct DummyPasteDriver;
    impl PasteDriver for DummyPasteDriver {
        fn restore_and_paste(
            &self,
            target: &WindowSnapshot,
            _chord_override: Option<PasteKeyChord>,
        ) -> clip_win32::Result<PasteOutcome> {
            if target.is_elevated {
                Ok(PasteOutcome::CopiedOnlyElevatedTarget {
                    process_name: target.process_name.clone(),
                })
            } else {
                Ok(PasteOutcome::Pasted {
                    chord: PasteKeyChord::CtrlV,
                    focus_restored: true,
                })
            }
        }
    }

    fn file_capture(paths: Vec<String>) -> CapturedClipboard {
        CapturedClipboard {
            sequence_number: 1,
            source_app: None,
            privacy: PrivacyFlags {
                can_include_history: true,
                can_upload_cloud: true,
                ..Default::default()
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::FileList,
                bytes: paths.join("\n").into_bytes(),
            }],
            file_paths: paths,
        }
    }

    #[test]
    fn file_batches_reopen_and_replay_without_path_probes() {
        for count in [11, 10000, 50000] {
            let dir = tempdir().unwrap();
            let open = || {
                CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap()
            };
            let engine = open();
            assert!(engine.store().list_snippets().unwrap().is_empty());
            let paths: Vec<_> = (0..count)
                .map(|i| format!(r"\\offline\share\项目资料\报告编号{i:06}.pdf"))
                .collect();
            let cap = file_capture(paths.clone());
            let start = std::time::Instant::now();
            let item = engine.handle_captured_clipboard(cap).unwrap().unwrap();
            let elapsed = start.elapsed();
            assert_eq!(item.file_entries.len(), 3);
            assert_eq!(item.meta.bulk_count, count);
            assert_eq!(
                engine
                    .store()
                    .category_page("", clip_store::MediaTag::Pdf, 0, 1)
                    .unwrap()[0]
                    .id,
                item.id
            );
            assert_eq!(item.formats.len(), 1);
            let needle = format!("文件 报告编号{:06}", count - 1);
            assert_eq!(
                engine
                    .store()
                    .search_arc(&needle, 2, false, false)
                    .unwrap()
                    .len(),
                1
            );
            engine.store().set_pinned(item.id, true).unwrap();
            engine
                .store()
                .set_tags(item.id, &["订单".to_string()])
                .unwrap();
            assert_eq!(
                engine
                    .store()
                    .search_arc(&needle, 2, false, false)
                    .unwrap()
                    .len(),
                1
            );
            let again = engine
                .handle_captured_clipboard(file_capture(paths.clone()))
                .unwrap()
                .unwrap();
            assert_eq!(again.id, item.id);
            let bytes = item.formats[0].stored_size;
            let raw = item.formats[0].raw_size;
            println!(
                "bulk count={count} ingest_us={} path_bytes={raw} stored_bytes={bytes}",
                elapsed.as_micros()
            );
            if count > 100 {
                assert!(bytes < raw / 3)
            }
            drop(engine);
            let engine = open();
            assert_eq!(
                engine
                    .store()
                    .search_arc(&needle, 2, false, false)
                    .unwrap()
                    .len(),
                1
            );
            let loaded = engine.store().get_item(item.id).unwrap();
            let replay = engine.build_writeback_payloads(&loaded, None).unwrap();
            assert_eq!(replay[0].bytes, paths.join("\n").as_bytes());
            assert_eq!(engine.store().original_paths(&loaded).unwrap(), paths);
        }
    }

    #[test]
    fn skip_large_files_and_keep_paths_when_budget_exhausted() {
        let dir = tempdir().unwrap();
        let engine =
            CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();
        let file = dir.path().join("large.dat");
        // Above the 10 MiB cap without allocating a huge real file.
        fs::File::create(&file)
            .unwrap()
            .set_len((10 << 20) + 1)
            .unwrap();
        let cap = file_capture(vec![file.to_string_lossy().into_owned()]);
        let item = engine.handle_captured_clipboard(cap).unwrap().unwrap();
        let small = dir.path().join("small.dat");
        fs::write(&small, [1; 100]).unwrap();
        let other = engine
            .handle_captured_clipboard(file_capture(vec![small.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();
        let wait = |id| {
            for _ in 0..200 {
                let f = engine.store().get_item(id).unwrap().file_entries.remove(0);
                if f.size_bytes > 0 {
                    return f;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("backup worker timeout");
        };
        assert!(!wait(item.id).snapshotted);
        assert!(wait(other.id).snapshotted);
        engine.update_config(|cfg| cfg.file_snapshot_budget_mb = 0);
        let new = dir.path().join("second.dat");
        fs::write(&new, [2; 100]).unwrap();
        let third = engine
            .handle_captured_clipboard(file_capture(vec![new.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();
        assert!(!wait(third.id).snapshotted);
        assert_eq!(engine.store().cas().disk_usage().unwrap(), (1, 100));
        assert_eq!(
            engine.build_writeback_payloads(&third, None).unwrap()[0].bytes,
            new.to_string_lossy().as_bytes()
        );
    }

    #[test]
    fn setup_link_masked_in_queue_and_mcp_even_with_sensitive_access() {
        let dir = tempdir().unwrap();
        let engine =
            CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();
        engine.update_config(|c| {
            c.paste_stack_mode = true;
            c.mcp_enabled = true;
            c.mcp_include_sensitive = true;
        });
        let mut cap = file_capture(Vec::new());
        cap.payloads = vec![ClipboardPayload {
            kind: ClipboardFormatKind::PlainText,
            bytes: b"otpauth://totp/hidden-account?issuer=Mock".to_vec(),
        }];
        let item = engine.handle_captured_clipboard(cap).unwrap().unwrap();
        assert!(item.is_sensitive);
        // Daily copies must never auto-enqueue even if legacy config flag is true.
        assert_eq!(engine.paste_stack_len(), 0);
        // Explicit sequential paste from multi-select redacts the preview.
        assert_eq!(engine.start_sequential_paste(&[item.id]).unwrap(), 1);
        assert!(clip_win32::hotkey::is_sequential_paste_armed());
        assert_eq!(
            engine.paste_stack_entries()[0].preview,
            clip_store::auth_preview::MASK
        );
        engine.clear_paste_stack();
        assert!(!clip_win32::hotkey::is_sequential_paste_armed());
        for name in ["get_clipboard_item", "recent_clipboard", "search_clipboard"] {
            let result = handle_mcp_request(
                engine.store(),
                &engine.config(),
                &json!({
                    "jsonrpc":"2.0","id":1,"method":"tools/call",
                    "params":{"name":name,"arguments":{"id":item.id,"query":"hidden-account"}}
                }),
            )
            .unwrap();
            assert!(!result.to_string().contains("hidden-account"));
        }
    }

    #[test]
    fn multi_select_merge_handles_text_dedup_files_and_long_image() {
        let dir = tempdir().unwrap();
        let engine =
            CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();
        let ingest_text = |txt: &str, seq: u32| {
            engine
                .handle_captured_clipboard(CapturedClipboard {
                    sequence_number: seq,
                    source_app: None,
                    privacy: PrivacyFlags {
                        can_include_history: true,
                        can_upload_cloud: true,
                        ..Default::default()
                    },
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::PlainText,
                        bytes: txt.as_bytes().to_vec(),
                    }],
                    file_paths: Vec::new(),
                })
                .unwrap()
                .unwrap()
        };

        let a = ingest_text("第一段需求", 1);
        let b = ingest_text("第二段接口", 2);
        let c = ingest_text("第三段问题", 3);
        let (payloads, summary) = engine
            .build_merged_payloads(&[a.id, b.id, a.id, c.id], "\n\n", true, None)
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&payloads[0].bytes),
            "第一段需求\n\n第二段接口\n\n第三段问题"
        );
        assert_eq!(
            summary,
            MergeResult::Text {
                chars: 19,
                lines: 5,
                omitted_duplicates: 1,
            }
        );

        // Multi-file merge deduplicates paths without touching disk
        let f1 = engine
            .handle_captured_clipboard(file_capture(vec![
                r"\\offline\a.pdf".into(),
                r"\\offline\b.pdf".into(),
            ]))
            .unwrap()
            .unwrap();
        let f2 = engine
            .handle_captured_clipboard(file_capture(vec![
                r"\\offline\B.pdf".into(),
                r"\\offline\c.pdf".into(),
            ]))
            .unwrap()
            .unwrap();
        let (fp, fs) = engine
            .build_merged_payloads(&[f1.id, f2.id], "\n", true, None)
            .unwrap();
        assert_eq!(fs, MergeResult::Files { count: 3 });
        assert_eq!(
            String::from_utf8_lossy(&fp[0].bytes),
            "\\\\offline\\a.pdf\n\\\\offline\\b.pdf\n\\\\offline\\c.pdf"
        );

        // Multi-image vertical stitch
        let png1 = clip_win32::dib::encode_rgba_to_png(&[255, 0, 0, 255, 255, 0, 0, 255], 2, 1)
            .unwrap();
        let png2 = clip_win32::dib::encode_rgba_to_png(
            &[0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255],
            3,
            1,
        )
        .unwrap();
        let ingest_img = |png: Vec<u8>, w: u32, h: u32, seq: u32| {
            engine
                .handle_captured_clipboard(CapturedClipboard {
                    sequence_number: seq,
                    source_app: None,
                    privacy: PrivacyFlags {
                        can_include_history: true,
                        can_upload_cloud: true,
                        ..Default::default()
                    },
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::ImagePng { width: w, height: h },
                        bytes: png,
                    }],
                    file_paths: Vec::new(),
                })
                .unwrap()
                .unwrap()
        };
        let i1 = ingest_img(png1, 2, 1, 10);
        let i2 = ingest_img(png2, 3, 1, 11);
        let (ip, isum) = engine
            .build_merged_payloads(&[i1.id, i2.id], "\n", false, None)
            .unwrap();
        assert_eq!(
            isum,
            MergeResult::LongImage {
                width: 3,
                height: 3,
                count: 2,
            }
        );
        assert!(matches!(
            ip[0].kind,
            ClipboardFormatKind::ImagePng {
                width: 3,
                height: 3
            }
        ));
    }

    #[test]
    fn core_privacy_blacklist_paste_stack_and_mcp_security() {
        let dir = tempdir().unwrap();
        let engine = CoreEngine::open_with_driver(
            dir.path(),
            Some(Arc::new(Win32DpapiProtector)),
            Arc::new(DummyPasteDriver),
        )
        .unwrap();

        // 1. Privacy-marked clipboard content is dropped
        let priv_cap = CapturedClipboard {
            sequence_number: 1,
            source_app: None,
            privacy: PrivacyFlags {
                exclude_monitor: true,
                can_include_history: false,
                can_upload_cloud: false,
                viewer_ignore: false,
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: b"top-secret-password".to_vec(),
            }],
            file_paths: Vec::new(),
        };
        assert!(
            engine
                .handle_captured_clipboard(priv_cap)
                .unwrap()
                .is_none()
        );

        // 2. Blacklisted app (KeePass.exe) is dropped
        let kp_cap = CapturedClipboard {
            sequence_number: 2,
            source_app: Some(SourceAppInfo {
                pid: 99,
                process_name: "KeePassXC.exe".into(),
                process_path: None,
                window_title: "Vault".into(),
                window_class: "Qt".into(),
                is_elevated: false,
            }),
            privacy: PrivacyFlags {
                can_include_history: true,
                can_upload_cloud: true,
                ..Default::default()
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: b"keepass-secret".to_vec(),
            }],
            file_paths: Vec::new(),
        };
        assert!(engine.handle_captured_clipboard(kp_cap).unwrap().is_none());

        // 3. Normal capture never auto-enqueues; sequential paste is explicit only
        engine.update_config(|c| c.paste_stack_mode = true);
        let normal_cap = CapturedClipboard {
            sequence_number: 3,
            source_app: Some(SourceAppInfo {
                pid: 100,
                process_name: "Code.exe".into(),
                process_path: None,
                window_title: "main.rs".into(),
                window_class: "Chrome_WidgetWin_1".into(),
                is_elevated: false,
            }),
            privacy: PrivacyFlags {
                can_include_history: true,
                can_upload_cloud: true,
                ..Default::default()
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::PlainText,
                bytes: b"RustClip awesome text item".to_vec(),
            }],
            file_paths: Vec::new(),
        };
        let item = engine
            .handle_captured_clipboard(normal_cap)
            .unwrap()
            .unwrap();
        assert_eq!(engine.paste_stack_len(), 0);
        assert_eq!(engine.start_sequential_paste(&[item.id]).unwrap(), 1);
        assert_eq!(engine.paste_stack_len(), 1);
        engine.clear_paste_stack();

        // 4. Vault item + MCP hard exclusion check
        let vault_item = engine
            .save_to_vault("real-dpapi-vault-secret-999", Some("账号密码".into()))
            .unwrap();
        assert!(vault_item.is_encrypted);

        let cfg = engine.config();
        let mcp_search = handle_mcp_request(
            engine.store(),
            &cfg,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "search_clipboard",
                    "arguments": { "query": "RustClip" }
                }
            }),
        )
        .unwrap();
        let text = mcp_search["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("RustClip awesome text item"));
        assert!(!text.contains("real-dpapi-vault-secret-999"));

        // Direct ID fetch of vault item via MCP MUST be denied
        let mcp_denied = handle_mcp_request(
            engine.store(),
            &cfg,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_clipboard_item",
                    "arguments": { "id": vault_item.id }
                }
            }),
        )
        .unwrap();
        assert_eq!(mcp_denied["result"]["isError"], true);
        let _ = item;
    }

    #[test]
    fn save_original_file_preserves_bytes_and_extension() {
        let dir = tempdir().unwrap();
        let engine = CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();
        let raw = clip_win32::dib::encode_rgba_to_png(&[60, 80, 20, 155], 1, 1).unwrap();
        let src = dir.path().join("原图.PNG");
        fs::write(&src, &raw).unwrap();
        let item = engine.handle_captured_clipboard(file_capture(vec![src.to_string_lossy().into_owned()])).unwrap().unwrap();
        let out = engine.save_original_image(item.id, &dir.path().join("副本")).unwrap();
        assert_eq!(out, dir.path().join("副本.png"));
        assert_eq!(fs::read(out).unwrap(), raw);
        assert_eq!(fs::read(src).unwrap(), raw);
    }

    #[test]
    fn single_image_file_writes_bitmap_for_apps_and_hdrop_for_explorer_and_suppresses_echo() {
        let dir = tempdir().unwrap();
        let engine =
            CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();
        let png = clip_win32::dib::encode_rgba_to_png(&[[250u8, 80, 40, 255]; 4].concat(), 2, 2)
            .unwrap();
        let img_path = dir.path().join("wechat_photo.png");
        fs::write(&img_path, &png).unwrap();

        let item = engine
            .handle_captured_clipboard(file_capture(vec![img_path.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();
        assert!(CoreEngine::is_single_image_file(&item));

        let chat_target = WindowSnapshot {
            hwnd_raw: 1,
            pid: 999,
            process_name: "Antigravity.exe".into(),
            window_class: "Chrome_WidgetWin_1".into(),
            window_title: "Chat".into(),
            is_elevated: false,
        };
        let explorer_target = WindowSnapshot {
            hwnd_raw: 2,
            pid: 998,
            process_name: "explorer.exe".into(),
            window_class: "CabinetWClass".into(),
            window_title: "Desktop".into(),
            is_elevated: false,
        };

        // 1. Pasting into an app input box produces ImagePng (PNG + CF_DIB)
        let for_chat = engine
            .build_writeback_payloads_for(&item, None, Some(&chat_target), WritebackMode::Default)
            .unwrap();
        assert!(matches!(
            for_chat[0].kind,
            ClipboardFormatKind::ImagePng {
                width: 2,
                height: 2
            }
        ));

        // 2. Pasting into Explorer keeps CF_HDROP FileList
        let for_explorer = engine
            .build_writeback_payloads_for(
                &item,
                None,
                Some(&explorer_target),
                WritebackMode::Default,
            )
            .unwrap();
        assert_eq!(for_explorer[0].kind, ClipboardFormatKind::FileList);

        // 3. Recording self-write suppresses an identical pixel echo even with re-encoded PNG bytes
        engine.record_self_write_echo(&for_chat, None);
        let reencoded = clip_win32::dib::dib_to_png(&clip_win32::dib::png_to_dib(&png).unwrap())
            .unwrap()
            .0;
        let echo_cap = CapturedClipboard {
            sequence_number: 99,
            source_app: None,
            privacy: PrivacyFlags {
                can_include_history: true,
                can_upload_cloud: true,
                ..Default::default()
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::ImagePng {
                    width: 2,
                    height: 2,
                },
                bytes: reencoded,
            }],
            file_paths: Vec::new(),
        };
        assert!(engine.handle_captured_clipboard(echo_cap).unwrap().is_none());

        // 4. A DIFFERENT 2x2 image right away is NOT suppressed
        let other_png = clip_win32::dib::encode_rgba_to_png(&[[10u8, 200, 90, 255]; 4].concat(), 2, 2)
            .unwrap();
        let fresh_cap = CapturedClipboard {
            sequence_number: 100,
            source_app: None,
            privacy: PrivacyFlags {
                can_include_history: true,
                can_upload_cloud: true,
                ..Default::default()
            },
            payloads: vec![ClipboardPayload {
                kind: ClipboardFormatKind::ImagePng {
                    width: 2,
                    height: 2,
                },
                bytes: other_png,
            }],
            file_paths: Vec::new(),
        };
        assert!(engine.handle_captured_clipboard(fresh_cap).unwrap().is_some());

        // 5. Preview loader returns dimensions for image-file items
        let (preview_png, pw, ph) = engine
            .load_item_preview_png(&item, Some(64))
            .unwrap()
            .unwrap();
        assert_eq!((pw, ph), (2, 2));
        assert!(!preview_png.is_empty());
    }
}
