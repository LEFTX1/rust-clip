use crate::config::AppConfig;
use crate::ipc::{CONTROL_PIPE_NAME, IpcCommand, IpcResponse, run_ipc_server};
use crate::paste_stack::{PasteStack, PasteStackEntry};
use clip_store::{
    ClipItem, ClipStore, FileSnapshotConfig, IngestItemRequest, ItemKind, MasterKeyProtector,
    NewPayloadInput, SnippetRecord, StoreError, StoreStats, TransformKind, apply_transform,
    expand_snippet_variables, looks_like_secret,
};
use clip_win32::clipboard::{
    ClipboardMonitor, ClipboardReadReceipt, DEFAULT_MAX_FORMAT_BYTES,
    materialize_pending_paste_offer, restore_if_unchanged, snapshot_clipboard_for_restore,
    write_clipboard_for_paste, write_plain_text,
};
use clip_win32::hotkey::{HotkeyHook, set_sequential_paste_armed};
use clip_win32::paste::{
    LocalPasteDriver, PasteDriver, TargetAppKind, classify_target_app, default_generic_profile,
};
use clip_win32::{
    CapturedClipboard, ClipboardFormatKind, ClipboardPayload, HotkeyEvent, PasteOutcome,
    WindowSnapshot,
};
use crossbeam_channel::{Receiver, Sender, bounded};
use parking_lot::RwLock;
use std::collections::VecDeque;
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
    /// Heterogeneous or multi-phase paste (e.g. Text + Image, Text + File + Image,
    /// or per-image bitmap batch) delivered cleanly in ordered compatible phases.
    Mixed {
        phases: usize,
        delivered_phases: usize,
        text_chars: usize,
        images: usize,
        files: usize,
        omitted_duplicates: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PastePhaseKind {
    Text,
    ImageBitmap,
    Files,
}

#[derive(Debug, Clone)]
pub struct PastePhase {
    pub kind: PastePhaseKind,
    pub payloads: Vec<ClipboardPayload>,
    pub extra_file_paths: Option<Vec<String>>,
}

/// Ordered delivery plan decomposed into app-compatible clipboard phases.
#[derive(Debug)]
pub struct MergePlan {
    pub phases: Vec<PastePhase>,
    pub summary: MergeResult,
    pub exports: Vec<tempfile::TempPath>,
}

/// Internal clipboard I/O abstraction so production uses real Win32 clipboard APIs
/// while deterministic unit tests can verify multi-phase payloads, busy retries, and
/// Stealth Paste restoration without mutating the interactive desktop clipboard.
trait ClipboardIo: Send + Sync {
    fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>>;
    fn write_for_paste(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)>;
    fn restore_if_unchanged(
        &self,
        payloads: &[ClipboardPayload],
        expected_seq: u32,
    ) -> clip_win32::Result<bool>;
    fn materialize_pending(&self) -> clip_win32::Result<()>;
}

struct Win32ClipboardIo;

impl ClipboardIo for Win32ClipboardIo {
    fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>> {
        snapshot_clipboard_for_restore()
    }

    fn write_for_paste(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
        write_clipboard_for_paste(payloads, mark_internal, monitor_consumption)
    }

    fn restore_if_unchanged(
        &self,
        payloads: &[ClipboardPayload],
        expected_seq: u32,
    ) -> clip_win32::Result<bool> {
        restore_if_unchanged(payloads, expected_seq)
    }

    fn materialize_pending(&self) -> clip_win32::Result<()> {
        materialize_pending_paste_offer()
    }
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

fn payloads_contain_media(payloads: &[ClipboardPayload]) -> bool {
    payloads.iter().any(|p| {
        matches!(
            p.kind,
            ClipboardFormatKind::ImagePng { .. } | ClipboardFormatKind::FileList
        )
    })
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
    clipboard_io: Arc<dyn ClipboardIo>,
    event_tx: Sender<CoreEvent>,
    event_rx: Receiver<CoreEvent>,
    ingest_counter: AtomicU64,
    snapshots: Sender<SnapshotJob>,
    snapshot_generation: Arc<AtomicU64>,
    last_external_target: RwLock<Option<WindowSnapshot>>,
    recent_self_writes: parking_lot::Mutex<VecDeque<RecentSelfWrite>>,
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
        Self::open_with_backends(data_dir, protector, paste_driver, Arc::new(Win32ClipboardIo))
    }

    fn open_with_backends(
        data_dir: impl AsRef<Path>,
        protector: Option<Arc<dyn MasterKeyProtector>>,
        paste_driver: Arc<dyn PasteDriver>,
        clipboard_io: Arc<dyn ClipboardIo>,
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
            clipboard_io,
            event_tx,
            event_rx,
            ingest_counter: AtomicU64::new(0),
            last_external_target: RwLock::new(None),
            recent_self_writes: parking_lot::Mutex::new(VecDeque::with_capacity(12)),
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

        let mut ring = self.recent_self_writes.lock();
        if ring.len() >= 12 {
            ring.pop_front();
        }
        ring.push_back(RecentSelfWrite {
            written_at: Instant::now(),
            text_hash,
            file_paths_lower,
            image_sig,
        });
    }

    fn is_recent_self_write_echo(&self, captured: &CapturedClipboard) -> bool {
        const ECHO_WINDOW: Duration = Duration::from_millis(4000);
        let mut ring = self.recent_self_writes.lock();
        while ring
            .front()
            .is_some_and(|w| w.written_at.elapsed() > ECHO_WINDOW)
        {
            ring.pop_front();
        }
        if ring.is_empty() {
            return false;
        }
        let cap_files_lower: Option<Vec<String>> = (!captured.file_paths.is_empty()).then(|| {
            captured
                .file_paths
                .iter()
                .map(|p| p.to_ascii_lowercase())
                .collect()
        });
        let cap_img = captured
            .image_png()
            .map(|(png, w, h)| (png, w, h, clip_store::blake3_bytes(png)));
        let cap_txt_hash = if captured.file_paths.is_empty() && cap_img.is_none() {
            captured
                .plain_text()
                .map(|txt| clip_store::blake3_bytes(txt.as_bytes()))
        } else {
            None
        };
        let mut decoded_px_hash: Option<Option<[u8; 32]>> = None;

        for last in ring.iter().rev() {
            if let (Some(cap_files), Some(prev_files)) =
                (cap_files_lower.as_ref(), last.file_paths_lower.as_ref())
            {
                if cap_files == prev_files {
                    return true;
                }
            }
            if let (Some((png_bytes, w, h, png_hash)), Some((ew, eh, e_png_hash, e_px_hash))) =
                (cap_img, last.image_sig)
            {
                if w == ew && h == eh {
                    if png_hash == e_png_hash {
                        return true;
                    }
                    if let Some(expected_px) = e_px_hash {
                        let actual_px = *decoded_px_hash.get_or_insert_with(|| {
                            clip_win32::dib::decode_png_to_rgba(png_bytes)
                                .ok()
                                .map(|(rgba, _, _)| clip_store::blake3_bytes(&rgba))
                        });
                        if actual_px == Some(expected_px) {
                            return true;
                        }
                    }
                }
            }
            if let (Some(txt_hash), Some(e_txt)) = (cap_txt_hash, last.text_hash) {
                if txt_hash == e_txt {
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
        if len > 0 && self.config().stealth_paste {
            let snapshot = self.clipboard_io.snapshot_for_restore();
            self.paste_stack.set_session_restore(snapshot);
        }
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

    fn write_clipboard_with_retry(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
        let mut attempt = 0u8;
        loop {
            match self
                .clipboard_io
                .write_for_paste(payloads, mark_internal, monitor_consumption)
            {
                Ok(res) => return Ok(res),
                Err(clip_win32::Win32Error::ClipboardBusy { .. }) if attempt < 2 => {
                    attempt += 1;
                    if self.paste_driver.is_live_os_driver() {
                        std::thread::sleep(Duration::from_millis(90 * attempt as u64));
                    }
                }
                Err(e) => return Err(CoreError::Win32(e)),
            }
        }
    }

    fn schedule_stealth_restore(
        &self,
        orig: Vec<ClipboardPayload>,
        written_seq: u32,
        target: Option<&WindowSnapshot>,
        is_media: bool,
    ) {
        let cfg = self.config();
        let media_floor = if is_media {
            target
                .map(|w| classify_target_app(&w.process_name, &w.window_class))
                .unwrap_or_else(default_generic_profile)
                .min_stealth_restore_media_ms
        } else {
            0
        };
        let delay = Duration::from_millis(cfg.stealth_restore_delay_ms.max(media_floor));
        let io = Arc::clone(&self.clipboard_io);
        if !self.paste_driver.is_live_os_driver() {
            let _ = io.restore_if_unchanged(&orig, written_seq);
            return;
        }
        self.runtime.spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = io.restore_if_unchanged(&orig, written_seq);
            })
            .await;
        });
    }

    fn paste_item_internal(
        &self,
        item_id: i64,
        target: Option<&WindowSnapshot>,
        transform: Option<TransformKind>,
        stealth_override: Option<bool>,
        mode: WritebackMode,
    ) -> Result<(PasteOutcome, u32, bool)> {
        let item = self.store.get_item(item_id)?;
        let cfg = self.config();
        let use_stealth = stealth_override.unwrap_or(cfg.stealth_paste);

        // Snapshot current user clipboard BEFORE overwriting if Stealth Paste is enabled
        let prev_clipboard = if use_stealth && target.is_some() {
            self.clipboard_io.snapshot_for_restore()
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

        let is_media = payloads_contain_media(&payloads);
        let extra_paths: Option<Vec<String>> =
            if item.kind == ItemKind::Files && transform.is_none() {
                Some(self.item_absolute_paths(&item))
            } else {
                None
            };
        self.record_self_write_echo(&payloads, extra_paths.as_deref());
        let (written_seq, _) = self.write_clipboard_with_retry(&payloads, true, false)?;
        let _ = self.store.bump_use_count(item_id);

        let outcome = if let Some(win) = target {
            self.paste_driver.restore_and_paste(win, None)?
        } else {
            PasteOutcome::ClipboardWriteOnly
        };

        // Restore original clipboard asynchronously after target app consumes Ctrl+V
        if let Some(orig) = prev_clipboard {
            if matches!(outcome, PasteOutcome::Pasted { .. }) {
                self.schedule_stealth_restore(orig, written_seq, target, is_media);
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

        Ok((outcome, written_seq, is_media))
    }

    pub fn paste_item_with_mode(
        &self,
        item_id: i64,
        target: Option<&WindowSnapshot>,
        transform: Option<TransformKind>,
        stealth_override: Option<bool>,
        mode: WritebackMode,
    ) -> Result<PasteOutcome> {
        let (outcome, _, _) =
            self.paste_item_internal(item_id, target, transform, stealth_override, mode)?;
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
    ///
    /// - Supports ALL item kinds (Text, RichText, Image, single image file, multi-file, Vault).
    /// - Preserves the queue head untouched on transient errors (e.g. `ClipboardBusy`) so zero items are lost.
    /// - When Stealth Paste is enabled, preserves the pre-session original clipboard snapshot across
    ///   rapid sequential pops and restores it cleanly without ever snapshotting intermediate items!
    pub fn pop_and_paste_stack(
        &self,
        target: Option<&WindowSnapshot>,
    ) -> Result<Option<PasteOutcome>> {
        let cfg = self.config();
        if cfg.stealth_paste && target.is_some() && self.paste_stack.session_restore().is_none() {
            let snap = self.clipboard_io.snapshot_for_restore();
            self.paste_stack.set_session_restore(snap);
        }

        let Some(((outcome, written_seq, is_media), remaining)) =
            self.paste_stack.try_consume_with_remaining(|entry| {
                self.paste_item_internal(
                    entry.item_id,
                    target,
                    None,
                    Some(false),
                    WritebackMode::Default,
                )
            })?
        else {
            self.emit(CoreEvent::Toast {
                message: "队列已为空".into(),
                is_warning: false,
            });
            return Ok(None);
        };

        set_sequential_paste_armed(remaining > 0);
        self.emit(CoreEvent::PasteStackChanged { len: remaining });

        if cfg.stealth_paste && matches!(outcome, PasteOutcome::Pasted { .. }) {
            let restore_orig = if remaining == 0 {
                self.paste_stack.take_session_restore()
            } else {
                self.paste_stack.session_restore()
            };
            if let Some(orig) = restore_orig {
                self.schedule_stealth_restore(orig, written_seq, target, is_media);
            }
        } else if remaining == 0 {
            let _ = self.paste_stack.take_session_restore();
        }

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
                // `paste_item_internal` already emitted the elevated-target warning toast.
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

    /// Build an ordered, target-aware delivery plan for ANY multi-select combination:
    /// - Pure text -> 1 `Text` phase (joined with `separator`, optional `dedup`)
    /// - Pure non-image files (or files in FileManager) -> 1 `Files` phase (`CF_HDROP`)
    /// - Pure images -> vertical long PNG (matching `build_merged_payloads`; UI batch uses `build_image_batch_plan`)
    /// - Mixed Text + Image / Text + File / Image + File / Text + File + Image (in ANY order!) ->
    ///   decomposed into ordered compatible phases (`Text`, `ImageBitmap`, `Files`) with consecutive
    ///   texts merged and cross-phase text separators preserved so EVERY item lands cleanly!
    pub fn build_merge_plan(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<&str>,
        target: Option<&WindowSnapshot>,
    ) -> Result<MergePlan> {
        if let Some(custom) = text_override {
            let lines = custom.lines().count().max(1);
            let chars = custom.chars().count();
            return Ok(MergePlan {
                phases: vec![PastePhase {
                    kind: PastePhaseKind::Text,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::PlainText,
                        bytes: custom.as_bytes().to_vec(),
                    }],
                    extra_file_paths: None,
                }],
                summary: MergeResult::Text {
                    chars,
                    lines,
                    omitted_duplicates: 0,
                },
                exports: Vec::new(),
            });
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

        let profile = target
            .map(|w| classify_target_app(&w.process_name, &w.window_class))
            .unwrap_or_else(default_generic_profile);

        // 1. Pure all-text / rich-text / snippet selection -> single clean joined text phase
        if items
            .iter()
            .all(|it| matches!(it.kind, ItemKind::Text | ItemKind::RichText | ItemKind::Snippet))
        {
            let (merged, omitted_duplicates) = self.build_merged_text(item_ids, separator, dedup)?;
            if merged.is_empty() {
                return Err(CoreError::Other("所选记录没有可合并的文本内容".into()));
            }
            let lines = merged.lines().count().max(1);
            let chars = merged.chars().count();
            return Ok(MergePlan {
                phases: vec![PastePhase {
                    kind: PastePhaseKind::Text,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::PlainText,
                        bytes: merged.into_bytes(),
                    }],
                    extra_file_paths: None,
                }],
                summary: MergeResult::Text {
                    chars,
                    lines,
                    omitted_duplicates,
                },
                exports: Vec::new(),
            });
        }

        // 2. Pure all-Files selection -> single merged CF_HDROP phase (zero file body copy)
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
            return Ok(MergePlan {
                phases: vec![PastePhase {
                    kind: PastePhaseKind::Files,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::FileList,
                        bytes: merged_paths.join("\n").into_bytes(),
                    }],
                    extra_file_paths: Some(merged_paths),
                }],
                summary: MergeResult::Files { count },
                exports: Vec::new(),
            });
        }

        // 3. Pure all-Image selection -> vertical long PNG (UI multi-image uses paste_image_batch)
        if items.iter().all(|it| it.kind == ItemKind::Image) {
            let output =
                self.compose_long_image(item_ids, clip_win32::longshot::Mode::Smart, false)?;
            let (stitched, width, height) = (output.png, output.width, output.height);
            let count = output.pages;
            return Ok(MergePlan {
                phases: vec![PastePhase {
                    kind: PastePhaseKind::ImageBitmap,
                    payloads: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::ImagePng { width, height },
                        bytes: stitched,
                    }],
                    extra_file_paths: None,
                }],
                summary: MergeResult::LongImage {
                    width,
                    height,
                    count,
                },
                exports: Vec::new(),
            });
        }

        // 4. Heterogeneous MIXED selection (Text + Image, Text + File, Image + File,
        //    Text + File + Image in ANY order!): decompose into ordered compatible phases!
        let mut phases: Vec<PastePhase> = Vec::new();
        let mut exports: Vec<tempfile::TempPath> = Vec::new();
        let mut pending_texts: Vec<String> = Vec::new();
        let mut pending_files: Vec<String> = Vec::new();
        let mut seen_texts: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_files: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut omitted_duplicates = 0usize;
        let mut text_chars = 0usize;
        let mut image_count = 0usize;
        let mut file_count = 0usize;
        let mut emitted_any_text = false;
        let mut prev_text_ended_with_sep = false;

        let flush_texts = |pending: &mut Vec<String>,
                           phases: &mut Vec<PastePhase>,
                           emitted_any: &mut bool,
                           prev_ended_sep: &mut bool,
                           text_chars: &mut usize| {
            if pending.is_empty() {
                return;
            }
            let raw_joined = pending.join(separator);
            pending.clear();
            if raw_joined.is_empty() {
                return;
            }
            *text_chars += raw_joined.chars().count();
            let final_text = if *emitted_any
                && !separator.is_empty()
                && !*prev_ended_sep
                && !raw_joined.starts_with(separator)
            {
                format!("{separator}{raw_joined}")
            } else {
                raw_joined
            };
            *emitted_any = true;
            *prev_ended_sep = !separator.is_empty() && final_text.ends_with(separator);
            phases.push(PastePhase {
                kind: PastePhaseKind::Text,
                payloads: vec![ClipboardPayload {
                    kind: ClipboardFormatKind::PlainText,
                    bytes: final_text.into_bytes(),
                }],
                extra_file_paths: None,
            });
        };

        let flush_files = |pending: &mut Vec<String>, phases: &mut Vec<PastePhase>| {
            if pending.is_empty() {
                return;
            }
            let batch = std::mem::take(pending);
            let joined = batch.join("\n");
            phases.push(PastePhase {
                kind: PastePhaseKind::Files,
                payloads: vec![ClipboardPayload {
                    kind: ClipboardFormatKind::FileList,
                    bytes: joined.into_bytes(),
                }],
                extra_file_paths: Some(batch),
            });
        };

        for (index, item) in items.iter().enumerate() {
            match item.kind {
                ItemKind::Text | ItemKind::RichText | ItemKind::Snippet => {
                    flush_files(&mut pending_files, &mut phases);
                    let piece = self.load_item_text(item)?;
                    if dedup && !seen_texts.insert(piece.clone()) {
                        omitted_duplicates += 1;
                        continue;
                    }
                    pending_texts.push(piece);
                }
                ItemKind::Image => {
                    flush_texts(
                        &mut pending_texts,
                        &mut phases,
                        &mut emitted_any_text,
                        &mut prev_text_ended_with_sep,
                        &mut text_chars,
                    );
                    if profile.kind == TargetAppKind::FileManager {
                        // Explorer cannot paste raw bitmap directly; export temp PNG and
                        // coalesce with adjacent files into one CF_HDROP phase.
                        let (path, export) = self.export_image_item_temp_png(item, index)?;
                        exports.push(export);
                        pending_files.push(path);
                        image_count += 1;
                    } else {
                        flush_files(&mut pending_files, &mut phases);
                        let (png, width, height) = self
                            .load_item_preview_png(item, None)?
                            .ok_or_else(|| CoreError::Other("所选图片数据不可用".into()))?;
                        phases.push(PastePhase {
                            kind: PastePhaseKind::ImageBitmap,
                            payloads: vec![ClipboardPayload {
                                kind: ClipboardFormatKind::ImagePng { width, height },
                                bytes: png,
                            }],
                            extra_file_paths: None,
                        });
                        image_count += 1;
                    }
                }
                ItemKind::Files => {
                    flush_texts(
                        &mut pending_texts,
                        &mut phases,
                        &mut emitted_any_text,
                        &mut prev_text_ended_with_sep,
                        &mut text_chars,
                    );
                    // Single static image file into chat/browser/AI/editor -> paste as crisp bitmap!
                    let want_bitmap = profile.single_image_file_as_bitmap
                        && Self::is_single_image_file(item)
                        && clip_win32::dib::is_static_image_ext(Path::new(
                            &item.file_entries[0].file_name,
                        ));
                    if want_bitmap {
                        if let Some(path) = self.resolve_single_image_file_path(item) {
                            if let Ok((png, width, height)) =
                                clip_win32::dib::load_image_file_as_png(&path, None)
                            {
                                flush_files(&mut pending_files, &mut phases);
                                phases.push(PastePhase {
                                    kind: PastePhaseKind::ImageBitmap,
                                    payloads: vec![ClipboardPayload {
                                        kind: ClipboardFormatKind::ImagePng { width, height },
                                        bytes: png,
                                    }],
                                    extra_file_paths: Some(vec![
                                        path.to_string_lossy().into_owned(),
                                    ]),
                                });
                                image_count += 1;
                                continue;
                            }
                        }
                    }

                    // Regular files, folders, animated GIFs/WebPs, multi-file bundles, or FileManager target
                    let paths = self.resolve_merge_file_paths(item)?;
                    for p in paths {
                        let key = p.to_ascii_lowercase();
                        if seen_files.insert(key) {
                            pending_files.push(p);
                            file_count += 1;
                        }
                    }
                }
            }
        }

        flush_texts(
            &mut pending_texts,
            &mut phases,
            &mut emitted_any_text,
            &mut prev_text_ended_with_sep,
            &mut text_chars,
        );
        flush_files(&mut pending_files, &mut phases);

        // In QQ / TIM, pasting a `CF_HDROP` file opens an immediate modal "发送给..." overlay
        // that intercepts subsequent Ctrl+V events for Text or Bitmap phases!
        // Reordering so inline `Text` + `ImageBitmap` phases land inside the composer FIRST
        // and the `Files` (`CF_HDROP`) phase runs LAST guarantees EVERY item lands safely.
        if profile.kind == TargetAppKind::Qq && phases.iter().any(|p| p.kind == PastePhaseKind::Files)
        {
            let mut non_file: Vec<PastePhase> = Vec::with_capacity(phases.len());
            let mut file_phases: Vec<PastePhase> = Vec::new();
            for p in phases {
                if p.kind == PastePhaseKind::Files {
                    file_phases.push(p);
                } else {
                    non_file.push(p);
                }
            }
            non_file.extend(file_phases);
            phases = non_file;
        }

        if phases.is_empty() {
            return Err(CoreError::Other("所选记录没有可用的粘贴内容".into()));
        }

        let phase_count = phases.len();
        Ok(MergePlan {
            phases,
            summary: MergeResult::Mixed {
                phases: phase_count,
                delivered_phases: 0,
                text_chars,
                images: image_count,
                files: file_count,
                omitted_duplicates,
            },
            exports,
        })
    }

    /// Merge selected items and either paste into `target` (using smart phased delivery
    /// for mixed Text + Image + File selections!) or copy to clipboard.
    pub fn merge_and_paste_items(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<String>,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<(MergeResult, PasteOutcome)> {
        let plan = self.build_merge_plan(
            item_ids,
            separator,
            dedup,
            text_override.as_deref(),
            if copy_only { None } else { target },
        )?;
        self.deliver_paste_plan(plan, target, copy_only)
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
        self.deliver_merged(
            &[ClipboardPayload {
                kind: ClipboardFormatKind::ImagePng {
                    width: out.width,
                    height: out.height,
                },
                bytes: out.png.clone(),
            }],
            target,
            copy_only,
        )
    }

    pub(super) fn deliver_paste_plan(
        &self,
        plan: MergePlan,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<(MergeResult, PasteOutcome)> {
        let MergePlan {
            phases,
            mut summary,
            exports,
        } = plan;

        // Retain any exported temp files BEFORE writing CF_HDROP so target apps can read them.
        self.retain_image_exports(exports);

        // If Stealth Paste is enabled, capture the user's original clipboard BEFORE
        // starting multi-phase delivery; wait for the spawned restore task only at the end
        // (no changes needed for copy-only).
        if copy_only || target.is_none() {
            if phases.len() == 1 {
                let p = &phases[0];
                self.record_self_write_echo(&p.payloads, p.extra_file_paths.as_deref());
                let _ = self.write_clipboard_with_retry(&p.payloads, true, false)?;
                return Ok((summary, PasteOutcome::ClipboardWriteOnly));
            }
            // Mixed copy-only: if all phases are text/media, copy combined text when present,
            // otherwise combine all media into a single CF_HDROP file list if possible.
            let combined_text: String = phases
                .iter()
                .filter(|p| p.kind == PastePhaseKind::Text)
                .filter_map(|p| p.payloads.first())
                .map(|pl| String::from_utf8_lossy(&pl.bytes).into_owned())
                .collect();
            if !combined_text.is_empty() {
                let payloads = vec![ClipboardPayload {
                    kind: ClipboardFormatKind::PlainText,
                    bytes: combined_text.into_bytes(),
                }];
                self.record_self_write_echo(&payloads, None);
                let _ = self.write_clipboard_with_retry(&payloads, true, false)?;
                return Ok((summary, PasteOutcome::ClipboardWriteOnly));
            }
            // No text (e.g. Images + Files copy-only): export bitmaps + combine paths into one CF_HDROP!
            let mut all_paths: Vec<String> = Vec::new();
            let mut extra_exports: Vec<tempfile::TempPath> = Vec::new();
            for (idx, p) in phases.iter().enumerate() {
                match p.kind {
                    PastePhaseKind::Files => {
                        if let Some(first) = p.payloads.first() {
                            for line in String::from_utf8_lossy(&first.bytes).lines() {
                                if !line.trim().is_empty() {
                                    all_paths.push(line.to_owned());
                                }
                            }
                        }
                    }
                    PastePhaseKind::ImageBitmap => {
                        if let Some(first) = p.payloads.first() {
                            let dir = self.store.restore_dir().join("image-attachments");
                            std::fs::create_dir_all(&dir)?;
                            let mut f = tempfile::Builder::new()
                                .prefix(&format!("rustclip-attachment-{:04}-", idx + 1))
                                .suffix(".png")
                                .tempfile_in(&dir)?;
                            std::io::Write::write_all(&mut f, &first.bytes)?;
                            std::io::Write::flush(&mut f)?;
                            let tp = f.into_temp_path();
                            all_paths.push(tp.to_string_lossy().into_owned());
                            extra_exports.push(tp);
                        }
                    }
                    PastePhaseKind::Text => {}
                }
            }
            self.retain_image_exports(extra_exports);
            if !all_paths.is_empty() {
                let payloads = vec![ClipboardPayload {
                    kind: ClipboardFormatKind::FileList,
                    bytes: all_paths.join("\n").into_bytes(),
                }];
                self.record_self_write_echo(&payloads, Some(&all_paths));
                let _ = self.write_clipboard_with_retry(&payloads, true, false)?;
            }
            return Ok((summary, PasteOutcome::ClipboardWriteOnly));
        }

        let win = target.unwrap();
        let profile = classify_target_app(&win.process_name, &win.window_class);
        let cfg = self.config();
        let is_live = self.paste_driver.is_live_os_driver();

        // UIPI check before running multi-phase delivery: copy first/best payload cleanly.
        if win.is_elevated && !clip_win32::process::is_current_process_elevated() {
            if let Some(first) = phases.first() {
                self.record_self_write_echo(&first.payloads, first.extra_file_paths.as_deref());
                let _ = self.write_clipboard_with_retry(&first.payloads, true, false)?;
            }
            self.emit(CoreEvent::Toast {
                message: format!(
                    "已合并复制（目标 {} 为管理员窗口，请按 Ctrl+V 手动粘贴）",
                    win.process_name
                ),
                is_warning: true,
            });
            return Ok((
                summary,
                PasteOutcome::CopiedOnlyElevatedTarget {
                    process_name: win.process_name.clone(),
                },
            ));
        }

        // Snapshot user's clipboard ONCE before Phase 0 when Stealth Paste is enabled.
        let prev_clipboard = if cfg.stealth_paste {
            self.clipboard_io.snapshot_for_restore()
        } else {
            None
        };

        let total_phases = phases.len();
        let mut delivered_phases = 0usize;
        let mut last_outcome = PasteOutcome::ClipboardWriteOnly;
        let mut last_written_seq = 0u32;
        let mut last_phase_is_media = false;

        for (idx, phase) in phases.iter().enumerate() {
            let is_last = idx + 1 == total_phases;
            if idx > 0 && !self.paste_driver.is_target_still_foreground(win) {
                // User switched windows mid-paste: STOP immediately so we NEVER leak
                // remaining phases into the wrong window!
                break;
            }

            self.record_self_write_echo(&phase.payloads, phase.extra_file_paths.as_deref());
            // Use delayed-render consumption monitoring ONLY on intermediate phases when live!
            // On the final phase (`is_last`), write concrete clipboard data before Ctrl+V so
            // Chromium/Electron/Qt never collide with `OpenClipboard` inside `Materialize`
            // during `DataTransfer.getData()`, while `schedule_stealth_restore` waits cleanly.
            let monitor = is_live && !is_last;
            let (written_seq, receipt) =
                self.write_clipboard_with_retry(&phase.payloads, true, monitor)?;
            last_written_seq = written_seq;
            last_phase_is_media = payloads_contain_media(&phase.payloads);

            let sent_at = Instant::now();
            let outcome = if idx == 0 {
                self.paste_driver.restore_and_paste(win, None)?
            } else {
                self.paste_driver.paste_followup_phase(win, None)?
            };
            last_outcome = outcome.clone();

            if !matches!(outcome, PasteOutcome::Pasted { .. }) {
                if monitor {
                    let _ = self.clipboard_io.materialize_pending();
                }
                break;
            }

            delivered_phases += 1;

            if !is_last && is_live {
                let (consume_timeout, post_settle, fallback_delay) = match phase.kind {
                    PastePhaseKind::Text => (
                        Duration::from_millis(profile.consume_timeout_text_ms),
                        Duration::from_millis(profile.post_consume_text_ms),
                        Duration::from_millis(profile.fallback_inter_phase_text_ms),
                    ),
                    PastePhaseKind::ImageBitmap | PastePhaseKind::Files => (
                        Duration::from_millis(profile.consume_timeout_media_ms),
                        Duration::from_millis(profile.post_consume_media_ms),
                        Duration::from_millis(profile.fallback_inter_phase_media_ms),
                    ),
                };

                if let Some(rcpt) = receipt {
                    let _ = rcpt.wait_consumed_after(sent_at, consume_timeout);
                    std::thread::sleep(post_settle);
                } else {
                    std::thread::sleep(fallback_delay);
                }
                self.paste_driver.sync_target_queue(win, 80);
            }
        }

        if let MergeResult::Mixed {
            delivered_phases: ref mut dp,
            ..
        } = summary
        {
            *dp = delivered_phases;
        }

        if let Some(orig) = prev_clipboard {
            if delivered_phases > 0 && last_written_seq != 0 {
                self.schedule_stealth_restore(orig, last_written_seq, Some(win), last_phase_is_media);
            }
        }

        if let PasteOutcome::CopiedOnlyElevatedTarget { ref process_name } = last_outcome {
            self.emit(CoreEvent::Toast {
                message: format!(
                    "已合并复制（目标 {process_name} 为管理员窗口，请按 Ctrl+V 手动粘贴）"
                ),
                is_warning: true,
            });
        }

        Ok((summary, last_outcome))
    }

    fn deliver_merged(
        &self,
        payloads: &[ClipboardPayload],
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<PasteOutcome> {
        let kind = if payloads
            .iter()
            .any(|p| matches!(p.kind, ClipboardFormatKind::FileList))
        {
            PastePhaseKind::Files
        } else if payloads
            .iter()
            .any(|p| matches!(p.kind, ClipboardFormatKind::ImagePng { .. }))
        {
            PastePhaseKind::ImageBitmap
        } else {
            PastePhaseKind::Text
        };
        let plan = MergePlan {
            phases: vec![PastePhase {
                kind,
                payloads: payloads.to_vec(),
                extra_file_paths: None,
            }],
            summary: MergeResult::Files { count: 1 },
            exports: Vec::new(),
        };
        let (_, outcome) = self.deliver_paste_plan(plan, target, copy_only)?;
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
                    && target.is_some_and(|w| {
                        classify_target_app(&w.process_name, &w.window_class)
                            .single_image_file_as_bitmap
                    })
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

    pub fn item_absolute_paths(&self, item: &ClipItem) -> Vec<String> {
        if item.kind != ItemKind::Files {
            return Vec::new();
        }
        if let Ok(paths) = self.store.original_paths(item) {
            if !paths.is_empty() {
                return paths;
            }
        }
        if let Some(f) = item.formats.iter().find(|f| f.format_kind == "file") {
            if let Ok(bytes) = self.store.load_payload_bytes(item, f) {
                let lines: Vec<String> = String::from_utf8_lossy(&bytes)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                if !lines.is_empty() {
                    return lines;
                }
            }
        }
        item.file_entries
            .iter()
            .map(|f| f.original_path.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Collect merged absolute file paths across selected file items in order.
    pub fn collect_merged_absolute_paths(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        quote: bool,
    ) -> Result<(String, usize, usize)> {
        let mut paths = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut omitted = 0usize;
        for &id in item_ids {
            let Ok(item) = self.store.get_item(id) else {
                continue;
            };
            if item.kind != ItemKind::Files {
                continue;
            }
            for raw in self.item_absolute_paths(&item) {
                if raw.is_empty() {
                    continue;
                }
                if dedup && !seen.insert(raw.to_ascii_lowercase()) {
                    omitted += 1;
                    continue;
                }
                let formatted = if quote {
                    let unquoted = raw.trim_matches('"');
                    format!("\"{unquoted}\"")
                } else {
                    raw
                };
                paths.push(formatted);
            }
        }
        if paths.is_empty() {
            return Err(CoreError::Other("所选记录没有可用的文件绝对路径".into()));
        }
        let count = paths.len();
        Ok((paths.join(separator), count, omitted))
    }

    pub fn load_item_text(&self, item: &ClipItem) -> Result<String> {
        if let Some(f) = item.formats.iter().find(|f| f.format_kind == "text") {
            let bytes = self.store.load_payload_bytes(item, f)?;
            return Ok(String::from_utf8_lossy(&bytes).into_owned());
        }
        if item.is_encrypted {
            return Ok(self.store.reveal_vault_preview(item.id)?);
        }
        if item.kind == ItemKind::Files {
            let paths = self.item_absolute_paths(item);
            if !paths.is_empty() {
                return Ok(paths.join("\n"));
            }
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

    #[derive(Default)]
    struct MockClipboardState {
        seq: u32,
        current: Vec<ClipboardPayload>,
        writes: Vec<Vec<ClipboardPayload>>,
        monitor_flags: Vec<bool>,
        materialize_calls: u32,
        restores: Vec<(u32, Vec<ClipboardPayload>)>,
        busy_remaining: u32,
    }

    struct MockClipboardIo {
        state: parking_lot::Mutex<MockClipboardState>,
    }

    impl MockClipboardIo {
        fn with_initial_text(text: &str) -> Arc<Self> {
            Arc::new(Self {
                state: parking_lot::Mutex::new(MockClipboardState {
                    seq: 1,
                    current: vec![ClipboardPayload {
                        kind: ClipboardFormatKind::PlainText,
                        bytes: text.as_bytes().to_vec(),
                    }],
                    writes: Vec::new(),
                    monitor_flags: Vec::new(),
                    materialize_calls: 0,
                    restores: Vec::new(),
                    busy_remaining: 0,
                }),
            })
        }

        fn fail_next_writes(&self, n: u32) {
            self.state.lock().busy_remaining = n;
        }
    }

    impl ClipboardIo for MockClipboardIo {
        fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>> {
            let cur = self.state.lock().current.clone();
            (!cur.is_empty()).then_some(cur)
        }

        fn write_for_paste(
            &self,
            payloads: &[ClipboardPayload],
            _mark_internal: bool,
            monitor_consumption: bool,
        ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
            let mut st = self.state.lock();
            if st.busy_remaining > 0 {
                st.busy_remaining -= 1;
                return Err(clip_win32::Win32Error::ClipboardBusy { attempts: 1 });
            }
            st.seq += 1;
            st.current = payloads.to_vec();
            st.writes.push(payloads.to_vec());
            st.monitor_flags.push(monitor_consumption);
            Ok((st.seq, None))
        }

        fn restore_if_unchanged(
            &self,
            payloads: &[ClipboardPayload],
            expected_seq: u32,
        ) -> clip_win32::Result<bool> {
            let mut st = self.state.lock();
            if st.seq != expected_seq {
                return Ok(false);
            }
            st.seq += 1;
            st.current = payloads.to_vec();
            st.restores.push((expected_seq, payloads.to_vec()));
            Ok(true)
        }

        fn materialize_pending(&self) -> clip_win32::Result<()> {
            self.state.lock().materialize_calls += 1;
            Ok(())
        }
    }

    struct MockPhasedDriver {
        /// Optional limit on how many phases see target still foreground (simulates mid-paste Alt+Tab).
        max_foreground_phases: Option<usize>,
        live_mode: bool,
        paste_calls: parking_lot::Mutex<Vec<String>>,
    }

    impl MockPhasedDriver {
        fn new(max_foreground_phases: Option<usize>) -> Arc<Self> {
            Arc::new(Self {
                max_foreground_phases,
                live_mode: false,
                paste_calls: parking_lot::Mutex::new(Vec::new()),
            })
        }

        fn new_live() -> Arc<Self> {
            Arc::new(Self {
                max_foreground_phases: None,
                live_mode: true,
                paste_calls: parking_lot::Mutex::new(Vec::new()),
            })
        }
    }

    impl PasteDriver for MockPhasedDriver {
        fn restore_and_paste(
            &self,
            target: &WindowSnapshot,
            _chord_override: Option<PasteKeyChord>,
        ) -> clip_win32::Result<PasteOutcome> {
            self.paste_calls
                .lock()
                .push(format!("phase0:{}", target.process_name));
            Ok(PasteOutcome::Pasted {
                chord: PasteKeyChord::CtrlV,
                focus_restored: true,
            })
        }

        fn paste_followup_phase(
            &self,
            target: &WindowSnapshot,
            _chord_override: Option<PasteKeyChord>,
        ) -> clip_win32::Result<PasteOutcome> {
            let mut calls = self.paste_calls.lock();
            if self
                .max_foreground_phases
                .is_some_and(|limit| calls.len() >= limit)
            {
                return Ok(PasteOutcome::ClipboardWriteOnly);
            }
            calls.push(format!("followup:{}", target.process_name));
            Ok(PasteOutcome::Pasted {
                chord: PasteKeyChord::CtrlV,
                focus_restored: true,
            })
        }

        fn is_target_still_foreground(&self, _target: &WindowSnapshot) -> bool {
            let calls = self.paste_calls.lock();
            self.max_foreground_phases
                .is_none_or(|limit| calls.len() < limit)
        }

        fn is_live_os_driver(&self) -> bool {
            self.live_mode
        }
    }

    fn make_test_png(r: u8, g: u8, b: u8, w: u32, h: u32) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let border = x < 4 || y < 4 || x + 4 >= w || y + 4 >= h;
                if border {
                    rgba.extend_from_slice(&[255, 255, 255, 255]);
                } else {
                    rgba.extend_from_slice(&[r, g, b, 255]);
                }
            }
        }
        clip_win32::dib::encode_rgba_to_png(&rgba, w, h).unwrap()
    }

    fn text_capture(txt: &str, seq: u32) -> CapturedClipboard {
        CapturedClipboard {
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
        }
    }

    fn image_capture(png: Vec<u8>, w: u32, h: u32, seq: u32) -> CapturedClipboard {
        CapturedClipboard {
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
        }
    }

    #[test]
    fn mixed_text_image_and_file_merge_delivers_all_ordered_phases_across_apps() {
        let dir = tempdir().unwrap();
        let io = MockClipboardIo::with_initial_text("USER_ORIG_CLIP");
        let driver = MockPhasedDriver::new(None);
        let engine =
            CoreEngine::open_with_backends(dir.path(), None, driver.clone(), io.clone()).unwrap();
        engine.update_config(|c| c.stealth_paste = true);

        let t1 = engine
            .handle_captured_clipboard(text_capture("请帮我看这张截图", 1))
            .unwrap()
            .unwrap();
        let t2 = engine
            .handle_captured_clipboard(text_capture("以及附带的说明文档", 2))
            .unwrap()
            .unwrap();
        let img1 = engine
            .handle_captured_clipboard(image_capture(make_test_png(220, 40, 40, 24, 18), 24, 18, 3))
            .unwrap()
            .unwrap();
        let doc_path = dir.path().join("需求清单.txt");
        fs::write(&doc_path, "需求列表内容").unwrap();
        let f1 = engine
            .handle_captured_clipboard(file_capture(vec![doc_path.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();
        let t3 = engine
            .handle_captured_clipboard(text_capture("最后给出优化建议", 5))
            .unwrap()
            .unwrap();

        // 1. Mixed [Text1, Text2, File1, Image1, Text3] into Edge (Web AI chat box)
        let edge = WindowSnapshot {
            hwnd_raw: 101,
            pid: 5001,
            process_name: "msedge.exe".into(),
            window_class: "Chrome_WidgetWin_1".into(),
            window_title: "Gemini".into(),
            is_elevated: false,
        };
        let (summary, outcome) = engine
            .merge_and_paste_items(
                &[t1.id, t2.id, f1.id, img1.id, t3.id],
                "\n",
                false,
                None,
                Some(&edge),
                false,
            )
            .unwrap();
        assert!(matches!(outcome, PasteOutcome::Pasted { .. }));
        assert_eq!(
            summary,
            MergeResult::Mixed {
                phases: 4,
                delivered_phases: 4,
                text_chars: 26,
                images: 1,
                files: 1,
                omitted_duplicates: 0,
            }
        );
        let writes = io.state.lock().writes.clone();
        assert_eq!(writes.len(), 4);
        // Phase 0: consecutive t1 + t2 merged with "\n"
        assert_eq!(writes[0][0].kind, ClipboardFormatKind::PlainText);
        assert_eq!(
            String::from_utf8_lossy(&writes[0][0].bytes),
            "请帮我看这张截图\n以及附带的说明文档"
        );
        // Phase 1: actual file CF_HDROP
        assert_eq!(writes[1][0].kind, ClipboardFormatKind::FileList);
        assert_eq!(
            String::from_utf8_lossy(&writes[1][0].bytes),
            doc_path.to_string_lossy()
        );
        // Phase 2: image bitmap (PNG + CF_DIB)
        assert!(matches!(
            writes[2][0].kind,
            ClipboardFormatKind::ImagePng {
                width: 24,
                height: 18
            }
        ));
        // Phase 3: t3 prefixed with "\n" so attachment-tray AI composers don't glue t2+t3!
        assert_eq!(writes[3][0].kind, ClipboardFormatKind::PlainText);
        assert_eq!(
            String::from_utf8_lossy(&writes[3][0].bytes),
            "\n最后给出优化建议"
        );
        // Stealth Paste restored USER_ORIG_CLIP cleanly AFTER final phase!
        assert_eq!(io.state.lock().restores.len(), 1);
        assert_eq!(
            String::from_utf8_lossy(&io.state.lock().current[0].bytes),
            "USER_ORIG_CLIP"
        );

        // 2. Same mixed selection into Explorer coalesces Image1 (exported PNG) + File1 into 1 CF_HDROP!
        let explorer = WindowSnapshot {
            hwnd_raw: 102,
            pid: 5002,
            process_name: "explorer.exe".into(),
            window_class: "CabinetWClass".into(),
            window_title: "Folder".into(),
            is_elevated: false,
        };
        let plan_exp = engine
            .build_merge_plan(&[t1.id, f1.id, img1.id], "\n", false, None, Some(&explorer))
            .unwrap();
        assert_eq!(plan_exp.phases.len(), 2);
        assert_eq!(plan_exp.phases[0].kind, PastePhaseKind::Text);
        assert_eq!(plan_exp.phases[1].kind, PastePhaseKind::Files);
        let exp_paths: Vec<&str> = std::str::from_utf8(&plan_exp.phases[1].payloads[0].bytes)
            .unwrap()
            .lines()
            .collect();
        assert_eq!(exp_paths.len(), 2);
        assert_eq!(exp_paths[0], doc_path.to_string_lossy());
        assert!(exp_paths[1].ends_with(".png"));
    }

    #[test]
    fn mixed_paste_aborts_immediately_if_target_loses_foreground_mid_paste() {
        let dir = tempdir().unwrap();
        let io = MockClipboardIo::with_initial_text("ORIG");
        // Allow only 2 phases to execute before simulating Alt+Tab away
        let driver = MockPhasedDriver::new(Some(2));
        let engine =
            CoreEngine::open_with_backends(dir.path(), None, driver.clone(), io.clone()).unwrap();

        let t1 = engine
            .handle_captured_clipboard(text_capture("第一段", 1))
            .unwrap()
            .unwrap();
        let img1 = engine
            .handle_captured_clipboard(image_capture(make_test_png(30, 180, 90, 16, 16), 16, 16, 2))
            .unwrap()
            .unwrap();
        let t2 = engine
            .handle_captured_clipboard(text_capture("第二段", 3))
            .unwrap()
            .unwrap();

        let wechat = WindowSnapshot {
            hwnd_raw: 201,
            pid: 6001,
            process_name: "Weixin.exe".into(),
            window_class: "Qt51514QWindowIcon".into(),
            window_title: "微信".into(),
            is_elevated: false,
        };
        let (summary, _) = engine
            .merge_and_paste_items(&[t1.id, img1.id, t2.id], "\n", false, None, Some(&wechat), false)
            .unwrap();
        assert_eq!(
            summary,
            MergeResult::Mixed {
                phases: 3,
                delivered_phases: 2,
                text_chars: 6,
                images: 1,
                files: 0,
                omitted_duplicates: 0,
            }
        );
        assert_eq!(io.state.lock().writes.len(), 2);
    }

    #[test]
    fn multi_image_batch_uses_per_image_bitmap_for_chat_and_hdrop_for_explorer() {
        let dir = tempdir().unwrap();
        let io = MockClipboardIo::with_initial_text("ORIG");
        let driver = MockPhasedDriver::new(None);
        let engine =
            CoreEngine::open_with_backends(dir.path(), None, driver.clone(), io.clone()).unwrap();

        let img1 = engine
            .handle_captured_clipboard(image_capture(make_test_png(255, 60, 60, 20, 20), 20, 20, 1))
            .unwrap()
            .unwrap();
        let photo_path = dir.path().join("pic2.png");
        fs::write(&photo_path, make_test_png(60, 120, 255, 22, 18)).unwrap();
        let img2 = engine
            .handle_captured_clipboard(file_capture(vec![photo_path.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();

        let qq = WindowSnapshot {
            hwnd_raw: 301,
            pid: 7001,
            process_name: "QQ.exe".into(),
            window_class: "Chrome_WidgetWin_1".into(),
            window_title: "QQ".into(),
            is_elevated: false,
        };
        let qq_plan = engine.build_image_batch_plan(&[img1.id, img2.id], Some(&qq)).unwrap();
        assert_eq!(qq_plan.phases.len(), 2);
        assert_eq!(qq_plan.phases[0].kind, PastePhaseKind::ImageBitmap);
        assert_eq!(qq_plan.phases[1].kind, PastePhaseKind::ImageBitmap);

        let explorer = WindowSnapshot {
            hwnd_raw: 302,
            pid: 7002,
            process_name: "explorer.exe".into(),
            window_class: "CabinetWClass".into(),
            window_title: "Explorer".into(),
            is_elevated: false,
        };
        let exp_plan = engine
            .build_image_batch_plan(&[img1.id, img2.id], Some(&explorer))
            .unwrap();
        assert_eq!(exp_plan.phases.len(), 1);
        assert_eq!(exp_plan.phases[0].kind, PastePhaseKind::Files);
    }

    #[test]
    fn sequential_paste_handles_mixed_kinds_busy_retry_and_preserves_stealth_original() {
        let dir = tempdir().unwrap();
        let io = MockClipboardIo::with_initial_text("ORIGINAL_USER_CLIP");
        let driver = MockPhasedDriver::new(None);
        let engine =
            CoreEngine::open_with_backends(dir.path(), None, driver.clone(), io.clone()).unwrap();
        engine.update_config(|c| c.stealth_paste = true);

        let t1 = engine
            .handle_captured_clipboard(text_capture("第一项文本", 1))
            .unwrap()
            .unwrap();
        let img1 = engine
            .handle_captured_clipboard(image_capture(make_test_png(40, 140, 240, 16, 16), 16, 16, 2))
            .unwrap()
            .unwrap();
        let fpath = dir.path().join("attach.txt");
        fs::write(&fpath, "hello").unwrap();
        let f1 = engine
            .handle_captured_clipboard(file_capture(vec![fpath.to_string_lossy().into_owned()]))
            .unwrap()
            .unwrap();

        let target = WindowSnapshot {
            hwnd_raw: 401,
            pid: 8001,
            process_name: "ChatGPT.exe".into(),
            window_class: "Chrome_WidgetWin_1".into(),
            window_title: "ChatGPT".into(),
            is_elevated: false,
        };

        assert_eq!(engine.start_sequential_paste(&[t1.id, img1.id, f1.id]).unwrap(), 3);

        // Simulate persistent ClipboardBusy (> 2 retries = 3 failures) on first attempt:
        // item MUST stay at the head of the queue (zero item loss!).
        io.fail_next_writes(3);
        assert!(engine.pop_and_paste_stack(Some(&target)).is_err());
        assert_eq!(engine.paste_stack_len(), 3);

        // Simulate transient ClipboardBusy (1 failure, succeeds on automatic retry!)
        io.fail_next_writes(1);
        assert!(matches!(
            engine.pop_and_paste_stack(Some(&target)).unwrap(),
            Some(PasteOutcome::Pasted { .. })
        ));
        assert_eq!(engine.paste_stack_len(), 2);
        // After item 1, stealth restored ORIGINAL_USER_CLIP
        assert_eq!(
            String::from_utf8_lossy(&io.state.lock().current[0].bytes),
            "ORIGINAL_USER_CLIP"
        );

        // Pop item 2 (Image) -> still restores ORIGINAL_USER_CLIP, NOT item 1!
        assert!(matches!(
            engine.pop_and_paste_stack(Some(&target)).unwrap(),
            Some(PasteOutcome::Pasted { .. })
        ));
        assert_eq!(engine.paste_stack_len(), 1);
        assert_eq!(
            String::from_utf8_lossy(&io.state.lock().current[0].bytes),
            "ORIGINAL_USER_CLIP"
        );

        // Pop item 3 (File) -> completes stack and restores ORIGINAL_USER_CLIP!
        assert!(matches!(
            engine.pop_and_paste_stack(Some(&target)).unwrap(),
            Some(PasteOutcome::Pasted { .. })
        ));
        assert_eq!(engine.paste_stack_len(), 0);
        assert!(!clip_win32::hotkey::is_sequential_paste_armed());
        assert_eq!(
            String::from_utf8_lossy(&io.state.lock().current[0].bytes),
            "ORIGINAL_USER_CLIP"
        );

        let writes = io.state.lock().writes.clone();
        assert_eq!(writes.len(), 3);
        assert_eq!(writes[0][0].kind, ClipboardFormatKind::PlainText);
        assert!(matches!(writes[1][0].kind, ClipboardFormatKind::ImagePng { .. }));
        assert_eq!(writes[2][0].kind, ClipboardFormatKind::FileList);
    }

    #[test]
    fn final_phase_under_live_stealth_writes_concrete_clipboard_without_delayed_render_lock() {
        let dir = tempdir().unwrap();
        let io = MockClipboardIo::with_initial_text("ORIG_USER_TEXT");
        let driver = MockPhasedDriver::new_live();
        let engine =
            CoreEngine::open_with_backends(dir.path(), None, driver.clone(), io.clone()).unwrap();
        engine.update_config(|c| {
            c.stealth_paste = true;
            c.stealth_restore_delay_ms = 200;
        });

        let t1 = engine
            .handle_captured_clipboard(text_capture("第一段", 1))
            .unwrap()
            .unwrap();
        let img1 = engine
            .handle_captured_clipboard(image_capture(make_test_png(220, 40, 40, 16, 16), 16, 16, 2))
            .unwrap()
            .unwrap();
        let t2 = engine
            .handle_captured_clipboard(text_capture("最终段", 3))
            .unwrap()
            .unwrap();

        let edge = WindowSnapshot {
            hwnd_raw: 101,
            pid: 5001,
            process_name: "msedge.exe".into(),
            window_class: "Chrome_WidgetWin_1".into(),
            window_title: "Edge".into(),
            is_elevated: false,
        };

        // 1. Pure text single-phase stealth paste in live mode: monitor=false, no materialize race.
        let (_, _) = engine
            .merge_and_paste_items(&[t1.id, t2.id], "\n", false, None, Some(&edge), false)
            .unwrap();
        {
            let st = io.state.lock();
            assert_eq!(st.monitor_flags, vec![false]);
            assert_eq!(st.materialize_calls, 0);
        }
        // Wait for first stealth restore to complete before running the next batch, so the
        // second batch snapshots "ORIG_USER_TEXT" rather than the first batch's text!
        for _ in 0..40 {
            if io.state.lock().restores.len() >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(io.state.lock().restores.len(), 1);

        // 2. Multi-phase mixed stealth paste in live mode: ONLY intermediate phases monitor,
        // final phase (`is_last`) writes concrete data (`monitor = false`) with 0 materialize calls!
        io.state.lock().monitor_flags.clear();
        let (_, _) = engine
            .merge_and_paste_items(&[t1.id, img1.id, t2.id], "\n", false, None, Some(&edge), false)
            .unwrap();
        {
            let st = io.state.lock();
            assert_eq!(st.monitor_flags, vec![true, true, false]);
            assert_eq!(st.materialize_calls, 0);
        }

        // Wait for second async stealth restore to finish and verify original clipboard restored cleanly.
        for _ in 0..40 {
            if io.state.lock().restores.len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let st = io.state.lock();
        assert_eq!(st.restores.len(), 2);
        assert_eq!(
            String::from_utf8_lossy(&st.current[0].bytes),
            "ORIG_USER_TEXT"
        );
    }

    /// Live interactive paste harness for real-app verification (Edge, Codex, WeChat, QQ, Notepad).
    /// NEVER runs in normal `cargo test`; invoke explicitly with env vars:
    /// `RUSTCLIP_LIVE_TEST_HWND=<hwnd> RUSTCLIP_LIVE_TEST_SCENARIO=<pure_text|text_image|image_text|text_file_image|multi_image|sequential_mixed>`
    #[test]
    #[ignore = "Live interactive test against an explicitly targeted real window HWND"]
    fn live_paste_harness() {
        let hwnd_raw: isize = std::env::var("RUSTCLIP_LIVE_TEST_HWND")
            .expect("RUSTCLIP_LIVE_TEST_HWND must be set")
            .parse()
            .expect("invalid HWND");
        let scenario = std::env::var("RUSTCLIP_LIVE_TEST_SCENARIO")
            .unwrap_or_else(|_| "text_file_image".into());
        let stealth = std::env::var("RUSTCLIP_LIVE_TEST_STEALTH")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let hwnd = windows::Win32::Foundation::HWND(hwnd_raw as *mut _);
        let src = clip_win32::process::inspect_hwnd_source(hwnd)
            .expect("target HWND could not be inspected");
        let target = WindowSnapshot {
            hwnd_raw,
            pid: src.pid,
            process_name: src.process_name.clone(),
            window_class: src.window_class.clone(),
            window_title: src.window_title.clone(),
            is_elevated: src.is_elevated,
        };
        println!(
            "LIVE_HARNESS target: hwnd={} pid={} proc={} class={} title={:?} scenario={} stealth={}",
            target.hwnd_raw,
            target.pid,
            target.process_name,
            target.window_class,
            target.window_title,
            scenario,
            stealth
        );

        let dir = tempdir().unwrap();
        let engine = CoreEngine::open(dir.path()).unwrap();
        engine.update_config(|c| c.stealth_paste = stealth);

        let t1 = engine
            .handle_captured_clipboard(text_capture("RustClip实测第一段：文本合并", 101))
            .unwrap()
            .unwrap();
        let t2 = engine
            .handle_captured_clipboard(text_capture("RustClip实测第二段：顺序验证", 102))
            .unwrap()
            .unwrap();
        let t3 = engine
            .handle_captured_clipboard(text_capture("RustClip实测第三段：结尾收口", 103))
            .unwrap()
            .unwrap();
        let img1 = engine
            .handle_captured_clipboard(image_capture(
                make_test_png(235, 72, 62, 160, 100),
                160,
                100,
                104,
            ))
            .unwrap()
            .unwrap();
        let img2_path = dir.path().join("rustclip_test_blue.png");
        fs::write(&img2_path, make_test_png(48, 132, 245, 160, 100)).unwrap();
        let img2_file = engine
            .handle_captured_clipboard(file_capture(vec![
                img2_path.to_string_lossy().into_owned(),
            ]))
            .unwrap()
            .unwrap();
        let note_path = dir.path().join("rustclip_demo_note.txt");
        fs::write(&note_path, "RustClip mixed file paste verification payload.\n").unwrap();
        let file1 = engine
            .handle_captured_clipboard(file_capture(vec![
                note_path.to_string_lossy().into_owned(),
            ]))
            .unwrap()
            .unwrap();

        let started = Instant::now();
        match scenario.as_str() {
            "pure_text" => {
                let res = engine
                    .merge_and_paste_items(&[t1.id, t2.id, t3.id], "\n", false, None, Some(&target), false)
                    .unwrap();
                println!("RESULT pure_text ({:?}): {:?}", started.elapsed(), res);
            }
            "text_image" => {
                let res = engine
                    .merge_and_paste_items(&[t1.id, img1.id], "\n", false, None, Some(&target), false)
                    .unwrap();
                println!("RESULT text_image ({:?}): {:?}", started.elapsed(), res);
            }
            "image_text" => {
                let res = engine
                    .merge_and_paste_items(&[img1.id, t2.id], "\n", false, None, Some(&target), false)
                    .unwrap();
                println!("RESULT image_text ({:?}): {:?}", started.elapsed(), res);
            }
            "text_file_image" => {
                let res = engine
                    .merge_and_paste_items(
                        &[t1.id, file1.id, img1.id, t3.id],
                        "\n",
                        false,
                        None,
                        Some(&target),
                        false,
                    )
                    .unwrap();
                println!("RESULT text_file_image ({:?}): {:?}", started.elapsed(), res);
            }
            "multi_image" => {
                let res = engine
                    .paste_image_batch(&[img1.id, img2_file.id], Some(&target))
                    .unwrap();
                println!("RESULT multi_image ({:?}): {:?}", started.elapsed(), res);
            }
            "sequential_mixed" => {
                let n = engine
                    .start_sequential_paste(&[t1.id, img1.id, file1.id, t3.id])
                    .unwrap();
                println!("SEQUENTIAL_START count={n}");
                for step in 1..=n {
                    let out = engine.pop_and_paste_stack(Some(&target)).unwrap();
                    println!("SEQUENTIAL_STEP {step}/{n}: {:?}", out);
                    std::thread::sleep(Duration::from_millis(550));
                }
            }
            other => panic!("unknown scenario: {other}"),
        }
        // Keep temp files alive briefly while the target app finishes reading CF_HDROP.
        std::thread::sleep(Duration::from_millis(900));
    }

    #[test]
    fn file_items_paste_and_transform_original_absolute_paths() {
        let dir = tempdir().unwrap();
        let engine =
            CoreEngine::open_with_driver(dir.path(), None, Arc::new(DummyPasteDriver)).unwrap();

        // Multi-file copy (like 9 Explorer files) whose preview_text is a summary ("... 等 9 个文件")
        let paths_9: Vec<String> = (1..=9)
            .map(|i| format!(r"E:\videos\2026-12-17 15-48-{i:02}.mp4"))
            .collect();
        let multi = engine
            .handle_captured_clipboard(file_capture(paths_9.clone()))
            .unwrap()
            .unwrap();
        assert!(multi.preview_text.contains("等 9 个文件"));

        // PlainText transform (`粘贴绝对路径` / Shift+Enter) must emit all 9 real paths, NOT preview_text!
        let plain_payloads = engine
            .build_writeback_payloads(&multi, Some(TransformKind::PlainText))
            .unwrap();
        assert_eq!(plain_payloads.len(), 1);
        assert_eq!(plain_payloads[0].kind, ClipboardFormatKind::PlainText);
        assert_eq!(
            String::from_utf8_lossy(&plain_payloads[0].bytes),
            paths_9.join("\n")
        );

        // QuotedPaths wraps each path (essential for filenames containing spaces)
        let quoted_payloads = engine
            .build_writeback_payloads(&multi, Some(TransformKind::QuotedPaths))
            .unwrap();
        assert!(
            String::from_utf8_lossy(&quoted_payloads[0].bytes)
                .starts_with(r#""E:\videos\2026-12-17 15-48-01.mp4""#)
        );

        // PathToWsl & PathToForwardSlash work cleanly across all lines
        let wsl_payloads = engine
            .build_writeback_payloads(&multi, Some(TransformKind::PathToWsl))
            .unwrap();
        assert!(
            String::from_utf8_lossy(&wsl_payloads[0].bytes)
                .starts_with("/mnt/e/videos/2026-12-17 15-48-01.mp4\n")
        );

        // Bulk >10 files (metadata stores only 3 file_entries, full list lives in "file" payload)
        let paths_12: Vec<String> = (1..=12)
            .map(|i| format!(r"D:\archive\batch {i:02}.mkv"))
            .collect();
        let bulk = engine
            .handle_captured_clipboard(file_capture(paths_12.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(bulk.file_entries.len(), 3);
        let bulk_plain = engine
            .build_writeback_payloads(&bulk, Some(TransformKind::PlainText))
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&bulk_plain[0].bytes),
            paths_12.join("\n")
        );

        // Merging multiple file cards collects & deduplicates all absolute paths cleanly
        let extra = engine
            .handle_captured_clipboard(file_capture(vec![
                r"E:\videos\2026-12-17 15-48-01.mp4".into(),
                r"E:\videos\extra clip.mp4".into(),
            ]))
            .unwrap()
            .unwrap();
        let (merged_paths, count, omitted) = engine
            .collect_merged_absolute_paths(&[multi.id, extra.id], "\n", true, false)
            .unwrap();
        assert_eq!(count, 10);
        assert_eq!(omitted, 1);
        assert!(merged_paths.ends_with(r"E:\videos\extra clip.mp4"));
    }
}
