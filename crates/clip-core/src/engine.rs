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
use parking_lot::{Mutex, RwLock};
use std::collections::{HashSet, VecDeque};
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
    Text { chars: usize, lines: usize, omitted_duplicates: usize },
    Files { count: usize },
    LongImage { width: u32, height: u32, count: usize },
    /// Heterogeneous or multi-phase paste delivered cleanly in ordered compatible phases.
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
pub enum PastePhaseKind { Text, ImageBitmap, Files }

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

/// Internal clipboard I/O seam so unit tests verify multi-phase payloads, busy retries,
/// and Stealth Paste restoration without mutating the desktop clipboard.
trait ClipboardIo: Send + Sync {
    fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>>;
    fn write_for_paste(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)>;
    fn restore_if_unchanged(&self, payloads: &[ClipboardPayload], expected_seq: u32) -> clip_win32::Result<bool>;
    fn materialize_pending(&self) -> clip_win32::Result<()>;
}

struct Win32ClipboardIo;
impl ClipboardIo for Win32ClipboardIo {
    fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>> { snapshot_clipboard_for_restore() }
    fn write_for_paste(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
        write_clipboard_for_paste(payloads, mark_internal, monitor_consumption)
    }
    fn restore_if_unchanged(&self, payloads: &[ClipboardPayload], expected_seq: u32) -> clip_win32::Result<bool> {
        restore_if_unchanged(payloads, expected_seq)
    }
    fn materialize_pending(&self) -> clip_win32::Result<()> { materialize_pending_paste_offer() }
}

/// Events pushed from `CoreEngine` to the GPUI UI layer (zero polling).
#[derive(Debug, Clone)]
pub enum CoreEvent {
    TogglePopup, ShowPopup, HidePopup, HistoryChanged,
    PasteStackChanged { len: usize },
    SyncAutoLogin { needs_desktop_prep: bool },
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

struct SnapshotJob { id: i64, paths: Vec<String>, settings: FileSnapshotConfig, generation: u64 }

#[derive(Debug, Clone)]
struct RecentSelfWrite {
    written_at: Instant,
    text_hash: Option<[u8; 32]>,
    file_paths_lower: Option<Vec<String>>,
    /// `(width, height, png_bytes_hash, decoded_rgba_pixel_hash)` catches re-encoded DIB/PNG echoes.
    image_sig: Option<(u32, u32, [u8; 32], Option<[u8; 32]>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritebackMode {
    /// Single static image files write as bitmap for non-file-manager apps, else `CF_HDROP`.
    Default,
    /// Always write image bitmap (`PNG` + `CF_DIB`), converting single image files via GDI+.
    ForceImageBitmap,
    /// Always write `CF_HDROP` file list for file items.
    ForceFileList,
}

fn plain_payload(bytes: Vec<u8>) -> ClipboardPayload {
    ClipboardPayload { kind: ClipboardFormatKind::PlainText, bytes }
}
fn file_list_payload(paths: &[String]) -> ClipboardPayload {
    ClipboardPayload { kind: ClipboardFormatKind::FileList, bytes: paths.join("\n").into_bytes() }
}
fn image_bitmap_phase(
    png: Vec<u8>,
    width: u32,
    height: u32,
    extra_file_paths: Option<Vec<String>>,
) -> PastePhase {
    PastePhase {
        kind: PastePhaseKind::ImageBitmap,
        payloads: vec![ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width, height }, bytes: png }],
        extra_file_paths,
    }
}
fn text_phase(text: String) -> PastePhase {
    PastePhase { kind: PastePhaseKind::Text, payloads: vec![plain_payload(text.into_bytes())], extra_file_paths: None }
}
fn file_list_phase(paths: Vec<String>, include_extra: bool) -> PastePhase {
    let payload = file_list_payload(&paths);
    PastePhase { kind: PastePhaseKind::Files, payloads: vec![payload], extra_file_paths: include_extra.then_some(paths) }
}
fn text_summary(text: &str, omitted_duplicates: usize) -> MergeResult {
    MergeResult::Text { chars: text.chars().count(), lines: text.lines().count().max(1), omitted_duplicates }
}
fn mixed_summary(phases: usize, text_chars: usize, images: usize, files: usize, omitted_duplicates: usize) -> MergeResult {
    MergeResult::Mixed { phases, delivered_phases: 0, text_chars, images, files, omitted_duplicates }
}
fn single_phase_plan(phase: PastePhase, summary: MergeResult) -> MergePlan {
    MergePlan { phases: vec![phase], summary, exports: Vec::new() }
}
fn payloads_contain_media(payloads: &[ClipboardPayload]) -> bool {
    payloads.iter().any(|p| matches!(p.kind, ClipboardFormatKind::ImagePng { .. } | ClipboardFormatKind::FileList))
}
fn is_external_win(win: &WindowSnapshot) -> bool {
    win.pid != 0 && win.pid != std::process::id()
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
    recent_self_writes: Mutex<VecDeque<RecentSelfWrite>>,
    auto_login: Mutex<Option<crate::auto_login::AutoLoginHandle>>,
    runtime: tokio::runtime::Runtime,
}

/// Holds live OS hooks/monitors so dropping it cleanly uninstalls everything.
pub struct LiveSystemServices {
    pub hotkey: HotkeyHook,
    pub clipboard: ClipboardMonitor,
}

impl CoreEngine {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Arc<Self>> {
        Self::open_with_driver(data_dir, Some(Arc::new(Win32DpapiProtector)), Arc::new(LocalPasteDriver))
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
            .worker_threads(2).thread_name("rust-clip-bg").enable_all().build()?;

        // One file reader, at most two waiting jobs; backpressure drops optional backups only.
        let (snapshots, pending) = bounded::<SnapshotJob>(2);
        let snapshot_generation = Arc::new(AtomicU64::new(0));
        let (generation, worker_store, events) = (snapshot_generation.clone(), store.clone(), event_tx.clone());
        std::thread::Builder::new().name("clip-file-backup".into()).spawn(move || {
            while let Ok(job) = pending.recv() {
                let active = || generation.load(Ordering::Acquire) == job.generation;
                if active() && worker_store.snapshot_files(job.id, &job.paths, job.settings, active).is_ok() {
                    let _ = events.try_send(CoreEvent::HistoryChanged);
                }
            }
        })?;

        Ok(Arc::new(Self {
            snapshots, snapshot_generation, data_dir, store, config: RwLock::new(config),
            paste_stack: PasteStack::new(), paste_driver, clipboard_io, event_tx, event_rx,
            ingest_counter: AtomicU64::new(0), last_external_target: RwLock::new(None),
            recent_self_writes: Mutex::new(VecDeque::with_capacity(12)),
            auto_login: Mutex::new(None),
            runtime,
        }))
    }

    /// Record the most recent external foreground window for global sequential paste fallback.
    pub fn set_last_external_target(&self, win: Option<WindowSnapshot>) {
        if let Some(w) = win.filter(is_external_win) { *self.last_external_target.write() = Some(w); }
    }
    pub fn last_external_target(&self) -> Option<WindowSnapshot> { self.last_external_target.read().clone() }

    fn resolve_hotkey_paste_target(&self) -> Option<WindowSnapshot> {
        if let Some(win) = clip_win32::process::capture_foreground_window().filter(is_external_win) {
            *self.last_external_target.write() = Some(win.clone());
            return Some(win);
        }
        self.emit(CoreEvent::HidePopup);
        std::thread::sleep(Duration::from_millis(25));
        self.last_external_target()
    }

    fn record_self_write_echo(&self, payloads: &[ClipboardPayload], extra_file_paths: Option<&[String]>) {
        let mut text_hash = None;
        let mut file_paths_lower = extra_file_paths.map(|ps| ps.iter().map(|p| p.to_ascii_lowercase()).collect());
        let mut image_sig = None;
        for p in payloads {
            match &p.kind {
                ClipboardFormatKind::PlainText => text_hash = Some(clip_store::blake3_bytes(&p.bytes)),
                ClipboardFormatKind::FileList => {
                    let list: Vec<String> = String::from_utf8_lossy(&p.bytes)
                        .lines().filter(|l| !l.trim().is_empty()).map(|l| l.to_ascii_lowercase()).collect();
                    if !list.is_empty() { file_paths_lower = Some(list); }
                }
                ClipboardFormatKind::ImagePng { width, height } => {
                    let (w, h) = if *width > 0 && *height > 0 { (*width, *height) }
                        else { clip_win32::dib::read_png_dimensions(&p.bytes).unwrap_or((0, 0)) };
                    let pixel_hash = ((w as u64) * (h as u64) <= 20_000_000)
                        .then(|| clip_win32::dib::decode_png_to_rgba(&p.bytes).ok().map(|(rgba, _, _)| clip_store::blake3_bytes(&rgba)))
                        .flatten();
                    image_sig = Some((w, h, clip_store::blake3_bytes(&p.bytes), pixel_hash));
                }
                _ => {}
            }
        }
        let mut ring = self.recent_self_writes.lock();
        if ring.len() >= 12 { ring.pop_front(); }
        ring.push_back(RecentSelfWrite { written_at: Instant::now(), text_hash, file_paths_lower, image_sig });
    }

    fn is_recent_self_write_echo(&self, captured: &CapturedClipboard) -> bool {
        const ECHO_WINDOW: Duration = Duration::from_millis(4000);
        // Snapshot under the lock and drop it before hashing or decoding PNGs.
        let recent: Vec<RecentSelfWrite> = {
            let mut ring = self.recent_self_writes.lock();
            while ring.front().is_some_and(|w| w.written_at.elapsed() > ECHO_WINDOW) { ring.pop_front(); }
            if ring.is_empty() { return false; }
            ring.iter().cloned().collect()
        };
        let cap_files: Option<Vec<String>> = (!captured.file_paths.is_empty() && recent.iter().any(|w| w.file_paths_lower.is_some()))
            .then(|| captured.file_paths.iter().map(|p| p.to_ascii_lowercase()).collect());
        let cap_img = recent.iter().any(|w| w.image_sig.is_some())
            .then(|| captured.image_png().map(|(png, w, h)| (png, w, h, clip_store::blake3_bytes(png))))
            .flatten();
        let cap_txt = (captured.file_paths.is_empty() && captured.image_png().is_none() && recent.iter().any(|w| w.text_hash.is_some()))
            .then(|| captured.plain_text().map(|t| clip_store::blake3_bytes(t.as_bytes()))).flatten();
        let mut decoded_px: Option<Option<[u8; 32]>> = None;
        recent.iter().rev().any(|last| {
            if cap_files.is_some() && cap_files == last.file_paths_lower { return true; }
            if let (Some((png, w, h, png_h)), Some((ew, eh, e_png, e_px))) = (cap_img, last.image_sig)
                && w == ew && h == eh
            {
                if png_h == e_png { return true; }
                if let Some(exp) = e_px {
                    let act = *decoded_px.get_or_insert_with(|| {
                        clip_win32::dib::decode_png_to_rgba(png).ok().map(|(rgba, _, _)| clip_store::blake3_bytes(&rgba))
                    });
                    if act == Some(exp) { return true; }
                }
            }
            cap_txt.is_some() && cap_txt == last.text_hash
        })
    }

    pub fn store(&self) -> &Arc<ClipStore> { &self.store }
    pub fn data_dir(&self) -> &Path { &self.data_dir }
    pub fn events(&self) -> &Receiver<CoreEvent> { &self.event_rx }
    pub fn emit(&self, ev: CoreEvent) { let _ = self.event_tx.try_send(ev); }
    pub fn config(&self) -> AppConfig { self.config.read().clone() }

    pub fn update_config(&self, f: impl FnOnce(&mut AppConfig)) {
        let cfg = {
            let mut g = self.config.write();
            let snap_key = |c: &AppConfig| (c.capture_paused, c.file_snapshot_enabled, c.file_snapshot_max_mb, c.file_snapshot_budget_mb);
            let prev = snap_key(&g);
            f(&mut g);
            if prev != snap_key(&g) { self.snapshot_generation.fetch_add(1, Ordering::AcqRel); }
            g.clone()
        };
        let _ = cfg.save(&self.data_dir);
    }

    fn sync_stack_state(&self) -> usize {
        let len = self.paste_stack.len();
        set_sequential_paste_armed(len > 0);
        self.emit(CoreEvent::PasteStackChanged { len });
        len
    }

    pub fn paste_stack_entries(&self) -> Vec<PasteStackEntry> { self.paste_stack.snapshot() }
    pub fn paste_stack_len(&self) -> usize { self.paste_stack.len() }
    pub fn remove_paste_entry(&self, index: usize) { self.paste_stack.remove_at(index); self.sync_stack_state(); }
    pub fn clear_paste_stack(&self) { self.paste_stack.clear(); self.sync_stack_state(); }
    pub fn enqueue_paste_stack(&self, item_id: i64, preview: String) {
        self.paste_stack.push(item_id, clip_store::auth_preview::redact(&preview).into_owned());
        self.sync_stack_state();
    }

    /// Arm a temporary on-demand sequential paste session from explicit multi-select IDs.
    pub fn start_sequential_paste(&self, item_ids: &[i64]) -> Result<usize> {
        let entries = item_ids.iter().filter_map(|&id| {
            let item = self.store.get_item(id).ok()?;
            let label = if item.kind == ItemKind::Files && item.file_entries.len() == 1 && !item.file_entries[0].file_name.is_empty() {
                item.file_entries[0].file_name.clone()
            } else {
                clip_store::auth_preview::redact(&item.preview_text).into_owned()
            };
            Some(PasteStackEntry { item_id: item.id, preview: label.chars().take(48).collect() })
        }).collect();
        self.paste_stack.replace_all(entries);
        let len = self.paste_stack.len();
        if len > 0 && self.config.read().stealth_paste {
            self.paste_stack.set_session_restore(self.clipboard_io.snapshot_for_restore());
        }
        Ok(self.sync_stack_state())
    }

    /// Start live Windows hotkey hook, clipboard listener, and Named Pipe control server.
    pub fn start_live_services(self: &Arc<Self>) -> Result<LiveSystemServices> {
        let cfg = self.config();
        let hotkey = HotkeyHook::start(cfg.intercept_win_v)?;
        let clipboard = ClipboardMonitor::start(DEFAULT_MAX_FORMAT_BYTES)?;
        clipboard.set_paused(cfg.capture_paused);

        let (hk_rx, engine_hk) = (hotkey.receiver().clone(), Arc::clone(self));
        std::thread::Builder::new().name("rust-clip-hk-bridge".into()).spawn(move || {
            while let Ok(ev) = hk_rx.recv() {
                match ev {
                    HotkeyEvent::TogglePopup => engine_hk.emit(CoreEvent::TogglePopup),
                    HotkeyEvent::OutsideClickDismiss => engine_hk.emit(CoreEvent::HidePopup),
                    HotkeyEvent::PasteStackPop => {
                        let target = engine_hk.resolve_hotkey_paste_target();
                        if let Err(e) = engine_hk.pop_and_paste_stack(target.as_ref()) {
                            engine_hk.emit(CoreEvent::Toast { message: format!("队列粘贴失败  {e}"), is_warning: true });
                        }
                    }
                }
            }
        })?;

        let (cb_rx, engine_cb) = (clipboard.receiver().clone(), Arc::clone(self));
        std::thread::Builder::new().name("rust-clip-cb-bridge".into()).spawn(move || {
            while let Ok(captured) = cb_rx.recv() {
                if let Err(e) = engine_cb.handle_captured_clipboard(captured) {
                    tracing::warn!(error = %e, "failed to ingest clipboard capture");
                }
            }
        })?;

        let engine_ipc = Arc::clone(self);
        self.runtime.spawn(async move {
            run_ipc_server(CONTROL_PIPE_NAME.to_string(), move |cmd| engine_ipc.handle_ipc_command(cmd)).await;
        });
        Ok(LiveSystemServices { hotkey, clipboard })
    }

    pub fn handle_ipc_command(&self, cmd: IpcCommand) -> IpcResponse {
        match cmd {
            IpcCommand::Ping => IpcResponse::ok("pong"),
            IpcCommand::ShowPopup => { self.emit(CoreEvent::ShowPopup); IpcResponse::ok("shown") }
            IpcCommand::HidePopup => { self.emit(CoreEvent::HidePopup); IpcResponse::ok("hidden") }
            IpcCommand::TogglePopup => { self.emit(CoreEvent::TogglePopup); IpcResponse::ok("toggled") }
            IpcCommand::Quit => { self.emit(CoreEvent::Quit); IpcResponse::ok("quitting") }
            IpcCommand::PasteStackPop => {
                let target = self.resolve_hotkey_paste_target();
                match self.pop_and_paste_stack(target.as_ref()) {
                    Ok(Some(_)) => IpcResponse::ok("popped"),
                    Ok(None) => IpcResponse::ok("stack_empty"),
                    Err(e) => IpcResponse::err(e.to_string()),
                }
            }
            IpcCommand::AutoLoginStatus => {
                let data = match self.auto_login_status() {
                    Some(st) => serde_json::json!({ "has_session": true, "status": st }),
                    None => serde_json::json!({ "has_session": false, "status": serde_json::Value::Null }),
                };
                IpcResponse { ok: true, message: "ok".into(), data: Some(data) }
            }
            IpcCommand::StartCodexSwitch { account, browser_mode, auto_submit, window_corner } => {
                match self.start_codex_switch(
                    account.as_deref(),
                    browser_mode.as_deref(),
                    auto_submit,
                    window_corner.as_deref(),
                ) {
                    Ok(data) => IpcResponse { ok: true, message: "started".into(), data: Some(data) },
                    Err(e) => IpcResponse::err(e),
                }
            }
            IpcCommand::CancelCodexSwitch => {
                let cancelled = self.cancel_auto_login();
                IpcResponse {
                    ok: true,
                    message: if cancelled { "cancelled" } else { "idle" }.into(),
                    data: Some(serde_json::json!({ "cancelled": cancelled })),
                }
            }
            IpcCommand::Status => {
                let (stats, cfg) = (self.store.stats().unwrap_or_default(), self.config());
                let acct = clip_win32::clipboard::accounts_active();
                IpcResponse {
                    ok: true,
                    message: "running".into(),
                    data: Some(serde_json::json!({
                        "stats": stats, "intercept_win_v": cfg.intercept_win_v,
                        "capture_paused": cfg.capture_paused || acct, "accounts_active": acct,
                        "file_snapshot_enabled": cfg.file_snapshot_enabled,
                        "file_snapshot_max_mb": cfg.file_snapshot_max_mb,
                        "file_snapshot_budget_mb": cfg.file_snapshot_budget_mb,
                        "paste_stack_mode": cfg.paste_stack_mode, "paste_stack_len": self.paste_stack.len(),
                        "stealth_paste": cfg.stealth_paste, "mcp_enabled": cfg.mcp_enabled,
                        "mcp_allow_account_switch": cfg.mcp_allow_account_switch,
                        "auto_login_window_corner": cfg.auto_login_window_corner,
                        "auto_login_active": self.auto_login_status().is_some_and(|s| s.active),
                    })),
                }
            }
        }
    }

    pub fn set_auto_login_handle(&self, handle: Option<crate::auto_login::AutoLoginHandle>) {
        *self.auto_login.lock() = handle;
    }

    pub fn auto_login_handle(&self) -> Option<crate::auto_login::AutoLoginHandle> {
        self.auto_login.lock().clone()
    }

    pub fn auto_login_status(&self) -> Option<crate::auto_login::AutoLoginStatus> {
        self.auto_login.lock().as_ref().map(|h| h.status())
    }

    pub fn cancel_auto_login(&self) -> bool {
        let prev = self.auto_login.lock().take();
        if let Some(h) = prev {
            h.cancel();
            self.emit(CoreEvent::SyncAutoLogin { needs_desktop_prep: false });
            true
        } else {
            false
        }
    }

    /// Match a Codex quota card against an `AccountEntry` without exposing secrets.
    pub fn find_codex_entry_matches(
        items: &[crate::accounts::AccountEntry],
        card: &crate::quota_plugins::QuotaAccountCard,
    ) -> Option<usize> {
        let belongs_codex = |e: &crate::accounts::AccountEntry| -> bool {
            let site_l = e.site.to_ascii_lowercase();
            e.provider.eq_ignore_ascii_case("Codex")
                || e.site.eq_ignore_ascii_case("Codex")
                || site_l.contains("openai")
                || site_l.contains("chatgpt")
        };
        items.iter().position(|e| belongs_codex(e) && e.user.eq_ignore_ascii_case(&card.email)).or_else(|| {
            items.iter().position(|e| {
                belongs_codex(e)
                    && (e.alias.eq_ignore_ascii_case(&card.display_name)
                        || e.user.split('@').next().is_some_and(|l| l.eq_ignore_ascii_case(&card.display_name)))
            })
        })
    }

    /// Trigger anti-bot-safe Codex auto-switch using the encrypted vault purely in-memory.
    /// Credentials never cross IPC or MCP boundaries.
    pub fn start_codex_switch(
        &self,
        account: Option<&str>,
        browser_mode: Option<&str>,
        auto_submit: Option<bool>,
        window_corner: Option<&str>,
    ) -> std::result::Result<serde_json::Value, String> {
        use crate::accounts::AccountsVault;
        use crate::auto_login::{
            AutoLoginRequest, LoginBrowserMode, LoginWindowCorner, find_browser_kind,
            is_allowed_openai_oauth_url, set_login_window_corner, start_auto_login,
        };
        use crate::quota_plugins::{QuotaAccountCard, load_quota_dashboard};

        let cfg = self.config();
        let corner = window_corner
            .and_then(LoginWindowCorner::from_config_str)
            .or_else(|| LoginWindowCorner::from_config_str(&cfg.auto_login_window_corner))
            .unwrap_or(LoginWindowCorner::TopRight);
        set_login_window_corner(corner);

        let mode = browser_mode
            .and_then(LoginBrowserMode::from_config_str)
            .or_else(|| LoginBrowserMode::from_config_str(&cfg.auto_login_browser))
            .unwrap_or_else(|| {
                if find_browser_kind(crate::auto_login::BrowserKind::Chrome).is_some() {
                    LoginBrowserMode::ChromeProfile
                } else {
                    LoginBrowserMode::EdgeInPrivate
                }
            });

        let qdir = AccountsVault::quota_dir(&self.data_dir);
        let dash = load_quota_dashboard(&qdir);
        let panel = dash
            .panels
            .iter()
            .find(|p| p.plugin_id == "codex" || p.provider.eq_ignore_ascii_case("Codex"))
            .ok_or_else(|| "未找到 Codex 额度面板".to_string())?;

        let mut vault = AccountsVault::new(&AccountsVault::open_dir(&self.data_dir))
            .map_err(|e| format!("初始化账号库失败：{e}"))?;
        vault.auto_open().map_err(|e| format!("自动打开账号库失败：{e}"))?;

        let all_cards: Vec<&QuotaAccountCard> = panel
            .active_accounts
            .iter()
            .chain(panel.limited_accounts.iter())
            .collect();

        let wanted_raw = account.map(str::trim).unwrap_or("");
        let card: &QuotaAccountCard = if wanted_raw.is_empty() || wanted_raw.eq_ignore_ascii_case("recommended") {
            panel
                .recommended
                .as_deref()
                .and_then(|rec| {
                    panel.active_accounts.iter().find(|c| {
                        (c.display_name.eq_ignore_ascii_case(rec) || c.email.eq_ignore_ascii_case(rec))
                            && Self::find_codex_entry_matches(&vault.items, c)
                                .is_some_and(|i| !vault.items[i].password.is_empty())
                    })
                })
                .or_else(|| {
                    panel.active_accounts.iter().find(|c| {
                        !c.is_current
                            && c.win_5h.as_ref().is_some_and(|w| w.remaining_pct > 0.5)
                            && c.win_1w.as_ref().is_none_or(|w| w.remaining_pct > 0.5)
                            && Self::find_codex_entry_matches(&vault.items, c)
                                .is_some_and(|i| !vault.items[i].password.is_empty())
                    })
                })
                .ok_or_else(|| "当前没有可自动切号的可用 Codex 账号".to_string())?
        } else {
            let needle = wanted_raw.to_ascii_lowercase();
            all_cards
                .iter()
                .copied()
                .find(|c| c.display_name.eq_ignore_ascii_case(wanted_raw) || c.email.eq_ignore_ascii_case(wanted_raw))
                .or_else(|| {
                    all_cards.iter().copied().find(|c| {
                        c.display_name.to_ascii_lowercase().contains(&needle)
                            || c.email.to_ascii_lowercase().contains(&needle)
                    })
                })
                .ok_or_else(|| format!("未在 Codex 额度列表中找到账号：{wanted_raw}"))?
        };

        let idx = Self::find_codex_entry_matches(&vault.items, card)
            .ok_or_else(|| format!("账号 {} 尚未绑定到本机账号库", card.display_name))?;
        let entry = &vault.items[idx];
        if entry.password.is_empty() {
            return Err(format!("账号 {} 未保存密码，无法自动切号", card.display_name));
        }

        let clip_url = clip_win32::clipboard::read_clipboard_plain_text_raw(256 * 1024)
            .ok()
            .flatten()
            .map(|s| s.trim().trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>')).trim().to_string())
            .unwrap_or_default();
        let oauth_url = is_allowed_openai_oauth_url(&clip_url).then_some(clip_url);
        let needs_desktop_prep = oauth_url.is_none();
        let profile_dir = mode
            .is_persistent()
            .then(|| crate::auto_login::account_login_profile_dir(&self.data_dir, &entry.user))
            .flatten();
        let submit = auto_submit.unwrap_or(true);
        let display_label = format!("Codex · {}", card.display_name);

        let req = AutoLoginRequest {
            oauth_url,
            account_label: display_label.clone(),
            email: entry.user.clone(),
            password: entry.password.clone(),
            totp_secret: entry.second.clone(),
            email_otp_link: entry.extra_link.clone(),
            auto_submit: submit,
            browser_mode: Some(mode),
            profile_dir,
        };
        drop(vault); // Immediately zero vaulted credentials before starting thread.

        if let Some(prev) = self.auto_login.lock().take() {
            prev.cancel();
        }
        let handle = start_auto_login(req).map_err(|e| format!("无法启动自动切号：{e}"))?;
        let init_status = handle.status();
        *self.auto_login.lock() = Some(handle);
        self.emit(CoreEvent::SyncAutoLogin { needs_desktop_prep });

        Ok(serde_json::json!({
            "account_label": display_label,
            "account": card.display_name,
            "browser_mode": mode.config_key(),
            "window_corner": corner.config_key(),
            "auto_submit": submit,
            "needs_desktop_prep": needs_desktop_prep,
            "status": init_status,
        }))
    }

    /// Process a captured clipboard snapshot through privacy firewall, dedup, hybrid storage, and backups.
    pub fn handle_captured_clipboard(self: &Arc<Self>, captured: CapturedClipboard) -> Result<Option<ClipItem>> {
        let generation = self.snapshot_generation.load(Ordering::Acquire);
        let cfg = self.config();
        if cfg.capture_paused || captured.privacy.should_skip_history() || captured.is_empty() {
            return Ok(None);
        }
        if captured.source_app.as_ref().is_some_and(|a| cfg.is_app_blacklisted(&a.process_name)) {
            tracing::debug!(app = ?captured.source_app.as_ref().map(|a| &a.process_name), "skipped blacklisted app");
            return Ok(None);
        }
        if self.is_recent_self_write_echo(&captured) {
            tracing::debug!("suppressed duplicate clipboard echo of recent RustClip write");
            return Ok(None);
        }
        if cfg.skip_detected_secrets && captured.plain_text().is_some_and(looks_like_secret) {
            tracing::debug!("skipped detected secret per skip_detected_secrets config");
            return Ok(None);
        }

        let has_files = !captured.file_paths.is_empty();
        let has_rich = captured.payloads.iter().any(|p| matches!(p.kind, ClipboardFormatKind::Html | ClipboardFormatKind::Rtf));
        let (kind, preview_text) = if has_files {
            let summary = if captured.file_paths.len() == 1 {
                captured.file_paths[0].clone()
            } else {
                let first = Path::new(&captured.file_paths[0]).file_name().and_then(|n| n.to_str()).unwrap_or(&captured.file_paths[0]);
                format!("{first} 等 {} 个文件", captured.file_paths.len())
            };
            (ItemKind::Files, summary)
        } else if let Some((_, w, h)) = captured.image_png().filter(|_| captured.plain_text().is_none()) {
            (ItemKind::Image, format!("[图片 {w}×{h}]"))
        } else if has_rich {
            (ItemKind::RichText, captured.plain_text().map(str::to_string).unwrap_or_else(|| "[富文本内容]".into()))
        } else if let Some(txt) = captured.plain_text() {
            (ItemKind::Text, txt.to_string())
        } else if let Some((_, w, h)) = captured.image_png() {
            (ItemKind::Image, format!("[图片 {w}×{h}]"))
        } else {
            return Ok(None);
        };

        let payloads = captured.payloads.into_iter().map(|p| {
            let (width, height) = match p.kind {
                ClipboardFormatKind::ImagePng { width, height } => (Some(width), Some(height)),
                _ => (None, None),
            };
            NewPayloadInput { format_kind: p.kind.tag().to_string(), bytes: p.bytes, width, height }
        }).collect();

        // No filesystem access during capture, even for a disconnected share.
        let bulk = captured.file_paths.len() > FileSnapshotConfig::default().max_files_per_copy;
        let initial_files = captured.file_paths.iter()
            .take(if bulk { 3 } else { usize::MAX })
            .map(|p| clip_store::snapshot::path_entry(p)).collect();

        let (item, was_dup) = self.store.ingest(IngestItemRequest {
            kind, preview_text,
            source_app: captured.source_app.as_ref().map(|a| a.process_name.clone()),
            source_path: captured.source_app.as_ref().and_then(|a| a.process_path.clone()),
            window_title: captured.source_app.as_ref().map(|a| a.window_title.clone()),
            payloads, file_entries: initial_files, pinned: false, group_name: None,
            tags: Vec::new(), hotkey_slot: None, encrypt_in_vault: false, expires_at: None,
        })?;
        self.emit(CoreEvent::HistoryChanged);

        if !was_dup && has_files && !bulk && cfg.file_snapshot_enabled {
            let settings = FileSnapshotConfig {
                max_single_file_bytes: cfg.file_snapshot_max_mb.min(30) << 20,
                budget_bytes: cfg.file_snapshot_budget_mb.saturating_mul(1 << 20),
                ..Default::default()
            };
            let _ = self.snapshots.try_send(SnapshotJob { id: item.id, paths: captured.file_paths, settings, generation });
        }

        if (self.ingest_counter.fetch_add(1, Ordering::Relaxed) + 1) % 50 == 0 {
            let (store, policy) = (Arc::clone(&self.store), cfg.retention_policy());
            self.runtime.spawn_blocking(move || {
                if store.enforce_retention(policy).is_ok_and(|n| n > 0) { let _ = store.gc_cas(); }
            });
        }
        Ok(Some(item))
    }

    pub fn paste_item(
        &self,
        item_id: i64,
        target: Option<&WindowSnapshot>,
        transform: Option<TransformKind>,
        stealth_override: Option<bool>,
    ) -> Result<PasteOutcome> {
        self.paste_item_with_mode(item_id, target, transform, stealth_override, WritebackMode::Default)
    }

    fn write_clipboard_with_retry(
        &self,
        payloads: &[ClipboardPayload],
        mark_internal: bool,
        monitor_consumption: bool,
    ) -> Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
        let mut attempt = 0u8;
        loop {
            match self.clipboard_io.write_for_paste(payloads, mark_internal, monitor_consumption) {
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
        let media_floor = if is_media {
            target.map(|w| classify_target_app(&w.process_name, &w.window_class))
                .unwrap_or_else(default_generic_profile).min_stealth_restore_media_ms
        } else { 0 };
        let delay = Duration::from_millis(self.config.read().stealth_restore_delay_ms.max(media_floor));
        let io = Arc::clone(&self.clipboard_io);
        if !self.paste_driver.is_live_os_driver() {
            let _ = io.restore_if_unchanged(&orig, written_seq);
            return;
        }
        self.runtime.spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = tokio::task::spawn_blocking(move || { let _ = io.restore_if_unchanged(&orig, written_seq); }).await;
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
        let use_stealth = stealth_override.unwrap_or_else(|| self.config.read().stealth_paste);
        let prev_clipboard = (use_stealth && target.is_some()).then(|| self.clipboard_io.snapshot_for_restore()).flatten();
        let payloads = self.build_writeback_payloads_for(&item, transform, target, mode)?;
        if payloads.is_empty() {
            return Err(CoreError::Other("条目无可用回写内容（源文件可能已删除且未开启快照）".into()));
        }
        let is_media = payloads_contain_media(&payloads);
        let extra_paths = (item.kind == ItemKind::Files && transform.is_none()).then(|| self.item_absolute_paths(&item));
        self.record_self_write_echo(&payloads, extra_paths.as_deref());
        let (written_seq, _) = self.write_clipboard_with_retry(&payloads, true, false)?;
        let _ = self.store.bump_use_count(item_id);

        let outcome = match target {
            Some(win) => self.paste_driver.restore_and_paste(win, None)?,
            None => PasteOutcome::ClipboardWriteOnly,
        };
        if let Some(orig) = prev_clipboard && matches!(outcome, PasteOutcome::Pasted { .. }) {
            self.schedule_stealth_restore(orig, written_seq, target, is_media);
        }
        if let PasteOutcome::CopiedOnlyElevatedTarget { ref process_name } = outcome {
            self.emit(CoreEvent::Toast {
                message: format!("已复制（目标 {process_name} 为管理员窗口，请按 Ctrl+V 手动粘贴）"),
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
        Ok(self.paste_item_internal(item_id, target, transform, stealth_override, mode)?.0)
    }

    /// Expand a dynamic snippet (`{{date}}`, `{{uuid}}`, `{{clipboard}}`) and paste it.
    pub fn paste_snippet(&self, snippet: &SnippetRecord, target: Option<&WindowSnapshot>) -> Result<PasteOutcome> {
        let current_clip = clip_win32::clipboard::read_current_clipboard(1024 * 1024)
            .ok().flatten().and_then(|c| c.plain_text().map(str::to_string));
        let expanded = expand_snippet_variables(&snippet.template, current_clip.as_deref());
        self.record_self_write_echo(&[plain_payload(expanded.as_bytes().to_vec())], None);
        write_plain_text(&expanded, true)?;
        Ok(match target {
            Some(win) => self.paste_driver.restore_and_paste(win, None)?,
            None => PasteOutcome::ClipboardWriteOnly,
        })
    }

    /// Pop the head of the FIFO Paste Stack and paste into `target`, preserving head on error
    /// and keeping the pre-session Stealth Paste snapshot across rapid sequential pops.
    pub fn pop_and_paste_stack(&self, target: Option<&WindowSnapshot>) -> Result<Option<PasteOutcome>> {
        let cfg = self.config();
        if cfg.stealth_paste && target.is_some() && self.paste_stack.session_restore().is_none() {
            self.paste_stack.set_session_restore(self.clipboard_io.snapshot_for_restore());
        }
        let Some(((outcome, written_seq, is_media), remaining)) = self.paste_stack.try_consume_with_remaining(|e| {
            self.paste_item_internal(e.item_id, target, None, Some(false), WritebackMode::Default)
        })? else {
            self.emit(CoreEvent::Toast { message: "队列已为空".into(), is_warning: false });
            return Ok(None);
        };
        set_sequential_paste_armed(remaining > 0);
        self.emit(CoreEvent::PasteStackChanged { len: remaining });

        if cfg.stealth_paste && matches!(outcome, PasteOutcome::Pasted { .. }) {
            let restore = if remaining == 0 { self.paste_stack.take_session_restore() } else { self.paste_stack.session_restore() };
            if let Some(orig) = restore { self.schedule_stealth_restore(orig, written_seq, target, is_media); }
        } else if remaining == 0 {
            let _ = self.paste_stack.take_session_restore();
        }
        match &outcome {
            PasteOutcome::Pasted { .. } => self.emit(CoreEvent::Toast {
                message: if remaining == 0 { "已粘贴最后一项，依次粘贴已完成".into() }
                    else { format!("已依次粘贴（剩余 {remaining} 项 · Ctrl+Shift+Alt+V 下一项）") },
                is_warning: false,
            }),
            PasteOutcome::ClipboardWriteOnly => self.emit(CoreEvent::Toast {
                message: if target.is_some() { format!("已写入剪贴板但未能切回目标窗口，请按 Ctrl+V（剩余 {remaining} 项）") }
                    else { format!("已写入下一项，请按 Ctrl+V（剩余 {remaining} 项）") },
                is_warning: target.is_some(),
            }),
            PasteOutcome::CopiedOnlyElevatedTarget { .. } => {}
        }
        Ok(Some(outcome))
    }

    fn resolve_items(&self, item_ids: &[i64]) -> Result<Vec<ClipItem>> {
        let items: Vec<_> = item_ids.iter().filter_map(|&id| self.store.get_item(id).ok()).collect();
        if items.is_empty() { return Err(CoreError::Other("未选中可合并的记录".into())); }
        Ok(items)
    }

    fn merge_unique_file_paths(&self, items: &[ClipItem]) -> Result<Vec<String>> {
        let (mut out, mut seen) = (Vec::new(), HashSet::new());
        for it in items {
            for p in self.resolve_merge_file_paths(it)? {
                if seen.insert(p.to_ascii_lowercase()) { out.push(p); }
            }
        }
        if out.is_empty() { return Err(CoreError::Other("所选文件记录无可用路径".into())); }
        Ok(out)
    }

    /// Build merged text preview from ordered item IDs (on demand, zero background cost).
    pub fn build_merged_text(&self, item_ids: &[i64], separator: &str, dedup: bool) -> Result<(String, usize)> {
        let (mut parts, mut seen, mut omitted) = (Vec::with_capacity(item_ids.len()), HashSet::<[u8; 32]>::new(), 0usize);
        for &id in item_ids {
            let Ok(item) = self.store.get_item(id) else { continue; };
            let piece = match item.kind {
                ItemKind::Image => continue,
                ItemKind::Files => {
                    let paths = self.resolve_merge_file_paths(&item)?;
                    if paths.is_empty() { item.preview_text.clone() } else { paths.join("\n") }
                }
                _ => self.load_item_text(&item)?,
            };
            if dedup && !seen.insert(clip_store::blake3_bytes(piece.as_bytes())) { omitted += 1; continue; }
            parts.push(piece);
        }
        Ok((parts.join(separator), omitted))
    }

    fn resolve_merge_file_paths(&self, item: &ClipItem) -> Result<Vec<String>> {
        if item.meta.bulk_count == 0 && item.file_entries.iter().any(|f| f.snapshotted) {
            let paths = self.store.resolve_item_files(item)?;
            if !paths.is_empty() { return Ok(paths.into_iter().map(|p| p.to_string_lossy().into_owned()).collect()); }
        }
        let orig = self.store.original_paths(item)?;
        if !orig.is_empty() { return Ok(orig); }
        Ok(item.file_entries.iter().map(|f| f.original_path.clone()).collect())
    }

    /// Build merged clipboard payloads from ordered item IDs (all files -> CF_HDROP,
    /// all images -> stitched long PNG, text/mixed -> joined plain text).
    pub fn build_merged_payloads(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<&str>,
    ) -> Result<(Vec<ClipboardPayload>, MergeResult)> {
        if let Some(custom) = text_override {
            return Ok((vec![plain_payload(custom.as_bytes().to_vec())], text_summary(custom, 0)));
        }
        let items = self.resolve_items(item_ids)?;
        if items.iter().all(|it| it.kind == ItemKind::Files) {
            let merged_paths = self.merge_unique_file_paths(&items)?;
            return Ok((vec![file_list_payload(&merged_paths)], MergeResult::Files { count: merged_paths.len() }));
        }
        if items.iter().all(|it| it.kind == ItemKind::Image) {
            let o = self.compose_long_image(item_ids, clip_win32::longshot::Mode::Smart, false)?;
            return Ok((
                vec![ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width: o.width, height: o.height }, bytes: o.png }],
                MergeResult::LongImage { width: o.width, height: o.height, count: o.pages },
            ));
        }
        let (merged, omitted) = self.build_merged_text(item_ids, separator, dedup)?;
        if merged.is_empty() {
            return Err(CoreError::Other("所选记录没有可合并的文本内容，图片与文字混选请使用「依次粘贴」".into()));
        }
        let summary = text_summary(&merged, omitted);
        Ok((vec![plain_payload(merged.into_bytes())], summary))
    }

    /// Build an ordered, target-aware delivery plan for any multi-select combination.
    pub fn build_merge_plan(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<&str>,
        target: Option<&WindowSnapshot>,
    ) -> Result<MergePlan> {
        if let Some(custom) = text_override {
            return Ok(single_phase_plan(text_phase(custom.to_owned()), text_summary(custom, 0)));
        }
        let items = self.resolve_items(item_ids)?;
        let profile = target.map(|w| classify_target_app(&w.process_name, &w.window_class))
            .unwrap_or_else(default_generic_profile);

        if items.iter().all(|it| matches!(it.kind, ItemKind::Text | ItemKind::RichText | ItemKind::Snippet)) {
            let (merged, omitted) = self.build_merged_text(item_ids, separator, dedup)?;
            if merged.is_empty() { return Err(CoreError::Other("所选记录没有可合并的文本内容".into())); }
            let summary = text_summary(&merged, omitted);
            return Ok(single_phase_plan(text_phase(merged), summary));
        }
        if items.iter().all(|it| it.kind == ItemKind::Files) {
            let merged_paths = self.merge_unique_file_paths(&items)?;
            let count = merged_paths.len();
            return Ok(single_phase_plan(file_list_phase(merged_paths, true), MergeResult::Files { count }));
        }
        if items.iter().all(|it| it.kind == ItemKind::Image) {
            let o = self.compose_long_image(item_ids, clip_win32::longshot::Mode::Smart, false)?;
            return Ok(single_phase_plan(
                image_bitmap_phase(o.png, o.width, o.height, None),
                MergeResult::LongImage { width: o.width, height: o.height, count: o.pages },
            ));
        }

        // Heterogeneous selection: decompose into ordered compatible phases.
        let (mut phases, mut exports) = (Vec::new(), Vec::new());
        let (mut pending_texts, mut pending_files) = (Vec::<String>::new(), Vec::<String>::new());
        let (mut seen_texts, mut seen_files) = (HashSet::<[u8; 32]>::new(), HashSet::new());
        let (mut omitted, mut text_chars, mut images, mut files) = (0usize, 0usize, 0usize, 0usize);
        let (mut emitted_text, mut prev_ended_sep) = (false, false);

        macro_rules! flush_texts {
            () => {
                if !pending_texts.is_empty() {
                    let raw = pending_texts.join(separator);
                    pending_texts.clear();
                    if !raw.is_empty() {
                        text_chars += raw.chars().count();
                        let sep_ok = emitted_text && !separator.is_empty() && !prev_ended_sep && !raw.starts_with(separator);
                        let text = if sep_ok { format!("{separator}{raw}") } else { raw };
                        emitted_text = true;
                        prev_ended_sep = !separator.is_empty() && text.ends_with(separator);
                        phases.push(text_phase(text));
                    }
                }
            };
        }
        macro_rules! flush_files {
            () => {
                if !pending_files.is_empty() {
                    phases.push(file_list_phase(std::mem::take(&mut pending_files), true));
                }
            };
        }

        for (index, item) in items.iter().enumerate() {
            match item.kind {
                ItemKind::Text | ItemKind::RichText | ItemKind::Snippet => {
                    flush_files!();
                    let piece = self.load_item_text(item)?;
                    if dedup && !seen_texts.insert(clip_store::blake3_bytes(piece.as_bytes())) { omitted += 1; continue; }
                    pending_texts.push(piece);
                }
                ItemKind::Image => {
                    flush_texts!();
                    images += 1;
                    if profile.kind == TargetAppKind::FileManager {
                        let (path, export) = self.export_image_item_temp_png(item, index)?;
                        exports.push(export);
                        pending_files.push(path);
                    } else {
                        flush_files!();
                        let (png, w, h) = self.load_item_preview_png(item, None)?
                            .ok_or_else(|| CoreError::Other("所选图片数据不可用".into()))?;
                        phases.push(image_bitmap_phase(png, w, h, None));
                    }
                }
                ItemKind::Files => {
                    flush_texts!();
                    let want_bitmap = profile.single_image_file_as_bitmap
                        && Self::is_single_image_file(item)
                        && clip_win32::dib::is_static_image_ext(Path::new(&item.file_entries[0].file_name));
                    if want_bitmap
                        && let Some(path) = self.resolve_single_image_file_path(item)
                        && let Ok((png, w, h)) = clip_win32::dib::load_image_file_as_png(&path, None)
                    {
                        flush_files!();
                        phases.push(image_bitmap_phase(png, w, h, Some(vec![path.to_string_lossy().into_owned()])));
                        images += 1;
                        continue;
                    }
                    for p in self.resolve_merge_file_paths(item)? {
                        if seen_files.insert(p.to_ascii_lowercase()) { pending_files.push(p); files += 1; }
                    }
                }
            }
        }
        flush_texts!();
        flush_files!();
        let _ = (emitted_text, prev_ended_sep);

        // In QQ/TIM, CF_HDROP opens a modal overlay that traps later Ctrl+V; send Files last.
        if profile.kind == TargetAppKind::Qq && phases.iter().any(|p| p.kind == PastePhaseKind::Files) {
            let (file_phases, mut inline): (Vec<_>, Vec<_>) = phases.into_iter().partition(|p| p.kind == PastePhaseKind::Files);
            inline.extend(file_phases);
            phases = inline;
        }
        if phases.is_empty() { return Err(CoreError::Other("所选记录没有可用的粘贴内容".into())); }
        let count = phases.len();
        Ok(MergePlan { phases, summary: mixed_summary(count, text_chars, images, files, omitted), exports })
    }

    pub fn merge_and_paste_items(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        text_override: Option<String>,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<(MergeResult, PasteOutcome)> {
        let plan = self.build_merge_plan(item_ids, separator, dedup, text_override.as_deref(), if copy_only { None } else { target })?;
        self.deliver_paste_plan(plan, target, copy_only)
    }

    pub fn compose_long_image(
        &self,
        ids: &[i64],
        mode: clip_win32::longshot::Mode,
        gap: bool,
    ) -> Result<clip_win32::longshot::Output> {
        let (mut sources, mut size) = (Vec::new(), 0usize);
        for &id in ids {
            let item = self.store.get_item_arc(id)?;
            let (png, _, _) = self.load_item_preview_png(&item, None)?
                .ok_or_else(|| CoreError::Other("原图已失效，请检查所选图片".into()))?;
            size += png.len();
            if size > 128 * 1024 * 1024 { return Err(CoreError::Other("原图超过 128 MB，请分组拼接".into())); }
            sources.push(png);
        }
        let slices: Vec<_> = sources.iter().map(Vec::as_slice).collect();
        Ok(clip_win32::longshot::compose(&slices, mode, gap)?)
    }

    pub fn deliver_long_image(
        &self,
        out: &clip_win32::longshot::Output,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<PasteOutcome> {
        let payload = ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width: out.width, height: out.height }, bytes: out.png.clone() };
        self.deliver_merged(&[payload], target, copy_only)
    }

    fn write_phase_copy(&self, payloads: &[ClipboardPayload], extra_paths: Option<&[String]>) -> Result<()> {
        self.record_self_write_echo(payloads, extra_paths);
        let _ = self.write_clipboard_with_retry(payloads, true, false)?;
        Ok(())
    }

    pub(super) fn deliver_paste_plan(
        &self,
        plan: MergePlan,
        target: Option<&WindowSnapshot>,
        copy_only: bool,
    ) -> Result<(MergeResult, PasteOutcome)> {
        let MergePlan { phases, mut summary, exports } = plan;
        self.retain_image_exports(exports);

        if copy_only || target.is_none() {
            if phases.len() == 1 {
                self.write_phase_copy(&phases[0].payloads, phases[0].extra_file_paths.as_deref())?;
                return Ok((summary, PasteOutcome::ClipboardWriteOnly));
            }
            let combined_text: String = phases.iter()
                .filter(|p| p.kind == PastePhaseKind::Text)
                .filter_map(|p| p.payloads.first())
                .map(|pl| String::from_utf8_lossy(&pl.bytes).into_owned()).collect();
            if !combined_text.is_empty() {
                self.write_phase_copy(&[plain_payload(combined_text.into_bytes())], None)?;
                return Ok((summary, PasteOutcome::ClipboardWriteOnly));
            }
            let (mut all_paths, mut extra_exports) = (Vec::new(), Vec::new());
            for (idx, p) in phases.iter().enumerate() {
                let Some(first) = p.payloads.first() else { continue; };
                match p.kind {
                    PastePhaseKind::Files => all_paths.extend(
                        String::from_utf8_lossy(&first.bytes).lines().filter(|l| !l.trim().is_empty()).map(str::to_owned),
                    ),
                    PastePhaseKind::ImageBitmap => {
                        let (path, tp) = image_batch::write_attachment_temp(
                            self.store.restore_dir(), idx, "png", |f| Ok(std::io::Write::write_all(f, &first.bytes)?),
                        )?;
                        all_paths.push(path);
                        extra_exports.push(tp);
                    }
                    PastePhaseKind::Text => {}
                }
            }
            self.retain_image_exports(extra_exports);
            if !all_paths.is_empty() {
                self.write_phase_copy(&[file_list_payload(&all_paths)], Some(&all_paths))?;
            }
            return Ok((summary, PasteOutcome::ClipboardWriteOnly));
        }

        let win = target.unwrap();
        let profile = classify_target_app(&win.process_name, &win.window_class);
        let is_live = self.paste_driver.is_live_os_driver();
        if win.is_elevated && !clip_win32::process::is_current_process_elevated() {
            if let Some(first) = phases.first() {
                self.write_phase_copy(&first.payloads, first.extra_file_paths.as_deref())?;
            }
            self.emit(CoreEvent::Toast {
                message: format!("已合并复制（目标 {} 为管理员窗口，请按 Ctrl+V 手动粘贴）", win.process_name),
                is_warning: true,
            });
            return Ok((summary, PasteOutcome::CopiedOnlyElevatedTarget { process_name: win.process_name.clone() }));
        }

        let use_stealth = self.config.read().stealth_paste;
        let prev_clipboard = use_stealth.then(|| self.clipboard_io.snapshot_for_restore()).flatten();
        let (total_phases, mut delivered, mut last_seq, mut last_media) = (phases.len(), 0usize, 0u32, false);
        let mut last_outcome = PasteOutcome::ClipboardWriteOnly;

        for (idx, phase) in phases.iter().enumerate() {
            let is_last = idx + 1 == total_phases;
            if idx > 0 && !self.paste_driver.is_target_still_foreground(win) { break; }
            self.record_self_write_echo(&phase.payloads, phase.extra_file_paths.as_deref());
            // Delayed-render consumption monitoring runs only on intermediate live phases to avoid
            // OpenClipboard collisions during final DataTransfer.getData().
            let monitor = is_live && !is_last;
            let (written_seq, receipt) = self.write_clipboard_with_retry(&phase.payloads, true, monitor)?;
            (last_seq, last_media) = (written_seq, payloads_contain_media(&phase.payloads));
            let sent_at = Instant::now();
            let outcome = if idx == 0 { self.paste_driver.restore_and_paste(win, None)? }
                else { self.paste_driver.paste_followup_phase(win, None)? };
            last_outcome = outcome.clone();
            if !matches!(outcome, PasteOutcome::Pasted { .. }) {
                if monitor { let _ = self.clipboard_io.materialize_pending(); }
                break;
            }
            delivered += 1;
            if !is_last && is_live {
                let (consume_ms, settle_ms, fallback_ms) = if phase.kind == PastePhaseKind::Text {
                    (profile.consume_timeout_text_ms, profile.post_consume_text_ms, profile.fallback_inter_phase_text_ms)
                } else {
                    (profile.consume_timeout_media_ms, profile.post_consume_media_ms, profile.fallback_inter_phase_media_ms)
                };
                if let Some(rcpt) = receipt {
                    let _ = rcpt.wait_consumed_after(sent_at, Duration::from_millis(consume_ms));
                    std::thread::sleep(Duration::from_millis(settle_ms));
                } else {
                    std::thread::sleep(Duration::from_millis(fallback_ms));
                }
                self.paste_driver.sync_target_queue(win, 80);
            }
        }

        if let MergeResult::Mixed { delivered_phases: ref mut dp, .. } = summary { *dp = delivered; }
        if let Some(orig) = prev_clipboard && delivered > 0 && last_seq != 0 {
            self.schedule_stealth_restore(orig, last_seq, Some(win), last_media);
        }
        if let PasteOutcome::CopiedOnlyElevatedTarget { ref process_name } = last_outcome {
            self.emit(CoreEvent::Toast {
                message: format!("已合并复制（目标 {process_name} 为管理员窗口，请按 Ctrl+V 手动粘贴）"),
                is_warning: true,
            });
        }
        Ok((summary, last_outcome))
    }

    fn deliver_merged(&self, payloads: &[ClipboardPayload], target: Option<&WindowSnapshot>, copy_only: bool) -> Result<PasteOutcome> {
        let kind = if payloads.iter().any(|p| matches!(p.kind, ClipboardFormatKind::FileList)) { PastePhaseKind::Files }
            else if payloads.iter().any(|p| matches!(p.kind, ClipboardFormatKind::ImagePng { .. })) { PastePhaseKind::ImageBitmap }
            else { PastePhaseKind::Text };
        let plan = single_phase_plan(
            PastePhase { kind, payloads: payloads.to_vec(), extra_file_paths: None },
            MergeResult::Files { count: 1 },
        );
        Ok(self.deliver_paste_plan(plan, target, copy_only)?.1)
    }

    pub fn copy_only(&self, item_id: i64, transform: Option<TransformKind>) -> Result<()> {
        self.paste_item_with_mode(item_id, None, transform, Some(false), WritebackMode::Default).map(|_| ())
    }
    pub fn copy_item_as_image(&self, item_id: i64) -> Result<()> {
        self.paste_item_with_mode(item_id, None, None, Some(false), WritebackMode::ForceImageBitmap).map(|_| ())
    }
    pub fn copy_item_as_files(&self, item_id: i64) -> Result<()> {
        self.paste_item_with_mode(item_id, None, None, Some(false), WritebackMode::ForceFileList).map(|_| ())
    }

    /// Save a text item directly into the encrypted DPAPI Vault (never indexed in FTS5).
    pub fn save_to_vault(&self, text: &str, group_name: Option<String>) -> Result<ClipItem> {
        let (item, _) = self.store.ingest(IngestItemRequest {
            kind: ItemKind::Text, preview_text: text.to_string(),
            source_app: Some("RustClip Vault".into()), source_path: None,
            window_title: Some("Encrypted Vault".into()),
            payloads: vec![NewPayloadInput { format_kind: "text".into(), bytes: text.as_bytes().to_vec(), width: None, height: None }],
            file_entries: Vec::new(), pinned: true, group_name, tags: vec!["vault".into()],
            hotkey_slot: None, encrypt_in_vault: true, expires_at: None,
        })?;
        self.emit(CoreEvent::HistoryChanged);
        Ok(item)
    }

    pub fn collect_unused(&self) {
        let (store, tx) = (self.store.clone(), self.event_tx.clone());
        self.runtime.spawn_blocking(move || {
            let (message, is_warning) = match store.gc_cas() {
                Ok((n, b)) => (format!("已回收 {n} 个对象 · {:.1} MB", b as f64 / 1048576.), false),
                Err(_) => ("回收失败，请稍后重试".to_owned(), true),
            };
            let _ = tx.try_send(CoreEvent::HistoryChanged);
            let _ = tx.try_send(CoreEvent::Toast { message, is_warning });
        });
    }

    pub fn stats(&self) -> Result<StoreStats> { Ok(self.store.stats()?) }

    pub fn is_single_image_file(item: &ClipItem) -> bool {
        item.kind == ItemKind::Files && item.meta.bulk_count == 0 && item.file_entries.len() == 1
            && !item.file_entries[0].is_dir
            && clip_win32::dib::is_supported_image_ext(Path::new(&item.file_entries[0].file_name))
    }

    pub fn resolve_single_image_file_path(&self, item: &ClipItem) -> Option<PathBuf> {
        if !Self::is_single_image_file(item) { return None; }
        let entry = &item.file_entries[0];
        let orig = PathBuf::from(&entry.original_path);
        if orig.is_file() { return Some(orig); }
        entry.snapshotted.then(|| self.store.resolve_item_files(item).ok()?.into_iter().find(|p| p.is_file())).flatten()
    }

    pub fn load_item_preview_png(&self, item: &ClipItem, max_edge: Option<u32>) -> Result<Option<(Vec<u8>, u32, u32)>> {
        if item.kind == ItemKind::Image {
            let Some(bytes) = self.load_item_png_bytes(item)? else { return Ok(None); };
            let (w, h) = item.formats.iter().find(|f| f.format_kind == "image")
                .and_then(|f| Some((f.width?, f.height?)))
                .or_else(|| clip_win32::dib::read_png_dimensions(&bytes).ok()).unwrap_or((0, 0));
            return Ok(Some((bytes, w, h)));
        }
        Ok(self.resolve_single_image_file_path(item)
            .and_then(|p| clip_win32::dib::load_image_file_as_png(&p, max_edge).ok()))
    }

    #[cfg(test)]
    fn build_writeback_payloads(&self, item: &ClipItem, transform: Option<TransformKind>) -> Result<Vec<ClipboardPayload>> {
        self.build_writeback_payloads_for(item, transform, None, WritebackMode::Default)
    }

    fn build_writeback_payloads_for(
        &self,
        item: &ClipItem,
        transform: Option<TransformKind>,
        target: Option<&WindowSnapshot>,
        mode: WritebackMode,
    ) -> Result<Vec<ClipboardPayload>> {
        if let Some(tf) = transform {
            let plain = self.load_item_text(item)?;
            let html = item.formats.iter().find(|f| f.format_kind == "html")
                .and_then(|f| self.store.load_payload_bytes(item, f).ok())
                .map(|b| String::from_utf8_lossy(&b).into_owned());
            return Ok(vec![plain_payload(apply_transform(tf, &plain, html.as_deref())?.into_bytes())]);
        }
        let want_bitmap = match mode {
            WritebackMode::ForceImageBitmap => Self::is_single_image_file(item),
            WritebackMode::ForceFileList => false,
            WritebackMode::Default => Self::is_single_image_file(item)
                && clip_win32::dib::is_static_image_ext(Path::new(&item.file_entries[0].file_name))
                && target.is_some_and(|w| classify_target_app(&w.process_name, &w.window_class).single_image_file_as_bitmap),
        };
        if want_bitmap
            && let Some(path) = self.resolve_single_image_file_path(item)
            && let Ok((bytes, width, height)) = clip_win32::dib::load_image_file_as_png(&path, None)
        {
            return Ok(vec![ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width, height }, bytes }]);
        }
        if item.kind == ItemKind::Files && item.meta.bulk_count == 0 && item.file_entries.iter().any(|f| f.snapshotted) {
            let paths = self.store.resolve_item_files(item)?;
            if !paths.is_empty() {
                let joined: Vec<String> = paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
                return Ok(vec![file_list_payload(&joined)]);
            }
        }
        let mut out = Vec::with_capacity(item.formats.len());
        for f in &item.formats {
            let kind = match f.format_kind.as_str() {
                "text" => ClipboardFormatKind::PlainText,
                "html" => ClipboardFormatKind::Html,
                "rtf" => ClipboardFormatKind::Rtf,
                "image" => ClipboardFormatKind::ImagePng { width: f.width.unwrap_or(0), height: f.height.unwrap_or(0) },
                "file" => ClipboardFormatKind::FileList,
                _ => continue,
            };
            out.push(ClipboardPayload { kind, bytes: self.store.load_payload_bytes(item, f)? });
        }
        Ok(out)
    }

    pub fn item_absolute_paths(&self, item: &ClipItem) -> Vec<String> {
        if item.kind != ItemKind::Files { return Vec::new(); }
        if let Ok(paths) = self.store.original_paths(item) && !paths.is_empty() { return paths; }
        if let Some(f) = item.formats.iter().find(|f| f.format_kind == "file")
            && let Ok(bytes) = self.store.load_payload_bytes(item, f)
        {
            let lines: Vec<String> = String::from_utf8_lossy(&bytes).lines().map(str::trim)
                .filter(|s| !s.is_empty()).map(str::to_owned).collect();
            if !lines.is_empty() { return lines; }
        }
        item.file_entries.iter().map(|f| f.original_path.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect()
    }

    pub fn collect_merged_absolute_paths(
        &self,
        item_ids: &[i64],
        separator: &str,
        dedup: bool,
        quote: bool,
    ) -> Result<(String, usize, usize)> {
        let (mut paths, mut seen, mut omitted) = (Vec::new(), HashSet::new(), 0usize);
        for &id in item_ids {
            let Ok(item) = self.store.get_item(id) else { continue; };
            if item.kind != ItemKind::Files { continue; }
            for raw in self.item_absolute_paths(&item) {
                if raw.is_empty() { continue; }
                if dedup && !seen.insert(raw.to_ascii_lowercase()) { omitted += 1; continue; }
                paths.push(if quote { format!("\"{}\"", raw.trim_matches('"')) } else { raw });
            }
        }
        if paths.is_empty() { return Err(CoreError::Other("所选记录没有可用的文件绝对路径".into())); }
        let count = paths.len();
        Ok((paths.join(separator), count, omitted))
    }

    pub fn load_item_text(&self, item: &ClipItem) -> Result<String> {
        if let Some(f) = item.formats.iter().find(|f| f.format_kind == "text") {
            return Ok(String::from_utf8_lossy(&self.store.load_payload_bytes(item, f)?).into_owned());
        }
        if item.is_encrypted { return Ok(self.store.reveal_vault_preview(item.id)?); }
        if item.kind == ItemKind::Files {
            let paths = self.item_absolute_paths(item);
            if !paths.is_empty() { return Ok(paths.join("\n")); }
        }
        Ok(item.preview_text.clone())
    }

    pub fn load_item_png_bytes(&self, item: &ClipItem) -> Result<Option<Vec<u8>>> {
        let Some(f) = item.formats.iter().find(|f| f.format_kind == "image") else { return Ok(None); };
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
    use tempfile::{TempDir, tempdir};

    #[derive(Default)]
    struct MockState {
        seq: u32,
        current: Vec<ClipboardPayload>,
        writes: Vec<Vec<ClipboardPayload>>,
        monitor_flags: Vec<bool>,
        materialize_calls: u32,
        restores: Vec<(u32, Vec<ClipboardPayload>)>,
        busy_remaining: u32,
    }

    struct MockClipboardIo(Mutex<MockState>);
    impl MockClipboardIo {
        fn new(initial: Option<&str>) -> Arc<Self> {
            Arc::new(Self(Mutex::new(MockState {
                seq: 1,
                current: initial.map(|t| vec![plain_payload(t.as_bytes().to_vec())]).unwrap_or_default(),
                ..Default::default()
            })))
        }
        fn fail_next(&self, n: u32) { self.0.lock().busy_remaining = n; }
        fn current_text(&self) -> String { String::from_utf8_lossy(&self.0.lock().current[0].bytes).into_owned() }
    }
    impl ClipboardIo for MockClipboardIo {
        fn snapshot_for_restore(&self) -> Option<Vec<ClipboardPayload>> {
            let cur = self.0.lock().current.clone();
            (!cur.is_empty()).then_some(cur)
        }
        fn write_for_paste(
            &self, payloads: &[ClipboardPayload], _: bool, monitor: bool,
        ) -> clip_win32::Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
            let mut st = self.0.lock();
            if st.busy_remaining > 0 {
                st.busy_remaining -= 1;
                return Err(clip_win32::Win32Error::ClipboardBusy { attempts: 1 });
            }
            st.seq += 1;
            st.current = payloads.to_vec();
            st.writes.push(payloads.to_vec());
            st.monitor_flags.push(monitor);
            Ok((st.seq, None))
        }
        fn restore_if_unchanged(&self, payloads: &[ClipboardPayload], expected_seq: u32) -> clip_win32::Result<bool> {
            let mut st = self.0.lock();
            if st.seq != expected_seq { return Ok(false); }
            st.seq += 1;
            st.current = payloads.to_vec();
            st.restores.push((expected_seq, payloads.to_vec()));
            Ok(true)
        }
        fn materialize_pending(&self) -> clip_win32::Result<()> { self.0.lock().materialize_calls += 1; Ok(()) }
    }

    struct MockDriver {
        max_fg: Option<usize>,
        live: bool,
        calls: Mutex<Vec<String>>,
    }
    impl MockDriver {
        fn new(max_fg: Option<usize>, live: bool) -> Arc<Self> {
            Arc::new(Self { max_fg, live, calls: Mutex::new(Vec::new()) })
        }
    }
    impl PasteDriver for MockDriver {
        fn restore_and_paste(&self, target: &WindowSnapshot, _: Option<PasteKeyChord>) -> clip_win32::Result<PasteOutcome> {
            if target.is_elevated {
                return Ok(PasteOutcome::CopiedOnlyElevatedTarget { process_name: target.process_name.clone() });
            }
            self.calls.lock().push(format!("phase0:{}", target.process_name));
            Ok(PasteOutcome::Pasted { chord: PasteKeyChord::CtrlV, focus_restored: true })
        }
        fn paste_followup_phase(&self, target: &WindowSnapshot, _: Option<PasteKeyChord>) -> clip_win32::Result<PasteOutcome> {
            let mut calls = self.calls.lock();
            if self.max_fg.is_some_and(|lim| calls.len() >= lim) { return Ok(PasteOutcome::ClipboardWriteOnly); }
            calls.push(format!("followup:{}", target.process_name));
            Ok(PasteOutcome::Pasted { chord: PasteKeyChord::CtrlV, focus_restored: true })
        }
        fn is_target_still_foreground(&self, _: &WindowSnapshot) -> bool {
            self.max_fg.is_none_or(|lim| self.calls.lock().len() < lim)
        }
        fn is_live_os_driver(&self) -> bool { self.live }
    }

    fn normal_privacy() -> PrivacyFlags {
        PrivacyFlags { can_include_history: true, can_upload_cloud: true, ..Default::default() }
    }
    fn cap(seq: u32, app: Option<SourceAppInfo>, privacy: PrivacyFlags, payloads: Vec<ClipboardPayload>, file_paths: Vec<String>) -> CapturedClipboard {
        CapturedClipboard { sequence_number: seq, source_app: app, privacy, payloads, file_paths }
    }
    fn file_capture(paths: Vec<String>) -> CapturedClipboard {
        cap(1, None, normal_privacy(), vec![file_list_payload(&paths)], paths)
    }
    fn text_capture(txt: &str, seq: u32) -> CapturedClipboard {
        cap(seq, None, normal_privacy(), vec![plain_payload(txt.as_bytes().to_vec())], Vec::new())
    }
    fn image_capture(png: Vec<u8>, w: u32, h: u32, seq: u32) -> CapturedClipboard {
        cap(seq, None, normal_privacy(), vec![ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width: w, height: h }, bytes: png }], Vec::new())
    }
    fn make_png(r: u8, g: u8, b: u8, w: u32, h: u32) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                let border = x < 4 || y < 4 || x + 4 >= w || y + 4 >= h;
                let px: [u8; 4] = if border { [255, 255, 255, 255] } else { [r, g, b, 255] };
                rgba.extend_from_slice(&px);
            }
        }
        clip_win32::dib::encode_rgba_to_png(&rgba, w, h).unwrap()
    }
    fn win(hwnd_raw: isize, pid: u32, proc: &str, class: &str, title: &str) -> WindowSnapshot {
        WindowSnapshot { hwnd_raw, pid, process_name: proc.into(), window_class: class.into(), window_title: title.into(), is_elevated: false }
    }

    struct Harness { dir: TempDir, engine: Arc<CoreEngine>, io: Arc<MockClipboardIo> }
    impl Harness {
        fn new() -> Self { Self::with(None, None, false, None) }
        fn with(initial: Option<&str>, max_fg: Option<usize>, live: bool, protector: Option<Arc<dyn MasterKeyProtector>>) -> Self {
            let dir = tempdir().unwrap();
            let io = MockClipboardIo::new(initial);
            let engine = CoreEngine::open_with_backends(dir.path(), protector, MockDriver::new(max_fg, live), io.clone()).unwrap();
            Self { dir, engine, io }
        }
        fn text(&self, txt: &str, seq: u32) -> ClipItem { self.engine.handle_captured_clipboard(text_capture(txt, seq)).unwrap().unwrap() }
        fn img(&self, png: Vec<u8>, w: u32, h: u32, seq: u32) -> ClipItem { self.engine.handle_captured_clipboard(image_capture(png, w, h, seq)).unwrap().unwrap() }
        fn files(&self, paths: Vec<String>) -> ClipItem { self.engine.handle_captured_clipboard(file_capture(paths)).unwrap().unwrap() }
        fn file_written(&self, name: &str, bytes: impl AsRef<[u8]>) -> (PathBuf, ClipItem) {
            let p = self.dir.path().join(name);
            fs::write(&p, bytes).unwrap();
            let it = self.files(vec![p.to_string_lossy().into_owned()]);
            (p, it)
        }
        fn wait_restores(&self, n: usize) {
            for _ in 0..40 {
                if self.io.0.lock().restores.len() >= n { return; }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    #[test]
    fn file_batches_reopen_and_replay_without_path_probes() {
        for count in [11, 10000, 50000] {
            let dir = tempdir().unwrap();
            let open = || CoreEngine::open_with_driver(dir.path(), None, MockDriver::new(None, false)).unwrap();
            let engine = open();
            assert!(engine.store().list_snippets().unwrap().is_empty());
            let paths: Vec<_> = (0..count).map(|i| format!(r"\\offline\share\项目资料\报告编号{i:06}.pdf")).collect();
            let t0 = Instant::now();
            let item = engine.handle_captured_clipboard(file_capture(paths.clone())).unwrap().unwrap();
            let elapsed = t0.elapsed();
            assert_eq!((item.file_entries.len(), item.meta.bulk_count, item.formats.len()), (3, count, 1));
            assert_eq!(engine.store().category_page("", clip_store::MediaTag::Pdf, 0, 1).unwrap()[0].id, item.id);
            let needle = format!("文件 报告编号{:06}", count - 1);
            assert_eq!(engine.store().search_arc(&needle, 2, false, false).unwrap().len(), 1);
            engine.store().set_pinned(item.id, true).unwrap();
            engine.store().set_tags(item.id, &["订单".into()]).unwrap();
            assert_eq!(engine.store().search_arc(&needle, 2, false, false).unwrap().len(), 1);
            assert_eq!(engine.handle_captured_clipboard(file_capture(paths.clone())).unwrap().unwrap().id, item.id);
            let (bytes, raw) = (item.formats[0].stored_size, item.formats[0].raw_size);
            println!("bulk count={count} ingest_us={} path_bytes={raw} stored_bytes={bytes}", elapsed.as_micros());
            if count > 100 { assert!(bytes < raw / 3); }
            drop(engine);
            let engine = open();
            assert_eq!(engine.store().search_arc(&needle, 2, false, false).unwrap().len(), 1);
            let loaded = engine.store().get_item(item.id).unwrap();
            assert_eq!(engine.build_writeback_payloads(&loaded, None).unwrap()[0].bytes, paths.join("\n").as_bytes());
            assert_eq!(engine.store().original_paths(&loaded).unwrap(), paths);
        }
    }

    #[test]
    fn skip_large_files_and_keep_paths_when_budget_exhausted() {
        let h = Harness::new();
        let large = h.dir.path().join("large.dat");
        fs::File::create(&large).unwrap().set_len((10 << 20) + 1).unwrap();
        let item = h.files(vec![large.to_string_lossy().into_owned()]);
        let (_, other) = h.file_written("small.dat", [1; 100]);
        let wait = |id| {
            for _ in 0..200 {
                let f = h.engine.store().get_item(id).unwrap().file_entries.remove(0);
                if f.size_bytes > 0 { return f; }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("backup worker timeout");
        };
        assert!(!wait(item.id).snapshotted);
        assert!(wait(other.id).snapshotted);
        h.engine.update_config(|cfg| cfg.file_snapshot_budget_mb = 0);
        let (new, third) = h.file_written("second.dat", [2; 100]);
        assert!(!wait(third.id).snapshotted);
        assert_eq!(h.engine.store().cas().disk_usage().unwrap(), (1, 100));
        assert_eq!(h.engine.build_writeback_payloads(&third, None).unwrap()[0].bytes, new.to_string_lossy().as_bytes());
    }

    #[test]
    fn setup_link_masked_in_queue_and_mcp_even_with_sensitive_access() {
        let h = Harness::new();
        h.engine.update_config(|c| { c.paste_stack_mode = true; c.mcp_enabled = true; c.mcp_include_sensitive = true; });
        let item = h.text("otpauth://totp/hidden-account?issuer=Mock", 1);
        assert!(item.is_sensitive);
        assert_eq!(h.engine.paste_stack_len(), 0);
        assert_eq!(h.engine.start_sequential_paste(&[item.id]).unwrap(), 1);
        assert!(clip_win32::hotkey::is_sequential_paste_armed());
        assert_eq!(h.engine.paste_stack_entries()[0].preview, clip_store::auth_preview::MASK);
        h.engine.clear_paste_stack();
        assert!(!clip_win32::hotkey::is_sequential_paste_armed());
        for name in ["get_clipboard_item", "recent_clipboard", "search_clipboard"] {
            let res = handle_mcp_request(h.engine.store(), &h.engine.config(), &json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": { "id": item.id, "query": "hidden-account" } }
            })).unwrap();
            assert!(!res.to_string().contains("hidden-account"));
        }
    }

    #[test]
    fn multi_select_merge_handles_text_dedup_files_and_long_image() {
        let h = Harness::new();
        let (a, b, c) = (h.text("第一段需求", 1), h.text("第二段接口", 2), h.text("第三段问题", 3));
        let (pl, sum) = h.engine.build_merged_payloads(&[a.id, b.id, a.id, c.id], "\n\n", true, None).unwrap();
        assert_eq!(String::from_utf8_lossy(&pl[0].bytes), "第一段需求\n\n第二段接口\n\n第三段问题");
        assert_eq!(sum, MergeResult::Text { chars: 19, lines: 5, omitted_duplicates: 1 });

        let f1 = h.files(vec![r"\\offline\a.pdf".into(), r"\\offline\b.pdf".into()]);
        let f2 = h.files(vec![r"\\offline\B.pdf".into(), r"\\offline\c.pdf".into()]);
        let (fp, fs) = h.engine.build_merged_payloads(&[f1.id, f2.id], "\n", true, None).unwrap();
        assert_eq!(fs, MergeResult::Files { count: 3 });
        assert_eq!(String::from_utf8_lossy(&fp[0].bytes), "\\\\offline\\a.pdf\n\\\\offline\\b.pdf\n\\\\offline\\c.pdf");

        let i1 = h.img(clip_win32::dib::encode_rgba_to_png(&[255, 0, 0, 255, 255, 0, 0, 255], 2, 1).unwrap(), 2, 1, 10);
        let i2 = h.img(clip_win32::dib::encode_rgba_to_png(&[0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255], 3, 1).unwrap(), 3, 1, 11);
        let (ip, isum) = h.engine.build_merged_payloads(&[i1.id, i2.id], "\n", false, None).unwrap();
        assert_eq!(isum, MergeResult::LongImage { width: 3, height: 3, count: 2 });
        assert!(matches!(ip[0].kind, ClipboardFormatKind::ImagePng { width: 3, height: 3 }));
    }

    #[test]
    fn core_privacy_blacklist_paste_stack_and_mcp_security() {
        let h = Harness::with(None, None, false, Some(Arc::new(Win32DpapiProtector)));
        let priv_flags = PrivacyFlags { exclude_monitor: true, can_include_history: false, can_upload_cloud: false, viewer_ignore: false };
        assert!(h.engine.handle_captured_clipboard(cap(1, None, priv_flags, vec![plain_payload(b"top-secret-password".to_vec())], vec![])).unwrap().is_none());
        let src = |pid, proc: &str, title: &str, class: &str| Some(SourceAppInfo {
            pid, process_name: proc.into(), process_path: None, window_title: title.into(), window_class: class.into(), is_elevated: false,
        });
        assert!(h.engine.handle_captured_clipboard(cap(2, src(99, "KeePassXC.exe", "Vault", "Qt"), normal_privacy(), vec![plain_payload(b"keepass-secret".to_vec())], vec![])).unwrap().is_none());
        h.engine.update_config(|c| c.paste_stack_mode = true);
        let item = h.engine.handle_captured_clipboard(cap(3, src(100, "Code.exe", "main.rs", "Chrome_WidgetWin_1"), normal_privacy(), vec![plain_payload(b"RustClip awesome text item".to_vec())], vec![])).unwrap().unwrap();
        assert_eq!(h.engine.paste_stack_len(), 0);
        assert_eq!(h.engine.start_sequential_paste(&[item.id]).unwrap(), 1);
        assert_eq!(h.engine.paste_stack_len(), 1);
        h.engine.clear_paste_stack();

        let vault = h.engine.save_to_vault("real-dpapi-vault-secret-999", Some("账号密码".into())).unwrap();
        assert!(vault.is_encrypted);
        let cfg = h.engine.config();
        let mcp_search = handle_mcp_request(h.engine.store(), &cfg, &json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "search_clipboard", "arguments": { "query": "RustClip" } }
        })).unwrap();
        let text = mcp_search["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("RustClip awesome text item") && !text.contains("real-dpapi-vault-secret-999"));
        let mcp_denied = handle_mcp_request(h.engine.store(), &cfg, &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "get_clipboard_item", "arguments": { "id": vault.id } }
        })).unwrap();
        assert_eq!(mcp_denied["result"]["isError"], true);
    }

    #[test]
    fn save_original_file_preserves_bytes_and_extension() {
        let h = Harness::new();
        let raw = clip_win32::dib::encode_rgba_to_png(&[60, 80, 20, 155], 1, 1).unwrap();
        let (src, item) = h.file_written("原图.PNG", &raw);
        let out = h.engine.save_original_image(item.id, &h.dir.path().join("副本")).unwrap();
        assert_eq!(out, h.dir.path().join("副本.png"));
        assert_eq!((fs::read(out).unwrap(), fs::read(src).unwrap()), (raw.clone(), raw));
    }

    #[test]
    fn single_image_file_writes_bitmap_for_apps_and_hdrop_for_explorer_and_suppresses_echo() {
        let h = Harness::new();
        let png = clip_win32::dib::encode_rgba_to_png(&[[250u8, 80, 40, 255]; 4].concat(), 2, 2).unwrap();
        let (_, item) = h.file_written("wechat_photo.png", &png);
        assert!(CoreEngine::is_single_image_file(&item));
        let chat = win(1, 999, "Antigravity.exe", "Chrome_WidgetWin_1", "Chat");
        let explorer = win(2, 998, "explorer.exe", "CabinetWClass", "Desktop");
        let for_chat = h.engine.build_writeback_payloads_for(&item, None, Some(&chat), WritebackMode::Default).unwrap();
        assert!(matches!(for_chat[0].kind, ClipboardFormatKind::ImagePng { width: 2, height: 2 }));
        assert_eq!(h.engine.build_writeback_payloads_for(&item, None, Some(&explorer), WritebackMode::Default).unwrap()[0].kind, ClipboardFormatKind::FileList);

        h.engine.record_self_write_echo(&for_chat, None);
        let reencoded = clip_win32::dib::dib_to_png(&clip_win32::dib::png_to_dib(&png).unwrap()).unwrap().0;
        assert!(h.engine.handle_captured_clipboard(image_capture(reencoded, 2, 2, 99)).unwrap().is_none());
        let other = clip_win32::dib::encode_rgba_to_png(&[[10u8, 200, 90, 255]; 4].concat(), 2, 2).unwrap();
        assert!(h.engine.handle_captured_clipboard(image_capture(other, 2, 2, 100)).unwrap().is_some());
        let (preview, pw, ph) = h.engine.load_item_preview_png(&item, Some(64)).unwrap().unwrap();
        assert_eq!((pw, ph), (2, 2));
        assert!(!preview.is_empty());
    }

    #[test]
    fn mixed_text_image_and_file_merge_delivers_all_ordered_phases_across_apps() {
        let h = Harness::with(Some("USER_ORIG_CLIP"), None, false, None);
        h.engine.update_config(|c| c.stealth_paste = true);
        let (t1, t2) = (h.text("请帮我看这张截图", 1), h.text("以及附带的说明文档", 2));
        let img1 = h.img(make_png(220, 40, 40, 24, 18), 24, 18, 3);
        let (doc_path, f1) = h.file_written("需求清单.txt", "需求列表内容");
        let t3 = h.text("最后给出优化建议", 5);
        let edge = win(101, 5001, "msedge.exe", "Chrome_WidgetWin_1", "Gemini");
        let (sum, out) = h.engine.merge_and_paste_items(&[t1.id, t2.id, f1.id, img1.id, t3.id], "\n", false, None, Some(&edge), false).unwrap();
        assert!(matches!(out, PasteOutcome::Pasted { .. }));
        assert_eq!(sum, MergeResult::Mixed { phases: 4, delivered_phases: 4, text_chars: 26, images: 1, files: 1, omitted_duplicates: 0 });
        let writes = h.io.0.lock().writes.clone();
        assert_eq!(writes.len(), 4);
        assert_eq!((&writes[0][0].kind, String::from_utf8_lossy(&writes[0][0].bytes).as_ref()), (&ClipboardFormatKind::PlainText, "请帮我看这张截图\n以及附带的说明文档"));
        assert_eq!((&writes[1][0].kind, String::from_utf8_lossy(&writes[1][0].bytes).as_ref()), (&ClipboardFormatKind::FileList, doc_path.to_string_lossy().as_ref()));
        assert!(matches!(writes[2][0].kind, ClipboardFormatKind::ImagePng { width: 24, height: 18 }));
        assert_eq!((&writes[3][0].kind, String::from_utf8_lossy(&writes[3][0].bytes).as_ref()), (&ClipboardFormatKind::PlainText, "\n最后给出优化建议"));
        assert_eq!(h.io.0.lock().restores.len(), 1);
        assert_eq!(h.io.current_text(), "USER_ORIG_CLIP");

        let explorer = win(102, 5002, "explorer.exe", "CabinetWClass", "Folder");
        let plan_exp = h.engine.build_merge_plan(&[t1.id, f1.id, img1.id], "\n", false, None, Some(&explorer)).unwrap();
        assert_eq!((plan_exp.phases.len(), plan_exp.phases[0].kind, plan_exp.phases[1].kind), (2, PastePhaseKind::Text, PastePhaseKind::Files));
        let exp_paths: Vec<&str> = std::str::from_utf8(&plan_exp.phases[1].payloads[0].bytes).unwrap().lines().collect();
        assert_eq!((exp_paths.len(), exp_paths[0]), (2, doc_path.to_string_lossy().as_ref()));
        assert!(exp_paths[1].ends_with(".png"));
    }

    #[test]
    fn mixed_paste_aborts_immediately_if_target_loses_foreground_mid_paste() {
        let h = Harness::with(Some("ORIG"), Some(2), false, None);
        let (t1, img1, t2) = (h.text("第一段", 1), h.img(make_png(30, 180, 90, 16, 16), 16, 16, 2), h.text("第二段", 3));
        let wechat = win(201, 6001, "Weixin.exe", "Qt51514QWindowIcon", "微信");
        let (sum, _) = h.engine.merge_and_paste_items(&[t1.id, img1.id, t2.id], "\n", false, None, Some(&wechat), false).unwrap();
        assert_eq!(sum, MergeResult::Mixed { phases: 3, delivered_phases: 2, text_chars: 6, images: 1, files: 0, omitted_duplicates: 0 });
        assert_eq!(h.io.0.lock().writes.len(), 2);
    }

    #[test]
    fn multi_image_batch_uses_per_image_bitmap_for_chat_and_hdrop_for_explorer() {
        let h = Harness::with(Some("ORIG"), None, false, None);
        let img1 = h.img(make_png(255, 60, 60, 20, 20), 20, 20, 1);
        let (_, img2) = h.file_written("pic2.png", make_png(60, 120, 255, 22, 18));
        let qq = win(301, 7001, "QQ.exe", "Chrome_WidgetWin_1", "QQ");
        let qq_plan = h.engine.build_image_batch_plan(&[img1.id, img2.id], Some(&qq)).unwrap();
        assert_eq!((qq_plan.phases.len(), qq_plan.phases[0].kind, qq_plan.phases[1].kind), (2, PastePhaseKind::ImageBitmap, PastePhaseKind::ImageBitmap));
        let exp = win(302, 7002, "explorer.exe", "CabinetWClass", "Explorer");
        let exp_plan = h.engine.build_image_batch_plan(&[img1.id, img2.id], Some(&exp)).unwrap();
        assert_eq!((exp_plan.phases.len(), exp_plan.phases[0].kind), (1, PastePhaseKind::Files));
    }

    #[test]
    fn sequential_paste_handles_mixed_kinds_busy_retry_and_preserves_stealth_original() {
        let h = Harness::with(Some("ORIGINAL_USER_CLIP"), None, false, None);
        h.engine.update_config(|c| c.stealth_paste = true);
        let t1 = h.text("第一项文本", 1);
        let img1 = h.img(make_png(40, 140, 240, 16, 16), 16, 16, 2);
        let (_, f1) = h.file_written("attach.txt", "hello");
        let target = win(401, 8001, "ChatGPT.exe", "Chrome_WidgetWin_1", "ChatGPT");
        assert_eq!(h.engine.start_sequential_paste(&[t1.id, img1.id, f1.id]).unwrap(), 3);
        // Persistent ClipboardBusy (> 2 retries = 3 failures) keeps the head untouched.
        h.io.fail_next(3);
        assert!(h.engine.pop_and_paste_stack(Some(&target)).is_err());
        assert_eq!(h.engine.paste_stack_len(), 3);
        // Transient ClipboardBusy retries cleanly and preserves ORIGINAL_USER_CLIP across all pops.
        h.io.fail_next(1);
        for rem in [2, 1, 0] {
            assert!(matches!(h.engine.pop_and_paste_stack(Some(&target)).unwrap(), Some(PasteOutcome::Pasted { .. })));
            assert_eq!((h.engine.paste_stack_len(), h.io.current_text().as_str()), (rem, "ORIGINAL_USER_CLIP"));
        }
        assert!(!clip_win32::hotkey::is_sequential_paste_armed());
        let w = h.io.0.lock().writes.clone();
        assert_eq!(w.len(), 3);
        assert_eq!(w[0][0].kind, ClipboardFormatKind::PlainText);
        assert!(matches!(w[1][0].kind, ClipboardFormatKind::ImagePng { .. }));
        assert_eq!(w[2][0].kind, ClipboardFormatKind::FileList);
    }

    #[test]
    fn final_phase_under_live_stealth_writes_concrete_clipboard_without_delayed_render_lock() {
        let h = Harness::with(Some("ORIG_USER_TEXT"), None, true, None);
        h.engine.update_config(|c| { c.stealth_paste = true; c.stealth_restore_delay_ms = 200; });
        let (t1, img1, t2) = (h.text("第一段", 1), h.img(make_png(220, 40, 40, 16, 16), 16, 16, 2), h.text("最终段", 3));
        let edge = win(101, 5001, "msedge.exe", "Chrome_WidgetWin_1", "Edge");
        h.engine.merge_and_paste_items(&[t1.id, t2.id], "\n", false, None, Some(&edge), false).unwrap();
        { let st = h.io.0.lock(); assert_eq!((st.monitor_flags.as_slice(), st.materialize_calls), ([false].as_slice(), 0)); }
        h.wait_restores(1);
        assert_eq!(h.io.0.lock().restores.len(), 1);

        h.io.0.lock().monitor_flags.clear();
        h.engine.merge_and_paste_items(&[t1.id, img1.id, t2.id], "\n", false, None, Some(&edge), false).unwrap();
        { let st = h.io.0.lock(); assert_eq!((st.monitor_flags.as_slice(), st.materialize_calls), ([true, true, false].as_slice(), 0)); }
        h.wait_restores(2);
        let st = h.io.0.lock();
        assert_eq!((st.restores.len(), String::from_utf8_lossy(&st.current[0].bytes).as_ref()), (2, "ORIG_USER_TEXT"));
    }

    /// Live interactive paste harness; invoke with `RUSTCLIP_LIVE_TEST_HWND` and `RUSTCLIP_LIVE_TEST_SCENARIO`.
    #[test]
    #[ignore = "Live interactive test against an explicitly targeted real window HWND"]
    fn live_paste_harness() {
        let hwnd_raw: isize = std::env::var("RUSTCLIP_LIVE_TEST_HWND").expect("RUSTCLIP_LIVE_TEST_HWND must be set").parse().expect("invalid HWND");
        let scenario = std::env::var("RUSTCLIP_LIVE_TEST_SCENARIO").unwrap_or_else(|_| "text_file_image".into());
        let stealth = std::env::var("RUSTCLIP_LIVE_TEST_STEALTH").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
        let src = clip_win32::process::inspect_hwnd_source(windows::Win32::Foundation::HWND(hwnd_raw as *mut _)).expect("target HWND could not be inspected");
        let target = WindowSnapshot { hwnd_raw, pid: src.pid, process_name: src.process_name, window_class: src.window_class, window_title: src.window_title, is_elevated: src.is_elevated };
        println!("LIVE_HARNESS target: hwnd={} pid={} proc={} class={} title={:?} scenario={} stealth={stealth}", target.hwnd_raw, target.pid, target.process_name, target.window_class, target.window_title, scenario);
        let dir = tempdir().unwrap();
        let engine = CoreEngine::open(dir.path()).unwrap();
        engine.update_config(|c| c.stealth_paste = stealth);
        let ingest = |c| engine.handle_captured_clipboard(c).unwrap().unwrap();
        let (t1, t2, t3) = (ingest(text_capture("RustClip实测第一段：文本合并", 101)), ingest(text_capture("RustClip实测第二段：顺序验证", 102)), ingest(text_capture("RustClip实测第三段：结尾收口", 103)));
        let img1 = ingest(image_capture(make_png(235, 72, 62, 160, 100), 160, 100, 104));
        let img2_path = dir.path().join("rustclip_test_blue.png");
        fs::write(&img2_path, make_png(48, 132, 245, 160, 100)).unwrap();
        let img2_file = ingest(file_capture(vec![img2_path.to_string_lossy().into_owned()]));
        let note_path = dir.path().join("rustclip_demo_note.txt");
        fs::write(&note_path, "RustClip mixed file paste verification payload.\n").unwrap();
        let file1 = ingest(file_capture(vec![note_path.to_string_lossy().into_owned()]));
        let started = Instant::now();
        match scenario.as_str() {
            "pure_text" => println!("RESULT pure_text ({:?}): {:?}", started.elapsed(), engine.merge_and_paste_items(&[t1.id, t2.id, t3.id], "\n", false, None, Some(&target), false).unwrap()),
            "text_image" => println!("RESULT text_image ({:?}): {:?}", started.elapsed(), engine.merge_and_paste_items(&[t1.id, img1.id], "\n", false, None, Some(&target), false).unwrap()),
            "image_text" => println!("RESULT image_text ({:?}): {:?}", started.elapsed(), engine.merge_and_paste_items(&[img1.id, t2.id], "\n", false, None, Some(&target), false).unwrap()),
            "text_file_image" => println!("RESULT text_file_image ({:?}): {:?}", started.elapsed(), engine.merge_and_paste_items(&[t1.id, file1.id, img1.id, t3.id], "\n", false, None, Some(&target), false).unwrap()),
            "multi_image" => println!("RESULT multi_image ({:?}): {:?}", started.elapsed(), engine.paste_image_batch(&[img1.id, img2_file.id], Some(&target)).unwrap()),
            "sequential_mixed" => {
                let n = engine.start_sequential_paste(&[t1.id, img1.id, file1.id, t3.id]).unwrap();
                println!("SEQUENTIAL_START count={n}");
                for step in 1..=n {
                    println!("SEQUENTIAL_STEP {step}/{n}: {:?}", engine.pop_and_paste_stack(Some(&target)).unwrap());
                    std::thread::sleep(Duration::from_millis(550));
                }
            }
            other => panic!("unknown scenario: {other}"),
        }
        std::thread::sleep(Duration::from_millis(900));
    }

    #[test]
    fn file_items_paste_and_transform_original_absolute_paths() {
        let h = Harness::new();
        let paths_9: Vec<String> = (1..=9).map(|i| format!(r"E:\videos\2026-12-17 15-48-{i:02}.mp4")).collect();
        let multi = h.files(paths_9.clone());
        assert!(multi.preview_text.contains("等 9 个文件"));
        let plain = h.engine.build_writeback_payloads(&multi, Some(TransformKind::PlainText)).unwrap();
        assert_eq!((plain.len(), &plain[0].kind, String::from_utf8_lossy(&plain[0].bytes).as_ref()), (1, &ClipboardFormatKind::PlainText, paths_9.join("\n").as_str()));
        let quoted = h.engine.build_writeback_payloads(&multi, Some(TransformKind::QuotedPaths)).unwrap();
        assert!(String::from_utf8_lossy(&quoted[0].bytes).starts_with(r#""E:\videos\2026-12-17 15-48-01.mp4""#));
        let wsl = h.engine.build_writeback_payloads(&multi, Some(TransformKind::PathToWsl)).unwrap();
        assert!(String::from_utf8_lossy(&wsl[0].bytes).starts_with("/mnt/e/videos/2026-12-17 15-48-01.mp4\n"));

        let paths_12: Vec<String> = (1..=12).map(|i| format!(r"D:\archive\batch {i:02}.mkv")).collect();
        let bulk = h.files(paths_12.clone());
        assert_eq!(bulk.file_entries.len(), 3);
        let bulk_plain = h.engine.build_writeback_payloads(&bulk, Some(TransformKind::PlainText)).unwrap();
        assert_eq!(String::from_utf8_lossy(&bulk_plain[0].bytes), paths_12.join("\n"));

        let extra = h.files(vec![r"E:\videos\2026-12-17 15-48-01.mp4".into(), r"E:\videos\extra clip.mp4".into()]);
        let (merged, count, omitted) = h.engine.collect_merged_absolute_paths(&[multi.id, extra.id], "\n", true, false).unwrap();
        assert_eq!((count, omitted), (10, 1));
        assert!(merged.ends_with(r"E:\videos\extra clip.mp4"));
    }
}
