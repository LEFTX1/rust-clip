use crate::dib::{dib_to_png, png_to_dib, read_png_dimensions};
use crate::error::{Result, Win32Error};
use crate::process::inspect_hwnd_source;
use crate::types::{
    CapturedClipboard, ClipboardFormatKind, ClipboardPayload, PrivacyFlags, RUST_CLIP_IGNORE_FORMAT,
};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, SetLastError, WIN32_ERROR,
    WPARAM,
};
use windows::Win32::Globalization::{CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::UI::Shell::DROPFILES;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetForegroundWindow,
    GetMessageW, HWND_MESSAGE, MSG, PM_REMOVE, PeekMessageW, PostMessageW, RegisterClassW,
    TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLIPBOARDUPDATE, WM_CLOSE,
    WM_DESTROY, WM_DESTROYCLIPBOARD, WM_RENDERALLFORMATS, WM_RENDERFORMAT, WNDCLASSW,
};
use windows::core::{PCWSTR, w};

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;

/// Generous cap per clipboard format (256 MB — 64x Windows native 4 MB limit!)
/// while still defending against multi-GB CAD delayed-rendering bombs.
pub const DEFAULT_MAX_FORMAT_BYTES: usize = 256 * 1024 * 1024;

/// Exponential backoff delays (ms) for `OpenClipboard` lock contention (~605ms budget
/// so large images / Chromium / Electron / WeChat / QQ clipboard reads never cause spurious failures).
const OPEN_BACKOFF_MS: [u64; 10] = [5, 10, 15, 25, 40, 60, 80, 100, 120, 150];

/// Tracks the last clipboard sequence number written by RustClip itself.
static LAST_SELF_WRITE_SEQ: AtomicU32 = AtomicU32::new(0);
static MONITOR_PAUSED: AtomicBool = AtomicBool::new(false);
static ACCOUNT_WINDOW: AtomicBool = AtomicBool::new(false);

pub fn accounts_active() -> bool {
    // A manager opened by the previous resident can outlive a tray restart.
    if ACCOUNT_WINDOW.load(Ordering::Acquire) {
        return true;
    }
    use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
    unsafe {
        if let Ok(handle) = OpenMutexW(
            SYNCHRONIZATION_SYNCHRONIZE,
            false,
            w!("Local\\RustClip.Accounts.Manager.v1"),
        ) {
            let _ = windows::Win32::Foundation::CloseHandle(handle);
            return true;
        }
    }
    false
}
pub fn begin_accounts() -> bool {
    !accounts_active() && !ACCOUNT_WINDOW.swap(true, Ordering::AcqRel)
}
pub fn end_accounts() {
    if let Some(state) = MONITOR_STATE.get() {
        if let Some(state) = state.lock().as_mut() {
            state.last_seq = unsafe { GetClipboardSequenceNumber() };
        }
    }
    ACCOUNT_WINDOW.store(false, Ordering::Release);
}

struct RegisteredFormats {
    html: u32,
    rtf: u32,
    png: u32,
    preferred_drop_effect: u32,
    exclude_monitor: u32,
    can_include_history: u32,
    can_upload_cloud: u32,
    viewer_ignore: u32,
    internal_ignore: u32,
}

fn formats() -> &'static RegisteredFormats {
    static FMTS: OnceLock<RegisteredFormats> = OnceLock::new();
    FMTS.get_or_init(|| RegisteredFormats {
        html: register_format("HTML Format"),
        rtf: register_format("Rich Text Format"),
        png: register_format("PNG"),
        preferred_drop_effect: register_format("Preferred DropEffect"),
        exclude_monitor: register_format("ExcludeClipboardContentFromMonitorProcessing"),
        can_include_history: register_format("CanIncludeInClipboardHistory"),
        can_upload_cloud: register_format("CanUploadToCloudClipboard"),
        viewer_ignore: register_format("Clipboard Viewer Ignore"),
        internal_ignore: register_format(RUST_CLIP_IGNORE_FORMAT),
    })
}

fn register_format(name: &str) -> u32 {
    let wide: Vec<u16> = OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
}

/// RAII guard for `OpenClipboard` / `CloseClipboard` with exponential backoff retry.
struct ClipboardGuard {
    // A writer needs a real owner for EmptyClipboard/SetClipboardData.
    // Keep the message-only window alive until CloseClipboard.
    owner: Option<HWND>,
    closed: bool,
    _lock: parking_lot::MutexGuard<'static, ()>,
}
static CLIPBOARD_ACCESS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

impl ClipboardGuard {
    fn open(writing: bool) -> Result<Self> {
        let lock = CLIPBOARD_ACCESS
            .try_lock_for(Duration::from_millis(850))
            .ok_or(Win32Error::ClipboardBusy { attempts: 1 })?;
        let owner = if writing {
            Some(
                unsafe {
                    CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        w!("STATIC"),
                        w!("RustClip Write"),
                        WINDOW_STYLE(0),
                        0,
                        0,
                        0,
                        0,
                        Some(HWND_MESSAGE),
                        None,
                        None,
                        None,
                    )
                }
                .map_err(|e| Win32Error::api("clipboard owner", e))?,
            )
        } else {
            None
        };
        for (idx, delay_ms) in OPEN_BACKOFF_MS.iter().enumerate() {
            if unsafe { OpenClipboard(owner) }.is_ok() {
                return Ok(Self {
                    owner,
                    closed: false,
                    _lock: lock,
                });
            }
            if idx + 1 < OPEN_BACKOFF_MS.len() {
                thread::sleep(Duration::from_millis(*delay_ms));
            }
        }
        if let Some(hwnd) = owner {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
        }
        Err(Win32Error::ClipboardBusy {
            attempts: OPEN_BACKOFF_MS.len() as u32,
        })
    }

    /// Close the clipboard and destroy the temporary owner WHILE still holding
    /// `CLIPBOARD_ACCESS`, then capture the post-close sequence number (after Windows
    /// finishes synthesizing `CF_BITMAP`/`CF_DIBV5`) and sync both `LAST_SELF_WRITE_SEQ`
    /// and `MONITOR_STATE.last_seq` atomically before any listener read can acquire the lock.
    fn finish_write(mut self, mark_internal: bool) {
        self.closed = true;
        unsafe {
            let _ = CloseClipboard();
            if let Some(hwnd) = self.owner.take() {
                let _ = DestroyWindow(hwnd);
            }
        }
        if mark_internal {
            let post_seq = unsafe { GetClipboardSequenceNumber() };
            if post_seq != 0 {
                LAST_SELF_WRITE_SEQ.store(post_seq, Ordering::Release);
                if let Some(cell) = MONITOR_STATE.get() {
                    if let Some(st) = cell.lock().as_mut() {
                        st.last_seq = post_seq;
                    }
                }
            }
        }
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        unsafe {
            let _ = CloseClipboard();
            if let Some(hwnd) = self.owner.take() {
                let _ = DestroyWindow(hwnd);
            }
        }
    }
}

/// Read the current Windows clipboard safely (with privacy check, format allowlist,
/// size cap, and DIB->PNG conversion).
pub fn read_current_clipboard(max_format_bytes: usize) -> Result<Option<CapturedClipboard>> {
    let fmts = formats();
    let _guard = ClipboardGuard::open(false)?;
    let seq = unsafe { GetClipboardSequenceNumber() };

    // Dual self-loop defense: ignore our own internal writes.
    if unsafe { IsClipboardFormatAvailable(fmts.internal_ignore).is_ok() }
        || (seq != 0 && seq == LAST_SELF_WRITE_SEQ.load(Ordering::Acquire))
    {
        return Ok(None);
    }

    // 1. Privacy check BEFORE reading any potentially sensitive or delayed-rendered data!
    let privacy = read_privacy_flags(fmts);
    let source_app = unsafe {
        let owner = GetClipboardOwner().unwrap_or_default();
        if !owner.0.is_null() {
            inspect_hwnd_source(owner)
        } else {
            inspect_hwnd_source(GetForegroundWindow())
        }
    };

    if privacy.should_skip_history() {
        return Ok(Some(CapturedClipboard {
            sequence_number: seq,
            source_app,
            privacy,
            payloads: Vec::new(),
            file_paths: Vec::new(),
        }));
    }

    let mut payloads = Vec::with_capacity(4);
    // Copy the packed list once. Never enumerate with per-index DragQueryFileW
    // (each call scans from the start) or ask the shell to render thumbnails.
    if unsafe { IsClipboardFormatAvailable(CF_HDROP).is_ok() } {
        if let Some(raw) = read_raw_global_bytes(CF_HDROP, max_format_bytes.min(32 << 20))? {
            drop(_guard);
            let Some(file_paths) = decode_drop_list(&raw) else {
                return Ok(None);
            };
            payloads.push(ClipboardPayload {
                kind: ClipboardFormatKind::FileList,
                bytes: file_paths.join("\n").into_bytes(),
            });
            return Ok(Some(CapturedClipboard {
                sequence_number: seq,
                source_app,
                privacy,
                payloads,
                file_paths,
            }));
        }
    }
    let file_paths = Vec::new();

    // 3. CF_UNICODETEXT
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT).is_ok() } {
        if let Ok(Some(text)) = read_unicode_text(max_format_bytes) {
            if !text.is_empty() {
                payloads.push(ClipboardPayload {
                    kind: ClipboardFormatKind::PlainText,
                    bytes: text.into_bytes(),
                });
            }
        }
    }

    // 4. HTML Format
    if fmts.html != 0 && unsafe { IsClipboardFormatAvailable(fmts.html).is_ok() } {
        if let Ok(Some(raw)) = read_raw_global_bytes(fmts.html, max_format_bytes) {
            let trimmed = trim_trailing_nuls(&raw);
            if !trimmed.is_empty() {
                payloads.push(ClipboardPayload {
                    kind: ClipboardFormatKind::Html,
                    bytes: trimmed.to_vec(),
                });
            }
        }
    }

    // 5. Rich Text Format
    if fmts.rtf != 0 && unsafe { IsClipboardFormatAvailable(fmts.rtf).is_ok() } {
        if let Ok(Some(raw)) = read_raw_global_bytes(fmts.rtf, max_format_bytes) {
            let trimmed = trim_trailing_nuls(&raw);
            if !trimmed.is_empty() {
                payloads.push(ClipboardPayload {
                    kind: ClipboardFormatKind::Rtf,
                    bytes: trimmed.to_vec(),
                });
            }
        }
    }

    // 6. Image (PNG preferred -> fallback to CF_DIBV5 -> CF_DIB converted to PNG)
    let has_png = fmts.png != 0 && unsafe { IsClipboardFormatAvailable(fmts.png).is_ok() };
    let mut captured_image = false;
    if has_png {
        if let Ok(Some(png_bytes)) = read_raw_global_bytes(fmts.png, max_format_bytes) {
            if let Ok((width, height)) = read_png_dimensions(&png_bytes) {
                payloads.push(ClipboardPayload {
                    kind: ClipboardFormatKind::ImagePng { width, height },
                    bytes: png_bytes,
                });
                captured_image = true;
            }
        }
    }

    if !captured_image {
        let dib_fmt = if unsafe { IsClipboardFormatAvailable(CF_DIBV5).is_ok() } {
            Some(CF_DIBV5)
        } else if unsafe { IsClipboardFormatAvailable(CF_DIB).is_ok() } {
            Some(CF_DIB)
        } else {
            None
        };

        if let Some(fmt_id) = dib_fmt {
            if let Ok(Some(dib_bytes)) = read_raw_global_bytes(fmt_id, max_format_bytes) {
                match dib_to_png(&dib_bytes) {
                    Ok((png_bytes, width, height)) => {
                        payloads.push(ClipboardPayload {
                            kind: ClipboardFormatKind::ImagePng { width, height },
                            bytes: png_bytes,
                        });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "skipping undecodable DIB clipboard payload");
                    }
                }
            }
        }
    }

    Ok(Some(CapturedClipboard {
        sequence_number: seq,
        source_app,
        privacy,
        payloads,
        file_paths,
    }))
}

fn read_privacy_flags(fmts: &RegisteredFormats) -> PrivacyFlags {
    let exclude_monitor = fmts.exclude_monitor != 0
        && unsafe { IsClipboardFormatAvailable(fmts.exclude_monitor).is_ok() };
    let viewer_ignore = fmts.viewer_ignore != 0
        && unsafe { IsClipboardFormatAvailable(fmts.viewer_ignore).is_ok() };

    let can_include_history = if fmts.can_include_history != 0
        && unsafe { IsClipboardFormatAvailable(fmts.can_include_history).is_ok() }
    {
        read_dword_format(fmts.can_include_history).unwrap_or(1) != 0
    } else {
        true
    };

    let can_upload_cloud = if fmts.can_upload_cloud != 0
        && unsafe { IsClipboardFormatAvailable(fmts.can_upload_cloud).is_ok() }
    {
        read_dword_format(fmts.can_upload_cloud).unwrap_or(1) != 0
    } else {
        true
    };

    PrivacyFlags {
        exclude_monitor,
        can_include_history,
        can_upload_cloud,
        viewer_ignore,
    }
}

fn read_dword_format(format_id: u32) -> Option<u32> {
    let bytes = read_raw_global_bytes(format_id, 64).ok()??;
    if bytes.len() >= 4 {
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else {
        None
    }
}

fn read_raw_global_bytes(format_id: u32, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    unsafe {
        let Ok(handle) = GetClipboardData(format_id) else {
            return Ok(None);
        };
        if handle.0.is_null() {
            return Ok(None);
        }
        let hglobal = HGLOBAL(handle.0);
        let size = GlobalSize(hglobal);
        if size == 0 {
            return Ok(None);
        }
        if size > max_bytes {
            return Err(Win32Error::FormatTooLarge {
                actual: size,
                limit: max_bytes,
            });
        }
        let ptr = GlobalLock(hglobal);
        if ptr.is_null() {
            return Ok(None);
        }
        let slice = std::slice::from_raw_parts(ptr as *const u8, size);
        let out = slice.to_vec();
        let _ = GlobalUnlock(hglobal);
        Ok(Some(out))
    }
}

fn read_unicode_text(max_bytes: usize) -> Result<Option<String>> {
    let Some(raw) = read_raw_global_bytes(CF_UNICODETEXT, max_bytes)? else {
        return Ok(None);
    };
    let u16_len = raw.len() / 2;
    let mut wide = Vec::with_capacity(u16_len);
    for chunk in raw.chunks_exact(2) {
        let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
        if ch == 0 {
            break;
        }
        wide.push(ch);
    }
    Ok(Some(String::from_utf16_lossy(&wide)))
}

// A malformed or over-limit list is ignored in full. Never replay a partial selection.
fn decode_drop_list(raw: &[u8]) -> Option<Vec<String>> {
    let header = std::mem::size_of::<DROPFILES>();
    if raw.len() < header {
        return None;
    }
    let start = u32::from_le_bytes(raw[..4].try_into().ok()?) as usize;
    if start < header {
        return None;
    }
    let data = raw.get(start..)?;
    let wide: Vec<u16> = if raw[16..20] != [0; 4] {
        data.chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect()
    } else {
        let mut buf = vec![0; data.len()];
        let n = unsafe {
            MultiByteToWideChar(
                CP_ACP,
                MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
                data,
                Some(&mut buf),
            )
        };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        buf
    };
    let mut files = Vec::new();
    let mut rest = wide.as_slice();
    loop {
        let end = rest.iter().position(|&ch| ch == 0)?;
        if end == 0 {
            return (!files.is_empty()).then_some(files);
        }
        if files.len() >= 200_000 || end > 32_767 {
            return None;
        }
        let path = String::from_utf16(&rest[..end]).ok()?;
        if path.contains(['\r', '\n']) {
            return None;
        }
        files.push(path);
        rest = &rest[end + 1..];
    }
}

#[cfg(test)]
mod drop_list_tests {
    use super::*;
    #[test]
    fn packed_drop_list_round_trip() {
        let mut raw = vec![0u8; 20];
        raw[0] = 20;
        raw[16] = 1;
        let lines: Vec<_> = (0..10000)
            .map(|i| format!(r"C:\素材\视频 {i}.mp4"))
            .collect();
        for w in lines.join("\0").encode_utf16().chain([0, 0]) {
            raw.extend(w.to_le_bytes())
        }
        assert_eq!(decode_drop_list(&raw).unwrap(), lines);
        raw.pop();
        assert!(decode_drop_list(&raw).is_none());
        raw[0] = 4;
        assert!(decode_drop_list(&raw).is_none());
        raw.truncate(20);
        raw[0] = 20;
        raw[16] = 0;
        raw.extend(b"C:\\a\0D:\\b\0\0");
        assert_eq!(decode_drop_list(&raw).unwrap(), [r"C:\a", r"D:\b"]);
    }
}

fn trim_trailing_nuls(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == 0 {
        end -= 1;
    }
    &bytes[..end]
}

/// Current Win32 clipboard sequence number (monotonically incremented on every clipboard change).
pub fn clipboard_sequence_number() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

#[derive(Debug, Default)]
struct ReadReceiptState {
    first_render_at: Option<Instant>,
    last_render_at: Option<Instant>,
    rendered_formats: Vec<u32>,
}

/// Delivery receipt returned by [`write_clipboard_for_paste`] when consumption monitoring
/// (Win32 delayed rendering `WM_RENDERFORMAT`) is active.
///
/// Signals the exact moment the target application calls `GetClipboardData` after receiving
/// `Ctrl+V`, eliminating premature clipboard overwrites between multi-phase paste steps.
#[derive(Debug, Default)]
pub struct ClipboardReadReceipt {
    state: parking_lot::Mutex<ReadReceiptState>,
    cv: parking_lot::Condvar,
}

impl ClipboardReadReceipt {
    fn new() -> Self {
        Self::default()
    }

    fn mark_rendered(&self, format_id: u32, at: Instant) {
        let mut guard = self.state.lock();
        if guard.first_render_at.is_none() {
            guard.first_render_at = Some(at);
        }
        guard.last_render_at = Some(at);
        if !guard.rendered_formats.contains(&format_id) {
            guard.rendered_formats.push(format_id);
        }
        self.cv.notify_all();
    }

    /// Block until the target app requests any data format at or after `after`, or until
    /// `timeout` elapses. Returns `true` if a post-`after` clipboard read was observed.
    pub fn wait_consumed_after(&self, after: Instant, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut guard = self.state.lock();
        loop {
            if guard.last_render_at.is_some_and(|t| t >= after) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            self.cv.wait_until(&mut guard, deadline);
        }
    }

    /// Snapshot of format IDs rendered so far (useful for tests/diagnostics).
    pub fn rendered_formats(&self) -> Vec<u32> {
        self.state.lock().rendered_formats.clone()
    }
}

struct SerializedClipboardData {
    /// Primary content formats (`CF_UNICODETEXT`, `HTML`, `RTF`, `PNG`, `CF_DIB`, `CF_HDROP`).
    /// These can be registered with delayed rendering (`WM_RENDERFORMAT`) for consumption tracking.
    data_formats: Vec<(u32, Arc<Vec<u8>>)>,
    /// Small eager metadata formats (e.g. `Preferred DropEffect`).
    eager_metadata: Vec<(u32, Vec<u8>)>,
}

fn serialize_payloads(payloads: &[ClipboardPayload]) -> SerializedClipboardData {
    let fmts = formats();
    let mut data_formats: Vec<(u32, Arc<Vec<u8>>)> = Vec::with_capacity(payloads.len() * 2);
    let mut eager_metadata: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut push_data = |fmt: u32, bytes: Vec<u8>| {
        if fmt == 0 {
            return;
        }
        if let Some(existing) = data_formats.iter_mut().find(|(id, _)| *id == fmt) {
            existing.1 = Arc::new(bytes);
        } else {
            data_formats.push((fmt, Arc::new(bytes)));
        }
    };

    for payload in payloads {
        match &payload.kind {
            ClipboardFormatKind::PlainText => {
                let text = String::from_utf8_lossy(&payload.bytes);
                let mut wide: Vec<u16> = text.encode_utf16().collect();
                wide.push(0);
                let raw: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                push_data(CF_UNICODETEXT, raw);
            }
            ClipboardFormatKind::Html => {
                let html_bytes = if payload.bytes.starts_with(b"Version:") {
                    let mut v = payload.bytes.clone();
                    if v.last() != Some(&0) {
                        v.push(0);
                    }
                    v
                } else {
                    wrap_cf_html(&String::from_utf8_lossy(&payload.bytes))
                };
                push_data(fmts.html, html_bytes);
            }
            ClipboardFormatKind::Rtf => {
                let mut v = payload.bytes.clone();
                if v.last() != Some(&0) {
                    v.push(0);
                }
                push_data(fmts.rtf, v);
            }
            ClipboardFormatKind::ImagePng { .. } => {
                // PNG for modern apps + CF_DIB for Win32/legacy compatibility.
                push_data(fmts.png, payload.bytes.clone());
                if let Ok(dib) = png_to_dib(&payload.bytes) {
                    push_data(CF_DIB, dib);
                }
            }
            ClipboardFormatKind::FileList => {
                let text = String::from_utf8_lossy(&payload.bytes);
                let paths: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if !paths.is_empty() {
                    push_data(CF_HDROP, encode_hdrop_bytes(&paths));
                    // Always force DROPEFFECT_COPY (1) so replaying history NEVER cuts/deletes source files!
                    if fmts.preferred_drop_effect != 0 {
                        eager_metadata.push((fmts.preferred_drop_effect, 1u32.to_le_bytes().to_vec()));
                    }
                }
            }
        }
    }

    SerializedClipboardData {
        data_formats,
        eager_metadata,
    }
}

const WM_PASTE_OWNER_SET_OFFER: u32 = WM_APP + 11;
const WM_PASTE_OWNER_MATERIALIZE: u32 = WM_APP + 12;

struct ActiveDelayedOffer {
    formats: HashMap<u32, Arc<Vec<u8>>>,
    receipt: Arc<ClipboardReadReceipt>,
}

struct SetOfferCommand {
    serialized: SerializedClipboardData,
    mark_internal: bool,
    reply: Sender<Result<(u32, Arc<ClipboardReadReceipt>)>>,
}

struct PasteOwnerClient {
    hwnd_raw: isize,
    cmd_tx: Sender<OwnerCommand>,
}

enum OwnerCommand {
    SetOffer(SetOfferCommand),
    Materialize(Sender<Result<()>>),
}

static PASTE_OWNER_CLIENT: OnceLock<std::result::Result<PasteOwnerClient, String>> = OnceLock::new();
static PASTE_OWNER_CMD_RX: OnceLock<parking_lot::Mutex<Option<Receiver<OwnerCommand>>>> =
    OnceLock::new();
static ACTIVE_DELAYED_OFFER: OnceLock<parking_lot::Mutex<Option<ActiveDelayedOffer>>> =
    OnceLock::new();

fn active_offer_cell() -> &'static parking_lot::Mutex<Option<ActiveDelayedOffer>> {
    ACTIVE_DELAYED_OFFER.get_or_init(|| parking_lot::Mutex::new(None))
}

fn ensure_paste_owner() -> Result<&'static PasteOwnerClient> {
    let res = PASTE_OWNER_CLIENT.get_or_init(|| {
        let (cmd_tx, cmd_rx) = bounded::<OwnerCommand>(16);
        let rx_cell = PASTE_OWNER_CMD_RX.get_or_init(|| parking_lot::Mutex::new(None));
        *rx_cell.lock() = Some(cmd_rx);

        let (ready_tx, ready_rx) = bounded::<std::result::Result<isize, String>>(1);
        let spawn = thread::Builder::new()
            .name("rust-clip-paste-owner".into())
            .spawn(move || unsafe {
                let class_name = w!("RustClipPasteOwnerClass");
                let hinstance = GetModuleHandleW(None).unwrap_or_default();
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(paste_owner_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("RustClipPasteOwner"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(hinstance.into()),
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("CreateWindowExW(paste owner) failed: {e}")));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
        if let Err(e) = spawn {
            return Err(format!("paste owner thread spawn failed: {e}"));
        }
        let hwnd_raw = ready_rx
            .recv()
            .map_err(|_| "paste owner thread exited early".to_string())??;
        Ok(PasteOwnerClient { hwnd_raw, cmd_tx })
    });
    match res {
        Ok(client) => Ok(client),
        Err(msg) => Err(Win32Error::InvalidArg(msg.clone())),
    }
}

/// Pump any pending `WM_RENDERFORMAT` / `WM_RENDERALLFORMATS` messages on the paste-owner
/// thread while waiting to acquire `OpenClipboard`, preventing any deadlock if the target
/// app is actively requesting our previous phase's delayed format at that exact millisecond.
unsafe fn open_clipboard_on_owner_thread(hwnd: HWND) -> Result<()> {
    for (idx, delay_ms) in OPEN_BACKOFF_MS.iter().enumerate() {
        if unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
            return Ok(());
        }
        if idx + 1 < OPEN_BACKOFF_MS.len() {
            let until = Instant::now() + Duration::from_millis(*delay_ms);
            loop {
                let mut msg = MSG::default();
                while unsafe {
                    PeekMessageW(
                        &mut msg,
                        Some(hwnd),
                        WM_RENDERFORMAT,
                        WM_RENDERALLFORMATS,
                        PM_REMOVE,
                    )
                }
                .as_bool()
                {
                    unsafe {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
                if Instant::now() >= until {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
    Err(Win32Error::ClipboardBusy {
        attempts: OPEN_BACKOFF_MS.len() as u32,
    })
}

fn sync_self_write_sequence() {
    let post_seq = unsafe { GetClipboardSequenceNumber() };
    if post_seq != 0 {
        LAST_SELF_WRITE_SEQ.store(post_seq, Ordering::Release);
        if let Some(cell) = MONITOR_STATE.get() {
            if let Some(st) = cell.lock().as_mut() {
                st.last_seq = post_seq;
            }
        }
    }
}

unsafe extern "system" fn paste_owner_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_RENDERFORMAT => {
            let format_id = wparam.0 as u32;
            let entry = {
                let guard = active_offer_cell().lock();
                guard.as_ref().and_then(|offer| {
                    offer
                        .formats
                        .get(&format_id)
                        .cloned()
                        .map(|bytes| (bytes, Arc::clone(&offer.receipt)))
                })
            };
            if let Some((bytes, receipt)) = entry {
                // Inside WM_RENDERFORMAT the clipboard is ALREADY open by the requesting app.
                // Never call OpenClipboard/CloseClipboard here — just supply the HGLOBAL!
                if set_global_clipboard_data(format_id, &bytes).is_ok() {
                    receipt.mark_rendered(format_id, Instant::now());
                }
            }
            LRESULT(0)
        }
        WM_RENDERALLFORMATS => {
            let formats_snapshot: Vec<(u32, Arc<Vec<u8>>)> = {
                let guard = active_offer_cell().lock();
                guard
                    .as_ref()
                    .map(|offer| {
                        offer
                            .formats
                            .iter()
                            .map(|(&k, v)| (k, Arc::clone(v)))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            if !formats_snapshot.is_empty() && unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
                for (fmt_id, bytes) in formats_snapshot {
                    let _ = set_global_clipboard_data(fmt_id, &bytes);
                }
                unsafe {
                    let _ = CloseClipboard();
                }
            }
            LRESULT(0)
        }
        WM_DESTROYCLIPBOARD => {
            *active_offer_cell().lock() = None;
            LRESULT(0)
        }
        WM_PASTE_OWNER_SET_OFFER | WM_PASTE_OWNER_MATERIALIZE => {
            let commands: Vec<OwnerCommand> = {
                let mut out = Vec::new();
                if let Some(cell) = PASTE_OWNER_CMD_RX.get() {
                    if let Some(rx) = cell.lock().as_ref() {
                        while let Ok(cmd) = rx.try_recv() {
                            out.push(cmd);
                        }
                    }
                }
                out
            };
            for cmd in commands {
                match cmd {
                    OwnerCommand::SetOffer(req) => {
                        let result = (|| -> Result<(u32, Arc<ClipboardReadReceipt>)> {
                            let _access = CLIPBOARD_ACCESS
                                .try_lock_for(Duration::from_millis(850))
                                .ok_or(Win32Error::ClipboardBusy { attempts: 1 })?;
                            unsafe { open_clipboard_on_owner_thread(hwnd)? };

                            let outcome = (|| -> Result<(u32, Arc<ClipboardReadReceipt>)> {
                                unsafe {
                                    EmptyClipboard()
                                        .map_err(|e| Win32Error::api("EmptyClipboard", e))?;
                                }
                                // EmptyClipboard synchronously dispatched WM_DESTROYCLIPBOARD above,
                                // clearing any previous offer. Now install the new offer.
                                let receipt = Arc::new(ClipboardReadReceipt::new());
                                let mut map = HashMap::with_capacity(req.serialized.data_formats.len());
                                for (fmt_id, bytes) in &req.serialized.data_formats {
                                    map.insert(*fmt_id, Arc::clone(bytes));
                                }
                                *active_offer_cell().lock() = Some(ActiveDelayedOffer {
                                    formats: map,
                                    receipt: Arc::clone(&receipt),
                                });

                                // Register primary content formats with NULL handle (delayed rendering).
                                // Per Win32 docs, SetClipboardData(fmt, NULL) returns NULL on success;
                                // windows-rs treats NULL as Err, so clear & inspect GetLastError() instead.
                                for (fmt_id, _) in &req.serialized.data_formats {
                                    unsafe {
                                        SetLastError(WIN32_ERROR(0));
                                        let _ = SetClipboardData(*fmt_id, None);
                                        let err = GetLastError();
                                        if err.0 != 0 {
                                            return Err(Win32Error::api(
                                                "SetClipboardData(delayed)",
                                                windows::core::Error::from(err),
                                            ));
                                        }
                                    }
                                }
                                // Write small metadata & anti-loop markers EAGERLY so monitors skip
                                // without triggering WM_RENDERFORMAT.
                                for (fmt_id, bytes) in &req.serialized.eager_metadata {
                                    let _ = set_global_clipboard_data(*fmt_id, bytes);
                                }
                                let write_tag = stamp_internal_markers(req.mark_internal);
                                Ok((write_tag, receipt))
                            })();

                            unsafe {
                                let _ = CloseClipboard();
                            }
                            if outcome.is_ok() && req.mark_internal {
                                sync_self_write_sequence();
                            }
                            outcome
                        })();
                        let _ = req.reply.send(result);
                    }
                    OwnerCommand::Materialize(reply) => {
                        let result = (|| -> Result<()> {
                            let snapshot: Vec<(u32, Arc<Vec<u8>>)> = {
                                let guard = active_offer_cell().lock();
                                match guard.as_ref() {
                                    Some(offer) => offer
                                        .formats
                                        .iter()
                                        .map(|(&k, v)| (k, Arc::clone(v)))
                                        .collect(),
                                    None => return Ok(()),
                                }
                            };
                            let _access = CLIPBOARD_ACCESS
                                .try_lock_for(Duration::from_millis(850))
                                .ok_or(Win32Error::ClipboardBusy { attempts: 1 })?;
                            unsafe { open_clipboard_on_owner_thread(hwnd)? };
                            let still_owner = unsafe { GetClipboardOwner() }
                                .map(|o| o == hwnd)
                                .unwrap_or(false);
                            if still_owner {
                                for (fmt_id, bytes) in snapshot {
                                    let _ = set_global_clipboard_data(fmt_id, &bytes);
                                }
                            }
                            unsafe {
                                let _ = CloseClipboard();
                            }
                            sync_self_write_sequence();
                            Ok(())
                        })();
                        let _ = reply.send(result);
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            *active_offer_cell().lock() = None;
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Write payloads to clipboard, optionally using delayed rendering (`WM_RENDERFORMAT`)
/// so the caller receives a [`ClipboardReadReceipt`] when the target app consumes `Ctrl+V`.
///
/// Use `monitor_consumption = true` ONLY for intermediate phases of a multi-phase delivery;
/// use `monitor_consumption = false` (or [`write_clipboard`]) for final/standalone writes
/// so the clipboard keeps concrete data permanently.
pub fn write_clipboard_for_paste(
    payloads: &[ClipboardPayload],
    mark_internal: bool,
    monitor_consumption: bool,
) -> Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
    if !monitor_consumption {
        let tag = write_clipboard(payloads, mark_internal)?;
        return Ok((tag, None));
    }
    let serialized = serialize_payloads(payloads);
    if serialized.data_formats.is_empty() {
        let tag = write_clipboard(payloads, mark_internal)?;
        return Ok((tag, None));
    }
    let client = ensure_paste_owner()?;
    let (reply_tx, reply_rx) = bounded(1);
    client
        .cmd_tx
        .send(OwnerCommand::SetOffer(SetOfferCommand {
            serialized,
            mark_internal,
            reply: reply_tx,
        }))
        .map_err(|_| Win32Error::InvalidArg("paste owner channel closed".into()))?;
    unsafe {
        let _ = PostMessageW(
            Some(HWND(client.hwnd_raw as *mut _)),
            WM_PASTE_OWNER_SET_OFFER,
            WPARAM(0),
            LPARAM(0),
        );
    }
    let (tag, receipt) = reply_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| Win32Error::ClipboardBusy { attempts: 1 })??;
    Ok((tag, Some(receipt)))
}

/// If the clipboard currently holds a delayed-rendered offer from [`write_clipboard_for_paste`],
/// materialize all its formats eagerly into concrete Win32 clipboard memory (for example if
/// a multi-phase paste aborts early due to focus change so manual `Ctrl+V` still works).
pub fn materialize_pending_paste_offer() -> Result<()> {
    if active_offer_cell().lock().is_none() {
        return Ok(());
    }
    let Some(Ok(client)) = PASTE_OWNER_CLIENT.get() else {
        return Ok(());
    };
    let (reply_tx, reply_rx) = bounded(1);
    if client
        .cmd_tx
        .send(OwnerCommand::Materialize(reply_tx))
        .is_err()
    {
        return Ok(());
    }
    unsafe {
        let _ = PostMessageW(
            Some(HWND(client.hwnd_raw as *mut _)),
            WM_PASTE_OWNER_MATERIALIZE,
            WPARAM(0),
            LPARAM(0),
        );
    }
    let _ = reply_rx.recv_timeout(Duration::from_secs(2));
    Ok(())
}

fn stamp_internal_markers(mark_internal: bool) -> u32 {
    let fmts = formats();
    let write_tag = unsafe { GetClipboardSequenceNumber() };
    if mark_internal {
        if fmts.internal_ignore != 0 {
            let _ = set_global_clipboard_data(fmts.internal_ignore, &write_tag.to_le_bytes());
        }
        // Also signal Windows native clipboard history & other monitors to skip our paste replay.
        if fmts.exclude_monitor != 0 {
            let _ = set_global_clipboard_data(fmts.exclude_monitor, &1u32.to_le_bytes());
        }
        if fmts.can_include_history != 0 {
            let _ = set_global_clipboard_data(fmts.can_include_history, &0u32.to_le_bytes());
        }
        let seq = unsafe { GetClipboardSequenceNumber() };
        LAST_SELF_WRITE_SEQ.store(seq, Ordering::Release);
    }
    write_tag
}

/// Write the payloads and return their sequence number before marking, used as a restore tag.
///
/// When `mark_internal` is `true`, stamps `RustClip.InternalWrite` AND updates
/// `LAST_SELF_WRITE_SEQ` so the clipboard listener ignores this self-write.
pub fn write_clipboard(payloads: &[ClipboardPayload], mark_internal: bool) -> Result<u32> {
    let guard = ClipboardGuard::open(true)?;
    let write_tag = write_open_clipboard(payloads, mark_internal)?;
    guard.finish_write(mark_internal);
    Ok(write_tag)
}

/// Windows can advance the sequence while synthesizing additional formats
/// on close. Compare the write tag saved with the payload instead. Hold the
/// clipboard open across comparison and replacement to avoid a check/write race.
pub fn restore_if_unchanged(payloads: &[ClipboardPayload], expected_seq: u32) -> Result<bool> {
    let guard = ClipboardGuard::open(true)?;
    if expected_seq == 0 || read_dword_format(formats().internal_ignore) != Some(expected_seq) {
        return Ok(false);
    }
    write_open_clipboard(payloads, true)?;
    guard.finish_write(true);
    Ok(true)
}

fn write_open_clipboard(payloads: &[ClipboardPayload], mark_internal: bool) -> Result<u32> {
    unsafe {
        EmptyClipboard().map_err(|e| Win32Error::api("EmptyClipboard", e))?;
    }

    let serialized = serialize_payloads(payloads);
    for (fmt_id, bytes) in &serialized.data_formats {
        set_global_clipboard_data(*fmt_id, bytes)?;
    }
    for (fmt_id, bytes) in &serialized.eager_metadata {
        let _ = set_global_clipboard_data(*fmt_id, bytes);
    }

    Ok(stamp_internal_markers(mark_internal))
}

/// Convenience helper: write plain UTF-8 text to clipboard.
pub fn write_plain_text(text: &str, mark_internal: bool) -> Result<u32> {
    write_clipboard(
        &[ClipboardPayload {
            kind: ClipboardFormatKind::PlainText,
            bytes: text.as_bytes().to_vec(),
        }],
        mark_internal,
    )
}

/// Write a privacy-marked test payload (useful for automated privacy firewall tests).
pub fn write_private_text_for_test(text: &str) -> Result<u32> {
    let fmts = formats();
    let _guard = ClipboardGuard::open(true)?;
    unsafe {
        EmptyClipboard().map_err(|e| Win32Error::api("EmptyClipboard", e))?;
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    let raw: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
    set_global_clipboard_data(CF_UNICODETEXT, &raw)?;
    if fmts.exclude_monitor != 0 {
        set_global_clipboard_data(fmts.exclude_monitor, &1u32.to_le_bytes())?;
    }
    if fmts.can_include_history != 0 {
        set_global_clipboard_data(fmts.can_include_history, &0u32.to_le_bytes())?;
    }
    Ok(unsafe { GetClipboardSequenceNumber() })
}

fn encode_hdrop_bytes(paths: &[&str]) -> Vec<u8> {
    let header_size = std::mem::size_of::<DROPFILES>();
    let mut wide_chars: Vec<u16> = Vec::new();
    for p in paths {
        wide_chars.extend(OsStr::new(p).encode_wide());
        wide_chars.push(0);
    }
    wide_chars.push(0); // double-NUL terminator

    let mut buf = vec![0u8; header_size + wide_chars.len() * 2];
    let dropfiles = DROPFILES {
        pFiles: header_size as u32,
        pt: windows::Win32::Foundation::POINT { x: 0, y: 0 },
        fNC: false.into(),
        fWide: true.into(),
    };
    unsafe {
        std::ptr::copy_nonoverlapping(
            &dropfiles as *const DROPFILES as *const u8,
            buf.as_mut_ptr(),
            header_size,
        );
        std::ptr::copy_nonoverlapping(
            wide_chars.as_ptr() as *const u8,
            buf.as_mut_ptr().add(header_size),
            wide_chars.len() * 2,
        );
    }
    buf
}

fn set_global_clipboard_data(format_id: u32, bytes: &[u8]) -> Result<()> {
    unsafe {
        let hglobal = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1))
            .map_err(|e| Win32Error::api("GlobalAlloc", e))?;
        let ptr = GlobalLock(hglobal);
        if ptr.is_null() {
            let _ = GlobalFree(Some(hglobal));
            return Err(Win32Error::InvalidArg("GlobalLock returned null".into()));
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        let _ = GlobalUnlock(hglobal);

        if let Err(e) = SetClipboardData(format_id, Some(HANDLE(hglobal.0))) {
            let _ = GlobalFree(Some(hglobal));
            return Err(Win32Error::api("SetClipboardData", e));
        }
        Ok(())
    }
}

/// Format an arbitrary HTML snippet into Windows `CF_HTML` Version:0.9 wire format.
pub fn wrap_cf_html(fragment: &str) -> Vec<u8> {
    let prefix = "<html>\r\n<body>\r\n<!--StartFragment-->";
    let suffix = "<!--EndFragment-->\r\n</body>\r\n</html>";
    // Fixed 10-digit offsets make header length deterministic (105 bytes).
    let dummy_header = "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\nStartFragment:0000000000\r\nEndFragment:0000000000\r\n";
    let start_html = dummy_header.len();
    let start_frag = start_html + prefix.len();
    let end_frag = start_frag + fragment.len();
    let end_html = end_frag + suffix.len();
    let mut out = format!(
        "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n{prefix}{fragment}{suffix}\0"
    );
    out.shrink_to_fit();
    out.into_bytes()
}

/// Snapshot current clipboard payloads for Stealth Paste restoration.
pub fn snapshot_clipboard_for_restore() -> Option<Vec<ClipboardPayload>> {
    match read_current_clipboard(DEFAULT_MAX_FORMAT_BYTES) {
        Ok(Some(captured)) if !captured.privacy.should_skip_history() && !captured.is_empty() => {
            Some(captured.payloads)
        }
        _ => None,
    }
}

/// Background hidden message-only window subscribed via `AddClipboardFormatListener`.
pub struct ClipboardMonitor {
    hwnd_raw: isize,
    join_handle: Option<JoinHandle<()>>,
    rx: Receiver<CapturedClipboard>,
}

struct MonitorWindowState {
    tx: Sender<CapturedClipboard>,
    max_format_bytes: usize,
    last_seq: u32,
}

static MONITOR_STATE: OnceLock<parking_lot::Mutex<Option<MonitorWindowState>>> = OnceLock::new();

impl ClipboardMonitor {
    pub fn start(max_format_bytes: usize) -> Result<Self> {
        let (tx, rx) = bounded::<CapturedClipboard>(128);
        let state_cell = MONITOR_STATE.get_or_init(|| parking_lot::Mutex::new(None));
        *state_cell.lock() = Some(MonitorWindowState {
            tx,
            max_format_bytes,
            last_seq: unsafe { GetClipboardSequenceNumber() },
        });

        let (ready_tx, ready_rx) = bounded::<std::result::Result<isize, String>>(1);

        let join_handle = thread::Builder::new()
            .name("rust-clip-clipboard-monitor".into())
            .spawn(move || unsafe {
                let class_name = w!("RustClipClipboardMonitorClass");
                let hinstance = GetModuleHandleW(None).unwrap_or_default();

                let wc = WNDCLASSW {
                    lpfnWndProc: Some(monitor_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("RustClipClipboardMonitor"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(hinstance.into()),
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("CreateWindowExW failed: {e}")));
                        return;
                    }
                };

                if let Err(e) = AddClipboardFormatListener(hwnd) {
                    let _ = DestroyWindow(hwnd);
                    let _ = ready_tx.send(Err(format!("AddClipboardFormatListener failed: {e}")));
                    return;
                }

                let _ = ready_tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = RemoveClipboardFormatListener(hwnd);
            })
            .map_err(|e| Win32Error::InvalidArg(format!("monitor thread spawn failed: {e}")))?;

        let hwnd_raw = ready_rx
            .recv()
            .map_err(|_| Win32Error::InvalidArg("monitor thread exited early".into()))?
            .map_err(Win32Error::InvalidArg)?;

        Ok(Self {
            hwnd_raw,
            join_handle: Some(join_handle),
            rx,
        })
    }

    pub fn receiver(&self) -> &Receiver<CapturedClipboard> {
        &self.rx
    }

    pub fn set_paused(&self, paused: bool) {
        MONITOR_PAUSED.store(paused, Ordering::Release);
    }

    pub fn is_paused(&self) -> bool {
        MONITOR_PAUSED.load(Ordering::Acquire)
    }
}

impl Drop for ClipboardMonitor {
    fn drop(&mut self) {
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        if let Some(cell) = MONITOR_STATE.get() {
            *cell.lock() = None;
        }
    }
}

unsafe extern "system" fn monitor_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            if !MONITOR_PAUSED.load(Ordering::Acquire) && !accounts_active() {
                if let Some(cell) = MONITOR_STATE.get() {
                    let (max_bytes, should_process, tx_clone) = {
                        let mut guard = cell.lock();
                        if let Some(st) = guard.as_mut() {
                            let seq = unsafe { GetClipboardSequenceNumber() };
                            if seq != 0 && seq == st.last_seq {
                                (st.max_format_bytes, false, None)
                            } else {
                                (st.max_format_bytes, true, Some(st.tx.clone()))
                            }
                        } else {
                            (DEFAULT_MAX_FORMAT_BYTES, false, None)
                        }
                    };

                    if should_process {
                        if let Some(tx) = tx_clone {
                            match read_current_clipboard(max_bytes) {
                                Ok(Some(captured)) => {
                                    // The clipboard can change while waiting for the open lock.
                                    // Deduplicate the sequence actually read, not the earlier
                                    // notification. A queued WM_CLIPBOARDUPDATE may refer to it too.
                                    if let Some(state) = cell.lock().as_mut() {
                                        let actual = captured.sequence_number;
                                        if (actual == 0 || actual != state.last_seq)
                                            && !accounts_active()
                                            && tx.try_send(captured).is_ok()
                                        {
                                            state.last_seq = actual;
                                        }
                                    }
                                }
                                Ok(None) => {
                                    // Ignored internal write: advance last_seq so queued
                                    // WM_CLIPBOARDUPDATE messages for the same seq don't re-read.
                                    if let Some(state) = cell.lock().as_mut() {
                                        let seq = unsafe { GetClipboardSequenceNumber() };
                                        if seq != 0 {
                                            state.last_seq = seq;
                                        }
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "clipboard read failed on update");
                                }
                            }
                        }
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe {
                windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
