use crate::dib::{dib_to_png, png_to_dib, read_png_dimensions};
use crate::error::{Result, Win32Error};
use crate::process::inspect_hwnd_source;
use crate::types::{CapturedClipboard, ClipboardFormatKind, ClipboardPayload, PrivacyFlags, RUST_CLIP_IGNORE_FORMAT};
use crate::{spawn_hwnd_thread, to_wide};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, SetLastError,
    WIN32_ERROR, WPARAM,
};
use windows::Win32::Globalization::{CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
use windows::Win32::UI::Shell::DROPFILES;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetForegroundWindow,
    HWND_MESSAGE, MSG, PM_REMOVE, PeekMessageW, PostMessageW, PostQuitMessage, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY,
    WM_DESTROYCLIPBOARD, WM_RENDERALLFORMATS, WM_RENDERFORMAT,
};
use windows::core::{PCWSTR, w};

const CF_DIB: u32 = 8;
const CF_UNICODETEXT: u32 = 13;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;
/// Generous cap per clipboard format (256 MB) defending against delayed-render bombs.
pub const DEFAULT_MAX_FORMAT_BYTES: usize = 256 * 1024 * 1024;
const OPEN_BACKOFF_MS: [u64; 10] = [5, 10, 15, 25, 40, 60, 80, 100, 120, 150];
const WM_PASTE_OWNER_SET_OFFER: u32 = WM_APP + 11;
const WM_PASTE_OWNER_MATERIALIZE: u32 = WM_APP + 12;

static LAST_SELF_WRITE_SEQ: AtomicU32 = AtomicU32::new(0);
static MONITOR_PAUSED: AtomicBool = AtomicBool::new(false);
static ACCOUNT_WINDOW: AtomicBool = AtomicBool::new(false);
static CLIPBOARD_ACCESS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
static MONITOR_STATE: OnceLock<parking_lot::Mutex<Option<MonitorWindowState>>> = OnceLock::new();
static PASTE_OWNER_CLIENT: OnceLock<std::result::Result<PasteOwnerClient, String>> = OnceLock::new();
static PASTE_OWNER_CMD_RX: OnceLock<parking_lot::Mutex<Option<Receiver<OwnerCommand>>>> = OnceLock::new();
static ACTIVE_DELAYED_OFFER: OnceLock<parking_lot::Mutex<Option<ActiveDelayedOffer>>> = OnceLock::new();

pub fn accounts_active() -> bool {
    if ACCOUNT_WINDOW.load(Ordering::Acquire) { return true; }
    unsafe {
        if let Ok(h) = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, w!("Local\\RustClip.Accounts.Manager.v1")) {
            let _ = CloseHandle(h);
            return true;
        }
    }
    false
}
pub fn begin_accounts() -> bool { !accounts_active() && !ACCOUNT_WINDOW.swap(true, Ordering::AcqRel) }
pub fn end_accounts() {
    set_monitor_last_seq(unsafe { GetClipboardSequenceNumber() });
    ACCOUNT_WINDOW.store(false, Ordering::Release);
}

fn set_monitor_last_seq(seq: u32) {
    if let Some(cell) = MONITOR_STATE.get() && let Some(st) = cell.lock().as_mut() { st.last_seq = seq; }
}
fn sync_self_write_sequence() {
    let seq = unsafe { GetClipboardSequenceNumber() };
    if seq != 0 { LAST_SELF_WRITE_SEQ.store(seq, Ordering::Release); set_monitor_last_seq(seq); }
}

struct RegisteredFormats {
    html: u32, rtf: u32, png: u32, preferred_drop_effect: u32, exclude_monitor: u32,
    can_include_history: u32, can_upload_cloud: u32, viewer_ignore: u32, internal_ignore: u32,
}

fn register_format(name: &str) -> u32 {
    let wide = to_wide(name);
    unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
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

fn fmt_avail(id: u32) -> bool { id != 0 && unsafe { IsClipboardFormatAvailable(id).is_ok() } }
fn utf8_to_utf16_le_nul(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}
fn with_trailing_nul(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    if v.last() != Some(&0) { v.push(0); }
    v
}
fn trim_trailing_nuls(mut bytes: &[u8]) -> &[u8] {
    while let Some((&0, rest)) = bytes.split_last() { bytes = rest; }
    bytes
}
fn set_dword_if(fmt: u32, val: u32) {
    if fmt != 0 { let _ = set_global_clipboard_data(fmt, &val.to_le_bytes()); }
}
fn lock_clipboard_access() -> Result<parking_lot::MutexGuard<'static, ()>> {
    CLIPBOARD_ACCESS.try_lock_for(Duration::from_millis(850)).ok_or(Win32Error::ClipboardBusy { attempts: 1 })
}

fn open_clipboard_backoff(owner: Option<HWND>, pump_render: bool) -> Result<()> {
    for (idx, delay_ms) in OPEN_BACKOFF_MS.iter().enumerate() {
        if unsafe { OpenClipboard(owner) }.is_ok() { return Ok(()); }
        if idx + 1 < OPEN_BACKOFF_MS.len() {
            if !pump_render { thread::sleep(Duration::from_millis(*delay_ms)); continue; }
            let until = Instant::now() + Duration::from_millis(*delay_ms);
            loop {
                let mut msg = MSG::default();
                while unsafe { PeekMessageW(&mut msg, owner, WM_RENDERFORMAT, WM_RENDERALLFORMATS, PM_REMOVE) }.as_bool() {
                    unsafe { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
                }
                if Instant::now() >= until { break; }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
    Err(Win32Error::ClipboardBusy { attempts: OPEN_BACKOFF_MS.len() as u32 })
}

struct ClipboardGuard {
    owner: Option<HWND>,
    closed: bool,
    _lock: parking_lot::MutexGuard<'static, ()>,
}

impl ClipboardGuard {
    fn open(writing: bool) -> Result<Self> {
        let lock = lock_clipboard_access()?;
        let owner = if writing {
            Some(unsafe { CreateWindowExW(WINDOW_EX_STYLE(0), w!("STATIC"), w!("RustClip Write"), WINDOW_STYLE(0), 0, 0, 0, 0, Some(HWND_MESSAGE), None, None, None) }
                .map_err(|e| Win32Error::api("clipboard owner", e))?)
        } else { None };
        if let Err(e) = open_clipboard_backoff(owner, false) {
            if let Some(hwnd) = owner { unsafe { let _ = DestroyWindow(hwnd); } }
            return Err(e);
        }
        Ok(Self { owner, closed: false, _lock: lock })
    }
    fn close_raw(&mut self) {
        if self.closed { return; }
        self.closed = true;
        unsafe {
            let _ = CloseClipboard();
            if let Some(hwnd) = self.owner.take() { let _ = DestroyWindow(hwnd); }
        }
    }
    fn finish_write(mut self, mark_internal: bool) {
        self.close_raw();
        if mark_internal { sync_self_write_sequence(); }
    }
}
impl Drop for ClipboardGuard { fn drop(&mut self) { self.close_raw(); } }

/// Read the current Windows clipboard safely (privacy check, allowlist, size cap, DIB->PNG).
pub fn read_current_clipboard(max_format_bytes: usize) -> Result<Option<CapturedClipboard>> {
    let fmts = formats();
    let _guard = ClipboardGuard::open(false)?;
    let seq = unsafe { GetClipboardSequenceNumber() };
    if fmt_avail(fmts.internal_ignore) || (seq != 0 && seq == LAST_SELF_WRITE_SEQ.load(Ordering::Acquire)) {
        return Ok(None);
    }
    let privacy = PrivacyFlags {
        exclude_monitor: fmt_avail(fmts.exclude_monitor),
        viewer_ignore: fmt_avail(fmts.viewer_ignore),
        can_include_history: !fmt_avail(fmts.can_include_history) || read_dword_format(fmts.can_include_history).unwrap_or(1) != 0,
        can_upload_cloud: !fmt_avail(fmts.can_upload_cloud) || read_dword_format(fmts.can_upload_cloud).unwrap_or(1) != 0,
    };
    let source_app = unsafe {
        let owner = GetClipboardOwner().unwrap_or_default();
        inspect_hwnd_source(if !owner.0.is_null() { owner } else { GetForegroundWindow() })
    };
    if privacy.should_skip_history() {
        return Ok(Some(CapturedClipboard { sequence_number: seq, source_app, privacy, payloads: Vec::new(), file_paths: Vec::new() }));
    }
    let mut payloads = Vec::with_capacity(4);
    if fmt_avail(CF_HDROP) && let Some(raw) = read_raw_global_bytes(CF_HDROP, max_format_bytes.min(32 << 20))? {
        drop(_guard);
        let Some(file_paths) = decode_drop_list(&raw) else { return Ok(None); };
        payloads.push(ClipboardPayload { kind: ClipboardFormatKind::FileList, bytes: file_paths.join("\n").into_bytes() });
        return Ok(Some(CapturedClipboard { sequence_number: seq, source_app, privacy, payloads, file_paths }));
    }
    if fmt_avail(CF_UNICODETEXT) && let Ok(Some(text)) = read_unicode_text(max_format_bytes) && !text.is_empty() {
        payloads.push(ClipboardPayload { kind: ClipboardFormatKind::PlainText, bytes: text.into_bytes() });
    }
    for (fmt_id, kind) in [(fmts.html, ClipboardFormatKind::Html), (fmts.rtf, ClipboardFormatKind::Rtf)] {
        if fmt_avail(fmt_id) && let Ok(Some(raw)) = read_raw_global_bytes(fmt_id, max_format_bytes) {
            let trimmed = trim_trailing_nuls(&raw);
            if !trimmed.is_empty() { payloads.push(ClipboardPayload { kind, bytes: trimmed.to_vec() }); }
        }
    }
    let mut got_img = false;
    if fmt_avail(fmts.png) && let Ok(Some(png)) = read_raw_global_bytes(fmts.png, max_format_bytes)
        && let Ok((width, height)) = read_png_dimensions(&png)
    {
        payloads.push(ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width, height }, bytes: png });
        got_img = true;
    }
    if !got_img && let Some(fmt_id) = [CF_DIBV5, CF_DIB].into_iter().find(|&id| fmt_avail(id))
        && let Ok(Some(dib)) = read_raw_global_bytes(fmt_id, max_format_bytes)
    {
        match dib_to_png(&dib) {
            Ok((bytes, width, height)) => payloads.push(ClipboardPayload { kind: ClipboardFormatKind::ImagePng { width, height }, bytes }),
            Err(e) => tracing::debug!(error = %e, "skipping undecodable DIB clipboard payload"),
        }
    }
    Ok(Some(CapturedClipboard { sequence_number: seq, source_app, privacy, payloads, file_paths: Vec::new() }))
}

fn read_dword_format(format_id: u32) -> Option<u32> {
    let b = read_raw_global_bytes(format_id, 64).ok()??;
    (b.len() >= 4).then(|| u32::from_le_bytes(b[..4].try_into().unwrap()))
}

fn read_raw_global_bytes(format_id: u32, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    unsafe {
        let Ok(handle) = GetClipboardData(format_id) else { return Ok(None); };
        if handle.0.is_null() { return Ok(None); }
        let hglobal = HGLOBAL(handle.0);
        let size = GlobalSize(hglobal);
        if size == 0 { return Ok(None); }
        if size > max_bytes { return Err(Win32Error::FormatTooLarge { actual: size, limit: max_bytes }); }
        let ptr = GlobalLock(hglobal);
        if ptr.is_null() { return Ok(None); }
        let out = std::slice::from_raw_parts(ptr as *const u8, size).to_vec();
        let _ = GlobalUnlock(hglobal);
        Ok(Some(out))
    }
}

fn read_unicode_text(max_bytes: usize) -> Result<Option<String>> {
    let Some(raw) = read_raw_global_bytes(CF_UNICODETEXT, max_bytes)? else { return Ok(None); };
    let wide: Vec<u16> = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&ch| ch != 0).collect();
    Ok(Some(String::from_utf16_lossy(&wide)))
}

/// Directly read `CF_UNICODETEXT` from the clipboard without skipping self-writes or privacy flags.
/// Intended only for explicit user-initiated actions (e.g. `切号`); never persisted to history.
pub fn read_clipboard_plain_text_raw(max_bytes: usize) -> Result<Option<String>> {
    let _guard = ClipboardGuard::open(false)?;
    if !fmt_avail(CF_UNICODETEXT) { return Ok(None); }
    read_unicode_text(max_bytes)
}

// A malformed or over-limit list is ignored in full. Never replay a partial selection.
fn decode_drop_list(raw: &[u8]) -> Option<Vec<String>> {
    let header = std::mem::size_of::<DROPFILES>();
    let start = u32::from_le_bytes(raw.get(..4)?.try_into().ok()?) as usize;
    if raw.len() < header || start < header { return None; }
    let data = raw.get(start..)?;
    let wide: Vec<u16> = if raw[16..20] != [0; 4] {
        data.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect()
    } else {
        let mut buf = vec![0; data.len()];
        let n = unsafe { MultiByteToWideChar(CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), data, Some(&mut buf)) };
        if n <= 0 { return None; }
        buf.truncate(n as usize);
        buf
    };
    let (mut files, mut rest) = (Vec::new(), wide.as_slice());
    loop {
        let end = rest.iter().position(|&ch| ch == 0)?;
        if end == 0 { return (!files.is_empty()).then_some(files); }
        if files.len() >= 200_000 || end > 32_767 { return None; }
        let path = String::from_utf16(&rest[..end]).ok()?;
        if path.contains(['\r', '\n']) { return None; }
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
        raw[0] = 20; raw[16] = 1;
        let lines: Vec<_> = (0..10000).map(|i| format!(r"C:\素材\视频 {i}.mp4")).collect();
        for w in lines.join("\0").encode_utf16().chain([0, 0]) { raw.extend(w.to_le_bytes()); }
        assert_eq!(decode_drop_list(&raw).unwrap(), lines);
        raw.pop(); assert!(decode_drop_list(&raw).is_none());
        raw[0] = 4; assert!(decode_drop_list(&raw).is_none());
        raw.truncate(20); raw[0] = 20; raw[16] = 0;
        raw.extend(b"C:\\a\0D:\\b\0\0");
        assert_eq!(decode_drop_list(&raw).unwrap(), [r"C:\a", r"D:\b"]);
    }
}

pub fn clipboard_sequence_number() -> u32 { unsafe { GetClipboardSequenceNumber() } }

#[derive(Debug, Default)]
struct ReadReceiptState { first_render_at: Option<Instant>, last_render_at: Option<Instant>, rendered_formats: Vec<u32> }

/// Delivery receipt returned by [`write_clipboard_for_paste`] for delayed-render consumption tracking.
#[derive(Debug, Default)]
pub struct ClipboardReadReceipt { state: parking_lot::Mutex<ReadReceiptState>, cv: parking_lot::Condvar }

impl ClipboardReadReceipt {
    fn mark_rendered(&self, format_id: u32, at: Instant) {
        let mut g = self.state.lock();
        g.first_render_at.get_or_insert(at);
        g.last_render_at = Some(at);
        if !g.rendered_formats.contains(&format_id) { g.rendered_formats.push(format_id); }
        self.cv.notify_all();
    }
    pub fn wait_consumed_after(&self, after: Instant, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.state.lock();
        loop {
            if g.last_render_at.is_some_and(|t| t >= after) { return true; }
            if Instant::now() >= deadline { return false; }
            self.cv.wait_until(&mut g, deadline);
        }
    }
    pub fn rendered_formats(&self) -> Vec<u32> { self.state.lock().rendered_formats.clone() }
}

struct SerializedClipboardData { data_formats: Vec<(u32, Arc<Vec<u8>>)>, eager_metadata: Vec<(u32, Vec<u8>)> }

fn serialize_payloads(payloads: &[ClipboardPayload]) -> SerializedClipboardData {
    let fmts = formats();
    let (mut data_formats, mut eager_metadata) = (Vec::<(u32, Arc<Vec<u8>>)>::with_capacity(payloads.len() * 2), Vec::new());
    let mut push = |fmt: u32, bytes: Vec<u8>| {
        if fmt == 0 { return; }
        if let Some(ex) = data_formats.iter_mut().find(|(id, _)| *id == fmt) { ex.1 = Arc::new(bytes); }
        else { data_formats.push((fmt, Arc::new(bytes))); }
    };
    for p in payloads {
        match &p.kind {
            ClipboardFormatKind::PlainText => push(CF_UNICODETEXT, utf8_to_utf16_le_nul(&String::from_utf8_lossy(&p.bytes))),
            ClipboardFormatKind::Html => {
                let bytes = if p.bytes.starts_with(b"Version:") { with_trailing_nul(&p.bytes) } else { wrap_cf_html(&String::from_utf8_lossy(&p.bytes)) };
                push(fmts.html, bytes);
            }
            ClipboardFormatKind::Rtf => push(fmts.rtf, with_trailing_nul(&p.bytes)),
            ClipboardFormatKind::ImagePng { .. } => {
                push(fmts.png, p.bytes.clone());
                if let Ok(dib) = png_to_dib(&p.bytes) { push(CF_DIB, dib); }
            }
            ClipboardFormatKind::FileList => {
                let text = String::from_utf8_lossy(&p.bytes);
                let paths: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if !paths.is_empty() {
                    push(CF_HDROP, encode_hdrop_bytes(&paths));
                    // Always force DROPEFFECT_COPY (1) so replaying never cuts/deletes source files.
                    if fmts.preferred_drop_effect != 0 { eager_metadata.push((fmts.preferred_drop_effect, 1u32.to_le_bytes().to_vec())); }
                }
            }
        }
    }
    SerializedClipboardData { data_formats, eager_metadata }
}

struct ActiveDelayedOffer { formats: HashMap<u32, Arc<Vec<u8>>>, receipt: Arc<ClipboardReadReceipt> }
struct PasteOwnerClient { hwnd_raw: isize, cmd_tx: Sender<OwnerCommand> }
enum OwnerCommand {
    SetOffer { serialized: SerializedClipboardData, mark_internal: bool, reply: Sender<Result<(u32, Arc<ClipboardReadReceipt>)>> },
    Materialize(Sender<Result<()>>),
}

fn active_offer_cell() -> &'static parking_lot::Mutex<Option<ActiveDelayedOffer>> {
    ACTIVE_DELAYED_OFFER.get_or_init(|| parking_lot::Mutex::new(None))
}
fn snapshot_offer_formats() -> Vec<(u32, Arc<Vec<u8>>)> {
    active_offer_cell().lock().as_ref()
        .map(|o| o.formats.iter().map(|(&k, v)| (k, Arc::clone(v))).collect()).unwrap_or_default()
}

fn ensure_paste_owner() -> Result<&'static PasteOwnerClient> {
    let res = PASTE_OWNER_CLIENT.get_or_init(|| {
        let (cmd_tx, cmd_rx) = bounded(16);
        *PASTE_OWNER_CMD_RX.get_or_init(|| parking_lot::Mutex::new(None)).lock() = Some(cmd_rx);
        let (hwnd_raw, _) = spawn_hwnd_thread(
            "rust-clip-paste-owner", "RustClipPasteOwnerClass", "RustClipPasteOwner",
            true, Some(paste_owner_wnd_proc), |_| Ok(()), |_, _| {},
        )?;
        Ok(PasteOwnerClient { hwnd_raw, cmd_tx })
    });
    res.as_ref().map_err(|m| Win32Error::InvalidArg(m.clone()))
}

fn post_owner_cmd(client: &PasteOwnerClient, msg: u32, cmd: OwnerCommand) -> Result<()> {
    client.cmd_tx.send(cmd).map_err(|_| Win32Error::InvalidArg("paste owner channel closed".into()))?;
    unsafe { let _ = PostMessageW(Some(HWND(client.hwnd_raw as *mut _)), msg, WPARAM(0), LPARAM(0)); }
    Ok(())
}

fn handle_owner_cmd(hwnd: HWND, cmd: OwnerCommand) {
    match cmd {
        OwnerCommand::SetOffer { serialized, mark_internal, reply } => {
            let res = (|| -> Result<(u32, Arc<ClipboardReadReceipt>)> {
                let _access = lock_clipboard_access()?;
                open_clipboard_backoff(Some(hwnd), true)?;
                let out = (|| {
                    unsafe { EmptyClipboard().map_err(|e| Win32Error::api("EmptyClipboard", e))?; }
                    let receipt = Arc::new(ClipboardReadReceipt::default());
                    let formats = serialized.data_formats.iter().map(|(id, b)| (*id, Arc::clone(b))).collect();
                    *active_offer_cell().lock() = Some(ActiveDelayedOffer { formats, receipt: Arc::clone(&receipt) });
                    // SetClipboardData(fmt, NULL) returns NULL on success; check GetLastError().
                    for (fmt_id, _) in &serialized.data_formats {
                        unsafe {
                            SetLastError(WIN32_ERROR(0));
                            let _ = SetClipboardData(*fmt_id, None);
                            let err = GetLastError();
                            if err.0 != 0 { return Err(Win32Error::api("SetClipboardData(delayed)", windows::core::Error::from(err))); }
                        }
                    }
                    for (fmt_id, bytes) in &serialized.eager_metadata { let _ = set_global_clipboard_data(*fmt_id, bytes); }
                    Ok((stamp_internal_markers(mark_internal), receipt))
                })();
                unsafe { let _ = CloseClipboard(); }
                if out.is_ok() && mark_internal { sync_self_write_sequence(); }
                out
            })();
            let _ = reply.send(res);
        }
        OwnerCommand::Materialize(reply) => {
            let res = (|| -> Result<()> {
                let snapshot = snapshot_offer_formats();
                if snapshot.is_empty() { return Ok(()); }
                let _access = lock_clipboard_access()?;
                open_clipboard_backoff(Some(hwnd), true)?;
                if unsafe { GetClipboardOwner() }.is_ok_and(|o| o == hwnd) {
                    for (fmt_id, bytes) in snapshot { let _ = set_global_clipboard_data(fmt_id, &bytes); }
                }
                unsafe { let _ = CloseClipboard(); }
                sync_self_write_sequence();
                Ok(())
            })();
            let _ = reply.send(res);
        }
    }
}

unsafe extern "system" fn paste_owner_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_RENDERFORMAT => {
            let fmt_id = wparam.0 as u32;
            let entry = active_offer_cell().lock().as_ref()
                .and_then(|o| o.formats.get(&fmt_id).cloned().map(|b| (b, Arc::clone(&o.receipt))));
            // Clipboard is already open by the requester inside WM_RENDERFORMAT.
            if let Some((bytes, receipt)) = entry && set_global_clipboard_data(fmt_id, &bytes).is_ok() {
                receipt.mark_rendered(fmt_id, Instant::now());
            }
            LRESULT(0)
        }
        WM_RENDERALLFORMATS => {
            let snapshot = snapshot_offer_formats();
            if !snapshot.is_empty() && unsafe { OpenClipboard(Some(hwnd)) }.is_ok() {
                for (fmt_id, bytes) in snapshot { let _ = set_global_clipboard_data(fmt_id, &bytes); }
                unsafe { let _ = CloseClipboard(); }
            }
            LRESULT(0)
        }
        WM_DESTROYCLIPBOARD | WM_DESTROY => { *active_offer_cell().lock() = None; LRESULT(0) }
        WM_PASTE_OWNER_SET_OFFER | WM_PASTE_OWNER_MATERIALIZE => {
            let mut cmds = Vec::new();
            if let Some(cell) = PASTE_OWNER_CMD_RX.get() && let Some(rx) = cell.lock().as_ref() {
                while let Ok(c) = rx.try_recv() { cmds.push(c); }
            }
            for cmd in cmds { handle_owner_cmd(hwnd, cmd); }
            LRESULT(0)
        }
        WM_CLOSE => { unsafe { let _ = DestroyWindow(hwnd); }; LRESULT(0) }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Write payloads, optionally using delayed rendering (`WM_RENDERFORMAT`) for consumption tracking.
pub fn write_clipboard_for_paste(
    payloads: &[ClipboardPayload], mark_internal: bool, monitor_consumption: bool,
) -> Result<(u32, Option<Arc<ClipboardReadReceipt>>)> {
    let serialized = if monitor_consumption { serialize_payloads(payloads) } else { SerializedClipboardData { data_formats: Vec::new(), eager_metadata: Vec::new() } };
    if !monitor_consumption || serialized.data_formats.is_empty() {
        return Ok((write_clipboard(payloads, mark_internal)?, None));
    }
    let client = ensure_paste_owner()?;
    let (reply, rx) = bounded(1);
    post_owner_cmd(client, WM_PASTE_OWNER_SET_OFFER, OwnerCommand::SetOffer { serialized, mark_internal, reply })?;
    let (tag, receipt) = rx.recv_timeout(Duration::from_secs(3)).map_err(|_| Win32Error::ClipboardBusy { attempts: 1 })??;
    Ok((tag, Some(receipt)))
}

/// Eagerly materialize any pending delayed-rendered paste offer into concrete clipboard memory.
pub fn materialize_pending_paste_offer() -> Result<()> {
    if active_offer_cell().lock().is_none() { return Ok(()); }
    let Some(Ok(client)) = PASTE_OWNER_CLIENT.get() else { return Ok(()); };
    let (reply, rx) = bounded(1);
    if post_owner_cmd(client, WM_PASTE_OWNER_MATERIALIZE, OwnerCommand::Materialize(reply)).is_ok() {
        let _ = rx.recv_timeout(Duration::from_secs(2));
    }
    Ok(())
}

fn stamp_internal_markers(mark_internal: bool) -> u32 {
    let fmts = formats();
    let tag = unsafe { GetClipboardSequenceNumber() };
    if mark_internal {
        set_dword_if(fmts.internal_ignore, tag);
        set_dword_if(fmts.exclude_monitor, 1);
        set_dword_if(fmts.can_include_history, 0);
        LAST_SELF_WRITE_SEQ.store(unsafe { GetClipboardSequenceNumber() }, Ordering::Release);
    }
    tag
}

/// Write payloads and return their pre-mark sequence number (used as a restore tag).
pub fn write_clipboard(payloads: &[ClipboardPayload], mark_internal: bool) -> Result<u32> {
    let guard = ClipboardGuard::open(true)?;
    let tag = write_open_clipboard(payloads, mark_internal)?;
    guard.finish_write(mark_internal);
    Ok(tag)
}

/// Restore previous payloads only if our internal write tag still matches the clipboard.
pub fn restore_if_unchanged(payloads: &[ClipboardPayload], expected_seq: u32) -> Result<bool> {
    let guard = ClipboardGuard::open(true)?;
    if expected_seq == 0 || read_dword_format(formats().internal_ignore) != Some(expected_seq) { return Ok(false); }
    write_open_clipboard(payloads, true)?;
    guard.finish_write(true);
    Ok(true)
}

fn write_open_clipboard(payloads: &[ClipboardPayload], mark_internal: bool) -> Result<u32> {
    unsafe { EmptyClipboard().map_err(|e| Win32Error::api("EmptyClipboard", e))?; }
    let serialized = serialize_payloads(payloads);
    for (fmt_id, bytes) in &serialized.data_formats { set_global_clipboard_data(*fmt_id, bytes)?; }
    for (fmt_id, bytes) in &serialized.eager_metadata { let _ = set_global_clipboard_data(*fmt_id, bytes); }
    Ok(stamp_internal_markers(mark_internal))
}

pub fn write_plain_text(text: &str, mark_internal: bool) -> Result<u32> {
    write_clipboard(&[ClipboardPayload { kind: ClipboardFormatKind::PlainText, bytes: text.as_bytes().to_vec() }], mark_internal)
}

/// Write a privacy-marked test payload (for automated privacy firewall tests).
pub fn write_private_text_for_test(text: &str) -> Result<u32> {
    let fmts = formats();
    let _guard = ClipboardGuard::open(true)?;
    unsafe { EmptyClipboard().map_err(|e| Win32Error::api("EmptyClipboard", e))?; }
    set_global_clipboard_data(CF_UNICODETEXT, &utf8_to_utf16_le_nul(text))?;
    if fmts.exclude_monitor != 0 { set_global_clipboard_data(fmts.exclude_monitor, &1u32.to_le_bytes())?; }
    if fmts.can_include_history != 0 { set_global_clipboard_data(fmts.can_include_history, &0u32.to_le_bytes())?; }
    Ok(unsafe { GetClipboardSequenceNumber() })
}

fn encode_hdrop_bytes(paths: &[&str]) -> Vec<u8> {
    let header_size = std::mem::size_of::<DROPFILES>();
    let mut wide: Vec<u16> = Vec::new();
    for p in paths { wide.extend(p.encode_utf16()); wide.push(0); }
    wide.push(0);
    let mut buf = vec![0u8; header_size + wide.len() * 2];
    let hdr = DROPFILES { pFiles: header_size as u32, pt: Default::default(), fNC: false.into(), fWide: true.into() };
    unsafe {
        std::ptr::copy_nonoverlapping(&hdr as *const DROPFILES as *const u8, buf.as_mut_ptr(), header_size);
        std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, buf.as_mut_ptr().add(header_size), wide.len() * 2);
    }
    buf
}

fn set_global_clipboard_data(format_id: u32, bytes: &[u8]) -> Result<()> {
    unsafe {
        let hg = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).map_err(|e| Win32Error::api("GlobalAlloc", e))?;
        let ptr = GlobalLock(hg);
        if ptr.is_null() { let _ = GlobalFree(Some(hg)); return Err(Win32Error::InvalidArg("GlobalLock returned null".into())); }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr as *mut u8, bytes.len());
        let _ = GlobalUnlock(hg);
        SetClipboardData(format_id, Some(HANDLE(hg.0))).map_err(|e| { let _ = GlobalFree(Some(hg)); Win32Error::api("SetClipboardData", e) })?;
        Ok(())
    }
}

/// Format an arbitrary HTML snippet into Windows `CF_HTML` Version:0.9 wire format.
pub fn wrap_cf_html(fragment: &str) -> Vec<u8> {
    let (prefix, suffix) = ("<html>\r\n<body>\r\n<!--StartFragment-->", "<!--EndFragment-->\r\n</body>\r\n</html>");
    let start_html = 105; // Fixed 10-digit header length.
    let start_frag = start_html + prefix.len();
    let end_frag = start_frag + fragment.len();
    let end_html = end_frag + suffix.len();
    let mut out = format!("Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n{prefix}{fragment}{suffix}\0");
    out.shrink_to_fit();
    out.into_bytes()
}

/// Snapshot current clipboard payloads for Stealth Paste restoration.
pub fn snapshot_clipboard_for_restore() -> Option<Vec<ClipboardPayload>> {
    match read_current_clipboard(DEFAULT_MAX_FORMAT_BYTES) {
        Ok(Some(c)) if !c.privacy.should_skip_history() && !c.is_empty() => Some(c.payloads),
        _ => None,
    }
}

pub struct ClipboardMonitor { hwnd_raw: isize, join_handle: Option<JoinHandle<()>>, rx: Receiver<CapturedClipboard> }
struct MonitorWindowState { tx: Sender<CapturedClipboard>, max_format_bytes: usize, last_seq: u32 }

impl ClipboardMonitor {
    pub fn start(max_format_bytes: usize) -> Result<Self> {
        let (tx, rx) = bounded(128);
        *MONITOR_STATE.get_or_init(|| parking_lot::Mutex::new(None)).lock() =
            Some(MonitorWindowState { tx, max_format_bytes, last_seq: unsafe { GetClipboardSequenceNumber() } });
        let (hwnd_raw, handle) = spawn_hwnd_thread(
            "rust-clip-clipboard-monitor", "RustClipClipboardMonitorClass", "RustClipClipboardMonitor",
            true, Some(monitor_wnd_proc),
            |hwnd| unsafe { AddClipboardFormatListener(hwnd).map_err(|e| format!("AddClipboardFormatListener failed: {e}")) },
            |hwnd, _| unsafe { let _ = RemoveClipboardFormatListener(hwnd); },
        ).map_err(Win32Error::InvalidArg)?;
        Ok(Self { hwnd_raw, join_handle: Some(handle), rx })
    }
    pub fn receiver(&self) -> &Receiver<CapturedClipboard> { &self.rx }
    pub fn set_paused(&self, paused: bool) { MONITOR_PAUSED.store(paused, Ordering::Release); }
    pub fn is_paused(&self) -> bool { MONITOR_PAUSED.load(Ordering::Acquire) }
}

impl Drop for ClipboardMonitor {
    fn drop(&mut self) {
        unsafe { let _ = PostMessageW(Some(HWND(self.hwnd_raw as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0)); }
        if let Some(h) = self.join_handle.take() { let _ = h.join(); }
        if let Some(cell) = MONITOR_STATE.get() { *cell.lock() = None; }
    }
}

unsafe extern "system" fn monitor_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            if !MONITOR_PAUSED.load(Ordering::Acquire) && !accounts_active() && let Some(cell) = MONITOR_STATE.get() {
                let job = cell.lock().as_ref().and_then(|st| {
                    let seq = unsafe { GetClipboardSequenceNumber() };
                    (seq == 0 || seq != st.last_seq).then(|| (st.max_format_bytes, st.tx.clone()))
                });
                if let Some((max_bytes, tx)) = job {
                    match read_current_clipboard(max_bytes) {
                        Ok(Some(captured)) => {
                            if let Some(st) = cell.lock().as_mut() {
                                let actual = captured.sequence_number;
                                if (actual == 0 || actual != st.last_seq) && !accounts_active() && tx.try_send(captured).is_ok() {
                                    st.last_seq = actual;
                                }
                            }
                        }
                        Ok(None) => {
                            let seq = unsafe { GetClipboardSequenceNumber() };
                            if seq != 0 && let Some(st) = cell.lock().as_mut() { st.last_seq = seq; }
                        }
                        Err(e) => tracing::warn!(error = %e, "clipboard read failed on update"),
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => { unsafe { let _ = DestroyWindow(hwnd); }; LRESULT(0) }
        WM_DESTROY => { unsafe { PostQuitMessage(0); }; LRESULT(0) }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}
