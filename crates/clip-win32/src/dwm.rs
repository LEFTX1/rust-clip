use crate::error::{Result, Win32Error};
use crate::types::{RUST_CLIP_INPUT_TAG, RectI32, SystemBackdrop};
use parking_lot::Mutex;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWM_WINDOW_CORNER_PREFERENCE, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    ClientToScreen, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentProcess, GetCurrentThreadId};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
    SetActiveWindow, SetFocus, VIRTUAL_KEY, VK_LBUTTON, VK_NONAME,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, CallWindowProcW, DefWindowProcW, GA_ROOTOWNER, GWL_EXSTYLE, GWLP_WNDPROC,
    GetAncestor, GetClientRect, GetCursorPos, GetForegroundWindow, GetWindowLongPtrW,
    GetWindowRect, GetWindowThreadProcessId, HWND_TOPMOST, IsIconic, IsWindow, IsWindowVisible,
    MA_NOACTIVATE, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, WM_MOUSEACTIVATE, WM_NCDESTROY, WNDPROC, WS_EX_APPWINDOW,
    WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
};
use windows::core::BOOL;

// Fast-path lock-free subclass state for the single resident popup HWND (zero lock overhead
// on every Win32 message), with a HashMap fallback if multiple HWNDs are subclassed (e.g. tests).
static PRIMARY_SUBCLASS_HWND: AtomicIsize = AtomicIsize::new(0);
static PRIMARY_ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static PRIMARY_ALLOW_ACTIVATE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy)]
struct SubclassRecord {
    orig_wndproc: isize,
    allow_activate: bool,
}

fn extra_subclasses() -> &'static Mutex<HashMap<isize, SubclassRecord>> {
    static MAP: OnceLock<Mutex<HashMap<isize, SubclassRecord>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lookup_subclass(hwnd_raw: isize) -> Option<(isize, bool)> {
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw && hwnd_raw != 0 {
        return Some((
            PRIMARY_ORIG_WNDPROC.load(Ordering::Acquire),
            PRIMARY_ALLOW_ACTIVATE.load(Ordering::Acquire),
        ));
    }
    extra_subclasses()
        .lock()
        .get(&hwnd_raw)
        .map(|rec| (rec.orig_wndproc, rec.allow_activate))
}

fn remove_subclass(hwnd_raw: isize) -> Option<isize> {
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw && hwnd_raw != 0 {
        let orig = PRIMARY_ORIG_WNDPROC.swap(0, Ordering::AcqRel);
        PRIMARY_ALLOW_ACTIVATE.store(false, Ordering::Release);
        PRIMARY_SUBCLASS_HWND.store(0, Ordering::Release);
        return (orig != 0).then_some(orig);
    }
    extra_subclasses()
        .lock()
        .remove(&hwnd_raw)
        .map(|rec| rec.orig_wndproc)
}

unsafe extern "system" fn popup_subclass_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as isize;
    if msg == WM_MOUSEACTIVATE {
        if let Some((_, allow_activate)) = lookup_subclass(raw)
            && !allow_activate
        {
            return LRESULT(MA_NOACTIVATE as isize);
        }
    }

    if msg == WM_NCDESTROY {
        if let Some(orig) = remove_subclass(raw) {
            unsafe {
                let _ = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, orig);
                let proc_fn: WNDPROC = std::mem::transmute(orig);
                return CallWindowProcW(proc_fn, hwnd, msg, wparam, lparam);
            }
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    if let Some((orig, _)) = lookup_subclass(raw)
        && orig != 0
    {
        unsafe {
            let proc_fn: WNDPROC = std::mem::transmute(orig);
            return CallWindowProcW(proc_fn, hwnd, msg, wparam, lparam);
        }
    }

    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Pure helper computing the popup's Win32 extended window style flags for
/// non-activating (`WS_EX_NOACTIVATE`) vs text-input activatable mode.
pub fn compute_popup_ex_style(current_ex_style: isize, activatable: bool) -> isize {
    let base = (current_ex_style & !(WS_EX_APPWINDOW.0 as isize))
        | (WS_EX_TOOLWINDOW.0 as isize)
        | (WS_EX_TOPMOST.0 as isize);
    if activatable {
        base & !(WS_EX_NOACTIVATE.0 as isize)
    } else {
        base | (WS_EX_NOACTIVATE.0 as isize)
    }
}

/// Idempotently install the `WM_MOUSEACTIVATE` subclass on `hwnd_raw`.
/// Returns the current `allow_activate` state for this window.
fn ensure_popup_subclass(hwnd_raw: isize, default_allow_activate: bool) -> Result<bool> {
    if hwnd_raw == 0 {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }
    if let Some((_, allow)) = lookup_subclass(hwnd_raw) {
        return Ok(allow);
    }

    let hwnd = HWND(hwnd_raw as *mut _);
    let hook_proc_addr = popup_subclass_wndproc as *const () as usize as isize;
    unsafe {
        let cur = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if cur == 0 {
            return Err(Win32Error::InvalidArg("invalid HWND WndProc".into()));
        }
        if cur == hook_proc_addr {
            return Ok(is_popup_activatable(hwnd_raw));
        }

        // Register original WndProc BEFORE installing the hook so any synchronous
        // message arriving inside SetWindowLongPtrW resolves cleanly.
        let use_primary = PRIMARY_SUBCLASS_HWND
            .compare_exchange(0, hwnd_raw, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if use_primary {
            PRIMARY_ORIG_WNDPROC.store(cur, Ordering::Release);
            PRIMARY_ALLOW_ACTIVATE.store(default_allow_activate, Ordering::Release);
        } else {
            extra_subclasses().lock().insert(
                hwnd_raw,
                SubclassRecord {
                    orig_wndproc: cur,
                    allow_activate: default_allow_activate,
                },
            );
        }

        let prev = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, hook_proc_addr);
        if prev == 0 {
            let _ = remove_subclass(hwnd_raw);
            return Err(Win32Error::InvalidArg(
                "SetWindowLongPtrW(GWLP_WNDPROC) failed".into(),
            ));
        }
        if prev != cur && prev != hook_proc_addr {
            if use_primary {
                PRIMARY_ORIG_WNDPROC.store(prev, Ordering::Release);
            } else if let Some(rec) = extra_subclasses().lock().get_mut(&hwnd_raw) {
                rec.orig_wndproc = prev;
            }
        }
    }

    Ok(default_allow_activate)
}

/// Immediately toggle the lock-free `WM_MOUSEACTIVATE` policy flag without sending
/// synchronous Win32 window messages (safe to call from inside GPUI `render()`).
pub fn set_popup_allow_activate_flag(hwnd_raw: isize, allow_activate: bool) {
    if hwnd_raw == 0 {
        return;
    }
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw {
        PRIMARY_ALLOW_ACTIVATE.store(allow_activate, Ordering::Release);
        return;
    }
    if let Some(rec) = extra_subclasses().lock().get_mut(&hwnd_raw) {
        rec.allow_activate = allow_activate;
    }
}

/// Query whether the popup HWND currently permits Win32 mouse/window activation.
pub fn is_popup_activatable(hwnd_raw: isize) -> bool {
    lookup_subclass(hwnd_raw)
        .map(|(_, allow)| allow)
        .unwrap_or(false)
}

/// Toggle true Win32 non-activating mode (`WS_EX_NOACTIVATE` + `WM_MOUSEACTIVATE -> MA_NOACTIVATE`)
/// vs on-demand text-input activatable mode on `hwnd_raw`.
pub fn set_popup_activatable(hwnd_raw: isize, activatable: bool) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }
    ensure_popup_subclass(hwnd_raw, activatable)?;
    set_popup_allow_activate_flag(hwnd_raw, activatable);

    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = compute_popup_ex_style(ex_style, activatable);
        if new_ex != ex_style {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
        }
    }
    Ok(())
}

/// Extract a Win32 `HWND` from any `raw-window-handle` 0.6 compatible window (including GPUI 0.3).
pub fn hwnd_from_window_handle<W: HasWindowHandle>(window: &W) -> Option<isize> {
    let handle = window.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

/// Configure a GPUI popup window for native Windows 11 transient flyout appearance:
/// - `WS_EX_TOOLWINDOW` (hidden from Taskbar and Alt+Tab) + `WS_EX_TOPMOST` + `WS_EX_NOACTIVATE`
/// - Subclassed `WM_MOUSEACTIVATE` returning `MA_NOACTIVATE` whenever not in text-input mode
/// - `DWMWA_USE_IMMERSIVE_DARK_MODE`
/// - `DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`
/// - `DWMWA_SYSTEMBACKDROP_TYPE` (Acrylic/Mica/MicaAlt)
pub fn configure_popup_hwnd(
    hwnd_raw: isize,
    dark_mode: bool,
    backdrop: SystemBackdrop,
) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }

    // Preserve current activatability if re-configuring (e.g. Dark/Light theme toggle),
    // defaulting to strict non-activating mode on initial window setup.
    let activatable = ensure_popup_subclass(hwnd_raw, false)?;

    unsafe {
        // Hide from Alt-Tab & taskbar, keep topmost, and apply WS_EX_NOACTIVATE unless
        // explicitly in text-input mode.
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = compute_popup_ex_style(ex_style, activatable);
        let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
        // Win32 ignores WS_EX_TOPMOST in SetWindowLongPtrW; enforce topmost + refresh ex-style via SetWindowPos.
        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );

        let dark: BOOL = BOOL::from(dark_mode);
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark as *const BOOL as *const c_void,
            std::mem::size_of::<BOOL>() as u32,
        );

        let corner: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner as *const DWM_WINDOW_CORNER_PREFERENCE as *const c_void,
            std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        );

        let backdrop_val: u32 = match backdrop {
            SystemBackdrop::Auto => 1,
            SystemBackdrop::Mica => 2,
            SystemBackdrop::Acrylic => 3,
            SystemBackdrop::MicaAlt => 4,
        };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            &backdrop_val as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        );
    }

    Ok(())
}

fn nudge_foreground_lock() {
    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_NONAME.0),
                    wScan: 0,
                    dwFlags: Default::default(),
                    time: 0,
                    dwExtraInfo: RUST_CLIP_INPUT_TAG,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_NONAME.0),
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: RUST_CLIP_INPUT_TAG,
                },
            },
        },
    ];
    unsafe {
        let _ = SendInput(&inputs, std::mem::size_of::<INPUT>() as i32);
    }
}

/// Explicitly bring the popup HWND to the Win32 foreground so native Chinese IME
/// works seamlessly inside Search, Accounts, and Settings text fields.
pub fn activate_popup_hwnd(hwnd_raw: isize) -> Result<bool> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }
    set_popup_activatable(hwnd_raw, true)?;

    unsafe {
        let try_focus = || {
            let fg = GetForegroundWindow();
            let fg_tid = if !fg.0.is_null() {
                GetWindowThreadProcessId(fg, None)
            } else {
                0
            };
            let our_tid = GetCurrentThreadId();
            let attached = fg_tid != 0
                && fg_tid != our_tid
                && AttachThreadInput(our_tid, fg_tid, true).as_bool();
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
            let _ = SetActiveWindow(hwnd);
            let _ = SetFocus(Some(hwnd));
            if attached {
                let _ = AttachThreadInput(our_tid, fg_tid, false);
            }
            GetForegroundWindow() == hwnd
        };

        if try_focus() {
            return Ok(true);
        }
        // Fallback when UIPI blocks AttachThreadInput against an elevated foreground app:
        // send a harmless tagged VK_NONAME pulse (never triggers Start or Alt menus) and retry.
        nudge_foreground_lock();
        Ok(try_focus())
    }
}

/// Check whether `hwnd_raw` (or a window sharing its `GA_ROOTOWNER`) is currently
/// the Win32 foreground window. Used to enable zero-focus-loss paste fast paths.
pub fn is_hwnd_foreground(hwnd_raw: isize) -> bool {
    let target = HWND(hwnd_raw as *mut _);
    if target.0.is_null() {
        return false;
    }
    unsafe {
        let fg = GetForegroundWindow();
        if fg == target {
            return true;
        }
        if fg.0.is_null() {
            return false;
        }
        let fg_root = GetAncestor(fg, GA_ROOTOWNER);
        let target_root = GetAncestor(target, GA_ROOTOWNER);
        !target_root.0.is_null() && fg_root == target_root
    }
}

/// Cleanly return Win32 foreground focus to a saved external target window after
/// exiting RustClip's on-demand text-input mode.
///
/// When `only_if_owned_by_popup` is `Some(popup_hwnd)`, focus is ONLY restored if
/// RustClip currently holds foreground (or foreground is empty after hiding), so we
/// never yank focus away from another window the user just clicked.
pub fn restore_foreground_hwnd(
    target_hwnd_raw: isize,
    target_pid: u32,
    only_if_owned_by_popup: Option<isize>,
) -> bool {
    if target_hwnd_raw == 0 || target_pid == 0 {
        return false;
    }
    let target = HWND(target_hwnd_raw as *mut _);
    unsafe {
        if !IsWindow(Some(target)).as_bool()
            || !IsWindowVisible(target).as_bool()
            || IsIconic(target).as_bool()
        {
            return false;
        }
        let mut actual_pid = 0u32;
        let target_tid = GetWindowThreadProcessId(target, Some(&mut actual_pid));
        if target_tid == 0 || actual_pid != target_pid {
            return false;
        }
        if is_hwnd_foreground(target_hwnd_raw) {
            return true;
        }

        let fg = GetForegroundWindow();
        if let Some(popup_raw) = only_if_owned_by_popup
            && !fg.0.is_null()
        {
            let mut fg_pid = 0u32;
            let _ = GetWindowThreadProcessId(fg, Some(&mut fg_pid));
            if fg.0 as isize != popup_raw && fg_pid != std::process::id() {
                return false;
            }
        }

        let our_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };
        let att_fg = fg_tid != 0
            && fg_tid != our_tid
            && AttachThreadInput(our_tid, fg_tid, true).as_bool();
        let att_target = target_tid != our_tid
            && target_tid != fg_tid
            && AttachThreadInput(our_tid, target_tid, true).as_bool();

        let _ = SetForegroundWindow(target);

        if att_target {
            let _ = AttachThreadInput(our_tid, target_tid, false);
        }
        if att_fg {
            let _ = AttachThreadInput(our_tid, fg_tid, false);
        }

        is_hwnd_foreground(target_hwnd_raw)
    }
}

/// Reposition and immediately reveal a warm hidden popup HWND in physical coordinates (< 2ms).
///
/// When `activate == false` (default Win+V mode), preserves `WS_EX_NOACTIVATE` and reveals
/// via `SWP_SHOWWINDOW | SWP_NOACTIVATE` + `SW_SHOWNOACTIVATE` so the active app's input
/// caret and IME state are never interrupted.
pub fn show_popup_hwnd(
    hwnd_raw: isize,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    activate: bool,
) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }

    set_popup_activatable(hwnd_raw, activate)?;

    unsafe {
        let mut flags = SWP_SHOWWINDOW;
        if !activate {
            flags |= SWP_NOACTIVATE;
        }
        // GPUI's popup bounds describe its client area. Windows adds invisible frame
        // margins even to a borderless popup. Align the *content* to the caret.
        let (mut x, mut y, mut w, mut h) = (x, y, w, h);
        let mut outer = RECT::default();
        if let Some(client) = query_hwnd_screen_rect(hwnd_raw)
            && GetWindowRect(hwnd, &mut outer).is_ok()
        {
            x -= client.left - outer.left;
            y -= client.top - outer.top;
            w += outer.right - outer.left - client.width();
            h += outer.bottom - outer.top - client.height();
        }
        SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, w, h, flags)
            .map_err(|e| Win32Error::api("SetWindowPos", e))?;
        if activate {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = activate_popup_hwnd(hwnd_raw);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
    }
    Ok(())
}

/// Instantly hide the popup HWND without tearing down D3D11 / GPUI state,
/// restoring non-activating mode for the next Win+V open.
pub fn hide_popup_hwnd(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut _);
    if !hwnd.0.is_null() {
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        let _ = set_popup_activatable(hwnd_raw, false);
    }
}

/// Physical client bounds, excluding invisible resize margins. Right and bottom are exclusive.
pub fn query_hwnd_screen_rect(hwnd_raw: isize) -> Option<RectI32> {
    let hwnd = HWND(hwnd_raw as *mut _);
    let mut origin = POINT::default();
    let mut rc = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut rc).ok()?;
        if !ClientToScreen(hwnd, &mut origin).as_bool() {
            return None;
        }
    }
    Some(RectI32 {
        left: origin.x,
        top: origin.y,
        right: origin.x + rc.right,
        bottom: origin.y + rc.bottom,
    })
}

/// Query the physical monitor work area and effective DPI for the monitor hosting `hwnd_raw`.
pub fn monitor_work_area_for_hwnd(hwnd_raw: isize) -> Option<(RectI32, u32)> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return None;
    }
    unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(hmon, &mut mi).as_bool() {
            return None;
        }
        let mut dpi_x = 96u32;
        let mut dpi_y = 96u32;
        let dpi = if GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_ok()
            && dpi_x >= 96
        {
            dpi_x
        } else {
            96
        };
        Some((
            RectI32 {
                left: mi.rcWork.left,
                top: mi.rcWork.top,
                right: mi.rcWork.right,
                bottom: mi.rcWork.bottom,
            },
            dpi,
        ))
    }
}

/// Move and resize the popup window to exact physical client bounds without stealing focus.
pub fn set_popup_client_rect(hwnd_raw: isize, x: i32, y: i32, w: i32, h: i32) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd.0.is_null() {
        return Err(Win32Error::InvalidArg("null HWND".into()));
    }
    let (mut x, mut y, mut w, mut h) = (x, y, w.max(100), h.max(100));
    unsafe {
        let mut outer = RECT::default();
        if let Some(client) = query_hwnd_screen_rect(hwnd_raw)
            && GetWindowRect(hwnd, &mut outer).is_ok()
        {
            x -= client.left - outer.left;
            y -= client.top - outer.top;
            w += outer.right - outer.left - client.width();
            h += outer.bottom - outer.top - client.height();
        }
        SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, w, h, SWP_NOACTIVATE)
            .map_err(|e| Win32Error::api("SetWindowPos(resize)", e))?;
    }
    Ok(())
}

/// Resize the popup window to the requested logical size, preserving its center and
/// clamping cleanly inside the hosting monitor's work area.
pub fn resize_popup_centered(hwnd_raw: isize, logical_w: f32, logical_h: f32) -> Result<RectI32> {
    let cur = query_hwnd_screen_rect(hwnd_raw)
        .ok_or_else(|| Win32Error::InvalidArg("cannot query popup rect".into()))?;
    let (work, dpi) = monitor_work_area_for_hwnd(hwnd_raw).unwrap_or((
        RectI32 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        },
        96,
    ));
    let scale = (dpi as f32 / 96.0).max(1.0);
    let max_w = ((work.width() as f32 * 0.94).round() as i32).max(320);
    let max_h = ((work.height() as f32 * 0.94).round() as i32).max(360);
    let min_w = (408.0 * scale).round() as i32;
    let min_h = (480.0 * scale).round() as i32;

    let target_w = ((logical_w * scale).round() as i32).clamp(min_w.min(max_w), max_w);
    let target_h = ((logical_h * scale).round() as i32).clamp(min_h.min(max_h), max_h);

    let cx = cur.left + cur.width() / 2;
    let cy = cur.top + cur.height() / 2;
    let margin = (8.0 * scale).round() as i32;
    let min_x = work.left + margin;
    let min_y = work.top + margin;
    let max_x = (work.right - margin - target_w).max(min_x);
    let max_y = (work.bottom - margin - target_h).max(min_y);

    let x = (cx - target_w / 2).clamp(min_x, max_x);
    let y = (cy - target_h / 2).clamp(min_y, max_y);
    set_popup_client_rect(hwnd_raw, x, y, target_w, target_h)?;
    Ok(RectI32 {
        left: x,
        top: y,
        right: x + target_w,
        bottom: y + target_h,
    })
}

/// Current physical cursor position on screen.
pub fn cursor_screen_pos() -> Option<(i32, i32)> {
    let mut pt = POINT::default();
    unsafe { GetCursorPos(&mut pt).ok()? };
    Some((pt.x, pt.y))
}

/// Whether the physical primary mouse button is currently held down.
pub fn is_left_mouse_down() -> bool {
    unsafe { GetAsyncKeyState(VK_LBUTTON.0 as i32) < 0 }
}

/// Move only. Keep the current dimensions even if Windows adjusted them on a DPI change.
pub fn move_popup_client(hwnd_raw: isize, x: i32, y: i32) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    let client = query_hwnd_screen_rect(hwnd_raw)
        .ok_or_else(|| Win32Error::InvalidArg("invalid popup HWND".into()))?;
    unsafe {
        let mut outer = RECT::default();
        GetWindowRect(hwnd, &mut outer).map_err(|e| Win32Error::api("GetWindowRect", e))?;
        SetWindowPos(
            hwnd,
            None,
            x - (client.left - outer.left),
            y - (client.top - outer.top),
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        )
        .map_err(|e| Win32Error::api("SetWindowPos(move)", e))?;
    }
    Ok(())
}

/// Hint Windows to trim idle pages from the resident process working set when the popup is hidden.
pub fn trim_working_set() {
    unsafe {
        let _ = EmptyWorkingSet(GetCurrentProcess());
    }
}

/// Attach stdout/stderr to the parent terminal when a `windows_subsystem = "windows"` binary
/// is invoked with CLI subcommands (e.g. `rust-clip status`, `rust-clip policy status`).
pub fn attach_parent_console() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, MA_ACTIVATE, SendMessageW, WS_POPUP,
    };
    use windows::core::w;

    #[test]
    fn compute_popup_ex_style_toggles_noactivate_and_clears_appwindow() {
        let initial = (WS_EX_APPWINDOW.0) as isize;
        let non_act = compute_popup_ex_style(initial, false);
        assert_eq!(non_act & (WS_EX_APPWINDOW.0 as isize), 0);
        assert_ne!(non_act & (WS_EX_TOOLWINDOW.0 as isize), 0);
        assert_ne!(non_act & (WS_EX_TOPMOST.0 as isize), 0);
        assert_ne!(non_act & (WS_EX_NOACTIVATE.0 as isize), 0);

        let act = compute_popup_ex_style(non_act, true);
        assert_eq!(act & (WS_EX_APPWINDOW.0 as isize), 0);
        assert_ne!(act & (WS_EX_TOOLWINDOW.0 as isize), 0);
        assert_ne!(act & (WS_EX_TOPMOST.0 as isize), 0);
        assert_eq!(act & (WS_EX_NOACTIVATE.0 as isize), 0);
    }

    #[test]
    fn subclass_enforces_ma_noactivate_and_toggles_cleanly() {
        unsafe {
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                w!("STATIC"),
                w!("rust-clip-focus-test"),
                WS_POPUP,
                0,
                0,
                120,
                80,
                None,
                None,
                None,
                None,
            )
            .expect("create hidden test HWND");
            let raw = hwnd.0 as isize;

            configure_popup_hwnd(raw, true, SystemBackdrop::Auto).unwrap();
            assert!(!is_popup_activatable(raw));
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            assert_ne!(ex & (WS_EX_NOACTIVATE.0 as isize), 0);
            assert_ne!(ex & (WS_EX_TOPMOST.0 as isize), 0);
            assert_ne!(ex & (WS_EX_TOOLWINDOW.0 as isize), 0);

            let res_non_act = SendMessageW(hwnd, WM_MOUSEACTIVATE, Some(WPARAM(0)), Some(LPARAM(0)));
            assert_eq!(res_non_act.0, MA_NOACTIVATE as isize);

            // Re-configuring (e.g. theme switch) is idempotent and preserves mode.
            configure_popup_hwnd(raw, false, SystemBackdrop::Auto).unwrap();
            assert!(!is_popup_activatable(raw));
            let res_still_non_act =
                SendMessageW(hwnd, WM_MOUSEACTIVATE, Some(WPARAM(0)), Some(LPARAM(0)));
            assert_eq!(res_still_non_act.0, MA_NOACTIVATE as isize);

            // Switching to text-input mode clears WS_EX_NOACTIVATE and allows MA_ACTIVATE.
            set_popup_activatable(raw, true).unwrap();
            assert!(is_popup_activatable(raw));
            let ex_act = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            assert_eq!(ex_act & (WS_EX_NOACTIVATE.0 as isize), 0);
            let res_act = SendMessageW(hwnd, WM_MOUSEACTIVATE, Some(WPARAM(0)), Some(LPARAM(0)));
            assert_eq!(res_act.0, MA_ACTIVATE as isize);

            // Re-configuring while activatable preserves activatable mode.
            configure_popup_hwnd(raw, true, SystemBackdrop::Auto).unwrap();
            assert!(is_popup_activatable(raw));

            // Restoring non-activating mode re-applies WS_EX_NOACTIVATE + MA_NOACTIVATE.
            set_popup_activatable(raw, false).unwrap();
            assert!(!is_popup_activatable(raw));
            let ex_restored = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            assert_ne!(ex_restored & (WS_EX_NOACTIVATE.0 as isize), 0);
            let res_restored =
                SendMessageW(hwnd, WM_MOUSEACTIVATE, Some(WPARAM(0)), Some(LPARAM(0)));
            assert_eq!(res_restored.0, MA_NOACTIVATE as isize);

            // DestroyWindow sends WM_NCDESTROY which cleans up the subclass record.
            let _ = DestroyWindow(hwnd);
            assert!(lookup_subclass(raw).is_none());
        }
    }
}
