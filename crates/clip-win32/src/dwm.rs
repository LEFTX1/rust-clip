use crate::error::{Result, Win32Error};
use crate::types::{RectI32, SystemBackdrop};
use crate::{monitor_dpi, monitor_info, rect_to_i32, send_vk_noname_pulse, with_attached_focus};
use parking_lot::Mutex;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMWINDOWATTRIBUTE, DWM_WINDOW_CORNER_PREFERENCE, DWMWA_SYSTEMBACKDROP_TYPE,
    DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND,
    DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{ClientToScreen, MONITOR_DEFAULTTONEAREST, MonitorFromWindow};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, SetActiveWindow, SetFocus, VK_LBUTTON};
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

// Fast-path lock-free subclass state for the single resident popup HWND, with HashMap fallback.
static PRIMARY_SUBCLASS_HWND: AtomicIsize = AtomicIsize::new(0);
static PRIMARY_ORIG_WNDPROC: AtomicIsize = AtomicIsize::new(0);
static PRIMARY_ALLOW_ACTIVATE: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy)]
struct SubclassRecord { orig_wndproc: isize, allow_activate: bool }

fn extra_subclasses() -> &'static Mutex<HashMap<isize, SubclassRecord>> {
    static MAP: OnceLock<Mutex<HashMap<isize, SubclassRecord>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lookup_subclass(hwnd_raw: isize) -> Option<(isize, bool)> {
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw && hwnd_raw != 0 {
        return Some((PRIMARY_ORIG_WNDPROC.load(Ordering::Acquire), PRIMARY_ALLOW_ACTIVATE.load(Ordering::Acquire)));
    }
    extra_subclasses().lock().get(&hwnd_raw).map(|r| (r.orig_wndproc, r.allow_activate))
}

fn remove_subclass(hwnd_raw: isize) -> Option<isize> {
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw && hwnd_raw != 0 {
        let orig = PRIMARY_ORIG_WNDPROC.swap(0, Ordering::AcqRel);
        PRIMARY_ALLOW_ACTIVATE.store(false, Ordering::Release);
        PRIMARY_SUBCLASS_HWND.store(0, Ordering::Release);
        return (orig != 0).then_some(orig);
    }
    extra_subclasses().lock().remove(&hwnd_raw).map(|r| r.orig_wndproc)
}

unsafe extern "system" fn popup_subclass_wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let raw = hwnd.0 as isize;
    if msg == WM_MOUSEACTIVATE && lookup_subclass(raw).is_some_and(|(_, allow)| !allow) {
        return LRESULT(MA_NOACTIVATE as isize);
    }
    let orig = if msg == WM_NCDESTROY {
        let o = remove_subclass(raw);
        if let Some(prev) = o { unsafe { let _ = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, prev); } }
        o
    } else {
        lookup_subclass(raw).map(|(o, _)| o).filter(|&o| o != 0)
    };
    unsafe {
        match orig {
            Some(o) => CallWindowProcW(std::mem::transmute::<isize, WNDPROC>(o), hwnd, msg, wparam, lparam),
            None => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

/// Pure helper computing popup extended style flags for non-activating vs activatable mode.
pub fn compute_popup_ex_style(current_ex_style: isize, activatable: bool) -> isize {
    let base = (current_ex_style & !(WS_EX_APPWINDOW.0 as isize))
        | (WS_EX_TOOLWINDOW.0 as isize) | (WS_EX_TOPMOST.0 as isize);
    if activatable { base & !(WS_EX_NOACTIVATE.0 as isize) } else { base | (WS_EX_NOACTIVATE.0 as isize) }
}

fn non_null_hwnd(hwnd_raw: isize) -> Result<HWND> {
    if hwnd_raw == 0 { Err(Win32Error::InvalidArg("null HWND".into())) } else { Ok(HWND(hwnd_raw as *mut _)) }
}

fn apply_ex_style(hwnd: HWND, activatable: bool, always: bool) {
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = compute_popup_ex_style(ex_style, activatable);
        if always || new_ex != ex_style {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            let _ = SetWindowPos(hwnd, Some(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        }
    }
}

fn ensure_popup_subclass(hwnd_raw: isize, default_allow_activate: bool) -> Result<bool> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    if let Some((_, allow)) = lookup_subclass(hwnd_raw) { return Ok(allow); }
    let hook_proc_addr = popup_subclass_wndproc as *const () as usize as isize;
    unsafe {
        let cur = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if cur == 0 { return Err(Win32Error::InvalidArg("invalid HWND WndProc".into())); }
        if cur == hook_proc_addr { return Ok(is_popup_activatable(hwnd_raw)); }
        // Register original WndProc BEFORE installing hook for synchronous messages.
        let use_primary = PRIMARY_SUBCLASS_HWND.compare_exchange(0, hwnd_raw, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if use_primary {
            PRIMARY_ORIG_WNDPROC.store(cur, Ordering::Release);
            PRIMARY_ALLOW_ACTIVATE.store(default_allow_activate, Ordering::Release);
        } else {
            extra_subclasses().lock().insert(hwnd_raw, SubclassRecord { orig_wndproc: cur, allow_activate: default_allow_activate });
        }
        let prev = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, hook_proc_addr);
        if prev == 0 {
            let _ = remove_subclass(hwnd_raw);
            return Err(Win32Error::InvalidArg("SetWindowLongPtrW(GWLP_WNDPROC) failed".into()));
        }
        if prev != cur && prev != hook_proc_addr {
            if use_primary { PRIMARY_ORIG_WNDPROC.store(prev, Ordering::Release); }
            else if let Some(rec) = extra_subclasses().lock().get_mut(&hwnd_raw) { rec.orig_wndproc = prev; }
        }
    }
    Ok(default_allow_activate)
}

/// Immediately toggle the lock-free `WM_MOUSEACTIVATE` policy flag (safe inside GPUI `render()`).
pub fn set_popup_allow_activate_flag(hwnd_raw: isize, allow_activate: bool) {
    if hwnd_raw == 0 { return; }
    if PRIMARY_SUBCLASS_HWND.load(Ordering::Acquire) == hwnd_raw {
        PRIMARY_ALLOW_ACTIVATE.store(allow_activate, Ordering::Release);
    } else if let Some(rec) = extra_subclasses().lock().get_mut(&hwnd_raw) {
        rec.allow_activate = allow_activate;
    }
}

/// Query whether the popup HWND currently permits Win32 mouse/window activation.
pub fn is_popup_activatable(hwnd_raw: isize) -> bool {
    lookup_subclass(hwnd_raw).map(|(_, allow)| allow).unwrap_or(false)
}

/// Toggle true Win32 non-activating mode (`WS_EX_NOACTIVATE` + `MA_NOACTIVATE`) vs activatable mode.
pub fn set_popup_activatable(hwnd_raw: isize, activatable: bool) -> Result<()> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    ensure_popup_subclass(hwnd_raw, activatable)?;
    set_popup_allow_activate_flag(hwnd_raw, activatable);
    apply_ex_style(hwnd, activatable, false);
    Ok(())
}

/// Extract a Win32 `HWND` from any `raw-window-handle` 0.6 compatible window.
pub fn hwnd_from_window_handle<W: HasWindowHandle>(window: &W) -> Option<isize> {
    match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

fn dwm_set_attr<T>(hwnd: HWND, attr: DWMWINDOWATTRIBUTE, val: &T) {
    unsafe { let _ = DwmSetWindowAttribute(hwnd, attr, val as *const T as *const c_void, std::mem::size_of::<T>() as u32); }
}

/// Configure a GPUI popup window for native Windows 11 transient flyout appearance.
pub fn configure_popup_hwnd(hwnd_raw: isize, dark_mode: bool, backdrop: SystemBackdrop) -> Result<()> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    let activatable = ensure_popup_subclass(hwnd_raw, false)?;
    apply_ex_style(hwnd, activatable, true);
    let dark = BOOL::from(dark_mode);
    let corner: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
    let backdrop_val: u32 = match backdrop {
        SystemBackdrop::Auto => 1, SystemBackdrop::Mica => 2, SystemBackdrop::Acrylic => 3, SystemBackdrop::MicaAlt => 4,
    };
    dwm_set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark);
    dwm_set_attr(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner);
    dwm_set_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, &backdrop_val);
    Ok(())
}

/// Explicitly bring the popup HWND to the foreground so native Chinese IME works in text fields.
pub fn activate_popup_hwnd(hwnd_raw: isize) -> Result<bool> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    set_popup_activatable(hwnd_raw, true)?;
    let try_focus = || with_attached_focus(hwnd, false, || unsafe {
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetActiveWindow(hwnd);
        let _ = SetFocus(Some(hwnd));
        GetForegroundWindow() == hwnd
    });
    if try_focus() { return Ok(true); }
    send_vk_noname_pulse();
    Ok(try_focus())
}

/// Check whether `hwnd_raw` (or a window sharing its `GA_ROOTOWNER`) is the foreground window.
pub fn is_hwnd_foreground(hwnd_raw: isize) -> bool {
    let target = HWND(hwnd_raw as *mut _);
    if target.0.is_null() { return false; }
    unsafe {
        let fg = GetForegroundWindow();
        if fg == target { return true; }
        if fg.0.is_null() { return false; }
        let target_root = GetAncestor(target, GA_ROOTOWNER);
        !target_root.0.is_null() && GetAncestor(fg, GA_ROOTOWNER) == target_root
    }
}

/// Return Win32 foreground focus to a saved external target window after text-input mode.
pub fn restore_foreground_hwnd(target_hwnd_raw: isize, target_pid: u32, only_if_owned_by_popup: Option<isize>) -> bool {
    if target_hwnd_raw == 0 || target_pid == 0 { return false; }
    let target = HWND(target_hwnd_raw as *mut _);
    unsafe {
        if !IsWindow(Some(target)).as_bool() || !IsWindowVisible(target).as_bool() || IsIconic(target).as_bool() {
            return false;
        }
        let mut actual_pid = 0u32;
        if GetWindowThreadProcessId(target, Some(&mut actual_pid)) == 0 || actual_pid != target_pid { return false; }
        if is_hwnd_foreground(target_hwnd_raw) { return true; }
        let fg = GetForegroundWindow();
        if let Some(popup_raw) = only_if_owned_by_popup && !fg.0.is_null() {
            let mut fg_pid = 0u32;
            let _ = GetWindowThreadProcessId(fg, Some(&mut fg_pid));
            if fg.0 as isize != popup_raw && fg_pid != std::process::id() { return false; }
        }
    }
    with_attached_focus(target, true, || unsafe { let _ = SetForegroundWindow(target); });
    is_hwnd_foreground(target_hwnd_raw)
}

fn adjust_client_to_outer(hwnd_raw: isize, hwnd: HWND, x: i32, y: i32, w: i32, h: i32) -> (i32, i32, i32, i32) {
    let mut outer = RECT::default();
    if let Some(client) = query_hwnd_screen_rect(hwnd_raw) && unsafe { GetWindowRect(hwnd, &mut outer) }.is_ok() {
        (
            x - (client.left - outer.left),
            y - (client.top - outer.top),
            w + outer.right - outer.left - client.width(),
            h + outer.bottom - outer.top - client.height(),
        )
    } else {
        (x, y, w, h)
    }
}

/// Reposition and immediately reveal a warm hidden popup HWND in physical coordinates (< 2ms).
pub fn show_popup_hwnd(hwnd_raw: isize, x: i32, y: i32, w: i32, h: i32, activate: bool) -> Result<()> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    set_popup_activatable(hwnd_raw, activate)?;
    let (x, y, w, h) = adjust_client_to_outer(hwnd_raw, hwnd, x, y, w, h);
    let flags = if activate { SWP_SHOWWINDOW } else { SWP_SHOWWINDOW | SWP_NOACTIVATE };
    unsafe {
        SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, w, h, flags).map_err(|e| Win32Error::api("SetWindowPos", e))?;
        if !IsWindowVisible(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, if activate { SW_SHOW } else { SW_SHOWNOACTIVATE });
        }
        if activate {
            let _ = activate_popup_hwnd(hwnd_raw);
        }
    }
    Ok(())
}

/// Instantly hide the popup HWND, restoring non-activating mode for the next Win+V open.
pub fn hide_popup_hwnd(hwnd_raw: isize) {
    if hwnd_raw != 0 {
        unsafe { let _ = ShowWindow(HWND(hwnd_raw as *mut _), SW_HIDE); }
        let _ = set_popup_activatable(hwnd_raw, false);
    }
}

/// Physical client bounds, excluding invisible resize margins. Right and bottom are exclusive.
pub fn query_hwnd_screen_rect(hwnd_raw: isize) -> Option<RectI32> {
    let hwnd = HWND(hwnd_raw as *mut _);
    let (mut origin, mut rc) = (POINT::default(), RECT::default());
    unsafe {
        GetClientRect(hwnd, &mut rc).ok()?;
        ClientToScreen(hwnd, &mut origin).as_bool().then_some(())?;
    }
    Some(RectI32 { left: origin.x, top: origin.y, right: origin.x + rc.right, bottom: origin.y + rc.bottom })
}

/// Query the physical monitor work area and effective DPI for the monitor hosting `hwnd_raw`.
pub fn monitor_work_area_for_hwnd(hwnd_raw: isize) -> Option<(RectI32, u32)> {
    if hwnd_raw == 0 { return None; }
    let hmon = unsafe { MonitorFromWindow(HWND(hwnd_raw as *mut _), MONITOR_DEFAULTTONEAREST) };
    Some((rect_to_i32(monitor_info(hmon)?.rcWork), monitor_dpi(hmon, 96)))
}

/// Move and resize the popup window to exact physical client bounds without stealing focus.
pub fn set_popup_client_rect(hwnd_raw: isize, x: i32, y: i32, w: i32, h: i32) -> Result<()> {
    let hwnd = non_null_hwnd(hwnd_raw)?;
    let (x, y, w, h) = adjust_client_to_outer(hwnd_raw, hwnd, x, y, w.max(100), h.max(100));
    unsafe {
        SetWindowPos(hwnd, Some(HWND_TOPMOST), x, y, w, h, SWP_NOACTIVATE)
            .map_err(|e| Win32Error::api("SetWindowPos(resize)", e))
    }
}

/// Resize the popup window to the requested logical size, preserving its center and clamping.
pub fn resize_popup_centered(hwnd_raw: isize, logical_w: f32, logical_h: f32) -> Result<RectI32> {
    let cur = query_hwnd_screen_rect(hwnd_raw).ok_or_else(|| Win32Error::InvalidArg("cannot query popup rect".into()))?;
    let (work, dpi) = monitor_work_area_for_hwnd(hwnd_raw)
        .unwrap_or((RectI32 { left: 0, top: 0, right: 1920, bottom: 1040 }, 96));
    let scale = (dpi as f32 / 96.0).max(1.0);
    let max_w = ((work.width() as f32 * 0.94).round() as i32).max(320);
    let max_h = ((work.height() as f32 * 0.94).round() as i32).max(360);
    let target_w = ((logical_w * scale).round() as i32).clamp(((408.0 * scale).round() as i32).min(max_w), max_w);
    let target_h = ((logical_h * scale).round() as i32).clamp(((480.0 * scale).round() as i32).min(max_h), max_h);
    let margin = (8.0 * scale).round() as i32;
    let (min_x, min_y) = (work.left + margin, work.top + margin);
    let x = (cur.left + cur.width() / 2 - target_w / 2).clamp(min_x, (work.right - margin - target_w).max(min_x));
    let y = (cur.top + cur.height() / 2 - target_h / 2).clamp(min_y, (work.bottom - margin - target_h).max(min_y));
    set_popup_client_rect(hwnd_raw, x, y, target_w, target_h)?;
    Ok(RectI32 { left: x, top: y, right: x + target_w, bottom: y + target_h })
}

pub fn cursor_screen_pos() -> Option<(i32, i32)> {
    let mut pt = POINT::default();
    unsafe { GetCursorPos(&mut pt).ok()? };
    Some((pt.x, pt.y))
}

pub fn is_left_mouse_down() -> bool { unsafe { GetAsyncKeyState(VK_LBUTTON.0 as i32) < 0 } }

/// Move only. Keep the current dimensions even if Windows adjusted them on a DPI change.
pub fn move_popup_client(hwnd_raw: isize, x: i32, y: i32) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    let client = query_hwnd_screen_rect(hwnd_raw).ok_or_else(|| Win32Error::InvalidArg("invalid popup HWND".into()))?;
    unsafe {
        let mut outer = RECT::default();
        GetWindowRect(hwnd, &mut outer).map_err(|e| Win32Error::api("GetWindowRect", e))?;
        SetWindowPos(hwnd, None, x - (client.left - outer.left), y - (client.top - outer.top), 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE)
            .map_err(|e| Win32Error::api("SetWindowPos(move)", e))
    }
}

pub fn trim_working_set() { unsafe { let _ = EmptyWorkingSet(GetCurrentProcess()); } }
pub fn attach_parent_console() { unsafe { let _ = AttachConsole(ATTACH_PARENT_PROCESS); } }

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DestroyWindow, MA_ACTIVATE, SendMessageW, WS_POPUP};
    use windows::core::w;

    #[test]
    fn compute_popup_ex_style_toggles_noactivate_and_clears_appwindow() {
        let (app, tool, top, noact) = (WS_EX_APPWINDOW.0 as isize, WS_EX_TOOLWINDOW.0 as isize, WS_EX_TOPMOST.0 as isize, WS_EX_NOACTIVATE.0 as isize);
        let non_act = compute_popup_ex_style(app, false);
        assert_eq!(non_act & app, 0);
        assert_ne!(non_act & tool, 0);
        assert_ne!(non_act & top, 0);
        assert_ne!(non_act & noact, 0);
        let act = compute_popup_ex_style(non_act, true);
        assert_eq!(act & app, 0);
        assert_ne!(act & tool, 0);
        assert_ne!(act & top, 0);
        assert_eq!(act & noact, 0);
    }

    #[test]
    fn subclass_enforces_ma_noactivate_and_toggles_cleanly() {
        let noact = WS_EX_NOACTIVATE.0 as isize;
        unsafe {
            let hwnd = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_TOPMOST, w!("STATIC"), w!("rust-clip-focus-test"), WS_POPUP, 0, 0, 120, 80, None, None, None, None).expect("create hidden test HWND");
            let raw = hwnd.0 as isize;
            let mouse_act = || SendMessageW(hwnd, WM_MOUSEACTIVATE, Some(WPARAM(0)), Some(LPARAM(0))).0;
            let ex = || GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            configure_popup_hwnd(raw, true, SystemBackdrop::Auto).unwrap();
            assert!(!is_popup_activatable(raw));
            assert_ne!(ex() & noact, 0);
            assert_ne!(ex() & (WS_EX_TOPMOST.0 as isize), 0);
            assert_ne!(ex() & (WS_EX_TOOLWINDOW.0 as isize), 0);
            assert_eq!(mouse_act(), MA_NOACTIVATE as isize);
            configure_popup_hwnd(raw, false, SystemBackdrop::Auto).unwrap();
            assert!(!is_popup_activatable(raw));
            assert_eq!(mouse_act(), MA_NOACTIVATE as isize);
            set_popup_activatable(raw, true).unwrap();
            assert!(is_popup_activatable(raw));
            assert_eq!(ex() & noact, 0);
            assert_eq!(mouse_act(), MA_ACTIVATE as isize);
            configure_popup_hwnd(raw, true, SystemBackdrop::Auto).unwrap();
            assert!(is_popup_activatable(raw));
            set_popup_activatable(raw, false).unwrap();
            assert!(!is_popup_activatable(raw));
            assert_ne!(ex() & noact, 0);
            assert_eq!(mouse_act(), MA_NOACTIVATE as isize);
            let _ = DestroyWindow(hwnd);
            assert!(lookup_subclass(raw).is_none());
        }
    }
}
