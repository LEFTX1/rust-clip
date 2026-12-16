use crate::error::{Result, Win32Error};
use crate::types::{RectI32, SystemBackdrop};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::ffi::c_void;
use windows::Win32::Foundation::{HWND, POINT, RECT};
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
    GetAsyncKeyState, SetActiveWindow, SetFocus, VK_LBUTTON,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GWL_EXSTYLE, GetClientRect, GetCursorPos, GetForegroundWindow,
    GetWindowLongPtrW, GetWindowRect, GetWindowThreadProcessId, HWND_TOPMOST, SW_HIDE, SW_SHOW,
    SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
};
use windows::core::BOOL;

/// Extract a Win32 `HWND` from any `raw-window-handle` 0.6 compatible window (including GPUI 0.3).
pub fn hwnd_from_window_handle<W: HasWindowHandle>(window: &W) -> Option<isize> {
    let handle = window.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

/// Configure a GPUI popup window for native Windows 11 transient flyout appearance:
/// - `WS_EX_TOOLWINDOW` (hidden from Taskbar and Alt+Tab) + `WS_EX_TOPMOST`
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

    unsafe {
        // Hide from Alt-Tab & taskbar and mark always-on-top.
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = (ex_style & !(WS_EX_APPWINDOW.0 as isize))
            | (WS_EX_TOOLWINDOW.0 as isize)
            | (WS_EX_TOPMOST.0 as isize);
        let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);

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

/// Reposition and immediately reveal a warm hidden popup HWND in physical coordinates (< 2ms).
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
        let _ = ShowWindow(hwnd, SW_SHOW);
        if activate {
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
        }
    }
    Ok(())
}

/// Instantly hide the popup HWND without tearing down D3D11 / GPUI state.
pub fn hide_popup_hwnd(hwnd_raw: isize) {
    let hwnd = HWND(hwnd_raw as *mut _);
    if !hwnd.0.is_null() {
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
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
