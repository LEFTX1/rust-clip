//! Low-level Windows Win32 & WinRT integration for RustClip.

pub mod auto_login;
pub mod caret;
pub mod clipboard;
pub mod crypto;
pub mod dialog;
pub mod dib;
pub mod dwm;
pub mod error;
pub mod file_drag;
pub mod hotkey;
pub mod longshot;
pub mod paste;
pub mod policy;
pub mod process;
pub mod tray;
pub mod types;

pub use error::{Result, Win32Error};
pub use types::*;

use crossbeam_channel::bounded;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, HMONITOR, MONITORINFO};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP,
    MAPVK_VK_TO_VSC, MapVirtualKeyW, SendInput, VIRTUAL_KEY, VK_NONAME,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, GetForegroundWindow, GetMessageW,
    GetWindowThreadProcessId, RegisterClassW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE,
    WNDCLASSW, WNDPROC,
};
use windows::core::PCWSTR;

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn rect_to_i32(rc: RECT) -> RectI32 { RectI32 { left: rc.left, top: rc.top, right: rc.right, bottom: rc.bottom } }
pub(crate) fn monitor_info(hmon: HMONITOR) -> Option<MONITORINFO> {
    let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };
    unsafe { GetMonitorInfoW(hmon, &mut mi).as_bool() }.then_some(mi)
}
pub(crate) fn monitor_dpi(hmon: HMONITOR, fallback: u32) -> u32 {
    let (mut dx, mut dy) = (fallback, fallback);
    if unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dx, &mut dy) }.is_ok() && dx >= 96 { dx } else { fallback }
}

pub(crate) fn vk_input(vk: VIRTUAL_KEY, key_up: bool, extended: bool) -> INPUT {
    let mut dw_flags = Default::default();
    if key_up { dw_flags |= KEYEVENTF_KEYUP; }
    if extended { dw_flags |= KEYEVENTF_EXTENDEDKEY; }
    let w_scan = if vk == VK_NONAME { 0 } else { unsafe { MapVirtualKeyW(vk.0 as u32, MAPVK_VK_TO_VSC) as u16 } };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: w_scan, dwFlags: dw_flags, time: 0, dwExtraInfo: RUST_CLIP_INPUT_TAG } },
    }
}

pub(crate) fn send_vk_noname_pulse() {
    let inputs = [vk_input(VK_NONAME, false, false), vk_input(VK_NONAME, true, false)];
    unsafe { let _ = SendInput(&inputs, std::mem::size_of::<INPUT>() as i32); }
}

/// Temporarily attach calling thread to foreground (and optionally `target`) input queues.
pub(crate) fn with_attached_focus<R>(target: HWND, attach_target: bool, f: impl FnOnce() -> R) -> R {
    unsafe {
        let fg = GetForegroundWindow();
        let our_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() { GetWindowThreadProcessId(fg, None) } else { 0 };
        let target_tid = if attach_target { GetWindowThreadProcessId(target, None) } else { 0 };
        let att_fg = fg_tid != 0 && fg_tid != our_tid && AttachThreadInput(our_tid, fg_tid, true).as_bool();
        let att_tg = target_tid != 0 && target_tid != our_tid && target_tid != fg_tid
            && AttachThreadInput(our_tid, target_tid, true).as_bool();
        let out = f();
        if att_tg { let _ = AttachThreadInput(our_tid, target_tid, false); }
        if att_fg { let _ = AttachThreadInput(our_tid, fg_tid, false); }
        out
    }
}

pub(crate) fn spawn_hwnd_thread<S: 'static>(
    thread_name: &str,
    class_name_str: &'static str,
    title_str: &'static str,
    message_only: bool,
    wnd_proc: WNDPROC,
    on_ready: impl FnOnce(HWND) -> std::result::Result<S, String> + Send + 'static,
    on_exit: impl FnOnce(HWND, S) + Send + 'static,
) -> std::result::Result<(isize, JoinHandle<()>), String> {
    let (ready_tx, ready_rx) = bounded::<std::result::Result<isize, String>>(1);
    let handle = thread::Builder::new()
        .name(thread_name.into())
        .spawn(move || unsafe {
            let (cls_w, title_w) = (to_wide(class_name_str), to_wide(title_str));
            let (class_name, title) = (PCWSTR(cls_w.as_ptr()), PCWSTR(title_w.as_ptr()));
            let hinstance = GetModuleHandleW(None).unwrap_or_default();
            let wc = WNDCLASSW { lpfnWndProc: wnd_proc, hInstance: hinstance.into(), lpszClassName: class_name, ..Default::default() };
            let _ = RegisterClassW(&wc);
            let parent = message_only.then_some(windows::Win32::UI::WindowsAndMessaging::HWND_MESSAGE);
            let hwnd = match CreateWindowExW(
                WINDOW_EX_STYLE(0), class_name, title, WINDOW_STYLE(0), 0, 0, 0, 0,
                parent, None, Some(hinstance.into()), None,
            ) {
                Ok(h) => h,
                Err(e) => { let _ = ready_tx.send(Err(format!("CreateWindowExW failed: {e}"))); return; }
            };
            let state = match on_ready(hwnd) {
                Ok(s) => s,
                Err(e) => { let _ = DestroyWindow(hwnd); let _ = ready_tx.send(Err(e)); return; }
            };
            let _ = ready_tx.send(Ok(hwnd.0 as isize));
            let mut msg = Default::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            on_exit(hwnd, state);
        })
        .map_err(|e| format!("{thread_name} spawn failed: {e}"))?;
    let hwnd_raw = ready_rx.recv().map_err(|_| format!("{thread_name} exited early"))??;
    Ok((hwnd_raw, handle))
}
