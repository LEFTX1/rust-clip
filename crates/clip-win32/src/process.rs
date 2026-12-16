use crate::types::{SourceAppInfo, WindowSnapshot};
use std::sync::OnceLock;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
};
use windows::core::PWSTR;

/// Query whether a process handle is running with elevated (Administrator) privileges.
pub fn is_process_elevated_by_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let Ok(proc_handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            // If we cannot even open with LIMITED_INFORMATION, it's typically a higher-privilege/PPL process.
            return true;
        };
        let elevated = query_handle_elevated(proc_handle);
        let _ = CloseHandle(proc_handle);
        elevated
    }
}

/// Cached check for whether the current `rust-clip` process is running elevated.
pub fn is_current_process_elevated() -> bool {
    static SELF_ELEVATED: OnceLock<bool> = OnceLock::new();
    *SELF_ELEVATED.get_or_init(|| unsafe { query_handle_elevated(GetCurrentProcess()) })
}

unsafe fn query_handle_elevated(proc_handle: HANDLE) -> bool {
    let mut token = HANDLE::default();
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    }
    .is_ok();
    let _ = unsafe { CloseHandle(token) };
    ok && elevation.TokenIsElevated != 0
}

pub fn query_process_image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let res = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        res.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

pub fn query_window_title(hwnd: HWND) -> String {
    if hwnd.0.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if len <= 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    }
}

pub fn query_window_class(hwnd: HWND) -> String {
    if hwnd.0.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 128];
    let len = unsafe { GetClassNameW(hwnd, &mut buf) };
    if len <= 0 {
        String::new()
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    }
}

pub fn inspect_hwnd_source(hwnd: HWND) -> Option<SourceAppInfo> {
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    if pid == 0 {
        return None;
    }

    let process_path = query_process_image_path(pid);
    let process_name = process_path
        .as_deref()
        .and_then(|p| std::path::Path::new(p).file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    Some(SourceAppInfo {
        pid,
        process_name,
        process_path,
        window_title: query_window_title(hwnd),
        window_class: query_window_class(hwnd),
        is_elevated: is_process_elevated_by_pid(pid),
    })
}

/// Capture the current foreground window snapshot prior to activating our popup.
pub fn capture_foreground_window() -> Option<WindowSnapshot> {
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return None;
    }
    let info = inspect_hwnd_source(hwnd)?;
    Some(WindowSnapshot {
        hwnd_raw: hwnd.0 as isize,
        pid: info.pid,
        process_name: info.process_name,
        window_class: info.window_class,
        window_title: info.window_title,
        is_elevated: info.is_elevated,
    })
}
