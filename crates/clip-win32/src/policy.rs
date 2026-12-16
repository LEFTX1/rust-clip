use crate::error::{Result, Win32Error};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
    REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW,
};
use windows::core::PCWSTR;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APP_VALUE_NAME: &str = "RustClip";
const HKCU_CLIPBOARD_KEY: &str = r"Software\Microsoft\Clipboard";
const HKLM_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\System";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemClipboardPolicyStatus {
    /// Current user setting `HKCU\Software\Microsoft\Clipboard\EnableClipboardHistory`.
    pub hkcu_enable_clipboard_history: Option<u32>,
    /// Machine policy `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\AllowClipboardHistory`.
    pub hklm_allow_clipboard_history: Option<u32>,
    /// Whether `RustClip` is registered under HKCU Run autostart.
    pub autostart_enabled: bool,
    pub autostart_command: Option<String>,
}

/// Read Windows 11 system Dark/Light mode (`AppsUseLightTheme`) and DWM Accent Color (`AccentColor`)
/// so the UI automatically harmonizes with the user's native desktop theme just like Argus!
pub fn query_system_theme_and_accent() -> (bool, Option<[u8; 3]>) {
    let dark_mode = read_reg_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme",
    )
    .map(|v| v == 0)
    .unwrap_or(true);

    // Windows DWM AccentColor is stored as ABGR u32 (0xAABBGGRR).
    let accent_rgb = read_reg_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\DWM",
        "AccentColor",
    )
    .map(|abgr| {
        let r = (abgr & 0xFF) as u8;
        let g = ((abgr >> 8) & 0xFF) as u8;
        let b = ((abgr >> 16) & 0xFF) as u8;
        [r, g, b]
    });

    (dark_mode, accent_rgb)
}

pub fn query_system_policy_status() -> SystemClipboardPolicyStatus {
    let hkcu_val = read_reg_dword(HKEY_CURRENT_USER, HKCU_CLIPBOARD_KEY, "EnableClipboardHistory");
    let hklm_val = read_reg_dword(HKEY_LOCAL_MACHINE, HKLM_POLICY_KEY, "AllowClipboardHistory");
    let autostart_cmd = read_reg_sz(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME);
    SystemClipboardPolicyStatus {
        hkcu_enable_clipboard_history: hkcu_val,
        hklm_allow_clipboard_history: hklm_val,
        autostart_enabled: autostart_cmd.is_some(),
        autostart_command: autostart_cmd,
    }
}

/// Enable or disable HKCU startup registration for `rust-clip.exe`.
pub fn set_autostart(enabled: bool, exe_path: Option<&str>) -> Result<()> {
    if enabled {
        let resolved = match exe_path {
            Some(p) => p.to_string(),
            None => std::env::current_exe()
                .map_err(|e| Win32Error::InvalidArg(format!("current_exe failed: {e}")))?
                .to_string_lossy()
                .into_owned(),
        };
        let cmd = format!("\"{resolved}\" --minimized");
        write_reg_sz(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME, &cmd)
    } else {
        delete_reg_value(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME)
    }
}

/// Safely disable or restore Windows built-in clipboard history collection for the current user
/// (`HKCU\Software\Microsoft\Clipboard\EnableClipboardHistory`). Never terminates `cbdhsvc`.
pub fn set_user_windows_clipboard_history(enabled: bool) -> Result<()> {
    write_reg_dword(
        HKEY_CURRENT_USER,
        HKCU_CLIPBOARD_KEY,
        "EnableClipboardHistory",
        if enabled { 1 } else { 0 },
    )
}

/// Optionally set or remove the machine-wide policy
/// `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\AllowClipboardHistory`.
/// Requires Administrator rights; returns an explicit error if run non-elevated.
pub fn set_machine_clipboard_history_policy(allow: Option<bool>) -> Result<()> {
    match allow {
        Some(flag) => write_reg_dword(
            HKEY_LOCAL_MACHINE,
            HKLM_POLICY_KEY,
            "AllowClipboardHistory",
            if flag { 1 } else { 0 },
        ),
        None => delete_reg_value(HKEY_LOCAL_MACHINE, HKLM_POLICY_KEY, "AllowClipboardHistory"),
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), KEY_QUERY_VALUE, &mut hkey).is_err() {
            return None;
        }
        let mut data: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(vn.as_ptr()),
            None,
            None,
            Some(&mut data as *mut u32 as *mut u8),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        ok.then_some(data)
    }
}

fn read_reg_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), KEY_QUERY_VALUE, &mut hkey).is_err() {
            return None;
        }
        let mut len = 0u32;
        if RegQueryValueExW(hkey, PCWSTR(vn.as_ptr()), None, None, None, Some(&mut len)).is_err()
            || len < 2
        {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(vn.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Some(String::from_utf16_lossy(&buf))
    }
}

fn write_reg_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> Result<()> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            root,
            PCWSTR(sk.as_ptr()),
            Some(0),
            None,
            Default::default(),
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| Win32Error::api("RegCreateKeyExW", e))?;

        let bytes = value.to_le_bytes();
        let res = RegSetValueExW(hkey, PCWSTR(vn.as_ptr()), Some(0), REG_DWORD, Some(&bytes))
            .ok()
            .map_err(|e| Win32Error::api("RegSetValueExW", e));
        let _ = RegCloseKey(hkey);
        res
    }
}

fn write_reg_sz(root: HKEY, subkey: &str, value_name: &str, value: &str) -> Result<()> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    let wide = to_wide(value);
    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            root,
            PCWSTR(sk.as_ptr()),
            Some(0),
            None,
            Default::default(),
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| Win32Error::api("RegCreateKeyExW", e))?;

        let res = RegSetValueExW(hkey, PCWSTR(vn.as_ptr()), Some(0), REG_SZ, Some(&bytes))
            .ok()
            .map_err(|e| Win32Error::api("RegSetValueExW", e));
        let _ = RegCloseKey(hkey);
        res
    }
}

fn delete_reg_value(root: HKEY, subkey: &str, value_name: &str) -> Result<()> {
    let sk = to_wide(subkey);
    let vn = to_wide(value_name);
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), KEY_SET_VALUE, &mut hkey).is_err() {
            return Ok(());
        }
        let _ = RegDeleteValueW(hkey, PCWSTR(vn.as_ptr()));
        let _ = RegCloseKey(hkey);
        Ok(())
    }
}
