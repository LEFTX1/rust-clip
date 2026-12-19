use crate::error::{Result, Win32Error};
use crate::to_wide;
use serde::{Deserialize, Serialize};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
    REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows::core::PCWSTR;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APP_VALUE_NAME: &str = "RustClip";
const HKCU_CLIPBOARD_KEY: &str = r"Software\Microsoft\Clipboard";
const HKLM_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\System";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemClipboardPolicyStatus {
    pub hkcu_enable_clipboard_history: Option<u32>,
    pub hklm_allow_clipboard_history: Option<u32>,
    pub autostart_enabled: bool,
    pub autostart_command: Option<String>,
}

/// Read Windows 11 system Dark/Light mode (`AppsUseLightTheme`) and DWM Accent Color (`AccentColor`).
pub fn query_system_theme_and_accent() -> (bool, Option<[u8; 3]>) {
    let dark_mode = read_reg_dword(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme")
        .map(|v| v == 0).unwrap_or(true);
    // Windows DWM AccentColor is stored as ABGR u32 (0xAABBGGRR).
    let accent_rgb = read_reg_dword(HKEY_CURRENT_USER, r"Software\Microsoft\Windows\DWM", "AccentColor")
        .map(|abgr| [(abgr & 0xFF) as u8, ((abgr >> 8) & 0xFF) as u8, ((abgr >> 16) & 0xFF) as u8]);
    (dark_mode, accent_rgb)
}

pub fn query_system_policy_status() -> SystemClipboardPolicyStatus {
    let autostart_command = read_reg_sz(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME);
    SystemClipboardPolicyStatus {
        hkcu_enable_clipboard_history: read_reg_dword(HKEY_CURRENT_USER, HKCU_CLIPBOARD_KEY, "EnableClipboardHistory"),
        hklm_allow_clipboard_history: read_reg_dword(HKEY_LOCAL_MACHINE, HKLM_POLICY_KEY, "AllowClipboardHistory"),
        autostart_enabled: autostart_command.is_some(),
        autostart_command,
    }
}

/// Enable or disable HKCU startup registration for `rust-clip.exe`.
pub fn set_autostart(enabled: bool, exe_path: Option<&str>) -> Result<()> {
    if !enabled { return delete_reg_value(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME); }
    let resolved = match exe_path {
        Some(p) => p.to_string(),
        None => std::env::current_exe().map_err(|e| Win32Error::InvalidArg(format!("current_exe failed: {e}")))?.to_string_lossy().into_owned(),
    };
    write_reg_sz(HKEY_CURRENT_USER, RUN_KEY, APP_VALUE_NAME, &format!("\"{resolved}\" --minimized"))
}

/// Safely disable or restore Windows built-in clipboard history collection for the current user.
pub fn set_user_windows_clipboard_history(enabled: bool) -> Result<()> {
    write_reg_dword(HKEY_CURRENT_USER, HKCU_CLIPBOARD_KEY, "EnableClipboardHistory", u32::from(enabled))
}

/// Optionally set or remove machine-wide `AllowClipboardHistory` policy (requires Admin).
pub fn set_machine_clipboard_history_policy(allow: Option<bool>) -> Result<()> {
    match allow {
        Some(flag) => write_reg_dword(HKEY_LOCAL_MACHINE, HKLM_POLICY_KEY, "AllowClipboardHistory", u32::from(flag)),
        None => delete_reg_value(HKEY_LOCAL_MACHINE, HKLM_POLICY_KEY, "AllowClipboardHistory"),
    }
}

fn with_open_key<R>(root: HKEY, subkey: &str, access: windows::Win32::System::Registry::REG_SAM_FLAGS, f: impl FnOnce(HKEY) -> R) -> Option<R> {
    let sk = to_wide(subkey);
    let mut hkey = HKEY::default();
    unsafe {
        if RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), access, &mut hkey).is_err() { return None; }
        let out = f(hkey);
        let _ = RegCloseKey(hkey);
        Some(out)
    }
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let vn = to_wide(value_name);
    with_open_key(root, subkey, KEY_QUERY_VALUE, |hkey| unsafe {
        let (mut data, mut len) = (0u32, std::mem::size_of::<u32>() as u32);
        RegQueryValueExW(hkey, PCWSTR(vn.as_ptr()), None, None, Some(&mut data as *mut u32 as *mut u8), Some(&mut len)).is_ok().then_some(data)
    }).flatten()
}

fn read_reg_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let vn = to_wide(value_name);
    with_open_key(root, subkey, KEY_QUERY_VALUE, |hkey| unsafe {
        let mut len = 0u32;
        if RegQueryValueExW(hkey, PCWSTR(vn.as_ptr()), None, None, None, Some(&mut len)).is_err() || len < 2 { return None; }
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        if RegQueryValueExW(hkey, PCWSTR(vn.as_ptr()), None, None, Some(buf.as_mut_ptr() as *mut u8), Some(&mut len)).is_err() { return None; }
        while buf.last() == Some(&0) { buf.pop(); }
        Some(String::from_utf16_lossy(&buf))
    }).flatten()
}

fn write_reg_bytes(root: HKEY, subkey: &str, value_name: &str, ty: REG_VALUE_TYPE, bytes: &[u8]) -> Result<()> {
    let (sk, vn) = (to_wide(subkey), to_wide(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), None, Default::default(), KEY_SET_VALUE, None, &mut hkey, None)
            .ok().map_err(|e| Win32Error::api("RegCreateKeyExW", e))?;
        let res = RegSetValueExW(hkey, PCWSTR(vn.as_ptr()), Some(0), ty, Some(bytes))
            .ok().map_err(|e| Win32Error::api("RegSetValueExW", e));
        let _ = RegCloseKey(hkey);
        res
    }
}

fn write_reg_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> Result<()> {
    write_reg_bytes(root, subkey, value_name, REG_DWORD, &value.to_le_bytes())
}

fn write_reg_sz(root: HKEY, subkey: &str, value_name: &str, value: &str) -> Result<()> {
    let bytes: Vec<u8> = to_wide(value).into_iter().flat_map(u16::to_le_bytes).collect();
    write_reg_bytes(root, subkey, value_name, REG_SZ, &bytes)
}

fn delete_reg_value(root: HKEY, subkey: &str, value_name: &str) -> Result<()> {
    let vn = to_wide(value_name);
    let _ = with_open_key(root, subkey, KEY_SET_VALUE, |hkey| unsafe {
        let _ = RegDeleteValueW(hkey, PCWSTR(vn.as_ptr()));
    });
    Ok(())
}
