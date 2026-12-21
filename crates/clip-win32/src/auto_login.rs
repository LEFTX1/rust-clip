//! Anti-bot-safe Win32 & UI Automation helpers for clean InPrivate OpenAI OAuth login.
//!
//! Strictly zero CDP, `--remote-debugging-port`, WebDriver, Playwright, or CAPTCHA bypass.

use crate::error::{Result, Win32Error};
use crate::process::{
    is_current_process_elevated, query_process_image_path, query_window_class, query_window_title,
};
use crate::{send_vk_noname_pulse, to_wide, vk_input, with_attached_focus};
use crossbeam_channel::{Sender, bounded};
use std::collections::VecDeque;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationCondition,
    IUIAutomationElement, IUIAutomationInvokePattern, IUIAutomationTreeWalker,
    IUIAutomationValuePattern, TreeScope_Descendants, UIA_AutomationIdPropertyId,
    UIA_BoundingRectanglePropertyId, UIA_ButtonControlTypeId, UIA_CONTROLTYPE_ID,
    UIA_ClassNamePropertyId, UIA_ComboBoxControlTypeId, UIA_ControlTypePropertyId,
    UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_HelpTextPropertyId,
    UIA_HyperlinkControlTypeId, UIA_InvokePatternId, UIA_IsEnabledPropertyId,
    UIA_IsOffscreenPropertyId, UIA_IsPasswordPropertyId, UIA_MenuItemControlTypeId,
    UIA_NamePropertyId, UIA_TabItemControlTypeId, UIA_TextControlTypeId, UIA_ValuePatternId, UIA_WindowControlTypeId,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, MAPVK_VK_TO_VSC, MapVirtualKeyW, SendInput, VIRTUAL_KEY, VK_LCONTROL, VK_RETURN,
    IsWindowEnabled, VK_SPACE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GA_ROOT, GA_ROOTOWNER, GetAncestor, GetForegroundWindow,
    GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, PostMessageW,
    SW_RESTORE, SW_SHOWNORMAL, SetForegroundWindow, ShowWindow, WM_CLOSE, WM_KEYDOWN, WM_KEYUP,
};
use windows::core::{BOOL, PCWSTR};

const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const UIA_LOGIN_TIMEOUT: Duration = Duration::from_millis(250);
const UIA_DESKTOP_TIMEOUT: Duration = Duration::from_millis(1200);
const MAX_CHROME_SCAN_NODES: usize = 220;
const MAX_CHROME_SCAN_DEPTH: usize = 14;
const MAX_DOC_SCAN_NODES: usize = 250;
const MAX_DOC_SCAN_DEPTH: usize = 20;
const VK_A: u16 = 0x41;
const VK_V: u16 = 0x56;
const VK_W: u16 = 0x57;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    Edge,
    Chrome,
}

impl BrowserKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Edge => "Edge 无痕",
            Self::Chrome => "Chrome 无痕",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginInputKind {
    Email,
    Password,
    Totp,
    EmailOtp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginPageState {
    NotBrowser,
    OtherHost { host: String },
    Loading,
    Email { has_next: bool },
    Password { has_next: bool },
    Totp { has_next: bool },
    EmailOtp { has_next: bool },
    HumanCheck,
    ConsentOrWorkspace,
    Completed { host: String },
    Unknown,
}

#[derive(Debug, Clone)]
pub struct LoginProbe {
    pub hwnd_raw: isize,
    pub pid: u32,
    pub browser: Option<BrowserKind>,
    pub host: String,
    pub state: LoginPageState,
}

impl LoginProbe {
    fn not_browser(hwnd_raw: isize, pid: u32) -> Self {
        Self { hwnd_raw, pid, browser: None, host: String::new(), state: LoginPageState::NotBrowser }
    }
    fn loading(hwnd_raw: isize, pid: u32, browser: Option<BrowserKind>, host: String) -> Self {
        Self { hwnd_raw, pid, browser, host, state: LoginPageState::Loading }
    }
}

/// Strictly validate that `raw` is an allowed HTTPS OpenAI OAuth / login URL.
pub fn is_allowed_openai_oauth_url(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once("://") else { return false; };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after_auth = &rest[auth_end..];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('%')
        || authority.contains('[')
        || authority.contains(']')
    {
        return false;
    }
    let host_raw = match authority.split_once(':') {
        Some((h, port)) if port == "443" => h,
        Some(_) => return false,
        None => authority,
    };
    let host = host_raw.to_ascii_lowercase();
    let path = after_auth.split(['?', '#']).next().unwrap_or("");
    match host.as_str() {
        "auth.openai.com" | "auth0.openai.com" => true,
        "chatgpt.com" | "www.chatgpt.com" => is_chatgpt_auth_path(path),
        _ => false,
    }
}

fn is_chatgpt_host(host: &str) -> bool {
    matches!(host, "chatgpt.com" | "www.chatgpt.com")
}

fn is_chatgpt_auth_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p == "/codex/desktop-auth"
        || p.starts_with("/codex/desktop-auth/")
        || p == "/codex/auth"
        || p.starts_with("/codex/auth/")
        || p == "/auth"
        || p.starts_with("/auth/")
        || p.starts_with("/api/auth/")
        || p == "/login"
        || p.starts_with("/login/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedAddressBar {
    host: String,
    path: String,
    explicit_http: bool,
}

/// Parse an Edge/Chrome address-bar string into `(host_lower, path, explicit_http)`,
/// rejecting spoofing patterns (`user@host`, `host\@evil`, non-http(s) schemes, etc.).
fn extract_host_from_address_bar(raw: &str) -> Option<ParsedAddressBar> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (explicit_http, rest) = if let Some((scheme, after)) = trimmed.split_once("://") {
        let s = scheme.to_ascii_lowercase();
        if s == "http" {
            (true, after)
        } else if s == "https" {
            (false, after)
        } else {
            return None;
        }
    } else {
        // Reject scheme-like prefixes without `://` (e.g. `javascript:`, `about:blank`, `data:`).
        if let Some(colon) = trimmed.find(':') {
            let slash = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
            if colon < slash {
                let before = &trimmed[..colon];
                let after = &trimmed[colon + 1..slash];
                let is_port = !after.is_empty() && after.bytes().all(|b| b.is_ascii_digit());
                if !is_port || before.eq_ignore_ascii_case("javascript") || before.eq_ignore_ascii_case("about") {
                    return None;
                }
            }
        }
        (false, trimmed)
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let after_auth = &rest[auth_end..];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.contains('%')
        || authority.contains('[')
        || authority.contains(']')
    {
        return None;
    }
    let host_raw = match authority.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            h
        }
        None => authority,
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let path = after_auth
        .split(['?', '#'])
        .next()
        .filter(|p| !p.is_empty())
        .unwrap_or("/")
        .to_string();
    Some(ParsedAddressBar { host, path, explicit_http })
}

fn is_auth_host(host: &str) -> bool {
    matches!(host, "auth.openai.com" | "auth0.openai.com")
}

fn is_internal_blank_address(raw: &str) -> bool {
    let t = raw.trim().to_ascii_lowercase();
    t.is_empty() || t == "about:blank" || t.starts_with("edge://newtab") || t.starts_with("chrome://newtab")
}

fn is_allowed_login_host_and_path(host: &str, path: &str) -> bool {
    is_auth_host(host) || (is_chatgpt_host(host) && is_chatgpt_auth_path(path))
}

fn classify_host_route(parsed: &ParsedAddressBar) -> Option<LoginPageState> {
    if matches!(parsed.host.as_str(), "localhost" | "127.0.0.1") {
        return Some(LoginPageState::Completed { host: parsed.host.clone() });
    }
    if is_chatgpt_host(&parsed.host) {
        if parsed.explicit_http {
            return Some(LoginPageState::OtherHost { host: parsed.host.clone() });
        }
        if is_chatgpt_auth_path(&parsed.path) {
            return None;
        }
        return Some(LoginPageState::Completed { host: parsed.host.clone() });
    }
    if !is_auth_host(&parsed.host) || parsed.explicit_http {
        return Some(LoginPageState::OtherHost { host: parsed.host.clone() });
    }
    None
}

/// Locate a local Chromium browser for InPrivate/Incognito launch (Edge first, Chrome fallback).
pub fn find_inprivate_browser() -> Option<(BrowserKind, PathBuf)> {
    find_browser_exe("msedge.exe", BrowserKind::Edge)
        .or_else(|| find_browser_exe("chrome.exe", BrowserKind::Chrome))
}

fn find_browser_exe(exe_name: &str, kind: BrowserKind) -> Option<(BrowserKind, PathBuf)> {
    let subkey = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}");
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Some(raw) = read_reg_default_sz(root, &subkey) {
            let candidate = PathBuf::from(raw.trim().trim_matches('"'));
            if candidate.is_file() {
                return Some((kind, candidate));
            }
        }
    }
    let rel = match kind {
        BrowserKind::Edge => r"Microsoft\Edge\Application\msedge.exe",
        BrowserKind::Chrome => r"Google\Chrome\Application\chrome.exe",
    };
    for env_key in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
        if let Some(base) = std::env::var_os(env_key) {
            let candidate = PathBuf::from(base).join(rel);
            if candidate.is_file() {
                return Some((kind, candidate));
            }
        }
    }
    None
}

fn read_reg_default_sz(root: HKEY, subkey: &str) -> Option<String> {
    let sk = to_wide(subkey);
    let mut hkey = HKEY::default();
    unsafe {
        if RegOpenKeyExW(root, PCWSTR(sk.as_ptr()), Some(0), KEY_QUERY_VALUE, &mut hkey).is_err() {
            return None;
        }
        let mut len = 0u32;
        let ok = RegQueryValueExW(hkey, PCWSTR::null(), None, None, None, Some(&mut len)).is_ok() && len >= 2;
        let out = if ok {
            let mut buf = vec![0u16; (len as usize).div_ceil(2)];
            if RegQueryValueExW(
                hkey,
                PCWSTR::null(),
                None,
                None,
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut len),
            )
            .is_ok()
            {
                while buf.last() == Some(&0) {
                    buf.pop();
                }
                Some(String::from_utf16_lossy(&buf))
            } else {
                None
            }
        } else {
            None
        };
        let _ = RegCloseKey(hkey);
        out
    }
}

/// Launch a clean InPrivate (Edge) or Incognito (Chrome) browser window with zero automation flags.
pub fn launch_inprivate_browser(url: &str) -> Result<(BrowserKind, u32)> {
    if !is_allowed_openai_oauth_url(url) {
        return Err(Win32Error::InvalidArg("仅允许打开 HTTPS 的 OpenAI 登录链接".into()));
    }
    let (kind, exe) = find_inprivate_browser()
        .ok_or_else(|| Win32Error::InvalidArg("未找到 Microsoft Edge 或 Google Chrome 浏览器".into()))?;
    let flag = match kind {
        BrowserKind::Edge => "--inprivate",
        BrowserKind::Chrome => "--incognito",
    };
    let child = Command::new(exe)
        .arg(flag)
        .arg("--new-window")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .map_err(|e| Win32Error::InvalidArg(format!("启动无痕浏览器失败: {e}")))?;
    Ok((kind, child.id()))
}

fn browser_kind_from_exe_path(path: Option<&str>) -> Option<BrowserKind> {
    let name = Path::new(path?).file_name()?.to_str()?;
    if name.eq_ignore_ascii_case("msedge.exe") {
        Some(BrowserKind::Edge)
    } else if name.eq_ignore_ascii_case("chrome.exe") {
        Some(BrowserKind::Chrome)
    } else {
        None
    }
}

fn browser_info_for_hwnd(hwnd: HWND) -> Option<(u32, BrowserKind)> {
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)); }
    if pid == 0 {
        return None;
    }
    let path = query_process_image_path(pid);
    let kind = browser_kind_from_exe_path(path.as_deref())?;
    Some((pid, kind))
}

/// Return `true` if `hwnd_raw` is a live, visible Edge or Chrome window.
pub fn is_browser_window_alive(hwnd_raw: isize) -> bool {
    if hwnd_raw == 0 {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    let valid = unsafe { IsWindow(Some(hwnd)).as_bool() && IsWindowVisible(hwnd).as_bool() };
    valid && browser_info_for_hwnd(hwnd).is_some()
}

fn is_hwnd_foreground_or_same_root(target: HWND) -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == target {
        return true;
    }
    if fg.0.is_null() {
        return false;
    }
    [GA_ROOTOWNER, GA_ROOT].into_iter().any(|flag| {
        let tr = unsafe { GetAncestor(target, flag) };
        !tr.0.is_null() && unsafe { GetAncestor(fg, flag) } == tr
    })
}

fn dispatch_inputs(inputs: &[INPUT]) -> Result<()> {
    if inputs.is_empty() {
        return Ok(());
    }
    let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent as usize != inputs.len() {
        return Err(Win32Error::InvalidArg(format!(
            "SendInput only delivered {sent}/{} events (possible UIPI block)",
            inputs.len()
        )));
    }
    Ok(())
}

/// Send `Ctrl+A` then `Ctrl+V` to a live foreground browser window (never logs clipboard content).
pub fn send_select_all_and_paste(hwnd_raw: isize) -> Result<()> {
    if !is_browser_window_alive(hwnd_raw) {
        return Err(Win32Error::InvalidArg("浏览器窗口已关闭或无效".into()));
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    if !is_hwnd_foreground_or_same_root(hwnd) {
        return Err(Win32Error::InvalidArg("目标浏览器窗口未处于前台，已跳过粘贴".into()));
    }
    if let Some((pid, _)) = browser_info_for_hwnd(hwnd)
        && crate::process::is_process_elevated_by_pid(pid)
        && !is_current_process_elevated()
    {
        return Err(Win32Error::InvalidArg("浏览器以管理员权限运行，无法自动粘贴".into()));
    }
    let select_all_down = [vk_input(VK_LCONTROL, false, false), vk_input(VIRTUAL_KEY(VK_A), false, false)];
    let select_all_up = [vk_input(VIRTUAL_KEY(VK_A), true, false), vk_input(VK_LCONTROL, true, false)];
    dispatch_inputs(&select_all_down)?;
    thread::sleep(Duration::from_millis(10));
    dispatch_inputs(&select_all_up)?;
    thread::sleep(Duration::from_millis(25));
    let paste_down = [vk_input(VK_LCONTROL, false, false), vk_input(VIRTUAL_KEY(VK_V), false, false)];
    let paste_up = [vk_input(VIRTUAL_KEY(VK_V), true, false), vk_input(VK_LCONTROL, true, false)];
    dispatch_inputs(&paste_down)?;
    thread::sleep(Duration::from_millis(10));
    dispatch_inputs(&paste_up)
}

fn send_enter_to_browser(hwnd_raw: isize) -> Result<()> {
    if !is_browser_window_alive(hwnd_raw) {
        return Err(Win32Error::InvalidArg("浏览器窗口已关闭或无效".into()));
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    if !is_hwnd_foreground_or_same_root(hwnd) {
        return Err(Win32Error::InvalidArg("目标浏览器窗口未处于前台，已跳过提交".into()));
    }
    dispatch_inputs(&[vk_input(VK_RETURN, false, false)])?;
    thread::sleep(Duration::from_millis(10));
    dispatch_inputs(&[vk_input(VK_RETURN, true, false)])
}

#[derive(Debug, Clone)]
struct InputSnap {
    name: String,
    automation_id: String,
    help_text: String,
    is_password: bool,
}

#[derive(Debug, Clone)]
struct ButtonSnap {
    name: String,
    automation_id: String,
}

#[derive(Debug, Clone, Default)]
struct PageSnapshot {
    doc_title: String,
    texts: Vec<String>,
    inputs: Vec<InputSnap>,
    buttons: Vec<ButtonSnap>,
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn classify_page_snapshot(snap: &PageSnapshot) -> (LoginPageState, Option<usize>, Option<usize>) {
    let mut page_text_buf = String::with_capacity(256);
    page_text_buf.push_str(&snap.doc_title.to_ascii_lowercase());
    for t in &snap.texts {
        page_text_buf.push(' ');
        page_text_buf.push_str(&t.to_ascii_lowercase());
    }
    for b in &snap.buttons {
        page_text_buf.push(' ');
        page_text_buf.push_str(&b.name.to_ascii_lowercase());
    }
    // 1. HumanCheck ALWAYS takes highest priority (never focus, paste, or click).
    const HUMAN_CHECK_MARKERS: &[&str] = &[
        "verify you are human",
        "cloudflare",
        "turnstile",
        "captcha",
        "recaptcha",
        "hcaptcha",
        "security check",
        "just a moment",
        "请稍候",
        "验证您是真人",
        "确认您是真人",
        "人机验证",
        "安全检查",
    ];
    if contains_any(&page_text_buf, HUMAN_CHECK_MARKERS) {
        return (LoginPageState::HumanCheck, None, None);
    }

    // Primary submit button (explicitly excluding social SSO / secondary / back / resend controls).
    let next_btn_idx = snap.buttons.iter().position(|b| {
        let label = format!("{} {}", b.name, b.automation_id).to_ascii_lowercase();
        let is_excluded = contains_any(
            &label,
            &[
                "google", "apple", "microsoft", "sso", "passkey", "back", "cancel",
                "forgot", "resend", "edit", "switch", "try another", "sign up", "create",
                "返回", "取消", "忘记", "重发", "重新发送", "编辑", "切换", "注册", "其他方式",
            ],
        );
        !is_excluded
            && contains_any(
                &label,
                &["continue", "next", "log in", "sign in", "verify", "继续", "下一步", "登录", "验证"],
            )
    });
    let has_next = next_btn_idx.is_some();

    // 2. Password input.
    if let Some(idx) = snap.inputs.iter().position(|inp| {
        if inp.is_password {
            return true;
        }
        let meta = format!("{} {} {}", inp.name, inp.automation_id, inp.help_text).to_ascii_lowercase();
        contains_any(&meta, &["password", "密码"])
    }) {
        return (LoginPageState::Password { has_next }, Some(idx), next_btn_idx);
    }

    // 3. One-time code / 2FA TOTP / Email OTP.
    if let Some(idx) = snap.inputs.iter().position(|inp| {
        let meta = format!("{} {} {}", inp.name, inp.automation_id, inp.help_text).to_ascii_lowercase();
        if contains_any(&meta, &["country code", "postal code", "zip code"]) {
            return false;
        }
        contains_any(
            &meta,
            &[
                "one-time", "one time", "verification code", "enter code", "authenticator",
                "totp", "otp", "6-digit", "6 digit", "验证码", "动态码", "一次性代码",
            ],
        ) || meta.split(|c: char| !c.is_alphanumeric()).any(|tok| tok == "code")
    }) {
        let meta = format!(
            "{} {} {}",
            snap.inputs[idx].name, snap.inputs[idx].automation_id, snap.inputs[idx].help_text
        )
        .to_ascii_lowercase();
        let totp_markers = &[
            "authenticator", "totp", "verification app", "authenticator app",
            "验证器", "身份验证器", "身份验证应用", "动态口令",
        ];
        let is_totp = contains_any(&meta, totp_markers) || contains_any(&page_text_buf, totp_markers);
        let state = if is_totp {
            LoginPageState::Totp { has_next }
        } else {
            LoginPageState::EmailOtp { has_next }
        };
        return (state, Some(idx), next_btn_idx);
    }

    // 4. Email input.
    if let Some(idx) = snap.inputs.iter().position(|inp| {
        let meta = format!("{} {} {}", inp.name, inp.automation_id, inp.help_text).to_ascii_lowercase();
        contains_any(&meta, &["email", "e-mail", "email address", "username", "邮箱", "用户名", "账号"])
    }) {
        return (LoginPageState::Email { has_next }, Some(idx), next_btn_idx);
    }
    if snap.inputs.len() == 1
        && contains_any(
            &page_text_buf,
            &["enter your email", "log in or sign up", "email address", "输入电子邮件", "邮箱地址"],
        )
    {
        return (LoginPageState::Email { has_next }, Some(0), next_btn_idx);
    }

    // 5. Workspace selection or OAuth consent screen.
    if snap.inputs.is_empty()
        && contains_any(
            &page_text_buf,
            &[
                "workspace", "authorize", "allow access", "consent",
                "choose a workspace", "select a workspace", "工作区", "授权",
            ],
        )
    {
        return (LoginPageState::ConsentOrWorkspace, None, next_btn_idx);
    }

    if snap.inputs.is_empty() && snap.buttons.is_empty() && snap.texts.is_empty() && snap.doc_title.trim().is_empty() {
        (LoginPageState::Loading, None, None)
    } else {
        (LoginPageState::Unknown, None, next_btn_idx)
    }
}

fn state_matches_input_kind(state: &LoginPageState, kind: LoginInputKind) -> bool {
    matches!(
        (state, kind),
        (LoginPageState::Email { .. }, LoginInputKind::Email)
            | (LoginPageState::Password { .. }, LoginInputKind::Password)
            | (LoginPageState::Totp { .. }, LoginInputKind::Totp)
            | (LoginPageState::EmailOtp { .. }, LoginInputKind::EmailOtp)
    )
}

fn is_closable_login_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "chatgpt.com" | "www.chatgpt.com" | "auth.openai.com" | "auth0.openai.com"
    )
}

#[derive(Debug, Clone)]
struct ChromeCloseInfo {
    addr: Option<String>,
    tab_count: usize,
    handoff_prompt: bool,
    named_address: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoginCleanup {
    Gone, Prompt, Unavailable, OtherPage(usize), Ready, WindowRequested, TabRequested(usize),
}

fn is_open_app_prompt(name: &str) -> bool {
    let label = name.trim().to_ascii_lowercase().replace([' ', '“', '”', '"', '「', '」'], "");
    ["openchatgpt", "opencodex", "打开chatgpt", "打开codex", "開啟chatgpt", "開啟codex"]
        .iter().any(|prefix| label.starts_with(prefix))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodexDesktopAction {
    OpenSidebar,
    OpenProfileMenu,
    ClickSignOut,
    ConfirmSignOut,
    ClickSignIn,
    ClickCopyLoginLink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodexDesktopState {
    NotFound,
    Loading,
    LoggedIn { has_profile_menu: bool, has_sidebar_toggle: bool },
    ProfileMenuOpen { has_sign_out: bool },
    ConfirmSignOutOpen,
    LoggedOut { has_sign_in: bool },
    WaitingForBrowser { has_copy_link: bool },
}

#[derive(Debug, Clone)]
pub struct CodexDesktopProbe {
    pub hwnd_raw: isize,
    pub state: CodexDesktopState,
}

#[derive(Debug, Clone)]
struct DesktopActionTarget {
    is_hyperlink: bool,
    element: IUIAutomationElement,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopActionStrategy {
    FocusThenSendEnter,
    InvokeThenPostEnter,
    FocusThenPostKey,
}

fn desktop_action_strategy(_action: CodexDesktopAction, attempt: u8) -> DesktopActionStrategy {
    match attempt {
        0 => DesktopActionStrategy::FocusThenSendEnter,
        1 => DesktopActionStrategy::InvokeThenPostEnter,
        _ => DesktopActionStrategy::FocusThenPostKey,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopActionOutcome {
    Invoked,
    Focused { is_hyperlink: bool },
}

enum UiaRequest {
    Probe { target_pid: Option<u32>, reply: Sender<LoginProbe> },
    Focus { kind: LoginInputKind, target_pid: Option<u32>, reply: Sender<Result<isize>> },
    Submit { kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize, prefer_enter: bool, reply: Sender<Result<()>> },
    InspectWindowForClose { hwnd_raw: isize, reply: Sender<Option<ChromeCloseInfo>> },
    ProbeCodexDesktop { hwnd_raw: isize, reply: Sender<CodexDesktopState> },
    PrepareCodexDesktopAction {
        hwnd_raw: isize,
        action: CodexDesktopAction,
        prefer_invoke: bool,
        reply: Sender<Result<DesktopActionOutcome>>,
    },
}

fn uia_login_worker() -> &'static Sender<UiaRequest> {
    static WORKER: OnceLock<Sender<UiaRequest>> = OnceLock::new();
    WORKER.get_or_init(|| {
        let (req_tx, req_rx) = bounded::<UiaRequest>(1);
        let _ = thread::Builder::new().name("rust-clip-uia-login".into()).spawn(move || unsafe {
            let did_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
            let automation: Option<IUIAutomation> =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok();
            let walker = automation.as_ref().and_then(|a| a.ControlViewWalker().ok());
            let cache_req = automation.as_ref().and_then(|a| {
                let req = a.CreateCacheRequest().ok()?;
                for id in [
                    UIA_ControlTypePropertyId,
                    UIA_NamePropertyId,
                    UIA_AutomationIdPropertyId,
                    UIA_ClassNamePropertyId,
                    UIA_HelpTextPropertyId,
                    UIA_IsPasswordPropertyId,
                    UIA_IsEnabledPropertyId,
                    UIA_IsOffscreenPropertyId,
                    UIA_BoundingRectanglePropertyId,
                ] {
                    req.AddProperty(id).ok()?;
                }
                Some(req)
            });
            let desktop_cond: Option<IUIAutomationCondition> = automation.as_ref().and_then(|a| {
                let c_btn = a.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_ButtonControlTypeId.0)).ok()?;
                let c_menu = a.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_MenuItemControlTypeId.0)).ok()?;
                let c_link = a.CreatePropertyCondition(UIA_ControlTypePropertyId, &VARIANT::from(UIA_HyperlinkControlTypeId.0)).ok()?;
                let c_or1 = a.CreateOrCondition(&c_btn, &c_menu).ok()?;
                a.CreateOrCondition(&c_or1, &c_link).ok()
            });
            while let Ok(req) = req_rx.recv() {
                match req {
                    UiaRequest::Probe { target_pid, reply } => {
                        let out = handle_probe(automation.as_ref(), walker.as_ref(), cache_req.as_ref(), target_pid);
                        let _ = reply.send(out);
                    }
                    UiaRequest::Focus { kind, target_pid, reply } => {
                        let out = handle_focus(automation.as_ref(), walker.as_ref(), cache_req.as_ref(), kind, target_pid);
                        let _ = reply.send(out);
                    }
                    UiaRequest::Submit { kind, target_pid, hwnd_raw, prefer_enter, reply } => {
                        let out = handle_submit(automation.as_ref(), walker.as_ref(), cache_req.as_ref(), kind, target_pid, hwnd_raw, prefer_enter);
                        let _ = reply.send(out);
                    }
                    UiaRequest::InspectWindowForClose { hwnd_raw, reply } => {
                        let out = handle_inspect_window_for_close(automation.as_ref(), walker.as_ref(), cache_req.as_ref(), hwnd_raw);
                        let _ = reply.send(out);
                    }
                    UiaRequest::ProbeCodexDesktop { hwnd_raw, reply } => {
                        let out = handle_probe_codex_desktop(automation.as_ref(), desktop_cond.as_ref(), cache_req.as_ref(), hwnd_raw);
                        let _ = reply.send(out);
                    }
                    UiaRequest::PrepareCodexDesktopAction { hwnd_raw, action, prefer_invoke, reply } => {
                        let out = handle_prepare_codex_desktop_action(
                            automation.as_ref(),
                            desktop_cond.as_ref(),
                            cache_req.as_ref(),
                            hwnd_raw,
                            action,
                            prefer_invoke,
                        );
                        let _ = reply.send(out);
                    }
                }
            }
            drop(desktop_cond);
            drop(cache_req);
            drop(walker);
            drop(automation);
            if did_init {
                CoUninitialize();
            }
        });
        req_tx
    })
}

/// Probe the foreground browser window for OpenAI OAuth login state (bounded ~250ms, non-blocking).
pub fn probe_openai_login(target_pid: Option<u32>) -> LoginProbe {
    let (reply_tx, reply_rx) = bounded(1);
    if uia_login_worker().try_send(UiaRequest::Probe { target_pid, reply: reply_tx }).is_err() {
        return LoginProbe::loading(0, target_pid.unwrap_or(0), None, String::new());
    }
    reply_rx
        .recv_timeout(UIA_LOGIN_TIMEOUT)
        .unwrap_or_else(|_| LoginProbe::loading(0, target_pid.unwrap_or(0), None, String::new()))
}

/// Re-verify foreground is an OpenAI auth page matching `kind` and call UIA `SetFocus()` on the input.
pub fn focus_login_input(kind: LoginInputKind, target_pid: Option<u32>) -> Result<isize> {
    let (reply_tx, reply_rx) = bounded(1);
    uia_login_worker()
        .try_send(UiaRequest::Focus { kind, target_pid, reply: reply_tx })
        .map_err(|_| Win32Error::InvalidArg("登录检测线程繁忙，请稍候".into()))?;
    reply_rx
        .recv_timeout(UIA_LOGIN_TIMEOUT)
        .map_err(|_| Win32Error::InvalidArg("定位登录输入框超时".into()))?
}

/// Re-verify the auth page and submit the step (`Enter`-first by default for natural human input).
pub fn submit_login_step(kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize) -> Result<()> {
    submit_login_step_with_mode(kind, target_pid, hwnd_raw, true)
}

/// Re-verify the auth page and submit via `VK_RETURN` (`prefer_enter = true`) or UIA `Invoke()` with `VK_RETURN` fallback.
pub fn submit_login_step_with_mode(kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize, prefer_enter: bool) -> Result<()> {
    let (reply_tx, reply_rx) = bounded(1);
    uia_login_worker()
        .try_send(UiaRequest::Submit { kind, target_pid, hwnd_raw, prefer_enter, reply: reply_tx })
        .map_err(|_| Win32Error::InvalidArg("登录检测线程繁忙，请稍候".into()))?;
    reply_rx
        .recv_timeout(UIA_LOGIN_TIMEOUT)
        .map_err(|_| Win32Error::InvalidArg("提交登录步骤超时".into()))?
}

fn foreground_browser(target_pid: Option<u32>) -> Option<(HWND, u32, BrowserKind)> {
    let fg = unsafe { GetForegroundWindow() };
    if fg.0.is_null() {
        return None;
    }
    let (pid, kind) = browser_info_for_hwnd(fg)?;
    // If target_pid is alive and happens to equal fg pid, it matches directly.
    // Chromium commonly delegates `--inprivate` launches to an existing browser process,
    // so any foreground Edge/Chrome window is accepted; host verification enforces safety.
    let _ = target_pid;
    Some((fg, pid, kind))
}

struct ScannedAuthPage {
    probe: LoginProbe,
    path: String,
    input_el: Option<IUIAutomationElement>,
    submit_el: Option<IUIAutomationElement>,
}

unsafe fn el_first_child(walker: &IUIAutomationTreeWalker, el: &IUIAutomationElement, cache_req: &IUIAutomationCacheRequest) -> Option<IUIAutomationElement> {
    unsafe {
        walker.GetFirstChildElementBuildCache(el, cache_req)
            .or_else(|_| walker.GetFirstChildElement(el))
            .ok()
    }
}

unsafe fn el_next_sibling(walker: &IUIAutomationTreeWalker, el: &IUIAutomationElement, cache_req: &IUIAutomationCacheRequest) -> Option<IUIAutomationElement> {
    unsafe {
        walker.GetNextSiblingElementBuildCache(el, cache_req)
            .or_else(|_| walker.GetNextSiblingElement(el))
            .ok()
    }
}

unsafe fn el_control_type(el: &IUIAutomationElement) -> Option<UIA_CONTROLTYPE_ID> {
    unsafe { el.CachedControlType().or_else(|_| el.CurrentControlType()).ok() }
}

unsafe fn el_name(el: &IUIAutomationElement) -> String {
    unsafe { el.CachedName().or_else(|_| el.CurrentName()).map(|s| s.to_string()).unwrap_or_default() }
}

unsafe fn el_automation_id(el: &IUIAutomationElement) -> String {
    unsafe { el.CachedAutomationId().or_else(|_| el.CurrentAutomationId()).map(|s| s.to_string()).unwrap_or_default() }
}

unsafe fn el_help_text(el: &IUIAutomationElement) -> String {
    unsafe { el.CachedHelpText().or_else(|_| el.CurrentHelpText()).map(|s| s.to_string()).unwrap_or_default() }
}

unsafe fn el_is_enabled(el: &IUIAutomationElement) -> bool {
    unsafe { el.CachedIsEnabled().or_else(|_| el.CurrentIsEnabled()).map(BOOL::as_bool).unwrap_or(true) }
}

unsafe fn el_is_offscreen(el: &IUIAutomationElement) -> bool {
    unsafe { el.CachedIsOffscreen().or_else(|_| el.CurrentIsOffscreen()).map(BOOL::as_bool).unwrap_or(false) }
}

unsafe fn el_is_password(el: &IUIAutomationElement) -> bool {
    unsafe { el.CachedIsPassword().or_else(|_| el.CurrentIsPassword()).map(BOOL::as_bool).unwrap_or(false) }
}

unsafe fn el_value(el: &IUIAutomationElement) -> Option<String> {
    unsafe {
        let pat: IUIAutomationValuePattern = el.GetCurrentPatternAs(UIA_ValuePatternId).ok()?;
        pat.CurrentValue().ok().map(|b| b.to_string())
    }
}

fn is_address_bar_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l.contains("address and search bar")
        || l.contains("search or enter web address")
        || name.contains("地址和搜索栏")
        || name.contains("搜索或输入")
}

unsafe fn scan_browser_chrome(
    walker: &IUIAutomationTreeWalker,
    cache_req: &IUIAutomationCacheRequest,
    root: &IUIAutomationElement,
) -> (Option<String>, Option<IUIAutomationElement>) {
    unsafe {
        let mut queue = VecDeque::new();
        queue.push_back((root.clone(), 0usize));
        let mut visited = 0usize;
        let mut addr_value: Option<String> = None;
        let mut fallback_addr: Option<String> = None;
        let mut doc_el: Option<IUIAutomationElement> = None;

        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_CHROME_SCAN_NODES {
                break;
            }
            let ct = el_control_type(&el);
            if ct == Some(UIA_DocumentControlTypeId) {
                if !el_is_offscreen(&el) && doc_el.is_none() {
                    doc_el = Some(el);
                }
                // Do not descend into web Document while scanning browser chrome.
                continue;
            }
            if ct == Some(UIA_EditControlTypeId) && addr_value.is_none() {
                let name = el_name(&el);
                if is_address_bar_name(&name) {
                    if let Some(v) = el_value(&el) {
                        addr_value = Some(v);
                    }
                } else if fallback_addr.is_none()
                    && let Some(v) = el_value(&el)
                    && extract_host_from_address_bar(&v).is_some()
                {
                    fallback_addr = Some(v);
                }
            }
            if addr_value.is_some() && doc_el.is_some() {
                break;
            }
            if depth >= MAX_CHROME_SCAN_DEPTH {
                continue;
            }
            let mut child = el_first_child(walker, &el, cache_req);
            while let Some(c) = child {
                child = el_next_sibling(walker, &c, cache_req);
                queue.push_back((c, depth + 1));
            }
        }
        (addr_value.or(fallback_addr), doc_el)
    }
}

unsafe fn scan_document_page(
    walker: &IUIAutomationTreeWalker,
    cache_req: &IUIAutomationCacheRequest,
    doc: &IUIAutomationElement,
) -> (PageSnapshot, Vec<IUIAutomationElement>, Vec<IUIAutomationElement>) {
    unsafe {
        let mut snap = PageSnapshot { doc_title: el_name(doc), ..Default::default() };
        let mut input_els = Vec::new();
        let mut button_els = Vec::new();
        let mut queue = VecDeque::new();
        let mut first = el_first_child(walker, doc, cache_req);
        while let Some(c) = first {
            first = el_next_sibling(walker, &c, cache_req);
            queue.push_back((c, 1usize));
        }
        let mut visited = 0usize;
        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_DOC_SCAN_NODES {
                break;
            }
            if !el_is_offscreen(&el) {
                let enabled = el_is_enabled(&el);
                let ct = el_control_type(&el);
                if (ct == Some(UIA_EditControlTypeId) || ct == Some(UIA_ComboBoxControlTypeId)) && enabled {
                    snap.inputs.push(InputSnap {
                        name: el_name(&el),
                        automation_id: el_automation_id(&el),
                        help_text: el_help_text(&el),
                        is_password: el_is_password(&el),
                    });
                    input_els.push(el.clone());
                } else if ct == Some(UIA_ButtonControlTypeId) && enabled {
                    snap.buttons.push(ButtonSnap {
                        name: el_name(&el),
                        automation_id: el_automation_id(&el),
                    });
                    button_els.push(el.clone());
                } else if ct == Some(UIA_TextControlTypeId) || ct == Some(UIA_HyperlinkControlTypeId) {
                    let name = el_name(&el);
                    if !name.trim().is_empty() && snap.texts.len() < 80 {
                        snap.texts.push(name);
                    }
                }
            }
            if depth >= MAX_DOC_SCAN_DEPTH {
                continue;
            }
            let mut child = el_first_child(walker, &el, cache_req);
            while let Some(c) = child {
                child = el_next_sibling(walker, &c, cache_req);
                queue.push_back((c, depth + 1));
            }
        }
        (snap, input_els, button_els)
    }
}

unsafe fn scan_foreground_auth(
    automation: Option<&IUIAutomation>,
    walker: Option<&IUIAutomationTreeWalker>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    target_pid: Option<u32>,
) -> ScannedAuthPage {
    let Some((hwnd, pid, browser)) = foreground_browser(target_pid) else {
        let fg = unsafe { GetForegroundWindow() };
        let mut fg_pid = 0u32;
        if !fg.0.is_null() {
            unsafe { GetWindowThreadProcessId(fg, Some(&mut fg_pid)); }
        }
        return ScannedAuthPage {
            probe: LoginProbe::not_browser(fg.0 as isize, fg_pid),
            path: String::new(),
            input_el: None,
            submit_el: None,
        };
    };
    let hwnd_raw = hwnd.0 as isize;
    let (Some(automation), Some(walker), Some(cache_req)) = (automation, walker, cache_req) else {
        return ScannedAuthPage {
            probe: LoginProbe::loading(hwnd_raw, pid, Some(browser), String::new()),
            path: String::new(),
            input_el: None,
            submit_el: None,
        };
    };
    unsafe {
        let Ok(root) = automation.ElementFromHandle(hwnd) else {
            return ScannedAuthPage {
                probe: LoginProbe::loading(hwnd_raw, pid, Some(browser), String::new()),
                path: String::new(),
                input_el: None,
                submit_el: None,
            };
        };
        let (addr_opt, doc_opt) = scan_browser_chrome(walker, cache_req, &root);
        let Some(addr_raw) = addr_opt else {
            return ScannedAuthPage {
                probe: LoginProbe::loading(hwnd_raw, pid, Some(browser), String::new()),
                path: String::new(),
                input_el: None,
                submit_el: None,
            };
        };
        if is_internal_blank_address(&addr_raw) {
            return ScannedAuthPage {
                probe: LoginProbe::loading(hwnd_raw, pid, Some(browser), String::new()),
                path: String::new(),
                input_el: None,
                submit_el: None,
            };
        }
        let Some(parsed) = extract_host_from_address_bar(&addr_raw) else {
            return ScannedAuthPage {
                probe: LoginProbe {
                    hwnd_raw,
                    pid,
                    browser: Some(browser),
                    host: String::new(),
                    state: LoginPageState::OtherHost { host: "unknown".into() },
                },
                path: String::new(),
                input_el: None,
                submit_el: None,
            };
        };
        if let Some(route_state) = classify_host_route(&parsed) {
            return ScannedAuthPage {
                probe: LoginProbe { hwnd_raw, pid, browser: Some(browser), host: parsed.host, state: route_state },
                path: parsed.path,
                input_el: None,
                submit_el: None,
            };
        }
        let Some(doc) = doc_opt else {
            return ScannedAuthPage {
                probe: LoginProbe::loading(hwnd_raw, pid, Some(browser), parsed.host),
                path: parsed.path,
                input_el: None,
                submit_el: None,
            };
        };
        let (snap, input_els, button_els) = scan_document_page(walker, cache_req, &doc);
        let (raw_state, input_idx, btn_idx) = classify_page_snapshot(&snap);
        let state = if is_chatgpt_host(&parsed.host) && matches!(raw_state, LoginPageState::Unknown) {
            LoginPageState::Loading
        } else {
            raw_state
        };
        let input_el = input_idx.and_then(|i| input_els.get(i).cloned());
        let submit_el = btn_idx.and_then(|i| button_els.get(i).cloned());
        ScannedAuthPage {
            probe: LoginProbe { hwnd_raw, pid, browser: Some(browser), host: parsed.host, state },
            path: parsed.path,
            input_el,
            submit_el,
        }
    }
}

unsafe fn handle_probe(
    automation: Option<&IUIAutomation>,
    walker: Option<&IUIAutomationTreeWalker>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    target_pid: Option<u32>,
) -> LoginProbe {
    unsafe { scan_foreground_auth(automation, walker, cache_req, target_pid).probe }
}

unsafe fn handle_focus(
    automation: Option<&IUIAutomation>,
    walker: Option<&IUIAutomationTreeWalker>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    kind: LoginInputKind,
    target_pid: Option<u32>,
) -> Result<isize> {
    let scanned = unsafe { scan_foreground_auth(automation, walker, cache_req, target_pid) };
    if !is_allowed_login_host_and_path(&scanned.probe.host, &scanned.path) {
        return Err(Win32Error::InvalidArg("当前窗口不是 OpenAI 登录域名，已中止聚焦".into()));
    }
    if !state_matches_input_kind(&scanned.probe.state, kind) {
        return Err(Win32Error::InvalidArg("当前页面输入步骤已变化，已中止聚焦".into()));
    }
    let Some(el) = scanned.input_el else {
        return Err(Win32Error::InvalidArg("未找到匹配的登录输入框".into()));
    };
    unsafe {
        el.SetFocus().map_err(|e| Win32Error::api("UIA SetFocus", e))?;
    }
    Ok(scanned.probe.hwnd_raw)
}

unsafe fn handle_submit(
    automation: Option<&IUIAutomation>,
    walker: Option<&IUIAutomationTreeWalker>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    kind: LoginInputKind,
    target_pid: Option<u32>,
    hwnd_raw: isize,
    prefer_enter: bool,
) -> Result<()> {
    let scanned = unsafe { scan_foreground_auth(automation, walker, cache_req, target_pid) };
    if !is_allowed_login_host_and_path(&scanned.probe.host, &scanned.path) {
        return Err(Win32Error::InvalidArg("当前窗口不是 OpenAI 登录域名，已中止提交".into()));
    }
    if matches!(scanned.probe.state, LoginPageState::HumanCheck) {
        return Err(Win32Error::InvalidArg("检测到人机验证，已暂停自动提交".into()));
    }
    if !state_matches_input_kind(&scanned.probe.state, kind) {
        return Err(Win32Error::InvalidArg("当前页面步骤已变化，已中止提交".into()));
    }
    if hwnd_raw != 0 && scanned.probe.hwnd_raw != hwnd_raw {
        return Err(Win32Error::InvalidArg("浏览器窗口已切换，已中止提交".into()));
    }
    if prefer_enter {
        if let Some(el) = scanned.input_el {
            let _ = unsafe { el.SetFocus() };
            thread::sleep(Duration::from_millis(20));
        }
        return send_enter_to_browser(scanned.probe.hwnd_raw);
    }
    if let Some(btn) = scanned.submit_el
        && let Ok(invoke) = unsafe { btn.GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId) }
        && unsafe { invoke.Invoke() }.is_ok()
    {
        return Ok(());
    }
    send_enter_to_browser(scanned.probe.hwnd_raw)
}

unsafe fn handle_inspect_window_for_close(
    automation: Option<&IUIAutomation>,
    walker: Option<&IUIAutomationTreeWalker>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    hwnd_raw: isize,
) -> Option<ChromeCloseInfo> {
    if !is_browser_window_alive(hwnd_raw) {
        return None;
    }
    let (Some(automation), Some(walker), Some(cache_req)) = (automation, walker, cache_req) else {
        return None;
    };
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        let root = automation.ElementFromHandle(hwnd).ok()?;
        let mut queue = VecDeque::new();
        queue.push_back((root, 0usize));
        let mut visited = 0usize;
        let mut addr_value: Option<String> = None;
        let mut fallback_addr: Option<String> = None;
        let mut tab_count = 0usize;
        let mut handoff_prompt = !IsWindowEnabled(hwnd).as_bool();

        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_CHROME_SCAN_NODES {
                break;
            }
            let ct = el_control_type(&el);
            if ct == Some(UIA_DocumentControlTypeId) {
                continue;
            }
            // Browser chrome only. Never invoke a protocol handler or grant permission.
            if (ct == Some(UIA_ButtonControlTypeId) || ct == Some(UIA_WindowControlTypeId)
                || ct == Some(UIA_TextControlTypeId)) && !el_is_offscreen(&el)
                && is_open_app_prompt(&el_name(&el))
            {
                handoff_prompt = true;
            }
            if ct == Some(UIA_TabItemControlTypeId) {
                tab_count = tab_count.saturating_add(1);
                continue;
            }
            if ct == Some(UIA_EditControlTypeId) && addr_value.is_none() {
                let name = el_name(&el);
                if is_address_bar_name(&name) || name == "地址栏" || name.eq_ignore_ascii_case("Address bar") {
                    if let Some(v) = el_value(&el) {
                        addr_value = Some(v);
                    }
                } else if fallback_addr.is_none()
                    && let Some(v) = el_value(&el)
                    && extract_host_from_address_bar(&v).is_some()
                {
                    fallback_addr = Some(v);
                }
            }
            if depth >= MAX_CHROME_SCAN_DEPTH {
                continue;
            }
            let mut child = el_first_child(walker, &el, cache_req);
            while let Some(c) = child {
                child = el_next_sibling(walker, &c, cache_req);
                queue.push_back((c, depth + 1));
            }
        }
        Some(ChromeCloseInfo {
            named_address: addr_value.is_some(), addr: addr_value.or(fallback_addr),
            tab_count, handoff_prompt,
        })
    }
}

fn inspect_window_for_close(hwnd_raw: isize) -> Option<ChromeCloseInfo> {
    if !is_browser_window_alive(hwnd_raw) {
        return None;
    }
    let (reply_tx, reply_rx) = bounded(1);
    uia_login_worker()
        .try_send(UiaRequest::InspectWindowForClose { hwnd_raw, reply: reply_tx })
        .ok()?;
    reply_rx.recv_timeout(Duration::from_millis(800)).ok().flatten()
}

fn cleanup_state(info: &ChromeCloseInfo) -> LoginCleanup {
    if info.handoff_prompt { return LoginCleanup::Prompt; }
    if !info.named_address || info.tab_count == 0 { return LoginCleanup::Unavailable; }
    let Some(parsed) = info.addr.as_deref().and_then(extract_host_from_address_bar) else {
        return LoginCleanup::Unavailable;
    };
    if matches!(classify_host_route(&parsed), Some(LoginPageState::Completed { .. })) {
        LoginCleanup::Ready
    } else {
        LoginCleanup::OtherPage(info.tab_count)
    }
}

/// One observation or close request. A queued window message is not proof of closure.
pub fn cleanup_completed_page(hwnd_raw: isize, request: bool) -> LoginCleanup {
    let hwnd = HWND(hwnd_raw as *mut _);
    if !unsafe { IsWindow(Some(hwnd)).as_bool() } { return LoginCleanup::Gone; }
    let Some(info) = inspect_window_for_close(hwnd_raw) else { return LoginCleanup::Unavailable; };
    let state = cleanup_state(&info);
    if !request || state != LoginCleanup::Ready { return state; }
    if !request_page_close(hwnd, info.tab_count, true) { return LoginCleanup::Unavailable; }
    if info.tab_count == 1 { LoginCleanup::WindowRequested } else { LoginCleanup::TabRequested(info.tab_count) }
}

/// Return `true` if the target browser window (even in background) is on a completed OAuth callback host.
pub fn is_login_window_completed(hwnd_raw: isize) -> bool {
    let Some(info) = inspect_window_for_close(hwnd_raw) else { return false; };
    let Some(addr_raw) = info.addr else { return false; };
    if is_internal_blank_address(&addr_raw) {
        return false;
    }
    let Some(parsed) = extract_host_from_address_bar(&addr_raw) else { return false; };
    matches!(classify_host_route(&parsed), Some(LoginPageState::Completed { .. }))
}

/// Safely close the opened login window/tab (single-tab via `WM_CLOSE`, multi-tab via `Ctrl+W`).
/// Refuses to close if the address bar is on an unrelated host.
pub fn close_login_page(hwnd_raw: isize) -> bool {
    let Some(info) = inspect_window_for_close(hwnd_raw) else { return false; };
    let allowed_to_close = match info.addr.as_deref() {
        Some(raw) if is_internal_blank_address(raw) => true,
        Some(raw) => extract_host_from_address_bar(raw).is_some_and(|p| is_closable_login_host(&p.host)),
        None => false,
    };
    if !allowed_to_close || info.handoff_prompt {
        return false;
    }
    request_page_close(HWND(hwnd_raw as *mut _), info.tab_count, false)
}

fn request_page_close(hwnd: HWND, tabs: usize, completed_only: bool) -> bool {
    if tabs == 1 {
        return unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() };
    }
    if tabs == 0 { return false; }
    if let Some((pid, _)) = browser_info_for_hwnd(hwnd)
        && crate::process::is_process_elevated_by_pid(pid)
        && !is_current_process_elevated()
    {
        return false;
    }
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
    }
    with_attached_focus(hwnd, true, || unsafe {
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
    });
    thread::sleep(Duration::from_millis(45));
    if completed_only {
        let Some(current) = inspect_window_for_close(hwnd.0 as isize) else { return false; };
        if current.tab_count != tabs || cleanup_state(&current) != LoginCleanup::Ready { return false; }
    }
    if unsafe { GetForegroundWindow() } != hwnd {
        return false;
    }
    let down = [vk_input(VK_LCONTROL, false, false), vk_input(VIRTUAL_KEY(VK_W), false, false)];
    let up = [vk_input(VIRTUAL_KEY(VK_W), true, false), vk_input(VK_LCONTROL, true, false)];
    if dispatch_inputs(&down).is_err() {
        return false;
    }
    thread::sleep(Duration::from_millis(10));
    let released = dispatch_inputs(&up).is_ok();
    // Once Ctrl+W went down the tab may already be gone, even if key-up failed.
    released || completed_only
}

struct DesktopSearch {
    exact_hwnd: HWND,
    exact_score: (bool, i64),
    title_hwnd: HWND,
    title_score: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopWindowMatch {
    None,
    Title,
    ExactProcess,
}

fn is_ignored_desktop_window_class(class_name: &str) -> bool {
    let l = class_name.trim().to_ascii_lowercase();
    l == "ime"
        || l.contains("msctfime")
        || l.starts_with("sopy_")
        || l.starts_with("class_sopy_")
        || l.contains("sogou")
        || l.starts_with("tooltips")
        || l == "chrome_widgetwin_0"
        || l.starts_with("owlelectron_")
        || l == "oleddewndclass"
        || l == "base_powermessagewindow"
}

fn desktop_window_size_ok(rect: [i32; 4], is_iconic: bool) -> bool {
    if is_iconic {
        return true;
    }
    (rect[2] - rect[0]) >= 320 && (rect[3] - rect[1]) >= 240
}

fn match_chatgpt_desktop_window(hwnd: HWND) -> DesktopWindowMatch {
    unsafe {
        if hwnd.0.is_null() || !IsWindowVisible(hwnd).as_bool() {
            return DesktopWindowMatch::None;
        }
        if is_ignored_desktop_window_class(&query_window_class(hwnd)) {
            return DesktopWindowMatch::None;
        }
        let is_iconic = IsIconic(hwnd).as_bool();
        let mut rc = RECT::default();
        if !is_iconic
            && (!GetWindowRect(hwnd, &mut rc).is_ok()
                || !desktop_window_size_ok([rc.left, rc.top, rc.right, rc.bottom], false))
        {
            return DesktopWindowMatch::None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return DesktopWindowMatch::None;
        }
        let exe_path = query_process_image_path(pid);
        let exe_lower = exe_path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if matches!(
            exe_lower.as_str(),
            "msedge.exe" | "chrome.exe" | "brave.exe" | "firefox.exe" | "opera.exe"
                | "vivaldi.exe" | "arc.exe" | "rust-clip.exe" | "code.exe" | "code - insiders.exe"
                | "antigravity.exe" | "skydive.exe"
        ) {
            return DesktopWindowMatch::None;
        }
        if matches!(exe_lower.as_str(), "chatgpt.exe" | "codex.exe") {
            return DesktopWindowMatch::ExactProcess;
        }
        let title_lower = query_window_title(hwnd).to_ascii_lowercase();
        if title_lower.contains("chatgpt") || title_lower.contains("codex") {
            DesktopWindowMatch::Title
        } else {
            DesktopWindowMatch::None
        }
    }
}

/// Return `true` if the current foreground window is ChatGPT Desktop or Codex Desktop.
pub fn is_chatgpt_desktop_foreground() -> bool {
    let fg = unsafe { GetForegroundWindow() };
    match_chatgpt_desktop_window(fg) != DesktopWindowMatch::None
}

unsafe extern "system" fn enum_chatgpt_windows(hwnd: HWND, lparam: LPARAM) -> BOOL {
    unsafe {
        let search = &mut *(lparam.0 as *mut DesktopSearch);
        let m = match_chatgpt_desktop_window(hwnd);
        if m == DesktopWindowMatch::None {
            return BOOL(1);
        }
        let mut rc = RECT::default();
        let area = if GetWindowRect(hwnd, &mut rc).is_ok() {
            i64::from((rc.right - rc.left).max(0)) * i64::from((rc.bottom - rc.top).max(0))
        } else {
            0
        };
        match m {
            DesktopWindowMatch::ExactProcess => {
                let has_title = !query_window_title(hwnd).trim().is_empty();
                let score = (has_title, area);
                if search.exact_hwnd.0.is_null() || score > search.exact_score {
                    search.exact_hwnd = hwnd;
                    search.exact_score = score;
                }
            }
            DesktopWindowMatch::Title => {
                if search.title_hwnd.0.is_null() || area > search.title_score {
                    search.title_hwnd = hwnd;
                    search.title_score = area;
                }
            }
            DesktopWindowMatch::None => {}
        }
        BOOL(1)
    }
}

fn find_chatgpt_desktop_hwnd() -> Option<HWND> {
    let mut search = DesktopSearch {
        exact_hwnd: HWND::default(),
        exact_score: (false, -1),
        title_hwnd: HWND::default(),
        title_score: -1,
    };
    unsafe {
        let _ = EnumWindows(Some(enum_chatgpt_windows), LPARAM(&mut search as *mut _ as isize));
    }
    let target = if !search.exact_hwnd.0.is_null() { search.exact_hwnd } else { search.title_hwnd };
    (!target.0.is_null()).then_some(target)
}

fn bring_hwnd_to_foreground_with_retry(target: HWND) -> bool {
    unsafe {
        if IsIconic(target).as_bool() {
            let _ = ShowWindow(target, SW_RESTORE);
        }
    }
    for attempt in 0..2 {
        send_vk_noname_pulse();
        with_attached_focus(target, true, || unsafe {
            let _ = BringWindowToTop(target);
            let _ = SetForegroundWindow(target);
        });
        thread::sleep(Duration::from_millis(60));
        if unsafe { GetForegroundWindow() } == target {
            return true;
        }
        if attempt == 0 {
            thread::sleep(Duration::from_millis(20));
        }
    }
    unsafe { GetForegroundWindow() == target }
}

/// Focus an open ChatGPT Desktop window (excluding browsers & RustClip), optionally launching `chatgpt://`.
pub fn focus_chatgpt_desktop(launch_fallback: bool) -> bool {
    if let Some(target) = find_chatgpt_desktop_hwnd() {
        return bring_hwnd_to_foreground_with_retry(target);
    }
    if launch_fallback {
        let op = to_wide("open");
        let uri = to_wide("chatgpt://");
        let res = unsafe {
            ShellExecuteW(None, PCWSTR(op.as_ptr()), PCWSTR(uri.as_ptr()), PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL)
        };
        return res.0 as isize > 32;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopControlKind {
    Button,
    MenuItem,
    Hyperlink,
}

#[derive(Debug, Clone)]
struct DesktopNodeSnap {
    name: String,
    kind: DesktopControlKind,
    rect: [i32; 4], // [left, top, right, bottom]
}

fn is_copy_login_link_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    let zh = l.contains("复制") && (l.contains("链接") || l.contains("网址") || l.contains("地址") || l.contains("url"));
    let en = l.contains("copy") && (l.contains("link") || l.contains("url"));
    zh || en
}

fn is_cancel_button_name(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    l == "取消" || l == "cancel" || l.starts_with("取消 ") || l.starts_with("cancel ")
}

fn is_sign_out_name(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    if is_cancel_button_name(&l)
        || contains_any(&l, &["关闭", "归档", "隐藏", "close", "archive", "hide"])
    {
        return false;
    }
    contains_any(&l, &["退出登录", "退出账号", "登出", "注销", "log out", "sign out", "logout", "signout"])
}

fn is_profile_menu_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    contains_any(&l, &["打开个人资料菜单", "open profile menu", "profile menu", "account menu"])
}

fn is_sidebar_toggle_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    contains_any(&l, &["展开侧边栏", "打开侧边栏", "显示侧边栏", "open sidebar", "show sidebar"])
}

fn is_excluded_sign_in_name(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    is_copy_login_link_name(&l)
        || is_sign_out_name(&l)
        || contains_any(
            &l,
            &[
                "使用其他方式登录",
                "其他方式",
                "another way",
                "api key",
                "api 密钥",
                "注册",
                "sign up",
                "create account",
            ],
        )
}

fn is_preferred_sign_in_name(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    if is_excluded_sign_in_name(&l) {
        return false;
    }
    contains_any(
        &l,
        &[
            "使用其他账户",
            "使用其他账号",
            "切换账户",
            "切换账号",
            "use another account",
            "use a different account",
            "switch account",
        ],
    )
}

fn is_sign_in_name(name: &str) -> bool {
    let l = name.trim().to_ascii_lowercase();
    if is_excluded_sign_in_name(&l) {
        return false;
    }
    contains_any(
        &l,
        &[
            "使用 chatgpt 登录",
            "使用chatgpt登录",
            "继续登录",
            "sign in with chatgpt",
            "continue with chatgpt",
            "sign in",
            "log in",
        ],
    ) || l == "登录"
}

fn rect_area_ok(r: [i32; 4]) -> bool {
    r[2] > r[0] && r[3] > r[1]
}

fn classify_codex_desktop_snapshot(
    nodes: &[DesktopNodeSnap],
) -> (CodexDesktopState, [Option<usize>; 6]) {
    let mut copy_link_idx: Option<usize> = None;
    let mut sign_out_menu_idx: Option<usize> = None;
    let mut sign_out_btn_idx: Option<usize> = None;
    let mut has_cancel_btn = false;
    let mut profile_idx: Option<usize> = None;
    let mut profile_score: (i32, i32) = (i32::MIN, i32::MAX); // max bottom, min left
    let mut preferred_sign_in_idx: Option<usize> = None;
    let mut fallback_sign_in_idx: Option<usize> = None;
    let mut sidebar_idx: Option<usize> = None;

    for (i, n) in nodes.iter().enumerate() {
        if !rect_area_ok(n.rect) {
            continue;
        }
        let is_btn_or_link = matches!(n.kind, DesktopControlKind::Button | DesktopControlKind::Hyperlink);
        if is_btn_or_link && copy_link_idx.is_none() && is_copy_login_link_name(&n.name) {
            copy_link_idx = Some(i);
            continue;
        }
        if is_sign_out_name(&n.name) {
            match n.kind {
                DesktopControlKind::MenuItem => {
                    if sign_out_menu_idx.is_none() {
                        sign_out_menu_idx = Some(i);
                    }
                }
                DesktopControlKind::Button => {
                    if sign_out_btn_idx.is_none() {
                        sign_out_btn_idx = Some(i);
                    }
                }
                DesktopControlKind::Hyperlink => {}
            }
            continue;
        }
        if n.kind == DesktopControlKind::Button && is_cancel_button_name(&n.name) {
            has_cancel_btn = true;
            continue;
        }
        if n.kind == DesktopControlKind::Button && is_profile_menu_name(&n.name) {
            // Prefer bottom-left profile trigger (highest bottom Y, lowest left X).
            let score = (n.rect[3], -n.rect[0]);
            if profile_idx.is_none() || score > profile_score {
                profile_idx = Some(i);
                profile_score = score;
            }
            continue;
        }
        if is_btn_or_link {
            if preferred_sign_in_idx.is_none() && is_preferred_sign_in_name(&n.name) {
                preferred_sign_in_idx = Some(i);
                continue;
            }
            if fallback_sign_in_idx.is_none() && is_sign_in_name(&n.name) {
                fallback_sign_in_idx = Some(i);
                continue;
            }
        }
        if n.kind == DesktopControlKind::Button && sidebar_idx.is_none() && is_sidebar_toggle_name(&n.name) {
            sidebar_idx = Some(i);
        }
    }

    let sign_in_idx = preferred_sign_in_idx.or(fallback_sign_in_idx);

    let confirm_sign_out_idx = if has_cancel_btn && sign_out_btn_idx.is_some() {
        sign_out_btn_idx
    } else {
        None
    };
    let sign_out_idx = sign_out_menu_idx.or(sign_out_btn_idx);

    let state = if copy_link_idx.is_some() {
        CodexDesktopState::WaitingForBrowser { has_copy_link: true }
    } else if confirm_sign_out_idx.is_some() {
        CodexDesktopState::ConfirmSignOutOpen
    } else if sign_out_idx.is_some() {
        CodexDesktopState::ProfileMenuOpen { has_sign_out: true }
    } else if profile_idx.is_some() {
        CodexDesktopState::LoggedIn {
            has_profile_menu: true,
            has_sidebar_toggle: sidebar_idx.is_some(),
        }
    } else if sign_in_idx.is_some() {
        CodexDesktopState::LoggedOut { has_sign_in: true }
    } else if sidebar_idx.is_some() {
        CodexDesktopState::LoggedIn {
            has_profile_menu: false,
            has_sidebar_toggle: true,
        }
    } else {
        CodexDesktopState::Loading
    };

    // Indexed by CodexDesktopAction discriminant order.
    let actions = [
        sidebar_idx,
        profile_idx,
        sign_out_idx,
        confirm_sign_out_idx,
        sign_in_idx,
        copy_link_idx,
    ];
    (state, actions)
}

fn action_slot(action: CodexDesktopAction) -> usize {
    match action {
        CodexDesktopAction::OpenSidebar => 0,
        CodexDesktopAction::OpenProfileMenu => 1,
        CodexDesktopAction::ClickSignOut => 2,
        CodexDesktopAction::ConfirmSignOut => 3,
        CodexDesktopAction::ClickSignIn => 4,
        CodexDesktopAction::ClickCopyLoginLink => 5,
    }
}

unsafe fn el_bounding_rect(el: &IUIAutomationElement) -> Option<RECT> {
    unsafe { el.CachedBoundingRectangle().or_else(|_| el.CurrentBoundingRectangle()).ok() }
}

unsafe fn scan_codex_desktop(
    automation: Option<&IUIAutomation>,
    desktop_cond: Option<&IUIAutomationCondition>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    hwnd_raw: isize,
) -> Option<(CodexDesktopState, [Option<DesktopActionTarget>; 6])> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd_raw == 0 || unsafe { !IsWindow(Some(hwnd)).as_bool() || !IsWindowVisible(hwnd).as_bool() } {
        return None;
    }
    let (Some(automation), Some(desktop_cond), Some(cache_req)) = (automation, desktop_cond, cache_req) else {
        return Some((CodexDesktopState::Loading, [const { None }; 6]));
    };
    let mut win_rc = RECT::default();
    let has_win_rc = unsafe { GetWindowRect(hwnd, &mut win_rc).is_ok() };
    unsafe {
        let root = automation.ElementFromHandle(hwnd).ok()?;
        let arr = root.FindAllBuildCache(TreeScope_Descendants, desktop_cond, cache_req).ok()?;
        let len = arr.Length().ok()?.max(0);
        let mut nodes = Vec::with_capacity((len as usize).min(256));
        let mut els: Vec<IUIAutomationElement> = Vec::with_capacity((len as usize).min(256));

        for idx in 0..len {
            let Ok(el) = arr.GetElement(idx) else { continue; };
            if el_is_offscreen(&el) || !el_is_enabled(&el) {
                continue;
            }
            let ct = el_control_type(&el);
            let kind = if ct == Some(UIA_ButtonControlTypeId) {
                DesktopControlKind::Button
            } else if ct == Some(UIA_MenuItemControlTypeId) {
                DesktopControlKind::MenuItem
            } else if ct == Some(UIA_HyperlinkControlTypeId) {
                DesktopControlKind::Hyperlink
            } else {
                continue;
            };
            let Some(rc) = el_bounding_rect(&el) else { continue; };
            if rc.right <= rc.left || rc.bottom <= rc.top {
                continue;
            }
            if has_win_rc
                && (rc.right <= win_rc.left
                    || rc.left >= win_rc.right
                    || rc.bottom <= win_rc.top
                    || rc.top >= win_rc.bottom)
            {
                continue;
            }
            let name = el_name(&el);
            if !name.trim().is_empty() {
                nodes.push(DesktopNodeSnap {
                    name,
                    kind,
                    rect: [rc.left, rc.top, rc.right, rc.bottom],
                });
                els.push(el);
            }
        }

        let (state, idxs) = classify_codex_desktop_snapshot(&nodes);
        let targets = idxs.map(|opt| {
            opt.map(|i| DesktopActionTarget {
                is_hyperlink: nodes[i].kind == DesktopControlKind::Hyperlink,
                element: els[i].clone(),
            })
        });
        Some((state, targets))
    }
}

unsafe fn handle_probe_codex_desktop(
    automation: Option<&IUIAutomation>,
    desktop_cond: Option<&IUIAutomationCondition>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    hwnd_raw: isize,
) -> CodexDesktopState {
    unsafe {
        scan_codex_desktop(automation, desktop_cond, cache_req, hwnd_raw)
            .map(|(s, _)| s)
            .unwrap_or(CodexDesktopState::NotFound)
    }
}

/// Pure-UIA step inside `uia_login_worker` (never calls `SendInput` or sleeps here, so a hung
/// `WH_MOUSE_LL` hook in another process such as Skydive can never deadlock our UIA worker).
unsafe fn handle_prepare_codex_desktop_action(
    automation: Option<&IUIAutomation>,
    desktop_cond: Option<&IUIAutomationCondition>,
    cache_req: Option<&IUIAutomationCacheRequest>,
    hwnd_raw: isize,
    action: CodexDesktopAction,
    prefer_invoke: bool,
) -> Result<DesktopActionOutcome> {
    let Some((_, targets)) = (unsafe { scan_codex_desktop(automation, desktop_cond, cache_req, hwnd_raw) }) else {
        return Err(Win32Error::InvalidArg("Codex 桌面端窗口已关闭".into()));
    };
    let Some(target) = targets[action_slot(action)].clone() else {
        return Err(Win32Error::InvalidArg("未在 Codex 桌面端找到目标按钮".into()));
    };
    let try_invoke = || -> bool {
        unsafe {
            target
                .element
                .GetCurrentPatternAs::<IUIAutomationInvokePattern>(UIA_InvokePatternId)
                .ok()
                .is_some_and(|inv| inv.Invoke().is_ok())
        }
    };
    if prefer_invoke && try_invoke() {
        return Ok(DesktopActionOutcome::Invoked);
    }
    if unsafe { target.element.SetFocus() }.is_ok() {
        return Ok(DesktopActionOutcome::Focused { is_hyperlink: target.is_hyperlink });
    }
    if !prefer_invoke && try_invoke() {
        return Ok(DesktopActionOutcome::Invoked);
    }
    Err(Win32Error::InvalidArg("聚焦或触发 Codex 桌面端控件失败".into()))
}

fn post_key_to_hwnd(hwnd: HWND, vk: VIRTUAL_KEY) -> Result<()> {
    unsafe {
        let scan = MapVirtualKeyW(vk.0 as u32, MAPVK_VK_TO_VSC) as usize;
        let down_lparam = LPARAM((1usize | (scan << 16)) as isize);
        let up_lparam = LPARAM((1usize | (scan << 16) | (1usize << 30) | (1usize << 31)) as isize);
        PostMessageW(Some(hwnd), WM_KEYDOWN, WPARAM(vk.0 as usize), down_lparam)
            .map_err(|e| Win32Error::api("PostMessageW(WM_KEYDOWN)", e))?;
        thread::sleep(Duration::from_millis(15));
        PostMessageW(Some(hwnd), WM_KEYUP, WPARAM(vk.0 as usize), up_lparam)
            .map_err(|e| Win32Error::api("PostMessageW(WM_KEYUP)", e))?;
    }
    Ok(())
}

fn send_key_to_desktop_hwnd(hwnd: HWND, vk: VIRTUAL_KEY, prefer_send_input: bool) -> Result<()> {
    if prefer_send_input && is_hwnd_foreground_or_same_root(hwnd) {
        let res = dispatch_inputs(&[vk_input(vk, false, false)]).and_then(|()| {
            thread::sleep(Duration::from_millis(15));
            dispatch_inputs(&[vk_input(vk, true, false)])
        });
        if res.is_ok() {
            return Ok(());
        }
    }
    post_key_to_hwnd(hwnd, vk)
}

/// Probe the running Codex / ChatGPT Desktop window (single-RPC `FindAllBuildCache`, `1200ms` timeout).
pub fn probe_codex_desktop() -> CodexDesktopProbe {
    let Some(hwnd) = find_chatgpt_desktop_hwnd() else {
        return CodexDesktopProbe { hwnd_raw: 0, state: CodexDesktopState::NotFound };
    };
    let hwnd_raw = hwnd.0 as isize;
    let (reply_tx, reply_rx) = bounded(1);
    if uia_login_worker()
        .try_send(UiaRequest::ProbeCodexDesktop { hwnd_raw, reply: reply_tx })
        .is_err()
    {
        return CodexDesktopProbe { hwnd_raw, state: CodexDesktopState::Loading };
    }
    let state = reply_rx
        .recv_timeout(UIA_DESKTOP_TIMEOUT)
        .unwrap_or(CodexDesktopState::Loading);
    CodexDesktopProbe { hwnd_raw, state }
}

/// Bring Codex Desktop to foreground and activate `action` via UIA `SetFocus()` + keyboard /
/// `InvokePattern` (Radix-safe, zero cursor hijacking, never calls `SendInput(INPUT_MOUSE)`).
pub fn perform_codex_desktop_action(hwnd_raw: isize, action: CodexDesktopAction) -> Result<()> {
    perform_codex_desktop_action_with_attempt(hwnd_raw, action, 0)
}

/// Retry-aware variant of [`perform_codex_desktop_action`] cycling `SetFocus + SendInput(Enter)` ->
/// `UIA Invoke / PostMessage(Enter)` -> `SetFocus + PostMessage(Space/Enter)`.
pub fn perform_codex_desktop_action_with_attempt(
    hwnd_raw: isize,
    action: CodexDesktopAction,
    attempt: u8,
) -> Result<()> {
    let hwnd = HWND(hwnd_raw as *mut _);
    if hwnd_raw == 0 || unsafe { !IsWindow(Some(hwnd)).as_bool() } {
        return Err(Win32Error::InvalidArg("Codex 桌面端窗口无效或已关闭".into()));
    }
    if !bring_hwnd_to_foreground_with_retry(hwnd) {
        return Err(Win32Error::InvalidArg("无法将 Codex 桌面端切到前台".into()));
    }
    let strategy = desktop_action_strategy(action, attempt);
    let prefer_invoke = strategy == DesktopActionStrategy::InvokeThenPostEnter;
    let (reply_tx, reply_rx) = bounded(1);
    uia_login_worker()
        .try_send(UiaRequest::PrepareCodexDesktopAction {
            hwnd_raw,
            action,
            prefer_invoke,
            reply: reply_tx,
        })
        .map_err(|_| Win32Error::InvalidArg("桌面自动化线程繁忙，请稍候".into()))?;
    let outcome = reply_rx
        .recv_timeout(UIA_DESKTOP_TIMEOUT)
        .map_err(|_| Win32Error::InvalidArg("操作 Codex 桌面端超时".into()))??;
    match outcome {
        DesktopActionOutcome::Invoked => Ok(()),
        DesktopActionOutcome::Focused { is_hyperlink } => {
            thread::sleep(Duration::from_millis(35));
            if !is_hwnd_foreground_or_same_root(hwnd) {
                let _ = bring_hwnd_to_foreground_with_retry(hwnd);
            }
            match strategy {
                DesktopActionStrategy::FocusThenSendEnter => {
                    send_key_to_desktop_hwnd(hwnd, VK_RETURN, true)
                }
                DesktopActionStrategy::InvokeThenPostEnter => {
                    send_key_to_desktop_hwnd(hwnd, VK_RETURN, false)
                }
                DesktopActionStrategy::FocusThenPostKey => {
                    let vk = if is_hyperlink { VK_RETURN } else { VK_SPACE };
                    send_key_to_desktop_hwnd(hwnd, vk, false)
                }
            }
        }
    }
}

unsafe extern "system" fn enum_browser_hwnds(hwnd: HWND, lparam: LPARAM) -> BOOL {
    unsafe {
        if IsWindowVisible(hwnd).as_bool() && browser_info_for_hwnd(hwnd).is_some() {
            let out = &mut *(lparam.0 as *mut Vec<isize>);
            out.push(hwnd.0 as isize);
        }
        BOOL(1)
    }
}

/// Snapshot all currently visible top-level `msedge.exe` / `chrome.exe` HWNDs.
pub fn snapshot_browser_hwnds() -> Vec<isize> {
    let mut list = Vec::new();
    unsafe {
        let _ = EnumWindows(Some(enum_browser_hwnds), LPARAM(&mut list as *mut _ as isize));
    }
    list
}

/// Close newly opened normal-browser login windows (or the active login tab in a pre-existing window).
/// Strictly guarded by `close_login_page` host verification so unrelated pages are never closed.
pub fn close_newly_opened_login_browsers(before_hwnds: &[isize]) -> usize {
    let now = snapshot_browser_hwnds();
    let mut closed = 0usize;
    let mut closed_any_new = false;
    for hwnd_raw in now {
        if !before_hwnds.contains(&hwnd_raw) && close_login_page(hwnd_raw) {
            closed += 1;
            closed_any_new = true;
        }
    }
    if !closed_any_new {
        for &hwnd_raw in before_hwnds {
            if is_browser_window_alive(hwnd_raw) && close_login_page(hwnd_raw) {
                closed += 1;
            }
        }
    }
    closed
}

/// Actively bring the newly launched InPrivate/Incognito login browser window to foreground.
/// Priority 1: a visible browser HWND not in `before_hwnds` (preferring `preferred`).
/// Priority 2: a pre-existing browser HWND whose active tab is on an OpenAI/ChatGPT login host or blank/loading.
pub fn focus_login_browser(before_hwnds: &[isize], preferred: Option<BrowserKind>) -> Option<isize> {
    let now = snapshot_browser_hwnds();
    let matches_preferred = |hwnd_raw: isize| -> bool {
        let Some(want) = preferred else { return true; };
        let hwnd = HWND(hwnd_raw as *mut _);
        browser_info_for_hwnd(hwnd).is_some_and(|(_, kind)| kind == want)
    };

    // Priority 1: brand-new browser window not present in `before_hwnds`.
    let new_target = now
        .iter()
        .copied()
        .find(|&h| !before_hwnds.contains(&h) && matches_preferred(h))
        .or_else(|| now.iter().copied().find(|&h| !before_hwnds.contains(&h)));

    if let Some(hwnd_raw) = new_target {
        let _ = bring_hwnd_to_foreground_with_retry(HWND(hwnd_raw as *mut _));
        return Some(hwnd_raw);
    }

    // Priority 2: new tab opened inside a pre-existing browser window.
    let is_login_or_blank = |hwnd_raw: isize| -> bool {
        let Some(info) = inspect_window_for_close(hwnd_raw) else { return false; };
        let Some(addr_raw) = info.addr else { return false; };
        if is_internal_blank_address(&addr_raw) {
            return true;
        }
        extract_host_from_address_bar(&addr_raw)
            .is_some_and(|p| !p.explicit_http && is_allowed_login_host_and_path(&p.host, &p.path))
    };

    let existing_target = now
        .iter()
        .copied()
        .find(|&h| before_hwnds.contains(&h) && matches_preferred(h) && is_login_or_blank(h))
        .or_else(|| {
            preferred.and_then(|_| {
                now.iter()
                    .copied()
                    .find(|&h| before_hwnds.contains(&h) && !matches_preferred(h) && is_login_or_blank(h))
            })
        });

    if let Some(hwnd_raw) = existing_target {
        let _ = bring_hwnd_to_foreground_with_retry(HWND(hwnd_raw as *mut _));
        return Some(hwnd_raw);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inp(name: &str, automation_id: &str, help_text: &str, is_password: bool) -> InputSnap {
        InputSnap {
            name: name.into(),
            automation_id: automation_id.into(),
            help_text: help_text.into(),
            is_password,
        }
    }

    fn btn(name: &str) -> ButtonSnap {
        ButtonSnap { name: name.into(), automation_id: String::new() }
    }

    #[test]
    fn cleanup_waits_for_protocol_prompt_and_requires_known_browser_controls() {
        for name in ["打开 ChatGPT", "Open ChatGPT?", "打开“ChatGPT”", "Open Codex"] {
            assert!(is_open_app_prompt(name));
        }
        assert!(!is_open_app_prompt("Open new tab"));
        let mut info = ChromeCloseInfo {
            addr: Some("https://chatgpt.com/".into()), named_address: true,
            tab_count: 1, handoff_prompt: true,
        };
        assert_eq!(cleanup_state(&info), LoginCleanup::Prompt);
        info.handoff_prompt = false;
        assert_eq!(cleanup_state(&info), LoginCleanup::Ready);
        info.tab_count = 0;
        assert_eq!(cleanup_state(&info), LoginCleanup::Unavailable);
        info.tab_count = 2;
        info.named_address = false;
        assert_eq!(cleanup_state(&info), LoginCleanup::Unavailable);
        info.named_address = true;
        info.addr = Some("https://chatgpt.com.example.org/".into());
        assert_eq!(cleanup_state(&info), LoginCleanup::OtherPage(2));
    }

    #[test]
    fn allowed_openai_oauth_url_strictly_validates_scheme_host_port_and_path() {
        for ok in [
            "https://auth.openai.com/oauth/authorize?client_id=abc",
            "https://auth0.openai.com/u/login?state=xyz",
            "https://auth.openai.com:443/log-in",
            "https://chatgpt.com/auth/login",
            "https://chatgpt.com/api/auth/signin",
            "https://chatgpt.com/login",
            "https://chatgpt.com/login?next=/",
            "https://chatgpt.com/codex/desktop-auth?authorize_url=https%3A%2F%2Fauth.openai.com%2Foauth%2Fauthorize&codex_streamlined_login=true",
            "https://www.chatgpt.com/codex/desktop-auth/",
            "https://chatgpt.com/codex/auth",
            "https://www.chatgpt.com/auth/login",
        ] {
            assert!(is_allowed_openai_oauth_url(ok), "expected allow: {ok}");
        }
        for bad in [
            "",
            "http://auth.openai.com/oauth/authorize",
            "javascript:alert(1)",
            "https://auth.openai.com.evil.com/oauth/authorize",
            "https://evil.com/auth.openai.com",
            "https://user:pass@auth.openai.com/oauth/authorize",
            "https://auth.openai.com@evil.com/",
            "https://auth.openai.com:8443/oauth/authorize",
            "https://auth.openai.com/oauth/authorize\n",
            "https://auth.openai.com/oauth/ authorize",
            "https://chatgpt.com/",
            "https://chatgpt.com/login-evil",
            "https://chatgpt.com/codex/desktop-auth-evil",
            "https://auth.openai.com\\@evil.com",
        ] {
            assert!(!is_allowed_openai_oauth_url(bad), "expected reject: {bad}");
        }
    }

    #[test]
    fn address_bar_host_extraction_blocks_spoofing_and_handles_omitted_https() {
        let p1 = extract_host_from_address_bar("auth.openai.com/u/login").unwrap();
        assert_eq!((p1.host.as_str(), p1.path.as_str(), p1.explicit_http), ("auth.openai.com", "/u/login", false));
        let p2 = extract_host_from_address_bar("https://auth0.openai.com/u/login?state=1").unwrap();
        assert_eq!((p2.host.as_str(), p2.path.as_str(), p2.explicit_http), ("auth0.openai.com", "/u/login", false));
        let p3 = extract_host_from_address_bar("http://127.0.0.1:1455/auth/callback?code=abc").unwrap();
        assert_eq!((p3.host.as_str(), p3.path.as_str(), p3.explicit_http), ("127.0.0.1", "/auth/callback", true));
        assert_eq!(classify_host_route(&p3), Some(LoginPageState::Completed { host: "127.0.0.1".into() }));

        let p4 = extract_host_from_address_bar("http://auth.openai.com/login").unwrap();
        assert_eq!(classify_host_route(&p4), Some(LoginPageState::OtherHost { host: "auth.openai.com".into() }));

        let p5 = extract_host_from_address_bar("chatgpt.com/auth/login").unwrap();
        assert_eq!(classify_host_route(&p5), None);
        let p5b = extract_host_from_address_bar(
            "https://chatgpt.com/codex/desktop-auth?authorize_url=https%3A%2F%2Fauth.openai.com%2Foauth%2Fauthorize&codex_streamlined_login=true",
        )
        .unwrap();
        assert_eq!((p5b.host.as_str(), p5b.path.as_str()), ("chatgpt.com", "/codex/desktop-auth"));
        assert!(is_chatgpt_auth_path(&p5b.path));
        assert_eq!(classify_host_route(&p5b), None);
        let p5c = extract_host_from_address_bar("www.chatgpt.com/codex/auth").unwrap();
        assert_eq!(classify_host_route(&p5c), None);
        assert!(is_allowed_login_host_and_path(&p5b.host, &p5b.path));
        let p6 = extract_host_from_address_bar("chatgpt.com/").unwrap();
        assert_eq!(classify_host_route(&p6), Some(LoginPageState::Completed { host: "chatgpt.com".into() }));
        assert!(!is_allowed_login_host_and_path(&p6.host, &p6.path));

        for spoof in [
            "auth.openai.com@evil.com/login",
            "auth.openai.com\\@evil.com",
            "javascript:alert(1)",
            "file:///C:/Windows/win.ini",
            "http://auth.openai.com:abc/login",
            "https://[fe80::1]/login",
            "bad host.com",
        ] {
            assert!(extract_host_from_address_bar(spoof).is_none(), "expected reject: {spoof}");
        }
        let evil = extract_host_from_address_bar("evil.com/auth.openai.com").unwrap();
        assert_eq!(evil.host, "evil.com");
        assert_eq!(classify_host_route(&evil), Some(LoginPageState::OtherHost { host: "evil.com".into() }));
        let sub = extract_host_from_address_bar("auth.openai.com.evil.com/login").unwrap();
        assert_eq!(classify_host_route(&sub), Some(LoginPageState::OtherHost { host: "auth.openai.com.evil.com".into() }));
    }

    #[test]
    fn classify_page_snapshot_covers_all_login_states_and_human_check_priority() {
        let cf = PageSnapshot {
            doc_title: "Just a moment...".into(),
            texts: vec!["Verify you are human".into()],
            inputs: vec![inp("Email address", "email", "", false)],
            buttons: vec![btn("Continue")],
        };
        assert_eq!(classify_page_snapshot(&cf), (LoginPageState::HumanCheck, None, None));

        let email = PageSnapshot {
            doc_title: "Log in".into(),
            texts: vec!["Welcome back".into()],
            inputs: vec![inp("Email address", "email-input", "", false)],
            buttons: vec![btn("Continue with Google"), btn("Continue")],
        };
        assert_eq!(classify_page_snapshot(&email), (LoginPageState::Email { has_next: true }, Some(0), Some(1)));

        let pw = PageSnapshot {
            doc_title: "Enter your password".into(),
            texts: vec![],
            inputs: vec![inp("Password", "", "", true)],
            buttons: vec![btn("Forgot password?"), btn("Continue")],
        };
        assert_eq!(classify_page_snapshot(&pw), (LoginPageState::Password { has_next: true }, Some(0), Some(1)));

        let totp = PageSnapshot {
            doc_title: "Verify your identity".into(),
            texts: vec!["Enter the 6-digit code from your authenticator app".into()],
            inputs: vec![inp("One-time code", "code", "", false)],
            buttons: vec![btn("Verify")],
        };
        assert_eq!(classify_page_snapshot(&totp), (LoginPageState::Totp { has_next: true }, Some(0), Some(0)));

        let otp = PageSnapshot {
            doc_title: "Check your inbox".into(),
            texts: vec!["We sent a verification code to your email".into()],
            inputs: vec![inp("Verification code", "", "", false)],
            buttons: vec![btn("Resend email"), btn("Continue")],
        };
        assert_eq!(classify_page_snapshot(&otp), (LoginPageState::EmailOtp { has_next: true }, Some(0), Some(1)));

        let consent = PageSnapshot {
            doc_title: "Choose a workspace".into(),
            texts: vec!["Select a workspace to authorize".into()],
            inputs: vec![],
            buttons: vec![btn("Continue")],
        };
        assert_eq!(classify_page_snapshot(&consent), (LoginPageState::ConsentOrWorkspace, None, Some(0)));

        assert_eq!(classify_page_snapshot(&PageSnapshot::default()), (LoginPageState::Loading, None, None));
    }

    #[test]
    fn closable_login_host_strictly_guards_tab_closing() {
        for ok in [
            "localhost",
            "127.0.0.1",
            "chatgpt.com",
            "www.chatgpt.com",
            "auth.openai.com",
            "auth0.openai.com",
            "CHATGPT.COM",
        ] {
            assert!(is_closable_login_host(ok), "expected closable: {ok}");
        }
        for bad in [
            "",
            "github.com",
            "bilibili.com",
            "chatgpt.com.evil.com",
            "auth.openai.com.evil.com",
            "evil.com",
        ] {
            assert!(!is_closable_login_host(bad), "expected reject: {bad}");
        }
    }

    #[test]
    fn codex_desktop_classifier_avoids_chat_copy_false_positives_and_maps_states() {
        let node = |name: &str, kind: DesktopControlKind, rect: [i32; 4]| DesktopNodeSnap {
            name: name.into(),
            kind,
            rect,
        };
        let chat = vec![
            node("复制", DesktopControlKind::Button, [400, 300, 440, 330]),
            node("复制消息", DesktopControlKind::Button, [450, 300, 520, 330]),
            node("复制表格", DesktopControlKind::Button, [530, 300, 600, 330]),
            node("复制代码", DesktopControlKind::Button, [610, 300, 680, 330]),
            node("打开个人资料菜单", DesktopControlKind::Button, [8, 636, 205, 668]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&chat);
        assert_eq!(st, CodexDesktopState::LoggedIn { has_profile_menu: true, has_sidebar_toggle: false });
        assert_eq!(act[action_slot(CodexDesktopAction::OpenProfileMenu)], Some(4));
        assert_eq!(act[action_slot(CodexDesktopAction::ClickCopyLoginLink)], None);

        let menu = vec![
            node("打开个人资料菜单", DesktopControlKind::Button, [8, 636, 205, 668]),
            node("退出登录", DesktopControlKind::MenuItem, [20, 560, 180, 592]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&menu);
        assert_eq!(st, CodexDesktopState::ProfileMenuOpen { has_sign_out: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickSignOut)], Some(1));

        let confirm = vec![
            node("取消", DesktopControlKind::Button, [300, 400, 380, 434]),
            node("退出登录", DesktopControlKind::Button, [390, 400, 480, 434]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&confirm);
        assert_eq!(st, CodexDesktopState::ConfirmSignOutOpen);
        assert_eq!(act[action_slot(CodexDesktopAction::ConfirmSignOut)], Some(1));

        let logged_out = vec![
            node("使用 ChatGPT 登录", DesktopControlKind::Button, [300, 360, 520, 404]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&logged_out);
        assert_eq!(st, CodexDesktopState::LoggedOut { has_sign_in: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickSignIn)], Some(0));

        let waiting_zh = vec![
            node("使用 ChatGPT 登录", DesktopControlKind::Button, [300, 360, 520, 404]),
            node("复制登录链接", DesktopControlKind::Button, [300, 420, 520, 456]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&waiting_zh);
        assert_eq!(st, CodexDesktopState::WaitingForBrowser { has_copy_link: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickCopyLoginLink)], Some(1));

        let waiting_en = vec![
            node("Copy login link", DesktopControlKind::Hyperlink, [300, 420, 520, 456]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&waiting_en);
        assert_eq!(st, CodexDesktopState::WaitingForBrowser { has_copy_link: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickCopyLoginLink)], Some(0));

        // Screenshot 2: Welcome back screen with remembered account + 使用其他账户 + 使用其他方式登录 + 注册
        let welcome_back = vec![
            node("使用其他账户", DesktopControlKind::Button, [300, 360, 520, 404]),
            node("使用其他方式登录", DesktopControlKind::Button, [300, 412, 520, 456]),
            node("注册", DesktopControlKind::Button, [300, 464, 520, 500]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&welcome_back);
        assert_eq!(st, CodexDesktopState::LoggedOut { has_sign_in: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickSignIn)], Some(0));

        // Excluded alternative login / sign-up buttons alone must NOT match ClickSignIn
        let other_only = vec![
            node("使用其他方式登录", DesktopControlKind::Button, [300, 412, 520, 456]),
            node("注册", DesktopControlKind::Button, [300, 464, 520, 500]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&other_only);
        assert_eq!(st, CodexDesktopState::Loading);
        assert_eq!(act[action_slot(CodexDesktopAction::ClickSignIn)], None);

        // Screenshot 1: Radix profile dropdown open (个人资料 menu item must NOT match OpenProfileMenu)
        let dropdown_open = vec![
            node("打开个人资料菜单", DesktopControlKind::Button, [8, 636, 205, 668]),
            node("个人资料", DesktopControlKind::MenuItem, [16, 460, 190, 492]),
            node("设置", DesktopControlKind::MenuItem, [16, 496, 190, 528]),
            node("帮助", DesktopControlKind::MenuItem, [16, 532, 190, 564]),
            node("退出登录", DesktopControlKind::MenuItem, [16, 568, 190, 600]),
        ];
        let (st, act) = classify_codex_desktop_snapshot(&dropdown_open);
        assert_eq!(st, CodexDesktopState::ProfileMenuOpen { has_sign_out: true });
        assert_eq!(act[action_slot(CodexDesktopAction::ClickSignOut)], Some(4));
        assert_eq!(act[action_slot(CodexDesktopAction::OpenProfileMenu)], Some(0));

        let bare_profile = vec![node("个人资料", DesktopControlKind::Button, [16, 460, 190, 492])];
        let (st, act) = classify_codex_desktop_snapshot(&bare_profile);
        assert_eq!(st, CodexDesktopState::Loading);
        assert_eq!(act[action_slot(CodexDesktopAction::OpenProfileMenu)], None);
    }

    #[test]
    fn desktop_window_filters_skip_ime_helpers_and_tiny_popups() {
        for ignored in [
            "IME",
            "MSCTFIME UI",
            "SoPY_Status",
            "SoPY_Comp",
            "class_SoPY_Menu",
            "Sogou_TSF_UI",
            "Chrome_WidgetWin_0",
            "OwlElectron_NotifyIconHostWindow",
            "tooltips_class32",
        ] {
            assert!(is_ignored_desktop_window_class(ignored), "expected ignore: {ignored}");
        }
        assert!(!is_ignored_desktop_window_class("Chrome_WidgetWin_1"));
        assert!(!desktop_window_size_ok([1690, 612, 1925, 656], false));
        assert!(desktop_window_size_ok([200, 211, 1648, 905], false));
        assert!(desktop_window_size_ok([-32000, -32000, -31840, -31972], true));
    }

    #[test]
    fn desktop_action_strategy_cycles_keyboard_and_invoke_without_mouse_sendinput() {
        assert_eq!(
            desktop_action_strategy(CodexDesktopAction::OpenProfileMenu, 0),
            DesktopActionStrategy::FocusThenSendEnter
        );
        assert_eq!(
            desktop_action_strategy(CodexDesktopAction::ClickSignOut, 1),
            DesktopActionStrategy::InvokeThenPostEnter
        );
        assert_eq!(
            desktop_action_strategy(CodexDesktopAction::ClickCopyLoginLink, 2),
            DesktopActionStrategy::FocusThenPostKey
        );
    }
}
