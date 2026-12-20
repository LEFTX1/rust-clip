//! Anti-bot-safe Win32 & UI Automation helpers for clean InPrivate OpenAI OAuth login.
//!
//! Strictly zero CDP, `--remote-debugging-port`, WebDriver, Playwright, or CAPTCHA bypass.

use crate::error::{Result, Win32Error};
use crate::process::{is_current_process_elevated, query_process_image_path, query_window_title};
use crate::{to_wide, vk_input, with_attached_focus};
use crossbeam_channel::{Sender, bounded};
use std::collections::VecDeque;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationElement,
    IUIAutomationInvokePattern, IUIAutomationTreeWalker, IUIAutomationValuePattern,
    UIA_AutomationIdPropertyId, UIA_ButtonControlTypeId, UIA_CONTROLTYPE_ID,
    UIA_ClassNamePropertyId, UIA_ComboBoxControlTypeId, UIA_ControlTypePropertyId,
    UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_HelpTextPropertyId,
    UIA_HyperlinkControlTypeId, UIA_InvokePatternId, UIA_IsEnabledPropertyId,
    UIA_IsOffscreenPropertyId, UIA_IsPasswordPropertyId, UIA_NamePropertyId,
    UIA_TabItemControlTypeId, UIA_TextControlTypeId, UIA_ValuePatternId,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, SendInput, VIRTUAL_KEY, VK_LCONTROL, VK_RETURN,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, EnumWindows, GA_ROOT, GA_ROOTOWNER, GetAncestor, GetForegroundWindow,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, PostMessageW, SW_RESTORE,
    SW_SHOWNORMAL, SetForegroundWindow, ShowWindow, WM_CLOSE,
};
use windows::core::{BOOL, PCWSTR};

const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
const UIA_LOGIN_TIMEOUT: Duration = Duration::from_millis(250);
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
}

enum UiaRequest {
    Probe { target_pid: Option<u32>, reply: Sender<LoginProbe> },
    Focus { kind: LoginInputKind, target_pid: Option<u32>, reply: Sender<Result<isize>> },
    Submit { kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize, prefer_enter: bool, reply: Sender<Result<()>> },
    InspectWindowForClose { hwnd_raw: isize, reply: Sender<Option<ChromeCloseInfo>> },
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
                ] {
                    req.AddProperty(id).ok()?;
                }
                Some(req)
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
                }
            }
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

        while let Some((el, depth)) = queue.pop_front() {
            visited += 1;
            if visited > MAX_CHROME_SCAN_NODES {
                break;
            }
            let ct = el_control_type(&el);
            if ct == Some(UIA_DocumentControlTypeId) {
                continue;
            }
            if ct == Some(UIA_TabItemControlTypeId) {
                if !el_is_offscreen(&el) {
                    tab_count = tab_count.saturating_add(1);
                }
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
            if addr_value.is_some() && tab_count >= 2 {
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
        Some(ChromeCloseInfo { addr: addr_value.or(fallback_addr), tab_count })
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
    reply_rx.recv_timeout(UIA_LOGIN_TIMEOUT).ok().flatten()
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
    if !allowed_to_close {
        return false;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    if info.tab_count <= 1 {
        return unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok() };
    }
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
    if unsafe { GetForegroundWindow() } != hwnd {
        return false;
    }
    let down = [vk_input(VK_LCONTROL, false, false), vk_input(VIRTUAL_KEY(VK_W), false, false)];
    let up = [vk_input(VIRTUAL_KEY(VK_W), true, false), vk_input(VK_LCONTROL, true, false)];
    if dispatch_inputs(&down).is_err() {
        return false;
    }
    thread::sleep(Duration::from_millis(10));
    dispatch_inputs(&up).is_ok()
}

struct DesktopSearch {
    exact_hwnd: HWND,
    title_hwnd: HWND,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DesktopWindowMatch {
    None,
    Title,
    ExactProcess,
}

fn match_chatgpt_desktop_window(hwnd: HWND) -> DesktopWindowMatch {
    unsafe {
        if hwnd.0.is_null() || !IsWindowVisible(hwnd).as_bool() {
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
                | "antigravity.exe"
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
        match match_chatgpt_desktop_window(hwnd) {
            DesktopWindowMatch::ExactProcess => {
                search.exact_hwnd = hwnd;
                BOOL(0)
            }
            DesktopWindowMatch::Title => {
                if search.title_hwnd.0.is_null() {
                    search.title_hwnd = hwnd;
                }
                BOOL(1)
            }
            DesktopWindowMatch::None => BOOL(1),
        }
    }
}

/// Focus an open ChatGPT Desktop window (excluding browsers & RustClip), optionally launching `chatgpt://`.
pub fn focus_chatgpt_desktop(launch_fallback: bool) -> bool {
    let mut search = DesktopSearch { exact_hwnd: HWND::default(), title_hwnd: HWND::default() };
    unsafe {
        let _ = EnumWindows(Some(enum_chatgpt_windows), LPARAM(&mut search as *mut _ as isize));
    }
    let target = if !search.exact_hwnd.0.is_null() { search.exact_hwnd } else { search.title_hwnd };
    if !target.0.is_null() {
        unsafe {
            if IsIconic(target).as_bool() {
                let _ = ShowWindow(target, SW_RESTORE);
            }
        }
        with_attached_focus(target, true, || unsafe {
            let _ = BringWindowToTop(target);
            let _ = SetForegroundWindow(target);
        });
        return true;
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
}
