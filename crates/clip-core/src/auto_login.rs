//! Anti-bot-safe automatic account-switch login orchestrator (`clip-core`).
//!
//! Coordinates a clean InPrivate/Incognito browser via `clip_win32::auto_login` UIA primitives
//! (zero CDP, WebDriver, Playwright, or CAPTCHA bypass), privacy-suppressed clipboard paste
//! with automatic restore, RFC 6238 TOTP timing guard, SSRF-safe Email OTP polling, and
//! deterministic secret scrubbing in RAM.

use crate::accounts::{TotpCode, compute_totp_now};
use crate::email_otp::{EmailOtpCode, EmailOtpPollOutcome, fetch_email_otp, is_safe_email_otp_url};
use crate::engine::{CoreError, Result};
use crate::quota_plugins::now_epoch_ms;
use clip_win32::auto_login::{
    LoginInputKind, LoginPageState, LoginProbe, close_login_page, focus_chatgpt_desktop,
    focus_login_input, is_browser_window_alive, is_chatgpt_desktop_foreground,
    is_login_window_completed, launch_inprivate_browser, probe_openai_login,
    send_select_all_and_paste, submit_login_step_with_mode,
};
use clip_win32::clipboard::{
    restore_if_unchanged, snapshot_clipboard_for_restore, write_plain_text,
};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use clip_win32::auto_login::is_allowed_openai_oauth_url;

const POLL_INTERVAL_MS: u64 = 350;
const TOTAL_TIMEOUT_MS: i64 = 180_000;
const STEP_COOLDOWN_MS: i64 = 2_800;
const MAX_ATTEMPTS_PER_STEP: u8 = 2;
const EMAIL_OTP_POLL_INTERVAL_MS: i64 = 2_500;
const EMAIL_OTP_TIMEOUT_MS: i64 = 90_000;
const EMAIL_OTP_CLOCK_SKEW_MS: i64 = 25_000;
const CLIPBOARD_RESTORE_DELAY: Duration = Duration::from_millis(140);
const TOTP_MIN_REMAINING_SECS: u64 = 5;
const PRE_PASTE_JITTER_MS: (u64, u64) = (450, 1100);
const PRE_SUBMIT_JITTER_MS: (u64, u64) = (350, 800);
const POST_COMPLETE_DELAY_MS: u64 = 1_000;

fn jitter_ms(min: u64, max: u64) -> u64 {
    if max <= min {
        return min;
    }
    let mut buf = [0u8; 8];
    let raw = if clip_win32::crypto::fill_random(&mut buf).is_ok() {
        u64::from_le_bytes(buf)
    } else {
        return min;
    };
    min + (raw % (max - min + 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoLoginStage {
    Launching,
    WaitingPage,
    FillingEmail,
    FillingPassword,
    WaitingTotpWindow,
    FillingTotp,
    WaitingEmailOtp,
    FillingEmailOtp,
    PausedHumanCheck,
    PausedConsent,
    SwitchingToDesktop,
    Done,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoLoginStatus {
    pub active: bool,
    pub stage: AutoLoginStage,
    pub account_label: String,
    pub browser: String,
    pub message: String,
    pub step: u8,
    pub total_steps: u8,
    pub auto_submit: bool,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct AutoLoginRequest {
    pub oauth_url: String,
    pub account_label: String,
    pub email: String,
    pub password: String,
    pub totp_secret: String,
    pub email_otp_link: String,
    pub auto_submit: bool,
}

fn zero_string(s: &mut String) {
    if s.is_empty() {
        return;
    }
    // SAFETY: We exclusively own the backing UTF-8 buffer and overwrite all initialized bytes
    // with 0x00 (valid UTF-8) before clearing and dropping it.
    unsafe {
        let bytes = s.as_bytes_mut();
        for b in bytes.iter_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    s.clear();
    s.shrink_to_fit();
}

impl Drop for AutoLoginRequest {
    fn drop(&mut self) {
        zero_string(&mut self.password);
        zero_string(&mut self.totp_secret);
        zero_string(&mut self.email_otp_link);
    }
}

pub struct AutoLoginHandle {
    cancel: Arc<AtomicBool>,
    auto_submit: Arc<AtomicBool>,
    status: Arc<Mutex<AutoLoginStatus>>,
}

impl AutoLoginHandle {
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub fn set_auto_submit(&self, enabled: bool) {
        self.auto_submit.store(enabled, Ordering::Release);
        self.status.lock().auto_submit = enabled;
    }

    pub fn status(&self) -> AutoLoginStatus {
        self.status.lock().clone()
    }
}

trait LoginDriver: Send + Sync {
    fn probe(&self, target_pid: Option<u32>) -> LoginProbe;
    fn is_window_alive(&self, hwnd_raw: isize) -> bool;
    fn focus_input(&self, kind: LoginInputKind, target_pid: Option<u32>) -> clip_win32::Result<isize>;
    fn paste_secret(&self, hwnd_raw: isize, value: &str, restore_delay: Duration) -> clip_win32::Result<()>;
    fn submit_with_mode(&self, kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize, prefer_enter: bool) -> clip_win32::Result<()>;
    fn is_desktop_foreground(&self) -> bool;
    fn is_login_window_completed(&self, hwnd_raw: isize) -> bool;
    fn close_login_page(&self, hwnd_raw: isize) -> bool;
    fn post_complete_delay_ms(&self) -> u64;
    fn focus_desktop(&self, launch_fallback: bool) -> bool;
    fn totp_now(&self, secret: &str) -> Option<TotpCode>;
    fn fetch_email_otp(&self, link: &str) -> EmailOtpPollOutcome;
    fn human_pause_ms(&self, min: u64, max: u64) -> u64;
    fn now_ms(&self) -> i64;
    fn sleep(&self, dur: Duration);
}

struct LiveLoginDriver;

impl LoginDriver for LiveLoginDriver {
    fn probe(&self, target_pid: Option<u32>) -> LoginProbe {
        probe_openai_login(target_pid)
    }

    fn is_window_alive(&self, hwnd_raw: isize) -> bool {
        is_browser_window_alive(hwnd_raw)
    }

    fn focus_input(&self, kind: LoginInputKind, target_pid: Option<u32>) -> clip_win32::Result<isize> {
        focus_login_input(kind, target_pid)
    }

    fn paste_secret(&self, hwnd_raw: isize, value: &str, restore_delay: Duration) -> clip_win32::Result<()> {
        let prev = snapshot_clipboard_for_restore();
        let tag = write_plain_text(value, true)?;
        let res = send_select_all_and_paste(hwnd_raw);
        std::thread::sleep(restore_delay);
        match prev {
            Some(payloads) => { let _ = restore_if_unchanged(&payloads, tag); }
            None => { let _ = restore_if_unchanged(&[], tag); }
        }
        res
    }

    fn submit_with_mode(&self, kind: LoginInputKind, target_pid: Option<u32>, hwnd_raw: isize, prefer_enter: bool) -> clip_win32::Result<()> {
        submit_login_step_with_mode(kind, target_pid, hwnd_raw, prefer_enter)
    }

    fn is_desktop_foreground(&self) -> bool {
        is_chatgpt_desktop_foreground()
    }

    fn is_login_window_completed(&self, hwnd_raw: isize) -> bool {
        is_login_window_completed(hwnd_raw)
    }

    fn close_login_page(&self, hwnd_raw: isize) -> bool {
        close_login_page(hwnd_raw)
    }

    fn post_complete_delay_ms(&self) -> u64 {
        POST_COMPLETE_DELAY_MS
    }

    fn focus_desktop(&self, launch_fallback: bool) -> bool {
        focus_chatgpt_desktop(launch_fallback)
    }

    fn totp_now(&self, secret: &str) -> Option<TotpCode> {
        compute_totp_now(secret)
    }

    fn fetch_email_otp(&self, link: &str) -> EmailOtpPollOutcome {
        fetch_email_otp(link)
    }

    fn human_pause_ms(&self, min: u64, max: u64) -> u64 {
        jitter_ms(min, max)
    }

    fn now_ms(&self) -> i64 {
        now_epoch_ms()
    }

    fn sleep(&self, dur: Duration) {
        std::thread::sleep(dur);
    }
}

fn input_idx(kind: LoginInputKind) -> usize {
    match kind {
        LoginInputKind::Email => 0,
        LoginInputKind::Password => 1,
        LoginInputKind::Totp => 2,
        LoginInputKind::EmailOtp => 3,
    }
}

fn sleep_cancellable(driver: &dyn LoginDriver, cancel: &AtomicBool, total_ms: u64) {
    let mut remaining = total_ms;
    while remaining > 0 {
        if cancel.load(Ordering::Acquire) {
            return;
        }
        let slice = remaining.min(50);
        driver.sleep(Duration::from_millis(slice));
        remaining -= slice;
    }
}

fn current_step(status: &Mutex<AutoLoginStatus>) -> u8 {
    status.lock().step
}

fn set_status(
    status: &Mutex<AutoLoginStatus>,
    active: bool,
    stage: AutoLoginStage,
    step: u8,
    message: impl Into<String>,
    error: Option<String>,
) {
    let mut s = status.lock();
    s.active = active;
    s.stage = stage;
    s.step = step;
    s.message = message.into();
    s.error = error;
}

#[derive(Default)]
struct OtpBaseline {
    captured: bool,
    code: Option<String>,
    cursor: Option<i64>,
}

impl OtpBaseline {
    fn from_outcome(outcome: EmailOtpPollOutcome) -> Self {
        match outcome {
            EmailOtpPollOutcome::Code(c) => Self {
                captured: true,
                code: Some(c.code),
                cursor: c.cursor,
            },
            EmailOtpPollOutcome::Empty => Self { captured: true, code: None, cursor: None },
            _ => Self::default(),
        }
    }

    fn is_fresh(&self, candidate: &EmailOtpCode, started_ms: i64) -> bool {
        let recent = candidate.received_at_ms > 0
            && candidate.received_at_ms >= started_ms.saturating_sub(EMAIL_OTP_CLOCK_SKEW_MS);
        if !self.captured {
            return recent || candidate.received_at_ms == 0;
        }
        let cursor_advanced = (self.cursor.is_some() || candidate.cursor.is_some())
            && candidate.cursor != self.cursor;
        if cursor_advanced {
            return true;
        }
        let code_changed = self.code.as_deref() != Some(candidate.code.as_str());
        if self.code.is_none() {
            return true;
        }
        code_changed || (recent && self.cursor.is_none())
    }
}

fn manual_filled_msg(kind: LoginInputKind) -> &'static str {
    match kind {
        LoginInputKind::Email => "已填入邮箱，请手动按回车或点继续（下一步会自动填）",
        LoginInputKind::Password => "已填入密码，请手动继续（下一步会自动填）",
        LoginInputKind::Totp => "已填入 2FA，请手动继续",
        LoginInputKind::EmailOtp => "已填入邮箱验证码，请手动继续",
    }
}

enum FillOutcome {
    Submitted,
    FilledManual,
    Cancelled,
    FocusOrPasteFailed,
}

#[allow(clippy::too_many_arguments)]
fn fill_and_maybe_submit(
    driver: &dyn LoginDriver,
    cancel: &AtomicBool,
    target_pid: u32,
    kind: LoginInputKind,
    secret: &str,
    auto_submit: &AtomicBool,
    attempts: &mut [u8; 4],
    last_submit_ms: &mut [Option<i64>; 4],
) -> FillOutcome {
    let idx = input_idx(kind);
    let pre_paste = driver.human_pause_ms(PRE_PASTE_JITTER_MS.0, PRE_PASTE_JITTER_MS.1);
    sleep_cancellable(driver, cancel, pre_paste);
    if cancel.load(Ordering::Acquire) {
        return FillOutcome::Cancelled;
    }
    let Ok(hwnd) = driver.focus_input(kind, Some(target_pid)) else {
        return FillOutcome::FocusOrPasteFailed;
    };
    if driver.paste_secret(hwnd, secret, CLIPBOARD_RESTORE_DELAY).is_err() {
        return FillOutcome::FocusOrPasteFailed;
    }
    if !auto_submit.load(Ordering::Acquire) {
        last_submit_ms[idx] = Some(driver.now_ms());
        return FillOutcome::FilledManual;
    }
    let pre_submit = driver.human_pause_ms(PRE_SUBMIT_JITTER_MS.0, PRE_SUBMIT_JITTER_MS.1);
    sleep_cancellable(driver, cancel, pre_submit);
    if cancel.load(Ordering::Acquire) {
        return FillOutcome::Cancelled;
    }
    if !auto_submit.load(Ordering::Acquire) {
        last_submit_ms[idx] = Some(driver.now_ms());
        return FillOutcome::FilledManual;
    }
    // Attempt 1 uses natural Enter key; Attempt 2 falls back to UIA Invoke().
    let prefer_enter = attempts[idx] == 0;
    let _ = driver.submit_with_mode(kind, Some(target_pid), hwnd, prefer_enter);
    attempts[idx] = attempts[idx].saturating_add(1);
    last_submit_ms[idx] = Some(driver.now_ms());
    FillOutcome::Submitted
}

fn finish_login(
    driver: &dyn LoginDriver,
    cancel: &AtomicBool,
    status: &Mutex<AutoLoginStatus>,
    pending_otp_code: &mut Option<String>,
    browser_hwnd: Option<isize>,
    total_steps: u8,
) {
    if let Some(mut c) = pending_otp_code.take() { zero_string(&mut c); }
    set_status(
        status, true, AutoLoginStage::SwitchingToDesktop, total_steps,
        "登录完成，正在关闭登录页并唤起 ChatGPT Desktop…", None,
    );
    sleep_cancellable(driver, cancel, driver.post_complete_delay_ms());
    if cancel.load(Ordering::Acquire) {
        set_status(status, false, AutoLoginStage::Cancelled, current_step(status), "已停止自动切号", None);
        return;
    }
    if let Some(hwnd) = browser_hwnd {
        let _ = driver.close_login_page(hwnd);
    }
    let _ = driver.focus_desktop(true);
    set_status(status, false, AutoLoginStage::Done, total_steps, "登录完成，已关闭登录页并唤起 ChatGPT Desktop", None);
}

fn run_auto_login_loop(
    req: AutoLoginRequest,
    driver: &dyn LoginDriver,
    target_pid: u32,
    cancel: &AtomicBool,
    auto_submit: &AtomicBool,
    status: &Mutex<AutoLoginStatus>,
) {
    let started_ms = driver.now_ms();
    let has_2fa = !req.totp_secret.trim().is_empty() || !req.email_otp_link.trim().is_empty();
    let total_steps: u8 = if has_2fa { 4 } else { 3 };
    {
        let mut s = status.lock();
        s.total_steps = total_steps;
        s.auto_submit = auto_submit.load(Ordering::Acquire);
    }

    let mut attempts = [0u8; 4];
    let mut last_submit_ms: [Option<i64>; 4] = [None; 4];
    let mut filled_manual_step: Option<LoginInputKind> = None;
    let mut saw_auth_page = false;
    let mut browser_hwnd: Option<isize> = None;
    let mut otp_baseline = OtpBaseline::default();
    let mut otp_started_ms: Option<i64> = None;
    let mut otp_last_poll_ms: Option<i64> = None;
    let mut otp_permanent_err = false;
    let mut pending_otp_code: Option<String> = None;

    let can_attempt = |idx: usize, now_ms: i64, att: &[u8; 4], last: &[Option<i64>; 4]| -> (bool, bool) {
        if att[idx] >= MAX_ATTEMPTS_PER_STEP {
            let cooled = last[idx].is_none_or(|t| now_ms.saturating_sub(t) >= STEP_COOLDOWN_MS);
            return (false, cooled);
        }
        let cooled = last[idx].is_none_or(|t| now_ms.saturating_sub(t) >= STEP_COOLDOWN_MS);
        (cooled, false)
    };

    loop {
        if cancel.load(Ordering::Acquire) {
            if let Some(mut c) = pending_otp_code.take() { zero_string(&mut c); }
            set_status(status, false, AutoLoginStage::Cancelled, current_step(status), "已停止自动切号", None);
            return;
        }
        status.lock().auto_submit = auto_submit.load(Ordering::Acquire);
        let now_ms = driver.now_ms();
        if now_ms.saturating_sub(started_ms) >= TOTAL_TIMEOUT_MS {
            if let Some(mut c) = pending_otp_code.take() { zero_string(&mut c); }
            set_status(
                status, false, AutoLoginStage::Failed, current_step(status),
                "自动切号超时，请在浏览器手动完成后切换桌面版", Some("timeout".into()),
            );
            return;
        }

        if let Some(hwnd) = browser_hwnd && !driver.is_window_alive(hwnd) {
            if let Some(mut c) = pending_otp_code.take() { zero_string(&mut c); }
            set_status(
                status, false, AutoLoginStage::Failed, current_step(status),
                "无痕浏览器窗口已关闭", Some("window_closed".into()),
            );
            return;
        }

        let probe = driver.probe(Some(target_pid));
        if probe.hwnd_raw != 0 && probe.browser.is_some() {
            browser_hwnd = Some(probe.hwnd_raw);
        }

        match probe.state {
            LoginPageState::Completed { .. } => {
                finish_login(driver, cancel, status, &mut pending_otp_code, browser_hwnd, total_steps);
                return;
            }
            LoginPageState::HumanCheck => {
                set_status(
                    status, true, AutoLoginStage::PausedHumanCheck, current_step(status),
                    "检测到人机验证，请在浏览器手动完成后自动继续", None,
                );
            }
            LoginPageState::ConsentOrWorkspace => {
                filled_manual_step = None;
                set_status(
                    status, true, AutoLoginStage::PausedConsent, total_steps.saturating_sub(1).max(1),
                    "请选择工作区或点击授权继续", None,
                );
            }
            LoginPageState::OtherHost { host } => {
                set_status(
                    status, true, AutoLoginStage::WaitingPage, current_step(status),
                    format!("当前页面为 {host}，已暂停填表（仅在 OpenAI 登录页填写）"), None,
                );
            }
            LoginPageState::NotBrowser => {
                if saw_auth_page
                    && let Some(hwnd) = browser_hwnd
                    && driver.is_desktop_foreground()
                    && driver.is_login_window_completed(hwnd)
                {
                    finish_login(driver, cancel, status, &mut pending_otp_code, Some(hwnd), total_steps);
                    return;
                }
                let msg = if saw_auth_page {
                    "请切回登录浏览器窗口以继续自动切号"
                } else {
                    "正在等待无痕浏览器打开登录页…"
                };
                set_status(status, true, AutoLoginStage::WaitingPage, current_step(status), msg, None);
            }
            LoginPageState::Loading | LoginPageState::Unknown => {
                set_status(status, true, AutoLoginStage::WaitingPage, current_step(status), "正在等待登录页加载…", None);
            }
            LoginPageState::Email { .. } => {
                saw_auth_page = true;
                if filled_manual_step.is_some_and(|k| k != LoginInputKind::Email) { filled_manual_step = None; }
                if filled_manual_step == Some(LoginInputKind::Email) {
                    set_status(status, true, AutoLoginStage::FillingEmail, 1, manual_filled_msg(LoginInputKind::Email), None);
                } else {
                    let (ready, exhausted) = can_attempt(0, now_ms, &attempts, &last_submit_ms);
                    if exhausted {
                        set_status(status, true, AutoLoginStage::FillingEmail, 1, "邮箱自动填写已达上限（2次），请在浏览器手动确认继续", None);
                    } else if ready {
                        set_status(status, true, AutoLoginStage::FillingEmail, 1, "正在填写账号邮箱…", None);
                        match fill_and_maybe_submit(driver, cancel, target_pid, LoginInputKind::Email, req.email.trim(), auto_submit, &mut attempts, &mut last_submit_ms) {
                            FillOutcome::FilledManual => {
                                filled_manual_step = Some(LoginInputKind::Email);
                                set_status(status, true, AutoLoginStage::FillingEmail, 1, manual_filled_msg(LoginInputKind::Email), None);
                            }
                            FillOutcome::FocusOrPasteFailed => set_status(status, true, AutoLoginStage::WaitingPage, 1, "正在等待邮箱输入框就绪…", None),
                            FillOutcome::Submitted | FillOutcome::Cancelled => {}
                        }
                    }
                }
            }
            LoginPageState::Password { .. } => {
                saw_auth_page = true;
                if filled_manual_step.is_some_and(|k| k != LoginInputKind::Password) { filled_manual_step = None; }
                if filled_manual_step == Some(LoginInputKind::Password) {
                    set_status(status, true, AutoLoginStage::FillingPassword, 2, manual_filled_msg(LoginInputKind::Password), None);
                } else {
                    let (ready, exhausted) = can_attempt(1, now_ms, &attempts, &last_submit_ms);
                    if exhausted {
                        set_status(status, true, AutoLoginStage::FillingPassword, 2, "密码自动填写已达上限（2次），请在浏览器手动确认继续", None);
                    } else if ready {
                        // Snapshot Email OTP baseline right before pasting/submitting password so stale inbox codes are ignored.
                        let otp_link = req.email_otp_link.trim();
                        if !otp_baseline.captured && !otp_link.is_empty() && is_safe_email_otp_url(otp_link) {
                            otp_baseline = OtpBaseline::from_outcome(driver.fetch_email_otp(otp_link));
                            if cancel.load(Ordering::Acquire) { continue; }
                        }
                        set_status(status, true, AutoLoginStage::FillingPassword, 2, "正在安全粘贴密码…", None);
                        match fill_and_maybe_submit(driver, cancel, target_pid, LoginInputKind::Password, &req.password, auto_submit, &mut attempts, &mut last_submit_ms) {
                            FillOutcome::FilledManual => {
                                filled_manual_step = Some(LoginInputKind::Password);
                                set_status(status, true, AutoLoginStage::FillingPassword, 2, manual_filled_msg(LoginInputKind::Password), None);
                            }
                            FillOutcome::FocusOrPasteFailed => set_status(status, true, AutoLoginStage::WaitingPage, 2, "正在等待密码输入框就绪…", None),
                            FillOutcome::Submitted | FillOutcome::Cancelled => {}
                        }
                    }
                }
            }
            LoginPageState::Totp { .. } => {
                saw_auth_page = true;
                let step = 3.min(total_steps);
                if filled_manual_step.is_some_and(|k| k != LoginInputKind::Totp) { filled_manual_step = None; }
                if filled_manual_step == Some(LoginInputKind::Totp) {
                    set_status(status, true, AutoLoginStage::FillingTotp, step, manual_filled_msg(LoginInputKind::Totp), None);
                } else if req.totp_secret.trim().is_empty() {
                    set_status(status, true, AutoLoginStage::WaitingTotpWindow, step, "请输入身份验证器动态码（该账号未配置 2FA 密钥）", None);
                } else {
                    let (ready, exhausted) = can_attempt(2, now_ms, &attempts, &last_submit_ms);
                    if exhausted {
                        set_status(status, true, AutoLoginStage::FillingTotp, step, "动态码自动填写已达上限（2次），请在浏览器手动确认继续", None);
                    } else if ready {
                        match driver.totp_now(req.totp_secret.trim()) {
                            Some(mut totp) if totp.remaining_secs > TOTP_MIN_REMAINING_SECS => {
                                set_status(status, true, AutoLoginStage::FillingTotp, step, "正在填写动态验证码…", None);
                                if matches!(
                                    fill_and_maybe_submit(driver, cancel, target_pid, LoginInputKind::Totp, &totp.code, auto_submit, &mut attempts, &mut last_submit_ms),
                                    FillOutcome::FilledManual
                                ) {
                                    filled_manual_step = Some(LoginInputKind::Totp);
                                    set_status(status, true, AutoLoginStage::FillingTotp, step, manual_filled_msg(LoginInputKind::Totp), None);
                                }
                                zero_string(&mut totp.code);
                            }
                            Some(mut totp) => {
                                let rem = totp.remaining_secs;
                                zero_string(&mut totp.code);
                                set_status(
                                    status, true, AutoLoginStage::WaitingTotpWindow, step,
                                    format!("动态码即将刷新（{rem}s），等待下一组…"), None,
                                );
                            }
                            None => {
                                set_status(status, true, AutoLoginStage::WaitingTotpWindow, step, "2FA 密钥格式无效，请手动输入动态码", None);
                            }
                        }
                    }
                }
            }
            LoginPageState::EmailOtp { .. } => {
                saw_auth_page = true;
                let step = 3.min(total_steps);
                if filled_manual_step.is_some_and(|k| k != LoginInputKind::EmailOtp) { filled_manual_step = None; }
                let link = req.email_otp_link.trim();
                if filled_manual_step == Some(LoginInputKind::EmailOtp) {
                    set_status(status, true, AutoLoginStage::FillingEmailOtp, step, manual_filled_msg(LoginInputKind::EmailOtp), None);
                } else if link.is_empty() {
                    set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "请输入邮箱验证码（该账号未配置接码链接）", None);
                } else if !is_safe_email_otp_url(link) {
                    set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "接码链接无效，请手动输入邮箱验证码", None);
                } else if otp_permanent_err {
                    set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "邮箱接码失败，请手动输入验证码", None);
                } else {
                    let (ready, exhausted) = can_attempt(3, now_ms, &attempts, &last_submit_ms);
                    if exhausted {
                        if let Some(mut c) = pending_otp_code.take() { zero_string(&mut c); }
                        set_status(status, true, AutoLoginStage::FillingEmailOtp, step, "邮箱验证码自动填写已达上限（2次），请在浏览器手动确认继续", None);
                    } else if let Some(ref mut code) = pending_otp_code && ready {
                        set_status(status, true, AutoLoginStage::FillingEmailOtp, step, "已收到邮箱验证码，正在填写…", None);
                        match fill_and_maybe_submit(driver, cancel, target_pid, LoginInputKind::EmailOtp, code, auto_submit, &mut attempts, &mut last_submit_ms) {
                            FillOutcome::FilledManual => {
                                zero_string(code);
                                pending_otp_code = None;
                                filled_manual_step = Some(LoginInputKind::EmailOtp);
                                set_status(status, true, AutoLoginStage::FillingEmailOtp, step, manual_filled_msg(LoginInputKind::EmailOtp), None);
                            }
                            FillOutcome::Submitted => {
                                zero_string(code);
                                pending_otp_code = None;
                            }
                            FillOutcome::FocusOrPasteFailed | FillOutcome::Cancelled => {}
                        }
                    } else if pending_otp_code.is_none() {
                        let win_start = *otp_started_ms.get_or_insert(now_ms);
                        if now_ms.saturating_sub(win_start) >= EMAIL_OTP_TIMEOUT_MS {
                            set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "等待邮箱验证码超时，请在浏览器手动输入", None);
                        } else {
                            let should_poll = otp_last_poll_ms.is_none_or(|t| now_ms.saturating_sub(t) >= EMAIL_OTP_POLL_INTERVAL_MS);
                            if should_poll {
                                set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "正在轮询邮箱验证码…", None);
                                otp_last_poll_ms = Some(now_ms);
                                match driver.fetch_email_otp(link) {
                                    EmailOtpPollOutcome::Code(mut c) => {
                                        if otp_baseline.is_fresh(&c, win_start) {
                                            otp_baseline.code = Some(c.code.clone());
                                            otp_baseline.cursor = c.cursor;
                                            otp_baseline.captured = true;
                                            let code_val = std::mem::take(&mut c.code);
                                            set_status(status, true, AutoLoginStage::FillingEmailOtp, step, "已收到邮箱验证码，正在填写…", None);
                                            match fill_and_maybe_submit(driver, cancel, target_pid, LoginInputKind::EmailOtp, &code_val, auto_submit, &mut attempts, &mut last_submit_ms) {
                                                FillOutcome::FilledManual => {
                                                    let mut owned = code_val;
                                                    zero_string(&mut owned);
                                                    filled_manual_step = Some(LoginInputKind::EmailOtp);
                                                    set_status(status, true, AutoLoginStage::FillingEmailOtp, step, manual_filled_msg(LoginInputKind::EmailOtp), None);
                                                }
                                                FillOutcome::Submitted => {
                                                    let mut owned = code_val;
                                                    zero_string(&mut owned);
                                                }
                                                FillOutcome::FocusOrPasteFailed | FillOutcome::Cancelled => {
                                                    pending_otp_code = Some(code_val);
                                                }
                                            }
                                        } else {
                                            zero_string(&mut c.code);
                                        }
                                    }
                                    EmailOtpPollOutcome::Empty | EmailOtpPollOutcome::TransientError(_) => {}
                                    EmailOtpPollOutcome::PermanentError(_) => {
                                        otp_permanent_err = true;
                                        set_status(status, true, AutoLoginStage::WaitingEmailOtp, step, "邮箱接码失败，请手动输入验证码", None);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        sleep_cancellable(driver, cancel, POLL_INTERVAL_MS);
    }
}

pub fn start_auto_login(req: AutoLoginRequest) -> Result<AutoLoginHandle> {
    if !is_allowed_openai_oauth_url(&req.oauth_url) {
        return Err(CoreError::Other("剪贴板中不是有效的 OpenAI 登录链接".into()));
    }
    if req.email.trim().is_empty() || req.password.is_empty() {
        return Err(CoreError::Other("该账号缺少邮箱或密码，无法自动切号".into()));
    }
    let has_2fa = !req.totp_secret.trim().is_empty() || !req.email_otp_link.trim().is_empty();
    let total_steps = if has_2fa { 4 } else { 3 };
    let initial_auto_submit = req.auto_submit;
    let (browser_kind, pid) = launch_inprivate_browser(&req.oauth_url)?;
    let cancel = Arc::new(AtomicBool::new(false));
    let auto_submit = Arc::new(AtomicBool::new(initial_auto_submit));
    let status = Arc::new(Mutex::new(AutoLoginStatus {
        active: true,
        stage: AutoLoginStage::Launching,
        account_label: req.account_label.clone(),
        browser: browser_kind.as_str().to_string(),
        message: format!("已打开{}，正在加载 OpenAI 登录页…", browser_kind.as_str()),
        step: 0,
        total_steps,
        auto_submit: initial_auto_submit,
        error: None,
    }));
    let cancel_bg = Arc::clone(&cancel);
    let auto_submit_bg = Arc::clone(&auto_submit);
    let status_bg = Arc::clone(&status);
    std::thread::Builder::new()
        .name("rust-clip-auto-login".into())
        .spawn(move || {
            run_auto_login_loop(req, &LiveLoginDriver, pid, &cancel_bg, &auto_submit_bg, &status_bg);
        })?;
    Ok(AutoLoginHandle { cancel, auto_submit, status })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clip_win32::auto_login::BrowserKind;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicI64;

    struct FakeDriver {
        clock_ms: AtomicI64,
        probes: Mutex<VecDeque<LoginPageState>>,
        last_state: Mutex<LoginPageState>,
        pasted: Mutex<Vec<(LoginInputKind, String)>>,
        submits: Mutex<Vec<(LoginInputKind, bool)>>,
        events: Mutex<Vec<String>>,
        closed_hwnds: Mutex<Vec<isize>>,
        desktop_calls: Mutex<usize>,
        desktop_foreground: AtomicBool,
        login_window_completed: AtomicBool,
        totp_resp: Mutex<Option<TotpCode>>,
        otp_resps: Mutex<VecDeque<EmailOtpPollOutcome>>,
        focus_fail: AtomicBool,
    }

    impl FakeDriver {
        fn new(states: Vec<LoginPageState>) -> Self {
            let q: VecDeque<_> = states.into_iter().collect();
            let last = q.back().cloned().unwrap_or(LoginPageState::Completed { host: "chatgpt.com".into() });
            Self {
                clock_ms: AtomicI64::new(100_000),
                probes: Mutex::new(q),
                last_state: Mutex::new(last),
                pasted: Mutex::new(Vec::new()),
                submits: Mutex::new(Vec::new()),
                events: Mutex::new(Vec::new()),
                closed_hwnds: Mutex::new(Vec::new()),
                desktop_calls: Mutex::new(0),
                desktop_foreground: AtomicBool::new(false),
                login_window_completed: AtomicBool::new(false),
                totp_resp: Mutex::new(Some(TotpCode { code: "654321".into(), remaining_secs: 20, period: 30 })),
                otp_resps: Mutex::new(VecDeque::new()),
                focus_fail: AtomicBool::new(false),
            }
        }
        fn submit_kinds(&self) -> Vec<LoginInputKind> {
            self.submits.lock().iter().map(|(k, _)| *k).collect()
        }
    }

    impl LoginDriver for FakeDriver {
        fn probe(&self, pid: Option<u32>) -> LoginProbe {
            let state = self.probes.lock().pop_front().unwrap_or_else(|| self.last_state.lock().clone());
            LoginProbe {
                hwnd_raw: 42,
                pid: pid.unwrap_or(99),
                browser: Some(BrowserKind::Edge),
                host: "auth.openai.com".into(),
                state,
            }
        }
        fn is_window_alive(&self, _hwnd_raw: isize) -> bool { true }
        fn focus_input(&self, _kind: LoginInputKind, _target_pid: Option<u32>) -> clip_win32::Result<isize> {
            if self.focus_fail.load(Ordering::Relaxed) {
                return Err(clip_win32::Win32Error::InvalidArg("no focus".into()));
            }
            Ok(42)
        }
        fn paste_secret(&self, _hwnd_raw: isize, value: &str, _restore_delay: Duration) -> clip_win32::Result<()> {
            let kind = match self.pasted.lock().len() {
                0 => LoginInputKind::Email,
                1 => LoginInputKind::Password,
                _ => LoginInputKind::Totp,
            };
            self.pasted.lock().push((kind, value.to_string()));
            Ok(())
        }
        fn submit_with_mode(&self, kind: LoginInputKind, _target_pid: Option<u32>, _hwnd_raw: isize, prefer_enter: bool) -> clip_win32::Result<()> {
            self.submits.lock().push((kind, prefer_enter));
            Ok(())
        }
        fn is_desktop_foreground(&self) -> bool {
            self.desktop_foreground.load(Ordering::Relaxed)
        }
        fn is_login_window_completed(&self, _hwnd_raw: isize) -> bool {
            self.login_window_completed.load(Ordering::Relaxed)
        }
        fn close_login_page(&self, hwnd_raw: isize) -> bool {
            self.closed_hwnds.lock().push(hwnd_raw);
            self.events.lock().push(format!("close:{hwnd_raw}"));
            true
        }
        fn post_complete_delay_ms(&self) -> u64 {
            0
        }
        fn focus_desktop(&self, _launch_fallback: bool) -> bool {
            *self.desktop_calls.lock() += 1;
            self.events.lock().push("focus_desktop".into());
            true
        }
        fn totp_now(&self, _secret: &str) -> Option<TotpCode> {
            self.totp_resp.lock().clone()
        }
        fn fetch_email_otp(&self, _link: &str) -> EmailOtpPollOutcome {
            self.otp_resps.lock().pop_front().unwrap_or(EmailOtpPollOutcome::Empty)
        }
        fn human_pause_ms(&self, _min: u64, _max: u64) -> u64 {
            0
        }
        fn now_ms(&self) -> i64 {
            self.clock_ms.load(Ordering::Relaxed)
        }
        fn sleep(&self, dur: Duration) {
            self.clock_ms.fetch_add(dur.as_millis() as i64, Ordering::Relaxed);
        }
    }

    fn base_req() -> AutoLoginRequest {
        AutoLoginRequest {
            oauth_url: "https://auth.openai.com/authorize?client_id=test".into(),
            account_label: "acct-1".into(),
            email: "user@example.com".into(),
            password: "s3cr3t-password!".into(),
            totp_secret: "JBSWY3DPEHPK3PXP".into(),
            email_otp_link: String::new(),
            auto_submit: true,
        }
    }

    fn init_status() -> Mutex<AutoLoginStatus> {
        Mutex::new(AutoLoginStatus {
            active: true,
            stage: AutoLoginStage::Launching,
            account_label: "acct-1".into(),
            browser: "Edge 无痕".into(),
            message: String::new(),
            step: 0,
            total_steps: 4,
            auto_submit: true,
            error: None,
        })
    }

    #[test]
    fn full_email_password_totp_completed_flow() {
        let driver = FakeDriver::new(vec![
            LoginPageState::Email { has_next: true },
            LoginPageState::Password { has_next: true },
            LoginPageState::Totp { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        let st = status.lock().clone();
        assert_eq!(st.stage, AutoLoginStage::Done);
        assert!(!st.active);
        assert_eq!(*driver.desktop_calls.lock(), 1);
        assert_eq!(driver.closed_hwnds.lock().as_slice(), &[42]);
        assert_eq!(driver.events.lock().as_slice(), &["close:42", "focus_desktop"]);
        assert_eq!(driver.submit_kinds(), vec![
            LoginInputKind::Email,
            LoginInputKind::Password,
            LoginInputKind::Totp,
        ]);
        assert!(driver.submits.lock().iter().all(|(_, enter)| *enter));
        assert!(!st.message.contains("s3cr3t"));
        assert!(!st.message.contains("654321"));
    }

    #[test]
    fn human_check_pauses_without_pasting_and_resumes_automatically() {
        let driver = FakeDriver::new(vec![
            LoginPageState::HumanCheck,
            LoginPageState::HumanCheck,
            LoginPageState::Email { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert_eq!(driver.submit_kinds(), vec![LoginInputKind::Email]);
    }

    #[test]
    fn retry_limit_caps_at_two_attempts_and_falls_back_from_enter_to_invoke() {
        let mut states = vec![LoginPageState::Email { has_next: true }; 25];
        states.push(LoginPageState::Completed { host: "chatgpt.com".into() });
        let driver = FakeDriver::new(states);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        let email_submits: Vec<_> = driver.submits.lock().iter().filter(|(k, _)| *k == LoginInputKind::Email).copied().collect();
        assert_eq!(email_submits, vec![
            (LoginInputKind::Email, true),
            (LoginInputKind::Email, false),
        ]);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
    }

    #[test]
    fn cancel_stops_loop_immediately_without_submitting() {
        let driver = FakeDriver::new(vec![LoginPageState::Email { has_next: true }]);
        let cancel = AtomicBool::new(true);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Cancelled);
        assert!(!status.lock().active);
        assert!(driver.submits.lock().is_empty());
    }

    #[test]
    fn drop_scrubs_secret_fields() {
        let mut req = base_req();
        req.email_otp_link = "https://example.org/v1/code?token=abc".into();
        zero_string(&mut req.password);
        zero_string(&mut req.totp_secret);
        zero_string(&mut req.email_otp_link);
        assert!(req.password.is_empty());
        assert!(req.totp_secret.is_empty());
        assert!(req.email_otp_link.is_empty());
    }

    #[test]
    fn missing_email_otp_link_waits_gracefully_and_finishes_on_complete() {
        let driver = FakeDriver::new(vec![
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        let mut req = base_req();
        req.totp_secret.clear();
        run_auto_login_loop(req, &driver, 99, &cancel, &auto_submit, &status);
        assert!(driver.submits.lock().is_empty());
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
    }

    #[test]
    fn email_otp_ignores_stale_baseline_and_submits_fresh_code() {
        let driver = FakeDriver::new(vec![
            LoginPageState::Password { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::EmailOtp { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        {
            let mut q = driver.otp_resps.lock();
            q.push_back(EmailOtpPollOutcome::Code(EmailOtpCode {
                code: "111111".into(), received_at_ms: 10_000, subject: String::new(), cursor: Some(1),
            }));
            q.push_back(EmailOtpPollOutcome::Code(EmailOtpCode {
                code: "111111".into(), received_at_ms: 10_000, subject: String::new(), cursor: Some(1),
            }));
            q.push_back(EmailOtpPollOutcome::Code(EmailOtpCode {
                code: "222333".into(), received_at_ms: 102_000, subject: String::new(), cursor: Some(2),
            }));
        }
        let mut req = base_req();
        req.totp_secret.clear();
        req.email_otp_link = "https://mail.example.com/v1/code?token=mock".into();
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(req, &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert_eq!(driver.submit_kinds(), vec![LoginInputKind::Password, LoginInputKind::EmailOtp]);
        let pasted = driver.pasted.lock();
        assert_eq!(pasted.last().unwrap().1, "222333");
    }

    #[test]
    fn totp_waits_when_remaining_secs_too_low() {
        let driver = FakeDriver::new(vec![
            LoginPageState::Totp { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        *driver.totp_resp.lock() = Some(TotpCode { code: "999888".into(), remaining_secs: 3, period: 30 });
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert!(driver.submits.lock().is_empty());
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
    }

    #[test]
    fn fill_only_mode_pastes_once_without_submitting_and_advances_to_next_step() {
        let driver = FakeDriver::new(vec![
            LoginPageState::Email { has_next: true },
            LoginPageState::Email { has_next: true },
            LoginPageState::Email { has_next: true },
            LoginPageState::Password { has_next: true },
            LoginPageState::Password { has_next: true },
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(false);
        let status = init_status();
        let mut req = base_req();
        req.auto_submit = false;
        run_auto_login_loop(req, &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert!(driver.submits.lock().is_empty());
        assert_eq!(driver.pasted.lock().len(), 2);
    }

    #[test]
    fn live_set_auto_submit_false_stops_submitting_subsequent_steps() {
        struct ToggleAfterEmailDriver {
            inner: FakeDriver,
            auto_submit: Arc<AtomicBool>,
        }
        impl LoginDriver for ToggleAfterEmailDriver {
            fn probe(&self, pid: Option<u32>) -> LoginProbe { self.inner.probe(pid) }
            fn is_window_alive(&self, h: isize) -> bool { self.inner.is_window_alive(h) }
            fn focus_input(&self, k: LoginInputKind, p: Option<u32>) -> clip_win32::Result<isize> { self.inner.focus_input(k, p) }
            fn paste_secret(&self, h: isize, v: &str, d: Duration) -> clip_win32::Result<()> { self.inner.paste_secret(h, v, d) }
            fn submit_with_mode(&self, k: LoginInputKind, p: Option<u32>, h: isize, e: bool) -> clip_win32::Result<()> {
                let res = self.inner.submit_with_mode(k, p, h, e);
                if k == LoginInputKind::Email {
                    self.auto_submit.store(false, Ordering::Release);
                }
                res
            }
            fn is_desktop_foreground(&self) -> bool { self.inner.is_desktop_foreground() }
            fn is_login_window_completed(&self, h: isize) -> bool { self.inner.is_login_window_completed(h) }
            fn close_login_page(&self, h: isize) -> bool { self.inner.close_login_page(h) }
            fn post_complete_delay_ms(&self) -> u64 { 0 }
            fn focus_desktop(&self, l: bool) -> bool { self.inner.focus_desktop(l) }
            fn totp_now(&self, s: &str) -> Option<TotpCode> { self.inner.totp_now(s) }
            fn fetch_email_otp(&self, l: &str) -> EmailOtpPollOutcome { self.inner.fetch_email_otp(l) }
            fn human_pause_ms(&self, _min: u64, _max: u64) -> u64 { 0 }
            fn now_ms(&self) -> i64 { self.inner.now_ms() }
            fn sleep(&self, d: Duration) { self.inner.sleep(d) }
        }
        let auto_submit = Arc::new(AtomicBool::new(true));
        let driver = ToggleAfterEmailDriver {
            inner: FakeDriver::new(vec![
                LoginPageState::Email { has_next: true },
                LoginPageState::Password { has_next: true },
                LoginPageState::Password { has_next: true },
                LoginPageState::Completed { host: "chatgpt.com".into() },
            ]),
            auto_submit: Arc::clone(&auto_submit),
        };
        let cancel = AtomicBool::new(false);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert_eq!(driver.inner.pasted.lock().len(), 2);
        assert_eq!(driver.inner.submit_kinds(), vec![LoginInputKind::Email]);
    }

    #[test]
    fn desktop_foreground_with_completed_login_window_closes_page_and_finishes() {
        let driver = FakeDriver::new(vec![
            LoginPageState::Email { has_next: true },
            LoginPageState::NotBrowser,
        ]);
        driver.desktop_foreground.store(true, Ordering::Relaxed);
        driver.login_window_completed.store(true, Ordering::Relaxed);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert_eq!(driver.events.lock().as_slice(), &["close:42", "focus_desktop"]);
    }

    #[test]
    fn not_browser_does_not_close_when_desktop_not_foreground_or_window_incomplete() {
        // Case 1: Desktop foreground, but login window not completed yet.
        let d1 = FakeDriver::new(vec![
            LoginPageState::Email { has_next: true },
            LoginPageState::NotBrowser,
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        d1.desktop_foreground.store(true, Ordering::Relaxed);
        d1.login_window_completed.store(false, Ordering::Relaxed);
        let cancel = AtomicBool::new(false);
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &d1, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Done);
        assert_eq!(d1.closed_hwnds.lock().len(), 1); // only closed on final Completed

        // Case 2: Login window completed, but Desktop is NOT foreground.
        let d2 = FakeDriver::new(vec![
            LoginPageState::Email { has_next: true },
            LoginPageState::NotBrowser,
            LoginPageState::NotBrowser,
            LoginPageState::Completed { host: "chatgpt.com".into() },
        ]);
        d2.desktop_foreground.store(false, Ordering::Relaxed);
        d2.login_window_completed.store(true, Ordering::Relaxed);
        let status2 = init_status();
        run_auto_login_loop(base_req(), &d2, 99, &cancel, &auto_submit, &status2);
        assert_eq!(status2.lock().stage, AutoLoginStage::Done);
        assert_eq!(d2.closed_hwnds.lock().len(), 1);
    }

    #[test]
    fn cancel_during_post_complete_delay_does_not_close_page() {
        struct CancelOnDelayDriver {
            inner: FakeDriver,
            cancel: Arc<AtomicBool>,
        }
        impl LoginDriver for CancelOnDelayDriver {
            fn probe(&self, pid: Option<u32>) -> LoginProbe { self.inner.probe(pid) }
            fn is_window_alive(&self, h: isize) -> bool { self.inner.is_window_alive(h) }
            fn focus_input(&self, k: LoginInputKind, p: Option<u32>) -> clip_win32::Result<isize> { self.inner.focus_input(k, p) }
            fn paste_secret(&self, h: isize, v: &str, d: Duration) -> clip_win32::Result<()> { self.inner.paste_secret(h, v, d) }
            fn submit_with_mode(&self, k: LoginInputKind, p: Option<u32>, h: isize, e: bool) -> clip_win32::Result<()> { self.inner.submit_with_mode(k, p, h, e) }
            fn is_desktop_foreground(&self) -> bool { false }
            fn is_login_window_completed(&self, _h: isize) -> bool { false }
            fn close_login_page(&self, h: isize) -> bool { self.inner.close_login_page(h) }
            fn post_complete_delay_ms(&self) -> u64 { 100 }
            fn focus_desktop(&self, l: bool) -> bool { self.inner.focus_desktop(l) }
            fn totp_now(&self, s: &str) -> Option<TotpCode> { self.inner.totp_now(s) }
            fn fetch_email_otp(&self, l: &str) -> EmailOtpPollOutcome { self.inner.fetch_email_otp(l) }
            fn human_pause_ms(&self, _min: u64, _max: u64) -> u64 { 0 }
            fn now_ms(&self) -> i64 { self.inner.now_ms() }
            fn sleep(&self, d: Duration) {
                self.inner.sleep(d);
                self.cancel.store(true, Ordering::Release);
            }
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let driver = CancelOnDelayDriver {
            inner: FakeDriver::new(vec![
                LoginPageState::Email { has_next: true },
                LoginPageState::Completed { host: "chatgpt.com".into() },
            ]),
            cancel: Arc::clone(&cancel),
        };
        let auto_submit = AtomicBool::new(true);
        let status = init_status();
        run_auto_login_loop(base_req(), &driver, 99, &cancel, &auto_submit, &status);
        assert_eq!(status.lock().stage, AutoLoginStage::Cancelled);
        assert!(driver.inner.closed_hwnds.lock().is_empty());
        assert!(driver.inner.events.lock().is_empty());
    }
}
