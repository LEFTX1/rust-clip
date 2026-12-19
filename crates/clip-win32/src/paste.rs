use crate::error::{Result, Win32Error};
use crate::process::is_current_process_elevated;
use crate::types::{PasteKeyChord, PasteOutcome, WindowSnapshot};
use crate::{vk_input, with_attached_focus};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, SendInput, VIRTUAL_KEY, VK_INSERT, VK_LCONTROL,
    VK_LMENU, VK_LSHIFT, VK_LWIN, VK_NONAME, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GA_ROOT, GA_ROOTOWNER, GetAncestor, GetForegroundWindow,
    GetWindowThreadProcessId, IsIconic, SMTO_ABORTIFHUNG, SMTO_BLOCK, SW_RESTORE,
    SendMessageTimeoutW, SetForegroundWindow, ShowWindow, WM_NULL,
};

const VK_V: u16 = 0x56;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAppKind {
    FileManager, ChromiumBrowser, ElectronAiOrIde, WeChat, Qq, Terminal, RichOffice, StandardEditor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiImageStrategy { HdropBatch, PerImageBitmap }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetAppProfile {
    pub kind: TargetAppKind,
    pub default_chord: PasteKeyChord,
    pub single_image_file_as_bitmap: bool,
    pub multi_image_strategy: MultiImageStrategy,
    pub attachment_tray_composer: bool,
    pub focus_restore_settle_ms: u64,
    pub consume_timeout_text_ms: u64,
    pub consume_timeout_media_ms: u64,
    pub post_consume_text_ms: u64,
    pub post_consume_media_ms: u64,
    pub fallback_inter_phase_text_ms: u64,
    pub fallback_inter_phase_media_ms: u64,
    pub min_stealth_restore_media_ms: u64,
}

#[allow(clippy::too_many_arguments)]
fn profile(
    kind: TargetAppKind, default_chord: PasteKeyChord, single_image_file_as_bitmap: bool,
    multi_image_strategy: MultiImageStrategy, attachment_tray_composer: bool,
    t: [u64; 8],
) -> TargetAppProfile {
    TargetAppProfile {
        kind, default_chord, single_image_file_as_bitmap, multi_image_strategy, attachment_tray_composer,
        focus_restore_settle_ms: t[0], consume_timeout_text_ms: t[1], consume_timeout_media_ms: t[2],
        post_consume_text_ms: t[3], post_consume_media_ms: t[4], fallback_inter_phase_text_ms: t[5],
        fallback_inter_phase_media_ms: t[6], min_stealth_restore_media_ms: t[7],
    }
}

pub fn default_generic_profile() -> TargetAppProfile {
    profile(TargetAppKind::StandardEditor, PasteKeyChord::CtrlV, true, MultiImageStrategy::HdropBatch, false,
        [20, 280, 600, 65, 220, 140, 360, 600])
}

/// Classify a target window into an empirically tuned [`TargetAppProfile`].
pub fn classify_target_app(process_name: &str, window_class: &str) -> TargetAppProfile {
    let lower = process_name.to_ascii_lowercase();
    let s = lower.as_str();
    let chord = select_paste_chord(process_name, window_class);
    use MultiImageStrategy::*;
    use TargetAppKind::*;
    if matches!(s, "explorer.exe" | "dopus.exe" | "totalcmd.exe" | "totalcmd64.exe" | "files.exe"
        | "xyplorer.exe" | "onecommander.exe" | "q-dir.exe" | "doublecmd.exe" | "everything.exe")
    {
        return profile(FileManager, chord, false, HdropBatch, false, [25, 300, 700, 80, 260, 150, 400, 750]);
    }
    if window_class.eq_ignore_ascii_case("ConsoleWindowClass")
        || window_class.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS")
        || matches!(s, "windowsterminal.exe" | "wt.exe" | "wezterm-gui.exe" | "alacritty.exe" | "kitty.exe"
            | "mintty.exe" | "tabby.exe" | "hyper.exe" | "rio.exe" | "conhost.exe" | "cmd.exe" | "powershell.exe" | "pwsh.exe")
    {
        return profile(Terminal, chord, true, PerImageBitmap, false, [20, 250, 450, 55, 180, 120, 280, 500]);
    }
    if matches!(s, "wechat.exe" | "weixin.exe") {
        return profile(WeChat, PasteKeyChord::CtrlV, true, PerImageBitmap, false, [45, 420, 850, 110, 300, 220, 480, 750]);
    }
    // QQNT opens a modal dialog on standalone CF_HDROP; deferred after inline phases in merge planner.
    if matches!(s, "qq.exe" | "tim.exe") {
        return profile(Qq, PasteKeyChord::CtrlV, true, PerImageBitmap, false, [45, 450, 900, 120, 340, 240, 520, 750]);
    }
    if matches!(s, "antigravity.exe" | "codex.exe" | "chatgpt.exe" | "claude.exe" | "code.exe" | "code - insiders.exe"
        | "cursor.exe" | "windsurf.exe" | "trae.exe" | "kiro.exe" | "zed.exe" | "notion.exe" | "obsidian.exe"
        | "discord.exe" | "slack.exe" | "lark.exe" | "feishu.exe" | "dingtalk.exe" | "doubao.exe" | "kimi.exe" | "cherry studio.exe")
    {
        return profile(ElectronAiOrIde, PasteKeyChord::CtrlV, true, PerImageBitmap, true, [45, 450, 900, 115, 300, 220, 480, 750]);
    }
    if matches!(s, "msedge.exe" | "chrome.exe" | "brave.exe" | "arc.exe" | "opera.exe" | "vivaldi.exe"
        | "firefox.exe" | "chromium.exe" | "browser.exe" | "360chrome.exe" | "quark.exe")
    {
        return profile(ChromiumBrowser, PasteKeyChord::CtrlV, true, PerImageBitmap, true, [40, 420, 850, 110, 280, 200, 450, 700]);
    }
    if matches!(s, "winword.exe" | "wps.exe" | "excel.exe" | "powerpnt.exe" | "onenote.exe" | "et.exe" | "wpp.exe" | "typora.exe" | "wordpad.exe") {
        return profile(RichOffice, PasteKeyChord::CtrlV, true, PerImageBitmap, false, [35, 380, 850, 95, 280, 180, 420, 700]);
    }
    if window_class.eq_ignore_ascii_case("Chrome_WidgetWin_1") {
        return profile(ElectronAiOrIde, PasteKeyChord::CtrlV, true, PerImageBitmap, true, [40, 420, 850, 110, 280, 200, 450, 700]);
    }
    default_generic_profile()
}

pub trait PasteDriver: Send + Sync {
    fn restore_and_paste(&self, target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome>;
    fn paste_followup_phase(&self, target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome> {
        self.restore_and_paste(target, chord_override)
    }
    fn is_target_still_foreground(&self, _target: &WindowSnapshot) -> bool { true }
    fn sync_target_queue(&self, _target: &WindowSnapshot, _timeout_ms: u32) {}
    fn can_start_image_paste(&self, _target: &WindowSnapshot) -> bool { true }
    fn is_live_os_driver(&self) -> bool { false }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalPasteDriver;

impl PasteDriver for LocalPasteDriver {
    fn restore_and_paste(&self, target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome> {
        restore_focus_and_paste(target, chord_override)
    }
    fn paste_followup_phase(&self, target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome> {
        paste_to_current_foreground(target, chord_override)
    }
    fn is_target_still_foreground(&self, target: &WindowSnapshot) -> bool {
        let hwnd = HWND(target.hwnd_raw as *mut _);
        is_same_target_window(hwnd, target.pid) && is_target_foreground(hwnd)
    }
    fn sync_target_queue(&self, target: &WindowSnapshot, timeout_ms: u32) {
        let hwnd = HWND(target.hwnd_raw as *mut _);
        if is_same_target_window(hwnd, target.pid) { sync_target_message_queue(hwnd, timeout_ms); }
    }
    fn can_start_image_paste(&self, target: &WindowSnapshot) -> bool {
        let hwnd = HWND(target.hwnd_raw as *mut _);
        if !is_same_target_window(hwnd, target.pid) { return false; }
        let fg = unsafe { GetForegroundWindow() };
        if fg.0.is_null() { return true; }
        let mut fg_pid = 0;
        let _ = unsafe { GetWindowThreadProcessId(fg, Some(&mut fg_pid)) };
        fg_pid == std::process::id() || is_target_foreground(hwnd) || fg_pid == target.pid
    }
    fn is_live_os_driver(&self) -> bool { true }
}

/// Decide the best paste key chord for a given target window/process.
pub fn select_paste_chord(process_name: &str, window_class: &str) -> PasteKeyChord {
    if window_class.eq_ignore_ascii_case("ConsoleWindowClass") { return PasteKeyChord::ShiftInsert; }
    match process_name.to_ascii_lowercase().as_str() {
        "windowsterminal.exe" | "wt.exe" | "wezterm-gui.exe" | "alacritty.exe" | "kitty.exe"
        | "mintty.exe" | "tabby.exe" | "hyper.exe" | "rio.exe" => PasteKeyChord::CtrlShiftV,
        _ => PasteKeyChord::CtrlV,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct HeldModifiers { lwin: bool, rwin: bool, lctrl: bool, rctrl: bool, lalt: bool, ralt: bool, lshift: bool, rshift: bool }

impl HeldModifiers {
    fn sample() -> Self {
        let down = |vk: VIRTUAL_KEY| unsafe { GetAsyncKeyState(vk.0 as i32) < 0 };
        Self {
            lwin: down(VK_LWIN), rwin: down(VK_RWIN), lctrl: down(VK_LCONTROL), rctrl: down(VK_RCONTROL),
            lalt: down(VK_LMENU), ralt: down(VK_RMENU), lshift: down(VK_LSHIFT), rshift: down(VK_RSHIFT),
        }
    }
    fn any(self) -> bool { self != Self::default() }
}

fn is_same_target_window(hwnd: HWND, expected_pid: u32) -> bool {
    let mut pid = 0;
    !hwnd.0.is_null() && expected_pid != 0
        && unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) } != 0 && pid == expected_pid
}

fn is_target_foreground(target: HWND) -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == target { return true; }
    if fg.0.is_null() { return false; }
    [GA_ROOTOWNER, GA_ROOT].into_iter().any(|flag| {
        let tr = unsafe { GetAncestor(target, flag) };
        !tr.0.is_null() && unsafe { GetAncestor(fg, flag) } == tr
    })
}

/// Synchronize with the target HWND's Win32 message queue via a bounded `WM_NULL` round-trip.
pub fn sync_target_message_queue(target_hwnd: HWND, timeout_ms: u32) {
    if target_hwnd.0.is_null() { return; }
    let mut result = 0usize;
    unsafe {
        let _ = SendMessageTimeoutW(target_hwnd, WM_NULL, WPARAM(0), LPARAM(0), SMTO_ABORTIFHUNG | SMTO_BLOCK, timeout_ms, Some(&mut result));
    }
}

fn force_foreground_window(target: HWND) {
    unsafe { if IsIconic(target).as_bool() { let _ = ShowWindow(target, SW_RESTORE); } }
    with_attached_focus(target, true, || unsafe {
        let _ = BringWindowToTop(target);
        let _ = SetForegroundWindow(target);
    });
}

fn check_uipi(target: &WindowSnapshot) -> Option<PasteOutcome> {
    (target.is_elevated && !is_current_process_elevated())
        .then(|| PasteOutcome::CopiedOnlyElevatedTarget { process_name: target.process_name.clone() })
}

/// Restore focus only if not already foreground, settle conflicting modifiers, and send paste chord.
pub fn restore_focus_and_paste(target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome> {
    if let Some(outcome) = check_uipi(target) { return Ok(outcome); }
    let hwnd = HWND(target.hwnd_raw as *mut _);
    if !is_same_target_window(hwnd, target.pid) { return Ok(PasteOutcome::ClipboardWriteOnly); }
    let prof = classify_target_app(&target.process_name, &target.window_class);
    let already_fg = is_target_foreground(hwnd);
    if !already_fg {
        force_foreground_window(hwnd);
        let (start, mut retries) = (Instant::now(), 0u8);
        while !is_target_foreground(hwnd) {
            let elapsed = start.elapsed();
            if elapsed >= Duration::from_millis(350) { return Ok(PasteOutcome::ClipboardWriteOnly); }
            if (retries == 0 && elapsed >= Duration::from_millis(90)) || (retries == 1 && elapsed >= Duration::from_millis(190)) {
                retries += 1;
                force_foreground_window(hwnd);
            }
            thread::sleep(Duration::from_millis(5));
        }
        sync_target_message_queue(hwnd, 120);
        if prof.focus_restore_settle_ms > 0 { thread::sleep(Duration::from_millis(prof.focus_restore_settle_ms)); }
    }
    let held = wait_modifiers_or_sample(Duration::from_millis(120));
    if !already_fg || held.any() { thread::sleep(Duration::from_millis(8)); }
    if !is_same_target_window(hwnd, target.pid) || !is_target_foreground(hwnd) { return Ok(PasteOutcome::ClipboardWriteOnly); }
    let chord = chord_override.unwrap_or(prof.default_chord);
    send_paste_chord_with_held(chord, held)?;
    Ok(PasteOutcome::Pasted { chord, focus_restored: true })
}

/// Send a follow-up paste chord ONLY while `target` remains foreground.
pub fn paste_to_current_foreground(target: &WindowSnapshot, chord_override: Option<PasteKeyChord>) -> Result<PasteOutcome> {
    if let Some(outcome) = check_uipi(target) { return Ok(outcome); }
    let hwnd = HWND(target.hwnd_raw as *mut _);
    if !is_same_target_window(hwnd, target.pid) || !is_target_foreground(hwnd) { return Ok(PasteOutcome::ClipboardWriteOnly); }
    let chord = chord_override.unwrap_or_else(|| classify_target_app(&target.process_name, &target.window_class).default_chord);
    send_paste_chord_with_held(chord, HeldModifiers::sample())?;
    Ok(PasteOutcome::Pasted { chord, focus_restored: true })
}

fn wait_modifiers_or_sample(timeout: Duration) -> HeldModifiers {
    let first = HeldModifiers::sample();
    if !first.any() { return first; }
    let deadline = Instant::now() + timeout;
    loop {
        let held = HeldModifiers::sample();
        if !held.any() || Instant::now() >= deadline { return held; }
        thread::sleep(Duration::from_millis(8));
    }
}

fn build_paste_stages(chord: PasteKeyChord, held: HeldModifiers) -> (Vec<INPUT>, Vec<INPUT>, Vec<INPUT>) {
    let mut pre = Vec::new();
    let needs_ctrl = matches!(chord, PasteKeyChord::CtrlV | PasteKeyChord::CtrlShiftV);
    let needs_shift = matches!(chord, PasteKeyChord::CtrlShiftV | PasteKeyChord::ShiftInsert);
    if held.lwin || held.rwin || held.lalt || held.ralt {
        pre.push(vk_input(VK_NONAME, false, false));
        pre.push(vk_input(VK_NONAME, true, false));
    }
    for (active, vk, ext) in [
        (held.lwin, VK_LWIN, true), (held.rwin, VK_RWIN, true),
        (held.lalt, VK_LMENU, false), (held.ralt, VK_RMENU, true),
        (!needs_shift && held.lshift, VK_LSHIFT, false), (!needs_shift && held.rshift, VK_RSHIFT, false),
        (!needs_ctrl && held.lctrl, VK_LCONTROL, false), (!needs_ctrl && held.rctrl, VK_RCONTROL, true),
    ] {
        if active { pre.push(vk_input(vk, true, ext)); }
    }
    let seq: &[(VIRTUAL_KEY, bool)] = match chord {
        PasteKeyChord::CtrlV => &[(VK_LCONTROL, false), (VIRTUAL_KEY(VK_V), false)],
        PasteKeyChord::CtrlShiftV => &[(VK_LCONTROL, false), (VK_LSHIFT, false), (VIRTUAL_KEY(VK_V), false)],
        PasteKeyChord::ShiftInsert => &[(VK_LSHIFT, false), (VK_INSERT, true)],
    };
    let down = seq.iter().map(|&(vk, ext)| vk_input(vk, false, ext)).collect();
    let up = seq.iter().rev().map(|&(vk, ext)| vk_input(vk, true, ext)).collect();
    (pre, down, up)
}

fn send_paste_chord_with_held(chord: PasteKeyChord, held: HeldModifiers) -> Result<()> {
    let (pre, down, up) = build_paste_stages(chord, held);
    if !pre.is_empty() { dispatch_inputs(&pre)?; thread::sleep(Duration::from_millis(12)); }
    dispatch_inputs(&down)?;
    thread::sleep(Duration::from_millis(12));
    dispatch_inputs(&up)
}

pub fn send_paste_chord(chord: PasteKeyChord) -> Result<()> {
    send_paste_chord_with_held(chord, HeldModifiers::default())
}

fn dispatch_inputs(inputs: &[INPUT]) -> Result<()> {
    if inputs.is_empty() { return Ok(()); }
    let sent = unsafe { SendInput(inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent as usize != inputs.len() {
        return Err(Win32Error::InvalidArg(format!("SendInput only delivered {sent}/{} events (possible UIPI block)", inputs.len())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_vks(list: &[INPUT]) -> Vec<(u16, bool)> {
        let up = windows::Win32::UI::Input::KeyboardAndMouse::KEYEVENTF_KEYUP;
        list.iter().map(|inp| unsafe { (inp.Anonymous.ki.wVk.0, inp.Anonymous.ki.dwFlags.contains(up)) }).collect()
    }

    #[test]
    fn closed_target_does_not_receive_input() {
        let target = WindowSnapshot { hwnd_raw: 0, pid: 0, process_name: String::new(), window_class: String::new(), window_title: String::new(), is_elevated: false };
        assert_eq!(restore_focus_and_paste(&target, None).unwrap(), PasteOutcome::ClipboardWriteOnly);
        assert_eq!(paste_to_current_foreground(&target, None).unwrap(), PasteOutcome::ClipboardWriteOnly);
    }

    #[test]
    fn terminal_chord_detection() {
        assert_eq!(select_paste_chord("WindowsTerminal.exe", "CASCADIA_HOSTING_WINDOW_CLASS"), PasteKeyChord::CtrlShiftV);
        assert_eq!(select_paste_chord("cmd.exe", "ConsoleWindowClass"), PasteKeyChord::ShiftInsert);
        assert_eq!(select_paste_chord("Code.exe", "Chrome_WidgetWin_1"), PasteKeyChord::CtrlV);
    }

    #[test]
    fn app_profile_classification_covers_all_target_families() {
        let edge = classify_target_app("msedge.exe", "Chrome_WidgetWin_1");
        assert_eq!(edge.kind, TargetAppKind::ChromiumBrowser);
        assert!(edge.single_image_file_as_bitmap && edge.attachment_tray_composer);
        let ag = classify_target_app("Antigravity.exe", "Chrome_WidgetWin_1");
        assert_eq!(ag.kind, TargetAppKind::ElectronAiOrIde);
        assert!(ag.attachment_tray_composer);
        assert_eq!(classify_target_app("ChatGPT.exe", "Chrome_WidgetWin_1").kind, TargetAppKind::ElectronAiOrIde);
        let wx = classify_target_app("Weixin.exe", "Qt51514QWindowIcon");
        assert_eq!(wx.kind, TargetAppKind::WeChat);
        assert!(wx.single_image_file_as_bitmap);
        let qq = classify_target_app("QQ.exe", "Chrome_WidgetWin_1");
        assert_eq!(qq.kind, TargetAppKind::Qq);
        assert!(qq.single_image_file_as_bitmap);
        let exp = classify_target_app("explorer.exe", "CabinetWClass");
        assert_eq!(exp.kind, TargetAppKind::FileManager);
        assert!(!exp.single_image_file_as_bitmap && exp.multi_image_strategy == MultiImageStrategy::HdropBatch);
    }

    #[test]
    fn held_sequential_hotkey_modifiers_are_cleared_and_bracketed_with_scan_codes() {
        let held = HeldModifiers { lctrl: true, lshift: true, lalt: true, ..Default::default() };
        let (pre, down, up) = build_paste_stages(PasteKeyChord::CtrlV, held);
        assert_eq!(extract_vks(&pre), vec![(VK_NONAME.0, false), (VK_NONAME.0, true), (VK_LMENU.0, true), (VK_LSHIFT.0, true)]);
        assert_eq!(extract_vks(&down), vec![(VK_LCONTROL.0, false), (VK_V, false)]);
        assert_eq!(extract_vks(&up), vec![(VK_V, true), (VK_LCONTROL.0, true)]);
        unsafe {
            assert_eq!(pre[0].Anonymous.ki.wScan, 0);
            assert_ne!(down[0].Anonymous.ki.wScan, 0);
            assert_ne!(down[1].Anonymous.ki.wScan, 0);
        }
    }

    #[test]
    fn win_key_held_from_win_v_is_masked_and_released_before_paste() {
        let (pre, down, up) = build_paste_stages(PasteKeyChord::CtrlV, HeldModifiers { lwin: true, ..Default::default() });
        assert_eq!(extract_vks(&pre), vec![(VK_NONAME.0, false), (VK_NONAME.0, true), (VK_LWIN.0, true)]);
        assert_eq!((down.len(), up.len()), (2, 2));
    }
}
