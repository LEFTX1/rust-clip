use crate::error::{Result, Win32Error};
use crate::process::is_current_process_elevated;
use crate::types::{PasteKeyChord, PasteOutcome, RUST_CLIP_INPUT_TAG, WindowSnapshot};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, MAPVK_VK_TO_VSC, MapVirtualKeyW, SendInput, VIRTUAL_KEY, VK_INSERT,
    VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_NONAME, VK_RCONTROL, VK_RMENU, VK_RSHIFT,
    VK_RWIN,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GA_ROOT, GA_ROOTOWNER, GetAncestor, GetForegroundWindow,
    GetWindowThreadProcessId, IsIconic, SMTO_ABORTIFHUNG, SMTO_BLOCK, SW_RESTORE,
    SendMessageTimeoutW, SetForegroundWindow, ShowWindow, WM_NULL,
};

const VK_V: u16 = 0x56;

/// Coarse target application category used to pick paste format, multi-image strategy,
/// and inter-phase settle timing across real Windows apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAppKind {
    FileManager,
    ChromiumBrowser,
    ElectronAiOrIde,
    WeChat,
    Qq,
    Terminal,
    RichOffice,
    StandardEditor,
}

/// How multiple images are delivered to a target application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiImageStrategy {
    /// Deliver all image files in one `CF_HDROP` clipboard payload (fast for Explorer and
    /// apps that accept multi-file `CF_HDROP` drop lists natively).
    HdropBatch,
    /// Deliver each image as an ordered `PNG + CF_DIB` clipboard phase with consumption
    /// confirmation + settle delay (works universally in Web AI boxes, Electron, WeChat,
    /// QQ, and rich-text editors where `CF_HDROP` drops/flattens multiple images).
    PerImageBitmap,
}

/// Per-application paste delivery profile tuned for real-world Windows apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetAppProfile {
    pub kind: TargetAppKind,
    pub default_chord: PasteKeyChord,
    /// Whether a single static image file should be converted to clipboard bitmap (`PNG + CF_DIB`)
    /// rather than pasted as `CF_HDROP`.
    pub single_image_file_as_bitmap: bool,
    /// Delivery strategy for 2+ images in multi-select.
    pub multi_image_strategy: MultiImageStrategy,
    /// Whether images/files go into an attachment tray rather than inline between characters,
    /// meaning consecutive text segments separated by attachments should keep the text separator.
    pub attachment_tray_composer: bool,
    /// Extra settle delay (ms) ONLY after focus had to be restored (0ms when already foreground!).
    pub focus_restore_settle_ms: u64,
    /// Max wait (ms) for delayed-render consumption (`WM_RENDERFORMAT`) after `Ctrl+V`.
    pub consume_timeout_text_ms: u64,
    pub consume_timeout_media_ms: u64,
    /// Post-consumption UI settle delay (ms) so async browser/Electron/Qt attachment pipelines
    /// finish inserting the phase before the next phase overwrites the clipboard.
    pub post_consume_text_ms: u64,
    pub post_consume_media_ms: u64,
    /// Fallback inter-phase delay (ms) when delayed rendering is inactive or did not fire.
    pub fallback_inter_phase_text_ms: u64,
    pub fallback_inter_phase_media_ms: u64,
    /// Minimum Stealth Paste restore delay (ms) for image/file payloads so slow consumers
    /// finish reading before the previous clipboard is restored.
    pub min_stealth_restore_media_ms: u64,
}

pub fn default_generic_profile() -> TargetAppProfile {
    TargetAppProfile {
        kind: TargetAppKind::StandardEditor,
        default_chord: PasteKeyChord::CtrlV,
        single_image_file_as_bitmap: true,
        multi_image_strategy: MultiImageStrategy::HdropBatch,
        attachment_tray_composer: false,
        focus_restore_settle_ms: 20,
        consume_timeout_text_ms: 280,
        consume_timeout_media_ms: 600,
        post_consume_text_ms: 65,
        post_consume_media_ms: 220,
        fallback_inter_phase_text_ms: 140,
        fallback_inter_phase_media_ms: 360,
        min_stealth_restore_media_ms: 600,
    }
}

/// Classify a target window into an empirically tuned [`TargetAppProfile`].
pub fn classify_target_app(process_name: &str, window_class: &str) -> TargetAppProfile {
    let lower = process_name.to_ascii_lowercase();
    let chord = select_paste_chord(process_name, window_class);

    // 1. File managers: always CF_HDROP
    if matches!(
        lower.as_str(),
        "explorer.exe"
            | "dopus.exe"
            | "totalcmd.exe"
            | "totalcmd64.exe"
            | "files.exe"
            | "xyplorer.exe"
            | "onecommander.exe"
            | "q-dir.exe"
            | "doublecmd.exe"
            | "everything.exe"
    ) {
        return TargetAppProfile {
            kind: TargetAppKind::FileManager,
            default_chord: chord,
            single_image_file_as_bitmap: false,
            multi_image_strategy: MultiImageStrategy::HdropBatch,
            attachment_tray_composer: false,
            focus_restore_settle_ms: 25,
            consume_timeout_text_ms: 300,
            consume_timeout_media_ms: 700,
            post_consume_text_ms: 80,
            post_consume_media_ms: 260,
            fallback_inter_phase_text_ms: 150,
            fallback_inter_phase_media_ms: 400,
            min_stealth_restore_media_ms: 750,
        };
    }

    // 2. Terminals / Consoles
    if window_class.eq_ignore_ascii_case("ConsoleWindowClass")
        || window_class.eq_ignore_ascii_case("CASCADIA_HOSTING_WINDOW_CLASS")
        || matches!(
            lower.as_str(),
            "windowsterminal.exe"
                | "wt.exe"
                | "wezterm-gui.exe"
                | "alacritty.exe"
                | "kitty.exe"
                | "mintty.exe"
                | "tabby.exe"
                | "hyper.exe"
                | "rio.exe"
                | "conhost.exe"
                | "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
        )
    {
        return TargetAppProfile {
            kind: TargetAppKind::Terminal,
            default_chord: chord,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: false,
            focus_restore_settle_ms: 20,
            consume_timeout_text_ms: 250,
            consume_timeout_media_ms: 450,
            post_consume_text_ms: 55,
            post_consume_media_ms: 180,
            fallback_inter_phase_text_ms: 120,
            fallback_inter_phase_media_ms: 280,
            min_stealth_restore_media_ms: 500,
        };
    }

    // 3. WeChat (both legacy WeChat.exe and WeChat 4.0 Qt Weixin.exe)
    if matches!(lower.as_str(), "wechat.exe" | "weixin.exe") {
        return TargetAppProfile {
            kind: TargetAppKind::WeChat,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: false,
            focus_restore_settle_ms: 45,
            consume_timeout_text_ms: 420,
            consume_timeout_media_ms: 850,
            post_consume_text_ms: 110,
            post_consume_media_ms: 300,
            fallback_inter_phase_text_ms: 220,
            fallback_inter_phase_media_ms: 480,
            min_stealth_restore_media_ms: 750,
        };
    }

    // 4. QQ / QQNT / TIM:
    // QQNT opens a modal "发送给 <contact>" confirmation dialog immediately on pasting a
    // standalone File (`CF_HDROP`) — NOT for inline text or bitmaps! So regular File phases
    // are deferred until after inline Text + Bitmap phases in QQ (see `build_merge_plan`)!
    if matches!(lower.as_str(), "qq.exe" | "tim.exe") {
        return TargetAppProfile {
            kind: TargetAppKind::Qq,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: false,
            focus_restore_settle_ms: 45,
            consume_timeout_text_ms: 450,
            consume_timeout_media_ms: 900,
            post_consume_text_ms: 120,
            post_consume_media_ms: 340,
            fallback_inter_phase_text_ms: 240,
            fallback_inter_phase_media_ms: 520,
            min_stealth_restore_media_ms: 750,
        };
    }

    // 5. Electron AI apps, IDEs, and modern rich chat apps (Antigravity, Codex/ChatGPT, VSCode, Cursor, Feishu, DingTalk...)
    if matches!(
        lower.as_str(),
        "antigravity.exe"
            | "codex.exe"
            | "chatgpt.exe"
            | "claude.exe"
            | "code.exe"
            | "code - insiders.exe"
            | "cursor.exe"
            | "windsurf.exe"
            | "trae.exe"
            | "kiro.exe"
            | "zed.exe"
            | "notion.exe"
            | "obsidian.exe"
            | "discord.exe"
            | "slack.exe"
            | "lark.exe"
            | "feishu.exe"
            | "dingtalk.exe"
            | "doubao.exe"
            | "kimi.exe"
            | "cherry studio.exe"
    ) {
        return TargetAppProfile {
            kind: TargetAppKind::ElectronAiOrIde,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: true,
            focus_restore_settle_ms: 45,
            consume_timeout_text_ms: 450,
            consume_timeout_media_ms: 900,
            post_consume_text_ms: 115,
            post_consume_media_ms: 300,
            fallback_inter_phase_text_ms: 220,
            fallback_inter_phase_media_ms: 480,
            min_stealth_restore_media_ms: 750,
        };
    }

    // 6. Chromium / Gecko Web Browsers (Web AI chat boxes: Gemini, ChatGPT Web, Claude Web, etc.)
    if matches!(
        lower.as_str(),
        "msedge.exe"
            | "chrome.exe"
            | "brave.exe"
            | "arc.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "firefox.exe"
            | "chromium.exe"
            | "browser.exe"
            | "360chrome.exe"
            | "quark.exe"
    ) {
        return TargetAppProfile {
            kind: TargetAppKind::ChromiumBrowser,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: true,
            focus_restore_settle_ms: 40,
            consume_timeout_text_ms: 420,
            consume_timeout_media_ms: 850,
            post_consume_text_ms: 110,
            post_consume_media_ms: 280,
            fallback_inter_phase_text_ms: 200,
            fallback_inter_phase_media_ms: 450,
            min_stealth_restore_media_ms: 700,
        };
    }

    // 7. Rich Office / Document editors (inline bitmap images)
    if matches!(
        lower.as_str(),
        "winword.exe"
            | "wps.exe"
            | "excel.exe"
            | "powerpnt.exe"
            | "onenote.exe"
            | "et.exe"
            | "wpp.exe"
            | "typora.exe"
            | "wordpad.exe"
    ) {
        return TargetAppProfile {
            kind: TargetAppKind::RichOffice,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: false,
            focus_restore_settle_ms: 35,
            consume_timeout_text_ms: 380,
            consume_timeout_media_ms: 850,
            post_consume_text_ms: 95,
            post_consume_media_ms: 280,
            fallback_inter_phase_text_ms: 180,
            fallback_inter_phase_media_ms: 420,
            min_stealth_restore_media_ms: 700,
        };
    }

    // 8. Any unknown Chromium/Electron app detected by window class
    if window_class.eq_ignore_ascii_case("Chrome_WidgetWin_1") {
        return TargetAppProfile {
            kind: TargetAppKind::ElectronAiOrIde,
            default_chord: PasteKeyChord::CtrlV,
            single_image_file_as_bitmap: true,
            multi_image_strategy: MultiImageStrategy::PerImageBitmap,
            attachment_tray_composer: true,
            focus_restore_settle_ms: 40,
            consume_timeout_text_ms: 420,
            consume_timeout_media_ms: 850,
            post_consume_text_ms: 110,
            post_consume_media_ms: 280,
            fallback_inter_phase_text_ms: 200,
            fallback_inter_phase_media_ms: 450,
            min_stealth_restore_media_ms: 700,
        };
    }

    default_generic_profile()
}

/// Trait abstraction for paste delivery so an optional future elevated UIPI Helper
/// or deterministic test driver can be plugged in seamlessly without changing core/UI code.
pub trait PasteDriver: Send + Sync {
    fn restore_and_paste(
        &self,
        target: &WindowSnapshot,
        chord_override: Option<PasteKeyChord>,
    ) -> Result<PasteOutcome>;

    /// Deliver a follow-up phase in a multi-phase paste without forcibly re-stealing focus
    /// if the user intentionally switched windows mid-paste.
    fn paste_followup_phase(
        &self,
        target: &WindowSnapshot,
        chord_override: Option<PasteKeyChord>,
    ) -> Result<PasteOutcome> {
        self.restore_and_paste(target, chord_override)
    }

    /// Verify that `target` is still the foreground window before starting the next phase.
    fn is_target_still_foreground(&self, _target: &WindowSnapshot) -> bool {
        true
    }

    /// Pump a `WM_NULL` round-trip to `target` so queued activation/paste messages drain.
    fn sync_target_queue(&self, _target: &WindowSnapshot, _timeout_ms: u32) {}

    fn can_start_image_paste(&self, _target: &WindowSnapshot) -> bool {
        true
    }

    /// True only for real Win32 OS drivers; false for unit-test mocks so tests avoid
    /// unnecessary real-time settle sleeps and delayed-rendering waits.
    fn is_live_os_driver(&self) -> bool {
        false
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct LocalPasteDriver;

impl PasteDriver for LocalPasteDriver {
    fn restore_and_paste(
        &self,
        target: &WindowSnapshot,
        chord_override: Option<PasteKeyChord>,
    ) -> Result<PasteOutcome> {
        restore_focus_and_paste(target, chord_override)
    }

    fn paste_followup_phase(
        &self,
        target: &WindowSnapshot,
        chord_override: Option<PasteKeyChord>,
    ) -> Result<PasteOutcome> {
        paste_to_current_foreground(target, chord_override)
    }

    fn is_target_still_foreground(&self, target: &WindowSnapshot) -> bool {
        let target_hwnd = HWND(target.hwnd_raw as *mut _);
        is_same_target_window(target_hwnd, target.pid) && is_target_foreground(target_hwnd)
    }

    fn sync_target_queue(&self, target: &WindowSnapshot, timeout_ms: u32) {
        let target_hwnd = HWND(target.hwnd_raw as *mut _);
        if is_same_target_window(target_hwnd, target.pid) {
            sync_target_message_queue(target_hwnd, timeout_ms);
        }
    }

    fn can_start_image_paste(&self, target: &WindowSnapshot) -> bool {
        let target_hwnd = HWND(target.hwnd_raw as *mut _);
        if !is_same_target_window(target_hwnd, target.pid) {
            return false;
        }
        let fg = unsafe { GetForegroundWindow() };
        if fg.0.is_null() {
            // Brief window-hide transition: allow restore_and_paste to settle focus.
            return true;
        }
        let mut fg_pid = 0;
        let _ = unsafe { GetWindowThreadProcessId(fg, Some(&mut fg_pid)) };
        fg_pid == std::process::id() || is_target_foreground(target_hwnd) || fg_pid == target.pid
    }

    fn is_live_os_driver(&self) -> bool {
        true
    }
}

/// Decide the best paste key chord for a given target window/process.
pub fn select_paste_chord(process_name: &str, window_class: &str) -> PasteKeyChord {
    let lower = process_name.to_ascii_lowercase();
    if window_class.eq_ignore_ascii_case("ConsoleWindowClass") {
        return PasteKeyChord::ShiftInsert;
    }
    match lower.as_str() {
        "windowsterminal.exe"
        | "wt.exe"
        | "wezterm-gui.exe"
        | "alacritty.exe"
        | "kitty.exe"
        | "mintty.exe"
        | "tabby.exe"
        | "hyper.exe"
        | "rio.exe" => PasteKeyChord::CtrlShiftV,
        _ => PasteKeyChord::CtrlV,
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct HeldModifiers {
    lwin: bool,
    rwin: bool,
    lctrl: bool,
    rctrl: bool,
    lalt: bool,
    ralt: bool,
    lshift: bool,
    rshift: bool,
}

impl HeldModifiers {
    fn sample() -> Self {
        let down = |vk: VIRTUAL_KEY| unsafe { GetAsyncKeyState(vk.0 as i32) < 0 };
        Self {
            lwin: down(VK_LWIN),
            rwin: down(VK_RWIN),
            lctrl: down(VK_LCONTROL),
            rctrl: down(VK_RCONTROL),
            lalt: down(VK_LMENU),
            ralt: down(VK_RMENU),
            lshift: down(VK_LSHIFT),
            rshift: down(VK_RSHIFT),
        }
    }

    fn any(self) -> bool {
        self.lwin
            || self.rwin
            || self.lctrl
            || self.rctrl
            || self.lalt
            || self.ralt
            || self.lshift
            || self.rshift
    }
}

fn is_same_target_window(target_hwnd: HWND, expected_pid: u32) -> bool {
    let mut pid = 0;
    !target_hwnd.0.is_null()
        && expected_pid != 0
        && unsafe { GetWindowThreadProcessId(target_hwnd, Some(&mut pid)) } != 0
        && pid == expected_pid
}

fn is_target_foreground(target_hwnd: HWND) -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == target_hwnd {
        return true;
    }
    if fg.0.is_null() {
        return false;
    }
    let fg_root_owner = unsafe { GetAncestor(fg, GA_ROOTOWNER) };
    let target_root_owner = unsafe { GetAncestor(target_hwnd, GA_ROOTOWNER) };
    if !target_root_owner.0.is_null() && fg_root_owner == target_root_owner {
        return true;
    }
    let fg_root = unsafe { GetAncestor(fg, GA_ROOT) };
    let target_root = unsafe { GetAncestor(target_hwnd, GA_ROOT) };
    !target_root.0.is_null() && fg_root == target_root
}

/// Synchronize with the target HWND's Win32 message queue via a bounded `WM_NULL` round-trip.
/// Ensures pending `WM_ACTIVATE` / `WM_SETFOCUS` / `WM_KEYDOWN` messages have been pumped.
pub fn sync_target_message_queue(target_hwnd: HWND, timeout_ms: u32) {
    if target_hwnd.0.is_null() {
        return;
    }
    let mut result = 0usize;
    unsafe {
        let _ = SendMessageTimeoutW(
            target_hwnd,
            WM_NULL,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            timeout_ms,
            Some(&mut result),
        );
    }
}

/// Reliably bring `target_hwnd` back to the foreground even when called from a
/// background thread after hiding or while pinning the popup window.
fn force_foreground_window(target_hwnd: HWND) {
    unsafe {
        if IsIconic(target_hwnd).as_bool() {
            let _ = ShowWindow(target_hwnd, SW_RESTORE);
        }
        let fg = GetForegroundWindow();
        let our_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };
        let target_tid = GetWindowThreadProcessId(target_hwnd, None);

        let att_fg = fg_tid != 0
            && fg_tid != our_tid
            && AttachThreadInput(our_tid, fg_tid, true).as_bool();
        let att_target = target_tid != 0
            && target_tid != our_tid
            && target_tid != fg_tid
            && AttachThreadInput(our_tid, target_tid, true).as_bool();

        let _ = BringWindowToTop(target_hwnd);
        let _ = SetForegroundWindow(target_hwnd);

        if att_target {
            let _ = AttachThreadInput(our_tid, target_tid, false);
        }
        if att_fg {
            let _ = AttachThreadInput(our_tid, fg_tid, false);
        }
    }
}

/// Restore focus to `target` ONLY if it is not already foreground (zero-disruption fast path
/// when `WS_EX_NOACTIVATE` preserved focus!), settle any conflicting held modifier keys,
/// and synthesize the paste chord with hardware scan codes.
///
/// If `target` runs elevated while `rust-clip` is standard privilege (UIPI boundary),
/// returns `PasteOutcome::CopiedOnlyElevatedTarget` cleanly instead of failing silently.
pub fn restore_focus_and_paste(
    target: &WindowSnapshot,
    chord_override: Option<PasteKeyChord>,
) -> Result<PasteOutcome> {
    if target.is_elevated && !is_current_process_elevated() {
        return Ok(PasteOutcome::CopiedOnlyElevatedTarget {
            process_name: target.process_name.clone(),
        });
    }

    let target_hwnd = HWND(target.hwnd_raw as *mut _);
    if !is_same_target_window(target_hwnd, target.pid) {
        return Ok(PasteOutcome::ClipboardWriteOnly);
    }

    let profile = classify_target_app(&target.process_name, &target.window_class);
    let already_foreground = is_target_foreground(target_hwnd);

    if !already_foreground {
        force_foreground_window(target_hwnd);
        let deadline = Instant::now() + Duration::from_millis(350);
        let retry_1 = Instant::now() + Duration::from_millis(90);
        let retry_2 = Instant::now() + Duration::from_millis(190);
        let mut retries = 0u8;
        while !is_target_foreground(target_hwnd) {
            let now = Instant::now();
            if now >= deadline {
                return Ok(PasteOutcome::ClipboardWriteOnly);
            }
            if (retries == 0 && now >= retry_1) || (retries == 1 && now >= retry_2) {
                retries += 1;
                force_foreground_window(target_hwnd);
            }
            thread::sleep(Duration::from_millis(5));
        }
        // Let target window's UI thread process WM_ACTIVATE / WM_SETFOCUS before Ctrl+V!
        sync_target_message_queue(target_hwnd, 120);
        if profile.focus_restore_settle_ms > 0 {
            thread::sleep(Duration::from_millis(profile.focus_restore_settle_ms));
        }
    }

    // Give physically tapped hotkeys (e.g. Win+V / Enter) a short window to release naturally,
    // without delaying at all when no modifiers are held, and never abandoning the paste if
    // the user keeps holding Ctrl+Shift+Alt during rapid sequential pasting!
    let held = wait_modifiers_or_sample(Duration::from_millis(120));
    if !already_foreground || held.any() {
        thread::sleep(Duration::from_millis(8));
    }

    // SendInput targets the current foreground, never paste into a switched window.
    if !is_same_target_window(target_hwnd, target.pid) || !is_target_foreground(target_hwnd) {
        return Ok(PasteOutcome::ClipboardWriteOnly);
    }

    let chord = chord_override.unwrap_or(profile.default_chord);
    send_paste_chord_with_held(chord, held)?;

    Ok(PasteOutcome::Pasted {
        chord,
        focus_restored: true,
    })
}

/// Send a follow-up paste chord in a multi-phase paste ONLY while `target` remains foreground.
/// Never forcibly steals focus back if the user switched windows mid-paste.
pub fn paste_to_current_foreground(
    target: &WindowSnapshot,
    chord_override: Option<PasteKeyChord>,
) -> Result<PasteOutcome> {
    if target.is_elevated && !is_current_process_elevated() {
        return Ok(PasteOutcome::CopiedOnlyElevatedTarget {
            process_name: target.process_name.clone(),
        });
    }
    let target_hwnd = HWND(target.hwnd_raw as *mut _);
    if !is_same_target_window(target_hwnd, target.pid) || !is_target_foreground(target_hwnd) {
        return Ok(PasteOutcome::ClipboardWriteOnly);
    }
    let profile = classify_target_app(&target.process_name, &target.window_class);
    let held = HeldModifiers::sample();
    let chord = chord_override.unwrap_or(profile.default_chord);
    send_paste_chord_with_held(chord, held)?;
    Ok(PasteOutcome::Pasted {
        chord,
        focus_restored: true,
    })
}

fn wait_modifiers_or_sample(timeout: Duration) -> HeldModifiers {
    let first = HeldModifiers::sample();
    if !first.any() {
        return first;
    }
    let deadline = Instant::now() + timeout;
    loop {
        let held = HeldModifiers::sample();
        if !held.any() || Instant::now() >= deadline {
            return held;
        }
        thread::sleep(Duration::from_millis(8));
    }
}

/// Build the exact `SendInput` stages:
/// 1) `pre_release`: release any currently held modifiers that conflict with `chord`
///    (masking `Win`/`Alt` with `VK_NONAME` so neither the Start Menu nor app menu bars pop).
/// 2) `chord_down`: explicitly press the chord's modifiers (`VK_LCONTROL`/`VK_LSHIFT`) and
///    paste key (`VK_V`/`VK_INSERT`) with hardware scan codes so even if the user releases
///    a physical modifier on the exact millisecond of injection, raw `'v'` is NEVER typed!
/// 3) `chord_up`: release the paste key and modifiers cleanly (leaving zero stuck keys;
///    our `WH_KEYBOARD_LL` hook ignores `RUST_CLIP_INPUT_TAG` so physical rapid-sequential
///    `Ctrl+Shift+Alt` holds remain intact).
fn build_paste_stages(
    chord: PasteKeyChord,
    held: HeldModifiers,
) -> (Vec<INPUT>, Vec<INPUT>, Vec<INPUT>) {
    let mut pre = Vec::new();
    let needs_ctrl = matches!(chord, PasteKeyChord::CtrlV | PasteKeyChord::CtrlShiftV);
    let needs_shift = matches!(
        chord,
        PasteKeyChord::CtrlShiftV | PasteKeyChord::ShiftInsert
    );

    let release_win = held.lwin || held.rwin;
    let release_alt = held.lalt || held.ralt;
    let release_shift = !needs_shift && (held.lshift || held.rshift);
    let release_ctrl = !needs_ctrl && (held.lctrl || held.rctrl);

    if release_win || release_alt {
        // Mask bare Win/Alt keyup so Windows Start Menu / Win32 menu bars never activate.
        pre.push(key_input(VK_NONAME, false, false));
        pre.push(key_input(VK_NONAME, true, false));
    }
    if held.lwin {
        pre.push(key_input(VK_LWIN, true, true));
    }
    if held.rwin {
        pre.push(key_input(VK_RWIN, true, true));
    }
    if held.lalt {
        pre.push(key_input(VK_LMENU, true, false));
    }
    if held.ralt {
        pre.push(key_input(VK_RMENU, true, true));
    }
    if release_shift {
        if held.lshift {
            pre.push(key_input(VK_LSHIFT, true, false));
        }
        if held.rshift {
            pre.push(key_input(VK_RSHIFT, true, false));
        }
    }
    if release_ctrl {
        if held.lctrl {
            pre.push(key_input(VK_LCONTROL, true, false));
        }
        if held.rctrl {
            pre.push(key_input(VK_RCONTROL, true, true));
        }
    }

    let (down, up) = match chord {
        PasteKeyChord::CtrlV => (
            vec![
                key_input(VK_LCONTROL, false, false),
                key_input(VIRTUAL_KEY(VK_V), false, false),
            ],
            vec![
                key_input(VIRTUAL_KEY(VK_V), true, false),
                key_input(VK_LCONTROL, true, false),
            ],
        ),
        PasteKeyChord::CtrlShiftV => (
            vec![
                key_input(VK_LCONTROL, false, false),
                key_input(VK_LSHIFT, false, false),
                key_input(VIRTUAL_KEY(VK_V), false, false),
            ],
            vec![
                key_input(VIRTUAL_KEY(VK_V), true, false),
                key_input(VK_LSHIFT, true, false),
                key_input(VK_LCONTROL, true, false),
            ],
        ),
        PasteKeyChord::ShiftInsert => (
            vec![
                key_input(VK_LSHIFT, false, false),
                key_input(VK_INSERT, false, true),
            ],
            vec![
                key_input(VK_INSERT, true, true),
                key_input(VK_LSHIFT, true, false),
            ],
        ),
    };
    (pre, down, up)
}

fn send_paste_chord_with_held(chord: PasteKeyChord, held: HeldModifiers) -> Result<()> {
    let (pre, down, up) = build_paste_stages(chord, held);
    if !pre.is_empty() {
        dispatch_inputs(&pre)?;
        thread::sleep(Duration::from_millis(12));
    }
    dispatch_inputs(&down)?;
    // Small hold gap ensures Chromium/Electron/Qt see the modifier state before keyup.
    thread::sleep(Duration::from_millis(12));
    dispatch_inputs(&up)
}

pub fn send_paste_chord(chord: PasteKeyChord) -> Result<()> {
    send_paste_chord_with_held(chord, HeldModifiers::default())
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

fn key_input(vk: VIRTUAL_KEY, key_up: bool, extended: bool) -> INPUT {
    let mut flags = Default::default();
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    let scan = if vk == VK_NONAME {
        0
    } else {
        unsafe { MapVirtualKeyW(vk.0 as u32, MAPVK_VK_TO_VSC) as u16 }
    };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: RUST_CLIP_INPUT_TAG,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_target_does_not_receive_input() {
        let target = WindowSnapshot {
            hwnd_raw: 0,
            pid: 0,
            process_name: String::new(),
            window_class: String::new(),
            window_title: String::new(),
            is_elevated: false,
        };
        assert_eq!(
            restore_focus_and_paste(&target, None).unwrap(),
            PasteOutcome::ClipboardWriteOnly
        );
        assert_eq!(
            paste_to_current_foreground(&target, None).unwrap(),
            PasteOutcome::ClipboardWriteOnly
        );
    }

    #[test]
    fn terminal_chord_detection() {
        assert_eq!(
            select_paste_chord("WindowsTerminal.exe", "CASCADIA_HOSTING_WINDOW_CLASS"),
            PasteKeyChord::CtrlShiftV
        );
        assert_eq!(
            select_paste_chord("cmd.exe", "ConsoleWindowClass"),
            PasteKeyChord::ShiftInsert
        );
        assert_eq!(
            select_paste_chord("Code.exe", "Chrome_WidgetWin_1"),
            PasteKeyChord::CtrlV
        );
    }

    #[test]
    fn app_profile_classification_covers_all_target_families() {
        let edge = classify_target_app("msedge.exe", "Chrome_WidgetWin_1");
        assert_eq!(edge.kind, TargetAppKind::ChromiumBrowser);
        assert!(edge.single_image_file_as_bitmap);
        assert!(edge.attachment_tray_composer);

        let antigravity = classify_target_app("Antigravity.exe", "Chrome_WidgetWin_1");
        assert_eq!(antigravity.kind, TargetAppKind::ElectronAiOrIde);
        assert!(antigravity.attachment_tray_composer);

        let codex = classify_target_app("ChatGPT.exe", "Chrome_WidgetWin_1");
        assert_eq!(codex.kind, TargetAppKind::ElectronAiOrIde);

        let wechat4 = classify_target_app("Weixin.exe", "Qt51514QWindowIcon");
        assert_eq!(wechat4.kind, TargetAppKind::WeChat);
        assert!(wechat4.single_image_file_as_bitmap);

        let qq = classify_target_app("QQ.exe", "Chrome_WidgetWin_1");
        assert_eq!(qq.kind, TargetAppKind::Qq);
        assert!(qq.single_image_file_as_bitmap);

        let explorer = classify_target_app("explorer.exe", "CabinetWClass");
        assert_eq!(explorer.kind, TargetAppKind::FileManager);
        assert!(!explorer.single_image_file_as_bitmap);
        assert_eq!(explorer.multi_image_strategy, MultiImageStrategy::HdropBatch);
    }

    #[test]
    fn held_sequential_hotkey_modifiers_are_cleared_and_bracketed_with_scan_codes() {
        let held = HeldModifiers {
            lctrl: true,
            lshift: true,
            lalt: true,
            ..Default::default()
        };
        let (pre, down, up) = build_paste_stages(PasteKeyChord::CtrlV, held);
        // Must mask Alt with VK_NONAME and release Alt & Shift.
        let extract = |list: &[INPUT]| -> Vec<(u16, bool)> {
            list.iter()
                .map(|inp| unsafe {
                    (
                        inp.Anonymous.ki.wVk.0,
                        inp.Anonymous.ki.dwFlags.contains(KEYEVENTF_KEYUP),
                    )
                })
                .collect()
        };
        assert_eq!(
            extract(&pre),
            vec![
                (VK_NONAME.0, false),
                (VK_NONAME.0, true),
                (VK_LMENU.0, true),
                (VK_LSHIFT.0, true),
            ]
        );
        // Explicitly bracket LCONTROL + V down/up so releasing physical Ctrl mid-injection
        // never leaks a literal 'v' character.
        assert_eq!(
            extract(&down),
            vec![(VK_LCONTROL.0, false), (VK_V, false)]
        );
        assert_eq!(extract(&up), vec![(VK_V, true), (VK_LCONTROL.0, true)]);
        // Verify hardware scan codes are populated for real keys (and zero for VK_NONAME).
        unsafe {
            assert_eq!(pre[0].Anonymous.ki.wScan, 0);
            assert_ne!(down[0].Anonymous.ki.wScan, 0);
            assert_ne!(down[1].Anonymous.ki.wScan, 0);
        }
    }

    #[test]
    fn win_key_held_from_win_v_is_masked_and_released_before_paste() {
        let held = HeldModifiers {
            lwin: true,
            ..Default::default()
        };
        let (pre, down, up) = build_paste_stages(PasteKeyChord::CtrlV, held);
        let pre_vks: Vec<(u16, bool)> = pre
            .iter()
            .map(|inp| unsafe {
                (
                    inp.Anonymous.ki.wVk.0,
                    inp.Anonymous.ki.dwFlags.contains(KEYEVENTF_KEYUP),
                )
            })
            .collect();
        assert_eq!(
            pre_vks,
            vec![
                (VK_NONAME.0, false),
                (VK_NONAME.0, true),
                (VK_LWIN.0, true),
            ]
        );
        assert_eq!(down.len(), 2);
        assert_eq!(up.len(), 2);
    }
}
