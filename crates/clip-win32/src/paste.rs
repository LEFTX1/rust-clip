use crate::error::{Result, Win32Error};
use crate::process::is_current_process_elevated;
use crate::types::{PasteKeyChord, PasteOutcome, RUST_CLIP_INPUT_TAG, WindowSnapshot};
use std::thread;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_INSERT, VK_LCONTROL, VK_LMENU,
    VK_LSHIFT, VK_LWIN, VK_NONAME, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GA_ROOTOWNER, GetAncestor, GetForegroundWindow, GetWindowThreadProcessId,
    IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindow,
};

const VK_V: u16 = 0x56;

/// Trait abstraction for paste delivery so an optional future elevated UIPI Helper
/// can be plugged in seamlessly without changing core/UI code.
pub trait PasteDriver: Send + Sync {
    fn restore_and_paste(
        &self,
        target: &WindowSnapshot,
        chord_override: Option<PasteKeyChord>,
    ) -> Result<PasteOutcome>;

    fn can_start_image_paste(&self, _target: &WindowSnapshot) -> bool {
        true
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

    fn can_start_image_paste(&self, target: &WindowSnapshot) -> bool {
        let hwnd = unsafe { GetForegroundWindow() };
        let mut pid = 0;
        if hwnd.0.is_null() || unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) } == 0 {
            return false;
        }
        pid == std::process::id() || (pid == target.pid && hwnd.0 as isize == target.hwnd_raw)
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

fn is_target_foreground(target_hwnd: HWND) -> bool {
    let fg = unsafe { GetForegroundWindow() };
    if fg == target_hwnd {
        return true;
    }
    if fg.0.is_null() {
        return false;
    }
    let fg_root = unsafe { GetAncestor(fg, GA_ROOTOWNER) };
    let target_root = unsafe { GetAncestor(target_hwnd, GA_ROOTOWNER) };
    !target_root.0.is_null() && fg_root == target_root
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

/// Restore focus to `target`, settle any conflicting held modifier keys (such as `Win`
/// or `Ctrl+Shift+Alt` during rapid sequential paste), and synthesize the paste chord.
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
    // The target may have closed or its HWND may have been reused since Win+V.
    let same_target = || {
        let mut pid = 0;
        !target_hwnd.0.is_null()
            && target.pid != 0
            && unsafe { GetWindowThreadProcessId(target_hwnd, Some(&mut pid)) } != 0
            && pid == target.pid
    };
    if !same_target() {
        return Ok(PasteOutcome::ClipboardWriteOnly);
    }

    if !is_target_foreground(target_hwnd) {
        force_foreground_window(target_hwnd);
        let deadline = Instant::now() + Duration::from_millis(260);
        let retry_at = Instant::now() + Duration::from_millis(80);
        let mut retried = false;
        while !is_target_foreground(target_hwnd) {
            let now = Instant::now();
            if now >= deadline {
                return Ok(PasteOutcome::ClipboardWriteOnly);
            }
            if !retried && now >= retry_at {
                retried = true;
                force_foreground_window(target_hwnd);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    // Give physically tapped hotkeys a brief window to release naturally, but NEVER
    // silently abandon the paste if the user keeps holding Ctrl+Shift+Alt during
    // rapid sequential pasting!
    let held = wait_modifiers_or_sample(Duration::from_millis(140));
    thread::sleep(Duration::from_millis(12));
    // SendInput targets the current foreground, not a specific HWND.
    if !same_target() || !is_target_foreground(target_hwnd) {
        return Ok(PasteOutcome::ClipboardWriteOnly);
    }

    let chord = chord_override
        .unwrap_or_else(|| select_paste_chord(&target.process_name, &target.window_class));
    send_paste_chord_with_held(chord, held)?;

    Ok(PasteOutcome::Pasted {
        chord,
        focus_restored: true,
    })
}

fn wait_modifiers_or_sample(timeout: Duration) -> HeldModifiers {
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
/// 2) `chord_inputs`: press only missing chord modifiers, tap the paste key, and release only
///    modifiers we pressed (leaving any modifier still physically held by the user intact).
fn build_paste_stages(chord: PasteKeyChord, held: HeldModifiers) -> (Vec<INPUT>, Vec<INPUT>) {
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
            pre.push(key_input(VK_RSHIFT, true, true));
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

    let ctrl_already_down = held.lctrl || held.rctrl;
    let shift_already_down = held.lshift || held.rshift;
    let mut seq = Vec::with_capacity(6);
    match chord {
        PasteKeyChord::CtrlV => {
            if !ctrl_already_down {
                seq.push(key_input(VK_CONTROL, false, false));
            }
            seq.push(key_input(VIRTUAL_KEY(VK_V), false, false));
            seq.push(key_input(VIRTUAL_KEY(VK_V), true, false));
            if !ctrl_already_down {
                seq.push(key_input(VK_CONTROL, true, false));
            }
        }
        PasteKeyChord::CtrlShiftV => {
            if !ctrl_already_down {
                seq.push(key_input(VK_CONTROL, false, false));
            }
            if !shift_already_down {
                seq.push(key_input(VK_SHIFT, false, false));
            }
            seq.push(key_input(VIRTUAL_KEY(VK_V), false, false));
            seq.push(key_input(VIRTUAL_KEY(VK_V), true, false));
            if !shift_already_down {
                seq.push(key_input(VK_SHIFT, true, false));
            }
            if !ctrl_already_down {
                seq.push(key_input(VK_CONTROL, true, false));
            }
        }
        PasteKeyChord::ShiftInsert => {
            if !shift_already_down {
                seq.push(key_input(VK_SHIFT, false, false));
            }
            seq.push(key_input(VK_INSERT, false, true));
            seq.push(key_input(VK_INSERT, true, true));
            if !shift_already_down {
                seq.push(key_input(VK_SHIFT, true, false));
            }
        }
    }
    (pre, seq)
}

fn send_paste_chord_with_held(chord: PasteKeyChord, held: HeldModifiers) -> Result<()> {
    let (pre, seq) = build_paste_stages(chord, held);
    if !pre.is_empty() {
        dispatch_inputs(&pre)?;
        thread::sleep(Duration::from_millis(12));
    }
    dispatch_inputs(&seq)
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
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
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
    fn held_sequential_hotkey_modifiers_are_cleared_before_ctrl_v() {
        let held = HeldModifiers {
            lctrl: true,
            lshift: true,
            lalt: true,
            ..Default::default()
        };
        let (pre, seq) = build_paste_stages(PasteKeyChord::CtrlV, held);
        // Must mask Alt with VK_NONAME, release Alt & Shift, and NOT release held Ctrl.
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
                (VK_LMENU.0, true),
                (VK_LSHIFT.0, true),
            ]
        );
        // Because Ctrl is already held, only tap V without releasing Ctrl.
        let seq_vks: Vec<(u16, bool)> = seq
            .iter()
            .map(|inp| unsafe {
                (
                    inp.Anonymous.ki.wVk.0,
                    inp.Anonymous.ki.dwFlags.contains(KEYEVENTF_KEYUP),
                )
            })
            .collect();
        assert_eq!(seq_vks, vec![(VK_V, false), (VK_V, true)]);
    }
}
