use crate::error::{Result, Win32Error};
use crate::types::{HotkeyEvent, RUST_CLIP_INPUT_TAG};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
    VIRTUAL_KEY, VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU, VK_NONAME,
    VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HHOOK, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT,
    PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_QUIT, WM_RBUTTONDOWN,
    WM_SYSKEYDOWN, WM_SYSKEYUP, WM_XBUTTONDOWN,
};

const VK_V: u32 = 0x56;

static INTERCEPT_WIN_V: AtomicBool = AtomicBool::new(true);
static SEQUENTIAL_PASTE_ARMED: AtomicBool = AtomicBool::new(false);
static LWIN_DOWN: AtomicBool = AtomicBool::new(false);
static RWIN_DOWN: AtomicBool = AtomicBool::new(false);
static CTRL_DOWN: AtomicBool = AtomicBool::new(false);
static ALT_DOWN: AtomicBool = AtomicBool::new(false);
static SHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static V_SUPPRESSED: AtomicBool = AtomicBool::new(false);
static STACK_V_SUPPRESSED: AtomicBool = AtomicBool::new(false);

// Outside-click light-dismiss watch (armed ONLY while popup is visible & unpinned).
static OUTSIDE_CLICK_ARMED: AtomicBool = AtomicBool::new(false);
static POPUP_LEFT: AtomicI32 = AtomicI32::new(0);
static POPUP_TOP: AtomicI32 = AtomicI32::new(0);
static POPUP_RIGHT: AtomicI32 = AtomicI32::new(0);
static POPUP_BOTTOM: AtomicI32 = AtomicI32::new(0);

static HOOK_TX: OnceLock<Sender<InternalHookSignal>> = OnceLock::new();

#[derive(Debug, Clone, Copy)]
enum InternalHookSignal {
    WinVTriggered,
    PasteStackPop,
    OutsideClickDismiss,
}

/// Arm or disarm the global `Ctrl+Shift+Alt+V` sequential-paste hotkey.
/// Released (`false`) during normal use and only armed while the user has
/// explicitly queued selected items for sequential paste.
pub fn set_sequential_paste_armed(armed: bool) {
    SEQUENTIAL_PASTE_ARMED.store(armed, Ordering::Release);
    if !armed {
        STACK_V_SUPPRESSED.store(false, Ordering::Release);
    }
}

pub fn is_sequential_paste_armed() -> bool {
    SEQUENTIAL_PASTE_ARMED.load(Ordering::Acquire)
}

/// Arm or disarm outside-click dismissal.
/// Call `set_outside_click_watch(true, rect)` when the popup opens (unpinned)
/// and `set_outside_click_watch(false, None)` when hidden or pinned.
pub fn set_outside_click_watch(armed: bool, rect: Option<(i32, i32, i32, i32)>) {
    if let Some((l, t, r, b)) = rect {
        POPUP_LEFT.store(l, Ordering::Release);
        POPUP_TOP.store(t, Ordering::Release);
        POPUP_RIGHT.store(r, Ordering::Release);
        POPUP_BOTTOM.store(b, Ordering::Release);
    }
    OUTSIDE_CLICK_ARMED.store(armed, Ordering::Release);
}

/// Guard handle for the dedicated `WH_KEYBOARD_LL` + `WH_MOUSE_LL` listener thread.
pub struct HotkeyHook {
    thread_id: u32,
    join_handle: Option<JoinHandle<()>>,
    _dispatcher_handle: Option<JoinHandle<()>>,
    rx: Receiver<HotkeyEvent>,
}

impl HotkeyHook {
    /// Start the dedicated zero-lock `WH_KEYBOARD_LL` + `WH_MOUSE_LL` message-loop thread.
    pub fn start(intercept_win_v: bool) -> Result<Self> {
        INTERCEPT_WIN_V.store(intercept_win_v, Ordering::Release);
        SEQUENTIAL_PASTE_ARMED.store(false, Ordering::Release);
        OUTSIDE_CLICK_ARMED.store(false, Ordering::Release);
        reset_modifier_state();

        let (internal_tx, internal_rx) = bounded::<InternalHookSignal>(64);
        let (public_tx, public_rx) = bounded::<HotkeyEvent>(64);

        let _ = HOOK_TX.set(internal_tx);

        // Off-hook dispatcher thread: breaks Win Start Menu chord safely OUTSIDE hook callback!
        let dispatcher_handle = thread::Builder::new()
            .name("rust-clip-hotkey-dispatch".into())
            .spawn(move || {
                while let Ok(sig) = internal_rx.recv() {
                    match sig {
                        InternalHookSignal::WinVTriggered => {
                            suppress_start_menu_chord();
                            let _ = public_tx.try_send(HotkeyEvent::TogglePopup);
                        }
                        InternalHookSignal::PasteStackPop => {
                            let _ = public_tx.try_send(HotkeyEvent::PasteStackPop);
                        }
                        InternalHookSignal::OutsideClickDismiss => {
                            let _ = public_tx.try_send(HotkeyEvent::OutsideClickDismiss);
                        }
                    }
                }
            })
            .map_err(|e| Win32Error::HookFailed(format!("dispatcher spawn failed: {e}")))?;

        let (ready_tx, ready_rx) = bounded::<std::result::Result<u32, String>>(1);

        let join_handle = thread::Builder::new()
            .name("rust-clip-ll-input-hooks".into())
            .spawn(move || unsafe {
                let tid = GetCurrentThreadId();
                let hmod = GetModuleHandleW(None).ok().map(Into::into);
                let kb_hook =
                    match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0) {
                        Ok(h) => h,
                        Err(e) => {
                            let _ =
                                ready_tx.send(Err(format!("SetWindowsHookExW(KB) failed: {e}")));
                            return;
                        }
                    };
                let mouse_hook = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), hmod, 0).ok();

                let _ = ready_tx.send(Ok(tid));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = UnhookWindowsHookEx(kb_hook);
                if let Some(mh) = mouse_hook {
                    let _ = UnhookWindowsHookEx(mh);
                }
            })
            .map_err(|e| Win32Error::HookFailed(format!("hook thread spawn failed: {e}")))?;

        let thread_id = ready_rx
            .recv()
            .map_err(|_| Win32Error::HookFailed("hook thread exited prematurely".into()))?
            .map_err(Win32Error::HookFailed)?;

        Ok(Self {
            thread_id,
            join_handle: Some(join_handle),
            _dispatcher_handle: Some(dispatcher_handle),
            rx: public_rx,
        })
    }

    pub fn receiver(&self) -> &Receiver<HotkeyEvent> {
        &self.rx
    }

    pub fn set_intercept_win_v(&self, enabled: bool) {
        INTERCEPT_WIN_V.store(enabled, Ordering::Release);
        if !enabled {
            V_SUPPRESSED.store(false, Ordering::Release);
        }
    }

    pub fn is_intercepting_win_v(&self) -> bool {
        INTERCEPT_WIN_V.load(Ordering::Acquire)
    }
}

impl Drop for HotkeyHook {
    fn drop(&mut self) {
        OUTSIDE_CLICK_ARMED.store(false, Ordering::Release);
        SEQUENTIAL_PASTE_ARMED.store(false, Ordering::Release);
        static DROPPED_TID: AtomicU32 = AtomicU32::new(0);
        DROPPED_TID.store(self.thread_id, Ordering::Relaxed);
        unsafe {
            let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

fn reset_modifier_state() {
    LWIN_DOWN.store(false, Ordering::Release);
    RWIN_DOWN.store(false, Ordering::Release);
    CTRL_DOWN.store(false, Ordering::Release);
    ALT_DOWN.store(false, Ordering::Release);
    SHIFT_DOWN.store(false, Ordering::Release);
    V_SUPPRESSED.store(false, Ordering::Release);
    STACK_V_SUPPRESSED.store(false, Ordering::Release);
}

fn suppress_start_menu_chord() {
    let inputs = [
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_NONAME.0),
                    wScan: 0,
                    dwFlags: Default::default(),
                    time: 0,
                    dwExtraInfo: RUST_CLIP_INPUT_TAG,
                },
            },
        },
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: VIRTUAL_KEY(VK_NONAME.0),
                    wScan: 0,
                    dwFlags: KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: RUST_CLIP_INPUT_TAG,
                },
            },
        },
    ];
    unsafe {
        let _ = SendInput(&inputs, std::mem::size_of::<INPUT>() as i32);
    }
}

fn outside_popup((l, t, r, b): (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    r > l && b > t && (!(l..r).contains(&x) || !(t..b).contains(&y))
}

/// Check only pointer-down events while an unpinned popup is visible.
/// Pass-through only (NEVER blocks or swallows user clicks).
unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 && OUTSIDE_CLICK_ARMED.load(Ordering::Acquire) {
        let msg = wparam.0 as u32;
        if msg == WM_LBUTTONDOWN
            || msg == WM_RBUTTONDOWN
            || msg == WM_MBUTTONDOWN
            || msg == WM_XBUTTONDOWN
        {
            let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            let x = ms.pt.x;
            let y = ms.pt.y;
            let l = POPUP_LEFT.load(Ordering::Relaxed);
            let t = POPUP_TOP.load(Ordering::Relaxed);
            let r = POPUP_RIGHT.load(Ordering::Relaxed);
            let b = POPUP_BOTTOM.load(Ordering::Relaxed);

            // If click landed strictly outside our popup window bounds -> dismiss immediately!
            if outside_popup((l, t, r, b), x, y) {
                if OUTSIDE_CLICK_ARMED.swap(false, Ordering::AcqRel) {
                    if let Some(tx) = HOOK_TX.get() {
                        let _ = tx.try_send(InternalHookSignal::OutsideClickDismiss);
                    }
                }
            }
        }
    }
    unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }
}

/// STRICT ZERO-LOCK, ZERO-ALLOCATION, ZERO-IO low-level keyboard hook callback.
unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code < 0 {
        return unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) };
    }

    let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };

    if kb.dwExtraInfo == RUST_CLIP_INPUT_TAG {
        return unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) };
    }

    let msg = wparam.0 as u32;
    let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
    let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
    let vk = kb.vkCode;

    if is_down || is_up {
        match vk {
            x if x == VK_LWIN.0 as u32 => {
                LWIN_DOWN.store(is_down, Ordering::Relaxed);
                if is_up {
                    V_SUPPRESSED.store(false, Ordering::Relaxed);
                }
            }
            x if x == VK_RWIN.0 as u32 => {
                RWIN_DOWN.store(is_down, Ordering::Relaxed);
                if is_up {
                    V_SUPPRESSED.store(false, Ordering::Relaxed);
                }
            }
            x if x == VK_LCONTROL.0 as u32
                || x == VK_RCONTROL.0 as u32
                || x == VK_CONTROL.0 as u32 =>
            {
                CTRL_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_LMENU.0 as u32 || x == VK_RMENU.0 as u32 || x == VK_MENU.0 as u32 => {
                ALT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_LSHIFT.0 as u32 || x == VK_RSHIFT.0 as u32 || x == VK_SHIFT.0 as u32 => {
                SHIFT_DOWN.store(is_down, Ordering::Relaxed);
            }
            VK_V => {
                let win = LWIN_DOWN.load(Ordering::Relaxed)
                    || RWIN_DOWN.load(Ordering::Relaxed)
                    || unsafe {
                        GetAsyncKeyState(VK_LWIN.0 as i32) < 0
                            || GetAsyncKeyState(VK_RWIN.0 as i32) < 0
                    };
                let ctrl = unsafe {
                    GetAsyncKeyState(VK_CONTROL.0 as i32) < 0
                        || GetAsyncKeyState(VK_LCONTROL.0 as i32) < 0
                        || GetAsyncKeyState(VK_RCONTROL.0 as i32) < 0
                };
                let alt = unsafe {
                    GetAsyncKeyState(VK_MENU.0 as i32) < 0
                        || GetAsyncKeyState(VK_LMENU.0 as i32) < 0
                        || GetAsyncKeyState(VK_RMENU.0 as i32) < 0
                };
                let shift = unsafe {
                    GetAsyncKeyState(VK_SHIFT.0 as i32) < 0
                        || GetAsyncKeyState(VK_LSHIFT.0 as i32) < 0
                        || GetAsyncKeyState(VK_RSHIFT.0 as i32) < 0
                };

                // 1) Win + V -> Toggle RustClip popup
                if is_down
                    && INTERCEPT_WIN_V.load(Ordering::Relaxed)
                    && win
                    && !ctrl
                    && !alt
                    && !shift
                {
                    if !V_SUPPRESSED.swap(true, Ordering::AcqRel) {
                        if let Some(tx) = HOOK_TX.get() {
                            let _ = tx.try_send(InternalHookSignal::WinVTriggered);
                        }
                    }
                    return LRESULT(1);
                }
                if is_up && V_SUPPRESSED.swap(false, Ordering::AcqRel) {
                    return LRESULT(1);
                }

                // 2) Ctrl + Shift + Alt + V -> Pop next item ONLY when user started sequential paste.
                // Also consult physical hook flags (CTRL_DOWN/ALT_DOWN/SHIFT_DOWN) so holding
                // Ctrl+Shift+Alt while tapping V repeatedly keeps working even after paste.rs
                // synthetically releases Shift/Alt for each clean Ctrl+V injection.
                if SEQUENTIAL_PASTE_ARMED.load(Ordering::Acquire) {
                    let seq_ctrl = ctrl || CTRL_DOWN.load(Ordering::Relaxed);
                    let seq_alt = alt || ALT_DOWN.load(Ordering::Relaxed);
                    let seq_shift = shift || SHIFT_DOWN.load(Ordering::Relaxed);
                    if is_down && !win && seq_ctrl && seq_alt && seq_shift {
                        if !STACK_V_SUPPRESSED.swap(true, Ordering::AcqRel) {
                            if let Some(tx) = HOOK_TX.get() {
                                let _ = tx.try_send(InternalHookSignal::PasteStackPop);
                            }
                        }
                        return LRESULT(1);
                    }
                    if is_up && STACK_V_SUPPRESSED.swap(false, Ordering::AcqRel) {
                        return LRESULT(1);
                    }
                } else if is_up && STACK_V_SUPPRESSED.swap(false, Ordering::AcqRel) {
                    return LRESULT(1);
                }
            }
            _ => {}
        }
    }

    unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }
}

#[cfg(test)]
mod popup_tests {
    use super::outside_popup;

    #[test]
    fn click_bounds_are_half_open_and_handle_negative_monitors() {
        let rect = (-408, -100, 0, 496);
        for (x, y) in [(-408, -100), (-1, 495), (-20, 0)] {
            assert!(!outside_popup(rect, x, y));
        }
        for (x, y) in [(-409, 0), (-1, -101), (0, 0), (-100, 496)] {
            assert!(outside_popup(rect, x, y));
        }
        assert!(!outside_popup((0, 0, 0, 0), 1, 1));
    }

    #[test]
    fn sequential_paste_hotkey_defaults_disarmed_and_toggles() {
        super::set_sequential_paste_armed(false);
        assert!(!super::is_sequential_paste_armed());
        super::set_sequential_paste_armed(true);
        assert!(super::is_sequential_paste_armed());
        super::set_sequential_paste_armed(false);
        assert!(!super::is_sequential_paste_armed());
    }
}
