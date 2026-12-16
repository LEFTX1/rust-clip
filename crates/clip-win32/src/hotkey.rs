use crate::error::{Result, Win32Error};
use crate::types::{HotkeyEvent, RUST_CLIP_INPUT_TAG};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput,
    VIRTUAL_KEY, VK_CONTROL, VK_DELETE, VK_DOWN, VK_ESCAPE, VK_LCONTROL, VK_LMENU, VK_LSHIFT,
    VK_LWIN, VK_MENU, VK_NONAME, VK_RCONTROL, VK_RETURN, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SHIFT,
    VK_SPACE, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HHOOK, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT,
    PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEHWHEEL,
    WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_XBUTTONDOWN,
};

const VK_C: u32 = 0x43;
const VK_F: u32 = 0x46;
const VK_L: u32 = 0x4C;
const VK_M: u32 = 0x4D;
const VK_P: u32 = 0x50;
const VK_S: u32 = 0x53;
const VK_V: u32 = 0x56;
const VK_1: u32 = 0x31;
const VK_9: u32 = 0x39;

static INTERCEPT_WIN_V: AtomicBool = AtomicBool::new(true);
static SEQUENTIAL_PASTE_ARMED: AtomicBool = AtomicBool::new(false);
static POPUP_KEY_CAPTURE_ARMED: AtomicBool = AtomicBool::new(false);
static LWIN_DOWN: AtomicBool = AtomicBool::new(false);
static RWIN_DOWN: AtomicBool = AtomicBool::new(false);
static LCTRL_DOWN: AtomicBool = AtomicBool::new(false);
static RCTRL_DOWN: AtomicBool = AtomicBool::new(false);
static LALT_DOWN: AtomicBool = AtomicBool::new(false);
static RALT_DOWN: AtomicBool = AtomicBool::new(false);
static LSHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static RSHIFT_DOWN: AtomicBool = AtomicBool::new(false);
static CTRL_TAP_ARMED: AtomicBool = AtomicBool::new(false);
static V_SUPPRESSED: AtomicBool = AtomicBool::new(false);
static STACK_V_SUPPRESSED: AtomicBool = AtomicBool::new(false);

// Lock-free 256-bit virtual-key suppression bitmap so every key-down swallowed during
// non-activated popup navigation also swallows its matching key-up even if capture disarms first.
static SUPPRESSED_VKS: [AtomicU64; 4] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

// Outside-click light-dismiss watch (armed ONLY while popup is visible & unpinned).
static OUTSIDE_CLICK_ARMED: AtomicBool = AtomicBool::new(false);
static POPUP_LEFT: AtomicI32 = AtomicI32::new(0);
static POPUP_TOP: AtomicI32 = AtomicI32::new(0);
static POPUP_RIGHT: AtomicI32 = AtomicI32::new(0);
static POPUP_BOTTOM: AtomicI32 = AtomicI32::new(0);

static HOOK_TX: OnceLock<Sender<InternalHookSignal>> = OnceLock::new();
static POPUP_KEY_CHANNEL: OnceLock<(Sender<PopupKeyAction>, Receiver<PopupKeyAction>)> =
    OnceLock::new();

fn popup_key_channel() -> &'static (Sender<PopupKeyAction>, Receiver<PopupKeyAction>) {
    POPUP_KEY_CHANNEL.get_or_init(|| bounded::<PopupKeyAction>(64))
}

/// Modifier snapshot evaluated by `route_popup_key`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookModifiers {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub win: bool,
}

/// Navigation and command actions routed to RustClip while the popup is visible in
/// `WS_EX_NOACTIVATE` mode (without requiring Win32 foreground activation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupKeyAction {
    SelectNext,
    SelectPrev,
    PasteSelected,
    PasteSelectedPlain,
    DismissPopup,
    CtrlTap,
    ToggleMultiSelect,
    ToggleSearch,
    TogglePinSelected,
    CopySelectedOnly,
    ToggleWindowPin,
    SaveSelected,
    DeleteSelected,
    SpacePreview,
    QuickSlot(u8),
}

/// Routing decision for a key pressed while non-activated popup capture is armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupKeyRoute {
    pub action: PopupKeyAction,
    /// Whether holding the key down should emit repeated actions (e.g. Up/Down).
    pub repeatable: bool,
    /// Whether an `Alt+<key>` chord was swallowed and needs a `VK_NONAME` pulse so
    /// releasing `Alt` never activates the target window's menu bar.
    pub mask_alt_menu: bool,
}

/// Pure routing table for popup navigation keys while popup is visible and non-activated.
///
/// Only intercepts explicit RustClip navigation/command shortcuts; `Win+*`, `Alt+Tab`,
/// `Ctrl+Alt+*`, and arbitrary text keys always pass through untouched.
pub fn route_popup_key(vk: u32, mods: HookModifiers) -> Option<PopupKeyRoute> {
    if mods.win || (mods.ctrl && mods.alt) {
        return None;
    }

    if !mods.ctrl && !mods.alt && !mods.shift {
        let (action, repeatable) = match vk {
            x if x == VK_UP.0 as u32 => (PopupKeyAction::SelectPrev, true),
            x if x == VK_DOWN.0 as u32 => (PopupKeyAction::SelectNext, true),
            x if x == VK_RETURN.0 as u32 => (PopupKeyAction::PasteSelected, false),
            x if x == VK_ESCAPE.0 as u32 => (PopupKeyAction::DismissPopup, false),
            x if x == VK_DELETE.0 as u32 => (PopupKeyAction::DeleteSelected, false),
            x if x == VK_SPACE.0 as u32 => (PopupKeyAction::SpacePreview, false),
            VK_1..=VK_9 => (PopupKeyAction::QuickSlot((vk - 0x30) as u8), false),
            _ => return None,
        };
        return Some(PopupKeyRoute {
            action,
            repeatable,
            mask_alt_menu: false,
        });
    }

    if !mods.ctrl && !mods.alt && mods.shift && vk == VK_RETURN.0 as u32 {
        return Some(PopupKeyRoute {
            action: PopupKeyAction::PasteSelectedPlain,
            repeatable: false,
            mask_alt_menu: false,
        });
    }

    if !mods.ctrl && mods.alt && !mods.shift && (VK_1..=VK_9).contains(&vk) {
        return Some(PopupKeyRoute {
            action: PopupKeyAction::QuickSlot((vk - 0x30) as u8),
            repeatable: false,
            mask_alt_menu: true,
        });
    }

    if mods.ctrl && !mods.alt && !mods.shift {
        let action = match vk {
            VK_M => PopupKeyAction::ToggleMultiSelect,
            VK_F => PopupKeyAction::ToggleSearch,
            VK_P => PopupKeyAction::TogglePinSelected,
            VK_C => PopupKeyAction::CopySelectedOnly,
            VK_L => PopupKeyAction::ToggleWindowPin,
            VK_S => PopupKeyAction::SaveSelected,
            _ => return None,
        };
        return Some(PopupKeyRoute {
            action,
            repeatable: false,
            mask_alt_menu: false,
        });
    }

    None
}

/// Pure standalone Ctrl-tap state machine (mirrors the lock-free atomics in `ll_keyboard_proc`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CtrlTapTracker {
    pub lctrl_down: bool,
    pub rctrl_down: bool,
    pub armed: bool,
}

impl CtrlTapTracker {
    /// Process a key event. Returns `true` when a clean standalone `Ctrl` tap completes.
    pub fn on_key(&mut self, vk: u32, is_down: bool, capture_armed: bool, other_mods: bool) -> bool {
        let is_lctrl = vk == VK_LCONTROL.0 as u32;
        let is_rctrl = vk == VK_RCONTROL.0 as u32;
        let is_ctrl = is_lctrl || is_rctrl || vk == VK_CONTROL.0 as u32;
        if is_ctrl {
            if is_down {
                let was_down = self.lctrl_down || self.rctrl_down;
                if is_lctrl || !is_rctrl {
                    self.lctrl_down = true;
                }
                if is_rctrl {
                    self.rctrl_down = true;
                }
                if !was_down {
                    self.armed = capture_armed && !other_mods;
                }
                false
            } else {
                if is_lctrl {
                    self.lctrl_down = false;
                }
                if is_rctrl {
                    self.rctrl_down = false;
                }
                if !is_lctrl && !is_rctrl {
                    self.lctrl_down = false;
                    self.rctrl_down = false;
                }
                if !self.lctrl_down && !self.rctrl_down {
                    let fire = self.armed && capture_armed && !other_mods;
                    self.armed = false;
                    fire
                } else {
                    false
                }
            }
        } else {
            if is_down {
                self.armed = false;
            }
            false
        }
    }

    pub fn on_pointer_or_wheel(&mut self) {
        self.armed = false;
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

#[derive(Debug, Clone, Copy)]
enum InternalHookSignal {
    WinVTriggered,
    PasteStackPop,
    OutsideClickDismiss,
    PopupKey {
        action: PopupKeyAction,
        mask_alt_menu: bool,
    },
}

/// Arm or disarm non-activated popup keyboard forwarding (`Up`/`Down`/`Enter`/`Esc`/etc.).
/// MUST be `true` ONLY while the popup is visible, unpinned, and in non-activating mode.
pub fn set_popup_key_capture(armed: bool) {
    POPUP_KEY_CAPTURE_ARMED.store(armed, Ordering::Release);
    if !armed {
        CTRL_TAP_ARMED.store(false, Ordering::Release);
    }
}

pub fn is_popup_key_capture_armed() -> bool {
    POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire)
}

/// Clone a receiver for keyboard actions forwarded while the popup is non-activated.
pub fn popup_key_receiver() -> Receiver<PopupKeyAction> {
    popup_key_channel().1.clone()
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
        POPUP_KEY_CAPTURE_ARMED.store(false, Ordering::Release);
        OUTSIDE_CLICK_ARMED.store(false, Ordering::Release);
        reset_modifier_state();

        let (internal_tx, internal_rx) = bounded::<InternalHookSignal>(64);
        let (public_tx, public_rx) = bounded::<HotkeyEvent>(64);
        let popup_key_tx = popup_key_channel().0.clone();

        let _ = HOOK_TX.set(internal_tx);

        // Off-hook dispatcher thread: breaks Win Start Menu / Alt menu chords safely OUTSIDE hook callback!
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
                        InternalHookSignal::PopupKey {
                            action,
                            mask_alt_menu,
                        } => {
                            if mask_alt_menu {
                                suppress_start_menu_chord();
                            }
                            let _ = popup_key_tx.try_send(action);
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
        POPUP_KEY_CAPTURE_ARMED.store(false, Ordering::Release);
        CTRL_TAP_ARMED.store(false, Ordering::Release);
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

fn mark_vk_suppressed(vk: u32) -> bool {
    if vk >= 256 {
        return false;
    }
    let idx = (vk / 64) as usize;
    let bit = 1u64 << (vk % 64);
    (SUPPRESSED_VKS[idx].fetch_or(bit, Ordering::AcqRel) & bit) != 0
}

fn clear_vk_suppressed(vk: u32) -> bool {
    if vk >= 256 {
        return false;
    }
    let idx = (vk / 64) as usize;
    let bit = 1u64 << (vk % 64);
    (SUPPRESSED_VKS[idx].fetch_and(!bit, Ordering::AcqRel) & bit) != 0
}

fn reset_modifier_state() {
    LWIN_DOWN.store(false, Ordering::Release);
    RWIN_DOWN.store(false, Ordering::Release);
    LCTRL_DOWN.store(false, Ordering::Release);
    RCTRL_DOWN.store(false, Ordering::Release);
    LALT_DOWN.store(false, Ordering::Release);
    RALT_DOWN.store(false, Ordering::Release);
    LSHIFT_DOWN.store(false, Ordering::Release);
    RSHIFT_DOWN.store(false, Ordering::Release);
    CTRL_TAP_ARMED.store(false, Ordering::Release);
    V_SUPPRESSED.store(false, Ordering::Release);
    STACK_V_SUPPRESSED.store(false, Ordering::Release);
    for slot in &SUPPRESSED_VKS {
        slot.store(0, Ordering::Release);
    }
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

unsafe fn sample_live_modifiers() -> HookModifiers {
    unsafe {
        let win = LWIN_DOWN.load(Ordering::Relaxed)
            || RWIN_DOWN.load(Ordering::Relaxed)
            || GetAsyncKeyState(VK_LWIN.0 as i32) < 0
            || GetAsyncKeyState(VK_RWIN.0 as i32) < 0;
        let ctrl = GetAsyncKeyState(VK_CONTROL.0 as i32) < 0
            || GetAsyncKeyState(VK_LCONTROL.0 as i32) < 0
            || GetAsyncKeyState(VK_RCONTROL.0 as i32) < 0;
        let alt = GetAsyncKeyState(VK_MENU.0 as i32) < 0
            || GetAsyncKeyState(VK_LMENU.0 as i32) < 0
            || GetAsyncKeyState(VK_RMENU.0 as i32) < 0;
        let shift = GetAsyncKeyState(VK_SHIFT.0 as i32) < 0
            || GetAsyncKeyState(VK_LSHIFT.0 as i32) < 0
            || GetAsyncKeyState(VK_RSHIFT.0 as i32) < 0;
        HookModifiers {
            ctrl,
            alt,
            shift,
            win,
        }
    }
}

/// Check pointer-down/wheel events while an unpinned popup is visible or Ctrl-tap is armed.
/// Pass-through only (NEVER blocks or swallows user clicks).
unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let msg = wparam.0 as u32;
        let is_button_down = msg == WM_LBUTTONDOWN
            || msg == WM_RBUTTONDOWN
            || msg == WM_MBUTTONDOWN
            || msg == WM_XBUTTONDOWN;

        if is_button_down || msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL {
            // Ctrl+Click or Ctrl+Scroll must never trigger a standalone Ctrl-tap toggle.
            CTRL_TAP_ARMED.store(false, Ordering::Release);
        }

        if is_button_down && OUTSIDE_CLICK_ARMED.load(Ordering::Acquire) {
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
        let is_lctrl = vk == VK_LCONTROL.0 as u32;
        let is_rctrl = vk == VK_RCONTROL.0 as u32;
        let is_ctrl_key = is_lctrl || is_rctrl || vk == VK_CONTROL.0 as u32;

        if is_down && !is_ctrl_key {
            CTRL_TAP_ARMED.store(false, Ordering::Release);
        }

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
            _ if is_ctrl_key => {
                let capture = POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire);
                let live = unsafe { sample_live_modifiers() };
                let other_mods = live.alt || live.shift || live.win;
                if is_down {
                    let was_down =
                        LCTRL_DOWN.load(Ordering::Relaxed) || RCTRL_DOWN.load(Ordering::Relaxed);
                    if is_lctrl || !is_rctrl {
                        LCTRL_DOWN.store(true, Ordering::Relaxed);
                    }
                    if is_rctrl {
                        RCTRL_DOWN.store(true, Ordering::Relaxed);
                    }
                    if !was_down {
                        CTRL_TAP_ARMED.store(capture && !other_mods, Ordering::Release);
                    }
                } else {
                    if is_lctrl {
                        LCTRL_DOWN.store(false, Ordering::Relaxed);
                    }
                    if is_rctrl {
                        RCTRL_DOWN.store(false, Ordering::Relaxed);
                    }
                    if !is_lctrl && !is_rctrl {
                        LCTRL_DOWN.store(false, Ordering::Relaxed);
                        RCTRL_DOWN.store(false, Ordering::Relaxed);
                    }
                    let all_released =
                        !LCTRL_DOWN.load(Ordering::Relaxed) && !RCTRL_DOWN.load(Ordering::Relaxed);
                    if all_released && CTRL_TAP_ARMED.swap(false, Ordering::AcqRel) {
                        if capture && !other_mods {
                            if let Some(tx) = HOOK_TX.get() {
                                let _ = tx.try_send(InternalHookSignal::PopupKey {
                                    action: PopupKeyAction::CtrlTap,
                                    mask_alt_menu: false,
                                });
                            }
                        }
                    }
                }
            }
            x if x == VK_LMENU.0 as u32 => {
                LALT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_RMENU.0 as u32 => {
                RALT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_MENU.0 as u32 => {
                LALT_DOWN.store(is_down, Ordering::Relaxed);
                RALT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_LSHIFT.0 as u32 => {
                LSHIFT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_RSHIFT.0 as u32 => {
                RSHIFT_DOWN.store(is_down, Ordering::Relaxed);
            }
            x if x == VK_SHIFT.0 as u32 => {
                LSHIFT_DOWN.store(is_down, Ordering::Relaxed);
                RSHIFT_DOWN.store(is_down, Ordering::Relaxed);
            }
            VK_V => {
                let live = unsafe { sample_live_modifiers() };

                // 1) Win + V -> Toggle RustClip popup
                if is_down
                    && INTERCEPT_WIN_V.load(Ordering::Relaxed)
                    && live.win
                    && !live.ctrl
                    && !live.alt
                    && !live.shift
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
                // Also consult physical hook flags so holding Ctrl+Shift+Alt while tapping V
                // repeatedly keeps working even after paste.rs synthetically releases Shift/Alt
                // for each clean Ctrl+V injection.
                if SEQUENTIAL_PASTE_ARMED.load(Ordering::Acquire) {
                    let seq_ctrl = live.ctrl
                        || LCTRL_DOWN.load(Ordering::Relaxed)
                        || RCTRL_DOWN.load(Ordering::Relaxed);
                    let seq_alt = live.alt
                        || LALT_DOWN.load(Ordering::Relaxed)
                        || RALT_DOWN.load(Ordering::Relaxed);
                    let seq_shift = live.shift
                        || LSHIFT_DOWN.load(Ordering::Relaxed)
                        || RSHIFT_DOWN.load(Ordering::Relaxed);
                    if is_down && !live.win && seq_ctrl && seq_alt && seq_shift {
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
            _ => {
                if is_up && clear_vk_suppressed(vk) {
                    return LRESULT(1);
                }
                if is_down && POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire) {
                    let live = unsafe { sample_live_modifiers() };
                    if let Some(route) = route_popup_key(vk, live) {
                        let already_down = mark_vk_suppressed(vk);
                        if !already_down || route.repeatable {
                            if let Some(tx) = HOOK_TX.get() {
                                let _ = tx.try_send(InternalHookSignal::PopupKey {
                                    action: route.action,
                                    mask_alt_menu: route.mask_alt_menu,
                                });
                            }
                        }
                        return LRESULT(1);
                    }
                }
            }
        }
    }

    unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }
}

#[cfg(test)]
mod popup_tests {
    use super::*;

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
        set_sequential_paste_armed(false);
        assert!(!is_sequential_paste_armed());
        set_sequential_paste_armed(true);
        assert!(is_sequential_paste_armed());
        set_sequential_paste_armed(false);
        assert!(!is_sequential_paste_armed());
    }

    #[test]
    fn popup_key_capture_defaults_disarmed_and_toggles() {
        set_popup_key_capture(false);
        assert!(!is_popup_key_capture_armed());
        set_popup_key_capture(true);
        assert!(is_popup_key_capture_armed());
        set_popup_key_capture(false);
        assert!(!is_popup_key_capture_armed());
    }

    #[test]
    fn route_popup_key_maps_all_navigation_and_command_shortcuts() {
        let none = HookModifiers::default();
        let shift = HookModifiers {
            shift: true,
            ..Default::default()
        };
        let ctrl = HookModifiers {
            ctrl: true,
            ..Default::default()
        };
        let alt = HookModifiers {
            alt: true,
            ..Default::default()
        };
        let win = HookModifiers {
            win: true,
            ..Default::default()
        };

        assert_eq!(
            route_popup_key(VK_UP.0 as u32, none),
            Some(PopupKeyRoute {
                action: PopupKeyAction::SelectPrev,
                repeatable: true,
                mask_alt_menu: false,
            })
        );
        assert_eq!(
            route_popup_key(VK_DOWN.0 as u32, none),
            Some(PopupKeyRoute {
                action: PopupKeyAction::SelectNext,
                repeatable: true,
                mask_alt_menu: false,
            })
        );
        assert_eq!(
            route_popup_key(VK_RETURN.0 as u32, none).map(|r| (r.action, r.repeatable)),
            Some((PopupKeyAction::PasteSelected, false))
        );
        assert_eq!(
            route_popup_key(VK_RETURN.0 as u32, shift).map(|r| r.action),
            Some(PopupKeyAction::PasteSelectedPlain)
        );
        assert_eq!(
            route_popup_key(VK_ESCAPE.0 as u32, none).map(|r| r.action),
            Some(PopupKeyAction::DismissPopup)
        );
        assert_eq!(
            route_popup_key(VK_DELETE.0 as u32, none).map(|r| r.action),
            Some(PopupKeyAction::DeleteSelected)
        );
        assert_eq!(
            route_popup_key(VK_SPACE.0 as u32, none).map(|r| r.action),
            Some(PopupKeyAction::SpacePreview)
        );

        assert_eq!(
            route_popup_key(VK_M, ctrl).map(|r| r.action),
            Some(PopupKeyAction::ToggleMultiSelect)
        );
        assert_eq!(
            route_popup_key(VK_F, ctrl).map(|r| r.action),
            Some(PopupKeyAction::ToggleSearch)
        );
        assert_eq!(
            route_popup_key(VK_P, ctrl).map(|r| r.action),
            Some(PopupKeyAction::TogglePinSelected)
        );
        assert_eq!(
            route_popup_key(VK_C, ctrl).map(|r| r.action),
            Some(PopupKeyAction::CopySelectedOnly)
        );
        assert_eq!(
            route_popup_key(VK_L, ctrl).map(|r| r.action),
            Some(PopupKeyAction::ToggleWindowPin)
        );
        assert_eq!(
            route_popup_key(VK_S, ctrl).map(|r| r.action),
            Some(PopupKeyAction::SaveSelected)
        );

        // Quick slots 1-9 work both bare and Alt+1..9 (Alt+1..9 masks menu bar).
        for slot in 1u8..=9 {
            let vk = 0x30 + slot as u32;
            assert_eq!(
                route_popup_key(vk, none),
                Some(PopupKeyRoute {
                    action: PopupKeyAction::QuickSlot(slot),
                    repeatable: false,
                    mask_alt_menu: false,
                })
            );
            assert_eq!(
                route_popup_key(vk, alt),
                Some(PopupKeyRoute {
                    action: PopupKeyAction::QuickSlot(slot),
                    repeatable: false,
                    mask_alt_menu: true,
                })
            );
        }

        // System / editor shortcuts NOT owned by popup pass through untouched.
        assert_eq!(route_popup_key(VK_F, win), None);
        assert_eq!(route_popup_key(VK_V, ctrl), None);
        assert_eq!(route_popup_key(0x41, none), None); // 'A'
        assert_eq!(route_popup_key(0x09, alt), None); // Alt+Tab
        assert_eq!(route_popup_key(0x73, alt), None); // Alt+F4
        assert_eq!(
            route_popup_key(
                VK_C,
                HookModifiers {
                    ctrl: true,
                    alt: true,
                    ..Default::default()
                }
            ),
            None
        );
    }

    #[test]
    fn ctrl_tap_tracker_fires_only_on_clean_standalone_tap() {
        let mut t = CtrlTapTracker::default();
        let lctrl = VK_LCONTROL.0 as u32;
        let rctrl = VK_RCONTROL.0 as u32;

        // Clean left Ctrl tap while capture is armed -> fires!
        assert!(!t.on_key(lctrl, true, true, false));
        // Auto-repeat while held does not fire and stays armed.
        assert!(!t.on_key(lctrl, true, true, false));
        assert!(t.on_key(lctrl, false, true, false));

        // Ctrl+F chord cancels tap.
        assert!(!t.on_key(lctrl, true, true, false));
        assert!(!t.on_key(VK_F, true, true, false));
        assert!(!t.on_key(VK_F, false, true, false));
        assert!(!t.on_key(lctrl, false, true, false));

        // Ctrl+Click / Ctrl+Wheel cancels tap.
        assert!(!t.on_key(rctrl, true, true, false));
        t.on_pointer_or_wheel();
        assert!(!t.on_key(rctrl, false, true, false));

        // Disarmed capture never fires Ctrl-tap.
        assert!(!t.on_key(lctrl, true, false, false));
        assert!(!t.on_key(lctrl, false, false, false));

        // Ctrl+Shift does not fire Ctrl-tap.
        assert!(!t.on_key(lctrl, true, true, true));
        assert!(!t.on_key(lctrl, false, true, true));
    }

    #[test]
    fn suppressed_vk_bitmap_tracks_keydown_and_clears_on_keyup() {
        let vk = VK_F;
        let _ = clear_vk_suppressed(vk);
        assert!(!mark_vk_suppressed(vk));
        assert!(mark_vk_suppressed(vk)); // repeat detected
        assert!(clear_vk_suppressed(vk)); // matching keyup swallowed
        assert!(!clear_vk_suppressed(vk)); // second keyup passes through
    }
}
