use crate::error::{Result, Win32Error};
use crate::send_vk_noname_pulse;
use crate::types::{HotkeyEvent, RUST_CLIP_INPUT_TAG};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, VIRTUAL_KEY, VK_CONTROL, VK_DELETE, VK_DOWN, VK_ESCAPE, VK_LCONTROL,
    VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU, VK_RCONTROL, VK_RETURN, VK_RMENU, VK_RSHIFT, VK_RWIN,
    VK_SHIFT, VK_SPACE, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, GetMessageW, HHOOK, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT,
    PostThreadMessageW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx, WH_KEYBOARD_LL,
    WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEHWHEEL,
    WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_XBUTTONDOWN,
};

const VK_C: u32 = 0x43; const VK_F: u32 = 0x46; const VK_L: u32 = 0x4C;
const VK_M: u32 = 0x4D; const VK_P: u32 = 0x50; const VK_S: u32 = 0x53;
const VK_V: u32 = 0x56; const VK_1: u32 = 0x31; const VK_9: u32 = 0x39;

static INTERCEPT_WIN_V: AtomicBool = AtomicBool::new(true);
static SEQUENTIAL_PASTE_ARMED: AtomicBool = AtomicBool::new(false);
static POPUP_KEY_CAPTURE_ARMED: AtomicBool = AtomicBool::new(false);
const MOD_LWIN: usize = 0; const MOD_RWIN: usize = 1;
const MOD_LCTRL: usize = 2; const MOD_RCTRL: usize = 3;
const MOD_LALT: usize = 4; const MOD_RALT: usize = 5;
const MOD_LSHIFT: usize = 6; const MOD_RSHIFT: usize = 7;
static MOD_DOWN: [AtomicBool; 8] = [
    AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false),
    AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false),
];
static CTRL_TAP_ARMED: AtomicBool = AtomicBool::new(false);
static V_SUPPRESSED: AtomicBool = AtomicBool::new(false);
static STACK_V_SUPPRESSED: AtomicBool = AtomicBool::new(false);
static SUPPRESSED_VKS: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static OUTSIDE_CLICK_ARMED: AtomicBool = AtomicBool::new(false);
static POPUP_RECT: [AtomicI32; 4] = [AtomicI32::new(0), AtomicI32::new(0), AtomicI32::new(0), AtomicI32::new(0)];
static HOOK_TX: OnceLock<Sender<InternalHookSignal>> = OnceLock::new();
static POPUP_KEY_CHANNEL: OnceLock<(Sender<PopupKeyAction>, Receiver<PopupKeyAction>)> = OnceLock::new();

fn popup_key_channel() -> &'static (Sender<PopupKeyAction>, Receiver<PopupKeyAction>) {
    POPUP_KEY_CHANNEL.get_or_init(|| bounded(64))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookModifiers { pub ctrl: bool, pub alt: bool, pub shift: bool, pub win: bool }

/// Navigation and command actions routed to RustClip in `WS_EX_NOACTIVATE` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupKeyAction {
    SelectNext, SelectPrev, PasteSelected, PasteSelectedPlain, DismissPopup, CtrlTap,
    ToggleMultiSelect, ToggleSearch, TogglePinSelected, CopySelectedOnly, ToggleWindowPin,
    SaveSelected, DeleteSelected, SpacePreview, QuickSlot(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupKeyRoute { pub action: PopupKeyAction, pub repeatable: bool, pub mask_alt_menu: bool }

/// Pure routing table for popup navigation keys while popup is visible and non-activated.
pub fn route_popup_key(vk: u32, mods: HookModifiers) -> Option<PopupKeyRoute> {
    if mods.win || (mods.ctrl && mods.alt) { return None; }
    let route = |action, repeatable, mask_alt_menu| Some(PopupKeyRoute { action, repeatable, mask_alt_menu });
    match (mods.ctrl, mods.alt, mods.shift) {
        (false, false, false) => match vk {
            x if x == VK_UP.0 as u32 => route(PopupKeyAction::SelectPrev, true, false),
            x if x == VK_DOWN.0 as u32 => route(PopupKeyAction::SelectNext, true, false),
            x if x == VK_RETURN.0 as u32 => route(PopupKeyAction::PasteSelected, false, false),
            x if x == VK_ESCAPE.0 as u32 => route(PopupKeyAction::DismissPopup, false, false),
            x if x == VK_DELETE.0 as u32 => route(PopupKeyAction::DeleteSelected, false, false),
            x if x == VK_SPACE.0 as u32 => route(PopupKeyAction::SpacePreview, false, false),
            VK_1..=VK_9 => route(PopupKeyAction::QuickSlot((vk - 0x30) as u8), false, false),
            _ => None,
        },
        (false, false, true) if vk == VK_RETURN.0 as u32 => route(PopupKeyAction::PasteSelectedPlain, false, false),
        (false, true, false) if (VK_1..=VK_9).contains(&vk) => route(PopupKeyAction::QuickSlot((vk - 0x30) as u8), false, true),
        (true, false, false) => match vk {
            VK_M => PopupKeyAction::ToggleMultiSelect,
            VK_F => PopupKeyAction::ToggleSearch,
            VK_P => PopupKeyAction::TogglePinSelected,
            VK_C => PopupKeyAction::CopySelectedOnly,
            VK_L => PopupKeyAction::ToggleWindowPin,
            VK_S => PopupKeyAction::SaveSelected,
            _ => return None,
        }.pipe(|a| route(a, false, false)),
        _ => None,
    }
}

trait Pipe: Sized { fn pipe<R>(self, f: impl FnOnce(Self) -> R) -> R { f(self) } }
impl<T> Pipe for T {}

/// Pure standalone Ctrl-tap state machine (mirrors the lock-free atomics in `ll_keyboard_proc`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CtrlTapTracker { pub lctrl_down: bool, pub rctrl_down: bool, pub armed: bool }

impl CtrlTapTracker {
    pub fn on_key(&mut self, vk: u32, is_down: bool, capture_armed: bool, other_mods: bool) -> bool {
        let (is_l, is_r) = (vk == VK_LCONTROL.0 as u32, vk == VK_RCONTROL.0 as u32);
        if !(is_l || is_r || vk == VK_CONTROL.0 as u32) {
            if is_down { self.armed = false; }
            return false;
        }
        if is_down {
            let was = self.lctrl_down || self.rctrl_down;
            if is_l || !is_r { self.lctrl_down = true; }
            if is_r { self.rctrl_down = true; }
            if !was { self.armed = capture_armed && !other_mods; }
            return false;
        }
        if is_l || !is_r { self.lctrl_down = false; }
        if is_r || !is_l { self.rctrl_down = false; }
        if !self.lctrl_down && !self.rctrl_down {
            let fire = self.armed && capture_armed && !other_mods;
            self.armed = false;
            fire
        } else { false }
    }
    pub fn on_pointer_or_wheel(&mut self) { self.armed = false; }
    pub fn disarm(&mut self) { self.armed = false; }
}

#[derive(Debug, Clone, Copy)]
enum InternalHookSignal {
    WinVTriggered, PasteStackPop, OutsideClickDismiss,
    PopupKey { action: PopupKeyAction, mask_alt_menu: bool },
}

pub fn set_popup_key_capture(armed: bool) {
    POPUP_KEY_CAPTURE_ARMED.store(armed, Ordering::Release);
    if !armed { CTRL_TAP_ARMED.store(false, Ordering::Release); }
}
pub fn is_popup_key_capture_armed() -> bool { POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire) }
pub fn popup_key_receiver() -> Receiver<PopupKeyAction> { popup_key_channel().1.clone() }

pub fn set_sequential_paste_armed(armed: bool) {
    SEQUENTIAL_PASTE_ARMED.store(armed, Ordering::Release);
    if !armed { STACK_V_SUPPRESSED.store(false, Ordering::Release); }
}
pub fn is_sequential_paste_armed() -> bool { SEQUENTIAL_PASTE_ARMED.load(Ordering::Acquire) }

pub fn set_outside_click_watch(armed: bool, rect: Option<(i32, i32, i32, i32)>) {
    if let Some((l, t, r, b)) = rect {
        for (slot, v) in POPUP_RECT.iter().zip([l, t, r, b]) { slot.store(v, Ordering::Release); }
    }
    OUTSIDE_CLICK_ARMED.store(armed, Ordering::Release);
}

pub struct HotkeyHook {
    thread_id: u32,
    join_handle: Option<JoinHandle<()>>,
    _dispatcher_handle: Option<JoinHandle<()>>,
    rx: Receiver<HotkeyEvent>,
}

impl HotkeyHook {
    pub fn start(intercept_win_v: bool) -> Result<Self> {
        INTERCEPT_WIN_V.store(intercept_win_v, Ordering::Release);
        for f in [&SEQUENTIAL_PASTE_ARMED, &POPUP_KEY_CAPTURE_ARMED, &OUTSIDE_CLICK_ARMED] { f.store(false, Ordering::Release); }
        reset_modifier_state();
        let (internal_tx, internal_rx) = bounded::<InternalHookSignal>(64);
        let (public_tx, public_rx) = bounded::<HotkeyEvent>(64);
        let popup_key_tx = popup_key_channel().0.clone();
        let _ = HOOK_TX.set(internal_tx);
        let dispatcher = thread::Builder::new().name("rust-clip-hotkey-dispatch".into()).spawn(move || {
            while let Ok(sig) = internal_rx.recv() {
                match sig {
                    InternalHookSignal::WinVTriggered => { send_vk_noname_pulse(); let _ = public_tx.try_send(HotkeyEvent::TogglePopup); }
                    InternalHookSignal::PasteStackPop => { let _ = public_tx.try_send(HotkeyEvent::PasteStackPop); }
                    InternalHookSignal::OutsideClickDismiss => { let _ = public_tx.try_send(HotkeyEvent::OutsideClickDismiss); }
                    InternalHookSignal::PopupKey { action, mask_alt_menu } => {
                        if mask_alt_menu { send_vk_noname_pulse(); }
                        let _ = popup_key_tx.try_send(action);
                    }
                }
            }
        }).map_err(|e| Win32Error::HookFailed(format!("dispatcher spawn failed: {e}")))?;
        let (ready_tx, ready_rx) = bounded::<std::result::Result<u32, String>>(1);
        let join_handle = thread::Builder::new().name("rust-clip-ll-input-hooks".into()).spawn(move || unsafe {
            let tid = GetCurrentThreadId();
            let hmod = GetModuleHandleW(None).ok().map(Into::into);
            let kb = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(ll_keyboard_proc), hmod, 0) {
                Ok(h) => h,
                Err(e) => { let _ = ready_tx.send(Err(format!("SetWindowsHookExW(KB) failed: {e}"))); return; }
            };
            let mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(ll_mouse_proc), hmod, 0).ok();
            let _ = ready_tx.send(Ok(tid));
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
            let _ = UnhookWindowsHookEx(kb);
            if let Some(mh) = mouse { let _ = UnhookWindowsHookEx(mh); }
        }).map_err(|e| Win32Error::HookFailed(format!("hook thread spawn failed: {e}")))?;
        let thread_id = ready_rx.recv().map_err(|_| Win32Error::HookFailed("hook thread exited prematurely".into()))?.map_err(Win32Error::HookFailed)?;
        Ok(Self { thread_id, join_handle: Some(join_handle), _dispatcher_handle: Some(dispatcher), rx: public_rx })
    }
    pub fn receiver(&self) -> &Receiver<HotkeyEvent> { &self.rx }
    pub fn set_intercept_win_v(&self, enabled: bool) {
        INTERCEPT_WIN_V.store(enabled, Ordering::Release);
        if !enabled { V_SUPPRESSED.store(false, Ordering::Release); }
    }
    pub fn is_intercepting_win_v(&self) -> bool { INTERCEPT_WIN_V.load(Ordering::Acquire) }
}

impl Drop for HotkeyHook {
    fn drop(&mut self) {
        for f in [&OUTSIDE_CLICK_ARMED, &SEQUENTIAL_PASTE_ARMED, &POPUP_KEY_CAPTURE_ARMED, &CTRL_TAP_ARMED] { f.store(false, Ordering::Release); }
        static DROPPED_TID: AtomicU32 = AtomicU32::new(0);
        DROPPED_TID.store(self.thread_id, Ordering::Relaxed);
        unsafe { let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0)); }
        if let Some(h) = self.join_handle.take() { let _ = h.join(); }
    }
}

fn vk_bit(vk: u32, set: bool) -> bool {
    if vk >= 256 { return false; }
    let (slot, bit) = (&SUPPRESSED_VKS[(vk / 64) as usize], 1u64 << (vk % 64));
    let prev = if set { slot.fetch_or(bit, Ordering::AcqRel) } else { slot.fetch_and(!bit, Ordering::AcqRel) };
    (prev & bit) != 0
}
fn mark_vk_suppressed(vk: u32) -> bool { vk_bit(vk, true) }
fn clear_vk_suppressed(vk: u32) -> bool { vk_bit(vk, false) }

fn reset_modifier_state() {
    for f in MOD_DOWN.iter().chain([&CTRL_TAP_ARMED, &V_SUPPRESSED, &STACK_V_SUPPRESSED]) { f.store(false, Ordering::Release); }
    for slot in &SUPPRESSED_VKS { slot.store(0, Ordering::Release); }
}

fn outside_popup((l, t, r, b): (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    r > l && b > t && (!(l..r).contains(&x) || !(t..b).contains(&y))
}

fn any_down(vks: &[VIRTUAL_KEY]) -> bool { vks.iter().any(|vk| unsafe { GetAsyncKeyState(vk.0 as i32) < 0 }) }
fn pair_down(a: usize, b: usize) -> bool { MOD_DOWN[a].load(Ordering::Relaxed) || MOD_DOWN[b].load(Ordering::Relaxed) }

unsafe fn sample_live_modifiers() -> HookModifiers {
    HookModifiers {
        win: pair_down(MOD_LWIN, MOD_RWIN) || any_down(&[VK_LWIN, VK_RWIN]),
        ctrl: any_down(&[VK_CONTROL, VK_LCONTROL, VK_RCONTROL]),
        alt: any_down(&[VK_MENU, VK_LMENU, VK_RMENU]),
        shift: any_down(&[VK_SHIFT, VK_LSHIFT, VK_RSHIFT]),
    }
}

fn emit(sig: InternalHookSignal) { if let Some(tx) = HOOK_TX.get() { let _ = tx.try_send(sig); } }

unsafe extern "system" fn ll_mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let msg = wparam.0 as u32;
        let is_btn = matches!(msg, WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN);
        if is_btn || msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL { CTRL_TAP_ARMED.store(false, Ordering::Release); }
        if is_btn && OUTSIDE_CLICK_ARMED.load(Ordering::Acquire) {
            let ms = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
            let r = POPUP_RECT.each_ref().map(|a| a.load(Ordering::Relaxed));
            if outside_popup((r[0], r[1], r[2], r[3]), ms.pt.x, ms.pt.y) && OUTSIDE_CLICK_ARMED.swap(false, Ordering::AcqRel) {
                emit(InternalHookSignal::OutsideClickDismiss);
            }
        }
    }
    unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }
}

/// STRICT ZERO-LOCK, ZERO-ALLOCATION, ZERO-IO low-level keyboard hook callback.
unsafe extern "system" fn ll_keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code < 0 { return unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }; }
    let kb = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
    if kb.dwExtraInfo == RUST_CLIP_INPUT_TAG { return unsafe { CallNextHookEx(Some(HHOOK::default()), code, wparam, lparam) }; }
    let msg = wparam.0 as u32;
    let (is_down, is_up) = (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN, msg == WM_KEYUP || msg == WM_SYSKEYUP);
    let vk = kb.vkCode;
    if is_down || is_up {
        let (is_lc, is_rc) = (vk == VK_LCONTROL.0 as u32, vk == VK_RCONTROL.0 as u32);
        let is_ctrl = is_lc || is_rc || vk == VK_CONTROL.0 as u32;
        if is_down && !is_ctrl { CTRL_TAP_ARMED.store(false, Ordering::Release); }
        match vk {
            x if x == VK_LWIN.0 as u32 || x == VK_RWIN.0 as u32 => {
                MOD_DOWN[if x == VK_LWIN.0 as u32 { MOD_LWIN } else { MOD_RWIN }].store(is_down, Ordering::Relaxed);
                if is_up { V_SUPPRESSED.store(false, Ordering::Relaxed); }
            }
            _ if is_ctrl => {
                let (capture, live) = (POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire), unsafe { sample_live_modifiers() });
                let other = live.alt || live.shift || live.win;
                let was = pair_down(MOD_LCTRL, MOD_RCTRL);
                if is_lc || !is_rc { MOD_DOWN[MOD_LCTRL].store(is_down, Ordering::Relaxed); }
                if is_rc || (!is_down && !is_lc) { MOD_DOWN[MOD_RCTRL].store(is_down, Ordering::Relaxed); }
                if is_down && !was { CTRL_TAP_ARMED.store(capture && !other, Ordering::Release); }
                else if !is_down && !pair_down(MOD_LCTRL, MOD_RCTRL)
                    && CTRL_TAP_ARMED.swap(false, Ordering::AcqRel) && capture && !other
                {
                    emit(InternalHookSignal::PopupKey { action: PopupKeyAction::CtrlTap, mask_alt_menu: false });
                }
            }
            x if x == VK_LMENU.0 as u32 => MOD_DOWN[MOD_LALT].store(is_down, Ordering::Relaxed),
            x if x == VK_RMENU.0 as u32 => MOD_DOWN[MOD_RALT].store(is_down, Ordering::Relaxed),
            x if x == VK_MENU.0 as u32 => { MOD_DOWN[MOD_LALT].store(is_down, Ordering::Relaxed); MOD_DOWN[MOD_RALT].store(is_down, Ordering::Relaxed); }
            x if x == VK_LSHIFT.0 as u32 => MOD_DOWN[MOD_LSHIFT].store(is_down, Ordering::Relaxed),
            x if x == VK_RSHIFT.0 as u32 => MOD_DOWN[MOD_RSHIFT].store(is_down, Ordering::Relaxed),
            x if x == VK_SHIFT.0 as u32 => { MOD_DOWN[MOD_LSHIFT].store(is_down, Ordering::Relaxed); MOD_DOWN[MOD_RSHIFT].store(is_down, Ordering::Relaxed); }
            VK_V => {
                let live = unsafe { sample_live_modifiers() };
                if is_down && INTERCEPT_WIN_V.load(Ordering::Relaxed) && live.win && !live.ctrl && !live.alt && !live.shift {
                    if !V_SUPPRESSED.swap(true, Ordering::AcqRel) { emit(InternalHookSignal::WinVTriggered); }
                    return LRESULT(1);
                }
                if is_up && V_SUPPRESSED.swap(false, Ordering::AcqRel) { return LRESULT(1); }
                if SEQUENTIAL_PASTE_ARMED.load(Ordering::Acquire) && is_down && !live.win
                    && (live.ctrl || pair_down(MOD_LCTRL, MOD_RCTRL))
                    && (live.alt || pair_down(MOD_LALT, MOD_RALT))
                    && (live.shift || pair_down(MOD_LSHIFT, MOD_RSHIFT))
                {
                    if !STACK_V_SUPPRESSED.swap(true, Ordering::AcqRel) { emit(InternalHookSignal::PasteStackPop); }
                    return LRESULT(1);
                }
                if is_up && STACK_V_SUPPRESSED.swap(false, Ordering::AcqRel) { return LRESULT(1); }
            }
            _ => {
                if is_up && clear_vk_suppressed(vk) { return LRESULT(1); }
                if is_down && POPUP_KEY_CAPTURE_ARMED.load(Ordering::Acquire)
                    && let Some(route) = route_popup_key(vk, unsafe { sample_live_modifiers() })
                {
                    if !mark_vk_suppressed(vk) || route.repeatable {
                        emit(InternalHookSignal::PopupKey { action: route.action, mask_alt_menu: route.mask_alt_menu });
                    }
                    return LRESULT(1);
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
        for (x, y) in [(-408, -100), (-1, 495), (-20, 0)] { assert!(!outside_popup(rect, x, y)); }
        for (x, y) in [(-409, 0), (-1, -101), (0, 0), (-100, 496)] { assert!(outside_popup(rect, x, y)); }
        assert!(!outside_popup((0, 0, 0, 0), 1, 1));
    }

    #[test]
    fn sequential_paste_hotkey_defaults_disarmed_and_toggles() {
        set_sequential_paste_armed(false); assert!(!is_sequential_paste_armed());
        set_sequential_paste_armed(true); assert!(is_sequential_paste_armed());
        set_sequential_paste_armed(false); assert!(!is_sequential_paste_armed());
    }

    #[test]
    fn popup_key_capture_defaults_disarmed_and_toggles() {
        set_popup_key_capture(false); assert!(!is_popup_key_capture_armed());
        set_popup_key_capture(true); assert!(is_popup_key_capture_armed());
        set_popup_key_capture(false); assert!(!is_popup_key_capture_armed());
    }

    #[test]
    fn route_popup_key_maps_all_navigation_and_command_shortcuts() {
        let none = HookModifiers::default();
        let shift = HookModifiers { shift: true, ..none };
        let ctrl = HookModifiers { ctrl: true, ..none };
        let alt = HookModifiers { alt: true, ..none };
        let win = HookModifiers { win: true, ..none };
        let r = |action, repeatable, mask_alt_menu| Some(PopupKeyRoute { action, repeatable, mask_alt_menu });
        for (vk, m, expected) in [
            (VK_UP.0 as u32, none, r(PopupKeyAction::SelectPrev, true, false)),
            (VK_DOWN.0 as u32, none, r(PopupKeyAction::SelectNext, true, false)),
            (VK_RETURN.0 as u32, none, r(PopupKeyAction::PasteSelected, false, false)),
            (VK_RETURN.0 as u32, shift, r(PopupKeyAction::PasteSelectedPlain, false, false)),
            (VK_ESCAPE.0 as u32, none, r(PopupKeyAction::DismissPopup, false, false)),
            (VK_DELETE.0 as u32, none, r(PopupKeyAction::DeleteSelected, false, false)),
            (VK_SPACE.0 as u32, none, r(PopupKeyAction::SpacePreview, false, false)),
            (VK_M, ctrl, r(PopupKeyAction::ToggleMultiSelect, false, false)),
            (VK_F, ctrl, r(PopupKeyAction::ToggleSearch, false, false)),
            (VK_P, ctrl, r(PopupKeyAction::TogglePinSelected, false, false)),
            (VK_C, ctrl, r(PopupKeyAction::CopySelectedOnly, false, false)),
            (VK_L, ctrl, r(PopupKeyAction::ToggleWindowPin, false, false)),
            (VK_S, ctrl, r(PopupKeyAction::SaveSelected, false, false)),
            (VK_F, win, None), (VK_V, ctrl, None), (0x41, none, None),
            (0x09, alt, None), (0x73, alt, None), (VK_C, HookModifiers { ctrl: true, alt: true, ..none }, None),
        ] { assert_eq!(route_popup_key(vk, m), expected); }
        for slot in 1u8..=9 {
            let vk = 0x30 + slot as u32;
            assert_eq!(route_popup_key(vk, none), r(PopupKeyAction::QuickSlot(slot), false, false));
            assert_eq!(route_popup_key(vk, alt), r(PopupKeyAction::QuickSlot(slot), false, true));
        }
    }

    #[test]
    fn ctrl_tap_tracker_fires_only_on_clean_standalone_tap() {
        let mut t = CtrlTapTracker::default();
        let (lctrl, rctrl) = (VK_LCONTROL.0 as u32, VK_RCONTROL.0 as u32);
        assert!(!t.on_key(lctrl, true, true, false));
        assert!(!t.on_key(lctrl, true, true, false));
        assert!(t.on_key(lctrl, false, true, false));
        assert!(!t.on_key(lctrl, true, true, false));
        assert!(!t.on_key(VK_F, true, true, false));
        assert!(!t.on_key(VK_F, false, true, false));
        assert!(!t.on_key(lctrl, false, true, false));
        assert!(!t.on_key(rctrl, true, true, false));
        t.on_pointer_or_wheel();
        assert!(!t.on_key(rctrl, false, true, false));
        assert!(!t.on_key(lctrl, true, false, false));
        assert!(!t.on_key(lctrl, false, false, false));
        assert!(!t.on_key(lctrl, true, true, true));
        assert!(!t.on_key(lctrl, false, true, true));
    }

    #[test]
    fn suppressed_vk_bitmap_tracks_keydown_and_clears_on_keyup() {
        let _ = clear_vk_suppressed(VK_F);
        assert!(!mark_vk_suppressed(VK_F));
        assert!(mark_vk_suppressed(VK_F));
        assert!(clear_vk_suppressed(VK_F));
        assert!(!clear_vk_suppressed(VK_F));
    }
}
