use crate::error::{Result, Win32Error};
use crate::spawn_hwnd_thread;
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DefWindowProcW, DestroyMenu, DestroyWindow, GetCursorPos,
    IDI_APPLICATION, LoadIconW, MF_CHECKED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, PostMessageW,
    PostQuitMessage, SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD,
    TrackPopupMenu, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP,
};
use windows::core::{PCWSTR, w};

const WM_TRAY_ICON: u32 = WM_APP + 101;
const CMD_OPEN: u32 = 1001; const CMD_TOGGLE_WIN_V: u32 = 1002; const CMD_TOGGLE_PAUSE: u32 = 1003;
const CMD_MORE: u32 = 1004; const CMD_TOGGLE_STEALTH: u32 = 1005; const CMD_TOGGLE_AUTOSTART: u32 = 1006;
const CMD_TOGGLE_WIN_HISTORY: u32 = 1007; const CMD_CLEAR_HISTORY: u32 = 1008; const CMD_EXIT: u32 = 1009;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenPopup, ToggleWinVTakeover, TogglePauseCapture, OpenMore, ToggleStealthPaste,
    ToggleAutostart, ToggleWindowsClipboardHistory, ClearHotHistory, Exit,
}

#[derive(Debug, Default)]
pub struct TrayCheckState {
    pub win_v_takeover: AtomicBool,
    pub capture_paused: AtomicBool,
    pub stealth_paste: AtomicBool,
    pub autostart: AtomicBool,
    pub windows_history_disabled: AtomicBool,
}

static TRAY_TX: OnceLock<Sender<TrayAction>> = OnceLock::new();
static TRAY_STATE: OnceLock<Arc<TrayCheckState>> = OnceLock::new();

pub struct SystemTray {
    hwnd_raw: isize,
    join_handle: Option<JoinHandle<()>>,
    rx: Receiver<TrayAction>,
    state: Arc<TrayCheckState>,
}

impl SystemTray {
    pub fn start(initial_state: Arc<TrayCheckState>) -> Result<Self> {
        let (tx, rx) = bounded::<TrayAction>(32);
        let _ = TRAY_TX.set(tx);
        let _ = TRAY_STATE.set(initial_state.clone());
        let (hwnd_raw, handle) = spawn_hwnd_thread(
            "rust-clip-tray",
            "RustClipTrayWindowClass",
            "RustClipTray",
            false,
            Some(tray_wnd_proc),
            |hwnd| unsafe {
                let mut nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: 1,
                    uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                    uCallbackMessage: WM_TRAY_ICON,
                    hIcon: LoadIconW(None, IDI_APPLICATION).unwrap_or_default(),
                    ..Default::default()
                };
                for (dst, src) in nid.szTip.iter_mut().zip("RustClip — 高性能 Win+V 剪贴板".encode_utf16()) {
                    *dst = src;
                }
                let _ = Shell_NotifyIconW(NIM_ADD, &nid);
                Ok(nid)
            },
            |_, nid| unsafe { let _ = Shell_NotifyIconW(NIM_DELETE, &nid); },
        ).map_err(Win32Error::InvalidArg)?;
        Ok(Self { hwnd_raw, join_handle: Some(handle), rx, state: initial_state })
    }

    pub fn receiver(&self) -> &Receiver<TrayAction> { &self.rx }
    pub fn state(&self) -> &TrayCheckState { &self.state }
}

impl Drop for SystemTray {
    fn drop(&mut self) {
        unsafe { let _ = PostMessageW(Some(HWND(self.hwnd_raw as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0)); }
        if let Some(h) = self.join_handle.take() { let _ = h.join(); }
    }
}

unsafe extern "system" fn tray_wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            match (lparam.0 & 0xFFFF) as u32 {
                WM_LBUTTONUP => { if let Some(tx) = TRAY_TX.get() { let _ = tx.try_send(TrayAction::OpenPopup); } }
                WM_RBUTTONUP => unsafe { show_tray_menu(hwnd) },
                _ => {}
            }
            LRESULT(0)
        }
        WM_CLOSE => { unsafe { let _ = DestroyWindow(hwnd); }; LRESULT(0) }
        WM_DESTROY => { unsafe { PostQuitMessage(0) }; LRESULT(0) }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

enum MenuItem {
    Sep,
    Cmd(u32, PCWSTR, TrayAction, Option<(fn(&TrayCheckState) -> &AtomicBool, bool)>),
}

unsafe fn show_tray_menu(hwnd: HWND) {
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else { return; };
    let st = TRAY_STATE.get();
    let items = [
        MenuItem::Cmd(CMD_OPEN, w!("打开剪贴板 (Win+V)"), TrayAction::OpenPopup, None),
        MenuItem::Sep,
        MenuItem::Cmd(CMD_TOGGLE_WIN_V, w!("接管 Win + V 快捷键"), TrayAction::ToggleWinVTakeover, Some((|s| &s.win_v_takeover, true))),
        MenuItem::Cmd(CMD_TOGGLE_PAUSE, w!("暂停剪贴板监听"), TrayAction::TogglePauseCapture, Some((|s| &s.capture_paused, false))),
        MenuItem::Cmd(CMD_MORE, w!("更多操作…"), TrayAction::OpenMore, None),
        MenuItem::Cmd(CMD_TOGGLE_STEALTH, w!("无痕粘贴 (自动还原原剪贴板)"), TrayAction::ToggleStealthPaste, Some((|s| &s.stealth_paste, false))),
        MenuItem::Sep,
        MenuItem::Cmd(CMD_TOGGLE_AUTOSTART, w!("开机自启"), TrayAction::ToggleAutostart, Some((|s| &s.autostart, false))),
        MenuItem::Cmd(CMD_TOGGLE_WIN_HISTORY, w!("禁用系统原生 Win+V 历史收集"), TrayAction::ToggleWindowsClipboardHistory, Some((|s| &s.windows_history_disabled, false))),
        MenuItem::Sep,
        MenuItem::Cmd(CMD_CLEAR_HISTORY, w!("清空热历史 (保留收藏)"), TrayAction::ClearHotHistory, None),
        MenuItem::Cmd(CMD_EXIT, w!("退出 RustClip"), TrayAction::Exit, None),
    ];
    unsafe {
        for item in &items {
            match *item {
                MenuItem::Sep => { let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None); }
                MenuItem::Cmd(id, label, _, check) => {
                    let flags = match check {
                        Some((get, default)) => MF_STRING | if st.map(|s| get(s).load(Ordering::Acquire)).unwrap_or(default) { MF_CHECKED } else { MF_UNCHECKED },
                        None => MF_STRING,
                    };
                    let _ = AppendMenuW(menu, flags, id as usize, label);
                }
            }
        }
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, Some(0), hwnd, None).0 as u32;
        let _ = DestroyMenu(menu);
        let action = items.iter().find_map(|it| match *it { MenuItem::Cmd(id, _, a, _) if id == cmd => Some(a), _ => None });
        if let (Some(action), Some(tx)) = (action, TRAY_TX.get()) { let _ = tx.try_send(action); }
    }
}
