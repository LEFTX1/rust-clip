use crate::error::{Result, Win32Error};
use crossbeam_channel::{Receiver, Sender, bounded};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, IDI_APPLICATION, LoadIconW, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TrackPopupMenu,
    TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONUP,
    WM_RBUTTONUP, WNDCLASSW,
};
use windows::core::w;

const WM_TRAY_ICON: u32 = WM_APP + 101;
const CMD_OPEN: u32 = 1001;
const CMD_TOGGLE_WIN_V: u32 = 1002;
const CMD_TOGGLE_PAUSE: u32 = 1003;
const CMD_MORE: u32 = 1004;
const CMD_TOGGLE_STEALTH: u32 = 1005;
const CMD_TOGGLE_AUTOSTART: u32 = 1006;
const CMD_TOGGLE_WIN_HISTORY: u32 = 1007;
const CMD_CLEAR_HISTORY: u32 = 1008;
const CMD_EXIT: u32 = 1009;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenPopup,
    ToggleWinVTakeover,
    TogglePauseCapture,
    OpenMore,
    ToggleStealthPaste,
    ToggleAutostart,
    ToggleWindowsClipboardHistory,
    ClearHotHistory,
    Exit,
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
static TRAY_STATE: OnceLock<std::sync::Arc<TrayCheckState>> = OnceLock::new();

pub struct SystemTray {
    hwnd_raw: isize,
    join_handle: Option<JoinHandle<()>>,
    rx: Receiver<TrayAction>,
    state: std::sync::Arc<TrayCheckState>,
}

impl SystemTray {
    pub fn start(initial_state: std::sync::Arc<TrayCheckState>) -> Result<Self> {
        let (tx, rx) = bounded::<TrayAction>(32);
        let _ = TRAY_TX.set(tx);
        let _ = TRAY_STATE.set(initial_state.clone());

        let (ready_tx, ready_rx) = bounded::<std::result::Result<isize, String>>(1);

        let join_handle = thread::Builder::new()
            .name("rust-clip-tray".into())
            .spawn(move || unsafe {
                let class_name = w!("RustClipTrayWindowClass");
                let hinstance = GetModuleHandleW(None).unwrap_or_default();

                let wc = WNDCLASSW {
                    lpfnWndProc: Some(tray_wnd_proc),
                    hInstance: hinstance.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("RustClipTray"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    Some(hinstance.into()),
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("CreateWindowExW tray failed: {e}")));
                        return;
                    }
                };

                let icon = LoadIconW(None, IDI_APPLICATION).unwrap_or_default();
                let mut nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: 1,
                    uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                    uCallbackMessage: WM_TRAY_ICON,
                    hIcon: icon,
                    ..Default::default()
                };
                let tip = "RustClip — 高性能 Win+V 剪贴板";
                for (dst, src) in nid.szTip.iter_mut().zip(tip.encode_utf16()) {
                    *dst = src;
                }

                let _ = Shell_NotifyIconW(NIM_ADD, &nid);
                let _ = ready_tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            })
            .map_err(|e| Win32Error::InvalidArg(format!("tray spawn failed: {e}")))?;

        let hwnd_raw = ready_rx
            .recv()
            .map_err(|_| Win32Error::InvalidArg("tray thread exited early".into()))?
            .map_err(Win32Error::InvalidArg)?;

        Ok(Self {
            hwnd_raw,
            join_handle: Some(join_handle),
            rx,
            state: initial_state,
        })
    }

    pub fn receiver(&self) -> &Receiver<TrayAction> {
        &self.rx
    }

    pub fn state(&self) -> &TrayCheckState {
        &self.state
    }
}

impl Drop for SystemTray {
    fn drop(&mut self) {
        unsafe {
            let hwnd = HWND(self.hwnd_raw as *mut _);
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
        if let Some(h) = self.join_handle.take() {
            let _ = h.join();
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_ICON => {
            let mouse_msg = (lparam.0 & 0xFFFF) as u32;
            if mouse_msg == WM_LBUTTONUP {
                if let Some(tx) = TRAY_TX.get() {
                    let _ = tx.try_send(TrayAction::OpenPopup);
                }
            } else if mouse_msg == WM_RBUTTONUP {
                unsafe { show_tray_menu(hwnd) };
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe fn show_tray_menu(hwnd: HWND) {
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return;
    };
    let st = TRAY_STATE.get();
    let chk = |b: bool| {
        if b {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING | MF_UNCHECKED
        }
    };

    unsafe {
        let _ = AppendMenuW(menu, MF_STRING, CMD_OPEN as usize, w!("打开剪贴板 (Win+V)"));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
        let _ = AppendMenuW(
            menu,
            chk(st
                .map(|s| s.win_v_takeover.load(Ordering::Acquire))
                .unwrap_or(true)),
            CMD_TOGGLE_WIN_V as usize,
            w!("接管 Win + V 快捷键"),
        );
        let _ = AppendMenuW(
            menu,
            chk(st
                .map(|s| s.capture_paused.load(Ordering::Acquire))
                .unwrap_or(false)),
            CMD_TOGGLE_PAUSE as usize,
            w!("暂停剪贴板监听"),
        );
        let _ = AppendMenuW(menu, MF_STRING, CMD_MORE as usize, w!("更多操作…"));
        let _ = AppendMenuW(
            menu,
            chk(st
                .map(|s| s.stealth_paste.load(Ordering::Acquire))
                .unwrap_or(false)),
            CMD_TOGGLE_STEALTH as usize,
            w!("无痕粘贴 (自动还原原剪贴板)"),
        );
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
        let _ = AppendMenuW(
            menu,
            chk(st
                .map(|s| s.autostart.load(Ordering::Acquire))
                .unwrap_or(false)),
            CMD_TOGGLE_AUTOSTART as usize,
            w!("开机自启"),
        );
        let _ = AppendMenuW(
            menu,
            chk(st
                .map(|s| s.windows_history_disabled.load(Ordering::Acquire))
                .unwrap_or(false)),
            CMD_TOGGLE_WIN_HISTORY as usize,
            w!("禁用系统原生 Win+V 历史收集"),
        );
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            CMD_CLEAR_HISTORY as usize,
            w!("清空热历史 (保留收藏)"),
        );
        let _ = AppendMenuW(menu, MF_STRING, CMD_EXIT as usize, w!("退出 RustClip"));

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            Some(0),
            hwnd,
            None,
        )
        .0 as u32;
        let _ = DestroyMenu(menu);

        let action = match cmd {
            CMD_OPEN => Some(TrayAction::OpenPopup),
            CMD_TOGGLE_WIN_V => Some(TrayAction::ToggleWinVTakeover),
            CMD_TOGGLE_PAUSE => Some(TrayAction::TogglePauseCapture),
            CMD_MORE => Some(TrayAction::OpenMore),
            CMD_TOGGLE_STEALTH => Some(TrayAction::ToggleStealthPaste),
            CMD_TOGGLE_AUTOSTART => Some(TrayAction::ToggleAutostart),
            CMD_TOGGLE_WIN_HISTORY => Some(TrayAction::ToggleWindowsClipboardHistory),
            CMD_CLEAR_HISTORY => Some(TrayAction::ClearHotHistory),
            CMD_EXIT => Some(TrayAction::Exit),
            _ => None,
        };
        if let (Some(action), Some(tx)) = (action, TRAY_TX.get()) {
            let _ = tx.try_send(action);
        }
    }
}
