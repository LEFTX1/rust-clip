use crate::types::{CaretAnchor, CaretSource, RectI32};
use crossbeam_channel::{Sender, bounded};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::{
    ClientToScreen, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::System::Ole::{
    SafeArrayAccessData, SafeArrayDestroy, SafeArrayGetLBound, SafeArrayGetUBound,
    SafeArrayUnaccessData,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationTextPattern2, UIA_TextPattern2Id,
};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::{
    GUITHREADINFO, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo, GetWindowRect,
    GetWindowThreadProcessId,
};
use windows::core::BOOL;

/// Hard upper bound for cross-process UIA RPC so a frozen Electron/browser tab
/// can NEVER stall `Win + V` popup wakeup beyond 12 ms.
const UIA_QUERY_TIMEOUT: Duration = Duration::from_millis(12);

/// Persistent STA worker holding a single pre-initialized `IUIAutomation` COM object,
/// eliminating per-call `CoInitializeEx` + `CoCreateInstance` overhead on every `Win+V`.
fn uia_worker() -> &'static Sender<Sender<Option<(i32, i32, i32)>>> {
    static WORKER: OnceLock<Sender<Sender<Option<(i32, i32, i32)>>>> = OnceLock::new();
    WORKER.get_or_init(|| {
        let (req_tx, req_rx) = bounded::<Sender<Option<(i32, i32, i32)>>>(4);
        let _ = thread::Builder::new()
            .name("rust-clip-uia-caret".into())
            .spawn(move || unsafe {
                let did_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
                let automation: Option<IUIAutomation> =
                    CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok();

                while let Ok(reply_tx) = req_rx.recv() {
                    let hit = automation.as_ref().and_then(|a| query_uia_caret_with(a));
                    let _ = reply_tx.send(hit);
                }

                drop(automation);
                if did_init {
                    CoUninitialize();
                }
            });
        req_tx
    })
}

/// Detect the popup wakeup anchor in physical screen coordinates:
/// prefers the current mouse cursor (`GetCursorPos`), falling back to foreground window center.
pub fn detect_caret_anchor() -> CaretAnchor {
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        let (work, dpi) = monitor_work_area_and_dpi(pt.x, pt.y);
        return CaretAnchor {
            x: pt.x,
            y: pt.y,
            height: 20,
            source: CaretSource::CursorFallback,
            monitor_work_area: work,
            dpi,
        };
    }

    // Foreground window center fallback
    let hwnd = unsafe { GetForegroundWindow() };
    let mut rc = RECT::default();
    let (x, y) = if !hwnd.0.is_null() && unsafe { GetWindowRect(hwnd, &mut rc) }.is_ok() {
        ((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2)
    } else {
        (400, 300)
    };
    let (work, dpi) = monitor_work_area_and_dpi(x, y);
    CaretAnchor {
        x,
        y,
        height: 20,
        source: CaretSource::ForegroundCenterFallback,
        monitor_work_area: work,
        dpi,
    }
}

#[allow(dead_code)]
fn try_uia_caret() -> Option<(i32, i32, i32)> {
    let (reply_tx, reply_rx) = bounded(1);
    uia_worker().try_send(reply_tx).ok()?;
    reply_rx.recv_timeout(UIA_QUERY_TIMEOUT).ok().flatten()
}

unsafe fn query_uia_caret_with(automation: &IUIAutomation) -> Option<(i32, i32, i32)> {
    unsafe {
        let focused = automation.GetFocusedElement().ok()?;
        let pattern: IUIAutomationTextPattern2 =
            focused.GetCurrentPatternAs(UIA_TextPattern2Id).ok()?;
        let mut is_active = BOOL(0);
        let range = pattern.GetCaretRange(&mut is_active).ok()?;
        if !is_active.as_bool() {
            return None;
        }
        let rects_sa = range.GetBoundingRectangles().ok()?;
        if rects_sa.is_null() {
            return None;
        }

        let res = (|| -> Option<(i32, i32, i32)> {
            let lb = SafeArrayGetLBound(rects_sa, 1).ok()?;
            let ub = SafeArrayGetUBound(rects_sa, 1).ok()?;
            let count = ub - lb + 1;
            if count < 4 {
                return None;
            }
            let mut data_ptr = std::ptr::null_mut();
            SafeArrayAccessData(rects_sa, &mut data_ptr).ok()?;
            let slice = std::slice::from_raw_parts(data_ptr as *const f64, count as usize);
            let left = slice[0];
            let top = slice[1];
            let height = slice[3];
            let _ = SafeArrayUnaccessData(rects_sa);

            if !left.is_finite()
                || !top.is_finite()
                || (left == 0.0 && top == 0.0 && height == 0.0)
            {
                return None;
            }
            Some((left.round() as i32, top.round() as i32, height.round() as i32))
        })();

        // Always release the COM-allocated SAFEARRAY to prevent memory leaks!
        let _ = SafeArrayDestroy(rects_sa);
        res
    }
}

#[allow(dead_code)]
fn try_gui_thread_caret() -> Option<(i32, i32, i32)> {
    unsafe {
        let fg: HWND = GetForegroundWindow();
        if fg.0.is_null() {
            return None;
        }
        let tid = GetWindowThreadProcessId(fg, None);
        if tid == 0 {
            return None;
        }
        let mut info = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        GetGUIThreadInfo(tid, &mut info).ok()?;
        if info.hwndCaret.0.is_null() {
            return None;
        }
        let rc = info.rcCaret;
        if rc.left == 0 && rc.top == 0 && rc.right == 0 && rc.bottom == 0 {
            return None;
        }
        let mut pt = POINT {
            x: rc.left,
            y: rc.top,
        };
        if !ClientToScreen(info.hwndCaret, &mut pt).as_bool() {
            return None;
        }
        let height = (rc.bottom - rc.top).max(16);
        Some((pt.x, pt.y, height))
    }
}

pub fn monitor_work_area_and_dpi(x: i32, y: i32) -> (RectI32, u32) {
    unsafe {
        let hmon = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let work = if GetMonitorInfoW(hmon, &mut mi).as_bool() {
            RectI32 {
                left: mi.rcWork.left,
                top: mi.rcWork.top,
                right: mi.rcWork.right,
                bottom: mi.rcWork.bottom,
            }
        } else {
            RectI32 {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            }
        };

        let mut dpi_x = 96u32;
        let mut dpi_y = 96u32;
        if GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).is_err() || dpi_x == 0
        {
            dpi_x = 96;
        }
        (work, dpi_x)
    }
}

/// Compute a multi-monitor work-area clamped popup top-left coordinate `(x, y)`
/// in physical screen pixels, centering the popup's middle on the anchor point.
pub fn compute_popup_position(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> (i32, i32) {
    let margin = 10;
    let work = anchor.monitor_work_area;

    let min_x = work.left + margin;
    let max_x = (work.right - popup_w - margin).max(min_x);
    let x = (anchor.x - popup_w / 2).clamp(min_x, max_x);

    let min_y = work.top + margin;
    let max_y = (work.bottom - popup_h - margin).max(min_y);
    let y = (anchor.y - popup_h / 2).clamp(min_y, max_y);

    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_position_centers_middle_at_anchor() {
        let anchor = CaretAnchor {
            x: 960,
            y: 540,
            height: 20,
            source: CaretSource::CursorFallback,
            monitor_work_area: RectI32 {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            },
            dpi: 96,
        };
        let (x, y) = compute_popup_position(&anchor, 360, 567);
        assert_eq!(x, 960 - 180);
        assert_eq!(y, 540 - 567 / 2);
    }

    #[test]
    fn popup_position_clamps_within_work_area_and_negative_monitors() {
        let work = RectI32 {
            left: -1920,
            top: -100,
            right: 0,
            bottom: 980,
        };
        for (ax, ay) in [
            (-1915, -90),
            (-10, 975),
            (-1915, 975),
            (-10, -90),
        ] {
            let anchor = CaretAnchor {
                x: ax,
                y: ay,
                height: 20,
                source: CaretSource::CursorFallback,
                monitor_work_area: work,
                dpi: 96,
            };
            let (x, y) = compute_popup_position(&anchor, 360, 567);
            assert!(x >= work.left + 10);
            assert!(x + 360 <= work.right - 10);
            assert!(y >= work.top + 10);
            assert!(y + 567 <= work.bottom - 10);
        }
    }

    #[test]
    fn live_caret_anchor_returns_valid_work_area() {
        let anchor = detect_caret_anchor();
        assert!(anchor.monitor_work_area.width() > 0);
        assert!(anchor.monitor_work_area.height() > 0);
        assert!(anchor.dpi >= 96);
    }
}
