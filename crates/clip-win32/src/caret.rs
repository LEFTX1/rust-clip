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

/// Logical distance from the popup's client top edge to the body of the first
/// clipboard card (header 49 px + tabs 46 px + card header/body offset ≈ 57 px).
const FIRST_CARD_CURSOR_Y_LOGICAL: f32 = 152.0;

/// Compute a multi-monitor work-area clamped popup top-left coordinate `(x, y)`
/// in physical screen pixels.
///
/// For cursor-anchored popups (`CaretSource::CursorFallback`), positions the popup
/// horizontally centered on the cursor and vertically so the cursor lands directly
/// over the first clipboard card (`~152` logical px below the client top edge,
/// capped at `popup_h / 2`). Falls back to vertical centering for
/// `CaretSource::ForegroundCenterFallback`.
pub fn compute_popup_position(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> (i32, i32) {
    let margin = 10;
    let work = anchor.monitor_work_area;

    let min_x = work.left + margin;
    let max_x = (work.right - popup_w - margin).max(min_x);
    let x = (anchor.x - popup_w / 2).clamp(min_x, max_x);

    let y_offset = match anchor.source {
        CaretSource::CursorFallback => {
            let scale = anchor.dpi.max(96) as f32 / 96.0;
            ((FIRST_CARD_CURSOR_Y_LOGICAL * scale).round() as i32).min(popup_h.max(0) / 2)
        }
        CaretSource::ForegroundCenterFallback
        | CaretSource::UiaTextPattern2
        | CaretSource::GuiThreadInfo => popup_h.max(0) / 2,
    };

    let min_y = work.top + margin;
    let max_y = (work.bottom - popup_h - margin).max(min_y);
    let y = (anchor.y - y_offset).clamp(min_y, max_y);

    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_anchor(x: i32, y: i32, dpi: u32, source: CaretSource) -> CaretAnchor {
        let scale = dpi.max(96) as f32 / 96.0;
        CaretAnchor {
            x,
            y,
            height: 20,
            source,
            monitor_work_area: RectI32 {
                left: 0,
                top: 0,
                right: (1920.0 * scale).round() as i32,
                bottom: (1040.0 * scale).round() as i32,
            },
            dpi,
        }
    }

    #[test]
    fn cursor_anchor_places_pointer_on_first_card_at_default_and_tall_heights() {
        let default_anchor = sample_anchor(960, 540, 96, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&default_anchor, 362, 497),
            (960 - 181, 540 - 152)
        );
        let tall_anchor = sample_anchor(960, 320, 96, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&tall_anchor, 362, 760),
            (960 - 181, 320 - 152)
        );
    }

    #[test]
    fn cursor_anchor_scales_with_dpi_and_respects_short_popup_cap() {
        let anchor_150 = sample_anchor(1200, 700, 144, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&anchor_150, 543, 746),
            (1200 - 543 / 2, 700 - 228)
        );
        // Short popup clamp (<= popup_h / 2)
        assert_eq!(
            compute_popup_position(&anchor_150, 543, 200),
            (1200 - 543 / 2, 700 - 100)
        );

        let anchor_200 = sample_anchor(1600, 900, 192, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&anchor_200, 724, 994),
            (1600 - 362, 900 - 304)
        );
    }

    #[test]
    fn foreground_center_fallback_keeps_vertical_centering() {
        let anchor = sample_anchor(960, 540, 96, CaretSource::ForegroundCenterFallback);
        assert_eq!(
            compute_popup_position(&anchor, 362, 497),
            (960 - 181, 540 - 497 / 2)
        );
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
            let (x, y) = compute_popup_position(&anchor, 362, 497);
            assert!(x >= work.left + 10);
            assert!(x + 362 <= work.right - 10);
            assert!(y >= work.top + 10);
            assert!(y + 497 <= work.bottom - 10);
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
