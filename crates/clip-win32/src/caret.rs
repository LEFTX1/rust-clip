use crate::types::{CaretAnchor, CaretSource, RectI32};
use crossbeam_channel::{Sender, bounded};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationElement,
    UIA_BoundingRectanglePropertyId, UIA_CONTROLTYPE_ID, UIA_ComboBoxControlTypeId,
    UIA_ControlTypePropertyId, UIA_CustomControlTypeId, UIA_DocumentControlTypeId,
    UIA_EditControlTypeId, UIA_GroupControlTypeId, UIA_IsKeyboardFocusablePropertyId,
    UIA_TextControlTypeId,
};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::WindowsAndMessaging::{
    GUITHREADINFO, GetClassNameW, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo,
    GetWindowRect, GetWindowThreadProcessId, IsWindowVisible,
};

/// Hard upper bound for cross-process UIA RPC so a frozen Electron/browser tab
/// can NEVER stall `Win + V` popup wakeup beyond 12 ms.
const UIA_QUERY_TIMEOUT: Duration = Duration::from_millis(12);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiaBoxProbe {
    /// Focused element matched an allowed input control type with a valid rect
    /// (still subject to `sanitize_input_box` size/bounds filtering).
    Matched(RectI32),
    /// UIA responded in time, and the focused element is not an input box.
    NotAnInputBox,
    /// UIA COM call unavailable or timed out — fall back to `< 0.1 ms` `GetGUIThreadInfo`.
    Unavailable,
}

fn rect_from_win32(rc: RECT) -> RectI32 {
    RectI32 {
        left: rc.left,
        top: rc.top,
        right: rc.right,
        bottom: rc.bottom,
    }
}

fn is_supported_input_control_type(ctrl_type: UIA_CONTROLTYPE_ID, focusable: bool) -> bool {
    if ctrl_type == UIA_EditControlTypeId
        || ctrl_type == UIA_DocumentControlTypeId
        || ctrl_type == UIA_ComboBoxControlTypeId
    {
        return true;
    }
    focusable
        && (ctrl_type == UIA_TextControlTypeId
            || ctrl_type == UIA_GroupControlTypeId
            || ctrl_type == UIA_CustomControlTypeId)
}

/// Filters candidate focused-element bounds so oversized full-window editors/webpages
/// and tiny non-input widgets never hijack popup positioning.
pub(crate) fn sanitize_input_box(
    rc: RectI32,
    work: RectI32,
    fg_rect: Option<RectI32>,
    dpi: u32,
) -> Option<RectI32> {
    let scale = dpi.max(96) as f32 / 96.0;
    let w = rc.width();
    let h = rc.height();

    let min_w = (80.0 * scale).round() as i32;
    let min_h = (16.0 * scale).round() as i32;
    let max_h = (420.0 * scale).round() as i32;
    let max_non_composer_w = (work.width() as f32 * 0.90).round() as i32;
    let short_composer_max_h = (220.0 * scale).round() as i32;

    if w < min_w || h < min_h || h > max_h {
        return None;
    }
    if w > work.width() || (w > max_non_composer_w && h > short_composer_max_h) {
        return None;
    }
    if !rc.intersects(work) {
        return None;
    }
    if let Some(fg) = fg_rect {
        if !rc.intersects(fg) {
            return None;
        }
    }
    Some(rc)
}

/// Persistent STA worker holding a pre-initialized `IUIAutomation` COM object and
/// `CacheRequest`, eliminating per-call COM init overhead and batching element reads
/// into a single cross-process RPC.
fn uia_worker() -> &'static Sender<Sender<UiaBoxProbe>> {
    static WORKER: OnceLock<Sender<Sender<UiaBoxProbe>>> = OnceLock::new();
    WORKER.get_or_init(|| {
        let (req_tx, req_rx) = bounded::<Sender<UiaBoxProbe>>(1);
        let _ = thread::Builder::new()
            .name("rust-clip-uia-caret".into())
            .spawn(move || unsafe {
                let did_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
                let automation: Option<IUIAutomation> =
                    CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok();
                let cache_req: Option<IUIAutomationCacheRequest> =
                    automation.as_ref().and_then(|a| {
                        let req = a.CreateCacheRequest().ok()?;
                        req.AddProperty(UIA_BoundingRectanglePropertyId).ok()?;
                        req.AddProperty(UIA_ControlTypePropertyId).ok()?;
                        req.AddProperty(UIA_IsKeyboardFocusablePropertyId).ok()?;
                        Some(req)
                    });

                while let Ok(reply_tx) = req_rx.recv() {
                    let probe = match automation.as_ref() {
                        Some(a) => query_uia_focused_input_box(a, cache_req.as_ref()),
                        None => UiaBoxProbe::Unavailable,
                    };
                    let _ = reply_tx.send(probe);
                }

                drop(cache_req);
                drop(automation);
                if did_init {
                    CoUninitialize();
                }
            });
        req_tx
    })
}

/// Spawns and pre-warms the background UIA STA COM worker without blocking the caller,
/// keeping even the first `Win + V` focused-box lookup well below `12 ms`.
pub fn warm_uia_worker() {
    let _ = uia_worker();
}

unsafe fn query_uia_focused_input_box(
    automation: &IUIAutomation,
    cache_req: Option<&IUIAutomationCacheRequest>,
) -> UiaBoxProbe {
    unsafe {
        let focused: IUIAutomationElement = match cache_req {
            Some(req) => match automation.GetFocusedElementBuildCache(req) {
                Ok(el) => el,
                Err(_) => return UiaBoxProbe::Unavailable,
            },
            None => match automation.GetFocusedElement() {
                Ok(el) => el,
                Err(_) => return UiaBoxProbe::Unavailable,
            },
        };

        let ctrl_type = focused
            .CachedControlType()
            .or_else(|_| focused.CurrentControlType());
        let focusable = focused
            .CachedIsKeyboardFocusable()
            .or_else(|_| focused.CurrentIsKeyboardFocusable());
        let rect = focused
            .CachedBoundingRectangle()
            .or_else(|_| focused.CurrentBoundingRectangle());

        let (Ok(ctrl_type), Ok(focusable), Ok(rc)) = (ctrl_type, focusable, rect) else {
            return UiaBoxProbe::Unavailable;
        };

        if !is_supported_input_control_type(ctrl_type, focusable.as_bool()) {
            return UiaBoxProbe::NotAnInputBox;
        }
        UiaBoxProbe::Matched(rect_from_win32(rc))
    }
}

fn foreground_window_rect() -> Option<(HWND, RectI32)> {
    unsafe {
        let fg = GetForegroundWindow();
        if fg.0.is_null() {
            return None;
        }
        let mut rc = RECT::default();
        if GetWindowRect(fg, &mut rc).is_ok() {
            Some((fg, rect_from_win32(rc)))
        } else {
            None
        }
    }
}

fn try_uia_input_box() -> UiaBoxProbe {
    let worker = uia_worker();
    let (reply_tx, reply_rx) = bounded(1);
    if worker.try_send(reply_tx).is_err() {
        return UiaBoxProbe::Unavailable;
    }
    reply_rx
        .recv_timeout(UIA_QUERY_TIMEOUT)
        .unwrap_or(UiaBoxProbe::Unavailable)
}

fn is_editable_class_name(class_name: &str) -> bool {
    let lower = class_name.to_ascii_lowercase();
    lower == "edit"
        || lower.starts_with("richedit")
        || lower == "tedit"
        || lower == "tmemo"
        || lower == "scintilla"
}

fn is_editable_hwnd_class(hwnd: HWND) -> bool {
    let mut buf = [0u16; 64];
    let len = unsafe { GetClassNameW(hwnd, &mut buf) } as usize;
    if len == 0 {
        return false;
    }
    let name = String::from_utf16_lossy(&buf[..len]);
    is_editable_class_name(&name)
}

fn try_gui_thread_input_box(
    fg: HWND,
    work: RectI32,
    fg_rect: RectI32,
    dpi: u32,
) -> Option<RectI32> {
    unsafe {
        let tid = GetWindowThreadProcessId(fg, None);
        if tid == 0 {
            return None;
        }
        let mut info = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        GetGUIThreadInfo(tid, &mut info).ok()?;
        if info.hwndFocus.0.is_null()
            || info.hwndFocus == fg
            || !IsWindowVisible(info.hwndFocus).as_bool()
            || !is_editable_hwnd_class(info.hwndFocus)
        {
            return None;
        }
        let mut rc = RECT::default();
        GetWindowRect(info.hwndFocus, &mut rc).ok()?;
        sanitize_input_box(rect_from_win32(rc), work, Some(fg_rect), dpi)
    }
}

fn detect_focused_input_box(work: RectI32, dpi: u32) -> Option<RectI32> {
    let (fg, fg_rect) = foreground_window_rect()?;
    match try_uia_input_box() {
        UiaBoxProbe::Matched(rc) => sanitize_input_box(rc, work, Some(fg_rect), dpi),
        UiaBoxProbe::NotAnInputBox => None,
        UiaBoxProbe::Unavailable => try_gui_thread_input_box(fg, work, fg_rect, dpi),
    }
}

/// Detect the popup wakeup anchor in physical screen coordinates:
/// prefers the current mouse cursor (`GetCursorPos`), falling back to foreground window center,
/// and probes the focused chat/input box bounding rect within a hard 12 ms cap.
pub fn detect_caret_anchor() -> CaretAnchor {
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        let (work, dpi) = monitor_work_area_and_dpi(pt.x, pt.y);
        let input_box = detect_focused_input_box(work, dpi);
        return CaretAnchor {
            x: pt.x,
            y: pt.y,
            height: 20,
            source: CaretSource::CursorFallback,
            monitor_work_area: work,
            dpi,
            input_box,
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
        input_box: None,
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
/// Logical horizontal gap separating the cursor on the left from the popup's
/// left client edge so the popup opens beside (not over) an active chat box.
const POINTER_LEFT_GAP_LOGICAL: f32 = 10.0;

/// Compute a multi-monitor work-area clamped popup top-left coordinate `(x, y)`
/// in physical screen pixels.
///
/// When `anchor.input_box == Some(box_rc)` (and `anchor.source` is not
/// `CaretSource::ForegroundCenterFallback`), places the popup in the chat column:
/// Priority 1 Above `box_rc`, Priority 2 Below `box_rc`, Priority 3 Right/Left of
/// `box_rc` at cursor `y`, otherwise falls back to pointer-left positioning.
/// When `input_box` is `None`, opens to the right of the cursor (`+10` logical px
/// gap, flipping left near the monitor right edge) aligned vertically to the first
/// clipboard card (`~152` logical px below the client top edge, capped at `popup_h / 2`).
fn pointer_left_x(anchor_x: i32, work: RectI32, margin: i32, gap: i32, popup_w: i32) -> i32 {
    let min_x = work.left + margin;
    let max_x = (work.right - popup_w - margin).max(min_x);
    let raw_x = if anchor_x + gap + popup_w <= work.right - margin {
        anchor_x + gap
    } else {
        anchor_x - gap - popup_w
    };
    raw_x.clamp(min_x, max_x)
}

pub fn compute_popup_position(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> (i32, i32) {
    let margin = 10;
    let work = anchor.monitor_work_area;
    let scale = anchor.dpi.max(96) as f32 / 96.0;
    let gap = (POINTER_LEFT_GAP_LOGICAL * scale).round() as i32;

    let min_x = work.left + margin;
    let max_x = (work.right - popup_w - margin).max(min_x);
    let min_y = work.top + margin;
    let max_y = (work.bottom - popup_h - margin).max(min_y);

    if matches!(anchor.source, CaretSource::ForegroundCenterFallback) {
        let x = (anchor.x - popup_w / 2).clamp(min_x, max_x);
        let y = (anchor.y - popup_h.max(0) / 2).clamp(min_y, max_y);
        return (x, y);
    }

    let default_x = match anchor.source {
        CaretSource::CursorFallback => pointer_left_x(anchor.x, work, margin, gap, popup_w),
        CaretSource::ForegroundCenterFallback
        | CaretSource::UiaTextPattern2
        | CaretSource::GuiThreadInfo => (anchor.x - popup_w / 2).clamp(min_x, max_x),
    };
    let y_offset = match anchor.source {
        CaretSource::CursorFallback => {
            ((FIRST_CARD_CURSOR_Y_LOGICAL * scale).round() as i32).min(popup_h.max(0) / 2)
        }
        CaretSource::ForegroundCenterFallback
        | CaretSource::UiaTextPattern2
        | CaretSource::GuiThreadInfo => popup_h.max(0) / 2,
    };
    let default_y = (anchor.y - y_offset).clamp(min_y, max_y);

    if let Some(box_rc) = anchor.input_box {
        let col_min_x = box_rc.left.clamp(min_x, max_x);
        let col_max_x = (box_rc.right - popup_w).max(box_rc.left).clamp(min_x, max_x);
        let col_x = if box_rc.width() > popup_w + gap
            && anchor.x >= box_rc.left - gap
            && anchor.x <= box_rc.right + gap
        {
            let raw = if anchor.x + gap + popup_w <= box_rc.right.min(work.right - margin) {
                anchor.x + gap
            } else {
                anchor.x - gap - popup_w
            };
            raw.clamp(col_min_x, col_max_x.max(col_min_x))
        } else {
            col_min_x
        };

        // Priority 1: Above focused chat/input box (native Win+V style).
        let above_y = box_rc.top - gap - popup_h;
        if above_y >= min_y && above_y <= max_y {
            return (col_x, above_y);
        }

        // Priority 2: Below focused input box (e.g. top browser address/search bar).
        let below_y = box_rc.bottom + gap;
        if below_y >= min_y && below_y + popup_h <= work.bottom - margin && below_y <= max_y {
            return (col_x, below_y);
        }

        // Priority 3: Right, then Left of box_rc when neither Above nor Below fits vertically.
        if box_rc.right + gap + popup_w <= work.right - margin {
            let right_candidate = if anchor.x + gap + popup_w > work.right - margin
                && anchor.x - gap - popup_w >= box_rc.right + gap
            {
                anchor.x - gap - popup_w
            } else {
                (anchor.x + gap).max(box_rc.right + gap)
            };
            let x = right_candidate.clamp(min_x, max_x);
            if x >= box_rc.right + gap && x + popup_w <= work.right - margin {
                return (x, default_y);
            }
        }

        if box_rc.left - gap - popup_w >= min_x {
            let x = (box_rc.left - gap - popup_w).clamp(min_x, max_x);
            if x + popup_w <= box_rc.left - gap {
                return (x, default_y);
            }
        }
    }

    (default_x, default_y)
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
            input_box: None,
        }
    }

    fn popup_rect(x: i32, y: i32, w: i32, h: i32) -> RectI32 {
        RectI32 {
            left: x,
            top: y,
            right: x + w,
            bottom: y + h,
        }
    }

    #[test]
    fn cursor_anchor_opens_to_right_at_first_card_height() {
        let default_anchor = sample_anchor(960, 540, 96, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&default_anchor, 362, 497),
            (960 + 10, 540 - 152)
        );
        let tall_anchor = sample_anchor(960, 320, 96, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&tall_anchor, 362, 760),
            (960 + 10, 320 - 152)
        );
    }

    #[test]
    fn cursor_anchor_flips_left_near_right_edge_without_covering_pointer() {
        let right_edge = sample_anchor(1700, 540, 96, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&right_edge, 362, 497),
            (1700 - 10 - 362, 540 - 152)
        );

        let right_edge_150 = sample_anchor(2600, 700, 144, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&right_edge_150, 543, 746),
            (2600 - 15 - 543, 700 - 228)
        );
    }

    #[test]
    fn cursor_anchor_scales_with_dpi_and_respects_short_popup_cap() {
        let anchor_150 = sample_anchor(1200, 700, 144, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&anchor_150, 543, 746),
            (1200 + 15, 700 - 228)
        );
        // Short popup clamp (<= popup_h / 2)
        assert_eq!(
            compute_popup_position(&anchor_150, 543, 200),
            (1200 + 15, 700 - 100)
        );

        let anchor_200 = sample_anchor(1600, 900, 192, CaretSource::CursorFallback);
        assert_eq!(
            compute_popup_position(&anchor_200, 724, 994),
            (1600 + 20, 900 - 304)
        );
    }

    #[test]
    fn foreground_center_fallback_keeps_horizontal_and_vertical_centering() {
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
                input_box: None,
            };
            let (x, y) = compute_popup_position(&anchor, 362, 497);
            assert!(x >= work.left + 10);
            assert!(x + 362 <= work.right - 10);
            assert!(y >= work.top + 10);
            assert!(y + 497 <= work.bottom - 10);
        }
    }

    #[test]
    fn input_box_prefers_above_then_below_then_side_with_zero_overlap() {
        // 1. Antigravity-sized middle composer [380..750, 860..940] -> Above, x = 380.
        let middle_box = RectI32 {
            left: 380,
            top: 860,
            right: 750,
            bottom: 940,
        };
        let mut middle_anchor = sample_anchor(500, 900, 96, CaretSource::CursorFallback);
        middle_anchor.input_box = Some(middle_box);
        let (mx, my) = compute_popup_position(&middle_anchor, 362, 497);
        assert_eq!((mx, my), (380, 860 - 10 - 497));
        assert!(!popup_rect(mx, my, 362, 497).intersects(middle_box));

        // 2. Wide centered composer [500..1300, 880..980] with cursor at (620, 920) -> Above 373, x = 630.
        let wide_box = RectI32 {
            left: 500,
            top: 880,
            right: 1300,
            bottom: 980,
        };
        let mut wide_anchor = sample_anchor(620, 920, 96, CaretSource::CursorFallback);
        wide_anchor.input_box = Some(wide_box);
        let (wx, wy) = compute_popup_position(&wide_anchor, 362, 497);
        assert_eq!((wx, wy), (620 + 10, 880 - 10 - 497));
        assert!(!popup_rect(wx, wy, 362, 497).intersects(wide_box));

        // 3. Top browser address/search bar [300..1200, 42..78] -> Below at y = 88.
        let top_bar = RectI32 {
            left: 300,
            top: 42,
            right: 1200,
            bottom: 78,
        };
        let mut top_anchor = sample_anchor(450, 60, 96, CaretSource::CursorFallback);
        top_anchor.input_box = Some(top_bar);
        let (tx, ty) = compute_popup_position(&top_anchor, 362, 497);
        assert_eq!((tx, ty), (450 + 10, 78 + 10));
        assert!(!popup_rect(tx, ty, 362, 497).intersects(top_bar));

        // 4. Tall central box [400..800, 260..660] where neither Above nor Below fits -> Right (810).
        let tall_box = RectI32 {
            left: 400,
            top: 260,
            right: 800,
            bottom: 660,
        };
        let mut tall_anchor = sample_anchor(600, 500, 96, CaretSource::CursorFallback);
        tall_anchor.input_box = Some(tall_box);
        let (rx, ry) = compute_popup_position(&tall_anchor, 362, 497);
        assert_eq!(rx, 800 + 10);
        assert_eq!(ry, 500 - 152);
        assert!(!popup_rect(rx, ry, 362, 497).intersects(tall_box));

        // 5. Tall right-docked panel [1380..1900, 260..660] where Right doesn't fit -> Left (1008).
        let right_tall = RectI32 {
            left: 1380,
            top: 260,
            right: 1900,
            bottom: 660,
        };
        let mut right_anchor = sample_anchor(1500, 500, 96, CaretSource::CursorFallback);
        right_anchor.input_box = Some(right_tall);
        let (lx, ly) = compute_popup_position(&right_anchor, 362, 497);
        assert_eq!(lx, 1380 - 10 - 362);
        assert_eq!(ly, 500 - 152);
        assert!(!popup_rect(lx, ly, 362, 497).intersects(right_tall));
    }

    #[test]
    fn sanity_filter_rejects_giant_editors_and_falls_back_to_pointer_left() {
        let work = RectI32 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let giant_editor = RectI32 {
            left: 10,
            top: 40,
            right: 1910,
            bottom: 990, // 1900x950
        };
        assert_eq!(sanitize_input_box(giant_editor, work, Some(work), 96), None);

        let tiny_widget = RectI32 {
            left: 100,
            top: 100,
            right: 140,
            bottom: 124, // 40x24 (< 80px wide)
        };
        assert_eq!(sanitize_input_box(tiny_widget, work, Some(work), 96), None);

        let wide_panel = RectI32 {
            left: 10,
            top: 600,
            right: 1910,
            bottom: 960, // 1900x360 (> 90% width & > 220px tall)
        };
        assert_eq!(sanitize_input_box(wide_panel, work, Some(work), 96), None);

        let valid_wide_composer = RectI32 {
            left: 40,
            top: 880,
            right: 1880,
            bottom: 980, // 1840x100 short full-width composer
        };
        assert_eq!(
            sanitize_input_box(valid_wide_composer, work, Some(work), 96),
            Some(valid_wide_composer)
        );

        let mut fallback_anchor = sample_anchor(960, 540, 96, CaretSource::CursorFallback);
        fallback_anchor.input_box = sanitize_input_box(giant_editor, work, Some(work), 96);
        assert_eq!(fallback_anchor.input_box, None);
        assert_eq!(
            compute_popup_position(&fallback_anchor, 362, 497),
            (960 + 10, 540 - 152)
        );
    }

    #[test]
    fn gui_fallback_accepts_only_editable_hwnd_classes() {
        for ok in ["Edit", "EDIT", "RichEdit20W", "RICHEDIT50W", "RichEditD2DPT", "Scintilla", "TEdit", "TMemo"] {
            assert!(is_editable_class_name(ok), "expected {ok} to be editable");
        }
        for rejected in [
            "",
            "DirectUIHWND",
            "SysListView32",
            "SysTreeView32",
            "Chrome_RenderWidgetHostHWND",
            "Button",
            "ToolbarWindow32",
        ] {
            assert!(!is_editable_class_name(rejected), "expected {rejected} to be rejected");
        }
    }

    #[test]
    fn live_caret_anchor_returns_valid_work_area() {
        let anchor = detect_caret_anchor();
        assert!(anchor.monitor_work_area.width() > 0);
        assert!(anchor.monitor_work_area.height() > 0);
        assert!(anchor.dpi >= 96);
    }

    #[test]
    #[ignore = "live foreground window & Win32 EDIT input_box latency probe"]
    fn live_input_box_probe() {
        use std::time::Instant;
        use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, DispatchMessageW, ES_MULTILINE, GetClassNameW,
            GetWindowTextW, MSG, PM_REMOVE, PeekMessageW, SetForegroundWindow, TranslateMessage,
            WINDOW_EX_STYLE, WINDOW_STYLE, WS_CHILD, WS_EX_TOOLWINDOW, WS_POPUP, WS_VISIBLE,
        };
        use windows::core::w;

        let t0 = Instant::now();
        let cold = detect_caret_anchor();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let fg_hwnd = unsafe { GetForegroundWindow() };
        let mut cls = [0u16; 128];
        let mut title = [0u16; 256];
        let cls_len = unsafe { GetClassNameW(fg_hwnd, &mut cls) } as usize;
        let title_len = unsafe { GetWindowTextW(fg_hwnd, &mut title) } as usize;
        let cls_str = String::from_utf16_lossy(&cls[..cls_len]);
        let title_str = String::from_utf16_lossy(&title[..title_len]);

        let mut warm_ms = Vec::with_capacity(5);
        for _ in 0..5 {
            let start = Instant::now();
            let _ = detect_caret_anchor();
            warm_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        eprintln!(
            "[live_fg] hwnd={:?} class={:?} title={:?} cold={:.2}ms warm={:?} anchor={:?}",
            fg_hwnd.0, cls_str, title_str, cold_ms, warm_ms, cold
        );
        for ms in &warm_ms {
            assert!(*ms < 25.0, "warm detect_caret_anchor exceeded 25ms: {ms}");
        }

        // Also spin up an isolated Win32 EDIT child control and test both UIA + GUI fallback.
        unsafe {
            let host = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                w!("STATIC"),
                w!("rust-clip-probe-host"),
                WS_POPUP | WS_VISIBLE,
                320,
                260,
                720,
                260,
                None,
                None,
                None,
                None,
            )
            .expect("host window");
            let edit = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("EDIT"),
                w!("probe"),
                WS_CHILD | WS_VISIBLE | WINDOW_STYLE(ES_MULTILINE as u32),
                40,
                100,
                520,
                96,
                Some(host),
                None,
                None,
                None,
            )
            .expect("edit child");

            let _ = SetForegroundWindow(host);
            let _ = SetFocus(Some(edit));
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let fg_now = GetForegroundWindow();
            let mut edit_rc = RECT::default();
            GetWindowRect(edit, &mut edit_rc).expect("edit rect");
            let expected = rect_from_win32(edit_rc);

            if fg_now == host {
                let t = Instant::now();
                let anchor = detect_caret_anchor();
                let dt_ms = t.elapsed().as_secs_f64() * 1000.0;
                let pos = compute_popup_position(&anchor, 362, 497);
                eprintln!(
                    "[win32_edit_live] dt={:.2}ms expected={:?} detected={:?} pos={:?}",
                    dt_ms, expected, anchor.input_box, pos
                );
                assert_eq!(anchor.input_box, Some(expected));
                assert!(!popup_rect(pos.0, pos.1, 362, 497).intersects(expected));
            } else {
                // Background process foreground lock prevented host activation; verify direct child rect fallback.
                let mut host_rc = RECT::default();
                GetWindowRect(host, &mut host_rc).expect("host rect");
                let (work, dpi) = monitor_work_area_and_dpi(expected.left, expected.top);
                let sanitized =
                    sanitize_input_box(expected, work, Some(rect_from_win32(host_rc)), dpi);
                eprintln!(
                    "[win32_edit_fg_locked] fg={:?} sanitized={:?}",
                    fg_now.0, sanitized
                );
                assert_eq!(sanitized, Some(expected));
            }

            if !fg_hwnd.0.is_null() {
                let _ = SetForegroundWindow(fg_hwnd);
            }
            let _ = DestroyWindow(host);
        }
    }
}
