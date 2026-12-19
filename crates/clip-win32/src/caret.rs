use crate::process::query_window_class;
use crate::types::{CaretAnchor, CaretSource, RectI32};
use crate::{monitor_dpi, monitor_info, rect_to_i32};
use crossbeam_channel::{Sender, bounded};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Gdi::{MONITOR_DEFAULTTONEAREST, MonitorFromPoint};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationCacheRequest, IUIAutomationElement,
    UIA_BoundingRectanglePropertyId, UIA_CONTROLTYPE_ID, UIA_ComboBoxControlTypeId,
    UIA_ControlTypePropertyId, UIA_CustomControlTypeId, UIA_DocumentControlTypeId,
    UIA_EditControlTypeId, UIA_GroupControlTypeId, UIA_IsKeyboardFocusablePropertyId,
    UIA_TextControlTypeId,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GUITHREADINFO, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo, GetWindowRect,
    GetWindowThreadProcessId, IsWindowVisible,
};

/// Hard upper bound for cross-process UIA RPC so a frozen tab never stalls `Win + V`.
const UIA_QUERY_TIMEOUT: Duration = Duration::from_millis(12);
const FIRST_CARD_CURSOR_Y_LOGICAL: f32 = 152.0;
const POINTER_LEFT_GAP_LOGICAL: f32 = 10.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiaBoxProbe { Matched(RectI32), NotAnInputBox, Unavailable }

fn is_supported_input_control_type(ct: UIA_CONTROLTYPE_ID, focusable: bool) -> bool {
    [UIA_EditControlTypeId, UIA_DocumentControlTypeId, UIA_ComboBoxControlTypeId].contains(&ct)
        || (focusable && [UIA_TextControlTypeId, UIA_GroupControlTypeId, UIA_CustomControlTypeId].contains(&ct))
}

/// Filters candidate focused-element bounds so full-window editors and tiny widgets don't hijack positioning.
pub(crate) fn sanitize_input_box(rc: RectI32, work: RectI32, fg_rect: Option<RectI32>, dpi: u32) -> Option<RectI32> {
    let s = dpi.max(96) as f32 / 96.0;
    let (w, h) = (rc.width(), rc.height());
    let px = |v: f32| (v * s).round() as i32;
    if w < px(80.0) || h < px(16.0) || h > px(420.0) || w > work.width() { return None; }
    if w > (work.width() as f32 * 0.90).round() as i32 && h > px(220.0) { return None; }
    if !rc.intersects(work) || fg_rect.is_some_and(|fg| !rc.intersects(fg)) { return None; }
    Some(rc)
}

fn uia_worker() -> &'static Sender<Sender<UiaBoxProbe>> {
    static WORKER: OnceLock<Sender<Sender<UiaBoxProbe>>> = OnceLock::new();
    WORKER.get_or_init(|| {
        let (req_tx, req_rx) = bounded::<Sender<UiaBoxProbe>>(1);
        let _ = thread::Builder::new().name("rust-clip-uia-caret".into()).spawn(move || unsafe {
            let did_init = CoInitializeEx(None, COINIT_APARTMENTTHREADED).is_ok();
            let automation: Option<IUIAutomation> = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok();
            let cache_req = automation.as_ref().and_then(|a| {
                let req = a.CreateCacheRequest().ok()?;
                for id in [UIA_BoundingRectanglePropertyId, UIA_ControlTypePropertyId, UIA_IsKeyboardFocusablePropertyId] {
                    req.AddProperty(id).ok()?;
                }
                Some(req)
            });
            while let Ok(reply_tx) = req_rx.recv() {
                let probe = automation.as_ref()
                    .map_or(UiaBoxProbe::Unavailable, |a| query_uia_focused_input_box(a, cache_req.as_ref()));
                let _ = reply_tx.send(probe);
            }
            drop(cache_req);
            drop(automation);
            if did_init { CoUninitialize(); }
        });
        req_tx
    })
}

/// Spawns and pre-warms the background UIA STA COM worker without blocking the caller.
pub fn warm_uia_worker() { let _ = uia_worker(); }

unsafe fn query_uia_focused_input_box(automation: &IUIAutomation, cache_req: Option<&IUIAutomationCacheRequest>) -> UiaBoxProbe {
    unsafe {
        let focused: IUIAutomationElement = match cache_req {
            Some(req) => match automation.GetFocusedElementBuildCache(req) { Ok(el) => el, Err(_) => return UiaBoxProbe::Unavailable },
            None => match automation.GetFocusedElement() { Ok(el) => el, Err(_) => return UiaBoxProbe::Unavailable },
        };
        let ct = focused.CachedControlType().or_else(|_| focused.CurrentControlType());
        let focusable = focused.CachedIsKeyboardFocusable().or_else(|_| focused.CurrentIsKeyboardFocusable());
        let rect = focused.CachedBoundingRectangle().or_else(|_| focused.CurrentBoundingRectangle());
        let (Ok(ct), Ok(focusable), Ok(rc)) = (ct, focusable, rect) else { return UiaBoxProbe::Unavailable; };
        if !is_supported_input_control_type(ct, focusable.as_bool()) { return UiaBoxProbe::NotAnInputBox; }
        UiaBoxProbe::Matched(rect_to_i32(rc))
    }
}

fn foreground_window_rect() -> Option<(HWND, RectI32)> {
    unsafe {
        let fg = GetForegroundWindow();
        if fg.0.is_null() { return None; }
        let mut rc = RECT::default();
        GetWindowRect(fg, &mut rc).is_ok().then(|| (fg, rect_to_i32(rc)))
    }
}

fn try_uia_input_box() -> UiaBoxProbe {
    let (reply_tx, reply_rx) = bounded(1);
    if uia_worker().try_send(reply_tx).is_err() { return UiaBoxProbe::Unavailable; }
    reply_rx.recv_timeout(UIA_QUERY_TIMEOUT).unwrap_or(UiaBoxProbe::Unavailable)
}

fn is_editable_class_name(class_name: &str) -> bool {
    let lower = class_name.to_ascii_lowercase();
    matches!(lower.as_str(), "edit" | "tedit" | "tmemo" | "scintilla") || lower.starts_with("richedit")
}

fn try_gui_thread_input_box(fg: HWND, work: RectI32, fg_rect: RectI32, dpi: u32) -> Option<RectI32> {
    unsafe {
        let tid = GetWindowThreadProcessId(fg, None);
        if tid == 0 { return None; }
        let mut info = GUITHREADINFO { cbSize: std::mem::size_of::<GUITHREADINFO>() as u32, ..Default::default() };
        GetGUIThreadInfo(tid, &mut info).ok()?;
        let focus = info.hwndFocus;
        if focus.0.is_null() || focus == fg || !IsWindowVisible(focus).as_bool() || !is_editable_class_name(&query_window_class(focus)) {
            return None;
        }
        let mut rc = RECT::default();
        GetWindowRect(focus, &mut rc).ok()?;
        sanitize_input_box(rect_to_i32(rc), work, Some(fg_rect), dpi)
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

/// Detect the popup wakeup anchor in physical screen coordinates (cursor -> foreground center).
pub fn detect_caret_anchor() -> CaretAnchor {
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        let (monitor_work_area, dpi) = monitor_work_area_and_dpi(pt.x, pt.y);
        return CaretAnchor {
            x: pt.x, y: pt.y, height: 20, source: CaretSource::CursorFallback,
            monitor_work_area, dpi, input_box: detect_focused_input_box(monitor_work_area, dpi),
        };
    }
    let hwnd = unsafe { GetForegroundWindow() };
    let mut rc = RECT::default();
    let (x, y) = if !hwnd.0.is_null() && unsafe { GetWindowRect(hwnd, &mut rc) }.is_ok() {
        ((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2)
    } else {
        (400, 300)
    };
    let (monitor_work_area, dpi) = monitor_work_area_and_dpi(x, y);
    CaretAnchor { x, y, height: 20, source: CaretSource::ForegroundCenterFallback, monitor_work_area, dpi, input_box: None }
}

pub fn monitor_work_area_and_dpi(x: i32, y: i32) -> (RectI32, u32) {
    let hmon = unsafe { MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST) };
    let work = monitor_info(hmon).map(|mi| rect_to_i32(mi.rcWork))
        .unwrap_or(RectI32 { left: 0, top: 0, right: 1920, bottom: 1040 });
    (work, monitor_dpi(hmon, 96))
}

fn pointer_left_x(anchor_x: i32, work: RectI32, margin: i32, gap: i32, popup_w: i32) -> i32 {
    let min_x = work.left + margin;
    let max_x = (work.right - popup_w - margin).max(min_x);
    let raw_x = if anchor_x + gap + popup_w <= work.right - margin { anchor_x + gap } else { anchor_x - gap - popup_w };
    raw_x.clamp(min_x, max_x)
}

/// Compute a multi-monitor work-area clamped popup top-left coordinate `(x, y)` in physical pixels.
pub fn compute_popup_position(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> (i32, i32) {
    let margin = 10;
    let work = anchor.monitor_work_area;
    let scale = anchor.dpi.max(96) as f32 / 96.0;
    let gap = (POINTER_LEFT_GAP_LOGICAL * scale).round() as i32;
    let (min_x, max_x) = (work.left + margin, (work.right - popup_w - margin).max(work.left + margin));
    let (min_y, max_y) = (work.top + margin, (work.bottom - popup_h - margin).max(work.top + margin));
    if matches!(anchor.source, CaretSource::ForegroundCenterFallback) {
        return ((anchor.x - popup_w / 2).clamp(min_x, max_x), (anchor.y - popup_h.max(0) / 2).clamp(min_y, max_y));
    }
    let default_x = if matches!(anchor.source, CaretSource::CursorFallback) {
        pointer_left_x(anchor.x, work, margin, gap, popup_w)
    } else {
        (anchor.x - popup_w / 2).clamp(min_x, max_x)
    };
    let y_offset = if matches!(anchor.source, CaretSource::CursorFallback) {
        ((FIRST_CARD_CURSOR_Y_LOGICAL * scale).round() as i32).min(popup_h.max(0) / 2)
    } else {
        popup_h.max(0) / 2
    };
    let default_y = (anchor.y - y_offset).clamp(min_y, max_y);
    if let Some(box_rc) = anchor.input_box {
        let col_min_x = box_rc.left.clamp(min_x, max_x);
        let col_max_x = (box_rc.right - popup_w).max(box_rc.left).clamp(min_x, max_x);
        let col_x = if box_rc.width() > popup_w + gap && anchor.x >= box_rc.left - gap && anchor.x <= box_rc.right + gap {
            let raw = if anchor.x + gap + popup_w <= box_rc.right.min(work.right - margin) { anchor.x + gap } else { anchor.x - gap - popup_w };
            raw.clamp(col_min_x, col_max_x.max(col_min_x))
        } else {
            col_min_x
        };
        let above_y = box_rc.top - gap - popup_h;
        if (min_y..=max_y).contains(&above_y) { return (col_x, above_y); }
        let below_y = box_rc.bottom + gap;
        if (min_y..=max_y).contains(&below_y) && below_y + popup_h <= work.bottom - margin { return (col_x, below_y); }
        if box_rc.right + gap + popup_w <= work.right - margin {
            let cand = if anchor.x + gap + popup_w > work.right - margin && anchor.x - gap - popup_w >= box_rc.right + gap {
                anchor.x - gap - popup_w
            } else {
                (anchor.x + gap).max(box_rc.right + gap)
            };
            let x = cand.clamp(min_x, max_x);
            if x >= box_rc.right + gap && x + popup_w <= work.right - margin { return (x, default_y); }
        }
        if box_rc.left - gap - popup_w >= min_x {
            let x = (box_rc.left - gap - popup_w).clamp(min_x, max_x);
            if x + popup_w <= box_rc.left - gap { return (x, default_y); }
        }
    }
    (default_x, default_y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_anchor(x: i32, y: i32, dpi: u32, source: CaretSource) -> CaretAnchor {
        let s = dpi.max(96) as f32 / 96.0;
        let monitor_work_area = RectI32 { left: 0, top: 0, right: (1920.0 * s).round() as i32, bottom: (1040.0 * s).round() as i32 };
        CaretAnchor { x, y, height: 20, source, monitor_work_area, dpi, input_box: None }
    }
    fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RectI32 { RectI32 { left, top, right, bottom } }
    fn popup_rect(x: i32, y: i32, w: i32, h: i32) -> RectI32 { rect(x, y, x + w, y + h) }

    #[test]
    fn cursor_anchor_opens_to_right_at_first_card_height() {
        assert_eq!(compute_popup_position(&sample_anchor(960, 540, 96, CaretSource::CursorFallback), 362, 497), (970, 388));
        assert_eq!(compute_popup_position(&sample_anchor(960, 320, 96, CaretSource::CursorFallback), 362, 760), (970, 168));
    }

    #[test]
    fn cursor_anchor_flips_left_near_right_edge_without_covering_pointer() {
        assert_eq!(compute_popup_position(&sample_anchor(1700, 540, 96, CaretSource::CursorFallback), 362, 497), (1328, 388));
        assert_eq!(compute_popup_position(&sample_anchor(2600, 700, 144, CaretSource::CursorFallback), 543, 746), (2042, 472));
    }

    #[test]
    fn cursor_anchor_scales_with_dpi_and_respects_short_popup_cap() {
        let a150 = sample_anchor(1200, 700, 144, CaretSource::CursorFallback);
        assert_eq!(compute_popup_position(&a150, 543, 746), (1215, 472));
        assert_eq!(compute_popup_position(&a150, 543, 200), (1215, 600));
        assert_eq!(compute_popup_position(&sample_anchor(1600, 900, 192, CaretSource::CursorFallback), 724, 994), (1620, 596));
    }

    #[test]
    fn foreground_center_fallback_keeps_horizontal_and_vertical_centering() {
        assert_eq!(compute_popup_position(&sample_anchor(960, 540, 96, CaretSource::ForegroundCenterFallback), 362, 497), (960 - 181, 540 - 497 / 2));
    }

    #[test]
    fn popup_position_clamps_within_work_area_and_negative_monitors() {
        let work = rect(-1920, -100, 0, 980);
        for (x, y) in [(-1915, -90), (-10, 975), (-1915, 975), (-10, -90)] {
            let (px, py) = compute_popup_position(&CaretAnchor { x, y, height: 20, source: CaretSource::CursorFallback, monitor_work_area: work, dpi: 96, input_box: None }, 362, 497);
            assert!(px >= work.left + 10 && px + 362 <= work.right - 10 && py >= work.top + 10 && py + 497 <= work.bottom - 10);
        }
    }

    #[test]
    fn input_box_prefers_above_then_below_then_side_with_zero_overlap() {
        for (ax, ay, box_rc, expected) in [
            (500, 900, rect(380, 860, 750, 940), (380, 860 - 10 - 497)),
            (620, 920, rect(500, 880, 1300, 980), (630, 880 - 10 - 497)),
            (450, 60, rect(300, 42, 1200, 78), (460, 88)),
            (600, 500, rect(400, 260, 800, 660), (810, 348)),
            (1500, 500, rect(1380, 260, 1900, 660), (1380 - 10 - 362, 348)),
        ] {
            let mut a = sample_anchor(ax, ay, 96, CaretSource::CursorFallback);
            a.input_box = Some(box_rc);
            let pos = compute_popup_position(&a, 362, 497);
            assert_eq!(pos, expected);
            assert!(!popup_rect(pos.0, pos.1, 362, 497).intersects(box_rc));
        }
    }

    #[test]
    fn sanity_filter_rejects_giant_editors_and_falls_back_to_pointer_left() {
        let work = rect(0, 0, 1920, 1040);
        let giant = rect(10, 40, 1910, 990);
        let valid = rect(40, 880, 1880, 980);
        for bad in [giant, rect(100, 100, 140, 124), rect(10, 600, 1910, 960)] {
            assert_eq!(sanitize_input_box(bad, work, Some(work), 96), None);
        }
        assert_eq!(sanitize_input_box(valid, work, Some(work), 96), Some(valid));
        let mut a = sample_anchor(960, 540, 96, CaretSource::CursorFallback);
        a.input_box = sanitize_input_box(giant, work, Some(work), 96);
        assert_eq!(a.input_box, None);
        assert_eq!(compute_popup_position(&a, 362, 497), (970, 388));
    }

    #[test]
    fn gui_fallback_accepts_only_editable_hwnd_classes() {
        for ok in ["Edit", "EDIT", "RichEdit20W", "RICHEDIT50W", "RichEditD2DPT", "Scintilla", "TEdit", "TMemo"] {
            assert!(is_editable_class_name(ok), "expected {ok}");
        }
        for bad in ["", "DirectUIHWND", "SysListView32", "SysTreeView32", "Chrome_RenderWidgetHostHWND", "Button", "ToolbarWindow32"] {
            assert!(!is_editable_class_name(bad), "expected reject {bad}");
        }
    }

    #[test]
    fn live_caret_anchor_returns_valid_work_area() {
        let a = detect_caret_anchor();
        assert!(a.monitor_work_area.width() > 0 && a.monitor_work_area.height() > 0 && a.dpi >= 96);
    }

    #[test]
    #[ignore = "live foreground window & Win32 EDIT input_box latency probe"]
    fn live_input_box_probe() {
        use std::time::Instant;
        use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
        use windows::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, DispatchMessageW, ES_MULTILINE, MSG, PM_REMOVE,
            PeekMessageW, SetForegroundWindow, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE,
            WS_CHILD, WS_EX_TOOLWINDOW, WS_POPUP, WS_VISIBLE,
        };
        use windows::core::w;
        let t0 = Instant::now();
        let cold = detect_caret_anchor();
        let cold_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let fg_hwnd = unsafe { GetForegroundWindow() };
        let (cls_str, title_str) = (query_window_class(fg_hwnd), crate::process::query_window_title(fg_hwnd));
        let warm_ms: Vec<f64> = (0..5).map(|_| { let s = Instant::now(); let _ = detect_caret_anchor(); s.elapsed().as_secs_f64() * 1000.0 }).collect();
        eprintln!("[live_fg] hwnd={:?} class={cls_str:?} title={title_str:?} cold={cold_ms:.2}ms warm={warm_ms:?} anchor={cold:?}", fg_hwnd.0);
        for ms in &warm_ms { assert!(*ms < 25.0, "warm detect_caret_anchor exceeded 25ms: {ms}"); }
        unsafe {
            let host = CreateWindowExW(WS_EX_TOOLWINDOW, w!("STATIC"), w!("rust-clip-probe-host"), WS_POPUP | WS_VISIBLE, 320, 260, 720, 260, None, None, None, None).expect("host window");
            let edit = CreateWindowExW(WINDOW_EX_STYLE(0), w!("EDIT"), w!("probe"), WS_CHILD | WS_VISIBLE | WINDOW_STYLE(ES_MULTILINE as u32), 40, 100, 520, 96, Some(host), None, None, None).expect("edit child");
            let _ = SetForegroundWindow(host);
            let _ = SetFocus(Some(edit));
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
            let fg_now = GetForegroundWindow();
            let mut edit_rc = RECT::default();
            GetWindowRect(edit, &mut edit_rc).expect("edit rect");
            let expected = rect_to_i32(edit_rc);
            if fg_now == host {
                let t = Instant::now();
                let anchor = detect_caret_anchor();
                let pos = compute_popup_position(&anchor, 362, 497);
                eprintln!("[win32_edit_live] dt={:.2}ms expected={expected:?} detected={:?} pos={pos:?}", t.elapsed().as_secs_f64() * 1000.0, anchor.input_box);
                assert_eq!(anchor.input_box, Some(expected));
                assert!(!popup_rect(pos.0, pos.1, 362, 497).intersects(expected));
            } else {
                let mut host_rc = RECT::default();
                GetWindowRect(host, &mut host_rc).expect("host rect");
                let (work, dpi) = monitor_work_area_and_dpi(expected.left, expected.top);
                let sanitized = sanitize_input_box(expected, work, Some(rect_to_i32(host_rc)), dpi);
                eprintln!("[win32_edit_fg_locked] fg={:?} sanitized={sanitized:?}", fg_now.0);
                assert_eq!(sanitized, Some(expected));
            }
            if !fg_hwnd.0.is_null() { let _ = SetForegroundWindow(fg_hwnd); }
            let _ = DestroyWindow(host);
        }
    }
}
