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
    UIA_TextControlTypeId, UIA_PaneControlTypeId,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GUITHREADINFO, GetCursorPos, GetForegroundWindow, GetGUIThreadInfo, GetWindowRect,
    GetWindowThreadProcessId, IsWindowVisible,
};

/// Hard upper bound for cross-process UIA RPC so a frozen tab never stalls `Win + V`.
const UIA_QUERY_TIMEOUT: Duration = Duration::from_millis(12);
const FIRST_CARD_CURSOR_Y_LOGICAL: f32 = 152.0;
const INPUT_BOX_GAP_LOGICAL: f32 = 10.0;
const MIN_COMPACT_HEIGHT_LOGICAL: f32 = 260.0;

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
        let edit = rect_to_i32(rc);
        if ct == UIA_EditControlTypeId || ct == UIA_DocumentControlTypeId {
            let (_, dpi) = box_monitor(edit);
            if let Some(req) = cache_req
                && let Ok(walker) = automation.RawViewWalker()
            {
                let mut child = focused;
                let mut outer = edit;
                // In Chromium the attachment strip and toolbar are siblings of the editable text.
                // Walk only the small set of enclosing layout groups, never the document contents.
                for _ in 0..5 {
                    let Ok(parent) = walker.GetParentElementBuildCache(&child, req) else { break };
                    let (Ok(kind), Ok(bounds)) = (parent.CachedControlType(), parent.CachedBoundingRectangle()) else { break };
                    if ![UIA_GroupControlTypeId, UIA_PaneControlTypeId, UIA_CustomControlTypeId].contains(&kind) { break; }
                    let candidate = rect_to_i32(bounds);
                    if candidate.width() != 0 && candidate.height() != 0 {
                        if !is_input_wrapper(edit, candidate, dpi) { break; }
                        if candidate.height() > outer.height() { outer = candidate; }
                    }
                    child = parent;
                }
                return UiaBoxProbe::Matched(outer);
            }
        }
        UiaBoxProbe::Matched(edit)
    }
}

fn is_input_wrapper(edit: RectI32, outer: RectI32, dpi: u32) -> bool {
    let px = |n: i32| (n * dpi.max(96) as i32 + 48) / 96;
    (0..=px(32)).contains(&(edit.left - outer.left))
        && (0..=px(32)).contains(&(outer.right - edit.right))
        && (0..=px(300)).contains(&(edit.top - outer.top))
        && (0..=px(96)).contains(&(outer.bottom - edit.bottom))
        && outer.height() <= px(420)
}

fn box_monitor(rc: RectI32) -> (RectI32, u32) {
    monitor_work_area_and_dpi(rc.left + rc.width() / 2, rc.top + rc.height() / 2)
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

fn try_gui_thread_input_box(fg: HWND) -> Option<RectI32> {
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
        Some(rect_to_i32(rc))
    }
}

fn detect_focused_input_box() -> Option<CaretAnchor> {
    let (fg, fg_rect) = foreground_window_rect()?;
    let (rc, source) = match try_uia_input_box() {
        UiaBoxProbe::Matched(rc) => (rc, CaretSource::UiaTextPattern2),
        UiaBoxProbe::NotAnInputBox => return None,
        UiaBoxProbe::Unavailable => (try_gui_thread_input_box(fg)?, CaretSource::GuiThreadInfo),
    };
    let (monitor_work_area, dpi) = box_monitor(rc);
    let rc = sanitize_input_box(rc, monitor_work_area, Some(fg_rect), dpi)?;
    Some(CaretAnchor {
        x: rc.left + rc.width() / 2, y: rc.top, height: rc.height(), source,
        monitor_work_area, dpi, input_box: Some(rc),
    })
}

/// Choose the focused input's monitor first, even when the mouse is on another display.
pub fn detect_caret_anchor() -> CaretAnchor {
    if let Some(anchor) = detect_focused_input_box() { return anchor; }
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        let (monitor_work_area, dpi) = monitor_work_area_and_dpi(pt.x, pt.y);
        return CaretAnchor {
            x: pt.x, y: pt.y, height: 20, source: CaretSource::CursorFallback,
            monitor_work_area, dpi, input_box: None,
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

/// Compute the actual client bounds for this opening only. The saved size stays unchanged.
pub fn compute_popup_rect(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> RectI32 {
    let work = anchor.monitor_work_area;
    let scale = anchor.dpi.max(96) as f32 / 96.0;
    let gap = (INPUT_BOX_GAP_LOGICAL * scale).round() as i32;
    let (left, top, right, bottom) = (work.left + 10, work.top + 10, work.right - 10, work.bottom - 10);
    let w = popup_w.clamp(1, (right - left).max(1));
    let h = popup_h.clamp(1, (bottom - top).max(1));
    let center = |x: i32| (x - w / 2).clamp(left, (right - w).max(left));
    let bounds = |x, y, height| RectI32 { left: x, top: y, right: x + w, bottom: y + height };
    let Some(input) = anchor.input_box else {
        let offset = if anchor.source == CaretSource::CursorFallback {
            ((FIRST_CARD_CURSOR_Y_LOGICAL * scale).round() as i32).min(h / 2)
        } else { h / 2 };
        return bounds(center(anchor.x), (anchor.y - offset).clamp(top, (bottom - h).max(top)), h);
    };

    let x = center(input.left + input.width() / 2);
    let above = (input.top - gap - top).clamp(0, h);
    let below = (bottom - input.bottom - gap).clamp(0, h);
    let compact = ((MIN_COMPACT_HEIGHT_LOGICAL * scale).round() as i32).min(h);
    // Keep the bottom edge attached to the whole composer when attachments push it upward.
    if above >= compact {
        return bounds(x, input.top - gap - above, above);
    }
    if below == h {
        return bounds(x, input.bottom + gap, h);
    }
    let side_y = (input.top + input.height() / 2 - h / 2).clamp(top, (bottom - h).max(top));
    if input.right + gap + w <= right {
        return bounds(input.right + gap, side_y, h);
    }
    if input.left - gap - w >= left {
        return bounds(input.left - gap - w, side_y, h);
    }
    // No full-size placement fits. Keep the larger free strip clear of the editor.
    if above >= below && above > 0 { return bounds(x, input.top - gap - above, above); }
    if below > 0 { return bounds(x, input.bottom + gap, below); }
    // An input occupying the entire work area leaves no unobstructed vertical strip.
    bounds(x, top, h)
}

pub fn compute_popup_position(anchor: &CaretAnchor, popup_w: i32, popup_h: i32) -> (i32, i32) {
    let r = compute_popup_rect(anchor, popup_w, popup_h);
    (r.left, r.top)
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
    fn cursor_anchor_centers_horizontally_at_first_card_height() {
        assert_eq!(compute_popup_position(&sample_anchor(960, 540, 96, CaretSource::CursorFallback), 362, 497), (779, 388));
        assert_eq!(compute_popup_position(&sample_anchor(960, 320, 96, CaretSource::CursorFallback), 362, 760), (779, 168));
        assert_eq!(compute_popup_position(&sample_anchor(960, 540, 96, CaretSource::CursorFallback), 600, 532), (660, 388));
    }

    #[test]
    fn cursor_anchor_only_shifts_as_far_as_the_screen_edge_requires() {
        for (x, expected_left) in [(20, 10), (191, 10), (192, 11), (1700, 1519), (1729, 1548), (1900, 1548)] {
            assert_eq!(compute_popup_position(&sample_anchor(x, 540, 96, CaretSource::CursorFallback), 362, 497), (expected_left, 388));
        }
        assert_eq!(compute_popup_position(&sample_anchor(2600, 700, 144, CaretSource::CursorFallback), 543, 746), (2327, 472));
    }

    #[test]
    fn cursor_anchor_centers_on_negative_monitor_at_custom_widths() {
        let mut anchor = sample_anchor(-920, 500, 120, CaretSource::CursorFallback);
        anchor.monitor_work_area = rect(-1920, -100, 0, 980);
        for width in [320, 361, 362, 453, 680] {
            let (left, top) = compute_popup_position(&anchor, width, 532);
            assert_eq!((left + width / 2, top), (anchor.x, 310));
        }
    }

    #[test]
    fn cursor_anchor_scales_with_dpi_and_respects_short_popup_cap() {
        let a150 = sample_anchor(1200, 700, 144, CaretSource::CursorFallback);
        assert_eq!(compute_popup_position(&a150, 543, 746), (929, 472));
        assert_eq!(compute_popup_position(&a150, 543, 200), (929, 600));
        assert_eq!(compute_popup_position(&sample_anchor(1600, 900, 192, CaretSource::CursorFallback), 724, 994), (1238, 596));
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
            (500, 900, rect(380, 860, 750, 940), (384, 860 - 10 - 497)),
            (620, 920, rect(500, 880, 1300, 980), (719, 880 - 10 - 497)),
            (450, 60, rect(300, 42, 1200, 78), (569, 88)),
            (600, 500, rect(400, 260, 800, 660), (810, 212)),
            (1500, 500, rect(1380, 260, 1900, 660), (1380 - 10 - 362, 212)),
        ] {
            let mut a = sample_anchor(ax, ay, 96, CaretSource::CursorFallback);
            a.input_box = Some(box_rc);
            let pos = compute_popup_position(&a, 362, 497);
            assert_eq!(pos, expected);
            assert!(!popup_rect(pos.0, pos.1, 362, 497).intersects(box_rc));
        }
    }

    #[test]
    fn composer_stays_centered_when_mouse_moves_and_images_expand_above_text() {
        let text = rect(303, 594, 1015, 634);
        for (input, expected) in [
            (rect(291, 580, 1027, 678), rect(478, 38, 840, 570)),
            (rect(291, 450, 1027, 678), rect(478, 10, 840, 440)),
        ] {
            assert!(is_input_wrapper(text, input, 96));
            for (x, y) in [(-800, 250), (302, 540), (532, 610), (655, 50), (656, 650), (2200, 900)] {
                let mut a = sample_anchor(x, y, 96, CaretSource::CursorFallback);
                a.monitor_work_area = rect(0, 0, 1357, 694);
                a.input_box = Some(input);
                let popup = compute_popup_rect(&a, 362, 532);
                assert_eq!(popup, expected);
                assert!(!popup.intersects(input));
                assert_eq!(popup.bottom + 10, input.top);
                a.input_box = None;
                assert_eq!(compute_popup_rect(&a, 362, 532).height(), 532);
            }
        }
        assert!(!is_input_wrapper(text, rect(261, 82, 1057, 694), 96));
    }

    #[test]
    fn input_uses_its_own_monitor_and_scaled_gap_even_with_pointer_elsewhere() {
        let mut a = sample_anchor(950, 450, 144, CaretSource::UiaTextPattern2);
        a.monitor_work_area = rect(-1920, -100, 0, 980);
        a.input_box = Some(rect(-1520, 595, -416, 937));
        let r = compute_popup_rect(&a, 543, 798);
        assert_eq!((r.left + r.width() / 2, r.top, r.bottom), (-968, -90, 580));
        assert!(!r.intersects(a.input_box.unwrap()));
    }

    #[test]
    fn confined_wide_editor_uses_free_strip_without_overlapping() {
        let mut a = sample_anchor(500, 600, 96, CaretSource::CursorFallback);
        a.monitor_work_area = rect(0, 0, 900, 720);
        a.input_box = Some(rect(70, 200, 830, 480));
        assert_eq!(compute_popup_rect(&a, 362, 532), rect(269, 490, 631, 710));
    }

    #[test]
    fn sanity_filter_rejects_giant_editors_and_centers_on_cursor() {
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
        assert_eq!(compute_popup_position(&a, 362, 497), (779, 388));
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
