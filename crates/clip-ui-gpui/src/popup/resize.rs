use super::multiselect::SELECTION_BAR_HEIGHT;
use super::*;
use clip_win32::{RectI32, dwm::{cursor_screen_pos, is_left_mouse_down, monitor_work_area_for_hwnd, move_popup_client, set_popup_client_rect}};

const MIN_W: f32 = 360.;
const MIN_H: f32 = 420.;

pub(crate) fn normal_size(size: Option<[u32; 2]>) -> (f32, f32) {
    match size { Some([w, h]) => ((w as f32).max(MIN_W), (h as f32).max(MIN_H)), None => (POPUP_WIDTH_LOGICAL, POPUP_HEIGHT_LOGICAL) }
}

pub(super) fn fit_size(size: Option<[u32; 2]>, work: RectI32, dpi: u32) -> (i32, i32) {
    let (w, h) = normal_size(size);
    let scale = dpi.max(96) as f32 / 96.;
    (((w * scale).round() as i32).min((work.width() - 20).max(1)), ((h * scale).round() as i32).min((work.height() - 20).max(1)))
}

#[derive(Clone, Copy)]
pub(super) struct Handle(i32, i32);
const HANDLES: [Handle; 8] = [
    Handle(-1, 0), Handle(1, 0), Handle(0, -1), Handle(0, 1),
    Handle(-1, -1), Handle(1, -1), Handle(-1, 1), Handle(1, 1),
];

impl Handle {
    fn rect(self, start: RectI32, delta: (i32, i32), work: RectI32, scale: f32, preview: bool, lock: bool) -> RectI32 {
        let (w, h) = (start.width(), start.height());
        if w <= 0 || h <= 0 { return start; }
        let (mw, mh) = if preview { (super::preview::PREVIEW_SMALL_W, 480.) } else { (MIN_W, MIN_H) };
        let max_w = if self.0 < 0 { start.right - work.left } else { work.right - start.left }.max(w);
        let max_h = if self.1 < 0 { start.bottom - work.top } else { work.bottom - start.top }.max(h);
        let (min_w, min_h) = (((mw * scale).round() as i32).min(w), ((mh * scale).round() as i32).min(h));
        let (dx, dy) = (self.0 * delta.0, self.1 * delta.1);
        let (nw, nh) = if lock && self.0 != 0 && self.1 != 0 {
            let (wf, hf) = (w as f32, h as f32);
            let gain = 1. + (wf * dx as f32 + hf * dy as f32) / (wf * wf + hf * hf);
            let r = gain.clamp((min_w as f32 / wf).max(min_h as f32 / hf), (max_w as f32 / wf).min(max_h as f32 / hf));
            ((wf * r).round() as i32, (hf * r).round() as i32)
        } else {
            ((w + dx).clamp(min_w, max_w), (h + dy).clamp(min_h, max_h))
        };
        let left = if self.0 < 0 { start.right - nw } else { start.left };
        let top = if self.1 < 0 { start.bottom - nh } else { start.top };
        RectI32 { left, top, right: left + nw, bottom: top + nh }
    }
    fn cursor(self) -> CursorStyle {
        match (self.0, self.1) {
            (0, _) => CursorStyle::ResizeUpDown, (_, 0) => CursorStyle::ResizeLeftRight,
            (a, b) if a == b => CursorStyle::ResizeUpLeftDownRight, _ => CursorStyle::ResizeUpRightDownLeft,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum DragMode { Move, Resize(Handle) }
impl DragMode {
    fn rect(self, s: RectI32, d: (i32, i32), work: RectI32, scale: f32, preview: bool, lock: bool) -> RectI32 {
        match self {
            Self::Move => RectI32 { left: s.left + d.0, right: s.right + d.0, top: s.top + d.1, bottom: s.bottom + d.1 },
            Self::Resize(edge) => edge.rect(s, d, work, scale, preview, lock),
        }
    }
}

pub(super) struct WindowDrag { _task: gpui::Task<()>, saved_size: Option<[u32; 2]> }

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SelectionFrame { normal: RectI32, expanded: RectI32, bar_px: i32 }
impl SelectionFrame {
    // Expanding the image selection tray must not grow back over the focused composer.
    fn available_area(normal: RectI32, mut work: RectI32, input: Option<RectI32>) -> RectI32 {
        if let Some(input) = input && normal.left < input.right && normal.right > input.left {
            if normal.bottom <= input.top { work.bottom = work.bottom.min(normal.bottom); }
            if normal.top >= input.bottom { work.top = work.top.max(normal.top); }
        }
        work
    }

    const ROWS: f32 = 3.;
    const ROW_OVERHEAD: f32 = 60.;
    const PANEL_OVERHEAD: f32 = 93.;

    fn fit(normal: RectI32, bar_px: i32, work: RectI32, scale: f32) -> Self {
        let thumb = image_card_height(normal.width() as f32 / scale);
        let feed_h = ((Self::PANEL_OVERHEAD + Self::ROWS * (thumb + Self::ROW_OVERHEAD)) * scale).ceil() as i32;
        let height = (feed_h + (SELECTION_BAR_HEIGHT * scale).round() as i32).min(work.height()).max(normal.height());
        let top = normal.top.min(work.bottom - height).max(work.top);
        Self { normal, expanded: RectI32 { top, bottom: top + height, ..normal }, bar_px }
    }
    pub(super) fn thumbnail_height(self, scale: f32, preferred: f32) -> f32 {
        let avail = (self.expanded.height() - self.bar_px) as f32 / scale;
        ((avail - Self::PANEL_OVERHEAD) / Self::ROWS - Self::ROW_OVERHEAD).clamp(64., preferred)
    }
    fn restore(self, cur: RectI32) -> RectI32 {
        if cur.left == self.expanded.left && cur.top == self.expanded.top { self.normal }
        else { RectI32 { right: cur.left + self.normal.width(), bottom: cur.top + self.normal.height(), ..cur } }
    }
}

impl ClipboardPopup {
    pub(super) fn render_selection_slot(&mut self, width: f32, window: &Window, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let bar = self.render_multi_select_bar(width, window, theme, cx);
        let (previous, generation) = (self.selection_frame, self.open_gen);
        // Only resize the native window at the boundaries, never on intermediate frames.
        let target_bar_px = if bar.is_some() {
            (SELECTION_BAR_HEIGHT * window.scale_factor()).round() as i32
        } else { 0 };
        if target_bar_px != previous.map_or(0, |f| f.bar_px) {
            cx.spawn(async move |popup, cx| {
                let Ok(Some((hwnd, input))) = popup.update(cx, |v, cx| {
                    if !v.visible || v.open_gen != generation || v.window_drag.is_some()
                        || v.preview_image.is_some() || v.selection_frame != previous
                        || (target_bar_px == 0 && v.selection_bar_visible()) { return None; }
                    if target_bar_px > 0 && let Some(frame) = v.selection_frame.as_mut() {
                        frame.bar_px = target_bar_px; v.list_state.remeasure(); cx.notify(); return None;
                    }
                    v.hwnd_raw.map(|hwnd| (hwnd, v.input_bounds))
                }) else { return; };
                let (Some(cur), Some((work, dpi))) = (query_hwnd_screen_rect(hwnd), monitor_work_area_for_hwnd(hwnd)) else { return; };
                let normal = previous.map_or(cur, |f| f.restore(cur));
                let work = SelectionFrame::available_area(normal, work, input);
                let next = (target_bar_px > 0).then(|| SelectionFrame::fit(normal, target_bar_px, work, dpi.max(96) as f32 / 96.));
                let rect = next.map_or(normal, |f| f.expanded);
                if rect != cur && set_popup_client_rect(hwnd, rect.left, rect.top, rect.width(), rect.height()).is_err() { return; }
                let _ = popup.update(cx, |v, cx| {
                    if v.visible && v.open_gen == generation {
                        v.selection_frame = next; v.list_state.remeasure(); v.sync_outside_click_watch(None); cx.notify();
                    }
                });
            }).detach();
        }
        div().w_full().flex_shrink_0().children(bar)
    }

    pub(super) fn finish_window_drag(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(drag) = self.window_drag.take() else { return false; };
        if let Some(size) = drag.saved_size && self.selection_frame.is_none() {
            self.engine.update_config(|c| c.popup_size = Some(size));
        }
        self.sync_outside_click_watch(None);
        cx.notify();
        true
    }

    pub(super) fn start_window_drag(&mut self, mode: DragMode, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.visible || self.dialog_open { return; }
        self.finish_window_drag(cx);
        self.ctrl_tap_armed = false; self.attachment_press = None; self.end_preview_pan(cx);
        let (Some(hwnd), Some(start), Some((work, dpi))) = (
            self.hwnd_raw, self.hwnd_raw.and_then(query_hwnd_screen_rect), self.hwnd_raw.and_then(monitor_work_area_for_hwnd),
        ) else { return; };
        let (preview, generation) = (self.preview_image.is_some(), self.open_gen);
        if ev.click_count == 2 && matches!(mode, DragMode::Resize(Handle(1, 1))) {
            if preview { self.apply_preview_window_size(640., 640., window, cx); }
            else {
                self.engine.update_config(|c| c.popup_size = None);
                let (w, h) = fit_size(None, work, dpi);
                let (x, y) = (start.left.clamp(work.left, (work.right - w).max(work.left)), start.top.clamp(work.top, (work.bottom - h).max(work.top)));
                cx.spawn_in(window, async move |this, cx| {
                    if this.update_in(cx, |v, _, _| {
                        if !v.visible || v.open_gen != generation || v.preview_image.is_some() { return false; }
                        v.selection_frame = None; true
                    }).ok() == Some(true) { let _ = set_popup_client_rect(hwnd, x, y, w, h); }
                }).detach();
            }
            return;
        }
        let (scale, lock) = (dpi.max(96) as f32 / 96., ev.modifiers.shift);
        let origin = (start.left + (ev.position.x.as_f32() * scale).round() as i32, start.top + (ev.position.y.as_f32() * scale).round() as i32);
        let task = cx.spawn_in(window, async move |this, cx| {
            let (mut last, mut started, mut last_notify) = (start, false, Instant::now() - Duration::from_millis(16));
            while is_left_mouse_down() {
                let Some((x, y)) = cursor_screen_pos() else { break; };
                let delta = (x - origin.0, y - origin.1);
                started |= delta.0.abs().max(delta.1.abs()) >= (3. * scale).round() as i32;
                if started {
                    let rect = mode.rect(start, delta, work, scale, preview, lock);
                    if rect != last {
                        let res = match mode {
                            DragMode::Move => move_popup_client(hwnd, rect.left, rect.top),
                            DragMode::Resize(_) => set_popup_client_rect(hwnd, rect.left, rect.top, rect.width(), rect.height()),
                        };
                        if res.is_err() { break; }
                        last = rect;
                        if matches!(mode, DragMode::Resize(_)) && last_notify.elapsed() >= Duration::from_millis(16) {
                            last_notify = Instant::now();
                            let _ = this.update_in(cx, |v, _, cx| {
                                let sz = (rect.width() as f32 / scale, rect.height() as f32 / scale);
                                if let Some(st) = v.preview_image.as_mut() { v.preview_window_size = Some(sz); st.clamp_pan(); }
                                else if let Some(d) = v.window_drag.as_mut() { d.saved_size = (rect != start).then(|| [sz.0.round() as u32, sz.1.round() as u32]); }
                                cx.notify();
                            });
                        }
                    }
                }
                cx.background_executor().timer(Duration::from_millis(8)).await;
            }
            let _ = this.update_in(cx, |v, _, cx| {
                if matches!(mode, DragMode::Resize(_)) && last != start {
                    let sz = (last.width() as f32 / scale, last.height() as f32 / scale);
                    if let Some(st) = v.preview_image.as_mut() { v.preview_window_size = Some(sz); st.clamp_pan(); }
                    else if let Some(d) = v.window_drag.as_mut() { d.saved_size = Some([sz.0.round() as u32, sz.1.round() as u32]); }
                }
                v.finish_window_drag(cx)
            });
        });
        self.window_drag = Some(WindowDrag { _task: task, saved_size: None });
    }

    pub(super) fn render_window_handles(&self, theme: Theme, cx: &mut Context<Self>) -> Vec<AnyElement> {
        if !self.visible { return vec![]; }
        HANDLES.into_iter().enumerate().map(|(i, edge)| {
            let grip = edge.0 == 1 && edge.1 == 1;
            let mut el = div().id(("window-resize", i)).absolute().block_mouse_except_scroll().cursor(edge.cursor())
                .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev, w, cx| {
                    cx.stop_propagation(); this.start_window_drag(DragMode::Resize(edge), ev, w, cx);
                }));
            el = match edge.0 { -1 => el.left_0(), 1 => el.right_0(), _ => el.left(px(12.)).right(px(if edge.1 == 1 { 16. } else { 12. })) };
            el = match edge.1 { -1 => el.top_0(), 1 => el.bottom_0(), _ => el.top(px(12.)).bottom(px(if edge.0 == 1 { 16. } else { 12. })) };
            if edge.0 == 0 { el = el.h(px(if edge.1 == -1 { 3. } else { 5. })); }
            else if edge.1 == 0 { el = el.w(px(if edge.0 == 1 { 3. } else { 5. })); }
            else if grip {
                el = el.size(px(16.)).rounded_br(px(12.)).flex().items_center().justify_center()
                    .aria_label("拖动调整窗口，按住 Shift 等比缩放，双击恢复默认大小")
                    .hover(move |s| s.bg(theme.pill_active))
                    .tooltip(tooltip("拖动调大小 · Shift 等比 · 双击重置", theme))
                    .child(ui::ico("icons/resize-grip.svg", 14., theme.text_secondary));
            } else { el = el.size(px(12.)); }
            el.into_any_element()
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const WORK: RectI32 = RectI32 { left: -1920, top: -80, right: 0, bottom: 1000 };
    const START: RectI32 = RectI32 { left: -1250, top: 170, right: -842, bottom: 766 };

    #[test]
    fn selection_reserves_three_rows_and_only_adds_the_bar_once() {
        let normal = RectI32 { left: -1000, top: 10, right: -638, bottom: 507 };
        for m in [36, 76, 84, 200, 335] {
            let f = SelectionFrame::fit(normal, m, WORK, 1.);
            assert_eq!(f.expanded.top, normal.top); assert_eq!(f.expanded.height(), 783); assert_eq!(f.restore(f.expanded), normal);
        }
        let custom = RectI32 { right: -617, bottom: 756, ..normal };
        let exp = SelectionFrame::fit(custom, 84, WORK, 1.);
        assert_eq!(exp.expanded.height(), 808); assert_eq!(exp.restore(exp.expanded), custom);
        assert_eq!(SelectionFrame::fit(RectI32 { bottom: 970, ..normal }, 84, WORK, 1.).expanded.height(), 960);
    }

    #[test]
    fn constrained_selection_fits_three_images_at_high_dpi() {
        for scale in [1., 1.25, 1.5] {
            let normal = RectI32 { left: -1200, top: 0, right: -1200 + (360. * scale) as i32, bottom: (420. * scale) as i32 };
            let bar = (84. * scale) as i32;
            let f = SelectionFrame::fit(normal, bar, WORK, scale);
            let needed = (93. + 3. * (f.thumbnail_height(scale, image_card_height(360.)) + 60.)) * scale + bar as f32;
            assert!(needed <= f.expanded.height() as f32 + 0.01 && (needed - f.expanded.height() as f32).abs() < 1.);
            assert_eq!(f.restore(f.expanded), normal);
        }
    }

    #[test]
    fn image_selection_does_not_expand_over_the_composer() {
        let work = RectI32 { left: 0, top: 0, right: 1357, bottom: 694 };
        let normal = RectI32 { left: 478, top: 10, right: 840, bottom: 440 };
        let input = RectI32 { left: 291, top: 450, right: 1027, bottom: 678 };
        let area = SelectionFrame::available_area(normal, work, Some(input));
        let frame = SelectionFrame::fit(normal, 84, area, 1.);
        assert!(frame.expanded.bottom <= input.top - 10);
        assert_eq!(frame.restore(frame.expanded), normal);
        assert_eq!(SelectionFrame::available_area(normal, work, None), work);
    }

    #[test]
    fn selection_uses_available_space_and_restores_position() {
        let near = RectI32 { top: 400, bottom: 996, ..START };
        for extra in [36, 112, 1200] {
            let f = SelectionFrame::fit(near, extra, WORK, 1.);
            assert_eq!(f.expanded.bottom, WORK.bottom); assert_eq!(f.expanded.height(), (753 + 84).min(WORK.height())); assert_eq!(f.restore(f.expanded), near);
        }
    }

    #[test]
    fn title_drag_preserves_size_even_across_edges_and_with_shift() {
        for delta in [(-900, -400), (1000, 500), (0, 0)] {
            let r = DragMode::Move.rect(START, delta, WORK, 1.5, true, true);
            assert_eq!((r.left, r.top), (START.left + delta.0, START.top + delta.1));
            assert_eq!((r.width(), r.height()), (START.width(), START.height()));
        }
    }

    #[test]
    fn every_handle_leaves_its_opposite_edge_fixed() {
        for h in HANDLES {
            let r = h.rect(START, (40, 50), WORK, 1., false, false);
            assert_eq!(r.left, START.left + if h.0 < 0 { 40 } else { 0 });
            assert_eq!(r.right, START.right + if h.0 > 0 { 40 } else { 0 });
            assert_eq!(r.top, START.top + if h.1 < 0 { 50 } else { 0 });
            assert_eq!(r.bottom, START.bottom + if h.1 > 0 { 50 } else { 0 });
        }
    }

    #[test]
    fn size_tracks_dpi_and_work_area_without_overwriting_saved_size() {
        assert_eq!(fit_size(None, WORK, 96), (362, 497));
        assert_eq!(fit_size(None, WORK, 144), (543, 746));
        assert_eq!(fit_size(Some([408, 596]), WORK, 96), (408, 596));
        assert_eq!(fit_size(Some([500, 680]), WORK, 144), (750, 1020));
        assert_eq!(fit_size(Some([u32::MAX, u32::MAX]), WORK, 144), (1900, 1060));
        assert_eq!(fit_size(Some([1, 1]), WORK, 96), (360, 420));
        assert_eq!(fit_size(None, RectI32 { left: 0, top: 0, right: 400, bottom: 380 }, 192), (380, 360));
    }

    #[test]
    fn resize_bounds_and_preview_are_independent() {
        let s = Handle(1, 1).rect(START, (-500, -500), WORK, 1., false, false);
        assert_eq!((s.width(), s.height()), (360, 420));
        let p = Handle(1, 1).rect(START, (-500, -500), WORK, 1., true, false);
        assert_eq!((p.width(), p.height()), (408, 480));
        for h in HANDLES {
            let r = h.rect(START, (h.0 * 8000, h.1 * 8000), WORK, 1., false, false);
            assert!(r.left >= WORK.left && r.top >= WORK.top && r.right <= WORK.right && r.bottom <= WORK.bottom);
        }
    }

    #[test]
    fn shift_corner_drag_keeps_ratio_at_both_limits() {
        for h in HANDLES.into_iter().filter(|h| h.0 != 0 && h.1 != 0) {
            for amt in [-2000, 80, 9000] {
                let r = h.rect(START, (amt * h.0, 0), WORK, 1., false, true);
                assert!((r.width() as f32 - r.height() as f32 * 408. / 596.).abs() < 1.);
                assert!(r.width() >= 360 && r.height() >= 420);
                assert!(r.left >= WORK.left && r.top >= WORK.top && r.right <= WORK.right && r.bottom <= WORK.bottom);
            }
        }
    }
}
