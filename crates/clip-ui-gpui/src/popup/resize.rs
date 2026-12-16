use super::multiselect::SELECTION_BAR_HEIGHT;
use super::*;
use clip_win32::{
    RectI32,
    dwm::{
        cursor_screen_pos, is_left_mouse_down, monitor_work_area_for_hwnd, move_popup_client,
        set_popup_client_rect,
    },
};

const MIN_W: f32 = 360.;
const MIN_H: f32 = 420.;

pub(crate) fn normal_size(size: Option<[u32; 2]>) -> (f32, f32) {
    match size {
        Some([w, h]) => ((w as f32).max(MIN_W), (h as f32).max(MIN_H)),
        None => (POPUP_WIDTH_LOGICAL, POPUP_HEIGHT_LOGICAL),
    }
}

pub(super) fn fit_size(size: Option<[u32; 2]>, work: RectI32, dpi: u32) -> (i32, i32) {
    let (w, h) = normal_size(size);
    let scale = dpi.max(96) as f32 / 96.;
    (
        ((w * scale).round() as i32).min((work.width() - 20).max(1)),
        ((h * scale).round() as i32).min((work.height() - 20).max(1)),
    )
}

// -1 moves the leading edge, +1 moves the trailing edge, 0 leaves the axis alone.
#[derive(Clone, Copy)]
pub(super) struct Handle(i32, i32);
const HANDLES: [Handle; 8] = [
    Handle(-1, 0),
    Handle(1, 0),
    Handle(0, -1),
    Handle(0, 1),
    Handle(-1, -1),
    Handle(1, -1),
    Handle(-1, 1),
    Handle(1, 1),
];

impl Handle {
    fn rect(
        self,
        start: RectI32,
        delta: (i32, i32),
        work: RectI32,
        scale: f32,
        preview: bool,
        lock: bool,
    ) -> RectI32 {
        let w = start.width();
        let h = start.height();
        if w <= 0 || h <= 0 {
            return start;
        }
        let (mw, mh) = if preview {
            (super::preview::PREVIEW_SMALL_W, 480.)
        } else {
            (MIN_W, MIN_H)
        };
        // Preserve the opposite edge and never jump when already touching a work-area boundary.
        let max_w = if self.0 < 0 {
            start.right - work.left
        } else {
            work.right - start.left
        }
        .max(w);
        let max_h = if self.1 < 0 {
            start.bottom - work.top
        } else {
            work.bottom - start.top
        }
        .max(h);
        let min_w = ((mw * scale).round() as i32).min(w);
        let min_h = ((mh * scale).round() as i32).min(h);
        let dx = self.0 * delta.0;
        let dy = self.1 * delta.1;
        let (nw, nh) = if lock && self.0 != 0 && self.1 != 0 {
            let (w, h) = (w as f32, h as f32);
            let gain = 1. + (w * dx as f32 + h * dy as f32) / (w * w + h * h);
            let ratio = gain.clamp(
                (min_w as f32 / w).max(min_h as f32 / h),
                (max_w as f32 / w).min(max_h as f32 / h),
            );
            ((w * ratio).round() as i32, (h * ratio).round() as i32)
        } else {
            ((w + dx).clamp(min_w, max_w), (h + dy).clamp(min_h, max_h))
        };
        let left = if self.0 < 0 {
            start.right - nw
        } else {
            start.left
        };
        let top = if self.1 < 0 {
            start.bottom - nh
        } else {
            start.top
        };
        RectI32 {
            left,
            top,
            right: left + nw,
            bottom: top + nh,
        }
    }

    fn cursor(self) -> CursorStyle {
        match (self.0, self.1) {
            (0, _) => CursorStyle::ResizeUpDown,
            (_, 0) => CursorStyle::ResizeLeftRight,
            (a, b) if a == b => CursorStyle::ResizeUpLeftDownRight,
            _ => CursorStyle::ResizeUpRightDownLeft,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum DragMode {
    Move,
    Resize(Handle),
}

impl DragMode {
    fn rect(
        self,
        start: RectI32,
        delta: (i32, i32),
        work: RectI32,
        scale: f32,
        preview: bool,
        lock: bool,
    ) -> RectI32 {
        match self {
            Self::Move => RectI32 {
                left: start.left + delta.0,
                right: start.right + delta.0,
                top: start.top + delta.1,
                bottom: start.bottom + delta.1,
            },
            Self::Resize(edge) => edge.rect(start, delta, work, scale, preview, lock),
        }
    }
}

// Owning the task here makes mouse-up, dismissal and the next press synchronous
// cancellation points. Never post a second mouse-down to start a native move.
pub(super) struct WindowDrag {
    _task: gpui::Task<()>,
    saved_size: Option<[u32; 2]>,
}

// Keep the window fixed for the entire selection. Only the list layout
// responds to opening the optional sorting drawer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SelectionFrame {
    normal: RectI32,
    expanded: RectI32,
    bar_px: i32,
}

impl SelectionFrame {
    const ROWS: f32 = 3.;
    // A card adds 50 px of borders, padding and controls plus the 10 px gap.
    // 93 px accounts for the title, tabs and the 6 px inset after the last card.
    const ROW_OVERHEAD: f32 = 60.;
    const PANEL_OVERHEAD: f32 = 93.;

    fn fit(normal: RectI32, bar_px: i32, work: RectI32, scale: f32) -> Self {
        let thumb = image_card_height(normal.width() as f32 / scale);
        let cards_height = Self::PANEL_OVERHEAD + Self::ROWS * (thumb + Self::ROW_OVERHEAD);
        let feed_height = (cards_height * scale).ceil() as i32;
        let reserved = (SELECTION_BAR_HEIGHT * scale).round() as i32;
        let height = (feed_height + reserved)
            .min(work.height())
            .max(normal.height());
        let top = normal.top.min(work.bottom - height).max(work.top);
        let expanded = RectI32 {
            top,
            bottom: top + height,
            ..normal
        };
        Self {
            normal,
            expanded,
            bar_px,
        }
    }

    // If the work area is too short, reduce just the thumbnails, never the source images.
    pub(super) fn thumbnail_height(self, scale: f32, preferred: f32) -> f32 {
        let available = (self.expanded.height() - self.bar_px) as f32 / scale;
        let limit = (available - Self::PANEL_OVERHEAD) / Self::ROWS - Self::ROW_OVERHEAD;
        limit.clamp(64., preferred)
    }

    // Preserve intentional moves, but undo the automatic shift at the bottom of the screen.
    fn restore(self, current: RectI32) -> RectI32 {
        if current.left == self.expanded.left && current.top == self.expanded.top {
            return self.normal;
        }
        RectI32 {
            right: current.left + self.normal.width(),
            bottom: current.top + self.normal.height(),
            ..current
        }
    }
}

impl ClipboardPopup {
    pub(super) fn render_selection_slot(
        &mut self,
        width: f32,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let bar = self.render_multi_select_bar(width, window, theme, cx);
        let previous = self.selection_frame;
        let generation = self.open_gen;
        let popup = cx.weak_entity();
        div()
            .w_full()
            .flex_shrink_0()
            .children(bar)
            .on_children_prepainted(move |bounds, window, cx| {
                let bar_px = bounds.first().map_or(0, |b| {
                    (b.size.height.as_f32() * window.scale_factor()).round() as i32
                });
                if bar_px == previous.map_or(0, |f| f.bar_px) {
                    return;
                }
                // SetWindowPos sends synchronous bounds events. Leave the GPUI layout pass first.
                let popup = popup.clone();
                cx.spawn(async move |cx| {
                    let Ok(Some(hwnd)) = popup.update(cx, |view, cx| {
                        if !view.visible
                            || view.open_gen != generation
                            || view.window_drag.is_some()
                            || view.preview_image.is_some()
                            || view.selection_frame != previous
                            || view.selection_bar_visible() != (bar_px > 0)
                        {
                            return None;
                        }
                        if bar_px > 0
                            && let Some(frame) = view.selection_frame.as_mut()
                        {
                            // Drawer changes only affect available thumbnail space.
                            frame.bar_px = bar_px;
                            view.list_state.remeasure();
                            cx.notify();
                            return None;
                        }
                        view.hwnd_raw
                    }) else {
                        return;
                    };
                    let Some(current) = query_hwnd_screen_rect(hwnd) else {
                        return;
                    };
                    let Some((work, dpi)) = monitor_work_area_for_hwnd(hwnd) else {
                        return;
                    };
                    let normal = previous.map_or(current, |f| f.restore(current));
                    let next = (bar_px > 0).then(|| {
                        SelectionFrame::fit(normal, bar_px, work, dpi.max(96) as f32 / 96.)
                    });
                    let rect = next.map_or(normal, |f| f.expanded);
                    if rect != current
                        && set_popup_client_rect(
                            hwnd,
                            rect.left,
                            rect.top,
                            rect.width(),
                            rect.height(),
                        )
                        .is_err()
                    {
                        return;
                    }
                    let _ = popup.update(cx, |view, cx| {
                        if view.visible && view.open_gen == generation {
                            view.selection_frame = next;
                            view.list_state.remeasure();
                            view.sync_outside_click_watch(None);
                            cx.notify();
                        }
                    });
                })
                .detach();
            })
    }

    pub(super) fn finish_window_drag(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(drag) = self.window_drag.take() else {
            return false;
        };
        if let Some(size) = drag.saved_size
            && self.selection_frame.is_none()
        {
            self.engine.update_config(|c| c.popup_size = Some(size));
        }
        self.sync_outside_click_watch(None);
        cx.notify();
        true
    }

    pub(super) fn start_window_drag(
        &mut self,
        mode: DragMode,
        ev: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.visible || self.dialog_open {
            return;
        }
        self.finish_window_drag(cx);
        self.ctrl_tap_armed = false;
        self.attachment_press = None;
        self.end_preview_pan(cx);
        let Some(hwnd) = self.hwnd_raw else { return };
        let Some(start) = query_hwnd_screen_rect(hwnd) else {
            return;
        };
        let Some((work, dpi)) = monitor_work_area_for_hwnd(hwnd) else {
            return;
        };
        let preview = self.preview_image.is_some();
        let generation = self.open_gen;
        if ev.click_count == 2 && matches!(mode, DragMode::Resize(Handle(1, 1))) {
            if preview {
                self.apply_preview_window_size(640., 640., window, cx);
            } else {
                self.engine.update_config(|c| c.popup_size = None);
                let (w, h) = fit_size(None, work, dpi);
                let x = start.left.clamp(work.left, (work.right - w).max(work.left));
                let y = start.top.clamp(work.top, (work.bottom - h).max(work.top));
                cx.spawn_in(window, async move |this, cx| {
                    if this
                        .update_in(cx, |view, _, _| {
                            if !view.visible
                                || view.open_gen != generation
                                || view.preview_image.is_some()
                            {
                                return false;
                            }
                            view.selection_frame = None;
                            true
                        })
                        .ok()
                        == Some(true)
                    {
                        let _ = set_popup_client_rect(hwnd, x, y, w, h);
                    }
                })
                .detach();
            }
            return;
        }
        let scale = dpi.max(96) as f32 / 96.;
        let lock = ev.modifiers.shift;
        // Use the actual press, even if the pointer moves before the first frame.
        let origin = (
            start.left + (ev.position.x.as_f32() * scale).round() as i32,
            start.top + (ev.position.y.as_f32() * scale).round() as i32,
        );
        let task = cx.spawn_in(window, async move |this, cx| {
            let mut last = start;
            let mut started = false;
            while is_left_mouse_down() {
                let Some((x, y)) = cursor_screen_pos() else {
                    break;
                };
                let delta = (x - origin.0, y - origin.1);
                started |= delta.0.abs().max(delta.1.abs()) >= (3. * scale).round() as i32;
                if started {
                    let rect = mode.rect(start, delta, work, scale, preview, lock);
                    if rect != last {
                        let result = match mode {
                            DragMode::Move => move_popup_client(hwnd, rect.left, rect.top),
                            DragMode::Resize(_) => set_popup_client_rect(
                                hwnd,
                                rect.left,
                                rect.top,
                                rect.width(),
                                rect.height(),
                            ),
                        };
                        if result.is_err() {
                            break;
                        }
                        last = rect;
                        if matches!(mode, DragMode::Resize(_)) {
                            let _ = this.update_in(cx, |view, _, cx| {
                                let size =
                                    (rect.width() as f32 / scale, rect.height() as f32 / scale);
                                if let Some(st) = view.preview_image.as_mut() {
                                    view.preview_window_size = Some(size);
                                    st.clamp_pan();
                                } else if let Some(drag) = view.window_drag.as_mut() {
                                    drag.saved_size = (rect != start)
                                        .then(|| [size.0.round() as u32, size.1.round() as u32]);
                                }
                                cx.notify();
                            });
                        }
                    }
                }
                cx.background_executor()
                    .timer(Duration::from_millis(8))
                    .await;
            }
            let _ = this.update_in(cx, |view, _, cx| view.finish_window_drag(cx));
        });
        self.window_drag = Some(WindowDrag {
            _task: task,
            saved_size: None,
        });
    }

    pub(super) fn render_window_handles(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        if !self.visible {
            return vec![];
        }
        HANDLES
            .into_iter()
            .enumerate()
            .map(|(i, edge)| {
                let grip = edge.0 == 1 && edge.1 == 1;
                let mut el = div()
                    .id(("window-resize", i))
                    .absolute()
                    .block_mouse_except_scroll()
                    .cursor(edge.cursor())
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, ev, w, cx| {
                            cx.stop_propagation();
                            this.start_window_drag(DragMode::Resize(edge), ev, w, cx);
                        }),
                    );
                el = match edge.0 {
                    -1 => el.left_0(),
                    1 => el.right_0(),
                    _ => el
                        .left(px(12.))
                        .right(px(if edge.1 == 1 { 16. } else { 12. })),
                };
                el = match edge.1 {
                    -1 => el.top_0(),
                    1 => el.bottom_0(),
                    _ => el
                        .top(px(12.))
                        .bottom(px(if edge.0 == 1 { 16. } else { 12. })),
                };
                if edge.0 == 0 {
                    el = el.h(px(if edge.1 == -1 { 3. } else { 5. }))
                } else if edge.1 == 0 {
                    el = el.w(px(if edge.0 == 1 { 3. } else { 5. }))
                } else if grip {
                    el = el
                        .size(px(16.))
                        .rounded_br(px(12.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .aria_label("拖动调整窗口，按住 Shift 等比缩放，双击恢复默认大小")
                        .hover(move |s| s.bg(theme.pill_active))
                        .tooltip(tooltip("拖动调大小 · Shift 等比 · 双击重置", theme))
                        .child(
                            svg()
                                .path("icons/resize-grip.svg")
                                .size(px(14.))
                                .text_color(theme.text_secondary),
                        );
                } else {
                    el = el.size(px(12.))
                }
                el.into_any_element()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: RectI32 = RectI32 {
        left: -1920,
        top: -80,
        right: 0,
        bottom: 1000,
    };
    const START: RectI32 = RectI32 {
        left: -1250,
        top: 170,
        right: -842,
        bottom: 766,
    };

    #[test]
    fn selection_reserves_three_rows_and_only_adds_the_bar_once() {
        let normal = RectI32 {
            left: -1000,
            top: 10,
            right: -638,
            bottom: 507,
        };
        for measured in [36, 76, 84, 200, 335] {
            let frame = SelectionFrame::fit(normal, measured, WORK, 1.);
            assert_eq!(frame.expanded.top, normal.top);
            assert_eq!(frame.expanded.height(), 783);
            assert_eq!(frame.restore(frame.expanded), normal);
        }
        let custom = RectI32 {
            right: -617,
            bottom: 756,
            ..normal
        };
        let expanded = SelectionFrame::fit(custom, 84, WORK, 1.);
        assert_eq!(expanded.expanded.height(), 808);
        assert_eq!(expanded.restore(expanded.expanded), custom);
        let tall = RectI32 {
            bottom: 970,
            ..normal
        };
        assert_eq!(
            SelectionFrame::fit(tall, 84, WORK, 1.).expanded.height(),
            960
        );
    }

    #[test]
    fn constrained_selection_fits_three_images_at_high_dpi() {
        for scale in [1., 1.25, 1.5] {
            let normal = RectI32 {
                left: -1200,
                top: 0,
                right: -1200 + (360. * scale) as i32,
                bottom: (420. * scale) as i32,
            };
            let bar = (84. * scale) as i32;
            let f = SelectionFrame::fit(normal, bar, WORK, scale);
            let preferred = image_card_height(360.);
            let thumbnail = f.thumbnail_height(scale, preferred);
            let needed = (93. + 3. * (thumbnail + 60.)) * scale + bar as f32;
            assert!(needed <= f.expanded.height() as f32 + 0.01);
            assert!((needed - f.expanded.height() as f32).abs() < 1.);
            assert_eq!(f.restore(f.expanded), normal);
        }
    }

    #[test]
    fn selection_uses_available_space_and_restores_position() {
        let near_bottom = RectI32 {
            top: 400,
            bottom: 996,
            ..START
        };
        for extra in [36, 112, 1200] {
            let f = SelectionFrame::fit(near_bottom, extra, WORK, 1.);
            assert_eq!(f.expanded.bottom, WORK.bottom);
            assert_eq!(f.expanded.height(), (753 + 84).min(WORK.height()));
            assert_eq!(f.restore(f.expanded), near_bottom);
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
        for handle in HANDLES {
            let r = handle.rect(START, (40, 50), WORK, 1., false, false);
            assert_eq!(r.left, START.left + if handle.0 < 0 { 40 } else { 0 });
            assert_eq!(r.right, START.right + if handle.0 > 0 { 40 } else { 0 });
            assert_eq!(r.top, START.top + if handle.1 < 0 { 50 } else { 0 });
            assert_eq!(r.bottom, START.bottom + if handle.1 > 0 { 50 } else { 0 });
        }
    }

    #[test]
    fn size_tracks_dpi_and_work_area_without_overwriting_saved_size() {
        assert_eq!(fit_size(None, WORK, 96), (362, 497));
        assert_eq!(fit_size(None, WORK, 144), (543, 746));
        assert_eq!(fit_size(Some([408, 596]), WORK, 96), (408, 596));
        assert_eq!(fit_size(Some([500, 680]), WORK, 144), (750, 1020));
        assert_eq!(
            fit_size(Some([u32::MAX, u32::MAX]), WORK, 144),
            (1900, 1060)
        );
        assert_eq!(fit_size(Some([1, 1]), WORK, 96), (360, 420));
        let small = RectI32 {
            left: 0,
            top: 0,
            right: 400,
            bottom: 380,
        };
        assert_eq!(fit_size(None, small, 192), (380, 360));
    }

    #[test]
    fn resize_bounds_and_preview_are_independent() {
        let small = Handle(1, 1).rect(START, (-500, -500), WORK, 1., false, false);
        assert_eq!((small.width(), small.height()), (360, 420));
        let prev = Handle(1, 1).rect(START, (-500, -500), WORK, 1., true, false);
        assert_eq!((prev.width(), prev.height()), (408, 480));
        for handle in HANDLES {
            let r = handle.rect(
                START,
                (handle.0 * 8000, handle.1 * 8000),
                WORK,
                1.,
                false,
                false,
            );
            assert!(
                r.left >= WORK.left
                    && r.top >= WORK.top
                    && r.right <= WORK.right
                    && r.bottom <= WORK.bottom
            );
        }
    }

    #[test]
    fn shift_corner_drag_keeps_ratio_at_both_limits() {
        for handle in HANDLES.into_iter().filter(|h| h.0 != 0 && h.1 != 0) {
            for amount in [-2000, 80, 9000] {
                let r = handle.rect(START, (amount * handle.0, 0), WORK, 1., false, true);
                assert!((r.width() as f32 - r.height() as f32 * 408. / 596.).abs() < 1.);
                assert!(r.width() >= 360 && r.height() >= 420);
                assert!(
                    r.left >= WORK.left
                        && r.top >= WORK.top
                        && r.right <= WORK.right
                        && r.bottom <= WORK.bottom
                );
            }
        }
    }
}
