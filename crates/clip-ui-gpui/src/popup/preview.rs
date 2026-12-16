use super::*;
use clip_win32::dwm::{resize_popup_centered, set_popup_client_rect};
use gpui::{Bounds, MouseMoveEvent, Pixels, Point, ScrollDelta, ScrollEvent};
use std::cell::Cell;
use std::rc::Rc;

const MIN_ZOOM: f32 = 1.0;
const MAX_ZOOM: f32 = 8.0;
const DOUBLE_CLICK_ZOOM: f32 = 2.5;
const STAGE_PAD: f32 = 8.0;

/// Compact preview preset, independent of the history window.
pub(super) const PREVIEW_SMALL_W: f32 = 408.0;
const PREVIEW_SMALL_H: f32 = 596.0;
/// Default medium preview window size (logical px) when entering Image Preview.
const PREVIEW_DEFAULT_W: f32 = 640.0;
const PREVIEW_DEFAULT_H: f32 = 640.0;
/// Enlarged preview preset (auto-clamped to 94% of monitor work area).
const PREVIEW_LARGE_W: f32 = 980.0;
const PREVIEW_LARGE_H: f32 = 760.0;

#[derive(Clone)]
pub(super) struct ImagePreviewState {
    pub item: Arc<ClipItem>,
    pub image: Option<Arc<gpui::RenderImage>>,
    pub dims: Option<(u32, u32)>,
    pub loading: bool,
    pub failed: bool,
    pub load_gen: u64,
    pub zoom: f32,
    pub pan_x: f32,
    pub pan_y: f32,
    pub stage_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    pub pan_drag: Option<(Point<Pixels>, f32, f32)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct ImageLayout {
    disp_w: f32,
    disp_h: f32,
    left: f32,
    top: f32,
    pan_x: f32,
    pan_y: f32,
}

/// Pure aspect-preserving image geometry + pan clamping for the preview viewport.
fn compute_image_layout(
    vw: f32,
    vh: f32,
    iw: f32,
    ih: f32,
    zoom: f32,
    pan_x: f32,
    pan_y: f32,
) -> ImageLayout {
    let vw = vw.max(64.0);
    let vh = vh.max(64.0);
    let iw = iw.max(1.0);
    let ih = ih.max(1.0);
    let z = zoom.clamp(MIN_ZOOM, MAX_ZOOM);

    let avail_w = (vw - STAGE_PAD * 2.0).max(32.0);
    let avail_h = (vh - STAGE_PAD * 2.0).max(32.0);
    let fit_scale = (avail_w / iw).min(avail_h / ih);
    let disp_w = iw * fit_scale * z;
    let disp_h = ih * fit_scale * z;

    let max_pan_x = ((disp_w - vw) * 0.5).max(0.0);
    let max_pan_y = ((disp_h - vh) * 0.5).max(0.0);
    let (clamped_x, clamped_y) = if z <= 1.001 {
        (0.0, 0.0)
    } else {
        (
            pan_x.clamp(-max_pan_x, max_pan_x),
            pan_y.clamp(-max_pan_y, max_pan_y),
        )
    };
    let left = (vw - disp_w) * 0.5 + clamped_x;
    let top = (vh - disp_h) * 0.5 + clamped_y;

    ImageLayout {
        disp_w,
        disp_h,
        left,
        top,
        pan_x: clamped_x,
        pan_y: clamped_y,
    }
}

/// Cursor-anchored zoom: keeps the exact image pixel under `(cursor_x, cursor_y)`
/// (viewport-local coordinates) stationary when zooming from `old_zoom` to `new_zoom`.
fn zoom_at_viewport_point(
    vw: f32,
    vh: f32,
    iw: f32,
    ih: f32,
    old_zoom: f32,
    new_zoom: f32,
    pan_x: f32,
    pan_y: f32,
    cursor_x: f32,
    cursor_y: f32,
) -> (f32, f32, f32) {
    let z_old = old_zoom.clamp(MIN_ZOOM, MAX_ZOOM);
    let z_new = new_zoom.clamp(MIN_ZOOM, MAX_ZOOM);
    if z_new <= 1.005 {
        return (MIN_ZOOM, 0.0, 0.0);
    }
    let ratio = z_new / z_old;
    let cx = cursor_x - vw * 0.5;
    let cy = cursor_y - vh * 0.5;
    let next_pan_x = cx - (cx - pan_x) * ratio;
    let next_pan_y = cy - (cy - pan_y) * ratio;
    let layout = compute_image_layout(vw, vh, iw, ih, z_new, next_pan_x, next_pan_y);
    (z_new, layout.pan_x, layout.pan_y)
}

impl ImagePreviewState {
    fn stage_size_and_origin(&self) -> (f32, f32, f32, f32) {
        if let Some(b) = self.stage_bounds.get() {
            let w = f32::from(b.size.width).max(64.0);
            let h = f32::from(b.size.height).max(64.0);
            (w, h, f32::from(b.origin.x), f32::from(b.origin.y))
        } else {
            (384.0, 380.0, 12.0, 86.0)
        }
    }

    fn image_aspect_dims(&self, fallback_w: f32, fallback_h: f32) -> (f32, f32) {
        match self.dims {
            Some((w, h)) if w > 0 && h > 0 => (w as f32, h as f32),
            _ => (fallback_w, fallback_h),
        }
    }

    pub(super) fn clamp_pan(&mut self) {
        let (vw, vh, _, _) = self.stage_size_and_origin();
        let (iw, ih) = self.image_aspect_dims(vw, vh);
        let lay = compute_image_layout(vw, vh, iw, ih, self.zoom, self.pan_x, self.pan_y);
        self.pan_x = lay.pan_x;
        self.pan_y = lay.pan_y;
    }

    fn reset_view(&mut self) {
        self.zoom = MIN_ZOOM;
        self.pan_x = 0.0;
        self.pan_y = 0.0;
        self.pan_drag = None;
    }
}

impl ClipboardPopup {
    pub(super) fn is_previewable_image(item: &ClipItem) -> bool {
        item.kind == ItemKind::Image || CoreEngine::is_single_image_file(item)
    }

    // Full-resolution frames are owned only by the preview. The card cache
    // handles disposal for a shared low-resolution frame.
    pub(super) fn take_preview(&mut self, cx: &mut Context<Self>) -> Option<Arc<ClipItem>> {
        let state = self.preview_image.take()?;
        if let Some(image) = state.image {
            let shared = self.cached_thumbnail(&state.item).is_some_and(|t| Arc::ptr_eq(&t, &image));
            if !shared {
                cx.drop_image(image, None);
            }
        }
        Some(state.item)
    }

    pub(super) fn open_image_preview(
        &mut self,
        item: Arc<ClipItem>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !Self::is_previewable_image(&item) {
            return;
        }
        let entering_preview = self.preview_image.is_none();
        self.settings_open = false;
        self.more_open = false;
        self.editor = None;
        self.expanded = None;

        // Snapshot compact popup rect before expanding into preview mode so exiting
        // Preview restores the exact original position and user-selected size.
        if entering_preview {
            if let Some(hwnd) = self.hwnd_raw {
                self.preview_saved_rect = query_hwnd_screen_rect(hwnd);
            }
        }

        let id = item.id;
        let cached_img = self.cached_thumbnail(&item);
        let cached_dims = self.image_dims.get(&id).copied().or_else(|| {
            item.formats
                .iter()
                .find(|f| f.format_kind == "image")
                .and_then(|f| Some((f.width?, f.height?)))
        });

        self.preview_gen = self.preview_gen.wrapping_add(1);
        let load_gen = self.preview_gen;
        let needs_full_load = item.kind == ItemKind::Files || cached_img.is_none() || cached_dims.is_none_or(|(w, h)| w.max(h) > thumbnails::EDGE);

        let prev_bounds = self
            .preview_image
            .as_ref()
            .map(|p| p.stage_bounds.clone())
            .unwrap_or_else(|| Rc::new(Cell::new(None)));

        self.take_preview(cx);
        self.preview_image = Some(ImagePreviewState {
            item: item.clone(),
            image: cached_img,
            dims: cached_dims,
            loading: needs_full_load,
            failed: false,
            load_gen,
            zoom: MIN_ZOOM,
            pan_x: 0.0,
            pan_y: 0.0,
            stage_bounds: prev_bounds,
            pan_drag: None,
        });
        self.view_gen = self.view_gen.wrapping_add(1);
        cx.notify();

        if entering_preview {
            let (target_w, target_h) = self
                .preview_window_size
                .unwrap_or((PREVIEW_DEFAULT_W, PREVIEW_DEFAULT_H));
            self.apply_preview_window_size(target_w, target_h, window, cx);
        }

        if needs_full_load {
            let engine = self.engine.clone();
            let generation = self.open_gen;
            // Decode up to 4K native pixels so zooming up to 8x stays razor-sharp!
            let max_edge = if item.kind == ItemKind::Files {
                Some(3840)
            } else {
                None
            };
            let task = cx
                .background_executor()
                .spawn(async move {
                    let (bytes, w, h) = engine.load_item_preview_png(&item, max_edge).ok()??;
                    Some((thumbnails::decode(&bytes, false)?, w, h))
                });
            cx.spawn(async move |this, cx| {
                let data = task.await;
                let _ = this.update(cx, |view, cx| {
                    if !view.visible || view.open_gen != generation {
                        return;
                    }
                    let Some(ref mut state) = view.preview_image else {
                        return;
                    };
                    if state.load_gen != load_gen {
                        return;
                    }
                    state.loading = false;
                    if let Some((full_image, w, h)) = data {
                        if w > 0 && h > 0 {
                            state.dims = Some((w, h));
                            view.image_dims.insert(id, (w, h));
                        }
                        state.image = Some(full_image);
                        state.failed = false;
                        state.clamp_pan();
                    } else if state.image.is_none() {
                        state.failed = true;
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }

    pub(super) fn apply_preview_window_size(
        &mut self,
        logical_w: f32,
        logical_h: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.preview_window_size = Some((logical_w, logical_h));
        let Some(hwnd) = self.hwnd_raw else {
            return;
        };
        let generation = self.open_gen;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(250));
        cx.spawn_in(window, async move |this, cx| {
            let ok = this
                .update_in(cx, |view, _, _| {
                    view.visible && view.open_gen == generation && view.preview_image.is_some()
                })
                .ok()
                == Some(true);
            if !ok {
                return;
            }
            if let Ok(rect) = resize_popup_centered(hwnd, logical_w, logical_h) {
                let _ = this.update_in(cx, |view, _, cx| {
                    view.sync_outside_click_watch(Some((
                        rect.left,
                        rect.top,
                        rect.right,
                        rect.bottom,
                    )));
                    if let Some(ref mut st) = view.preview_image {
                        st.clamp_pan();
                    }
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn restore_normal_popup_rect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(saved) = self.preview_saved_rect.take() else {
            return;
        };
        let Some(hwnd) = self.hwnd_raw else {
            return;
        };
        let generation = self.open_gen;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(200));
        cx.spawn_in(window, async move |this, cx| {
            let ok = this
                .update_in(cx, |view, _, _| {
                    view.visible && view.open_gen == generation && view.preview_image.is_none()
                })
                .ok()
                == Some(true);
            if !ok {
                return;
            }
            if set_popup_client_rect(hwnd, saved.left, saved.top, saved.width(), saved.height())
                .is_ok()
            {
                let _ = this.update_in(cx, |view, _, cx| {
                    view.sync_outside_click_watch(Some((
                        saved.left,
                        saved.top,
                        saved.right,
                        saved.bottom,
                    )));
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub(super) fn cycle_preview_window_size(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cur_w = f32::from(window.viewport_size().width);
        let (next_w, next_h) = if cur_w < 540.0 {
            (PREVIEW_DEFAULT_W, PREVIEW_DEFAULT_H)
        } else if cur_w < 840.0 {
            (PREVIEW_LARGE_W, PREVIEW_LARGE_H)
        } else {
            (PREVIEW_SMALL_W, PREVIEW_SMALL_H)
        };
        self.apply_preview_window_size(next_w, next_h, window, cx);
    }

    pub(super) fn step_preview_window_size(
        &mut self,
        enlarge: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let vp = window.viewport_size();
        let cur_w = f32::from(vp.width);
        let cur_h = f32::from(vp.height);
        let (dw, dh) = if enlarge {
            (180.0, 120.0)
        } else {
            (-180.0, -120.0)
        };
        let next_w = (cur_w + dw).clamp(PREVIEW_SMALL_W, 1600.0);
        let next_h = (cur_h + dh).clamp(500.0, 1200.0);
        self.apply_preview_window_size(next_w, next_h, window, cx);
    }

    pub(super) fn close_image_preview(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.take_preview(cx).is_some() {
            self.window_drag = None;
            self.view_gen = self.view_gen.wrapping_add(1);
            self.restore_normal_popup_rect(window, cx);
            cx.notify();
        }
    }

    pub(super) fn step_image_preview(
        &mut self,
        delta: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(curr_id) = self.preview_image.as_ref().map(|p| p.item.id) else {
            return;
        };
        if self.image_rows.len() <= 1 {
            return;
        }
        let Some(pos) = self.image_rows.iter().position(|&ix| self.items[ix].id == curr_id) else {
            return;
        };
        let next = (pos as isize + delta).rem_euclid(self.image_rows.len() as isize) as usize;
        self.open_image_preview(self.items[self.image_rows[next]].clone(), window, cx);
    }

    pub(super) fn zoom_preview_by_factor(
        &mut self,
        factor: f32,
        cursor_window_pos: Option<Point<Pixels>>,
        cx: &mut Context<Self>,
    ) {
        let Some(ref mut st) = self.preview_image else {
            return;
        };
        let (vw, vh, ox, oy) = st.stage_size_and_origin();
        let (iw, ih) = st.image_aspect_dims(vw, vh);
        let (cx_local, cy_local) = match cursor_window_pos {
            Some(p) => (
                (f32::from(p.x) - ox).clamp(0.0, vw),
                (f32::from(p.y) - oy).clamp(0.0, vh),
            ),
            None => (vw * 0.5, vh * 0.5),
        };
        let next_zoom = (st.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM);
        let (z, px_next, py_next) = zoom_at_viewport_point(
            vw, vh, iw, ih, st.zoom, next_zoom, st.pan_x, st.pan_y, cx_local, cy_local,
        );
        st.zoom = z;
        st.pan_x = px_next;
        st.pan_y = py_next;
        if st.zoom <= 1.005 {
            st.pan_drag = None;
        }
        cx.notify();
    }

    pub(super) fn reset_preview_zoom(&mut self, cx: &mut Context<Self>) {
        if let Some(ref mut st) = self.preview_image {
            st.reset_view();
            cx.notify();
        }
    }

    fn handle_preview_wheel(&mut self, ev: &ScrollEvent, cx: &mut Context<Self>) {
        let factor = match ev.delta {
            ScrollDelta::Lines(pt) => {
                let dy = if pt.y.abs() > 0.001 { pt.y } else { pt.x };
                if dy.abs() < 0.001 {
                    return;
                }
                let notches = (dy.abs() / 3.0).clamp(0.5, 3.0);
                if dy > 0.0 {
                    1.22_f32.powf(notches)
                } else {
                    (1.0 / 1.22_f32).powf(notches)
                }
            }
            ScrollDelta::Pixels(pt) => {
                let dy = f32::from(pt.y);
                if dy.abs() < 0.5 {
                    return;
                }
                (1.0 + dy * 0.0045).clamp(0.72, 1.38)
            }
        };
        self.zoom_preview_by_factor(factor, Some(ev.position), cx);
    }

    fn handle_preview_mouse_down(&mut self, ev: &MouseDownEvent, cx: &mut Context<Self>) {
        let Some(ref mut st) = self.preview_image else {
            return;
        };
        if ev.click_count >= 2 {
            if st.zoom > 1.05 {
                st.reset_view();
            } else {
                let (vw, vh, ox, oy) = st.stage_size_and_origin();
                let (iw, ih) = st.image_aspect_dims(vw, vh);
                let cx_local = (f32::from(ev.position.x) - ox).clamp(0.0, vw);
                let cy_local = (f32::from(ev.position.y) - oy).clamp(0.0, vh);
                let (z, px_next, py_next) = zoom_at_viewport_point(
                    vw,
                    vh,
                    iw,
                    ih,
                    st.zoom,
                    DOUBLE_CLICK_ZOOM,
                    st.pan_x,
                    st.pan_y,
                    cx_local,
                    cy_local,
                );
                st.zoom = z;
                st.pan_x = px_next;
                st.pan_y = py_next;
                st.pan_drag = None;
            }
            cx.notify();
            return;
        }
        if st.zoom > 1.005 {
            st.pan_drag = Some((ev.position, st.pan_x, st.pan_y));
            cx.notify();
        }
    }

    pub(super) fn handle_preview_mouse_move(
        &mut self,
        ev: &MouseMoveEvent,
        cx: &mut Context<Self>,
    ) {
        let Some(ref mut st) = self.preview_image else {
            return;
        };
        let Some((start_pos, start_px, start_py)) = st.pan_drag else {
            return;
        };
        if ev.pressed_button != Some(MouseButton::Left) {
            st.pan_drag = None;
            cx.notify();
            return;
        }
        let dx = f32::from(ev.position.x - start_pos.x);
        let dy = f32::from(ev.position.y - start_pos.y);
        let (vw, vh, _, _) = st.stage_size_and_origin();
        let (iw, ih) = st.image_aspect_dims(vw, vh);
        let lay = compute_image_layout(vw, vh, iw, ih, st.zoom, start_px + dx, start_py + dy);
        st.pan_x = lay.pan_x;
        st.pan_y = lay.pan_y;
        cx.notify();
    }

    pub(super) fn end_preview_pan(&mut self, cx: &mut Context<Self>) {
        if let Some(ref mut st) = self.preview_image {
            if st.pan_drag.take().is_some() {
                cx.notify();
            }
        }
    }

    pub(super) fn copy_item_as_image(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx
            .background_executor()
            .spawn(async move { engine.copy_item_as_image(id) });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |view, cx| match outcome {
                Ok(()) => view.set_toast("已复制原图到剪贴板（可直接 Ctrl+V）", false, cx),
                Err(e) => view.set_toast(format!("复制图片失败 {e}"), true, cx),
            });
        })
        .detach();
    }

    pub(super) fn copy_item_as_files(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx
            .background_executor()
            .spawn(async move { engine.copy_item_as_files(id) });
        cx.spawn(async move |this, cx| {
            let outcome = task.await;
            let _ = this.update(cx, |view, cx| match outcome {
                Ok(()) => view.set_toast("已复制文件对象（适合粘贴到资源管理器）", false, cx),
                Err(e) => view.set_toast(format!("复制文件失败 {e}"), true, cx),
            });
        })
        .detach();
    }

    pub(super) fn render_image_preview_view(
        &self,
        theme: Theme,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(ref state) = self.preview_image else {
            return div().into_any_element();
        };
        let item = state.item.clone();
        let item_id = item.id;
        let app = item
            .source_app
            .as_deref()
            .map(short_app_name)
            .unwrap_or_else(|| "剪贴板".into());
        let copy_ts = format_copy_timestamp(item.last_used_at, false);
        let is_file = item.kind == ItemKind::Files;
        let file_entry = item.file_entries.first();
        let file_mtime = file_entry.and_then(|f| f.modified_at_ms).or_else(|| {
            self.file_mtime_cache
                .get(&item_id)
                .and_then(|v| v.first().copied().flatten())
        });
        let byte_size = if is_file {
            file_entry.map(|f| f.size_bytes).unwrap_or(0)
        } else {
            item.formats
                .iter()
                .find(|f| f.format_kind == "image")
                .map(|f| f.raw_size)
                .unwrap_or(0)
        };
        let zoom_pct = (state.zoom * 100.0).round() as u32;
        let is_zoomed = state.zoom > 1.005;
        let is_dragging = state.pan_drag.is_some();
        let win_w = f32::from(window.viewport_size().width);
        let is_large_window = win_w >= 820.0;

        let meta_badge = match (state.dims, byte_size > 0) {
            (Some((w, h)), true) => format!("{w} × {h}  ·  {}", format_bytes(byte_size)),
            (Some((w, h)), false) => format!("{w} × {h}"),
            (None, true) => format_bytes(byte_size),
            (None, false) => "图片预览".into(),
        };

        let gallery_pos = self.image_rows.iter().position(|&ix| self.items[ix].id == item_id);
        let gallery_total = self.image_rows.len();

        let stage_bounds_cell = state.stage_bounds.clone();
        let (vw, vh, _, _) = state.stage_size_and_origin();
        let (iw, ih) = state.image_aspect_dims(vw, vh);
        let img_layout = compute_image_layout(vw, vh, iw, ih, state.zoom, state.pan_x, state.pan_y);

        let stage_cursor = if is_dragging {
            CursorStyle::ClosedHand
        } else if is_zoomed {
            CursorStyle::OpenHand
        } else {
            CursorStyle::PointingHand
        };

        div()
            .id("image-preview-lightbox")
            .relative()
            .flex_1()
            .w_full()
            .px(px(12.0))
            .pb(px(10.0))
            .pt(px(2.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .overflow_hidden()
            // Top bar: Back + App/Time + Zoom Controls + Window Resize Controls + Prev/Next
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .id("img-prev-back")
                                    .role(gpui::Role::Button)
                                    .aria_label("返回列表")
                                    .cursor_pointer()
                                    .px(px(8.0))
                                    .h(px(26.0))
                                    .rounded(px(7.0))
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .hover(move |s| s.bg(theme.card_hover))
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(11.5))
                                    .text_color(theme.text_primary)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.close_image_preview(window, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/x.svg")
                                            .size(px(12.0))
                                            .text_color(theme.text_secondary),
                                    )
                                    .child("返回"),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .flex_1()
                                    .whitespace_nowrap()
                                    .overflow_hidden()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!("{app} · {copy_ts}")),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(4.0))
                            .flex_shrink_0()
                            // Zoom control pill: [-] [100%] [+]
                            .child(
                                div()
                                    .h(px(26.0))
                                    .px(px(2.5))
                                    .rounded(px(7.0))
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(if is_zoomed {
                                        theme.border_accent
                                    } else {
                                        theme.border
                                    })
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(1.5))
                                    .child(
                                        div()
                                            .id("img-zoom-out")
                                            .role(gpui::Role::Button)
                                            .aria_label("缩小图片")
                                            .size(px(20.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(theme.pill_active))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.zoom_preview_by_factor(1.0 / 1.25, None, cx);
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/minus.svg")
                                                    .size(px(11.0))
                                                    .text_color(theme.text_secondary),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("img-zoom-reset")
                                            .role(gpui::Role::Button)
                                            .aria_label("重置缩放至 100%")
                                            .px(px(4.0))
                                            .h(px(20.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(theme.pill_active))
                                            .flex()
                                            .items_center()
                                            .font_family("Consolas")
                                            .text_size(px(10.5))
                                            .text_color(if is_zoomed {
                                                theme.accent
                                            } else {
                                                theme.text_secondary
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.reset_preview_zoom(cx);
                                            }))
                                            .child(format!("{zoom_pct}%")),
                                    )
                                    .child(
                                        div()
                                            .id("img-zoom-in")
                                            .role(gpui::Role::Button)
                                            .aria_label("放大图片")
                                            .size(px(20.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .hover(move |s| s.bg(theme.pill_active))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.zoom_preview_by_factor(1.25, None, cx);
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/plus.svg")
                                                    .size(px(11.0))
                                                    .text_color(theme.text_secondary),
                                            ),
                                    ),
                            )
                            // Window size toggle: compact <-> medium <-> large
                            .child(
                                div()
                                    .id("img-win-size")
                                    .role(gpui::Role::Button)
                                    .aria_label(if is_large_window {
                                        "缩小预览窗口"
                                    } else {
                                        "放大预览窗口"
                                    })
                                    .h(px(26.0))
                                    .px(px(6.5))
                                    .rounded(px(7.0))
                                    .cursor_pointer()
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .hover(move |s| s.bg(theme.card_hover))
                                    .flex()
                                    .items_center()
                                    .gap(px(3.5))
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.cycle_preview_window_size(window, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path(if is_large_window {
                                                "icons/minimize.svg"
                                            } else {
                                                "icons/maximize.svg"
                                            })
                                            .size(px(11.5))
                                            .text_color(theme.text_secondary),
                                    )
                                    .when(win_w >= 500.0, |el| {
                                        el.child(if is_large_window {
                                            "缩窗"
                                        } else {
                                            "扩窗"
                                        })
                                    }),
                            )
                            .when(gallery_total > 1, |row| {
                                let counter = gallery_pos
                                    .map(|p| format!("{}/{}", p + 1, gallery_total))
                                    .unwrap_or_default();
                                row.child(
                                    div()
                                        .flex()
                                        .flex_row()
                                        .items_center()
                                        .gap(px(2.5))
                                        .child(
                                            div()
                                                .id("img-prev-newer")
                                                .role(gpui::Role::Button)
                                                .aria_label("上一张图片")
                                                .size(px(24.0))
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .bg(theme.card_bg)
                                                .border_1()
                                                .border_color(theme.border)
                                                .hover(move |s| s.bg(theme.card_hover))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.step_image_preview(-1, window, cx);
                                                }))
                                                .child(
                                                    svg()
                                                        .path("icons/chevron-up.svg")
                                                        .size(px(12.0))
                                                        .text_color(theme.text_secondary),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .font_family("Consolas")
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .px(px(1.5))
                                                .child(counter),
                                        )
                                        .child(
                                            div()
                                                .id("img-prev-older")
                                                .role(gpui::Role::Button)
                                                .aria_label("下一张图片")
                                                .size(px(24.0))
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .bg(theme.card_bg)
                                                .border_1()
                                                .border_color(theme.border)
                                                .hover(move |s| s.bg(theme.card_hover))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.step_image_preview(1, window, cx);
                                                }))
                                                .child(
                                                    svg()
                                                        .path("icons/chevron-down.svg")
                                                        .size(px(12.0))
                                                        .text_color(theme.text_secondary),
                                                ),
                                        ),
                                )
                            }),
                    ),
            )
            // Center interactive zoomable + pannable image stage
            .child(
                div()
                    .id("img-preview-stage")
                    .relative()
                    .flex_1()
                    .w_full()
                    .min_h(px(260.0))
                    .rounded(px(10.0))
                    .bg(theme.image_canvas)
                    .border_1()
                    .border_color(if is_zoomed {
                        theme.border_accent
                    } else {
                        theme.image_outline
                    })
                    .overflow_hidden()
                    .cursor(stage_cursor)
                    .on_scroll(cx.listener(|this, ev: &ScrollEvent, _, cx| {
                        cx.stop_propagation();
                        this.handle_preview_wheel(ev, cx);
                    }))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            this.handle_preview_mouse_down(ev, cx);
                        }),
                    )
                    .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, _, cx| {
                        this.handle_preview_mouse_move(ev, cx);
                    }))
                    .on_mouse_up(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.end_preview_pan(cx);
                        }),
                    )
                    .on_mouse_up_out(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.end_preview_pan(cx);
                        }),
                    )
                    // Zero-cost layout bounds tracker for pixel-exact cursor-anchored zoom & pan
                    .child(
                        gpui::canvas(
                            move |bounds, _, _| {
                                stage_bounds_cell.set(Some(bounds));
                            },
                            |_, _, _, _| {},
                        )
                        .absolute()
                        .inset_0()
                        .size_full(),
                    )
                    // Rendered image (1x fit vs zoomed + panned)
                    .child(if let Some(ref arc_img) = state.image {
                        if is_zoomed {
                            div()
                                .absolute()
                                .left(px(img_layout.left))
                                .top(px(img_layout.top))
                                .w(px(img_layout.disp_w))
                                .h(px(img_layout.disp_h))
                                .child(
                                    img(arc_img.clone())
                                        .size_full()
                                        .object_fit(ObjectFit::Contain),
                                )
                                .into_any_element()
                        } else {
                            div()
                                .size_full()
                                .p(px(STAGE_PAD))
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(
                                    img(arc_img.clone())
                                        .size_full()
                                        .object_fit(ObjectFit::Contain),
                                )
                                .into_any_element()
                        }
                    } else if state.failed {
                        div()
                            .size_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.0))
                            .text_color(theme.text_muted)
                            .child("图片文件已移除或格式暂不支持预览")
                            .into_any_element()
                    } else {
                        div()
                            .size_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.0))
                            .text_color(theme.text_muted)
                            .child("正在加载高清预览…")
                            .into_any_element()
                    })
                    // Bottom-left interactive hint badge
                    .child(
                        div()
                            .absolute()
                            .bottom(px(8.0))
                            .left(px(8.0))
                            .rounded(px(6.0))
                            .px(px(7.5))
                            .py(px(3.0))
                            .bg(rgba(0x0a0d15bf))
                            .text_color(rgba(0xe2e8f0dd))
                            .text_size(px(10.0))
                            .child(if is_zoomed {
                                "拖动平移聚焦 · 滚轮缩放 · 双击复原"
                            } else {
                                "滚轮缩放 · 双击放大 · 拖右下角调窗"
                            }),
                    )
                    // Bottom-right resolution & zoom badge
                    .child(
                        div()
                            .absolute()
                            .bottom(px(8.0))
                            .right(px(8.0))
                            .rounded(px(6.0))
                            .px(px(8.0))
                            .py(px(3.5))
                            .bg(rgba(0x0a0d15d6))
                            .text_color(rgba(0xffffffff))
                            .font_family("Consolas")
                            .text_size(px(11.0))
                            .child(if is_zoomed {
                                format!("{zoom_pct}%  ·  {meta_badge}")
                            } else {
                                meta_badge
                            }),
                    ),
            )
            // Optional filename strip for image-file records
            .when_some(file_entry, |el, f| {
                let name = f.file_name.clone();
                let snap = f.snapshotted;
                el.child(
                    div()
                        .w_full()
                        .px(px(9.0))
                        .py(px(5.5))
                        .rounded(px(7.5))
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(5.0))
                                .child(
                                    svg()
                                        .path("icons/file.svg")
                                        .size(px(12.0))
                                        .flex_shrink_0()
                                        .text_color(theme.sky),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .whitespace_nowrap()
                                        .overflow_hidden()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_primary)
                                        .child(name),
                                ),
                        )
                        .when_some(file_mtime, |r, mt| {
                            r.child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(10.0))
                                    .text_color(theme.text_muted)
                                    .child(format!("改 {}", format_file_mtime(mt))),
                            )
                        })
                        .when(snap, |r| {
                            r.child(
                                div()
                                    .px(px(5.5))
                                    .py(px(1.5))
                                    .rounded(px(4.5))
                                    .bg(theme.emerald_soft)
                                    .text_size(px(10.0))
                                    .text_color(theme.emerald)
                                    .child("已备份"),
                            )
                        }),
                )
            })
            // Bottom action bar: Paste + Copy Image + Copy File (if image file)
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("img-prev-paste")
                            .role(gpui::Role::Button)
                            .aria_label("粘贴此图片")
                            .flex_1()
                            .h(px(32.0))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(theme.accent)
                            .hover(move |s| s.opacity(0.92))
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(5.0))
                            .text_size(px(12.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_on_accent)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.take_preview(cx);
                                this.window_drag = None;
                                this.restore_normal_popup_rect(window, cx);
                                this.execute_paste_item(item_id, None, window, cx);
                            }))
                            .child(if win_w < 475. { "粘贴" } else { "粘贴到当前窗口" }),
                    )
                    .child(self.save_image_button(item_id, theme, cx))
                    .child(
                        div()
                            .id("img-prev-copy")
                            .role(gpui::Role::Button)
                            .aria_label("复制原图")
                            .h(px(32.0))
                            .px(px(10.0))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(theme.accent_soft)
                            .border_1()
                            .border_color(theme.border_accent)
                            .hover(move |s| s.bg(theme.pill_active))
                            .flex()
                            .items_center()
                            .gap(px(4.5))
                            .text_size(px(11.5))
                            .text_color(theme.accent)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.copy_item_as_image(item_id, cx);
                            }))
                            .child(
                                svg()
                                    .path("icons/copy.svg")
                                    .size(px(12.0))
                                    .text_color(theme.accent),
                            )
                            .child("复制原图"),
                    )
                    .when(is_file, |el| {
                        el.child(
                            div()
                                .id("img-prev-copy-file")
                                .role(gpui::Role::Button)
                                .aria_label("复制文件")
                                .h(px(32.0))
                                .px(px(9.0))
                                .rounded(px(8.0))
                                .cursor_pointer()
                                .bg(theme.card_bg)
                                .border_1()
                                .border_color(theme.border)
                                .hover(move |s| s.bg(theme.card_hover))
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.copy_item_as_files(item_id, cx);
                                }))
                                .child("复制文件"),
                        )
                    }),
            )
            .into_any_element()
    }

}

#[cfg(test)]
mod preview_zoom_tests {
    use super::*;

    #[test]
    fn zoom_at_point_keeps_cursor_anchor_stationary_and_clamps_edges() {
        let (vw, vh) = (600.0, 500.0);
        let (iw, ih) = (1200.0, 1000.0);

        // At 1x, centered with 8px padding
        let l1 = compute_image_layout(vw, vh, iw, ih, 1.0, 50.0, -50.0);
        assert_eq!((l1.pan_x, l1.pan_y), (0.0, 0.0));
        assert!((l1.disp_w / l1.disp_h - iw / ih).abs() < 1e-4);

        // Zoom in to 3x anchored at (420, 320) -> relative to center (120, 70)
        let (z2, px2, py2) = zoom_at_viewport_point(vw, vh, iw, ih, 1.0, 3.0, 0.0, 0.0, 420.0, 320.0);
        assert!((z2 - 3.0).abs() < 1e-4);
        // Expected pan = cx - cx * 3 = -240, cy - cy * 3 = -140 (within bounds!)
        assert!((px2 - (-240.0)).abs() < 1e-3);
        assert!((py2 - (-140.0)).abs() < 1e-3);

        // Extreme pan clamps cleanly to exact edge without showing empty void past edge
        let clamped = compute_image_layout(vw, vh, iw, ih, 3.0, 9999.0, -9999.0);
        assert!(clamped.left <= 0.01);
        assert!(clamped.top + clamped.disp_h >= vh - 0.01);

        // Zooming back to 1.0 resets pan to (0, 0)
        let (z3, px3, py3) = zoom_at_viewport_point(vw, vh, iw, ih, 3.0, 1.0, px2, py2, 420.0, 320.0);
        assert_eq!((z3, px3, py3), (1.0, 0.0, 0.0));
    }
}
