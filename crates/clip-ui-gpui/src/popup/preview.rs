use super::*;
use clip_win32::dwm::{resize_popup_centered, set_popup_client_rect};
use gpui::{Bounds, MouseMoveEvent, Pixels, Point, ScrollDelta, ScrollEvent};
use std::{cell::Cell, rc::Rc};

const MIN_ZOOM: f32 = 1.0;
const MAX_ZOOM: f32 = 8.0;
const DOUBLE_CLICK_ZOOM: f32 = 2.5;
const STAGE_PAD: f32 = 8.0;
pub(super) const PREVIEW_SMALL_W: f32 = 408.0;
const PREVIEW_SMALL_H: f32 = 596.0;
const PREVIEW_DEFAULT_W: f32 = 640.0;
const PREVIEW_DEFAULT_H: f32 = 640.0;
const PREVIEW_LARGE_W: f32 = 980.0;
const PREVIEW_LARGE_H: f32 = 760.0;

#[derive(Clone)]
pub(super) struct ImagePreviewState {
    pub item: Arc<ClipItem>, pub image: Option<Arc<gpui::RenderImage>>, pub dims: Option<(u32, u32)>,
    pub loading: bool, pub failed: bool, pub load_gen: u64,
    pub zoom: f32, pub pan_x: f32, pub pan_y: f32,
    pub stage_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
    pub pan_drag: Option<(Point<Pixels>, f32, f32)>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct ImageLayout { disp_w: f32, disp_h: f32, left: f32, top: f32, pan_x: f32, pan_y: f32 }

fn compute_image_layout(vw: f32, vh: f32, iw: f32, ih: f32, zoom: f32, pan_x: f32, pan_y: f32) -> ImageLayout {
    let (vw, vh, iw, ih, z) = (vw.max(64.), vh.max(64.), iw.max(1.), ih.max(1.), zoom.clamp(MIN_ZOOM, MAX_ZOOM));
    let fit = ((vw - STAGE_PAD * 2.).max(32.) / iw).min((vh - STAGE_PAD * 2.).max(32.) / ih);
    let (disp_w, disp_h) = (iw * fit * z, ih * fit * z);
    let (mx, my) = (((disp_w - vw) * 0.5).max(0.), ((disp_h - vh) * 0.5).max(0.));
    let (px, py) = if z <= 1.001 { (0., 0.) } else { (pan_x.clamp(-mx, mx), pan_y.clamp(-my, my)) };
    ImageLayout { disp_w, disp_h, left: (vw - disp_w) * 0.5 + px, top: (vh - disp_h) * 0.5 + py, pan_x: px, pan_y: py }
}

fn zoom_at_viewport_point(vw: f32, vh: f32, iw: f32, ih: f32, old_z: f32, new_z: f32, pan_x: f32, pan_y: f32, cx: f32, cy: f32) -> (f32, f32, f32) {
    let (zo, zn) = (old_z.clamp(MIN_ZOOM, MAX_ZOOM), new_z.clamp(MIN_ZOOM, MAX_ZOOM));
    if zn <= 1.005 { return (MIN_ZOOM, 0., 0.); }
    let r = zn / zo;
    let (ox, oy) = (cx - vw * 0.5, cy - vh * 0.5);
    let lay = compute_image_layout(vw, vh, iw, ih, zn, ox - (ox - pan_x) * r, oy - (oy - pan_y) * r);
    (zn, lay.pan_x, lay.pan_y)
}

impl ImagePreviewState {
    fn stage_size_and_origin(&self) -> (f32, f32, f32, f32) {
        self.stage_bounds.get().map_or((384., 380., 12., 86.), |b| {
            (f32::from(b.size.width).max(64.), f32::from(b.size.height).max(64.), f32::from(b.origin.x), f32::from(b.origin.y))
        })
    }
    fn image_aspect_dims(&self, fw: f32, fh: f32) -> (f32, f32) {
        match self.dims { Some((w, h)) if w > 0 && h > 0 => (w as f32, h as f32), _ => (fw, fh) }
    }
    pub(super) fn clamp_pan(&mut self) {
        let (vw, vh, _, _) = self.stage_size_and_origin();
        let (iw, ih) = self.image_aspect_dims(vw, vh);
        let lay = compute_image_layout(vw, vh, iw, ih, self.zoom, self.pan_x, self.pan_y);
        self.pan_x = lay.pan_x; self.pan_y = lay.pan_y;
    }
    fn reset_view(&mut self) { self.zoom = MIN_ZOOM; self.pan_x = 0.; self.pan_y = 0.; self.pan_drag = None; }
}

impl ClipboardPopup {
    pub(super) fn is_previewable_image(item: &ClipItem) -> bool {
        item.kind == ItemKind::Image || CoreEngine::is_single_image_file(item)
    }

    pub(super) fn take_preview(&mut self, cx: &mut Context<Self>) -> Option<Arc<ClipItem>> {
        let state = self.preview_image.take()?;
        if let Some(image) = state.image
            && !self.cached_thumbnail(&state.item).is_some_and(|t| Arc::ptr_eq(&t, &image))
        {
            cx.drop_image(image, None);
        }
        Some(state.item)
    }

    pub(super) fn open_image_preview(&mut self, item: Arc<ClipItem>, window: &mut Window, cx: &mut Context<Self>) {
        if !Self::is_previewable_image(&item) { return; }
        let entering = self.preview_image.is_none();
        self.settings_open = false; self.more_open = false; self.editor = None; self.expanded = None;
        if entering && let Some(hwnd) = self.hwnd_raw { self.preview_saved_rect = query_hwnd_screen_rect(hwnd); }
        let id = item.id;
        let cached_img = self.cached_thumbnail(&item);
        let cached_dims = self.image_dims.get(&id).copied().or_else(|| {
            item.formats.iter().find(|f| f.format_kind == "image").and_then(|f| Some((f.width?, f.height?)))
        });
        self.preview_gen = self.preview_gen.wrapping_add(1);
        let load_gen = self.preview_gen;
        let needs_full = item.kind == ItemKind::Files || cached_img.is_none() || cached_dims.is_none_or(|(w, h)| w.max(h) > thumbnails::EDGE);
        let prev_bounds = self.preview_image.as_ref().map(|p| p.stage_bounds.clone()).unwrap_or_else(|| Rc::new(Cell::new(None)));
        self.take_preview(cx);
        self.preview_image = Some(ImagePreviewState {
            item: item.clone(), image: cached_img, dims: cached_dims, loading: needs_full, failed: false,
            load_gen, zoom: MIN_ZOOM, pan_x: 0., pan_y: 0., stage_bounds: prev_bounds, pan_drag: None,
        });
        self.view_gen = self.view_gen.wrapping_add(1);
        cx.notify();
        if entering {
            let (tw, th) = self.preview_window_size.unwrap_or((PREVIEW_DEFAULT_W, PREVIEW_DEFAULT_H));
            self.apply_preview_window_size(tw, th, window, cx);
        }
        if needs_full {
            let (engine, generation) = (self.engine.clone(), self.open_gen);
            let max_edge = (item.kind == ItemKind::Files).then_some(3840);
            let task = cx.background_executor().spawn(async move {
                let (bytes, w, h) = engine.load_item_preview_png(&item, max_edge).ok()??;
                Some((thumbnails::decode(&bytes, false)?, w, h))
            });
            cx.spawn(async move |this, cx| {
                let data = task.await;
                let _ = this.update(cx, |v, cx| {
                    if !v.visible || v.open_gen != generation { return; }
                    let Some(ref mut st) = v.preview_image else { return; };
                    if st.load_gen != load_gen { return; }
                    st.loading = false;
                    if let Some((img, w, h)) = data {
                        if w > 0 && h > 0 { st.dims = Some((w, h)); v.image_dims.insert(id, (w, h)); }
                        st.image = Some(img); st.failed = false; st.clamp_pan();
                    } else if st.image.is_none() { st.failed = true; }
                    cx.notify();
                });
            }).detach();
        }
    }

    pub(super) fn apply_preview_window_size(&mut self, lw: f32, lh: f32, window: &mut Window, cx: &mut Context<Self>) {
        self.preview_window_size = Some((lw, lh));
        let Some(hwnd) = self.hwnd_raw else { return; };
        let generation = self.open_gen;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(250));
        cx.spawn_in(window, async move |this, cx| {
            if this.update_in(cx, |v, _, _| v.visible && v.open_gen == generation && v.preview_image.is_some()).ok() != Some(true) { return; }
            if let Ok(r) = resize_popup_centered(hwnd, lw, lh) {
                let _ = this.update_in(cx, |v, _, cx| {
                    v.sync_outside_click_watch(Some((r.left, r.top, r.right, r.bottom)));
                    if let Some(ref mut st) = v.preview_image { st.clamp_pan(); }
                    cx.notify();
                });
            }
        }).detach();
    }

    pub(super) fn restore_normal_popup_rect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (Some(saved), Some(hwnd)) = (self.preview_saved_rect.take(), self.hwnd_raw) else { return; };
        let generation = self.open_gen;
        self.suppress_blur_until = Some(Instant::now() + Duration::from_millis(200));
        cx.spawn_in(window, async move |this, cx| {
            if this.update_in(cx, |v, _, _| v.visible && v.open_gen == generation && v.preview_image.is_none()).ok() != Some(true) { return; }
            if set_popup_client_rect(hwnd, saved.left, saved.top, saved.width(), saved.height()).is_ok() {
                let _ = this.update_in(cx, |v, _, cx| { v.sync_outside_click_watch(Some((saved.left, saved.top, saved.right, saved.bottom))); cx.notify(); });
            }
        }).detach();
    }

    pub(super) fn cycle_preview_window_size(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        let cw = f32::from(w.viewport_size().width);
        let (nw, nh) = if cw < 540. { (PREVIEW_DEFAULT_W, PREVIEW_DEFAULT_H) } else if cw < 840. { (PREVIEW_LARGE_W, PREVIEW_LARGE_H) } else { (PREVIEW_SMALL_W, PREVIEW_SMALL_H) };
        self.apply_preview_window_size(nw, nh, w, cx);
    }

    pub(super) fn step_preview_window_size(&mut self, enlarge: bool, w: &mut Window, cx: &mut Context<Self>) {
        let vp = w.viewport_size();
        let (dw, dh) = if enlarge { (180., 120.) } else { (-180., -120.) };
        self.apply_preview_window_size((f32::from(vp.width) + dw).clamp(PREVIEW_SMALL_W, 1600.), (f32::from(vp.height) + dh).clamp(500., 1200.), w, cx);
    }

    pub(super) fn close_image_preview(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.take_preview(cx).is_some() {
            self.window_drag = None; self.view_gen = self.view_gen.wrapping_add(1);
            self.restore_normal_popup_rect(w, cx); cx.notify();
        }
    }

    pub(super) fn step_image_preview(&mut self, delta: isize, w: &mut Window, cx: &mut Context<Self>) {
        let Some(curr_id) = self.preview_image.as_ref().map(|p| p.item.id) else { return; };
        if self.image_rows.len() <= 1 { return; }
        let Some(pos) = self.image_rows.iter().position(|&ix| self.items[ix].id == curr_id) else { return; };
        let next = (pos as isize + delta).rem_euclid(self.image_rows.len() as isize) as usize;
        self.open_image_preview(self.items[self.image_rows[next]].clone(), w, cx);
    }

    pub(super) fn zoom_preview_by_factor(&mut self, factor: f32, cursor: Option<Point<Pixels>>, cx: &mut Context<Self>) {
        let Some(ref mut st) = self.preview_image else { return; };
        let (vw, vh, ox, oy) = st.stage_size_and_origin();
        let (iw, ih) = st.image_aspect_dims(vw, vh);
        let (cx_l, cy_l) = cursor.map_or((vw * 0.5, vh * 0.5), |p| ((f32::from(p.x) - ox).clamp(0., vw), (f32::from(p.y) - oy).clamp(0., vh)));
        (st.zoom, st.pan_x, st.pan_y) = zoom_at_viewport_point(vw, vh, iw, ih, st.zoom, (st.zoom * factor).clamp(MIN_ZOOM, MAX_ZOOM), st.pan_x, st.pan_y, cx_l, cy_l);
        if st.zoom <= 1.005 { st.pan_drag = None; }
        cx.notify();
    }

    pub(super) fn reset_preview_zoom(&mut self, cx: &mut Context<Self>) {
        if let Some(ref mut st) = self.preview_image { st.reset_view(); cx.notify(); }
    }

    fn handle_preview_wheel(&mut self, ev: &ScrollEvent, cx: &mut Context<Self>) {
        let factor = match ev.delta {
            ScrollDelta::Lines(pt) => {
                let dy = if pt.y.abs() > 0.001 { pt.y } else { pt.x };
                if dy.abs() < 0.001 { return; }
                let n = (dy.abs() / 3.).clamp(0.5, 3.);
                if dy > 0. { 1.22_f32.powf(n) } else { (1. / 1.22_f32).powf(n) }
            }
            ScrollDelta::Pixels(pt) => {
                let dy = f32::from(pt.y);
                if dy.abs() < 0.5 { return; }
                (1. + dy * 0.0045).clamp(0.72, 1.38)
            }
        };
        self.zoom_preview_by_factor(factor, Some(ev.position), cx);
    }

    fn handle_preview_mouse_down(&mut self, ev: &MouseDownEvent, cx: &mut Context<Self>) {
        let Some(ref mut st) = self.preview_image else { return; };
        if ev.click_count >= 2 {
            if st.zoom > 1.05 { st.reset_view(); }
            else {
                let (vw, vh, ox, oy) = st.stage_size_and_origin();
                let (iw, ih) = st.image_aspect_dims(vw, vh);
                (st.zoom, st.pan_x, st.pan_y) = zoom_at_viewport_point(vw, vh, iw, ih, st.zoom, DOUBLE_CLICK_ZOOM, st.pan_x, st.pan_y, (f32::from(ev.position.x) - ox).clamp(0., vw), (f32::from(ev.position.y) - oy).clamp(0., vh));
                st.pan_drag = None;
            }
            cx.notify(); return;
        }
        if st.zoom > 1.005 { st.pan_drag = Some((ev.position, st.pan_x, st.pan_y)); cx.notify(); }
    }

    pub(super) fn handle_preview_mouse_move(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(ref mut st) = self.preview_image else { return; };
        let Some((start, sx, sy)) = st.pan_drag else { return; };
        if ev.pressed_button != Some(MouseButton::Left) { st.pan_drag = None; cx.notify(); return; }
        let (vw, vh, _, _) = st.stage_size_and_origin();
        let (iw, ih) = st.image_aspect_dims(vw, vh);
        let lay = compute_image_layout(vw, vh, iw, ih, st.zoom, sx + f32::from(ev.position.x - start.x), sy + f32::from(ev.position.y - start.y));
        st.pan_x = lay.pan_x; st.pan_y = lay.pan_y; cx.notify();
    }

    pub(super) fn end_preview_pan(&mut self, cx: &mut Context<Self>) {
        if let Some(ref mut st) = self.preview_image && st.pan_drag.take().is_some() { cx.notify(); }
    }

    pub(super) fn copy_item_as_image(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx.background_executor().spawn(async move { engine.copy_item_as_image(id) });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |v, cx| match res {
                Ok(()) => v.set_toast("已复制原图到剪贴板（可直接 Ctrl+V）", false, cx),
                Err(e) => v.set_toast(format!("复制图片失败 {e}"), true, cx),
            });
        }).detach();
    }

    pub(super) fn copy_item_as_files(&self, id: i64, cx: &mut Context<Self>) {
        let engine = self.engine.clone();
        let task = cx.background_executor().spawn(async move { engine.copy_item_as_files(id) });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |v, cx| match res {
                Ok(()) => v.set_toast("已复制文件对象（适合粘贴到资源管理器）", false, cx),
                Err(e) => v.set_toast(format!("复制文件失败 {e}"), true, cx),
            });
        }).detach();
    }

    pub(super) fn render_image_preview_view(&self, theme: Theme, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let Some(ref state) = self.preview_image else { return div().into_any_element(); };
        let item = state.item.clone();
        let item_id = item.id;
        let app = item.source_app.as_deref().map(short_app_name).unwrap_or_else(|| "剪贴板".into());
        let copy_ts = format_copy_timestamp(item.last_used_at, false);
        let is_file = item.kind == ItemKind::Files;
        let file_entry = item.file_entries.first();
        let file_mtime = file_entry.and_then(|f| f.modified_at_ms).or_else(|| self.file_mtime_cache.get(&item_id).and_then(|v| v.first().copied().flatten()));
        let byte_size = if is_file { file_entry.map_or(0, |f| f.size_bytes) } else { item.formats.iter().find(|f| f.format_kind == "image").map_or(0, |f| f.raw_size) };
        let (zoom_pct, is_zoomed, is_dragging) = ((state.zoom * 100.).round() as u32, state.zoom > 1.005, state.pan_drag.is_some());
        let win_w = f32::from(window.viewport_size().width);
        let is_large = win_w >= 820.;
        let meta = match (state.dims, byte_size > 0) {
            (Some((w, h)), true) => format!("{w} × {h}  ·  {}", format_bytes(byte_size)),
            (Some((w, h)), false) => format!("{w} × {h}"),
            (None, true) => format_bytes(byte_size),
            (None, false) => "图片预览".into(),
        };
        let (gallery_pos, gallery_total) = (self.image_rows.iter().position(|&ix| self.items[ix].id == item_id), self.image_rows.len());
        let stage_cell = state.stage_bounds.clone();
        let (vw, vh, _, _) = state.stage_size_and_origin();
        let (iw, ih) = state.image_aspect_dims(vw, vh);
        let lay = compute_image_layout(vw, vh, iw, ih, state.zoom, state.pan_x, state.pan_y);
        let mini_btn = |id: &'static str, aria: &'static str, path: &'static str, sz: f32, isz: f32| {
            ui::role_btn(id, aria).size(px(sz)).rounded(px(5.)).hover(move |s| s.bg(theme.pill_active)).child(ui::ico(path, isz, theme.text_secondary))
        };

        ui::col_full(8.).id("image-preview-lightbox").relative().flex_1().px(px(12.)).pb(px(10.)).pt(px(2.)).overflow_hidden()
            .child(ui::row_between(6.)
                .child(ui::row(6.).min_w_0().flex_1()
                    .child(ui::ico_chip("img-prev-back", "icons/x.svg", 12., "返回", theme.card_bg, theme.card_hover, theme.border, theme.text_primary)
                        .h(px(26.)).px(px(8.)).rounded(px(7.)).text_size(px(11.5)).on_click(cx.listener(|t, _, w, cx| t.close_image_preview(w, cx))))
                    .child(ui::trunc_txt(format!("{app} · {copy_ts}"), 11.5, theme.text_secondary)))
                .child(ui::row(4.).flex_shrink_0()
                    .child(ui::surface(theme.card_bg, if is_zoomed { theme.border_accent } else { theme.border }, 7.)
                        .h(px(26.)).px(px(2.5)).flex().flex_row().items_center().gap(px(1.5))
                        .child(mini_btn("img-zoom-out", "缩小图片", "icons/minus.svg", 20., 11.).on_click(cx.listener(|t, _, _, cx| t.zoom_preview_by_factor(1. / 1.25, None, cx))))
                        .child(ui::role_btn("img-zoom-reset", "重置缩放至 100%").px(px(4.)).h(px(20.)).rounded(px(5.)).hover(move |s| s.bg(theme.pill_active))
                            .font_family("Consolas").text_size(px(10.5)).text_color(if is_zoomed { theme.accent } else { theme.text_secondary })
                            .on_click(cx.listener(|t, _, _, cx| t.reset_preview_zoom(cx))).child(format!("{zoom_pct}%")))
                        .child(mini_btn("img-zoom-in", "放大图片", "icons/plus.svg", 20., 11.).on_click(cx.listener(|t, _, _, cx| t.zoom_preview_by_factor(1.25, None, cx)))))
                    .child(ui::role_btn("img-win-size", if is_large { "缩小预览窗口" } else { "放大预览窗口" })
                        .h(px(26.)).px(px(6.5)).rounded(px(7.)).bg(theme.card_bg).border_1().border_color(theme.border)
                        .hover(move |s| s.bg(theme.card_hover)).gap(px(3.5)).text_size(px(10.5)).text_color(theme.text_secondary)
                        .on_click(cx.listener(|t, _, w, cx| t.cycle_preview_window_size(w, cx)))
                        .child(ui::ico(if is_large { "icons/minimize.svg" } else { "icons/maximize.svg" }, 11.5, theme.text_secondary))
                        .when(win_w >= 500., |el| el.child(if is_large { "缩窗" } else { "扩窗" })))
                    .when(gallery_total > 1, |r| {
                        let cnt = gallery_pos.map(|p| format!("{}/{}", p + 1, gallery_total)).unwrap_or_default();
                        r.child(ui::row(2.5)
                            .child(mini_btn("img-prev-newer", "上一张图片", "icons/chevron-up.svg", 24., 12.).bg(theme.card_bg).border_1().border_color(theme.border).on_click(cx.listener(|t, _, w, cx| t.step_image_preview(-1, w, cx))))
                            .child(ui::mono(cnt, 10.5, theme.text_muted).px(px(1.5)))
                            .child(mini_btn("img-prev-older", "下一张图片", "icons/chevron-down.svg", 24., 12.).bg(theme.card_bg).border_1().border_color(theme.border).on_click(cx.listener(|t, _, w, cx| t.step_image_preview(1, w, cx)))))
                    })))
            .child(ui::surface(theme.image_canvas, if is_zoomed { theme.border_accent } else { theme.image_outline }, 10.)
                .id("img-preview-stage").relative().flex_1().w_full().min_h(px(260.)).overflow_hidden()
                .cursor(if is_dragging { CursorStyle::ClosedHand } else if is_zoomed { CursorStyle::OpenHand } else { CursorStyle::PointingHand })
                .on_scroll(cx.listener(|t, ev: &ScrollEvent, _, cx| { cx.stop_propagation(); t.handle_preview_wheel(ev, cx); }))
                .on_mouse_down(MouseButton::Left, cx.listener(|t, ev: &MouseDownEvent, _, cx| { cx.stop_propagation(); t.handle_preview_mouse_down(ev, cx); }))
                .on_mouse_move(cx.listener(|t, ev: &MouseMoveEvent, _, cx| t.handle_preview_mouse_move(ev, cx)))
                .on_mouse_up(MouseButton::Left, cx.listener(|t, _, _, cx| t.end_preview_pan(cx)))
                .on_mouse_up_out(MouseButton::Left, cx.listener(|t, _, _, cx| t.end_preview_pan(cx)))
                .child(gpui::canvas(move |b, _, _| stage_cell.set(Some(b)), |_, _, _, _| {}).absolute().inset_0().size_full())
                .child(if let Some(ref arc_img) = state.image {
                    if is_zoomed {
                        div().absolute().left(px(lay.left)).top(px(lay.top)).w(px(lay.disp_w)).h(px(lay.disp_h))
                            .child(img(arc_img.clone()).size_full().object_fit(ObjectFit::Contain)).into_any_element()
                    } else {
                        div().size_full().p(px(STAGE_PAD)).flex().items_center().justify_center()
                            .child(img(arc_img.clone()).size_full().object_fit(ObjectFit::Contain)).into_any_element()
                    }
                } else {
                    div().size_full().flex().items_center().justify_center().text_size(px(12.)).text_color(theme.text_muted)
                        .child(if state.failed { "图片文件已移除或格式暂不支持预览" } else { "正在加载高清预览…" }).into_any_element()
                })
                .child(ui::badge_overlay(0x0a0d15bf, 0xe2e8f0dd, 10., if is_zoomed { "拖动平移聚焦 · 滚轮缩放 · 双击复原" } else { "滚轮缩放 · 双击放大 · 拖右下角调窗" }).absolute().bottom(px(8.)).left(px(8.)))
                .child(ui::badge_overlay(0x0a0d15d6, 0xffffffff, 11., if is_zoomed { format!("{zoom_pct}%  ·  {meta}") } else { meta }).absolute().bottom(px(8.)).right(px(8.))))
            .when_some(file_entry, |el, f| {
                el.child(ui::surface(theme.panel_bg, theme.border, 7.5).w_full().px(px(9.)).py(px(5.5))
                    .flex().flex_row().items_center().justify_between().gap(px(6.))
                    .child(ui::row(5.).flex_1().min_w_0().child(ui::ico("icons/file.svg", 12., theme.sky).flex_shrink_0()).child(ui::trunc_txt(f.file_name.clone(), 11.5, theme.text_primary)))
                    .when_some(file_mtime, |r, mt| r.child(ui::mono(format!("改 {}", format_file_mtime(mt)), 10., theme.text_muted)))
                    .when(f.snapshotted, |r| r.child(ui::pill("已备份", theme.emerald_soft, theme.emerald))))
            })
            .child(ui::row(6.).w_full()
                .child(ui::role_btn("img-prev-paste", "粘贴此图片").flex_1().h(px(32.)).rounded(px(8.)).bg(theme.accent)
                    .hover(move |s| s.opacity(0.92)).text_size(px(12.)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(theme.text_on_accent)
                    .on_click(cx.listener(move |t, _, w, cx| { t.take_preview(cx); t.window_drag = None; t.restore_normal_popup_rect(w, cx); t.execute_paste_item(item_id, None, w, cx); }))
                    .child(if win_w < 475. { "粘贴" } else { "粘贴到当前窗口" }))
                .child(self.save_image_button(item_id, theme, cx))
                .child(ui::ico_chip("img-prev-copy", "icons/copy.svg", 12., "复制原图", theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
                    .h(px(32.)).px(px(10.)).rounded(px(8.)).text_size(px(11.5)).on_click(cx.listener(move |t, _, _, cx| t.copy_item_as_image(item_id, cx))))
                .when(is_file, |el| el.child(ui::chip("img-prev-copy-file", "复制文件", theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                    .h(px(32.)).px(px(9.)).rounded(px(8.)).text_size(px(11.5)).on_click(cx.listener(move |t, _, _, cx| t.copy_item_as_files(item_id, cx))))))
            .into_any_element()
    }
}

#[cfg(test)]
mod preview_zoom_tests {
    use super::*;
    #[test]
    fn zoom_at_point_keeps_cursor_anchor_stationary_and_clamps_edges() {
        let ((vw, vh), (iw, ih)) = ((600., 500.), (1200., 1000.));
        let l1 = compute_image_layout(vw, vh, iw, ih, 1., 50., -50.);
        assert_eq!((l1.pan_x, l1.pan_y), (0., 0.));
        assert!((l1.disp_w / l1.disp_h - iw / ih).abs() < 1e-4);
        let (z2, px2, py2) = zoom_at_viewport_point(vw, vh, iw, ih, 1., 3., 0., 0., 420., 320.);
        assert!((z2 - 3.).abs() < 1e-4 && (px2 + 240.).abs() < 1e-3 && (py2 + 140.).abs() < 1e-3);
        let c = compute_image_layout(vw, vh, iw, ih, 3., 9999., -9999.);
        assert!(c.left <= 0.01 && c.top + c.disp_h >= vh - 0.01);
        assert_eq!(zoom_at_viewport_point(vw, vh, iw, ih, 3., 1., px2, py2, 420., 320.), (1., 0., 0.));
    }
}
