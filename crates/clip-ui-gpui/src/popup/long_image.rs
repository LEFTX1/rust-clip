use super::*;
mod crop;
use clip_win32::longshot::{Mode, Output, capture_scroll};

pub(super) struct Page {
    ids: Vec<i64>, mode: Mode, gap: bool, overview: bool, crop: crop::Editor,
    original: Option<Arc<Output>>, trimming: bool, error: Option<String>, ready: Option<Preview>,
}
struct Preview { out: Arc<Output>, guides: Arc<clip_win32::longshot::LineGuides>, tiles: Vec<Arc<gpui::RenderImage>> }

impl Preview {
    fn new(out: Output) -> Result<Self, String> { Self::from_shared(Arc::new(out)) }
    fn from_shared(out: Arc<Output>) -> Result<Self, String> {
        let img = image::load_from_memory_with_format(&out.png, image::ImageFormat::Png).map_err(|e| e.to_string())?.into_rgba8();
        let guides = Arc::new(clip_win32::longshot::LineGuides::from_image(&img));
        let mut rgba = if img.width() > 1200 || img.height() > 16000 { image::DynamicImage::ImageRgba8(img).thumbnail(1200, 16000).into_rgba8() } else { img };
        for p in rgba.chunks_exact_mut(4) { p.swap(0, 2); }
        let tiles = (0..rgba.height()).step_by(2048).map(|y| {
            let part = image::imageops::crop_imm(&rgba, 0, y, rgba.width(), 2048.min(rgba.height() - y)).to_image();
            Arc::new(gpui::RenderImage::new([image::Frame::new(part)]))
        }).collect();
        Ok(Self { out, tiles, guides })
    }
    fn dispose(self, cx: &mut App) { for t in self.tiles { cx.drop_image(t, None); } }
}

impl Page {
    fn new(ids: Vec<i64>) -> Self {
        Self { ids, mode: Mode::Smart, gap: false, overview: false, crop: crop::Editor::default(), original: None, trimming: false, error: None, ready: None }
    }
}

impl ClipboardPopup {
    pub(super) fn release_long_page(&mut self, cx: &mut Context<Self>) {
        self.long_gen = self.long_gen.wrapping_add(1);
        if let Some(ready) = self.long_page.take().and_then(|p| p.ready) { ready.dispose(cx); }
    }
    fn back_from_long(&mut self, cx: &mut Context<Self>) { self.release_long_page(cx); self.sync_outside_click_watch(None); cx.notify(); }

    pub(super) fn start_long_image(&mut self, cx: &mut Context<Self>) {
        if self.selected_order.len() < 2 || self.saving_images || self.image_action != ImageAction::Idle { return; }
        self.wheel.stop(); self.merge_panel_open = false; self.batch_more = false;
        self.long_page = Some(Page::new(self.selected_order.clone()));
        self.sync_outside_click_watch(None); self.rebuild_long(cx);
    }

    fn rebuild_long(&mut self, cx: &mut Context<Self>) {
        let Some(page) = self.long_page.as_mut() else { return; };
        if page.ids.is_empty() { return; }
        self.long_gen = self.long_gen.wrapping_add(1);
        let (gen_id, ids, mode, gap) = (self.long_gen, page.ids.clone(), page.mode, page.gap);
        if let Some(old) = page.ready.take() { old.dispose(cx); }
        page.error = None; cx.notify();
        let engine = self.engine.clone();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(55)).await;
            if this.update(cx, |v, _| v.long_gen).ok() != Some(gen_id) { return; }
            let result = cx.background_executor().spawn(async move {
                engine.compose_long_image(&ids, mode, gap).map_err(|e| e.to_string()).and_then(Preview::new)
            }).await;
            let _ = this.update(cx, |v, cx| {
                if v.long_gen != gen_id { return; }
                if let Some(p) = &mut v.long_page {
                    match result { Ok(r) => p.ready = Some(r), Err(e) => p.error = Some(e) }
                    cx.notify();
                }
            });
        }).detach();
    }

    pub(super) fn start_scroll_capture(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.dialog_open || self.capturing || self.saving_images || self.image_action != ImageAction::Idle { return; }
        let prev = self.prev_window.clone();
        self.hide_popup(window, cx);
        self.capturing = true;
        let ((tx, rx), engine) = (async_channel::bounded(1), self.engine.clone());
        let _ = std::thread::Builder::new().name("rustclip-scroll".into()).spawn(move || {
            let original = engine.config().scroll_speed;
            let mut speed = original.min(4);
            let capture = capture_scroll(&mut speed);
            if original != speed { engine.update_config(|c| c.scroll_speed = speed); }
            let _ = tx.send_blocking(capture.map_err(|e| e.to_string()).and_then(|o| o.map(Preview::new).transpose()));
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = rx.recv().await.unwrap_or_else(|_| Err("截图线程未能启动".into()));
            let _ = this.update_in(cx, |v, w, cx| {
                v.capturing = false;
                if let Ok(None) = result { return; }
                v.show_popup_at_caret(w, cx);
                v.prev_window = prev;
                v.engine.set_last_external_target(v.prev_window.clone());
                match result {
                    Ok(Some(preview)) => { let mut p = Page::new(Vec::new()); p.ready = Some(preview); v.long_page = Some(p); v.sync_outside_click_watch(None); }
                    Err(e) => v.set_toast(e, true, cx),
                    _ => {}
                }
                cx.notify();
            });
        }).detach();
    }

    fn trim_capture(&mut self, area: Option<[u32; 4]>, cx: &mut Context<Self>) {
        let Some(p) = self.long_page.as_mut() else { return; };
        if p.trimming || !p.ids.is_empty() { return; }
        let Some(ready) = p.ready.as_ref() else { return; };
        let current = ready.out.clone();
        let original = p.original.get_or_insert_with(|| current.clone()).clone();
        p.crop.drag = None; p.trimming = true;
        let epoch = self.long_gen; cx.notify();
        let task = cx.background_executor().spawn(async move {
            match area { Some([x, y, r, b]) => current.crop_rect(x, y, r, b).map_err(|e| e.to_string()).and_then(Preview::new), None => Preview::from_shared(original) }
        });
        cx.spawn(async move |this, cx| {
            let next = task.await;
            let _ = this.update(cx, |v, cx| {
                if epoch != v.long_gen { return; }
                let Some(p) = v.long_page.as_mut() else { return; };
                p.trimming = false;
                match next {
                    Ok(n) => { if let Some(old) = p.ready.replace(n) { old.dispose(cx); } p.crop = crop::Editor::default(); if area.is_none() { p.original = None; } }
                    Err(e) => v.set_toast(e, true, cx),
                }
                cx.notify();
            });
        }).detach();
    }

    fn output_long(&mut self, copy: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(out) = self.long_page.as_ref().filter(|p| !p.trimming && p.crop.rect.is_none()).and_then(|p| p.ready.as_ref()).map(|p| p.out.clone()) else { return; };
        let (target, engine, epoch) = (self.prev_window.clone(), self.engine.clone(), self.open_gen);
        if !copy && target.is_none() { self.set_toast("没有可粘贴的窗口，请使用复制", true, cx); return; }
        if !copy { self.hide_popup(window, cx); }
        let job = cx.background_executor().spawn(async move { (engine.deliver_long_image(&out, target.as_ref(), copy), out, target) });
        cx.spawn_in(window, async move |this, cx| {
            let (result, out, target) = job.await;
            let restore = if !copy && result.is_err() { cx.background_executor().spawn(async move { Preview::from_shared(out).ok() }).await } else { None };
            let _ = this.update_in(cx, |v, w, cx| {
                if v.open_gen != epoch { return; }
                if !v.visible && let Some(preview) = restore {
                    v.show_popup_at_caret(w, cx); v.prev_window = target;
                    v.engine.set_last_external_target(v.prev_window.clone());
                    let mut p = Page::new(Vec::new()); p.ready = Some(preview); v.long_page = Some(p); v.sync_outside_click_watch(None);
                }
                match result { Ok(_) if copy => v.set_toast("已复制长图", false, cx), Err(e) => v.set_toast(format!("长图输出失败 {e}"), true, cx), _ => {} }
            });
        }).detach();
    }

    fn save_long(&mut self, cx: &mut Context<Self>) {
        if self.dialog_open || self.saving_images { return; }
        let Some(out) = self.long_page.as_ref().filter(|p| !p.trimming && p.crop.rect.is_none()).and_then(|p| p.ready.as_ref()).map(|p| p.out.clone()) else { return; };
        self.dialog_open = true; self.sync_outside_click_watch(None);
        let name = format!("RustClip-{}.png", Local::now().format("%Y%m%d-%H%M%S"));
        let path = cx.prompt_for_new_path(std::path::Path::new(""), Some(&name));
        cx.spawn(async move |this, cx| {
            let result = match path.await {
                Ok(Ok(Some(p))) => Some(cx.background_executor().spawn(async move { CoreEngine::save_long_image(&out, &p).map_err(|e| e.to_string()) }).await),
                Ok(Ok(None)) => None,
                _ => Some(Err("无法打开保存窗口".into())),
            };
            let _ = this.update(cx, |v, cx| {
                v.dialog_open = false; v.sync_outside_click_watch(None);
                match result {
                    Some(Ok(p)) => v.set_toast(format!("已保存 {}", p.file_name().unwrap_or_default().to_string_lossy()), false, cx),
                    Some(Err(e)) => v.set_toast(e, true, cx), _ => {}
                }
                cx.notify();
            });
        }).detach();
    }

    pub(super) fn render_long_image(&self, window: &Window, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let page = self.long_page.as_ref().unwrap();
        let (capture, editing, ready) = (page.ids.is_empty(), page.crop.rect.is_some(), page.ready.as_ref());
        let btn = move |id: &'static str, label: &'static str, active: bool| {
            ui::role_btn(id, label).rounded(px(7.)).h(px(28.)).px(px(9.)).text_size(px(12.))
                .text_color(if active { t.accent } else { t.text_secondary })
                .bg(if active { t.accent_soft } else { t.card_bg })
                .hover(move |s| if id == "long-paste" || id == "crop-apply" { s.opacity(0.9) } else { s.bg(t.pill_active) })
                .child(label)
        };
        let mut content = div().id(("long-canvas", page.overview as usize)).flex_1().min_h_0().w_full()
            .overflow_y_scroll().track_scroll(&page.crop.scroll).bg(t.image_canvas).flex().flex_col().items_center();
        let size = window.viewport_size();
        let mut caption = String::new();
        if let Some(preview) = ready {
            let out = &preview.out;
            let (mut w, avail, ratio) = ((size.width.as_f32() - 24.).max(1.), (size.height.as_f32() - 168.).max(1.), out.height as f32 / out.width as f32);
            if page.overview { w = w.min(avail / ratio); }
            let total: f32 = preview.tiles.iter().map(|i| i.size(0).height.0 as f32).sum();
            let (tile_h, mark) = (w * ratio, page.crop.bounds.clone());
            let mut strip = div().relative().w(px(w)).h(px(tile_h)).flex_shrink_0().flex().flex_col()
                .child(gpui::canvas(move |b, _, _| mark.set(b), |_, _, _, _| {}).absolute().inset_0().size_full());
            for tile in &preview.tiles {
                strip = strip.child(img(tile.clone()).flex_shrink_0().w(px(w)).h(px(tile_h * tile.size(0).height.0 as f32 / total)).object_fit(ObjectFit::Fill));
            }
            content = content.child(strip.when(capture && !page.trimming, |el| {
                el.cursor(CursorStyle::Crosshair).on_mouse_down(MouseButton::Left, cx.listener(|v, ev: &MouseDownEvent, _, cx| {
                    if let Some(p) = &mut v.long_page {
                        if let Some(pr) = &p.ready { p.crop.lines = Some((pr.guides.clone(), pr.out.height)); p.crop.begin(ev.position, ev.modifiers.shift); }
                        cx.stop_propagation(); cx.notify();
                    }
                })).children(page.crop.overlay(w, tile_h, t))
            }));
            caption = if capture { format!("{}  ·  {} 帧  ·  {} × {}", out.note, out.pages, out.width, out.height) }
                else if page.mode == Mode::Smart { format!("{} 张  ·  去重 {} 处  ·  {} × {}", out.pages, out.joins, out.width, out.height) }
                else { format!("{} 张  ·  {} × {}", out.pages, out.width, out.height) };
        } else {
            content = content.justify_center().px(px(16.)).text_size(px(12.)).text_color(t.text_secondary)
                .child(page.error.clone().unwrap_or_else(|| "正在拼接…".into()));
        }
        ui::surface(t.window_bg, t.border_strong, 13.).relative().size_full().flex().flex_col().overflow_hidden()
            .font_family("Microsoft YaHei UI").id("long-page").track_focus(&self.focus_handle).key_context("LongPage")
            .on_mouse_move(cx.listener(|this, ev: &gpui::MouseMoveEvent, w, cx| {
                if ev.pressed_button == Some(MouseButton::Left) { this.crop_move(ev.position, w, cx); }
                else if let Some(p) = &mut this.long_page { p.crop.drag = None; }
            }))
            .capture_any_mouse_up(cx.listener(|this, e: &gpui::MouseUpEvent, _, cx| {
                if e.button == MouseButton::Left && let Some(p) = &mut this.long_page && p.crop.drag.is_some() {
                    p.crop.update(e.position); p.crop.drag = None; cx.notify();
                }
            }))
            .on_key_down(cx.listener(|this, e: &gpui::KeyDownEvent, w, cx| {
                let has_rect = this.long_page.as_ref().is_some_and(|p| p.crop.rect.is_some());
                match e.keystroke.key.as_str() {
                    "escape" if has_rect => this.cancel_crop(cx),
                    "enter" if has_rect => this.apply_crop(cx),
                    "escape" => this.back_from_long(cx),
                    "c" if e.keystroke.modifiers.control => this.output_long(true, w, cx),
                    "s" if e.keystroke.modifiers.control => this.save_long(cx),
                    _ => return,
                }
                cx.stop_propagation();
            }))
            .child(ui::row_between(6.).h(px(46.)).px(px(12.)).flex_shrink_0()
                .child(btn("long-back", "返回", false).on_click(cx.listener(|v, _, _, cx| v.back_from_long(cx))))
                .child(div().flex_1().h_full().flex().items_center().justify_center().cursor(CursorStyle::OpenHand)
                    .on_mouse_down(MouseButton::Left, cx.listener(|v, ev: &MouseDownEvent, w, cx| v.start_window_drag(resize::DragMode::Move, ev, w, cx)))
                    .child(ui::txt_w(if capture { "滚动长截图" } else { "拼长图" }, 14., gpui::FontWeight::SEMIBOLD, t.text_primary)))
                .child(btn("long-fit", if page.overview { "适宽" } else { "全图" }, page.overview)
                    .on_click(cx.listener(|v, _, _, cx| { if let Some(p) = &mut v.long_page { p.overview = !p.overview; p.crop.scroll.set_offset(gpui::point(px(0.), px(0.))); cx.notify(); } }))))
            .when(!capture, |el| el.child(ui::row(5.).justify_center().pb(px(9.)).flex_shrink_0()
                .children([(Mode::Smart, "智能去重"), (Mode::Fit, "等宽"), (Mode::Original, "原尺寸")].into_iter().map(|(m, lbl)| {
                    btn(lbl, lbl, page.mode == m).on_click(cx.listener(move |v, _, _, cx| {
                        if let Some(p) = &mut v.long_page && p.mode != m { p.mode = m; if m == Mode::Smart { p.gap = false; } v.rebuild_long(cx); }
                    }))
                }))
                .child(btn("long-gap", "留白", page.gap).on_click(cx.listener(|v, _, _, cx| {
                    if let Some(p) = &mut v.long_page { if p.mode == Mode::Smart { p.mode = Mode::Fit; } p.gap = !p.gap; v.rebuild_long(cx); }
                })))))
            .when(capture, |el| el.child(ui::row(6.).justify_center().pb(px(9.)).flex_shrink_0()
                .child(btn("long-top", "顶部", false).on_click(cx.listener(|v, _, _, cx| v.jump_long(false, cx))))
                .child(btn("long-bottom", "底部", false).on_click(cx.listener(|v, _, _, cx| v.jump_long(true, cx))))
                .child(btn("long-lines", "整行", !page.crop.free).on_click(cx.listener(|v, _, _, cx| { if let Some(p) = &mut v.long_page { p.crop.set_mode(false); cx.notify(); } })))
                .child(btn("long-free", "自由", page.crop.free).on_click(cx.listener(|v, _, _, cx| { if let Some(p) = &mut v.long_page { p.crop.set_mode(true); cx.notify(); } })))
                .child(btn("long-reset", "还原", false).when(page.original.is_none(), |e| e.opacity(0.4))
                    .when(page.original.is_some(), |e| e.on_click(cx.listener(|v, _, _, cx| v.trim_capture(None, cx)))))))
            .child(div().relative().flex_1().min_h_0().flex().flex_col().overflow_hidden().child(content).when(capture && !page.overview, |v| v.child(self.long_rail(t, cx))))
            .child(ui::row(0.).w_full().h(px(29.)).flex_shrink_0().justify_center().text_size(px(11.)).text_color(t.text_muted)
                .child(if page.trimming { "正在裁剪…".to_string() } else if let Some([x, y, r, b]) = page.crop_pixels() { format!("已选  {} × {} px", r - x, b - y) } else { caption }))
            .when(editing, |v| v.child(ui::row(7.).w_full().px(px(14.)).pb(px(12.)).flex_shrink_0()
                .child(btn("crop-cancel", "取消框选", false).flex_1().on_click(cx.listener(|v, _, _, cx| v.cancel_crop(cx))))
                .child(btn("crop-apply", "应用裁剪", true).flex_1().bg(t.accent).text_color(t.text_on_accent).on_click(cx.listener(|v, _, _, cx| v.apply_crop(cx))))))
            .when(!editing, |v| v.child(ui::row(7.).w_full().px(px(14.)).pb(px(12.)).flex_shrink_0()
                .when(ready.is_none() || page.trimming, |b| b.opacity(0.4))
                .child(btn("long-save", "另存为", false).on_click(cx.listener(|v, _, _, cx| v.save_long(cx))))
                .child(btn("long-copy", "复制", false).flex_1().on_click(cx.listener(|v, _, w, cx| v.output_long(true, w, cx))))
                .child(btn("long-paste", "粘贴长图", true).flex_1().bg(t.accent).text_color(t.text_on_accent).on_click(cx.listener(|v, _, w, cx| v.output_long(false, w, cx))))))
            .children(self.render_feedback(t, cx.reduce_motion())).children(self.render_window_handles(t, cx)).into_any_element()
    }
}
