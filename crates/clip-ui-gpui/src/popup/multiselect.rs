use super::*;
use clip_core::MergeResult;

pub(super) const SELECTION_BAR_HEIGHT: f32 = 1. + 16. + 22. + 7. + 38.;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ImageAction { Idle, Drag, Copy, Paste, UploadPaths }
impl ImageAction {
    fn label(self, count: usize) -> String {
        match self {
            Self::Idle => format!("粘贴 {count} 张图片"), Self::Drag => format!("正在拖动 {count} 张"),
            Self::Copy => format!("正在复制 {count} 张"), Self::Paste => format!("正在粘贴 {count} 张"),
            Self::UploadPaths => format!("正在复制 {count} 个路径"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MergeSeparator { Newline, BlankLine, Space, Comma, Tab, None, Custom }
impl MergeSeparator {
    pub(super) const ALL: [Self; 7] = [Self::Newline, Self::BlankLine, Self::Space, Self::Comma, Self::Tab, Self::None, Self::Custom];
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Newline => "换行", Self::BlankLine => "空行", Self::Space => "空格",
            Self::Comma => "逗号", Self::Tab => "制表符", Self::None => "无分隔", Self::Custom => "自定义",
        }
    }
    pub(super) fn resolve(self, raw: &str) -> String {
        match self {
            Self::Newline => "\n".into(), Self::BlankLine => "\n\n".into(), Self::Space => " ".into(),
            Self::Comma => ", ".into(), Self::Tab => "\t".into(), Self::None => String::new(),
            Self::Custom => unescape_separator(raw),
        }
    }
}

fn unescape_separator(raw: &str) -> String {
    let (mut out, mut chars) = (String::with_capacity(raw.len()), raw.chars());
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'), Some('t') => out.push('\t'), Some('r') => out.push('\r'), Some('\\') => out.push('\\'),
                Some(o) => { out.push('\\'); out.push(o); } None => out.push('\\'),
            }
        } else { out.push(c); }
    }
    out
}

#[derive(Debug, Default, Clone)]
pub(super) struct SelectionSummary {
    pub count: usize, pub text_count: usize, pub file_count: usize, pub image_count: usize,
    pub image_file_count: usize, pub all_pinned: bool, pub entries: Vec<(i64, ItemKind, String)>,
}

pub(super) struct SelectionCache {
    order: Vec<i64>, positions: HashMap<i64, usize>, drawer: bool,
    summary: Arc<SelectionSummary>, thumbs: Vec<Arc<ClipItem>>,
}

impl SelectionSummary {
    pub(super) fn is_all_files(&self) -> bool { self.count > 0 && self.file_count == self.count }
    pub(super) fn supports_image_batch(&self) -> bool { self.count >= 2 && self.image_count + self.image_file_count == self.count }
    pub(super) fn is_all_images(&self) -> bool { self.count > 0 && self.image_count == self.count }
    pub(super) fn type_badge(&self) -> &'static str {
        if self.count == 0 { "" }
        else if self.is_all_images() || self.supports_image_batch() { "图片" }
        else if self.is_all_files() { "文件" }
        else if self.image_count == 0 && self.file_count == 0 { "文字" }
        else { "混合" }
    }
    pub(super) fn merge_paste_label(&self) -> &'static str {
        if self.supports_image_batch() && self.file_count > 0 && self.image_count > 0 { "多图一起贴" }
        else if self.is_all_images() && self.count > 1 { "拼长图粘贴" }
        else if self.is_all_files() { "合并文件粘贴" }
        else { "合并粘贴" }
    }
}

impl ClipboardPopup {
    pub(super) fn save_selection(&mut self, cx: &mut Context<Self>) {
        self.batch_delete_deadline = None;
        if self.engine.store().save_selection(&self.selected_order).is_err() {
            self.set_toast("未能保存多选，当前窗口仍保留勾选", true, cx);
        }
    }

    pub(super) fn toggle_multi_select_mode(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.active_tab == ActiveTab::Accounts { self.pause_accounts_session(window, cx); }
        if self.security_open { self.close_settings_security(window, cx); }
        if self.multi_select && !self.settings_open && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
            self.exit_multi_select(cx);
        } else { self.enter_multi_select(None, cx); }
    }

    pub(super) fn enter_multi_select(&mut self, initial_id: Option<i64>, cx: &mut Context<Self>) {
        self.settings_open = false; self.more_open = false; self.editor = None; self.expanded = None;
        if matches!(self.active_tab, ActiveTab::Snippets | ActiveTab::Accounts) {
            self.active_tab = ActiveTab::All; self.ensure_feed(cx);
        }
        self.multi_select = true; self.batch_delete_deadline = None;
        if let Some(id) = initial_id && !self.selected_order.contains(&id) {
            self.selected_order.push(id); self.save_selection(cx);
        }
        if self.merge_panel_open { self.refresh_merge_preview(cx); }
        cx.notify();
    }

    pub(super) fn exit_multi_select(&mut self, cx: &mut Context<Self>) {
        self.sweep = None; self.batch_more = false; self.multi_select = false;
        self.selection_cache = None; self.selection_scroll = None;
        if !self.selected_order.is_empty() { self.selected_order.clear(); self.save_selection(cx); }
        self.last_multi_anchor = None; self.merge_panel_open = false;
        self.merge_preview_cache = None; self.batch_delete_deadline = None; cx.notify();
    }

    pub(super) fn selected_position(&self, item_id: i64) -> Option<usize> {
        self.selection_cache.as_ref().map_or_else(
            || self.selected_order.iter().position(|&id| id == item_id),
            |c| c.positions.get(&item_id).copied(),
        )
    }

    pub(super) fn toggle_select_card(&mut self, ix: usize, item_id: i64, shift: bool, cx: &mut Context<Self>) {
        self.batch_delete_deadline = None;
        if shift && let Some(anchor) = self.last_multi_anchor.and_then(|id| self.items.iter().position(|it| it.id == id)) {
            for row in anchor.min(ix)..=anchor.max(ix) {
                if let Some(it) = self.items.get(row) && !self.selected_order.contains(&it.id) { self.selected_order.push(it.id); }
            }
            self.last_multi_anchor = Some(item_id); self.save_selection(cx);
            if self.merge_panel_open { self.refresh_merge_preview(cx); }
            cx.notify(); return;
        }
        if let Some(pos) = self.selected_order.iter().position(|&id| id == item_id) { self.selected_order.remove(pos); }
        else { self.selected_order.push(item_id); }
        self.last_multi_anchor = Some(item_id); self.save_selection(cx);
        self.sync_merge_preview_after_edit(cx);
    }

    fn sync_merge_preview_after_edit(&mut self, cx: &mut Context<Self>) {
        if self.selected_order.is_empty() { self.merge_panel_open = false; self.merge_preview_cache = None; }
        else if self.merge_panel_open { self.refresh_merge_preview(cx); }
        cx.notify();
    }

    pub(super) fn move_selected_order(&mut self, idx: usize, forward: bool, cx: &mut Context<Self>) {
        if forward && idx + 1 < self.selected_order.len() { self.selected_order.swap(idx, idx + 1); }
        else if !forward && idx > 0 { self.selected_order.swap(idx - 1, idx); }
        self.save_selection(cx);
        if self.merge_panel_open { self.refresh_merge_preview(cx); }
        cx.notify();
    }

    pub(super) fn remove_from_selected_order(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < self.selected_order.len() { self.selected_order.remove(idx); self.save_selection(cx); }
        self.sync_merge_preview_after_edit(cx);
    }

    pub(super) fn reverse_selected_order(&mut self, cx: &mut Context<Self>) {
        self.selected_order.reverse(); self.save_selection(cx);
        if self.merge_panel_open { self.refresh_merge_preview(cx); }
        cx.notify();
    }

    pub(super) fn current_separator(&self, cx: &Context<Self>) -> String {
        self.merge_sep.resolve(self.custom_sep_input.read(cx).text())
    }

    /// Reuses `selection_cache` whenever `order` matches (avoids redundant SQLite loop).
    pub(super) fn selection_summary(&self) -> SelectionSummary {
        if let Some(c) = &self.selection_cache && c.order == self.selected_order {
            return (*c.summary).clone();
        }
        self.build_summary(false, &mut Vec::new())
    }

    fn build_summary(&self, drawer: bool, thumbs: &mut Vec<Arc<ClipItem>>) -> SelectionSummary {
        let mut sum = SelectionSummary { all_pinned: !self.selected_order.is_empty(), ..Default::default() };
        for &id in &self.selected_order {
            let Ok(it) = self.engine.store().get_item_arc(id) else { continue; };
            if thumbs.len() < 12 { thumbs.push(it.clone()); }
            sum.count += 1;
            if !it.pinned { sum.all_pinned = false; }
            match it.kind {
                ItemKind::Image => sum.image_count += 1,
                ItemKind::Files => { sum.file_count += 1; if CoreEngine::is_single_image_file(&it) { sum.image_file_count += 1; } }
                _ => sum.text_count += 1,
            }
            let excerpt = if drawer { compact_excerpt(&auth_preview::redact(&it.preview_text), 26) } else { String::new() };
            sum.entries.push((it.id, it.kind, excerpt));
        }
        if sum.count == 0 { sum.all_pinned = false; }
        sum
    }

    pub(super) fn refresh_merge_preview(&mut self, cx: &Context<Self>) {
        if self.selected_order.is_empty() { self.merge_preview_cache = None; return; }
        let (summary, sep) = (self.selection_summary(), self.current_separator(cx));
        if summary.is_all_files() {
            self.merge_preview_cache = self.engine.collect_merged_absolute_paths(&self.selected_order, &sep, self.merge_dedup, false).ok()
                .map(|(t, _, o)| (multiline_excerpt(&t, 320, 6), t.chars().count(), t.lines().count().max(1), o));
            return;
        }
        if summary.is_all_images() || summary.supports_image_batch() { self.merge_preview_cache = None; return; }
        if summary.image_count > 0 || summary.file_count > 0 {
            let mut parts = Vec::new();
            if summary.text_count > 0 { parts.push(format!("{} 段文本", summary.text_count)); }
            let total_imgs = summary.image_count + summary.image_file_count;
            let other_files = summary.file_count.saturating_sub(summary.image_file_count);
            if total_imgs > 0 { parts.push(format!("{total_imgs} 张图片")); }
            if other_files > 0 { parts.push(format!("{other_files} 个文件")); }
            let header = format!("按顺序自动分段贴入：{}", parts.join(" · "));
            let text_ids: Vec<i64> = summary.entries.iter().filter(|(_, k, _)| !matches!(k, ItemKind::Image | ItemKind::Files)).map(|(id, _, _)| *id).collect();
            let text_only = (!text_ids.is_empty()).then(|| self.engine.build_merged_text(&text_ids, &sep, self.merge_dedup).ok()).flatten();
            self.merge_preview_cache = Some(match text_only {
                Some((t, o)) if !t.is_empty() => (format!("{header}\n{}", multiline_excerpt(&t, 220, 4)), t.chars().count(), t.lines().count().max(1), o),
                _ => (header, 0, 1, 0),
            });
            return;
        }
        self.merge_preview_cache = self.engine.build_merged_text(&self.selected_order, &sep, self.merge_dedup).ok()
            .map(|(t, o)| (multiline_excerpt(&t, 320, 6), t.chars().count(), t.lines().count().max(1), o));
    }

    pub(super) fn execute_merge_action(&mut self, copy_only: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_order.is_empty() { return; }
        let sum = self.selection_summary();
        if sum.supports_image_batch() && sum.file_count > 0 && sum.image_count > 0 { self.execute_image_batch(copy_only, window, cx); return; }
        let (ids, sep, dedup, engine) = (self.selected_order.clone(), self.current_separator(cx), self.merge_dedup, Arc::clone(&self.engine));
        let target = (!copy_only).then(|| self.resolve_paste_target()).flatten();
        if !copy_only { self.prepare_window_for_paste(target.as_ref(), window, cx); }
        let engine_toast = Arc::clone(&self.engine);
        let task = cx.background_executor().spawn(async move { engine.merge_and_paste_items(&ids, &sep, dedup, None, target.as_ref(), copy_only) });
        cx.spawn(async move |this, cx| {
            let (msg, warn) = match task.await {
                Ok((summary, outcome)) => {
                    let verb = if copy_only { "已合并复制" } else { "已合并粘贴" };
                    match summary {
                        MergeResult::Text { chars, omitted_duplicates, .. } => {
                            (if omitted_duplicates > 0 { format!("{verb}（{chars} 字 · 已去重 {omitted_duplicates} 项）") } else { format!("{verb}（{chars} 字）") }, false)
                        }
                        MergeResult::Files { count } => (format!("{verb} {count} 个文件"), false),
                        MergeResult::LongImage { width, height, count } => (format!("{} {count} 张长图（{width}×{height}）", if copy_only { "已拼接复制" } else { "已拼接粘贴" }), false),
                        MergeResult::Mixed { phases, delivered_phases, text_chars, images, files, omitted_duplicates } => {
                            let mut d = Vec::new();
                            if text_chars > 0 { d.push(format!("{text_chars} 字")); }
                            if images > 0 { d.push(format!("{images} 张图片")); }
                            if files > 0 { d.push(format!("{files} 个文件")); }
                            if omitted_duplicates > 0 { d.push(format!("已去重 {omitted_duplicates} 项")); }
                            let detail = d.join(" · ");
                            if copy_only && text_chars > 0 && (images > 0 || files > 0) {
                                (format!("已复制文本（{text_chars} 字）；混合图文/文件请点「合并粘贴」自动分段贴入"), true)
                            } else if copy_only { (format!("已合并复制（{detail}）"), false) }
                            else if matches!(outcome, clip_win32::PasteOutcome::CopiedOnlyElevatedTarget { .. }) { return; }
                            else if delivered_phases == 0 { (format!("未能切回目标窗口，已写入剪贴板（{detail}）"), true) }
                            else if delivered_phases < phases { (format!("已贴入 {delivered_phases}/{phases} 段（窗口已切换，已停止避免误贴）"), true) }
                            else { (format!("已合并粘贴（{detail}）"), false) }
                        }
                    }
                }
                Err(e) => (format!("合并失败：{e}"), true),
            };
            if copy_only { let _ = this.update(cx, |v, cx| v.set_toast(msg, warn, cx)); }
            else { engine_toast.emit(CoreEvent::Toast { message: msg, is_warning: warn }); }
        }).detach();
    }

    pub(super) fn execute_image_batch(&mut self, copy_only: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.image_action != ImageAction::Idle { return; }
        self.image_action = if copy_only { ImageAction::Copy } else { ImageAction::Paste }; cx.notify();
        let (ids, total, engine) = (self.selected_order.clone(), self.selected_order.len(), Arc::clone(&self.engine));
        let target = (!copy_only).then(|| self.resolve_paste_target()).flatten();
        if target.is_some() { self.prepare_window_for_paste(target.as_ref(), window, cx); }
        let task = cx.background_executor().spawn(async move { engine.paste_image_batch(&ids, target.as_ref()) });
        cx.spawn(async move |this, cx| {
            let (msg, warn) = match task.await {
                Ok(clip_win32::PasteOutcome::Pasted { .. }) => (format!("已贴入 {total} 张图片"), false),
                Ok(_) => (format!("已复制 {total} 张独立图片，可按 Ctrl+V 粘贴"), false),
                Err(e) => (format!("多图粘贴失败：{e}"), true),
            };
            let _ = this.update(cx, |v, cx| { v.image_action = ImageAction::Idle; if warn || v.visible { v.set_toast(msg, warn, cx); } });
        }).detach();
    }

    fn copy_upload_paths(&mut self, cx: &mut Context<Self>) {
        if self.image_action != ImageAction::Idle { return; }
        let (ids, count, engine) = (self.selected_order.clone(), self.selected_order.len(), self.engine.clone());
        self.image_action = ImageAction::UploadPaths; cx.notify();
        let task = cx.background_executor().spawn(async move { engine.copy_upload_paths(&ids) });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |v, cx| {
                v.image_action = ImageAction::Idle;
                match res {
                    Ok(()) => v.set_toast(format!("已复制 {count} 个路径，在上传窗口的「文件名」栏粘贴"), false, cx),
                    Err(e) => v.set_toast(format!("复制路径失败，已保留勾选：{e}"), true, cx),
                }
                cx.notify();
            });
        }).detach();
    }

    pub(super) fn execute_selected_file_paths(&mut self, copy_only: bool, quote: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_order.is_empty() { return; }
        let (ids, sep, dedup, engine) = (self.selected_order.clone(), self.current_separator(cx), self.merge_dedup, Arc::clone(&self.engine));
        let target = (!copy_only).then(|| self.resolve_paste_target()).flatten();
        if !copy_only { self.prepare_window_for_paste(target.as_ref(), window, cx); }
        let engine_toast = Arc::clone(&self.engine);
        let task = cx.background_executor().spawn(async move {
            let (text, count, omitted) = engine.collect_merged_absolute_paths(&ids, &sep, dedup, quote)?;
            let (_, outcome) = engine.merge_and_paste_items(&ids, &sep, dedup, Some(text), target.as_ref(), copy_only)?;
            Ok::<_, clip_core::CoreError>((count, omitted, outcome))
        });
        cx.spawn(async move |this, cx| {
            let (msg, warn) = match task.await {
                Ok((count, omitted, outcome)) => {
                    if !copy_only && matches!(outcome, clip_win32::PasteOutcome::CopiedOnlyElevatedTarget { .. }) { return; }
                    let verb = if copy_only { "已复制" } else if quote { "已粘贴带引号路径" } else { "已粘贴绝对路径" };
                    (if omitted > 0 { format!("{verb}（{count} 个路径 · 已去重 {omitted} 项）") } else { format!("{verb}（{count} 个路径）") }, false)
                }
                Err(e) => (format!("操作路径失败：{e}"), true),
            };
            if copy_only { let _ = this.update(cx, |v, cx| v.set_toast(msg, warn, cx)); }
            else { engine_toast.emit(CoreEvent::Toast { message: msg, is_warning: warn }); }
        }).detach();
    }

    pub(super) fn handle_attachment_move(&mut self, ev: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(start) = self.attachment_press else { return };
        if !ev.dragging() || !self.visible || !self.multi_select || self.image_action != ImageAction::Idle { self.attachment_press = None; return; }
        let delta = ev.position - start;
        if delta.x.abs() < px(5.) && delta.y.abs() < px(5.) { return; }
        self.attachment_press = None;
        let Some(owner) = self.hwnd_raw else { return };
        self.image_action = ImageAction::Drag; self.dialog_open = true; set_outside_click_watch(false, None);
        let (ids, generation, engine, keep_alive) = (self.selected_order.clone(), self.open_gen, self.engine.clone(), self.engine.clone());
        let task = cx.background_executor().spawn(async move { let paths = engine.image_drag_copies(&ids)?; Ok::<_, clip_core::CoreError>((ids, paths)) });
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = match task.await {
                Ok((ids, paths)) => {
                    let active = this.update(cx, |v, _| v.visible && v.multi_select && v.open_gen == generation
                        && v.selected_order == ids && v.hwnd_raw == Some(owner) && v.image_action == ImageAction::Drag).unwrap_or(false);
                    if !active { Ok(false) } else {
                        let res = clip_win32::file_drag::drag_exports(owner, &paths).map_err(|e| e.to_string());
                        if let Ok(true) = res { keep_alive.retain_image_exports(paths); }
                        res
                    }
                }
                Err(e) => Err(e.to_string()),
            };
            let _ = this.update(cx, |v, cx| {
                v.dialog_open = false; v.image_action = ImageAction::Idle; v.sync_outside_click_watch(None);
                match result {
                    Err(e) => v.set_toast(format!("拖动失败，已保留选择：{e}"), true, cx),
                    Ok(false) => v.set_toast("未放入，勾选已保留。也可点「复制上传路径」", false, cx),
                    Ok(true) if !v.window_pinned && v.open_gen == generation => v.engine.emit(CoreEvent::HidePopup),
                    Ok(true) => {}
                }
                cx.notify();
            });
        }).detach();
    }

    fn render_image_batch_actions(&mut self, sum: &SelectionSummary, width: f32, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let (busy, title) = (self.image_action != ImageAction::Idle, self.image_action.label(sum.count));
        let mut strip = ui::row(4.).flex_1().min_w_0();
        let slots = ((width - 177.) / 42.).floor().clamp(3., 12.) as usize;
        let shown = if sum.count > slots { slots - 1 } else { sum.count };
        for i in 0..shown {
            let item = self.selection_cache.as_ref().and_then(|c| c.thumbs.get(i)).cloned();
            let thumb = item.and_then(|it| self.load_image_cached(&it, cx));
            strip = strip.child(ui::surface(theme.card_bg, theme.border_strong, 7.).id(("selected-thumb", i)).size(px(38.)).relative()
                .overflow_hidden().cursor_pointer().hover(move |s| s.border_color(theme.accent))
                .on_click(cx.listener(move |t, _, _, cx| { if t.image_action == ImageAction::Idle { t.remove_from_selected_order(i, cx); } }))
                .when_some(thumb, |el, src| el.child(img(src).size_full().object_fit(ObjectFit::Cover)))
                .child(div().absolute().bottom_0().left_0().px(px(4.)).rounded(px(4.)).bg(rgba(0x10151ed9)).text_color(rgba(0xffffffff)).text_size(px(10.)).child((i + 1).to_string())));
        }
        if sum.count > shown { strip = strip.child(ui::txt(format!("+{}", sum.count - shown), 11., theme.text_muted)); }
        ui::row(6.).w_full().child(strip)
            .child(ui::role_btn("ms-image-batch", "粘贴整组图片，也可按住拖入对话框").w(px(138.)).h(px(38.)).flex_shrink_0()
                .flex_col().rounded(px(9.)).bg(theme.accent).text_color(theme.text_on_accent)
                .when(busy && self.image_action != ImageAction::Drag, |el| el.opacity(0.7))
                .when(!busy, |el| el
                    .on_mouse_down(MouseButton::Left, cx.listener(|t, ev: &MouseDownEvent, _, cx| { t.attachment_press = Some(ev.position); cx.stop_propagation(); }))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(|t, _, _, _| t.attachment_press = None))
                    .on_mouse_up(MouseButton::Left, cx.listener(|t, _, w, cx| { if t.attachment_press.take().is_some() { t.execute_image_batch(false, w, cx); } })))
                .child(ui::txt_w(title, 12.5, gpui::FontWeight::SEMIBOLD, theme.text_on_accent))).into_any_element()
    }

    pub(super) fn execute_start_sequential_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_order.is_empty() { return; }
        let (ids, target) = (self.selected_order.clone(), self.resolve_paste_target());
        match self.engine.start_sequential_paste(&ids) {
            Ok(0) => self.set_toast("所选记录均已失效", true, cx),
            Ok(total) => {
                self.exit_multi_select(cx);
                if target.is_some() {
                    self.prepare_window_for_paste(target.as_ref(), window, cx);
                    let engine = Arc::clone(&self.engine);
                    std::thread::spawn(move || {
                        if let Err(e) = engine.pop_and_paste_stack(target.as_ref()) {
                            engine.emit(CoreEvent::Toast { message: format!("依次粘贴失败：{e}"), is_warning: true });
                        }
                    });
                } else { self.set_toast(format!("已就绪 {total} 项 · 按 Ctrl+Shift+Alt+V 依次粘贴"), false, cx); }
            }
            Err(e) => self.set_toast(format!("启动依次粘贴失败：{e}"), true, cx),
        }
    }

    pub(super) fn execute_batch_pin(&mut self, cx: &mut Context<Self>) {
        let sum = self.selection_summary();
        if sum.count == 0 { return; }
        let target_pin = !sum.all_pinned;
        let changed = sum.entries.iter().filter(|(id, _, _)| self.engine.store().set_pinned(*id, target_pin).is_ok()).count();
        self.selection_cache = None;
        self.refresh_list_with_cx(cx); self.refresh_stats();
        self.set_toast(if target_pin { format!("已批量置顶 {changed} 项") } else { format!("已取消置顶 {changed} 项") }, false, cx);
    }

    pub(super) fn execute_batch_delete(&mut self, cx: &mut Context<Self>) {
        let count = self.selected_order.len();
        if count == 0 { return; }
        if count > 1 && !self.batch_delete_deadline.take().is_some_and(|d| d > Instant::now()) {
            self.batch_delete_deadline = Some(Instant::now() + Duration::from_secs(3));
            self.set_toast(format!("再次点击「删除」确认移除这 {count} 项"), true, cx); return;
        }
        let ids = std::mem::take(&mut self.selected_order);
        let mut removed = 0;
        for id in ids {
            if self.engine.store().delete_item(id).is_ok() { self.forget_thumbnail(id, cx); self.file_mtime_cache.remove(&id); removed += 1; }
            else { self.selected_order.push(id); }
        }
        self.save_selection(cx);
        self.last_multi_anchor = None; self.merge_panel_open = false; self.merge_preview_cache = None;
        self.batch_delete_deadline = None; self.expanded = None; self.selection_cache = None;
        self.refresh_list_with_cx(cx); self.refresh_stats();
        self.set_toast(format!("已删除 {removed} 条记录"), false, cx);
    }

    pub(super) fn selection_bar_visible(&self) -> bool {
        self.multi_select && !self.settings_open && self.preview_image.is_none()
            && !matches!(self.active_tab, ActiveTab::Snippets | ActiveTab::Accounts)
    }

    pub(super) fn render_multi_select_bar(&mut self, width: f32, window: &Window, theme: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.visible || self.settings_open || self.preview_image.is_some()
            || matches!(self.active_tab, ActiveTab::Snippets | ActiveTab::Accounts)
            || !self.folds.selection.mounted() { return None; }
        let drawer = self.folds.merge.mounted();
        if self.selection_cache.as_ref().is_none_or(|c| c.drawer != drawer || c.order != self.selected_order) {
            let mut thumbs = Vec::new();
            let summary = self.build_summary(drawer, &mut thumbs);
            self.selection_cache = Some(SelectionCache {
                order: self.selected_order.clone(),
                positions: self.selected_order.iter().enumerate().map(|(i, &id)| (id, i)).collect(),
                drawer, summary: Arc::new(summary), thumbs,
            });
        }
        let sum = self.selection_cache.as_ref().unwrap().summary.clone();
        let attachments = sum.supports_image_batch();
        let batch_bar = attachments.then(|| self.render_image_batch_actions(&sum, width, theme, cx));
        let confirm_del = self.batch_delete_deadline.is_some_and(|d| d > Instant::now());
        if !attachments { self.batch_more = false; }

        let mut container = div().w_full().min_h(px(SELECTION_BAR_HEIGHT)).flex_shrink_0()
            .bg(theme.header_bg).border_t_1().border_color(theme.border_strong).flex().flex_col();
        let merge = self.folds.merge.amount();
        let more = self.folds.more.amount();
        if self.folds.merge.mounted() && sum.count > 0 {
            container = container.child(div().w_full().overflow_hidden().max_h(px(merge * 268.))
                .opacity(merge.min(1.)).child(self.render_merge_drawer(&sum, window, theme, cx)));
        }
        if self.folds.more.mounted() && attachments {
            let act = move |id: &'static str, lbl: &'static str, fg: Rgba| {
                ui::role_btn(id, lbl).px(px(8.)).py(px(5.)).rounded(px(6.)).text_size(px(11.)).text_color(fg).hover(move |s| s.bg(theme.pill_active)).child(lbl)
            };
            let more_row = ui::row_between(4.).px(px(12.)).py(px(6.)).bg(theme.drawer_bg)
                .child(act("extra-paths", "复制路径", theme.text_secondary).on_click(cx.listener(|v, _, _, cx| v.copy_upload_paths(cx))))
                .child(act("extra-sequence", "手动逐张", theme.text_secondary).on_click(cx.listener(|v, _, w, cx| v.execute_start_sequential_paste(w, cx))))
                .child(act("extra-pin", if sum.all_pinned { "取消置顶" } else { "置顶" }, theme.text_secondary).on_click(cx.listener(|v, _, _, cx| v.execute_batch_pin(cx))))
                .child(act("extra-delete", if confirm_del { "确认删除" } else { "删除" }, theme.danger).on_click(cx.listener(|v, _, _, cx| v.execute_batch_delete(cx))));
            container = container.child(div().w_full().overflow_hidden().max_h(px(38. * more))
                .opacity(more.min(1.)).child(more_row));
        }

        let bar_btn = |id: &'static str, lbl: &'static str, bg: Rgba, bd: Rgba, fg: Rgba, enabled: bool| {
            ui::role_btn(id, lbl).h(px(30.)).px(px(8.)).rounded(px(8.)).bg(bg).border_1().border_color(bd)
                .text_size(px(11.5)).text_color(fg).when(enabled, |b| b.hover(move |s| s.bg(theme.card_hover))).child(lbl)
        };
        container = container.child(ui::col_full(7.).pl(px(12.)).pr(px(18.)).py(px(8.))
            .child(ui::row_between(6.).h(px(22.))
                .child(ui::row(6.)
                    .child(ui::txt_w(format!("已选 {} 项", sum.count), 11.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                    .when(sum.count > 0 && !attachments, |v| v.child(ui::pill(sum.type_badge(), theme.accent_soft, theme.accent))))
                .child(ui::row(6.).text_size(px(11.))
                    .when(sum.count > 0 && sum.image_count + sum.image_file_count == sum.count, |v| v.child(
                        ui::role_btn("ms-save-as", "另存为").text_color(theme.accent)
                            .on_click(cx.listener(|t, _, _, cx| t.save_images_as(t.selected_order.clone(), cx)))
                            .child(if self.saving_images { "保存中" } else { "另存为" })))
                    .when(attachments, |v| v
                        .child(ui::role_btn("ms-long-image", "拼长图").text_color(theme.accent).rounded(px(5.)).px(px(5.)).py(px(2.)).bg(theme.accent_soft)
                            .hover(move |s| s.bg(theme.pill_active)).on_click(cx.listener(|t, _, _, cx| t.start_long_image(cx))).child("拼长图"))
                        .child(ui::role_btn("ms-image-more", "更多图片操作").px(px(4.)).py(px(2.)).rounded(px(5.))
                            .text_color(if self.batch_more { theme.accent } else { theme.text_secondary }).hover(move |s| s.bg(theme.card_hover))
                            .on_click(cx.listener(|t, _, _, cx| {
                                t.merge_panel_open = false; t.batch_more = !t.batch_more;
                                cx.notify();
                            })).child("更多")))
                    .when(sum.count > 0, |v| v
                        .child(ui::row(3.).id("ms-toggle-drawer").cursor_pointer().px(px(6.)).py(px(2.)).rounded(px(5.))
                            .bg(if self.merge_panel_open { theme.accent_soft } else { theme.card_bg })
                            .text_color(if self.merge_panel_open { theme.accent } else { theme.text_secondary })
                            .hover(move |s| s.bg(theme.card_hover))
                            .on_click(cx.listener(|t, _, _, cx| {
                                t.batch_more = false; t.merge_panel_open = !t.merge_panel_open;
                                if t.merge_panel_open { t.refresh_merge_preview(cx); }
                                cx.notify();
                            }))
                            .child(if attachments { "排序" } else { "选项与预览" })
                            .child(ui::ico(if self.merge_panel_open { "icons/chevron-down.svg" } else { "icons/chevron-up.svg" }, 11., if self.merge_panel_open { theme.accent } else { theme.text_secondary })))
                        .child(div().id("ms-clear").cursor_pointer().text_color(theme.text_muted).hover(move |s| s.text_color(theme.text_primary))
                            .on_click(cx.listener(|t, _, _, cx| {
                                t.selected_order.clear(); t.save_selection(cx); t.last_multi_anchor = None;
                                t.merge_panel_open = false; t.merge_preview_cache = None; t.batch_delete_deadline = None; cx.notify();
                            })).child("清空")))
                    .child(div().id("ms-exit").cursor_pointer().text_color(theme.text_secondary).hover(move |s| s.text_color(theme.accent))
                        .on_click(cx.listener(|t, _, _, cx| t.exit_multi_select(cx))).child("退出"))))
            .when_some(batch_bar, |el, bar| el.child(bar))
            .when(!attachments, |el| {
                let (mlbl, en) = (sum.merge_paste_label(), sum.count > 0);
                el.child(ui::row(5.).w_full().h(px(38.)).when(!en, |r| r.opacity(0.45))
                    .child(ui::row(0.).flex_1().h(px(30.)).rounded(px(8.)).overflow_hidden().bg(theme.accent)
                        .child(ui::role_btn("ms-merge-paste", mlbl).flex_1().h_full().text_size(px(11.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_on_accent).when(en, |b| b.on_click(cx.listener(|t, _, w, cx| t.execute_merge_action(false, w, cx)))).child(mlbl))
                        .child(ui::role_btn("ms-merge-opts", "合并选项与预览").w(px(24.)).h_full().border_l_1().border_color(rgba(0x00000024))
                            .when(en, |b| b.on_click(cx.listener(|t, _, _, cx| {
                                t.merge_panel_open = !t.merge_panel_open;
                                if t.merge_panel_open { t.refresh_merge_preview(cx); }
                                cx.notify();
                            })))
                            .child(ui::ico(if self.merge_panel_open { "icons/chevron-down.svg" } else { "icons/chevron-up.svg" }, 12., theme.text_on_accent))))
                    .child(ui::ico_chip("ms-seq-paste", "icons/list-ordered.svg", 12., if sum.supports_image_batch() { "手动逐张" } else { "依次粘贴" }, theme.sky_soft, theme.card_hover, theme.border, theme.sky)
                        .h(px(30.)).px(px(9.)).rounded(px(8.)).text_size(px(11.5)).font_weight(gpui::FontWeight::MEDIUM)
                        .when(en, |b| b.on_click(cx.listener(|t, _, w, cx| t.execute_start_sequential_paste(w, cx)))))
                    .child(bar_btn("ms-copy-merged", "复制", theme.card_bg, theme.border, theme.text_primary, en)
                        .when(en, |b| b.on_click(cx.listener(|t, _, w, cx| t.execute_merge_action(true, w, cx)))))
                    .child(bar_btn("ms-batch-pin", "置顶", theme.card_bg, theme.border, if sum.all_pinned { theme.amber } else { theme.text_secondary }, en)
                        .when(en, |b| b.on_click(cx.listener(|t, _, _, cx| t.execute_batch_pin(cx)))))
                    .child(bar_btn("ms-batch-del", if confirm_del { "确认删" } else { "删除" },
                        if confirm_del { theme.danger } else { theme.danger_soft },
                        if confirm_del { theme.danger } else { theme.danger_soft },
                        if confirm_del { theme.text_on_accent } else { theme.danger }, en)
                        .when(confirm_del, |b| b.font_weight(gpui::FontWeight::SEMIBOLD))
                        .when(en, |b| b.on_click(cx.listener(|t, _, _, cx| t.execute_batch_delete(cx))))))}));

        let p = self.folds.selection.amount();
        let height = SELECTION_BAR_HEIGHT + merge * 268. + more * 38.;
        Some(div().w_full().overflow_hidden().max_h(px(p * height)).opacity(p.min(1.))
            .child(container.mt(px(12. * (1. - p)))).into_any_element())
    }

    fn render_merge_drawer(&self, sum: &SelectionSummary, window: &Window, theme: Theme, cx: &mut Context<Self>) -> impl IntoElement {
        let is_text = !sum.is_all_images() && !sum.supports_image_batch();
        let has_files = sum.file_count > 0 && !sum.supports_image_batch();
        let (sep_active, dedup, total) = (self.merge_sep, self.merge_dedup, sum.entries.len());
        ui::col_full(8.).id("merge-drawer-scroll").max_h(px(268.)).overflow_y_scroll().px(px(12.)).py(px(9.))
            .bg(theme.drawer_bg).border_b_1().border_color(theme.border)
            .child(ui::row_between(6.)
                .child(ui::txt_w(if sum.supports_image_batch() { "图片顺序" } else { "合并顺序与设置" }, 11.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                .child(ui::row(5.)
                    .child(ui::ico_chip("ms-reverse", "icons/arrow-up-down.svg", 11., "反转", theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                        .on_click(cx.listener(|t, _, _, cx| t.reverse_selected_order(cx))))
                    .when(is_text, |v| v.child(ui::chip("ms-dedup", if dedup { "已去重" } else { "去重" },
                        if dedup { theme.accent_soft } else { theme.card_bg }, theme.card_hover,
                        if dedup { theme.border_accent } else { theme.border },
                        if dedup { theme.accent } else { theme.text_secondary })
                        .on_click(cx.listener(|t, _, _, cx| { t.merge_dedup = !t.merge_dedup; t.refresh_merge_preview(cx); cx.notify(); }))))))
            .when(is_text, |v| v
                .child(div().w_full().flex().flex_row().flex_wrap().gap(px(4.5))
                    .children(MergeSeparator::ALL.into_iter().enumerate().map(|(si, sep)| {
                        let on = sep == sep_active;
                        ui::chip(("sep", si), sep.label(),
                            if on { theme.accent_soft } else { theme.card_bg }, if on { theme.accent_soft } else { theme.card_hover },
                            if on { theme.border_accent } else { theme.border }, if on { theme.accent } else { theme.text_secondary })
                            .on_click(cx.listener(move |t, _, w, cx| {
                                t.merge_sep = sep;
                                if sep == MergeSeparator::Custom { let fh = t.custom_sep_input.read(cx).focus_handle(cx); w.focus(&fh, cx); }
                                t.refresh_merge_preview(cx); cx.notify();
                            }))
                    })))
                .when(sep_active == MergeSeparator::Custom, |el| el.child(self.render_input_box("ms-custom-sep-box", self.custom_sep_input.clone(), 30., 7.5, window, theme, cx))))
            .when(has_files, |v| {
                let fchip = |id: &'static str, lbl: &'static str, acc: bool| {
                    ui::chip(id, lbl, if acc { theme.accent_soft } else { theme.card_bg }, if acc { theme.pill_active } else { theme.card_hover },
                        if acc { theme.border_accent } else { theme.border }, if acc { theme.accent } else { theme.text_primary })
                        .when(acc, |c| c.font_weight(gpui::FontWeight::SEMIBOLD))
                };
                v.child(div().w_full().flex().flex_row().flex_wrap().gap(px(5.))
                    .child(fchip("ms-paste-abs-paths", "粘贴绝对路径", true).on_click(cx.listener(|t, _, w, cx| t.execute_selected_file_paths(false, false, w, cx))))
                    .child(fchip("ms-paste-quoted-paths", "粘贴带引号路径", false).on_click(cx.listener(|t, _, w, cx| t.execute_selected_file_paths(false, true, w, cx))))
                    .child(fchip("ms-copy-abs-paths", "复制绝对路径", false).on_click(cx.listener(|t, _, w, cx| t.execute_selected_file_paths(true, false, w, cx)))))
            })
            .child(ui::col_full(3.5).children(sum.entries.iter().enumerate().map(|(i, (_, kind, excerpt))| {
                let tag = match kind { ItemKind::Image => "图", ItemKind::Files => "档", _ => "文" };
                ui::row(6.).w_full().px(px(8.)).py(px(4.5)).rounded(px(6.5)).bg(theme.card_bg).text_size(px(11.))
                    .child(ui::mono(format!("{:02}", i + 1), 10.5, theme.accent))
                    .child(ui::txt(tag, 9.5, theme.text_muted).px(px(4.)).rounded(px(4.)).bg(theme.panel_bg))
                    .child(ui::trunc_txt(excerpt.clone(), 11., theme.text_primary))
                    .when(i > 0, |r| r.child(ui::icon_btn(("ms-up", i), 20., "icons/chevron-up.svg", 11., theme.text_secondary, theme.pill_active)
                        .on_click(cx.listener(move |t, _, _, cx| t.move_selected_order(i, false, cx)))))
                    .when(i + 1 < total, |r| r.child(ui::icon_btn(("ms-dn", i), 20., "icons/chevron-down.svg", 11., theme.text_secondary, theme.pill_active)
                        .on_click(cx.listener(move |t, _, _, cx| t.move_selected_order(i, true, cx)))))
                    .child(ui::icon_btn(("ms-rm", i), 20., "icons/x.svg", 10.5, theme.text_muted, theme.danger_soft)
                        .on_click(cx.listener(move |t, _, _, cx| t.remove_from_selected_order(i, cx))))
            })))
            .when_some(self.merge_preview_cache.as_ref().filter(|_| is_text), |el, (prev, chars, lines, omitted)| {
                el.child(ui::card(theme.panel_bg, theme.border, 8., 7.).flex().flex_col().gap(px(4.))
                    .child(ui::txt(if *omitted > 0 { format!("合并预览 · {chars} 字 · {lines} 行 · 已去重 {omitted} 项") } else { format!("合并预览 · {chars} 字 · {lines} 行") }, 10., theme.text_muted))
                    .child(ui::txt(prev.clone(), 11.5, theme.text_secondary).max_h(px(78.)).overflow_hidden().line_height(px(16.5))))
            })
    }

    pub(super) fn render_sequential_paste_bar(&self, theme: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        if self.settings_open || self.multi_select || self.preview_image.is_some() { return None; }
        let (count, next_preview) = self.paste_stack_cache.as_ref()?;
        Some(ui::row_between(6.).pl(px(12.)).pr(px(18.)).py(px(6.)).border_t_1().border_color(theme.border).bg(theme.sky_soft)
            .child(ui::row(5.).flex_1().min_w_0()
                .child(ui::ico("icons/list-ordered.svg", 12., theme.sky))
                .child(ui::trunc_txt(format!("依次粘贴({count}) 下一项：{next_preview}"), 11., theme.sky)))
            .child(ui::row(4.)
                .child(div().id("seq-pop").px(px(8.)).py(px(2.5)).rounded(px(5.5)).cursor_pointer().bg(theme.card_selected)
                    .text_size(px(10.5)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(theme.text_primary)
                    .on_click(cx.listener(|t, _, w, cx| {
                        let target = t.resolve_paste_target();
                        t.prepare_window_for_paste(target.as_ref(), w, cx);
                        let engine = Arc::clone(&t.engine);
                        std::thread::spawn(move || {
                            if let Err(e) = engine.pop_and_paste_stack(target.as_ref()) {
                                engine.emit(CoreEvent::Toast { message: format!("依次粘贴失败：{e}"), is_warning: true });
                            }
                        });
                    })).child("贴下一项"))
                .child(div().id("seq-clr").px(px(7.)).py(px(2.5)).rounded(px(5.5)).cursor_pointer().bg(theme.danger_soft)
                    .text_size(px(10.5)).text_color(theme.danger).on_click(cx.listener(|t, _, _, _| t.engine.clear_paste_stack())).child("取消")))
            .into_any_element())
    }
}

#[cfg(test)]
mod image_selection_tests {
    use super::*;
    #[test]
    fn image_actions_require_multiple_images_and_no_unrelated_items() {
        let mut s = SelectionSummary { count: 1, image_count: 1, ..Default::default() };
        assert!(!s.supports_image_batch());
        s.count = 2; s.image_count = 2;
        assert!(s.supports_image_batch()); assert_eq!(s.merge_paste_label(), "拼长图粘贴");
        s.image_count = 1; s.file_count = 1;
        assert!(!s.supports_image_batch());
        s.image_file_count = 1;
        assert!(s.supports_image_batch()); assert_eq!(s.merge_paste_label(), "多图一起贴");
        s.image_count = 0; s.file_count = 2; s.image_file_count = 2;
        assert!(s.supports_image_batch());
        s.count = 3; s.text_count = 1;
        assert!(!s.supports_image_batch());
    }
}
