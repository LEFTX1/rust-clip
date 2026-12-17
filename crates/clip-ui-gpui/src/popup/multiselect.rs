use super::*;
use clip_core::MergeResult;

// Border, vertical padding, summary row, gap and full-height action row.
pub(super) const SELECTION_BAR_HEIGHT: f32 = 1. + 16. + 22. + 7. + 38.;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ImageAction {
    Idle,
    Drag,
    Copy,
    Paste,
    UploadPaths,
}

impl ImageAction {
    fn label(self, count: usize) -> String {
        match self {
            Self::Idle => format!("粘贴 {count} 张图片"),
            Self::Drag => format!("正在拖动 {count} 张"),
            Self::Copy => format!("正在复制 {count} 张"),
            Self::Paste => format!("正在粘贴 {count} 张"),
            Self::UploadPaths => format!("正在复制 {count} 个路径"),
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MergeSeparator {
    Newline,
    BlankLine,
    Space,
    Comma,
    Tab,
    None,
    Custom,
}

impl MergeSeparator {
    pub(super) const ALL: [Self; 7] = [
        Self::Newline,
        Self::BlankLine,
        Self::Space,
        Self::Comma,
        Self::Tab,
        Self::None,
        Self::Custom,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Newline => "换行",
            Self::BlankLine => "空行",
            Self::Space => "空格",
            Self::Comma => "逗号",
            Self::Tab => "制表符",
            Self::None => "无分隔",
            Self::Custom => "自定义",
        }
    }

    pub(super) fn resolve(self, custom_raw: &str) -> String {
        match self {
            Self::Newline => "\n".into(),
            Self::BlankLine => "\n\n".into(),
            Self::Space => " ".into(),
            Self::Comma => ", ".into(),
            Self::Tab => "\t".into(),
            Self::None => String::new(),
            Self::Custom => unescape_separator(custom_raw),
        }
    }
}

fn unescape_separator(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Debug, Default, Clone)]
pub(super) struct SelectionSummary {
    pub count: usize,
    pub text_count: usize,
    pub file_count: usize,
    pub image_count: usize,
    pub image_file_count: usize,
    pub all_pinned: bool,
    pub entries: Vec<(i64, ItemKind, String)>,
}

pub(super) struct SelectionCache {
    order: Vec<i64>,
    positions: HashMap<i64, usize>,
    drawer: bool,
    summary: Arc<SelectionSummary>,
    thumbs: Vec<Arc<ClipItem>>,
}

impl SelectionSummary {
    pub(super) fn is_all_files(&self) -> bool {
        self.count > 0 && self.file_count == self.count
    }

    pub(super) fn supports_image_batch(&self) -> bool {
        self.count >= 2 && self.image_count + self.image_file_count == self.count
    }

    pub(super) fn is_all_images(&self) -> bool {
        self.count > 0 && self.image_count == self.count
    }

    pub(super) fn type_badge(&self) -> &'static str {
        if self.count == 0 {
            ""
        } else if self.is_all_images() || self.supports_image_batch() {
            "图片"
        } else if self.is_all_files() {
            "文件"
        } else if self.image_count == 0 && self.file_count == 0 {
            "文字"
        } else {
            "混合"
        }
    }

    pub(super) fn merge_paste_label(&self) -> &'static str {
        if self.supports_image_batch() && self.file_count > 0 && self.image_count > 0 {
            "多图一起贴"
        } else if self.is_all_images() && self.count > 1 {
            "拼长图粘贴"
        } else if self.is_all_files() {
            "合并文件粘贴"
        } else {
            "合并粘贴"
        }
    }
}

impl ClipboardPopup {
    pub(super) fn save_selection(&mut self, cx: &mut Context<Self>) {
        self.batch_delete_deadline = None;
        if self.engine.store().save_selection(&self.selected_order).is_err() {
            self.set_toast("未能保存多选，当前窗口仍保留勾选", true, cx);
        }
    }

    pub(super) fn toggle_multi_select_mode(&mut self, cx: &mut Context<Self>) {
        if self.multi_select && !self.settings_open && !matches!(self.active_tab, ActiveTab::Accounts | ActiveTab::Snippets) {
            self.exit_multi_select(cx);
        } else {
            self.enter_multi_select(None, cx);
        }
    }

    pub(super) fn enter_multi_select(&mut self, initial_id: Option<i64>, cx: &mut Context<Self>) {
        self.settings_open = false;
        self.more_open = false;
        self.editor = None;
        self.expanded = None;
        if matches!(self.active_tab, ActiveTab::Snippets | ActiveTab::Accounts) {
            self.active_tab = ActiveTab::All;
            self.refresh_list_with_cx(cx);
        }
        self.multi_select = true;
        self.batch_delete_deadline = None;
        if let Some(id) = initial_id {
            if !self.selected_order.contains(&id) {
                self.selected_order.push(id);
                self.save_selection(cx);
            }
        }
        if self.merge_panel_open {
            self.refresh_merge_preview(cx);
        }
        cx.notify();
    }

    pub(super) fn exit_multi_select(&mut self, cx: &mut Context<Self>) {
        self.sweep = None;
        self.batch_more = false;
        self.multi_select = false;
        self.selection_cache = None;
        self.selected_order.clear();
        self.selection_scroll = None;
        self.save_selection(cx);
        self.last_multi_anchor = None;
        self.merge_panel_open = false;
        self.merge_preview_cache = None;
        self.batch_delete_deadline = None;
        cx.notify();
    }

    pub(super) fn selected_position(&self, item_id: i64) -> Option<usize> {
        if let Some(cache) = &self.selection_cache {
            return cache.positions.get(&item_id).copied();
        }
        self.selected_order.iter().position(|&id| id == item_id)
    }

    pub(super) fn toggle_select_card(
        &mut self,
        ix: usize,
        item_id: i64,
        shift: bool,
        cx: &mut Context<Self>,
    ) {
        self.batch_delete_deadline = None;
        if shift {
            if let Some(anchor) = self.last_multi_anchor.and_then(|id| self.items.iter().position(|it| it.id == id)) {
                let (lo, hi) = if anchor <= ix {
                    (anchor, ix)
                } else {
                    (ix, anchor)
                };
                for row in lo..=hi {
                    if let Some(it) = self.items.get(row) {
                        if !self.selected_order.contains(&it.id) {
                            self.selected_order.push(it.id);
                        }
                    }
                }
                self.last_multi_anchor = Some(item_id);
                self.save_selection(cx);
                if self.merge_panel_open {
                    self.refresh_merge_preview(cx);
                }
                cx.notify();
                return;
            }
        }

        if let Some(pos) = self.selected_order.iter().position(|&id| id == item_id) {
            self.selected_order.remove(pos);
        } else {
            self.selected_order.push(item_id);
        }
        self.last_multi_anchor = Some(item_id);
        self.save_selection(cx);
        if self.selected_order.is_empty() {
            self.merge_panel_open = false;
            self.merge_preview_cache = None;
        } else if self.merge_panel_open {
            self.refresh_merge_preview(cx);
        }
        cx.notify();
    }

    pub(super) fn move_selected_order(
        &mut self,
        idx: usize,
        forward: bool,
        cx: &mut Context<Self>,
    ) {
        if forward {
            if idx + 1 < self.selected_order.len() {
                self.selected_order.swap(idx, idx + 1);
            }
        } else if idx > 0 {
            self.selected_order.swap(idx - 1, idx);
        }
        self.save_selection(cx);
        if self.merge_panel_open {
            self.refresh_merge_preview(cx);
        }
        cx.notify();
    }

    pub(super) fn remove_from_selected_order(&mut self, idx: usize, cx: &mut Context<Self>) {
        if idx < self.selected_order.len() {
            self.selected_order.remove(idx);
            self.save_selection(cx);
        }
        if self.selected_order.is_empty() {
            self.merge_panel_open = false;
            self.merge_preview_cache = None;
        } else if self.merge_panel_open {
            self.refresh_merge_preview(cx);
        }
        cx.notify();
    }

    pub(super) fn reverse_selected_order(&mut self, cx: &mut Context<Self>) {
        self.selected_order.reverse();
        self.save_selection(cx);
        if self.merge_panel_open {
            self.refresh_merge_preview(cx);
        }
        cx.notify();
    }

    pub(super) fn current_separator(&self, cx: &Context<Self>) -> String {
        let custom = self.custom_sep_input.read(cx).text();
        self.merge_sep.resolve(custom)
    }

    pub(super) fn selection_summary(&self) -> SelectionSummary {
        self.build_summary(false, &mut Vec::new())
    }

    fn build_summary(&self, drawer: bool, thumbs: &mut Vec<Arc<ClipItem>>) -> SelectionSummary {
        let mut sum = SelectionSummary {
            all_pinned: !self.selected_order.is_empty(),
            ..Default::default()
        };
        for &id in &self.selected_order {
            let Ok(it) = self.engine.store().get_item_arc(id) else {
                continue;
            };
            if thumbs.len() < 12 {
                thumbs.push(it.clone());
            }
            sum.count += 1;
            if !it.pinned {
                sum.all_pinned = false;
            }
            match it.kind {
                ItemKind::Image => sum.image_count += 1,
                ItemKind::Files => {
                    sum.file_count += 1;
                    if CoreEngine::is_single_image_file(&it) {
                        sum.image_file_count += 1;
                    }
                }
                _ => sum.text_count += 1,
            }
            let excerpt = if drawer {
                compact_excerpt(&auth_preview::redact(&it.preview_text), 26)
            } else {
                String::new()
            };
            sum.entries.push((it.id, it.kind, excerpt));
        }
        if sum.count == 0 {
            sum.all_pinned = false;
        }
        sum
    }

    pub(super) fn refresh_merge_preview(&mut self, cx: &Context<Self>) {
        if self.selected_order.is_empty() {
            self.merge_preview_cache = None;
            return;
        }
        let summary = self.selection_summary();
        let sep = self.current_separator(cx);
        if summary.is_all_files() {
            if let Ok((paths_text, _, omitted)) = self.engine.collect_merged_absolute_paths(
                &self.selected_order,
                &sep,
                self.merge_dedup,
                false,
            ) {
                let chars = paths_text.chars().count();
                let lines = paths_text.lines().count().max(1);
                let excerpt = multiline_excerpt(&paths_text, 320, 6);
                self.merge_preview_cache = Some((excerpt, chars, lines, omitted));
            } else {
                self.merge_preview_cache = None;
            }
            return;
        }
        if summary.is_all_images() || summary.supports_image_batch() {
            self.merge_preview_cache = None;
            return;
        }
        let is_mixed = summary.image_count > 0 || summary.file_count > 0;
        if is_mixed {
            let mut parts: Vec<String> = Vec::new();
            if summary.text_count > 0 {
                parts.push(format!("{} 段文本", summary.text_count));
            }
            let total_imgs = summary.image_count + summary.image_file_count;
            let other_files = summary.file_count.saturating_sub(summary.image_file_count);
            if total_imgs > 0 {
                parts.push(format!("{total_imgs} 张图片"));
            }
            if other_files > 0 {
                parts.push(format!("{other_files} 个文件"));
            }
            let header = format!("按顺序自动分段贴入：{}", parts.join(" · "));
            let text_ids: Vec<i64> = summary
                .entries
                .iter()
                .filter(|(_, k, _)| !matches!(k, ItemKind::Image | ItemKind::Files))
                .map(|(id, _, _)| *id)
                .collect();
            let text_only = if !text_ids.is_empty() {
                self.engine
                    .build_merged_text(&text_ids, &sep, self.merge_dedup)
                    .ok()
            } else {
                None
            };
            let (body, chars, lines, omitted) = match text_only {
                Some((txt, omitted)) if !txt.is_empty() => {
                    let chars = txt.chars().count();
                    let lines = txt.lines().count().max(1);
                    let excerpt = multiline_excerpt(&txt, 220, 4);
                    (format!("{header}\n{excerpt}"), chars, lines, omitted)
                }
                _ => (header, 0, 1, 0),
            };
            self.merge_preview_cache = Some((body, chars, lines, omitted));
            return;
        }
        if let Ok((text, omitted)) =
            self.engine
                .build_merged_text(&self.selected_order, &sep, self.merge_dedup)
        {
            let chars = text.chars().count();
            let lines = text.lines().count().max(1);
            let excerpt = multiline_excerpt(&text, 320, 6);
            self.merge_preview_cache = Some((excerpt, chars, lines, omitted));
        } else {
            self.merge_preview_cache = None;
        }
    }

    pub(super) fn execute_merge_action(
        &mut self,
        copy_only: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_order.is_empty() {
            return;
        }
        let sum = self.selection_summary();
        if sum.supports_image_batch() && sum.file_count > 0 && sum.image_count > 0 {
            self.execute_image_batch(copy_only, window, cx);
            return;
        }
        let ids = self.selected_order.clone();
        let sep = self.current_separator(cx);
        let dedup = self.merge_dedup;
        let target = if copy_only {
            None
        } else {
            self.resolve_paste_target()
        };
        let engine = Arc::clone(&self.engine);

        if !copy_only {
            self.prepare_window_for_paste(target.as_ref(), window, cx);
        }

        let task = cx.background_executor().spawn(async move {
            engine.merge_and_paste_items(&ids, &sep, dedup, None, target.as_ref(), copy_only)
        });
        let engine_toast = Arc::clone(&self.engine);
        cx.spawn(async move |this, cx| {
            match task.await {
                Ok((summary, outcome)) => {
                    let mut is_warning = false;
                    let msg = match summary {
                        MergeResult::Text {
                            chars,
                            omitted_duplicates,
                            ..
                        } => {
                            let verb = if copy_only { "已合并复制" } else { "已合并粘贴" };
                            if omitted_duplicates > 0 {
                                format!("{verb}（{chars} 字 · 已去重 {omitted_duplicates} 项）")
                            } else {
                                format!("{verb}（{chars} 字）")
                            }
                        }
                        MergeResult::Files { count } => {
                            let verb = if copy_only { "已合并复制" } else { "已合并粘贴" };
                            format!("{verb} {count} 个文件")
                        }
                        MergeResult::LongImage {
                            width,
                            height,
                            count,
                        } => {
                            let verb = if copy_only { "已拼接复制" } else { "已拼接粘贴" };
                            format!("{verb} {count} 张长图（{width}×{height}）")
                        }
                        MergeResult::Mixed {
                            phases,
                            delivered_phases,
                            text_chars,
                            images,
                            files,
                            omitted_duplicates,
                        } => {
                            let mut desc: Vec<String> = Vec::new();
                            if text_chars > 0 {
                                desc.push(format!("{text_chars} 字"));
                            }
                            if images > 0 {
                                desc.push(format!("{images} 张图片"));
                            }
                            if files > 0 {
                                desc.push(format!("{files} 个文件"));
                            }
                            if omitted_duplicates > 0 {
                                desc.push(format!("已去重 {omitted_duplicates} 项"));
                            }
                            let detail = desc.join(" · ");
                            if copy_only {
                                if text_chars > 0 && (images > 0 || files > 0) {
                                    is_warning = true;
                                    format!("已复制文本（{text_chars} 字）；混合图文/文件请点「合并粘贴」自动分段贴入")
                                } else {
                                    format!("已合并复制（{detail}）")
                                }
                            } else if matches!(outcome, clip_win32::PasteOutcome::CopiedOnlyElevatedTarget { .. }) {
                                return;
                            } else if delivered_phases == 0 {
                                is_warning = true;
                                format!("未能切回目标窗口，已写入剪贴板（{detail}）")
                            } else if delivered_phases < phases {
                                is_warning = true;
                                format!("已贴入 {delivered_phases}/{phases} 段（窗口已切换，已停止避免误贴）")
                            } else {
                                format!("已合并粘贴（{detail}）")
                            }
                        }
                    };
                    if copy_only {
                        let _ = this.update(cx, |view, cx| {
                            view.set_toast(msg, is_warning, cx);
                        });
                    } else {
                        engine_toast.emit(CoreEvent::Toast {
                            message: msg,
                            is_warning,
                        });
                    }
                }
                Err(e) => {
                    let msg = format!("合并失败：{e}");
                    if copy_only {
                        let _ = this.update(cx, |view, cx| view.set_toast(msg, true, cx));
                    } else {
                        engine_toast.emit(CoreEvent::Toast {
                            message: msg,
                            is_warning: true,
                        });
                    }
                }
            }
        })
        .detach();
    }

    pub(super) fn execute_image_batch(
        &mut self,
        copy_only: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.image_action != ImageAction::Idle { return; }
        self.image_action = if copy_only { ImageAction::Copy } else { ImageAction::Paste };
        cx.notify();
        let ids = self.selected_order.clone();
        let total = ids.len();
        let target = if copy_only { None } else { self.resolve_paste_target() };
        let engine = Arc::clone(&self.engine);
        if target.is_some() {
            self.prepare_window_for_paste(target.as_ref(), window, cx);
        }
        let task = cx.background_executor().spawn(async move {
            engine.paste_image_batch(&ids, target.as_ref())
        });
        cx.spawn(async move |this, cx| {
            let (msg, warn) = match task.await {
                Ok(clip_win32::PasteOutcome::Pasted { .. }) =>
                    (format!("已贴入 {total} 张图片"), false),
                Ok(_) => (format!("已复制 {total} 张独立图片，可按 Ctrl+V 粘贴"), false),
                Err(err) => (format!("多图粘贴失败：{err}"), true),
            };
            let _ = this.update(cx, |view, cx| {
                view.image_action = ImageAction::Idle;
                if warn || view.visible { view.set_toast(msg, warn, cx); }
            });
        }).detach();
    }

    fn copy_upload_paths(&mut self, cx: &mut Context<Self>) {
        if self.image_action != ImageAction::Idle { return; }
        let ids = self.selected_order.clone();
        let count = ids.len();
        let engine = self.engine.clone();
        self.image_action = ImageAction::UploadPaths;
        cx.notify();
        let task = cx.background_executor().spawn(async move { engine.copy_upload_paths(&ids) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.image_action = ImageAction::Idle;
                match result {
                    Ok(()) => view.set_toast(format!("已复制 {count} 个路径，在上传窗口的「文件名」栏粘贴"), false, cx),
                    Err(e) => view.set_toast(format!("复制路径失败，已保留勾选：{e}"), true, cx),
                }
                cx.notify();
            });
        }).detach();
    }

    pub(super) fn execute_selected_file_paths(
        &mut self,
        copy_only: bool,
        quote: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_order.is_empty() {
            return;
        }
        let ids = self.selected_order.clone();
        let sep = self.current_separator(cx);
        let dedup = self.merge_dedup;
        let target = if copy_only {
            None
        } else {
            self.resolve_paste_target()
        };
        let engine = Arc::clone(&self.engine);
        if !copy_only {
            self.prepare_window_for_paste(target.as_ref(), window, cx);
        }
        let task = cx.background_executor().spawn(async move {
            let (text, count, omitted) =
                engine.collect_merged_absolute_paths(&ids, &sep, dedup, quote)?;
            let (_, outcome) = engine.merge_and_paste_items(
                &ids,
                &sep,
                dedup,
                Some(text),
                target.as_ref(),
                copy_only,
            )?;
            Ok::<_, clip_core::CoreError>((count, omitted, outcome))
        });
        let engine_toast = Arc::clone(&self.engine);
        cx.spawn(async move |this, cx| {
            match task.await {
                Ok((count, omitted, outcome)) => {
                    if !copy_only
                        && matches!(outcome, clip_win32::PasteOutcome::CopiedOnlyElevatedTarget { .. })
                    {
                        return;
                    }
                    let verb = if copy_only {
                        "已复制"
                    } else if quote {
                        "已粘贴带引号路径"
                    } else {
                        "已粘贴绝对路径"
                    };
                    let msg = if omitted > 0 {
                        format!("{verb}（{count} 个路径 · 已去重 {omitted} 项）")
                    } else {
                        format!("{verb}（{count} 个路径）")
                    };
                    if copy_only {
                        let _ = this.update(cx, |view, cx| view.set_toast(msg, false, cx));
                    } else {
                        engine_toast.emit(CoreEvent::Toast {
                            message: msg,
                            is_warning: false,
                        });
                    }
                }
                Err(e) => {
                    let msg = format!("操作路径失败：{e}");
                    if copy_only {
                        let _ = this.update(cx, |view, cx| view.set_toast(msg, true, cx));
                    } else {
                        engine_toast.emit(CoreEvent::Toast {
                            message: msg,
                            is_warning: true,
                        });
                    }
                }
            }
        })
        .detach();
    }

    pub(super) fn handle_attachment_move(&mut self, ev: &gpui::MouseMoveEvent, cx: &mut Context<Self>) {
        let Some(start) = self.attachment_press else { return };
        if !ev.dragging() || !self.visible || !self.multi_select || self.image_action != ImageAction::Idle {
            self.attachment_press = None;
            return;
        }
        let delta = ev.position - start;
        if delta.x.abs() < px(5.) && delta.y.abs() < px(5.) { return; }
        // Consume the press before starting OLE. Release/cancel must never also click paste.
        self.attachment_press = None;
        let Some(owner) = self.hwnd_raw else { return };
        self.image_action = ImageAction::Drag;
        self.dialog_open = true;
        set_outside_click_watch(false, None);
        let ids = self.selected_order.clone();
        let generation = self.open_gen;
        let engine = self.engine.clone();
        let keep_alive = engine.clone();
        let task = cx.background_executor().spawn(async move {
            let paths = engine.image_drag_copies(&ids)?;
            Ok::<_, clip_core::CoreError>((ids, paths))
        });
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = match task.await {
                Ok((ids, paths)) => {
                    let active = this.update(cx, |view, _| view.visible && view.multi_select
                        && view.open_gen == generation && view.selected_order == ids
                        && view.hwnd_raw == Some(owner) && view.image_action == ImageAction::Drag).unwrap_or(false);
                    if !active { Ok(false) } else {
                        // Enter the OS drag loop with no GPUI view borrow held.
                        let result = clip_win32::file_drag::drag_exports(owner, &paths)
                            .map_err(|e| e.to_string());
                        if let Ok(true) = result {
                            keep_alive.retain_image_exports(paths);
                        }
                        result
                    }
                }
                Err(e) => Err(e.to_string()),
            };
            let _ = this.update(cx, |view, cx| {
                view.dialog_open = false;
                view.image_action = ImageAction::Idle;
                view.sync_outside_click_watch(None);
                match result {
                    Err(e) => view.set_toast(format!("拖动失败，已保留选择：{e}"), true, cx),
                    Ok(false) => view.set_toast("未放入，勾选已保留。也可点「复制上传路径」", false, cx),
                    Ok(true) => {
                        if !view.window_pinned && view.open_gen == generation {
                            view.engine.emit(CoreEvent::HidePopup);
                        }
                    }
                }
                cx.notify();
            });
        }).detach();
    }

    fn render_image_batch_actions(
        &mut self, sum: &SelectionSummary, width: f32, theme: Theme, cx: &mut Context<Self>,
    ) -> AnyElement {
        let busy = self.image_action != ImageAction::Idle;
        let title = self.image_action.label(sum.count);
        let mut strip = div().flex().items_center().gap(px(4.)).flex_1().min_w_0();
        let slots = ((width - 177.) / 42.).floor().clamp(3., 12.) as usize;
        let shown = if sum.count > slots { slots - 1 } else { sum.count };
        for i in 0..shown {
            let item = self.selection_cache.as_ref().and_then(|c| c.thumbs.get(i)).cloned();
            let thumb = item.and_then(|it| self.load_image_cached(&it, cx));
            strip = strip.child(div().id(("selected-thumb", i)).size(px(38.)).relative()
                .rounded(px(7.)).overflow_hidden().bg(theme.card_bg)
                .border_1().border_color(theme.border_strong).cursor_pointer()
                .hover(move |s| s.border_color(theme.accent))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.image_action == ImageAction::Idle { this.remove_from_selected_order(i, cx); }
                }))
                .when_some(thumb, |el, src| el.child(img(src).size_full().object_fit(ObjectFit::Cover)))
                .child(div().absolute().bottom_0().left_0().px(px(4.)).rounded(px(4.))
                    .bg(rgba(0x10151ed9)).text_color(rgba(0xffffffff)).text_size(px(10.))
                    .child((i + 1).to_string())));
        }
        if sum.count > shown {
            strip = strip.child(div().text_color(theme.text_muted).text_size(px(11.))
                .child(format!("+{}", sum.count - shown)));
        }
        div().flex().flex_row().items_center().w_full().gap(px(6.))
            .child(strip)
            .child(div().id("ms-image-batch").role(gpui::Role::Button).aria_label("粘贴整组图片，也可按住拖入对话框")
                .w(px(138.)).h(px(38.)).flex_shrink_0().flex().flex_col().items_center().justify_center()
                .rounded(px(9.)).bg(theme.accent).text_color(theme.text_on_accent)
                .when(busy && self.image_action != ImageAction::Drag, |el| el.opacity(0.7))
                .when(!busy, |el| el.cursor_pointer()
                    .on_mouse_down(MouseButton::Left, cx.listener(|this, ev: &MouseDownEvent, _, cx| {
                        this.attachment_press = Some(ev.position);
                        cx.stop_propagation();
                    }))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(|this, _, _, _| {
                        this.attachment_press = None;
                    }))
                    .on_mouse_up(MouseButton::Left, cx.listener(|this, _, window, cx| {
                        if this.attachment_press.take().is_some() {
                            this.execute_image_batch(false, window, cx);
                        }
                    })))
                .child(div().text_size(px(12.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                    .child(title)))
            .into_any_element()
    }

    pub(super) fn execute_start_sequential_paste(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_order.is_empty() {
            return;
        }
        let ids = self.selected_order.clone();
        let target = self.resolve_paste_target();
        match self.engine.start_sequential_paste(&ids) {
            Ok(0) => {
                self.set_toast("所选记录均已失效", true, cx);
            }
            Ok(total) => {
                self.exit_multi_select(cx);
                if target.is_some() {
                    self.prepare_window_for_paste(target.as_ref(), window, cx);
                    let engine = Arc::clone(&self.engine);
                    std::thread::spawn(move || {
                        if let Err(e) = engine.pop_and_paste_stack(target.as_ref()) {
                            engine.emit(CoreEvent::Toast {
                                message: format!("依次粘贴失败：{e}"),
                                is_warning: true,
                            });
                        }
                    });
                } else {
                    self.set_toast(
                        format!("已就绪 {total} 项 · 按 Ctrl+Shift+Alt+V 依次粘贴"),
                        false,
                        cx,
                    );
                }
            }
            Err(e) => self.set_toast(format!("启动依次粘贴失败：{e}"), true, cx),
        }
    }

    pub(super) fn execute_batch_pin(&mut self, cx: &mut Context<Self>) {
        let sum = self.selection_summary();
        if sum.count == 0 {
            return;
        }
        let target_pin = !sum.all_pinned;
        let mut changed = 0usize;
        for (id, _, _) in &sum.entries {
            if self.engine.store().set_pinned(*id, target_pin).is_ok() {
                changed += 1;
            }
        }
        self.refresh_list_with_cx(cx);
        self.refresh_stats();
        self.set_toast(
            if target_pin {
                format!("已批量置顶 {changed} 项")
            } else {
                format!("已取消置顶 {changed} 项")
            },
            false,
            cx,
        );
    }

    pub(super) fn execute_batch_delete(&mut self, cx: &mut Context<Self>) {
        let count = self.selected_order.len();
        if count == 0 {
            return;
        }
        if count > 1
            && !self
                .batch_delete_deadline
                .take()
                .is_some_and(|d| d > Instant::now())
        {
            self.batch_delete_deadline = Some(Instant::now() + Duration::from_secs(3));
            self.set_toast(format!("再次点击「删除」确认移除这 {count} 项"), true, cx);
            return;
        }

        let ids = std::mem::take(&mut self.selected_order);
        let mut removed = 0usize;
        for id in ids {
            if self.engine.store().delete_item(id).is_ok() {
                self.forget_thumbnail(id, cx);
                self.file_mtime_cache.remove(&id);
                removed += 1;
            } else {
                self.selected_order.push(id);
            }
        }
        self.save_selection(cx);
        self.last_multi_anchor = None;
        self.merge_panel_open = false;
        self.merge_preview_cache = None;
        self.batch_delete_deadline = None;
        self.expanded = None;
        self.refresh_list_with_cx(cx);
        self.refresh_stats();
        self.set_toast(format!("已删除 {removed} 条记录"), false, cx);
    }

    pub(super) fn selection_bar_visible(&self) -> bool {
        self.multi_select && !self.settings_open && self.preview_image.is_none()
            && !matches!(self.active_tab, ActiveTab::Snippets | ActiveTab::Accounts)
    }

    pub(super) fn render_multi_select_bar(
        &mut self,
        width: f32,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if !self.selection_bar_visible() {
            return None;
        }

        // Render runs on each wheel/animation frame. Rebuild only when the feed,
        // ordering or drawer changed, including intermediate sweep selections.
        if self.selection_cache.as_ref().is_none_or(|cache|
            cache.drawer != self.merge_panel_open || cache.order != self.selected_order)
        {
            let mut thumbs = Vec::new();
            let summary = self.build_summary(self.merge_panel_open, &mut thumbs);
            self.selection_cache = Some(SelectionCache {
                order: self.selected_order.clone(),
                positions: self.selected_order.iter().enumerate().map(|(i, &id)| (id, i)).collect(),
                drawer: self.merge_panel_open,
                summary: Arc::new(summary),
                thumbs,
            });
        }
        let sum = self.selection_cache.as_ref().unwrap().summary.clone();
        let attachments = sum.supports_image_batch();
        let batch_bar = attachments.then(|| self.render_image_batch_actions(&sum, width, theme, cx));
        let confirm_delete = self
            .batch_delete_deadline
            .is_some_and(|d| d > Instant::now());

        let mut container = div()
            .w_full()
            .min_h(px(SELECTION_BAR_HEIGHT))
            .flex_shrink_0()
            .bg(theme.header_bg)
            .border_t_1()
            .border_color(theme.border_strong)
            .flex()
            .flex_col();

        if self.merge_panel_open && sum.count > 0 {
            container = container.child(self.render_merge_drawer(&sum, window, theme, cx));
        }

        if !attachments {
            self.batch_more = false;
        }
        if self.batch_more {
            let action = move |id: &'static str, label: &'static str| {
                div().id(id).role(gpui::Role::Button).aria_label(label)
                    .px(px(8.)).py(px(5.)).rounded(px(6.)).cursor_pointer()
                    .text_size(px(11.)).text_color(theme.text_secondary)
                    .hover(move |s| s.bg(theme.pill_active)).child(label)
            };
            container = container.child(
                div().flex().items_center().justify_between().px(px(12.)).py(px(6.)).bg(theme.drawer_bg)
                    .child(action("extra-paths", "复制路径")
                        .on_click(cx.listener(|v,_,_,cx|v.copy_upload_paths(cx))))
                    .child(action("extra-sequence", "手动逐张")
                        .on_click(cx.listener(|v,_,w,cx|v.execute_start_sequential_paste(w,cx))))
                    .child(action("extra-pin", if sum.all_pinned {"取消置顶"}else{"置顶"})
                        .on_click(cx.listener(|v,_,_,cx|v.execute_batch_pin(cx))))
                    .child(action("extra-delete", if confirm_delete {"确认删除"}else{"删除"})
                        .text_color(theme.danger)
                        .on_click(cx.listener(|v,_,_,cx|v.execute_batch_delete(cx))))
            );
        }
        // Action bar body
        container = container.child(
            div()
                .w_full()
                .pl(px(12.)).pr(px(18.))
                .py(px(8.0))
                .flex()
                .flex_col()
                .gap(px(7.0))
                // Keep the exit button at the same position even before the first selection.
                .child(
                    div()
                        .w_full()
                        .h(px(22.))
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
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child(if attachments { format!("已选 {} 项", sum.count) } else { format!("已选 {} 项", sum.count) }),
                                )
                                .when(sum.count > 0 && !attachments, |v| {
                                    v.child(
                                        div()
                                            .px(px(5.5))
                                            .py(px(1.0))
                                            .rounded(px(5.0))
                                            .bg(theme.accent_soft)
                                            .text_size(px(10.0))
                                            .text_color(theme.accent)
                                            .child(sum.type_badge()),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_row()
                                .items_center()
                                .gap(px(6.0))
                                .text_size(px(11.0))
                                .when(sum.count > 0 && sum.image_count + sum.image_file_count == sum.count, |v| v.child(
                                    div().id("ms-save-as").role(gpui::Role::Button)
                                        .aria_label("另存为").cursor_pointer().text_color(theme.accent)
                                        .on_click(cx.listener(|this, _, _, cx| this.save_images_as(this.selected_order.clone(), cx)))
                                        .child(if self.saving_images { "保存中" } else { "另存为" })
                                ))
                                .when(attachments, |v| v.child(
                                    div().id("ms-long-image").role(gpui::Role::Button)
                                        .aria_label("拼长图").cursor_pointer().text_color(theme.accent)
                                        .rounded(px(5.)).px(px(5.)).py(px(2.)).bg(theme.accent_soft)
                                        .hover(move |s| s.bg(theme.pill_active))
                                        .on_click(cx.listener(|this, _, _, cx| this.start_long_image(cx)))
                                        .child("拼长图")
                                ))
                                .when(attachments, |v| v.child(
                                    div().id("ms-image-more").role(gpui::Role::Button)
                                        .aria_label("更多图片操作").cursor_pointer()
                                        .text_color(if self.batch_more { theme.accent } else { theme.text_secondary })
                                        .px(px(4.)).py(px(2.)).rounded(px(5.))
                                        .hover(move |s| s.bg(theme.card_hover))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.merge_panel_open = false;
                                            this.batch_more = !this.batch_more;
                                            cx.notify();
                                        }))
                                        .child("更多")
                                ))
                                .when(sum.count > 0, |v| {
                                    v.child(
                                        div()
                                            .id("ms-toggle-drawer")
                                            .cursor_pointer()
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(5.0))
                                            .bg(if self.merge_panel_open {
                                                theme.accent_soft
                                            } else {
                                                theme.card_bg
                                            })
                                            .text_color(if self.merge_panel_open {
                                                theme.accent
                                            } else {
                                                theme.text_secondary
                                            })
                                            .hover(move |s| s.bg(theme.card_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(3.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.batch_more = false;
                                                this.merge_panel_open = !this.merge_panel_open;
                                                if this.merge_panel_open {
                                                    this.refresh_merge_preview(cx);
                                                }
                                                cx.notify();
                                            }))
                                            .child(if attachments { "排序" } else { "选项与预览" })
                                            .child(
                                                svg()
                                                    .path(if self.merge_panel_open {
                                                        "icons/chevron-down.svg"
                                                    } else {
                                                        "icons/chevron-up.svg"
                                                    })
                                                    .size(px(11.0))
                                                    .text_color(if self.merge_panel_open {
                                                        theme.accent
                                                    } else {
                                                        theme.text_secondary
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("ms-clear")
                                            .cursor_pointer()
                                            .text_color(theme.text_muted)
                                            .hover(move |s| s.text_color(theme.text_primary))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.selected_order.clear();
                                                this.save_selection(cx);
                                                this.last_multi_anchor = None;
                                                this.merge_panel_open = false;
                                                this.merge_preview_cache = None;
                                                this.batch_delete_deadline = None;
                                                cx.notify();
                                            }))
                                            .child("清空"),
                                    )
                                })
                                .child(
                                    div()
                                        .id("ms-exit")
                                        .cursor_pointer()
                                        .text_color(theme.text_secondary)
                                        .hover(move |s| s.text_color(theme.accent))
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.exit_multi_select(cx);
                                        }))
                                        .child("退出"),
                                ),
                        ),
                )
                .when_some(batch_bar, |el, bar| el.child(bar))
                .when(!attachments, |el| {
                    let merge_label = sum.merge_paste_label();
                    let enabled = sum.count > 0;
                    el.child(div()
                        .w_full()
                        .h(px(38.))
                        .when(!enabled, |row| row.opacity(0.45))
                        .flex()
                        .flex_row()
                        .items_center()
                        .gap(px(5.0))
                        // Split CTA: Merge Paste + Options dropdown
                        .child(
                            div()
                                .flex_1()
                                .h(px(30.0))
                                .rounded(px(8.0))
                                .overflow_hidden()
                                .bg(theme.accent)
                                .flex()
                                .flex_row()
                                .items_center()
                                .child(
                                    div()
                                        .id("ms-merge-paste")
                                        .role(gpui::Role::Button)
                                        .aria_label(merge_label)
                                        .flex_1()
                                        .h_full()
                                        .when(enabled, |button| button.cursor_pointer())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.text_on_accent)
                                        .when(enabled, |button| button.on_click(cx.listener(|this, _, window, cx| {
                                            this.execute_merge_action(false, window, cx);
                                        })))
                                        .child(merge_label),
                                )
                                .child(
                                    div()
                                        .id("ms-merge-opts")
                                        .role(gpui::Role::Button)
                                        .aria_label("合并选项与预览")
                                        .w(px(24.0))
                                        .h_full()
                                        .border_l_1()
                                        .border_color(rgba(0x00000024))
                                        .when(enabled, |button| button.cursor_pointer())
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .when(enabled, |button| button.on_click(cx.listener(|this, _, _, cx| {
                                            this.merge_panel_open = !this.merge_panel_open;
                                            if this.merge_panel_open {
                                                this.refresh_merge_preview(cx);
                                            }
                                            cx.notify();
                                        })))
                                        .child(
                                            svg()
                                                .path(if self.merge_panel_open {
                                                    "icons/chevron-down.svg"
                                                } else {
                                                    "icons/chevron-up.svg"
                                                })
                                                .size(px(12.0))
                                                .text_color(theme.text_on_accent),
                                        ),
                                ),
                        )
                        // Sequential paste button
                        .child(
                            div()
                                .id("ms-seq-paste")
                                .role(gpui::Role::Button)
                                .aria_label(if sum.supports_image_batch() { "手动逐张" } else { "依次粘贴" })
                                .h(px(30.0))
                                .px(px(9.0))
                                .rounded(px(8.0))
                                .when(enabled, |button| button.cursor_pointer())
                                .bg(theme.sky_soft)
                                .border_1()
                                .border_color(theme.border)
                                .when(enabled, |button| button.hover(move |s| s.bg(theme.card_hover)))
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .text_size(px(11.5))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.sky)
                                .when(enabled, |button| button.on_click(cx.listener(|this, _, window, cx| {
                                    this.execute_start_sequential_paste(window, cx);
                                })))
                                .child(
                                    svg()
                                        .path("icons/list-ordered.svg")
                                        .size(px(12.0))
                                        .text_color(theme.sky),
                                )
                                .child(if sum.supports_image_batch() { "手动逐张" } else { "依次粘贴" }),
                        )
                        // Copy merged button
                        .child(
                            div()
                                .id("ms-copy-merged")
                                .role(gpui::Role::Button)
                                .aria_label("合并复制")
                                .h(px(30.0))
                                .px(px(8.5))
                                .rounded(px(8.0))
                                .when(enabled, |button| button.cursor_pointer())
                                .bg(theme.card_bg)
                                .border_1()
                                .border_color(theme.border)
                                .when(enabled, |button| button.hover(move |s| s.bg(theme.card_hover)))
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(theme.text_primary)
                                .when(enabled, |button| button.on_click(cx.listener(|this, _, window, cx| {
                                    this.execute_merge_action(true, window, cx);
                                })))
                                .child("复制"),
                        )
                        // Batch pin button
                        .child(
                            div()
                                .id("ms-batch-pin")
                                .role(gpui::Role::Button)
                                .aria_label(if sum.all_pinned { "取消置顶" } else { "批量置顶" })
                                .h(px(30.0))
                                .px(px(8.0))
                                .rounded(px(8.0))
                                .when(enabled, |button| button.cursor_pointer())
                                .bg(theme.card_bg)
                                .border_1()
                                .border_color(theme.border)
                                .when(enabled, |button| button.hover(move |s| s.bg(theme.card_hover)))
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(if sum.all_pinned {
                                    theme.amber
                                } else {
                                    theme.text_secondary
                                })
                                .when(enabled, |button| button.on_click(cx.listener(|this, _, _, cx| {
                                    this.execute_batch_pin(cx);
                                })))
                                .child("置顶"),
                        )
                        // Batch delete button
                        .child(
                            div()
                                .id("ms-batch-del")
                                .role(gpui::Role::Button)
                                .aria_label("批量删除")
                                .h(px(30.0))
                                .px(px(8.0))
                                .rounded(px(8.0))
                                .when(enabled, |button| button.cursor_pointer())
                                .bg(if confirm_delete {
                                    theme.danger
                                } else {
                                    theme.danger_soft
                                })
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .font_weight(if confirm_delete {
                                    gpui::FontWeight::SEMIBOLD
                                } else {
                                    gpui::FontWeight::NORMAL
                                })
                                .text_color(if confirm_delete {
                                    theme.text_on_accent
                                } else {
                                    theme.danger
                                })
                                .when(enabled, |button| button.on_click(cx.listener(|this, _, _, cx| {
                                    this.execute_batch_delete(cx);
                                })))
                                .child(if confirm_delete { "确认删" } else { "删除" }),
                        )
                        )
                }),
        );

        Some(container.with_animation(
            "selection-bar-in",
            Animation::new(Duration::from_millis(110)).with_easing(ease_out_quint()),
            |bar, t| bar.opacity(0.6 + 0.4 * t),
        ).into_any_element())
    }

    fn render_merge_drawer(
        &self,
        sum: &SelectionSummary,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_text_mode = !sum.is_all_images() && !sum.supports_image_batch();
        let has_files = sum.file_count > 0 && !sum.supports_image_batch();
        let sep_active = self.merge_sep;
        let dedup = self.merge_dedup;
        let total = sum.entries.len();

        div()
            .id("merge-drawer-scroll")
            .w_full()
            .max_h(px(268.0))
            .overflow_y_scroll()
            .px(px(12.0))
            .py(px(9.0))
            .bg(theme.drawer_bg)
            .border_b_1()
            .border_color(theme.border)
            .flex()
            .flex_col()
            .gap(px(8.0))
            // Header controls: reverse + dedup
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child(if sum.supports_image_batch() { "图片顺序" } else { "合并顺序与设置" }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .id("ms-reverse")
                                    .cursor_pointer()
                                    .px(px(6.5))
                                    .py(px(2.5))
                                    .rounded(px(5.5))
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .hover(move |s| s.bg(theme.card_hover))
                                    .flex()
                                    .items_center()
                                    .gap(px(3.5))
                                    .text_size(px(10.5))
                                    .text_color(theme.text_secondary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.reverse_selected_order(cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/arrow-up-down.svg")
                                            .size(px(11.0))
                                            .text_color(theme.text_secondary),
                                    )
                                    .child("反转"),
                            )
                            .when(is_text_mode, |v| {
                                v.child(
                                    div()
                                        .id("ms-dedup")
                                        .cursor_pointer()
                                        .px(px(6.5))
                                        .py(px(2.5))
                                        .rounded(px(5.5))
                                        .bg(if dedup {
                                            theme.accent_soft
                                        } else {
                                            theme.card_bg
                                        })
                                        .border_1()
                                        .border_color(if dedup {
                                            theme.border_accent
                                        } else {
                                            theme.border
                                        })
                                        .text_size(px(10.5))
                                        .text_color(if dedup {
                                            theme.accent
                                        } else {
                                            theme.text_secondary
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.merge_dedup = !this.merge_dedup;
                                            this.refresh_merge_preview(cx);
                                            cx.notify();
                                        }))
                                        .child(if dedup { "已去重" } else { "去重" }),
                                )
                            }),
                    ),
            )
            // Text separator selector
            .when(is_text_mode, |v| {
                v.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(4.5))
                        .children(MergeSeparator::ALL.into_iter().map(|sep| {
                            let active = sep == sep_active;
                            div()
                                .id(SharedString::from(format!("sep-{sep:?}")))
                                .cursor_pointer()
                                .px(px(7.5))
                                .py(px(3.0))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(if active {
                                    theme.border_accent
                                } else {
                                    theme.border
                                })
                                .bg(if active {
                                    theme.accent_soft
                                } else {
                                    theme.card_bg
                                })
                                .text_size(px(11.0))
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_secondary
                                })
                                .hover(move |s| {
                                    if active {
                                        s
                                    } else {
                                        s.bg(theme.card_hover)
                                    }
                                })
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.merge_sep = sep;
                                    if sep == MergeSeparator::Custom {
                                        let fh = this.custom_sep_input.read(cx).focus_handle(cx);
                                        window.focus(&fh, cx);
                                    }
                                    this.refresh_merge_preview(cx);
                                    cx.notify();
                                }))
                                .child(sep.label())
                        })),
                )
                .when(sep_active == MergeSeparator::Custom, |el| {
                    el.child(self.render_input_box(
                        "ms-custom-sep-box",
                        self.custom_sep_input.clone(),
                        30.0,
                        7.5,
                        window,
                        theme,
                        cx,
                    ))
                })
            })
            .when(has_files, |v| {
                let chip = |id: &'static str, label: &'static str, accent: bool| {
                    div()
                        .id(id)
                        .role(gpui::Role::Button)
                        .aria_label(label)
                        .cursor_pointer()
                        .px(px(8.0))
                        .py(px(3.5))
                        .rounded(px(6.0))
                        .border_1()
                        .border_color(if accent { theme.border_accent } else { theme.border })
                        .bg(if accent { theme.accent_soft } else { theme.card_bg })
                        .hover(move |s| s.bg(if accent { theme.pill_active } else { theme.card_hover }))
                        .text_size(px(10.5))
                        .font_weight(if accent {
                            gpui::FontWeight::SEMIBOLD
                        } else {
                            gpui::FontWeight::NORMAL
                        })
                        .text_color(if accent { theme.accent } else { theme.text_primary })
                        .child(label)
                };
                v.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .flex_wrap()
                        .gap(px(5.0))
                        .child(chip("ms-paste-abs-paths", "粘贴绝对路径", true).on_click(cx.listener(
                            |this, _, window, cx| this.execute_selected_file_paths(false, false, window, cx),
                        )))
                        .child(chip("ms-paste-quoted-paths", "粘贴带引号路径", false).on_click(cx.listener(
                            |this, _, window, cx| this.execute_selected_file_paths(false, true, window, cx),
                        )))
                        .child(chip("ms-copy-abs-paths", "复制绝对路径", false).on_click(cx.listener(
                            |this, _, window, cx| this.execute_selected_file_paths(true, false, window, cx),
                        ))),
                )
            })
            // Ordered selection list with up / down / remove
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(3.5))
                    .children(sum.entries.iter().enumerate().map(|(i, (_, kind, excerpt))| {
                        let kind_tag = match kind {
                            ItemKind::Image => "图",
                            ItemKind::Files => "档",
                            _ => "文",
                        };
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(4.5))
                            .rounded(px(6.5))
                            .bg(theme.card_bg)
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .text_size(px(11.0))
                            .child(
                                div()
                                    .font_family("Consolas")
                                    .text_size(px(10.5))
                                    .text_color(theme.accent)
                                    .child(format!("{:02}", i + 1)),
                            )
                            .child(
                                div()
                                    .px(px(4.0))
                                    .rounded(px(4.0))
                                    .bg(theme.panel_bg)
                                    .text_size(px(9.5))
                                    .text_color(theme.text_muted)
                                    .child(kind_tag),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_nowrap()
                                    .overflow_hidden()
                                    .text_color(theme.text_primary)
                                    .child(excerpt.clone()),
                            )
                            .when(i > 0, |r| {
                                r.child(
                                    div()
                                        .id(SharedString::from(format!("ms-up-{i}")))
                                        .size(px(20.0))
                                        .rounded(px(4.5))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .hover(move |s| s.bg(theme.pill_active))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.move_selected_order(i, false, cx);
                                        }))
                                        .child(
                                            svg()
                                                .path("icons/chevron-up.svg")
                                                .size(px(11.0))
                                                .text_color(theme.text_secondary),
                                        ),
                                )
                            })
                            .when(i + 1 < total, |r| {
                                r.child(
                                    div()
                                        .id(SharedString::from(format!("ms-dn-{i}")))
                                        .size(px(20.0))
                                        .rounded(px(4.5))
                                        .cursor_pointer()
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .hover(move |s| s.bg(theme.pill_active))
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.move_selected_order(i, true, cx);
                                        }))
                                        .child(
                                            svg()
                                                .path("icons/chevron-down.svg")
                                                .size(px(11.0))
                                                .text_color(theme.text_secondary),
                                        ),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("ms-rm-{i}")))
                                    .size(px(20.0))
                                    .rounded(px(4.5))
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(move |s| s.bg(theme.danger_soft))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.remove_from_selected_order(i, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/x.svg")
                                            .size(px(10.5))
                                            .text_color(theme.text_muted),
                                    ),
                            )
                    })),
            )
            // Only render a preview when there is actual content to show.
            .when_some(self.merge_preview_cache.as_ref().filter(|_| is_text_mode), |el, (preview, chars, lines, omitted)| {
                el.child(
                div()
                    .w_full()
                    .p(px(8.0))
                    .rounded(px(7.0))
                    .bg(theme.panel_bg)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(theme.text_muted)
                            .child(if *omitted > 0 {
                                format!("合并预览 · {chars} 字 · {lines} 行 · 已去重 {omitted} 项")
                            } else {
                                format!("合并预览 · {chars} 字 · {lines} 行")
                            }),
                    )
                    .child(
                        div()
                            .max_h(px(78.0))
                            .overflow_hidden()
                            .text_size(px(11.5))
                            .line_height(px(16.5))
                            .text_color(theme.text_secondary)
                            .child(preview.clone()),
                    )
                )
            })
    }

    pub(super) fn render_sequential_paste_bar(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        if self.settings_open || self.multi_select || self.preview_image.is_some() {
            return None;
        }
        let entries = self.engine.paste_stack_entries();
        if entries.is_empty() {
            return None;
        }
        let next_preview = compact_excerpt(&entries[0].preview, 20);
        Some(
            div()
                .pl(px(12.)).pr(px(18.))
                .py(px(6.0))
                .border_t_1()
                .border_color(theme.border)
                .bg(theme.sky_soft)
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
                                .path("icons/list-ordered.svg")
                                .size(px(12.0))
                                .text_color(theme.sky),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .whitespace_nowrap()
                                .overflow_hidden()
                                .text_size(px(11.0))
                                .text_color(theme.sky)
                                .child(format!(
                                    "依次粘贴({}) 下一项：{next_preview}",
                                    entries.len()
                                )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_row()
                        .gap(px(4.0))
                        .child(
                            div()
                                .id("seq-pop")
                                .px(px(8.0))
                                .py(px(2.5))
                                .rounded(px(5.5))
                                .cursor_pointer()
                                .bg(theme.card_selected)
                                .text_size(px(10.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .on_click(cx.listener(|this, _, window, cx| {
                                    let target = this.resolve_paste_target();
                                    this.prepare_window_for_paste(target.as_ref(), window, cx);
                                    let engine = Arc::clone(&this.engine);
                                    std::thread::spawn(move || {
                                        if let Err(e) = engine.pop_and_paste_stack(target.as_ref())
                                        {
                                            engine.emit(CoreEvent::Toast {
                                                message: format!("依次粘贴失败：{e}"),
                                                is_warning: true,
                                            });
                                        }
                                    });
                                }))
                                .child("贴下一项"),
                        )
                        .child(
                            div()
                                .id("seq-clr")
                                .px(px(7.0))
                                .py(px(2.5))
                                .rounded(px(5.5))
                                .cursor_pointer()
                                .bg(theme.danger_soft)
                                .text_size(px(10.5))
                                .text_color(theme.danger)
                                .on_click(cx.listener(|this, _, _, _cx| {
                                    this.engine.clear_paste_stack();
                                }))
                                .child("取消"),
                        ),
                )
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod image_selection_tests {
    use super::*;

    #[test]
    fn image_actions_require_multiple_images_and_no_unrelated_items() {
        let mut s = SelectionSummary { count: 1, image_count: 1, ..Default::default() };
        assert!(!s.supports_image_batch());
        s.count = 2;
        s.image_count = 2;
        assert!(s.supports_image_batch());
        assert_eq!(s.merge_paste_label(), "拼长图粘贴");
        s.image_count = 1;
        s.file_count = 1;
        assert!(!s.supports_image_batch());
        s.image_file_count = 1;
        assert!(s.supports_image_batch());
        assert_eq!(s.merge_paste_label(), "多图一起贴");
        s.image_count = 0;
        s.file_count = 2;
        s.image_file_count = 2;
        assert!(s.supports_image_batch());
        s.count = 3;
        s.text_count = 1;
        assert!(!s.supports_image_batch());
    }
}
