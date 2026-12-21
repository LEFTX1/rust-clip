use crate::theme::Theme;
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, EventEmitter, FocusHandle, Focusable, GlobalElementId, IntoElement,
    KeyBinding, LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad,
    Pixels, Point, Render, ShapedLine, SharedString, Style, TextAlign, TextRun, UTF16Selection,
    UnderlineStyle, Window, actions, div, fill, point, prelude::*, px, relative, size,
};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

actions!(clip_search_input, [
    SearchBackspace, SearchDelete, SearchLeft, SearchRight, SearchSelectLeft, SearchSelectRight,
    SearchSelectAll, SearchHome, SearchEnd, SearchPaste, SearchCopy, SearchCut,
]);

#[derive(Debug, Clone)]
pub struct SearchQueryChanged(pub String);

struct ShapeCacheKey { content: SharedString, masked: bool, marked: Option<Range<usize>>, is_dark: bool, font_bits: u32 }
impl ShapeCacheKey {
    fn matches(&self, content: &SharedString, masked: bool, marked: &Option<Range<usize>>, is_dark: bool, font_bits: u32) -> bool {
        self.content == *content && self.masked == masked && self.marked == *marked && self.is_dark == is_dark && self.font_bits == font_bits
    }
}

/// Native GPUI 0.3.0 search bar with full Windows Chinese IME support (`EntityInputHandler`) & cached line shaping.
pub struct SearchInput {
    id: SharedString, aria_label: SharedString, focus_handle: FocusHandle, theme: Theme,
    content: SharedString, placeholder: SharedString, masked: bool, sensitive: bool,
    selected_range: Range<usize>, selection_reversed: bool, marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>, shape_key: Option<ShapeCacheKey>, last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool, scroll_x: Pixels,
}

impl EventEmitter<SearchQueryChanged> for SearchInput {}

impl SearchInput {
    pub fn register_keybindings(cx: &mut App) {
        let ctx = Some("ClipSearchInput");
        cx.bind_keys([
            KeyBinding::new("backspace", SearchBackspace, ctx), KeyBinding::new("delete", SearchDelete, ctx),
            KeyBinding::new("left", SearchLeft, ctx), KeyBinding::new("right", SearchRight, ctx),
            KeyBinding::new("shift-left", SearchSelectLeft, ctx), KeyBinding::new("shift-right", SearchSelectRight, ctx),
            KeyBinding::new("ctrl-a", SearchSelectAll, ctx), KeyBinding::new("home", SearchHome, ctx),
            KeyBinding::new("end", SearchEnd, ctx), KeyBinding::new("ctrl-v", SearchPaste, ctx),
            KeyBinding::new("ctrl-c", SearchCopy, ctx), KeyBinding::new("ctrl-x", SearchCut, ctx),
        ]);
    }

    pub fn new(placeholder: impl Into<SharedString>, theme: Theme, cx: &mut Context<Self>) -> Self {
        Self::new_with_id("history-search", "搜索剪贴板历史", placeholder, theme, cx)
    }

    pub fn new_with_id(id: impl Into<SharedString>, aria_label: impl Into<SharedString>, placeholder: impl Into<SharedString>, theme: Theme, cx: &mut Context<Self>) -> Self {
        Self {
            id: id.into(), aria_label: aria_label.into(), focus_handle: cx.focus_handle(), theme,
            content: "".into(), placeholder: placeholder.into(), masked: false, sensitive: false,
            selected_range: 0..0, selection_reversed: false, marked_range: None,
            last_layout: None, shape_key: None, last_bounds: None, is_selecting: false, scroll_x: px(0.),
        }
    }

    pub fn set_masked(&mut self, masked: bool, cx: &mut Context<Self>) {
        // Revealing a secret must not make it ordinary clipboard history.
        self.sensitive |= masked;
        if self.masked != masked { self.masked = masked; self.invalidate_layout(); cx.notify(); }
    }
    pub fn is_masked(&self) -> bool { self.masked }
    pub fn set_theme(&mut self, theme: Theme, cx: &mut Context<Self>) { self.theme = theme; self.invalidate_layout(); cx.notify(); }
    pub fn text(&self) -> &str { self.content.as_ref() }
    pub fn composing(&self) -> bool { self.marked_range.is_some() }
    pub fn is_empty(&self) -> bool { self.content.is_empty() }
    fn invalidate_layout(&mut self) { self.last_layout = None; self.shape_key = None; }

    pub fn clear(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.content.is_empty() && self.marked_range.is_none() { return; }
        self.content = "".into(); self.selected_range = 0..0; self.selection_reversed = false;
        self.marked_range = None; self.invalidate_layout();
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(SearchQueryChanged(String::new())); cx.notify();
    }

    pub fn set_text(&mut self, text: impl Into<String>, window: &Window, cx: &mut Context<Self>) {
        let s = text.into(); let len = s.len();
        self.content = s.clone().into(); self.selected_range = len..len;
        self.selection_reversed = false; self.marked_range = None; self.invalidate_layout();
        window.notify_text_input_changed(&self.focus_handle);
        cx.emit(SearchQueryChanged(s)); cx.notify();
    }

    fn left(&mut self, _: &SearchLeft, w: &mut Window, cx: &mut Context<Self>) {
        self.move_to(if self.selected_range.is_empty() { self.previous_boundary(self.cursor_offset()) } else { self.selected_range.start }, w, cx);
    }
    fn right(&mut self, _: &SearchRight, w: &mut Window, cx: &mut Context<Self>) {
        self.move_to(if self.selected_range.is_empty() { self.next_boundary(self.selected_range.end) } else { self.selected_range.end }, w, cx);
    }
    fn select_left(&mut self, _: &SearchSelectLeft, w: &mut Window, cx: &mut Context<Self>) { self.select_to(self.previous_boundary(self.cursor_offset()), w, cx); }
    fn select_right(&mut self, _: &SearchSelectRight, w: &mut Window, cx: &mut Context<Self>) { self.select_to(self.next_boundary(self.cursor_offset()), w, cx); }
    fn select_all(&mut self, _: &SearchSelectAll, w: &mut Window, cx: &mut Context<Self>) { self.move_to(0, w, cx); self.select_to(self.content.len(), w, cx); }
    fn home(&mut self, _: &SearchHome, w: &mut Window, cx: &mut Context<Self>) { self.move_to(0, w, cx); }
    fn end(&mut self, _: &SearchEnd, w: &mut Window, cx: &mut Context<Self>) { self.move_to(self.content.len(), w, cx); }

    fn backspace(&mut self, _: &SearchBackspace, w: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let (cur, prev) = (self.cursor_offset(), self.previous_boundary(self.cursor_offset()));
            if cur == prev { return; }
            self.selected_range = prev..cur; self.selection_reversed = false;
        }
        self.replace_text_in_range(None, "", w, cx);
    }
    fn delete(&mut self, _: &SearchDelete, w: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let (cur, next) = (self.cursor_offset(), self.next_boundary(self.cursor_offset()));
            if cur == next { return; }
            self.selected_range = cur..next; self.selection_reversed = false;
        }
        self.replace_text_in_range(None, "", w, cx);
    }
    fn paste(&mut self, _: &SearchPaste, w: &mut Window, cx: &mut Context<Self>) {
        if let Some(t) = cx.read_from_clipboard().and_then(|i| i.text()) {
            self.replace_text_in_range(None, &t.replace(['\r', '\n'], " "), w, cx);
        }
    }
    fn copy_selection(&self, cx: &mut Context<Self>) -> bool {
        if self.masked || self.selected_range.is_empty() { return false; }
        let text = &self.content[self.selected_range.clone()];
        if self.sensitive {
            return clip_win32::clipboard::write_plain_text(text, true).is_ok();
        }
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
        true
    }
    fn copy(&mut self, _: &SearchCopy, _: &mut Window, cx: &mut Context<Self>) {
        self.copy_selection(cx);
    }
    fn cut(&mut self, _: &SearchCut, w: &mut Window, cx: &mut Context<Self>) {
        if self.copy_selection(cx) {
            self.replace_text_in_range(None, "", w, cx);
        }
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, w: &mut Window, cx: &mut Context<Self>) {
        if !w.is_window_active() { w.activate_window(); }
        w.focus(&self.focus_handle, cx); w.prevent_default();
        if ev.click_count >= 2 {
            self.is_selecting = false; self.selected_range = 0..self.content.len(); self.selection_reversed = false;
            w.notify_text_selection_changed(&self.focus_handle); cx.notify(); return;
        }
        self.is_selecting = true;
        let idx = self.index_for_mouse_position(ev.position);
        if ev.modifiers.shift { self.select_to(idx, w, cx); } else { self.move_to(idx, w, cx); }
    }
    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, _: &mut Context<Self>) { self.is_selecting = false; }
    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, w: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting { self.select_to(self.index_for_mouse_position(ev.position), w, cx); }
    }

    fn move_to(&mut self, offset: usize, w: &Window, cx: &mut Context<Self>) {
        let c = offset.min(self.content.len());
        self.selected_range = c..c; self.selection_reversed = false;
        w.notify_text_selection_changed(&self.focus_handle); cx.notify();
    }
    fn cursor_offset(&self) -> usize { if self.selection_reversed { self.selected_range.start } else { self.selected_range.end } }

    fn index_for_mouse_position(&self, pos: Point<Pixels>) -> usize {
        if self.content.is_empty() { return 0; }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref()) else { return 0; };
        if pos.y < bounds.top() { return 0; }
        if pos.y > bounds.bottom() { return self.content.len(); }
        let raw = line.closest_index_for_x(pos.x - bounds.left());
        if self.masked {
            self.content.char_indices().nth(raw / '•'.len_utf8()).map_or(self.content.len(), |(b, _)| b)
        } else { raw }
    }

    fn select_to(&mut self, offset: usize, w: &Window, cx: &mut Context<Self>) {
        let off = offset.min(self.content.len());
        if self.selection_reversed { self.selected_range.start = off; } else { self.selected_range.end = off; }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        w.notify_text_selection_changed(&self.focus_handle); cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let (mut u8_off, mut u16_cnt) = (0, 0);
        for ch in self.content.chars() { if u16_cnt >= offset { break; } u16_cnt += ch.len_utf16(); u8_off += ch.len_utf8(); }
        u8_off
    }
    fn offset_to_utf16(&self, offset: usize) -> usize {
        let (mut u16_off, mut u8_cnt) = (0, 0);
        for ch in self.content.chars() { if u8_cnt >= offset { break; } u8_cnt += ch.len_utf8(); u16_off += ch.len_utf16(); }
        u16_off
    }
    fn range_to_utf16(&self, r: &Range<usize>) -> Range<usize> { self.offset_to_utf16(r.start)..self.offset_to_utf16(r.end) }
    fn range_from_utf16(&self, r: &Range<usize>) -> Range<usize> { self.offset_from_utf16(r.start)..self.offset_from_utf16(r.end) }
    fn previous_boundary(&self, offset: usize) -> usize {
        self.content.grapheme_indices(true).rev().find_map(|(i, _)| (i < offset).then_some(i)).unwrap_or(0)
    }
    fn next_boundary(&self, offset: usize) -> usize {
        self.content.grapheme_indices(true).find_map(|(i, _)| (i > offset).then_some(i)).unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for SearchInput {
    fn text_for_range(&mut self, r16: Range<usize>, actual: &mut Option<Range<usize>>, _: &mut Window, _: &mut Context<Self>) -> Option<String> {
        let r = self.range_from_utf16(&r16);
        actual.replace(self.range_to_utf16(&r));
        Some(self.content[r].to_string())
    }
    fn selected_text_range(&mut self, _: bool, _: &mut Window, _: &mut Context<Self>) -> Option<UTF16Selection> {
        Some(UTF16Selection { range: self.range_to_utf16(&self.selected_range), reversed: self.selection_reversed })
    }
    fn set_selected_text_range(&mut self, r16: Range<usize>, w: &mut Window, cx: &mut Context<Self>) {
        self.selected_range = self.range_from_utf16(&r16); self.selection_reversed = false;
        w.notify_text_selection_changed(&self.focus_handle); cx.notify();
    }
    fn text_length_utf16(&mut self, _: &mut Window, _: &mut Context<Self>) -> Option<usize> { Some(self.content.encode_utf16().count()) }
    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> { self.marked_range.as_ref().map(|r| self.range_to_utf16(r)) }
    fn unmark_text(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.marked_range.take().is_some() { self.invalidate_layout(); cx.emit(SearchQueryChanged(self.content.to_string())); }
        w.notify_text_input_changed(&self.focus_handle); cx.notify();
    }
    fn replace_text_in_range(&mut self, r16: Option<Range<usize>>, new_text: &str, w: &mut Window, cx: &mut Context<Self>) {
        let range = r16.as_ref().map(|r| self.range_from_utf16(r)).or(self.marked_range.clone()).unwrap_or(self.selected_range.clone());
        let updated = format!("{}{}{}", &self.content[..range.start], new_text, &self.content[range.end..]);
        let had_marked = self.marked_range.take().is_some();
        let changed = self.content.as_ref() != updated.as_str();
        self.content = updated.clone().into();
        let pos = range.start + new_text.len();
        self.selected_range = pos..pos; self.selection_reversed = false; self.invalidate_layout();
        w.notify_text_input_changed(&self.focus_handle);
        if changed || had_marked { cx.emit(SearchQueryChanged(updated)); }
        cx.notify();
    }
    fn replace_and_mark_text_in_range(&mut self, r16: Option<Range<usize>>, new_text: &str, sel16: Option<Range<usize>>, w: &mut Window, cx: &mut Context<Self>) {
        let range = r16.as_ref().map(|r| self.range_from_utf16(r)).or(self.marked_range.clone()).unwrap_or(self.selected_range.clone());
        let updated = format!("{}{}{}", &self.content[..range.start], new_text, &self.content[range.end..]);
        self.content = updated.clone().into();
        self.marked_range = (!new_text.is_empty()).then_some(range.start..range.start + new_text.len());
        let ins = self.offset_to_utf16(range.start);
        let len16 = new_text.encode_utf16().count();
        self.selected_range = sel16.map(|s| self.range_from_utf16(&(ins + s.start.min(len16)..ins + s.end.min(len16))))
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        self.selection_reversed = false; self.invalidate_layout();
        w.notify_text_input_changed(&self.focus_handle);
        if self.marked_range.is_none() { cx.emit(SearchQueryChanged(updated)); }
        cx.notify();
    }
    fn bounds_for_range(&mut self, r16: Range<usize>, bounds: Bounds<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<Bounds<Pixels>> {
        if self.content.is_empty() { return Some(Bounds::from_corners(point(bounds.left(), bounds.top()), point(bounds.left(), bounds.bottom()))); }
        let line = self.last_layout.as_ref()?;
        let r = self.range_from_utf16(&r16);
        let clamp = |idx: usize| { let mut i = idx.min(line.text.len()); while i > 0 && !line.text.is_char_boundary(i) { i -= 1; } i };
        Some(Bounds::from_corners(point(bounds.left() + line.x_for_index(clamp(r.start)), bounds.top()), point(bounds.left() + line.x_for_index(clamp(r.end)), bounds.bottom())))
    }
    fn selection_bounds_for_range(&mut self, r16: Range<usize>, bounds: Bounds<Pixels>, w: &mut Window, cx: &mut Context<Self>) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(r16, bounds, w, cx).into_iter().collect()
    }
    fn character_index_for_point(&mut self, pt: Point<Pixels>, _: &mut Window, _: &mut Context<Self>) -> Option<usize> {
        let lp = self.last_bounds?.localize(&pt)?;
        let line = self.last_layout.as_ref()?;
        if line.text != self.content { return None; }
        Some(self.offset_to_utf16(line.closest_index_for_x(lp.x)))
    }
}

struct SearchTextElement { input: Entity<SearchInput> }
struct PrepaintState { line: Option<ShapedLine>, key: Option<ShapeCacheKey>, scroll_x: Pixels, cursor: Option<PaintQuad>, selection: Option<PaintQuad> }

impl Element for SearchTextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;
    fn id(&self) -> Option<ElementId> { None }
    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> { None }

    fn request_layout(&mut self, _: Option<&GlobalElementId>, _: Option<&gpui::InspectorElementId>, w: &mut Window, cx: &mut App) -> (LayoutId, ()) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = w.line_height().into();
        (w.request_layout(style, [], cx), ())
    }

    fn prepaint(&mut self, _: Option<&GlobalElementId>, _: Option<&gpui::InspectorElementId>, bounds: Bounds<Pixels>, _: &mut (), w: &mut Window, cx: &mut App) -> PrepaintState {
        let input = self.input.read(cx);
        let (theme, content, sel, cursor, style) = (input.theme, &input.content, &input.selected_range, input.cursor_offset(), w.text_style());
        let font_size = style.font_size.to_pixels(w.rem_size());
        let font_bits = font_size.as_f32().to_bits();
        let (line, key) = if let Some(cached) = input.last_layout.as_ref()
            && input.shape_key.as_ref().is_some_and(|k| k.matches(content, input.masked, &input.marked_range, theme.is_dark, font_bits))
        {
            (cached.clone(), None)
        } else {
            let (display, color) = if content.is_empty() { (input.placeholder.clone(), theme.text_muted.into()) }
                else if input.masked { (SharedString::from("•".repeat(content.chars().count())), theme.text_primary.into()) }
                else { (content.clone(), theme.text_primary.into()) };
            let disp_len = display.len();
            let map_off = |b: usize| if !input.masked { b.min(disp_len) } else { (content[..b.min(content.len())].chars().count() * '•'.len_utf8()).min(disp_len) };
            let base = TextRun { len: disp_len, font: style.font(), color, background_color: None, underline: None, strikethrough: None };
            let runs: Vec<TextRun> = if let Some(m) = input.marked_range.as_ref() {
                let (ms, me) = (map_off(m.start), map_off(m.end));
                [TextRun { len: ms, ..base.clone() },
                 TextRun { len: me.saturating_sub(ms), underline: Some(UnderlineStyle { color: Some(theme.accent.into()), thickness: px(1.5), wavy: false }), ..base.clone() },
                 TextRun { len: disp_len.saturating_sub(me), ..base }].into_iter().filter(|r| r.len > 0).collect()
            } else { vec![base] };
            let shaped = w.text_system().shape_line(display, font_size, &runs, None);
            (shaped, Some(ShapeCacheKey { content: content.clone(), masked: input.masked, marked: input.marked_range.clone(), is_dark: theme.is_dark, font_bits }))
        };

        let disp_len = line.text.len();
        let map_off = |b: usize| if !input.masked { b.min(disp_len) } else { (content[..b.min(content.len())].chars().count() * '•'.len_utf8()).min(disp_len) };
        let cursor_pos = if content.is_empty() { px(0.) } else { line.x_for_index(map_off(cursor)) };
        let avail = (bounds.size.width - px(4.)).max(px(0.));
        let scroll_x = input.scroll_x.min((line.width - avail).max(px(0.))).min(cursor_pos).max(cursor_pos - avail);
        let mut b = bounds; b.origin.x -= scroll_x;
        let (selection, cursor_quad) = if sel.is_empty() {
            (None, Some(fill(Bounds::new(point(b.left() + cursor_pos, b.top() + px(2.)), size(px(2.), (b.bottom() - b.top() - px(4.)).max(px(14.)))), theme.accent)))
        } else {
            (Some(fill(Bounds::from_corners(point(b.left() + line.x_for_index(map_off(sel.start)), b.top()), point(b.left() + line.x_for_index(map_off(sel.end)), b.bottom())), theme.accent_soft)), None)
        };
        PrepaintState { line: Some(line), key, scroll_x, cursor: cursor_quad, selection }
    }

    fn paint(&mut self, _: Option<&GlobalElementId>, _: Option<&gpui::InspectorElementId>, bounds: Bounds<Pixels>, _: &mut (), p: &mut PrepaintState, w: &mut Window, cx: &mut App) {
        let mut b = bounds; b.origin.x -= p.scroll_x;
        let fh = self.input.read(cx).focus_handle.clone();
        w.handle_input(&fh, ElementInputHandler::new(b, self.input.clone()), cx);
        if let Some(sel) = p.selection.take() { w.paint_quad(sel); }
        if let Some(line) = p.line.take() {
            let _ = line.paint(b.origin, w.line_height(), TextAlign::Left, None, w, cx);
            if fh.is_focused(w) && let Some(c) = p.cursor.take() { w.paint_quad(c); }
            let key = p.key.take();
            self.input.update(cx, |inp, _| {
                inp.scroll_x = p.scroll_x;
                inp.last_layout = Some(line);
                if let Some(k) = key { inp.shape_key = Some(k); }
                inp.last_bounds = Some(b);
            });
        }
    }
}

impl Render for SearchInput {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div().flex().flex_1().w_full().h_full().min_w_0().items_center().overflow_hidden()
            .id(self.id.clone()).role(gpui::Role::TextInput).aria_label(self.aria_label.clone())
            .key_context("ClipSearchInput").track_focus(&self.focus_handle(cx)).cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace)).on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left)).on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left)).on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all)).on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end)).on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::copy)).on_action(cx.listener(Self::cut))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .text_size(px(14.)).line_height(px(22.)).text_color(self.theme.text_primary)
            .child(div().w_full().h_full().min_h(px(24.)).flex().items_center().child(SearchTextElement { input: cx.entity() }))
    }
}

impl Focusable for SearchInput { fn focus_handle(&self, _: &App) -> FocusHandle { self.focus_handle.clone() } }
