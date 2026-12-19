use super::*;
use gpui::{Bounds, Pixels, Point, ScrollHandle};
use std::{cell::Cell, rc::Rc};

type Pos = Point<Pixels>;
type BoxF = [f32; 4];
#[derive(Clone, Copy)]
pub(super) enum Drag { Draw(f32, f32), Move(BoxF, f32, f32), Edge(BoxF, i8, i8), Rail }
#[derive(Default)]
pub(super) struct Editor {
    pub(super) rect: Option<BoxF>, pub(super) free: bool,
    pub(super) lines: Option<(Arc<clip_win32::longshot::LineGuides>, u32)>,
    pub(super) drag: Option<Drag>, pub(super) bounds: Rc<Cell<Bounds<Pixels>>>,
    pub(super) scroll: ScrollHandle, pointer: Pos, ticking: bool,
}

impl Editor {
    fn position(&self, pt: Pos) -> (f32, f32) {
        let b = self.bounds.get();
        (((pt.x - b.left()).as_f32() / b.size.width.as_f32().max(1.)).clamp(0., 1.),
         ((pt.y - b.top()).as_f32() / b.size.height.as_f32().max(1.)).clamp(0., 1.))
    }
    fn aligned(&self, area: BoxF, single: bool) -> Option<BoxF> {
        if self.free { return Some(area); }
        let [_, top, _, bottom] = area;
        let Some((lines, h)) = &self.lines else { return Some([0., top, 1., bottom]); };
        let hf = *h as f32;
        let (a, b) = ((top * hf).round() as usize, (bottom * hf).round() as usize);
        let (t, b) = if single { lines.line_at(a)? } else { lines.snap(a, b) };
        Some([0., t as f32 / hf, 1., b as f32 / hf])
    }
    pub(super) fn set_mode(&mut self, free: bool) {
        self.free = free; self.drag = None;
        if let Some(r) = self.rect { self.rect = self.aligned(r, false); }
    }
    pub(super) fn begin(&mut self, pt: Pos, extend: bool) {
        self.pointer = pt;
        let (x, y) = self.position(pt);
        let b = self.bounds.get();
        let (dx, dy) = (8. / b.size.width.as_f32().max(1.), 9. / b.size.height.as_f32().max(1.));
        if !self.free && extend && let Some(r) = self.rect {
            self.drag = Some(Drag::Edge(r, 0, if y < (r[1] + r[3]) * 0.5 { -1 } else { 1 }));
            self.update(pt); return;
        }
        let mut drag = Drag::Draw(x, y);
        if let Some(r @ [l, t, right, bottom]) = self.rect
            && x >= l - dx && x <= right + dx && y >= t - dy && y <= bottom + dy
        {
            let hit = |a: f32, v: f32, z: f32, tol: f32| if (a - v).abs() <= tol { -1 } else if (v - z).abs() <= tol { 1 } else { 0 };
            let sx = if self.free { hit(l, x, right, dx) } else { 0 };
            let sy = if (y - t).abs().min((y - bottom).abs()) <= dy { if (y - t).abs() < (y - bottom).abs() { -1 } else { 1 } } else { 0 };
            drag = if sx == 0 && sy == 0 { Drag::Move(r, x, y) } else { Drag::Edge(r, sx, sy) };
        }
        self.drag = Some(drag);
    }
    pub(super) fn update(&mut self, pt: Pos) {
        self.pointer = pt;
        let (x, y) = self.position(pt);
        let Some(drag) = self.drag else { return };
        let area = match drag {
            Drag::Rail => {
                let v = self.scroll.bounds();
                let f = ((pt.y - v.top()).as_f32() / v.size.height.as_f32().max(1.)).clamp(0., 1.);
                self.scroll.set_offset(gpui::point(px(0.), -self.scroll.max_offset().y * f));
                return;
            }
            Drag::Move([l, t, r, b], a, c) => { let (dx, dy) = ((x - a).clamp(-l, 1. - r), (y - c).clamp(-t, 1. - b)); [l + dx, t + dy, r + dx, b + dy] }
            Drag::Draw(a, b) => [x.min(a), y.min(b), x.max(a), y.max(b)],
            Drag::Edge([mut l, mut t, mut r, mut b], sx, sy) => {
                if sx < 0 { l = x; } else if sx > 0 { r = x; }
                if sy < 0 { t = y; } else if sy > 0 { b = y; }
                [l.min(r), t.min(b), l.max(r), t.max(b)]
            }
        };
        let b = self.bounds.get();
        let single = matches!(drag, Drag::Draw(..)) && (area[3] - area[1]) * b.size.height.as_f32() < 2.;
        let Some(area) = self.aligned(area, single) else { return; };
        if (!self.free && area[3] > area[1]) || ((area[2] - area[0]) * b.size.width.as_f32() >= 4. && (area[3] - area[1]) * b.size.height.as_f32() >= 4.) {
            self.rect = Some(area);
        }
    }
    fn auto_speed(&self) -> f32 {
        if matches!(self.drag, None | Some(Drag::Rail)) { return 0.; }
        let vp = self.scroll.bounds();
        let y = self.pointer.y.as_f32();
        let f = |d: f32| ((28. - d) / 28.).clamp(0., 1.).powi(2);
        let speed = f(vp.bottom().as_f32() - y) - f(y - vp.top().as_f32());
        let off = -self.scroll.offset().y.as_f32();
        if speed > 0. && off >= self.scroll.max_offset().y.as_f32() || speed < 0. && off <= 0. { 0. } else { speed }
    }
    pub(super) fn overlay(&self, w: f32, h: f32, t: Theme) -> Vec<AnyElement> {
        let Some([l, top, r, b]) = self.rect else { return vec![]; };
        let (x, y, right, bottom) = (l * w, top * h, r * w, b * h);
        let blk = |x: f32, y: f32, w: f32, h: f32| div().absolute().left(px(x)).top(px(y)).w(px(w.max(0.))).h(px(h.max(0.)));
        let mut parts: Vec<AnyElement> = [(0., 0., w, y), (0., bottom, w, h - bottom), (0., y, x, bottom - y), (right, y, w - right, bottom - y)]
            .into_iter().map(|(a, b, c, d)| blk(a, b, c, d).bg(rgba(0x01070eba)).into_any_element()).collect();
        parts.push(blk(x, y, right - x, bottom - y).border_1().border_color(t.accent).cursor(CursorStyle::OpenHand).into_any_element());
        if !self.free {
            for (edge, sign) in [(y, -1.), (bottom, 1.)] {
                let (grip, cx) = ((edge + sign * 4.).clamp(4., h.max(8.) - 4.), (x + right) * 0.5);
                parts.push(blk(x, edge - 1., right - x, 2.).bg(t.accent).into_any_element());
                parts.push(blk(cx - 19., grip - 4., 38., 8.).rounded(px(4.)).bg(t.accent).cursor(CursorStyle::ResizeUpDown).into_any_element());
                parts.push(blk(cx - 9., grip - 1., 18., 2.).rounded(px(1.)).bg(t.text_on_accent).cursor(CursorStyle::ResizeUpDown).into_any_element());
            }
            return parts;
        }
        for i in 0..=2 {
            for j in 0..=2 {
                if i == 1 && j == 1 { continue; }
                let (a, b) = (x + (right - x) * i as f32 / 2., y + (bottom - y) * j as f32 / 2.);
                parts.push(blk(a - 4., b - 4., 8., 8.).rounded(px(2.)).bg(rgba(0xffffffff)).border_1().border_color(t.accent).cursor(CursorStyle::Crosshair).into_any_element());
            }
        }
        parts
    }
}

impl Page {
    pub(super) fn crop_pixels(&self) -> Option<[u32; 4]> {
        let out = &self.ready.as_ref()?.out;
        let [l, t, r, b] = self.crop.rect?;
        let p = |x: f32, n: u32| (x * n as f32).round().clamp(0., n as f32) as u32;
        Some([p(l, out.width), p(t, out.height), p(r, out.width), p(b, out.height)])
    }
}

impl ClipboardPopup {
    pub(super) fn crop_move(&mut self, pt: Pos, window: &mut Window, cx: &mut Context<Self>) {
        let Some(p) = &mut self.long_page else { return };
        if p.crop.drag.is_none() { return; }
        p.crop.update(pt); cx.notify();
        if !p.crop.ticking && p.crop.auto_speed() != 0. {
            p.crop.ticking = true;
            let (epoch, mut last) = (self.long_gen, Instant::now());
            cx.spawn_in(window, async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_millis(16)).await;
                    if this.update_in(cx, |v, _, cx| {
                        if v.long_gen != epoch { return false; }
                        let Some(p) = &mut v.long_page else { return false; };
                        let speed = p.crop.auto_speed();
                        if speed.abs() < 0.001 { p.crop.ticking = false; return false; }
                        let now = Instant::now();
                        let d = speed * now.duration_since(last).as_secs_f32().min(0.04) * 920.;
                        last = now;
                        let s = &p.crop.scroll;
                        s.set_offset(gpui::point(px(0.), px((s.offset().y.as_f32() - d).clamp(-s.max_offset().y.as_f32(), 0.))));
                        p.crop.update(p.crop.pointer); cx.notify(); true
                    }).ok() != Some(true) { break; }
                }
            }).detach();
        }
    }
    pub(super) fn apply_crop(&mut self, cx: &mut Context<Self>) {
        if let Some(area @ [l, t, r, b]) = self.long_page.as_ref().and_then(Page::crop_pixels) {
            if r <= l || b <= t { self.set_toast("选区太小", true, cx); return; }
            self.trim_capture(Some(area), cx);
        }
    }
    pub(super) fn cancel_crop(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = &mut self.long_page { p.crop.drag = None; p.crop.rect = None; cx.notify(); }
    }
    pub(super) fn jump_long(&mut self, end: bool, cx: &mut Context<Self>) {
        if let Some(p) = &mut self.long_page {
            if p.overview {
                p.overview = false;
                p.crop.scroll.set_offset(gpui::point(px(0.), px(if end { -1_000_000. } else { 0. })));
            } else {
                p.crop.scroll.set_offset(gpui::point(px(0.), if end { -p.crop.scroll.max_offset().y } else { px(0.) }));
            }
            cx.notify();
        }
    }
    pub(super) fn long_rail(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let scroll = self.long_page.as_ref().unwrap().crop.scroll.clone();
        div().absolute().right_0().top_0().bottom_0().w(px(12.))
            .child(gpui::canvas(|_, _, _| {}, move |bounds, _, w, _| {
                let max = scroll.max_offset().y.as_f32();
                if max <= 0. { return; }
                let h = bounds.size.height.as_f32();
                let thumb = (h * h / (max + h).max(1.)).max(20.).min(h);
                let y = (h - thumb) * (-scroll.offset().y.as_f32() / max.max(1.)).clamp(0., 1.);
                w.paint_quad(gpui::fill(Bounds::new(gpui::point(bounds.left() + px(4.), bounds.top() + px(y)), gpui::size(px(5.), px(thumb))), t.accent).corner_radii(px(3.)));
            }).size_full())
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, cx.listener(|v, ev: &MouseDownEvent, _, cx| {
                if let Some(p) = &mut v.long_page { p.crop.drag = Some(Drag::Rail); p.crop.update(ev.position); cx.notify(); cx.stop_propagation(); }
            })).into_any_element()
    }
}
