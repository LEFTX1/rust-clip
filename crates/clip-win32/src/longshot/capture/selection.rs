//! Suggest a pane from long dividers visible in the client area.
//! The snapshot is only used for geometry. Actual captures always use live pixels.
use super::*;
pub(super) fn inside(r: RECT, p: POINT) -> bool {
    (r.left..r.right).contains(&p.x) && (r.top..r.bottom).contains(&p.y)
}
fn intersect(a: RECT, b: RECT) -> RECT {
    RECT {
        left: a.left.max(b.left),
        right: a.right.min(b.right),
        top: a.top.max(b.top),
        bottom: a.bottom.min(b.bottom),
    }
}
pub(super) fn usable(r: RECT) -> bool {
    r.right - r.left >= 80 && r.bottom - r.top >= 96
}
pub(super) struct Map {
    origin: RECT,
    img: Option<RgbaImage>,
    windows: Vec<RECT>,
    pane: Option<(RECT, Vec<i32>)>,
    horizontal: Option<(RECT, Vec<i32>)>,
}
impl Map {
    pub(super) fn new(bounds: RECT, desk: RECT) -> Self {
        let mut windows = vec![];
        unsafe {
            let mut next = GetTopWindow(None);
            for _ in 0..512 {
                let Ok(hwnd) = next else { break };
                next = GetWindow(hwnd, GW_HWNDNEXT);
                if !IsWindowVisible(hwnd).as_bool() || IsIconic(hwnd).as_bool() {
                    continue;
                }
                let mut r = RECT::default();
                let mut pt = POINT::default();
                if GetClientRect(hwnd, &mut r).is_ok() && ClientToScreen(hwnd, &mut pt).as_bool() {
                    r = RECT {
                        left: pt.x,
                        top: pt.y,
                        right: pt.x + r.right,
                        bottom: pt.y + r.bottom,
                    };
                    if usable(r) && intersects(r, bounds) {
                        windows.push(r);
                    }
                }
            }
        }
        let (origin, img) = match frame(bounds) {
            Ok(img) => (bounds, Some(img)),
            Err(_) => (desk, frame(desk).ok()),
        };
        Self {
            origin,
            img,
            windows,
            pane: None,
            horizontal: None,
        }
    }
    fn dividers(&self, r: RECT, vertical: bool) -> Vec<i32> {
        let Some(img) = &self.img else { return vec![] };
        if intersect(self.origin, r) != r {
            return vec![];
        }
        let (first, end, a, b) = if vertical {
            (r.left, r.right, r.top, r.bottom)
        } else {
            (r.top, r.bottom, r.left, r.right)
        };
        let pixel = |i: i32, j: i32| {
            let (x, y) = if vertical { (i, j) } else { (j, i) };
            img.get_pixel((x - self.origin.left) as u32, (y - self.origin.top) as u32)
                .0
        };
        let mut out = Vec::new();
        for i in first + 3..end - 3 {
            let mut count = 0;
            for n in 0..72 {
                let j = a + n * (b - a) / 72;
                let p = pixel(i - 1, j);
                let q = pixel(i, j);
                if (0..3).any(|k| p[k].abs_diff(q[k]) >= 10) {
                    count += 1;
                }
            }
            if count >= 48 {
                out.push(i);
            }
        }
        out
    }
    pub(super) fn suggest(&mut self, p: POINT, desk: RECT) -> RECT {
        let r = self
            .windows
            .iter()
            .copied()
            .find(|r| inside(*r, p))
            .map(|r| intersect(r, desk))
            .filter(|&r| usable(r))
            .unwrap_or(desk);
        if self.pane.as_ref().is_none_or(|v| v.0 != r) {
            self.pane = Some((r, self.dividers(r, true)));
        }
        let (_, xs) = self.pane.as_ref().unwrap();
        let axis = |a: i32, b: i32, pos: i32, edges: &[i32], min: i32| {
            let l = edges
                .iter()
                .rev()
                .find(|&&x| x < pos && x > a + 3)
                .copied()
                .unwrap_or(a);
            let h = edges
                .iter()
                .find(|&&x| x >= pos && x < b - 3)
                .copied()
                .unwrap_or(b);
            if h - l >= min { (l, h) } else { (a, b) }
        };
        let (left, right) = axis(r.left, r.right, p.x, xs, 145);
        // Only inspect horizontal rules in this column: a narrow chat pane
        // may occupy less than half the window beside its contact list.
        let column = RECT { left, right, ..r };
        if self.horizontal.as_ref().is_none_or(|v| v.0 != column) {
            let mut rules = self.dividers(column, false);
            let band = (r.bottom - r.top) / 3;
            rules.retain(|&y| y < r.top + band || y > r.bottom - band);
            self.horizontal = Some((column, rules));
        }
        let ys = &self.horizontal.as_ref().unwrap().1;
        let (top, bottom) = axis(r.top, r.bottom, p.y, ys, 126);
        RECT {
            left,
            right,
            top,
            bottom,
        }
    }
    // If a freehand side runs through text, look just outside the gesture
    // for a continuous vertical gutter. Do not shrink the user selection.
    pub(super) fn sides(&self, mut r: RECT, left: bool, right: bool) -> RECT {
        let Some(img) = &self.img else { return r };
        if !usable(r) || intersect(self.origin, r) != r {
            return r;
        }
        let gutter = |x: i32, step: i32| {
            let clear = |v: i32| {
                if v < self.origin.left || v >= self.origin.right {
                    return false;
                }
                let col = (v - self.origin.left) as u32;
                let mut edges = 0;
                for y in r.top + 1..r.bottom {
                    let row = (y - self.origin.top) as u32;
                    let a = img.get_pixel(col, row - 1).0;
                    let b = img.get_pixel(col, row).0;
                    if (0..3).any(|k| a[k].abs_diff(b[k]) >= 30) {
                        edges += 1;
                        if edges >= 3 {
                            return false;
                        }
                    }
                }
                true
            };
            let mut empty = 0;
            for n in 0..=38 {
                let i = x + step * n;
                if clear(i) {
                    empty += 1;
                } else {
                    empty = 0;
                }
                if empty == 4 {
                    return if n == 3 { x } else { i };
                }
            }
            x
        };
        if left {
            r.left = gutter(r.left, -1);
        }
        if right {
            r.right = gutter(r.right - 1, 1) + 1;
        }
        r
    }
    pub(super) fn snap(&self, mut r: RECT, top: bool, bottom: bool) -> RECT {
        let Some(img) = &self.img else { return r };
        if !usable(r) || intersect(r, self.origin) != r {
            return r;
        }
        let l = (r.left - self.origin.left) as u32;
        let h = (r.right - self.origin.left) as u32;
        let align = |v: i32, upper: bool| {
            let y = (v - self.origin.top) as u32;
            let a = y.saturating_sub(76);
            let b = (y + 76).min(img.height());
            let g = LineGuides::region(img, l, h, a, b);
            let (t, b) = g.snap((y - a) as usize, (y - a) as usize);
            self.origin.top + a as i32 + if upper { t as i32 } else { b as i32 }
        };
        if top {
            r.top = align(r.top, true);
        }
        if bottom {
            r.bottom = align(r.bottom, false);
        }
        r
    }
}
pub(super) fn choose(a: POINT, b: POINT, pane: RECT, free: bool) -> RECT {
    let mut r = rectangle(a, b);
    if !free && r.right - r.left < 6 && r.bottom - r.top < 6 {
        return pane;
    }
    if !free && r.right - r.left < 80 && r.bottom - r.top >= 96 {
        r.left = pane.left;
        r.right = pane.right;
    }
    r
}
pub(super) fn edges(r: RECT, p: POINT) -> (i32, i32) {
    let axis = |a: i32, b: i32, x: i32| {
        if (x - a).abs() <= 10 {
            -1
        } else if (x - b).abs() <= 10 {
            1
        } else {
            0
        }
    };
    if p.x < r.left - 10 || p.x > r.right + 10 || p.y < r.top - 10 || p.y > r.bottom + 10 {
        return (0, 0);
    }
    (axis(r.left, r.right, p.x), axis(r.top, r.bottom, p.y))
}
pub(super) fn adjust(mut r: RECT, side: (i32, i32), p: POINT) -> RECT {
    if side.0 < 0 {
        r.left = p.x.min(r.right - 80);
    } else if side.0 > 0 {
        r.right = p.x.max(r.left + 80);
    }
    if side.1 < 0 {
        r.top = p.y.min(r.bottom - 96);
    } else if side.1 > 0 {
        r.bottom = p.y.max(r.top + 96);
    }
    r
}
// An outline outside the selected pixels. Its hollow centre never intercepts scroll.
pub(super) fn outline(r: RECT) -> Result<Layer> {
    unsafe {
        let outer = RECT {
            left: r.left - 7,
            top: r.top - 7,
            right: r.right + 7,
            bottom: r.bottom + 7,
        };
        let layer = Layer::new(
            RECT {
                left: 0,
                top: 0,
                right: 1,
                bottom: 1,
            },
            false,
        )?;
        let w = outer.right - outer.left;
        let h = outer.bottom - outer.top;
        let region = CreateRectRgn(5, 5, w - 5, h - 5);
        let hole = CreateRectRgn(7, 7, w - 7, h - 7);
        let _ = CombineRgn(Some(region), Some(region), Some(hole), RGN_DIFF);
        let _ = DeleteObject(hole.into());
        for x in [0, w / 2 - 4, w - 7] {
            for y in [0, h / 2 - 4, h - 7] {
                if x == w / 2 - 4 && y == h / 2 - 4 {
                    continue;
                }
                let dot = CreateRectRgn(x, y, x + 7, y + 7);
                let _ = CombineRgn(Some(region), Some(region), Some(dot), RGN_OR);
                let _ = DeleteObject(dot.into());
            }
        }
        if SetWindowRgn(layer.0, Some(region), true) == 0 {
            let _ = DeleteObject(region.into());
            return Err(err("选区轮廓创建失败"));
        }
        SetWindowPos(
            layer.0,
            Some(HWND_TOPMOST),
            outer.left,
            outer.top,
            w,
            h,
            SWP_NOACTIVATE,
        )
        .map_err(|_| err("选区定位失败"))?;
        let _ = UpdateWindow(layer.0);
        let dc = GetDC(Some(layer.0));
        if !dc.is_invalid() {
            let color = CreateSolidBrush(COLORREF(0x00ffba68));
            let white = CreateSolidBrush(COLORREF(0x00fffaf3));
            FillRect(
                dc,
                &RECT {
                    left: 0,
                    top: 0,
                    right: w,
                    bottom: h,
                },
                color,
            );
            for x in [0, w / 2 - 4, w - 7] {
                for y in [0, h / 2 - 4, h - 7] {
                    if x == w / 2 - 4 && y == h / 2 - 4 {
                        continue;
                    }
                    FillRect(
                        dc,
                        &RECT {
                            left: x + 1,
                            top: y + 1,
                            right: x + 6,
                            bottom: y + 6,
                        },
                        white,
                    );
                }
            }
            let _ = DeleteObject(color.into());
            let _ = DeleteObject(white.into());
            ReleaseDC(Some(layer.0), dc);
        }
        Ok(layer)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn suggest_panel_and_drag_without_losing_width() {
        let desk = RECT {
            left: -840,
            top: 40,
            right: 0,
            bottom: 740,
        };
        let img = RgbaImage::from_fn(840, 700, |x, y| {
            if x == 210 || (x > 210 && (y == 60 || y == 540)) {
                Rgba([77, 77, 77, 255])
            } else {
                Rgba([28, 28, 28, 255])
            }
        });
        let mut map = Map {
            origin: desk,
            img: Some(img),
            windows: vec![desk],
            pane: None,
            horizontal: None,
        };
        let a = POINT { x: -440, y: 350 };
        let pane = map.suggest(a, desk);
        assert_eq!(
            pane,
            RECT {
                left: -629,
                top: 101,
                right: 0,
                bottom: 580
            }
        );
        assert_eq!(choose(a, a, pane, false), pane);
        let end = POINT { x: -415, y: 171 };
        let selected = choose(a, end, pane, false);
        for i in 0..4 {
            for y in 150 + i * 16..158 + i * 16 {
                for x in 300..318 {
                    map.img
                        .as_mut()
                        .unwrap()
                        .put_pixel(x, y, Rgba([240, 240, 240, 255]));
                }
            }
        }
        let gutter = map.sides(RECT { left: -530, ..pane }, true, false);
        assert_eq!(gutter.left, -544);
        assert_eq!(gutter.right, pane.right);
        assert_eq!(
            selected,
            RECT {
                top: 171,
                bottom: 350,
                ..pane
            }
        );
        assert_eq!(choose(a, end, pane, true), rectangle(a, end));
        assert_eq!(edges(pane, POINT { x: -630, y: 99 }), (-1, -1));
        assert_eq!(
            adjust(pane, (0, 1), a),
            RECT {
                bottom: 350,
                ..pane
            }
        );
    }
}
