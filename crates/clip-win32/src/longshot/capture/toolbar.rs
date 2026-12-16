//! All geometry, painting and hit-testing share the same logical coordinates.
use super::*;
use windows::Win32::UI::Input::KeyboardAndMouse::GetCapture;
pub(super) const BAR_W: i32 = 682;
pub(super) const BAR_H: i32 = 64;
const S: i32 = 3;
const BG: u32 = 0x141a24;
const INK: u32 = 0xf2f6ff;
const DIM: u32 = 0x9eacbf;
const ACCENT: u32 = 0x68baff;
const MINT: u32 = 0x70e2c1;
const RAIL: i32 = 340;
fn rgb(v: u32) -> COLORREF {
    COLORREF(v.swap_bytes() >> 8)
}
fn speed(x: i32) -> u8 {
    ((x - RAIL + 14).div_euclid(28)).clamp(0, 4) as u8
}
impl State {
    pub(super) fn hit(self, x: i32, w: i32) -> Action {
        if x < 0 || x >= w {
            return Action::None;
        }
        let x = x * BAR_W / w;
        match x {
            116..=150 if self.pages == 1 && !self.up => Action::Direction,
            151..=186 if self.pages == 1 && self.up => Action::Direction,
            194..=252 => Action::Step,
            255..=315 => Action::Extend,
            328..=464 => Action::Speed(speed(x)),
            478..=560 => Action::Toggle,
            569..=641 => Action::Finish,
            647..=678 => Action::Cancel,
            _ => Action::None,
        }
    }
    pub(super) fn draw(self, hwnd: HWND) {
        unsafe {
            let dc = GetDC(Some(hwnd));
            if dc.is_invalid() {
                return;
            }
            let mut r = RECT::default();
            if GetClientRect(hwnd, &mut r).is_ok() {
                render(dc, r.right, r.bottom, |c| c.paint(self));
            }
            ReleaseDC(Some(hwnd), dc);
        }
    }
}
pub(super) fn drag(hwnd: HWND, state: State, x: i32) -> Option<u8> {
    unsafe {
        if GetCapture() != hwnd {
            return None;
        }
        let mut r = RECT::default();
        GetClientRect(hwnd, &mut r).ok()?;
        let n = speed(x * BAR_W / r.right.max(1));
        (n != state.speed).then_some(n)
    }
}
pub(super) fn round(hwnd: HWND, w: i32, h: i32) {
    unsafe {
        let radius = (h / 2).min(36);
        let region = CreateRoundRectRgn(0, 0, w + 1, h + 1, radius, radius);
        if SetWindowRgn(hwnd, Some(region), true) == 0 {
            let _ = DeleteObject(region.into());
        }
    }
}
struct Canvas(HDC);
pub(super) fn prompt(hwnd: HWND, label: &str) {
    unsafe {
        let mut r = RECT::default();
        if GetClientRect(hwnd, &mut r).is_err() {
            return;
        }
        let dc = GetDC(Some(hwnd));
        if dc.is_invalid() {
            return;
        }
        render_size(dc, r.right, r.bottom, 312, 44, |c| {
            c.rect(0, 0, 312, 44, 12, 0x40516a);
            c.rect(1, 1, 310, 42, 11, BG);
            for (x, y, dx, dy) in [
                (16, 14, 5, 5),
                (32, 14, -5, 5),
                (16, 30, 5, -5),
                (32, 30, -5, -5),
            ] {
                c.path(&[(x + dx, y), (x, y), (x, y + dy)], ACCENT, false);
            }
            c.text(41, 22, 59, 14, true, INK, "智能选区");
            c.rect(108, 13, 1, 18, 1, 0x37455b);
            c.text(116, 22, 137, 13, false, ACCENT, label);
            c.rect(260, 11, 38, 22, 6, 0x293344);
            c.text(260, 22, 38, 12, false, DIM, "Esc");
        });
        ReleaseDC(Some(hwnd), dc);
    }
}
fn render(dc: HDC, w: i32, h: i32, paint: impl FnOnce(Canvas)) {
    render_size(dc, w, h, BAR_W, BAR_H, paint)
}
fn render_size(
    dc: HDC,
    w: i32,
    h: i32,
    logical_w: i32,
    logical_h: i32,
    paint: impl FnOnce(Canvas),
) {
    unsafe {
        let buf = CreateCompatibleDC(Some(dc));
        let bmp = CreateCompatibleBitmap(dc, logical_w * S, logical_h * S);
        if !buf.is_invalid() && !bmp.is_invalid() {
            let old = SelectObject(buf, bmp.into());
            SetBkMode(buf, TRANSPARENT);
            paint(Canvas(buf));
            let mode = SetStretchBltMode(dc, HALFTONE);
            let _ = SetBrushOrgEx(dc, 0, 0, None);
            let _ = StretchBlt(
                dc,
                0,
                0,
                w,
                h,
                Some(buf),
                0,
                0,
                logical_w * S,
                logical_h * S,
                SRCCOPY,
            );
            SetStretchBltMode(dc, STRETCH_BLT_MODE(mode));
            SelectObject(buf, old);
        }
        let _ = DeleteObject(bmp.into());
        let _ = DeleteDC(buf);
    }
}
impl Canvas {
    fn rect(&self, x: i32, y: i32, w: i32, h: i32, r: i32, col: u32) {
        unsafe {
            let brush = CreateSolidBrush(rgb(col));
            let old = SelectObject(self.0, brush.into());
            let pen = SelectObject(self.0, GetStockObject(NULL_PEN));
            let _ = RoundRect(
                self.0,
                x * S,
                y * S,
                (x + w) * S + 1,
                (y + h) * S + 1,
                2 * r * S,
                2 * r * S,
            );
            SelectObject(self.0, pen);
            SelectObject(self.0, old);
            let _ = DeleteObject(brush.into());
        }
    }
    fn path(&self, points: &[(i32, i32)], color: u32, fill: bool) {
        unsafe {
            let pts = points
                .iter()
                .map(|&(x, y)| POINT { x: x * S, y: y * S })
                .collect::<Vec<_>>();
            let pen = CreatePen(PS_SOLID, 5, rgb(color));
            let old = SelectObject(self.0, pen.into());
            if fill {
                let b = CreateSolidBrush(rgb(color));
                let o = SelectObject(self.0, b.into());
                let _ = Polygon(self.0, &pts);
                SelectObject(self.0, o);
                let _ = DeleteObject(b.into());
            } else {
                let _ = Polyline(self.0, &pts);
            }
            SelectObject(self.0, old);
            let _ = DeleteObject(pen.into());
        }
    }
    fn text(&self, x: i32, y: i32, w: i32, size: i32, bold: bool, col: u32, text: &str) {
        unsafe {
            let font = CreateFontW(
                -size * S,
                0,
                0,
                0,
                if bold { 600 } else { 400 },
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                ANTIALIASED_QUALITY,
                0,
                w!("Microsoft YaHei UI"),
            );
            let old = SelectObject(self.0, font.into());
            SetTextColor(self.0, rgb(col));
            let mut rect = RECT {
                left: x * S,
                right: (x + w) * S,
                top: (y - 13) * S,
                bottom: (y + 13) * S,
            };
            DrawTextW(
                self.0,
                &mut text.encode_utf16().collect::<Vec<_>>(),
                &mut rect,
                DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
            );
            SelectObject(self.0, old);
            let _ = DeleteObject(font.into());
        }
    }
    fn paint(&self, s: State) {
        let alert = s.extending || matches!(s.status, "边界无效" | "请回滚少许" | "请手动滚动");
        let tone = if alert {
            0xffc171
        } else if s.paused {
            ACCENT
        } else {
            MINT
        };
        self.rect(0, 0, BAR_W, BAR_H, 14, 0x3c495d);
        self.rect(1, 1, BAR_W - 2, BAR_H - 2, 14, BG);
        self.rect(
            11,
            15,
            14,
            14,
            7,
            if alert {
                0x47382b
            } else if s.paused {
                0x203e60
            } else {
                0x1b453d
            },
        );
        self.rect(15, 19, 6, 6, 3, tone);
        self.text(26, 21, 82, 13, true, tone, s.status);
        self.text(8, 43, 100, 12, false, DIM, &format!("{} px", s.height));
        self.rect(109, 15, 1, 34, 1, 0x313b4b);
        self.rect(118, 13, 68, 38, 11, 0x0b1019);
        for (up, x) in [(true, 136), (false, 168)] {
            let on = up == s.up;
            let col = if on {
                ACCENT
            } else if s.pages > 1 {
                0x434c5a
            } else {
                DIM
            };
            if on {
                self.rect(x - 15, 16, 30, 32, 8, 0x213f60);
            }
            let d = if up { -1 } else { 1 };
            self.path(&[(x, 32 - 7 * d), (x, 32 + 7 * d)], col, false);
            self.path(
                &[(x - 6, 32 + d), (x, 32 + 7 * d), (x + 6, 32 + d)],
                col,
                false,
            );
        }
        for (x, active, title) in [
            (194, false, "单步"),
            (
                256,
                s.extending,
                if s.extending {
                    "放弃"
                } else if s.up {
                    "补顶"
                } else {
                    "补底"
                },
            ),
        ] {
            self.rect(x, 14, 56, 36, 9, if active { 0x463a2b } else { 0x242d3b });
            self.text(x, 32, 56, 13, false, if active { tone } else { INK }, title);
        }
        self.rect(322, 15, 1, 34, 1, 0x313b4b);
        self.text(336, 20, 30, 12, false, DIM, "速度");
        self.text(
            395,
            20,
            66,
            12,
            true,
            ACCENT,
            ["很慢", "慢速", "标准", "快速", "极速"][s.speed as usize],
        );
        self.rect(RAIL, 41, 112, 4, 2, 0x435064);
        let k = 28 * s.speed as i32;
        if k > 0 {
            self.rect(RAIL, 41, k, 4, 2, ACCENT);
        }
        for n in 0..5 {
            self.rect(
                RAIL + n * 28 - 3,
                40,
                6,
                6,
                3,
                if 28 * n <= k { ACCENT } else { 0x68788f },
            );
        }
        self.rect(RAIL + k - 8, 35, 16, 16, 8, 0x203d5b);
        self.rect(RAIL + k - 6, 37, 12, 12, 6, INK);
        self.rect(RAIL + k - 3, 40, 6, 6, 3, 0x4398f7);
        self.rect(467, 15, 1, 34, 1, 0x313b4b);
        let dark = 0x0a2136;
        self.rect(478, 12, 82, 40, 11, ACCENT);
        if s.paused {
            self.path(&[(497, 26), (506, 32), (497, 38)], dark, true);
        } else {
            for x in [496, 503] {
                self.rect(x, 26, 3, 12, 1, dark);
            }
        }
        self.text(
            509,
            32,
            41,
            14,
            true,
            dark,
            if !s.paused {
                "暂停"
            } else if s.pages > 1 {
                "继续"
            } else {
                "开始"
            },
        );
        self.rect(569, 12, 72, 40, 11, 0x1a3936);
        self.path(&[(581, 32), (586, 37), (594, 27)], MINT, false);
        self.text(597, 32, 37, 14, true, MINT, "完成");
        self.path(&[(657, 27), (667, 37)], DIM, false);
        self.path(&[(667, 27), (657, 37)], DIM, false);
    }
}
#[cfg(test)]
pub(super) fn test_points() -> [(i32, Action); 7] {
    [
        (136, Action::Direction),
        (RAIL + 84, Action::Speed(3)),
        (510, Action::Toggle),
        (218, Action::Step),
        (285, Action::Extend),
        (610, Action::Finish),
        (662, Action::Cancel),
    ]
}
#[test]
fn hit_test_and_render() {
    let mut s = State {
        paused: true,
        up: false,
        pages: 1,
        height: 768,
        status: "向下待命",
        speed: 2,
        extending: false,
    };
    for (x, a) in test_points() {
        assert_eq!(s.hit(2 * x, BAR_W * 2), a);
    }
    for n in 0..5 {
        assert_eq!(s.hit(RAIL + n * 28, BAR_W), Action::Speed(n as u8));
    }
    s.pages = 3;
    assert_eq!(s.hit(136, BAR_W), Action::None);
    let Ok(dir) = std::env::var("RC_RENDER") else {
        return;
    };
    unsafe {
        let dc = GetDC(None);
        let mem = CreateCompatibleDC(Some(dc));
        let bmp = CreateCompatibleBitmap(dc, BAR_W, BAR_H);
        let old = SelectObject(mem, bmp.into());
        for (i, st) in [
            State { pages: 1, ..s },
            State {
                paused: false,
                height: 12846,
                status: "滚动中",
                speed: 3,
                ..s
            },
            State {
                height: 22300,
                up: true,
                status: "点击上方边界",
                extending: true,
                speed: 0,
                ..s
            },
        ]
        .into_iter()
        .enumerate()
        {
            render(mem, BAR_W, BAR_H, |c| c.paint(st));
            let mut img = read_surface(
                mem,
                RECT {
                    left: 0,
                    top: 0,
                    right: BAR_W,
                    bottom: BAR_H,
                },
            )
            .unwrap();
            for px in img.pixels_mut() {
                if px.0[..3] == [0, 0, 0] {
                    px.0[3] = 0;
                }
            }
            img.save(format!("{dir}/bar{i}.png")).unwrap();
        }
        SelectObject(mem, old);
        let _ = DeleteObject(bmp.into());
        let _ = DeleteDC(mem);
        ReleaseDC(None, dc);
    }
}
