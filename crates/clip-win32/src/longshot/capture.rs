//! Runs on a dedicated thread. The only scroll input is addressed to the
//! window underneath the selection. Never move the pointer or inject keys.
use super::*;
use std::{
    thread,
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::{COLORREF, HWND, LPARAM, POINT, RECT, WPARAM},
        Graphics::Gdi::*,
        UI::{
            HiDpi::*,
            Input::KeyboardAndMouse::{ReleaseCapture, SetCapture, VK_ESCAPE, VK_RETURN, VK_SPACE},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

fn err(reason: &str) -> Win32Error {
    Win32Error::Image(reason.into())
}
fn frame(r: RECT) -> Result<RgbaImage> {
    unsafe {
        let screen = GetDC(None);
        if screen.is_invalid() {
            return Err(err("无法访问屏幕"));
        }
        let result = read_surface(screen, r);
        ReleaseDC(None, screen);
        result
    }
}
fn read_surface(screen: HDC, r: RECT) -> Result<RgbaImage> {
    let (x, y, w, h) = (r.left, r.top, r.right - r.left, r.bottom - r.top);
    check(w as u32, h as u32)?;
    let mut img = RgbaImage::new(w as u32, h as u32);
    unsafe {
        let mem = CreateCompatibleDC(Some(screen));
        let bmp = CreateCompatibleBitmap(screen, w, h);
        let mut ok = false;
        if !mem.is_invalid() && !bmp.is_invalid() {
            let old = SelectObject(mem, bmp.into());
            let copied = BitBlt(mem, 0, 0, w, h, Some(screen), x, y, SRCCOPY | CAPTUREBLT)
                .or_else(|_| BitBlt(mem, 0, 0, w, h, Some(screen), x, y, SRCCOPY))
                .is_ok();
            SelectObject(mem, old);
            let mut info = BITMAPINFO::default();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };
            ok = copied
                && GetDIBits(
                    mem,
                    bmp,
                    0,
                    h as u32,
                    Some(img.as_mut_ptr().cast()),
                    &mut info,
                    DIB_RGB_COLORS,
                ) == h;
        }
        if !bmp.is_invalid() {
            let _ = DeleteObject(bmp.into());
        }
        if !mem.is_invalid() {
            let _ = DeleteDC(mem);
        }
        if !ok {
            return Err(err("无法读取选区"));
        }
    }
    for px in img.chunks_exact_mut(4) {
        px.swap(0, 2);
        px[3] = 255;
    }
    Ok(img)
}

struct Layer(HWND);
impl Drop for Layer {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyWindow(self.0);
        }
    }
}
impl Layer {
    fn new(r: RECT, mask: bool) -> Result<Self> {
        Self::with_opacity(r, mask, if mask { 90 } else { 255 })
    }
    fn with_opacity(r: RECT, mask: bool, opacity: u8) -> Result<Self> {
        unsafe {
            // STATIC + SS_NOTIFY for hit testing. The mask uses SS_BLACKRECT,
            // the label uses SS_CENTER and SS_CENTERIMAGE.
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_LAYERED,
                w!("STATIC"),
                w!(""),
                WS_POPUP | WINDOW_STYLE(if mask { 0x104 } else { 0x301 }),
                r.left,
                r.top,
                r.right - r.left,
                r.bottom - r.top,
                None,
                None,
                None,
                None,
            )
            .map_err(|e| Win32Error::api("创建截图层", e))?;
            let layer = Self(hwnd);
            SetLayeredWindowAttributes(hwnd, COLORREF(0), opacity, LWA_ALPHA)
                .map_err(|e| Win32Error::api("截图层透明度", e))?;
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            Ok(layer)
        }
    }
    fn cut(&self, b: RECT, r: RECT) -> Result<()> {
        unsafe {
            let outer = CreateRectRgn(0, 0, b.right - b.left, b.bottom - b.top);
            let hole = CreateRectRgn(
                r.left - b.left,
                r.top - b.top,
                r.right - b.left,
                r.bottom - b.top,
            );
            let combined = CombineRgn(Some(outer), Some(outer), Some(hole), RGN_DIFF);
            let _ = DeleteObject(hole.into());
            if combined == RGN_ERROR || SetWindowRgn(self.0, Some(outer), true) == 0 {
                let _ = DeleteObject(outer.into());
                return Err(err("无法创建截图选区"));
            }
        }
        Ok(())
    }
}
fn pointer() -> Result<POINT> {
    let mut p = POINT::default();
    unsafe { GetCursorPos(&mut p) }.map_err(|e| Win32Error::api("鼠标位置", e))?;
    Ok(p)
}
fn rectangle(a: POINT, b: POINT) -> RECT {
    RECT {
        left: a.x.min(b.x),
        top: a.y.min(b.y),
        right: a.x.max(b.x),
        bottom: a.y.max(b.y),
    }
}

#[derive(PartialEq, Debug, Clone, Copy)]
enum Action {
    Reframe,
    Direction,
    Speed(u8),
    Step,
    Extend,
    Edge(i32),
    Lost,
    Click(isize, i32, i32),
    Cancel,
    Finish,
    Toggle,
    Up,
    None,
}
#[cfg(test)]
fn pump() -> Action {
    pump_bar(None)
}
fn pump_bar(toolbar: Option<(HWND, State)>) -> Action {
    pump_ui(toolbar, None)
}
fn pump_ui(toolbar: Option<(HWND, State)>, prompt: Option<(HWND, &str)>) -> Action {
    unsafe {
        let mut m = MSG::default();
        while PeekMessageW(&mut m, None, 0, 0, PM_REMOVE).as_bool() {
            match m.message {
                WM_PAINT
                    if toolbar.is_some_and(|(hwnd, _)| hwnd == m.hwnd)
                        || prompt.is_some_and(|(hwnd, _)| hwnd == m.hwnd) =>
                {
                    let mut ps = PAINTSTRUCT::default();
                    let _ = BeginPaint(m.hwnd, &mut ps);
                    let _ = EndPaint(m.hwnd, &ps);
                    if let Some((hwnd, state)) = toolbar {
                        state.draw(hwnd);
                    } else if let Some((hwnd, label)) = prompt {
                        toolbar::prompt(hwnd, label);
                    }
                }
                WM_QUIT | WM_CLOSE | WM_RBUTTONDOWN => return Action::Cancel,
                WM_KEYDOWN if m.wParam.0 == VK_ESCAPE.0 as usize => return Action::Cancel,
                WM_KEYDOWN if m.wParam.0 == VK_RETURN.0 as usize => return Action::Finish,
                WM_KEYDOWN if m.wParam.0 == VK_SPACE.0 as usize && m.lParam.0 & (1 << 30) == 0 => {
                    return Action::Toggle;
                }
                WM_KEYDOWN
                    if toolbar.is_some() && matches!(m.wParam.0, 0xbb | 0xbd | 0x6b | 0x6d) =>
                {
                    let speed = toolbar.unwrap().1.speed;
                    return Action::Speed(if matches!(m.wParam.0, 0xbb | 0x6b) {
                        (speed + 1).min(4)
                    } else {
                        speed.saturating_sub(1)
                    });
                }
                WM_MOUSEWHEEL if toolbar.is_some_and(|(hwnd, _)| m.hwnd == hwnd) => {
                    let speed = toolbar.unwrap().1.speed;
                    return Action::Speed(if (m.wParam.0 >> 16) as i16 > 0 {
                        (speed + 1).min(4)
                    } else {
                        speed.saturating_sub(1)
                    });
                }
                WM_MOUSEMOVE if toolbar.is_some_and(|(hwnd, _)| m.hwnd == hwnd) => {
                    let (hwnd, state) = toolbar.unwrap();
                    if let Some(speed) = toolbar::drag(hwnd, state, m.lParam.0 as i16 as i32) {
                        return Action::Speed(speed);
                    }
                }
                WM_LBUTTONUP if toolbar.is_some_and(|(hwnd, _)| m.hwnd == hwnd) => {
                    let _ = ReleaseCapture();
                }
                WM_LBUTTONDOWN => {
                    return Action::Click(m.hwnd.0 as isize, m.lParam.0 as i16 as i32, m.pt.y);
                }
                WM_KEYDOWN
                    if (m.wParam.0 == 0x28 || m.wParam.0 == 0x27)
                        && m.lParam.0 & (1 << 30) == 0 =>
                {
                    return Action::Step;
                }
                WM_KEYDOWN if m.wParam.0 == 0x26 && m.lParam.0 & (1 << 30) == 0 => {
                    return Action::Direction;
                }
                WM_LBUTTONUP => return Action::Up,
                _ => {
                    let _ = TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            }
        }
    }
    Action::None
}
mod selection;
fn free_mode() -> bool {
    unsafe { windows::Win32::UI::Input::KeyboardAndMouse::GetKeyState(0x12) < 0 }
}
fn select() -> Result<Option<(RECT, Layer, Layer, selection::Map)>> {
    let bounds = unsafe {
        let x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        RECT {
            left: x,
            top: y,
            right: x + GetSystemMetrics(SM_CXVIRTUALSCREEN),
            bottom: y + GetSystemMetrics(SM_CYVIRTUALSCREEN),
        }
    };
    let p = pointer()?;
    let monitor = unsafe { MonitorFromPoint(p, MONITOR_DEFAULTTONEAREST) };
    let mut mi = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let desk = if unsafe { GetMonitorInfoW(monitor, &mut mi) }.as_bool() {
        mi.rcMonitor
    } else {
        bounds
    };
    let mut map = selection::Map::new(bounds, desk);
    let mask = Layer::new(bounds, true)?;
    // Keep the highlighted hole clickable without sending input to the window below.
    let shield = Layer::with_opacity(bounds, true, 1)?;
    let dpi = monitor_dpi(monitor);
    let pw = 312 * dpi / 96;
    let ph = 44 * dpi / 96;
    let x = (desk.left + desk.right - pw) / 2;
    let tip = Layer::new(
        RECT {
            left: x,
            top: desk.top + 18,
            right: x + pw,
            bottom: desk.top + 18 + ph,
        },
        false,
    )?;
    toolbar::round(tip.0, pw, ph);
    let mut prompt = String::from("智能选区");
    toolbar::prompt(tip.0, &prompt);
    unsafe {
        let _ = SetForegroundWindow(mask.0);
        // Retain the prompt above the dimming layer without moving focus.
        let _ = SetWindowPos(
            tip.0,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
    let cross = unsafe { LoadCursorW(None, IDC_CROSS) }.ok();
    let mut anchor: Option<(POINT, RECT)> = None;
    let mut displayed = None;
    let mut hover: Option<Layer> = None;
    let mut last = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(90) {
        let event = pump_ui(None, Some((tip.0, &prompt)));
        if let Some(cross) = cross {
            unsafe {
                SetCursor(Some(cross));
            }
        }
        let fg = unsafe { GetForegroundWindow() };
        if event == Action::Cancel {
            return Ok(None);
        }
        if (anchor.is_some() || start.elapsed() > Duration::from_secs(3))
            && fg != mask.0
            && fg != tip.0
            && fg != shield.0
            && !hover.as_ref().is_some_and(|v| v.0 == fg)
        {
            return Ok(None);
        }
        let b = pointer()?;
        let free = free_mode();
        if last == Some((b.x, b.y, free)) && event == Action::None {
            thread::sleep(Duration::from_millis(9));
            continue;
        }
        let (a, pane) = anchor.unwrap_or_else(|| {
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let screen = unsafe {
                if GetMonitorInfoW(MonitorFromPoint(b, MONITOR_DEFAULTTONEAREST), &mut info)
                    .as_bool()
                {
                    info.rcMonitor
                } else {
                    desk
                }
            };
            (b, map.suggest(b, screen))
        });
        if matches!(event, Action::Click(..)) {
            anchor = Some((a, pane));
            unsafe {
                let _ = SetForegroundWindow(mask.0);
                SetCapture(mask.0);
                let _ = SetWindowPos(
                    tip.0,
                    Some(HWND_TOPMOST),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
                hover = None;
            }
        }
        let mut r = selection::choose(a, b, pane, free);
        if !free && r != pane && event == Action::Up {
            if (b.x - a.x).abs() >= 80 {
                r = map.sides(r, true, true);
            }
            r = map.snap(r, true, true);
        }
        if r.right > r.left && r.bottom > r.top && displayed != Some(r) {
            displayed = Some(r);
            mask.cut(bounds, r)?;
            if anchor.is_none() {
                hover = selection::outline(r).ok();
                unsafe {
                    let _ = SetWindowPos(
                        tip.0,
                        Some(HWND_TOPMOST),
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            }
            prompt = format!("{} × {}", r.right - r.left, r.bottom - r.top);
            toolbar::prompt(tip.0, &prompt);
        }
        last = Some((b.x, b.y, free));
        if anchor.is_some() && event == Action::Up {
            unsafe {
                let _ = ReleaseCapture();
            }
            if !selection::usable(r) {
                anchor = None;
                last = None;
                displayed = None;
                continue;
            }
            drop(shield);
            check((r.right - r.left) as u32, (r.bottom - r.top) as u32)?;
            let mut monitor_info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let desk = unsafe {
                let monitor = MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST);
                if GetMonitorInfoW(monitor, &mut monitor_info).as_bool() {
                    monitor_info.rcMonitor
                } else {
                    desk
                }
            };
            let bar = bar_rect(r, desk);
            unsafe {
                SetWindowPos(
                    tip.0,
                    Some(HWND_TOPMOST),
                    bar.left,
                    bar.top,
                    bar.right - bar.left,
                    bar.bottom - bar.top,
                    SWP_NOACTIVATE,
                )
                .map_err(|e| Win32Error::api("进度条定位", e))?;
                toolbar::round(tip.0, bar.right - bar.left, bar.bottom - bar.top);
                let _ = SetForegroundWindow(tip.0);
                let _ = windows::Win32::Graphics::Dwm::DwmFlush();
            }
            return Ok(Some((r, mask, tip, map)));
        }
        thread::sleep(Duration::from_millis(9));
    }
    Ok(None)
}

fn wheel(target: HWND, at: POINT, notches: i32) -> Result<()> {
    let pt = (at.x as u16 as usize) | ((at.y as u16 as usize) << 16);
    unsafe {
        PostMessageW(
            Some(target),
            WM_MOUSEWHEEL,
            WPARAM(((-120 * notches) as u16 as usize) << 16),
            LPARAM(pt as isize),
        )
    }
    .map_err(|_| err("目标不接受滚动，请检查窗口权限"))
}

fn stable(a: &[Row], b: &[Row]) -> bool {
    a.len() == b.len() && a.iter().zip(b).filter(|(x, y)| diff(x, y) > 2).count() <= a.len() / 100
}

mod toolbar;
use toolbar::{BAR_H, BAR_W};
const DELAYS: [u64; 5] = [1800, 1150, 740, 380, 105];
fn intersects(a: RECT, b: RECT) -> bool {
    a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
}
fn monitor_dpi(monitor: HMONITOR) -> i32 {
    let (mut x, mut y) = (96, 96);
    if unsafe { GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut x, &mut y) }.is_err() {
        return 96;
    }
    (x as i32).clamp(96, 288)
}
fn bar_rect(r: RECT, desk: RECT) -> RECT {
    let dpi = monitor_dpi(unsafe { MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST) });
    scaled_bar(r, desk, dpi)
}
fn scaled_bar(r: RECT, desk: RECT, dpi: i32) -> RECT {
    let w = (BAR_W * dpi / 96).min(desk.right - desk.left);
    let h = BAR_H * w / BAR_W;
    let x = ((r.left + r.right - w) / 2).clamp(desk.left, desk.right - w);
    let (x, y) = if r.top - desk.top >= h + 6 {
        (x, r.top - h - 5)
    } else if desk.bottom - r.bottom >= h + 6 {
        (x, r.bottom + 5)
    } else if desk.right - r.right >= w + 6 {
        (r.right + 5, desk.top + 12)
    } else if r.left - desk.left >= w + 6 {
        (r.left - w - 5, desk.top + 12)
    } else {
        (x, desk.top + 6)
    };
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct State {
    paused: bool,
    up: bool,
    speed: u8,
    pages: usize,
    height: usize,
    status: &'static str,
    extending: bool,
}
/// Input abstraction also lets tests drive the complete capture loop without
/// a global wheel event, real screen pixels or a visible window.
trait Source {
    fn read(&mut self) -> Result<RgbaImage>;
    fn advance(&mut self, n: i32) -> Result<()>;
    fn poll(&mut self, ms: u64) -> Action;
    fn status(&mut self, state: State);
    fn extra(&mut self, _up: bool, _y: i32) -> Result<RgbaImage> {
        Err(err("请点击选区外的补充边界"))
    }
    fn pointer_row(&self) -> Option<usize> {
        None
    }
    fn review(&self) -> bool {
        false
    }
}
struct Desktop {
    r: RECT,
    at: POINT,
    target: HWND,
    tip: Layer,
    mask: Layer,
    state: Option<State>,
    excluded: bool,
    outline: Option<Layer>,
    guides: Option<selection::Map>,
}
impl Desktop {
    fn adjust(&mut self, side: (i32, i32)) -> Result<Action> {
        let mut bounds = RECT::default();
        unsafe {
            GetWindowRect(self.mask.0, &mut bounds).map_err(|_| err("选区失效"))?;
        }
        unsafe {
            let _ = SetForegroundWindow(self.mask.0);
            SetCapture(self.mask.0);
        }
        self.outline = None;
        unsafe {
            let _ = SetWindowPos(
                self.tip.0,
                Some(HWND_TOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
        let mut r = self.r;
        let mut last = None;
        let result = (|| {
            let start = Instant::now();
            loop {
                let event = pump_bar(self.state.map(|s| (self.tip.0, s)));
                if matches!(event, Action::Lost | Action::Cancel) {
                    return Ok(event);
                }
                let fg = unsafe { GetForegroundWindow() };
                if (fg != self.tip.0 && fg != self.mask.0)
                    || start.elapsed() > Duration::from_secs(90)
                {
                    return Ok(Action::Lost);
                }
                let at = pointer()?;
                if last != Some(at) {
                    r = selection::adjust(self.r, side, at);
                    self.mask.cut(bounds, r)?;
                    last = Some(at);
                }
                if event == Action::Up {
                    break;
                }
                thread::sleep(Duration::from_millis(8));
            }
            Ok(Action::Reframe)
        })();
        unsafe {
            let _ = ReleaseCapture();
        }
        if !matches!(result, Ok(Action::Reframe)) {
            return result;
        }
        if !free_mode()
            && let Some(map) = &self.guides
        {
            r = map.sides(r, side.0 < 0, side.0 > 0);
            r = map.snap(r, side.1 < 0, side.1 > 0);
            self.mask.cut(bounds, r)?;
        }
        let mid = POINT {
            x: (r.left + r.right) / 2,
            y: (r.top + r.bottom) / 2,
        };
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        unsafe {
            if GetMonitorInfoW(MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST), &mut info).as_bool() {
                let b = bar_rect(r, info.rcMonitor);
                SetWindowPos(
                    self.tip.0,
                    Some(HWND_TOPMOST),
                    b.left,
                    b.top,
                    b.right - b.left,
                    b.bottom - b.top,
                    SWP_NOACTIVATE,
                )
                .map_err(|_| err("工具栏定位失败"))?;
                toolbar::round(self.tip.0, b.right - b.left, b.bottom - b.top);
            }
            let _ = SetForegroundWindow(self.tip.0);
            let _ = windows::Win32::Graphics::Dwm::DwmFlush();
            let target = WindowFromPoint(mid);
            if target.is_invalid() || target == self.tip.0 || target == self.mask.0 {
                return Ok(Action::Lost);
            }
            self.r = r;
            self.at = mid;
            self.target = target;
        }
        self.state = None;
        self.outline = selection::outline(r).ok();
        Ok(Action::Reframe)
    }
    fn sample(&self, r: RECT) -> Result<RgbaImage> {
        // Move a floating toolbar outside the selection when taking a frame.
        // This also works on desktops without display-affinity support.
        let mut b = RECT::default();
        unsafe { GetWindowRect(self.tip.0, &mut b) }.map_err(|_| err("无法定位截图工具栏"))?;
        if !intersects(b, r) || self.excluded {
            return frame(r);
        }
        let flags = SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER;
        unsafe {
            SetWindowPos(
                self.tip.0,
                None,
                b.left,
                r.top - (b.bottom - b.top) - 8,
                0,
                0,
                flags,
            )
            .map_err(|_| err("工具栏无法避让"))?;
            let _ = windows::Win32::Graphics::Dwm::DwmFlush();
            let result = frame(r);
            let _ = SetWindowPos(self.tip.0, None, b.left, b.top, 0, 0, flags);
            if let Some(state) = self.state {
                state.draw(self.tip.0);
            }
            result
        }
    }
    fn valid(&self) -> bool {
        unsafe {
            let fg = GetForegroundWindow();
            (fg == self.tip.0
                || fg == self.mask.0
                || self.outline.as_ref().is_some_and(|v| v.0 == fg))
                && WindowFromPoint(self.at) == self.target
        }
    }
}
impl Source for Desktop {
    fn read(&mut self) -> Result<RgbaImage> {
        if !self.valid() {
            return Err(err("目标窗口已变化，截图已停止"));
        }
        self.sample(self.r)
    }
    fn advance(&mut self, n: i32) -> Result<()> {
        if !self.valid() {
            return Err(err("滚动窗口已变化"));
        }
        wheel(self.target, self.at, n)
    }
    fn poll(&mut self, ms: u64) -> Action {
        let until = Instant::now() + Duration::from_millis(ms);
        loop {
            match pump_bar(self.state.map(|state| (self.tip.0, state))) {
                Action::Click(hwnd, x, _) if hwnd == self.tip.0.0 as isize => {
                    if let Some(state) = self.state {
                        let mut b = RECT::default();
                        if unsafe { GetClientRect(self.tip.0, &mut b) }.is_ok() {
                            let a = state.hit(x, b.right);
                            if matches!(a, Action::Speed(_)) {
                                unsafe {
                                    SetCapture(self.tip.0);
                                }
                            }
                            if a != Action::None {
                                return a;
                            }
                        }
                    }
                }
                Action::Click(_, _, y) if self.state.is_some_and(|s| s.extending) => {
                    return Action::Edge(y);
                }
                Action::Click(..) if self.outline.is_some() => {
                    let Ok(pos) = pointer() else {
                        return Action::Lost;
                    };
                    let side = selection::edges(self.r, pos);
                    if side != (0, 0) {
                        return self.adjust(side).unwrap_or(Action::Lost);
                    }
                }
                Action::Click(..) => return Action::Toggle,
                Action::Up | Action::None => {}
                a => return a,
            }
            if self.outline.is_some()
                && let Ok(pos) = pointer()
            {
                let side = selection::edges(self.r, pos);
                let cursor = match side {
                    (0, 0) => None,
                    (0, _) => Some(IDC_SIZENS),
                    (_, 0) => Some(IDC_SIZEWE),
                    (x, y) if x == y => Some(IDC_SIZENWSE),
                    _ => Some(IDC_SIZENESW),
                };
                if let Some(id) = cursor
                    && let Ok(c) = unsafe { LoadCursorW(None, id) }
                {
                    unsafe {
                        SetCursor(Some(c));
                    }
                }
            }
            if !self.valid() {
                return Action::Lost;
            }
            if Instant::now() >= until {
                return Action::None;
            }
            thread::sleep(Duration::from_millis(8));
        }
    }
    fn status(&mut self, state: State) {
        if !state.paused
            || state.extending
            || state.pages > 1
            || state.status == "单步"
            || state.status == "正在收尾"
        {
            self.outline = None;
            self.guides = None;
        }
        if self.state != Some(state) {
            if self
                .state
                .is_some_and(|old| old.extending != state.extending)
            {
                let r = self.r;
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                unsafe {
                    if GetMonitorInfoW(MonitorFromRect(&r, MONITOR_DEFAULTTONEAREST), &mut mi)
                        .as_bool()
                    {
                        let desk = mi.rcMonitor;
                        let mut bar = bar_rect(r, desk);
                        if state.extending {
                            // Uncover the entire edge being extended, including the last line.
                            bar.top = if state.up {
                                desk.bottom - (bar.bottom - bar.top) - 4
                            } else {
                                desk.top + 4
                            };
                        }
                        let _ = SetWindowPos(
                            self.tip.0,
                            Some(HWND_TOPMOST),
                            bar.left,
                            bar.top,
                            0,
                            0,
                            SWP_NOACTIVATE | SWP_NOSIZE,
                        );
                    }
                }
            }
            self.state = Some(state);
            state.draw(self.tip.0);
        }
    }
    fn pointer_row(&self) -> Option<usize> {
        let p = pointer().ok()?;
        ((self.r.left..self.r.right).contains(&p.x) && (self.r.top..self.r.bottom).contains(&p.y))
            .then_some((p.y - self.r.top) as usize)
    }
    fn review(&self) -> bool {
        true
    }
    fn extra(&mut self, up: bool, y: i32) -> Result<RgbaImage> {
        if !self.valid() {
            return Err(err("目标已变化"));
        }
        let r = self.r;
        let extra = if up && y < r.top {
            RECT {
                top: y,
                bottom: r.top,
                ..r
            }
        } else if !up && y >= r.bottom {
            RECT {
                top: r.bottom,
                bottom: y + 1,
                ..r
            }
        } else {
            return Err(err("请点击选区外的补充边界"));
        };
        let mut bounds = RECT::default();
        unsafe { GetWindowRect(self.mask.0, &mut bounds) }.map_err(|_| err("无法读取选区"))?;
        let extended = RECT {
            top: r.top.min(extra.top),
            bottom: r.bottom.max(extra.bottom),
            ..r
        };
        self.mask.cut(bounds, extended)?;
        unsafe {
            let _ = windows::Win32::Graphics::Dwm::DwmFlush();
        }
        let image = self.sample(extra);
        self.mask.cut(bounds, r)?;
        image
    }
}

// A capture has one origin and one direction. For upward capture the working
// buffer is vertically inverted, so every seam is still an append.
fn orient(frame: &mut RgbaImage, up: bool) {
    if up {
        imageops::flip_vertical_in_place(frame);
    }
}

#[cfg(test)]
fn run_mode(src: &mut impl Source, paused: bool) -> Result<Option<Output>> {
    run_speed(src, paused, &mut 2)
}

fn run_speed(src: &mut impl Source, paused: bool, speed: &mut u8) -> Result<Option<Output>> {
    let mut out = Strip::new(src.read()?);
    let mut state = State {
        paused,
        up: false,
        speed: (*speed).min(4),
        pages: 1,
        height: out.height(),
        status: "向下待命",
        extending: false,
    };
    let mut step = 1;
    let mut unchanged = 0;
    let mut note = "已完成";
    let mut pending = None;
    let mut idle = 0;
    let mut monitor_manual = paused;
    'capture: loop {
        state.pages = out.pages;
        state.height = out.height();
        src.status(state);
        let delay = if state.paused {
            260
        } else {
            DELAYS[state.speed as usize]
        };
        let event = pending.take().unwrap_or_else(|| src.poll(delay));
        let mut once = false;
        let mut finish = false;
        match event {
            Action::Cancel => return Ok(None),
            Action::Lost => {
                note = "窗口已切换";
                break;
            }
            Action::Reframe if out.pages == 1 && state.paused => {
                let mut f = src.read()?;
                orient(&mut f, state.up);
                out = Strip::new(f);
                unchanged = 0;
                idle = 0;
                continue;
            }
            Action::Finish => finish = true,
            Action::Speed(level) => {
                state.speed = level.min(4);
                *speed = state.speed;
                continue;
            }
            Action::Toggle => {
                state.extending = false;
                state.paused = !state.paused;
                unchanged = 0;
                state.status = if state.paused {
                    "已暂停"
                } else {
                    "滚动中"
                };
                continue;
            }
            Action::Direction => {
                if out.pages == 1 {
                    state.up = !state.up;
                    out.prev.reverse();
                    let mut img = RgbaImage::from_raw(
                        out.width,
                        out.height() as u32,
                        std::mem::take(&mut out.data),
                    )
                    .unwrap();
                    imageops::flip_vertical_in_place(&mut img);
                    out.data = img.into_raw();
                    state.paused = true;
                    state.extending = false;
                    state.status = if state.up {
                        "向上待命"
                    } else {
                        "向下待命"
                    };
                    unchanged = 0;
                }
                continue;
            }
            Action::Step => {
                once = true;
                state.paused = true;
                state.extending = false;
                state.status = "单步";
                src.status(state);
            }
            Action::Extend => {
                state.paused = true;
                state.extending = !state.extending;
                state.status = if !state.extending {
                    "已暂停"
                } else if state.up {
                    "点击上方边界"
                } else {
                    "点击下方边界"
                };
                continue;
            }
            Action::Edge(y) if state.extending => match src.extra(state.up, y) {
                Ok(mut extra)
                    if extra.width() == out.width
                        && check(out.width, out.height() as u32 + extra.height()).is_ok() =>
                {
                    orient(&mut extra, state.up);
                    out.data.extend_from_slice(extra.as_raw());
                    note = if state.up { "已补顶" } else { "已补底" };
                    break;
                }
                _ => {
                    state.status = "边界无效";
                    continue;
                }
            },
            _ => {}
        }
        if finish {
            state.status = "正在收尾";
            src.status(state);
        }
        if event != Action::None {
            idle = 0;
        }
        if state.paused && !once && !finish {
            idle += 1;
            if idle > 1150 {
                note = "已保留暂停内容";
                break;
            }
            if state.extending || !monitor_manual {
                continue;
            }
            // Manual scroll is allowed while paused. Observe only settled motion.
            let Ok(mut f) = src.read() else {
                note = "取图中断";
                break;
            };
            orient(&mut f, state.up);
            if stable(&signatures(&f), &out.prev) {
                continue;
            }
        }
        if !finish && (once || !state.paused) {
            let n = if once { 1 } else { step };
            if src.advance(if state.up { -n } else { n }).is_err() {
                monitor_manual = true;
                state.paused = true;
                state.status = "请手动滚动";
                continue;
            }
        }
        // No more wheel events after a pause or finish, even when it arrived
        // mid-step. Wait for the in-flight motion and include its final pixels.
        let mut prior = None;
        let mut settled = None;
        let mut quiet = 0;
        for i in 0..18 {
            match src.poll(if i == 0 { 110 } else { 58 }) {
                Action::Cancel => return Ok(None),
                Action::Lost => {
                    note = "窗口已切换";
                    break 'capture;
                }
                Action::Finish => {
                    finish = true;
                    quiet = 0;
                    state.status = "正在收尾";
                    src.status(state);
                }
                Action::Toggle if !finish => {
                    state.paused = !state.paused;
                    state.status = if state.paused {
                        "已暂停"
                    } else {
                        "滚动中"
                    };
                    src.status(state);
                }
                Action::Speed(level) => {
                    state.speed = level.min(4);
                    *speed = state.speed;
                    src.status(state);
                }
                a if !finish && a != Action::None => pending = Some(a),
                _ => {}
            }
            let Ok(mut f) = src.read() else {
                note = "取图中断";
                break 'capture;
            };
            orient(&mut f, state.up);
            let sig = signatures(&f);
            quiet = if prior.as_ref().is_some_and(|p: &Vec<Row>| stable(p, &sig)) {
                quiet + 1
            } else {
                0
            };
            let enough =
                quiet >= (if finish { 3 } else { 2 }) && (i >= 5 || !stable(&out.prev, &sig));
            prior = Some(sig);
            settled = Some(f);
            if enough {
                break;
            }
        }
        let Some(f) = settled else { break };
        out.pointer_row = src.pointer_row().map(|row| {
            if state.up {
                (f.height() as usize - 1).saturating_sub(row)
            } else {
                row
            }
        });
        match out.append(&f, true, true, 0) {
            Ok(Match::Same) => {
                if !state.paused || once {
                    unchanged += 1;
                    if unchanged >= 3 || once {
                        note = if out.pages == 1 {
                            "未检测到滚动"
                        } else if state.up {
                            "已到顶部"
                        } else {
                            "已到末尾"
                        };
                        if !src.review() {
                            break;
                        }
                        monitor_manual = out.pages == 1;
                        state.status = if monitor_manual {
                            "请手动滚动"
                        } else {
                            note
                        };
                        state.paused = true;
                    }
                }
            }
            Ok(Match::Seam { shift, .. }) => {
                unchanged = 0;
                idle = 0;
                monitor_manual = true;
                let prev_step = if once || state.paused { 1 } else { step };
                let percent = 30;
                step = ((out.prev.len() * percent * prev_step as usize) / (100 * shift)).clamp(1, 3)
                    as i32;
                state.status = if state.paused {
                    "已暂停"
                } else {
                    "滚动中"
                };
                note = "已完成";
            }
            Ok(Match::Uncertain) => {
                note = "接缝不确定，保留已截部分";
                if !src.review() {
                    break;
                }
                monitor_manual = true;
                state.status = "请回滚少许";
                state.paused = true;
            }
            Err(_) => {
                note = "已达尺寸上限";
                break;
            }
        }
        if finish {
            break;
        }
    }
    if state.up {
        let mut img = RgbaImage::from_raw(out.width, out.height() as u32, out.data)
            .ok_or_else(|| err("截图尺寸无效"))?;
        imageops::flip_vertical_in_place(&mut img);
        finish(img, out.joins, out.pages, note).map(Some)
    } else {
        out.finish(note).map(Some)
    }
}

pub fn capture_scroll(speed: &mut u8) -> Result<Option<Output>> {
    let old = unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let result = (|| {
        let Some((r, mask, tip, map)) = select()? else {
            return Ok(None);
        };
        let at = POINT {
            x: (r.left + r.right) / 2,
            y: (r.top + r.bottom) / 2,
        };
        let target = unsafe { WindowFromPoint(at) };
        if target.is_invalid() || target == mask.0 || target == tip.0 {
            return Err(err("未找到滚动窗口"));
        }
        let _ = unsafe { windows::Win32::Graphics::Dwm::DwmFlush() };
        let mut desktop = Desktop {
            r,
            at,
            target,
            outline: selection::outline(r).ok(),
            guides: Some(map),
            excluded: unsafe { SetWindowDisplayAffinity(tip.0, WDA_EXCLUDEFROMCAPTURE).is_ok() },
            tip,
            mask,
            state: None,
        };
        run_speed(&mut desktop, true, speed)
    })();
    unsafe {
        SetThreadDpiAwarenessContext(old);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::super::tests::scene;
    use super::*;
    struct Page {
        doc: RgbaImage,
        y: u32,
        cancel: bool,
    }
    impl Source for Page {
        fn read(&mut self) -> Result<RgbaImage> {
            let mut img = RgbaImage::new(180, 360);
            imageops::replace(
                &mut img,
                &imageops::crop_imm(&self.doc, 0, self.y, 180, 300).to_image(),
                0,
                35,
            );
            Ok(img)
        }
        fn advance(&mut self, n: i32) -> Result<()> {
            self.y = (self.y + n as u32 * 49).min(self.doc.height() - 300);
            Ok(())
        }
        fn poll(&mut self, _: u64) -> Action {
            if self.cancel {
                Action::Cancel
            } else {
                Action::None
            }
        }
        fn status(&mut self, _: State) {}
    }
    #[test]
    fn scroll_with_fixed_header_footer_and_short_final_step() {
        let mut page = Page {
            doc: scene(180, 1555),
            y: 0,
            cancel: false,
        };
        let out = run_mode(&mut page, false).unwrap().unwrap();
        assert_eq!(out.note, "已到末尾");
        assert_eq!(out.height, 1615);
        let mut expected = RgbaImage::new(180, 1615);
        imageops::replace(&mut expected, &page.doc, 0, 35);
        assert_eq!(
            dib::decode_png_to_rgba(&out.png).unwrap().0,
            *expected.as_raw()
        );
        page.cancel = true;
        assert!(run_mode(&mut page, false).unwrap().is_none());
    }
    struct Script {
        doc: RgbaImage,
        y: i32,
        moves: Vec<i32>,
        events: std::collections::VecDeque<Action>,
        delayed: usize,
        reads: usize,
        waits: Vec<u64>,
        status: Option<State>,
    }
    impl Script {
        fn new(y: i32, events: &[Action]) -> Self {
            Self {
                doc: scene(140, 620),
                y,
                moves: vec![],
                events: events.iter().copied().collect(),
                delayed: 0,
                reads: 0,
                waits: vec![],
                status: None,
            }
        }
    }
    impl Source for Script {
        fn read(&mut self) -> Result<RgbaImage> {
            self.reads += 1;
            if self.delayed != 0 && !self.moves.is_empty() {
                self.delayed -= 1;
                if self.delayed == 0 {
                    self.y += 63;
                }
            }
            Ok(imageops::crop_imm(&self.doc, 0, self.y as u32, 140, 200).to_image())
        }
        fn advance(&mut self, n: i32) -> Result<()> {
            self.moves.push(n);
            if self.delayed == 0 {
                self.y = (self.y + n * 63).clamp(0, 420);
            }
            Ok(())
        }
        fn poll(&mut self, ms: u64) -> Action {
            self.waits.push(ms);
            self.events.pop_front().unwrap_or(Action::None)
        }
        fn status(&mut self, state: State) {
            self.status = Some(state);
        }
        fn extra(&mut self, up: bool, y: i32) -> Result<RgbaImage> {
            let at = if up { self.y - y } else { self.y + 200 };
            Ok(imageops::crop_imm(&self.doc, 0, at as u32, 140, y as u32).to_image())
        }
    }
    fn assert_slice(s: &Script, o: Output, y: u32, h: u32) {
        assert_eq!(o.height, h);
        assert!(
            dib::decode_png_to_rgba(&o.png).unwrap().0
                == *imageops::crop_imm(&s.doc, 0, y, 140, h).to_image().as_raw()
        );
    }
    #[test]
    fn starts_still_then_steps_up_and_preserves_reading_order() {
        let mut s = Script::new(
            142,
            &[
                Action::None,
                Action::Direction,
                Action::Step,
                Action::None,
                Action::None,
                Action::None,
                Action::Finish,
            ],
        );
        let o = run_mode(&mut s, true).unwrap().unwrap();
        assert_eq!(s.moves, [-1]);
        assert_slice(&s, o, 79, 263);
    }
    #[test]
    fn finish_during_motion_waits_for_last_frame_and_stops_wheel() {
        let mut s = Script::new(0, &[Action::Toggle, Action::None, Action::Finish]);
        s.delayed = 4;
        let o = run_mode(&mut s, true).unwrap().unwrap();
        assert_eq!(s.moves, [1]);
        assert!(s.waits.contains(&740));
        assert_slice(&s, o, 0, 263);
    }
    #[test]
    fn resize_replaces_the_first_frame_before_scrolling() {
        struct Changing(Script);
        impl Source for Changing {
            fn read(&mut self) -> Result<RgbaImage> {
                if self.0.waits.is_empty() {
                    Ok(RgbaImage::new(224, 194))
                } else {
                    self.0.read()
                }
            }
            fn advance(&mut self, n: i32) -> Result<()> {
                self.0.advance(n)
            }
            fn status(&mut self, s: State) {
                self.0.status(s);
            }
            fn poll(&mut self, ms: u64) -> Action {
                self.0.poll(ms)
            }
        }
        let mut s = Changing(Script::new(
            0,
            &[Action::Reframe, Action::Step, Action::Finish],
        ));
        let out = run_mode(&mut s, true).unwrap().unwrap();
        assert_eq!(out.width, 140);
        assert_slice(&s.0, out, 0, 263);
    }
    #[test]
    fn first_manual_move_before_start_is_captured() {
        struct Manual(Script);
        impl Source for Manual {
            fn read(&mut self) -> Result<RgbaImage> {
                self.0.read()
            }
            fn advance(&mut self, _: i32) -> Result<()> {
                panic!("unexpected wheel")
            }
            fn status(&mut self, state: State) {
                self.0.status(state);
            }
            fn poll(&mut self, ms: u64) -> Action {
                if self.0.waits.is_empty() {
                    self.0.y += 63;
                }
                if self
                    .0
                    .status
                    .is_some_and(|s| s.pages == 2 && s.status == "已暂停")
                {
                    return Action::Finish;
                }
                self.0.poll(ms)
            }
        }
        let mut s = Manual(Script::new(0, &[]));
        let o = run_mode(&mut s, true).unwrap().unwrap();
        assert_eq!(s.0.status.unwrap().pages, 2);
        assert_slice(&s.0, o, 0, 263);
    }
    #[test]
    fn speed_is_live_and_retained_on_cancel() {
        for level in 0..5 {
            let mut s = Script::new(
                0,
                &[
                    Action::Speed(level),
                    Action::Toggle,
                    Action::None,
                    Action::Speed(3),
                    Action::Cancel,
                ],
            );
            let mut speed = 2;
            assert!(run_speed(&mut s, true, &mut speed).unwrap().is_none());
            assert!(s.waits.contains(&DELAYS[level as usize]));
            assert_eq!(speed, 3);
            assert_eq!(s.moves, [1]);
        }
    }
    #[test]
    fn pause_during_fast_scroll_and_extend_only_requested_rows() {
        let mut s = Script::new(
            0,
            &[
                Action::Speed(4),
                Action::Toggle,
                Action::None,
                Action::Toggle,
                Action::None,
                Action::None,
                Action::Extend,
                Action::Edge(30),
            ],
        );
        let o = run_mode(&mut s, true).unwrap().unwrap();
        assert_eq!(s.moves, [1]);
        assert!(s.waits.contains(&105));
        assert_slice(&s, o, 0, 293);
        let mut s = Script::new(130, &[Action::Direction, Action::Extend, Action::Edge(24)]);
        let o = run_mode(&mut s, true).unwrap().unwrap();
        assert!(s.moves.is_empty());
        assert_slice(&s, o, 106, 224);
    }
    #[test]
    fn bar_is_visible_on_full_height_and_negative_coordinates() {
        let desk = RECT {
            left: -1920,
            top: 0,
            right: 0,
            bottom: 1080,
        };
        for dpi in [96, 120, 144, 192, 288] {
            let r = scaled_bar(desk, desk, dpi);
            assert!(r.left >= desk.left && r.right <= desk.right);
            assert_eq!(r.bottom - r.top, BAR_H * (r.right - r.left) / BAR_W);
        }
        let b = scaled_bar(desk, desk, 96);
        assert!(
            b.left >= desk.left && b.right <= desk.right && b.top >= 0 && b.bottom <= desk.bottom
        );
        let side = RECT {
            right: -900,
            ..desk
        };
        assert!(!intersects(scaled_bar(side, desk, 96), side));
    }
    #[test]
    fn long_session_does_not_stop_at_150_frames() {
        struct SmallStep(Page);
        impl Source for SmallStep {
            fn read(&mut self) -> Result<RgbaImage> {
                self.0.read()
            }
            fn advance(&mut self, _: i32) -> Result<()> {
                self.0.y = (self.0.y + 9).min(1417);
                Ok(())
            }
            fn poll(&mut self, _: u64) -> Action {
                Action::None
            }
            fn status(&mut self, _: State) {}
        }
        let mut src = SmallStep(Page {
            doc: scene(180, 1717),
            y: 0,
            cancel: false,
        });
        let o = run_mode(&mut src, false).unwrap().unwrap();
        assert!(o.pages > 150);
        assert_eq!(o.height, 1777);
        assert_eq!(o.note, "已到末尾");
    }
    #[test]
    fn review_at_bottom_allows_extra_rows_without_another_wheel() {
        struct Review(Script, usize);
        impl Source for Review {
            fn read(&mut self) -> Result<RgbaImage> {
                self.0.read()
            }
            fn poll(&mut self, _: u64) -> Action {
                if self.0.status.unwrap().paused {
                    self.1 += 1;
                    return match self.1 {
                        1 => Action::Extend,
                        2 => Action::Edge(15),
                        _ => Action::Finish,
                    };
                }
                Action::None
            }
            fn status(&mut self, s: State) {
                self.0.status(s);
            }
            fn advance(&mut self, n: i32) -> Result<()> {
                self.0.moves.push(n);
                self.0.y = (self.0.y + 51).min(400);
                Ok(())
            }
            fn extra(&mut self, up: bool, y: i32) -> Result<RgbaImage> {
                self.0.extra(up, y)
            }
            fn review(&self) -> bool {
                true
            }
        }
        let mut source = Review(Script::new(0, &[]), 0);
        let out = run_mode(&mut source, false).unwrap().unwrap();
        assert_eq!(source.1, 2);
        assert_eq!(source.0.moves.len(), 11);
        assert_slice(&source.0, out, 0, 615);
    }
    struct NativePage {
        target: HWND,
        at: POINT,
        dc: HDC,
        y: i32,
    }
    impl Source for NativePage {
        fn read(&mut self) -> Result<RgbaImage> {
            read_surface(
                self.dc,
                RECT {
                    left: 0,
                    top: self.y,
                    right: 160,
                    bottom: self.y + 180,
                },
            )
        }
        fn advance(&mut self, n: i32) -> Result<()> {
            wheel(self.target, self.at, n)?;
            let mut msg = MSG::default();
            assert!(
                unsafe {
                    PeekMessageW(
                        &mut msg,
                        Some(self.target),
                        WM_MOUSEWHEEL,
                        WM_MOUSEWHEEL,
                        PM_REMOVE,
                    )
                }
                .as_bool()
            );
            self.y = (self.y - ((msg.wParam.0 >> 16) as i16 as i32 / 120) * 41).min(220);
            Ok(())
        }
        fn poll(&mut self, _: u64) -> Action {
            Action::None
        }
        fn status(&mut self, _: State) {}
    }

    #[test]
    #[ignore = "run on a RustClip private Windows desktop only"]
    fn private_native_layer_and_directed_wheel() {
        let desktop = std::env::var("RUSTCLIP_TEST_STATION").unwrap();
        assert!(desktop.starts_with("RustClipTest"));
        let rect = RECT {
            left: 30,
            top: 30,
            right: 390,
            bottom: 390,
        };
        let target = Layer::new(rect, false).unwrap();

        let mask = Layer::new(rect, true).unwrap();
        mask.cut(
            rect,
            RECT {
                left: 50,
                top: 50,
                right: 350,
                bottom: 350,
            },
        )
        .unwrap();
        let bar = Layer::new(
            RECT {
                left: 10,
                top: 410,
                right: 10 + BAR_W,
                bottom: 410 + BAR_H,
            },
            false,
        )
        .unwrap();
        let state = State {
            paused: true,
            up: false,
            speed: 2,
            pages: 1,
            height: 300,
            status: "向下待命",
            extending: false,
        };
        state.draw(bar.0);
        for (x, expected) in toolbar::test_points() {
            unsafe {
                PostMessageW(
                    Some(bar.0),
                    WM_LBUTTONDOWN,
                    WPARAM(1),
                    LPARAM((20 << 16) | x as isize),
                )
                .unwrap();
            }
            let Action::Click(hwnd, hit, _) = pump_bar(Some((bar.0, state))) else {
                panic!("missing button input")
            };
            assert_eq!(hwnd, bar.0.0 as isize);
            assert_eq!(state.hit(hit, BAR_W), expected);
        }
        unsafe {
            SetCapture(bar.0);
            assert_eq!(toolbar::drag(bar.0, state, 450), Some(4));
            assert_eq!(toolbar::drag(bar.0, state, -50), Some(0));
            let _ = ReleaseCapture();
            assert_eq!(toolbar::drag(bar.0, state, 450), None);
        }
        let pt = POINT { x: 120, y: 120 };
        let area = RECT {
            left: 50,
            top: 50,
            right: 350,
            bottom: 350,
        };
        let shield = Layer::with_opacity(rect, true, 1).unwrap();
        unsafe {
            assert_eq!(WindowFromPoint(pt), shield.0);
        }
        drop(shield);
        let handles = selection::outline(area).unwrap();
        let _ = pump();
        unsafe {
            assert_eq!(WindowFromPoint(pt), target.0);
            assert_eq!(WindowFromPoint(POINT { x: 48, y: 100 }), handles.0);
            assert_eq!(WindowFromPoint(POINT { x: 200, y: 354 }), handles.0);
            assert_eq!(WindowFromPoint(POINT { x: 52, y: 52 }), target.0);
        }
        drop(handles);
        let _ = pump();
        unsafe {
            assert_eq!(WindowFromPoint(pt), target.0);
            wheel(target.0, pt, 2).unwrap();
            let mut msg = MSG::default();
            assert!(
                PeekMessageW(
                    &mut msg,
                    Some(target.0),
                    WM_MOUSEWHEEL,
                    WM_MOUSEWHEEL,
                    PM_REMOVE
                )
                .as_bool()
            );
            assert_eq!((msg.wParam.0 >> 16) as i16, -240);
        }
        // An inactive desktop cannot provide a composited display DC. Exercise
        // exactly the same copy and conversion against a known GDI surface.
        unsafe {
            let dc = GetDC(None);
            let source = CreateCompatibleDC(Some(dc));
            let bitmap = CreateCompatibleBitmap(dc, 400, 400);
            let old = SelectObject(source, bitmap.into());
            let brush = CreateSolidBrush(COLORREF(0x004488cc));
            assert_ne!(FillRect(source, &rect, brush), 0);
            let page = read_surface(source, rect).unwrap();
            assert_eq!(page.dimensions(), (360, 360));
            assert_eq!(*page.get_pixel(5, 5), Rgba([204, 136, 68, 255]));
            for y in 0..400 {
                let color = COLORREF((y as u32).wrapping_mul(0x2169a7) & 0x00ffffff);
                let stripe = CreateSolidBrush(color);
                FillRect(
                    source,
                    &RECT {
                        left: 0,
                        right: 160,
                        top: y,
                        bottom: y + 1,
                    },
                    stripe,
                );
                let _ = DeleteObject(stripe.into());
            }
            let expected = read_surface(
                source,
                RECT {
                    left: 0,
                    top: 0,
                    right: 160,
                    bottom: 400,
                },
            )
            .unwrap();
            let mut viewport = NativePage {
                target: target.0,
                at: pt,
                dc: source,
                y: 0,
            };
            let output = run_mode(&mut viewport, false).unwrap().unwrap();
            assert_eq!(output.note, "已到末尾");
            assert_eq!(output.height, 400);
            assert_eq!(
                dib::decode_png_to_rgba(&output.png).unwrap().0,
                *expected.as_raw()
            );
            SelectObject(source, old);
            let _ = DeleteObject(brush.into());
            let _ = DeleteObject(bitmap.into());
            let _ = DeleteDC(source);
            ReleaseDC(None, dc);
        }
    }
}

#[cfg(test)]
mod samples;
