use gpui::{
    CursorStyle, Div, ElementId, FontWeight, Rgba, Role, SharedString, Stateful, Svg, div,
    prelude::*, px, svg,
};

pub(in crate::popup) fn row(gap: f32) -> Div { div().flex().flex_row().items_center().gap(px(gap)) }
pub(in crate::popup) fn row_between(gap: f32) -> Div { row(gap).w_full().justify_between() }
pub(in crate::popup) fn col(gap: f32) -> Div { div().flex().flex_col().gap(px(gap)) }
pub(in crate::popup) fn col_full(gap: f32) -> Div { col(gap).w_full() }

/// Always sets `.text_color` directly on `svg()` because GPUI does not inherit it.
pub(in crate::popup) fn ico(path: &'static str, sz: f32, color: Rgba) -> Svg {
    svg().path(path).size(px(sz)).text_color(color)
}

pub(in crate::popup) fn txt(s: impl Into<SharedString>, sz: f32, color: Rgba) -> Div {
    div().text_size(px(sz)).text_color(color).child(s.into())
}

pub(in crate::popup) fn txt_w(s: impl Into<SharedString>, sz: f32, w: FontWeight, color: Rgba) -> Div {
    txt(s, sz, color).font_weight(w)
}

pub(in crate::popup) fn mono(s: impl Into<SharedString>, sz: f32, color: Rgba) -> Div {
    txt(s, sz, color).font_family("Consolas")
}

pub(in crate::popup) fn trunc_txt(s: impl Into<SharedString>, sz: f32, color: Rgba) -> Div {
    txt(s, sz, color).flex_1().min_w_0().whitespace_nowrap().overflow_hidden()
}

pub(in crate::popup) fn pill(s: impl Into<SharedString>, bg: Rgba, fg: Rgba) -> Div {
    div().px(px(6.0)).py(px(1.5)).rounded(px(5.0)).bg(bg).text_size(px(9.5))
        .font_weight(FontWeight::MEDIUM).text_color(fg).child(s.into())
}

pub(in crate::popup) fn surface(bg: Rgba, border: Rgba, radius: f32) -> Div {
    div().rounded(px(radius)).bg(bg).border_1().border_color(border)
}

pub(in crate::popup) fn card(bg: Rgba, border: Rgba, pad: f32, radius: f32) -> Div {
    surface(bg, border, radius).w_full().p(px(pad))
}

pub(in crate::popup) fn btn(
    id: impl Into<ElementId>,
    h: f32,
    px_pad: f32,
    bg: Rgba,
    hover: Rgba,
    border: Rgba,
    fg: Rgba,
) -> Stateful<Div> {
    div().id(id).cursor(CursorStyle::PointingHand).h(px(h)).px(px(px_pad)).rounded(px(6.0))
        .bg(bg).border_1().border_color(border).hover(move |s| s.bg(hover))
        .flex().items_center().justify_center().gap(px(4.0)).text_size(px(10.5)).text_color(fg)
}

pub(in crate::popup) fn role_btn(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div().id(id).role(Role::Button).aria_label(label.into()).cursor(CursorStyle::PointingHand)
        .flex().items_center().justify_center()
}

pub(in crate::popup) fn chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    bg: Rgba,
    hover: Rgba,
    border: Rgba,
    fg: Rgba,
) -> Stateful<Div> {
    let label = label.into();
    role_btn(id, label.clone()).px(px(7.5)).py(px(3.0)).rounded(px(6.0))
        .bg(bg).border_1().border_color(border).hover(move |s| s.bg(hover))
        .gap(px(4.0)).text_size(px(10.5)).text_color(fg).child(label)
}

pub(in crate::popup) fn ico_chip(
    id: impl Into<ElementId>,
    icon: &'static str,
    icon_sz: f32,
    label: impl Into<SharedString>,
    bg: Rgba,
    hover: Rgba,
    border: Rgba,
    fg: Rgba,
) -> Stateful<Div> {
    let label = label.into();
    role_btn(id, label.clone()).px(px(7.0)).py(px(3.0)).rounded(px(6.0))
        .bg(bg).border_1().border_color(border).hover(move |s| s.bg(hover))
        .gap(px(4.0)).text_size(px(10.5)).text_color(fg)
        .child(ico(icon, icon_sz, fg)).child(label)
}

pub(in crate::popup) fn icon_btn(
    id: impl Into<ElementId>,
    sz: f32,
    icon: &'static str,
    icon_sz: f32,
    fg: Rgba,
    hover_bg: Rgba,
) -> Stateful<Div> {
    div().id(id).cursor(CursorStyle::PointingHand).size(px(sz)).rounded(px(6.0))
        .flex().items_center().justify_center().hover(move |s| s.bg(hover_bg))
        .child(ico(icon, icon_sz, fg))
}

pub(in crate::popup) fn notice(
    bg: Rgba,
    border: Rgba,
    fg: Rgba,
    s: impl Into<SharedString>,
) -> Div {
    surface(bg, border, 7.0).w_full().px(px(8.5)).py(px(5.0))
        .text_size(px(10.0)).text_color(fg).child(s.into())
}

pub(in crate::popup) fn badge_overlay(bg: u32, fg: u32, sz: f32, text: impl Into<SharedString>) -> Div {
    div().rounded(px(5.0)).px(px(7.0)).py(px(3.0)).bg(gpui::rgba(bg)).text_color(gpui::rgba(fg))
        .font_family("Consolas").text_size(px(sz)).child(text.into())
}
