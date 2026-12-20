use super::*;
use crate::popup::ui;

pub(super) fn week_button(
    plugin: &str, card: &QuotaAccountCard, undo: bool, now_ms: i64,
    t: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let (plugin, email) = (plugin.to_owned(), card.email.clone());
    let reset = card.win_1w.as_ref().filter(|w| !w.inferred_reset && w.reset_at_ms > now_ms).map_or(0, |w| w.reset_at_ms);
    let hint = if undo { "撤销手动标记，按实际额度判断" }
        else if reset > 0 { "标记已达周限，周额度重置后自动解除" }
        else { "标记已达周限，暂无重置时间，7 天后自动解除" };
    let (bg, hover, fg, hfg) = if undo { (t.accent_soft, t.accent, t.accent, t.text_on_accent) }
        else { (t.panel_bg, t.amber_soft, t.text_secondary, t.amber) };
    ui::role_btn(
        SharedString::from(format!("week-{}-{plugin}-{email}", if undo { "undo" } else { "mark" })), hint,
    )
    .h(px(if undo { 21. } else { 17. })).px(px(6.)).bg(bg).text_color(fg).tooltip(tooltip(hint, t))
    .flex_shrink_0().rounded(px(5.)).text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM)
    .hover(move |s| s.bg(hover).text_color(hfg))
    .on_click(cx.listener(move |v, _, _, cx| { cx.stop_propagation(); v.change_week_limit(&plugin, &email, reset, !undo, cx); }))
    .child(if undo { "撤销" } else { "标为周限" })
    .into_any_element()
}

pub(super) fn manual_week_row(
    plugin: &str, card: &QuotaAccountCard, now: i64, expanded: bool,
    del_btn: Option<AnyElement>, t: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let until = card.manual_until_ms.or_else(|| card.win_1w.as_ref().filter(|w| w.manual_override).map(|w| w.reset_at_ms)).filter(|&t| t > 0).unwrap_or(now);
    let when = if expanded { format_reset_clock(until, now) } else { format_short_countdown(until.saturating_sub(now)) };
    let label = if card.is_current { "当前 · 手动" } else { "手动" };
    let pct = card.win_1w.as_ref().map(|w| format!(" · 余{:.0}%", w.remaining_pct)).unwrap_or_default();
    ui::row(6.).w_full().min_w_0().px(px(7.)).py(px(4.)).rounded(px(7.)).bg(t.card_bg)
        .child(ui::txt(card.display_name.clone(), 11., t.text_primary).min_w_0().flex_1().overflow_hidden().whitespace_nowrap())
        .child(ui::pill(format!("{label}{pct}"), t.amber_soft, t.amber).flex_shrink_0().text_size(px(10.)))
        .child(ui::txt(when, 10., t.text_muted).flex_shrink_0())
        .child(week_button(plugin, card, true, now, t, cx))
        .children(del_btn)
        .into_any_element()
}
