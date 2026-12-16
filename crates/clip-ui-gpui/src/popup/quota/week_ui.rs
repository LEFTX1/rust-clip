use super::*;

pub(super) fn week_button(
    plugin: &str,
    card: &QuotaAccountCard,
    undo: bool,
    t: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let plugin = plugin.to_owned();
    let email = card.email.clone();
    let reset = card
        .win_1w
        .as_ref()
        .filter(|w| !w.inferred_reset && w.reset_at_ms > now_epoch_ms())
        .map_or(0, |w| w.reset_at_ms);
    let hint = if undo {
        "撤销手动标记，按实际额度判断"
    } else if reset > 0 {
        "标记已达周限，周额度重置后自动解除"
    } else {
        "标记已达周限，暂无重置时间，7 天后自动解除"
    };
    div()
        .id(SharedString::from(format!(
            "week-{}-{plugin}-{email}",
            if undo { "undo" } else { "mark" }
        )))
        .role(gpui::Role::Button)
        .aria_label(hint)
        .tooltip(tooltip(hint, t))
        .cursor_pointer()
        .flex_shrink_0()
        .rounded(px(5.))
        .px(px(6.))
        .h(px(if undo { 21. } else { 17. }))
        .flex()
        .items_center()
        .justify_center()
        .text_size(px(10.))
        .font_weight(gpui::FontWeight::MEDIUM)
        .bg(if undo { t.accent_soft } else { t.panel_bg })
        .text_color(if undo { t.accent } else { t.text_secondary })
        .hover(move |s| {
            if undo {
                s.bg(t.accent).text_color(t.text_on_accent)
            } else {
                s.bg(t.amber_soft).text_color(t.amber)
            }
        })
        .on_click(cx.listener(move |v, _, _, cx| {
            cx.stop_propagation();
            v.change_week_limit(&plugin, &email, reset, !undo, cx);
        }))
        .child(if undo { "撤销" } else { "标为周限" })
        .into_any_element()
}

pub(super) fn manual_week_row(
    plugin: &str,
    card: &QuotaAccountCard,
    now: i64,
    expanded: bool,
    t: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let until = card.manual_until_ms.unwrap_or(now);
    let when = if expanded {
        format_reset_clock(until, now)
    } else {
        format_short_countdown(until.saturating_sub(now))
    };
    let label = if card.is_current {
        "当前 · 手动"
    } else {
        "手动"
    };
    let pct = card
        .win_1w
        .as_ref()
        .map(|w| format!(" · 余{:.0}%", w.remaining_pct))
        .unwrap_or_default();
    div()
        .w_full()
        .min_w_0()
        .flex()
        .items_center()
        .gap(px(6.))
        .px(px(7.))
        .py(px(4.))
        .rounded(px(7.))
        .bg(t.card_bg)
        .child(
            div()
                .min_w_0()
                .flex_1()
                .overflow_hidden()
                .whitespace_nowrap()
                .text_size(px(11.))
                .text_color(t.text_primary)
                .child(card.display_name.clone()),
        )
        .child(
            div()
                .flex_shrink_0()
                .rounded(px(4.))
                .px(px(4.))
                .text_size(px(10.))
                .text_color(t.amber)
                .bg(t.amber_soft)
                .child(format!("{label}{pct}")),
        )
        .child(
            div()
                .flex_shrink_0()
                .text_size(px(10.))
                .text_color(t.text_muted)
                .child(when),
        )
        .child(week_button(plugin, card, true, t, cx))
        .into_any_element()
}
