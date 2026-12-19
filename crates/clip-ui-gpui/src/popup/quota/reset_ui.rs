use super::*;
use crate::popup::ui;
use clip_core::{ResetAnnouncement, ResetResearchReport};

fn format_compact_count(n: i64) -> String {
    if n >= 10_000 { format!("{:.1}w", n as f64 / 10_000.0) }
    else if n >= 1_000 { format!("{:.1}k", n as f64 / 1_000.0) }
    else { n.to_string() }
}

fn short_bjt_mmdd_hm(full: &str) -> String {
    if full.len() >= 16 { full[5..16].replace('-', "/") } else { full.to_string() }
}

fn reset_type_label(raw: &str) -> &'static str {
    match raw { "banked" => "备用重置", "automatic" => "自动重置", _ => "全局重置" }
}

fn build_copy_summary(provider: &str, handle: &str, ann: &ResetAnnouncement) -> String {
    let body = if !ann.text_zh.is_empty() { &ann.text_zh } else { &ann.text };
    match &ann.landing_bjt {
        Some(lb) => format!(
            "{provider} (@{handle}) 全局 Reset\n{}：{lb} 北京时间 (UTC+8)\n原文：{} ({})\n发帖：{} 北京时间\n原帖：{}\n{body}",
            if ann.is_deadline { "最晚落地" } else { "预计落地" },
            ann.raw_time_expr, ann.source_tz, ann.posted_bjt, ann.source_url,
        ),
        None => format!("{provider} (@{handle}) 全局 Reset\n生效时间：{} 北京时间 (UTC+8)\n原帖：{}\n{body}", ann.posted_bjt, ann.source_url),
    }
}

impl ClipboardPopup {
    pub(in crate::popup) fn render_reset_research_page(&self, provider_id: &str, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let pid = if provider_id == "antigravity" { "antigravity" } else { "codex" };
        let report_opt = if pid == "antigravity" { self.accounts.quota.reset_antigravity.as_ref() } else { self.accounts.quota.reset_codex.as_ref() };
        let (loading, now_ms, pid_ref) = (self.accounts.quota.reset_loading, now_epoch_ms(), pid.to_string());
        let pulse = self.accounts.quota.pulse_opacity(now_ms, cx.reduce_motion());

        let tab = |id: &'static str, label: &'static str, handle: &'static str, target: &'static str| {
            let active = pid == target;
            ui::row(4.).id(id).flex_1().h(px(26.)).rounded(px(6.)).cursor_pointer().justify_center()
                .bg(if active { theme.card_bg } else { rgba(0x00000000) })
                .hover(move |s| if active { s } else { s.bg(theme.card_hover) })
                .on_click(cx.listener(move |this, _, _, cx| this.open_reset_research(target.to_string(), false, cx)))
                .child(ui::txt_w(label, 10.5, if active { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL },
                    if active { theme.text_primary } else { theme.text_muted }))
                .child(ui::txt(handle, 9.5, if active { theme.accent } else { theme.text_muted }).font_family("Consolas"))
        };

        ui::col_full(8.).id("acc-reset-scroll").flex_1().overflow_y_scroll().px(px(12.)).pb(px(12.))
            .child(ui::row_between(6.)
                .child(ui::row(5.).child(ui::ico("icons/sparkles.svg", 13., theme.accent))
                    .child(ui::txt_w("Reset 调研 · 北京时间", 13., gpui::FontWeight::SEMIBOLD, theme.text_primary)))
                .child(ui::row(4.)
                    .child(ui::btn("acc-reset-ref", 23., 7., theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
                        .gap(px(3.)).text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM).when(loading, |b| b.opacity(pulse))
                        .on_click(cx.listener(move |this, _, _, cx| this.open_reset_research(pid_ref.clone(), true, cx)))
                        .child(ui::ico("icons/refresh.svg", 10., theme.accent))
                        .child(if loading { "调研中" } else { "重新调研" }))
                    .child(ui::btn("acc-reset-back", 23., 8., theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                        .on_click(cx.listener(|this, _, _, cx| { this.accounts.page = AccountsPage::List; cx.notify(); }))
                        .child("返回"))))
            .child(ui::row(3.).w_full().p(px(3.)).rounded(px(8.5)).bg(theme.panel_bg).border_1().border_color(theme.border)
                .child(tab("acc-rst-tab-codex", "Codex", "@thsottiaux", "codex"))
                .child(tab("acc-rst-tab-agy", "Antigravity", "@_mohansolo", "antigravity")))
            .child(match report_opt {
                None => ui::card(theme.card_bg, theme.border, 14., 10.).flex().flex_col().items_center().gap(px(6.))
                    .child(ui::txt(if loading { "正在调研 X 负责人 Reset 公告并换算北京时间…" } else { "暂无缓存，点击右上角「重新调研」开始拉取" },
                        11.5, theme.text_secondary).when(loading, |d| d.opacity(pulse)))
                    .into_any_element(),
                Some(report) => self.render_reset_report_body(report, now_ms, loading, pulse, theme, cx),
            })
            .into_any_element()
    }

    fn render_reset_report_body(
        &self, report: &ResetResearchReport, now_ms: i64, loading: bool, pulse: f32,
        theme: Theme, cx: &mut Context<Self>,
    ) -> AnyElement {
        if !report.ok && report.resets.is_empty() {
            let err = if report.error.is_empty() { "无法连接数据源" } else { &report.error };
            return ui::notice(theme.amber_soft, theme.border, theme.amber, format!("调研失败：{err}"))
                .p(px(12.)).rounded(px(10.)).text_size(px(11.)).into_any_element();
        }
        let (selected_ann, pid, aud) = (report.selected.as_ref(), report.provider_id.clone(), &report.audit);
        let mut root = ui::col_full(8.);
        if loading || !report.warning.is_empty() {
            let (bg, fg, msg) = if loading { (theme.accent_soft, theme.accent, "正在后台更新最新推文与北京时间…".to_string()) }
                else { (theme.amber_soft, theme.amber, report.warning.clone()) };
            root = root.child(ui::notice(bg, rgba(0x00000000), fg, msg).when(loading, |d| d.opacity(pulse)));
        }
        if let Some(ann) = selected_ann {
            root = root.child(self.render_reset_hero_card(report, ann, now_ms, theme, cx));
        }
        if let Some(plan) = &aud.scheduled {
            let (cpid, crid) = (pid.clone(), plan.id.clone());
            root = root.child(ui::row_between(6.).p(px(7.)).rounded(px(7.)).bg(theme.accent_soft)
                .child(ui::txt(format!("已定时 · 北京时间 {} 扩散", short_bjt_mmdd_hm(&plan.effective_bjt)), 10.5, theme.accent))
                .child(ui::btn("acc-rst-cancel", 22., 8., theme.card_bg, theme.card_hover, rgba(0x00000000), theme.amber)
                    .flex_shrink_0().rounded(px(5.)).text_size(px(10.))
                    .on_click(cx.listener(move |this, _, _, cx| this.handle_cancel_reset(&cpid, &crid, cx)))
                    .child("取消定时")));
        }

        let upcoming = aud.effective_ms > now_ms;
        let can_apply = aud.needs_propagation_count > 0 && aud.scheduled.as_ref().is_none_or(|a| !upcoming && a.id != aud.reset_id);
        if can_apply || aud.revertible_count > 0 {
            let (ppid, rpid) = (pid.clone(), pid.clone());
            let (prid, rrid) = (selected_ann.map(|a| a.id.clone()), selected_ann.map(|a| a.id.clone()));
            let prop_label = if upcoming { format!("定时扩散 · {}（{}）", short_bjt_mmdd_hm(&aud.effective_bjt), aud.needs_propagation_count) }
                else { format!("扩散到离线账号 ({})", aud.needs_propagation_count) };
            let tip = if upcoming { "仅预约，到点自动推算离线额度。执行前可取消，退出期间错过会在下次启动时补跑" }
                else { "备份原快照并将早于 Reset 的离线账号推算为 100%，切号后自动实测校准" };
            root = root.child(ui::row(6.).w_full()
                .when(can_apply, |r| r.child(ui::btn("acc-rst-propagate", 28., 8., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                    .flex_1().rounded(px(7.)).font_weight(gpui::FontWeight::SEMIBOLD).tooltip(tooltip(tip, theme))
                    .on_click(cx.listener(move |this, _, _, cx| this.handle_propagate_reset(ppid.clone(), prid.clone(), cx)))
                    .child(prop_label)))
                .when(aud.revertible_count > 0, |r| r.child(ui::btn("acc-rst-revert", 28., 10., theme.amber_soft, theme.card_hover, theme.border, theme.amber)
                    .flex_shrink_0().rounded(px(7.)).font_weight(gpui::FontWeight::MEDIUM)
                    .on_click(cx.listener(move |this, _, _, cx| this.handle_revert_reset(rpid.clone(), rrid.clone(), cx)))
                    .child(format!("撤销扩散 ({})", aud.revertible_count)))));
        }

        if !aud.accounts.is_empty() {
            root = root.child(ui::card(theme.card_bg, theme.border, 9., 10.).flex().flex_col().gap(px(5.))
                .child(ui::row_between(4.)
                    .child(ui::txt_w(format!("本地账号对照 ({})", aud.accounts.len()), 11., gpui::FontWeight::SEMIBOLD, theme.text_primary))
                    .child(ui::row(4.).font_family("Consolas").text_size(px(9.5))
                        .child(ui::txt(format!("实测{}", aud.verified_count), 9.5, theme.emerald))
                        .child(ui::txt(format!("推算{}", aud.propagated_count), 9.5, theme.sky))
                        .child(ui::txt(format!("待扩{}", aud.needs_propagation_count), 9.5, theme.amber))))
                .children(aud.accounts.iter().map(|row| {
                    let (st, bg, fg) = match row.correlation_state.as_str() {
                        "current" => ("待实测", theme.sky_soft, theme.sky),
                        "other_reset" => ("其他推算", theme.sky_soft, theme.sky),
                        "needs_propagation" => ("待扩散", theme.amber_soft, theme.amber),
                        "propagated_pending" => ("已推算", theme.sky_soft, theme.sky),
                        _ => ("已同步", theme.emerald_soft, theme.emerald),
                    };
                    let pct = format!("5h {} · 1w {}",
                        row.h5_pct.map_or_else(|| "-".into(), |v| format!("{v:.0}%")),
                        row.w1_pct.map_or_else(|| "-".into(), |v| format!("{v:.0}%")));
                    let name = if row.is_current { format!("{} · 当前", row.display_name) } else { row.display_name.clone() };
                    ui::row_between(5.).px(px(6.5)).py(px(4.)).rounded(px(6.)).bg(theme.panel_bg)
                        .child(ui::col(1.).flex_1().min_w_0()
                            .child(ui::txt_w(name, 10.5, gpui::FontWeight::MEDIUM, theme.text_primary).overflow_hidden().whitespace_nowrap())
                            .child(ui::txt(pct, 9.5, theme.text_muted).font_family("Consolas")))
                        .child(ui::pill(st, bg, fg).flex_shrink_0())
                })));
        }

        if !report.resets.is_empty() {
            let sel_id = selected_ann.map_or("", |a| a.id.as_str());
            root = root.child(ui::col_full(4.5)
                .child(ui::txt_w(format!("历史 Reset 记录（北京时间 · {}）", report.resets.len()), 11., gpui::FontWeight::SEMIBOLD, theme.text_secondary).px(px(2.)))
                .children(report.resets.iter().take(8).map(|item| {
                    let (is_sel, iid, ipid, need_text) = (item.id == sel_id, item.id.clone(), pid.clone(), item.text.trim().is_empty());
                    let snippet = if !item.text_zh.is_empty() { item.text_zh.replace('\n', " ") }
                        else if !item.text.is_empty() { item.text.replace('\n', " ") }
                        else { "点击加载原帖详情并换算北京时间".to_string() };
                    let landing = item.landing_bjt.as_deref().map(|lb| format!("落地 {}", short_bjt_mmdd_hm(lb)));
                    ui::col_full(2.5).id(SharedString::from(format!("acc-rst-hist-{}", item.id)))
                        .px(px(8.)).py(px(6.)).rounded(px(8.)).cursor_pointer().bg(theme.card_bg)
                        .border_1().border_color(if is_sel { theme.border_accent } else { theme.border })
                        .hover(move |s| s.bg(theme.card_hover))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.select_reset(&ipid, &iid, cx);
                            if need_text { this.trigger_reset_research(ipid.clone(), false, Some(iid.clone()), cx); } else { cx.notify(); }
                        }))
                        .child(ui::row_between(4.)
                            .child(ui::txt_w(format!("{} 北京", short_bjt_mmdd_hm(&item.posted_bjt)), 10., gpui::FontWeight::SEMIBOLD, theme.text_primary).font_family("Consolas"))
                            .child(ui::row(3.5)
                                .when_some(landing, |r, lb| r.child(ui::pill(lb, theme.amber_soft, theme.amber).font_family("Consolas").text_size(px(9.))))
                                .when_some(item.delta_days_from_prev, |r, d| r.child(ui::txt(format!("+{d:.1}d"), 9., theme.text_muted).font_family("Consolas")))
                                .child(ui::pill(reset_type_label(&item.reset_type), theme.panel_bg, theme.text_secondary).text_size(px(9.)))))
                        .child(ui::txt(snippet, 10., theme.text_muted).overflow_hidden().whitespace_nowrap())
                })));
        }

        let src_url = report.lead.source_url.clone();
        root.child(ui::row_between(4.).pt(px(2.))
            .child(ui::txt(format!("同步 {} 北京", short_bjt_mmdd_hm(&report.fetched_at_bjt)), 9.5, theme.text_muted))
            .child(div().id("acc-rst-src-link").cursor_pointer().text_size(px(9.5)).text_color(theme.text_secondary)
                .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&src_url, cx)))
                .child(format!("数据源：{}", report.lead.source_name))))
            .into_any_element()
    }

    fn render_reset_hero_card(
        &self, report: &ResetResearchReport, ann: &ResetAnnouncement, now_ms: i64,
        theme: Theme, cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_up = ann.effective_ms > now_ms;
        let age = (now_ms - ann.effective_ms).max(0);
        let (badge, bbg, bfg) = if is_up {
            (format!("预告中 · 约{}后", format_short_countdown(ann.effective_ms - now_ms)), theme.amber_soft, theme.amber)
        } else if age < 86_400_000 {
            (format!("刚落地 · {}前", format_short_countdown(age)), theme.emerald_soft, theme.emerald)
        } else {
            (format!("已落地 · {}d前", age / 86_400_000), theme.panel_bg, theme.text_muted)
        };
        let (copy_txt, x_url, profile_url) = (
            build_copy_summary(&report.lead.provider, &report.lead.handle, ann),
            ann.source_url.clone(), report.lead.profile_url.clone(),
        );
        let mut meta = Vec::new();
        if let Some(avg) = report.avg_interval_days { meta.push(format!("均值 {avg:.1}d")); }
        if let Some(d) = report.last_interval_days { meta.push(format!("距前次 {d:.1}d")); }
        if let Some(p) = report.drop_likelihood_pct { meta.push(format!("概率 {p}%")); }
        let bjt_line = match &ann.landing_bjt {
            Some(lb) => format!("{} {lb}", if ann.is_deadline { "最晚落地" } else { "预计落地" }),
            None => format!("生效时间 {}", ann.posted_bjt),
        };
        let bjt_sub = if ann.landing_bjt.is_some() {
            format!("原文：{} ({}) · 发帖：{} 北京", ann.raw_time_expr, ann.source_tz, ann.posted_bjt)
        } else { "发帖即生效 · 已自动转换为北京时间 (UTC+8)".to_string() };
        let bd = if is_up { theme.border_accent } else { theme.border };

        ui::card(theme.card_bg, bd, 10., 10.).flex().flex_col().gap(px(7.))
            .child(ui::row_between(5.)
                .child(ui::row(4.5).min_w_0()
                    .child(ui::txt_w(report.lead.name.clone(), 12., gpui::FontWeight::BOLD, theme.text_primary))
                    .child(div().id("acc-rst-lead-link").cursor_pointer().font_family("Consolas").text_size(px(10.)).text_color(theme.accent)
                        .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&profile_url, cx)))
                        .child(format!("@{}", report.lead.handle))))
                .child(ui::pill(badge, bbg, bfg).flex_shrink_0().font_family("Consolas").font_weight(gpui::FontWeight::SEMIBOLD)))
            .child(ui::card(theme.panel_bg, bd, 8.5, 8.).flex().flex_col().gap(px(3.5))
                .child(ui::row_between(4.)
                    .child(ui::txt_w("北京时间 (UTC+8)", 9.5, gpui::FontWeight::SEMIBOLD, theme.text_muted))
                    .child(ui::btn("acc-rst-copy-bjt", 18., 5.5, theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                        .rounded(px(4.)).text_size(px(9.5))
                        .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&copy_txt, "Reset 北京时间", cx)))
                        .child("复制")))
                .child(ui::txt_w(bjt_line, 13., gpui::FontWeight::BOLD, if is_up { theme.amber } else { theme.emerald }).font_family("Consolas"))
                .child(ui::txt(bjt_sub, 9.5, theme.text_muted)))
            .when(!ann.text_zh.is_empty(), |el| el.child(ui::txt(ann.text_zh.clone(), 11., theme.text_primary).line_height(px(16.))))
            .when(!ann.text.is_empty(), |el| el.child(ui::txt(ann.text.clone(), 10.5, if ann.text_zh.is_empty() { theme.text_primary } else { theme.text_secondary }).line_height(px(15.))))
            .child(ui::row_between(4.).pt(px(4.)).border_t_1().border_color(theme.border)
                .child(ui::row(4.).flex_wrap()
                    .child(ui::pill(reset_type_label(&ann.reset_type), theme.panel_bg, theme.text_secondary))
                    .when(ann.likes > 0, |r| r.child(ui::txt(format!("赞 {}", format_compact_count(ann.likes)), 9.5, theme.text_muted).font_family("Consolas")))
                    .when(ann.views > 0, |r| r.child(ui::txt(format!("看 {}", format_compact_count(ann.views)), 9.5, theme.text_muted).font_family("Consolas"))))
                .child(div().id("acc-rst-open-x").cursor_pointer().flex_shrink_0().text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM).text_color(theme.accent)
                    .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&x_url, cx))).child("X 原帖 ↗")))
            .when(!meta.is_empty(), |el| el.child(ui::txt(format!("历史 {} 次 · {}", report.total_resets, meta.join(" · ")), 9.5, theme.text_muted)))
            .into_any_element()
    }
}
