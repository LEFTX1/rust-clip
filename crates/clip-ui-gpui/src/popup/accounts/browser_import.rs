use super::*;
use crate::popup::quota::entry_belongs_to_provider;
use crate::popup::ui;
use clip_core::{AgentBrowserSyncReport, load_agent_browser_csv};

fn masked_email(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else { return "•••".into(); };
    let n = local.chars().count();
    let head: String = local.chars().take(if n > 5 { 2 } else { 1 }).collect();
    let tail: String = local.chars().skip(n.saturating_sub(if n > 5 { 2 } else { 0 })).collect();
    let domain: String = domain.chars().take(24).collect();
    format!("{head}•••{tail}@{domain}")
}

#[derive(Clone, Default)]
pub(in crate::popup) struct BrowserImport {
    session: Arc<()>, // Guards against late file-dialog completion populating a reopened vault.
    target: Option<(String, String)>,
    preview: Option<Arc<AgentBrowserSyncReport>>,
    selected: Vec<bool>,
    existing: usize,
    error: Option<String>,
}

impl BrowserImport {
    fn set_preview(&mut self, mut report: AgentBrowserSyncReport, items: &[AccountEntry]) {
        let before = report.matches.len();
        report.matches.retain(|c| !items.iter().any(|s| {
            s.user.eq_ignore_ascii_case(&c.entry.user) && entry_belongs_to_provider(s, &c.entry.provider)
        }));
        self.existing = before - report.matches.len();
        self.selected = vec![false; report.matches.len()];
        self.preview = Some(Arc::new(report));
        self.error = None;
    }

    fn chosen(&self) -> Vec<AccountEntry> {
        self.preview.iter().flat_map(|r| &r.matches).zip(&self.selected)
            .filter_map(|(item, sel)| sel.then(|| item.entry.clone())).collect()
    }
}

impl ClipboardPopup {
    pub(in crate::popup) fn open_browser_import(&mut self, target: Option<(String, String)>, cx: &mut Context<Self>) {
        self.accounts.page = AccountsPage::BrowserSync(BrowserImport { target, ..Default::default() });
        cx.notify();
    }

    fn known_agent_targets(&self) -> Vec<(String, String)> {
        self.accounts.quota.dashboard.panels.iter()
            .filter(|p| matches!(p.provider.as_str(), "Antigravity" | "Codex"))
            .flat_map(|p| p.active_accounts.iter().chain(&p.limited_accounts)
                .filter(|a| a.email.contains('@')).map(|a| (p.provider.clone(), a.email.clone())))
            .collect()
    }

    fn choose_browser_csv(&mut self, cx: &mut Context<Self>) {
        if self.dialog_open || self.accounts.vault.is_none() { return; }
        let AccountsPage::BrowserSync(state) = &self.accounts.page else { return };
        let mut targets = self.known_agent_targets();
        if let Some(target) = &state.target { targets.retain(|pair| pair == target); }
        if targets.is_empty() {
            return self.set_toast("请先在额度面板加载 Codex 或 Antigravity 账号", false, cx);
        }
        let (session, owner) = (state.session.clone(), self.hwnd_raw);
        self.dialog_open = true;
        set_outside_click_watch(false, None);
        cx.notify();
        self.spawn_bg(cx, move || {
            let path = clip_win32::dialog::pick_csv_file(owner).map_err(|e| format!("无法打开文件选择框：{e}"))?;
            path.map(|p| load_agent_browser_csv(&p, &targets).map_err(|e| format!("无法导入：{e}"))).transpose()
        }, move |view, result, cx| {
            view.dialog_open = false;
            view.suppress_blur_until = Some(Instant::now() + Duration::from_millis(450));
            view.sync_outside_click_watch(None);
            cx.notify();
            let (AccountsPage::BrowserSync(st), Some(vault)) = (&mut view.accounts.page, &view.accounts.vault) else { return };
            if !Arc::ptr_eq(&session, &st.session) || !view.visible { return; }
            match result {
                Ok(Some(report)) => st.set_preview(report, &vault.items),
                Ok(None) => {}
                Err(msg) => { st.preview = None; st.selected.clear(); st.error = Some(msg); }
            }
        });
    }

    pub(super) fn render_import_header(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        subpage_header("导入 / 补齐 Agent 账号", "acc-imp-back", theme, |t, _, cx| {
            t.accounts.page = AccountsPage::List;
            cx.notify();
        }, cx)
    }

    pub(super) fn render_import_mode_tabs(&self, browser: bool, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        ui::row(4.).w_full().p(px(3.)).rounded(px(9.)).bg(theme.card_bg)
            .children([(false, "粘贴文本"), (true, "Edge / Chrome CSV")].into_iter().map(|(csv, label)| {
                let active = browser == csv;
                div().id(label).flex_1().flex().h(px(27.)).items_center().justify_center()
                    .rounded(px(7.)).text_size(px(11.5))
                    .text_color(if active { theme.accent } else { theme.text_secondary })
                    .when(active, |s| s.bg(theme.accent_soft).font_weight(gpui::FontWeight::SEMIBOLD))
                    .when(!active, |s| s.cursor_pointer().hover(move |s| s.bg(theme.card_hover)).on_click(cx.listener(
                        move |this, _, window, cx| {
                            if csv { this.open_browser_import(None, cx); } else { this.open_paste_import(window, cx); }
                        },
                    )))
                    .child(label)
            }))
            .into_any_element()
    }

    pub(super) fn render_browser_sync(&self, state: &BrowserImport, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let count = state.selected.iter().filter(|x| **x).count();
        let ready = !self.dialog_open;
        let hint = match &state.target {
            Some((p, e)) => format!("仅补齐 {p} · {}。请在浏览器密码管理器中导出 CSV。", masked_email(e)),
            None => "在浏览器密码管理器中导出 CSV。仅匹配额度面板中邮箱和登录域名都相符的 Codex、Antigravity 账号。".into(),
        };
        ui::col_full(8.).flex_1().min_h(px(0.)).px(px(13.)).pb(px(12.)).text_size(px(11.5)).text_color(theme.text_secondary)
            .child(self.render_import_header(theme, cx))
            .child(self.render_import_mode_tabs(true, theme, cx))
            .child(div().line_height(px(17.)).child(hint))
            .child(
                ui::btn("acc-pick-export", 32., 10., theme.accent_soft, theme.card_hover, rgba(0x00000000), theme.accent)
                    .w_full().flex_shrink_0().rounded(px(8.)).text_size(px(11.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                    .when(!ready, |s| s.cursor_default())
                    .when(ready, |s| s.on_click(cx.listener(|this, _, _, cx| this.choose_browser_csv(cx))))
                    .child(if !ready { "正在选择或读取…" } else if state.preview.is_some() { "重新选择 CSV 文件" } else { "选择 CSV 文件" }),
            )
            .child(ui::txt("CSV 含明文密码，导入后请自行妥善清理原文件。", 10.5, theme.text_muted))
            .when_some(state.error.as_ref(), |el, e| {
                el.child(ui::notice(theme.danger_soft, rgba(0x00000000), theme.danger, e.clone()).text_size(px(11.)))
            })
            .when_some(state.preview.as_ref(), |el, report| {
                let sum = format!("共 {} 行 · 可选 {} · 已有 {} · 冲突 {} · 缺字段 {}",
                    report.total_rows, report.matches.len(), state.existing, report.conflicting_accounts, report.skipped_empty);
                el.child(ui::txt(sum, 11., theme.text_secondary))
                    .when(report.matches.is_empty(), |el| el.child(
                        ui::card(theme.card_bg, rgba(0x00000000), 9., 8.)
                            .child("没有可新增的账号。请核对完整邮箱和登录网站，已有账号与密码冲突项均已跳过。"),
                    ))
                    .when(!report.matches.is_empty(), |el| el
                        .child(div().id("acc-browser-rows").flex_1().min_h(px(0.)).overflow_y_scroll().flex().flex_col().gap(px(5.))
                            .children(report.matches.iter().enumerate().map(|(i, item)| {
                                let checked = state.selected[i];
                                ui::row(8.).id(("acc-browser-row", i)).flex_shrink_0().cursor_pointer()
                                    .rounded(px(8.)).px(px(9.)).py(px(7.)).border_1()
                                    .border_color(if checked { theme.border_accent } else { theme.border })
                                    .bg(if checked { theme.accent_soft } else { theme.card_bg })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let AccountsPage::BrowserSync(st) = &mut this.accounts.page {
                                            if let Some(v) = st.selected.get_mut(i) { *v = !*v; cx.notify(); }
                                        }
                                    }))
                                    .child(div().size(px(16.)).rounded(px(4.)).border_1().border_color(theme.border_strong)
                                        .flex().justify_center().items_center().text_color(theme.text_on_accent)
                                        .when(checked, |s| s.bg(theme.accent).child("✓")))
                                    .child(ui::col(1.)
                                        .child(ui::txt(format!("{} · {}", item.entry.site, masked_email(&item.entry.user)), 11.5, theme.text_primary))
                                        .child(ui::txt(item.source_domain.clone(), 10.5, theme.text_muted)))
                            })))
                        .child(ui::btn("acc-confirm-browser", 32., 10., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                            .flex_shrink_0().w_full().rounded(px(8.)).text_size(px(11.5))
                            .when(count == 0 || !ready, |s| s.opacity(0.5).cursor_default())
                            .when(count > 0 && ready, |s| s.on_click(cx.listener(|this, _, _, cx| {
                                if let AccountsPage::BrowserSync(st) = &this.accounts.page {
                                    let entries = st.chosen();
                                    if !entries.is_empty() { this.confirm_import_entries(entries, cx); }
                                }
                            })))
                            .child(if count == 0 { "请勾选要保存的账号".into() } else { format!("确认导入 {count} 项") })))
            })
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_excludes_saved_accounts_and_saves_only_checked_rows() {
        let targets = vec![
            ("Codex".into(), "one@example.org".into()),
            ("Codex".into(), "two@example.org".into()),
            ("Antigravity".into(), "two@example.org".into()),
        ];
        let report = clip_core::match_browser_csv_for_agents(
            "url,username,password\nhttps://chatgpt.com,one@example.org,new\n\
            https://chatgpt.com,two@example.org,other\n\
            https://accounts.google.com,two@example.org,example",
            &targets,
        ).unwrap();
        let existing = vec![AccountEntry::new("openai.com".into(), "ONE@example.org".into(), "original".into(), String::new(), "Codex".into(), "one".into())];
        let mut state = BrowserImport::default();
        state.set_preview(report, &existing);
        assert_eq!(state.existing, 1);
        assert_eq!(state.selected.len(), 2);
        assert!(state.chosen().is_empty());
        state.selected[1] = true;
        let (merged, added) = merge_accounts(&existing, state.chosen());
        assert_eq!(added, 1);
        assert_eq!(merged[0].password, "original");
        assert_eq!(merged[1].site, "Codex");
        assert_eq!(merged[1].user, "two@example.org");
        assert_eq!(merge_accounts(&merged, state.chosen()).1, 0);
    }
}
