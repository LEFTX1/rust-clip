use super::*;
use chrono::{DateTime, Local, TimeZone};
use clip_core::{
    ApplyUpdateOptions, RELEASES_HTML_URL, UpdateCheckResult, UpdateInstallMethod, UpdateSource,
    apply_cloud_update, check_for_updates, current_app_version, is_allowed_repo_html_url,
    is_update_cache_stale, load_cached_update_status,
};
use std::path::Path;

#[derive(Debug, Clone)]
pub(super) struct UpdaterState {
    pub status: Option<UpdateCheckResult>,
    pub checking: bool,
    pub applying: bool,
    pub notes_expanded: bool,
    pub status_hint: Option<String>,
    pub last_error: Option<String>,
    last_stale_probe: Option<Instant>,
}

impl UpdaterState {
    pub fn new(data_dir: &Path) -> Self {
        let cached = load_cached_update_status(data_dir);
        let notes_expanded = cached.as_ref().is_some_and(|c| c.has_any_cloud_update() && !c.release_notes.trim().is_empty());
        Self { status: cached, checking: false, applying: false, notes_expanded, status_hint: None, last_error: None, last_stale_probe: None }
    }
    pub fn has_available_update(&self) -> bool { self.status.as_ref().is_some_and(UpdateCheckResult::has_any_cloud_update) }
}

fn format_checked_clock(ms: i64) -> String {
    if ms <= 0 { return "尚未检查".to_string(); }
    match Local.timestamp_opt(ms / 1000, ((ms % 1000).max(0) as u32) * 1_000_000).single() {
        Some(dt) => {
            let now: DateTime<Local> = Local::now();
            dt.format(if dt.date_naive() == now.date_naive() { "今天 %H:%M" } else { "%m-%d %H:%M" }).to_string()
        }
        None => "刚刚".to_string(),
    }
}

fn format_asset_mb(bytes: u64) -> String {
    if bytes == 0 { String::new() }
    else if bytes >= 1024 * 1024 { format!("{:.1} MB", bytes as f64 / (1024. * 1024.)) }
    else if bytes >= 1024 { format!("{} KB", bytes / 1024) }
    else { format!("{bytes} B") }
}

fn install_hint_label(hint: &str) -> &'static str {
    match hint { "release_binary" => "预编译直装", "git_source" => "Git 源码热编译", "source_zip" => "源码包编译", _ => "云端同步" }
}

fn open_github_url_safe(raw_url: &str) {
    let url = raw_url.trim();
    let target = if is_allowed_repo_html_url(url) { url } else { RELEASES_HTML_URL };
    let _ = std::process::Command::new("explorer.exe").arg(target).spawn();
}

impl ClipboardPopup {
    /// Silent background staleness check (in-memory throttled, zero UI-thread disk I/O on Win+V open).
    pub(super) fn maybe_check_updates_silently(&mut self, cx: &mut Context<Self>) {
        if self.updater.checking || self.updater.applying { return; }
        if self.updater.last_stale_probe.is_some_and(|t| t.elapsed() < Duration::from_secs(600)) { return; }
        self.updater.last_stale_probe = Some(Instant::now());
        let data_dir = self.engine.data_dir().to_path_buf();
        let probe = cx.background_executor().spawn(async move {
            let stale = is_update_cache_stale(&data_dir);
            let cached = (!stale).then(|| load_cached_update_status(&data_dir)).flatten();
            (stale, cached)
        });
        cx.spawn(async move |this, cx| {
            let (stale, cached) = probe.await;
            let _ = this.update(cx, |v, cx| {
                if stale { v.trigger_update_check(false, false, cx); }
                else if v.updater.status.is_none() && cached.is_some() { v.updater.status = cached; cx.notify(); }
            });
        }).detach();
    }

    pub(super) fn trigger_update_check(&mut self, force: bool, notify_toast: bool, cx: &mut Context<Self>) {
        if self.updater.checking || self.updater.applying { return; }
        self.updater.checking = true;
        self.updater.last_error = None;
        self.updater.status_hint = Some("正在连接 GitHub 检查版本…".to_string());
        cx.notify();
        let data_dir = self.engine.data_dir().to_path_buf();
        let task = cx.background_executor().spawn(async move { check_for_updates(&data_dir, force) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |v, cx| {
                v.updater.checking = false;
                v.updater.status_hint = None;
                if result.ok {
                    v.updater.last_error = None;
                    if result.has_any_cloud_update() && !result.release_notes.trim().is_empty() { v.updater.notes_expanded = true; }
                    let msg = if result.has_update {
                        format!("发现新版本 v{}（当前 v{}）", result.latest_version, result.current_version)
                    } else if result.has_newer_commit {
                        format!("云端 main 分支有新提交 {}", result.short_remote_sha())
                    } else {
                        format!("当前已是最新版本 v{}", result.current_version)
                    };
                    v.updater.status = Some(result);
                    if notify_toast { v.set_toast(msg, false, cx); } else { cx.notify(); }
                } else {
                    let err = result.error.clone();
                    v.updater.last_error = Some(err.clone());
                    if v.updater.status.is_none() { v.updater.status = Some(result); }
                    if notify_toast { v.set_toast(err, true, cx); } else { cx.notify(); }
                }
            });
        }).detach();
    }

    pub(super) fn trigger_cloud_update(&mut self, cx: &mut Context<Self>) {
        if self.updater.applying || self.updater.checking { return; }
        let mode_hint = self.updater.status.as_ref().map_or("release_binary", |s| s.install_hint.as_str());
        self.updater.applying = true;
        self.updater.last_error = None;
        self.updater.status_hint = Some(if mode_hint == "release_binary" {
            "正在下载预编译包并校验 SHA-256…"
        } else {
            "正在拉取云端源码并重新编译（请稍候）…"
        }.to_string());
        cx.notify();
        let data_dir = self.engine.data_dir().to_path_buf();
        let task = cx.background_executor().spawn(async move {
            let mut opts = ApplyUpdateOptions::new(data_dir);
            opts.force_check = true; opts.force_reinstall = false; opts.relaunch = true;
            apply_cloud_update(&opts)
        });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let should_quit = res.ok && res.method != UpdateInstallMethod::AlreadyUpToDate && res.relaunched;
            let _ = this.update(cx, |v, cx| {
                v.updater.applying = false; v.updater.status_hint = None;
                if res.ok {
                    v.updater.last_error = None;
                    v.updater.status = load_cached_update_status(v.engine.data_dir());
                    v.set_toast(res.message.clone(), false, cx);
                } else {
                    v.updater.last_error = Some(res.error.clone());
                    v.set_toast(res.error.clone(), true, cx);
                }
            });
            if should_quit {
                cx.background_executor().timer(Duration::from_millis(450)).await;
                let _ = this.update(cx, |_, cx| { set_outside_click_watch(false, None); cx.quit(); });
            }
        }).detach();
    }

    fn open_settings_for_update(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.search_open { self.toggle_search_bar(window, cx); }
        if self.active_tab == ActiveTab::Accounts { self.pause_accounts_session(window, cx); self.active_tab = ActiveTab::All; self.ensure_feed(cx); }
        if self.security_open { self.close_settings_security(window, cx); }
        self.settings_open = true; self.more_open = false; self.editor = None; self.clear_deadline = None;
        self.view_gen = self.view_gen.wrapping_add(1); self.refresh_stats(); cx.notify();
    }

    pub(super) fn render_header_update_badge(&self, theme: Theme, cx: &Context<Self>) -> Option<AnyElement> {
        if !self.updater.has_available_update() { return None; }
        let st = self.updater.status.as_ref()?;
        let label = if st.has_update { format!("更新 v{}", st.latest_version) } else { "云端更新".to_string() };
        Some(ui::row(3.5).id("hdr-update-pill").px(px(6.5)).py(px(1.5)).rounded(px(99.)).cursor_pointer()
            .bg(theme.emerald_soft).border_1().border_color(theme.emerald)
            .hover(move |s| s.bg(theme.accent_soft).border_color(theme.accent))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_click(cx.listener(|this, _, w, cx| this.open_settings_for_update(w, cx)))
            .child(ui::ico("icons/sparkles.svg", 10., theme.emerald))
            .child(ui::mono(label, 10., theme.emerald).font_weight(gpui::FontWeight::SEMIBOLD))
            .into_any_element())
    }

    pub(super) fn render_updater_card(&self, theme: Theme, cx: &Context<Self>) -> AnyElement {
        let u = &self.updater;
        let cur_ver = current_app_version();
        let st = u.status.as_ref();
        let has_update = st.is_some_and(|s| s.ok && s.has_update);
        let has_commit = st.is_some_and(|s| s.ok && !s.has_update && s.has_newer_commit);
        let can_pull = has_update || has_commit;
        let busy = u.checking || u.applying;

        let (badge_text, badge_bg, badge_fg) = if u.applying { ("拉取更新中…".into(), theme.amber_soft, theme.amber) }
            else if u.checking { ("检查中…".into(), theme.accent_soft, theme.accent) }
            else if has_update { (format!("新版本 v{}", st.map_or(cur_ver, |s| s.latest_version.as_str())), theme.emerald_soft, theme.emerald) }
            else if has_commit { (format!("新提交 {}", st.map_or("", |s| s.short_remote_sha())), theme.sky_soft, theme.sky) }
            else if u.last_error.is_some() { ("检查异常".into(), theme.danger_soft, theme.danger) }
            else if st.is_some_and(|s| s.ok) { ("已是最新".into(), theme.emerald_soft, theme.emerald) }
            else { ("未检查".into(), theme.pill_active, theme.text_muted) };

        let meta_line = if let Some(hint) = &u.status_hint { hint.clone() }
            else if let Some(s) = st.filter(|s| s.ok) {
                let src = match s.source { UpdateSource::GitHubRelease => "GitHub Release", UpdateSource::MainBranch => "main 分支" };
                let (checked, mode, sz) = (format_checked_clock(s.checked_at_ms), install_hint_label(&s.install_hint), format_asset_mb(s.asset_size));
                if !sz.is_empty() { format!("{src} · {mode} ({sz}) · 上次检查 {checked}") }
                else if !s.short_remote_sha().is_empty() { format!("{src} ({}) · {mode} · 上次检查 {checked}", s.short_remote_sha()) }
                else { format!("{src} · {mode} · 上次检查 {checked}") }
            } else { "官方仓库 LEFTX1/rust-clip · 仅 HTTPS 只读校验，保留全部本地数据".to_string() };

        let notes_text = st.map(|s| s.release_notes.trim()).filter(|t| !t.is_empty()).map(ToOwned::to_owned);
        let release_url = st.map(|s| s.release_url.clone()).filter(|r| !r.is_empty()).unwrap_or_else(|| RELEASES_HTML_URL.to_string());

        let mut card = ui::card(theme.panel_bg, if can_pull { theme.emerald } else { theme.border_strong }, 10., 10.5)
            .shadow(theme.card_shadows(false)).flex().flex_col().gap(px(5.5))
            .child(ui::row_between(6.)
                .child(ui::row(6.)
                    .child(ui::txt_w("云端版本与更新", 12., gpui::FontWeight::SEMIBOLD, theme.text_primary))
                    .child(ui::mono(format!("v{cur_ver}"), 10., theme.text_secondary).px(px(5.5)).py(px(1.)).rounded(px(5.)).bg(theme.pill_active)))
                .child(ui::mono(badge_text, 10., badge_fg).px(px(6.5)).py(px(1.5)).rounded(px(99.)).bg(badge_bg).font_weight(gpui::FontWeight::SEMIBOLD)))
            .child(ui::txt(meta_line, 10., theme.text_muted).line_height(px(14.5)));

        if let Some(err) = &u.last_error {
            card = card.child(ui::surface(theme.danger_soft, theme.danger, 7.).w_full().px(px(8.)).py(px(5.5))
                .flex().flex_row().items_start().gap(px(5.))
                .child(ui::ico("icons/alert.svg", 12., theme.danger).flex_shrink_0().mt(px(1.5)))
                .child(ui::txt(err.clone(), 10., theme.danger).min_w_0().flex_1().line_height(px(14.5))));
        }
        if let Some(notes) = notes_text {
            let expanded = u.notes_expanded;
            let body = if expanded { notes } else { notes.lines().filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().join("\n") };
            card = card.child(ui::surface(theme.drawer_bg, theme.border, 8.).w_full().px(px(8.5)).py(px(6.)).flex().flex_col().gap(px(4.))
                .child(ui::row_between(4.)
                    .child(ui::row(4.).id("upd-toggle-notes").cursor_pointer().text_size(px(10.5)).font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(theme.text_secondary).on_click(cx.listener(|this, _, _, cx| { this.updater.notes_expanded = !this.updater.notes_expanded; cx.notify(); }))
                        .child("更新说明").child(ui::ico(if expanded { "icons/chevron-up.svg" } else { "icons/chevron-down.svg" }, 11., theme.text_muted)))
                    .child(ui::row(3.).id("upd-open-release").cursor_pointer().text_size(px(10.)).text_color(theme.accent)
                        .hover(move |s| s.text_color(theme.sky)).on_click(move |_, _, _| open_github_url_safe(&release_url))
                        .child("GitHub").child(ui::ico("icons/external-link.svg", 10., theme.accent))))
                .child(ui::txt(body, 10.5, theme.text_secondary).id("upd-notes-body").w_full()
                    .max_h(px(if expanded { 132. } else { 48. })).overflow_y_scroll().line_height(px(15.))));
        }

        let check_fg = if busy { theme.text_muted } else { theme.text_primary };
        let check_btn = ui::row(5.).id("s-upd-check").flex_1().py(px(6.)).px(px(8.)).rounded(px(8.)).justify_center()
            .bg(theme.card_bg).border_1().border_color(theme.border_strong)
            .when(!busy, |el| el.cursor_pointer().hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover))
                .active(move |s| s.bg(theme.card_active)).on_click(cx.listener(|this, _, _, cx| this.trigger_update_check(true, true, cx))))
            .child(ui::ico("icons/refresh.svg", 12., if busy { theme.text_muted } else { theme.text_secondary }))
            .child(ui::txt_w(if u.checking { "检查中…" } else { "检查更新" }, 11., gpui::FontWeight::MEDIUM, check_fg));

        let (pull_bg, pull_bd, pull_fg) = if u.applying { (theme.amber_soft, theme.amber, theme.amber) }
            else if can_pull { (theme.accent, theme.accent, theme.text_on_accent) }
            else { (theme.accent_soft, theme.border_accent, theme.accent) };
        let pull_btn = ui::row(5.).id("s-upd-apply").flex_1().py(px(6.)).px(px(8.)).rounded(px(8.)).justify_center()
            .bg(pull_bg).border_1().border_color(pull_bd)
            .when(!busy, |el| el.cursor_pointer().hover(move |s| if can_pull { s.bg(theme.sky).border_color(theme.sky) } else { s.bg(theme.card_hover).border_color(theme.border_accent) })
                .on_click(cx.listener(|this, _, _, cx| this.trigger_cloud_update(cx))))
            .child(ui::ico(if can_pull { "icons/sparkles.svg" } else { "icons/check.svg" }, 12., pull_fg))
            .child(ui::txt_w(if u.applying { "正在更新…" } else { "一键拉取更新" }, 11., gpui::FontWeight::SEMIBOLD, pull_fg));

        card.child(ui::row(6.).child(check_btn).child(pull_btn)).into_any_element()
    }
}
