use super::*;
use super::quota::{QuotaViewState, entry_belongs_to_provider};
use crate::popup::ui;
use clip_core::{
    AccountEntry, AccountsVault, ImportLayout, compute_totp_now, infer_provider_hint,
    merge_accounts, normalize_site, parse_import_detailed,
};
mod browser_import;
use browser_import::BrowserImport;
use clip_win32::clipboard::{begin_accounts, end_accounts, read_current_clipboard, write_plain_text};

const PASTE_SEPS: &[(&str, &str)] = &[
    ("自动", ""), ("----", "----"), ("|", "|"), ("Tab", "\t"),
    ("-", "-"), ("::", "::"), (":", ":"), (",", ","), ("自定义", "__custom__"),
];
const AGENT_PRESETS: &[&str] = &["Codex", "Antigravity", "Claude", "Cursor", "OpenRouter"];
const QUICK_LOGIN_TTL_SECS: u64 = 180;

fn editor_2fa(entry: Option<&AccountEntry>) -> (&str, bool) {
    match entry {
        Some(e) if !e.second.trim().is_empty() => (&e.second, false),
        _ => ("", true),
    }
}

#[cfg(test)]
mod editor_tests {
    use super::*;

    #[test]
    fn edit_shows_saved_secret_and_new_or_empty_entries_start_masked() {
        let mut entry = AccountEntry::new("Codex".into(), "demo".into(), String::new(),
            "JBSWY3DPEHPK3PXP".into(), "Codex".into(), String::new());
        let (value, masked) = editor_2fa(Some(&entry));
        assert!(!masked);
        assert_eq!(value, entry.second);
        assert!(compute_totp_now(value).is_some());
        assert_eq!(clip_core::accounts::normalize_2fa_secret(value), entry.second);
        assert_eq!(editor_2fa(None), ("", true));
        entry.second.clear();
        assert_eq!(editor_2fa(Some(&entry)), ("", true));
    }
}

fn quota_plugin_for_entry(e: &AccountEntry) -> Option<&'static str> {
    if entry_belongs_to_provider(e, "Codex") { Some("codex") }
    else if entry_belongs_to_provider(e, "Antigravity") { Some("antigravity") }
    else { None }
}

#[derive(Clone)]
pub(super) enum AccountsPage {
    List,
    Edit { editing_id: Option<String>, delete_deadline: Option<Instant> },
    PasteImport {
        sep_idx: usize, layout: ImportLayout, raw_text: String,
        parsed: Option<Vec<AccountEntry>>, parsed_sep: String, err: Option<String>,
    },
    BrowserSync(BrowserImport),
    ResetResearch { provider_id: String },
}

/// RAM-only ephemeral login bundle staged at the top of Win+V (`全部`); zeroed on drop.
pub(super) struct QuickLoginBundle {
    pub label: String, pub user: String, pub password: String, pub totp_secret: String, pub extra_link: String,
    pub staged_at_ms: i64, pub pasted_user: bool, pub pasted_pass: bool, pub pasted_totp: bool, pub pasted_email_otp: bool,
    pub email_otp_code: Option<String>, pub email_otp_received_ms: i64, pub email_otp_subject: String,
    pub email_otp_cursor: Option<i64>, pub email_otp_baseline_cursor: Option<i64>, pub email_otp_baseline_code: Option<String>,
    pub email_otp_baseline_msg_id: Option<String>, pub email_otp_baseline_received_ms: i64,
    pub email_otp_baseline_captured: bool, pub email_otp_is_fresh: bool, pub email_otp_auto_copied: bool,
    pub email_otp_polling: bool, pub email_otp_poll_count: u32, pub email_otp_error: Option<String>,
    pub email_otp_stopped: bool, pub expires_at: Instant,
}

impl Drop for QuickLoginBundle {
    fn drop(&mut self) {
        for s in [&mut self.password, &mut self.totp_secret, &mut self.extra_link] { scrub_ram_string(s); }
        if let Some(ref mut c) = self.email_otp_code { scrub_ram_string(c); }
        if let Some(ref mut b) = self.email_otp_baseline_code { scrub_ram_string(b); }
        if let Some(ref mut m) = self.email_otp_baseline_msg_id { scrub_ram_string(m); }
    }
}

fn scrub_ram_string(s: &mut String) {
    unsafe { for b in s.as_bytes_mut() { std::ptr::write_volatile(b, 0); } }
    s.clear();
}

impl QuickLoginBundle {
    pub fn has_totp(&self) -> bool { !self.totp_secret.is_empty() }
    pub fn has_email_otp_link(&self) -> bool { !self.extra_link.trim().is_empty() && clip_core::is_safe_email_otp_url(&self.extra_link) }
    pub fn remaining_secs(&self) -> u64 { self.expires_at.saturating_duration_since(Instant::now()).as_secs() }
    pub fn is_expired(&self) -> bool { Instant::now() >= self.expires_at }
    pub fn all_pasted(&self) -> bool {
        self.pasted_user && self.pasted_pass && (!self.has_totp() || self.pasted_totp)
            && (!self.has_email_otp_link() || self.pasted_email_otp || self.email_otp_stopped)
    }
    pub fn next_step(&self) -> Option<u8> {
        if !self.pasted_pass { Some(2) }
        else if self.has_totp() && !self.pasted_totp { Some(3) }
        else if self.has_email_otp_link() && !self.pasted_email_otp && self.email_otp_code.is_some() { Some(4) }
        else if !self.pasted_user { Some(1) }
        else { None }
    }
}

pub(super) struct AccountsState {
    pub active: bool, pub vault: Option<AccountsVault>, pub needs_unlock: bool, pub busy: bool,
    pub page: AccountsPage, pub revealed: Option<(String, Instant)>, pub quota: QuotaViewState,
    pub quick_login: Option<QuickLoginBundle>, pub list_state: gpui::ListState,
    pub auto_submit: bool,
    pub auto_login_browser: Option<clip_core::LoginBrowserMode>,
    auto_login: Option<clip_core::AutoLoginHandle>,
    auto_login_status: Option<clip_core::AutoLoginStatus>,
    auto_login_done_at: Option<Instant>,
    auto_login_notified_done: bool,
    auto_login_epoch: u64,
    auto_login_task: Option<gpui::Task<()>>,
    vault_epoch: u64, quick_login_epoch: u64,
    quick_login_task: Option<gpui::Task<()>>, email_otp_task: Option<gpui::Task<()>>, otp_pulse_task: Option<gpui::Task<()>>,
    totp_epoch: u64, totp_task: Option<gpui::Task<()>>,
    pub site_input: Entity<SearchInput>, pub user_input: Entity<SearchInput>, pub pass_input: Entity<SearchInput>,
    pub totp_input: Entity<SearchInput>, pub extra_link_input: Entity<SearchInput>, pub provider_input: Entity<SearchInput>,
    pub alias_input: Entity<SearchInput>, pub import_site_input: Entity<SearchInput>, pub import_sep_input: Entity<SearchInput>,
    pub master_input: Entity<SearchInput>, pub master_confirm_input: Entity<SearchInput>,
}

impl AccountsState {
    pub(super) fn new(theme: Theme, auto_login_browser: Option<clip_core::LoginBrowserMode>, cx: &mut Context<ClipboardPopup>) -> Self {
        let mk = |id, aria, ph, masked, cx: &mut Context<ClipboardPopup>| cx.new(|cx| {
            let mut inp = SearchInput::new_with_id(id, aria, ph, theme, cx);
            if masked { inp.set_masked(true, cx); }
            inp
        });
        Self {
            active: false, vault: None, needs_unlock: false, busy: false, page: AccountsPage::List,
            revealed: None, quota: QuotaViewState::default(), quick_login: None,
            list_state: gpui::ListState::new(0, gpui::ListAlignment::Top, px(200.)),
            auto_submit: true,
            auto_login_browser,
            auto_login: None, auto_login_status: None, auto_login_done_at: None,
            auto_login_notified_done: false, auto_login_epoch: 0, auto_login_task: None,
            vault_epoch: 0, quick_login_epoch: 0, quick_login_task: None, email_otp_task: None,
            otp_pulse_task: None, totp_epoch: 0, totp_task: None,
            site_input: mk("acc-site", "Agent 平台", "例如 Codex / Antigravity / Claude", false, cx),
            user_input: mk("acc-user", "账号", "登录邮箱或用户名", false, cx),
            pass_input: mk("acc-pass", "密码", "输入密码", true, cx),
            totp_input: mk("acc-2fa", "2FA密钥", "选填：Base32 / otpauth:// / 2fa.live 链接", true, cx),
            extra_link_input: mk("acc-link", "接码链接", "选填：https://.../code?token=...", false, cx),
            provider_input: mk("acc-provider", "额度插件关联", "如 Codex / Antigravity", false, cx),
            alias_input: mk("acc-alias", "别名", "如 work（可留空自动取邮箱前缀）", false, cx),
            import_site_input: mk("acc-imp-site", "默认 Agent 平台", "如 Codex（可留空自动识别）", false, cx),
            import_sep_input: mk("acc-imp-sep", "自定义分隔符", "输入分隔符，如 ---- 或 ||", false, cx),
            master_input: mk("acc-master", "主密码", "输入主密码（至少 4 位）", true, cx),
            master_confirm_input: mk("acc-master2", "确认主密码", "再次输入主密码", true, cx),
        }
    }
    fn all_inputs(&self) -> [&Entity<SearchInput>; 11] {
        [&self.site_input, &self.user_input, &self.pass_input, &self.totp_input, &self.extra_link_input,
         &self.provider_input, &self.alias_input, &self.import_site_input, &self.import_sep_input,
         &self.master_input, &self.master_confirm_input]
    }
    pub(super) fn set_theme(&self, theme: Theme, cx: &mut Context<ClipboardPopup>) {
        for inp in self.all_inputs() { inp.update(cx, |i, cx| i.set_theme(theme, cx)); }
    }
    pub(super) fn any_composing(&self, cx: &Context<ClipboardPopup>) -> bool {
        self.all_inputs().iter().any(|i| i.read(cx).composing())
    }
    pub(super) fn clear_sensitive_inputs(&self, window: &Window, cx: &mut Context<ClipboardPopup>) {
        for inp in [&self.pass_input, &self.totp_input, &self.master_input, &self.master_confirm_input] {
            let dirty = { let r = inp.read(cx); !r.text().is_empty() || !r.is_masked() };
            if dirty { inp.update(cx, |i, cx| { i.clear(window, cx); i.set_masked(true, cx); }); }
        }
        if !self.extra_link_input.read(cx).text().is_empty() {
            self.extra_link_input.update(cx, |i, cx| i.clear(window, cx));
        }
    }
}

fn subpage_header(
    title: &'static str, back_id: &'static str, theme: Theme,
    on_back: impl Fn(&mut ClipboardPopup, &mut Window, &mut Context<ClipboardPopup>) + 'static,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    ui::row_between(6.)
        .child(ui::txt_w(title, 13.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
        .child(div().id(back_id).cursor_pointer().px(px(7.)).py(px(3.)).rounded(px(6.))
            .text_size(px(11.5)).text_color(theme.text_secondary).hover(move |s| s.bg(theme.pill_active))
            .on_click(cx.listener(move |this, _, w, cx| on_back(this, w, cx))).child("返回"))
        .into_any_element()
}

fn chip_btn(id: SharedString, label: impl Into<SharedString>, active: bool, flex: bool, theme: Theme) -> gpui::Stateful<gpui::Div> {
    let d = div().id(id).cursor_pointer().px(px(7.5)).py(px(if flex { 4. } else { 2.75 })).rounded(px(6.))
        .border_1().border_color(if active { theme.border_accent } else { theme.border })
        .bg(if active { theme.accent_soft } else { theme.card_bg })
        .text_size(px(10.5)).text_color(if active { theme.accent } else { theme.text_secondary }).child(label.into());
    if flex { d.flex_1().flex().items_center().justify_center() } else { d }
}

impl ClipboardPopup {
    pub(super) fn open_accounts_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings_open = false; self.more_open = false; self.editor = None;
        self.filter_open = false; self.expanded = None;
        self.cancel_feed_job();
        self.active_tab = ActiveTab::Accounts;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.enter_accounts_session(window, cx);
        cx.notify();
    }

    pub(super) fn enter_accounts_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.accounts.active { let _ = begin_accounts(); self.accounts.active = true; }
        self.init_quota_dashboard_on_enter(cx);
        if self.accounts.vault.is_some() { return self.ensure_totp_ticker(cx); }
        self.accounts.page = AccountsPage::List;
        self.accounts.revealed = None;
        self.open_accounts_vault_session(true, window, cx);
    }

    pub(super) fn open_settings_security(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.security_open = true;
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.busy = false;
        if self.accounts.vault.is_none() { self.open_accounts_vault_session(false, window, cx); }
        cx.notify();
    }

    pub(super) fn close_settings_security(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.security_open = false;
        self.accounts.clear_sensitive_inputs(window, cx);
        if self.active_tab != ActiveTab::Accounts {
            self.accounts.quota.clear_totp_cache();
            self.accounts.quota.invalidate_rows();
            self.accounts.list_state.reset(0);
            self.accounts.vault_epoch = self.accounts.vault_epoch.wrapping_add(1);
            self.accounts.vault = None; self.accounts.needs_unlock = false; self.accounts.busy = false;
            if self.accounts.active { end_accounts(); self.accounts.active = false; }
        }
        cx.notify();
    }

    // Offloads DPAPI vault open/decrypt to the background executor (zero UI-thread tab-switch hitch).
    fn open_accounts_vault_session(&mut self, start_totp: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.accounts.busy { return; }
        self.accounts.vault_epoch = self.accounts.vault_epoch.wrapping_add(1);
        let (epoch, dir) = (self.accounts.vault_epoch, AccountsVault::open_dir(self.engine.data_dir()));
        self.accounts.busy = true;
        self.accounts.master_input.update(cx, |i, cx| { i.clear(window, cx); i.set_masked(true, cx); });
        self.spawn_bg(cx, move || {
            let mut v = AccountsVault::new(&dir).map_err(|e| format!("无法初始化账号目录：{e}"))?;
            if v.requires_password() { return Ok::<Option<AccountsVault>, String>(None); }
            v.auto_open().map_err(|e| format!("无法自动解密账号库：{e}"))?;
            Ok(Some(v))
        }, move |view, res, cx| {
            if view.accounts.vault_epoch != epoch { return; }
            view.accounts.busy = false;
            if !view.visible || (view.active_tab != ActiveTab::Accounts && !(view.settings_open && view.security_open)) { return; }
            match res {
                Ok(Some(v)) => {
                    view.accounts.vault = Some(v); view.accounts.needs_unlock = false;
                    view.accounts.quota.bump_vault_ver();
                    view.accounts.quota.clear_totp_cache();
                    if start_totp { view.ensure_totp_ticker(cx); }
                    cx.notify();
                }
                Ok(None) => { view.accounts.vault = None; view.accounts.needs_unlock = true; cx.notify(); }
                Err(msg) => { view.accounts.vault = None; view.accounts.needs_unlock = false; view.set_toast(msg, true, cx); }
            }
        });
    }

    /// Pauses the Accounts tab while the popup stays visible (called on tab switch).
    /// Keeps DPAPI auto-unlock vault, TOTP cache, dashboard, and virtual list warm for instant switches;
    /// still wipes master-password vaults immediately.
    pub(super) fn pause_accounts_session(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.accounts.vault.as_ref().is_none_or(|v| v.uses_password()) {
            self.leave_accounts_session(window, cx);
            return;
        }
        self.accounts.totp_epoch = self.accounts.totp_epoch.wrapping_add(1);
        self.accounts.totp_task = None;
        self.accounts.revealed = None;
        self.cancel_quota_bar_drag();
        self.accounts.page = AccountsPage::List;
        self.accounts.clear_sensitive_inputs(window, cx);
        // The clipboard monitor follows tab visibility, independently of the DPAPI cache.
        if self.accounts.active { end_accounts(); self.accounts.active = false; }
    }

    pub(super) fn leave_accounts_session(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.accounts.vault_epoch = self.accounts.vault_epoch.wrapping_add(1);
        self.accounts.totp_epoch = self.accounts.totp_epoch.wrapping_add(1);
        self.accounts.totp_task = None; self.accounts.vault = None;
        self.accounts.quota.clear_totp_cache();
        self.accounts.quota.invalidate_rows();
        self.accounts.list_state.reset(0);
        self.accounts.needs_unlock = false; self.accounts.busy = false;
        self.cancel_quota_bar_drag();
        self.accounts.revealed = None; self.accounts.page = AccountsPage::List;
        self.accounts.clear_sensitive_inputs(window, cx);
        if self.accounts.active { end_accounts(); self.accounts.active = false; }
    }

    // Only notifies UI when something visible actually changes (no unconditional 1s full re-renders!).
    fn ensure_totp_ticker(&mut self, cx: &mut Context<Self>) {
        if self.accounts.totp_task.is_some() { return; }
        self.accounts.totp_epoch = self.accounts.totp_epoch.wrapping_add(1);
        let (epoch, exec) = (self.accounts.totp_epoch, cx.background_executor().clone());
        self.accounts.totp_task = Some(cx.spawn(async move |this, cx| {
            let mut last_min = clip_core::now_epoch_ms() / 60_000;
            loop {
                exec.timer(Duration::from_secs(1)).await;
                let keep = this.update(cx, |v, cx| {
                    if !v.visible || v.active_tab != ActiveTab::Accounts || v.accounts.totp_epoch != epoch || v.accounts.vault.is_none() {
                        v.accounts.totp_task = None;
                        return false;
                    }
                    let now = clip_core::now_epoch_ms();
                    let mut dirty = v.tick_quota_freshness(now, cx);
                    if v.accounts.revealed.as_ref().is_some_and(|(_, u)| Instant::now() >= *u) { v.accounts.revealed = None; dirty = true; }
                    if now / 60_000 != last_min { last_min = now / 60_000; dirty = true; }
                    let top = v.accounts.list_state.logical_scroll_top().item_ix;
                    let vis_2fa = v.accounts.vault.as_ref().is_some_and(|vt| v.accounts.quota.visible_range_has_2fa(top, 8, &vt.items));
                    let editing_2fa = matches!(v.accounts.page, AccountsPage::Edit { .. }) && !v.accounts.totp_input.read(cx).is_empty();
                    if dirty || vis_2fa || editing_2fa || v.accounts.quota.reset_loading || v.accounts.quota.any_probe_running() { cx.notify(); }
                    true
                }).unwrap_or(false);
                if !keep { break; }
            }
        }));
    }

    fn reset_quick_login_tasks(&mut self) {
        self.accounts.quick_login = None;
        self.accounts.quick_login_epoch = self.accounts.quick_login_epoch.wrapping_add(1);
        self.accounts.quick_login_task = None;
        self.accounts.email_otp_task = None;
        self.accounts.otp_pulse_task = None;
    }

    pub(super) fn prune_expired_quick_login(&mut self) {
        if self.accounts.quick_login.as_ref().is_some_and(|q| q.is_expired()) { self.reset_quick_login_tasks(); }
    }
    pub(super) fn clear_quick_login(&mut self, cx: &mut Context<Self>) { self.reset_quick_login_tasks(); cx.notify(); }

    pub(super) fn ensure_quick_login_ticker(&mut self, cx: &mut Context<Self>) {
        self.prune_expired_quick_login();
        if self.accounts.quick_login.is_none() {
            self.accounts.quick_login_task = None; self.accounts.email_otp_task = None; self.accounts.otp_pulse_task = None;
            return;
        }
        self.ensure_otp_pulse_ticker(cx);
        if self.accounts.quick_login_task.is_some() { return; }
        let (epoch, exec) = (self.accounts.quick_login_epoch, cx.background_executor().clone());
        self.accounts.quick_login_task = Some(cx.spawn(async move |this, cx| {
            loop {
                let wait = this.update(cx, |v, _| {
                    if v.visible && v.active_tab == ActiveTab::All { Duration::from_secs(1) }
                    else { Duration::from_secs(v.accounts.quick_login.as_ref().map_or(0, |q| q.remaining_secs()).clamp(1, 5)) }
                }).unwrap_or(Duration::from_secs(5));
                exec.timer(wait).await;
                let keep = this.update(cx, |v, cx| {
                    if v.accounts.quick_login_epoch != epoch { v.accounts.quick_login_task = None; return false; }
                    if v.accounts.quick_login.as_ref().is_none_or(|q| q.is_expired()) {
                        v.accounts.quick_login = None; v.accounts.quick_login_task = None;
                        v.accounts.email_otp_task = None; v.accounts.otp_pulse_task = None;
                        if v.visible { cx.notify(); }
                        return false;
                    }
                    if v.visible && v.active_tab == ActiveTab::All { cx.notify(); }
                    true
                }).unwrap_or(false);
                if !keep { break; }
            }
        }));
    }

    // Gentle opacity pulse ONLY while Step 4 is actively polling, visible on All tab, and !reduce_motion.
    fn ensure_otp_pulse_ticker(&mut self, cx: &mut Context<Self>) {
        let on = self.visible && self.active_tab == ActiveTab::All && !cx.reduce_motion()
            && self.accounts.quick_login.as_ref().is_some_and(|q| q.email_otp_polling && q.email_otp_code.is_none());
        if !on { self.accounts.otp_pulse_task = None; return; }
        if self.accounts.otp_pulse_task.is_some() { return; }
        let (epoch, exec) = (self.accounts.quick_login_epoch, cx.background_executor().clone());
        self.accounts.otp_pulse_task = Some(cx.spawn(async move |this, cx| loop {
            exec.timer(Duration::from_millis(66)).await;
            let keep = this.update(cx, |v, cx| {
                let alive = v.accounts.quick_login_epoch == epoch && v.visible && v.active_tab == ActiveTab::All
                    && !cx.reduce_motion() && v.accounts.quick_login.as_ref().is_some_and(|q| q.email_otp_polling && q.email_otp_code.is_none());
                if !alive { v.accounts.otp_pulse_task = None; return false; }
                cx.notify();
                true
            }).unwrap_or(false);
            if !keep { break; }
        }));
    }

    fn apply_email_otp_outcome(&mut self, outcome: clip_core::EmailOtpPollOutcome, cx: &mut Context<Self>) -> (bool, Duration) {
        let (mut toast, mut keep, mut wait) = (None, true, Duration::from_secs(3));
        if let Some(ref mut ql) = self.accounts.quick_login {
            ql.email_otp_poll_count = ql.email_otp_poll_count.saturating_add(1);
            match outcome {
                clip_core::EmailOtpPollOutcome::Code(otp) => {
                    ql.email_otp_error = None;
                    let (prev_code, prev_fresh) = (ql.email_otp_code.clone(), ql.email_otp_is_fresh);
                    let fresh = if !ql.email_otp_baseline_captured {
                        ql.email_otp_baseline_captured = true;
                        let arrived = otp.received_at_ms > 0 && otp.received_at_ms >= ql.staged_at_ms.saturating_sub(25_000);
                        if !arrived {
                            ql.email_otp_baseline_cursor = otp.cursor;
                            ql.email_otp_baseline_code = Some(otp.code.clone());
                            ql.email_otp_baseline_msg_id = otp.message_id.clone();
                            ql.email_otp_baseline_received_ms = otp.received_at_ms;
                        }
                        arrived
                    } else {
                        (otp.cursor.is_some() && otp.cursor != ql.email_otp_baseline_cursor)
                            || (otp.message_id.is_some() && otp.message_id != ql.email_otp_baseline_msg_id)
                            || (ql.email_otp_baseline_received_ms > 0 && otp.received_at_ms > ql.email_otp_baseline_received_ms)
                            || (otp.received_at_ms > 0 && otp.received_at_ms >= ql.staged_at_ms.saturating_sub(25_000))
                            || ql.email_otp_baseline_code.as_deref() != Some(otp.code.as_str())
                    };
                    let (fmt, became) = (otp.formatted(), fresh && (!prev_fresh || prev_code.as_deref() != Some(otp.code.as_str())));
                    ql.email_otp_code = Some(otp.code.clone()); ql.email_otp_received_ms = otp.received_at_ms;
                    ql.email_otp_subject = otp.subject; ql.email_otp_cursor = otp.cursor; ql.email_otp_is_fresh = prev_fresh || fresh;
                    if became {
                        let min_ttl = Instant::now() + Duration::from_secs(120);
                        if ql.expires_at < min_ttl { ql.expires_at = min_ttl; }
                        toast = Some(if ql.pasted_pass && !ql.email_otp_auto_copied {
                            let _ = write_plain_text(&otp.code, true);
                            ql.email_otp_auto_copied = true;
                            (format!("收到新邮箱验证码 {fmt}（已自动复制，可直接 Ctrl+V）"), false)
                        } else { (format!("收到新邮箱验证码 {fmt}，按 Win+V 点贴"), false) });
                    }
                }
                clip_core::EmailOtpPollOutcome::Empty => { ql.email_otp_baseline_captured = true; ql.email_otp_error = None; }
                clip_core::EmailOtpPollOutcome::PermanentError(m) => { ql.email_otp_error = Some(m); ql.email_otp_polling = false; ql.email_otp_stopped = true; keep = false; }
                clip_core::EmailOtpPollOutcome::TransientError(m) => { ql.email_otp_error = Some(m); wait = Duration::from_secs(5); }
            }
            if ql.is_expired() || ql.pasted_email_otp || ql.email_otp_stopped { ql.email_otp_polling = false; keep = false; }
        } else { keep = false; }
        if let Some((m, w)) = toast { self.set_toast(m, w, cx); }
        else if self.visible && self.active_tab == ActiveTab::All { cx.notify(); }
        (keep, wait)
    }

    fn start_email_otp_poller(&mut self, cx: &mut Context<Self>) {
        let Some(ref mut ql) = self.accounts.quick_login else { return };
        if !ql.has_email_otp_link() || ql.pasted_email_otp { return; }
        ql.email_otp_polling = true; ql.email_otp_stopped = false;
        let (url, epoch, exec) = (ql.extra_link.clone(), self.accounts.quick_login_epoch, cx.background_executor().clone());
        self.ensure_otp_pulse_ticker(cx);
        self.accounts.email_otp_task = Some(cx.spawn(async move |this, cx| loop {
            let u = url.clone();
            let out = exec.spawn(async move { clip_core::fetch_email_otp(&u) }).await;
            let next = this.update(cx, |v, cx| {
                if v.accounts.quick_login_epoch != epoch { return None; }
                let (keep, wait) = v.apply_email_otp_outcome(out, cx);
                if keep { Some(wait) } else { v.accounts.email_otp_task = None; v.accounts.otp_pulse_task = None; None }
            }).ok().flatten();
            let Some(wait) = next else { break };
            exec.timer(wait).await;
            let alive = this.update(cx, |v, _| v.accounts.quick_login_epoch == epoch
                && v.accounts.quick_login.as_ref().is_some_and(|q| !q.is_expired() && !q.pasted_email_otp && !q.email_otp_stopped)).unwrap_or(false);
            if !alive { break; }
        }));
    }

    fn trigger_manual_email_otp_poll(&mut self, cx: &mut Context<Self>) {
        let Some(ref mut ql) = self.accounts.quick_login else { return };
        if !ql.has_email_otp_link() { return; }
        let min_ttl = Instant::now() + Duration::from_secs(90);
        if ql.expires_at < min_ttl { ql.expires_at = min_ttl; }
        ql.pasted_email_otp = false; ql.email_otp_stopped = false; ql.email_otp_error = None;
        self.accounts.email_otp_task = None;
        self.start_email_otp_poller(cx);
        self.set_toast("正在重新拉取邮箱验证码…", false, cx);
    }

    /// Stage `[account, password, live 2FA, (optional auto-polled email OTP)]` into top of `Win+V`.
    pub(super) fn stage_quick_login(&mut self, entry: &AccountEntry, display_label: String, window: &mut Window, cx: &mut Context<Self>) {
        let (has_2fa, has_link) = (!entry.second.trim().is_empty(), !entry.extra_link.trim().is_empty() && clip_core::is_safe_email_otp_url(&entry.extra_link));
        let _ = write_plain_text(&entry.user, true);
        self.reset_quick_login_tasks();
        self.accounts.quick_login = Some(QuickLoginBundle {
            label: display_label, user: entry.user.clone(), password: entry.password.clone(),
            totp_secret: entry.second.clone(), extra_link: entry.extra_link.clone(),
            staged_at_ms: clip_core::now_epoch_ms(),
            pasted_user: false, pasted_pass: false, pasted_totp: false, pasted_email_otp: false,
            email_otp_code: None, email_otp_received_ms: 0, email_otp_subject: String::new(),
            email_otp_cursor: None, email_otp_baseline_cursor: None, email_otp_baseline_code: None,
            email_otp_baseline_msg_id: None, email_otp_baseline_received_ms: 0,
            email_otp_baseline_captured: false, email_otp_is_fresh: false, email_otp_auto_copied: false,
            email_otp_polling: has_link, email_otp_poll_count: 0, email_otp_error: None, email_otp_stopped: false,
            expires_at: Instant::now() + Duration::from_secs(QUICK_LOGIN_TTL_SECS),
        });
        self.leave_accounts_session(window, cx);
        self.active_tab = ActiveTab::All;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.refresh_list_with_cx(cx);
        self.ensure_quick_login_ticker(cx);
        if has_link { self.start_email_otp_poller(cx); }
        self.set_toast(match (has_2fa, has_link) {
            (true, true) => "已备好三连（账号已复制）· 正在后台轮询邮箱验证码",
            (true, false) => "已备好三连（账号已复制），按 Win+V 点贴",
            (false, true) => "已备好两连（账号已复制）· 正在后台轮询邮箱验证码",
            (false, false) => "已备好两连（账号已复制），按 Win+V 点贴",
        }, false, cx);
    }

    fn paste_quick_login_step(&mut self, step: u8, window: &mut Window, cx: &mut Context<Self>) {
        enum Act { Paste(String), Url(String), Repoll }
        let extend = |ql: &mut QuickLoginBundle| {
            if ql.has_email_otp_link() && !ql.pasted_email_otp {
                let m = Instant::now() + Duration::from_secs(90);
                if ql.expires_at < m { ql.expires_at = m; }
            }
        };
        let act = {
            let Some(ref mut ql) = self.accounts.quick_login else { return };
            if ql.is_expired() {
                self.reset_quick_login_tasks();
                return self.set_toast("快速登录已过期并自动清空", true, cx);
            }
            let a = match step {
                1 => { ql.pasted_user = true; Act::Paste(ql.user.clone()) }
                2 => { ql.pasted_pass = true; extend(ql); Act::Paste(ql.password.clone()) }
                3 => { ql.pasted_totp = true; extend(ql); Act::Paste(compute_totp_now(&ql.totp_secret).map_or_else(|| ql.totp_secret.clone(), |t| t.code)) }
                4 => if let Some(c) = ql.email_otp_code.clone() {
                    ql.pasted_email_otp = true; ql.email_otp_polling = false; ql.email_otp_stopped = true; Act::Paste(c)
                } else if ql.email_otp_stopped && ql.email_otp_error.is_some() { Act::Url(ql.extra_link.clone()) }
                else { Act::Repoll }
                _ => return,
            };
            if ql.all_pasted() { let s = Instant::now() + Duration::from_secs(20); if ql.expires_at > s { ql.expires_at = s; } }
            a
        };
        match act {
            Act::Paste(t) => self.execute_paste_raw_text(t, window, cx),
            Act::Url(u) => self.open_external_url(&u, cx),
            Act::Repoll => self.trigger_manual_email_otp_poll(cx),
        }
    }

    /// Starts anti-bot-safe Win32 auto-login for a Codex account.
    /// Uses a valid OpenAI OAuth URL already in clipboard (fast path), or passes `oauth_url: None`
    /// so Phase 0 automatically signs out of Codex Desktop and captures the login link.
    pub(super) fn start_codex_auto_switch(&mut self, entry: &AccountEntry, display_label: String, window: &mut Window, cx: &mut Context<Self>) {
        if entry.password.is_empty() {
            return self.set_toast("该账号未保存密码，无法自动切号", true, cx);
        }
        let clip_url = clip_win32::clipboard::read_clipboard_plain_text_raw(256 * 1024)
            .ok().flatten()
            .map(|s| s.trim().trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>')).trim().to_string())
            .unwrap_or_default();
        let oauth_url = clip_core::is_allowed_openai_oauth_url(&clip_url).then_some(clip_url);
        let needs_desktop_prep = oauth_url.is_none();
        if let Some(prev) = self.accounts.auto_login.take() {
            prev.cancel();
        }
        let browser_mode = self.effective_auto_login_browser();
        let corner = clip_core::LoginWindowCorner::from_config_str(&self.engine.config().auto_login_window_corner)
            .unwrap_or(clip_core::LoginWindowCorner::TopRight);
        clip_core::set_login_window_corner(corner);
        let profile_dir = browser_mode
            .is_persistent()
            .then(|| clip_core::account_login_profile_dir(self.engine.data_dir(), &entry.user))
            .flatten();
        let req = clip_core::AutoLoginRequest {
            oauth_url,
            account_label: display_label,
            email: entry.user.clone(),
            password: entry.password.clone(),
            totp_secret: entry.second.clone(),
            email_otp_link: entry.extra_link.clone(),
            auto_submit: self.accounts.auto_submit,
            browser_mode: Some(browser_mode),
            profile_dir,
        };
        let handle = match clip_core::start_auto_login(req) {
            Ok(h) => h,
            Err(e) => return self.set_toast(format!("无法启动自动切号：{e}"), true, cx),
        };
        let init_status = handle.status();
        self.reset_quick_login_tasks();
        self.engine.set_auto_login_handle(Some(handle.clone()));
        self.accounts.auto_login = Some(handle);
        self.accounts.auto_login_status = Some(init_status);
        self.accounts.auto_login_done_at = None;
        self.accounts.auto_login_notified_done = false;
        self.accounts.auto_login_epoch = self.accounts.auto_login_epoch.wrapping_add(1);
        self.accounts.auto_login_task = None;

        self.active_tab = ActiveTab::All;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.ensure_auto_login_ticker(cx);
        if needs_desktop_prep {
            // Hide immediately so the popup never covers Codex Desktop's bottom-left profile button.
            // `ExternalDismiss` avoids restoring an unrelated window over Codex, leaves `auto_login`
            // ticking, and keeps `ActiveTab::All` selected so reopening Win+V shows live progress.
            self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
        } else {
            self.leave_accounts_session(window, cx);
            self.refresh_list_with_cx(cx);
            self.set_toast(format!("已打开{}窗口，正在自动切号…", browser_mode.as_str()), false, cx);
        }
    }

    pub(super) fn toggle_auto_submit(&mut self, cx: &mut Context<Self>) {
        let next = !self.accounts.auto_submit;
        self.accounts.auto_submit = next;
        if let Some(ref handle) = self.accounts.auto_login {
            handle.set_auto_submit(next);
        }
        if let Some(ref mut st) = self.accounts.auto_login_status {
            st.auto_submit = next;
        }
        cx.notify();
    }

    pub(super) fn effective_auto_login_browser(&self) -> clip_core::LoginBrowserMode {
        self.accounts.auto_login_browser.unwrap_or_else(|| {
            static DEFAULT_MODE: std::sync::OnceLock<clip_core::LoginBrowserMode> = std::sync::OnceLock::new();
            *DEFAULT_MODE.get_or_init(|| {
                if clip_core::find_browser_kind(clip_core::BrowserKind::Chrome).is_some() {
                    clip_core::LoginBrowserMode::ChromeProfile
                } else {
                    clip_core::LoginBrowserMode::EdgeInPrivate
                }
            })
        })
    }

    pub(super) fn set_auto_login_browser(&mut self, mode: clip_core::LoginBrowserMode, cx: &mut Context<Self>) {
        let kind = mode.browser_kind();
        if clip_core::find_browser_kind(kind).is_none() {
            return self.set_toast(format!("未检测到 {} 浏览器，请先安装", kind.short_label()), true, cx);
        }
        self.accounts.auto_login_browser = Some(mode);
        let key = mode.config_key().to_string();
        self.engine.update_config(|c| c.auto_login_browser = key);
        let detail = if mode.is_persistent() {
            "切号已切换为 Chrome 专属配置（按账号保留可信设备态，免重复验码）".to_string()
        } else {
            format!("切号浏览器已切换为 {}", mode.as_str())
        };
        self.set_toast(detail, false, cx);
    }

    fn stop_auto_login(&mut self, cx: &mut Context<Self>) {
        if let Some(handle) = self.accounts.auto_login.take() {
            handle.cancel();
        }
        self.engine.set_auto_login_handle(None);
        self.accounts.auto_login_status = None;
        self.accounts.auto_login_done_at = None;
        self.accounts.auto_login_notified_done = false;
        self.accounts.auto_login_epoch = self.accounts.auto_login_epoch.wrapping_add(1);
        self.accounts.auto_login_task = None;
        cx.notify();
    }

    pub(super) fn sync_auto_login_from_engine(&mut self, needs_desktop_prep: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(handle) = self.engine.auto_login_handle() else {
            self.accounts.auto_login = None;
            self.accounts.auto_login_status = None;
            self.accounts.auto_login_done_at = None;
            self.accounts.auto_login_notified_done = false;
            self.accounts.auto_login_epoch = self.accounts.auto_login_epoch.wrapping_add(1);
            self.accounts.auto_login_task = None;
            if self.visible { cx.notify(); }
            return;
        };
        let init_status = handle.status();
        self.reset_quick_login_tasks();
        self.accounts.auto_login = Some(handle);
        self.accounts.auto_login_status = Some(init_status);
        self.accounts.auto_login_done_at = None;
        self.accounts.auto_login_notified_done = false;
        self.accounts.auto_login_epoch = self.accounts.auto_login_epoch.wrapping_add(1);
        self.accounts.auto_login_task = None;
        self.active_tab = ActiveTab::All;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.ensure_auto_login_ticker(cx);
        if needs_desktop_prep && self.visible {
            self.hide_popup_with_reason(HideReason::ExternalDismiss, window, cx);
        } else if self.visible {
            self.leave_accounts_session(window, cx);
            self.refresh_list_with_cx(cx);
        }
    }

    fn ensure_auto_login_ticker(&mut self, cx: &mut Context<Self>) {
        if self.accounts.auto_login_task.is_some() || self.accounts.auto_login.is_none() {
            return;
        }
        let (epoch, exec) = (self.accounts.auto_login_epoch, cx.background_executor().clone());
        self.accounts.auto_login_task = Some(cx.spawn(async move |this, cx| loop {
            exec.timer(Duration::from_millis(250)).await;
            let keep = this.update(cx, |v, cx| {
                if v.accounts.auto_login_epoch != epoch {
                    v.accounts.auto_login_task = None;
                    return false;
                }
                let Some(ref handle) = v.accounts.auto_login else {
                    v.accounts.auto_login_task = None;
                    return false;
                };
                let status = handle.status();
                let changed = v.accounts.auto_login_status.as_ref() != Some(&status);
                let is_done = status.stage == clip_core::AutoLoginStage::Done;
                let is_failed = status.stage == clip_core::AutoLoginStage::Failed;
                let terminal = matches!(
                    status.stage,
                    clip_core::AutoLoginStage::Done
                        | clip_core::AutoLoginStage::Cancelled
                        | clip_core::AutoLoginStage::Failed
                );
                v.accounts.auto_login_status = Some(status);

                if is_done && !v.accounts.auto_login_notified_done {
                    v.accounts.auto_login_notified_done = true;
                    v.accounts.auto_login_done_at = Some(Instant::now());
                    if let Some(done) = &v.accounts.auto_login_status {
                        v.set_toast(done.message.clone(), done.error.is_some(), cx);
                    }
                } else if is_done && v.accounts.auto_login_done_at.is_some_and(|t| t.elapsed() >= Duration::from_secs(6)) {
                    v.accounts.auto_login = None;
                    v.accounts.auto_login_status = None;
                    v.accounts.auto_login_done_at = None;
                    v.accounts.auto_login_task = None;
                    if v.visible { cx.notify(); }
                    return false;
                } else if terminal && !is_done {
                    let fail_msg = (is_failed && !v.accounts.auto_login_notified_done)
                        .then(|| {
                            v.accounts.auto_login_notified_done = true;
                            v.accounts.auto_login_status.as_ref().map(|s| s.message.clone())
                        })
                        .flatten();
                    v.accounts.auto_login_task = None;
                    if let Some(msg) = fail_msg {
                        v.set_toast(msg, true, cx);
                    } else if v.visible {
                        cx.notify();
                    }
                    return false;
                } else if (changed || v.accounts.auto_login_status.as_ref().is_some_and(|s| s.active))
                    && v.visible && v.active_tab == ActiveTab::All
                {
                    cx.notify();
                }
                true
            }).unwrap_or(false);
            if !keep { break; }
        }));
    }

    fn render_auto_login_card(&self, status: &clip_core::AutoLoginStatus, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        use clip_core::AutoLoginStage as S;
        let (border, fg, soft_bg) = match status.stage {
            S::PausedHumanCheck | S::PausedConsent => (theme.amber, theme.amber, theme.amber_soft),
            S::Done if status.error.is_some() => (theme.amber, theme.amber, theme.amber_soft),
            S::Done => (theme.emerald, theme.emerald, theme.emerald_soft),
            S::Failed => (theme.danger, theme.danger, theme.danger_soft),
            S::Cancelled => (theme.border_strong, theme.text_muted, theme.card_bg),
            _ => (theme.border_accent, theme.accent, theme.accent_soft),
        };
        let pulse = if status.active && !cx.reduce_motion() {
            let p = self.accounts.quota.pulse_opacity(clip_core::now_epoch_ms(), false);
            0.45 + 0.55 * ((p - 0.44) / 0.56).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let title = format!("自动切号 · {}", status.account_label);
        let btn_lbl = if status.active { "停止" } else { "关闭" };
        let browser_pill = if !status.browser.is_empty() {
            Some(status.browser.clone())
        } else if status.stage == S::PreparingDesktop {
            Some("Codex 准备".to_string())
        } else {
            None
        };
        let step_pill = if status.stage == S::PreparingDesktop && status.step == 0 {
            Some("准备".to_string())
        } else if status.total_steps > 0 {
            Some(format!("{}/{}", status.step, status.total_steps))
        } else {
            None
        };
        ui::card(theme.panel_bg, border, 8.5, 10.).flex().flex_col().gap(px(5.))
            .child(ui::row_between(5.)
                .child(ui::row(5.).flex_1().min_w_0()
                    .child(div().size(px(6.5)).flex_shrink_0().rounded_full().bg(fg).opacity(pulse))
                    .child(ui::txt_w(title, 11., gpui::FontWeight::SEMIBOLD, theme.text_primary).flex_1().min_w_0().whitespace_nowrap().overflow_hidden())
                    .when_some(browser_pill, |r, lbl| r.child(ui::pill(lbl, theme.card_bg, theme.text_secondary).flex_shrink_0().text_size(px(9.))))
                    .when_some(step_pill, |r, lbl| r.child(ui::pill(lbl, soft_bg, fg).flex_shrink_0().font_family("Consolas").text_size(px(9.)))))
                .child(ui::row(4.).flex_shrink_0()
                    .when(status.active, |r| {
                        let on = self.accounts.auto_submit;
                        let (bg, fg) = if on { (theme.accent_soft, theme.accent) } else { (theme.emerald_soft, theme.emerald) };
                        r.child(ui::btn("al-auto-sub", 19., 6., bg, theme.card_hover, rgba(0x00000000), fg)
                            .rounded(px(5.)).text_size(px(9.5)).font_weight(gpui::FontWeight::MEDIUM)
                            .tooltip(tooltip("切换自动按回车继续 / 仅填表由你手动点继续（更低风控）", theme))
                            .on_click(cx.listener(|this, _, _, cx| this.toggle_auto_submit(cx)))
                            .child(if on { "自动继续" } else { "仅填表" }))
                    })
                    .child(ui::btn("al-stop", 19., 7., theme.card_bg, theme.card_hover, theme.border, if status.active { theme.danger } else { theme.text_muted })
                        .rounded(px(5.)).text_size(px(9.5))
                        .on_click(cx.listener(|this, _, _, cx| this.stop_auto_login(cx)))
                        .child(btn_lbl))))
            .child(ui::txt(status.message.clone(), 10.5, fg).line_height(px(14.5)))
            .when_some(status.error.as_ref().filter(|e| !e.is_empty() && e.as_str() != status.message.as_str()), |c, err| {
                c.child(ui::txt(err.clone(), 9.5, theme.danger))
            })
            .into_any_element()
    }

    pub(super) fn render_quick_login_banner(&self, theme: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let auto_card = self.accounts.auto_login_status.as_ref().map(|s| self.render_auto_login_card(s, theme, cx));
        let Some(ql) = self.accounts.quick_login.as_ref().filter(|q| !q.is_expired()) else {
            return auto_card;
        };
        let (rem, has_totp, next, done, has_link) = (ql.remaining_secs(), ql.has_totp(), ql.next_step(), ql.all_pasted(), !ql.extra_link.is_empty());
        let totp_now = if has_totp { self.accounts.quota.cached_totp(&ql.totp_secret) } else { None };
        let (link_open, link_cp, now_ms) = (ql.extra_link.clone(), ql.extra_link.clone(), clip_core::now_epoch_ms());
        let pulse = self.accounts.quota.pulse_opacity(now_ms, cx.reduce_motion());

        let step_row = |id: &'static str, step: u8, tag: &'static str, val: AnyElement, pasted: bool, is_next: bool, hint: String, cx: &mut Context<Self>| {
            ui::row_between(6.).id(id).h(px(27.)).px(px(8.)).rounded(px(7.)).cursor_pointer()
                .bg(if is_next { theme.accent_soft } else { theme.card_bg })
                .border_1().border_color(if is_next { theme.border_accent } else { theme.border })
                .hover(move |s| s.bg(theme.card_hover))
                .on_click(cx.listener(move |this, _, w, cx| this.paste_quick_login_step(step, w, cx)))
                .child(ui::row(6.).flex_1().min_w_0()
                    .child(div().size(px(16.)).flex_shrink_0().rounded(px(4.5))
                        .bg(if pasted { theme.emerald_soft } else if is_next { theme.accent } else { theme.panel_bg })
                        .flex().items_center().justify_center().font_family("Consolas").text_size(px(9.5)).font_weight(gpui::FontWeight::BOLD)
                        .text_color(if pasted { theme.emerald } else if is_next { theme.text_on_accent } else { theme.text_muted })
                        .child(if pasted { "✓".into() } else { step.to_string() }))
                    .child(ui::txt_w(tag, 10.5, gpui::FontWeight::SEMIBOLD, if is_next { theme.accent } else { theme.text_secondary }).flex_shrink_0().w(px(26.)))
                    .child(val))
                .child(ui::txt_w(hint, 10., if is_next { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL },
                    if pasted { theme.emerald } else if is_next { theme.accent } else { theme.text_muted }).flex_shrink_0())
        };

        let user_val = ui::txt(ql.user.clone(), 11., theme.text_primary).flex_1().min_w_0().whitespace_nowrap().overflow_hidden().into_any_element();
        let pass_val = ui::txt("•".repeat(ql.password.chars().count().clamp(6, 12)), 11., theme.text_secondary).flex_1().min_w_0().font_family("Consolas").into_any_element();

        let ql_card = ui::card(theme.panel_bg, if done { theme.emerald } else { theme.border_accent }, 8.5, 10.).flex().flex_col().gap(px(5.))
            .child(ui::row_between(5.)
                .child(ui::row(5.).flex_1().min_w_0()
                    .child(ui::ico("icons/zap.svg", 12., if done { theme.emerald } else { theme.accent }))
                    .child(ui::txt_w(ql.label.clone(), 11., gpui::FontWeight::SEMIBOLD, theme.text_primary).flex_1().min_w_0().whitespace_nowrap().overflow_hidden())
                    .child(ui::txt(format!("{}:{:02}", rem / 60, rem % 60), 9.5, theme.text_muted).flex_shrink_0().font_family("Consolas")))
                .child(ui::row(4.).flex_shrink_0()
                    .when(has_link, |r| r.child(ui::btn("ql-open-link", 19., 6., theme.sky_soft, theme.pill_active, rgba(0x00000000), theme.sky)
                        .rounded(px(5.)).text_size(px(9.5)).font_weight(gpui::FontWeight::MEDIUM)
                        .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&link_open, cx)))
                        .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| this.acc_copy_secret(&link_cp, "接码链接", cx)))
                        .child("接码")))
                    .child(ui::btn("ql-clear", 19., 6., theme.card_bg, theme.card_hover, theme.border, theme.text_muted)
                        .rounded(px(5.)).text_size(px(9.5)).on_click(cx.listener(|this, _, _, cx| this.clear_quick_login(cx))).child("清空"))))
            .child(step_row("ql-step-1", 1, "账号", user_val, ql.pasted_user, next == Some(1), if ql.pasted_user { "已粘贴" } else { "已复制 · 点贴" }.into(), cx))
            .child(step_row("ql-step-2", 2, "密码", pass_val, ql.pasted_pass, next == Some(2), if ql.pasted_pass { "已粘贴" } else { "点击粘贴" }.into(), cx))
            .when(has_totp, |card| {
                let (el, hint) = match totp_now {
                    Some(ref t) => {
                        let urg = t.remaining_secs <= 5;
                        (ui::row(6.).flex_1().child(ui::txt_w(t.formatted(), 12.5, gpui::FontWeight::BOLD, if urg { theme.amber } else { theme.accent }).font_family("Consolas"))
                            .child(ui::txt(format!("{}s", t.remaining_secs), 9.5, if urg { theme.amber } else { theme.text_muted }).font_family("Consolas")).into_any_element(),
                         if ql.pasted_totp { "已粘贴" } else { "点贴实时码" })
                    }
                    None => (ui::txt("备用 2FA 信息", 10.5, theme.text_secondary).flex_1().into_any_element(), if ql.pasted_totp { "已粘贴" } else { "点击粘贴" }),
                };
                card.child(step_row("ql-step-3", 3, "2FA", el, ql.pasted_totp, next == Some(3), hint.into(), cx))
            })
            .when(ql.has_email_otp_link(), |card| {
                let is_fresh = ql.email_otp_is_fresh && ql.email_otp_code.is_some();
                let is_next = next == Some(4) || (is_fresh && !ql.pasted_email_otp);
                let age = if ql.email_otp_received_ms > 0 {
                    let s = (now_ms - ql.email_otp_received_ms).max(0) / 1000;
                    if s < 60 { format!("{s}s前") } else if s < 3600 { format!("{}m前", s / 60) } else { format!("{}h前", s / 3600) }
                } else { String::new() };
                let (val_el, hint) = if let Some(ref c) = ql.email_otp_code {
                    let fmt = if c.len() == 6 { format!("{} {}", &c[..3], &c[3..]) } else if c.len() == 8 { format!("{} {}", &c[..4], &c[4..]) } else { c.clone() };
                    let el = ui::row(5.).flex_1().min_w_0()
                        .child(ui::txt_w(fmt, 12.5, gpui::FontWeight::BOLD, if ql.email_otp_is_fresh { theme.emerald } else { theme.text_secondary }).font_family("Consolas"))
                        .when(ql.email_otp_is_fresh, |r| r.child(ui::pill("新码", theme.emerald_soft, theme.emerald).px(px(3.5)).py(px(0.5)).rounded(px(3.5)).text_size(px(8.5)).font_weight(gpui::FontWeight::BOLD)))
                        .when(!ql.email_otp_is_fresh && !age.is_empty(), |r| r.child(ui::txt(age, 9., theme.text_muted).font_family("Consolas"))).into_any_element();
                    (el, if ql.pasted_email_otp { "已粘贴" } else if ql.email_otp_is_fresh { "点贴新码" } else if ql.email_otp_polling { "点贴 · 轮询" } else { "点击粘贴" })
                } else if ql.email_otp_stopped {
                    (ui::txt(ql.email_otp_error.clone().unwrap_or_else(|| "链接无效或已过期".into()), 10., theme.amber).flex_1().min_w_0().overflow_hidden().whitespace_nowrap().into_any_element(), "打开网页")
                } else {
                    let txt = if ql.email_otp_error.is_some() { format!("重试轮询 #{}", ql.email_otp_poll_count) }
                        else if ql.email_otp_poll_count > 0 { format!("等待新邮件… #{}", ql.email_otp_poll_count) } else { "轮询邮箱验证码…".into() };
                    let op = if ql.email_otp_polling { 0.45 + 0.55 * ((pulse - 0.44) / 0.56).clamp(0.0, 1.0) } else { 1.0 };
                    (ui::row(5.).flex_1().min_w_0()
                        .child(div().size(px(6.)).flex_shrink_0().rounded_full().bg(if ql.email_otp_error.is_some() { theme.amber } else { theme.sky }).opacity(op))
                        .child(ui::txt(txt, 10., if ql.email_otp_error.is_some() { theme.amber } else { theme.text_muted }).flex_1().min_w_0().overflow_hidden().whitespace_nowrap()).into_any_element(), "等待中")
                };
                card.child(ui::row(4.).w_full()
                    .child(div().flex_1().min_w_0().child(step_row("ql-step-4", 4, "邮箱", val_el, ql.pasted_email_otp, is_next, hint.into(), cx)))
                    .child(ui::icon_btn("ql-email-refresh", 27., "icons/refresh.svg", 11., theme.sky, theme.card_hover)
                        .flex_shrink_0().rounded(px(7.)).bg(theme.card_bg).border_1().border_color(theme.border)
                        .tooltip(tooltip("立即刷新邮箱验证码", theme))
                        .on_click(cx.listener(|this, _, _, cx| { cx.stop_propagation(); this.trigger_manual_email_otp_poll(cx); }))))
            })
            .into_any_element();
        Some(match auto_card {
            Some(ac) => ui::col_full(6.).child(ac).child(ql_card).into_any_element(),
            None => ql_card,
        })
    }

    pub(super) fn acc_copy_secret(&mut self, text: &str, label: &str, cx: &mut Context<Self>) {
        match write_plain_text(text, true) {
            Ok(_) => self.set_toast(format!("已复制{label}（隐私保护中，不录入历史）"), false, cx),
            Err(e) => self.set_toast(format!("复制失败：{e}"), true, cx),
        }
    }

    pub(super) fn open_external_url(&mut self, url: &str, cx: &mut Context<Self>) {
        let (t, low) = (url.trim(), url.trim().to_ascii_lowercase());
        if !(low.starts_with("https://") || low.starts_with("http://")) { return self.set_toast("仅支持打开 http/https 链接", true, cx); }
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "start", "", t]);
        #[cfg(windows)] { use std::os::windows::process::CommandExt; cmd.creation_flags(0x0800_0000); }
        match cmd.spawn() {
            Ok(_) => self.set_toast("已在浏览器中打开链接", false, cx),
            Err(e) => self.set_toast(format!("无法打开链接：{e}"), true, cx),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn populate_editor(&mut self, site: String, user: String, provider: String, alias: String, entry: Option<&AccountEntry>, focus_pass: bool, window: &mut Window, cx: &mut Context<Self>) {
        let editing_id = entry.map(|e| e.id.clone());
        let extra_link = entry.map(|e| e.extra_link.clone()).unwrap_or_default();
        self.accounts.site_input.update(cx, |i, cx| i.set_text(site, window, cx));
        self.accounts.user_input.update(cx, |i, cx| i.set_text(user, window, cx));
        self.accounts.pass_input.update(cx, |i, cx| { i.clear(window, cx); i.set_masked(true, cx); });
        self.accounts.totp_input.update(cx, |i, cx| {
            let (secret, masked) = editor_2fa(entry);
            i.set_masked(masked, cx);
            i.set_text(secret, window, cx);
        });
        self.accounts.extra_link_input.update(cx, |i, cx| i.set_text(extra_link, window, cx));
        self.accounts.provider_input.update(cx, |i, cx| i.set_text(provider, window, cx));
        self.accounts.alias_input.update(cx, |i, cx| i.set_text(alias, window, cx));
        self.accounts.page = AccountsPage::Edit { editing_id, delete_deadline: None };
        let fh = if focus_pass { self.accounts.pass_input.read(cx).focus_handle(cx) } else { self.accounts.user_input.read(cx).focus_handle(cx) };
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(super) fn open_account_editor_prefilled(&mut self, site: String, user: String, provider: String, alias: String, window: &mut Window, cx: &mut Context<Self>) {
        self.populate_editor(site, user, provider, alias, None, true, window, cx);
    }

    pub(super) fn open_account_editor(&mut self, entry: Option<&AccountEntry>, window: &mut Window, cx: &mut Context<Self>) {
        match entry {
            Some(e) => self.populate_editor(e.site.clone(), e.user.clone(), e.provider.clone(), e.alias.clone(), Some(e), false, window, cx),
            None => self.populate_editor("Codex".into(), String::new(), "Codex".into(), String::new(), None, false, window, cx),
        }
    }

    fn save_account_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let AccountsPage::Edit { editing_id, .. } = &self.accounts.page else { return };
        let editing_id = editing_id.clone();
        let site_raw = self.accounts.site_input.read(cx).text().trim().to_string();
        let user = self.accounts.user_input.read(cx).text().trim().to_string();
        let pass_in = self.accounts.pass_input.read(cx).text().to_string();
        let mut extra_link = self.accounts.extra_link_input.read(cx).text().trim().to_string();
        let mut totp_in = clip_core::accounts::normalize_2fa_secret(self.accounts.totp_input.read(cx).text().trim());
        if totp_in.is_empty() && clip_store::auth_preview::parse_totp_url(&extra_link).is_some() {
            totp_in = clip_core::accounts::normalize_2fa_secret(&extra_link);
            extra_link.clear();
        }
        let mut provider = self.accounts.provider_input.read(cx).text().trim().to_string();
        let mut alias = self.accounts.alias_input.read(cx).text().trim().to_string();

        let Some(vault) = self.accounts.vault.as_mut() else { return };
        let ex = editing_id.as_deref().and_then(|id| vault.items.iter().find(|e| e.id == id)).cloned();
        let password = if pass_in.is_empty() { ex.as_ref().map_or_else(String::new, |e| e.password.clone()) } else { pass_in };
        let second = if totp_in.is_empty() { ex.as_ref().map_or_else(String::new, |e| e.second.clone()) } else { totp_in };
        let (url, note) = ex.as_ref().map_or_else(|| (String::new(), String::new()), |e| (e.url.clone(), e.note.clone()));
        if user.is_empty() || password.is_empty() { return self.set_toast("请填写账号和密码", true, cx); }
        let site = normalize_site(&site_raw);
        if provider.is_empty() { provider = infer_provider_hint(&site, &url, &extra_link); }
        if alias.is_empty() { alias = user.split('@').next().unwrap_or(&user).to_string(); }
        let mut entry = AccountEntry::with_details(site, user, password, second, provider, alias, "AI 开发".into(), url, extra_link, note);
        if let Some(id) = editing_id.clone() { entry.id = id; }

        let mut next: Vec<_> = vault.items.iter().filter(|e| Some(e.id.as_str()) != editing_id.as_deref()).cloned().collect();
        if next.iter().any(|e| e.site.eq_ignore_ascii_case(&entry.site) && e.user.eq_ignore_ascii_case(&entry.user)) {
            return self.set_toast("同一平台下已存在相同账号", true, cx);
        }
        let target = quota_plugin_for_entry(&entry).map(|pid| (pid, entry.user.clone()));
        next.push(entry);
        match vault.save(next) {
            Ok(()) => {
                if let Some((pid, email)) = target {
                    let _ = clip_core::restore_quota_account(&AccountsVault::quota_dir(self.engine.data_dir()), pid, &email);
                    self.reload_quota_dashboard_fast(cx);
                }
                self.accounts.quota.bump_vault_ver();
                self.accounts.quota.clear_totp_cache();
                self.accounts.clear_sensitive_inputs(window, cx);
                self.accounts.page = AccountsPage::List;
                self.set_toast(if editing_id.is_some() { "已更新账号" } else { "已加密保存账号" }, false, cx);
            }
            Err(e) => self.set_toast(format!("保存失败：{e}"), true, cx),
        }
    }

    fn delete_editing_account(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = match &mut self.accounts.page {
            AccountsPage::Edit { editing_id: Some(id), delete_deadline } => {
                if !delete_deadline.take().is_some_and(|d| d > Instant::now()) {
                    *delete_deadline = Some(Instant::now() + Duration::from_secs(3));
                    return self.set_toast("再次点击「删除」确认移除该账号", true, cx);
                }
                id.clone()
            }
            _ => return,
        };
        let mut removed = None;
        if let Some(vault) = self.accounts.vault.as_mut() {
            removed = vault.items.iter().find(|e| e.id == id).cloned();
            let next: Vec<_> = vault.items.iter().filter(|e| e.id != id).cloned().collect();
            if let Err(e) = vault.save(next) { return self.set_toast(format!("删除失败：{e}"), true, cx); }
        }
        if let Some(ref entry) = removed {
            if let Some(pid) = quota_plugin_for_entry(entry) {
                let _ = clip_core::delete_quota_account(&AccountsVault::quota_dir(self.engine.data_dir()), pid, &entry.user);
            }
            let (data_dir, email) = (self.engine.data_dir().to_path_buf(), entry.user.clone());
            cx.background_executor().spawn(async move {
                let _ = clip_core::remove_account_login_profile(&data_dir, &email);
            }).detach();
        }
        self.accounts.quota.bump_vault_ver();
        self.reload_quota_dashboard_fast(cx);
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.page = AccountsPage::List;
        self.set_toast("已删除该账号", false, cx);
    }

    pub(super) fn open_paste_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.accounts.import_site_input.update(cx, |i, cx| i.clear(window, cx));
        self.accounts.import_sep_input.update(cx, |i, cx| i.clear(window, cx));
        self.accounts.page = AccountsPage::PasteImport { sep_idx: 0, layout: ImportLayout::Auto, raw_text: String::new(), parsed: None, parsed_sep: String::new(), err: None };
        cx.notify();
    }

    pub(super) fn run_paste_import_parse(&mut self, cx: &Context<Self>) {
        let (site, csep) = (self.accounts.import_site_input.read(cx).text().to_string(), self.accounts.import_sep_input.read(cx).text().to_string());
        let AccountsPage::PasteImport { sep_idx, layout, raw_text, parsed, parsed_sep, err } = &mut self.accounts.page else { return };
        if raw_text.trim().is_empty() { *parsed = None; *err = None; return; }
        let sep = match PASTE_SEPS.get(*sep_idx).map(|(_, v)| *v) {
            Some("") | None => None,
            Some("__custom__") if csep.is_empty() => { *parsed = None; *err = Some("请填写自定义分隔符".into()); return; }
            Some("__custom__") => Some(csep.as_str()),
            Some(f) => Some(f),
        };
        match parse_import_detailed(raw_text, sep, &site, false, *layout) {
            Ok(r) => { *parsed = Some(r.entries); *parsed_sep = match r.separator.as_str() { "\t" => "制表符".into(), " " => "空格".into(), s => s.into() }; *err = None; }
            Err(e) => { *parsed = None; *err = Some(e.to_string()); }
        }
    }

    fn read_clipboard_for_import(&mut self, cx: &mut Context<Self>) {
        let Some(txt) = read_current_clipboard(2 * 1024 * 1024).ok().flatten().and_then(|c| c.plain_text().map(str::to_string)).filter(|s| !s.trim().is_empty()) else {
            return self.set_toast("当前剪贴板没有文本内容", true, cx);
        };
        if let AccountsPage::PasteImport { raw_text, .. } = &mut self.accounts.page { *raw_text = txt; }
        self.run_paste_import_parse(cx);
        cx.notify();
    }

    fn confirm_import_entries(&mut self, entries: Vec<AccountEntry>, cx: &mut Context<Self>) {
        let targets: Vec<_> = entries.iter().filter_map(|e| quota_plugin_for_entry(e).map(|p| (p, e.user.clone()))).collect();
        let Some(vault) = self.accounts.vault.as_mut() else { return };
        let (merged, added) = merge_accounts(&vault.items, entries);
        if added == 0 { return self.set_toast("所选账号均已存在，未重复导入", false, cx); }
        match vault.save(merged) {
            Ok(()) => {
                let qdir = AccountsVault::quota_dir(self.engine.data_dir());
                for (pid, email) in targets { let _ = clip_core::restore_quota_account(&qdir, pid, &email); }
                self.reload_quota_dashboard_fast(cx);
                self.accounts.quota.bump_vault_ver();
                self.accounts.quota.clear_totp_cache();
                self.accounts.page = AccountsPage::List;
                self.set_toast(format!("已加密保存 {added} 条 Agent 账号"), false, cx);
            }
            Err(e) => self.set_toast(format!("导入保存失败：{e}"), true, cx),
        }
    }

    pub(super) fn trigger_unlock_accounts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.accounts.busy { return; }
        let pass = self.accounts.master_input.read(cx).text().to_string();
        if pass.is_empty() { return self.set_toast("请输入主密码", true, cx); }
        self.accounts.master_input.update(cx, |i, cx| i.clear(window, cx));
        self.accounts.busy = true;
        let dir = AccountsVault::open_dir(self.engine.data_dir());
        cx.notify();
        self.spawn_bg(cx, move || { let mut v = AccountsVault::new(&dir)?; v.unlock_with_password(&pass)?; Ok::<_, clip_core::CoreError>(v) },
            |view, res, cx| {
                view.accounts.busy = false;
                if !view.visible || (view.active_tab != ActiveTab::Accounts && !(view.settings_open && view.security_open)) { return; }
                match res {
                    Ok(v) => {
                        view.accounts.vault = Some(v); view.accounts.needs_unlock = false; view.accounts.page = AccountsPage::List;
                        view.accounts.quota.bump_vault_ver();
                        view.accounts.quota.clear_totp_cache();
                        if view.active_tab == ActiveTab::Accounts { view.ensure_totp_ticker(cx); }
                        view.set_toast("账号库已解锁", false, cx);
                    }
                    Err(e) => view.set_toast(format!("解锁失败：{e}"), true, cx),
                }
            });
    }

    fn trigger_enable_master_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.accounts.busy { return; }
        let (p1, p2) = (self.accounts.master_input.read(cx).text().to_string(), self.accounts.master_confirm_input.read(cx).text().to_string());
        if p1.trim().len() < 4 || p1 != p2 { return self.set_toast("请输入至少 4 个字符，并确保两次输入一致", true, cx); }
        let Some(mut vault) = self.accounts.vault.take() else { return };
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.busy = true;
        cx.notify();
        self.spawn_bg(cx, move || { let r = vault.enable_master_password(&p1); (vault, r) }, |view, (v, res), cx| {
            view.accounts.busy = false;
            if view.active_tab != ActiveTab::Accounts && !(view.settings_open && view.security_open) { return; }
            view.accounts.vault = Some(v);
            match res {
                Ok(()) => view.set_toast("已开启主密码保护（DPAPI + PBKDF2）", false, cx),
                Err(e) => view.set_toast(format!("设置主密码失败：{e}"), true, cx),
            }
        });
    }

    fn trigger_disable_master_password(&mut self, cx: &mut Context<Self>) {
        if self.accounts.busy { return; }
        let Some(vault) = self.accounts.vault.as_mut() else { return };
        match vault.disable_master_password() {
            Ok(()) => self.set_toast("已切回本机自动解锁（Windows DPAPI 加密）", false, cx),
            Err(e) => self.set_toast(format!("切换失败：{e}"), true, cx),
        }
    }

    pub(super) fn render_input_box(&self, id: &'static str, input: Entity<SearchInput>, h: f32, r: f32, window: &Window, theme: Theme, cx: &mut Context<Self>) -> gpui::Stateful<gpui::Div> {
        let inp_f = input.clone();
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        div().id(id).w_full().h(px(h)).px(px(9.)).rounded(px(r)).bg(theme.panel_bg)
            .border_1().border_color(if focused { theme.border_accent } else { theme.border_strong }).cursor(CursorStyle::IBeam).flex().items_center()
            .on_mouse_down(MouseButton::Left, cx.listener(move |_, _, w, cx| {
                if !w.is_window_active() { w.activate_window(); }
                let fh = inp_f.read(cx).focus_handle(cx);
                w.focus(&fh, cx);
                w.prevent_default();
            })).child(input)
    }

    fn render_vault_empty_state(&self, retry_id: &'static str, for_settings: bool, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        ui::col(10.).flex_1().w_full().items_center().justify_center().p(px(20.))
            .child(ui::txt(if self.accounts.busy { "正在解密账号库…" } else { "账号库未加载" }, 12.5, theme.text_muted))
            .when(!self.accounts.busy, |v| v.child(ui::btn(retry_id, 30., 12., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                .rounded(px(8.)).text_size(px(12.))
                .on_click(cx.listener(move |this, _, w, cx| { if for_settings { this.open_settings_security(w, cx); } else { this.enter_accounts_session(w, cx); } cx.notify(); }))
                .child("重试打开"))).into_any_element()
    }

    pub(super) fn render_accounts_view(&mut self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        if self.accounts.needs_unlock { return self.render_accounts_unlock(window, theme, cx); }
        if self.accounts.vault.is_none() { return self.render_vault_empty_state("acc-retry-open", false, theme, cx); }
        match self.accounts.page.clone() {
            AccountsPage::List => self.render_unified_agent_page(theme, cx),
            AccountsPage::Edit { editing_id, delete_deadline } => self.render_account_editor(editing_id, delete_deadline, window, theme, cx),
            AccountsPage::PasteImport { sep_idx, layout, raw_text, parsed, parsed_sep, err } => self.render_paste_import(sep_idx, layout, raw_text, parsed, parsed_sep, err, window, theme, cx),
            AccountsPage::BrowserSync(st) => self.render_browser_sync(&st, theme, cx),
            AccountsPage::ResetResearch { provider_id } => self.render_reset_research_page(&provider_id, theme, cx),
        }
    }

    pub(super) fn render_settings_security_view(&self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        if self.accounts.needs_unlock {
            return ui::col_full(9.).id("settings-sec-unlock-scroll").flex_1().overflow_y_scroll().px(px(13.)).pb(px(12.))
                .child(subpage_header("账号安全与解锁", "settings-sec-back", theme, |t, w, cx| t.close_settings_security(w, cx), cx))
                .child(self.render_accounts_unlock(window, theme, cx)).into_any_element();
        }
        if self.accounts.vault.is_none() {
            return ui::col_full(10.).id("settings-sec-empty-scroll").flex_1().px(px(13.)).pb(px(12.))
                .child(subpage_header("账号安全与解锁", "settings-sec-back-empty", theme, |t, w, cx| t.close_settings_security(w, cx), cx))
                .child(self.render_vault_empty_state("settings-sec-retry", true, theme, cx)).into_any_element();
        }
        self.render_security_view(window, theme, cx)
    }

    fn render_accounts_unlock(&self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.accounts.busy;
        ui::col_full(10.).flex_1().px(px(14.)).py(px(12.))
            .child(ui::card(theme.card_bg, theme.border_strong, 14., 11.).flex().flex_col().gap(px(10.))
                .child(ui::row(8.)
                    .child(div().size(px(28.)).rounded(px(8.)).bg(theme.accent_soft).flex().items_center().justify_center().child(ui::ico("icons/lock.svg", 14., theme.accent)))
                    .child(ui::col(1.).child(ui::txt_w("解锁本地 Agent 账号库", 13.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                        .child(ui::txt("已开启主密码保护；解锁后可在「设置 → 账号安全与解锁」切回免密", 11., theme.text_muted))))
                .child(self.render_input_box("acc-unlock-pw-box", self.accounts.master_input.clone(), 34., 8., window, theme, cx))
                .child(ui::btn("acc-unlock-btn", 34., 10., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                    .w_full().rounded(px(8.5)).text_size(px(12.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                    .on_click(cx.listener(|this, _, w, cx| this.trigger_unlock_accounts(w, cx))).child(if busy { "正在解锁…" } else { "解锁账号库" })))
            .into_any_element()
    }

    fn render_account_editor(&self, editing_id: Option<String>, delete_deadline: Option<Instant>, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let (is_edit, confirm_del) = (editing_id.is_some(), delete_deadline.is_some_and(|d| d > Instant::now()));
        let (pass_m, totp_m) = (self.accounts.pass_input.read(cx).is_masked(), self.accounts.totp_input.read(cx).is_masked());
        let cur_site = self.accounts.site_input.read(cx).text().trim().to_string();
        let live_totp = self.accounts.quota.cached_totp(self.accounts.totp_input.read(cx).text());
        let fb = |id: &'static str, inp: Entity<SearchInput>, cx: &mut Context<Self>| self.render_input_box(id, inp, 31., 8., window, theme, cx);
        let sl = |lbl: &'static str, eid: &'static str, m: bool, is_p: bool, cx: &mut Context<Self>| {
            ui::row_between(4.).child(ui::txt(lbl, 11., theme.text_secondary))
                .child(div().id(eid).cursor_pointer().text_size(px(10.5)).text_color(theme.accent)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let inp = if is_p { &this.accounts.pass_input } else { &this.accounts.totp_input };
                        inp.update(cx, |i, cx| i.set_masked(!m, cx)); cx.notify();
                    })).child(if m { "显示" } else { "隐藏" }))
        };

        ui::col_full(7.).id("acc-edit-scroll").flex_1().overflow_y_scroll().px(px(13.)).pb(px(12.))
            .child(subpage_header(if is_edit { "编辑 Agent 账号" } else { "添加 Agent 账号" }, "acc-edit-back", theme,
                |t, w, cx| { t.accounts.clear_sensitive_inputs(w, cx); t.accounts.page = AccountsPage::List; cx.notify(); }, cx))
            .child(ui::row(4.5).w_full().flex_wrap().children(AGENT_PRESETS.iter().map(|&p| {
                chip_btn(SharedString::from(format!("acc-ed-pre-{p}")), p, cur_site.eq_ignore_ascii_case(p), false, theme)
                    .on_click(cx.listener(move |this, _, w, cx| {
                        this.accounts.site_input.update(cx, |i, cx| i.set_text(p.to_string(), w, cx));
                        this.accounts.provider_input.update(cx, |i, cx| i.set_text(p.to_string(), w, cx));
                        cx.notify();
                    }))
            })))
            .child(ui::txt("Agent 平台", 11., theme.text_secondary)).child(fb("acc-fb-site", self.accounts.site_input.clone(), cx))
            .child(ui::txt("账号 / 邮箱", 11., theme.text_secondary)).child(fb("acc-fb-user", self.accounts.user_input.clone(), cx))
            .child(sl(if is_edit { "密码（留空表示保留原密码）" } else { "密码" }, "acc-ed-eye-p", pass_m, true, cx))
            .child(fb("acc-fb-pass", self.accounts.pass_input.clone(), cx))
            .child(sl(if is_edit { "2FA 密钥（留空保留原值）" } else { "2FA 密钥 / otpauth:// / 2fa.live（选填）" }, "acc-ed-eye-2fa", totp_m, false, cx))
            .child(fb("acc-fb-2fa", self.accounts.totp_input.clone(), cx))
            .when_some(live_totp, |el, t| el.child(ui::notice(theme.emerald_soft, rgba(0x00000000), theme.emerald,
                format!("✓ 有效 2FA 密钥 · 实时码 {} ({}s)", t.formatted(), t.remaining_secs)).font_family("Consolas").text_size(px(11.))))
            .child(ui::txt("接码链接 / OTP 地址（选填）", 11., theme.text_secondary)).child(fb("acc-fb-link", self.accounts.extra_link_input.clone(), cx))
            .child(ui::txt("额度关联（插件名 / 别名，选填）", 11., theme.text_secondary))
            .child(ui::row(6.).w_full().child(div().flex_1().child(fb("acc-fb-prov", self.accounts.provider_input.clone(), cx)))
                .child(div().flex_1().child(fb("acc-fb-alias", self.accounts.alias_input.clone(), cx))))
            .child(ui::row(6.).w_full().mt(px(4.))
                .child(ui::btn("acc-save-btn", 33., 10., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                    .flex_1().rounded(px(8.5)).text_size(px(12.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                    .on_click(cx.listener(|this, _, w, cx| this.save_account_editor(w, cx))).child("保存账号"))
                .when(is_edit, |el| el.child(ui::btn("acc-del-btn", 33., 12.,
                    if confirm_del { theme.danger } else { theme.danger_soft }, if confirm_del { theme.danger } else { theme.danger_soft },
                    rgba(0x00000000), if confirm_del { theme.text_on_accent } else { theme.danger })
                    .rounded(px(8.5)).text_size(px(12.))
                    .on_click(cx.listener(|this, _, w, cx| this.delete_editing_account(w, cx))).child(if confirm_del { "确认删" } else { "删除" }))))
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_paste_import(&self, sep_idx: usize, layout: ImportLayout, raw_text: String, parsed: Option<Vec<AccountEntry>>, parsed_sep: String, err: Option<String>, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let existing = self.accounts.vault.as_ref().map_or(&[][..], |v| v.items.as_slice());
        let raw_lines = raw_text.lines().filter(|l| !l.trim().is_empty()).count();
        let is_custom = PASTE_SEPS.get(sep_idx).is_some_and(|(_, v)| *v == "__custom__");

        ui::col_full(8.).id("acc-paste-scroll").flex_1().overflow_y_scroll().px(px(13.)).pb(px(12.))
            .child(self.render_import_header(theme, cx))
            .child(self.render_import_mode_tabs(false, theme, cx))
            .child(ui::txt("支持 邮箱----密码----2FA（含 2fa.live/tok/...）----接码链接、平台|账号|密码|2FA 等格式，自动关联到对应额度卡片。", 11., theme.text_muted).line_height(px(16.)))
            .child(ui::row(6.).w_full()
                .child(ui::btn("acc-read-clip", 32., 10., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                    .flex_1().rounded(px(8.)).gap(px(5.)).text_size(px(12.)).font_weight(gpui::FontWeight::SEMIBOLD)
                    .on_click(cx.listener(|this, _, _, cx| this.read_clipboard_for_import(cx)))
                    .child(ui::ico("icons/clipboard.svg", 13., theme.text_on_accent))
                    .child(if raw_lines > 0 { format!("重新读取剪贴板（已载入 {raw_lines} 行）") } else { "读取剪贴板并识别".into() }))
                .when(raw_lines > 0, |el| el.child(ui::btn("acc-imp-clr", 32., 10., theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                    .rounded(px(8.)).text_size(px(11.5)).on_click(cx.listener(|this, _, _, cx| {
                        if let AccountsPage::PasteImport { raw_text, parsed, err, .. } = &mut this.accounts.page { raw_text.clear(); *parsed = None; *err = None; }
                        cx.notify();
                    })).child("清空"))))
            .child(self.render_input_box("acc-import-site-box", self.accounts.import_site_input.clone(), 30., 7.5, window, theme, cx))
            .child(ui::row(4.5).w_full().flex_wrap().children(PASTE_SEPS.iter().enumerate().map(|(ix, (label, raw))| {
                let c = *raw == "__custom__";
                chip_btn(SharedString::from(format!("acc-sep-{ix}")), *label, ix == sep_idx, false, theme)
                    .on_click(cx.listener(move |this, _, w, cx| {
                        if let AccountsPage::PasteImport { sep_idx, .. } = &mut this.accounts.page { *sep_idx = ix; }
                        if c { let fh = this.accounts.import_sep_input.read(cx).focus_handle(cx); w.focus(&fh, cx); }
                        this.run_paste_import_parse(cx); cx.notify();
                    }))
            })))
            .when(is_custom, |el| el.child(self.render_input_box("acc-import-sep-box", self.accounts.import_sep_input.clone(), 30., 7.5, window, theme, cx)))
            .child(ui::row(4.5).w_full().children([(ImportLayout::Auto, "自动识别"), (ImportLayout::UserPass2FaLink, "账/密/2FA/链接"), (ImportLayout::SiteUserPass2Fa, "站/账/密/2FA")]
                .into_iter().map(|(ly, lbl)| chip_btn(SharedString::from(format!("acc-ly-{ly:?}")), lbl, ly == layout, true, theme)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let AccountsPage::PasteImport { layout, .. } = &mut this.accounts.page { *layout = ly; }
                        this.run_paste_import_parse(cx); cx.notify();
                    })))))
            .when_some(err, |el, msg| el.child(ui::notice(theme.danger_soft, rgba(0x00000000), theme.danger, msg).text_size(px(11.))))
            .when_some(parsed, |el, rows| {
                let (_, added) = merge_accounts(existing, rows.clone());
                let (skipped, to_commit) = (rows.len().saturating_sub(added), rows.clone());
                el.child(ui::card(theme.card_bg, theme.border_strong, 9., 9.).flex().flex_col().gap(px(6.))
                    .child(ui::row_between(5.)
                        .child(ui::txt_w(format!("分隔符 {parsed_sep} · 新增 {added} · 重复 {skipped}"), 11.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                        .when(added > 0, |r| r.child(ui::btn("acc-confirm-paste", 25., 9., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                            .rounded(px(6.5)).text_size(px(11.)).font_weight(gpui::FontWeight::SEMIBOLD)
                            .on_click(cx.listener(move |this, _, _, cx| this.confirm_import_entries(to_commit.clone(), cx)))
                            .child(format!("确认导入 {added} 项")))))
                    .children(rows.into_iter().take(15).map(|e| {
                        let mut tags = format!("{} · {} · 密码{}位", e.site, e.masked_user(), e.password.chars().count());
                        if !e.second.is_empty() { tags.push_str(" · 2FA"); }
                        if !e.extra_link.is_empty() { tags.push_str(" · 接码"); }
                        ui::notice(theme.panel_bg, rgba(0x00000000), theme.text_secondary, tags).text_size(px(10.5))
                    })))
            })
            .into_any_element()
    }

    fn render_security_view(&self, window: &Window, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let (uses_pw, busy) = (self.accounts.vault.as_ref().is_some_and(|v| v.uses_password()), self.accounts.busy);
        ui::col_full(9.).id("acc-sec-scroll").flex_1().overflow_y_scroll().px(px(13.)).pb(px(12.))
            .child(subpage_header("账号安全与解锁", "acc-sec-back", theme, |t, w, cx| {
                if t.settings_open { t.close_settings_security(w, cx); }
                else { t.accounts.clear_sensitive_inputs(w, cx); t.accounts.page = AccountsPage::List; cx.notify(); }
            }, cx))
            .child(ui::card(theme.panel_bg, theme.border_strong, 11., 10.).flex().flex_col().gap(px(4.5))
                .child(ui::txt_w(if uses_pw { "当前模式：主密码 + Windows DPAPI 双重加密" } else { "当前模式：本机自动解锁（Windows DPAPI 加密）" },
                    12.5, gpui::FontWeight::SEMIBOLD, if uses_pw { theme.amber } else { theme.emerald }))
                .child(ui::txt(if uses_pw { "进入账号页需输入主密码；离开账号页或收起浮窗会立即从内存清除解密数据。" }
                    else { "已绑定当前 Windows 登录用户加密存储，一键三连仅驻留内存 3 分钟且不写入历史库或 MCP。" }, 11., theme.text_muted).line_height(px(16.))))
            .child(ui::card(theme.card_bg, theme.border, 11., 10.).flex().flex_col().gap(px(7.5))
                .child(ui::txt_w(if uses_pw { "修改主密码或切回免密" } else { "可选：开启主密码 / PIN 保护" }, 12., gpui::FontWeight::SEMIBOLD, theme.text_primary))
                .child(self.render_input_box("acc-sec-pw1-box", self.accounts.master_input.clone(), 31., 7.5, window, theme, cx))
                .child(self.render_input_box("acc-sec-pw2-box", self.accounts.master_confirm_input.clone(), 31., 7.5, window, theme, cx))
                .child(ui::row(6.).w_full()
                    .child(ui::btn("acc-set-pw", 31., 10., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                        .flex_1().rounded(px(8.)).text_size(px(11.5)).font_weight(gpui::FontWeight::SEMIBOLD)
                        .on_click(cx.listener(|this, _, w, cx| this.trigger_enable_master_password(w, cx)))
                        .child(if busy { "处理中…" } else if uses_pw { "更新主密码" } else { "开启主密码" }))
                    .when(uses_pw, |el| el.child(ui::btn("acc-off-pw", 31., 10., theme.emerald_soft, theme.emerald_soft, rgba(0x00000000), theme.emerald)
                        .flex_1().rounded(px(8.)).text_size(px(11.5)).font_weight(gpui::FontWeight::MEDIUM)
                        .on_click(cx.listener(|this, _, _, cx| this.trigger_disable_master_password(cx))).child("切回免密自动解锁")))))
            .into_any_element()
    }
}
