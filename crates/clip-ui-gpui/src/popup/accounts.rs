use super::*;
use super::quota::QuotaViewState;
use clip_core::{
    AccountEntry, AccountsVault, ImportLayout, compute_totp_now, infer_provider_hint,
    merge_accounts, normalize_site, parse_import_detailed,
};
mod browser_import;
use browser_import::BrowserImport;
use clip_win32::clipboard::{
    begin_accounts, end_accounts, read_current_clipboard, write_plain_text,
};

const PASTE_SEPS: &[(&str, &str)] = &[
    ("自动", ""),
    ("----", "----"),
    ("|", "|"),
    ("Tab", "\t"),
    ("-", "-"),
    ("::", "::"),
    (":", ":"),
    (",", ","),
    ("自定义", "__custom__"),
];

const AGENT_PRESETS: &[&str] = &["Codex", "Antigravity", "Claude", "Cursor", "OpenRouter"];

const QUICK_LOGIN_TTL_SECS: u64 = 180;

#[derive(Clone)]
pub(super) enum AccountsPage {
    /// Unified single page combining Agent Quotas + Vault Credentials + Hot-Plug Plugins.
    List,
    Edit {
        editing_id: Option<String>,
        delete_deadline: Option<Instant>,
    },
    PasteImport {
        sep_idx: usize,
        layout: ImportLayout,
        raw_text: String,
        parsed: Option<Vec<AccountEntry>>,
        parsed_sep: String,
        err: Option<String>,
    },
    BrowserSync(BrowserImport),
}

/// RAM-only ephemeral login bundle staged at the top of Win+V (`全部`) for 1-click sequential login.
/// Never written to SQLite `rust_clip.db`, never exposed via MCP, auto-expires & zeroes memory on drop.
pub(super) struct QuickLoginBundle {
    pub label: String,
    pub user: String,
    pub password: String,
    pub totp_secret: String,
    pub extra_link: String,
    pub pasted_user: bool,
    pub pasted_pass: bool,
    pub pasted_totp: bool,
    pub expires_at: Instant,
}

impl Drop for QuickLoginBundle {
    fn drop(&mut self) {
        scrub_ram_string(&mut self.password);
        scrub_ram_string(&mut self.totp_secret);
        scrub_ram_string(&mut self.extra_link);
    }
}

fn scrub_ram_string(s: &mut String) {
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

impl QuickLoginBundle {
    pub fn has_totp(&self) -> bool {
        !self.totp_secret.is_empty()
    }

    pub fn remaining_secs(&self) -> u64 {
        self.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    pub fn all_pasted(&self) -> bool {
        self.pasted_user && self.pasted_pass && (!self.has_totp() || self.pasted_totp)
    }

    /// Which step (`1` = user, `2` = pass, `3` = 2FA) is the highlighted next action.
    pub fn next_step(&self) -> Option<u8> {
        if !self.pasted_pass {
            Some(2)
        } else if self.has_totp() && !self.pasted_totp {
            Some(3)
        } else if !self.pasted_user {
            Some(1)
        } else {
            None
        }
    }
}

pub(super) struct AccountsState {
    pub active: bool,
    pub vault: Option<AccountsVault>,
    pub needs_unlock: bool,
    pub busy: bool,
    pub page: AccountsPage,
    pub revealed: Option<(String, Instant)>,
    pub quota: QuotaViewState,
    pub quick_login: Option<QuickLoginBundle>,
    quick_login_epoch: u64,
    quick_login_task: Option<gpui::Task<()>>,
    totp_epoch: u64,
    totp_task: Option<gpui::Task<()>>,

    // Reusable native GPUI inputs (cleared & scrubbed whenever leaving Accounts!)
    pub site_input: Entity<SearchInput>,
    pub user_input: Entity<SearchInput>,
    pub pass_input: Entity<SearchInput>,
    pub totp_input: Entity<SearchInput>,
    pub extra_link_input: Entity<SearchInput>,
    pub provider_input: Entity<SearchInput>,
    pub alias_input: Entity<SearchInput>,
    pub import_site_input: Entity<SearchInput>,
    pub import_sep_input: Entity<SearchInput>,
    pub master_input: Entity<SearchInput>,
    pub master_confirm_input: Entity<SearchInput>,
}

impl AccountsState {
    pub(super) fn new(theme: Theme, cx: &mut Context<ClipboardPopup>) -> Self {
        let mk = |id: &'static str,
                  aria: &'static str,
                  ph: &'static str,
                  masked: bool,
                  cx: &mut Context<ClipboardPopup>| {
            cx.new(|cx| {
                let mut inp = SearchInput::new_with_id(id, aria, ph, theme, cx);
                if masked {
                    inp.set_masked(true, cx);
                }
                inp
            })
        };
        Self {
            active: false,
            vault: None,
            needs_unlock: false,
            busy: false,
            page: AccountsPage::List,
            revealed: None,
            quota: QuotaViewState::default(),
            quick_login: None,
            quick_login_epoch: 0,
            quick_login_task: None,
            totp_epoch: 0,
            totp_task: None,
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

    pub(super) fn set_theme(&self, theme: Theme, cx: &mut Context<ClipboardPopup>) {
        for inp in [
            &self.site_input,
            &self.user_input,
            &self.pass_input,
            &self.totp_input,
            &self.extra_link_input,
            &self.provider_input,
            &self.alias_input,
            &self.import_site_input,
            &self.import_sep_input,
            &self.master_input,
            &self.master_confirm_input,
        ] {
            inp.update(cx, |i, cx| i.set_theme(theme, cx));
        }
    }

    pub(super) fn any_composing(&self, cx: &Context<ClipboardPopup>) -> bool {
        [
            &self.site_input,
            &self.user_input,
            &self.pass_input,
            &self.totp_input,
            &self.extra_link_input,
            &self.provider_input,
            &self.alias_input,
            &self.import_site_input,
            &self.import_sep_input,
            &self.master_input,
            &self.master_confirm_input,
        ]
        .iter()
        .any(|i| i.read(cx).composing())
    }

    pub(super) fn clear_sensitive_inputs(&self, window: &Window, cx: &mut Context<ClipboardPopup>) {
        for inp in [
            &self.pass_input,
            &self.totp_input,
            &self.extra_link_input,
            &self.master_input,
            &self.master_confirm_input,
        ] {
            inp.update(cx, |i, cx| {
                i.clear(window, cx);
                if !std::ptr::eq(inp as *const _, &self.extra_link_input as *const _) {
                    i.set_masked(true, cx);
                }
            });
        }
    }
}

impl ClipboardPopup {
    pub(super) fn open_accounts_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.settings_open = false;
        self.more_open = false;
        self.editor = None;
        self.filter_open = false;
        self.expanded = None;
        self.active_tab = ActiveTab::Accounts;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.enter_accounts_session(window, cx);
        cx.notify();
    }

    pub(super) fn enter_accounts_session(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.accounts.active {
            let _ = begin_accounts();
            self.accounts.active = true;
        }
        self.init_quota_dashboard_on_enter(cx);
        if self.accounts.vault.is_some() {
            self.ensure_totp_ticker(cx);
            return;
        }
        self.accounts.page = AccountsPage::List;
        self.accounts.revealed = None;
        self.accounts.busy = false;
        self.open_accounts_vault_session(true, window, cx);
    }

    pub(super) fn open_settings_security(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.security_open = true;
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.busy = false;
        if self.accounts.vault.is_none() {
            self.open_accounts_vault_session(false, window, cx);
        }
        cx.notify();
    }

    pub(super) fn close_settings_security(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.security_open = false;
        self.accounts.clear_sensitive_inputs(window, cx);
        if self.active_tab != ActiveTab::Accounts {
            self.accounts.vault = None;
            self.accounts.needs_unlock = false;
            self.accounts.busy = false;
            if self.accounts.active {
                end_accounts();
                self.accounts.active = false;
            }
        }
        cx.notify();
    }

    fn open_accounts_vault_session(
        &mut self,
        start_totp: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let dir = AccountsVault::open_dir(self.engine.data_dir());
        match AccountsVault::new(&dir) {
            Ok(mut vault) => {
                if !vault.requires_password() {
                    match vault.auto_open() {
                        Ok(()) => {
                            self.accounts.vault = Some(vault);
                            self.accounts.needs_unlock = false;
                            if start_totp {
                                self.ensure_totp_ticker(cx);
                            }
                        }
                        Err(e) => {
                            self.accounts.vault = None;
                            self.accounts.needs_unlock = false;
                            self.set_toast(format!("无法自动解密账号库：{e}"), true, cx);
                        }
                    }
                } else {
                    self.accounts.vault = None;
                    self.accounts.needs_unlock = true;
                    self.accounts.master_input.update(cx, |i, cx| {
                        i.clear(window, cx);
                        i.set_masked(true, cx);
                    });
                    let fh = self.accounts.master_input.read(cx).focus_handle(cx);
                    window.focus(&fh, cx);
                }
            }
            Err(e) => {
                self.set_toast(format!("无法初始化账号目录：{e}"), true, cx);
            }
        }
    }

    pub(super) fn leave_accounts_session(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.accounts.totp_epoch = self.accounts.totp_epoch.wrapping_add(1);
        self.accounts.totp_task = None;
        self.accounts.vault = None; // Drops & scrubs all decrypted passwords/secrets from RAM
        self.accounts.needs_unlock = false;
        self.accounts.busy = false;
        self.accounts.revealed = None;
        self.accounts.page = AccountsPage::List;
        self.accounts.clear_sensitive_inputs(window, cx);
        if self.accounts.active {
            end_accounts();
            self.accounts.active = false;
        }
    }

    fn ensure_totp_ticker(&mut self, cx: &mut Context<Self>) {
        if self.accounts.totp_task.is_some() {
            return;
        }
        self.accounts.totp_epoch = self.accounts.totp_epoch.wrapping_add(1);
        let epoch = self.accounts.totp_epoch;
        let executor = cx.background_executor().clone();
        self.accounts.totp_task = Some(cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_secs(1)).await;
                let keep = this
                    .update(cx, |view, cx| {
                        if !view.visible
                            || view.active_tab != ActiveTab::Accounts
                            || view.accounts.totp_epoch != epoch
                            || view.accounts.vault.is_none()
                        {
                            view.accounts.totp_task = None;
                            return false;
                        }
                        let now = clip_core::now_epoch_ms();
                        if view.accounts.quota.dashboard.panels.iter().any(|p| {
                            p.limited_accounts.iter().any(|c| c.manual_until_ms.is_some_and(|t| t <= now))
                        }) {
                            view.reload_quota_dashboard_fast(cx);
                        }
                        if let Some((_, until)) = view.accounts.revealed {
                            if Instant::now() >= until {
                                view.accounts.revealed = None;
                            }
                        }
                        cx.notify();
                        true
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        }));
    }

    // ---- RAM-Only Win+V Quick-Login Bundle (One-Click 3-in-1 / 2-in-1) ----

    pub(super) fn prune_expired_quick_login(&mut self) {
        if let Some(ref ql) = self.accounts.quick_login {
            if ql.is_expired() {
                self.accounts.quick_login = None;
            }
        }
    }

    pub(super) fn clear_quick_login(&mut self, cx: &mut Context<Self>) {
        self.accounts.quick_login = None;
        self.accounts.quick_login_epoch = self.accounts.quick_login_epoch.wrapping_add(1);
        self.accounts.quick_login_task = None;
        cx.notify();
    }

    pub(super) fn ensure_quick_login_ticker(&mut self, cx: &mut Context<Self>) {
        self.prune_expired_quick_login();
        if self.accounts.quick_login.is_none() {
            self.accounts.quick_login_task = None;
            return;
        }
        if self.accounts.quick_login_task.is_some() {
            return;
        }
        self.accounts.quick_login_epoch = self.accounts.quick_login_epoch.wrapping_add(1);
        let epoch = self.accounts.quick_login_epoch;
        let executor = cx.background_executor().clone();
        self.accounts.quick_login_task = Some(cx.spawn(async move |this, cx| {
            loop {
                executor.timer(Duration::from_secs(1)).await;
                let keep = this
                    .update(cx, |view, cx| {
                        if view.accounts.quick_login_epoch != epoch {
                            view.accounts.quick_login_task = None;
                            return false;
                        }
                        let expired = view
                            .accounts
                            .quick_login
                            .as_ref()
                            .is_none_or(|q| q.is_expired());
                        if expired {
                            view.accounts.quick_login = None;
                            view.accounts.quick_login_task = None;
                            cx.notify();
                            return false;
                        }
                        if view.visible && view.active_tab == ActiveTab::All {
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        }));
    }

    /// Stage `[account, password, live 2FA]` (or 2 items if no 2FA) into the top of `Win+V`,
    /// immediately copy the account email to clipboard, switch back to `全部`, and start the live ticker.
    pub(super) fn stage_quick_login(
        &mut self,
        entry: &AccountEntry,
        display_label: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let has_2fa = !entry.second.trim().is_empty();
        let _ = write_plain_text(&entry.user, true);

        self.accounts.quick_login = Some(QuickLoginBundle {
            label: display_label,
            user: entry.user.clone(),
            password: entry.password.clone(),
            totp_secret: entry.second.clone(),
            extra_link: entry.extra_link.clone(),
            pasted_user: false,
            pasted_pass: false,
            pasted_totp: false,
            expires_at: Instant::now() + Duration::from_secs(QUICK_LOGIN_TTL_SECS),
        });

        // Switch immediately to Win+V main view so the user sees the 3/2 quick-paste rows ready!
        self.leave_accounts_session(window, cx);
        self.active_tab = ActiveTab::All;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.refresh_list_with_cx(cx);
        self.ensure_quick_login_ticker(cx);

        self.set_toast(
            if has_2fa {
                "已备好三连（账号已复制），按 Win+V 点贴"
            } else {
                "已备好两连（账号已复制），按 Win+V 点贴"
            },
            false,
            cx,
        );
    }

    fn paste_quick_login_step(&mut self, step: u8, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ref mut ql) = self.accounts.quick_login else {
            return;
        };
        if ql.is_expired() {
            self.accounts.quick_login = None;
            self.set_toast("快速登录已过期并自动清空", true, cx);
            return;
        }
        let text = match step {
            1 => {
                ql.pasted_user = true;
                ql.user.clone()
            }
            2 => {
                ql.pasted_pass = true;
                ql.password.clone()
            }
            3 => {
                ql.pasted_totp = true;
                compute_totp_now(&ql.totp_secret)
                    .map(|t| t.code)
                    .unwrap_or_else(|| ql.totp_secret.clone())
            }
            _ => return,
        };
        if ql.all_pasted() {
            let short = Instant::now() + Duration::from_secs(20);
            if ql.expires_at > short {
                ql.expires_at = short;
            }
        }
        self.execute_paste_raw_text(text, window, cx);
    }

    pub(super) fn render_quick_login_banner(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let ql = self.accounts.quick_login.as_ref()?;
        if ql.is_expired() {
            return None;
        }
        let rem_secs = ql.remaining_secs();
        let ttl_label = format!("{}:{:02}", rem_secs / 60, rem_secs % 60);
        let has_totp = ql.has_totp();
        let totp_now = if has_totp {
            compute_totp_now(&ql.totp_secret)
        } else {
            None
        };
        let next = ql.next_step();
        let all_done = ql.all_pasted();
        let has_link = !ql.extra_link.is_empty();
        let link_open = ql.extra_link.clone();
        let link_copy = ql.extra_link.clone();
        let pass_dots = "•".repeat(ql.password.chars().count().clamp(6, 12));

        let step_row = |id: &'static str,
                        step: u8,
                        tag: &'static str,
                        value_el: AnyElement,
                        pasted: bool,
                        is_next: bool,
                        right_hint: String,
                        cx: &mut Context<Self>| {
            div()
                .id(id)
                .w_full()
                .h(px(27.0))
                .px(px(8.0))
                .rounded(px(7.0))
                .cursor_pointer()
                .bg(if is_next {
                    theme.accent_soft
                } else {
                    theme.card_bg
                })
                .border_1()
                .border_color(if is_next {
                    theme.border_accent
                } else {
                    theme.border
                })
                .hover(move |s| s.bg(theme.card_hover))
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.paste_quick_login_step(step, window, cx);
                }))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .size(px(16.0))
                                .flex_shrink_0()
                                .rounded(px(4.5))
                                .bg(if pasted {
                                    theme.emerald_soft
                                } else if is_next {
                                    theme.accent
                                } else {
                                    theme.panel_bg
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family("Consolas")
                                .text_size(px(9.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(if pasted {
                                    theme.emerald
                                } else if is_next {
                                    theme.text_on_accent
                                } else {
                                    theme.text_muted
                                })
                                .child(if pasted {
                                    "✓".to_string()
                                } else {
                                    step.to_string()
                                }),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .w(px(26.0))
                                .text_size(px(10.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(if is_next {
                                    theme.accent
                                } else {
                                    theme.text_secondary
                                })
                                .child(tag),
                        )
                        .child(value_el),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(10.0))
                        .font_weight(if is_next {
                            gpui::FontWeight::SEMIBOLD
                        } else {
                            gpui::FontWeight::NORMAL
                        })
                        .text_color(if pasted {
                            theme.emerald
                        } else if is_next {
                            theme.accent
                        } else {
                            theme.text_muted
                        })
                        .child(right_hint),
                )
        };

        let user_val = div()
            .flex_1()
            .min_w_0()
            .whitespace_nowrap()
            .overflow_hidden()
            .text_size(px(11.0))
            .text_color(theme.text_primary)
            .child(ql.user.clone())
            .into_any_element();

        let pass_val = div()
            .flex_1()
            .min_w_0()
            .font_family("Consolas")
            .text_size(px(11.0))
            .text_color(theme.text_secondary)
            .child(pass_dots)
            .into_any_element();

        let banner = div()
            .w_full()
            .p(px(8.5))
            .rounded(px(10.0))
            .bg(theme.panel_bg)
            .border_1()
            .border_color(if all_done {
                theme.emerald
            } else {
                theme.border_accent
            })
            .flex()
            .flex_col()
            .gap(px(5.0))
            // Header
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(5.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                svg()
                                    .path("icons/zap.svg")
                                    .size(px(12.0))
                                    .text_color(if all_done { theme.emerald } else { theme.accent }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_nowrap()
                                    .overflow_hidden()
                                    .text_size(px(11.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child(ql.label.clone()),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_family("Consolas")
                                    .text_size(px(9.5))
                                    .text_color(theme.text_muted)
                                    .child(ttl_label),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .when(has_link, |r| {
                                r.child(
                                    div()
                                        .id("ql-open-link")
                                        .cursor_pointer()
                                        .px(px(6.0))
                                        .py(px(1.5))
                                        .rounded(px(5.0))
                                        .bg(theme.sky_soft)
                                        .text_size(px(9.5))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.sky)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.open_external_url(&link_open, cx);
                                        }))
                                        .on_mouse_down(
                                            MouseButton::Right,
                                            cx.listener(move |this, _, _, cx| {
                                                this.acc_copy_secret(&link_copy, "接码链接", cx);
                                            }),
                                        )
                                        .child("接码"),
                                )
                            })
                            .child(
                                div()
                                    .id("ql-clear")
                                    .cursor_pointer()
                                    .px(px(6.0))
                                    .py(px(1.5))
                                    .rounded(px(5.0))
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .text_size(px(9.5))
                                    .text_color(theme.text_muted)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.clear_quick_login(cx);
                                    }))
                                    .child("清空"),
                            ),
                    ),
            )
            // Step 1: Account
            .child(step_row(
                "ql-step-1",
                1,
                "账号",
                user_val,
                ql.pasted_user,
                next == Some(1),
                if ql.pasted_user {
                    "已粘贴".into()
                } else {
                    "已复制 · 点贴".into()
                },
                cx,
            ))
            // Step 2: Password
            .child(step_row(
                "ql-step-2",
                2,
                "密码",
                pass_val,
                ql.pasted_pass,
                next == Some(2),
                if ql.pasted_pass {
                    "已粘贴".into()
                } else {
                    "点击粘贴".into()
                },
                cx,
            ))
            // Step 3: Live 2FA (when present)
            .when(has_totp, |card| {
                let (totp_el, right_txt) = if let Some(ref t) = totp_now {
                    let urgent = t.remaining_secs <= 5;
                    let el = div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(if urgent { theme.amber } else { theme.accent })
                                .child(t.formatted()),
                        )
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(9.5))
                                .text_color(if urgent {
                                    theme.amber
                                } else {
                                    theme.text_muted
                                })
                                .child(format!("{}s", t.remaining_secs)),
                        )
                        .into_any_element();
                    let hint = if ql.pasted_totp {
                        "已粘贴".into()
                    } else {
                        "点贴实时码".into()
                    };
                    (el, hint)
                } else {
                    let el = div()
                        .flex_1()
                        .text_size(px(10.5))
                        .text_color(theme.text_secondary)
                        .child("备用 2FA 信息")
                        .into_any_element();
                    (
                        el,
                        if ql.pasted_totp {
                            "已粘贴".into()
                        } else {
                            "点击粘贴".into()
                        },
                    )
                };
                card.child(step_row(
                    "ql-step-3",
                    3,
                    "2FA",
                    totp_el,
                    ql.pasted_totp,
                    next == Some(3),
                    right_txt,
                    cx,
                ))
            })
            .into_any_element();

        Some(banner)
    }

    // ---- Shared Account Secret Helpers & Editors ----

    pub(super) fn acc_copy_secret(&mut self, text: &str, label: &str, cx: &mut Context<Self>) {
        match write_plain_text(text, true) {
            Ok(_) => self.set_toast(format!("已复制{label}（隐私保护中，不录入历史）"), false, cx),
            Err(e) => self.set_toast(format!("复制失败：{e}"), true, cx),
        }
    }

    pub(super) fn open_external_url(&mut self, url: &str, cx: &mut Context<Self>) {
        let trimmed = url.trim();
        let low = trimmed.to_ascii_lowercase();
        if !(low.starts_with("https://") || low.starts_with("http://")) {
            self.set_toast("仅支持打开 http/https 链接", true, cx);
            return;
        }
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "start", "", trimmed]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        match cmd.spawn() {
            Ok(_) => self.set_toast("已在浏览器中打开链接", false, cx),
            Err(e) => self.set_toast(format!("无法打开链接：{e}"), true, cx),
        }
    }

    pub(super) fn open_account_editor_prefilled(
        &mut self,
        site: String,
        user: String,
        provider: String,
        alias: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.accounts
            .site_input
            .update(cx, |i, cx| i.set_text(site, window, cx));
        self.accounts
            .user_input
            .update(cx, |i, cx| i.set_text(user, window, cx));
        self.accounts.pass_input.update(cx, |i, cx| {
            i.clear(window, cx);
            i.set_masked(true, cx);
        });
        self.accounts.totp_input.update(cx, |i, cx| {
            i.clear(window, cx);
            i.set_masked(true, cx);
        });
        self.accounts
            .extra_link_input
            .update(cx, |i, cx| i.clear(window, cx));
        self.accounts
            .provider_input
            .update(cx, |i, cx| i.set_text(provider, window, cx));
        self.accounts
            .alias_input
            .update(cx, |i, cx| i.set_text(alias, window, cx));
        self.accounts.page = AccountsPage::Edit {
            editing_id: None,
            delete_deadline: None,
        };
        let fh = self.accounts.pass_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    pub(super) fn open_account_editor(
        &mut self,
        entry: Option<&AccountEntry>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (site, user, provider, alias, extra_link, id) = if let Some(e) = entry {
            (
                e.site.clone(),
                e.user.clone(),
                e.provider.clone(),
                e.alias.clone(),
                e.extra_link.clone(),
                Some(e.id.clone()),
            )
        } else {
            (
                "Codex".into(),
                String::new(),
                "Codex".into(),
                String::new(),
                String::new(),
                None,
            )
        };
        self.accounts
            .site_input
            .update(cx, |i, cx| i.set_text(site, window, cx));
        self.accounts
            .user_input
            .update(cx, |i, cx| i.set_text(user, window, cx));
        self.accounts.pass_input.update(cx, |i, cx| {
            i.clear(window, cx);
            i.set_masked(true, cx);
        });
        self.accounts.totp_input.update(cx, |i, cx| {
            i.clear(window, cx);
            i.set_masked(true, cx);
        });
        self.accounts
            .extra_link_input
            .update(cx, |i, cx| i.set_text(extra_link, window, cx));
        self.accounts
            .provider_input
            .update(cx, |i, cx| i.set_text(provider, window, cx));
        self.accounts
            .alias_input
            .update(cx, |i, cx| i.set_text(alias, window, cx));
        self.accounts.page = AccountsPage::Edit {
            editing_id: id,
            delete_deadline: None,
        };
        let fh = self.accounts.user_input.read(cx).focus_handle(cx);
        window.focus(&fh, cx);
        cx.notify();
    }

    fn save_account_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let editing_id = match &self.accounts.page {
            AccountsPage::Edit { editing_id, .. } => editing_id.clone(),
            _ => return,
        };
        let site_raw = self.accounts.site_input.read(cx).text().trim().to_string();
        let user = self.accounts.user_input.read(cx).text().trim().to_string();
        let pass_in = self.accounts.pass_input.read(cx).text().to_string();
        let raw_totp = self.accounts.totp_input.read(cx).text().trim().to_string();
        let mut extra_link = self
            .accounts
            .extra_link_input
            .read(cx)
            .text()
            .trim()
            .to_string();
        let mut totp_in = clip_core::accounts::normalize_2fa_secret(&raw_totp);
        if totp_in.is_empty()
            && clip_store::auth_preview::parse_totp_url(&extra_link).is_some()
        {
            totp_in = clip_core::accounts::normalize_2fa_secret(&extra_link);
            extra_link.clear();
        }
        let mut provider = self
            .accounts
            .provider_input
            .read(cx)
            .text()
            .trim()
            .to_string();
        let mut alias = self.accounts.alias_input.read(cx).text().trim().to_string();

        let Some(vault) = self.accounts.vault.as_mut() else {
            return;
        };
        let existing = editing_id
            .as_deref()
            .and_then(|id| vault.items.iter().find(|e| e.id == id))
            .cloned();

        let password = if pass_in.is_empty() {
            existing.as_ref().map(|e| e.password.clone()).unwrap_or_default()
        } else {
            pass_in
        };
        let second = if totp_in.is_empty() {
            existing.as_ref().map(|e| e.second.clone()).unwrap_or_default()
        } else {
            totp_in
        };
        let url = existing.as_ref().map(|e| e.url.clone()).unwrap_or_default();
        let note = existing.as_ref().map(|e| e.note.clone()).unwrap_or_default();

        if user.is_empty() || password.is_empty() {
            self.set_toast("请填写账号和密码", true, cx);
            return;
        }
        let site = normalize_site(&site_raw);
        if provider.is_empty() {
            provider = infer_provider_hint(&site, &url, &extra_link);
        }
        if alias.is_empty() {
            alias = user.split('@').next().unwrap_or(&user).to_string();
        }
        let mut entry = AccountEntry::with_details(
            site,
            user,
            password,
            second,
            provider,
            alias,
            "AI 开发".into(),
            url,
            extra_link,
            note,
        );
        if let Some(id) = editing_id.clone() {
            entry.id = id;
        }

        let mut next: Vec<AccountEntry> = vault
            .items
            .iter()
            .filter(|e| Some(e.id.as_str()) != editing_id.as_deref())
            .cloned()
            .collect();
        let dup = next.iter().any(|e| {
            e.site.eq_ignore_ascii_case(&entry.site) && e.user.eq_ignore_ascii_case(&entry.user)
        });
        if dup {
            self.set_toast("同一平台下已存在相同账号", true, cx);
            return;
        }
        next.push(entry);
        match vault.save(next) {
            Ok(()) => {
                self.accounts.clear_sensitive_inputs(window, cx);
                self.accounts.page = AccountsPage::List;
                self.set_toast(
                    if editing_id.is_some() {
                        "已更新账号"
                    } else {
                        "已加密保存账号"
                    },
                    false,
                    cx,
                );
            }
            Err(e) => self.set_toast(format!("保存失败：{e}"), true, cx),
        }
    }

    fn delete_editing_account(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (editing_id, confirmed) = match &mut self.accounts.page {
            AccountsPage::Edit {
                editing_id: Some(id),
                delete_deadline,
            } => {
                let ok = delete_deadline
                    .take()
                    .is_some_and(|d| d > Instant::now());
                if !ok {
                    *delete_deadline = Some(Instant::now() + Duration::from_secs(3));
                    self.set_toast("再次点击「删除」确认移除该账号", true, cx);
                    return;
                }
                (id.clone(), true)
            }
            _ => return,
        };
        if !confirmed {
            return;
        }
        if let Some(vault) = self.accounts.vault.as_mut() {
            let next: Vec<AccountEntry> = vault
                .items
                .iter()
                .filter(|e| e.id != editing_id)
                .cloned()
                .collect();
            if let Err(e) = vault.save(next) {
                self.set_toast(format!("删除失败：{e}"), true, cx);
                return;
            }
        }
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.page = AccountsPage::List;
        self.set_toast("已删除该账号", false, cx);
    }

    pub(super) fn open_paste_import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.accounts
            .import_site_input
            .update(cx, |i, cx| i.clear(window, cx));
        self.accounts
            .import_sep_input
            .update(cx, |i, cx| i.clear(window, cx));
        self.accounts.page = AccountsPage::PasteImport {
            sep_idx: 0,
            layout: ImportLayout::Auto,
            raw_text: String::new(),
            parsed: None,
            parsed_sep: String::new(),
            err: None,
        };
        cx.notify();
    }

    pub(super) fn run_paste_import_parse(&mut self, cx: &Context<Self>) {
        let default_site = self.accounts.import_site_input.read(cx).text().to_string();
        let custom_sep = self.accounts.import_sep_input.read(cx).text().to_string();
        let AccountsPage::PasteImport {
            sep_idx,
            layout,
            raw_text,
            parsed,
            parsed_sep,
            err,
        } = &mut self.accounts.page
        else {
            return;
        };
        if raw_text.trim().is_empty() {
            *parsed = None;
            *err = None;
            return;
        }
        let sep_opt: Option<&str> = match PASTE_SEPS.get(*sep_idx).map(|(_, v)| *v) {
            Some("") | None => None,
            Some("__custom__") => {
                if custom_sep.is_empty() {
                    *parsed = None;
                    *err = Some("请填写自定义分隔符".into());
                    return;
                }
                Some(custom_sep.as_str())
            }
            Some(fixed) => Some(fixed),
        };
        match parse_import_detailed(raw_text, sep_opt, &default_site, false, *layout) {
            Ok(report) => {
                *parsed = Some(report.entries);
                *parsed_sep = match report.separator.as_str() {
                    "\t" => "制表符".into(),
                    " " => "空格".into(),
                    other => other.to_string(),
                };
                *err = None;
            }
            Err(e) => {
                *parsed = None;
                *err = Some(e.to_string());
            }
        }
    }

    fn read_clipboard_for_import(&mut self, cx: &mut Context<Self>) {
        let clip_text = read_current_clipboard(2 * 1024 * 1024)
            .ok()
            .flatten()
            .and_then(|c| c.plain_text().map(|s| s.to_string()));
        let Some(txt) = clip_text else {
            self.set_toast("当前剪贴板没有文本内容", true, cx);
            return;
        };
        if txt.trim().is_empty() {
            self.set_toast("当前剪贴板文本为空", true, cx);
            return;
        }
        if let AccountsPage::PasteImport { raw_text, .. } = &mut self.accounts.page {
            *raw_text = txt;
        }
        self.run_paste_import_parse(cx);
        cx.notify();
    }

    fn confirm_import_entries(
        &mut self,
        entries: Vec<AccountEntry>,
        cx: &mut Context<Self>,
    ) {
        let Some(vault) = self.accounts.vault.as_mut() else {
            return;
        };
        let (merged, added) = merge_accounts(&vault.items, entries);
        if added == 0 {
            self.set_toast("所选账号均已存在，未重复导入", false, cx);
            return;
        }
        match vault.save(merged) {
            Ok(()) => {
                let msg = format!("已加密保存 {added} 条 Agent 账号");
                self.accounts.page = AccountsPage::List;
                self.set_toast(msg, false, cx);
            }
            Err(e) => self.set_toast(format!("导入保存失败：{e}"), true, cx),
        }
    }

    pub(super) fn trigger_unlock_accounts(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.accounts.busy {
            return;
        }
        let pass = self.accounts.master_input.read(cx).text().to_string();
        if pass.is_empty() {
            self.set_toast("请输入主密码", true, cx);
            return;
        }
        self.accounts
            .master_input
            .update(cx, |i, cx| i.clear(window, cx));
        self.accounts.busy = true;
        let dir = AccountsVault::open_dir(self.engine.data_dir());
        let task = cx.background_executor().spawn(async move {
            let mut v = AccountsVault::new(&dir)?;
            v.unlock_with_password(&pass)?;
            Ok::<AccountsVault, clip_core::CoreError>(v)
        });
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |view, cx| {
                view.accounts.busy = false;
                if !view.visible
                    || (view.active_tab != ActiveTab::Accounts
                        && !(view.settings_open && view.security_open))
                {
                    return;
                }
                match res {
                    Ok(v) => {
                        view.accounts.vault = Some(v);
                        view.accounts.needs_unlock = false;
                        view.accounts.page = AccountsPage::List;
                        if view.active_tab == ActiveTab::Accounts {
                            view.ensure_totp_ticker(cx);
                        }
                        view.set_toast("账号库已解锁", false, cx);
                    }
                    Err(e) => view.set_toast(format!("解锁失败：{e}"), true, cx),
                }
            });
        })
        .detach();
    }

    fn trigger_enable_master_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.accounts.busy {
            return;
        }
        let p1 = self.accounts.master_input.read(cx).text().to_string();
        let p2 = self
            .accounts
            .master_confirm_input
            .read(cx)
            .text()
            .to_string();
        if p1.trim().len() < 4 || p1 != p2 {
            self.set_toast("请输入至少 4 个字符，并确保两次输入一致", true, cx);
            return;
        }
        let Some(mut vault) = self.accounts.vault.take() else {
            return;
        };
        self.accounts.clear_sensitive_inputs(window, cx);
        self.accounts.busy = true;
        let task = cx.background_executor().spawn(async move {
            let res = vault.enable_master_password(&p1);
            (vault, res)
        });
        cx.notify();
        cx.spawn(async move |this, cx| {
            let (vault, res) = task.await;
            let _ = this.update(cx, |view, cx| {
                view.accounts.busy = false;
                if view.active_tab != ActiveTab::Accounts
                    && !(view.settings_open && view.security_open)
                {
                    return;
                }
                view.accounts.vault = Some(vault);
                match res {
                    Ok(()) => view.set_toast("已开启主密码保护（DPAPI + PBKDF2）", false, cx),
                    Err(e) => view.set_toast(format!("设置主密码失败：{e}"), true, cx),
                }
            });
        })
        .detach();
    }

    fn trigger_disable_master_password(&mut self, cx: &mut Context<Self>) {
        if self.accounts.busy {
            return;
        }
        let Some(vault) = self.accounts.vault.as_mut() else {
            return;
        };
        match vault.disable_master_password() {
            Ok(()) => self.set_toast("已切回本机自动解锁（Windows DPAPI 加密）", false, cx),
            Err(e) => self.set_toast(format!("切换失败：{e}"), true, cx),
        }
    }

    // ---- Rendering Dispatch ----

    pub(super) fn render_input_box(
        &self,
        id: &'static str,
        input: Entity<SearchInput>,
        height: f32,
        radius: f32,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let inp_focus = input.clone();
        let focused = input.read(cx).focus_handle(cx).is_focused(window);
        div()
            .id(id)
            .w_full()
            .h(px(height))
            .px(px(9.0))
            .rounded(px(radius))
            .bg(theme.panel_bg)
            .border_1()
            .border_color(if focused {
                theme.border_accent
            } else {
                theme.border_strong
            })
            .cursor(CursorStyle::IBeam)
            .flex()
            .items_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |_, _, window, cx| {
                    if !window.is_window_active() {
                        window.activate_window();
                    }
                    let fh = inp_focus.read(cx).focus_handle(cx);
                    window.focus(&fh, cx);
                    window.prevent_default();
                }),
            )
            .child(input)
    }

    pub(super) fn render_accounts_view(
        &mut self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if self.accounts.needs_unlock {
            return self.render_accounts_unlock(window, theme, cx);
        }
        if self.accounts.vault.is_none() {
            return div()
                .flex_1()
                .w_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(10.0))
                .p(px(20.0))
                .child(
                    div()
                        .text_size(px(12.5))
                        .text_color(theme.text_muted)
                        .child(if self.accounts.busy {
                            "正在解密账号库…"
                        } else {
                            "账号库未加载"
                        }),
                )
                .when(!self.accounts.busy, |v| {
                    v.child(
                        div()
                            .id("acc-retry-open")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(theme.accent)
                            .text_color(theme.text_on_accent)
                            .text_size(px(12.0))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.enter_accounts_session(window, cx);
                                cx.notify();
                            }))
                            .child("重试打开"),
                    )
                })
                .into_any_element();
        }

        match self.accounts.page.clone() {
            AccountsPage::List => self.render_unified_agent_page(theme, cx),
            AccountsPage::Edit {
                editing_id,
                delete_deadline,
            } => self.render_account_editor(editing_id, delete_deadline, window, theme, cx),
            AccountsPage::PasteImport {
                sep_idx,
                layout,
                raw_text,
                parsed,
                parsed_sep,
                err,
            } => self.render_paste_import(
                sep_idx,
                layout,
                raw_text,
                parsed,
                parsed_sep,
                err,
                window,
                theme,
                cx,
            ),
            AccountsPage::BrowserSync(state) => self.render_browser_sync(&state, theme, cx),
        }
    }

    pub(super) fn render_settings_security_view(
        &self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        if self.accounts.needs_unlock {
            return div()
                .id("settings-sec-unlock-scroll")
                .flex_1()
                .w_full()
                .overflow_y_scroll()
                .px(px(13.0))
                .pb(px(12.0))
                .flex()
                .flex_col()
                .gap(px(9.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child("账号安全与解锁"),
                        )
                        .child(
                            div()
                                .id("settings-sec-back")
                                .cursor_pointer()
                                .px(px(7.0))
                                .py(px(3.0))
                                .rounded(px(6.0))
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .hover(move |s| s.bg(theme.pill_active))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.close_settings_security(window, cx);
                                }))
                                .child("返回"),
                        ),
                )
                .child(self.render_accounts_unlock(window, theme, cx))
                .into_any_element();
        }
        if self.accounts.vault.is_none() {
            return div()
                .id("settings-sec-empty-scroll")
                .flex_1()
                .w_full()
                .px(px(13.0))
                .pb(px(12.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child("账号安全与解锁"),
                        )
                        .child(
                            div()
                                .id("settings-sec-back-empty")
                                .cursor_pointer()
                                .px(px(7.0))
                                .py(px(3.0))
                                .rounded(px(6.0))
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .hover(move |s| s.bg(theme.pill_active))
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.close_settings_security(window, cx);
                                }))
                                .child("返回"),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .items_center()
                        .justify_center()
                        .gap(px(10.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.text_muted)
                                .child(if self.accounts.busy {
                                    "正在解密账号库…"
                                } else {
                                    "账号库未加载"
                                }),
                        )
                        .when(!self.accounts.busy, |v| {
                            v.child(
                                div()
                                    .id("settings-sec-retry")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .bg(theme.accent)
                                    .text_color(theme.text_on_accent)
                                    .text_size(px(12.0))
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_settings_security(window, cx);
                                    }))
                                    .child("重试打开"),
                            )
                        }),
                )
                .into_any_element();
        }
        self.render_security_view(window, theme, cx)
    }

    fn render_accounts_unlock(
        &self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let busy = self.accounts.busy;
        div()
            .flex_1()
            .w_full()
            .px(px(14.0))
            .py(px(12.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .w_full()
                    .p(px(14.0))
                    .rounded(px(11.0))
                    .bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .size(px(28.0))
                                    .rounded(px(8.0))
                                    .bg(theme.accent_soft)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        svg()
                                            .path("icons/lock.svg")
                                            .size(px(14.0))
                                            .text_color(theme.accent),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(px(13.5))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child("解锁本地 Agent 账号库"),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child("已开启主密码保护；解锁后可在「设置 → 账号安全与解锁」切回免密"),
                                    ),
                            ),
                    )
                    .child(self.render_input_box(
                        "acc-unlock-pw-box",
                        self.accounts.master_input.clone(),
                        34.0,
                        8.0,
                        window,
                        theme,
                        cx,
                    ))
                    .child(
                        div()
                            .id("acc-unlock-btn")
                            .w_full()
                            .h(px(34.0))
                            .rounded(px(8.5))
                            .cursor_pointer()
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_on_accent)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.trigger_unlock_accounts(window, cx);
                            }))
                            .child(if busy { "正在解锁…" } else { "解锁账号库" }),
                    ),
            )
            .into_any_element()
    }

    fn render_account_editor(
        &self,
        editing_id: Option<String>,
        delete_deadline: Option<Instant>,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_edit = editing_id.is_some();
        let confirm_del = delete_deadline.is_some_and(|d| d > Instant::now());
        let pass_masked = self.accounts.pass_input.read(cx).is_masked();
        let totp_masked = self.accounts.totp_input.read(cx).is_masked();
        let current_site = self.accounts.site_input.read(cx).text().trim().to_string();
        let live_totp = {
            let raw = self.accounts.totp_input.read(cx).text();
            if raw.trim().is_empty() {
                None
            } else {
                compute_totp_now(raw)
            }
        };

        let field_box = |id: &'static str, input: Entity<SearchInput>, cx: &mut Context<Self>| {
            self.render_input_box(id, input, 31.0, 8.0, window, theme, cx)
        };

        div()
            .id("acc-edit-scroll")
            .flex_1()
            .w_full()
            .overflow_y_scroll()
            .px(px(13.0))
            .pb(px(12.0))
            .flex()
            .flex_col()
            .gap(px(7.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(if is_edit {
                                "编辑 Agent 账号"
                            } else {
                                "添加 Agent 账号"
                            }),
                    )
                    .child(
                        div()
                            .id("acc-edit-back")
                            .cursor_pointer()
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(6.0))
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .hover(move |s| s.bg(theme.pill_active))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.accounts.clear_sensitive_inputs(window, cx);
                                this.accounts.page = AccountsPage::List;
                                cx.notify();
                            }))
                            .child("返回"),
                    ),
            )
            // Quick Agent platform presets
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(4.5))
                    .children(AGENT_PRESETS.iter().map(|&preset| {
                        let active = current_site.eq_ignore_ascii_case(preset);
                        div()
                            .id(SharedString::from(format!("acc-ed-pre-{preset}")))
                            .cursor_pointer()
                            .px(px(7.5))
                            .py(px(2.5))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(if active {
                                theme.border_accent
                            } else {
                                theme.border
                            })
                            .bg(if active {
                                theme.accent_soft
                            } else {
                                theme.card_bg
                            })
                            .text_size(px(10.5))
                            .text_color(if active {
                                theme.accent
                            } else {
                                theme.text_secondary
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.accounts
                                    .site_input
                                    .update(cx, |i, cx| i.set_text(preset.to_string(), window, cx));
                                this.accounts.provider_input.update(cx, |i, cx| {
                                    i.set_text(preset.to_string(), window, cx)
                                });
                                cx.notify();
                            }))
                            .child(preset)
                    })),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .child("Agent 平台"),
            )
            .child(field_box("acc-fb-site", self.accounts.site_input.clone(), cx))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .child("账号 / 邮箱"),
            )
            .child(field_box("acc-fb-user", self.accounts.user_input.clone(), cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child(if is_edit {
                                "密码（留空表示保留原密码）"
                            } else {
                                "密码"
                            }),
                    )
                    .child(
                        div()
                            .id("acc-ed-eye-p")
                            .cursor_pointer()
                            .text_size(px(10.5))
                            .text_color(theme.accent)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.accounts
                                    .pass_input
                                    .update(cx, |i, cx| i.set_masked(!pass_masked, cx));
                                cx.notify();
                            }))
                            .child(if pass_masked { "显示" } else { "隐藏" }),
                    ),
            )
            .child(field_box("acc-fb-pass", self.accounts.pass_input.clone(), cx))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child("2FA 密钥 / otpauth:// / 2fa.live（选填）"),
                    )
                    .child(
                        div()
                            .id("acc-ed-eye-2fa")
                            .cursor_pointer()
                            .text_size(px(10.5))
                            .text_color(theme.accent)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.accounts
                                    .totp_input
                                    .update(cx, |i, cx| i.set_masked(!totp_masked, cx));
                                cx.notify();
                            }))
                            .child(if totp_masked { "显示" } else { "隐藏" }),
                    ),
            )
            .child(field_box("acc-fb-2fa", self.accounts.totp_input.clone(), cx))
            .when_some(live_totp, |el, totp| {
                el.child(
                    div()
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(6.5))
                        .bg(theme.emerald_soft)
                        .font_family("Consolas")
                        .text_size(px(11.0))
                        .text_color(theme.emerald)
                        .child(format!(
                            "✓ 有效 2FA 密钥 · 实时码 {} ({}s)",
                            totp.formatted(),
                            totp.remaining_secs
                        )),
                )
            })
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .child("接码链接 / OTP 地址（选填）"),
            )
            .child(field_box(
                "acc-fb-link",
                self.accounts.extra_link_input.clone(),
                cx,
            ))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_secondary)
                    .child("额度关联（插件名 / 别名，选填）"),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .gap(px(6.0))
                    .child(div().flex_1().child(field_box(
                        "acc-fb-prov",
                        self.accounts.provider_input.clone(),
                        cx,
                    )))
                    .child(div().flex_1().child(field_box(
                        "acc-fb-alias",
                        self.accounts.alias_input.clone(),
                        cx,
                    ))),
            )
            .child(
                div()
                    .mt(px(4.0))
                    .w_full()
                    .flex()
                    .flex_row()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("acc-save-btn")
                            .flex_1()
                            .h(px(33.0))
                            .rounded(px(8.5))
                            .cursor_pointer()
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(12.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_on_accent)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.save_account_editor(window, cx);
                            }))
                            .child("保存账号"),
                    )
                    .when(is_edit, |el| {
                        el.child(
                            div()
                                .id("acc-del-btn")
                                .h(px(33.0))
                                .px(px(12.0))
                                .rounded(px(8.5))
                                .cursor_pointer()
                                .bg(if confirm_del {
                                    theme.danger
                                } else {
                                    theme.danger_soft
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(12.0))
                                .text_color(if confirm_del {
                                    theme.text_on_accent
                                } else {
                                    theme.danger
                                })
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.delete_editing_account(window, cx);
                                }))
                                .child(if confirm_del { "确认删" } else { "删除" }),
                        )
                    }),
            )
            .into_any_element()
    }

    #[allow(clippy::too_many_arguments)]
    fn render_paste_import(
        &self,
        sep_idx: usize,
        layout: ImportLayout,
        raw_text: String,
        parsed: Option<Vec<AccountEntry>>,
        parsed_sep: String,
        err: Option<String>,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let existing = self
            .accounts
            .vault
            .as_ref()
            .map(|v| v.items.as_slice())
            .unwrap_or(&[]);
        let raw_lines = raw_text.lines().filter(|l| !l.trim().is_empty()).count();
        let is_custom_sep = PASTE_SEPS.get(sep_idx).is_some_and(|(_, v)| *v == "__custom__");

        div()
            .id("acc-paste-scroll")
            .flex_1()
            .w_full()
            .overflow_y_scroll()
            .px(px(13.0))
            .pb(px(12.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(self.render_import_header(theme, cx))
            .child(self.render_import_mode_tabs(false, theme, cx))
            .child(
                div()
                    .text_size(px(11.0))
                    .line_height(px(16.0))
                    .text_color(theme.text_muted)
                    .child("支持 邮箱----密码----2FA（含 2fa.live/tok/...）----接码链接、平台|账号|密码|2FA 等格式，自动关联到对应额度卡片。"),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("acc-read-clip")
                            .flex_1()
                            .h(px(32.0))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(theme.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(5.0))
                            .text_size(px(12.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_on_accent)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.read_clipboard_for_import(cx);
                            }))
                            .child(
                                svg()
                                    .path("icons/clipboard.svg")
                                    .size(px(13.0))
                                    .text_color(theme.text_on_accent),
                            )
                            .child(if raw_lines > 0 {
                                format!("重新读取剪贴板（已载入 {raw_lines} 行）")
                            } else {
                                "读取剪贴板并识别".into()
                            }),
                    )
                    .when(raw_lines > 0, |el| {
                        el.child(
                            div()
                                .id("acc-imp-clr")
                                .h(px(32.0))
                                .px(px(10.0))
                                .rounded(px(8.0))
                                .cursor_pointer()
                                .bg(theme.card_bg)
                                .border_1()
                                .border_color(theme.border)
                                .flex()
                                .items_center()
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    if let AccountsPage::PasteImport {
                                        raw_text,
                                        parsed,
                                        err,
                                        ..
                                    } = &mut this.accounts.page
                                    {
                                        raw_text.clear();
                                        *parsed = None;
                                        *err = None;
                                    }
                                    cx.notify();
                                }))
                                .child("清空"),
                        )
                    }),
            )
            // Default Agent platform input
            .child(self.render_input_box(
                "acc-import-site-box",
                self.accounts.import_site_input.clone(),
                30.0,
                7.5,
                window,
                theme,
                cx,
            ))
            // Separator chips
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .flex_wrap()
                    .gap(px(4.5))
                    .children(PASTE_SEPS.iter().enumerate().map(|(ix, (label, raw_sep))| {
                        let active = ix == sep_idx;
                        let is_custom_chip = *raw_sep == "__custom__";
                        div()
                            .id(SharedString::from(format!("acc-sep-{ix}")))
                            .cursor_pointer()
                            .px(px(7.5))
                            .py(px(3.0))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(if active {
                                theme.border_accent
                            } else {
                                theme.border
                            })
                            .bg(if active {
                                theme.accent_soft
                            } else {
                                theme.card_bg
                            })
                            .text_size(px(10.5))
                            .text_color(if active {
                                theme.accent
                            } else {
                                theme.text_secondary
                            })
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let AccountsPage::PasteImport { sep_idx, .. } =
                                    &mut this.accounts.page
                                {
                                    *sep_idx = ix;
                                }
                                if is_custom_chip {
                                    let fh = this.accounts.import_sep_input.read(cx).focus_handle(cx);
                                    window.focus(&fh, cx);
                                }
                                this.run_paste_import_parse(cx);
                                cx.notify();
                            }))
                            .child(*label)
                    })),
            )
            .when(is_custom_sep, |el| {
                el.child(self.render_input_box(
                    "acc-import-sep-box",
                    self.accounts.import_sep_input.clone(),
                    30.0,
                    7.5,
                    window,
                    theme,
                    cx,
                ))
            })
            // Layout chips
            .child(
                div()
                    .w_full()
                    .flex()
                    .flex_row()
                    .gap(px(4.5))
                    .children(
                        [
                            (ImportLayout::Auto, "自动识别"),
                            (ImportLayout::UserPass2FaLink, "账/密/2FA/链接"),
                            (ImportLayout::SiteUserPass2Fa, "站/账/密/2FA"),
                        ]
                        .into_iter()
                        .map(|(ly, label)| {
                            let active = ly == layout;
                            div()
                                .id(SharedString::from(format!("acc-ly-{ly:?}")))
                                .flex_1()
                                .cursor_pointer()
                                .py(px(4.0))
                                .rounded(px(6.0))
                                .border_1()
                                .border_color(if active {
                                    theme.border_accent
                                } else {
                                    theme.border
                                })
                                .bg(if active {
                                    theme.accent_soft
                                } else {
                                    theme.card_bg
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(10.5))
                                .text_color(if active {
                                    theme.accent
                                } else {
                                    theme.text_secondary
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let AccountsPage::PasteImport { layout, .. } =
                                        &mut this.accounts.page
                                    {
                                        *layout = ly;
                                    }
                                    this.run_paste_import_parse(cx);
                                    cx.notify();
                                }))
                                .child(label)
                        }),
                    ),
            )
            .when_some(err, |el, msg| {
                el.child(
                    div()
                        .p(px(9.0))
                        .rounded(px(8.0))
                        .bg(theme.danger_soft)
                        .text_size(px(11.0))
                        .text_color(theme.danger)
                        .child(msg),
                )
            })
            .when_some(parsed, |el, rows| {
                let (_, added) = merge_accounts(existing, rows.clone());
                let skipped = rows.len().saturating_sub(added);
                let to_commit = rows.clone();
                el.child(
                    div()
                        .w_full()
                        .p(px(9.0))
                        .rounded(px(9.0))
                        .bg(theme.card_bg)
                        .border_1()
                        .border_color(theme.border_strong)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child(format!(
                                            "分隔符 {parsed_sep} · 新增 {added} · 重复 {skipped}"
                                        )),
                                )
                                .when(added > 0, |r| {
                                    r.child(
                                        div()
                                            .id("acc-confirm-paste")
                                            .px(px(9.0))
                                            .py(px(4.0))
                                            .rounded(px(6.5))
                                            .cursor_pointer()
                                            .bg(theme.accent)
                                            .text_size(px(11.0))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text_on_accent)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.confirm_import_entries(to_commit.clone(), cx);
                                            }))
                                            .child(format!("确认导入 {added} 项")),
                                    )
                                }),
                        )
                        .children(rows.into_iter().take(15).map(|e| {
                            let mut tags = format!(
                                "{} · {} · 密码{}位",
                                e.site,
                                e.masked_user(),
                                e.password.chars().count()
                            );
                            if !e.second.is_empty() {
                                tags.push_str(" · 2FA");
                            }
                            if !e.extra_link.is_empty() {
                                tags.push_str(" · 接码");
                            }
                            div()
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(6.5))
                                .bg(theme.panel_bg)
                                .text_size(px(10.5))
                                .text_color(theme.text_secondary)
                                .child(tags)
                        })),
                )
            })
            .into_any_element()
    }

    fn render_security_view(
        &self,
        window: &Window,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let uses_pw = self
            .accounts
            .vault
            .as_ref()
            .is_some_and(|v| v.uses_password());
        let busy = self.accounts.busy;

        div()
            .id("acc-sec-scroll")
            .flex_1()
            .w_full()
            .overflow_y_scroll()
            .px(px(13.0))
            .pb(px(12.0))
            .flex()
            .flex_col()
            .gap(px(9.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child("账号安全与解锁"),
                    )
                    .child(
                        div()
                            .id("acc-sec-back")
                            .cursor_pointer()
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(6.0))
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .hover(move |s| s.bg(theme.pill_active))
                            .on_click(cx.listener(|this, _, window, cx| {
                                if this.settings_open {
                                    this.close_settings_security(window, cx);
                                } else {
                                    this.accounts.clear_sensitive_inputs(window, cx);
                                    this.accounts.page = AccountsPage::List;
                                    cx.notify();
                                }
                            }))
                            .child("返回"),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .p(px(11.0))
                    .rounded(px(10.0))
                    .bg(theme.panel_bg)
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .flex_col()
                    .gap(px(4.5))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if uses_pw { theme.amber } else { theme.emerald })
                            .child(if uses_pw {
                                "当前模式：主密码 + Windows DPAPI 双重加密"
                            } else {
                                "当前模式：本机自动解锁（Windows DPAPI 加密）"
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .line_height(px(16.0))
                            .text_color(theme.text_muted)
                            .child(if uses_pw {
                                "进入账号页需输入主密码；离开账号页或收起浮窗会立即从内存清除解密数据。"
                            } else {
                                "已绑定当前 Windows 登录用户加密存储，一键三连仅驻留内存 3 分钟且不写入历史库或 MCP。"
                            }),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .p(px(11.0))
                    .rounded(px(10.0))
                    .bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap(px(7.5))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child(if uses_pw {
                                "修改主密码或切回免密"
                            } else {
                                "可选：开启主密码 / PIN 保护"
                            }),
                    )
                    .child(self.render_input_box(
                        "acc-sec-pw1-box",
                        self.accounts.master_input.clone(),
                        31.0,
                        7.5,
                        window,
                        theme,
                        cx,
                    ))
                    .child(self.render_input_box(
                        "acc-sec-pw2-box",
                        self.accounts.master_confirm_input.clone(),
                        31.0,
                        7.5,
                        window,
                        theme,
                        cx,
                    ))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_row()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("acc-set-pw")
                                    .flex_1()
                                    .h(px(31.0))
                                    .rounded(px(8.0))
                                    .cursor_pointer()
                                    .bg(theme.accent)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(11.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_on_accent)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.trigger_enable_master_password(window, cx);
                                    }))
                                    .child(if busy {
                                        "处理中…"
                                    } else if uses_pw {
                                        "更新主密码"
                                    } else {
                                        "开启主密码"
                                    }),
                            )
                            .when(uses_pw, |el| {
                                el.child(
                                    div()
                                        .id("acc-off-pw")
                                        .flex_1()
                                        .h(px(31.0))
                                        .rounded(px(8.0))
                                        .cursor_pointer()
                                        .bg(theme.emerald_soft)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(theme.emerald)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.trigger_disable_master_password(cx);
                                        }))
                                        .child("切回免密自动解锁"),
                                )
                            }),
                    ),
            )
            .into_any_element()
    }
}
