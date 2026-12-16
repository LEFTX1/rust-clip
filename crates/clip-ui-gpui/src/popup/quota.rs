use super::*;
use chrono::{DateTime, Local, TimeZone};
use clip_core::{
    AccountEntry, AccountsVault, QuotaAccountCard, QuotaDashboard, QuotaPluginKind,
    QuotaProviderPanel, QuotaWindow, compute_totp_now, install_quota_plugin, load_quota_dashboard,
    now_epoch_ms, refresh_quota_plugins, set_quota_plugin_enabled, uninstall_quota_plugin,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Default)]
pub(super) struct QuotaViewState {
    pub dashboard: QuotaDashboard,
    pub refreshing: bool,
    revision: u64,
    pub plugins_open: bool,
    pub provider_filter: Option<String>,
    pub expanded_limited: Vec<String>,
    pub refreshed_at: String,
}

impl ClipboardPopup {
    /// Load cached quota dashboard immediately (<5ms) whenever entering the unified `账号` tab,
    /// and kick off a silent background live CLI refresh if stale (>45s).
    pub(super) fn init_quota_dashboard_on_enter(&mut self, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        let dashboard = load_quota_dashboard(&dir);
        let refreshed_at = Local::now().format("%H:%M:%S").to_string();
        let was_open = self.accounts.quota.plugins_open;
        let prev_filter = self.accounts.quota.provider_filter.clone();
        let prev_expanded = self.accounts.quota.expanded_limited.clone();
        self.accounts.quota = QuotaViewState {
            dashboard,
            refreshing: self.accounts.quota.refreshing,
            revision: self.accounts.quota.revision,
            plugins_open: was_open,
            provider_filter: prev_filter,
            expanded_limited: prev_expanded,
            refreshed_at,
        };
        if let Some(ref f) = self.accounts.quota.provider_filter {
            let valid = f == "__other__"
                || self
                    .accounts
                    .quota
                    .dashboard
                    .panels
                    .iter()
                    .any(|p| p.plugin_id == *f);
            if !valid {
                self.accounts.quota.provider_filter = None;
            }
        }
        let now_ms = now_epoch_ms();
        let needs_live = self.accounts.quota.dashboard.plugins.iter().any(|p| {
            p.installed
                && p.enabled
                && p.kind != QuotaPluginKind::StaticSnapshot
                && (p.last_synced_ms == 0 || now_ms.saturating_sub(p.last_synced_ms) > 45_000)
        });
        if needs_live {
            self.trigger_quota_refresh(false, cx);
        }
    }

    pub(super) fn reload_quota_dashboard_fast(&mut self, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        self.accounts.quota.revision = self.accounts.quota.revision.wrapping_add(1);
        self.accounts.quota.dashboard = load_quota_dashboard(&dir);
        self.accounts.quota.refreshed_at = Local::now().format("%H:%M:%S").to_string();
        if let Some(ref filter) = self.accounts.quota.provider_filter {
            let valid = filter == "__other__"
                || self
                    .accounts
                    .quota
                    .dashboard
                    .panels
                    .iter()
                    .any(|p| p.plugin_id == *filter);
            if !valid {
                self.accounts.quota.provider_filter = None;
            }
        }
        cx.notify();
    }

    pub(super) fn trigger_quota_refresh(&mut self, notify_toast: bool, cx: &mut Context<Self>) {
        if self.accounts.quota.refreshing {
            return;
        }
        let revision = self.accounts.quota.revision;
        self.accounts.quota.refreshing = true;
        cx.notify();
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        let task = cx
            .background_executor()
            .spawn(async move { refresh_quota_plugins(&dir) });
        cx.spawn(async move |this, cx| {
            let fresh = task.await;
            let _ = this.update(cx, |view, cx| {
                view.accounts.quota.refreshing = false;
                // An in-flight CLI probe may predate a manual mark or its undo.
                if revision == view.accounts.quota.revision {
                    view.accounts.quota.dashboard = fresh;
                } else {
                    view.reload_quota_dashboard_fast(cx);
                }
                view.accounts.quota.refreshed_at = Local::now().format("%H:%M:%S").to_string();
                if notify_toast {
                    view.set_toast(
                        format!(
                            "额度已刷新 · {}/{} 可用",
                            view.accounts.quota.dashboard.total_available,
                            view.accounts.quota.dashboard.total_accounts
                        ),
                        false,
                        cx,
                    );
                } else {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn change_week_limit(&mut self, plugin: &str, email: &str, reset: i64, mark: bool, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        match clip_core::quota_plugins::set_manual_week_limit(&dir, plugin, email, reset, mark) {
            Ok(()) => {
                self.reload_quota_dashboard_fast(cx);
                let message = if !mark {
                    "已撤销手动周限".to_string()
                } else if reset > 0 {
                    format!("已标为周限 · {} 自动解除", format_reset_clock(reset, now_epoch_ms()))
                } else {
                    "已标为周限 · 暂无重置时间，7 天后解除".to_string()
                };
                self.set_toast(message, false, cx);
            }
            Err(e) => self.set_toast(format!("周限标记失败 · {e}"), true, cx),
        }
    }

    fn handle_install_plugin(&mut self, plugin_id: String, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        match install_quota_plugin(&dir, &plugin_id) {
            Ok(m) => {
                self.reload_quota_dashboard_fast(cx);
                self.set_toast(format!("已安装插件：{}", m.name), false, cx);
                self.trigger_quota_refresh(false, cx);
            }
            Err(e) => self.set_toast(format!("安装插件失败：{e}"), true, cx),
        }
    }

    fn handle_toggle_plugin(&mut self, plugin_id: String, enable: bool, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        match set_quota_plugin_enabled(&dir, &plugin_id, enable) {
            Ok(()) => {
                self.reload_quota_dashboard_fast(cx);
                self.set_toast(
                    if enable { "已启用额度插件" } else { "已停用额度插件" },
                    false,
                    cx,
                );
            }
            Err(e) => self.set_toast(format!("切换插件状态失败：{e}"), true, cx),
        }
    }

    fn handle_uninstall_plugin(&mut self, plugin_id: String, cx: &mut Context<Self>) {
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        match uninstall_quota_plugin(&dir, &plugin_id, false) {
            Ok(()) => {
                self.reload_quota_dashboard_fast(cx);
                self.set_toast("已卸载插件（随时可一键重装）", false, cx);
            }
            Err(e) => self.set_toast(format!("卸载插件失败：{e}"), true, cx),
        }
    }

    /// Single unified Agent Accounts & Quota page — zero nested page switching!
    pub(super) fn render_unified_agent_page(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let q = &self.accounts.quota;
        let dash = &q.dashboard;
        let now_ms = now_epoch_ms();
        let installed_count = dash.plugins.iter().filter(|p| p.installed).count();
        let vault_items: &[AccountEntry] = self
            .accounts
            .vault
            .as_ref()
            .map(|v| v.items.as_slice())
            .unwrap_or(&[]);
        let uses_pw = self
            .accounts
            .vault
            .as_ref()
            .is_some_and(|v| v.uses_password());
        let search_q = if self.search_open {
            self.search_query.trim().to_ascii_lowercase()
        } else {
            String::new()
        };

        // Track which vault entries get rendered inside an active quota provider panel,
        // so any remaining standalone Agent accounts (e.g. Claude / Cursor / unplugged plugin)
        // are displayed neatly right below on the same page.
        let mut covered_ids: HashSet<String> = HashSet::new();
        for panel in &dash.panels {
            for card in panel.active_accounts.iter().chain(panel.limited_accounts.iter()) {
                if let Some(entry) = find_vault_account(vault_items, &panel.provider, card) {
                    covered_ids.insert(entry.id.clone());
                }
            }
            for entry in vault_items {
                if !covered_ids.contains(&entry.id)
                    && entry_belongs_to_provider(entry, &panel.provider)
                {
                    covered_ids.insert(entry.id.clone());
                }
            }
        }
        let other_vault_entries: Vec<AccountEntry> = vault_items
            .iter()
            .filter(|e| !covered_ids.contains(&e.id))
            .filter(|e| search_q.is_empty() || entry_matches_query(e, &search_q))
            .cloned()
            .collect();

        let enabled_panels: Vec<&QuotaProviderPanel> = dash.panels.iter().collect();
        let show_other_tab = !other_vault_entries.is_empty();
        let visible_panels: Vec<QuotaProviderPanel> = match q.provider_filter.as_deref() {
            Some("__other__") => Vec::new(),
            Some(pid) => enabled_panels
                .iter()
                .filter(|p| p.plugin_id == pid)
                .map(|p| (*p).clone())
                .collect(),
            None => enabled_panels.iter().map(|p| (*p).clone()).collect(),
        };
        let show_other_section = match q.provider_filter.as_deref() {
            Some("__other__") => !other_vault_entries.is_empty(),
            None => !other_vault_entries.is_empty(),
            Some(_) => false,
        };
        let quota_dir = AccountsVault::quota_dir(self.engine.data_dir());

        let icon_btn = |id: &'static str, icon: &'static str, active: bool| {
            div()
                .id(id)
                .size(px(25.0))
                .rounded(px(6.5))
                .cursor_pointer()
                .bg(if active { theme.accent } else { theme.card_bg })
                .border_1()
                .border_color(if active { theme.accent } else { theme.border })
                .hover(move |s| {
                    if active {
                        s
                    } else {
                        s.bg(theme.card_hover).border_color(theme.border_hover)
                    }
                })
                .flex()
                .items_center()
                .justify_center()
                .child(svg().path(icon).size(px(12.0)).text_color(if active {
                    theme.text_on_accent
                } else {
                    theme.text_secondary
                }))
        };

        div()
            .id("acc-unified-scroll")
            .flex_1()
            .w_full()
            .overflow_y_scroll()
            .px(px(12.0))
            .pb(px(12.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            // Unified Top Toolbar
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(4.0))
                    .child(
                        div()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child("Agent 额度"),
                            )
                            .when(dash.total_accounts > 0, |r| {
                                let ok_all = dash.total_available > 0;
                                r.child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.5))
                                        .rounded_full()
                                        .bg(if ok_all {
                                            theme.emerald_soft
                                        } else {
                                            theme.danger_soft
                                        })
                                        .font_family("Consolas")
                                        .text_size(px(10.0))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(if ok_all {
                                            theme.emerald
                                        } else {
                                            theme.danger
                                        })
                                        .child(format!(
                                            "{}/{} 可用",
                                            dash.total_available, dash.total_accounts
                                        )),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .child(icon_btn("acc-btn-add", "icons/plus.svg", true).on_click(
                                cx.listener(|this, _, window, cx| {
                                    this.open_account_editor(None, window, cx);
                                }),
                            ))
                            .child(
                                div()
                                    .id("acc-btn-paste")
                                    .cursor_pointer()
                                    .h(px(25.0))
                                    .px(px(6.0))
                                    .rounded(px(6.5))
                                    .bg(theme.card_bg)
                                    .border_1()
                                    .border_color(theme.border)
                                    .hover(move |s| {
                                        s.bg(theme.card_hover).border_color(theme.border_hover)
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(px(3.0))
                                    .text_size(px(10.5))
                                    .text_color(theme.text_primary)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.open_paste_import(window, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/clipboard.svg")
                                            .size(px(11.0))
                                            .text_color(theme.text_secondary),
                                    )
                                    .child("导入"),
                            )
                            .child(
                                div()
                                    .id("acc-q-ref")
                                    .cursor_pointer()
                                    .h(px(25.0))
                                    .px(px(6.0))
                                    .rounded(px(6.5))
                                    .bg(theme.accent_soft)
                                    .border_1()
                                    .border_color(theme.border_accent)
                                    .flex()
                                    .items_center()
                                    .gap(px(3.0))
                                    .text_size(px(10.5))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_quota_refresh(true, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/refresh.svg")
                                            .size(px(11.0))
                                            .text_color(theme.accent),
                                    )
                                    .child(if q.refreshing { "刷…" } else { "刷新" }),
                            )
                            .child(
                                div()
                                    .id("acc-q-plugins-toggle")
                                    .cursor_pointer()
                                    .h(px(25.0))
                                    .px(px(6.0))
                                    .rounded(px(6.5))
                                    .bg(if q.plugins_open {
                                        theme.accent
                                    } else {
                                        theme.card_bg
                                    })
                                    .border_1()
                                    .border_color(if q.plugins_open {
                                        theme.accent
                                    } else {
                                        theme.border
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(px(3.0))
                                    .text_size(px(10.5))
                                    .font_weight(if q.plugins_open {
                                        gpui::FontWeight::SEMIBOLD
                                    } else {
                                        gpui::FontWeight::NORMAL
                                    })
                                    .text_color(if q.plugins_open {
                                        theme.text_on_accent
                                    } else {
                                        theme.text_secondary
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.accounts.quota.plugins_open =
                                            !this.accounts.quota.plugins_open;
                                        cx.notify();
                                    }))
                                    .child(svg().path("icons/plug.svg").size(px(11.0)).text_color(
                                        if q.plugins_open {
                                            theme.text_on_accent
                                        } else {
                                            theme.text_secondary
                                        },
                                    ))
                                    .child(format!("插件{installed_count}")),
                            )
                            .when(uses_pw, |el| {
                                el.child(
                                    div()
                                        .id("acc-btn-lock")
                                        .size(px(25.0))
                                        .rounded(px(6.5))
                                        .cursor_pointer()
                                        .bg(theme.amber_soft)
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.accounts.vault = None;
                                            this.accounts.needs_unlock = true;
                                            this.accounts.clear_sensitive_inputs(window, cx);
                                            this.set_toast("账号库已手动锁定", false, cx);
                                        }))
                                        .child(
                                            svg()
                                                .path("icons/lock.svg")
                                                .size(px(11.5))
                                                .text_color(theme.amber),
                                        ),
                                )
                            }),
                    ),
            )
            // Collapsible Hot-Plug Plugin Manager Drawer
            .when(q.plugins_open, |el| {
                el.child(self.render_plugin_manager_drawer(dash, quota_dir.clone(), theme, cx))
            })
            // Unified Provider Segmented Filter Bar
            .when(enabled_panels.len() + usize::from(show_other_tab) >= 2, |el| {
                let active_filter = q.provider_filter.clone();
                let all_active = active_filter.is_none();
                let total_all = dash.total_accounts + other_vault_entries.len();
                el.child(
                    div()
                        .w_full()
                        .p(px(3.0))
                        .rounded(px(8.5))
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .flex_row()
                        .gap(px(3.0))
                        .child(
                            div()
                                .id("acc-q-tab-all")
                                .flex_1()
                                .h(px(24.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .bg(if all_active {
                                    theme.card_bg
                                } else {
                                    rgba(0x00000000)
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_size(px(10.5))
                                .font_weight(if all_active {
                                    gpui::FontWeight::SEMIBOLD
                                } else {
                                    gpui::FontWeight::NORMAL
                                })
                                .text_color(if all_active {
                                    theme.text_primary
                                } else {
                                    theme.text_muted
                                })
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.accounts.quota.provider_filter = None;
                                    cx.notify();
                                }))
                                .child(format!("全部 ({total_all})")),
                        )
                        .children(enabled_panels.iter().map(|p| {
                            let pid = p.plugin_id.clone();
                            let active = active_filter.as_deref() == Some(pid.as_str());
                            div()
                                .id(SharedString::from(format!("acc-q-tab-{pid}")))
                                .flex_1()
                                .h(px(24.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .bg(if active {
                                    theme.card_bg
                                } else {
                                    rgba(0x00000000)
                                })
                                .flex()
                                .items_center()
                                .justify_center()
                                .gap(px(4.0))
                                .text_size(px(10.5))
                                .font_weight(if active {
                                    gpui::FontWeight::SEMIBOLD
                                } else {
                                    gpui::FontWeight::NORMAL
                                })
                                .text_color(if active {
                                    theme.text_primary
                                } else {
                                    theme.text_muted
                                })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.accounts.quota.provider_filter = Some(pid.clone());
                                    cx.notify();
                                }))
                                .child(p.provider.clone())
                                .child(
                                    div()
                                        .font_family("Consolas")
                                        .text_size(px(10.0))
                                        .text_color(if p.available_count > 0 {
                                            theme.emerald
                                        } else {
                                            theme.text_muted
                                        })
                                        .child(format!("{}/{}", p.available_count, p.total_count)),
                                )
                        }))
                        .when(show_other_tab, |row| {
                            let active = active_filter.as_deref() == Some("__other__");
                            row.child(
                                div()
                                    .id("acc-q-tab-other")
                                    .flex_1()
                                    .h(px(24.0))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(if active {
                                        theme.card_bg
                                    } else {
                                        rgba(0x00000000)
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(10.5))
                                    .font_weight(if active {
                                        gpui::FontWeight::SEMIBOLD
                                    } else {
                                        gpui::FontWeight::NORMAL
                                    })
                                    .text_color(if active {
                                        theme.text_primary
                                    } else {
                                        theme.text_muted
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.accounts.quota.provider_filter =
                                            Some("__other__".into());
                                        cx.notify();
                                    }))
                                    .child(format!("其他 ({})", other_vault_entries.len())),
                            )
                        }),
                )
            })
            .when(dash.invalid_files > 0, |el| {
                el.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(theme.amber)
                        .child(format!("已跳过 {} 个格式异常的插件文件", dash.invalid_files)),
                )
            })
            // Unified Panels + Standalone Agent Accounts
            .child(if visible_panels.is_empty() && !show_other_section {
                div()
                    .w_full()
                    .p(px(14.0))
                    .rounded(px(10.0))
                    .bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(theme.text_primary)
                            .child("尚未接入额度插件或 Agent 账号"),
                    )
                    .child(
                        div()
                            .text_size(px(11.0))
                            .line_height(px(16.0))
                            .text_color(theme.text_muted)
                            .child("点右上角「插件」一键安装 Codex / Antigravity 额度插件，或点「导入」批量录入 邮箱----密码----2FA（含 2fa.live）。"),
                    )
                    .into_any_element()
            } else {
                div()
                    .w_full()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .children(visible_panels.into_iter().map(|panel| {
                        self.render_provider_panel(panel, vault_items, &search_q, now_ms, theme, cx)
                    }))
                    .when(show_other_section, |col| {
                        col.child(render_standalone_accounts_section(
                            &other_vault_entries,
                            theme,
                            cx,
                        ))
                    })
                    .into_any_element()
            })
            // Subtle Footer
            .child(
                div()
                    .pt(px(2.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .text_size(px(10.0))
                    .text_color(theme.text_muted)
                    .child(format!("更新 {} · 点「三连」装载到 Win+V 依次粘贴", q.refreshed_at))
                    .child("热插拔插件"),
            )
            .into_any_element()
    }

    fn render_plugin_manager_drawer(
        &self,
        dash: &QuotaDashboard,
        quota_dir: std::path::PathBuf,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .w_full()
            .p(px(10.0))
            .rounded(px(10.0))
            .bg(theme.panel_bg)
            .border_1()
            .border_color(theme.border_accent)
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
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                svg()
                                    .path("icons/plug.svg")
                                    .size(px(12.5))
                                    .text_color(theme.accent),
                            )
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child("额度插件管理（插拔安装）"),
                            ),
                    )
                    .child(
                        div()
                            .id("acc-q-open-dir")
                            .cursor_pointer()
                            .px(px(6.5))
                            .py(px(2.0))
                            .rounded(px(5.0))
                            .bg(theme.card_bg)
                            .border_1()
                            .border_color(theme.border)
                            .text_size(px(10.0))
                            .text_color(theme.text_secondary)
                            .on_click(move |_, _, _| {
                                let _ = std::fs::create_dir_all(&quota_dir);
                                let _ = std::process::Command::new("explorer.exe")
                                    .arg(&quota_dir)
                                    .spawn();
                            })
                            .child("插件目录"),
                    ),
            )
            .children(dash.plugins.iter().map(|plug| {
                let pid = plug.id.clone();
                let pid_toggle = pid.clone();
                let pid_uninst = pid.clone();
                let enabled = plug.enabled;
                let dot_color = if !plug.installed {
                    theme.text_muted
                } else if plug.enabled {
                    theme.emerald
                } else {
                    theme.amber
                };
                div()
                    .w_full()
                    .p(px(8.5))
                    .rounded(px(8.0))
                    .bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border)
                    .flex()
                    .flex_col()
                    .gap(px(4.5))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.5))
                                    .child(div().size(px(6.5)).rounded_full().bg(dot_color))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child(plug.name.clone()),
                                    )
                                    .child(
                                        div()
                                            .px(px(4.5))
                                            .py(px(1.0))
                                            .rounded(px(4.0))
                                            .bg(theme.panel_bg)
                                            .font_family("Consolas")
                                            .text_size(px(9.5))
                                            .text_color(theme.text_muted)
                                            .child(format!("v{}", plug.version)),
                                    ),
                            )
                            .child(if !plug.installed {
                                div()
                                    .id(SharedString::from(format!("acc-pl-inst-{pid}")))
                                    .cursor_pointer()
                                    .px(px(9.0))
                                    .py(px(3.0))
                                    .rounded(px(6.0))
                                    .bg(theme.accent)
                                    .text_size(px(10.5))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_on_accent)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.handle_install_plugin(pid.clone(), cx);
                                    }))
                                    .child("+ 安装")
                                    .into_any_element()
                            } else {
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "acc-pl-tog-{pid_toggle}"
                                            )))
                                            .cursor_pointer()
                                            .px(px(7.0))
                                            .py(px(2.5))
                                            .rounded(px(5.5))
                                            .bg(if enabled {
                                                theme.emerald_soft
                                            } else {
                                                theme.amber_soft
                                            })
                                            .text_size(px(10.0))
                                            .font_weight(gpui::FontWeight::MEDIUM)
                                            .text_color(if enabled {
                                                theme.emerald
                                            } else {
                                                theme.amber
                                            })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.handle_toggle_plugin(
                                                    pid_toggle.clone(),
                                                    !enabled,
                                                    cx,
                                                );
                                            }))
                                            .child(if enabled { "已启用" } else { "已停用" }),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!(
                                                "acc-pl-rm-{pid_uninst}"
                                            )))
                                            .cursor_pointer()
                                            .px(px(6.5))
                                            .py(px(2.5))
                                            .rounded(px(5.5))
                                            .bg(theme.danger_soft)
                                            .text_size(px(10.0))
                                            .text_color(theme.danger)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.handle_uninstall_plugin(
                                                    pid_uninst.clone(),
                                                    cx,
                                                );
                                            }))
                                            .child("卸载"),
                                    )
                                    .into_any_element()
                            }),
                    )
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(theme.text_muted)
                            .child(plug.description.clone()),
                    )
            }))
            .into_any_element()
    }

    fn render_provider_panel(
        &self,
        panel: QuotaProviderPanel,
        vault_items: &[AccountEntry],
        search_q: &str,
        now_ms: i64,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let provider_accent = match panel.kind {
            QuotaPluginKind::CodexCli => theme.sky,
            QuotaPluginKind::AntigravityCli => theme.emerald,
            QuotaPluginKind::StaticSnapshot => theme.violet,
        };
        let limited_expanded = self
            .accounts
            .quota
            .expanded_limited
            .iter()
            .any(|id| id == &panel.plugin_id);
        let toggle_pid = panel.plugin_id.clone();

        let mut matched_ids: HashSet<String> = HashSet::new();
        for card in panel
            .active_accounts
            .iter()
            .chain(panel.limited_accounts.iter())
        {
            if let Some(e) = find_vault_account(vault_items, &panel.provider, card) {
                matched_ids.insert(e.id.clone());
            }
        }
        let extra_provider_entries: Vec<&AccountEntry> = vault_items
            .iter()
            .filter(|e| {
                !matched_ids.contains(&e.id)
                    && entry_belongs_to_provider(e, &panel.provider)
                    && (search_q.is_empty() || entry_matches_query(e, search_q))
            })
            .collect();

        let limited: Vec<_> = panel.limited_accounts.iter()
            .filter(|c| search_q.is_empty() || c.display_name.to_ascii_lowercase().contains(search_q)
                || c.email.to_ascii_lowercase().contains(search_q)
                || panel.provider.to_ascii_lowercase().contains(search_q))
            .collect();
        let filtered_active: Vec<&QuotaAccountCard> = panel
            .active_accounts
            .iter()
            .filter(|c| {
                search_q.is_empty()
                    || c.display_name.to_ascii_lowercase().contains(search_q)
                    || c.email.to_ascii_lowercase().contains(search_q)
                    || panel.provider.to_ascii_lowercase().contains(search_q)
            })
            .collect();

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(6.0))
            // Provider Summary Row
            .child(
                div()
                    .w_full()
                    .px(px(2.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.5))
                            .child(div().size(px(7.0)).rounded_full().bg(provider_accent))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(theme.text_primary)
                                    .child(panel.provider.clone()),
                            )
                            .child(
                                div()
                                    .px(px(5.5))
                                    .py(px(1.0))
                                    .rounded(px(5.0))
                                    .bg(if panel.available_count > 0 {
                                        theme.emerald_soft
                                    } else {
                                        theme.danger_soft
                                    })
                                    .font_family("Consolas")
                                    .text_size(px(10.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(if panel.available_count > 0 {
                                        theme.emerald
                                    } else {
                                        theme.danger
                                    })
                                    .child(format!(
                                        "{}/{} 可用",
                                        panel.available_count, panel.total_count
                                    )),
                            ),
                    )
                    .when_some(panel.recommended.clone(), |r, rec| {
                        let rec_card = panel
                            .active_accounts
                            .iter()
                            .find(|a| a.display_name == rec);
                        let rec_vault = rec_card
                            .and_then(|c| find_vault_account(vault_items, &panel.provider, c))
                            .cloned();
                        let has_rec_vault = rec_vault.is_some();
                        let rec_email = rec_card
                            .map(|a| a.email.clone())
                            .unwrap_or_else(|| rec.clone());
                        let rec_label = format!("{} · {}", panel.provider, rec);
                        let pid_rec = panel.plugin_id.clone();
                        r.child(
                            div()
                                .id(SharedString::from(format!("acc-q-rec-{pid_rec}")))
                                .cursor_pointer()
                                .px(px(7.0))
                                .py(px(2.0))
                                .rounded(px(6.0))
                                .bg(theme.emerald_soft)
                                .flex()
                                .items_center()
                                .gap(px(3.0))
                                .text_size(px(10.0))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(theme.emerald)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    if let Some(ref entry) = rec_vault {
                                        this.stage_quick_login(
                                            entry,
                                            rec_label.clone(),
                                            window,
                                            cx,
                                        );
                                    } else {
                                        this.acc_copy_secret(&rec_email, "推荐账号", cx);
                                    }
                                }))
                                .when(has_rec_vault, |b| {
                                    b.child(
                                        svg()
                                            .path("icons/zap.svg")
                                            .size(px(10.0))
                                            .text_color(theme.emerald),
                                    )
                                })
                                .child(format!("推荐 {rec}")),
                        )
                    }),
            )
            // Subtle warning if live probe reported an error and no cached accounts exist
            .when(
                !panel.last_error.is_empty()
                    && panel.total_count == 0
                    && extra_provider_entries.is_empty(),
                |el| {
                    el.child(
                        div()
                            .px(px(9.0))
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(theme.amber_soft)
                            .text_size(px(10.5))
                            .text_color(theme.amber)
                            .child(panel.last_error.clone()),
                    )
                },
            )
            // Active / Available Quota Cards (with credentials + 1-click 3-in-1!)
            .children(filtered_active.into_iter().map(|card| {
                let matched = find_vault_account(vault_items, &panel.provider, card);
                render_quota_account_card(&panel.plugin_id, &panel.provider, card, matched, now_ms, theme, cx)
            }))
            // Vault accounts belonging to this provider that haven't been polled by CLI yet
            .children(extra_provider_entries.into_iter().map(|entry| {
                render_vault_only_agent_card(&panel.provider, entry, theme, cx)
            }))
            // Compact Collapsible Weekly-Limited Strip
            .when(!limited.is_empty(), |el| {
                let earliest_txt = panel
                    .earliest_unlock_ms
                    .filter(|&ms| ms > now_ms)
                    .map(|ms| format!("最快 {} 恢复", format_short_countdown(ms - now_ms)))
                    .unwrap_or_default();
                el.child(
                    div()
                        .w_full()
                        .p(px(8.5))
                        .rounded(px(9.5))
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(theme.border)
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id(SharedString::from(format!("acc-q-lim-hdr-{toggle_pid}")))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_between()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let list = &mut this.accounts.quota.expanded_limited;
                                    if let Some(pos) = list.iter().position(|x| x == &toggle_pid) {
                                        list.remove(pos);
                                    } else {
                                        list.push(toggle_pid.clone());
                                    }
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.5))
                                        .child(div().size(px(6.0)).rounded_full().bg(theme.danger))
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                                .text_color(theme.text_secondary)
                                                .child(format!(
                                                    "已达周限 {}",
                                                    limited.len()
                                                )),
                                        )
                                        .when(!earliest_txt.is_empty(), |r| {
                                            r.child(
                                                div()
                                                    .font_family("Consolas")
                                                    .text_size(px(10.0))
                                                    .text_color(theme.amber)
                                                    .child(earliest_txt),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.0))
                                        .text_color(theme.text_muted)
                                        .child(if limited_expanded { "收起" } else { "展开" }),
                                ),
                        )
                        .child(if !limited_expanded {
                            div()
                                .w_full()
                                .flex()
                                .flex_row()
                                .flex_wrap()
                                .gap(px(4.5))
                                .children(limited.iter().copied().map(|acc| {
                                    if acc.manual_until_ms.is_some() {
                                        return manual_week_row(&panel.plugin_id, acc, now_ms, limited_expanded, theme, cx);
                                    }
                                    let rst = acc.week_unlock_ms().unwrap_or(0);
                                    let cd = if rst > now_ms {
                                        format_short_countdown(rst - now_ms)
                                    } else {
                                        "待刷新".into()
                                    };
                                    div()
                                        .px(px(6.5))
                                        .py(px(2.5))
                                        .rounded(px(5.5))
                                        .bg(theme.card_bg)
                                        .border_1()
                                        .border_color(theme.border)
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .child(
                                            div()
                                                .text_size(px(10.0))
                                                .text_color(theme.text_secondary)
                                                .child(acc.display_name.clone()),
                                        )
                                        .child(
                                            div()
                                                .font_family("Consolas")
                                                .text_size(px(9.5))
                                                .text_color(theme.amber)
                                                .child(cd),
                                        ).into_any_element()
                                }))
                                .into_any_element()
                        } else {
                            div()
                                .w_full()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .children(limited.iter().copied().map(|acc| {
                                    if acc.manual_until_ms.is_some() {
                                        return manual_week_row(&panel.plugin_id, acc, now_ms, limited_expanded, theme, cx);
                                    }
                                    let rst = acc.week_unlock_ms().unwrap_or(0);
                                    let detail = if rst > now_ms {
                                        format!(
                                            "{} · {}",
                                            format_reset_clock(rst, now_ms),
                                            format_short_countdown(rst - now_ms)
                                        )
                                    } else {
                                        "等待刷新".into()
                                    };
                                    let lim_email = acc.email.clone();
                                    div()
                                        .id(SharedString::from(format!("acc-q-lim-row-{}", acc.id)))
                                        .w_full()
                                        .px(px(7.5))
                                        .py(px(4.5))
                                        .rounded(px(6.0))
                                        .cursor_pointer()
                                        .bg(theme.card_bg)
                                        .hover(move |s| s.bg(theme.card_hover))
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.acc_copy_secret(&lim_email, "账号邮箱", cx);
                                        }))
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(theme.text_secondary)
                                                .child(acc.display_name.clone()),
                                        )
                                        .child(
                                            div()
                                                .font_family("Consolas")
                                                .text_size(px(10.0))
                                                .text_color(theme.amber)
                                                .child(detail),
                                        ).into_any_element()
                                }))
                                .into_any_element()
                        }),
                )
            })
            .into_any_element()
    }
}

pub(super) fn entry_belongs_to_provider(e: &AccountEntry, provider: &str) -> bool {
    e.provider.eq_ignore_ascii_case(provider)
        || e.site.eq_ignore_ascii_case(provider)
        || (provider.eq_ignore_ascii_case("Codex")
            && (e.site.to_ascii_lowercase().contains("openai")
                || e.site.to_ascii_lowercase().contains("chatgpt")))
        || (provider.eq_ignore_ascii_case("Antigravity")
            && e.site.to_ascii_lowercase().contains("antigravity"))
}

fn entry_matches_query(e: &AccountEntry, q: &str) -> bool {
    format!("{} {} {} {}", e.site, e.user, e.provider, e.alias)
        .to_ascii_lowercase()
        .contains(q)
}

fn find_vault_account<'a>(
    items: &'a [AccountEntry],
    provider: &str,
    card: &QuotaAccountCard,
) -> Option<&'a AccountEntry> {
    // Never attach an email from another provider or a different domain by local part.
    if !card.email.is_empty() {
        let hit = items.iter().find(|e| {
            e.user.eq_ignore_ascii_case(&card.email) && entry_belongs_to_provider(e, provider)
        });
        if hit.is_some() || card.email.contains('@') {
            return hit;
        }
    }
    items.iter().find(|e| {
        entry_belongs_to_provider(e, provider)
            && (e.alias.eq_ignore_ascii_case(&card.display_name)
                || e.user
                    .split('@')
                    .next()
                    .is_some_and(|local| local.eq_ignore_ascii_case(&card.display_name)))
    })
}

fn render_standalone_accounts_section(
    entries: &[AccountEntry],
    theme: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(6.0))
        .child(
            div()
                .px(px(2.0))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.5))
                        .child(div().size(px(7.0)).rounded_full().bg(theme.violet))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(theme.text_primary)
                                .child("其他 Agent 账号"),
                        ),
                )
                .child(
                    div()
                        .font_family("Consolas")
                        .text_size(px(10.0))
                        .text_color(theme.text_muted)
                        .child(format!("{} 项", entries.len())),
                ),
        )
        .children(
            entries
                .iter()
                .map(|e| render_vault_only_agent_card(&e.site, e, theme, cx)),
        )
        .into_any_element()
}

fn render_vault_only_agent_card(
    provider_label: &str,
    entry: &AccountEntry,
    theme: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let display = if !entry.alias.trim().is_empty() {
        entry.alias.clone()
    } else {
        entry
            .user
            .split('@')
            .next()
            .unwrap_or(&entry.user)
            .to_string()
    };
    let initials: String = display
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect::<String>()
        .to_uppercase();
    let initials = if initials.is_empty() {
        "AG".into()
    } else {
        initials
    };
    let user_cp = entry.user.clone();
    let entry_edit = entry.clone();
    let cid = format!("v-{}", entry.id);
    let label_full = format!("{provider_label} · {display}");
    let bar = render_entry_action_bar(&cid, &label_full, entry, theme, cx);

    div()
        .id(SharedString::from(format!("acc-v-card-{}", entry.id)))
        .w_full()
        .p(px(9.5))
        .rounded(px(10.0))
        .bg(theme.card_bg)
        .border_1()
        .border_color(theme.border)
        .shadow(theme.card_shadows(false))
        .flex()
        .flex_col()
        .gap(px(6.5))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(6.5))
                        .child(
                            div()
                                .size(px(22.0))
                                .flex_shrink_0()
                                .rounded(px(6.0))
                                .bg(theme.violet_soft)
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family("Consolas")
                                .text_size(px(10.0))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(theme.violet)
                                .child(initials),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("acc-v-name-{}", entry.id)))
                                .flex_1()
                                .min_w_0()
                                .whitespace_nowrap()
                                .overflow_hidden()
                                .cursor_pointer()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.acc_copy_secret(&user_cp, "账号", cx);
                                }))
                                .child(display),
                        )
                        .child(
                            div()
                                .flex_shrink_0()
                                .px(px(5.0))
                                .py(px(1.0))
                                .rounded(px(4.5))
                                .bg(theme.panel_bg)
                                .text_size(px(9.5))
                                .text_color(theme.text_muted)
                                .child(entry.site.clone()),
                        ),
                )
                .child(
                    div()
                        .id(SharedString::from(format!("acc-v-ed-{}", entry.id)))
                        .size(px(22.0))
                        .rounded(px(5.5))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .hover(move |s| s.bg(theme.pill_active))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open_account_editor(Some(&entry_edit), window, cx);
                        }))
                        .child(
                            svg()
                                .path("icons/edit.svg")
                                .size(px(11.5))
                                .text_color(theme.text_muted),
                        ),
                ),
        )
        .child(bar)
        .into_any_element()
}

mod week_ui;
use week_ui::{manual_week_row, week_button};

fn render_quota_account_card(
    plugin: &str,
    provider: &str,
    card: &QuotaAccountCard,
    vault_entry: Option<&AccountEntry>,
    now_ms: i64,
    theme: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let initials: String = card
        .display_name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .take(2)
        .collect::<String>()
        .to_uppercase();
    let initials = if initials.is_empty() {
        "AC".into()
    } else {
        initials
    };
    let avatar_bg = if card.is_current {
        theme.accent_soft
    } else {
        theme.emerald_soft
    };
    let avatar_fg = if card.is_current {
        theme.accent
    } else {
        theme.emerald
    };
    let email_copy = vault_entry
        .map(|e| e.user.clone())
        .unwrap_or_else(|| card.email.clone());
    let card_id = SharedString::from(format!("acc-q-card-{plugin}-{}", card.email));
    let label_full = format!("{provider} · {}", card.display_name);
    let quick_copy_bar = match vault_entry {
        Some(entry) => render_entry_action_bar(&card.id, &label_full, entry, theme, cx),
        None => render_unmatched_action_bar(provider, card, theme, cx),
    };
    let edit_entry = vault_entry.cloned();
    let can_mark = card.status != clip_core::QuotaStatus::WeekLocked;
    let mut mark = can_mark.then(|| week_button(plugin, card, false, theme, cx));

    div()
        .id(card_id)
        .w_full()
        .p(px(9.5))
        .rounded(px(10.0))
        .bg(theme.card_bg)
        .border_1()
        .border_color(if card.is_current {
            theme.border_accent
        } else {
            theme.border
        })
        .shadow(theme.card_shadows(false))
        .flex()
        .flex_col()
        .gap(px(6.0))
        // Card Header: Avatar + Name + Plan + Status + subtle Edit pencil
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
                        .gap(px(6.5))
                        .child(
                            div()
                                .size(px(22.0))
                                .flex_shrink_0()
                                .rounded(px(6.0))
                                .bg(avatar_bg)
                                .flex()
                                .items_center()
                                .justify_center()
                                .font_family("Consolas")
                                .text_size(px(10.0))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(avatar_fg)
                                .child(initials),
                        )
                        .child(
                            div()
                                .id(SharedString::from(format!("acc-q-name-{}", card.id)))
                                .flex_1()
                                .min_w_0()
                                .whitespace_nowrap()
                                .overflow_hidden()
                                .cursor_pointer()
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.acc_copy_secret(&email_copy, "账号", cx);
                                }))
                                .child(card.display_name.clone()),
                        )
                        .when(!card.plan.is_empty(), |r| {
                            r.child(
                                div()
                                    .flex_shrink_0()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.5))
                                    .bg(theme.panel_bg)
                                    .text_size(px(9.5))
                                    .text_color(theme.text_muted)
                                    .child(card.plan.clone()),
                            )
                        }),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(if card.is_current {
                            div()
                                .px(px(6.0))
                                .py(px(1.5))
                                .rounded(px(5.0))
                                .bg(theme.accent_soft)
                                .text_size(px(9.5))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(theme.accent)
                                .child("当前在线")
                                .into_any_element()
                        } else if !card.status_note.is_empty() {
                            div()
                                .text_size(px(9.5))
                                .text_color(theme.text_muted)
                                .child(card.status_note.clone())
                                .into_any_element()
                        } else {
                            div().into_any_element()
                        })
                        .when_some(edit_entry, |r, e| {
                            let eid = e.id.clone();
                            r.child(
                                div()
                                    .id(SharedString::from(format!("acc-q-ed-{eid}")))
                                    .size(px(20.0))
                                    .rounded(px(5.0))
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .hover(move |s| s.bg(theme.pill_active))
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        this.open_account_editor(Some(&e), window, cx);
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/edit.svg")
                                            .size(px(11.0))
                                            .text_color(theme.text_muted),
                                    ),
                            )
                        }),
                ),
        )
        // 5-Hour Window Row
        .when_some(card.win_5h.as_ref(), |el, w5| {
            let action = if card.win_1w.is_none() { mark.take() } else { None };
            el.child(render_quota_window_bar("5h", w5, now_ms, theme, action))
        })
        // Weekly Window Row
        .when_some(card.win_1w.as_ref(), |el, w1| {
            el.child(render_quota_window_bar("1w", w1, now_ms, theme, mark.take()))
        })
        // 1-Click Action Row: 3-in-1/2-in-1 Win+V Staging + Account / Password / Live 2FA / OTP Link
        .child(quick_copy_bar)
        .into_any_element()
}

fn render_unmatched_action_bar(
    provider: &str,
    card: &QuotaAccountCard,
    theme: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let cid = &card.id;
    let email_cp = card.email.clone();
    let prefill_site = provider.to_string();
    let prefill_user = card.email.clone();
    let prefill_prov = provider.to_string();
    let prefill_alias = card.display_name.clone();
    let target = (provider.to_owned(), card.email.clone());
    let can_import = matches!(provider, "Codex" | "Antigravity") && card.email.contains('@');
    div()
        .w_full()
        .pt(px(5.0))
        .border_t_1()
        .border_color(theme.border)
        .flex()
        .flex_row()
        .items_center()
        .justify_between()
        .gap(px(5.0))
        .child(
            div()
                .id(SharedString::from(format!("acc-q-cpuser-{cid}")))
                .h(px(23.0))
                .px(px(8.0))
                .rounded(px(6.0))
                .cursor_pointer()
                .bg(theme.panel_bg)
                .border_1()
                .border_color(theme.border)
                .hover(move |s| s.bg(theme.card_hover))
                .flex()
                .items_center()
                .text_size(px(10.5))
                .text_color(theme.text_secondary)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.acc_copy_secret(&email_cp, "账号", cx);
                }))
                .child("复制账号"),
        )
        .when(can_import, |bar| {
            bar.child(
                div()
                    .id(SharedString::from(format!("acc-q-csv-{cid}")))
                    .h(px(23.0))
                    .px(px(8.0))
                    .rounded(px(6.0))
                    .cursor_pointer()
                    .bg(theme.accent_soft)
                    .hover(move |s| s.bg(theme.card_hover))
                    .flex()
                    .items_center()
                    .text_size(px(10.5))
                    .text_color(theme.accent)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.open_browser_import(Some(target.clone()), cx);
                    }))
                    .child("从 CSV 补齐"),
            )
        })
        .child(
            div()
                .id(SharedString::from(format!("acc-q-bind-{cid}")))
                .h(px(23.0))
                .px(px(8.0))
                .rounded(px(6.0))
                .cursor_pointer()
                .bg(theme.panel_bg)
                .border_1()
                .border_color(theme.border)
                .hover(move |s| s.bg(theme.card_hover))
                .flex()
                .items_center()
                .text_size(px(10.0))
                .text_color(theme.text_muted)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.open_account_editor_prefilled(
                        prefill_site.clone(),
                        prefill_user.clone(),
                        prefill_prov.clone(),
                        prefill_alias.clone(),
                        window,
                        cx,
                    );
                }))
                .child("+ 补录密码 / 2FA"),
        )
        .into_any_element()
}

fn render_entry_action_bar(
    cid: &str,
    display_label: &str,
    entry: &AccountEntry,
    theme: Theme,
    cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let stage_entry = entry.clone();
    let stage_label = display_label.to_string();
    let user_cp = entry.user.clone();
    let pass_cp = entry.password.clone();
    let has_2fa = !entry.second.trim().is_empty();
    let totp_secret = entry.second.clone();
    let totp_now = if has_2fa {
        compute_totp_now(&entry.second)
    } else {
        None
    };
    let has_link = !entry.extra_link.trim().is_empty();
    let link_open = entry.extra_link.clone();
    let link_copy = entry.extra_link.clone();

    div()
        .w_full()
        .pt(px(5.5))
        .border_t_1()
        .border_color(theme.border)
        .flex()
        .flex_row()
        .items_center()
        .gap(px(4.0))
        // Primary: 1-Click Stage All 3 (or 2) into Win+V Top Quick-Login Strip
        .child(
            div()
                .id(SharedString::from(format!("acc-q-stage-{cid}")))
                .flex_shrink_0()
                .h(px(24.0))
                .px(px(7.0))
                .rounded(px(6.0))
                .cursor_pointer()
                .bg(theme.accent)
                .flex()
                .items_center()
                .justify_center()
                .gap(px(3.0))
                .text_size(px(10.5))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_on_accent)
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.stage_quick_login(&stage_entry, stage_label.clone(), window, cx);
                }))
                .child(
                    svg()
                        .path("icons/zap.svg")
                        .size(px(10.5))
                        .text_color(theme.text_on_accent),
                )
                .child(if has_2fa { "三连" } else { "两连" }),
        )
        // Individual: Copy Account
        .child(
            div()
                .id(SharedString::from(format!("acc-q-cpu-{cid}")))
                .flex_shrink_0()
                .h(px(24.0))
                .px(px(7.0))
                .rounded(px(6.0))
                .cursor_pointer()
                .bg(theme.panel_bg)
                .border_1()
                .border_color(theme.border)
                .hover(move |s| s.bg(theme.card_hover))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(10.5))
                .text_color(theme.text_primary)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.acc_copy_secret(&user_cp, "账号", cx);
                }))
                .child("账号"),
        )
        // Individual: Copy Password
        .child(
            div()
                .id(SharedString::from(format!("acc-q-cpp-{cid}")))
                .flex_shrink_0()
                .h(px(24.0))
                .px(px(7.0))
                .rounded(px(6.0))
                .cursor_pointer()
                .bg(theme.accent_soft)
                .border_1()
                .border_color(theme.border_accent)
                .hover(move |s| s.bg(theme.pill_active))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(10.5))
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(theme.accent)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.acc_copy_secret(&pass_cp, "密码", cx);
                }))
                .child("密码"),
        )
        // Individual: Live Parsed 6-Digit 2FA Code
        .when(has_2fa, |row| {
            if let Some(totp) = totp_now {
                let fallback_code = totp.code.clone();
                let formatted = totp.formatted();
                let rem = totp.remaining_secs;
                let urgent = rem <= 5;
                row.child(
                    div()
                        .id(SharedString::from(format!("acc-q-cp2fa-{cid}")))
                        .flex_1()
                        .min_w_0()
                        .h(px(24.0))
                        .px(px(6.5))
                        .rounded(px(6.0))
                        .cursor_pointer()
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(if urgent { theme.amber } else { theme.border })
                        .hover(move |s| s.bg(theme.card_hover))
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(3.5))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let fresh = compute_totp_now(&totp_secret)
                                .map(|t| t.code)
                                .unwrap_or_else(|| fallback_code.clone());
                            this.acc_copy_secret(&fresh, " 2FA 验证码", cx);
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .px(px(3.5))
                                        .py(px(0.5))
                                        .rounded(px(3.5))
                                        .bg(theme.amber_soft)
                                        .text_size(px(8.5))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(theme.amber)
                                        .child("2FA"),
                                )
                                .child(
                                    div()
                                        .font_family("Consolas")
                                        .text_size(px(11.5))
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_color(if urgent { theme.amber } else { theme.accent })
                                        .child(formatted),
                                ),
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
                                .child(format!("{rem}s")),
                        ),
                )
            } else {
                let raw_secret = totp_secret.clone();
                row.child(
                    div()
                        .id(SharedString::from(format!("acc-q-cp2faraw-{cid}")))
                        .flex_1()
                        .h(px(24.0))
                        .px(px(7.0))
                        .rounded(px(6.0))
                        .cursor_pointer()
                        .bg(theme.panel_bg)
                        .border_1()
                        .border_color(theme.border)
                        .hover(move |s| s.bg(theme.card_hover))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(10.5))
                        .text_color(theme.text_secondary)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.acc_copy_secret(&raw_secret, " 2FA 信息", cx);
                        }))
                        .child("2FA"),
                )
            }
        })
        // Optional OTP Link (compact sky pill: left-click open, right-click copy)
        .when(has_link, |row| {
            row.child(
                div()
                    .id(SharedString::from(format!("acc-q-link-{cid}")))
                    .flex_shrink_0()
                    .h(px(24.0))
                    .px(px(6.5))
                    .rounded(px(6.0))
                    .cursor_pointer()
                    .bg(theme.sky_soft)
                    .border_1()
                    .border_color(theme.border)
                    .hover(move |s| s.bg(theme.pill_active))
                    .flex()
                    .items_center()
                    .gap(px(2.5))
                    .text_size(px(10.0))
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
                    .child(
                        svg()
                            .path("icons/external-link.svg")
                            .size(px(10.0))
                            .text_color(theme.sky),
                    )
                    .child("接码"),
            )
        })
        .into_any_element()
}

fn render_quota_window_bar(
    label: &'static str,
    win: &QuotaWindow,
    now_ms: i64,
    theme: Theme,
    action: Option<AnyElement>,
) -> AnyElement {
    let pct_round = win.remaining_pct.round().clamp(0.0, 100.0) as i32;
    let fill_ratio = (win.remaining_pct.clamp(0.0, 100.0) / 100.0) as f32;
    let bar_color = if pct_round <= 15 {
        theme.danger
    } else if pct_round < 50 {
        theme.amber
    } else {
        theme.emerald
    };

    let reset_text = if win.inferred_reset {
        if win.reset_at_ms > 0 {
            format!("{} 已刷新", format_reset_clock(win.reset_at_ms, now_ms))
        } else {
            "已刷新".into()
        }
    } else if win.reset_at_ms > now_ms {
        format!(
            "{} · {}",
            format_reset_clock(win.reset_at_ms, now_ms),
            format_short_countdown(win.reset_at_ms - now_ms)
        )
    } else {
        String::new()
    };

    div()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(3.5))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.5))
                        .child(
                            div()
                                .w(px(20.0))
                                .font_family("Consolas")
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(label),
                        )
                        .child(
                            div()
                                .font_family("Consolas")
                                .text_size(px(12.5))
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(bar_color)
                                .child(format!("{pct_round}%")),
                        )
                        .children(action),
                )
                .when(!reset_text.is_empty(), |r| {
                    r.child(
                        div()
                            .font_family("Consolas")
                            .text_size(px(10.0))
                            .text_color(if win.inferred_reset {
                                theme.emerald
                            } else {
                                theme.text_muted
                            })
                            .child(reset_text),
                    )
                }),
        )
        .child(
            div()
                .w_full()
                .h(px(5.0))
                .rounded_full()
                .bg(theme.track_bg)
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(gpui::relative(fill_ratio))
                        .rounded_full()
                        .bg(bar_color),
                ),
        )
        .into_any_element()
}

fn format_reset_clock(reset_ms: i64, now_ms: i64) -> String {
    let Some(dt): Option<DateTime<Local>> = Local.timestamp_millis_opt(reset_ms).single() else {
        return String::new();
    };
    let Some(now_dt): Option<DateTime<Local>> = Local.timestamp_millis_opt(now_ms).single() else {
        return dt.format("%m/%d %H:%M").to_string();
    };
    if dt.date_naive() == now_dt.date_naive() {
        dt.format("今天 %H:%M").to_string()
    } else if dt.date_naive() == now_dt.date_naive().succ_opt().unwrap_or(now_dt.date_naive()) {
        dt.format("明天 %H:%M").to_string()
    } else {
        dt.format("%m/%d %H:%M").to_string()
    }
}

fn format_short_countdown(delta_ms: i64) -> String {
    let total_mins = (delta_ms / 60_000).max(1);
    let days = total_mins / (24 * 60);
    let hours = (total_mins % (24 * 60)) / 60;
    let mins = total_mins % 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else {
        format!("{mins}m")
    }
}

#[cfg(test)]
mod account_link_tests {
    use super::*;

    #[test]
    fn quota_email_never_borrows_a_different_providers_or_namesakes_entry() {
        let card = QuotaAccountCard {
            id: "test".into(), email: "demo@example.org".into(), display_name: "demo".into(),
            plan: String::new(), is_current: false, is_online: false,
            status: clip_core::QuotaStatus::Ready, updated_at_ms: 0,
            win_5h: None, win_1w: None, status_note: String::new(), manual_until_ms: None,
        };
        let entries = [
            AccountEntry::new("Antigravity".into(), "demo@example.org".into(), "a".into(),
                String::new(), "Antigravity".into(), "demo".into()),
            AccountEntry::new("Codex".into(), "demo@example.com".into(), "b".into(),
                String::new(), "Codex".into(), "demo".into()),
        ];
        assert!(find_vault_account(&entries, "Codex", &card).is_none());
        assert_eq!(find_vault_account(&entries, "Antigravity", &card), Some(&entries[0]));
    }
}
