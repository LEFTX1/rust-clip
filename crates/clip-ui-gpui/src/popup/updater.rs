use super::*;
use chrono::{DateTime, Local, TimeZone};
use clip_core::{
    ApplyUpdateOptions, RELEASES_HTML_URL, UpdateCheckResult, UpdateInstallMethod, UpdateSource,
    apply_cloud_update, check_for_updates, current_app_version, is_allowed_repo_html_url,
    is_update_cache_stale, load_cached_update_status,
};
use std::path::Path;

/// In-memory UI state for the RustClip Check-for-Updates & Cloud Self-Update card.
#[derive(Debug, Clone)]
pub(super) struct UpdaterState {
    pub status: Option<UpdateCheckResult>,
    pub checking: bool,
    pub applying: bool,
    pub notes_expanded: bool,
    pub status_hint: Option<String>,
    pub last_error: Option<String>,
}

impl UpdaterState {
    /// Synchronously loads cached update metadata from `<data_dir>/update-cache.json` (<1ms, zero network).
    pub fn new(data_dir: &Path) -> Self {
        let cached = load_cached_update_status(data_dir);
        let auto_expand = cached
            .as_ref()
            .is_some_and(|c| c.has_any_cloud_update() && !c.release_notes.trim().is_empty());
        Self {
            status: cached,
            checking: false,
            applying: false,
            notes_expanded: auto_expand,
            status_hint: None,
            last_error: None,
        }
    }

    pub fn has_available_update(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(UpdateCheckResult::has_any_cloud_update)
    }
}

fn format_checked_clock(ms: i64) -> String {
    if ms <= 0 {
        return "尚未检查".to_string();
    }
    let secs = ms / 1000;
    let nanos = ((ms % 1000).max(0) as u32) * 1_000_000;
    match Local.timestamp_opt(secs, nanos).single() {
        Some(dt) => {
            let now: DateTime<Local> = Local::now();
            if dt.date_naive() == now.date_naive() {
                dt.format("今天 %H:%M").to_string()
            } else {
                dt.format("%m-%d %H:%M").to_string()
            }
        }
        None => "刚刚".to_string(),
    }
}

fn format_asset_mb(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

fn install_hint_label(hint: &str) -> &'static str {
    match hint {
        "release_binary" => "预编译直装",
        "git_source" => "Git 源码热编译",
        "source_zip" => "源码包编译",
        _ => "云端同步",
    }
}

fn open_github_url_safe(raw_url: &str) {
    let url = raw_url.trim();
    let target = if is_allowed_repo_html_url(url) {
        url
    } else {
        RELEASES_HTML_URL
    };
    let _ = std::process::Command::new("explorer.exe")
        .arg(target)
        .spawn();
}

impl ClipboardPopup {
    /// Kicks off a silent background update check at most once every 6 hours (never blocks UI).
    pub(super) fn maybe_check_updates_silently(&mut self, cx: &mut Context<Self>) {
        if self.updater.checking || self.updater.applying {
            return;
        }
        let data_dir = self.engine.data_dir();
        if !is_update_cache_stale(data_dir) {
            if self.updater.status.is_none() {
                self.updater.status = load_cached_update_status(data_dir);
                cx.notify();
            }
            return;
        }
        self.trigger_update_check(false, false, cx);
    }

    /// Runs `check_for_updates` on the GPUI background executor so the UI stays 100% responsive.
    pub(super) fn trigger_update_check(
        &mut self,
        force: bool,
        notify_toast: bool,
        cx: &mut Context<Self>,
    ) {
        if self.updater.checking || self.updater.applying {
            return;
        }
        self.updater.checking = true;
        self.updater.last_error = None;
        self.updater.status_hint = Some("正在连接 GitHub 检查版本…".to_string());
        cx.notify();

        let data_dir = self.engine.data_dir().to_path_buf();
        let task = cx
            .background_executor()
            .spawn(async move { check_for_updates(&data_dir, force) });

        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.updater.checking = false;
                view.updater.status_hint = None;
                if result.ok {
                    view.updater.last_error = None;
                    if result.has_any_cloud_update() && !result.release_notes.trim().is_empty() {
                        view.updater.notes_expanded = true;
                    }
                    let toast_msg = if result.has_update {
                        format!(
                            "发现新版本 v{}（当前 v{}）",
                            result.latest_version, result.current_version
                        )
                    } else if result.has_newer_commit {
                        format!("云端 main 分支有新提交 {}", result.short_remote_sha())
                    } else {
                        format!("当前已是最新版本 v{}", result.current_version)
                    };
                    view.updater.status = Some(result);
                    if notify_toast {
                        view.set_toast(toast_msg, false, cx);
                    } else {
                        cx.notify();
                    }
                } else {
                    let err = result.error.clone();
                    view.updater.last_error = Some(err.clone());
                    if view.updater.status.is_none() {
                        view.updater.status = Some(result);
                    }
                    if notify_toast {
                        view.set_toast(err, true, cx);
                    } else {
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// Runs `apply_cloud_update` on the background executor, verifies integrity, atomically swaps
    /// the binary, relaunches minimized, and gracefully exits the old instance.
    pub(super) fn trigger_cloud_update(&mut self, cx: &mut Context<Self>) {
        if self.updater.applying || self.updater.checking {
            return;
        }
        let mode_hint = self
            .updater
            .status
            .as_ref()
            .map(|s| s.install_hint.as_str())
            .unwrap_or("release_binary");
        self.updater.applying = true;
        self.updater.last_error = None;
        self.updater.status_hint = Some(if mode_hint == "release_binary" {
            "正在下载预编译包并校验 SHA-256…".to_string()
        } else {
            "正在拉取云端源码并重新编译（请稍候）…".to_string()
        });
        cx.notify();

        let data_dir = self.engine.data_dir().to_path_buf();
        let task = cx.background_executor().spawn(async move {
            let mut opts = ApplyUpdateOptions::new(data_dir);
            opts.force_check = true;
            opts.force_reinstall = false;
            opts.relaunch = true;
            apply_cloud_update(&opts)
        });

        cx.spawn(async move |this, cx| {
            let res = task.await;
            let should_quit = res.ok
                && res.method != UpdateInstallMethod::AlreadyUpToDate
                && res.relaunched;
            let _ = this.update(cx, |view, cx| {
                view.updater.applying = false;
                view.updater.status_hint = None;
                if res.ok {
                    view.updater.last_error = None;
                    view.updater.status = load_cached_update_status(view.engine.data_dir());
                    view.set_toast(res.message.clone(), false, cx);
                } else {
                    view.updater.last_error = Some(res.error.clone());
                    view.set_toast(res.error.clone(), true, cx);
                }
            });

            if should_quit {
                cx.background_executor()
                    .timer(Duration::from_millis(450))
                    .await;
                let _ = this.update(cx, |_view, cx| {
                    set_outside_click_watch(false, None);
                    cx.quit();
                });
            }
        })
        .detach();
    }

    fn open_settings_for_update(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.search_open {
            self.toggle_search_bar(window, cx);
        }
        if self.active_tab == ActiveTab::Accounts {
            self.leave_accounts_session(window, cx);
            self.active_tab = ActiveTab::All;
        }
        if self.security_open {
            self.close_settings_security(window, cx);
        }
        self.settings_open = true;
        self.more_open = false;
        self.editor = None;
        self.clear_deadline = None;
        self.view_gen = self.view_gen.wrapping_add(1);
        self.refresh_stats();
        cx.notify();
    }

    /// Subtle clickable update badge for the top title bar (only shown when a cloud update exists).
    pub(super) fn render_header_update_badge(
        &self,
        theme: Theme,
        cx: &Context<Self>,
    ) -> Option<AnyElement> {
        if !self.updater.has_available_update() {
            return None;
        }
        let st = self.updater.status.as_ref()?;
        let label = if st.has_update {
            format!("更新 v{}", st.latest_version)
        } else {
            "云端更新".to_string()
        };
        Some(
            div()
                .id("hdr-update-pill")
                .px(px(6.5))
                .py(px(1.5))
                .rounded(px(99.0))
                .cursor_pointer()
                .bg(theme.emerald_soft)
                .border_1()
                .border_color(theme.emerald)
                .hover(move |s| s.bg(theme.accent_soft).border_color(theme.accent))
                .on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.open_settings_for_update(window, cx);
                }))
                .flex()
                .flex_row()
                .items_center()
                .gap(px(3.5))
                .child(
                    svg()
                        .path("icons/sparkles.svg")
                        .size(px(10.0))
                        .text_color(theme.emerald),
                )
                .child(
                    div()
                        .font_family("Consolas")
                        .text_size(px(10.0))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(theme.emerald)
                        .child(label),
                )
                .into_any_element(),
        )
    }

    /// Settings card showing version status, release notes preview, "检查更新" & "一键拉取更新".
    pub(super) fn render_updater_card(
        &self,
        theme: Theme,
        cx: &Context<Self>,
    ) -> AnyElement {
        let u = &self.updater;
        let cur_ver = current_app_version();
        let st = u.status.as_ref();
        let has_update = st.is_some_and(|s| s.ok && s.has_update);
        let has_commit = st.is_some_and(|s| s.ok && !s.has_update && s.has_newer_commit);
        let can_pull = has_update || has_commit;
        let busy = u.checking || u.applying;

        let (badge_text, badge_bg, badge_fg) = if u.applying {
            ("拉取更新中…".to_string(), theme.amber_soft, theme.amber)
        } else if u.checking {
            ("检查中…".to_string(), theme.accent_soft, theme.accent)
        } else if has_update {
            let lv = st.map(|s| s.latest_version.as_str()).unwrap_or(cur_ver);
            (format!("新版本 v{lv}"), theme.emerald_soft, theme.emerald)
        } else if has_commit {
            let sha = st.map(|s| s.short_remote_sha()).unwrap_or("");
            (format!("新提交 {sha}"), theme.sky_soft, theme.sky)
        } else if u.last_error.is_some() {
            ("检查异常".to_string(), theme.danger_soft, theme.danger)
        } else if st.is_some_and(|s| s.ok) {
            ("已是最新".to_string(), theme.emerald_soft, theme.emerald)
        } else {
            ("未检查".to_string(), theme.pill_active, theme.text_muted)
        };

        let meta_line = if let Some(hint) = &u.status_hint {
            hint.clone()
        } else if let Some(s) = st.filter(|s| s.ok) {
            let src_text = match s.source {
                UpdateSource::GitHubRelease => "GitHub Release",
                UpdateSource::MainBranch => "main 分支",
            };
            let checked = format_checked_clock(s.checked_at_ms);
            let mode = install_hint_label(&s.install_hint);
            let size_str = format_asset_mb(s.asset_size);
            if !size_str.is_empty() {
                format!("{src_text} · {mode} ({size_str}) · 上次检查 {checked}")
            } else if !s.short_remote_sha().is_empty() {
                format!(
                    "{src_text} ({}) · {mode} · 上次检查 {checked}",
                    s.short_remote_sha()
                )
            } else {
                format!("{src_text} · {mode} · 上次检查 {checked}")
            }
        } else {
            "官方仓库 LEFTX1/rust-clip · 仅 HTTPS 只读校验，保留全部本地数据".to_string()
        };

        let notes_text = st
            .map(|s| s.release_notes.trim())
            .filter(|t| !t.is_empty())
            .map(ToOwned::to_owned);
        let release_url = st
            .map(|s| s.release_url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| RELEASES_HTML_URL.to_string());

        let mut card = div()
            .w_full()
            .p(px(10.0))
            .rounded(px(10.5))
            .bg(theme.panel_bg)
            .border_1()
            .border_color(if can_pull {
                theme.emerald
            } else {
                theme.border_strong
            })
            .shadow(theme.card_shadows(false))
            .flex()
            .flex_col()
            .gap(px(5.5))
            // Header Row: title + version + status badge
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child("云端版本与更新"),
                            )
                            .child(
                                div()
                                    .px(px(5.5))
                                    .py(px(1.0))
                                    .rounded(px(5.0))
                                    .bg(theme.pill_active)
                                    .font_family("Consolas")
                                    .text_size(px(10.0))
                                    .text_color(theme.text_secondary)
                                    .child(format!("v{cur_ver}")),
                            ),
                    )
                    .child(
                        div()
                            .px(px(6.5))
                            .py(px(1.5))
                            .rounded(px(99.0))
                            .bg(badge_bg)
                            .font_family("Consolas")
                            .text_size(px(10.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(badge_fg)
                            .child(badge_text),
                    ),
            )
            // Subtitle / Telemetry line
            .child(
                div()
                    .text_size(px(10.0))
                    .line_height(px(14.5))
                    .text_color(theme.text_muted)
                    .child(meta_line),
            );

        // Optional error banner
        if let Some(err) = &u.last_error {
            card = card.child(
                div()
                    .w_full()
                    .px(px(8.0))
                    .py(px(5.5))
                    .rounded(px(7.0))
                    .bg(theme.danger_soft)
                    .border_1()
                    .border_color(theme.danger)
                    .flex()
                    .flex_row()
                    .items_start()
                    .gap(px(5.0))
                    .child(
                        svg()
                            .path("icons/alert.svg")
                            .size(px(12.0))
                            .flex_shrink_0()
                            .mt(px(1.5))
                            .text_color(theme.danger),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .text_size(px(10.0))
                            .line_height(px(14.5))
                            .text_color(theme.danger)
                            .child(err.clone()),
                    ),
            );
        }

        // Optional collapsible Release Notes preview
        if let Some(notes) = notes_text {
            let expanded = u.notes_expanded;
            let preview_lines: String = if expanded {
                notes
            } else {
                notes
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            card = card.child(
                div()
                    .w_full()
                    .rounded(px(8.0))
                    .bg(theme.drawer_bg)
                    .border_1()
                    .border_color(theme.border)
                    .px(px(8.5))
                    .py(px(6.0))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .id("upd-toggle-notes")
                                    .cursor_pointer()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(10.5))
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(theme.text_secondary)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.updater.notes_expanded = !this.updater.notes_expanded;
                                        cx.notify();
                                    }))
                                    .child("更新说明")
                                    .child(
                                        svg()
                                            .path(if expanded {
                                                "icons/chevron-up.svg"
                                            } else {
                                                "icons/chevron-down.svg"
                                            })
                                            .size(px(11.0))
                                            .text_color(theme.text_muted),
                                    ),
                            )
                            .child(
                                div()
                                    .id("upd-open-release")
                                    .cursor_pointer()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .gap(px(3.0))
                                    .text_size(px(10.0))
                                    .text_color(theme.accent)
                                    .hover(move |s| s.text_color(theme.sky))
                                    .on_click(move |_, _, _| {
                                        open_github_url_safe(&release_url);
                                    })
                                    .child("GitHub")
                                    .child(
                                        svg()
                                            .path("icons/external-link.svg")
                                            .size(px(10.0))
                                            .text_color(theme.accent),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("upd-notes-body")
                            .w_full()
                            .max_h(if expanded { px(132.0) } else { px(48.0) })
                            .overflow_y_scroll()
                            .text_size(px(10.5))
                            .line_height(px(15.0))
                            .text_color(theme.text_secondary)
                            .child(preview_lines),
                    ),
            );
        }

        // Action Buttons Row: "检查更新" + "一键拉取更新"
        let check_btn = div()
            .id("s-upd-check")
            .flex_1()
            .py(px(6.0))
            .px(px(8.0))
            .rounded(px(8.0))
            .bg(theme.card_bg)
            .border_1()
            .border_color(theme.border_strong)
            .when(!busy, |el| {
                el.cursor_pointer()
                    .hover(move |s| s.bg(theme.card_hover).border_color(theme.border_hover))
                    .active(move |s| s.bg(theme.card_active))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_update_check(true, true, cx);
                    }))
            })
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(px(5.0))
            .child(
                svg()
                    .path("icons/refresh.svg")
                    .size(px(12.0))
                    .text_color(if busy {
                        theme.text_muted
                    } else {
                        theme.text_secondary
                    }),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::MEDIUM)
                    .text_color(if busy {
                        theme.text_muted
                    } else {
                        theme.text_primary
                    })
                    .child(if u.checking { "检查中…" } else { "检查更新" }),
            );

        let pull_btn = div()
            .id("s-upd-apply")
            .flex_1()
            .py(px(6.0))
            .px(px(8.0))
            .rounded(px(8.0))
            .bg(if u.applying {
                theme.amber_soft
            } else if can_pull {
                theme.accent
            } else {
                theme.accent_soft
            })
            .border_1()
            .border_color(if u.applying {
                theme.amber
            } else if can_pull {
                theme.accent
            } else {
                theme.border_accent
            })
            .when(!busy, |el| {
                el.cursor_pointer()
                    .hover(move |s| {
                        if can_pull {
                            s.bg(theme.sky).border_color(theme.sky)
                        } else {
                            s.bg(theme.card_hover).border_color(theme.border_accent)
                        }
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_cloud_update(cx);
                    }))
            })
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(px(5.0))
            .child(
                svg()
                    .path(if can_pull {
                        "icons/sparkles.svg"
                    } else {
                        "icons/check.svg"
                    })
                    .size(px(12.0))
                    .text_color(if u.applying {
                        theme.amber
                    } else if can_pull {
                        theme.text_on_accent
                    } else {
                        theme.accent
                    }),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(if u.applying {
                        theme.amber
                    } else if can_pull {
                        theme.text_on_accent
                    } else {
                        theme.accent
                    })
                    .child(if u.applying {
                        "正在更新…"
                    } else {
                        "一键拉取更新"
                    }),
            );

        card.child(
            div()
                .flex()
                .flex_row()
                .items_center()
                .gap(px(6.0))
                .child(check_btn)
                .child(pull_btn),
        )
        .into_any_element()
    }
}
