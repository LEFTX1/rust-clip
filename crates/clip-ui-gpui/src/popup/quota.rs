use super::*;
use crate::popup::ui;
use chrono::{DateTime, Local, NaiveDate, TimeZone};
use clip_core::quota_plugins::{probe_enabled_quota_plugin, quota_cache_mtimes};
use clip_core::{
    AccountEntry, AccountsVault, QuotaAccountCard, QuotaDashboard, QuotaPluginKind,
    QuotaWindow, QuotaWindowKind, ResetResearchReport, TotpCode, codex_auth_mtime_ms,
    compute_totp_now, delete_quota_account, install_quota_plugin, load_cached_reset_research,
    load_quota_dashboard, now_epoch_ms, propagate_provider_reset, quota_matrix_state_mtime_ms,
    research_provider_reset, revert_provider_reset, set_manual_quota_override,
    set_quota_plugin_enabled, uninstall_quota_plugin,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

#[inline]
fn hash_str(s: &str) -> u64 { let mut h = std::collections::hash_map::DefaultHasher::new(); s.hash(&mut h); h.finish() }

#[inline]
fn contains_ascii_ci(hay: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    nb.is_empty() || hay.as_bytes().windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

#[inline]
fn initials_of(name: &str, fallback: &'static str) -> String {
    let s: String = name.chars().filter(|c| c.is_alphanumeric()).take(2).collect::<String>().to_uppercase();
    if s.is_empty() { fallback.into() } else { s }
}

#[derive(Debug, Clone, Default)]
struct ProbeState { running: bool, rerun: bool, last_started_ms: i64 }

impl ProbeState {
    // Manual clicks and account changes during a probe request exactly one follow-up.
    fn begin(&mut self, now: i64) -> bool {
        if self.running { self.rerun = true; return false; }
        self.last_started_ms = now;
        self.running = true;
        true
    }
    fn finish(&mut self) -> bool { self.running = false; std::mem::take(&mut self.rerun) }
}

fn probe_due(plugin: &clip_core::QuotaPluginInfo, state: &ProbeState, now: i64, entering: bool) -> bool {
    if state.running || !plugin.installed || !plugin.enabled || plugin.kind == QuotaPluginKind::StaticSnapshot {
        return false;
    }
    let iv = if !plugin.last_error.is_empty() { 30_000 }
        else if entering { 15_000 }
        else if plugin.kind == QuotaPluginKind::CodexCli { 5_000 }
        else { 15_000 };
    let elapsed = |t: i64| t <= 0 || t > now || now.saturating_sub(t) >= iv;
    elapsed(state.last_started_ms) && (elapsed(plugin.last_synced_ms) || !plugin.last_error.is_empty())
}

fn crossed_deadline(card: &QuotaAccountCard, loaded: i64, now: i64) -> bool {
    let due = |t: i64| t > loaded && t <= now;
    card.manual_until_ms.is_some_and(due)
        || [card.win_5h.as_ref(), card.win_1w.as_ref()].into_iter().flatten().any(|w| due(w.reset_at_ms))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RowsCacheKey {
    loaded_at_ms: i64,
    vault_ver: u64,
    vault_len: usize,
    provider_filter: Option<String>,
    plugins_showing: bool,
    limited_showing: Vec<String>,
    search_q: String,
    invalid_files: usize,
}

#[derive(Debug, Clone)]
enum AccountsRow {
    PluginDrawer,
    InvalidNotice(usize),
    EmptyCard,
    ProviderHeader { panel_idx: usize, rec_vault_idx: Option<usize> },
    ProviderSync { panel_idx: usize },
    ProviderError { panel_idx: usize, empty_state: bool },
    QuotaCard { panel_idx: usize, card_idx: usize, vault_idx: Option<usize> },
    VaultCard { vault_idx: usize, provider_label: Option<String> },
    LimitedHeader { panel_idx: usize, count: usize },
    LimitedCollapsed { panel_idx: usize, idxs: Vec<usize> },
    LimitedRow { panel_idx: usize, card_idx: usize, vault_idx: Option<usize> },
    OtherHeader { count: usize },
    Footer,
}

#[derive(Debug, Clone)]
struct QuotaBarDrag {
    bar_k: u64,
    plugin: String,
    email: String,
    display_name: String,
    window: QuotaWindowKind,
    reset_ms: i64,
    left_x: f32,
    width: f32,
    pct: i32,
}

#[derive(Debug, Clone, Default)]
pub(super) struct QuotaViewState {
    pub dashboard: QuotaDashboard,
    probes: HashMap<String, ProbeState>,
    manual_waiting: HashSet<String>,
    manual_failed: bool,
    cache_mtimes: [Option<i64>; 3],
    pub plugins_open: bool,
    pub provider_filter: Option<String>,
    pub expanded_limited: Vec<String>,
    last_codex_auth_mtime_ms: Option<i64>,
    pub last_qm_state_mtime_ms: Option<i64>,
    pub pending_delete: Option<(String, Instant)>,
    pub reset_loading: bool,
    pub reset_codex: Option<ResetResearchReport>,
    pub reset_antigravity: Option<ResetResearchReport>,
    pub reset_selected_id: Option<String>,
    // Perf caches & motion state (zero allocations on idle frames).
    meta_check_running: bool,
    reload_gen: u64,
    vault_ver: u64,
    last_enter_poll_ms: i64,
    rows_key: RowsCacheKey,
    rows: Vec<AccountsRow>,
    other_count: usize,
    rows_valid: bool,
    next_due_reset_ms: Option<i64>,
    last_reset_check_ms: i64,
    totp_cache: RefCell<HashMap<u64, (i64, Option<TotpCode>)>>,
    sync_label_cache: RefCell<HashMap<String, (i64, NaiveDate, String)>>,
    bar_bounds: Rc<RefCell<HashMap<u64, (f32, f32)>>>,
    bar_drag: Option<QuotaBarDrag>,
    plugins_closing_until: Option<Instant>,
    limited_closing: HashMap<String, Instant>,
}

impl QuotaViewState {
    // Only observe metadata. Account contents and quota reads belong to the CLI.
    fn observe_login(&mut self, auth: Option<i64>) -> bool {
        let changed = self.last_codex_auth_mtime_ms != auth;
        self.last_codex_auth_mtime_ms = auth;
        changed && auth.is_some()
    }

    const HIDDEN_CODEX_REFRESH_MS: i64 = 300_000;

    fn resident_codex_due(&mut self, auth: Option<i64>, now: i64, accounts_open: bool) -> bool {
        if self.observe_login(auth) { return true; }
        if auth.is_none() || accounts_open { return false; }
        self.probes.get("codex").is_none_or(|p| !p.running && (now < p.last_started_ms || now - p.last_started_ms >= Self::HIDDEN_CODEX_REFRESH_MS))
    }

    /// O(1) cached RFC 6238 TOTP lookup (recomputes HMAC-SHA1 only on period rollover).
    pub(super) fn cached_totp(&self, secret: &str) -> Option<TotpCode> {
        let trimmed = secret.trim();
        if trimmed.is_empty() { return None; }
        let (now_sec, key) = ((now_epoch_ms() / 1000).max(0), hash_str(trimmed));
        let mut cache = self.totp_cache.borrow_mut();
        if let Some((slot, cached)) = cache.get(&key) {
            if let Some(c) = cached {
                let p = c.period.max(1) as i64;
                if now_sec / p == *slot {
                    return Some(TotpCode { code: c.code.clone(), remaining_secs: (p - (now_sec % p)) as u64, period: c.period });
                }
            } else if now_sec / 30 == *slot { return None; }
        }
        let fresh = compute_totp_now(trimmed);
        let p = fresh.as_ref().map_or(30, |c| c.period.max(1)) as i64;
        if cache.len() > 256 { cache.clear(); }
        cache.insert(key, (now_sec / p, fresh.clone()));
        fresh
    }

    pub(super) fn clear_totp_cache(&self) { self.totp_cache.borrow_mut().clear(); }
    pub(super) fn bump_vault_ver(&mut self) { self.vault_ver = self.vault_ver.wrapping_add(1); self.rows_valid = false; }
    pub(super) fn invalidate_rows(&mut self) { self.rows.clear(); self.rows_valid = false; self.rows_key = RowsCacheKey::default(); }
    pub(super) fn any_probe_running(&self) -> bool { self.probes.values().any(|p| p.running) }

    pub(super) fn visible_range_has_2fa(&self, start: usize, len: usize, vault_items: &[AccountEntry]) -> bool {
        let end = (start + len).min(self.rows.len());
        self.rows.get(start..end).unwrap_or(&[]).iter().any(|row| {
            let vidx = match row {
                AccountsRow::QuotaCard { vault_idx, .. } => *vault_idx,
                AccountsRow::VaultCard { vault_idx, .. } => Some(*vault_idx),
                _ => None,
            };
            vidx.and_then(|i| vault_items.get(i)).is_some_and(|e| !e.second.trim().is_empty())
        })
    }

    pub(super) fn pulse_opacity(&self, now_ms: i64, reduce_motion: bool) -> f32 {
        if reduce_motion { return 1.0; }
        0.72 + 0.28 * (((now_ms % 1200) as f32 / 1200.0) * std::f32::consts::TAU).sin()
    }

    fn cached_sync_label(&self, plugin_id: &str, last_synced_ms: i64, busy: bool) -> String {
        let today = Local::now().date_naive();
        let mut cache = self.sync_label_cache.borrow_mut();
        let base = match cache.get(plugin_id) {
            Some((ms, d, s)) if *ms == last_synced_ms && *d == today => s.clone(),
            _ => {
                let s = format_sync_time(last_synced_ms, today);
                cache.insert(plugin_id.to_owned(), (last_synced_ms, today, s.clone()));
                s
            }
        };
        if busy { format!("{base} · 正在刷新…") } else { base }
    }

    fn is_plugins_showing(&self, now: Instant) -> bool {
        self.plugins_open || self.plugins_closing_until.is_some_and(|u| u > now)
    }

    fn is_limited_showing(&self, pid: &str, now: Instant) -> bool {
        self.expanded_limited.iter().any(|id| id == pid)
            || self.limited_closing.get(pid).is_some_and(|&u| u > now)
    }

    fn record_reset_report(&mut self, pid: &str, report: ResetResearchReport) {
        let sched = report.audit.scheduled.as_ref().map(|s| s.effective_ms);
        if pid == "antigravity" { self.reset_antigravity = Some(report); } else { self.reset_codex = Some(report); }
        let a = self.reset_codex.as_ref().and_then(|r| r.audit.scheduled.as_ref()).map(|s| s.effective_ms);
        let b = self.reset_antigravity.as_ref().and_then(|r| r.audit.scheduled.as_ref()).map(|s| s.effective_ms);
        self.next_due_reset_ms = [a, b, sched].into_iter().flatten().min();
    }

    fn timer_sleep_duration(&self, open: bool, now_ms: i64) -> Duration {
        if open { return Duration::from_secs(1); }
        match self.next_due_reset_ms {
            Some(due) if due.saturating_sub(now_ms) <= 10_000 => Duration::from_secs(1),
            Some(due) => Duration::from_millis(due.saturating_sub(now_ms).clamp(1_000, 15_000) as u64),
            None => Duration::from_secs(15),
        }
    }
}

fn format_sync_time(last_synced_ms: i64, today: NaiveDate) -> String {
    let Some(t) = (last_synced_ms > 0).then(|| Local.timestamp_millis_opt(last_synced_ms).single()).flatten() else {
        return "暂无同步记录".into();
    };
    let fmt = if t.date_naive() == today { "%H:%M:%S" } else { "%m/%d %H:%M" };
    format!("上次同步 {}", t.format(fmt))
}

impl ClipboardPopup {
    /// Shared helper to run blocking work on the background executor and apply results on UI thread.
    pub(super) fn spawn_bg<T: Send + 'static>(
        &self,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
    ) {
        let task = cx.background_executor().spawn(async move { work() });
        cx.spawn(async move |this, cx| {
            let out = task.await;
            let _ = this.update(cx, |view, cx| done(view, out, cx));
        })
        .detach();
    }

    fn schedule_closing_cleanup(&self, ms: u64, cx: &mut Context<Self>) {
        let exec = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            exec.timer(Duration::from_millis(ms)).await;
            let _ = this.update(cx, |v, cx| {
                let now = Instant::now();
                let q = &mut v.accounts.quota;
                let mut dirty = false;
                if q.plugins_closing_until.is_some_and(|u| u <= now) { q.plugins_closing_until = None; dirty = true; }
                let before = q.limited_closing.len();
                q.limited_closing.retain(|_, u| *u > now);
                if q.limited_closing.len() != before { dirty = true; }
                if dirty { q.rows_valid = false; cx.notify(); }
            });
        })
        .detach();
    }

    pub(super) fn init_quota_dashboard_on_enter(&mut self, cx: &mut Context<Self>) {
        let now = now_epoch_ms();
        let q = &mut self.accounts.quota;
        if q.last_enter_poll_ms == 0 || now.saturating_sub(q.last_enter_poll_ms) >= 15_000 {
            q.last_enter_poll_ms = now;
            self.reload_quota_dashboard_inner(false, cx);
            self.poll_quota(now, true, cx);
        }
    }

    pub(super) fn tick_quota_freshness(&mut self, now_ms: i64, cx: &mut Context<Self>) -> bool {
        let expired_del = self.accounts.quota.pending_delete.as_ref().is_some_and(|(_, u)| *u <= Instant::now());
        if expired_del { self.accounts.quota.pending_delete = None; }
        self.poll_quota(now_ms, false, cx);
        expired_del
    }

    fn poll_quota(&mut self, now: i64, entering: bool, cx: &mut Context<Self>) {
        if self.accounts.quota.meta_check_running { return; }
        self.accounts.quota.meta_check_running = true;
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        self.spawn_bg(cx, move || (quota_matrix_state_mtime_ms(), quota_cache_mtimes(&dir), codex_auth_mtime_ms()),
            move |view, (qm, caches, auth), cx| {
                let q = &mut view.accounts.quota;
                q.meta_check_running = false;
                let changed = qm != q.last_qm_state_mtime_ms || caches != q.cache_mtimes;
                q.last_qm_state_mtime_ms = qm;
                let switched = q.observe_login(auth);
                let (loaded, mut expired, mut reload) = (q.dashboard.loaded_at_ms, HashSet::new(), changed || now < q.dashboard.loaded_at_ms);
                for panel in &q.dashboard.panels {
                    for card in panel.active_accounts.iter().chain(&panel.limited_accounts) {
                        if crossed_deadline(card, loaded, now) {
                            reload = true;
                            if card.is_current { expired.insert(panel.plugin_id.clone()); }
                        }
                    }
                }
                if reload { view.reload_quota_dashboard_fast(cx); }
                let q = &view.accounts.quota;
                let ids: Vec<_> = q.dashboard.plugins.iter().filter(|p| {
                    let st = q.probes.get(&p.id).cloned().unwrap_or_default();
                    (switched && p.id == "codex") || expired.contains(&p.id) || probe_due(p, &st, now, entering)
                }).map(|p| p.id.clone()).collect();
                if !ids.is_empty() { view.trigger_quota_refresh_plugins(Some(ids), false, cx); }
            });
    }

    pub(super) fn reload_quota_dashboard_fast(&mut self, cx: &mut Context<Self>) {
        self.reload_quota_dashboard_inner(true, cx);
    }

    fn reload_quota_dashboard_inner(&mut self, force_notify: bool, cx: &mut Context<Self>) {
        self.accounts.quota.reload_gen = self.accounts.quota.reload_gen.wrapping_add(1);
        let reload_g = self.accounts.quota.reload_gen;
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        let reset_pid = match &self.accounts.page { AccountsPage::ResetResearch { provider_id } => Some(provider_id.clone()), _ => None };
        let reset_sel = self.accounts.quota.reset_selected_id.clone();
        self.spawn_bg(cx, move || {
            let mtimes = quota_cache_mtimes(&dir);
            let dash = load_quota_dashboard(&dir);
            let reset = reset_pid.as_deref().and_then(|pid| load_cached_reset_research(&dir, pid, reset_sel.as_deref()));
            (mtimes, dash, reset_pid, reset)
        }, move |view, (mtimes, dash, rpid, reset), cx| {
            if view.accounts.quota.reload_gen != reload_g { return; }
            let q = &mut view.accounts.quota;
            let unchanged = !force_notify && mtimes == q.cache_mtimes && !q.dashboard.panels.is_empty() && reset.is_none();
            if unchanged { return; }
            q.cache_mtimes = mtimes;
            q.dashboard = dash;
            q.rows_valid = false;
            if let (Some(pid), Some(rep)) = (rpid.as_deref(), reset) { q.record_reset_report(pid, rep); }
            if let Some(ref f) = q.provider_filter {
                if f != "__other__" && !q.dashboard.panels.iter().any(|p| p.plugin_id == *f) { q.provider_filter = None; }
            }
            cx.notify();
        });
    }

    pub(super) fn trigger_quota_refresh(&mut self, notify_toast: bool, cx: &mut Context<Self>) {
        self.trigger_quota_refresh_plugins(None, notify_toast, cx);
    }

    pub(super) fn trigger_quota_refresh_plugins(&mut self, plugin_ids: Option<Vec<String>>, notify_toast: bool, cx: &mut Context<Self>) {
        if notify_toast { self.reload_quota_dashboard_fast(cx); }
        let ids: Vec<_> = self.accounts.quota.dashboard.plugins.iter()
            .filter(|p| p.installed && p.enabled && p.kind != QuotaPluginKind::StaticSnapshot)
            .filter(|p| plugin_ids.as_ref().is_none_or(|only| only.contains(&p.id)))
            .map(|p| p.id.clone()).collect();
        if notify_toast {
            if ids.is_empty() { return self.set_toast("已重新读取本地额度", false, cx); }
            self.accounts.quota.manual_waiting.extend(ids.iter().cloned());
        }
        for id in ids { self.start_quota_probe(id, cx); }
        cx.notify();
    }

    fn start_quota_probe(&mut self, id: String, cx: &mut Context<Self>) {
        if !self.accounts.quota.probes.entry(id.clone()).or_default().begin(now_epoch_ms()) { return; }
        let (dir, provider) = (AccountsVault::quota_dir(self.engine.data_dir()), id.clone());
        self.spawn_bg(cx, move || {
            probe_enabled_quota_plugin(&dir, &provider);
            (quota_cache_mtimes(&dir), load_quota_dashboard(&dir))
        }, move |view, (mtimes, dash), cx| {
            let rerun = view.accounts.quota.probes.entry(id.clone()).or_default().finish();
            let active = view.visible && view.active_tab == ActiveTab::Accounts;
            if !active && !view.accounts.quota.manual_waiting.contains(&id) {
                if rerun { view.start_quota_probe(id, cx); }
                return;
            }
            let q = &mut view.accounts.quota;
            q.cache_mtimes = mtimes;
            q.dashboard = dash;
            q.rows_valid = false;
            let plugin = q.dashboard.plugins.iter().find(|p| p.id == id && p.installed && p.enabled);
            if rerun && plugin.is_some() { return view.start_quota_probe(id, cx); }
            if q.manual_waiting.remove(&id) {
                q.manual_failed |= plugin.is_none_or(|p| !p.last_error.is_empty());
                if q.manual_waiting.is_empty() {
                    let failed = std::mem::take(&mut q.manual_failed);
                    let msg = if failed { "部分额度未能同步，已保留上次数据".into() }
                        else { format!("额度已刷新 · {}/{} 可用", q.dashboard.total_available, q.dashboard.total_accounts) };
                    if active { return view.set_toast(msg, failed, cx); }
                }
            }
            cx.notify();
        });
    }

    pub(super) fn update_quota_bar_drag(&mut self, cursor_x: f32, cx: &mut Context<Self>) {
        let Some(ref mut d) = self.accounts.quota.bar_drag else { return; };
        let pct = (((cursor_x - d.left_x) / d.width.max(1.0)) * 100.0).clamp(0.0, 100.0).round() as i32;
        if pct != d.pct {
            d.pct = pct;
            cx.notify();
        }
    }

    pub(super) fn finish_quota_bar_drag(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(d) = self.accounts.quota.bar_drag.take() else { return false; };
        let (dir, p, e, win, pct, reset_ms, name) = (
            AccountsVault::quota_dir(self.engine.data_dir()),
            d.plugin, d.email, d.window, d.pct, d.reset_ms, d.display_name,
        );
        self.spawn_bg(cx, move || set_manual_quota_override(&dir, &p, &e, win, Some(pct as f64), reset_ms),
            move |view, res, cx| match res {
                Ok(()) => {
                    view.reload_quota_dashboard_fast(cx);
                    let lbl = match win { QuotaWindowKind::H5 => "5h", QuotaWindowKind::W1 => "1w" };
                    let msg = if win == QuotaWindowKind::W1 && pct <= 5 {
                        format!("已手动标记 {name} 1w 为 {pct}%（已移入周限）")
                    } else {
                        format!("已手动标记 {name} {lbl} 为 {pct}%")
                    };
                    view.set_toast(msg, false, cx);
                }
                Err(err) => view.set_toast(format!("手动标记失败 · {err}"), true, cx),
            });
        cx.notify();
        true
    }

    pub(super) fn cancel_quota_bar_drag(&mut self) {
        self.accounts.quota.bar_drag = None;
    }

    fn clear_manual_quota_override(&mut self, plugin: &str, email: &str, win: QuotaWindowKind, cx: &mut Context<Self>) {
        let (dir, p, e) = (AccountsVault::quota_dir(self.engine.data_dir()), plugin.to_owned(), email.to_owned());
        self.spawn_bg(cx, move || set_manual_quota_override(&dir, &p, &e, win, None, 0),
            move |view, res, cx| match res {
                Ok(()) => {
                    view.reload_quota_dashboard_fast(cx);
                    view.set_toast("已撤销手动额度标记", false, cx);
                }
                Err(err) => view.set_toast(format!("撤销失败 · {err}"), true, cx),
            });
    }

    fn change_week_limit(&mut self, plugin: &str, email: &str, reset: i64, mark: bool, cx: &mut Context<Self>) {
        let (dir, p, e) = (AccountsVault::quota_dir(self.engine.data_dir()), plugin.to_owned(), email.to_owned());
        self.spawn_bg(cx, move || {
            let res = clip_core::quota_plugins::set_manual_week_limit(&dir, &p, &e, reset, mark);
            if !mark {
                let _ = set_manual_quota_override(&dir, &p, &e, QuotaWindowKind::W1, None, 0);
            }
            res
        },
            move |view, res, cx| match res {
                Ok(()) => {
                    view.reload_quota_dashboard_fast(cx);
                    let msg = if !mark { "已撤销手动周限".into() }
                        else if reset > 0 { format!("已标为周限 · {} 自动解除", format_reset_clock(reset, now_epoch_ms())) }
                        else { "已标为周限 · 暂无重置时间，7 天后解除".into() };
                    view.set_toast(msg, false, cx);
                }
                Err(err) => view.set_toast(format!("周限标记失败 · {err}"), true, cx),
            });
    }

    pub(super) fn active_pending_delete_key(&self) -> Option<&str> {
        self.accounts.quota.pending_delete.as_ref().filter(|(_, u)| *u > Instant::now()).map(|(k, _)| k.as_str())
    }
    pub(super) fn is_pending_delete(&self, key: &str) -> bool { self.active_pending_delete_key() == Some(key) }

    pub(super) fn request_delete_account(
        &mut self, confirm_key: String, plugin_id: Option<String>, quota_email: Option<String>,
        vault_id: Option<String>, display_label: String, cx: &mut Context<Self>,
    ) {
        if !self.is_pending_delete(&confirm_key) {
            self.accounts.quota.pending_delete = Some((confirm_key, Instant::now() + Duration::from_secs(3)));
            return self.set_toast(format!("再次点击确认删除「{display_label}」"), true, cx);
        }
        self.accounts.quota.pending_delete = None;
        let mut removed = None;
        if let Some(ref vid) = vault_id {
            if let Some(vault) = self.accounts.vault.as_mut() {
                removed = vault.items.iter().find(|e| &e.id == vid).cloned();
                let next: Vec<_> = vault.items.iter().filter(|e| &e.id != vid).cloned().collect();
                if let Err(e) = vault.save(next) { return self.set_toast(format!("删除失败：{e}"), true, cx); }
            }
            self.accounts.quota.bump_vault_ver();
            if self.accounts.revealed.as_ref().is_some_and(|(rid, _)| rid == vid) { self.accounts.revealed = None; }
        }
        let qdir = AccountsVault::quota_dir(self.engine.data_dir());
        let pid = plugin_id.or_else(|| removed.as_ref().and_then(|e| {
            if entry_belongs_to_provider(e, "Codex") { Some("codex".into()) }
            else if entry_belongs_to_provider(e, "Antigravity") { Some("antigravity".into()) }
            else { None }
        }));
        let email = quota_email.or_else(|| removed.as_ref().map(|e| e.user.clone()));
        if let (Some(pid), Some(email)) = (pid.as_deref(), email.as_deref()) {
            if let Err(e) = delete_quota_account(&qdir, pid, email) {
                return self.set_toast(format!("移除额度记录失败：{e}"), true, cx);
            }
        }
        if let Some(em) = email {
            let data_dir = self.engine.data_dir().to_path_buf();
            cx.background_executor().spawn(async move {
                let _ = clip_core::remove_account_login_profile(&data_dir, &em);
            }).detach();
        }
        self.reload_quota_dashboard_fast(cx);
        self.set_toast(format!("已删除账号「{display_label}」"), false, cx);
    }

    fn run_plugin_op(
        &mut self, plugin_id: String, refresh_after: bool, cx: &mut Context<Self>,
        op: impl FnOnce(std::path::PathBuf, String) -> Result<String, String> + Send + 'static,
    ) {
        let (dir, pid_bg) = (AccountsVault::quota_dir(self.engine.data_dir()), plugin_id.clone());
        self.spawn_bg(cx, move || op(dir, pid_bg), move |view, res, cx| match res {
            Ok(msg) => {
                view.reload_quota_dashboard_fast(cx);
                if refresh_after { view.trigger_quota_refresh_plugins(Some(vec![plugin_id]), false, cx); }
                view.set_toast(msg, false, cx);
            }
            Err(e) => view.set_toast(e, true, cx),
        });
    }

    fn handle_install_plugin(&mut self, pid: String, cx: &mut Context<Self>) {
        self.run_plugin_op(pid, true, cx, |d, p| install_quota_plugin(&d, &p).map(|m| format!("已安装插件：{}", m.name)).map_err(|e| format!("安装插件失败：{e}")));
    }
    fn handle_toggle_plugin(&mut self, pid: String, enable: bool, cx: &mut Context<Self>) {
        self.run_plugin_op(pid, enable, cx, move |d, p| {
            set_quota_plugin_enabled(&d, &p, enable).map(|()| if enable { "已启用额度插件".into() } else { "已停用额度插件".into() }).map_err(|e| format!("切换插件状态失败：{e}"))
        });
    }
    fn handle_uninstall_plugin(&mut self, pid: String, cx: &mut Context<Self>) {
        self.run_plugin_op(pid, false, cx, |d, p| uninstall_quota_plugin(&d, &p, false).map(|()| "已卸载插件（随时可一键重装）".into()).map_err(|e| format!("卸载插件失败：{e}")));
    }

    // Adaptive resident timer: 15s sleep when hidden & no reset due; 1s only when Accounts open or reset imminent.
    pub(super) fn start_quota_timer(&self, cx: &mut Context<Self>) {
        let (dir, exec) = (AccountsVault::quota_dir(self.engine.data_dir()), cx.background_executor().clone());
        cx.spawn(async move |this, cx| {
            let mut errors = HashSet::new();
            loop {
                let (run_resets, sleep_dur) = this.update(cx, |v, _| {
                    let open = v.visible && v.active_tab == ActiveTab::Accounts;
                    let now = now_epoch_ms();
                    let q = &mut v.accounts.quota;
                    let run = q.next_due_reset_ms.is_some_and(|d| d <= now + 2_000) || now.saturating_sub(q.last_reset_check_ms) >= 15_000;
                    if run { q.last_reset_check_ms = now; }
                    (run, q.timer_sleep_duration(open, now))
                }).unwrap_or((false, Duration::from_secs(15)));

                let path = dir.clone();
                let (results, auth) = exec.spawn(async move {
                    let r = if run_resets { ["codex", "antigravity"].map(|p| (p, Some(clip_core::run_due_reset(&path, p)))) }
                        else { [("codex", None), ("antigravity", None)] };
                    (r, codex_auth_mtime_ms())
                }).await;

                if this.update(cx, |v, cx| {
                    let open = v.visible && v.active_tab == ActiveTab::Accounts;
                    if v.accounts.quota.resident_codex_due(auth, now_epoch_ms(), open) {
                        v.start_quota_probe("codex".into(), cx);
                        if open { cx.notify(); }
                    }
                }).is_err() { return; }

                for (pid, res_opt) in results {
                    let Some(res) = res_opt else { continue };
                    let msg = match &res {
                        Ok(None) => { errors.remove(pid); continue; }
                        Ok(Some(n)) => format!("定时扩散完成 · 已推算 {n} 个离线账号"),
                        Err(e) => {
                            if !errors.insert(pid) { continue; }
                            tracing::warn!("定时扩散失败 {pid}: {e}");
                            format!("定时扩散失败，将自动重试：{e}")
                        }
                    };
                    if this.update(cx, |v, cx| {
                        if v.visible && v.active_tab == ActiveTab::Accounts {
                            v.reload_quota_dashboard_fast(cx);
                            v.set_toast(msg, res.is_err(), cx);
                        }
                    }).is_err() { return; }
                }
                exec.timer(sleep_dur).await;
            }
        })
        .detach();
    }

    fn reload_reset_audit_async(&mut self, pid: String, cx: &mut Context<Self>) {
        let slot = if pid == "antigravity" { &self.accounts.quota.reset_antigravity } else { &self.accounts.quota.reset_codex };
        let Some(sel) = slot.as_ref().map(|r| r.selected.as_ref().map(|a| a.id.clone())) else { return };
        let (dir, p) = (AccountsVault::quota_dir(self.engine.data_dir()), pid.clone());
        self.spawn_bg(cx, move || load_cached_reset_research(&dir, &p, sel.as_deref()), move |v, rep, cx| {
            if let Some(r) = rep { v.accounts.quota.record_reset_report(&pid, r); cx.notify(); }
        });
    }

    fn select_reset(&mut self, pid: &str, id: &str, cx: &mut Context<Self>) {
        self.accounts.quota.reset_selected_id = Some(id.to_string());
        let (dir, p, i) = (AccountsVault::quota_dir(self.engine.data_dir()), pid.to_owned(), id.to_owned());
        self.spawn_bg(cx, move || load_cached_reset_research(&dir, &p, Some(&i)), move |v, rep, cx| {
            if let Some(r) = rep {
                let norm = if r.provider_id == "antigravity" { "antigravity" } else { "codex" };
                v.accounts.quota.record_reset_report(norm, r);
                cx.notify();
            }
        });
    }

    fn handle_cancel_reset(&mut self, pid: &str, id: &str, cx: &mut Context<Self>) {
        let (dir, p, i, pr) = (AccountsVault::quota_dir(self.engine.data_dir()), pid.to_owned(), id.to_owned(), pid.to_owned());
        self.spawn_bg(cx, move || clip_core::cancel_scheduled_reset(&dir, &p, &i), move |v, res, cx| {
            v.reload_reset_audit_async(pr, cx);
            match res {
                Ok(true) => v.set_toast("已取消定时扩散，额度未变", false, cx),
                Ok(false) => v.set_toast("预约已结束，如已推算可撤销扩散", false, cx),
                Err(e) => v.set_toast(format!("取消定时失败：{e}"), true, cx),
            }
        });
    }

    pub(super) fn open_reset_research(&mut self, provider_id: String, force: bool, cx: &mut Context<Self>) {
        let pid = if provider_id == "antigravity" { "antigravity".to_string() } else { "codex".to_string() };
        self.accounts.page = AccountsPage::ResetResearch { provider_id: pid.clone() };
        self.accounts.quota.reset_selected_id = None;
        cx.notify();
        if force { return self.trigger_reset_research(pid, true, None, cx); }
        let (dir, p) = (AccountsVault::quota_dir(self.engine.data_dir()), pid.clone());
        self.spawn_bg(cx, move || load_cached_reset_research(&dir, &p, None), move |v, cached, cx| {
            let stale = cached.as_ref().is_none_or(|c| c.stale);
            if let Some(c) = cached { v.accounts.quota.record_reset_report(&pid, c); cx.notify(); }
            if stale { v.trigger_reset_research(pid, false, None, cx); }
        });
    }

    pub(super) fn trigger_reset_research(&mut self, provider_id: String, force: bool, reset_id: Option<String>, cx: &mut Context<Self>) {
        if self.accounts.quota.reset_loading { return; }
        self.accounts.quota.reset_loading = true;
        cx.notify();
        let (dir, p, r) = (AccountsVault::quota_dir(self.engine.data_dir()), provider_id.clone(), reset_id);
        self.spawn_bg(cx, move || { let rep = research_provider_reset(&dir, &p, force, r.as_deref()); (dir, rep) },
            move |v, (dir, report), cx| {
                v.accounts.quota.reset_loading = false;
                let sel = v.accounts.quota.reset_selected_id.as_deref();
                let report = load_cached_reset_research(&dir, &provider_id, sel)
                    .map(|mut cur| { cur.warning = report.warning.clone(); cur }).unwrap_or(report);
                let (ok, warn, err) = (report.ok, report.warning.clone(), report.error.clone());
                v.accounts.quota.record_reset_report(&provider_id, report);
                if force {
                    if !ok { v.set_toast(format!("Reset 调研失败：{err}"), true, cx); }
                    else if !warn.is_empty() { v.set_toast(warn, true, cx); }
                    else { v.set_toast("Reset 调研已更新（已换算北京时间）", false, cx); }
                } else { cx.notify(); }
            });
    }

    fn handle_propagate_reset(&mut self, provider_id: String, reset_id: Option<String>, cx: &mut Context<Self>) {
        let (dir, p) = (AccountsVault::quota_dir(self.engine.data_dir()), provider_id.clone());
        self.spawn_bg(cx, move || propagate_provider_reset(&dir, &p, reset_id.as_deref()), move |v, res, cx| match res {
            Ok((applied, report)) => {
                let sched = report.audit.scheduled.as_ref().filter(|a| a.id == report.audit.reset_id).map(|a| a.effective_bjt.clone());
                v.accounts.quota.record_reset_report(&provider_id, report);
                if let Some(t) = sched { return v.set_toast(format!("已预约北京时间 {t} 自动扩散"), false, cx); }
                v.reload_quota_dashboard_fast(cx);
                let msg = if applied > 0 { format!("已将全局 Reset 推算应用到 {applied} 个离线账号") } else { "没有需要推算的离线账号".into() };
                v.set_toast(msg, false, cx);
            }
            Err(e) => v.set_toast(format!("Reset 扩散失败：{e}"), true, cx),
        });
    }

    fn handle_revert_reset(&mut self, provider_id: String, reset_id: Option<String>, cx: &mut Context<Self>) {
        let (dir, p) = (AccountsVault::quota_dir(self.engine.data_dir()), provider_id.clone());
        self.spawn_bg(cx, move || revert_provider_reset(&dir, &p, reset_id.as_deref()), move |v, res, cx| match res {
            Ok((reverted, report)) => {
                v.accounts.quota.record_reset_report(&provider_id, report);
                v.reload_quota_dashboard_fast(cx);
                let msg = if reverted == 0 { "没有可撤销的推算，已保留最新实测额度".into() } else { format!("已撤销 {reverted} 个账号的 Reset 推算") };
                v.set_toast(msg, false, cx);
            }
            Err(e) => v.set_toast(format!("撤销失败：{e}"), true, cx),
        });
    }

    /// Builds the flattened virtual-list row model once whenever data/filter/search/expand changes.
    /// Precomputes `vault_idx: Option<usize>` in O(vault + cards) so render() never does nested scans.
    fn ensure_accounts_rows(&mut self, search_q: &str) {
        let vault_items: &[AccountEntry] = self.accounts.vault.as_ref().map_or(&[], |v| v.items.as_slice());
        let q = &self.accounts.quota;
        let now_inst = Instant::now();
        let plugins_showing = q.is_plugins_showing(now_inst);
        let limited_showing: Vec<String> = q.dashboard.panels.iter()
            .filter(|p| q.is_limited_showing(&p.plugin_id, now_inst))
            .map(|p| p.plugin_id.clone()).collect();
        let key = RowsCacheKey {
            loaded_at_ms: q.dashboard.loaded_at_ms,
            vault_ver: q.vault_ver,
            vault_len: vault_items.len(),
            provider_filter: q.provider_filter.clone(),
            plugins_showing,
            limited_showing,
            search_q: search_q.to_owned(),
            invalid_files: q.dashboard.invalid_files,
        };
        if q.rows_valid && q.rows_key == key {
            return;
        }

        let dash = &q.dashboard;
        // Build O(vault) index maps once per rebuild instead of scanning inside render().
        let mut by_email: HashMap<(&str, String), usize> = HashMap::with_capacity(vault_items.len());
        let mut by_alias: HashMap<(&str, String), usize> = HashMap::with_capacity(vault_items.len());
        let mut matched_vault = vec![false; vault_items.len()];
        let mut provider_of_vault: Vec<Option<usize>> = vec![None; vault_items.len()];
        for (vi, e) in vault_items.iter().enumerate() {
            for (pi, panel) in dash.panels.iter().enumerate() {
                if entry_belongs_to_provider(e, &panel.provider) {
                    provider_of_vault[vi] = Some(pi);
                    by_email.entry((panel.provider.as_str(), e.user.to_ascii_lowercase())).or_insert(vi);
                    if !e.alias.is_empty() {
                        by_alias.entry((panel.provider.as_str(), e.alias.to_ascii_lowercase())).or_insert(vi);
                    }
                    if let Some(local) = e.user.split('@').next() {
                        by_alias.entry((panel.provider.as_str(), local.to_ascii_lowercase())).or_insert(vi);
                    }
                    break;
                }
            }
        }
        let lookup = |prov: &str, card: &QuotaAccountCard| -> Option<usize> {
            if !card.email.is_empty() {
                if let Some(&vi) = by_email.get(&(prov, card.email.to_ascii_lowercase())) {
                    return Some(vi);
                }
                if card.email.contains('@') { return None; }
            }
            by_alias.get(&(prov, card.display_name.to_ascii_lowercase())).copied()
        };

        // Mark all vault entries matched to any panel card (active or limited).
        let mut panel_matches: Vec<(Vec<Option<usize>>, Vec<Option<usize>>)> = Vec::with_capacity(dash.panels.len());
        for panel in &dash.panels {
            let am: Vec<_> = panel.active_accounts.iter().map(|c| {
                let v = lookup(&panel.provider, c);
                if let Some(vi) = v { matched_vault[vi] = true; }
                v
            }).collect();
            let lm: Vec<_> = panel.limited_accounts.iter().map(|c| {
                let v = lookup(&panel.provider, c);
                if let Some(vi) = v { matched_vault[vi] = true; }
                v
            }).collect();
            panel_matches.push((am, lm));
        }

        let other_idxs: Vec<usize> = vault_items.iter().enumerate()
            .filter(|(vi, e)| provider_of_vault[*vi].is_none() && (search_q.is_empty() || entry_matches_query(e, search_q)))
            .map(|(vi, _)| vi).collect();
        let other_count = other_idxs.len();
        let show_other_tab = other_count > 0;
        let show_other = matches!(q.provider_filter.as_deref(), Some("__other__") | None) && show_other_tab;
        let visible_pis: Vec<usize> = match q.provider_filter.as_deref() {
            Some("__other__") => Vec::new(),
            Some(pid) => dash.panels.iter().enumerate().filter(|(_, p)| p.plugin_id == pid).map(|(i, _)| i).collect(),
            None => (0..dash.panels.len()).collect(),
        };

        let mut rows = Vec::with_capacity(32);
        if key.plugins_showing { rows.push(AccountsRow::PluginDrawer); }
        if dash.invalid_files > 0 { rows.push(AccountsRow::InvalidNotice(dash.invalid_files)); }

        if visible_pis.is_empty() && !show_other {
            rows.push(AccountsRow::EmptyCard);
        } else {
            for pi in visible_pis {
                let panel = &dash.panels[pi];
                let matches_c = |c: &QuotaAccountCard| search_q.is_empty()
                    || contains_ascii_ci(&c.display_name, search_q)
                    || contains_ascii_ci(&c.email, search_q)
                    || contains_ascii_ci(&panel.provider, search_q);
                let rec_vault_idx = panel.recommended.as_ref().and_then(|rec| {
                    panel.active_accounts.iter().find(|a| &a.display_name == rec).and_then(|c| lookup(&panel.provider, c))
                });
                rows.push(AccountsRow::ProviderHeader { panel_idx: pi, rec_vault_idx });
                if panel.kind != QuotaPluginKind::StaticSnapshot {
                    rows.push(AccountsRow::ProviderSync { panel_idx: pi });
                }
                let extra_vis: Vec<usize> = vault_items.iter().enumerate()
                    .filter(|(vi, e)| provider_of_vault[*vi] == Some(pi) && !matched_vault[*vi]
                        && (search_q.is_empty() || entry_matches_query(e, search_q)))
                    .map(|(vi, _)| vi).collect();
                if !panel.last_error.is_empty() {
                    rows.push(AccountsRow::ProviderError { panel_idx: pi, empty_state: panel.total_count == 0 && extra_vis.is_empty() });
                }
                let (ref am, ref lm) = panel_matches[pi];
                for (ci, c) in panel.active_accounts.iter().enumerate() {
                    if matches_c(c) {
                        rows.push(AccountsRow::QuotaCard { panel_idx: pi, card_idx: ci, vault_idx: am[ci] });
                    }
                }
                for vi in extra_vis {
                    rows.push(AccountsRow::VaultCard { vault_idx: vi, provider_label: Some(panel.provider.clone()) });
                }
                let lim_idxs: Vec<usize> = panel.limited_accounts.iter().enumerate()
                    .filter(|(_, c)| matches_c(c)).map(|(ci, _)| ci).collect();
                if !lim_idxs.is_empty() {
                    let showing = key.limited_showing.iter().any(|id| id == &panel.plugin_id);
                    rows.push(AccountsRow::LimitedHeader { panel_idx: pi, count: lim_idxs.len() });
                    if showing {
                        for ci in lim_idxs {
                            rows.push(AccountsRow::LimitedRow { panel_idx: pi, card_idx: ci, vault_idx: lm[ci] });
                        }
                    } else {
                        rows.push(AccountsRow::LimitedCollapsed { panel_idx: pi, idxs: lim_idxs });
                    }
                }
            }
            if show_other {
                rows.push(AccountsRow::OtherHeader { count: other_idxs.len() });
                for vi in other_idxs {
                    rows.push(AccountsRow::VaultCard { vault_idx: vi, provider_label: None });
                }
            }
        }
        rows.push(AccountsRow::Footer);

        let len = rows.len();
        let q = &mut self.accounts.quota;
        let keep_scroll = !q.rows.is_empty() && key.provider_filter == q.rows_key.provider_filter
            && key.search_q == q.rows_key.search_q && key.plugins_showing == q.rows_key.plugins_showing;
        let scroll = keep_scroll.then(|| self.accounts.list_state.logical_scroll_top());
        q.other_count = other_count;
        q.rows = rows;
        q.rows_key = key;
        q.rows_valid = true;
        self.accounts.list_state.reset(len);
        if let Some(pos) = scroll && pos.item_ix < len { self.accounts.list_state.scroll_to(pos); }
    }

    /// Single unified Agent Accounts & Quota page — virtualized via `gpui::list()` (O(visible rows)).
    pub(super) fn render_unified_agent_page(&mut self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let search_q = if self.search_open { self.search_query.trim().to_ascii_lowercase() } else { String::new() };
        self.ensure_accounts_rows(&search_q);

        let (q, dash, now_ms, rm) = (&self.accounts.quota, &self.accounts.quota.dashboard, now_epoch_ms(), cx.reduce_motion());
        let installed_count = dash.plugins.iter().filter(|p| p.installed).count();
        let uses_pw = self.accounts.vault.as_ref().is_some_and(|v| v.uses_password());
        let (any_running, ok_all, show_other_tab, other_count) = (q.any_probe_running(), dash.total_available > 0, q.other_count > 0, q.other_count);

        let mut header = ui::col_full(7.).flex_shrink_0().px(px(12.)).pb(px(6.))
            .child(ui::row_between(4.)
                .child(ui::row(5.).min_w_0()
                    .child(ui::txt_w("Agent 额度", 13., gpui::FontWeight::SEMIBOLD, theme.text_primary))
                    .when(dash.total_accounts > 0, |r| r.child(
                        ui::pill(format!("{}/{} 可用", dash.total_available, dash.total_accounts),
                            if ok_all { theme.emerald_soft } else { theme.danger_soft }, if ok_all { theme.emerald } else { theme.danger })
                            .rounded_full().font_family("Consolas").text_size(px(10.)).font_weight(gpui::FontWeight::SEMIBOLD))))
                .child(ui::row(3.).flex_shrink_0()
                    .child(ui::icon_btn("acc-btn-add", 25., "icons/plus.svg", 12., theme.text_on_accent, theme.accent)
                        .rounded(px(6.5)).bg(theme.accent).border_1().border_color(theme.accent)
                        .on_click(cx.listener(|this, _, w, cx| this.open_account_editor(None, w, cx))))
                    .child(ui::btn("acc-btn-paste", 25., 6., theme.card_bg, theme.card_hover, theme.border, theme.text_primary)
                        .rounded(px(6.5)).gap(px(3.))
                        .on_click(cx.listener(|this, _, w, cx| this.open_paste_import(w, cx)))
                        .child(ui::ico("icons/clipboard.svg", 11., theme.text_secondary)).child("导入"))
                    .child(ui::btn("acc-q-ref", 25., 6., theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
                        .rounded(px(6.5)).gap(px(3.)).font_weight(gpui::FontWeight::MEDIUM)
                        .when(any_running, |b| b.opacity(q.pulse_opacity(now_ms, rm)))
                        .on_click(cx.listener(|this, _, _, cx| this.trigger_quota_refresh(true, cx)))
                        .child(ui::ico("icons/refresh.svg", 11., theme.accent)).child(if any_running { "刷…" } else { "刷新" }))
                    .child(ui::btn("acc-q-plugins-toggle", 25., 6.,
                        if q.plugins_open { theme.accent } else { theme.card_bg },
                        if q.plugins_open { theme.accent } else { theme.card_hover },
                        if q.plugins_open { theme.accent } else { theme.border },
                        if q.plugins_open { theme.text_on_accent } else { theme.text_secondary })
                        .rounded(px(6.5)).gap(px(3.))
                        .font_weight(if q.plugins_open { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL })
                        .on_click(cx.listener(|this, _, _, cx| {
                            let q = &mut this.accounts.quota;
                            q.plugins_open = !q.plugins_open;
                            if q.plugins_open || cx.reduce_motion() {
                                q.plugins_closing_until = None;
                            } else {
                                q.plugins_closing_until = Some(Instant::now() + Duration::from_millis(320));
                                this.schedule_closing_cleanup(335, cx);
                            }
                            this.accounts.quota.rows_valid = false;
                            cx.notify();
                        }))
                        .child(ui::ico("icons/plug.svg", 11., if q.plugins_open { theme.text_on_accent } else { theme.text_secondary }))
                        .child(format!("插件{installed_count}")))
                    .when(uses_pw, |el| el.child(ui::icon_btn("acc-btn-lock", 25., "icons/lock.svg", 11.5, theme.amber, theme.amber_soft)
                        .rounded(px(6.5)).bg(theme.amber_soft)
                        .on_click(cx.listener(|this, _, w, cx| {
                            this.accounts.vault = None;
                            this.accounts.quota.clear_totp_cache();
                            this.accounts.needs_unlock = true;
                            this.accounts.quota.invalidate_rows();
                            this.accounts.list_state.reset(0);
                            this.accounts.clear_sensitive_inputs(w, cx);
                            this.set_toast("账号库已手动锁定", false, cx);
                        }))))));

        if dash.panels.len() + usize::from(show_other_tab) >= 2 {
            let active_f = q.provider_filter.as_deref();
            let total_all = dash.total_accounts + other_count;
            let n_tabs = 1 + dash.panels.len() + usize::from(show_other_tab);
            let active_idx = match active_f {
                None => 0usize,
                Some("__other__") => n_tabs - 1,
                Some(pid) => dash.panels.iter().position(|p| p.plugin_id == pid).map_or(0, |i| i + 1),
            };
            let pill_el = div().absolute().top_0().bottom_0().rounded(px(6.)).bg(theme.card_bg)
                .w(gpui::relative(1.0 / n_tabs as f32));
            let pill_el = if rm {
                pill_el.left(gpui::relative(active_idx as f32 / n_tabs as f32)).into_any_element()
            } else {
                pill_el.with_spring(
                    "acc-prov-pill",
                    SpringAnimation::new(SpringConfig::new(500., 32., 1.)).to(AnimationPhase(active_idx as f32)).with_epsilon(0.005),
                    move |el, p| el.left(gpui::relative((p.0 / n_tabs as f32).clamp(0.0, (n_tabs - 1) as f32 / n_tabs as f32))),
                ).into_any_element()
            };
            let seg = |id: SharedString, active: bool, filter: Option<String>, label: String, count: Option<(String, Rgba)>| {
                ui::row(4.).id(id).flex_1().h(px(24.)).rounded(px(6.)).cursor_pointer().justify_center()
                    .bg(rgba(0x00000000))
                    .hover(move |s| if active { s } else { s.bg(theme.card_hover.opacity(0.6)) })
                    .on_click(cx.listener(move |this, _, _, cx| { this.accounts.quota.provider_filter = filter.clone(); cx.notify(); }))
                    .child(ui::txt_w(label, 10.5, if active { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL },
                        if active { theme.text_primary } else { theme.text_muted }))
                    .when_some(count, |r, (s, c)| r.child(ui::txt(s, 10., c).font_family("Consolas")))
            };
            header = header.child(div().relative().w_full().p(px(3.)).rounded(px(8.5)).bg(theme.panel_bg).border_1().border_color(theme.border)
                .child(div().absolute().inset_0().p(px(3.)).child(div().relative().size_full().child(pill_el)))
                .child(ui::row(3.).relative().w_full()
                    .child(seg("acc-q-tab-all".into(), active_f.is_none(), None, format!("全部 ({total_all})"), None))
                    .children(dash.panels.iter().map(|p| {
                        let pid = p.plugin_id.clone();
                        let fg = if p.available_count > 0 { theme.emerald } else { theme.text_muted };
                        seg(SharedString::from(format!("acc-q-tab-{pid}")), active_f == Some(pid.as_str()), Some(pid),
                            p.provider.clone(), Some((format!("{}/{}", p.available_count, p.total_count), fg)))
                    }))
                    .when(show_other_tab, |r| r.child(seg("acc-q-tab-other".into(), active_f == Some("__other__"),
                        Some("__other__".into()), format!("其他 ({other_count})"), None)))));
        }

        let entity = cx.entity().clone();
        ui::col_full(0.).flex_1().min_h(px(0.))
            .child(header)
            .child(
                gpui::list(self.accounts.list_state.clone(), move |ix, _w, cx| {
                    entity.update(cx, |t, cx| t.render_accounts_row(ix, theme, cx))
                })
                .flex_1().w_full().min_h(px(0.)),
            )
            .into_any_element()
    }

    fn render_accounts_row(&self, ix: usize, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(row) = self.accounts.quota.rows.get(ix) else { return div().into_any_element(); };
        let q = &self.accounts.quota;
        let vault_items: &[AccountEntry] = self.accounts.vault.as_ref().map_or(&[], |v| v.items.as_slice());
        let (now_ms, rm, pdel) = (now_epoch_ms(), cx.reduce_motion(), self.active_pending_delete_key());
        let pad = |el: AnyElement, bottom: f32| div().w_full().px(px(12.)).pb(px(bottom)).child(el).into_any_element();

        match row {
            AccountsRow::PluginDrawer => {
                let qdir = AccountsVault::quota_dir(self.engine.data_dir());
                let body = div().w_full().pb(px(8.)).child(self.render_plugin_manager_drawer(&q.dashboard, qdir, theme, cx));
                let el = if rm {
                    if q.plugins_open { body.into_any_element() } else { div().into_any_element() }
                } else {
                    let target = if q.plugins_open { 1.0 } else { 0.0 };
                    div().w_full().overflow_hidden().child(body)
                        .with_spring(
                            "acc-pl-spr",
                            SpringAnimation::new(SpringConfig::new(400., 31., 1.)).to(AnimationPhase(target)).from(AnimationPhase(if q.plugins_open { 0.0 } else { 1.0 })).with_epsilon(0.004),
                            move |el, p| el.when(p.0 < 1., |e| e.max_h(px((p.0 * 320.).max(0.)))).opacity(p.0.clamp(0., 1.)),
                        ).into_any_element()
                };
                div().w_full().px(px(12.)).child(el).into_any_element()
            }
            AccountsRow::InvalidNotice(n) => {
                pad(ui::txt(format!("已跳过 {n} 个格式异常的插件文件"), 10.5, theme.amber).into_any_element(), 6.)
            }
            AccountsRow::EmptyCard => pad(
                ui::card(theme.card_bg, theme.border, 14., 10.).flex().flex_col().gap(px(6.))
                    .child(ui::txt_w("尚未接入额度插件或 Agent 账号", 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                    .child(ui::txt("点右上角「插件」一键安装 Codex / Antigravity 额度插件，或点「导入」批量录入 邮箱----密码----2FA（含 2fa.live）。", 11., theme.text_muted).line_height(px(16.)))
                    .into_any_element(), 8.,
            ),
            AccountsRow::ProviderHeader { panel_idx, rec_vault_idx } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let accent = match panel.kind {
                    QuotaPluginKind::CodexCli => theme.sky,
                    QuotaPluginKind::AntigravityCli => theme.emerald,
                    QuotaPluginKind::StaticSnapshot => theme.violet,
                };
                let el = ui::row_between(6.).pt(px(if *panel_idx == 0 { 0. } else { 4. })).px(px(2.))
                    .child(ui::row(5.5)
                        .child(div().size(px(7.)).rounded_full().bg(accent))
                        .child(ui::txt_w(panel.provider.clone(), 12., gpui::FontWeight::BOLD, theme.text_primary))
                        .child(ui::pill(format!("{}/{} 可用", panel.available_count, panel.total_count),
                            if panel.available_count > 0 { theme.emerald_soft } else { theme.danger_soft },
                            if panel.available_count > 0 { theme.emerald } else { theme.danger })
                            .font_family("Consolas").font_weight(gpui::FontWeight::SEMIBOLD))
                        .when(panel.kind != QuotaPluginKind::StaticSnapshot, |r| {
                            let rpid = panel.plugin_id.clone();
                            let (pbg, pfg) = if panel.kind == QuotaPluginKind::CodexCli { (theme.sky_soft, theme.sky) } else { (theme.emerald_soft, theme.emerald) };
                            r.child(ui::row(2.5).id(("q-rst", *panel_idx))
                                .cursor_pointer().flex_shrink_0().px(px(5.5)).py(px(1.)).rounded(px(5.)).bg(pbg)
                                .tooltip(tooltip("调研 X 负责人全局 Reset（自动转换为北京时间）", theme)).hover(|s| s.opacity(0.85))
                                .on_click(cx.listener(move |this, _, _, cx| this.open_reset_research(rpid.clone(), false, cx)))
                                .child(ui::ico("icons/sparkles.svg", 9.5, pfg))
                                .child(ui::txt_w("Reset", 9.5, gpui::FontWeight::SEMIBOLD, pfg)))
                        }))
                    .when_some(panel.recommended.as_ref(), |r, rec| {
                        let rec_v = rec_vault_idx.and_then(|i| vault_items.get(i)).cloned();
                        let rec_em = panel.active_accounts.iter().find(|a| &a.display_name == rec)
                            .map_or_else(|| rec.clone(), |a| a.email.clone());
                        let (has_v, rec_lb) = (rec_v.is_some(), format!("{} · {rec}", panel.provider));
                        r.child(ui::row(3.).id(("q-rec", *panel_idx))
                            .cursor_pointer().min_w_0().max_w(px(128.)).overflow_hidden().whitespace_nowrap()
                            .px(px(6.5)).py(px(2.)).rounded(px(6.)).bg(theme.emerald_soft).hover(|s| s.opacity(0.88))
                            .on_click(cx.listener(move |this, _, w, cx| {
                                if let Some(ref e) = rec_v { this.stage_quick_login(e, rec_lb.clone(), w, cx); }
                                else { this.acc_copy_secret(&rec_em, "推荐账号", cx); }
                            }))
                            .when(has_v, |b| b.child(ui::ico("icons/zap.svg", 10., theme.emerald)))
                            .child(ui::txt_w(format!("推荐 {rec}"), 10., gpui::FontWeight::MEDIUM, theme.emerald)))
                    });
                pad(el.into_any_element(), 4.)
            }
            AccountsRow::ProviderSync { panel_idx } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let busy = q.probes.get(&panel.plugin_id).is_some_and(|s| s.running);
                let sync_txt = ui::txt(q.cached_sync_label(&panel.plugin_id, panel.last_synced_ms, busy), 10., theme.text_muted);
                let show_mode = panel.kind == QuotaPluginKind::CodexCli
                    && vault_items.iter().any(|e| entry_belongs_to_provider(e, "Codex") && !e.password.is_empty());
                if show_mode {
                    let on = self.accounts.auto_submit;
                    let (bg, fg) = if on { (theme.accent_soft, theme.accent) } else { (theme.emerald_soft, theme.emerald) };
                    let mode = self.effective_auto_login_browser();
                    let browser_chip = |id: (&'static str, usize), target: clip_core::LoginBrowserMode, cx: &mut Context<Self>| {
                        let active = mode == target;
                        let tip = match target {
                            clip_core::LoginBrowserMode::ChromeProfile => "Chrome 专属独立配置（每账号隔离持久化，首次登录后保留可信设备态，后续切号免重复收验证码）",
                            clip_core::LoginBrowserMode::ChromeIncognito => "Chrome 无痕窗口（每次全新会话，不留登录态，可避开受控 Edge）",
                            clip_core::LoginBrowserMode::EdgeInPrivate => "Edge 无痕窗口（每次全新会话，不留登录态）",
                        };
                        let (active_bg, active_fg) = if target.is_persistent() {
                            (theme.emerald_soft, theme.emerald)
                        } else {
                            (theme.sky_soft, theme.sky)
                        };
                        ui::btn(
                            id,
                            16.,
                            5.,
                            if active { active_bg } else { rgba(0x00000000) },
                            theme.card_hover,
                            rgba(0x00000000),
                            if active { active_fg } else { theme.text_muted },
                        )
                        .rounded(px(3.5))
                        .text_size(px(9.5))
                        .font_weight(if active { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL })
                        .tooltip(tooltip(tip, theme))
                        .on_click(cx.listener(move |this, _, _, cx| this.set_auto_login_browser(target, cx)))
                        .child(target.short_label())
                    };
                    pad(ui::row_between(5.)
                        .child(sync_txt.flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
                        .child(ui::row(4.).flex_shrink_0()
                            .child(ui::row(1.).p(px(1.)).rounded(px(5.)).bg(theme.panel_bg).border_1().border_color(theme.border)
                                .child(browser_chip(("q-br-prof", *panel_idx), clip_core::LoginBrowserMode::ChromeProfile, cx))
                                .child(browser_chip(("q-br-chrome", *panel_idx), clip_core::LoginBrowserMode::ChromeIncognito, cx))
                                .child(browser_chip(("q-br-edge", *panel_idx), clip_core::LoginBrowserMode::EdgeInPrivate, cx)))
                            .child(ui::btn(("q-auto-sub", *panel_idx), 18., 5.5, bg, theme.card_hover, rgba(0x00000000), fg)
                                .flex_shrink_0().rounded(px(4.5)).text_size(px(9.5)).font_weight(gpui::FontWeight::MEDIUM)
                                .tooltip(tooltip("切号模式：自动继续（模拟回车） / 仅填表（手动继续，更低风控）", theme))
                                .on_click(cx.listener(|this, _, _, cx| this.toggle_auto_submit(cx)))
                                .child(if on { "自动继续" } else { "仅填表" })))
                        .into_any_element(), 5.)
                } else {
                    pad(sync_txt.into_any_element(), 5.)
                }
            }
            AccountsRow::ProviderError { panel_idx, empty_state } => {
                let panel = &q.dashboard.panels[*panel_idx];
                if *empty_state {
                    pad(ui::notice(theme.amber_soft, rgba(0x00000000), theme.amber, panel.last_error.clone()).text_size(px(10.5)).into_any_element(), 6.)
                } else {
                    let epid = panel.plugin_id.clone();
                    pad(ui::notice(theme.amber_soft, theme.border, theme.amber, format!("上次同步失败：{} · 点此重试", panel.last_error))
                        .id(("q-err", *panel_idx)).cursor_pointer().hover(move |s| s.border_color(theme.amber))
                        .on_click(cx.listener(move |this, _, _, cx| this.trigger_quota_refresh_plugins(Some(vec![epid.clone()]), true, cx)))
                        .into_any_element(), 6.)
                }
            }
            AccountsRow::QuotaCard { panel_idx, card_idx, vault_idx } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let card = &panel.active_accounts[*card_idx];
                let matched = vault_idx.and_then(|i| vault_items.get(i));
                pad(render_quota_account_card(ix, &panel.plugin_id, &panel.provider, card, matched, pdel, now_ms, q, rm, theme, cx), 6.)
            }
            AccountsRow::VaultCard { vault_idx, provider_label } => {
                let Some(e) = vault_items.get(*vault_idx) else { return div().into_any_element(); };
                let lbl = provider_label.as_deref().unwrap_or(e.site.as_str());
                pad(render_vault_only_agent_card(*vault_idx, lbl, e, pdel, q, theme, cx), 6.)
            }
            AccountsRow::LimitedHeader { panel_idx, count } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let toggle_pid = panel.plugin_id.clone();
                let expanded = q.expanded_limited.iter().any(|id| id == &panel.plugin_id);
                let earliest = panel.earliest_unlock_ms.filter(|&ms| ms > now_ms)
                    .map(|ms| format!("最快 {} 恢复", format_short_countdown(ms - now_ms))).unwrap_or_default();
                let el = div().w_full().px(px(8.5)).pt(px(7.5)).pb(px(5.)).bg(theme.panel_bg)
                    .rounded_t(px(9.5)).border_t_1().border_l_1().border_r_1().border_color(theme.border)
                    .child(ui::row_between(6.).id(("q-lim-hdr", *panel_idx)).cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let q = &mut this.accounts.quota;
                            if let Some(pos) = q.expanded_limited.iter().position(|x| x == &toggle_pid) {
                                q.expanded_limited.remove(pos);
                                if !cx.reduce_motion() {
                                    q.limited_closing.insert(toggle_pid.clone(), Instant::now() + Duration::from_millis(320));
                                    this.schedule_closing_cleanup(335, cx);
                                }
                            } else {
                                q.limited_closing.remove(&toggle_pid);
                                q.expanded_limited.push(toggle_pid.clone());
                            }
                            this.accounts.quota.rows_valid = false;
                            cx.notify();
                        }))
                        .child(ui::row(5.5)
                            .child(div().size(px(6.)).rounded_full().bg(theme.danger))
                            .child(ui::txt_w(format!("已达周限 {count}"), 11., gpui::FontWeight::SEMIBOLD, theme.text_secondary))
                            .when(!earliest.is_empty(), |r| r.child(ui::txt(earliest, 10., theme.amber).font_family("Consolas"))))
                        .child(ui::txt(if expanded { "收起" } else { "展开" }, 10., theme.text_muted)));
                pad(el.into_any_element(), 0.)
            }
            AccountsRow::LimitedCollapsed { panel_idx, idxs } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let el = div().w_full().px(px(8.5)).pb(px(8.)).bg(theme.panel_bg)
                    .rounded_b(px(9.5)).border_b_1().border_l_1().border_r_1().border_color(theme.border)
                    .child(ui::row(4.5).w_full().flex_wrap().children(idxs.iter().map(|&ci| {
                        let acc = &panel.limited_accounts[ci];
                        let is_manual = acc.manual_until_ms.is_some() || acc.win_1w.as_ref().is_some_and(|w| w.manual_override);
                        if is_manual { return manual_week_row(&panel.plugin_id, acc, now_ms, false, None, theme, cx); }
                        let rst = acc.week_unlock_ms().unwrap_or(0);
                        let cd = if rst > now_ms { format_short_countdown(rst - now_ms) } else { "待刷新".into() };
                        ui::row(4.).px(px(6.5)).py(px(2.5)).rounded(px(5.5)).bg(theme.card_bg).border_1().border_color(theme.border)
                            .child(ui::txt(acc.display_name.clone(), 10., theme.text_secondary))
                            .child(ui::txt(cd, 9.5, theme.amber).font_family("Consolas")).into_any_element()
                    })));
                pad(el.into_any_element(), 8.)
            }
            AccountsRow::LimitedRow { panel_idx, card_idx, vault_idx } => {
                let panel = &q.dashboard.panels[*panel_idx];
                let acc = &panel.limited_accounts[*card_idx];
                let is_last = !matches!(q.rows.get(ix + 1), Some(AccountsRow::LimitedRow { panel_idx: np, .. }) if np == panel_idx);
                let expanded = q.expanded_limited.iter().any(|id| id == &panel.plugin_id);
                let vid = vault_idx.and_then(|i| vault_items.get(i)).map(|e| e.id.clone());
                let ck = format!("q-lim:{}:{}", panel.plugin_id, acc.email);
                let del = render_inline_delete_btn(("q-lim-del", ix), ck.clone(), pdel == Some(ck.as_str()), true,
                    Some(panel.plugin_id.clone()), Some(acc.email.clone()), vid, acc.display_name.clone(), q, rm, theme, cx);
                let is_manual = acc.manual_until_ms.is_some() || acc.win_1w.as_ref().is_some_and(|w| w.manual_override);
                let inner = if is_manual {
                    manual_week_row(&panel.plugin_id, acc, now_ms, true, Some(del), theme, cx)
                } else {
                    let rst = acc.week_unlock_ms().unwrap_or(0);
                    let detail = if rst > now_ms { format!("{} · {}", format_reset_clock(rst, now_ms), format_short_countdown(rst - now_ms)) } else { "等待刷新".into() };
                    let em = acc.email.clone();
                    ui::row_between(5.).id(("q-lim-row", ix))
                        .px(px(7.5)).py(px(4.5)).rounded(px(6.)).cursor_pointer().bg(theme.card_bg).hover(move |s| s.bg(theme.card_hover))
                        .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&em, "账号邮箱", cx)))
                        .child(ui::txt(acc.display_name.clone(), 11., theme.text_secondary).flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
                        .child(ui::row(4.5).flex_shrink_0().child(ui::txt(detail, 10., theme.amber).font_family("Consolas")).child(del))
                        .into_any_element()
                };
                let shell = div().w_full().px(px(8.5)).pb(px(if is_last { 8. } else { 4. })).bg(theme.panel_bg)
                    .border_l_1().border_r_1().border_color(theme.border)
                    .when(is_last, |d| d.rounded_b(px(9.5)).border_b_1())
                    .child(inner);
                let wrapped = if rm {
                    shell.into_any_element()
                } else {
                    div().w_full().overflow_hidden().child(shell)
                        .with_spring(
                            ("lim-spr", ix),
                            SpringAnimation::new(SpringConfig::new(400., 31., 1.))
                                .to(AnimationPhase(if expanded { 1.0 } else { 0.0 }))
                                .from(AnimationPhase(if expanded { 0.0 } else { 1.0 }))
                                .with_epsilon(0.005),
                            move |el, p| el.when(p.0 < 1., |e| e.max_h(px((p.0 * 44.).max(0.)))).opacity(p.0.clamp(0., 1.)),
                        ).into_any_element()
                };
                pad(wrapped, if is_last { 8. } else { 0. })
            }
            AccountsRow::OtherHeader { count } => pad(
                ui::row_between(5.).pt(px(4.)).px(px(2.))
                    .child(ui::row(5.5).child(div().size(px(7.)).rounded_full().bg(theme.violet))
                        .child(ui::txt_w("其他 Agent 账号", 12., gpui::FontWeight::BOLD, theme.text_primary)))
                    .child(ui::txt(format!("{count} 项"), 10., theme.text_muted).font_family("Consolas"))
                    .into_any_element(), 5.,
            ),
            AccountsRow::Footer => pad(
                ui::row_between(4.).pt(px(2.))
                    .child(ui::txt("点「三连」装载到 Win+V 依次粘贴", 10., theme.text_muted))
                    .child(ui::txt("热插拔插件", 10., theme.text_muted)).into_any_element(), 12.,
            ),
        }
    }

    fn render_plugin_manager_drawer(&self, dash: &QuotaDashboard, quota_dir: std::path::PathBuf, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        ui::card(theme.panel_bg, theme.border_accent, 10., 10.).flex().flex_col().gap(px(7.))
            .child(ui::row_between(5.)
                .child(ui::row(5.).child(ui::ico("icons/plug.svg", 12.5, theme.accent))
                    .child(ui::txt_w("额度插件管理（插拔安装）", 11.5, gpui::FontWeight::SEMIBOLD, theme.text_primary)))
                .child(ui::btn("acc-q-open-dir", 20., 6.5, theme.card_bg, theme.card_hover, theme.border, theme.text_secondary)
                    .rounded(px(5.)).text_size(px(10.))
                    .on_click(move |_, _, _| { let _ = std::fs::create_dir_all(&quota_dir); let _ = std::process::Command::new("explorer.exe").arg(&quota_dir).spawn(); })
                    .child("插件目录")))
            .children(dash.plugins.iter().map(|plug| {
                let (pid, pid_tog, pid_rm, en) = (plug.id.clone(), plug.id.clone(), plug.id.clone(), plug.enabled);
                let dot = if !plug.installed { theme.text_muted } else if en { theme.emerald } else { theme.amber };
                ui::card(theme.card_bg, theme.border, 8.5, 8.).flex().flex_col().gap(px(4.5))
                    .child(ui::row_between(6.)
                        .child(ui::row(5.5).flex_1().min_w_0()
                            .child(div().size(px(6.5)).rounded_full().bg(dot))
                            .child(ui::txt_w(plug.name.clone(), 12., gpui::FontWeight::SEMIBOLD, theme.text_primary))
                            .child(ui::pill(format!("v{}", plug.version), theme.panel_bg, theme.text_muted).font_family("Consolas")))
                        .child(if !plug.installed {
                            ui::btn(SharedString::from(format!("acc-pl-inst-{pid}")), 22., 9., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .on_click(cx.listener(move |this, _, _, cx| this.handle_install_plugin(pid.clone(), cx)))
                                .child("+ 安装").into_any_element()
                        } else {
                            ui::row(4.)
                                .child(ui::btn(SharedString::from(format!("acc-pl-tog-{pid_tog}")), 21., 7.,
                                    if en { theme.emerald_soft } else { theme.amber_soft }, theme.card_hover, rgba(0x00000000),
                                    if en { theme.emerald } else { theme.amber })
                                    .rounded(px(5.5)).text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM)
                                    .on_click(cx.listener(move |this, _, _, cx| this.handle_toggle_plugin(pid_tog.clone(), !en, cx)))
                                    .child(if en { "已启用" } else { "已停用" }))
                                .child(ui::btn(SharedString::from(format!("acc-pl-rm-{pid_rm}")), 21., 6.5,
                                    theme.danger_soft, theme.card_hover, rgba(0x00000000), theme.danger)
                                    .rounded(px(5.5)).text_size(px(10.))
                                    .on_click(cx.listener(move |this, _, _, cx| this.handle_uninstall_plugin(pid_rm.clone(), cx)))
                                    .child("卸载"))
                                .into_any_element()
                        }))
                    .child(ui::txt(plug.description.clone(), 10., theme.text_muted))
            }))
            .into_any_element()
    }
}

pub(super) fn entry_belongs_to_provider(e: &AccountEntry, provider: &str) -> bool {
    e.provider.eq_ignore_ascii_case(provider) || e.site.eq_ignore_ascii_case(provider)
        || (provider.eq_ignore_ascii_case("Codex") && (contains_ascii_ci(&e.site, "openai") || contains_ascii_ci(&e.site, "chatgpt")))
        || (provider.eq_ignore_ascii_case("Antigravity") && contains_ascii_ci(&e.site, "antigravity"))
}

fn entry_matches_query(e: &AccountEntry, q: &str) -> bool {
    contains_ascii_ci(&e.site, q) || contains_ascii_ci(&e.user, q) || contains_ascii_ci(&e.provider, q) || contains_ascii_ci(&e.alias, q)
}

fn avatar_badge(initials: String, bg: Rgba, fg: Rgba) -> gpui::Div {
    div().size(px(22.)).flex_shrink_0().rounded(px(6.)).bg(bg).flex().items_center().justify_center()
        .font_family("Consolas").text_size(px(10.)).font_weight(gpui::FontWeight::BOLD).text_color(fg).child(initials)
}

#[allow(clippy::too_many_arguments)]
fn render_inline_delete_btn(
    dom_id: (&'static str, usize), confirm_key: String, is_confirming: bool, compact: bool,
    plugin_id: Option<String>, quota_email: Option<String>, vault_id: Option<String>,
    display_label: String, _q: &QuotaViewState, rm: bool, theme: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let h = if compact { 18. } else { 20. };
    if is_confirming {
        let b = ui::btn(dom_id, h, 5.5, theme.danger, theme.danger, rgba(0x00000000), theme.text_on_accent)
            .role(gpui::Role::Button).aria_label("确认删除账号").flex_shrink_0().rounded(px(5.))
            .text_size(px(9.5)).font_weight(gpui::FontWeight::BOLD)
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.request_delete_account(confirm_key.clone(), plugin_id.clone(), quota_email.clone(), vault_id.clone(), display_label.clone(), cx);
            }))
            .child("确认删");
        if rm { b.into_any_element() } else {
            b.with_spring(
                ("del-arm", dom_id.1),
                SpringAnimation::new(SpringConfig::new(500., 30., 1.)).to(AnimationPhase(1.0)).from(AnimationPhase(0.0)).with_epsilon(0.005),
                move |el, p| el.px(px((2.0 + 3.5 * p.0).max(0.))).opacity((0.45 + 0.55 * p.0).clamp(0., 1.)),
            ).into_any_element()
        }
    } else {
        ui::icon_btn(dom_id, h, "icons/trash.svg", if compact { 10.5 } else { 11.5 }, theme.text_muted, theme.danger_soft)
            .role(gpui::Role::Button).aria_label("删除账号").tooltip(tooltip("删除账号", theme)).flex_shrink_0().rounded(px(5.))
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.request_delete_account(confirm_key.clone(), plugin_id.clone(), quota_email.clone(), vault_id.clone(), display_label.clone(), cx);
            })).into_any_element()
    }
}

fn render_vault_only_agent_card(vault_idx: usize, provider_label: &str, entry: &AccountEntry, pdel: Option<&str>, q: &QuotaViewState, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let display = if !entry.alias.trim().is_empty() { entry.alias.clone() } else { entry.user.split('@').next().unwrap_or(&entry.user).to_string() };
    let (user_cp, entry_edit, ck) = (entry.user.clone(), entry.clone(), format!("v:{}", entry.id));
    let inferred = if entry_belongs_to_provider(entry, "Codex") { Some("codex".into()) }
        else if entry_belongs_to_provider(entry, "Antigravity") { Some("antigravity".into()) } else { None };
    let del = render_inline_delete_btn(("v-del", vault_idx), ck.clone(), pdel == Some(ck.as_str()), false,
        inferred, Some(entry.user.clone()), Some(entry.id.clone()), display.clone(), q, cx.reduce_motion(), theme, cx);
    ui::card(theme.card_bg, theme.border, 9.5, 10.).id(("v-card", vault_idx)).flex().flex_col().gap(px(6.5))
        .child(ui::row_between(6.)
            .child(ui::row(6.5).flex_1().min_w_0()
                .child(avatar_badge(initials_of(&display, "AG"), theme.violet_soft, theme.violet))
                .child(ui::txt_w(display.clone(), 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary)
                    .id(("v-name", vault_idx)).flex_1().min_w_0().whitespace_nowrap().overflow_hidden().cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&user_cp, "账号", cx))))
                .child(ui::pill(entry.site.clone(), theme.panel_bg, theme.text_muted).flex_shrink_0()))
            .child(ui::row(2.).flex_shrink_0()
                .child(ui::icon_btn(("v-ed", vault_idx), 22., "icons/edit.svg", 11.5, theme.text_muted, theme.pill_active)
                    .rounded(px(5.5)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor(Some(&entry_edit), w, cx))))
                .child(del)))
        .child(render_entry_action_bar(vault_idx.wrapping_add(1_000_000), &format!("{provider_label} · {display}"), entry, entry_belongs_to_provider(entry, "Codex"), q, theme, cx))
        .into_any_element()
}

mod reset_ui;
mod week_ui;
use week_ui::{manual_week_row, week_button};

#[allow(clippy::too_many_arguments)]
fn render_quota_account_card(
    row_ix: usize, plugin: &str, provider: &str, card: &QuotaAccountCard, vault_entry: Option<&AccountEntry>,
    pdel: Option<&str>, now_ms: i64, q: &QuotaViewState, rm: bool, theme: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let (abg, afg) = if card.is_current { (theme.accent_soft, theme.accent) } else { (theme.emerald_soft, theme.emerald) };
    let email_cp = vault_entry.map_or_else(|| card.email.clone(), |e| e.user.clone());
    let bar = match vault_entry {
        Some(e) => render_entry_action_bar(row_ix, &format!("{provider} · {}", card.display_name), e, provider.eq_ignore_ascii_case("Codex"), q, theme, cx),
        None => render_unmatched_action_bar(row_ix, provider, card, theme, cx),
    };
    let ck = format!("q:{plugin}:{}", card.email);
    let del = render_inline_delete_btn(("q-del", row_ix), ck.clone(), pdel == Some(ck.as_str()), false,
        Some(plugin.into()), Some(card.email.clone()), vault_entry.map(|e| e.id.clone()), card.display_name.clone(), q, rm, theme, cx);
    let mut mark = (card.status != clip_core::QuotaStatus::WeekLocked).then(|| week_button(plugin, card, false, now_ms, theme, cx));

    ui::card(theme.card_bg, if card.is_current { theme.border_accent } else { theme.border }, 9.5, 10.)
        .id(("q-card", row_ix)).flex().flex_col().gap(px(6.))
        .child(ui::row_between(5.)
            .child(ui::row(6.5).flex_1().min_w_0()
                .child(avatar_badge(initials_of(&card.display_name, "AC"), abg, afg))
                .child(ui::txt_w(card.display_name.clone(), 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary)
                    .id(("q-name", row_ix)).flex_1().min_w_0().whitespace_nowrap().overflow_hidden().cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&email_cp, "账号", cx))))
                .when(!card.plan.is_empty(), |r| r.child(ui::pill(card.plan.clone(), theme.panel_bg, theme.text_muted).flex_shrink_0())))
            .child(ui::row(4.).flex_shrink_0()
                .when(card.is_current, |r| r.child(ui::pill("当前在线", theme.accent_soft, theme.accent).font_weight(gpui::FontWeight::SEMIBOLD)))
                .when(!card.is_current && !card.status_note.is_empty(), |r| r.child(ui::txt(card.status_note.clone(), 9.5, theme.text_muted)))
                .when_some(vault_entry.cloned(), |r, e| {
                    r.child(ui::icon_btn(("q-ed", row_ix), 20., "icons/edit.svg", 11., theme.text_muted, theme.pill_active)
                        .rounded(px(5.)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor(Some(&e), w, cx))))
                })
                .child(del)))
        .when_some(card.win_5h.as_ref(), |el, w5| {
            el.child(render_quota_window_bar(plugin, card, QuotaWindowKind::H5, "5h", w5, now_ms, q, rm, theme, if card.win_1w.is_none() { mark.take() } else { None }, cx))
        })
        .when_some(card.win_1w.as_ref(), |el, w1| {
            el.child(render_quota_window_bar(plugin, card, QuotaWindowKind::W1, "1w", w1, now_ms, q, rm, theme, mark.take(), cx))
        })
        .child(bar).into_any_element()
}

fn render_unmatched_action_bar(id_ix: usize, provider: &str, card: &QuotaAccountCard, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let (em_cp, ps, pu, pp, pa) = (card.email.clone(), provider.to_string(), card.email.clone(), provider.to_string(), card.display_name.clone());
    let (target, can_imp) = ((provider.to_owned(), card.email.clone()), matches!(provider, "Codex" | "Antigravity") && card.email.contains('@'));
    ui::row_between(5.).pt(px(5.)).border_t_1().border_color(theme.border)
        .child(ui::btn(("q-cpuser", id_ix), 23., 8., theme.panel_bg, theme.card_hover, theme.border, theme.text_secondary)
            .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&em_cp, "账号", cx))).child("复制账号"))
        .when(can_imp, |b| b.child(ui::btn(("q-csv", id_ix), 23., 8., theme.accent_soft, theme.card_hover, rgba(0x00000000), theme.accent)
            .on_click(cx.listener(move |this, _, _, cx| this.open_browser_import(Some(target.clone()), cx))).child("从 CSV 补齐")))
        .child(ui::btn(("q-bind", id_ix), 23., 8., theme.panel_bg, theme.card_hover, theme.border, theme.text_muted)
            .text_size(px(10.)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor_prefilled(ps.clone(), pu.clone(), pp.clone(), pa.clone(), w, cx)))
            .child("+ 补录密码 / 2FA"))
        .into_any_element()
}

fn render_entry_action_bar(id_ix: usize, display_label: &str, entry: &AccountEntry, is_codex: bool, q: &QuotaViewState, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let (stage_e, stage_lbl, u_cp, p_cp) = (entry.clone(), display_label.to_string(), entry.user.clone(), entry.password.clone());
    let can_auto_switch = is_codex && !entry.password.is_empty();
    let (switch_e, switch_lbl) = (entry.clone(), display_label.to_string());
    let (has_2fa, totp_sec, has_link) = (!entry.second.trim().is_empty(), entry.second.clone(), !entry.extra_link.trim().is_empty());
    let totp_now = if has_2fa { q.cached_totp(&entry.second) } else { None };
    let (link_open, link_cp) = (entry.extra_link.clone(), entry.extra_link.clone());
    let two_rows = (can_auto_switch && (has_2fa || has_link)) || (has_2fa && has_link);

    let switch_btn = |stretch: bool| {
        let b = ui::btn(("q-switch", id_ix), 24., 7., theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
            .gap(px(3.)).font_weight(gpui::FontWeight::SEMIBOLD)
            .tooltip(tooltip("一键自动接管 Codex 退出登录、获取链接并在干净无痕窗完成切号（若已复制链接则直接开跑）", theme))
            .on_click(cx.listener(move |this, _, w, cx| this.start_codex_auto_switch(&switch_e, switch_lbl.clone(), w, cx)))
            .child(ui::ico("icons/sparkles.svg", 10.5, theme.accent)).child("切号");
        if stretch { b.flex_1().min_w_0() } else { b.flex_shrink_0() }
    };
    let stage_btn = |stretch: bool| {
        let b = ui::btn(("q-stage", id_ix), 24., 7., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
            .gap(px(3.)).font_weight(gpui::FontWeight::SEMIBOLD)
            .on_click(cx.listener(move |this, _, w, cx| this.stage_quick_login(&stage_e, stage_lbl.clone(), w, cx)))
            .child(ui::ico("icons/zap.svg", 10.5, theme.text_on_accent)).child(if has_2fa { "三连" } else { "两连" });
        if stretch { b.flex_1().min_w_0() } else { b.flex_shrink_0() }
    };
    let user_btn = ui::btn(("q-cpu", id_ix), 24., 7., theme.panel_bg, theme.card_hover, theme.border, theme.text_primary)
        .flex_shrink_0().on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&u_cp, "账号", cx))).child("账号");
    let pass_btn = ui::btn(("q-cpp", id_ix), 24., 7., theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
        .flex_shrink_0().font_weight(gpui::FontWeight::MEDIUM)
        .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&p_cp, "密码", cx))).child("密码");

    let totp_el = has_2fa.then(|| match totp_now {
        Some(totp) => {
            let (fb, urg) = (totp.code.clone(), totp.remaining_secs <= 5);
            let fg = if urg { theme.amber } else { theme.accent };
            ui::row_between(4.).id(("q-2fa", id_ix))
                .flex_1().min_w_0().overflow_hidden().h(px(24.)).px(px(7.)).rounded(px(6.)).cursor_pointer()
                .bg(theme.panel_bg).border_1().border_color(if urg { theme.amber } else { theme.border }).hover(move |s| s.bg(theme.card_hover))
                .on_click(cx.listener(move |this, _, _, cx| {
                    let fresh = this.accounts.quota.cached_totp(&totp_sec).map_or_else(|| fb.clone(), |t| t.code);
                    this.acc_copy_secret(&fresh, " 2FA 验证码", cx);
                }))
                .child(ui::row(4.).flex_shrink_0()
                    .child(ui::pill("2FA", theme.amber_soft, theme.amber).flex_shrink_0().px(px(3.5)).py(px(0.5)).rounded(px(3.5)).text_size(px(8.5)).font_weight(gpui::FontWeight::BOLD))
                    .child(ui::txt_w(totp.formatted(), 11.5, gpui::FontWeight::BOLD, fg).flex_shrink_0().font_family("Consolas")))
                .child(ui::txt(format!("{}s", totp.remaining_secs), 9.5, if urg { theme.amber } else { theme.text_muted }).flex_shrink_0().font_family("Consolas"))
                .into_any_element()
        }
        None => ui::btn(("q-2fa-raw", id_ix), 24., 7., theme.panel_bg, theme.card_hover, theme.border, theme.text_secondary)
            .flex_1().min_w_0().overflow_hidden()
            .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&totp_sec, " 2FA 信息", cx))).child("2FA").into_any_element(),
    });
    let link_btn = has_link.then(|| {
        let b = ui::btn(("q-link", id_ix), 24., 7., theme.sky_soft, theme.pill_active, theme.border, theme.sky)
            .gap(px(2.5)).text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM)
            .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&link_open, cx)))
            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| this.acc_copy_secret(&link_cp, "接码链接", cx)))
            .child(ui::ico("icons/external-link.svg", 10., theme.sky)).child("接码");
        if two_rows && !has_2fa { b.flex_1().min_w_0() } else { b.flex_shrink_0() }
    });

    if two_rows {
        ui::col_full(4.5).pt(px(5.5)).border_t_1().border_color(theme.border)
            .child(ui::row(4.).w_full()
                .when(can_auto_switch, |r| r.child(switch_btn(true)))
                .child(stage_btn(true))
                .child(user_btn)
                .child(pass_btn))
            .child(ui::row(4.).w_full()
                .when_some(totp_el, |r, el| r.child(el))
                .when_some(link_btn, |r, el| r.child(el)))
            .into_any_element()
    } else {
        ui::row(4.).w_full().pt(px(5.5)).border_t_1().border_color(theme.border)
            .when(can_auto_switch, |r| r.child(switch_btn(false)))
            .child(stage_btn(false))
            .child(user_btn)
            .child(pass_btn)
            .when_some(totp_el, |r, el| r.child(el))
            .when_some(link_btn, |r, el| r.child(el))
            .into_any_element()
    }
}

#[allow(clippy::too_many_arguments)]
fn render_quota_window_bar(
    plugin: &str, card: &QuotaAccountCard, kind: QuotaWindowKind, label: &'static str,
    win: &QuotaWindow, now_ms: i64, q: &QuotaViewState, rm: bool, theme: Theme,
    action: Option<AnyElement>, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let bar_k = {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        card.id.hash(&mut h);
        label.hash(&mut h);
        h.finish()
    };
    let dragging_pct = q.bar_drag.as_ref().filter(|d| d.bar_k == bar_k).map(|d| d.pct);
    let is_dragging = dragging_pct.is_some();
    let pct_round = dragging_pct.unwrap_or_else(|| win.remaining_pct.round().clamp(0.0, 100.0) as i32);
    let fill = (pct_round as f32 / 100.0).clamp(0.0, 1.0);
    let col = if pct_round <= 15 { theme.danger } else if pct_round < 50 { theme.amber } else { theme.emerald };

    let bar_fill = div().h_full().rounded_full().bg(col);
    let bar_el = if rm || is_dragging {
        bar_fill.w(gpui::relative(fill)).into_any_element()
    } else {
        bar_fill.with_spring(("quota-fill", bar_k),
            SpringAnimation::new(SpringConfig::new(420., 31., 1.)).to(AnimationPhase(fill)).with_epsilon(0.001),
            |el, p| el.w(gpui::relative(p.0.clamp(0., 1.)))).into_any_element()
    };
    let rst_txt = if win.inferred_reset && !win.manual_override {
        if win.reset_at_ms > 0 { format!("{} 已推算", format_reset_clock(win.reset_at_ms, now_ms)) } else { "已推算".into() }
    } else if win.reset_at_ms > now_ms {
        format!("{} · {}", format_reset_clock(win.reset_at_ms, now_ms), format_short_countdown(win.reset_at_ms - now_ms))
    } else { String::new() };

    let bounds_map = Rc::clone(&q.bar_bounds);
    let bounds_down = Rc::clone(&q.bar_bounds);
    let (p_down, em_down, name_down) = (plugin.to_owned(), card.email.clone(), card.display_name.clone());
    let reset_ms = if !win.inferred_reset && win.reset_at_ms > now_ms { win.reset_at_ms } else { 0 };
    let (p_clr, em_clr) = (plugin.to_owned(), card.email.clone());

    ui::col_full(2.5)
        .child(ui::row_between(6.)
            .child(ui::row(5.5)
                .child(ui::txt(label, 10.5, theme.text_muted).w(px(20.)).font_family("Consolas"))
                .child(ui::txt_w(format!("{pct_round}%"), 12.5, gpui::FontWeight::BOLD, col).font_family("Consolas"))
                .when(win.manual_override && !is_dragging, |r| {
                    r.child(ui::btn(("q-man-clr", bar_k), 16., 4.5, theme.amber_soft, theme.card_hover, rgba(0x00000000), theme.amber)
                        .flex_shrink_0().rounded(px(4.)).text_size(px(9.)).font_weight(gpui::FontWeight::MEDIUM)
                        .tooltip(tooltip("撤销手动额度标记，恢复实测或推算值", theme))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.clear_manual_quota_override(&p_clr, &em_clr, kind, cx);
                        }))
                        .child("手动 ×"))
                })
                .children(action))
            .when(!rst_txt.is_empty(), |r| r.child(ui::txt(rst_txt, 10., if win.inferred_reset && !win.manual_override { theme.emerald } else { theme.text_muted }).font_family("Consolas"))))
        .child(div().w_full()
            .on_children_prepainted(move |children, _, _| {
                if let Some(b) = children.first() {
                    bounds_map.borrow_mut().insert(bar_k, (b.origin.x.as_f32(), b.size.width.as_f32()));
                }
            })
            .child(div().id(("q-bar", bar_k)).w_full().py(px(4.)).cursor(CursorStyle::ResizeLeftRight)
            .tooltip(tooltip("按住左右拖拽可手动标记剩余额度", theme))
            .on_mouse_down(MouseButton::Left, cx.listener(move |this, ev: &gpui::MouseDownEvent, _, cx| {
                cx.stop_propagation();
                let x = ev.position.x.as_f32();
                let (left_x, width) = bounds_down.borrow().get(&bar_k).copied()
                    .filter(|(_, w)| *w > 1.0)
                    .unwrap_or((x - fill * 280.0, 280.0));
                let pct = (((x - left_x) / width.max(1.0)) * 100.0).clamp(0.0, 100.0).round() as i32;
                this.accounts.quota.bar_drag = Some(QuotaBarDrag {
                    bar_k, plugin: p_down.clone(), email: em_down.clone(), display_name: name_down.clone(),
                    window: kind, reset_ms, left_x, width, pct,
                });
                cx.notify();
            }))
            .child(div().relative().w_full().flex().items_center()
                .child(div().w_full().h(px(if is_dragging { 6.5 } else { 5. })).rounded_full().bg(theme.track_bg).overflow_hidden()
                    .child(bar_el))
                .when(is_dragging, |r| {
                    r.child(div().absolute().size(px(11.)).rounded_full().bg(col)
                        .border_2().border_color(theme.card_bg)
                        .left(gpui::relative(fill)).ml(px(-5.5)))
                }))))
        .into_any_element()
}

fn format_reset_clock(reset_ms: i64, now_ms: i64) -> String {
    let Some(dt): Option<DateTime<Local>> = Local.timestamp_millis_opt(reset_ms).single() else { return String::new(); };
    let Some(now_dt): Option<DateTime<Local>> = Local.timestamp_millis_opt(now_ms).single() else { return dt.format("%m/%d %H:%M").to_string(); };
    let today = now_dt.date_naive();
    if dt.date_naive() == today { dt.format("今天 %H:%M").to_string() }
    else if dt.date_naive() == today.succ_opt().unwrap_or(today) { dt.format("明天 %H:%M").to_string() }
    else { dt.format("%m/%d %H:%M").to_string() }
}

fn format_short_countdown(delta_ms: i64) -> String {
    if delta_ms < 60_000 { return format!("{}秒", (delta_ms.max(1) + 999) / 1000); }
    let m = (delta_ms / 60_000).max(1);
    let (d, h, mins) = (m / 1440, (m % 1440) / 60, m % 60);
    if d > 0 { format!("{d}d {h}h") } else if h > 0 { format!("{h}h {mins:02}m") } else { format!("{mins}m") }
}

#[cfg(test)]
mod account_link_tests {
    use super::*;

    fn find_vault_account<'a>(items: &'a [AccountEntry], provider: &str, card: &QuotaAccountCard) -> Option<&'a AccountEntry> {
        if !card.email.is_empty() {
            let hit = items.iter().find(|e| e.user.eq_ignore_ascii_case(&card.email) && entry_belongs_to_provider(e, provider));
            if hit.is_some() || card.email.contains('@') { return hit; }
        }
        items.iter().find(|e| {
            entry_belongs_to_provider(e, provider) && (e.alias.eq_ignore_ascii_case(&card.display_name)
                || e.user.split('@').next().is_some_and(|l| l.eq_ignore_ascii_case(&card.display_name)))
        })
    }

    #[test]
    fn refresh_uses_independent_intervals_and_respects_errors_and_disabled_plugins() {
        let mut p = clip_core::QuotaPluginInfo {
            id: "codex".into(), name: String::new(), provider: String::new(), version: String::new(),
            description: String::new(), builtin: true, installed: true, enabled: true,
            account_count: 1, available_count: 1, kind: QuotaPluginKind::CodexCli,
            last_synced_ms: 100_000, last_error: String::new(),
        };
        let mut probe = ProbeState::default();
        assert!(!probe_due(&p, &probe, 114_999, true));
        assert!(probe_due(&p, &probe, 115_000, true));
        assert!(!probe_due(&p, &probe, 104_999, false));
        assert!(probe_due(&p, &probe, 105_000, false));
        p.kind = QuotaPluginKind::AntigravityCli;
        assert!(!probe_due(&p, &probe, 114_999, false));
        assert!(probe_due(&p, &probe, 115_000, false));
        assert!(probe.begin(115_000));
        assert!(!probe_due(&p, &probe, 140_000, true));
        assert!(!probe.finish());
        p.last_error = "offline".into();
        assert!(!probe_due(&p, &probe, 144_999, false));
        assert!(probe_due(&p, &probe, 145_000, false));
        p.enabled = false;
        assert!(!probe_due(&p, &probe, 190_000, true));
    }

    #[test]
    fn resident_codex_watches_switches_even_with_popup_closed() {
        let mut q = QuotaViewState::default();
        assert!(!q.resident_codex_due(None, 100_000, false));
        assert!(q.resident_codex_due(Some(10), 100_000, false));
        assert!(q.probes.entry("codex".into()).or_default().begin(100_000));
        assert!(!q.resident_codex_due(Some(10), 101_000, false));
        assert!(q.resident_codex_due(Some(11), 102_000, false));
        assert!(!q.resident_codex_due(Some(11), 103_000, false));
        q.probes.get_mut("codex").unwrap().finish();
        assert!(!q.resident_codex_due(Some(11), 399_999, false));
        assert!(q.resident_codex_due(Some(11), 400_000, false));
        assert!(!q.resident_codex_due(Some(11), 400_000, true));
        assert!(!q.resident_codex_due(None, 410_000, false));
        assert!(q.resident_codex_due(Some(12), 411_000, true));
    }

    #[test]
    fn account_switch_or_manual_click_during_probe_coalesces_without_blocking_other_provider() {
        let (mut codex, mut agy) = (ProbeState::default(), ProbeState::default());
        assert!(agy.begin(1));
        assert!(codex.begin(2));
        assert!(!codex.begin(3));
        assert!(!codex.begin(4));
        assert!(codex.finish());
        assert!(codex.begin(5));
        assert!(!codex.finish());
        assert!(agy.running);
        assert!(!agy.finish());
    }

    #[test]
    fn quota_expiries_are_detected_once_including_after_sleep() {
        let w = |reset_at_ms| QuotaWindow { remaining_pct: 0.0, raw_pct: 0.0, reset_at_ms, inferred_reset: false, manual_override: false };
        let card = QuotaAccountCard {
            id: String::new(), email: String::new(), display_name: String::new(), plan: String::new(),
            is_current: false, is_online: false, status: clip_core::QuotaStatus::WeekLocked,
            updated_at_ms: 0, win_5h: Some(w(200)), win_1w: Some(w(400)),
            status_note: String::new(), manual_until_ms: Some(300),
        };
        assert!(!crossed_deadline(&card, 100, 199));
        assert!(crossed_deadline(&card, 100, 200));
        assert!(!crossed_deadline(&card, 200, 299));
        assert!(crossed_deadline(&card, 200, 300));
        assert!(crossed_deadline(&card, 300, 90_000));
        assert!(!crossed_deadline(&card, 400, 90_000));
    }

    #[test]
    fn quota_email_never_borrows_a_different_providers_or_namesakes_entry() {
        let card = QuotaAccountCard {
            id: "test".into(), email: "demo@example.org".into(), display_name: "demo".into(),
            plan: String::new(), is_current: false, is_online: false,
            status: clip_core::QuotaStatus::Ready, updated_at_ms: 0,
            win_5h: None, win_1w: None, status_note: String::new(), manual_until_ms: None,
        };
        let entries = [
            AccountEntry::new("Antigravity".into(), "demo@example.org".into(), "a".into(), String::new(), "Antigravity".into(), "demo".into()),
            AccountEntry::new("Codex".into(), "demo@example.com".into(), "b".into(), String::new(), "Codex".into(), "demo".into()),
        ];
        assert!(find_vault_account(&entries, "Codex", &card).is_none());
        assert_eq!(find_vault_account(&entries, "Antigravity", &card), Some(&entries[0]));
    }
}
