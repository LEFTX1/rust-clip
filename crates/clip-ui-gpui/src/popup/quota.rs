use super::*;
use crate::popup::ui;
use chrono::{DateTime, Local, NaiveDate, TimeZone};
use clip_core::quota_plugins::{probe_enabled_quota_plugin, quota_cache_mtimes};
use clip_core::{
    AccountEntry, AccountsVault, QuotaAccountCard, QuotaDashboard, QuotaPluginKind,
    QuotaProviderPanel, QuotaWindow, ResetResearchReport, TotpCode, codex_auth_mtime_ms,
    compute_totp_now, delete_quota_account, install_quota_plugin, load_cached_reset_research,
    load_quota_dashboard, now_epoch_ms, propagate_provider_reset, quota_matrix_state_mtime_ms,
    research_provider_reset, revert_provider_reset, set_quota_plugin_enabled,
    uninstall_quota_plugin,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

#[inline]
fn ease_out_quint(t: f32) -> f32 { let u = (1.0 - t.clamp(0.0, 1.0)).max(0.0); 1.0 - u * u * u * u * u }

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
        else if entering { 3_000 }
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
    next_due_reset_ms: Option<i64>,
    last_reset_check_ms: i64,
    totp_cache: RefCell<HashMap<u64, (i64, Option<TotpCode>)>>,
    sync_label_cache: RefCell<HashMap<String, (i64, NaiveDate, String)>>,
    bar_anims: RefCell<HashMap<String, (f32, f32, Instant)>>,
    plugins_anim_at: Option<Instant>,
    limited_anim_at: HashMap<String, Instant>,
    delete_arm_at: Option<Instant>,
    anim_running: bool,
    needs_anim_tick: Cell<bool>,
}

impl QuotaViewState {
    // Only observe metadata. Account contents and quota reads belong to the CLI.
    fn observe_login(&mut self, auth: Option<i64>) -> bool {
        let changed = self.last_codex_auth_mtime_ms != auth;
        self.last_codex_auth_mtime_ms = auth;
        changed && auth.is_some()
    }

    fn resident_codex_due(&mut self, auth: Option<i64>, now: i64, accounts_open: bool) -> bool {
        if self.observe_login(auth) { return true; }
        if auth.is_none() || accounts_open { return false; }
        self.probes.get("codex").is_none_or(|p| !p.running && (now < p.last_started_ms || now - p.last_started_ms >= 30_000))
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
    pub(super) fn any_probe_running(&self) -> bool { self.probes.values().any(|p| p.running) }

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

    fn bar_fill_ratio(&self, key: String, target: f32, reduce_motion: bool) -> f32 {
        let target = target.clamp(0.0, 1.0);
        if reduce_motion { return target; }
        let now = Instant::now();
        let mut anims = self.bar_anims.borrow_mut();
        let entry = anims.entry(key).or_insert((0.0, target, now));
        let eval = |e: &(f32, f32, Instant)| {
            let t = now.saturating_duration_since(e.2).as_secs_f32() / 0.18;
            if t >= 1.0 { e.1 } else { e.0 + (e.1 - e.0) * ease_out_quint(t) }
        };
        if (entry.1 - target).abs() > 0.002 { *entry = (eval(entry), target, now); }
        let val = eval(entry);
        if now.saturating_duration_since(entry.2) < Duration::from_millis(180) { self.needs_anim_tick.set(true); }
        val
    }

    fn reveal_progress(&self, started: Option<Instant>, dur_ms: u64, reduce_motion: bool) -> f32 {
        if reduce_motion { return 1.0; }
        let Some(at) = started else { return 1.0 };
        let t = Instant::now().saturating_duration_since(at).as_secs_f32() / (dur_ms as f32 / 1000.0);
        if t < 1.0 { self.needs_anim_tick.set(true); ease_out_quint(t) } else { 1.0 }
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

    pub(super) fn kick_quota_anim_if_needed(&mut self, cx: &mut Context<Self>) {
        if !self.accounts.quota.needs_anim_tick.take() || self.accounts.quota.anim_running || cx.reduce_motion() { return; }
        self.accounts.quota.anim_running = true;
        let exec = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            for _ in 0..18 {
                exec.timer(Duration::from_millis(16)).await;
                let keep = this.update(cx, |v, cx| {
                    if !v.visible || v.active_tab != ActiveTab::Accounts { v.accounts.quota.anim_running = false; return false; }
                    cx.notify();
                    v.accounts.quota.needs_anim_tick.get()
                }).unwrap_or(false);
                if !keep { break; }
            }
            let _ = this.update(cx, |v, _| v.accounts.quota.anim_running = false);
        })
        .detach();
    }

    pub(super) fn init_quota_dashboard_on_enter(&mut self, cx: &mut Context<Self>) {
        self.reload_quota_dashboard_fast(cx);
        self.poll_quota(now_epoch_ms(), true, cx);
    }

    pub(super) fn tick_quota_freshness(&mut self, now_ms: i64, cx: &mut Context<Self>) -> bool {
        let expired_del = self.accounts.quota.pending_delete.as_ref().is_some_and(|(_, u)| *u <= Instant::now());
        if expired_del { self.accounts.quota.pending_delete = None; self.accounts.quota.delete_arm_at = None; }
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
        self.accounts.quota.reload_gen = self.accounts.quota.reload_gen.wrapping_add(1);
        let reload_g = self.accounts.quota.reload_gen;
        let dir = AccountsVault::quota_dir(self.engine.data_dir());
        let reset_pid = match &self.accounts.page { AccountsPage::ResetResearch { provider_id } => Some(provider_id.clone()), _ => None };
        let reset_sel = self.accounts.quota.reset_selected_id.clone();
        self.spawn_bg(cx, move || {
            let (mtimes, dash) = (quota_cache_mtimes(&dir), load_quota_dashboard(&dir));
            let reset = reset_pid.as_deref().and_then(|pid| load_cached_reset_research(&dir, pid, reset_sel.as_deref()));
            (mtimes, dash, reset_pid, reset)
        }, move |view, (mtimes, dash, rpid, reset), cx| {
            if view.accounts.quota.reload_gen != reload_g { return; }
            let q = &mut view.accounts.quota;
            q.cache_mtimes = mtimes;
            q.dashboard = dash;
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

    fn change_week_limit(&mut self, plugin: &str, email: &str, reset: i64, mark: bool, cx: &mut Context<Self>) {
        let (dir, p, e) = (AccountsVault::quota_dir(self.engine.data_dir()), plugin.to_owned(), email.to_owned());
        self.spawn_bg(cx, move || clip_core::quota_plugins::set_manual_week_limit(&dir, &p, &e, reset, mark),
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
            let now = Instant::now();
            self.accounts.quota.pending_delete = Some((confirm_key, now + Duration::from_secs(3)));
            self.accounts.quota.delete_arm_at = Some(now);
            self.accounts.quota.needs_anim_tick.set(true);
            self.set_toast(format!("再次点击确认删除「{display_label}」"), true, cx);
            return self.kick_quota_anim_if_needed(cx);
        }
        self.accounts.quota.pending_delete = None;
        self.accounts.quota.delete_arm_at = None;
        let mut removed = None;
        if let Some(ref vid) = vault_id {
            if let Some(vault) = self.accounts.vault.as_mut() {
                removed = vault.items.iter().find(|e| &e.id == vid).cloned();
                let next: Vec<_> = vault.items.iter().filter(|e| &e.id != vid).cloned().collect();
                if let Err(e) = vault.save(next) { return self.set_toast(format!("删除失败：{e}"), true, cx); }
            }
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

    /// Single unified Agent Accounts & Quota page — zero deep cloning during render.
    pub(super) fn render_unified_agent_page(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let (q, dash, now_ms, rm) = (&self.accounts.quota, &self.accounts.quota.dashboard, now_epoch_ms(), cx.reduce_motion());
        let installed_count = dash.plugins.iter().filter(|p| p.installed).count();
        let vault_items: &[AccountEntry] = self.accounts.vault.as_ref().map_or(&[], |v| v.items.as_slice());
        let uses_pw = self.accounts.vault.as_ref().is_some_and(|v| v.uses_password());
        let search_q = if self.search_open { self.search_query.trim().to_ascii_lowercase() } else { String::new() };
        let other_entries: Vec<&AccountEntry> = vault_items.iter()
            .filter(|e| !dash.panels.iter().any(|p| entry_belongs_to_provider(e, &p.provider)))
            .filter(|e| search_q.is_empty() || entry_matches_query(e, &search_q)).collect();
        let show_other_tab = !other_entries.is_empty();
        let visible_panels: Vec<&QuotaProviderPanel> = match q.provider_filter.as_deref() {
            Some("__other__") => Vec::new(),
            Some(pid) => dash.panels.iter().filter(|p| p.plugin_id == pid).collect(),
            None => dash.panels.iter().collect(),
        };
        let show_other = matches!(q.provider_filter.as_deref(), Some("__other__") | None) && show_other_tab;
        let (any_running, ok_all) = (q.any_probe_running(), dash.total_available > 0);
        let qdir = AccountsVault::quota_dir(self.engine.data_dir());

        let mut root = ui::col_full(8.).id("acc-unified-scroll").flex_1().overflow_y_scroll().px(px(12.)).pb(px(12.))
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
                            if q.plugins_open { q.plugins_anim_at = Some(Instant::now()); q.needs_anim_tick.set(true); }
                            cx.notify();
                            this.kick_quota_anim_if_needed(cx);
                        }))
                        .child(ui::ico("icons/plug.svg", 11., if q.plugins_open { theme.text_on_accent } else { theme.text_secondary }))
                        .child(format!("插件{installed_count}")))
                    .when(uses_pw, |el| el.child(ui::icon_btn("acc-btn-lock", 25., "icons/lock.svg", 11.5, theme.amber, theme.amber_soft)
                        .rounded(px(6.5)).bg(theme.amber_soft)
                        .on_click(cx.listener(|this, _, w, cx| {
                            this.accounts.vault = None;
                            this.accounts.needs_unlock = true;
                            this.accounts.clear_sensitive_inputs(w, cx);
                            this.set_toast("账号库已手动锁定", false, cx);
                        }))))));

        if q.plugins_open {
            let p = q.reveal_progress(q.plugins_anim_at, 120, rm);
            root = root.child(div().w_full().opacity(p).mt(px((1.0 - p) * -4.0))
                .child(self.render_plugin_manager_drawer(dash, qdir, theme, cx)));
        }

        if dash.panels.len() + usize::from(show_other_tab) >= 2 {
            let active_f = q.provider_filter.as_deref();
            let total_all = dash.total_accounts + other_entries.len();
            let seg = |id: SharedString, active: bool, filter: Option<String>, label: String, count: Option<(String, Rgba)>| {
                ui::row(4.).id(id).flex_1().h(px(24.)).rounded(px(6.)).cursor_pointer().justify_center()
                    .bg(if active { theme.card_bg } else { rgba(0x00000000) })
                    .hover(move |s| if active { s } else { s.bg(theme.card_hover) })
                    .on_click(cx.listener(move |this, _, _, cx| { this.accounts.quota.provider_filter = filter.clone(); cx.notify(); }))
                    .child(ui::txt_w(label, 10.5, if active { gpui::FontWeight::SEMIBOLD } else { gpui::FontWeight::NORMAL },
                        if active { theme.text_primary } else { theme.text_muted }))
                    .when_some(count, |r, (s, c)| r.child(ui::txt(s, 10., c).font_family("Consolas")))
            };
            root = root.child(ui::row(3.).w_full().p(px(3.)).rounded(px(8.5)).bg(theme.panel_bg).border_1().border_color(theme.border)
                .child(seg("acc-q-tab-all".into(), active_f.is_none(), None, format!("全部 ({total_all})"), None))
                .children(dash.panels.iter().map(|p| {
                    let pid = p.plugin_id.clone();
                    let fg = if p.available_count > 0 { theme.emerald } else { theme.text_muted };
                    seg(SharedString::from(format!("acc-q-tab-{pid}")), active_f == Some(pid.as_str()), Some(pid),
                        p.provider.clone(), Some((format!("{}/{}", p.available_count, p.total_count), fg)))
                }))
                .when(show_other_tab, |r| r.child(seg("acc-q-tab-other".into(), active_f == Some("__other__"),
                    Some("__other__".into()), format!("其他 ({})", other_entries.len()), None))));
        }

        if dash.invalid_files > 0 {
            root = root.child(ui::txt(format!("已跳过 {} 个格式异常的插件文件", dash.invalid_files), 10.5, theme.amber));
        }
        if visible_panels.is_empty() && !show_other {
            root = root.child(ui::card(theme.card_bg, theme.border, 14., 10.).flex().flex_col().gap(px(6.))
                .child(ui::txt_w("尚未接入额度插件或 Agent 账号", 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary))
                .child(ui::txt("点右上角「插件」一键安装 Codex / Antigravity 额度插件，或点「导入」批量录入 邮箱----密码----2FA（含 2fa.live）。", 11., theme.text_muted).line_height(px(16.))));
        } else {
            let pdel = self.active_pending_delete_key();
            root = root.child(ui::col_full(10.)
                .children(visible_panels.into_iter().map(|p| self.render_provider_panel(p, vault_items, &search_q, now_ms, pdel, rm, theme, cx)))
                .when(show_other, |c| c.child(render_standalone_accounts_section(&other_entries, pdel, q, theme, cx))));
        }
        root.child(ui::row_between(4.).pt(px(2.))
            .child(ui::txt("点「三连」装载到 Win+V 依次粘贴", 10., theme.text_muted))
            .child(ui::txt("热插拔插件", 10., theme.text_muted)))
            .into_any_element()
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

    #[allow(clippy::too_many_arguments)]
    fn render_provider_panel(
        &self, panel: &QuotaProviderPanel, vault_items: &[AccountEntry], search_q: &str,
        now_ms: i64, pdel: Option<&str>, rm: bool, theme: Theme, cx: &mut Context<Self>,
    ) -> AnyElement {
        let q = &self.accounts.quota;
        let accent = match panel.kind {
            QuotaPluginKind::CodexCli => theme.sky,
            QuotaPluginKind::AntigravityCli => theme.emerald,
            QuotaPluginKind::StaticSnapshot => theme.violet,
        };
        let (expanded, toggle_pid) = (q.expanded_limited.iter().any(|id| id == &panel.plugin_id), panel.plugin_id.clone());
        let matches_c = |c: &QuotaAccountCard| search_q.is_empty()
            || contains_ascii_ci(&c.display_name, search_q) || contains_ascii_ci(&c.email, search_q) || contains_ascii_ci(&panel.provider, search_q);
        let limited: Vec<_> = panel.limited_accounts.iter().filter(|c| matches_c(c)).collect();
        let active: Vec<_> = panel.active_accounts.iter().filter(|c| matches_c(c)).collect();
        let extra: Vec<_> = vault_items.iter().filter(|e| {
            entry_belongs_to_provider(e, &panel.provider)
                && !panel.active_accounts.iter().chain(&panel.limited_accounts).any(|c| find_vault_account(std::slice::from_ref(e), &panel.provider, c).is_some())
                && (search_q.is_empty() || entry_matches_query(e, search_q))
        }).collect();

        ui::col_full(6.)
            .child(ui::row_between(6.).px(px(2.))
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
                        r.child(ui::row(2.5).id(SharedString::from(format!("acc-q-reset-btn-{rpid}")))
                            .cursor_pointer().flex_shrink_0().px(px(5.5)).py(px(1.)).rounded(px(5.)).bg(pbg)
                            .tooltip(tooltip("调研 X 负责人全局 Reset（自动转换为北京时间）", theme)).hover(|s| s.opacity(0.85))
                            .on_click(cx.listener(move |this, _, _, cx| this.open_reset_research(rpid.clone(), false, cx)))
                            .child(ui::ico("icons/sparkles.svg", 9.5, pfg))
                            .child(ui::txt_w("Reset", 9.5, gpui::FontWeight::SEMIBOLD, pfg)))
                    }))
                .when_some(panel.recommended.as_ref(), |r, rec| {
                    let rec_card = panel.active_accounts.iter().find(|a| &a.display_name == rec);
                    let rec_v = rec_card.and_then(|c| find_vault_account(vault_items, &panel.provider, c)).cloned();
                    let (has_v, rec_em, rec_lb) = (rec_v.is_some(), rec_card.map_or_else(|| rec.clone(), |a| a.email.clone()), format!("{} · {rec}", panel.provider));
                    r.child(ui::row(3.).id(SharedString::from(format!("acc-q-rec-{}", panel.plugin_id)))
                        .cursor_pointer().min_w_0().max_w(px(128.)).overflow_hidden().whitespace_nowrap()
                        .px(px(6.5)).py(px(2.)).rounded(px(6.)).bg(theme.emerald_soft).hover(|s| s.opacity(0.88))
                        .on_click(cx.listener(move |this, _, w, cx| {
                            if let Some(ref e) = rec_v { this.stage_quick_login(e, rec_lb.clone(), w, cx); }
                            else { this.acc_copy_secret(&rec_em, "推荐账号", cx); }
                        }))
                        .when(has_v, |b| b.child(ui::ico("icons/zap.svg", 10., theme.emerald)))
                        .child(ui::txt_w(format!("推荐 {rec}"), 10., gpui::FontWeight::MEDIUM, theme.emerald)))
                }))
            .when(panel.kind != QuotaPluginKind::StaticSnapshot, |el| {
                let busy = q.probes.get(&panel.plugin_id).is_some_and(|s| s.running);
                el.child(ui::txt(q.cached_sync_label(&panel.plugin_id, panel.last_synced_ms, busy), 10., theme.text_muted))
            })
            .when(!panel.last_error.is_empty(), |el| {
                if panel.total_count == 0 && extra.is_empty() {
                    el.child(ui::notice(theme.amber_soft, rgba(0x00000000), theme.amber, panel.last_error.clone()).text_size(px(10.5)))
                } else {
                    let epid = panel.plugin_id.clone();
                    el.child(ui::notice(theme.amber_soft, theme.border, theme.amber, format!("上次同步失败：{} · 点此重试", panel.last_error))
                        .id(SharedString::from(format!("acc-q-err-retry-{epid}"))).cursor_pointer().hover(move |s| s.border_color(theme.amber))
                        .on_click(cx.listener(move |this, _, _, cx| this.trigger_quota_refresh_plugins(Some(vec![epid.clone()]), true, cx))))
                }
            })
            .children(active.into_iter().map(|c| render_quota_account_card(&panel.plugin_id, &panel.provider, c, find_vault_account(vault_items, &panel.provider, c), pdel, now_ms, q, rm, theme, cx)))
            .children(extra.into_iter().map(|e| render_vault_only_agent_card(&panel.provider, e, pdel, q, theme, cx)))
            .when(!limited.is_empty(), |el| {
                let earliest = panel.earliest_unlock_ms.filter(|&ms| ms > now_ms)
                    .map(|ms| format!("最快 {} 恢复", format_short_countdown(ms - now_ms))).unwrap_or_default();
                let lim_anim = q.reveal_progress(q.limited_anim_at.get(&panel.plugin_id).copied(), 120, rm);
                el.child(ui::card(theme.panel_bg, theme.border, 8.5, 9.5).flex().flex_col().gap(px(6.))
                    .child(ui::row_between(6.).id(SharedString::from(format!("acc-q-lim-hdr-{toggle_pid}"))).cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            let q = &mut this.accounts.quota;
                            if let Some(pos) = q.expanded_limited.iter().position(|x| x == &toggle_pid) { q.expanded_limited.remove(pos); }
                            else { q.expanded_limited.push(toggle_pid.clone()); q.limited_anim_at.insert(toggle_pid.clone(), Instant::now()); q.needs_anim_tick.set(true); }
                            cx.notify();
                            this.kick_quota_anim_if_needed(cx);
                        }))
                        .child(ui::row(5.5)
                            .child(div().size(px(6.)).rounded_full().bg(theme.danger))
                            .child(ui::txt_w(format!("已达周限 {}", limited.len()), 11., gpui::FontWeight::SEMIBOLD, theme.text_secondary))
                            .when(!earliest.is_empty(), |r| r.child(ui::txt(earliest, 10., theme.amber).font_family("Consolas"))))
                        .child(ui::txt(if expanded { "收起" } else { "展开" }, 10., theme.text_muted)))
                    .child(if !expanded {
                        ui::row(4.5).w_full().flex_wrap().children(limited.iter().copied().map(|acc| {
                            if acc.manual_until_ms.is_some() { return manual_week_row(&panel.plugin_id, acc, now_ms, false, None, theme, cx); }
                            let rst = acc.week_unlock_ms().unwrap_or(0);
                            let cd = if rst > now_ms { format_short_countdown(rst - now_ms) } else { "待刷新".into() };
                            ui::row(4.).px(px(6.5)).py(px(2.5)).rounded(px(5.5)).bg(theme.card_bg).border_1().border_color(theme.border)
                                .child(ui::txt(acc.display_name.clone(), 10., theme.text_secondary))
                                .child(ui::txt(cd, 9.5, theme.amber).font_family("Consolas")).into_any_element()
                        })).into_any_element()
                    } else {
                        ui::col_full(4.).opacity(lim_anim).mt(px((1.0 - lim_anim) * -3.0)).children(limited.iter().copied().map(|acc| {
                            let vid = find_vault_account(vault_items, &panel.provider, acc).map(|e| e.id.clone());
                            let ck = format!("q-lim:{}:{}", panel.plugin_id, acc.email);
                            let del = render_inline_delete_btn(format!("acc-q-lim-del-{}-{}", panel.plugin_id, acc.id), ck.clone(),
                                pdel == Some(ck.as_str()), true, Some(panel.plugin_id.clone()), Some(acc.email.clone()), vid, acc.display_name.clone(), q, rm, theme, cx);
                            if acc.manual_until_ms.is_some() { return manual_week_row(&panel.plugin_id, acc, now_ms, true, Some(del), theme, cx); }
                            let rst = acc.week_unlock_ms().unwrap_or(0);
                            let detail = if rst > now_ms { format!("{} · {}", format_reset_clock(rst, now_ms), format_short_countdown(rst - now_ms)) } else { "等待刷新".into() };
                            let em = acc.email.clone();
                            ui::row_between(5.).id(SharedString::from(format!("acc-q-lim-row-{}", acc.id)))
                                .px(px(7.5)).py(px(4.5)).rounded(px(6.)).cursor_pointer().bg(theme.card_bg).hover(move |s| s.bg(theme.card_hover))
                                .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&em, "账号邮箱", cx)))
                                .child(ui::txt(acc.display_name.clone(), 11., theme.text_secondary).flex_1().min_w_0().overflow_hidden().whitespace_nowrap())
                                .child(ui::row(4.5).flex_shrink_0().child(ui::txt(detail, 10., theme.amber).font_family("Consolas")).child(del))
                                .into_any_element()
                        })).into_any_element()
                    }))
            })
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

fn avatar_badge(initials: String, bg: Rgba, fg: Rgba) -> gpui::Div {
    div().size(px(22.)).flex_shrink_0().rounded(px(6.)).bg(bg).flex().items_center().justify_center()
        .font_family("Consolas").text_size(px(10.)).font_weight(gpui::FontWeight::BOLD).text_color(fg).child(initials)
}

#[allow(clippy::too_many_arguments)]
fn render_inline_delete_btn(
    dom_id: String, confirm_key: String, is_confirming: bool, compact: bool,
    plugin_id: Option<String>, quota_email: Option<String>, vault_id: Option<String>,
    display_label: String, q: &QuotaViewState, rm: bool, theme: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let h = if compact { 18. } else { 20. };
    if is_confirming {
        let p = q.reveal_progress(q.delete_arm_at, 100, rm);
        ui::btn(SharedString::from(dom_id), h, 5.5, theme.danger, theme.danger, rgba(0x00000000), theme.text_on_accent)
            .role(gpui::Role::Button).aria_label("确认删除账号").flex_shrink_0().rounded(px(5.))
            .text_size(px(9.5)).font_weight(gpui::FontWeight::BOLD).opacity(0.65 + 0.35 * p)
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.request_delete_account(confirm_key.clone(), plugin_id.clone(), quota_email.clone(), vault_id.clone(), display_label.clone(), cx);
            }))
            .child("确认删").into_any_element()
    } else {
        ui::icon_btn(SharedString::from(dom_id), h, "icons/trash.svg", if compact { 10.5 } else { 11.5 }, theme.text_muted, theme.danger_soft)
            .role(gpui::Role::Button).aria_label("删除账号").tooltip(tooltip("删除账号", theme)).flex_shrink_0().rounded(px(5.))
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.request_delete_account(confirm_key.clone(), plugin_id.clone(), quota_email.clone(), vault_id.clone(), display_label.clone(), cx);
            })).into_any_element()
    }
}

fn render_standalone_accounts_section(entries: &[&AccountEntry], pdel: Option<&str>, q: &QuotaViewState, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    ui::col_full(6.)
        .child(ui::row_between(5.).px(px(2.))
            .child(ui::row(5.5).child(div().size(px(7.)).rounded_full().bg(theme.violet)).child(ui::txt_w("其他 Agent 账号", 12., gpui::FontWeight::BOLD, theme.text_primary)))
            .child(ui::txt(format!("{} 项", entries.len()), 10., theme.text_muted).font_family("Consolas")))
        .children(entries.iter().map(|e| render_vault_only_agent_card(&e.site, e, pdel, q, theme, cx)))
        .into_any_element()
}

fn render_vault_only_agent_card(provider_label: &str, entry: &AccountEntry, pdel: Option<&str>, q: &QuotaViewState, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let display = if !entry.alias.trim().is_empty() { entry.alias.clone() } else { entry.user.split('@').next().unwrap_or(&entry.user).to_string() };
    let (user_cp, entry_edit, ck) = (entry.user.clone(), entry.clone(), format!("v:{}", entry.id));
    let inferred = if entry_belongs_to_provider(entry, "Codex") { Some("codex".into()) }
        else if entry_belongs_to_provider(entry, "Antigravity") { Some("antigravity".into()) } else { None };
    let del = render_inline_delete_btn(format!("acc-v-del-{}", entry.id), ck.clone(), pdel == Some(ck.as_str()), false,
        inferred, Some(entry.user.clone()), Some(entry.id.clone()), display.clone(), q, cx.reduce_motion(), theme, cx);
    ui::card(theme.card_bg, theme.border, 9.5, 10.).id(SharedString::from(format!("acc-v-card-{}", entry.id))).flex().flex_col().gap(px(6.5))
        .child(ui::row_between(6.)
            .child(ui::row(6.5).flex_1().min_w_0()
                .child(avatar_badge(initials_of(&display, "AG"), theme.violet_soft, theme.violet))
                .child(ui::txt_w(display.clone(), 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary)
                    .id(SharedString::from(format!("acc-v-name-{}", entry.id))).flex_1().min_w_0().whitespace_nowrap().overflow_hidden().cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&user_cp, "账号", cx))))
                .child(ui::pill(entry.site.clone(), theme.panel_bg, theme.text_muted).flex_shrink_0()))
            .child(ui::row(2.).flex_shrink_0()
                .child(ui::icon_btn(SharedString::from(format!("acc-v-ed-{}", entry.id)), 22., "icons/edit.svg", 11.5, theme.text_muted, theme.pill_active)
                    .rounded(px(5.5)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor(Some(&entry_edit), w, cx))))
                .child(del)))
        .child(render_entry_action_bar(&format!("v-{}", entry.id), &format!("{provider_label} · {display}"), entry, q, theme, cx))
        .into_any_element()
}

mod reset_ui;
mod week_ui;
use week_ui::{manual_week_row, week_button};

#[allow(clippy::too_many_arguments)]
fn render_quota_account_card(
    plugin: &str, provider: &str, card: &QuotaAccountCard, vault_entry: Option<&AccountEntry>,
    pdel: Option<&str>, now_ms: i64, q: &QuotaViewState, rm: bool, theme: Theme, cx: &mut Context<ClipboardPopup>,
) -> AnyElement {
    let (abg, afg) = if card.is_current { (theme.accent_soft, theme.accent) } else { (theme.emerald_soft, theme.emerald) };
    let email_cp = vault_entry.map_or_else(|| card.email.clone(), |e| e.user.clone());
    let bar = match vault_entry {
        Some(e) => render_entry_action_bar(&card.id, &format!("{provider} · {}", card.display_name), e, q, theme, cx),
        None => render_unmatched_action_bar(provider, card, theme, cx),
    };
    let ck = format!("q:{plugin}:{}", card.email);
    let del = render_inline_delete_btn(format!("acc-q-del-{plugin}-{}", card.id), ck.clone(), pdel == Some(ck.as_str()), false,
        Some(plugin.into()), Some(card.email.clone()), vault_entry.map(|e| e.id.clone()), card.display_name.clone(), q, rm, theme, cx);
    let mut mark = (card.status != clip_core::QuotaStatus::WeekLocked).then(|| week_button(plugin, card, false, now_ms, theme, cx));

    ui::card(theme.card_bg, if card.is_current { theme.border_accent } else { theme.border }, 9.5, 10.)
        .id(SharedString::from(format!("acc-q-card-{plugin}-{}", card.email))).flex().flex_col().gap(px(6.))
        .child(ui::row_between(5.)
            .child(ui::row(6.5).flex_1().min_w_0()
                .child(avatar_badge(initials_of(&card.display_name, "AC"), abg, afg))
                .child(ui::txt_w(card.display_name.clone(), 12.5, gpui::FontWeight::SEMIBOLD, theme.text_primary)
                    .id(SharedString::from(format!("acc-q-name-{}", card.id))).flex_1().min_w_0().whitespace_nowrap().overflow_hidden().cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&email_cp, "账号", cx))))
                .when(!card.plan.is_empty(), |r| r.child(ui::pill(card.plan.clone(), theme.panel_bg, theme.text_muted).flex_shrink_0())))
            .child(ui::row(4.).flex_shrink_0()
                .when(card.is_current, |r| r.child(ui::pill("当前在线", theme.accent_soft, theme.accent).font_weight(gpui::FontWeight::SEMIBOLD)))
                .when(!card.is_current && !card.status_note.is_empty(), |r| r.child(ui::txt(card.status_note.clone(), 9.5, theme.text_muted)))
                .when_some(vault_entry.cloned(), |r, e| {
                    let eid = e.id.clone();
                    r.child(ui::icon_btn(SharedString::from(format!("acc-q-ed-{eid}")), 20., "icons/edit.svg", 11., theme.text_muted, theme.pill_active)
                        .rounded(px(5.)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor(Some(&e), w, cx))))
                })
                .child(del)))
        .when_some(card.win_5h.as_ref(), |el, w5| el.child(render_quota_window_bar(&card.id, "5h", w5, now_ms, q, rm, theme, if card.win_1w.is_none() { mark.take() } else { None })))
        .when_some(card.win_1w.as_ref(), |el, w1| el.child(render_quota_window_bar(&card.id, "1w", w1, now_ms, q, rm, theme, mark.take())))
        .child(bar).into_any_element()
}

fn render_unmatched_action_bar(provider: &str, card: &QuotaAccountCard, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let cid = &card.id;
    let (em_cp, ps, pu, pp, pa) = (card.email.clone(), provider.to_string(), card.email.clone(), provider.to_string(), card.display_name.clone());
    let (target, can_imp) = ((provider.to_owned(), card.email.clone()), matches!(provider, "Codex" | "Antigravity") && card.email.contains('@'));
    ui::row_between(5.).pt(px(5.)).border_t_1().border_color(theme.border)
        .child(ui::btn(SharedString::from(format!("acc-q-cpuser-{cid}")), 23., 8., theme.panel_bg, theme.card_hover, theme.border, theme.text_secondary)
            .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&em_cp, "账号", cx))).child("复制账号"))
        .when(can_imp, |b| b.child(ui::btn(SharedString::from(format!("acc-q-csv-{cid}")), 23., 8., theme.accent_soft, theme.card_hover, rgba(0x00000000), theme.accent)
            .on_click(cx.listener(move |this, _, _, cx| this.open_browser_import(Some(target.clone()), cx))).child("从 CSV 补齐")))
        .child(ui::btn(SharedString::from(format!("acc-q-bind-{cid}")), 23., 8., theme.panel_bg, theme.card_hover, theme.border, theme.text_muted)
            .text_size(px(10.)).on_click(cx.listener(move |this, _, w, cx| this.open_account_editor_prefilled(ps.clone(), pu.clone(), pp.clone(), pa.clone(), w, cx)))
            .child("+ 补录密码 / 2FA"))
        .into_any_element()
}

fn render_entry_action_bar(cid: &str, display_label: &str, entry: &AccountEntry, q: &QuotaViewState, theme: Theme, cx: &mut Context<ClipboardPopup>) -> AnyElement {
    let (stage_e, stage_lbl, u_cp, p_cp) = (entry.clone(), display_label.to_string(), entry.user.clone(), entry.password.clone());
    let (has_2fa, totp_sec, has_link) = (!entry.second.trim().is_empty(), entry.second.clone(), !entry.extra_link.trim().is_empty());
    let totp_now = if has_2fa { q.cached_totp(&entry.second) } else { None };
    let (link_open, link_cp) = (entry.extra_link.clone(), entry.extra_link.clone());

    ui::row(4.).w_full().pt(px(5.5)).border_t_1().border_color(theme.border)
        .child(ui::btn(SharedString::from(format!("acc-q-stage-{cid}")), 24., 7., theme.accent, theme.accent, rgba(0x00000000), theme.text_on_accent)
            .flex_shrink_0().gap(px(3.)).font_weight(gpui::FontWeight::SEMIBOLD)
            .on_click(cx.listener(move |this, _, w, cx| this.stage_quick_login(&stage_e, stage_lbl.clone(), w, cx)))
            .child(ui::ico("icons/zap.svg", 10.5, theme.text_on_accent)).child(if has_2fa { "三连" } else { "两连" }))
        .child(ui::btn(SharedString::from(format!("acc-q-cpu-{cid}")), 24., 7., theme.panel_bg, theme.card_hover, theme.border, theme.text_primary)
            .flex_shrink_0().on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&u_cp, "账号", cx))).child("账号"))
        .child(ui::btn(SharedString::from(format!("acc-q-cpp-{cid}")), 24., 7., theme.accent_soft, theme.pill_active, theme.border_accent, theme.accent)
            .flex_shrink_0().font_weight(gpui::FontWeight::MEDIUM)
            .on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&p_cp, "密码", cx))).child("密码"))
        .when(has_2fa, |r| match totp_now {
            Some(totp) => {
                let (fb, urg) = (totp.code.clone(), totp.remaining_secs <= 5);
                let fg = if urg { theme.amber } else { theme.accent };
                r.child(ui::row_between(3.5).id(SharedString::from(format!("acc-q-cp2fa-{cid}")))
                    .flex_1().min_w_0().h(px(24.)).px(px(6.5)).rounded(px(6.)).cursor_pointer()
                    .bg(theme.panel_bg).border_1().border_color(if urg { theme.amber } else { theme.border }).hover(move |s| s.bg(theme.card_hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let fresh = this.accounts.quota.cached_totp(&totp_sec).map_or_else(|| fb.clone(), |t| t.code);
                        this.acc_copy_secret(&fresh, " 2FA 验证码", cx);
                    }))
                    .child(ui::row(4.)
                        .child(ui::pill("2FA", theme.amber_soft, theme.amber).px(px(3.5)).py(px(0.5)).rounded(px(3.5)).text_size(px(8.5)).font_weight(gpui::FontWeight::BOLD))
                        .child(ui::txt_w(totp.formatted(), 11.5, gpui::FontWeight::BOLD, fg).font_family("Consolas")))
                    .child(ui::txt(format!("{}s", totp.remaining_secs), 9.5, if urg { theme.amber } else { theme.text_muted }).font_family("Consolas")))
            }
            None => r.child(ui::btn(SharedString::from(format!("acc-q-cp2faraw-{cid}")), 24., 7., theme.panel_bg, theme.card_hover, theme.border, theme.text_secondary)
                .flex_1().on_click(cx.listener(move |this, _, _, cx| this.acc_copy_secret(&totp_sec, " 2FA 信息", cx))).child("2FA")),
        })
        .when(has_link, |r| r.child(ui::btn(SharedString::from(format!("acc-q-link-{cid}")), 24., 6.5, theme.sky_soft, theme.pill_active, theme.border, theme.sky)
            .flex_shrink_0().gap(px(2.5)).text_size(px(10.)).font_weight(gpui::FontWeight::MEDIUM)
            .on_click(cx.listener(move |this, _, _, cx| this.open_external_url(&link_open, cx)))
            .on_mouse_down(MouseButton::Right, cx.listener(move |this, _, _, cx| this.acc_copy_secret(&link_cp, "接码链接", cx)))
            .child(ui::ico("icons/external-link.svg", 10., theme.sky)).child("接码")))
        .into_any_element()
}

#[allow(clippy::too_many_arguments)]
fn render_quota_window_bar(
    card_id: &str, label: &'static str, win: &QuotaWindow, now_ms: i64,
    q: &QuotaViewState, rm: bool, theme: Theme, action: Option<AnyElement>,
) -> AnyElement {
    let pct_round = win.remaining_pct.round().clamp(0.0, 100.0) as i32;
    let fill = q.bar_fill_ratio(format!("{card_id}:{label}"), (win.remaining_pct.clamp(0.0, 100.0) / 100.0) as f32, rm);
    let col = if pct_round <= 15 { theme.danger } else if pct_round < 50 { theme.amber } else { theme.emerald };
    let rst_txt = if win.inferred_reset {
        if win.reset_at_ms > 0 { format!("{} 已推算", format_reset_clock(win.reset_at_ms, now_ms)) } else { "已推算".into() }
    } else if win.reset_at_ms > now_ms {
        format!("{} · {}", format_reset_clock(win.reset_at_ms, now_ms), format_short_countdown(win.reset_at_ms - now_ms))
    } else { String::new() };
    ui::col_full(3.5)
        .child(ui::row_between(6.)
            .child(ui::row(5.5).child(ui::txt(label, 10.5, theme.text_muted).w(px(20.)).font_family("Consolas"))
                .child(ui::txt_w(format!("{pct_round}%"), 12.5, gpui::FontWeight::BOLD, col).font_family("Consolas")).children(action))
            .when(!rst_txt.is_empty(), |r| r.child(ui::txt(rst_txt, 10., if win.inferred_reset { theme.emerald } else { theme.text_muted }).font_family("Consolas"))))
        .child(div().w_full().h(px(5.)).rounded_full().bg(theme.track_bg).overflow_hidden()
            .child(div().h_full().w(gpui::relative(fill)).rounded_full().bg(col)))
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

    #[test]
    fn refresh_uses_independent_intervals_and_respects_errors_and_disabled_plugins() {
        let mut p = clip_core::QuotaPluginInfo {
            id: "codex".into(), name: String::new(), provider: String::new(), version: String::new(),
            description: String::new(), builtin: true, installed: true, enabled: true,
            account_count: 1, available_count: 1, kind: QuotaPluginKind::CodexCli,
            last_synced_ms: 100_000, last_error: String::new(),
        };
        let mut probe = ProbeState::default();
        assert!(!probe_due(&p, &probe, 102_999, true));
        assert!(probe_due(&p, &probe, 103_000, true));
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
        assert!(!q.resident_codex_due(Some(11), 129_999, false));
        assert!(q.resident_codex_due(Some(11), 130_000, false));
        assert!(!q.resident_codex_due(Some(11), 130_000, true));
        assert!(!q.resident_codex_due(None, 140_000, false));
        assert!(q.resident_codex_due(Some(12), 141_000, true));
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
        let w = |reset_at_ms| QuotaWindow { remaining_pct: 0.0, raw_pct: 0.0, reset_at_ms, inferred_reset: false };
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
