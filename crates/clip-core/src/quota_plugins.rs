//! Hot-pluggable multi-account quota plugin system for RustClip.
//!
//! - Stores `*.quota-plugin.json` + `<id>.state.json` under `%LOCALAPPDATA%\rust-clip\accounts\quota\`,
//!   plus backward-compatible static `*.quota.json` snapshots.
//! - Built-in native plugins: `codex` (`codex app-server --stdio`) and `antigravity` (`agy usage --json`).
//! - UI reads (`load_quota_dashboard`) are local-only (<5ms); active probes run in background threads.

use crate::engine::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod reset_research;
mod weekly;
pub use reset_research::{
    ParsedResetSchedule, ResetAccountAudit, ResetAccountAuditRow, ResetAnnouncement,
    ResetLeadInfo, ResetResearchReport, cancel_scheduled_reset, format_beijing_time_ms,
    is_allowed_reset_url, load_cached_reset_research, parse_reset_schedule,
    propagate_provider_reset, research_provider_reset, revert_provider_reset, run_due_reset,
};
pub use weekly::{set_manual_quota_override, set_manual_week_limit};

const WEEKLY_LOCK_PCT: f64 = 5.0;
const EXHAUSTED_PCT: f64 = 0.5;
const SORT_LIMITED_5H_PCT: f64 = 10.0;
const MAX_PLUGIN_FILE_BYTES: u64 = 512 * 1024;
const CLI_TIMEOUT_SECS: u64 = 15;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

fn file_mtime_ms(path: &Path) -> Option<i64> {
    fs::metadata(path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as i64)
}

fn quota_matrix_state_path() -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok()?;
    Some(PathBuf::from(profile).join(".gemini").join("antigravity").join("plugin_data").join("quota-matrix").join("state.json"))
}

/// Detect independent CLI/timer writes without reading account data on every tick.
pub fn quota_cache_mtimes(dir: &Path) -> [Option<i64>; 3] {
    let pref_mtime = [file_mtime_ms(&dir.join(weekly::FILE)), file_mtime_ms(&dir.join(weekly::OVERRIDES_FILE))]
        .into_iter()
        .flatten()
        .max();
    [file_mtime_ms(&state_path(dir, "codex")), file_mtime_ms(&state_path(dir, "antigravity")), pref_mtime]
}

/// Return only the last-modified timestamp (epoch ms) of `%USERPROFILE%\.codex\auth.json`.
/// Never reads file contents or tokens.
pub fn codex_auth_mtime_ms() -> Option<i64> {
    let profile = std::env::var("USERPROFILE").ok()?;
    file_mtime_ms(&PathBuf::from(profile).join(".codex").join("auth.json"))
}

/// Return the last-modified timestamp (epoch ms) of quota-matrix's local `state.json`.
pub fn quota_matrix_state_mtime_ms() -> Option<i64> {
    file_mtime_ms(&quota_matrix_state_path()?)
}

// ============================================================================
// Public Unified Plugin & Quota Dashboard Types
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPluginKind {
    CodexCli,
    AntigravityCli,
    StaticSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaPluginManifest {
    #[serde(default = "default_schema")]
    pub schema: u32,
    pub id: String,
    pub name: String,
    pub provider: String,
    pub kind: QuotaPluginKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
}

fn default_schema() -> u32 { 1 }
fn default_true() -> bool { true }
fn default_version() -> String { "1.0.0".into() }

#[derive(Debug, Clone)]
pub struct QuotaPluginInfo {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub kind: QuotaPluginKind,
    pub version: String,
    pub description: String,
    pub builtin: bool,
    pub installed: bool,
    pub enabled: bool,
    pub account_count: usize,
    pub available_count: usize,
    pub last_synced_ms: i64,
    pub last_error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaStatus {
    Ready,
    Low,
    Exhausted5h,
    WeekLocked,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaWindowKind {
    H5,
    W1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub remaining_pct: f64,
    pub raw_pct: f64,
    pub reset_at_ms: i64,
    pub inferred_reset: bool,
    #[serde(default)]
    pub manual_override: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaAccountCard {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub plan: String,
    pub is_current: bool,
    pub is_online: bool,
    pub status: QuotaStatus,
    pub updated_at_ms: i64,
    pub win_5h: Option<QuotaWindow>,
    pub win_1w: Option<QuotaWindow>,
    pub status_note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_until_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct QuotaProviderPanel {
    pub plugin_id: String,
    pub name: String,
    pub provider: String,
    pub kind: QuotaPluginKind,
    pub available_count: usize,
    pub total_count: usize,
    pub recommended: Option<String>,
    pub avg_5h_pct: Option<f64>,
    pub avg_1w_pct: Option<f64>,
    pub active_accounts: Vec<QuotaAccountCard>,
    pub limited_accounts: Vec<QuotaAccountCard>,
    pub earliest_unlock_ms: Option<i64>,
    pub last_synced_ms: i64,
    pub last_error: String,
}

#[derive(Debug, Clone, Default)]
pub struct QuotaDashboard {
    pub plugins: Vec<QuotaPluginInfo>,
    pub panels: Vec<QuotaProviderPanel>,
    pub total_available: usize,
    pub total_accounts: usize,
    pub invalid_files: usize,
    pub loaded_at_ms: i64,
}

// ============================================================================
// Built-in Plugin Catalog, Shared State IO & Hot-Plug Lifecycle
// ============================================================================

pub fn builtin_plugin_manifests() -> Vec<QuotaPluginManifest> {
    vec![
        QuotaPluginManifest {
            schema: 1, id: "codex".into(), name: "Codex 额度".into(), provider: "Codex".into(),
            kind: QuotaPluginKind::CodexCli, enabled: true, version: "1.0.0".into(),
            description: "原生直采 Codex CLI 5h/每周额度，支持多账号缓存与离线刷新推算".into(),
        },
        QuotaPluginManifest {
            schema: 1, id: "antigravity".into(), name: "Antigravity 额度".into(), provider: "Antigravity".into(),
            kind: QuotaPluginKind::AntigravityCli, enabled: true, version: "1.0.0".into(),
            description: "原生直采 agy CLI 5h/周限额度，支持多账号状态与周限解封倒计时".into(),
        },
    ]
}

fn manifest_path(quota_dir: &Path, plugin_id: &str) -> PathBuf {
    quota_dir.join(format!("{plugin_id}.quota-plugin.json"))
}

fn state_path(quota_dir: &Path, plugin_id: &str) -> PathBuf {
    quota_dir.join(format!("{plugin_id}.state.json"))
}

fn normalize_account_key(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn email_short(raw: &str) -> String {
    raw.split('@').next().filter(|s| !s.is_empty()).unwrap_or(raw).to_string()
}

fn no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

fn read_regular_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PLUGIN_FILE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| CoreError::Other(format!("插件序列化失败: {e}")))?;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

// Shared lock across resident timer, CLI, and refresh workers. Never hold during network/CLI probes.
fn lock_quota_state(dir: &Path) -> Result<fs::File> {
    fs::create_dir_all(dir)?;
    let file = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join(".quota-state.lock"))?;
    file.lock()?;
    Ok(file)
}

trait NativeState: Default + Serialize + for<'de> Deserialize<'de> {
    const ID: &'static str;
    fn deleted_accounts_mut(&mut self) -> &mut HashMap<String, i64>;
    fn remove_account(&mut self, key: &str, now_ms: i64);
}

fn load_state<S: NativeState>(quota_dir: &Path) -> S {
    fs::read_to_string(state_path(quota_dir, S::ID)).ok().and_then(|raw| serde_json::from_str::<S>(&raw).ok()).unwrap_or_default()
}

fn save_state<S: NativeState>(quota_dir: &Path, state: &S) -> Result<()> {
    atomic_write_json(&state_path(quota_dir, S::ID), state)
}

fn delete_in_state<S: NativeState>(dir: &Path, email_or_id: &str, key: &str, now_ms: i64) -> Result<bool> {
    let mut st = load_state::<S>(dir);
    st.remove_account(key, now_ms);
    save_state(dir, &st)?;
    let _ = weekly::write_mark(dir, S::ID, email_or_id, 0, false, now_ms);
    Ok(true)
}

fn restore_in_state<S: NativeState>(dir: &Path, key: &str) -> Result<bool> {
    let mut st = load_state::<S>(dir);
    let removed = st.deleted_accounts_mut().remove(key).is_some();
    if removed {
        save_state(dir, &st)?;
    }
    Ok(removed)
}

fn manifest_to_info(m: &QuotaPluginManifest, builtin: bool, installed: bool, enabled: bool, panel: Option<&QuotaProviderPanel>) -> QuotaPluginInfo {
    QuotaPluginInfo {
        id: m.id.clone(), name: m.name.clone(), provider: m.provider.clone(), kind: m.kind.clone(),
        version: m.version.clone(), description: m.description.clone(), builtin, installed, enabled,
        account_count: panel.map_or(0, |p| p.total_count),
        available_count: panel.map_or(0, |p| p.available_count),
        last_synced_ms: panel.map_or(0, |p| p.last_synced_ms),
        last_error: panel.map(|p| p.last_error.clone()).unwrap_or_default(),
    }
}

/// Install a built-in quota plugin into `quota_dir` (hot-plug in) and immediately seed its cache.
pub fn install_quota_plugin(quota_dir: &Path, plugin_id: &str) -> Result<QuotaPluginManifest> {
    fs::create_dir_all(quota_dir)?;
    let manifest = builtin_plugin_manifests().into_iter().find(|m| m.id.eq_ignore_ascii_case(plugin_id))
        .ok_or_else(|| CoreError::Other(format!("未知内置额度插件: {plugin_id}")))?;
    atomic_write_json(&manifest_path(quota_dir, &manifest.id), &manifest)?;
    let _guard = lock_quota_state(quota_dir)?;
    match manifest.kind {
        QuotaPluginKind::CodexCli => {
            let mut st = load_codex_state(quota_dir);
            if merge_codex_external_sources_forced(quota_dir, &mut st, true) { let _ = save_codex_state(quota_dir, &st); }
        }
        QuotaPluginKind::AntigravityCli => {
            let mut st = load_antigravity_state(quota_dir);
            if merge_antigravity_external_sources(&mut st) { let _ = save_antigravity_state(quota_dir, &st); }
        }
        QuotaPluginKind::StaticSnapshot => {}
    }
    Ok(manifest)
}

/// Enable or disable an installed quota plugin without losing its cached state.
pub fn set_quota_plugin_enabled(quota_dir: &Path, plugin_id: &str, enabled: bool) -> Result<()> {
    let mp = manifest_path(quota_dir, plugin_id);
    if mp.is_file() {
        let mut m: QuotaPluginManifest = serde_json::from_str(&fs::read_to_string(&mp)?)
            .map_err(|_| CoreError::Other("插件清单格式损坏".into()))?;
        m.enabled = enabled;
        return atomic_write_json(&mp, &m);
    }
    let qp = quota_dir.join(format!("{plugin_id}.quota.json"));
    if qp.is_file() {
        let mut val: Value = serde_json::from_str(&fs::read_to_string(&qp)?)
            .map_err(|_| CoreError::Other("静态额度插件格式损坏".into()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(enabled));
        }
        return atomic_write_json(&qp, &val);
    }
    Err(CoreError::Other("目标额度插件尚未安装".into()))
}

/// Uninstall (unplug) a quota plugin from `quota_dir`.
pub fn uninstall_quota_plugin(quota_dir: &Path, plugin_id: &str, remove_cache: bool) -> Result<()> {
    let _guard = lock_quota_state(quota_dir)?;
    if matches!(plugin_id, "codex" | "antigravity") {
        reset_research::clear_schedule(quota_dir, plugin_id)?;
    }
    for p in [manifest_path(quota_dir, plugin_id), quota_dir.join(format!("{plugin_id}.quota.json"))] {
        if p.exists() { fs::remove_file(&p)?; }
    }
    if remove_cache {
        let sp = state_path(quota_dir, plugin_id);
        if sp.exists() { let _ = fs::remove_file(&sp); }
    }
    Ok(())
}

/// Fast non-blocking load of all installed & catalog quota plugins plus computed panels (<5ms).
pub fn load_quota_dashboard(quota_dir: &Path) -> QuotaDashboard {
    load_quota_dashboard_at(quota_dir, now_epoch_ms())
}

pub fn load_quota_dashboard_at(quota_dir: &Path, now_ms: i64) -> QuotaDashboard {
    let _ = fs::create_dir_all(quota_dir);
    let mut installed_manifests: HashMap<String, QuotaPluginManifest> = HashMap::new();
    let mut static_files: Vec<(String, PathBuf)> = Vec::new();
    let mut invalid_files = 0usize;

    if let Ok(entries) = fs::read_dir(quota_dir) {
        let mut count = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()).map(str::to_string) else { continue };
            if fname.ends_with(".quota-plugin.json") {
                count += 1;
                if count > 64 { break; }
                match read_regular_text(&path).and_then(|raw| serde_json::from_str::<QuotaPluginManifest>(&raw).ok()) {
                    Some(m) if !m.id.trim().is_empty() => { installed_manifests.insert(m.id.to_ascii_lowercase(), m); }
                    _ => invalid_files += 1,
                }
            } else if fname.ends_with(".quota.json") {
                count += 1;
                if count > 64 { break; }
                static_files.push((fname.trim_end_matches(".quota.json").to_string(), path));
            }
        }
    }

    let mut plugins = Vec::new();
    let mut panels = Vec::new();
    let mut push_manifest = |m: &QuotaPluginManifest, builtin: bool| {
        let panel = evaluate_native_panel(quota_dir, m, now_ms);
        plugins.push(manifest_to_info(m, builtin, true, m.enabled, Some(&panel)));
        if m.enabled { panels.push(panel); }
    };

    let mut handled: HashMap<String, bool> = HashMap::new();
    let mut uninstalled = Vec::new();
    for catalog in builtin_plugin_manifests() {
        let key = catalog.id.to_ascii_lowercase();
        handled.insert(key.clone(), true);
        if let Some(m) = installed_manifests.get(&key) {
            push_manifest(m, true);
        } else {
            uninstalled.push(catalog);
        }
    }

    let mut extra: Vec<QuotaPluginManifest> = installed_manifests.into_iter().filter(|(k, _)| !handled.contains_key(k)).map(|(_, v)| v).collect();
    extra.sort_by(|a, b| a.id.cmp(&b.id));
    for m in extra {
        push_manifest(&m, false);
    }
    drop(push_manifest);
    for catalog in uninstalled {
        plugins.push(manifest_to_info(&catalog, true, false, false, None));
    }

    static_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (stem, path) in static_files {
        match parse_static_quota_file(&stem, &path, now_ms) {
            Some((info, panel_opt)) => {
                plugins.push(info);
                if let Some(panel) = panel_opt { panels.push(panel); }
            }
            None => invalid_files += 1,
        }
    }

    match weekly::read_overrides(quota_dir) {
        Ok(overrides) if !overrides.is_empty() => {
            for panel in &mut panels {
                weekly::apply_quota_overrides(panel, &overrides, now_ms);
                if let Some(plugin) = plugins.iter_mut().find(|p| p.id == panel.plugin_id && p.kind == panel.kind) {
                    plugin.available_count = panel.available_count;
                }
            }
        }
        Err(_) => invalid_files += 1,
        _ => {}
    }

    match weekly::read_marks(quota_dir) {
        Ok(marks) if !marks.is_empty() => {
            for panel in &mut panels {
                weekly::apply(panel, &marks, now_ms);
                if let Some(plugin) = plugins.iter_mut().find(|p| p.id == panel.plugin_id && p.kind == panel.kind) {
                    plugin.available_count = panel.available_count;
                }
            }
        }
        Err(_) => invalid_files += 1,
        _ => {}
    }

    QuotaDashboard {
        total_available: panels.iter().map(|p| p.available_count).sum(),
        total_accounts: panels.iter().map(|p| p.total_count).sum(),
        plugins, panels, invalid_files, loaded_at_ms: now_ms,
    }
}

/// Single-provider worker for the resident app without loading unrelated snapshots.
pub fn probe_enabled_quota_plugin(dir: &Path, id: &str) {
    let expected = match id {
        "codex" => QuotaPluginKind::CodexCli,
        "antigravity" => QuotaPluginKind::AntigravityCli,
        _ => return,
    };
    let Some(m) = read_regular_text(&manifest_path(dir, id)).and_then(|raw| serde_json::from_str::<QuotaPluginManifest>(&raw).ok()) else { return };
    if m.enabled && m.id == id && m.kind == expected {
        match expected {
            QuotaPluginKind::CodexCli => refresh_codex_plugin(dir),
            QuotaPluginKind::AntigravityCli => refresh_antigravity_plugin(dir),
            QuotaPluginKind::StaticSnapshot => unreachable!(),
        }
    }
}

/// Actively probe all installed & enabled native plugins concurrently.
pub fn refresh_quota_plugins(quota_dir: &Path) -> QuotaDashboard {
    refresh_quota_plugins_selected(quota_dir, None)
}

/// Actively probe only the specified installed & enabled native plugin IDs (e.g. `["codex"]`).
pub fn refresh_quota_plugins_only(quota_dir: &Path, plugin_ids: &[&str]) -> QuotaDashboard {
    refresh_quota_plugins_selected(quota_dir, Some(plugin_ids))
}

fn refresh_quota_plugins_selected(quota_dir: &Path, only_ids: Option<&[&str]>) -> QuotaDashboard {
    let dash = load_quota_dashboard(quota_dir);
    let active_native: Vec<QuotaPluginKind> = dash.plugins.iter()
        .filter(|p| p.installed && p.enabled && p.kind != QuotaPluginKind::StaticSnapshot && only_ids.is_none_or(|ids| ids.contains(&p.id.as_str())))
        .map(|p| p.kind.clone()).collect();
    if active_native.is_empty() {
        return dash;
    }
    let handles: Vec<_> = active_native.into_iter().map(|kind| {
        let dir = quota_dir.to_path_buf();
        thread::spawn(move || match kind {
            QuotaPluginKind::CodexCli => refresh_codex_plugin(&dir),
            QuotaPluginKind::AntigravityCli => refresh_antigravity_plugin(&dir),
            QuotaPluginKind::StaticSnapshot => {}
        })
    }).collect();
    for h in handles { let _ = h.join(); }
    load_quota_dashboard(quota_dir)
}

/// Remove an account from a native plugin cache, record a tombstone, and clear its manual week mark.
pub fn delete_quota_account(quota_dir: &Path, plugin_id: &str, email_or_id: &str) -> Result<bool> {
    let _guard = lock_quota_state(quota_dir)?;
    let key = normalize_account_key(email_or_id);
    if key.is_empty() { return Ok(false); }
    let now_ms = now_epoch_ms();
    let deleted = match plugin_id.trim().to_ascii_lowercase().as_str() {
        "codex" => delete_in_state::<CodexPluginState>(quota_dir, email_or_id, &key, now_ms),
        "antigravity" => delete_in_state::<AgyPluginState>(quota_dir, email_or_id, &key, now_ms),
        _ => Ok(false),
    }?;
    if deleted {
        let _ = weekly::clear_account_overrides(quota_dir, plugin_id, email_or_id);
    }
    Ok(deleted)
}

/// Clear a deletion tombstone for an account in `codex` or `antigravity` when re-added/imported.
pub fn restore_quota_account(quota_dir: &Path, plugin_id: &str, email_or_id: &str) -> Result<bool> {
    let _guard = lock_quota_state(quota_dir)?;
    let key = normalize_account_key(email_or_id);
    if key.is_empty() { return Ok(false); }
    match plugin_id.trim().to_ascii_lowercase().as_str() {
        "codex" => restore_in_state::<CodexPluginState>(quota_dir, &key),
        "antigravity" => restore_in_state::<AgyPluginState>(quota_dir, &key),
        _ => Ok(false),
    }
}

fn evaluate_native_panel(quota_dir: &Path, manifest: &QuotaPluginManifest, now_ms: i64) -> QuotaProviderPanel {
    let guard = lock_quota_state(quota_dir);
    match manifest.kind {
        QuotaPluginKind::CodexCli => {
            let mut st = load_codex_state(quota_dir);
            if guard.is_ok() && merge_codex_external_sources(quota_dir, &mut st) { let _ = save_codex_state(quota_dir, &st); }
            build_codex_panel(manifest, &st, now_ms)
        }
        QuotaPluginKind::AntigravityCli => {
            let mut st = load_antigravity_state(quota_dir);
            if guard.is_ok() && merge_antigravity_external_sources(&mut st) { let _ = save_antigravity_state(quota_dir, &st); }
            build_antigravity_panel(manifest, &st, now_ms)
        }
        QuotaPluginKind::StaticSnapshot => PanelBuilder::new().finish(
            manifest.id.clone(), manifest.name.clone(), manifest.provider.clone(),
            manifest.kind.clone(), now_ms, 0, String::new(), false,
        ),
    }
}

// ============================================================================
// Shared Card/Window/Panel Building & Sorting
// ============================================================================

fn build_window(raw: f64, reset_ms: i64, now_ms: i64, force_zero: bool, clamp_reset: bool) -> QuotaWindow {
    let clamped = raw.clamp(0.0, 100.0);
    let inferred = !force_zero && reset_ms > 0 && reset_ms <= now_ms;
    let remaining_pct = if force_zero { 0.0 } else if inferred { 100.0 } else { clamped };
    QuotaWindow { remaining_pct, raw_pct: clamped, reset_at_ms: if clamp_reset { reset_ms.max(0) } else { reset_ms }, inferred_reset: inferred, manual_override: false }
}

fn is_sort_quota_limited(card: &QuotaAccountCard) -> bool {
    matches!(card.status, QuotaStatus::Exhausted5h | QuotaStatus::WeekLocked | QuotaStatus::Offline)
        || card.win_5h.as_ref().is_some_and(|w| w.remaining_pct < SORT_LIMITED_5H_PCT)
}

fn reset_order_ms(card: &QuotaAccountCard, now_ms: i64) -> i64 {
    for win in [&card.win_5h, &card.win_1w].into_iter().flatten() {
        if win.reset_at_ms > 0 { return win.reset_at_ms; }
        if win.inferred_reset { return now_ms; }
    }
    i64::MAX
}

fn sort_active_quota_cards(cards: &mut [QuotaAccountCard], now_ms: i64) {
    let pct = |w: &Option<QuotaWindow>| w.as_ref().map_or(0.0, |x| x.remaining_pct);
    cards.sort_by(|a, b| {
        b.is_current.cmp(&a.is_current)
            .then_with(|| is_sort_quota_limited(a).cmp(&is_sort_quota_limited(b)))
            .then_with(|| reset_order_ms(a, now_ms).cmp(&reset_order_ms(b, now_ms)))
            .then_with(|| pct(&b.win_1w).total_cmp(&pct(&a.win_1w)))
            .then_with(|| pct(&b.win_5h).total_cmp(&pct(&a.win_5h)))
            .then_with(|| a.email.cmp(&b.email))
    });
}

fn sort_limited_quota_cards(cards: &mut [QuotaAccountCard]) {
    cards.sort_by_key(|c| {
        let rst = c.week_unlock_ms().unwrap_or(i64::MAX);
        if rst > 0 { rst } else { i64::MAX }
    });
}

struct PanelBuilder {
    active: Vec<QuotaAccountCard>,
    limited: Vec<QuotaAccountCard>,
    sum_5h: f64, cnt_5h: usize,
    sum_1w: f64, cnt_1w: usize,
    earliest_unlock: Option<i64>,
}

impl PanelBuilder {
    fn new() -> Self {
        Self { active: Vec::new(), limited: Vec::new(), sum_5h: 0.0, cnt_5h: 0, sum_1w: 0.0, cnt_1w: 0, earliest_unlock: None }
    }

    fn push(&mut self, card: QuotaAccountCard, now_ms: i64, track_stats: bool) {
        if track_stats {
            if let Some(ref w5) = card.win_5h { self.sum_5h += w5.remaining_pct; self.cnt_5h += 1; }
            if let Some(ref w1) = card.win_1w { self.sum_1w += w1.remaining_pct; self.cnt_1w += 1; }
        }
        if card.status == QuotaStatus::WeekLocked && !card.is_current {
            if track_stats {
                let rst = card.win_1w.as_ref().map_or(0, |w| w.reset_at_ms);
                if rst > now_ms {
                    self.earliest_unlock = Some(self.earliest_unlock.map_or(rst, |cur| cur.min(rst)));
                }
            }
            self.limited.push(card);
        } else {
            self.active.push(card);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(mut self, plugin_id: String, name: String, provider: String, kind: QuotaPluginKind, now_ms: i64, last_synced_ms: i64, last_error: String, with_avg: bool) -> QuotaProviderPanel {
        sort_active_quota_cards(&mut self.active, now_ms);
        sort_limited_quota_cards(&mut self.limited);
        let available_count = self.active.iter().filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low)).count();
        let total_count = self.active.len() + self.limited.len();
        let recommended = weekly::recommend(&self.active, &kind);
        QuotaProviderPanel {
            plugin_id, name, provider, kind, available_count, total_count, recommended,
            avg_5h_pct: (with_avg && self.cnt_5h > 0).then(|| (self.sum_5h / self.cnt_5h as f64).round()),
            avg_1w_pct: (with_avg && self.cnt_1w > 0).then(|| (self.sum_1w / self.cnt_1w as f64).round()),
            active_accounts: self.active, limited_accounts: self.limited,
            earliest_unlock_ms: self.earliest_unlock, last_synced_ms, last_error,
        }
    }
}

// ============================================================================
// Plugin 1: Native Codex Quota Plugin (`codex app-server --stdio`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CodexStoredAccount {
    id: String,
    alias: String,
    plan: String,
    at: i64,
    h: Option<f64>,
    w: Option<f64>,
    hr: Option<i64>,
    wr: Option<i64>,
    off: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CodexResetBackup {
    reset_id: String,
    propagated_at_ms: i64,
    prev_manual_until_ms: Option<i64>,
    prev_at: i64,
    prev_h: Option<f64>,
    prev_w: Option<f64>,
    prev_hr: Option<i64>,
    prev_wr: Option<i64>,
    prev_off: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CodexPluginState {
    accounts: Vec<CodexStoredAccount>,
    last_checked_ms: i64,
    last_error: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    deleted_accounts: HashMap<String, i64>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    reset_backups: HashMap<String, CodexResetBackup>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reset_history: Vec<ResetAnnouncement>,
}

impl NativeState for CodexPluginState {
    const ID: &'static str = "codex";
    fn deleted_accounts_mut(&mut self) -> &mut HashMap<String, i64> { &mut self.deleted_accounts }
    fn remove_account(&mut self, key: &str, now_ms: i64) {
        let mut tombstones = vec![key.to_string()];
        self.accounts.retain(|a| {
            let hit = a.alias.eq_ignore_ascii_case(key) || a.id.eq_ignore_ascii_case(key);
            if hit {
                for raw in [&a.alias, &a.id] {
                    let k = normalize_account_key(raw);
                    if !k.is_empty() { tombstones.push(k); }
                }
            }
            !hit
        });
        for t in tombstones {
            self.reset_backups.remove(&t);
            self.deleted_accounts.insert(t, now_ms);
        }
    }
}

fn load_codex_state(quota_dir: &Path) -> CodexPluginState { load_state(quota_dir) }
fn save_codex_state(quota_dir: &Path, state: &CodexPluginState) -> Result<()> { save_state(quota_dir, state) }

const CODEX_EXT_RESCAN_TTL_MS: i64 = 30 * 60_000;

#[derive(Default)]
struct CodexExtScanCache {
    root: Option<PathBuf>,
    last_full_scan_ms: Option<i64>,
    discovered: Vec<PathBuf>,
    applied_mtimes: HashMap<PathBuf, Vec<(PathBuf, Option<i64>)>>,
}

impl CodexExtScanCache {
    fn candidates_for(&mut self, root: &Path, now_ms: i64, force_rescan: bool) -> (Vec<PathBuf>, bool) {
        let root_changed = self.root.as_deref() != Some(root);
        let expired = self.last_full_scan_ms.is_none_or(|t| now_ms < t || now_ms.saturating_sub(t) >= CODEX_EXT_RESCAN_TTL_MS);
        let rescanned = force_rescan || root_changed || expired;
        if rescanned {
            let mut found = Vec::new();
            collect_named_files(root, "codex-monitor-state.json", 3, &mut found);
            self.root = Some(root.to_path_buf());
            self.last_full_scan_ms = Some(now_ms);
            self.discovered = found;
        }
        (self.discovered.clone(), rescanned)
    }

    fn needs_merge(&self, quota_dir: &Path, sig: &[(PathBuf, Option<i64>)], force: bool, state_empty: bool) -> bool {
        force || state_empty || self.applied_mtimes.get(quota_dir).map(Vec::as_slice) != Some(sig)
    }

    fn record_merged(&mut self, quota_dir: &Path, sig: Vec<(PathBuf, Option<i64>)>) {
        if self.applied_mtimes.len() > 32 && !self.applied_mtimes.contains_key(quota_dir) {
            self.applied_mtimes.clear();
        }
        self.applied_mtimes.insert(quota_dir.to_path_buf(), sig);
    }
}

fn codex_ext_scan_cache() -> &'static Mutex<CodexExtScanCache> {
    static CACHE: OnceLock<Mutex<CodexExtScanCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(CodexExtScanCache::default()))
}

fn merge_codex_external_sources(quota_dir: &Path, state: &mut CodexPluginState) -> bool {
    merge_codex_external_sources_forced(quota_dir, state, false)
}

fn merge_codex_external_sources_forced(quota_dir: &Path, state: &mut CodexPluginState, force: bool) -> bool {
    let Ok(profile) = std::env::var("USERPROFILE") else { return false };
    let root = PathBuf::from(profile).join("Documents").join("Codex");
    let mut cache = codex_ext_scan_cache().lock().unwrap_or_else(|e| e.into_inner());
    merge_codex_external_sources_with_cache(&root, quota_dir, state, &mut cache, now_epoch_ms(), force)
}

fn merge_codex_external_sources_with_cache(
    root: &Path,
    quota_dir: &Path,
    state: &mut CodexPluginState,
    cache: &mut CodexExtScanCache,
    now_ms: i64,
    force: bool,
) -> bool {
    let (mut candidates, _) = cache.candidates_for(root, now_ms, force);
    let mut mtimes: Vec<(PathBuf, Option<i64>)> = candidates.drain(..).map(|p| {
        let mt = file_mtime_ms(&p);
        (p, mt)
    }).filter(|(_, mt)| mt.is_some()).collect();
    mtimes.sort_by_key(|(_, mt)| std::cmp::Reverse(mt.unwrap_or(0)));
    mtimes.truncate(2);
    if !cache.needs_merge(quota_dir, &mtimes, force, state.accounts.is_empty()) {
        return false;
    }
    let mut changed = false;
    for (path, _) in &mtimes {
        let Some(arr) = fs::read_to_string(path).ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("accounts").and_then(|a| a.as_array()).cloned())
        else { continue };
        for item in arr {
            let alias = item.get("alias").and_then(|v| v.as_str()).unwrap_or("").trim();
            if alias.is_empty() { continue; }
            let incoming = CodexStoredAccount {
                id: item.get("id").and_then(|v| v.as_str()).unwrap_or(alias).to_string(),
                alias: alias.to_string(),
                plan: item.get("plan").and_then(|v| v.as_str()).unwrap_or("Plus").to_string(),
                at: item.get("at").and_then(|v| v.as_i64()).unwrap_or(0),
                h: item.get("h").and_then(|v| v.as_f64()),
                w: item.get("w").and_then(|v| v.as_f64()),
                hr: item.get("hr").and_then(|v| v.as_i64()),
                wr: item.get("wr").and_then(|v| v.as_i64()),
                off: item.get("off").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            };
            let key = normalize_account_key(&incoming.alias);
            if state.deleted_accounts.contains_key(&key)
                || state.deleted_accounts.contains_key(&normalize_account_key(&incoming.id))
                || state.reset_backups.get(&key).is_some_and(|b| incoming.at <= b.propagated_at_ms)
            {
                continue;
            }
            if let Some(existing) = state.accounts.iter_mut().find(|a| a.alias.eq_ignore_ascii_case(&key)) {
                if incoming.at > existing.at { *existing = incoming; state.reset_backups.remove(&key); changed = true; }
            } else {
                state.accounts.push(incoming);
                state.reset_backups.remove(&key);
                changed = true;
            }
        }
    }
    if changed {
        state.accounts.sort_by(|a, b| b.at.cmp(&a.at));
        if state.last_checked_ms == 0 { state.last_checked_ms = state.accounts.iter().map(|a| a.at).max().unwrap_or(0); }
    }
    cache.record_merged(quota_dir, mtimes);
    changed
}

fn collect_named_files(dir: &Path, filename: &str, max_depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() { continue; }
        let p = entry.path();
        if ft.is_file() {
            if entry.file_name().to_str().is_some_and(|n| n.eq_ignore_ascii_case(filename)) {
                out.push(p);
            }
        } else if max_depth > 0 && ft.is_dir() {
            collect_named_files(&p, filename, max_depth - 1, out);
        }
    }
}

fn find_codex_binary() -> Option<PathBuf> {
    if let Some(p) = find_in_path(&["codex.exe", "codex.cmd", "codex"]) { return Some(p); }
    let local = std::env::var("LOCALAPPDATA").ok().map(|l| PathBuf::from(l).join("Programs").join("OpenAI").join("Codex").join("bin").join("codex.exe"));
    let npm = std::env::var("APPDATA").ok().map(|a| PathBuf::from(a).join("npm").join("codex.cmd"));
    [local, npm].into_iter().flatten().find(|p| p.is_file())
}

fn probe_codex_live() -> std::result::Result<CodexStoredAccount, String> {
    match probe_codex_live_once() {
        Ok(acc) => Ok(acc),
        Err(first_err) => {
            if codex_auth_mtime_ms().is_some() {
                thread::sleep(Duration::from_millis(300));
                if let Ok(acc) = probe_codex_live_once() { return Ok(acc); }
            }
            Err(first_err)
        }
    }
}

fn probe_codex_live_once() -> std::result::Result<CodexStoredAccount, String> {
    let exe = find_codex_binary().ok_or_else(|| "未找到 Codex CLI，仅显示本地缓存".to_string())?;
    let mut cmd = Command::new(&exe);
    cmd.args(["app-server", "--stdio"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    no_window(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("启动 Codex CLI 失败: {e}"))?;
    let mut stdin = child.stdin.take().ok_or_else(|| "无法打开 Codex stdin".to_string())?;
    let stdout = child.stdout.take().ok_or_else(|| "无法打开 Codex stdout".to_string())?;

    let done = Arc::new(AtomicBool::new(false));
    let done_wd = Arc::clone(&done);
    let pid = child.id();
    thread::spawn(move || {
        let start = Instant::now();
        while !done_wd.load(Ordering::Relaxed) {
            if start.elapsed() >= Duration::from_secs(CLI_TIMEOUT_SECS) {
                #[cfg(windows)]
                {
                    let mut k = Command::new("taskkill");
                    k.args(["/PID", &pid.to_string(), "/F", "/T"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                    no_window(&mut k);
                    let _ = k.status();
                }
                #[cfg(not(windows))]
                let _ = pid;
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
    });

    let mut reader = BufReader::new(stdout);
    let res = (|| -> std::result::Result<CodexStoredAccount, String> {
        let mut next_id = 1u64;
        fn rpc(
            stdin: &mut std::process::ChildStdin,
            reader: &mut BufReader<std::process::ChildStdout>,
            next_id: &mut u64,
            method: &str,
            params: Value,
        ) -> std::result::Result<Value, String> {
            let id = *next_id;
            *next_id += 1;
            let req = serde_json::json!({ "id": id, "method": method, "params": params });
            writeln!(stdin, "{req}").map_err(|e| format!("Codex 通信写入失败: {e}"))?;
            stdin.flush().map_err(|e| format!("Codex 通信刷新失败: {e}"))?;
            let mut line = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).map_err(|e| format!("Codex 响应读取失败: {e}"))? == 0 {
                    return Err("Codex 未响应或已超时".into());
                }
                let Ok(v) = serde_json::from_str::<Value>(line.trim()) else { continue };
                if v.get("id").and_then(|x| x.as_u64()) != Some(id) || v.get("method").is_some() { continue; }
                if v.get("error").is_some() { return Err("Codex 额度查询失败，请检查登录或网络".into()); }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        }

        let _ = rpc(&mut stdin, &mut reader, &mut next_id, "initialize", serde_json::json!({"clientInfo": {"name": "rustclip_codex_quota", "version": "1.0.0"}}))?;
        let _ = writeln!(stdin, r#"{{"method":"initialized"}}"#);
        let _ = stdin.flush();

        let acct_res = match rpc(&mut stdin, &mut reader, &mut next_id, "account/read", serde_json::json!({"refreshToken": false})) {
            Ok(res) if res.get("account").is_some_and(|v| !v.is_null()) => res,
            _ => rpc(&mut stdin, &mut reader, &mut next_id, "account/read", serde_json::json!({"refreshToken": true}))?,
        };
        let acct = acct_res.get("account").filter(|v| !v.is_null()).ok_or_else(|| "Codex 当前未登录".to_string())?;
        let email = acct.get("email").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
        if email.is_empty() || !email.contains('@') { return Err("当前登录方式无 ChatGPT 账号邮箱".into()); }
        let plan_acct = acct.get("planType").and_then(|v| v.as_str()).unwrap_or("");

        let limits = rpc(&mut stdin, &mut reader, &mut next_id, "account/rateLimits/read", serde_json::json!({}))?;
        let now_ms = now_epoch_ms();
        let rl = limits.get("rateLimitsByLimitId").and_then(|m| m.get("codex")).or_else(|| limits.get("rateLimits")).unwrap_or(&Value::Null);
        if rl.get("limitId").and_then(|v| v.as_str()).is_some_and(|lid| lid != "codex") {
            return Err("未返回 Codex 额度数据".into());
        }

        let (mut h, mut w, mut hr, mut wr) = (None, None, None, None);
        for side in ["primary", "secondary"] {
            let Some(b) = rl.get(side) else { continue };
            let mins = b.get("windowDurationMins").and_then(|v| v.as_i64()).unwrap_or(0);
            let Some(used) = b.get("usedPercent").and_then(|v| v.as_f64()).filter(|u| u.is_finite() && (0.0..=100.0).contains(u)) else { continue };
            let rem = ((100.0 - used) * 100.0).round() / 100.0;
            let reset_ms = b.get("resetsAt").and_then(|v| v.as_f64())
                .filter(|&r| (946_684_800.0..4_102_444_800.0).contains(&r)).map(|r| (r * 1000.0).round() as i64);
            match mins {
                300 => { h = Some(rem); hr = reset_ms; }
                10080 => { w = Some(rem); wr = reset_ms; }
                _ => {}
            }
        }
        if h.is_none() && w.is_none() { return Err("当前账号未返回 5h 或每周额度".into()); }
        let plan_raw = rl.get("planType").and_then(|v| v.as_str()).filter(|s| !s.is_empty())
            .unwrap_or(if plan_acct.is_empty() { "Plus" } else { plan_acct });
        Ok(CodexStoredAccount { id: email.to_ascii_lowercase(), alias: email.to_string(), plan: title_case_short(plan_raw), at: now_ms, h, w, hr, wr, off: String::new() })
    })();

    done.store(true, Ordering::Relaxed);
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    res
}

fn apply_codex_probe_result(state: &mut CodexPluginState, result: std::result::Result<CodexStoredAccount, String>, now_ms: i64, auth_mtime_ms: Option<i64>) {
    match result {
        Ok(live) => {
            let (live_key, live_id) = (normalize_account_key(&live.alias), normalize_account_key(&live.id));
            if let Some(del_ms) = state.deleted_accounts.get(&live_key).or_else(|| state.deleted_accounts.get(&live_id)).copied() {
                if auth_mtime_ms.is_some_and(|m| m > del_ms) {
                    state.deleted_accounts.remove(&live_key);
                    state.deleted_accounts.remove(&live_id);
                } else {
                    state.last_checked_ms = now_ms;
                    state.last_error.clear();
                    return;
                }
            }
            for acc in &mut state.accounts {
                if !acc.alias.eq_ignore_ascii_case(&live_key) && acc.off.is_empty() { acc.off = "已切换账号".into(); }
            }
            if let Some(existing) = state.accounts.iter_mut().find(|a| a.alias.eq_ignore_ascii_case(&live_key)) {
                *existing = live;
            } else {
                state.accounts.push(live);
            }
            state.accounts.sort_by(|a, b| b.at.cmp(&a.at));
            state.reset_backups.remove(&live_key);
            state.last_checked_ms = now_ms;
            state.last_error.clear();
        }
        Err(err) => state.last_error = err, // Preserve last_checked_ms on failed probe.
    }
}

fn refresh_codex_plugin(quota_dir: &Path) {
    let auth_at_start = codex_auth_mtime_ms();
    let res = probe_codex_live();
    let now_ms = now_epoch_ms();
    let Ok(_guard) = lock_quota_state(quota_dir) else { return };
    let auth_mtime_ms = codex_auth_mtime_ms();
    if auth_at_start != auth_mtime_ms { return; } // Auth changed mid-probe; watcher queues a fresh read.
    let mut state = load_codex_state(quota_dir);
    if state.last_checked_ms > now_ms { return; }
    let _ = merge_codex_external_sources(quota_dir, &mut state);
    apply_codex_probe_result(&mut state, res, now_ms, auth_mtime_ms);
    let _ = save_codex_state(quota_dir, &state);
}

fn build_codex_panel(manifest: &QuotaPluginManifest, state: &CodexPluginState, now_ms: i64) -> QuotaProviderPanel {
    let mut pb = PanelBuilder::new();
    let current_key = state.accounts.iter().filter(|a| a.off.is_empty()).max_by_key(|a| a.at).map(|a| a.alias.to_ascii_lowercase());
    for acc in &state.accounts {
        let is_current = current_key.as_deref().is_some_and(|k| acc.alias.eq_ignore_ascii_case(k));
        let win_1w = acc.w.map(|raw| build_window(raw, acc.wr.unwrap_or(0), now_ms, false, false));
        let week_locked = win_1w.as_ref().is_some_and(|w| w.remaining_pct <= EXHAUSTED_PCT && (w.reset_at_ms == 0 || w.reset_at_ms > now_ms));
        let win_5h = acc.h.map(|raw| build_window(raw, acc.hr.unwrap_or(0), now_ms, week_locked, false));
        let (eff_5h, eff_1w) = (win_5h.as_ref().map_or(100.0, |w| w.remaining_pct), win_1w.as_ref().map_or(100.0, |w| w.remaining_pct));
        let status = if week_locked { QuotaStatus::WeekLocked }
            else if eff_5h <= EXHAUSTED_PCT { QuotaStatus::Exhausted5h }
            else if eff_5h < 25.0 || eff_1w < 20.0 { QuotaStatus::Low }
            else { QuotaStatus::Ready };
        let status_note = if is_current {
            String::new()
        } else if acc.off.starts_with("全局Reset推算") {
            acc.off.clone()
        } else if let Some(ref w5) = win_5h && w5.inferred_reset {
            format!("离线推算 · 上次 {:.0}%", w5.raw_pct)
        } else {
            "离线缓存".into()
        };
        pb.push(QuotaAccountCard {
            manual_until_ms: None, id: acc.id.clone(), email: acc.alias.clone(), display_name: email_short(&acc.alias),
            plan: acc.plan.clone(), is_current, is_online: is_current, status, updated_at_ms: acc.at, win_5h, win_1w, status_note,
        }, now_ms, true);
    }
    pb.finish(manifest.id.clone(), manifest.name.clone(), manifest.provider.clone(), manifest.kind.clone(), now_ms, state.last_checked_ms, state.last_error.clone(), true)
}

// ============================================================================
// Plugin 2: Native Antigravity Quota Plugin (`agy usage --json`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct AgyStoredAccount {
    email: String,
    alias: String,
    plan: String,
    last_seen_ms: i64,
    h5_pct: Option<f64>,
    h5_reset_ms: i64,
    wk_pct: Option<f64>,
    wk_reset_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct AgyResetBackup {
    reset_id: String,
    propagated_at_ms: i64,
    prev_manual_until_ms: Option<i64>,
    prev_last_seen_ms: i64,
    prev_h5_pct: Option<f64>,
    prev_h5_reset_ms: i64,
    prev_wk_pct: Option<f64>,
    prev_wk_reset_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct AgyPluginState {
    current: String,
    accounts: Vec<AgyStoredAccount>,
    last_checked_ms: i64,
    last_error: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    deleted_accounts: HashMap<String, i64>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    reset_backups: HashMap<String, AgyResetBackup>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reset_history: Vec<ResetAnnouncement>,
}

impl NativeState for AgyPluginState {
    const ID: &'static str = "antigravity";
    fn deleted_accounts_mut(&mut self) -> &mut HashMap<String, i64> { &mut self.deleted_accounts }
    fn remove_account(&mut self, key: &str, now_ms: i64) {
        self.accounts.retain(|a| !a.email.eq_ignore_ascii_case(key));
        if self.current.eq_ignore_ascii_case(key) { self.current.clear(); }
        self.reset_backups.remove(key);
        self.deleted_accounts.insert(key.to_string(), now_ms);
    }
}

fn load_antigravity_state(quota_dir: &Path) -> AgyPluginState { load_state(quota_dir) }
fn save_antigravity_state(quota_dir: &Path, state: &AgyPluginState) -> Result<()> { save_state(quota_dir, state) }

fn merge_antigravity_external_sources(state: &mut AgyPluginState) -> bool {
    let Some(qm_state) = quota_matrix_state_path().filter(|p| p.is_file()) else { return false };
    let Some(val) = fs::read_to_string(&qm_state).ok().and_then(|raw| serde_json::from_str::<Value>(&raw).ok()) else { return false };
    let mut changed = false;
    let ext_last_poll_ms = val.get("last_poll").and_then(|v| v.as_f64()).map(|s| (s * 1000.0).round() as i64).unwrap_or(0);
    if let Some(cur) = val.get("current").and_then(|v| v.as_str()) {
        let cur_key = normalize_account_key(cur);
        if !cur.trim().is_empty() && !state.deleted_accounts.contains_key(&cur_key) && ext_last_poll_ms >= state.last_checked_ms && state.current != cur {
            state.current = cur.trim().to_string();
            changed = true;
        }
    }
    if let Some(accs) = val.get("accounts").and_then(|v| v.as_object()) {
        for (email, acct) in accs {
            let Some(parsed) = parse_quota_matrix_account(email, acct) else { continue };
            let key = normalize_account_key(&parsed.email);
            if state.deleted_accounts.contains_key(&key) { continue; }
            if let Some(existing) = state.accounts.iter_mut().find(|a| a.email.eq_ignore_ascii_case(&key)) {
                if parsed.last_seen_ms > existing.last_seen_ms && state.reset_backups.get(&key).is_none_or(|b| parsed.last_seen_ms > b.propagated_at_ms) {
                    state.reset_backups.remove(&key);
                    *existing = parsed;
                    changed = true;
                }
            } else {
                state.accounts.push(parsed);
                changed = true;
            }
        }
    }
    if ext_last_poll_ms > state.last_checked_ms { state.last_checked_ms = ext_last_poll_ms; changed = true; }
    changed
}

fn parse_quota_matrix_account(email: &str, acct: &Value) -> Option<AgyStoredAccount> {
    let clean_email = email.trim();
    if clean_email.is_empty() { return None; }
    let to_rst_ms = |v: &Value| v.get("reset").and_then(|x| x.as_f64()).map(|s| if s > 86_400.0 { (s * 1000.0).round() as i64 } else { 0 }).unwrap_or(0);
    let (mut best_5h, mut best_wk_fam): (Option<(f64, i64)>, Option<(f64, i64)>) = (None, None);
    if let Some(fams) = acct.get("families").and_then(|v| v.as_object()) {
        for fv in fams.values() {
            let frac = fv.get("fraction").and_then(|v| v.as_f64()).unwrap_or(1.0).clamp(0.0, 1.0);
            let slot = if fv.get("window").and_then(|v| v.as_str()).unwrap_or("5h") == "weekly" { &mut best_wk_fam } else { &mut best_5h };
            if slot.is_none_or(|(f, _)| frac < f - 1e-6) { *slot = Some((frac, to_rst_ms(fv))); }
        }
    }
    let wk = acct.get("weekly_info").and_then(|w| Some((w.get("fraction")?.as_f64()?.clamp(0.0, 1.0), to_rst_ms(w)))).or(best_wk_fam);
    let pct = |x: Option<(f64, i64)>| x.map(|(f, _)| (f * 1000.0).round() / 10.0);
    Some(AgyStoredAccount {
        email: clean_email.to_string(),
        alias: acct.get("alias").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        plan: acct.get("plan").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        last_seen_ms: acct.get("last_seen").and_then(|v| v.as_f64()).map(|s| (s * 1000.0).round() as i64).unwrap_or(0),
        h5_pct: pct(best_5h), h5_reset_ms: best_5h.map_or(0, |(_, r)| r),
        wk_pct: pct(wk), wk_reset_ms: wk.map_or(0, |(_, r)| r),
    })
}

fn find_agy_binary() -> Option<PathBuf> {
    find_in_path(&["agy.exe", "agy"]).or_else(|| {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        let cand = PathBuf::from(local).join("agy").join("bin").join("agy.exe");
        cand.is_file().then_some(cand)
    })
}

fn run_cmd_capture_timeout(bin: &Path, args: &[&str], timeout_secs: u64) -> std::result::Result<(bool, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args).env("QUOTA_MATRIX_AGY_PROBE", "1").env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    no_window(&mut cmd);
    let mut child = cmd.spawn().map_err(|e| format!("启动 {} 失败: {e}", bin.display()))?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = pipe { let _ = r.read_to_string(&mut s); }
        s
    });
    let t_out = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let t_err = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn Read + Send>));
    let start = Instant::now();
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) if start.elapsed() >= Duration::from_secs(timeout_secs) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("命令执行超时".into());
            }
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(e) => return Err(format!("等待进程失败: {e}")),
        }
    };
    let (out, err) = (t_out.join().unwrap_or_default(), t_err.join().unwrap_or_default());
    Ok((ok, if out.trim().is_empty() { err } else { out }))
}

fn probe_antigravity_live() -> std::result::Result<AgyStoredAccount, String> {
    let bin = find_agy_binary().ok_or_else(|| "未找到 agy CLI，仅显示本地缓存".to_string())?;
    let (ok, raw) = run_cmd_capture_timeout(&bin, &["usage", "--json"], CLI_TIMEOUT_SECS)?;
    let json_val = extract_json_object(raw.trim())
        .ok_or_else(|| if !ok { "agy usage 返回异常，请检查登录状态" } else { "agy usage 输出非合法 JSON" }.to_string())?;
    let now_ms = now_epoch_ms();
    let data = json_val.get("command").and_then(|c| c.get("data")).or_else(|| json_val.get("data")).unwrap_or(&json_val);
    let mut email = data.get("account").and_then(|a| a.get("email")).and_then(|v| v.as_str()).map(str::trim).unwrap_or("").to_string();
    let plan = data.get("account").and_then(|a| a.get("tier").or_else(|| a.get("plan")))
        .or_else(|| data.get("tier")).and_then(|v| v.as_str()).map(str::trim).unwrap_or("").to_string();
    if email.is_empty()
        && let Ok((true, login_out)) = run_cmd_capture_timeout(&bin, &["login", "--status"], 6)
        && let Some(found) = extract_first_email(&login_out)
    {
        email = found;
    }
    if email.is_empty() { return Err("当前未登录 Antigravity 账号".into()); }

    let groups = data.get("groups").or_else(|| data.get("windows")).and_then(|v| v.as_array()).ok_or_else(|| "agy usage 未返回配额分组".to_string())?;
    let group = groups.iter().find(|g| {
        let n = ["name", "displayName", "groupId"].iter().find_map(|k| g.get(*k).and_then(|v| v.as_str())).unwrap_or("").to_ascii_lowercase();
        n.contains("gemini") || n.contains("orchestrator")
    }).or_else(|| groups.first()).ok_or_else(|| "agy usage 未包含 Gemini 配额组".to_string())?;

    let (mut h5, mut wk): (Option<(f64, i64)>, Option<(f64, i64)>) = (None, None);
    if let Some(buckets) = group.get("buckets").and_then(|v| v.as_array()) {
        for b in buckets {
            let win_raw = ["window", "window_type", "id", "bucketId", "name"].iter().find_map(|k| b.get(*k).and_then(|v| v.as_str())).unwrap_or("").to_ascii_lowercase();
            let frac = b.get("remaining_fraction").or_else(|| b.get("remainingFraction")).and_then(|v| v.as_f64()).unwrap_or(0.0).clamp(0.0, 1.0);
            let rst_ms = b.get("reset_time").or_else(|| b.get("resetTime")).and_then(|v| v.as_str()).and_then(parse_rfc3339_to_epoch_ms).unwrap_or(0);
            let is_week = win_raw.contains("week") || win_raw == "1w" || win_raw.contains("7d") || (rst_ms > now_ms && rst_ms - now_ms > 86_400_000);
            let slot = if is_week { &mut wk } else { &mut h5 };
            if slot.is_none() { *slot = Some(((frac * 1000.0).round() / 10.0, rst_ms)); }
        }
    }
    if h5.is_none() && wk.is_none() { return Err("agy usage 未返回 5h/周限桶".into()); }
    Ok(AgyStoredAccount {
        email, alias: String::new(), plan, last_seen_ms: now_ms,
        h5_pct: h5.map(|x| x.0), h5_reset_ms: h5.map_or(0, |x| x.1),
        wk_pct: wk.map(|x| x.0), wk_reset_ms: wk.map_or(0, |x| x.1),
    })
}

fn apply_antigravity_probe_result(state: &mut AgyPluginState, result: std::result::Result<AgyStoredAccount, String>, now_ms: i64) {
    match result {
        Ok(live) => {
            let key = normalize_account_key(&live.email);
            if state.deleted_accounts.contains_key(&key) {
                state.last_checked_ms = now_ms;
                state.last_error.clear();
                return;
            }
            state.current = live.email.clone();
            if let Some(existing) = state.accounts.iter_mut().find(|a| a.email.eq_ignore_ascii_case(&key)) {
                let (saved_alias, saved_plan) = (std::mem::take(&mut existing.alias), std::mem::take(&mut existing.plan));
                *existing = live;
                if existing.alias.is_empty() { existing.alias = saved_alias; }
                if existing.plan.is_empty() { existing.plan = saved_plan; }
            } else {
                state.accounts.push(live);
            }
            state.reset_backups.remove(&key);
            state.last_checked_ms = now_ms;
            state.last_error.clear();
        }
        Err(err) => state.last_error = err, // Preserve last_checked_ms on failed probe.
    }
}

fn refresh_antigravity_plugin(quota_dir: &Path) {
    let res = probe_antigravity_live();
    let now_ms = now_epoch_ms();
    let Ok(_guard) = lock_quota_state(quota_dir) else { return };
    let mut state = load_antigravity_state(quota_dir);
    let _ = merge_antigravity_external_sources(&mut state);
    apply_antigravity_probe_result(&mut state, res, now_ms);
    let _ = save_antigravity_state(quota_dir, &state);
}

fn build_antigravity_panel(manifest: &QuotaPluginManifest, state: &AgyPluginState, now_ms: i64) -> QuotaProviderPanel {
    let mut pb = PanelBuilder::new();
    for acc in &state.accounts {
        let is_current = !state.current.is_empty() && state.current.eq_ignore_ascii_case(&acc.email);
        let display_name = if !acc.alias.trim().is_empty() { acc.alias.trim().to_string() } else { email_short(&acc.email) };
        let win_1w = acc.wk_pct.map(|raw| build_window(raw, acc.wk_reset_ms, now_ms, false, false));
        let week_locked = win_1w.as_ref().is_some_and(|w| w.remaining_pct <= WEEKLY_LOCK_PCT && (w.reset_at_ms == 0 || w.reset_at_ms > now_ms));
        let win_5h = if week_locked { None } else { acc.h5_pct.map(|raw| build_window(raw, acc.h5_reset_ms, now_ms, false, true)) };
        let eff_primary = win_5h.as_ref().or(win_1w.as_ref()).map_or(0.0, |w| w.remaining_pct);
        let status = if week_locked { QuotaStatus::WeekLocked }
            else if eff_primary <= EXHAUSTED_PCT { QuotaStatus::Exhausted5h }
            else if eff_primary < 25.0 { QuotaStatus::Low }
            else { QuotaStatus::Ready };
        let status_note = if is_current {
            String::new()
        } else if state.reset_backups.contains_key(&normalize_account_key(&acc.email)) {
            "全局Reset推算".into()
        } else if acc.last_seen_ms > 0 && now_ms > acc.last_seen_ms {
            let age_h = (now_ms - acc.last_seen_ms) / 3_600_000;
            if age_h >= 24 { format!("{}d前同步", age_h / 24) } else if age_h >= 1 { format!("{age_h}h前同步") } else { String::new() }
        } else {
            String::new()
        };
        pb.push(QuotaAccountCard {
            manual_until_ms: None, id: acc.email.to_ascii_lowercase(), email: acc.email.clone(), display_name,
            plan: simplify_agy_plan(&acc.plan), is_current, is_online: is_current, status, updated_at_ms: acc.last_seen_ms, win_5h, win_1w, status_note,
        }, now_ms, true);
    }
    pb.finish(manifest.id.clone(), manifest.name.clone(), manifest.provider.clone(), manifest.kind.clone(), now_ms, state.last_checked_ms, state.last_error.clone(), true)
}

fn simplify_agy_plan(plan: &str) -> String {
    let low = plan.to_ascii_lowercase();
    for (needle, label) in [("ultra", "Ultra"), ("pro", "Pro"), ("free", "Free")] {
        if low.contains(needle) { return label.into(); }
    }
    plan.trim().chars().take(16).collect()
}

// ============================================================================
// Backward-Compatible Static `*.quota.json` Reader
// ============================================================================

#[derive(Deserialize)]
struct StaticQuotaFile {
    provider: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    accounts: Vec<StaticQuotaRow>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StaticQuotaRow {
    alias: String,
    remaining: Option<f64>,
    remaining_5h: Option<f64>,
    remaining_1w: Option<f64>,
    updated: String,
    window: String,
    reset: String,
    plan: String,
    is_current: bool,
}

fn parse_static_quota_file(stem: &str, path: &Path, now_ms: i64) -> Option<(QuotaPluginInfo, Option<QuotaProviderPanel>)> {
    let file: StaticQuotaFile = serde_json::from_str(&read_regular_text(path)?).ok()?;
    let provider = file.provider.trim();
    if provider.is_empty() || provider.len() > 48 { return None; }
    let mut pb = PanelBuilder::new();
    for r in file.accounts {
        let alias = r.alias.trim();
        if alias.is_empty() || alias.len() > 96 { return None; }
        let (mut w5, mut w1) = (r.remaining_5h, r.remaining_1w);
        if let Some(rem) = r.remaining {
            if !(0.0..=100.0).contains(&rem) { return None; }
            if r.window.to_ascii_lowercase().contains('w') || r.window.contains('周') { w1 = w1.or(Some(rem)); }
            else { w5 = w5.or(Some(rem)); }
        }
        if [w5, w1].into_iter().flatten().any(|v| !(0.0..=100.0).contains(&v)) { return None; }
        let rst_ms = parse_rfc3339_to_epoch_ms(&r.reset).unwrap_or(0);
        let mk_win = |p, r_ms| QuotaWindow { remaining_pct: p, raw_pct: p, reset_at_ms: r_ms, inferred_reset: false, manual_override: false };
        let win_5h = w5.map(|p| mk_win(p, rst_ms));
        let win_1w = w1.map(|p| mk_win(p, if win_5h.is_none() { rst_ms } else { 0 }));
        let primary = w5.or(w1).unwrap_or(0.0);
        let status = if w1.is_some_and(|w| w <= EXHAUSTED_PCT) { QuotaStatus::WeekLocked }
            else if primary <= EXHAUSTED_PCT { QuotaStatus::Exhausted5h }
            else if primary < 25.0 { QuotaStatus::Low }
            else { QuotaStatus::Ready };
        pb.push(QuotaAccountCard {
            manual_until_ms: None, id: alias.to_ascii_lowercase(), email: alias.to_string(), display_name: email_short(alias),
            plan: r.plan, is_current: r.is_current, is_online: r.is_current, status,
            updated_at_ms: parse_rfc3339_to_epoch_ms(&r.updated).unwrap_or(now_ms),
            win_5h, win_1w, status_note: if !r.reset.is_empty() && rst_ms == 0 { r.reset } else { String::new() },
        }, now_ms, false);
    }
    let panel = pb.finish(stem.to_string(), format!("{provider} (快照)"), provider.to_string(), QuotaPluginKind::StaticSnapshot, now_ms, now_ms, String::new(), false);
    let info = QuotaPluginInfo {
        id: stem.to_string(), name: panel.name.clone(), provider: provider.to_string(), kind: QuotaPluginKind::StaticSnapshot,
        version: "JSON".into(), description: format!("自定义静态快照文件 ({stem}.quota.json)"),
        builtin: false, installed: true, enabled: file.enabled,
        account_count: panel.total_count, available_count: panel.available_count, last_synced_ms: now_ms, last_error: String::new(),
    };
    Some((info, file.enabled.then_some(panel)))
}

// ============================================================================
// Pure-Std Helpers: RFC3339 Timestamp, PATH Lookup, JSON Extraction
// ============================================================================

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if let Some(cand) = names.iter().map(|n| dir.join(n)).find(|c| c.is_file()) {
            return Some(cand);
        }
    }
    None
}

fn title_case_short(s: &str) -> String {
    let mut chars = s.trim().chars();
    let Some(first) = chars.next() else { return String::new() };
    first.to_uppercase().chain(chars.take(15).flat_map(|c| c.to_lowercase())).collect()
}

fn extract_json_object(trimmed: &str) -> Option<Value> {
    let parse_obj = |s: &str| serde_json::from_str::<Value>(s).ok().filter(Value::is_object);
    if let Some(v) = parse_obj(trimmed) { return Some(v); }
    for line in trimmed.lines().rev() {
        let lt = line.trim();
        if lt.starts_with('{') && lt.ends_with('}') && let Some(v) = parse_obj(lt) { return Some(v); }
    }
    let (s, e) = (trimmed.find('{')?, trimmed.rfind('}')?);
    (e > s).then(|| parse_obj(&trimmed[s..=e])).flatten()
}

fn extract_first_email(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || "<>\"',;()".contains(c))
        .find(|tok| tok.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.ends_with('.')))
        .map(String::from)
}

/// Parse RFC3339 date-time string into Unix epoch ms (guards against epoch-0 sentinels `<= 1970-01-02`).
pub fn parse_rfc3339_to_epoch_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if s.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day): (i64, u32, u32) = (s[0..4].parse().ok()?, s[5..7].parse().ok()?, s[8..10].parse().ok()?);
    let (hour, min, sec): (i64, i64, i64) = (s[11..13].parse().ok()?, s[14..16].parse().ok()?, s[17..19].parse().ok()?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 { return None; }
    let mut rest = &s[19..];
    let mut millis = 0i64;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if len > 0 { millis = format!("{}000", &after_dot[..len])[..3].parse().unwrap_or(0); }
        rest = &after_dot[len..];
    }
    let tz_secs = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else if matches!(rest.as_bytes().first(), Some(b'+' | b'-')) && rest.len() >= 6 && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        sign * (rest[1..3].parse::<i64>().ok()? * 3600 + rest[4..6].parse::<i64>().ok()? * 60)
    } else {
        return None;
    };
    let total_secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + min * 60 + sec - tz_secs;
    (total_secs > 86_400).then_some(total_secs * 1000 + millis)
}

/// Howard Hinnant's Gregorian civil-date to Unix epoch days algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let (m, d) = (m as u64, d as u64);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const T0: i64 = 1_797_156_000_000;

    fn mk_codex(name: &str, h: Option<f64>, w: Option<f64>, hr: i64, wr: i64, at: i64, off: &str) -> CodexStoredAccount {
        let email = if name.contains('@') { name.to_string() } else { format!("{name}@example.test") };
        CodexStoredAccount { id: email.clone(), alias: email, plan: "Plus".into(), at, h, w, hr: Some(hr), wr: Some(wr), off: off.into() }
    }

    fn mk_agy(name: &str, alias: &str, h5: Option<f64>, h5r: i64, wk: Option<f64>, wkr: i64, seen: i64) -> AgyStoredAccount {
        let email = if name.contains('@') { name.to_string() } else { format!("{name}@example.test") };
        AgyStoredAccount { email, alias: alias.into(), plan: "Pro".into(), last_seen_ms: seen, h5_pct: h5, h5_reset_ms: h5r, wk_pct: wk, wk_reset_ms: wkr }
    }

    #[test]
    fn rfc3339_parser_handles_utc_offsets_and_epoch_zero_guard() {
        assert_eq!(parse_rfc3339_to_epoch_ms("2026-12-13T10:00:00Z"), Some(T0));
        assert_eq!(parse_rfc3339_to_epoch_ms("2026-12-13T18:00:00+08:00"), Some(T0));
        assert_eq!(parse_rfc3339_to_epoch_ms("2026-12-13T05:00:00.250-05:00"), Some(T0 + 250));
        assert_eq!(parse_rfc3339_to_epoch_ms("1970-01-01T00:00:00Z"), None);
    }

    #[test]
    fn hot_plug_install_toggle_uninstall_lifecycle() {
        let dir = tempdir().unwrap();
        let initial = load_quota_dashboard_at(dir.path(), T0);
        assert_eq!(initial.plugins.len(), 2);
        assert!(initial.plugins.iter().all(|p| !p.installed) && initial.panels.is_empty());

        install_quota_plugin(dir.path(), "codex").unwrap();
        let d1 = load_quota_dashboard_at(dir.path(), T0);
        let codex = d1.plugins.iter().find(|p| p.id == "codex").unwrap();
        assert!(codex.installed && codex.enabled && d1.panels.len() == 1 && d1.panels[0].provider == "Codex");

        set_quota_plugin_enabled(dir.path(), "codex", false).unwrap();
        let d2 = load_quota_dashboard_at(dir.path(), T0);
        let codex2 = d2.plugins.iter().find(|p| p.id == "codex").unwrap();
        assert!(codex2.installed && !codex2.enabled && d2.panels.is_empty());

        uninstall_quota_plugin(dir.path(), "codex", true).unwrap();
        assert!(!load_quota_dashboard_at(dir.path(), T0).plugins.iter().find(|p| p.id == "codex").unwrap().installed);
    }

    #[test]
    fn codex_panel_infers_expired_5h_reset_and_recommends_best() {
        let manifest = builtin_plugin_manifests().remove(0);
        let state = CodexPluginState {
            accounts: vec![
                mk_codex("current", Some(49.0), Some(45.0), T0 + 4 * 3_600_000, T0 + 6 * 86_400_000, T0 - 10_000, ""),
                mk_codex("fresh", Some(0.0), Some(84.0), T0 - 3_600_000, T0 + 6 * 86_400_000, T0 - 30_000_000, "Codex 未登录"),
            ],
            last_checked_ms: T0,
            ..Default::default()
        };
        let panel = build_codex_panel(&manifest, &state, T0);
        assert_eq!((panel.available_count, panel.total_count, panel.recommended.as_deref()), (2, 2, Some("fresh")));
        assert!(panel.active_accounts[0].is_current);
        let w5 = panel.active_accounts[1].win_5h.as_ref().unwrap();
        assert!(w5.remaining_pct == 100.0 && w5.inferred_reset);
    }

    #[test]
    fn resident_probe_skips_absent_and_disabled_manifests() {
        let tmp = tempdir().unwrap();
        for mut manifest in builtin_plugin_manifests() {
            probe_enabled_quota_plugin(tmp.path(), &manifest.id);
            assert!(!state_path(tmp.path(), &manifest.id).exists());
            manifest.enabled = false;
            atomic_write_json(&manifest_path(tmp.path(), &manifest.id), &manifest).unwrap();
            probe_enabled_quota_plugin(tmp.path(), &manifest.id);
            assert!(!state_path(tmp.path(), &manifest.id).exists());
        }
    }

    #[test]
    fn agy_unknown_reset_keeps_live_quota_and_only_elapsed_windows_are_inferred() {
        let manifest = builtin_plugin_manifests().remove(1);
        let mut st = AgyPluginState { accounts: vec![mk_agy("demo", "", Some(23.0), 0, None, 0, 0)], ..Default::default() };
        let window = |s: &AgyPluginState, now| build_antigravity_panel(&manifest, s, now).active_accounts[0].win_5h.clone().unwrap();
        assert!((window(&st, 100).remaining_pct, window(&st, 100).inferred_reset) == (23.0, false));
        st.accounts[0].h5_reset_ms = 200;
        assert_eq!(window(&st, 199).remaining_pct, 23.0);
        assert!((window(&st, 200).remaining_pct, window(&st, 200).inferred_reset) == (100.0, true));
    }

    #[test]
    fn antigravity_panel_separates_available_and_week_locked_accounts() {
        let manifest = builtin_plugin_manifests().remove(1);
        let state = AgyPluginState {
            current: "online@example.test".into(),
            accounts: vec![
                mk_agy("online", "", Some(55.0), T0 + 4 * 3_600_000, Some(63.0), T0 + 6 * 86_400_000, T0 - 30_000),
                mk_agy("weeklyonly", "", None, 0, Some(30.0), T0 + 4 * 86_400_000, T0 - 48 * 3_600_000),
                mk_agy("locked", "", None, 0, Some(1.0), T0 + 2 * 3_600_000, T0 - 72 * 3_600_000),
            ],
            last_checked_ms: T0,
            ..Default::default()
        };
        let panel = build_antigravity_panel(&manifest, &state, T0);
        assert_eq!((panel.available_count, panel.total_count, panel.recommended.as_deref()), (2, 3, Some("online")));
        assert_eq!((panel.active_accounts.len(), panel.limited_accounts.len()), (2, 1));
        assert_eq!(panel.limited_accounts[0].display_name, "locked");
        assert_eq!(panel.earliest_unlock_ms, Some(T0 + 2 * 3_600_000));
    }

    #[test]
    fn codex_sorting_pins_current_sorts_by_reset_time_and_treats_below_10_pct_as_limited() {
        let (now_ms, min) = (1_797_193_620_000i64, 60_000i64);
        let manifest = builtin_plugin_manifests().remove(0);
        let m = |n, h, w, hr_m, off, at_m| mk_codex(n, Some(h), Some(w), now_ms + hr_m * min, now_ms + 5 * 86_400_000, now_ms + at_m * min, off);
        let state = CodexPluginState {
            accounts: vec![
                m("acct_cur", 14.0, 24.0, 278, "", 0),
                m("usable_late", 80.0, 50.0, 200, "off", -5),
                m("usable_soon", 10.0, 40.0, 90, "off", -6),
                m("acct_low4", 4.0, 38.0, 158, "off", -10),
                m("acct_low1", 1.0, 53.0, 42, "off", -20),
                m("acct_zero_soon", 0.0, 84.0, 9, "off", -22),
                m("acct_zero_late", 0.0, 37.0, 195, "off", -70),
            ],
            last_checked_ms: now_ms,
            ..Default::default()
        };
        let panel = build_codex_panel(&manifest, &state, now_ms);
        let order: Vec<&str> = panel.active_accounts.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(order, vec!["acct_cur", "usable_soon", "usable_late", "acct_zero_soon", "acct_low1", "acct_low4", "acct_zero_late"]);
        assert!(panel.limited_accounts.is_empty());
        for (name, pct) in [("acct_low4", 4.0), ("acct_low1", 1.0)] {
            let c = panel.active_accounts.iter().find(|c| c.display_name == name).unwrap();
            assert_eq!((c.win_5h.as_ref().unwrap().remaining_pct, c.status), (pct, QuotaStatus::Low));
        }
        assert_eq!(panel.recommended.as_deref(), Some("usable_late"));
    }

    #[test]
    fn antigravity_sorting_pins_current_orders_by_reset_and_treats_below_10_pct_as_limited() {
        let (now_ms, min) = (1_797_193_620_000i64, 60_000i64);
        let manifest = builtin_plugin_manifests().remove(1);
        let state = AgyPluginState {
            current: "cur@example.test".into(),
            accounts: vec![
                mk_agy("cur", "", Some(5.0), now_ms + 240 * min, Some(60.0), now_ms + 5 * 86_400_000, now_ms),
                mk_agy("low9", "", Some(9.5), now_ms + 30 * min, Some(70.0), now_ms + 5 * 86_400_000, now_ms - 10 * min),
                mk_agy("zero_soon", "", Some(0.0), now_ms + 15 * min, Some(50.0), now_ms + 5 * 86_400_000, now_ms - 20 * min),
                mk_agy("refreshed", "", Some(0.0), now_ms - 60 * min, Some(48.0), now_ms + 6 * 86_400_000, now_ms - 300 * min),
                mk_agy("wkonly", "", None, 0, Some(30.4), now_ms + 4 * 86_400_000, now_ms - 100 * min),
            ],
            last_checked_ms: now_ms,
            ..Default::default()
        };
        let panel = build_antigravity_panel(&manifest, &state, now_ms);
        let order: Vec<&str> = panel.active_accounts.iter().map(|c| c.display_name.as_str()).collect();
        assert_eq!(order, vec!["cur", "refreshed", "wkonly", "zero_soon", "low9"]);
        let low9 = panel.active_accounts.iter().find(|c| c.display_name == "low9").unwrap();
        assert_eq!((low9.win_5h.as_ref().unwrap().remaining_pct, low9.status), (9.5, QuotaStatus::Low));
        let refreshed = panel.active_accounts.iter().find(|c| c.display_name == "refreshed").unwrap();
        assert_eq!(refreshed.win_5h.as_ref().unwrap().reset_at_ms, now_ms - 60 * min);
    }

    #[test]
    fn failed_codex_and_agy_probes_preserve_last_checked_ms() {
        let (prev_ms, now_ms) = (1_700_000_000_000i64, 1_700_000_030_000i64);
        let mut codex_state = CodexPluginState {
            accounts: vec![mk_codex("alpha.demo@example.test", Some(34.0), Some(90.0), now_ms + 3_600_000, now_ms + 86_400_000, prev_ms, "")],
            last_checked_ms: prev_ms,
            ..Default::default()
        };
        apply_codex_probe_result(&mut codex_state, Err("Codex 当前未登录".into()), now_ms, None);
        assert_eq!((codex_state.last_checked_ms, codex_state.last_error.as_str(), codex_state.accounts[0].h), (prev_ms, "Codex 当前未登录", Some(34.0)));

        let mut agy_state = AgyPluginState {
            current: "a@example.test".into(),
            accounts: vec![mk_agy("a", "A", Some(50.0), now_ms + 3_600_000, Some(80.0), now_ms + 86_400_000, prev_ms)],
            last_checked_ms: prev_ms,
            ..Default::default()
        };
        apply_antigravity_probe_result(&mut agy_state, Err("命令执行超时".into()), now_ms);
        assert_eq!((agy_state.last_checked_ms, agy_state.last_error.as_str(), agy_state.accounts.len()), (prev_ms, "命令执行超时", 1));
    }

    #[test]
    fn codex_exhausted_5h_sets_exhausted_status_and_clears_error() {
        let (prev_ms, now_ms) = (1_700_000_000_000i64, 1_700_000_060_000i64);
        let mut codex_state = CodexPluginState { last_checked_ms: prev_ms, last_error: "Codex 当前未登录".into(), ..Default::default() };
        apply_codex_probe_result(&mut codex_state, Ok(mk_codex("alpha.demo@example.test", Some(0.0), Some(84.0), now_ms + 3_600_000, now_ms + 86_400_000, now_ms, "")), now_ms, None);
        assert!(codex_state.last_checked_ms == now_ms && codex_state.last_error.is_empty());
        let manifest = builtin_plugin_manifests().remove(0);
        let panel = build_codex_panel(&manifest, &codex_state, now_ms);
        let card = &panel.active_accounts[0];
        assert_eq!((panel.active_accounts.len(), card.status, card.win_5h.as_ref().unwrap().remaining_pct, card.win_1w.as_ref().unwrap().remaining_pct), (1, QuotaStatus::Exhausted5h, 0.0, 84.0));
    }

    #[test]
    fn selective_refresh_with_non_matching_id_returns_cached_without_probing() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        install_quota_plugin(dir, "codex").unwrap();
        let ts = 1_700_000_000_000i64;
        save_codex_state(dir, &CodexPluginState {
            accounts: vec![mk_codex("a", Some(75.0), Some(95.0), 4_000_000_000_000, 4_000_000_000_000, ts, "")],
            last_checked_ms: ts, ..Default::default()
        }).unwrap();
        let synced = |d: QuotaDashboard| d.panels.iter().find(|p| p.plugin_id == "codex").unwrap().last_synced_ms;
        assert_eq!(synced(load_quota_dashboard(dir)), ts);
        assert_eq!(synced(refresh_quota_plugins_only(dir, &[])), ts);
        assert_eq!(synced(refresh_quota_plugins_only(dir, &["nonexistent"])), ts);
    }

    #[test]
    fn delete_codex_account_removes_record_blocks_stale_probe_and_allows_fresh_login() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        install_quota_plugin(dir, "codex").unwrap();
        let t0 = now_epoch_ms();
        let target = "beta.demo@example.test";
        save_codex_state(dir, &CodexPluginState {
            accounts: vec![
                mk_codex(target, Some(100.0), Some(84.0), t0 + 3_600_000, t0 + 86_400_000, t0, ""),
                mk_codex("keep", Some(50.0), Some(90.0), t0 + 3_600_000, t0 + 86_400_000, t0 - 10_000, "离线缓存"),
            ],
            last_checked_ms: t0, ..Default::default()
        }).unwrap();
        weekly::set_manual_week_limit(dir, "codex", target, t0 + 86_400_000, true).unwrap();
        assert!(delete_quota_account(dir, "codex", target).unwrap());
        let mut after_del = load_codex_state(dir);
        assert_eq!((after_del.accounts.len(), after_del.accounts[0].alias.as_str()), (1, "keep@example.test"));
        let del_ts = *after_del.deleted_accounts.get(target).unwrap();
        assert!(weekly::read_marks(dir).unwrap().is_empty());

        let probe_sample = mk_codex(target, Some(99.0), Some(84.0), del_ts + 3_600_000, del_ts + 86_400_000, del_ts + 500, "");
        apply_codex_probe_result(&mut after_del, Ok(probe_sample.clone()), del_ts + 500, Some(del_ts - 1000));
        assert_eq!(after_del.accounts.len(), 1);
        apply_codex_probe_result(&mut after_del, Ok(probe_sample), del_ts + 2_000, Some(del_ts + 1_500));
        assert!(after_del.accounts.len() == 2 && !after_del.deleted_accounts.contains_key(target));
    }

    #[test]
    fn delete_antigravity_account_removes_record_and_restore_clears_tombstone() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        install_quota_plugin(dir, "antigravity").unwrap();
        let t0 = now_epoch_ms();
        let live_bye = mk_agy("bye", "Bye", Some(80.0), t0 + 3_600_000, Some(90.0), t0 + 86_400_000, t0);
        save_antigravity_state(dir, &AgyPluginState {
            current: "bye@example.test".into(),
            accounts: vec![live_bye.clone(), mk_agy("stay", "Stay", Some(100.0), 0, Some(100.0), 0, t0 - 1_000)],
            last_checked_ms: t0, ..Default::default()
        }).unwrap();
        assert!(delete_quota_account(dir, "antigravity", "BYE@example.test").unwrap());
        let mut after_del = load_antigravity_state(dir);
        assert!(after_del.current.is_empty() && after_del.accounts.len() == 1 && after_del.accounts[0].email == "stay@example.test");
        assert!(after_del.deleted_accounts.contains_key("bye@example.test"));

        let mut live_retry = live_bye.clone();
        live_retry.last_seen_ms = t0 + 5_000;
        apply_antigravity_probe_result(&mut after_del, Ok(live_retry.clone()), t0 + 5_000);
        assert_eq!(after_del.accounts.len(), 1);
        save_antigravity_state(dir, &after_del).unwrap();

        assert!(restore_quota_account(dir, "antigravity", "bye@example.test").unwrap());
        let mut restored = load_antigravity_state(dir);
        assert!(!restored.deleted_accounts.contains_key("bye@example.test"));
        apply_antigravity_probe_result(&mut restored, Ok(live_retry), t0 + 6_000);
        assert_eq!(restored.accounts.len(), 2);
    }

    #[test]
    fn collect_named_files_respects_max_depth_and_skips_symlinks() {
        let tmp = tempdir().unwrap();
        let d0 = tmp.path();
        let d3 = d0.join("d1").join("d2").join("d3");
        let d4 = d3.join("d4");
        fs::create_dir_all(&d4).unwrap();
        let ok_file = d3.join("codex-monitor-state.json");
        let too_deep = d4.join("codex-monitor-state.json");
        fs::write(&ok_file, "{}").unwrap();
        fs::write(&too_deep, "{}").unwrap();

        #[cfg(windows)]
        {
            let target = tempdir().unwrap();
            let linked_file = target.path().join("codex-monitor-state.json");
            fs::write(&linked_file, "{}").unwrap();
            let link_dir = d0.join("junction");
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J", &link_dir.to_string_lossy(), &target.path().to_string_lossy()])
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
            assert!(status.is_ok_and(|s| s.success()));
            let mut found = Vec::new();
            collect_named_files(d0, "codex-monitor-state.json", 3, &mut found);
            assert_eq!(found, vec![ok_file]);
            return;
        }
        #[cfg(not(windows))]
        {
            let mut found = Vec::new();
            collect_named_files(d0, "codex-monitor-state.json", 3, &mut found);
            assert_eq!(found, vec![ok_file]);
        }
    }

    #[test]
    fn codex_ext_scan_cache_avoids_rescan_and_skips_unchanged_mtime() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("codex");
        let qdir = tmp.path().join("quota");
        let sub = root.join("2026-12-12").join("chat").join("work");
        fs::create_dir_all(&sub).unwrap();
        let state_file = sub.join("codex-monitor-state.json");
        let write_state = |email: &str, at: i64| {
            let body = serde_json::json!({"accounts": [{"id": email, "alias": email, "plan": "Plus", "at": at, "h": 50.0, "w": 80.0}]});
            fs::write(&state_file, body.to_string()).unwrap();
        };
        write_state("first@example.test", T0);

        let mut cache = CodexExtScanCache::default();
        let mut st = CodexPluginState::default();
        assert!(merge_codex_external_sources_with_cache(&root, &qdir, &mut st, &mut cache, T0, false));
        assert_eq!(st.accounts.len(), 1);

        // Within TTL, adding a brand-new sibling file must NOT trigger a full directory rescan.
        let sub2 = root.join("2026-12-13").join("chat").join("work");
        fs::create_dir_all(&sub2).unwrap();
        let sibling = sub2.join("codex-monitor-state.json");
        let body2 = serde_json::json!({"accounts": [{"id": "second@example.test", "alias": "second@example.test", "plan": "Plus", "at": T0 + 1000, "h": 90.0, "w": 90.0}]});
        fs::write(&sibling, body2.to_string()).unwrap();
        assert!(!merge_codex_external_sources_with_cache(&root, &qdir, &mut st, &mut cache, T0 + 60_000, false));
        assert_eq!(st.accounts.len(), 1);

        // After TTL expires, rescan discovers the new sibling and merges it.
        assert!(merge_codex_external_sources_with_cache(&root, &qdir, &mut st, &mut cache, T0 + CODEX_EXT_RESCAN_TTL_MS, false));
        assert_eq!(st.accounts.len(), 2);

        // Force=true always rescans and merges into an empty state.
        let mut empty = CodexPluginState::default();
        assert!(merge_codex_external_sources_with_cache(&root, &qdir, &mut empty, &mut cache, T0 + CODEX_EXT_RESCAN_TTL_MS + 1, true));
        assert_eq!(empty.accounts.len(), 2);
    }
}
