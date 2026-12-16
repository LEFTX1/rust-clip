//! Hot-pluggable multi-account quota plugin system for RustClip.
//!
//! Design goals:
//! - True hot-plug install / enable / disable / uninstall stored inside
//!   `%LOCALAPPDATA%\rust-clip\accounts\quota\` (`*.quota-plugin.json` + `<id>.state.json`),
//!   plus full backward compatibility with static third-party `*.quota.json` snapshots.
//! - Built-in native plugins:
//!   1. `codex` — Native Codex CLI (`codex app-server --stdio`) direct poller + multi-account
//!      local cache + time-based 5h/1w reset inference.
//!   2. `antigravity` — Native `agy usage --json` direct poller + multi-account local cache +
//!      weekly-limit detection & earliest-unlock sorting.
//! - Zero third-party runtime dependencies, zero network/subprocess blocking on UI reads
//!   (`load_quota_dashboard` reads local state in <5ms; `refresh_quota_plugins` runs in a
//!   background worker thread).

use crate::engine::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod weekly;
pub use weekly::set_manual_week_limit;

const WEEKLY_LOCK_PCT: f64 = 5.0;
const EXHAUSTED_PCT: f64 = 0.5;
const SORT_LIMITED_5H_PCT: f64 = 10.0;
const MAX_PLUGIN_FILE_BYTES: u64 = 512 * 1024;
const CLI_TIMEOUT_SECS: u64 = 15;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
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

fn default_schema() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_version() -> String {
    "1.0.0".into()
}

/// Runtime catalog / install descriptor shown in the Plugin Manager drawer.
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaWindow {
    /// Effective remaining percentage `0.0..=100.0` (after time-based reset inference).
    pub remaining_pct: f64,
    /// Last directly observed remaining percentage before reset inference.
    pub raw_pct: f64,
    /// Reset timestamp in Unix epoch milliseconds (`0` if unknown / already reset).
    pub reset_at_ms: i64,
    /// True if `reset_at_ms <= now_ms` caused effective remaining to be inferred as `100%`.
    pub inferred_reset: bool,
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
    /// Local exclusion only. The provider windows and the login state remain intact.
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
    /// Active/usable/5h-cooling accounts displayed as primary quota cards.
    pub active_accounts: Vec<QuotaAccountCard>,
    /// Weekly-locked accounts grouped neatly in a compact collapsible strip.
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
// Built-in Plugin Catalog & Hot-Plug Lifecycle
// ============================================================================

pub fn builtin_plugin_manifests() -> Vec<QuotaPluginManifest> {
    vec![
        QuotaPluginManifest {
            schema: 1,
            id: "codex".into(),
            name: "Codex 额度".into(),
            provider: "Codex".into(),
            kind: QuotaPluginKind::CodexCli,
            enabled: true,
            version: "1.0.0".into(),
            description: "原生直采 Codex CLI 5h/每周额度，支持多账号缓存与离线刷新推算".into(),
        },
        QuotaPluginManifest {
            schema: 1,
            id: "antigravity".into(),
            name: "Antigravity 额度".into(),
            provider: "Antigravity".into(),
            kind: QuotaPluginKind::AntigravityCli,
            enabled: true,
            version: "1.0.0".into(),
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

fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| CoreError::Other(format!("插件序列化失败: {e}")))?;
    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Install a built-in quota plugin into `quota_dir` (hot-plug in) and immediately seed its cache.
pub fn install_quota_plugin(quota_dir: &Path, plugin_id: &str) -> Result<QuotaPluginManifest> {
    fs::create_dir_all(quota_dir)?;
    let manifest = builtin_plugin_manifests()
        .into_iter()
        .find(|m| m.id.eq_ignore_ascii_case(plugin_id))
        .ok_or_else(|| CoreError::Other(format!("未知内置额度插件: {plugin_id}")))?;
    atomic_write_json(&manifest_path(quota_dir, &manifest.id), &manifest)?;
    // Seed local cache from existing local Codex / Antigravity state immediately (fast, read-only)
    match manifest.kind {
        QuotaPluginKind::CodexCli => {
            let mut st = load_codex_state(quota_dir);
            if merge_codex_external_sources(&mut st) {
                let _ = save_codex_state(quota_dir, &st);
            }
        }
        QuotaPluginKind::AntigravityCli => {
            let mut st = load_antigravity_state(quota_dir);
            if merge_antigravity_external_sources(&mut st) {
                let _ = save_antigravity_state(quota_dir, &st);
            }
        }
        QuotaPluginKind::StaticSnapshot => {}
    }
    Ok(manifest)
}

/// Enable or disable an installed quota plugin without losing its cached state.
pub fn set_quota_plugin_enabled(quota_dir: &Path, plugin_id: &str, enabled: bool) -> Result<()> {
    let mp = manifest_path(quota_dir, plugin_id);
    if mp.is_file() {
        let raw = fs::read_to_string(&mp)?;
        let mut m: QuotaPluginManifest = serde_json::from_str(&raw)
            .map_err(|_| CoreError::Other("插件清单格式损坏".into()))?;
        m.enabled = enabled;
        atomic_write_json(&mp, &m)?;
        return Ok(());
    }
    // Also support toggling custom `*.quota.json` files
    let qp = quota_dir.join(format!("{plugin_id}.quota.json"));
    if qp.is_file() {
        let raw = fs::read_to_string(&qp)?;
        let mut val: Value = serde_json::from_str(&raw)
            .map_err(|_| CoreError::Other("静态额度插件格式损坏".into()))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("enabled".into(), Value::Bool(enabled));
        }
        atomic_write_json(&qp, &val)?;
        return Ok(());
    }
    Err(CoreError::Other("目标额度插件尚未安装".into()))
}

/// Uninstall (unplug) a quota plugin from `quota_dir`.
pub fn uninstall_quota_plugin(
    quota_dir: &Path,
    plugin_id: &str,
    remove_cache: bool,
) -> Result<()> {
    let mp = manifest_path(quota_dir, plugin_id);
    if mp.exists() {
        fs::remove_file(&mp)?;
    }
    let qp = quota_dir.join(format!("{plugin_id}.quota.json"));
    if qp.exists() {
        fs::remove_file(&qp)?;
    }
    if remove_cache {
        let sp = state_path(quota_dir, plugin_id);
        if sp.exists() {
            let _ = fs::remove_file(&sp);
        }
    }
    Ok(())
}

/// Fast non-blocking load of all installed & catalog quota plugins plus computed panels (<5ms).
/// Safe to call directly from UI render/reload paths; never spawns CLI subprocesses.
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
            let Some(fname) = path.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            if fname.ends_with(".quota-plugin.json") {
                count += 1;
                if count > 64 {
                    break;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    invalid_files += 1;
                    continue;
                };
                if meta.file_type().is_symlink() || meta.len() > MAX_PLUGIN_FILE_BYTES {
                    invalid_files += 1;
                    continue;
                }
                match fs::read_to_string(&path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<QuotaPluginManifest>(&raw).ok())
                {
                    Some(m) if !m.id.trim().is_empty() => {
                        installed_manifests.insert(m.id.to_ascii_lowercase(), m);
                    }
                    _ => invalid_files += 1,
                }
            } else if fname.ends_with(".quota.json") {
                count += 1;
                if count > 64 {
                    break;
                }
                let stem = fname.trim_end_matches(".quota.json").to_string();
                static_files.push((stem, path));
            }
        }
    }

    let mut plugins: Vec<QuotaPluginInfo> = Vec::new();
    let mut panels: Vec<QuotaProviderPanel> = Vec::new();
    let mut handled_ids: HashMap<String, bool> = HashMap::new();

    // 1. Built-in plugins in canonical order (Codex, Antigravity)
    for catalog in builtin_plugin_manifests() {
        let key = catalog.id.to_ascii_lowercase();
        handled_ids.insert(key.clone(), true);
        if let Some(manifest) = installed_manifests.get(&key) {
            let panel = evaluate_native_panel(quota_dir, manifest, now_ms);
            plugins.push(QuotaPluginInfo {
                id: manifest.id.clone(),
                name: manifest.name.clone(),
                provider: manifest.provider.clone(),
                kind: manifest.kind.clone(),
                version: manifest.version.clone(),
                description: manifest.description.clone(),
                builtin: true,
                installed: true,
                enabled: manifest.enabled,
                account_count: panel.total_count,
                available_count: panel.available_count,
                last_synced_ms: panel.last_synced_ms,
                last_error: panel.last_error.clone(),
            });
            if manifest.enabled {
                panels.push(panel);
            }
        } else {
            plugins.push(QuotaPluginInfo {
                id: catalog.id,
                name: catalog.name,
                provider: catalog.provider,
                kind: catalog.kind,
                version: catalog.version,
                description: catalog.description,
                builtin: true,
                installed: false,
                enabled: false,
                account_count: 0,
                available_count: 0,
                last_synced_ms: 0,
                last_error: String::new(),
            });
        }
    }

    // 2. Custom `*.quota-plugin.json` manifests dropped by user
    let mut extra_manifests: Vec<QuotaPluginManifest> = installed_manifests
        .into_iter()
        .filter(|(k, _)| !handled_ids.contains_key(k))
        .map(|(_, v)| v)
        .collect();
    extra_manifests.sort_by(|a, b| a.id.cmp(&b.id));
    for manifest in extra_manifests {
        let panel = evaluate_native_panel(quota_dir, &manifest, now_ms);
        plugins.push(QuotaPluginInfo {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            provider: manifest.provider.clone(),
            kind: manifest.kind.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            builtin: false,
            installed: true,
            enabled: manifest.enabled,
            account_count: panel.total_count,
            available_count: panel.available_count,
            last_synced_ms: panel.last_synced_ms,
            last_error: panel.last_error.clone(),
        });
        if manifest.enabled {
            panels.push(panel);
        }
    }

    // 3. Static `*.quota.json` snapshot files (legacy + rich dual-window compatible)
    static_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (stem, path) in static_files {
        match parse_static_quota_file(&stem, &path, now_ms) {
            Some((info, panel_opt)) => {
                plugins.push(info);
                if let Some(panel) = panel_opt {
                    panels.push(panel);
                }
            }
            None => invalid_files += 1,
        }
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

    let total_available = panels.iter().map(|p| p.available_count).sum();
    let total_accounts = panels.iter().map(|p| p.total_count).sum();

    QuotaDashboard {
        plugins,
        panels,
        total_available,
        total_accounts,
        invalid_files,
        loaded_at_ms: now_ms,
    }
}

/// Actively probe all installed & enabled native plugins (Codex CLI & Antigravity `agy` CLI),
/// update each plugin's local cache atomically, and return the refreshed dashboard.
/// Run this on a background thread so the GPUI UI stays 60fps.
pub fn refresh_quota_plugins(quota_dir: &Path) -> QuotaDashboard {
    let dash = load_quota_dashboard(quota_dir);
    let active_native: Vec<(String, QuotaPluginKind)> = dash
        .plugins
        .iter()
        .filter(|p| p.installed && p.enabled && p.kind != QuotaPluginKind::StaticSnapshot)
        .map(|p| (p.id.clone(), p.kind.clone()))
        .collect();

    // Run Codex and Antigravity probes concurrently so total wait is max(t1, t2), not sum!
    let mut handles = Vec::new();
    for (id, kind) in active_native {
        let dir = quota_dir.to_path_buf();
        handles.push(thread::spawn(move || match kind {
            QuotaPluginKind::CodexCli => refresh_codex_plugin(&dir),
            QuotaPluginKind::AntigravityCli => refresh_antigravity_plugin(&dir),
            QuotaPluginKind::StaticSnapshot => {}
        }));
        let _ = id;
    }
    for h in handles {
        let _ = h.join();
    }
    load_quota_dashboard(quota_dir)
}

fn evaluate_native_panel(
    quota_dir: &Path,
    manifest: &QuotaPluginManifest,
    now_ms: i64,
) -> QuotaProviderPanel {
    match manifest.kind {
        QuotaPluginKind::CodexCli => {
            let mut st = load_codex_state(quota_dir);
            if merge_codex_external_sources(&mut st) {
                let _ = save_codex_state(quota_dir, &st);
            }
            build_codex_panel(manifest, &st, now_ms)
        }
        QuotaPluginKind::AntigravityCli => {
            let mut st = load_antigravity_state(quota_dir);
            if merge_antigravity_external_sources(&mut st) {
                let _ = save_antigravity_state(quota_dir, &st);
            }
            build_antigravity_panel(manifest, &st, now_ms)
        }
        QuotaPluginKind::StaticSnapshot => QuotaProviderPanel {
            plugin_id: manifest.id.clone(),
            name: manifest.name.clone(),
            provider: manifest.provider.clone(),
            kind: manifest.kind.clone(),
            available_count: 0,
            total_count: 0,
            recommended: None,
            avg_5h_pct: None,
            avg_1w_pct: None,
            active_accounts: Vec::new(),
            limited_accounts: Vec::new(),
            earliest_unlock_ms: None,
            last_synced_ms: 0,
            last_error: String::new(),
        },
    }
}

// ============================================================================
// Plugin 1: Native Codex Quota Plugin (`codex app-server --stdio`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CodexStoredAccount {
    #[serde(default)]
    id: String,
    #[serde(default)]
    alias: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    at: i64,
    #[serde(default)]
    h: Option<f64>,
    #[serde(default)]
    w: Option<f64>,
    #[serde(default)]
    hr: Option<i64>,
    #[serde(default)]
    wr: Option<i64>,
    #[serde(default)]
    off: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CodexPluginState {
    #[serde(default)]
    accounts: Vec<CodexStoredAccount>,
    #[serde(default)]
    last_checked_ms: i64,
    #[serde(default)]
    last_error: String,
}

fn load_codex_state(quota_dir: &Path) -> CodexPluginState {
    let p = state_path(quota_dir, "codex");
    fs::read_to_string(&p)
        .ok()
        .and_then(|raw| serde_json::from_str::<CodexPluginState>(&raw).ok())
        .unwrap_or_default()
}

fn save_codex_state(quota_dir: &Path, state: &CodexPluginState) -> Result<()> {
    atomic_write_json(&state_path(quota_dir, "codex"), state)
}

/// Merge any fresher multi-account snapshots from local Codex monitor state files (read-only).
/// Returns true if our plugin's cached state was updated.
fn merge_codex_external_sources(state: &mut CodexPluginState) -> bool {
    let mut changed = false;
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let codex_docs = PathBuf::from(&profile).join("Documents").join("Codex");
        collect_named_files(&codex_docs, "codex-monitor-state.json", 3, &mut candidates);
    }
    // Sort newest modified first
    candidates.sort_by_key(|p| {
        std::cmp::Reverse(
            fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
                .unwrap_or(0),
        )
    });

    for path in candidates.into_iter().take(2) {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(arr) = val.get("accounts").and_then(|v| v.as_array()) else {
            continue;
        };
        for item in arr {
            let alias = item
                .get("alias")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if alias.is_empty() {
                continue;
            }
            let at = item.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
            let incoming = CodexStoredAccount {
                id: item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(alias)
                    .to_string(),
                alias: alias.to_string(),
                plan: item
                    .get("plan")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Plus")
                    .to_string(),
                at,
                h: item.get("h").and_then(|v| v.as_f64()),
                w: item.get("w").and_then(|v| v.as_f64()),
                hr: item.get("hr").and_then(|v| v.as_i64()),
                wr: item.get("wr").and_then(|v| v.as_i64()),
                off: item
                    .get("off")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            };
            if merge_codex_account(&mut state.accounts, incoming) {
                changed = true;
            }
        }
    }
    if changed {
        state.accounts.sort_by(|a, b| b.at.cmp(&a.at));
        if state.last_checked_ms == 0 {
            state.last_checked_ms = state.accounts.iter().map(|a| a.at).max().unwrap_or(0);
        }
    }
    changed
}

fn merge_codex_account(accounts: &mut Vec<CodexStoredAccount>, incoming: CodexStoredAccount) -> bool {
    let key = incoming.alias.to_ascii_lowercase();
    if let Some(existing) = accounts
        .iter_mut()
        .find(|a| a.alias.to_ascii_lowercase() == key)
    {
        if incoming.at > existing.at {
            *existing = incoming;
            return true;
        }
        return false;
    }
    accounts.push(incoming);
    true
}

fn collect_named_files(dir: &Path, filename: &str, max_depth: usize, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(filename))
            {
                out.push(p);
            }
        } else if max_depth > 0 && p.is_dir() {
            collect_named_files(&p, filename, max_depth - 1, out);
        }
    }
}

fn find_codex_binary() -> Option<PathBuf> {
    if let Some(path) = find_in_path(&["codex.exe", "codex.cmd", "codex"]) {
        return Some(path);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let cand = PathBuf::from(&local)
            .join("Programs")
            .join("OpenAI")
            .join("Codex")
            .join("bin")
            .join("codex.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let cand = PathBuf::from(appdata).join("npm").join("codex.cmd");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn probe_codex_live() -> std::result::Result<CodexStoredAccount, String> {
    let exe = find_codex_binary().ok_or_else(|| "未找到 Codex CLI，仅显示本地缓存".to_string())?;
    let mut cmd = Command::new(&exe);
    cmd.args(["app-server", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 Codex CLI 失败: {e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "无法打开 Codex stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法打开 Codex stdout".to_string())?;

    // Watchdog thread guarantees hard timeout even if stdio blocks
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
                    k.args(["/PID", &pid.to_string(), "/F", "/T"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    use std::os::windows::process::CommandExt;
                    k.creation_flags(CREATE_NO_WINDOW);
                    let _ = k.status();
                }
                break;
            }
            thread::sleep(Duration::from_millis(80));
        }
    });

    let mut reader = BufReader::new(stdout);
    let res = (|| -> std::result::Result<CodexStoredAccount, String> {
        let mut rpc_call =
            |stdin: &mut std::process::ChildStdin,
             id: u64,
             method: &str,
             params: Value|
             -> std::result::Result<Value, String> {
                let req = serde_json::json!({ "id": id, "method": method, "params": params });
                writeln!(stdin, "{req}").map_err(|e| format!("Codex 通信写入失败: {e}"))?;
                stdin.flush().map_err(|e| format!("Codex 通信刷新失败: {e}"))?;
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader
                        .read_line(&mut line)
                        .map_err(|e| format!("Codex 响应读取失败: {e}"))?;
                    if n == 0 {
                        return Err("Codex 未响应或已超时".into());
                    }
                    let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
                        continue;
                    };
                    if v.get("id").and_then(|x| x.as_u64()) != Some(id) || v.get("method").is_some()
                    {
                        continue;
                    }
                    if v.get("error").is_some() {
                        return Err("Codex 额度查询失败，请检查登录或网络".into());
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            };

        let _ = rpc_call(
            &mut stdin,
            1,
            "initialize",
            serde_json::json!({"clientInfo": {"name": "rustclip_codex_quota", "version": "1.0.0"}}),
        )?;
        let _ = writeln!(stdin, r#"{{"method":"initialized"}}"#);
        let _ = stdin.flush();

        let acct_res = rpc_call(
            &mut stdin,
            2,
            "account/read",
            serde_json::json!({"refreshToken": false}),
        )?;
        let acct = acct_res
            .get("account")
            .filter(|v| !v.is_null())
            .ok_or_else(|| "Codex 当前未登录".to_string())?;
        let email = acct
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if email.is_empty() || !email.contains('@') {
            return Err("当前登录方式无 ChatGPT 账号邮箱".into());
        }
        let plan_acct = acct
            .get("planType")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let limits = rpc_call(
            &mut stdin,
            3,
            "account/rateLimits/read",
            serde_json::json!({}),
        )?;
        let now_ms = now_epoch_ms();
        let rl = limits
            .get("rateLimitsByLimitId")
            .and_then(|m| m.get("codex"))
            .or_else(|| limits.get("rateLimits"))
            .unwrap_or(&Value::Null);
        if let Some(lid) = rl.get("limitId").and_then(|v| v.as_str()) {
            if lid != "codex" {
                return Err("未返回 Codex 额度数据".into());
            }
        }

        let mut h: Option<f64> = None;
        let mut w: Option<f64> = None;
        let mut hr: Option<i64> = None;
        let mut wr: Option<i64> = None;
        for side in ["primary", "secondary"] {
            let Some(bucket) = rl.get(side) else {
                continue;
            };
            let mins = bucket
                .get("windowDurationMins")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let Some(used) = bucket.get("usedPercent").and_then(|v| v.as_f64()) else {
                continue;
            };
            if !used.is_finite() || !(0.0..=100.0).contains(&used) {
                continue;
            }
            let rem = ((100.0 - used) * 100.0).round() / 100.0;
            let reset_ms = bucket
                .get("resetsAt")
                .and_then(|v| v.as_f64())
                .filter(|&r| (946_684_800.0..4_102_444_800.0).contains(&r))
                .map(|r| (r * 1000.0).round() as i64);
            match mins {
                300 => {
                    h = Some(rem);
                    hr = reset_ms;
                }
                10080 => {
                    w = Some(rem);
                    wr = reset_ms;
                }
                _ => {}
            }
        }
        if h.is_none() && w.is_none() {
            return Err("当前账号未返回 5h 或每周额度".into());
        }
        let plan_raw = rl
            .get("planType")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(if plan_acct.is_empty() { "Plus" } else { plan_acct });
        let plan = title_case_short(plan_raw);
        Ok(CodexStoredAccount {
            id: email.to_ascii_lowercase(),
            alias: email.to_string(),
            plan,
            at: now_ms,
            h,
            w,
            hr,
            wr,
            off: String::new(),
        })
    })();

    done.store(true, Ordering::Relaxed);
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    res
}

fn refresh_codex_plugin(quota_dir: &Path) {
    let mut state = load_codex_state(quota_dir);
    let _ = merge_codex_external_sources(&mut state);
    let now_ms = now_epoch_ms();
    match probe_codex_live() {
        Ok(live) => {
            let live_key = live.alias.to_ascii_lowercase();
            for acc in &mut state.accounts {
                if acc.alias.to_ascii_lowercase() != live_key && acc.off.is_empty() {
                    acc.off = "已切换账号".into();
                }
            }
            if let Some(existing) = state
                .accounts
                .iter_mut()
                .find(|a| a.alias.to_ascii_lowercase() == live_key)
            {
                *existing = live;
            } else {
                state.accounts.push(live);
            }
            state.accounts.sort_by(|a, b| b.at.cmp(&a.at));
            state.last_checked_ms = now_ms;
            state.last_error.clear();
        }
        Err(err) => {
            state.last_checked_ms = now_ms;
            state.last_error = err;
        }
    }
    let _ = save_codex_state(quota_dir, &state);
}

/// Whether a card should be treated as quota-limited in sorting logic.
/// Accounts with effective 5h remaining < 10% still display normally (original
/// percentage, bar, and card), but are grouped with exhausted accounts for ordering.
fn is_sort_quota_limited(card: &QuotaAccountCard) -> bool {
    if matches!(
        card.status,
        QuotaStatus::Exhausted5h | QuotaStatus::WeekLocked | QuotaStatus::Offline
    ) {
        return true;
    }
    card.win_5h
        .as_ref()
        .is_some_and(|w| w.remaining_pct < SORT_LIMITED_5H_PCT)
}

/// Chronological reset/update timestamp for sorting (earlier refresh/update first).
/// Prefers the 5h window reset timestamp; falls back to 1w if no 5h window exists.
fn reset_order_ms(card: &QuotaAccountCard, now_ms: i64) -> i64 {
    if let Some(ref w5) = card.win_5h {
        if w5.reset_at_ms > 0 {
            return w5.reset_at_ms;
        }
        if w5.inferred_reset {
            return now_ms;
        }
    }
    if let Some(ref w1) = card.win_1w {
        if w1.reset_at_ms > 0 {
            return w1.reset_at_ms;
        }
        if w1.inferred_reset {
            return now_ms;
        }
    }
    i64::MAX
}

/// Sort active accounts:
/// 1. Currently logged-in account pinned at top (`is_current == true`)
/// 2. Usable accounts (`!is_sort_quota_limited`, i.e. 5h >= 10%) before limited (`5h < 10%` or exhausted)
/// 3. Chronological by quota reset/update time ascending (earliest update first)
/// 4. Tie-breakers: higher 1w remaining, higher 5h remaining, email ascending
fn sort_active_quota_cards(cards: &mut [QuotaAccountCard], now_ms: i64) {
    cards.sort_by(|a, b| {
        b.is_current
            .cmp(&a.is_current)
            .then_with(|| is_sort_quota_limited(a).cmp(&is_sort_quota_limited(b)))
            .then_with(|| reset_order_ms(a, now_ms).cmp(&reset_order_ms(b, now_ms)))
            .then_with(|| {
                let aw = a.win_1w.as_ref().map(|w| w.remaining_pct).unwrap_or(0.0);
                let bw = b.win_1w.as_ref().map(|w| w.remaining_pct).unwrap_or(0.0);
                bw.partial_cmp(&aw).unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                let ah = a.win_5h.as_ref().map(|w| w.remaining_pct).unwrap_or(0.0);
                let bh = b.win_5h.as_ref().map(|w| w.remaining_pct).unwrap_or(0.0);
                bh.partial_cmp(&ah).unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.email.cmp(&b.email))
    });
}

fn sort_limited_quota_cards(cards: &mut [QuotaAccountCard]) {
    cards.sort_by_key(|c| {
        let rst = c.week_unlock_ms().unwrap_or(i64::MAX);
        if rst > 0 { rst } else { i64::MAX }
    });
}

fn build_codex_panel(
    manifest: &QuotaPluginManifest,
    state: &CodexPluginState,
    now_ms: i64,
) -> QuotaProviderPanel {
    let mut active_accounts = Vec::new();
    let mut limited_accounts = Vec::new();
    let mut sum_5h = 0.0f64;
    let mut cnt_5h = 0usize;
    let mut sum_1w = 0.0f64;
    let mut cnt_1w = 0usize;
    let mut earliest_unlock_ms: Option<i64> = None;

    // Guarantee at most one account is marked `当前在线` (the most recently sampled online one).
    let current_key: Option<String> = state
        .accounts
        .iter()
        .filter(|a| a.off.is_empty())
        .max_by_key(|a| a.at)
        .map(|a| a.alias.to_ascii_lowercase());

    for acc in &state.accounts {
        let is_current = current_key
            .as_deref()
            .is_some_and(|k| acc.alias.eq_ignore_ascii_case(k));
        let display_name = acc
            .alias
            .split('@')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&acc.alias)
            .to_string();

        let win_1w = acc.w.map(|raw| {
            let wr = acc.wr.unwrap_or(0);
            let inferred = wr > 0 && wr <= now_ms;
            let eff = if inferred { 100.0 } else { raw.clamp(0.0, 100.0) };
            QuotaWindow {
                remaining_pct: eff,
                raw_pct: raw.clamp(0.0, 100.0),
                reset_at_ms: wr,
                inferred_reset: inferred,
            }
        });

        let week_locked = win_1w
            .as_ref()
            .is_some_and(|w| w.remaining_pct <= EXHAUSTED_PCT && (w.reset_at_ms == 0 || w.reset_at_ms > now_ms));

        let win_5h = acc.h.map(|raw| {
            let hr = acc.hr.unwrap_or(0);
            let inferred = !week_locked && hr > 0 && hr <= now_ms;
            let eff = if week_locked {
                0.0
            } else if inferred {
                100.0
            } else {
                raw.clamp(0.0, 100.0)
            };
            QuotaWindow {
                remaining_pct: eff,
                raw_pct: raw.clamp(0.0, 100.0),
                reset_at_ms: hr,
                inferred_reset: inferred,
            }
        });

        if let Some(ref w5) = win_5h {
            sum_5h += w5.remaining_pct;
            cnt_5h += 1;
        }
        if let Some(ref w1) = win_1w {
            sum_1w += w1.remaining_pct;
            cnt_1w += 1;
        }

        let eff_5h = win_5h.as_ref().map(|w| w.remaining_pct).unwrap_or(100.0);
        let eff_1w = win_1w.as_ref().map(|w| w.remaining_pct).unwrap_or(100.0);
        let status = if week_locked {
            QuotaStatus::WeekLocked
        } else if eff_5h <= EXHAUSTED_PCT {
            QuotaStatus::Exhausted5h
        } else if eff_5h < 25.0 || eff_1w < 20.0 {
            QuotaStatus::Low
        } else {
            QuotaStatus::Ready
        };

        let status_note = if !is_current {
            if let Some(ref w5) = win_5h {
                if w5.inferred_reset {
                    format!("离线推算 · 上次 {:.0}%", w5.raw_pct)
                } else {
                    "离线缓存".into()
                }
            } else {
                "离线缓存".into()
            }
        } else {
            String::new()
        };

        let card = QuotaAccountCard {
            manual_until_ms: None,
            id: acc.id.clone(),
            email: acc.alias.clone(),
            display_name,
            plan: acc.plan.clone(),
            is_current,
            is_online: is_current,
            status,
            updated_at_ms: acc.at,
            win_5h,
            win_1w,
            status_note,
        };

        if status == QuotaStatus::WeekLocked && !is_current {
            let rst = card.win_1w.as_ref().map(|w| w.reset_at_ms).unwrap_or(0);
            if rst > now_ms {
                earliest_unlock_ms = Some(earliest_unlock_ms.map_or(rst, |cur| cur.min(rst)));
            }
            limited_accounts.push(card);
        } else {
            active_accounts.push(card);
        }
    }

    // Sort active: current pinned first, then usable (5h >= 10%) before limited (5h < 10%),
    // ordered chronologically by earliest quota update/reset time first.
    sort_active_quota_cards(&mut active_accounts, now_ms);
    sort_limited_quota_cards(&mut limited_accounts);

    let available_count = active_accounts
        .iter()
        .filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low))
        .count();
    let total_count = active_accounts.len() + limited_accounts.len();

    let recommended = weekly::recommend(&active_accounts, &QuotaPluginKind::CodexCli);

    QuotaProviderPanel {
        plugin_id: manifest.id.clone(),
        name: manifest.name.clone(),
        provider: manifest.provider.clone(),
        kind: manifest.kind.clone(),
        available_count,
        total_count,
        recommended,
        avg_5h_pct: (cnt_5h > 0).then(|| (sum_5h / cnt_5h as f64).round()),
        avg_1w_pct: (cnt_1w > 0).then(|| (sum_1w / cnt_1w as f64).round()),
        active_accounts,
        limited_accounts,
        earliest_unlock_ms,
        last_synced_ms: state.last_checked_ms,
        last_error: state.last_error.clone(),
    }
}

// ============================================================================
// Plugin 2: Native Antigravity Quota Plugin (`agy usage --json`)
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AgyStoredAccount {
    #[serde(default)]
    email: String,
    #[serde(default)]
    alias: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    last_seen_ms: i64,
    /// Primary 5h remaining pct `0..=100` (None if account currently reports only weekly window).
    #[serde(default)]
    h5_pct: Option<f64>,
    #[serde(default)]
    h5_reset_ms: i64,
    /// Weekly remaining pct `0..=100`.
    #[serde(default)]
    wk_pct: Option<f64>,
    #[serde(default)]
    wk_reset_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AgyPluginState {
    #[serde(default)]
    current: String,
    #[serde(default)]
    accounts: Vec<AgyStoredAccount>,
    #[serde(default)]
    last_checked_ms: i64,
    #[serde(default)]
    last_error: String,
}

fn load_antigravity_state(quota_dir: &Path) -> AgyPluginState {
    let p = state_path(quota_dir, "antigravity");
    fs::read_to_string(&p)
        .ok()
        .and_then(|raw| serde_json::from_str::<AgyPluginState>(&raw).ok())
        .unwrap_or_default()
}

fn save_antigravity_state(quota_dir: &Path, state: &AgyPluginState) -> Result<()> {
    atomic_write_json(&state_path(quota_dir, "antigravity"), state)
}

fn merge_antigravity_external_sources(state: &mut AgyPluginState) -> bool {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return false;
    };
    let qm_state = PathBuf::from(profile)
        .join(".gemini")
        .join("antigravity")
        .join("plugin_data")
        .join("quota-matrix")
        .join("state.json");
    if !qm_state.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&qm_state) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let mut changed = false;
    let ext_last_poll_ms = val
        .get("last_poll")
        .and_then(|v| v.as_f64())
        .map(|s| (s * 1000.0).round() as i64)
        .unwrap_or(0);
    if let Some(cur) = val.get("current").and_then(|v| v.as_str()) {
        if !cur.trim().is_empty() && ext_last_poll_ms >= state.last_checked_ms && state.current != cur
        {
            state.current = cur.trim().to_string();
            changed = true;
        }
    }
    if let Some(accs) = val.get("accounts").and_then(|v| v.as_object()) {
        for (email, acct) in accs {
            if let Some(parsed) = parse_quota_matrix_account(email, acct) {
                let key = parsed.email.to_ascii_lowercase();
                if let Some(existing) = state
                    .accounts
                    .iter_mut()
                    .find(|a| a.email.to_ascii_lowercase() == key)
                {
                    if parsed.last_seen_ms > existing.last_seen_ms {
                        *existing = parsed;
                        changed = true;
                    }
                } else {
                    state.accounts.push(parsed);
                    changed = true;
                }
            }
        }
    }
    if ext_last_poll_ms > state.last_checked_ms {
        state.last_checked_ms = ext_last_poll_ms;
        changed = true;
    }
    changed
}

fn parse_quota_matrix_account(email: &str, acct: &Value) -> Option<AgyStoredAccount> {
    let clean_email = email.trim();
    if clean_email.is_empty() {
        return None;
    }
    let alias = acct
        .get("alias")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let plan = acct
        .get("plan")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let last_seen_ms = acct
        .get("last_seen")
        .and_then(|v| v.as_f64())
        .map(|s| (s * 1000.0).round() as i64)
        .unwrap_or(0);

    // Pick lowest remaining fraction among families (matching quota-matrix effective_pool)
    let mut best_5h: Option<(f64, i64)> = None;
    let mut best_wk_fam: Option<(f64, i64)> = None;
    if let Some(fams) = acct.get("families").and_then(|v| v.as_object()) {
        for (_k, fv) in fams {
            let frac = fv.get("fraction").and_then(|v| v.as_f64()).unwrap_or(1.0).clamp(0.0, 1.0);
            let rst_ms = fv
                .get("reset")
                .and_then(|v| v.as_f64())
                .map(|s| if s > 86_400.0 { (s * 1000.0).round() as i64 } else { 0 })
                .unwrap_or(0);
            let win = fv.get("window").and_then(|v| v.as_str()).unwrap_or("5h");
            if win == "weekly" {
                if best_wk_fam.map_or(true, |(f, _)| frac < f - 1e-6) {
                    best_wk_fam = Some((frac, rst_ms));
                }
            } else if best_5h.map_or(true, |(f, _)| frac < f - 1e-6) {
                best_5h = Some((frac, rst_ms));
            }
        }
    }

    let wi = acct.get("weekly_info");
    let wk_from_info = wi.and_then(|w| {
        let f = w.get("fraction")?.as_f64()?.clamp(0.0, 1.0);
        let r = w
            .get("reset")
            .and_then(|v| v.as_f64())
            .map(|s| if s > 86_400.0 { (s * 1000.0).round() as i64 } else { 0 })
            .unwrap_or(0);
        Some((f, r))
    });
    let wk = wk_from_info.or(best_wk_fam);

    Some(AgyStoredAccount {
        email: clean_email.to_string(),
        alias,
        plan,
        last_seen_ms,
        h5_pct: best_5h.map(|(f, _)| (f * 1000.0).round() / 10.0),
        h5_reset_ms: best_5h.map(|(_, r)| r).unwrap_or(0),
        wk_pct: wk.map(|(f, _)| (f * 1000.0).round() / 10.0),
        wk_reset_ms: wk.map(|(_, r)| r).unwrap_or(0),
    })
}

fn find_agy_binary() -> Option<PathBuf> {
    if let Some(path) = find_in_path(&["agy.exe", "agy"]) {
        return Some(path);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let cand = PathBuf::from(local).join("agy").join("bin").join("agy.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn run_cmd_capture_timeout(bin: &Path, args: &[&str], timeout_secs: u64) -> std::result::Result<(bool, String), String> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("QUOTA_MATRIX_AGY_PROBE", "1")
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 {} 失败: {e}", bin.display()))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let t_out = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_string(&mut s);
        }
        s
    });
    let t_err = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_string(&mut s);
        }
        s
    });
    let start = Instant::now();
    let ok = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.success(),
            Ok(None) => {
                if start.elapsed() >= Duration::from_secs(timeout_secs) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("命令执行超时".into());
                }
                thread::sleep(Duration::from_millis(30));
            }
            Err(e) => return Err(format!("等待进程失败: {e}")),
        }
    };
    let out = t_out.join().unwrap_or_default();
    let err = t_err.join().unwrap_or_default();
    Ok((ok, if out.trim().is_empty() { err } else { out }))
}

fn probe_antigravity_live() -> std::result::Result<AgyStoredAccount, String> {
    let bin = find_agy_binary().ok_or_else(|| "未找到 agy CLI，仅显示本地缓存".to_string())?;
    let (ok, raw) = run_cmd_capture_timeout(&bin, &["usage", "--json"], CLI_TIMEOUT_SECS)?;
    let trimmed = raw.trim();
    let json_val = extract_json_object(trimmed).ok_or_else(|| -> String {
        if !ok {
            "agy usage 返回异常，请检查登录状态".into()
        } else {
            "agy usage 输出非合法 JSON".into()
        }
    })?;
    let now_ms = now_epoch_ms();
    let data = json_val
        .get("command")
        .and_then(|c| c.get("data"))
        .or_else(|| json_val.get("data"))
        .unwrap_or(&json_val);

    let mut email = data
        .get("account")
        .and_then(|a| a.get("email"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let plan = data
        .get("account")
        .and_then(|a| a.get("tier").or_else(|| a.get("plan")))
        .or_else(|| data.get("tier"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    if email.is_empty() {
        if let Ok((true, login_out)) = run_cmd_capture_timeout(&bin, &["login", "--status"], 6) {
            if let Some(found) = extract_first_email(&login_out) {
                email = found;
            }
        }
    }
    if email.is_empty() {
        return Err("当前未登录 Antigravity 账号".into());
    }

    let groups = data
        .get("groups")
        .or_else(|| data.get("windows"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| "agy usage 未返回配额分组".to_string())?;
    let gemini_group = groups
        .iter()
        .find(|g| {
            let n = g
                .get("name")
                .or_else(|| g.get("displayName"))
                .or_else(|| g.get("groupId"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            n.contains("gemini") || n.contains("orchestrator")
        })
        .or_else(|| groups.first())
        .ok_or_else(|| "agy usage 未包含 Gemini 配额组".to_string())?;

    let mut h5: Option<(f64, i64)> = None;
    let mut wk: Option<(f64, i64)> = None;
    if let Some(buckets) = gemini_group.get("buckets").and_then(|v| v.as_array()) {
        for b in buckets {
            let win_raw = b
                .get("window")
                .or_else(|| b.get("window_type"))
                .or_else(|| b.get("id"))
                .or_else(|| b.get("bucketId"))
                .or_else(|| b.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let frac = b
                .get("remaining_fraction")
                .or_else(|| b.get("remainingFraction"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0)
                .clamp(0.0, 1.0);
            let rst_ms = b
                .get("reset_time")
                .or_else(|| b.get("resetTime"))
                .and_then(|v| v.as_str())
                .and_then(parse_rfc3339_to_epoch_ms)
                .unwrap_or(0);
            let is_week = win_raw.contains("week")
                || win_raw == "1w"
                || win_raw.contains("7d")
                || (rst_ms > now_ms && (rst_ms - now_ms) > 24 * 3600 * 1000);
            if is_week && wk.is_none() {
                wk = Some(((frac * 1000.0).round() / 10.0, rst_ms));
            } else if !is_week && h5.is_none() {
                h5 = Some(((frac * 1000.0).round() / 10.0, rst_ms));
            }
        }
    }
    if h5.is_none() && wk.is_none() {
        return Err("agy usage 未返回 5h/周限桶".into());
    }

    Ok(AgyStoredAccount {
        email,
        alias: String::new(),
        plan,
        last_seen_ms: now_ms,
        h5_pct: h5.map(|x| x.0),
        h5_reset_ms: h5.map(|x| x.1).unwrap_or(0),
        wk_pct: wk.map(|x| x.0),
        wk_reset_ms: wk.map(|x| x.1).unwrap_or(0),
    })
}

fn refresh_antigravity_plugin(quota_dir: &Path) {
    let mut state = load_antigravity_state(quota_dir);
    let _ = merge_antigravity_external_sources(&mut state);
    let now_ms = now_epoch_ms();
    match probe_antigravity_live() {
        Ok(live) => {
            let key = live.email.to_ascii_lowercase();
            state.current = live.email.clone();
            if let Some(existing) = state
                .accounts
                .iter_mut()
                .find(|a| a.email.to_ascii_lowercase() == key)
            {
                let saved_alias = existing.alias.clone();
                let saved_plan = existing.plan.clone();
                *existing = live;
                if existing.alias.is_empty() {
                    existing.alias = saved_alias;
                }
                if existing.plan.is_empty() {
                    existing.plan = saved_plan;
                }
            } else {
                state.accounts.push(live);
            }
            state.last_checked_ms = now_ms;
            state.last_error.clear();
        }
        Err(err) => {
            state.last_checked_ms = now_ms;
            state.last_error = err;
        }
    }
    let _ = save_antigravity_state(quota_dir, &state);
}

fn build_antigravity_panel(
    manifest: &QuotaPluginManifest,
    state: &AgyPluginState,
    now_ms: i64,
) -> QuotaProviderPanel {
    let mut active_accounts = Vec::new();
    let mut limited_accounts = Vec::new();
    let mut sum_5h = 0.0f64;
    let mut cnt_5h = 0usize;
    let mut sum_1w = 0.0f64;
    let mut cnt_1w = 0usize;
    let mut earliest_unlock_ms: Option<i64> = None;

    for acc in &state.accounts {
        let is_current = !state.current.is_empty()
            && state.current.eq_ignore_ascii_case(&acc.email);
        let display_name = if !acc.alias.trim().is_empty() {
            acc.alias.trim().to_string()
        } else {
            acc.email
                .split('@')
                .next()
                .unwrap_or(&acc.email)
                .to_string()
        };

        let win_1w = acc.wk_pct.map(|raw| {
            let wr = acc.wk_reset_ms;
            let inferred = wr > 0 && wr <= now_ms;
            let eff = if inferred { 100.0 } else { raw.clamp(0.0, 100.0) };
            QuotaWindow {
                remaining_pct: eff,
                raw_pct: raw.clamp(0.0, 100.0),
                reset_at_ms: wr,
                inferred_reset: inferred,
            }
        });

        let week_locked = win_1w.as_ref().is_some_and(|w| {
            w.remaining_pct <= WEEKLY_LOCK_PCT && (w.reset_at_ms == 0 || w.reset_at_ms > now_ms)
        });

        let win_5h = if week_locked {
            None
        } else {
            acc.h5_pct.map(|raw| {
                let r5 = acc.h5_reset_ms;
                let inferred = r5 <= 0 || r5 <= now_ms;
                let eff = if inferred { 100.0 } else { raw.clamp(0.0, 100.0) };
                QuotaWindow {
                    remaining_pct: eff,
                    raw_pct: raw.clamp(0.0, 100.0),
                    reset_at_ms: r5.max(0),
                    inferred_reset: inferred,
                }
            })
        };

        if let Some(ref w5) = win_5h {
            sum_5h += w5.remaining_pct;
            cnt_5h += 1;
        }
        if let Some(ref w1) = win_1w {
            sum_1w += w1.remaining_pct;
            cnt_1w += 1;
        }

        let eff_primary = win_5h
            .as_ref()
            .or(win_1w.as_ref())
            .map(|w| w.remaining_pct)
            .unwrap_or(0.0);
        let status = if week_locked {
            QuotaStatus::WeekLocked
        } else if eff_primary <= EXHAUSTED_PCT {
            QuotaStatus::Exhausted5h
        } else if eff_primary < 25.0 {
            QuotaStatus::Low
        } else {
            QuotaStatus::Ready
        };

        let status_note = if is_current {
            String::new()
        } else if acc.last_seen_ms > 0 && now_ms > acc.last_seen_ms {
            let age_h = (now_ms - acc.last_seen_ms) / 3_600_000;
            if age_h >= 24 {
                format!("{}d前同步", age_h / 24)
            } else if age_h >= 1 {
                format!("{age_h}h前同步")
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let card = QuotaAccountCard {
            manual_until_ms: None,
            id: acc.email.to_ascii_lowercase(),
            email: acc.email.clone(),
            display_name,
            plan: simplify_agy_plan(&acc.plan),
            is_current,
            is_online: is_current,
            status,
            updated_at_ms: acc.last_seen_ms,
            win_5h,
            win_1w,
            status_note,
        };

        if status == QuotaStatus::WeekLocked && !is_current {
            let rst = card.win_1w.as_ref().map(|w| w.reset_at_ms).unwrap_or(0);
            if rst > now_ms {
                earliest_unlock_ms = Some(earliest_unlock_ms.map_or(rst, |cur| cur.min(rst)));
            }
            limited_accounts.push(card);
        } else {
            active_accounts.push(card);
        }
    }

    sort_active_quota_cards(&mut active_accounts, now_ms);
    sort_limited_quota_cards(&mut limited_accounts);

    let available_count = active_accounts
        .iter()
        .filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low))
        .count();
    let total_count = active_accounts.len() + limited_accounts.len();

    let recommended = weekly::recommend(&active_accounts, &QuotaPluginKind::AntigravityCli);

    QuotaProviderPanel {
        plugin_id: manifest.id.clone(),
        name: manifest.name.clone(),
        provider: manifest.provider.clone(),
        kind: manifest.kind.clone(),
        available_count,
        total_count,
        recommended,
        avg_5h_pct: (cnt_5h > 0).then(|| (sum_5h / cnt_5h as f64).round()),
        avg_1w_pct: (cnt_1w > 0).then(|| (sum_1w / cnt_1w as f64).round()),
        active_accounts,
        limited_accounts,
        earliest_unlock_ms,
        last_synced_ms: state.last_checked_ms,
        last_error: state.last_error.clone(),
    }
}

fn simplify_agy_plan(plan: &str) -> String {
    let low = plan.to_ascii_lowercase();
    if low.contains("ultra") {
        "Ultra".into()
    } else if low.contains("pro") {
        "Pro".into()
    } else if low.contains("free") {
        "Free".into()
    } else {
        plan.trim().chars().take(16).collect()
    }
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

#[derive(Deserialize)]
struct StaticQuotaRow {
    alias: String,
    #[serde(default)]
    remaining: Option<f64>,
    #[serde(default)]
    remaining_5h: Option<f64>,
    #[serde(default)]
    remaining_1w: Option<f64>,
    #[serde(default)]
    updated: String,
    #[serde(default)]
    window: String,
    #[serde(default)]
    reset: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    is_current: bool,
}

fn parse_static_quota_file(
    stem: &str,
    path: &Path,
    now_ms: i64,
) -> Option<(QuotaPluginInfo, Option<QuotaProviderPanel>)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || meta.len() > MAX_PLUGIN_FILE_BYTES {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let file: StaticQuotaFile = serde_json::from_str(&raw).ok()?;
    let provider = file.provider.trim();
    if provider.is_empty() || provider.len() > 48 {
        return None;
    }

    let mut active_accounts = Vec::new();
    let mut limited_accounts = Vec::new();
    for r in file.accounts {
        let alias = r.alias.trim();
        if alias.is_empty() || alias.len() > 96 {
            return None;
        }
        let mut w5 = r.remaining_5h;
        let mut w1 = r.remaining_1w;
        if let Some(rem) = r.remaining {
            if !(0.0..=100.0).contains(&rem) {
                return None;
            }
            if r.window.to_ascii_lowercase().contains("w") || r.window.contains("周") {
                if w1.is_none() {
                    w1 = Some(rem);
                }
            } else if w5.is_none() {
                w5 = Some(rem);
            }
        }
        if let Some(v) = w5 {
            if !(0.0..=100.0).contains(&v) {
                return None;
            }
        }
        if let Some(v) = w1 {
            if !(0.0..=100.0).contains(&v) {
                return None;
            }
        }
        let rst_ms = parse_rfc3339_to_epoch_ms(&r.reset).unwrap_or(0);
        let win_5h = w5.map(|p| QuotaWindow {
            remaining_pct: p,
            raw_pct: p,
            reset_at_ms: rst_ms,
            inferred_reset: false,
        });
        let win_1w = w1.map(|p| QuotaWindow {
            remaining_pct: p,
            raw_pct: p,
            reset_at_ms: if win_5h.is_none() { rst_ms } else { 0 },
            inferred_reset: false,
        });
        let primary = w5.or(w1).unwrap_or(0.0);
        let status = if w1.is_some_and(|w| w <= EXHAUSTED_PCT) {
            QuotaStatus::WeekLocked
        } else if primary <= EXHAUSTED_PCT {
            QuotaStatus::Exhausted5h
        } else if primary < 25.0 {
            QuotaStatus::Low
        } else {
            QuotaStatus::Ready
        };
        let card = QuotaAccountCard {
            manual_until_ms: None,
            id: alias.to_ascii_lowercase(),
            email: alias.to_string(),
            display_name: alias.split('@').next().unwrap_or(alias).to_string(),
            plan: r.plan,
            is_current: r.is_current,
            is_online: r.is_current,
            status,
            updated_at_ms: parse_rfc3339_to_epoch_ms(&r.updated).unwrap_or(now_ms),
            win_5h,
            win_1w,
            status_note: if !r.reset.is_empty() && rst_ms == 0 {
                r.reset
            } else {
                String::new()
            },
        };
        if status == QuotaStatus::WeekLocked && !card.is_current {
            limited_accounts.push(card);
        } else {
            active_accounts.push(card);
        }
    }

    sort_active_quota_cards(&mut active_accounts, now_ms);
    sort_limited_quota_cards(&mut limited_accounts);

    let available_count = active_accounts
        .iter()
        .filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low))
        .count();
    let total_count = active_accounts.len() + limited_accounts.len();
    let recommended = weekly::recommend(&active_accounts, &QuotaPluginKind::StaticSnapshot);

    let info = QuotaPluginInfo {
        id: stem.to_string(),
        name: format!("{provider} (快照)"),
        provider: provider.to_string(),
        kind: QuotaPluginKind::StaticSnapshot,
        version: "JSON".into(),
        description: format!("自定义静态快照文件 ({stem}.quota.json)"),
        builtin: false,
        installed: true,
        enabled: file.enabled,
        account_count: total_count,
        available_count,
        last_synced_ms: now_ms,
        last_error: String::new(),
    };

    let panel = file.enabled.then(|| QuotaProviderPanel {
        plugin_id: stem.to_string(),
        name: info.name.clone(),
        provider: provider.to_string(),
        kind: QuotaPluginKind::StaticSnapshot,
        available_count,
        total_count,
        recommended,
        avg_5h_pct: None,
        avg_1w_pct: None,
        active_accounts,
        limited_accounts,
        earliest_unlock_ms: None,
        last_synced_ms: now_ms,
        last_error: String::new(),
    });

    Some((info, panel))
}

// ============================================================================
// Pure-Std Helpers: RFC3339 Timestamp, PATH Lookup, JSON Extraction
// ============================================================================

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for &name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn title_case_short(s: &str) -> String {
    let mut chars = s.trim().chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::new();
    out.extend(first.to_uppercase());
    for c in chars.take(15) {
        out.extend(c.to_lowercase());
    }
    out
}

fn extract_json_object(trimmed: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        if v.is_object() {
            return Some(v);
        }
    }
    for line in trimmed.lines().rev() {
        let lt = line.trim();
        if lt.starts_with('{') && lt.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(lt) {
                if v.is_object() {
                    return Some(v);
                }
            }
        }
    }
    let s = trimmed.find('{')?;
    let e = trimmed.rfind('}')?;
    if e > s {
        if let Ok(v) = serde_json::from_str::<Value>(&trimmed[s..=e]) {
            if v.is_object() {
                return Some(v);
            }
        }
    }
    None
}

fn extract_first_email(text: &str) -> Option<String> {
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | ',' | ';' | '(' | ')')) {
        if let Some((local, domain)) = tok.split_once('@') {
            if !local.is_empty() && domain.contains('.') && !domain.ends_with('.') {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Parse RFC3339 date-time string (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`) into Unix epoch ms.
/// Guards against epoch-0 sentinel values (`<= 1970-01-02`).
pub fn parse_rfc3339_to_epoch_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits: String = after_dot.chars().take_while(|c| c.is_ascii_digit()).collect();
        rest = &after_dot[digits.len()..];
        if !digits.is_empty() {
            let padded = format!("{digits}000");
            millis = padded[..3].parse().unwrap_or(0);
        }
    }

    let tz_offset_secs: i64 = if rest.is_empty() || rest.eq_ignore_ascii_case("Z") {
        0
    } else if (rest.starts_with('+') || rest.starts_with('-')) && rest.len() >= 6 && rest.as_bytes()[3] == b':' {
        let sign = if rest.starts_with('+') { 1i64 } else { -1i64 };
        let th: i64 = rest[1..3].parse().ok()?;
        let tm: i64 = rest[4..6].parse().ok()?;
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs;
    if total_secs <= 86_400 {
        return None;
    }
    Some(total_secs * 1000 + millis)
}

/// Howard Hinnant's exact Gregorian civil-date to Unix epoch days algorithm.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rfc3339_parser_handles_utc_offsets_and_epoch_zero_guard() {
        assert_eq!(
            parse_rfc3339_to_epoch_ms("2026-12-13T10:00:00Z"),
            Some(1_797_156_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_ms("2026-12-13T18:00:00+08:00"),
            Some(1_797_156_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_epoch_ms("2026-12-13T05:00:00.250-05:00"),
            Some(1_797_156_000_250)
        );
        assert_eq!(parse_rfc3339_to_epoch_ms("1970-01-01T00:00:00Z"), None);
    }

    #[test]
    fn hot_plug_install_toggle_uninstall_lifecycle() {
        let dir = tempdir().unwrap();
        let initial = load_quota_dashboard_at(dir.path(), 1_797_156_000_000);
        assert_eq!(initial.plugins.len(), 2);
        assert!(initial.plugins.iter().all(|p| !p.installed));
        assert!(initial.panels.is_empty());

        // Install Codex plugin
        install_quota_plugin(dir.path(), "codex").unwrap();
        let d1 = load_quota_dashboard_at(dir.path(), 1_797_156_000_000);
        let codex = d1.plugins.iter().find(|p| p.id == "codex").unwrap();
        assert!(codex.installed && codex.enabled);
        assert_eq!(d1.panels.len(), 1);
        assert_eq!(d1.panels[0].provider, "Codex");

        // Disable keeps it installed but hides panel
        set_quota_plugin_enabled(dir.path(), "codex", false).unwrap();
        let d2 = load_quota_dashboard_at(dir.path(), 1_797_156_000_000);
        let codex2 = d2.plugins.iter().find(|p| p.id == "codex").unwrap();
        assert!(codex2.installed && !codex2.enabled);
        assert!(d2.panels.is_empty());

        // Uninstall removes manifest cleanly
        uninstall_quota_plugin(dir.path(), "codex", true).unwrap();
        let d3 = load_quota_dashboard_at(dir.path(), 1_797_156_000_000);
        assert!(!d3.plugins.iter().find(|p| p.id == "codex").unwrap().installed);
    }

    #[test]
    fn codex_panel_infers_expired_5h_reset_and_recommends_best() {
        let now_ms = 1_797_156_000_000i64;
        let manifest = builtin_plugin_manifests().remove(0);
        let state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount {
                    id: "1".into(),
                    alias: "current@example.test".into(),
                    plan: "Plus".into(),
                    at: now_ms - 10_000,
                    h: Some(49.0),
                    w: Some(45.0),
                    hr: Some(now_ms + 4 * 3_600_000),
                    wr: Some(now_ms + 6 * 86_400_000),
                    off: String::new(),
                },
                CodexStoredAccount {
                    id: "2".into(),
                    alias: "fresh@example.test".into(),
                    plan: "Plus".into(),
                    at: now_ms - 30_000_000,
                    h: Some(0.0),
                    w: Some(84.0),
                    hr: Some(now_ms - 3_600_000), // already passed -> infer 100%!
                    wr: Some(now_ms + 6 * 86_400_000),
                    off: "Codex 未登录".into(),
                },
            ],
            last_checked_ms: now_ms,
            last_error: String::new(),
        };
        let panel = build_codex_panel(&manifest, &state, now_ms);
        assert_eq!(panel.available_count, 2);
        assert_eq!(panel.total_count, 2);
        assert_eq!(panel.recommended.as_deref(), Some("fresh"));
        assert!(panel.active_accounts[0].is_current);
        assert_eq!(
            panel.active_accounts[1].win_5h.as_ref().unwrap().remaining_pct,
            100.0
        );
        assert!(panel.active_accounts[1].win_5h.as_ref().unwrap().inferred_reset);
    }

    #[test]
    fn antigravity_panel_separates_available_and_week_locked_accounts() {
        let now_ms = 1_797_156_000_000i64;
        let manifest = builtin_plugin_manifests().remove(1);
        let state = AgyPluginState {
            current: "online@example.test".into(),
            accounts: vec![
                AgyStoredAccount {
                    email: "online@example.test".into(),
                    alias: String::new(),
                    plan: "Google AI Pro".into(),
                    last_seen_ms: now_ms - 30_000,
                    h5_pct: Some(55.0),
                    h5_reset_ms: now_ms + 4 * 3_600_000,
                    wk_pct: Some(63.0),
                    wk_reset_ms: now_ms + 6 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "weeklyonly@example.test".into(),
                    alias: String::new(),
                    plan: "Google AI Pro".into(),
                    last_seen_ms: now_ms - 48 * 3_600_000,
                    h5_pct: None,
                    h5_reset_ms: 0,
                    wk_pct: Some(30.0),
                    wk_reset_ms: now_ms + 4 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "locked@example.test".into(),
                    alias: String::new(),
                    plan: "Google AI Pro".into(),
                    last_seen_ms: now_ms - 72 * 3_600_000,
                    h5_pct: None,
                    h5_reset_ms: 0,
                    wk_pct: Some(1.0),
                    wk_reset_ms: now_ms + 2 * 3_600_000,
                },
            ],
            last_checked_ms: now_ms,
            last_error: String::new(),
        };
        let panel = build_antigravity_panel(&manifest, &state, now_ms);
        assert_eq!(panel.available_count, 2);
        assert_eq!(panel.total_count, 3);
        assert_eq!(panel.recommended.as_deref(), Some("online"));
        assert_eq!(panel.active_accounts.len(), 2);
        assert_eq!(panel.limited_accounts.len(), 1);
        assert_eq!(panel.limited_accounts[0].display_name, "locked");
        assert_eq!(panel.earliest_unlock_ms, Some(now_ms + 2 * 3_600_000));
    }

    #[test]
    fn codex_sorting_pins_current_sorts_by_reset_time_and_treats_below_10_pct_as_limited() {
        let now_ms = 1_797_193_620_000i64;
        let min = 60_000i64;
        let manifest = builtin_plugin_manifests().remove(0);
        let mk = |name: &str, h: f64, w: f64, hr_mins: i64, off: &str, at_off: i64| CodexStoredAccount {
            id: name.into(),
            alias: format!("{name}@example.test"),
            plan: "Plus".into(),
            at: now_ms + at_off * min,
            h: Some(h),
            w: Some(w),
            hr: Some(now_ms + hr_mins * min),
            wr: Some(now_ms + 5 * 86_400_000),
            off: off.into(),
        };

        let state = CodexPluginState {
            accounts: vec![
                mk("acct_cur", 14.0, 24.0, 278, "", 0),          // current online -> #1 pinned
                mk("usable_late", 80.0, 50.0, 200, "off", -5),   // 5h >= 10%, resets +200m -> #3
                mk("usable_soon", 10.0, 40.0, 90, "off", -6),    // 5h == 10% (not < 10), resets +90m -> #2
                mk("acct_low4", 4.0, 38.0, 158, "off", -10),     // 5h < 10% -> limited, resets +158m -> #6
                mk("acct_low1", 1.0, 53.0, 42, "off", -20),      // 5h < 10% -> limited, resets +42m -> #5
                mk("acct_zero_soon", 0.0, 84.0, 9, "off", -22),  // 5h == 0% -> limited, resets +9m -> #4
                mk("acct_zero_late", 0.0, 37.0, 195, "off", -70),// 5h == 0% -> limited, resets +195m -> #7
            ],
            last_checked_ms: now_ms,
            last_error: String::new(),
        };

        let panel = build_codex_panel(&manifest, &state, now_ms);
        let order: Vec<&str> = panel
            .active_accounts
            .iter()
            .map(|c| c.display_name.as_str())
            .collect();
        assert_eq!(
            order,
            vec![
                "acct_cur",
                "usable_soon",
                "usable_late",
                "acct_zero_soon",
                "acct_low1",
                "acct_low4",
                "acct_zero_late",
            ]
        );

        // Display values for 5h < 10% accounts remain intact (not zeroed or folded into limited_accounts)
        assert!(panel.limited_accounts.is_empty());
        let low4 = panel
            .active_accounts
            .iter()
            .find(|c| c.display_name == "acct_low4")
            .unwrap();
        assert_eq!(low4.win_5h.as_ref().unwrap().remaining_pct, 4.0);
        assert_eq!(low4.status, QuotaStatus::Low);

        let low1 = panel
            .active_accounts
            .iter()
            .find(|c| c.display_name == "acct_low1")
            .unwrap();
        assert_eq!(low1.win_5h.as_ref().unwrap().remaining_pct, 1.0);
        assert_eq!(low1.status, QuotaStatus::Low);

        // Recommendation prefers non-limited (>= 10%) accounts rather than 1% with high weekly
        assert_eq!(panel.recommended.as_deref(), Some("usable_late"));
    }

    #[test]
    fn antigravity_sorting_pins_current_orders_by_reset_and_treats_below_10_pct_as_limited() {
        let now_ms = 1_797_193_620_000i64;
        let min = 60_000i64;
        let manifest = builtin_plugin_manifests().remove(1);
        let state = AgyPluginState {
            current: "cur@example.test".into(),
            accounts: vec![
                AgyStoredAccount {
                    email: "cur@example.test".into(),
                    alias: String::new(),
                    plan: "Pro".into(),
                    last_seen_ms: now_ms,
                    h5_pct: Some(5.0), // current online even with <10% stays pinned at #1
                    h5_reset_ms: now_ms + 240 * min,
                    wk_pct: Some(60.0),
                    wk_reset_ms: now_ms + 5 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "low9@example.test".into(),
                    alias: String::new(),
                    plan: "Pro".into(),
                    last_seen_ms: now_ms - 10 * min,
                    h5_pct: Some(9.5), // < 10% -> treated as limited in sort, still displays 9.5%
                    h5_reset_ms: now_ms + 30 * min,
                    wk_pct: Some(70.0),
                    wk_reset_ms: now_ms + 5 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "zero_soon@example.test".into(),
                    alias: String::new(),
                    plan: "Pro".into(),
                    last_seen_ms: now_ms - 20 * min,
                    h5_pct: Some(0.0),
                    h5_reset_ms: now_ms + 15 * min,
                    wk_pct: Some(50.0),
                    wk_reset_ms: now_ms + 5 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "refreshed@example.test".into(),
                    alias: String::new(),
                    plan: "Pro".into(),
                    last_seen_ms: now_ms - 300 * min,
                    h5_pct: Some(0.0),
                    h5_reset_ms: now_ms - 60 * min, // already refreshed -> 100%, earliest update
                    wk_pct: Some(48.0),
                    wk_reset_ms: now_ms + 6 * 86_400_000,
                },
                AgyStoredAccount {
                    email: "wkonly@example.test".into(),
                    alias: String::new(),
                    plan: "Pro".into(),
                    last_seen_ms: now_ms - 100 * min,
                    h5_pct: None,
                    h5_reset_ms: 0,
                    wk_pct: Some(30.4),
                    wk_reset_ms: now_ms + 4 * 86_400_000,
                },
            ],
            last_checked_ms: now_ms,
            last_error: String::new(),
        };

        let panel = build_antigravity_panel(&manifest, &state, now_ms);
        let order: Vec<&str> = panel
            .active_accounts
            .iter()
            .map(|c| c.display_name.as_str())
            .collect();
        assert_eq!(
            order,
            vec!["cur", "refreshed", "wkonly", "zero_soon", "low9"]
        );
        let low9 = panel
            .active_accounts
            .iter()
            .find(|c| c.display_name == "low9")
            .unwrap();
        assert_eq!(low9.win_5h.as_ref().unwrap().remaining_pct, 9.5);
        assert_eq!(low9.status, QuotaStatus::Low);
        let refreshed = panel
            .active_accounts
            .iter()
            .find(|c| c.display_name == "refreshed")
            .unwrap();
        assert_eq!(refreshed.win_5h.as_ref().unwrap().reset_at_ms, now_ms - 60 * min);
    }
}
