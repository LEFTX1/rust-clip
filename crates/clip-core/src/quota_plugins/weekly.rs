//! Manual weekly exclusions are local scheduling preferences. Never write these
//! to a plugin cache: the CLI replaces entire records on a live refresh.
use super::*;

pub(super) const FILE: &str = "weekly-limits.json";
pub(super) const OVERRIDES_FILE: &str = "manual-quota.json";
const FIVE_HOURS: i64 = 5 * 3_600_000;
const SEVEN_DAYS: i64 = 7 * 86_400_000;
pub(super) type Marks = HashMap<String, i64>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ManualWindowMark {
    pub(super) pct: f64,
    pub(super) marked_at_ms: i64,
    pub(super) expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct ManualAccountQuota {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) h5: Option<ManualWindowMark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) w1: Option<ManualWindowMark>,
}

impl ManualAccountQuota {
    fn is_empty(&self) -> bool { self.h5.is_none() && self.w1.is_none() }
    fn prune(&mut self, now: i64) {
        if self.h5.as_ref().is_some_and(|m| m.expires_at_ms <= now) { self.h5 = None; }
        if self.w1.as_ref().is_some_and(|m| m.expires_at_ms <= now) { self.w1 = None; }
    }
}

pub(super) type Overrides = HashMap<String, ManualAccountQuota>;

impl QuotaAccountCard {
    pub fn week_unlock_ms(&self) -> Option<i64> {
        self.manual_until_ms.or_else(|| self.win_1w.as_ref().map(|w| w.reset_at_ms).filter(|&t| t > 0))
    }
}

// Use the same full identity as the provider merge; short display names can collide
// and Codex record IDs can change on cache refresh.
pub(super) fn key(plugin: &str, email: &str) -> String {
    let raw = format!("{}\0{}", plugin.trim().to_ascii_lowercase(), email.trim().to_ascii_lowercase());
    clip_store::blake3_bytes(raw.as_bytes()).iter().map(|v| format!("{v:02x}")).collect()
}

pub(super) fn has_active_mark(marks: &Marks, plugin: &str, email: &str, now: i64) -> bool {
    marks.get(&key(plugin, email)).is_some_and(|&until| until > now)
}

pub(super) fn read_marks(dir: &Path) -> Result<Marks> {
    let path = dir.join(FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Marks::new()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > MAX_PLUGIN_FILE_BYTES {
        return Err(CoreError::Other("周限标记文件异常".into()));
    }
    serde_json::from_slice(&fs::read(path)?).map_err(|_| CoreError::Other("无法读取周限标记".into()))
}

pub fn set_manual_week_limit(dir: &Path, plugin: &str, email: &str, reset_ms: i64, enabled: bool) -> Result<()> {
    let _guard = lock_quota_state(dir)?;
    write_mark(dir, plugin, email, reset_ms, enabled, now_epoch_ms())
}

pub(super) fn write_mark(dir: &Path, plugin: &str, email: &str, reset_ms: i64, enabled: bool, now: i64) -> Result<()> {
    if plugin.trim().is_empty() || email.trim().is_empty() {
        return Err(CoreError::Other("缺少账号标识".into()));
    }
    let mut marks = read_marks(dir)?;
    marks.retain(|_, until| *until > now);
    let id = key(plugin, email);
    if enabled {
        if reset_ms > 0 && reset_ms <= now {
            return Err(CoreError::Other("周额度已重置，请刷新后再标记".into()));
        }
        marks.insert(id, if reset_ms > now { reset_ms } else { now.saturating_add(SEVEN_DAYS) });
    } else {
        marks.remove(&id);
    }
    save_marks(dir, &marks)
}

pub(super) fn save_marks(dir: &Path, marks: &Marks) -> Result<()> {
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, &marks).map_err(|_| CoreError::Other("无法保存周限标记".into()))?;
    if tmp.as_file().metadata()?.len() > MAX_PLUGIN_FILE_BYTES {
        return Err(CoreError::Other("周限标记过多".into()));
    }
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(FILE)).map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

pub(super) fn read_overrides(dir: &Path) -> Result<Overrides> {
    let path = dir.join(OVERRIDES_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Overrides::new()),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > MAX_PLUGIN_FILE_BYTES {
        return Err(CoreError::Other("手动额度标记文件异常".into()));
    }
    serde_json::from_slice(&fs::read(path)?).map_err(|_| CoreError::Other("无法读取手动额度标记".into()))
}

fn save_overrides(dir: &Path, overrides: &Overrides) -> Result<()> {
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, overrides).map_err(|_| CoreError::Other("无法保存手动额度标记".into()))?;
    if tmp.as_file().metadata()?.len() > MAX_PLUGIN_FILE_BYTES {
        return Err(CoreError::Other("手动额度标记过多".into()));
    }
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(OVERRIDES_FILE)).map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

pub fn set_manual_quota_override(
    dir: &Path,
    plugin: &str,
    email: &str,
    window: QuotaWindowKind,
    pct: Option<f64>,
    reset_ms: i64,
) -> Result<()> {
    let _guard = lock_quota_state(dir)?;
    write_override(dir, plugin, email, window, pct, reset_ms, now_epoch_ms())
}

pub(super) fn write_override(
    dir: &Path,
    plugin: &str,
    email: &str,
    window: QuotaWindowKind,
    pct: Option<f64>,
    reset_ms: i64,
    now: i64,
) -> Result<()> {
    if plugin.trim().is_empty() || email.trim().is_empty() {
        return Err(CoreError::Other("缺少账号标识".into()));
    }
    let mut overrides = read_overrides(dir)?;
    overrides.retain(|_, q| { q.prune(now); !q.is_empty() });
    let id = key(plugin, email);
    match pct {
        Some(v) => {
            let clamped = v.clamp(0.0, 100.0).round();
            let fallback = match window {
                QuotaWindowKind::H5 => FIVE_HOURS,
                QuotaWindowKind::W1 => SEVEN_DAYS,
            };
            let expires_at_ms = if reset_ms > now { reset_ms } else { now.saturating_add(fallback) };
            let mark = ManualWindowMark { pct: clamped, marked_at_ms: now, expires_at_ms };
            let entry = overrides.entry(id).or_default();
            match window {
                QuotaWindowKind::H5 => entry.h5 = Some(mark),
                QuotaWindowKind::W1 => entry.w1 = Some(mark),
            }
        }
        None => {
            if let Some(entry) = overrides.get_mut(&id) {
                match window {
                    QuotaWindowKind::H5 => entry.h5 = None,
                    QuotaWindowKind::W1 => entry.w1 = None,
                }
                if entry.is_empty() { overrides.remove(&id); }
            }
        }
    }
    save_overrides(dir, &overrides)
}

pub(super) fn clear_account_overrides(dir: &Path, plugin: &str, email_or_id: &str) -> Result<()> {
    let mut overrides = read_overrides(dir)?;
    if overrides.remove(&key(plugin, email_or_id)).is_some() {
        save_overrides(dir, &overrides)?;
    }
    Ok(())
}

fn apply_window_override(slot: &mut Option<QuotaWindow>, mark: &ManualWindowMark) {
    match slot {
        Some(win) => {
            win.remaining_pct = mark.pct;
            win.manual_override = true;
            win.inferred_reset = false;
        }
        None => {
            *slot = Some(QuotaWindow {
                remaining_pct: mark.pct,
                raw_pct: mark.pct,
                reset_at_ms: mark.expires_at_ms,
                inferred_reset: false,
                manual_override: true,
            });
        }
    }
}

pub(super) fn apply_quota_overrides(panel: &mut QuotaProviderPanel, overrides: &Overrides, now: i64) {
    let limited = std::mem::take(&mut panel.limited_accounts);
    let mut active = Vec::with_capacity(panel.active_accounts.len());
    let mut affected = false;
    for mut c in panel.active_accounts.drain(..).chain(limited) {
        let mut card_changed = false;
        if let Some(ov) = overrides.get(&key(&panel.plugin_id, &c.email)) {
            if let Some(m) = ov.h5.as_ref().filter(|m| m.expires_at_ms > now && c.updated_at_ms <= m.marked_at_ms) {
                apply_window_override(&mut c.win_5h, m);
                card_changed = true;
            }
            if let Some(m) = ov.w1.as_ref().filter(|m| m.expires_at_ms > now && c.updated_at_ms <= m.marked_at_ms) {
                apply_window_override(&mut c.win_1w, m);
                card_changed = true;
            }
        }
        if card_changed {
            affected = true;
            let h5 = c.win_5h.as_ref().map(|w| w.remaining_pct);
            let w1 = c.win_1w.as_ref().map(|w| w.remaining_pct);
            c.status = if w1.is_some_and(|w| w <= WEEKLY_LOCK_PCT) {
                QuotaStatus::WeekLocked
            } else if h5.is_some_and(|h| h <= EXHAUSTED_PCT) {
                QuotaStatus::Exhausted5h
            } else if [h5, w1].into_iter().flatten().min_by(f64::total_cmp).is_some_and(|m| m < 20.0) {
                QuotaStatus::Low
            } else {
                QuotaStatus::Ready
            };
        }
        let manual_week_locked = c.status == QuotaStatus::WeekLocked && c.win_1w.as_ref().is_some_and(|w| w.manual_override);
        if manual_week_locked || (c.status == QuotaStatus::WeekLocked && !c.is_current) {
            panel.limited_accounts.push(c);
        } else {
            active.push(c);
        }
    }
    panel.active_accounts = active;
    if affected {
        sort_active_quota_cards(&mut panel.active_accounts, now);
        sort_limited_quota_cards(&mut panel.limited_accounts);
        panel.earliest_unlock_ms = panel.limited_accounts.iter().filter_map(QuotaAccountCard::week_unlock_ms).filter(|&t| t > now).min();
        panel.available_count = panel.active_accounts.iter().filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low)).count();
        panel.recommended = recommend(&panel.active_accounts, &panel.kind);
    }
}

pub(super) fn apply(panel: &mut QuotaProviderPanel, marks: &Marks, now: i64) {
    let limited = std::mem::take(&mut panel.limited_accounts);
    let mut active = Vec::with_capacity(panel.active_accounts.len());
    let mut affected = false;
    for mut c in panel.active_accounts.drain(..).chain(limited) {
        if let Some(&until) = marks.get(&key(&panel.plugin_id, &c.email)) && until > now {
            c.manual_until_ms = Some(until);
            c.status = QuotaStatus::WeekLocked;
            affected = true;
            panel.limited_accounts.push(c);
        } else if c.status == QuotaStatus::WeekLocked && !c.is_current {
            panel.limited_accounts.push(c);
        } else {
            active.push(c);
        }
    }
    panel.active_accounts = active;
    if affected {
        sort_limited_quota_cards(&mut panel.limited_accounts);
        panel.earliest_unlock_ms = panel.limited_accounts.iter().filter_map(QuotaAccountCard::week_unlock_ms).filter(|&t| t > now).min();
        panel.available_count = panel.active_accounts.iter().filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low)).count();
        panel.recommended = recommend(&panel.active_accounts, &panel.kind);
    }
}

pub(super) fn recommend(cards: &[QuotaAccountCard], kind: &QuotaPluginKind) -> Option<String> {
    let usable = |c: &&QuotaAccountCard| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low);
    let score = |c: &QuotaAccountCard| {
        let h = c.win_5h.as_ref().map(|w| w.remaining_pct);
        let w = c.win_1w.as_ref().map(|w| w.remaining_pct);
        match kind {
            QuotaPluginKind::CodexCli => h.unwrap_or(100.) * 0.65 + w.unwrap_or(100.) * 0.35,
            QuotaPluginKind::AntigravityCli => {
                let pct = h.or(w).unwrap_or(0.);
                pct + if c.is_current && pct >= 20. { 15. } else { 0. }
            }
            QuotaPluginKind::StaticSnapshot => 0.,
        }
    };
    let best = if *kind == QuotaPluginKind::StaticSnapshot {
        cards.iter().find(|c| !is_sort_quota_limited(c)).or_else(|| cards.iter().find(usable))
    } else {
        cards.iter().filter(usable).max_by(|a, b| {
            is_sort_quota_limited(b).cmp(&is_sort_quota_limited(a)).then_with(|| score(a).total_cmp(&score(b)))
        })
    };
    best.map(|c| c.display_name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_800_000_000_000;

    #[test]
    fn codex_low_week_survives_five_hour_refresh_and_undo() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = builtin_plugin_manifests().remove(0);
        let mut state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "a".into(), alias: "demo@one.test".into(), at: NOW, h: Some(100.), w: Some(6.), hr: Some(NOW + 3000), wr: Some(NOW + 8000), ..Default::default() },
                CodexStoredAccount { id: "b".into(), alias: "other@two.test".into(), off: "off".into(), at: NOW, h: Some(13.), w: Some(30.), hr: Some(NOW + 9000), wr: Some(NOW + 8000), ..Default::default() },
            ],
            ..Default::default()
        };
        let view = |st: &CodexPluginState, t| {
            let mut p = build_codex_panel(&manifest, st, t);
            apply(&mut p, &read_marks(dir.path()).unwrap(), t);
            p
        };
        assert_eq!(view(&state, NOW).recommended.as_deref(), Some("demo"));
        write_mark(dir.path(), "codex", "DEMO@one.test", NOW + 8000, true, NOW).unwrap();
        state.accounts[0].id = "new".into();
        let p = view(&state, NOW + 4000);
        assert_eq!((p.available_count, p.total_count), (1, 2));
        assert_eq!(p.recommended.as_deref(), Some("other"));
        let card = &p.limited_accounts[0];
        assert!(card.is_current && card.status == QuotaStatus::WeekLocked);
        assert_eq!(card.win_1w.as_ref().unwrap().remaining_pct, 6.);
        assert_eq!(p.earliest_unlock_ms, Some(NOW + 8000));
        assert_eq!(view(&state, NOW + 8000).available_count, 2);
        write_mark(dir.path(), "codex", "demo@one.test", 0, false, NOW + 6000).unwrap();
        assert_eq!(view(&state, NOW + 6000).available_count, 2);
    }

    #[test]
    fn dashboard_projection_scopes_by_plugin_and_full_email() {
        let dir = tempfile::tempdir().unwrap();
        let data = r#"{"provider":"Demo","accounts":[{"alias":"name@one.test","remaining_1w":8},{"alias":"name@two.test","remaining_1w":12}]}"#;
        for id in ["left", "right"] {
            fs::write(dir.path().join(format!("{id}.quota.json")), data).unwrap();
        }
        let load = |t| load_quota_dashboard_at(dir.path(), t);
        write_mark(dir.path(), "left", "name@one.test", 0, true, NOW).unwrap();
        let d = load(NOW + 1000);
        assert_eq!((d.total_available, d.total_accounts), (3, 4));
        assert_eq!(d.panels[0].active_accounts[0].email, "name@two.test");
        assert_eq!(d.panels[1].available_count, 2);
        assert_eq!(d.plugins.iter().find(|p| p.id == "left").unwrap().available_count, 1);
        assert_eq!(load(NOW + SEVEN_DAYS).total_available, 4);
        assert!(!fs::read_to_string(dir.path().join(FILE)).unwrap().contains("one.test"));
        write_mark(dir.path(), "left", "name@two.test", 0, true, NOW + 1).unwrap();
        assert!(load(NOW + 2).panels[0].recommended.is_none());
        write_mark(dir.path(), "left", "name@one.test", 0, false, NOW + 3).unwrap();
        assert_eq!(load(NOW + 4).total_available, 3);
        assert_eq!(fs::read_to_string(dir.path().join("left.quota.json")).unwrap(), data);
    }

    #[test]
    fn undo_does_not_unlock_an_actual_antigravity_limit() {
        let dir = tempfile::tempdir().unwrap();
        let m = builtin_plugin_manifests().remove(1);
        let mut st = AgyPluginState {
            accounts: vec![AgyStoredAccount { email: "user@example.test".into(), wk_pct: Some(9.), wk_reset_ms: NOW + 10000, ..Default::default() }],
            ..Default::default()
        };
        let load = |s: &AgyPluginState| {
            let mut p = build_antigravity_panel(&m, s, NOW);
            apply(&mut p, &read_marks(dir.path()).unwrap(), NOW);
            p
        };
        write_mark(dir.path(), &m.id, "user@example.test", NOW + 10000, true, NOW).unwrap();
        assert_eq!(load(&st).available_count, 0);
        st.accounts[0].wk_pct = Some(0.);
        assert!(load(&st).limited_accounts[0].manual_until_ms.is_some());
        write_mark(dir.path(), &m.id, "user@example.test", 0, false, NOW).unwrap();
        let p = load(&st);
        assert!(p.limited_accounts[0].manual_until_ms.is_none() && p.available_count == 0 && p.recommended.is_none());
    }

    #[test]
    fn manual_h5_override_marks_low_sorts_limited_and_hides_email_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = builtin_plugin_manifests().remove(0);
        let state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "a".into(), alias: "first@example.test".into(), at: NOW - 1000, h: Some(85.), w: Some(90.), hr: Some(NOW + 5000), wr: Some(NOW + 9000), ..Default::default() },
                CodexStoredAccount { id: "b".into(), alias: "second@example.test".into(), at: NOW - 1000, h: Some(70.), w: Some(80.), hr: Some(NOW + 6000), wr: Some(NOW + 9000), ..Default::default() },
            ],
            ..Default::default()
        };
        write_override(dir.path(), "codex", "FIRST@example.test", QuotaWindowKind::H5, Some(8.4), NOW + 5000, NOW).unwrap();
        let mut p = build_codex_panel(&manifest, &state, NOW);
        apply_quota_overrides(&mut p, &read_overrides(dir.path()).unwrap(), NOW);
        assert_eq!(p.active_accounts[0].email, "second@example.test");
        let first = &p.active_accounts[1];
        assert_eq!(first.email, "first@example.test");
        assert_eq!(first.status, QuotaStatus::Low);
        let w5 = first.win_5h.as_ref().unwrap();
        assert_eq!(w5.remaining_pct, 8.0);
        assert!(w5.manual_override);
        assert!(is_sort_quota_limited(first));
        assert_eq!(p.recommended.as_deref(), Some("second"));
        assert!(!fs::read_to_string(dir.path().join(OVERRIDES_FILE)).unwrap().contains("example.test"));
    }

    #[test]
    fn manual_w1_zero_moves_to_limited_and_undo_restores_ready() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = builtin_plugin_manifests().remove(0);
        let state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "a".into(), alias: "alpha@example.test".into(), at: NOW - 1000, h: Some(90.), w: Some(75.), hr: Some(NOW + 5000), wr: Some(NOW + 9000), ..Default::default() },
            ],
            ..Default::default()
        };
        let load = |t| {
            let mut p = build_codex_panel(&manifest, &state, t);
            apply_quota_overrides(&mut p, &read_overrides(dir.path()).unwrap(), t);
            p
        };
        write_override(dir.path(), "codex", "alpha@example.test", QuotaWindowKind::W1, Some(0.0), NOW + 9000, NOW).unwrap();
        let p1 = load(NOW + 100);
        assert!(p1.active_accounts.is_empty());
        assert_eq!(p1.limited_accounts.len(), 1);
        assert_eq!(p1.limited_accounts[0].status, QuotaStatus::WeekLocked);
        assert!(p1.limited_accounts[0].win_1w.as_ref().unwrap().manual_override);
        assert_eq!(p1.available_count, 0);

        write_override(dir.path(), "codex", "alpha@example.test", QuotaWindowKind::W1, None, 0, NOW + 200).unwrap();
        let p2 = load(NOW + 200);
        assert_eq!(p2.active_accounts.len(), 1);
        assert!(p2.limited_accounts.is_empty());
        assert_eq!(p2.active_accounts[0].status, QuotaStatus::Ready);
        assert_eq!(p2.active_accounts[0].win_1w.as_ref().unwrap().remaining_pct, 75.0);
        assert!(!p2.active_accounts[0].win_1w.as_ref().unwrap().manual_override);
    }

    #[test]
    fn newer_live_probe_and_reset_expiry_supersede_manual_override() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = builtin_plugin_manifests().remove(0);
        write_override(dir.path(), "codex", "demo@example.test", QuotaWindowKind::H5, Some(5.0), NOW + 10_000, NOW).unwrap();
        let overrides = read_overrides(dir.path()).unwrap();

        // Newer live CLI probe supersedes older manual mark.
        let newer_state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "a".into(), alias: "demo@example.test".into(), at: NOW + 1, h: Some(66.), w: Some(80.), hr: Some(NOW + 10_000), wr: Some(NOW + 50_000), ..Default::default() },
            ],
            ..Default::default()
        };
        let mut p_newer = build_codex_panel(&manifest, &newer_state, NOW + 1);
        apply_quota_overrides(&mut p_newer, &overrides, NOW + 1);
        let w5 = p_newer.active_accounts[0].win_5h.as_ref().unwrap();
        assert_eq!(w5.remaining_pct, 66.0);
        assert!(!w5.manual_override);
        assert_eq!(p_newer.active_accounts[0].status, QuotaStatus::Ready);

        // Expiry at reset_at_ms restores normal evaluation even with older probe timestamp.
        let stale_state = CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "a".into(), alias: "demo@example.test".into(), at: NOW - 100, h: Some(66.), w: Some(80.), hr: Some(NOW + 10_000), wr: Some(NOW + 50_000), ..Default::default() },
            ],
            ..Default::default()
        };
        let mut p_exp = build_codex_panel(&manifest, &stale_state, NOW + 10_000);
        apply_quota_overrides(&mut p_exp, &overrides, NOW + 10_000);
        let w5_exp = p_exp.active_accounts[0].win_5h.as_ref().unwrap();
        assert_eq!(w5_exp.remaining_pct, 100.0);
        assert!(!w5_exp.manual_override);
    }
}
