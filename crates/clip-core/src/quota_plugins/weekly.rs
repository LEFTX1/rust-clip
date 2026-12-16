//! Manual weekly exclusions are local scheduling preferences. Never write these
//! to a plugin cache: the CLI replaces entire records on a live refresh.
use super::*;

const FILE: &str = "weekly-limits.json";
const SEVEN_DAYS: i64 = 7 * 86_400_000;
type Marks = HashMap<String, i64>;

impl QuotaAccountCard {
    pub fn week_unlock_ms(&self) -> Option<i64> {
        self.manual_until_ms.or_else(|| {
            self.win_1w
                .as_ref()
                .map(|w| w.reset_at_ms)
                .filter(|&t| t > 0)
        })
    }
}

// Use the same full identity as the provider merge. Short display names can
// collide, and the Codex record id can change on a cache refresh.
fn key(plugin: &str, email: &str) -> String {
    let value = format!(
        "{}\0{}",
        plugin.trim().to_ascii_lowercase(),
        email.trim().to_ascii_lowercase()
    );
    clip_store::blake3_bytes(value.as_bytes())
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect()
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
    serde_json::from_slice(&fs::read(path)?)
        .map_err(|_| CoreError::Other("无法读取周限标记".into()))
}

pub fn set_manual_week_limit(
    dir: &Path,
    plugin: &str,
    email: &str,
    reset_ms: i64,
    enabled: bool,
) -> Result<()> {
    write_mark(dir, plugin, email, reset_ms, enabled, now_epoch_ms())
}

fn write_mark(
    dir: &Path,
    plugin: &str,
    email: &str,
    reset_ms: i64,
    enabled: bool,
    now: i64,
) -> Result<()> {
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
        let end = if reset_ms > now {
            reset_ms
        } else {
            now.saturating_add(SEVEN_DAYS)
        };
        marks.insert(id, end);
    } else {
        marks.remove(&id);
    }
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, &marks)
        .map_err(|_| CoreError::Other("无法保存周限标记".into()))?;
    if tmp.as_file().metadata()?.len() > MAX_PLUGIN_FILE_BYTES {
        return Err(CoreError::Other("周限标记过多".into()));
    }
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(FILE))
        .map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

pub(super) fn apply(panel: &mut QuotaProviderPanel, marks: &Marks, now: i64) {
    let mut limited = std::mem::take(&mut panel.limited_accounts);
    let mut active = Vec::with_capacity(panel.active_accounts.len());
    let mut affected = false;
    for mut c in panel.active_accounts.drain(..).chain(limited.drain(..)) {
        if let Some(&until) = marks.get(&key(&panel.plugin_id, &c.email))
            && until > now
        {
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
        panel.earliest_unlock_ms = panel
            .limited_accounts
            .iter()
            .filter_map(QuotaAccountCard::week_unlock_ms)
            .filter(|&t| t > now)
            .min();
        panel.available_count = panel
            .active_accounts
            .iter()
            .filter(|c| matches!(c.status, QuotaStatus::Ready | QuotaStatus::Low))
            .count();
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
        cards
            .iter()
            .find(|c| !is_sort_quota_limited(c))
            .or_else(|| cards.iter().find(usable))
    } else {
        cards.iter().filter(usable).max_by(|a, b| {
            is_sort_quota_limited(b)
                .cmp(&is_sort_quota_limited(a))
                .then_with(|| score(a).total_cmp(&score(b)))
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
                CodexStoredAccount {
                    id: "a".into(),
                    alias: "demo@one.test".into(),
                    at: NOW,
                    h: Some(100.),
                    w: Some(6.),
                    hr: Some(NOW + 3000),
                    wr: Some(NOW + 8000),
                    ..Default::default()
                },
                CodexStoredAccount {
                    id: "b".into(),
                    alias: "other@two.test".into(),
                    off: "off".into(),
                    at: NOW,
                    h: Some(13.),
                    w: Some(30.),
                    hr: Some(NOW + 9000),
                    wr: Some(NOW + 8000),
                    ..Default::default()
                },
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
        assert!(card.is_current);
        assert_eq!(card.status, QuotaStatus::WeekLocked);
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
        assert_eq!(
            d.plugins
                .iter()
                .find(|p| p.id == "left")
                .unwrap()
                .available_count,
            1
        );
        assert_eq!(load(NOW + SEVEN_DAYS).total_available, 4);
        assert!(
            !fs::read_to_string(dir.path().join(FILE))
                .unwrap()
                .contains("one.test")
        );
        write_mark(dir.path(), "left", "name@two.test", 0, true, NOW + 1).unwrap();
        assert!(load(NOW + 2).panels[0].recommended.is_none());
        write_mark(dir.path(), "left", "name@one.test", 0, false, NOW + 3).unwrap();
        assert_eq!(load(NOW + 4).total_available, 3);
        assert_eq!(
            fs::read_to_string(dir.path().join("left.quota.json")).unwrap(),
            data
        );
    }
    #[test]
    fn undo_does_not_unlock_an_actual_antigravity_limit() {
        let dir = tempfile::tempdir().unwrap();
        let m = builtin_plugin_manifests().remove(1);
        let mut st = AgyPluginState {
            accounts: vec![AgyStoredAccount {
                email: "user@example.test".into(),
                wk_pct: Some(9.),
                wk_reset_ms: NOW + 10000,
                ..Default::default()
            }],
            ..Default::default()
        };
        let load = |s: &AgyPluginState| {
            let mut p = build_antigravity_panel(&m, s, NOW);
            apply(&mut p, &read_marks(dir.path()).unwrap(), NOW);
            p
        };
        write_mark(
            dir.path(),
            &m.id,
            "user@example.test",
            NOW + 10000,
            true,
            NOW,
        )
        .unwrap();
        assert_eq!(load(&st).available_count, 0);
        st.accounts[0].wk_pct = Some(0.);
        assert!(load(&st).limited_accounts[0].manual_until_ms.is_some());
        write_mark(dir.path(), &m.id, "user@example.test", 0, false, NOW).unwrap();
        let p = load(&st);
        assert!(p.limited_accounts[0].manual_until_ms.is_none());
        assert_eq!(p.available_count, 0);
        assert!(p.recommended.is_none());
    }
}
