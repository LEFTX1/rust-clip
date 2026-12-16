use clip_store::RetentionPolicy;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// Slowest (0) through fastest (4). Applied on the next scroll step.
    pub scroll_speed: u8,
    /// Main popup size in device-independent pixels. Preview keeps its own bounds.
    pub popup_size: Option<[u32; 2]>,
    pub intercept_win_v: bool,
    pub capture_paused: bool,
    pub stealth_paste: bool,
    pub stealth_restore_delay_ms: u64,
    pub paste_stack_mode: bool,
    pub file_snapshot_enabled: bool,
    pub file_snapshot_max_mb: u64,
    pub file_snapshot_budget_mb: u64,
    pub max_hot_items: u64,
    pub max_age_days: u64,
    pub app_blacklist: Vec<String>,
    pub skip_detected_secrets: bool,
    pub backdrop: String, // "acrylic" | "mica" | "solid"
    pub dark_mode: bool,
    pub theme_mode: String, // "dark" | "light" | "system"
    pub follow_system_accent: bool,
    pub mcp_enabled: bool,
    pub mcp_include_sensitive: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            scroll_speed: 2,
            popup_size: None,
            intercept_win_v: true,
            capture_paused: false,
            stealth_paste: false,
            stealth_restore_delay_ms: 280,
            paste_stack_mode: false,
            file_snapshot_enabled: true,
            file_snapshot_max_mb: 10,
            file_snapshot_budget_mb: 2048,
            max_hot_items: 50_000,
            max_age_days: 365,
            app_blacklist: vec![
                "keepass.exe".into(),
                "keepassxc.exe".into(),
                "bitwarden.exe".into(),
                "1password.exe".into(),
                "enpass.exe".into(),
                "lastpass.exe".into(),
                "dashlane.exe".into(),
            ],
            skip_detected_secrets: false,
            backdrop: "acrylic".into(),
            dark_mode: true,
            theme_mode: "dark".into(),
            follow_system_accent: true,
            mcp_enabled: false,
            mcp_include_sensitive: false,
        }
    }
}

impl AppConfig {
    pub fn default_data_dir() -> PathBuf {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            PathBuf::from(local).join("rust-clip")
        } else {
            PathBuf::from(".rust-clip-data")
        }
    }

    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }

    pub fn load_or_default(data_dir: &Path) -> Self {
        let path = Self::config_path(data_dir);
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let mut cfg: Self = serde_json::from_str(&raw).unwrap_or_default();
                // Migrate only the old shipped default. Preserve explicit smaller caps.
                if cfg.file_snapshot_max_mb == 50 && !raw.contains("\"file_snapshot_budget_mb\"") {
                    cfg.file_snapshot_max_mb = 10;
                }
                cfg
            }
            Err(_) => {
                let cfg = Self::default();
                let _ = cfg.save(data_dir);
                cfg
            }
        }
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        fs::create_dir_all(data_dir)?;
        let path = Self::config_path(data_dir);
        let tmp = data_dir.join(".config.json.tmp");
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, content)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn is_app_blacklisted(&self, process_name: &str) -> bool {
        let lower = process_name.to_ascii_lowercase();
        self.app_blacklist
            .iter()
            .any(|b| b.to_ascii_lowercase() == lower)
    }

    pub fn retention_policy(&self) -> RetentionPolicy {
        RetentionPolicy {
            max_hot_items: self.max_hot_items,
            max_age_days: self.max_age_days,
        }
    }
}

#[cfg(test)]
mod popup_size_tests {
    use super::*;

    #[test]
    fn old_settings_and_custom_popup_dimensions_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(AppConfig::config_path(dir.path()), r#"{"capture_paused":true}"#).unwrap();
        let mut config = AppConfig::load_or_default(dir.path());
        assert_eq!(config.popup_size, None);
        assert_eq!(config.scroll_speed, 2);
        config.scroll_speed = 4;
        config.popup_size = Some([452, 810]);
        config.save(dir.path()).unwrap();
        let restored = AppConfig::load_or_default(dir.path());
        assert!(restored.capture_paused);
        assert_eq!(restored.scroll_speed, 4);
        assert_eq!(restored.popup_size, Some([452, 810]));
    }
}
