//! Separate from capture settings so per-event config clones never copy the menu.
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MenuKey {
    Accounts,
    Pinned,
    Media,
    Vault,
    Snippets,
    Picture,
    Files,
    Document,
    Pdf,
    Sheet,
    Slides,
    Video,
    Audio,
    Archive,
    Code,
    Other,
    Search,
    Pin,
    More,
    Theme,
    Settings,
}
use MenuKey::*;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Main,
    Filters,
    Tools,
}
impl Section {
    pub fn candidates(self) -> &'static [MenuKey] {
        match self {
            Self::Main => &[
                Accounts, Pinned, Media, Vault, Snippets, Picture, Files, Document, Pdf, Sheet,
                Slides, Video, Audio, Archive, Code, Other,
            ],
            Self::Filters => &[
                Picture, Files, Document, Pdf, Sheet, Slides, Video, Audio, Archive, Code, Other,
            ],
            Self::Tools => &[Search, Pin, More, Theme, Settings],
        }
    }
    pub fn capacity(self) -> usize {
        if self == Self::Main {
            4
        } else {
            self.candidates().len()
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MenuLayout {
    pub main: Vec<MenuKey>,
    pub filters: Vec<MenuKey>,
    pub tools: Vec<MenuKey>,
}
impl Default for MenuLayout {
    fn default() -> Self {
        Self {
            main: vec![Accounts, Pinned, Media, Vault],
            filters: Section::Filters.candidates().to_vec(),
            tools: Section::Tools.candidates().to_vec(),
        }
    }
}
impl MenuLayout {
    pub fn get(&self, part: Section) -> &[MenuKey] {
        match part {
            Section::Main => &self.main,
            Section::Filters => &self.filters,
            Section::Tools => &self.tools,
        }
    }
    fn list(&mut self, part: Section) -> &mut Vec<MenuKey> {
        match part {
            Section::Main => &mut self.main,
            Section::Filters => &mut self.filters,
            Section::Tools => &mut self.tools,
        }
    }
    pub fn load(dir: &Path) -> Self {
        let Ok(data) = std::fs::read(dir.join("menu.json")) else {
            return Self::default();
        };
        let Ok(mut menu) = serde_json::from_slice::<Self>(&data) else {
            return Self::default();
        };
        for section in [Section::Main, Section::Filters, Section::Tools] {
            let mut keys = Vec::new();
            for &k in menu.get(section) {
                if section.candidates().contains(&k)
                    && !keys.contains(&k)
                    && keys.len() < section.capacity()
                {
                    keys.push(k)
                }
            }
            *menu.list(section) = keys;
        }
        if !menu.tools.contains(&More) {
            menu.tools.push(More)
        }
        menu
    }
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let tmp = dir.join(".menu.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, dir.join("menu.json"))
    }
    pub fn toggle(&mut self, part: Section, key: MenuKey, has_templates: bool) -> bool {
        if key == More || !part.candidates().contains(&key) {
            return false;
        }
        let list = self.list(part);
        if let Some(i) = list.iter().position(|&k| k == key) {
            list.remove(i);
            return true;
        }
        if part == Section::Main && !has_templates && list.len() >= part.capacity() {
            list.retain(|&k| k != Snippets);
        }
        if list.len() >= part.capacity() {
            return false;
        }
        list.push(key);
        true
    }
    pub fn shift(&mut self, part: Section, key: MenuKey, forward: bool, has_templates: bool) {
        let list = self.list(part);
        let Some(i) = list.iter().position(|&k| k == key) else {
            return;
        };
        let visible = |&j: &usize| has_templates || list[j] != Snippets;
        let next = if forward {
            (i + 1..list.len()).find(visible)
        } else {
            (0..i).rev().find(visible)
        };
        if let Some(j) = next {
            list.swap(i, j)
        }
    }
    pub fn reset(&mut self, part: Section) {
        *self.list(part) = Self::default().get(part).to_vec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn round_trip_edit_reset() {
        let dir = tempfile::tempdir().unwrap();
        let mut menu = MenuLayout::default();
        assert!(menu.toggle(Section::Main, Vault, false));
        assert!(menu.toggle(Section::Main, Pdf, false));
        assert!(!menu.toggle(Section::Main, Audio, false));
        assert!(menu.toggle(Section::Filters, Archive, false));
        menu.shift(Section::Main, Pdf, false, false);
        assert_eq!(menu.main, [Accounts, Pinned, Pdf, Media]);
        assert!(menu.toggle(Section::Tools, Theme, false));
        assert!(!menu.toggle(Section::Tools, More, false));
        menu.save(dir.path()).unwrap();
        assert_eq!(menu, MenuLayout::load(dir.path()));
        menu.reset(Section::Main);
        assert_eq!(menu.main, MenuLayout::default().main);
        assert!(!menu.filters.contains(&Archive));
        std::fs::write(
            dir.path().join("menu.json"),
            br#"{"main":["pin","media","media"],"filters":[],"tools":[]}"#,
        )
        .unwrap();
        let fixed = MenuLayout::load(dir.path());
        assert_eq!(fixed.main, [Media]);
        assert_eq!(fixed.tools, [More]);
    }
}
