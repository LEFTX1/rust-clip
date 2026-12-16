use crate::error::{Result, StoreError};
use crate::models::ItemKind;
use chrono::{Datelike, Duration, Local, NaiveDate, TimeZone};
use parking_lot::RwLock;
use regex::Regex;
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

fn get_or_compile_regex(pat: &str) -> Result<Regex> {
    static CACHE: OnceLock<RwLock<FxHashMap<String, Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(FxHashMap::default()));
    if let Some(re) = cache.read().get(pat) {
        return Ok(re.clone());
    }
    let compiled = Regex::new(pat).map_err(|e| StoreError::InvalidQuery(e.to_string()))?;
    let mut w = cache.write();
    if w.len() >= 64 {
        w.clear();
    }
    w.insert(pat.to_string(), compiled.clone());
    Ok(compiled)
}

/// Temporary exclusions for the main feed. Never persisted or applied to capture.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeedFilter {
    pub files: bool,
    pub images: bool,
    pub text: bool,
}
impl FeedFilter {
    pub fn active(self) -> bool {
        self.files || self.images || self.text
    }
    pub fn excludes(self, kind: ItemKind) -> bool {
        match kind {
            ItemKind::Files => self.files,
            ItemKind::Image => self.images,
            ItemKind::Text | ItemKind::RichText | ItemKind::Snippet => self.text,
        }
    }
    pub fn toggled(mut self, kind: ItemKind) -> Self {
        match kind {
            ItemKind::Files => self.files = !self.files,
            ItemKind::Image => self.images = !self.images,
            _ => self.text = !self.text,
        }
        self
    }
}

/// Structured query parsed from user search bar input.
///
/// Supports filter syntax:
/// - `app:chrome` / `app:code`
/// - `type:image` / `type:text` / `type:file` / `type:rich` / `type:snippet`
/// - `pinned:true` / `pinned:false`
/// - `vault:true` / `vault:false`
/// - `tag:work`
/// - `group:prompts`
/// - `/regex/`
/// - Remaining free-text keywords (CJK, English, code identifiers)
#[derive(Debug, Clone, Default)]
pub struct ParsedQuery {
    pub(crate) hidden: FeedFilter,
    pub app: Option<String>,
    pub kind: Option<ItemKind>,
    pub media_only: bool,
    pub(crate) media_tag: Option<crate::MediaTag>,
    pub pinned: Option<bool>,
    pub vault: Option<bool>,
    pub tag: Option<String>,
    pub group: Option<String>,
    pub regex_pattern: Option<String>,
    pub terms: Vec<String>,
    pub limit: usize,
    pub offset: usize,
    pub since_ms: Option<i64>,
    pub before_ms: Option<i64>,
}

impl ParsedQuery {
    pub fn with_hidden(mut self, filter: FeedFilter) -> Self {
        self.hidden = filter;
        self
    }
    pub fn with_media_tag(mut self, category: crate::MediaTag) -> Self {
        self.media_only = true;
        self.media_tag = Some(category);
        self
    }
    pub fn parse(raw: &str, limit: usize) -> Result<Self> {
        let mut q = Self {
            limit: limit.max(1),
            ..Default::default()
        };

        for token in raw.split_whitespace() {
            if token.len() >= 2 && token.starts_with('/') && token.ends_with('/') {
                let pat = &token[1..token.len() - 1];
                let _ = get_or_compile_regex(pat)?;
                q.regex_pattern = Some(pat.to_string());
                continue;
            }

            if token.starts_with('"') && token.ends_with('"') && token.len() > 2 {
                q.terms.push(token[1..token.len() - 1].to_owned());
                continue;
            }
            // Calendar ranges are local, inclusive at the start and exclusive at the end.
            if matches!(
                token,
                "今天" | "昨天" | "前天" | "本周" | "上周" | "本月" | "上月" | "近7天" | "近30天"
            ) || token.starts_with("日期:")
                || token.starts_with("date:")
            {
                let label = token.split_once(':').map(|(_, v)| v).unwrap_or(token);
                if let Some((a, b)) = calendar_range(label, Local::now().date_naive()) {
                    q.since_ms = Some(a);
                    q.before_ms = Some(b);
                    continue;
                }
            }
            match token {
                "截图" | "图片" | "照片" => {
                    q.kind = Some(ItemKind::Image);
                    continue;
                }
                "文件" | "文件夹" => {
                    q.kind = Some(ItemKind::Files);
                    continue;
                }
                "收藏" | "置顶" => {
                    q.pinned = Some(true);
                    continue;
                }
                "微信" => {
                    q.app = Some("wechat".into());
                    continue;
                }
                _ => {}
            }

            if let Some((k, v)) = token.split_once(':') {
                let val = v.trim();
                if !val.is_empty() {
                    match k.to_ascii_lowercase().as_str() {
                        "app" | "来源" => {
                            q.app = Some(val.to_ascii_lowercase());
                            continue;
                        }
                        "type" | "kind" => {
                            q.kind = match val.to_ascii_lowercase().as_str() {
                                "text" | "txt" => Some(ItemKind::Text),
                                "rich" | "html" | "rtf" | "rich_text" => Some(ItemKind::RichText),
                                "image" | "img" | "pic" | "png" => Some(ItemKind::Image),
                                "file" | "files" | "folder" => Some(ItemKind::Files),
                                "snippet" | "tpl" => Some(ItemKind::Snippet),
                                _ => None,
                            };
                            if q.kind.is_some() {
                                continue;
                            }
                        }
                        "pinned" | "pin" => {
                            q.pinned = match val.to_ascii_lowercase().as_str() {
                                "true" | "1" | "yes" => Some(true),
                                "false" | "0" | "no" => Some(false),
                                _ => None,
                            };
                            if q.pinned.is_some() {
                                continue;
                            }
                        }
                        "vault" | "enc" | "encrypted" => {
                            q.vault = match val.to_ascii_lowercase().as_str() {
                                "true" | "1" | "yes" => Some(true),
                                "false" | "0" | "no" => Some(false),
                                _ => None,
                            };
                            if q.vault.is_some() {
                                continue;
                            }
                        }
                        "tag" => {
                            q.tag = Some(val.to_ascii_lowercase());
                            continue;
                        }
                        "group" => {
                            q.group = Some(val.to_string());
                            continue;
                        }
                        _ => {}
                    }
                }
            }

            q.terms.push(token.to_string());
        }

        Ok(q)
    }

    pub fn compiled_regex(&self) -> Result<Option<Regex>> {
        match &self.regex_pattern {
            Some(p) => Ok(Some(get_or_compile_regex(p)?)),
            None => Ok(None),
        }
    }

    pub fn is_empty_filter(&self) -> bool {
        self.since_ms.is_none()
            && self.before_ms.is_none()
            && self.app.is_none()
            && !self.media_only
            && self.kind.is_none()
            && self.pinned.is_none()
            && self.vault.is_none()
            && self.tag.is_none()
            && self.group.is_none()
            && self.regex_pattern.is_none()
            && self.terms.is_empty()
    }
}

fn calendar_range(token: &str, today: NaiveDate) -> Option<(i64, i64)> {
    let week = today - Duration::days(today.weekday().num_days_from_monday() as i64);
    let month = today.with_day(1)?;
    let (start, end) = match token {
        "今天" => (today, today.succ_opt()?),
        "昨天" => (today.pred_opt()?, today),
        "前天" => (today - Duration::days(2), today.pred_opt()?),
        "本周" => (week, week + Duration::days(7)),
        "上周" => (week - Duration::days(7), week),
        "本月" => (month, month.checked_add_months(chrono::Months::new(1))?),
        "上月" => (month.checked_sub_months(chrono::Months::new(1))?, month),
        "近7天" => (today - Duration::days(6), today.succ_opt()?),
        "近30天" => (today - Duration::days(29), today.succ_opt()?),
        _ => {
            let d = NaiveDate::parse_from_str(token, "%Y-%m-%d").ok()?;
            (d, d.succ_opt()?)
        }
    };
    let midnight = |d: NaiveDate| {
        Some(
            Local
                .from_local_datetime(&d.and_hms_opt(0, 0, 0)?)
                .earliest()?
                .timestamp_millis(),
        )
    };
    Some((midnight(start)?, midnight(end)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_date_ranges_and_literal_words() {
        let date = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        assert_eq!(
            calendar_range("昨天", date),
            calendar_range("2025-12-31", date)
        );
        assert_eq!(
            calendar_range("上月", date).unwrap().1,
            calendar_range("今天", date).unwrap().0
        );
        let q = ParsedQuery::parse("昨天 截图 微信 报价", 10).unwrap();
        assert_eq!(q.kind, Some(ItemKind::Image));
        assert_eq!(q.terms, vec!["报价"]);
        assert_eq!(
            ParsedQuery::parse("\"昨天\"", 10).unwrap().terms,
            vec!["昨天"]
        );
    }

    #[test]
    fn parses_filters_and_chinese_terms() {
        let q = ParsedQuery::parse("app:chrome type:image pinned:true 架构 /foo\\d+/", 50).unwrap();
        assert_eq!(q.app.as_deref(), Some("chrome"));
        assert_eq!(q.kind, Some(ItemKind::Image));
        assert_eq!(q.pinned, Some(true));
        assert_eq!(q.terms, vec!["架构"]);
        assert_eq!(q.regex_pattern.as_deref(), Some("foo\\d+"));
    }
}
