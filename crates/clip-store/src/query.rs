use crate::error::{Result, StoreError};
use crate::models::{
    ColorFamily, ItemKind, SearchQuickChip, app_group_bits, entity_bits,
};
use chrono::{DateTime, Datelike, Duration, Local, Months, NaiveDate, TimeZone, Weekday};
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

/// Curated one-click recall chips for the search UI bar.
pub const DEFAULT_SEARCH_CHIPS: &[SearchQuickChip] = &[
    SearchQuickChip { label: "今天", query: "今天", category: "time" },
    SearchQuickChip { label: "昨天", query: "昨天", category: "time" },
    SearchQuickChip { label: "链接", query: "链接", category: "entity" },
    SearchQuickChip { label: "代码", query: "代码", category: "entity" },
    SearchQuickChip { label: "色号", query: "色号", category: "entity" },
    SearchQuickChip { label: "金额", query: "金额", category: "entity" },
    SearchQuickChip { label: "手机", query: "手机", category: "entity" },
    SearchQuickChip { label: "横图", query: "横图", category: "media" },
    SearchQuickChip { label: "微信", query: "微信", category: "app" },
    SearchQuickChip { label: "浏览器", query: "浏览器", category: "app" },
    SearchQuickChip { label: "终端", query: "终端", category: "app" },
];

pub fn default_search_chips() -> &'static [SearchQuickChip] {
    DEFAULT_SEARCH_CHIPS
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

/// Numeric comparison or range filter (`>1000`, `>=100`, `<500`, `100..500`, `1万..5万`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NumericRange {
    pub min: Option<(f64, bool)>,
    pub max: Option<(f64, bool)>,
}

impl NumericRange {
    #[inline]
    pub fn matches(self, v: f64) -> bool {
        if !v.is_finite() {
            return false;
        }
        if let Some((lo, inc)) = self.min {
            if inc {
                if v < lo {
                    return false;
                }
            } else if v <= lo {
                return false;
            }
        }
        if let Some((hi, inc)) = self.max {
            if inc {
                if v > hi {
                    return false;
                }
            } else if v >= hi {
                return false;
            }
        }
        true
    }
}

/// Color family or temperature filter (`橙色`, `蓝色`, `暖色`, `冷色`, `color:orange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorQueryKind {
    Family(ColorFamily),
    Warm,
    Cool,
}

impl ColorQueryKind {
    #[inline]
    pub fn matches(self, family: Option<ColorFamily>) -> bool {
        let Some(f) = family else {
            return false;
        };
        match self {
            Self::Family(target) => f == target,
            Self::Warm => f.is_warm(),
            Self::Cool => f.is_cool(),
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Family(f) => f.label_zh(),
            Self::Warm => "暖色",
            Self::Cool => "冷色",
        }
    }
}

/// Application group alias filter (`浏览器`, `编辑器`, `终端`, `飞书`, `钉钉`, `文档`, `表格`, `设计`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroupFilter {
    pub bit: u16,
    /// Allow semantic fallback (e.g. `终端` matches terminal apps OR shell commands; `文档` matches Word/WPS/Notion OR Document/Pdf files).
    pub include_semantic: bool,
    /// For bare natural keywords (`设计`, `文档`, `表格`, ...), also match items whose searchable text contains this token.
    /// `None` for explicit `app:<alias>` / `来源:<alias>` (strict app-only filter).
    pub text_fallback: Option<String>,
}

/// Classify a lowercased `source_app` executable name into an `app_group_bits` bitmask.
pub fn classify_app_groups(app_lower: &str) -> u16 {
    if app_lower.is_empty() {
        return 0;
    }
    let stem = app_lower.strip_suffix(".exe").unwrap_or(app_lower).trim();
    let mut bits = 0u16;

    if matches!(
        stem,
        "chrome"
            | "msedge"
            | "edge"
            | "firefox"
            | "arc"
            | "brave"
            | "opera"
            | "vivaldi"
            | "safari"
            | "zen"
            | "360se"
            | "360chrome"
            | "qqbrowser"
            | "quark"
            | "chromium"
            | "waterfox"
            | "librewolf"
    ) || app_lower.contains("chrome")
        || app_lower.contains("msedge")
        || app_lower.contains("firefox")
    {
        bits |= app_group_bits::BROWSER;
    }

    if matches!(
        stem,
        "code"
            | "code - insiders"
            | "cursor"
            | "antigravity"
            | "idea"
            | "idea64"
            | "pycharm"
            | "pycharm64"
            | "clion"
            | "clion64"
            | "goland"
            | "goland64"
            | "webstorm"
            | "webstorm64"
            | "rider"
            | "rider64"
            | "rustrover"
            | "rustrover64"
            | "devenv"
            | "sublime_text"
            | "zed"
            | "windsurf"
            | "trae"
            | "nvim"
            | "nvim-qt"
            | "gvim"
            | "notepad++"
            | "fleet"
            | "studio64"
    ) || app_lower.contains("vscode")
        || app_lower.contains("antigravity")
        || app_lower.contains("jetbrains")
    {
        bits |= app_group_bits::IDE;
    }

    if matches!(
        stem,
        "windowsterminal"
            | "wt"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "wezterm"
            | "wezterm-gui"
            | "alacritty"
            | "kitty"
            | "mintty"
            | "conemu"
            | "conemu64"
            | "tabby"
            | "warp"
            | "hyper"
            | "bash"
            | "wsl"
            | "iterm2"
    ) || app_lower.contains("windowsterminal")
        || app_lower.contains("wezterm")
        || app_lower.contains("powershell")
    {
        bits |= app_group_bits::TERMINAL;
    }

    if app_lower.contains("wechat") || app_lower.contains("weixin") {
        bits |= app_group_bits::WECHAT;
    }
    if app_lower.contains("feishu") || stem == "lark" || app_lower.contains("larksuite") {
        bits |= app_group_bits::FEISHU;
    }
    if app_lower.contains("dingtalk") || app_lower.contains("dingding") {
        bits |= app_group_bits::DINGTALK;
    }
    if matches!(stem, "qq" | "tim" | "qqnt") || app_lower.contains("qqnt") {
        bits |= app_group_bits::QQ;
    }

    if matches!(
        stem,
        "winword"
            | "wps"
            | "wpsoffice"
            | "notion"
            | "obsidian"
            | "typora"
            | "onenote"
            | "logseq"
            | "yuque"
            | "soffice"
            | "swriter"
            | "acrobat"
            | "acrord32"
            | "foxitpdfreader"
            | "sumatrapdf"
    ) || app_lower.contains("winword")
        || app_lower.contains("obsidian")
        || app_lower.contains("notion")
        || app_lower.contains("wps")
    {
        bits |= app_group_bits::DOC;
    }

    if matches!(stem, "excel" | "et" | "wps" | "wpsoffice" | "scalc" | "numbers")
        || app_lower.contains("excel")
        || app_lower.contains("wps")
    {
        bits |= app_group_bits::SHEET;
    }

    if matches!(
        stem,
        "figma"
            | "photoshop"
            | "illustrator"
            | "indesign"
            | "xd"
            | "sketch"
            | "blender"
            | "adobe premiere pro"
            | "premiere"
            | "afterfx"
            | "resolve"
            | "capcut"
            | "jianyingpro"
            | "mastergo"
            | "pixso"
            | "canva"
            | "aseprite"
            | "designer"
            | "photo"
    ) || app_lower.contains("figma")
        || app_lower.contains("photoshop")
        || app_lower.contains("illustrator")
        || app_lower.contains("premiere")
        || app_lower.contains("jianying")
    {
        bits |= app_group_bits::DESIGN;
    }

    if matches!(
        stem,
        "outlook" | "olk" | "thunderbird" | "foxmail" | "mailmaster" | "spark"
    ) || app_lower.contains("outlook")
        || app_lower.contains("foxmail")
    {
        bits |= app_group_bits::MAIL;
    }

    bits
}

/// Structured query parsed from user search bar input.
///
/// Supports filter syntax & natural human-memory recall:
/// - `app:chrome` / `app:浏览器` / `来源:编辑器`
/// - `type:image` / `type:text` / `type:file` / `type:rich` / `type:snippet`
/// - `pinned:true` / `vault:true` / `tag:work` / `group:prompts`
/// - Semantic entity keywords: `链接`/`url`, `邮箱`/`email`, `色号`/`color`, `代码`/`code`, `json`, `sql`,
///   `命令`/`终端`, `路径`/`path`, `ip`, `手机`/`电话`, `金额`/`价格`, `数值`/`数字`, `验证码`/`otp`,
///   `长文本`/`短文本`, `横图`/`竖图`/`长图`/`方图`/`4k`/`大图`, `uuid`, `报错`, `单号`/`快递`
/// - Color families: `橙色`/`蓝色`/`红色`/`绿色`/`暖色`/`冷色` (soft standalone, strict with `色号` or `color:...`)
/// - App aliases: `浏览器`, `编辑器`/`IDE`, `终端`, `微信`, `飞书`, `钉钉`, `文档`, `表格`, `设计`
/// - Natural time: `刚才`, `半小时内`, `今天上午`, `今天下午`, `今晚`, `今天`, `昨天`, `前天`,
///   `前几天`, `近3天`, `近7天`, `近14天`, `近30天`, `本周`, `上周`, `本月`, `上月`/`上个月`,
///   `今年`, `12月`, `12-15`, `周一`..`周日`
/// - Numeric ranges: `>1000`, `>=100`, `<500`, `100..500`, `>1.5万`, `金额:>1000`
/// - `/regex/` and `"quoted literal"` escape
/// - Remaining free-text keywords (CJK, English, code identifiers, Pinyin & initials)
#[derive(Debug, Clone, Default)]
pub struct ParsedQuery {
    pub(crate) hidden: FeedFilter,
    pub app: Option<String>,
    /// True when `app` came from explicit `app:...` / `来源:...`; false for bare natural `微信` (allows text fallback).
    pub app_strict: bool,
    pub app_raw: Option<String>,
    pub app_groups: Vec<AppGroupFilter>,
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
    pub time_label: Option<String>,
    pub required_entities: u32,
    pub color_filter: Option<ColorQueryKind>,
    pub color_strict: bool,
    pub color_raw: Option<String>,
    pub numeric_range: Option<NumericRange>,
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
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                limit: limit.max(1),
                ..Default::default()
            });
        }
        Self::parse_inner(trimmed, limit, None)
    }

    pub fn parse_at(raw: &str, limit: usize, now: DateTime<Local>) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                limit: limit.max(1),
                ..Default::default()
            });
        }
        Self::parse_inner(trimmed, limit, Some(now))
    }

    fn parse_inner(raw: &str, limit: usize, fixed_now: Option<DateTime<Local>>) -> Result<Self> {
        let mut q = Self {
            limit: limit.max(1),
            ..Default::default()
        };
        let mut cached_now = fixed_now;
        let mut get_now = || -> DateTime<Local> {
            *cached_now.get_or_insert_with(Local::now)
        };

        for token in raw.split_whitespace() {
            // 1. Regex `/pattern/`
            if token.len() >= 2 && token.starts_with('/') && token.ends_with('/') {
                let pat = &token[1..token.len() - 1];
                let _ = get_or_compile_regex(pat)?;
                q.regex_pattern = Some(pat.to_string());
                continue;
            }

            // 2. Quoted literal escape (`"昨天"`, `"链接"`, `"12-15"`)
            if token.starts_with('"') && token.ends_with('"') && token.len() > 2 {
                q.terms.push(token[1..token.len() - 1].to_owned());
                continue;
            }

            let lower = token.to_ascii_lowercase();

            // 3. Explicit `key:value` operators (check BEFORE bare natural tokens so `date:2026-01-01` & `app:浏览器` work cleanly)
            if let Some((k, v)) = token.split_once(':') {
                let val = v.trim();
                if !val.is_empty() {
                    let k_low = k.to_ascii_lowercase();
                    match k_low.as_str() {
                        "date" | "日期" => {
                            if let Some((a, b)) = resolve_time_expr(val, get_now()) {
                                q.since_ms = Some(a);
                                q.before_ms = Some(b);
                                q.time_label = Some(val.to_string());
                                continue;
                            }
                        }
                        "app" | "来源" => {
                            let val_low = val.to_ascii_lowercase();
                            if let Some(mut grp) = parse_app_group_alias(&val_low) {
                                if grp.bit == app_group_bits::WECHAT {
                                    q.app = Some("wechat".into());
                                    q.app_strict = true;
                                    q.app_raw = None;
                                } else {
                                    grp.include_semantic = false;
                                    grp.text_fallback = None;
                                    q.app_groups.push(grp);
                                }
                            } else {
                                q.app = Some(val_low);
                                q.app_strict = true;
                                q.app_raw = None;
                            }
                            continue;
                        }
                        "type" | "kind" | "类型" => {
                            q.kind = match val.to_ascii_lowercase().as_str() {
                                "text" | "txt" | "文本" => Some(ItemKind::Text),
                                "rich" | "html" | "rtf" | "rich_text" | "富文本" => {
                                    Some(ItemKind::RichText)
                                }
                                "image" | "img" | "pic" | "png" | "图片" | "截图" => {
                                    Some(ItemKind::Image)
                                }
                                "file" | "files" | "folder" | "文件" => Some(ItemKind::Files),
                                "snippet" | "tpl" | "模板" => Some(ItemKind::Snippet),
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
                        "tag" | "标签" => {
                            q.tag = Some(val.to_ascii_lowercase());
                            continue;
                        }
                        "group" | "分组" => {
                            q.group = Some(val.to_string());
                            continue;
                        }
                        "is" | "entity" | "实体" => {
                            if let Some(bit) = parse_entity_keyword(&val.to_ascii_lowercase(), true)
                            {
                                q.required_entities |= bit;
                                continue;
                            }
                        }
                        "color" | "颜色" | "色号" => {
                            if let Some(cf) = parse_color_keyword(&val.to_ascii_lowercase()) {
                                q.color_filter = Some(cf);
                                q.color_strict = true;
                                q.required_entities |= entity_bits::COLOR;
                                continue;
                            }
                        }
                        "num" | "数值" | "数字" | "金额" | "价格" => {
                            if let Some(rng) = parse_numeric_range(val) {
                                q.numeric_range = Some(rng);
                                q.required_entities |= if matches!(k_low.as_str(), "金额" | "价格")
                                {
                                    entity_bits::AMOUNT
                                } else {
                                    entity_bits::NUMBER
                                };
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
            }

            // 4. Natural calendar & relative time expressions (fast cheap pre-check avoids Local::now() syscall!)
            if might_be_time_token(&lower) {
                if let Some((a, b)) = resolve_time_expr(&lower, get_now()) {
                    q.since_ms = Some(a);
                    q.before_ms = Some(b);
                    q.time_label = Some(token.to_string());
                    continue;
                }
            }

            // 5. Bare numeric range (`>1000`, `>=1000`, `<500`, `<=500`, `100..500`, `1万..5万`)
            if let Some(rng) = parse_numeric_range(token) {
                q.numeric_range = Some(rng);
                q.required_entities |= entity_bits::NUMBER;
                continue;
            }

            // 6. Core structural shortcuts (compatible with all existing tests)
            match lower.as_str() {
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
                    q.app_strict = false;
                    q.app_raw = Some("微信".into());
                    continue;
                }
                _ => {}
            }

            // 7. Rich App & Domain Group aliases (bare words allow text fallback so e.g. "设计 评审" or "接口 文档" match text too!)
            if let Some(mut grp) = parse_app_group_alias(&lower) {
                if grp.bit == app_group_bits::WECHAT {
                    q.app = Some("wechat".into());
                    q.app_strict = false;
                    q.app_raw = Some(lower);
                } else {
                    grp.text_fallback = Some(lower);
                    q.app_groups.push(grp);
                }
                continue;
            }

            // 8. Semantic entity / content-type / image-geometry / text-length filters
            if let Some(bit) = parse_entity_keyword(&lower, false) {
                q.required_entities |= bit;
                if bit == entity_bits::COLOR && q.color_filter.is_some() {
                    q.color_strict = true;
                }
                continue;
            }

            // 9. Perceptual color family keywords ("橙色", "蓝色", "暖色", "冷色", "orange", "blue")
            if let Some(cf) = parse_color_keyword(&lower) {
                q.color_filter = Some(cf);
                q.color_raw = Some(lower);
                if (q.required_entities & entity_bits::COLOR) != 0 {
                    q.color_strict = true;
                }
                continue;
            }

            q.terms.push(token.to_string());
        }

        if (q.required_entities & entity_bits::COLOR) != 0 && q.color_filter.is_some() {
            q.color_strict = true;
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
            && self.app_groups.is_empty()
            && !self.media_only
            && self.kind.is_none()
            && self.pinned.is_none()
            && self.vault.is_none()
            && self.tag.is_none()
            && self.group.is_none()
            && self.regex_pattern.is_none()
            && self.terms.is_empty()
            && self.required_entities == 0
            && self.color_filter.is_none()
            && self.numeric_range.is_none()
    }
}

fn parse_app_group_alias(lower: &str) -> Option<AppGroupFilter> {
    match lower {
        "浏览器" | "browser" => Some(AppGroupFilter {
            bit: app_group_bits::BROWSER,
            include_semantic: false,
            text_fallback: None,
        }),
        "编辑器" | "ide" => Some(AppGroupFilter {
            bit: app_group_bits::IDE,
            include_semantic: false,
            text_fallback: None,
        }),
        "终端" | "terminal" => Some(AppGroupFilter {
            bit: app_group_bits::TERMINAL,
            include_semantic: true,
            text_fallback: None,
        }),
        "微信" | "wechat" | "weixin" => Some(AppGroupFilter {
            bit: app_group_bits::WECHAT,
            include_semantic: false,
            text_fallback: None,
        }),
        "飞书" | "feishu" | "lark" => Some(AppGroupFilter {
            bit: app_group_bits::FEISHU,
            include_semantic: true,
            text_fallback: None,
        }),
        "钉钉" | "dingtalk" => Some(AppGroupFilter {
            bit: app_group_bits::DINGTALK,
            include_semantic: true,
            text_fallback: None,
        }),
        "文档" => Some(AppGroupFilter {
            bit: app_group_bits::DOC,
            include_semantic: true,
            text_fallback: None,
        }),
        "表格" => Some(AppGroupFilter {
            bit: app_group_bits::SHEET,
            include_semantic: true,
            text_fallback: None,
        }),
        "设计" => Some(AppGroupFilter {
            bit: app_group_bits::DESIGN,
            include_semantic: true,
            text_fallback: None,
        }),
        "邮件" => Some(AppGroupFilter {
            bit: app_group_bits::MAIL,
            include_semantic: false,
            text_fallback: None,
        }),
        _ => None,
    }
}

fn parse_entity_keyword(lower: &str, explicit: bool) -> Option<u32> {
    let bit = match lower {
        "链接" | "网址" | "url" => entity_bits::URL,
        "邮箱" | "email" => entity_bits::EMAIL,
        "色号" | "颜色" | "color" => entity_bits::COLOR,
        "代码" | "code" => entity_bits::CODE,
        "json" => entity_bits::JSON,
        "sql" => entity_bits::SQL,
        "命令" | "shell" => entity_bits::SHELL,
        "路径" | "path" => entity_bits::PATH,
        "ip" | "cidr" => entity_bits::IP,
        "手机" | "手机号" | "电话" | "phone" => entity_bits::PHONE,
        "金额" | "价格" | "price" | "money" => entity_bits::AMOUNT,
        "数值" | "数字" | "number" => entity_bits::NUMBER,
        "验证码" | "otp" | "2fa" => entity_bits::OTP,
        "uuid" => entity_bits::UUID,
        "报错" | "堆栈" | "异常" | "stacktrace" => entity_bits::ERROR,
        "单号" | "快递" | "运单" | "tracking" => entity_bits::ORDER,
        "百分比" | "占比" | "percent" => entity_bits::PERCENT,
        "环境变量" | "env" => entity_bits::ENV_KEY,
        "时间戳" | "timestamp" => entity_bits::TIMESTAMP,
        "长文本" => entity_bits::LONG_TEXT,
        "短文本" => entity_bits::SHORT_TEXT,
        "横图" => entity_bits::IMG_LANDSCAPE,
        "竖图" => entity_bits::IMG_PORTRAIT,
        "长图" => entity_bits::IMG_LONG,
        "方图" => entity_bits::IMG_SQUARE,
        "4k" => entity_bits::IMG_4K,
        "大图" => entity_bits::IMG_LARGE,
        "git" | "hash" | "commit" | "哈希" if explicit => entity_bits::GIT_HASH,
        "error" | "err" if explicit => entity_bits::ERROR,
        "order" | "订单" if explicit => entity_bits::ORDER,
        _ => return None,
    };
    Some(bit)
}

fn parse_color_keyword(lower: &str) -> Option<ColorQueryKind> {
    use ColorFamily as F;
    let cf = match lower {
        "红色" | "红" | "深红" | "大红" | "red" => ColorQueryKind::Family(F::Red),
        "橙色" | "橘色" | "橘红" | "赤陶" | "橙" | "orange" => ColorQueryKind::Family(F::Orange),
        "黄色" | "金黄" | "金色" | "黄" | "yellow" | "gold" => ColorQueryKind::Family(F::Yellow),
        "绿色" | "翠绿" | "草绿" | "墨绿" | "绿" | "green" => ColorQueryKind::Family(F::Green),
        "青色" | "蓝绿" | "青" | "cyan" | "teal" => ColorQueryKind::Family(F::Cyan),
        "蓝色" | "天蓝" | "深蓝" | "蓝" | "blue" => ColorQueryKind::Family(F::Blue),
        "紫色" | "紫罗兰" | "紫" | "purple" | "violet" => ColorQueryKind::Family(F::Purple),
        "粉色" | "粉红" | "玫红" | "洋红" | "粉" | "pink" | "magenta" => {
            ColorQueryKind::Family(F::Pink)
        }
        "棕色" | "褐色" | "咖啡色" | "棕" | "brown" => ColorQueryKind::Family(F::Brown),
        "黑色" | "纯黑" | "黑" | "black" => ColorQueryKind::Family(F::Black),
        "白色" | "纯白" | "米白" | "白" | "white" => ColorQueryKind::Family(F::White),
        "灰色" | "深灰" | "浅灰" | "灰" | "gray" | "grey" => ColorQueryKind::Family(F::Gray),
        "暖色" | "暖色调" | "warm" => ColorQueryKind::Warm,
        "冷色" | "冷色调" | "cool" => ColorQueryKind::Cool,
        _ => return None,
    };
    Some(cf)
}

/// Parse human-friendly numbers with optional currency prefix, commas, and `k`/`w`/`千`/`万`/`亿` suffixes.
pub fn parse_human_number(raw: &str) -> Option<f64> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    for prefix in ["¥", "￥", "$", "€", "£"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    for suffix in ["元", "块", "%", "％"] {
        if let Some(rest) = s.strip_suffix(suffix) {
            s = rest.trim();
            break;
        }
    }
    let mut mult = 1.0f64;
    if let Some(rest) = s.strip_suffix("亿") {
        s = rest;
        mult = 100_000_000.0;
    } else if let Some(rest) = s
        .strip_suffix("万")
        .or_else(|| s.strip_suffix('w'))
        .or_else(|| s.strip_suffix('W'))
    {
        s = rest;
        mult = 10_000.0;
    } else if let Some(rest) = s
        .strip_suffix("千")
        .or_else(|| s.strip_suffix('k'))
        .or_else(|| s.strip_suffix('K'))
    {
        s = rest;
        mult = 1_000.0;
    }
    if s.is_empty() {
        return None;
    }
    let clean: String = s.chars().filter(|&c| c != ',' && c != '_').collect();
    let v = clean.parse::<f64>().ok()?;
    if v.is_finite() {
        Some(v * mult)
    } else {
        None
    }
}

/// Parse numeric comparison / range tokens (`>1000`, `>=100`, `<500`, `<=500`, `100..500`, `100..=500`).
pub fn parse_numeric_range(token: &str) -> Option<NumericRange> {
    if let Some(rest) = token.strip_prefix(">=") {
        let v = parse_human_number(rest)?;
        return Some(NumericRange {
            min: Some((v, true)),
            max: None,
        });
    }
    if let Some(rest) = token.strip_prefix('>') {
        let v = parse_human_number(rest)?;
        return Some(NumericRange {
            min: Some((v, false)),
            max: None,
        });
    }
    if let Some(rest) = token.strip_prefix("<=") {
        let v = parse_human_number(rest)?;
        return Some(NumericRange {
            min: None,
            max: Some((v, true)),
        });
    }
    if let Some(rest) = token.strip_prefix('<') {
        let v = parse_human_number(rest)?;
        return Some(NumericRange {
            min: None,
            max: Some((v, false)),
        });
    }
    if let Some((a, b)) = token.split_once("..=") {
        let lo = parse_human_number(a)?;
        let hi = parse_human_number(b)?;
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        return Some(NumericRange {
            min: Some((lo, true)),
            max: Some((hi, true)),
        });
    }
    if let Some((a, b)) = token.split_once("..") {
        if a.is_empty() || b.is_empty() {
            return None;
        }
        let lo = parse_human_number(a)?;
        let hi = parse_human_number(b)?;
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        return Some(NumericRange {
            min: Some((lo, true)),
            max: Some((hi, true)),
        });
    }
    None
}

fn local_ts_ms(d: NaiveDate, h: u32, m: u32, s: u32) -> Option<i64> {
    Some(
        Local
            .from_local_datetime(&d.and_hms_opt(h, m, s)?)
            .earliest()?
            .timestamp_millis(),
    )
}

fn day_range(start: NaiveDate, end: NaiveDate) -> Option<(i64, i64)> {
    Some((local_ts_ms(start, 0, 0, 0)?, local_ts_ms(end, 0, 0, 0)?))
}

fn parse_weekday_zh(s: &str) -> Option<Weekday> {
    match s {
        "一" => Some(Weekday::Mon),
        "二" => Some(Weekday::Tue),
        "三" => Some(Weekday::Wed),
        "四" => Some(Weekday::Thu),
        "五" => Some(Weekday::Fri),
        "六" => Some(Weekday::Sat),
        "日" | "天" => Some(Weekday::Sun),
        _ => None,
    }
}

fn might_be_time_token(lower: &str) -> bool {
    let b = lower.as_bytes();
    if b.is_empty() {
        return false;
    }
    // ASCII time tokens: "today", "yesterday", "justnow", "YYYY-MM-DD", "YYYY-MM", "MM-DD"
    if b[0].is_ascii() {
        return b[0].is_ascii_digit()
            || matches!(lower, "today" | "yesterday" | "justnow");
    }
    // Non-ASCII Chinese time tokens: quick check on common suffixes/prefixes
    matches!(
        lower,
        "今天" | "昨天" | "前天" | "大前天" | "前几天" | "本周" | "这周" | "上周"
            | "本月" | "这个月" | "上月" | "上个月" | "今年" | "去年"
            | "刚才" | "刚刚" | "半小时内" | "半小时" | "一小时内" | "近一小时"
            | "今天上午" | "上午" | "今天中午" | "中午" | "今天下午" | "下午"
            | "今天晚上" | "今晚" | "晚上" | "昨天上午" | "昨天下午" | "昨天晚上" | "昨晚"
    ) || lower.starts_with('近')
        || lower.starts_with("最近")
        || lower.starts_with('周')
        || lower.starts_with("上周")
        || lower.starts_with("星期")
        || lower.starts_with("上星期")
        || lower.ends_with('月')
        || lower.ends_with('日')
        || lower.ends_with('号')
        || lower.ends_with('天')
        || lower.ends_with("天内")
        || lower.ends_with("小时内")
        || lower.ends_with("分钟内")
}

/// Resolve natural Chinese/English relative & calendar time expressions into `[since_ms, before_ms)`.
pub fn resolve_time_expr(token: &str, now: DateTime<Local>) -> Option<(i64, i64)> {
    let today = now.date_naive();
    let now_ms = now.timestamp_millis();
    let open_end = now_ms.saturating_add(60_000);

    // 1. Short rolling windows relative to `now`
    match token {
        "刚才" | "刚刚" | "justnow" => return Some((now_ms - 15 * 60_000, open_end)),
        "半小时内" | "半小时" | "30分钟内" => return Some((now_ms - 30 * 60_000, open_end)),
        "一小时内" | "1小时内" | "近1小时" | "近一小时" => {
            return Some((now_ms - 60 * 60_000, open_end));
        }
        // Intraday parts of today / yesterday
        "今天上午" | "上午" => return Some((local_ts_ms(today, 0, 0, 0)?, local_ts_ms(today, 12, 0, 0)?)),
        "今天中午" | "中午" => return Some((local_ts_ms(today, 11, 0, 0)?, local_ts_ms(today, 14, 0, 0)?)),
        "今天下午" | "下午" => return Some((local_ts_ms(today, 12, 0, 0)?, local_ts_ms(today, 18, 0, 0)?)),
        "今天晚上" | "今晚" | "晚上" => {
            return Some((local_ts_ms(today, 18, 0, 0)?, local_ts_ms(today.succ_opt()?, 0, 0, 0)?));
        }
        "昨天上午" => {
            let y = today.pred_opt()?;
            return Some((local_ts_ms(y, 0, 0, 0)?, local_ts_ms(y, 12, 0, 0)?));
        }
        "昨天下午" => {
            let y = today.pred_opt()?;
            return Some((local_ts_ms(y, 12, 0, 0)?, local_ts_ms(y, 18, 0, 0)?));
        }
        "昨天晚上" | "昨晚" => {
            let y = today.pred_opt()?;
            return Some((local_ts_ms(y, 18, 0, 0)?, local_ts_ms(today, 0, 0, 0)?));
        }
        _ => {}
    }

    // Dynamic rolling `近N分钟` / `N分钟内` / `近N小时` / `N小时内`
    if let Some(n_str) = token
        .strip_prefix("近")
        .and_then(|s| s.strip_suffix("分钟"))
        .or_else(|| token.strip_suffix("分钟内"))
    {
        if let Ok(mins) = n_str.parse::<i64>() {
            if (1..=1440).contains(&mins) {
                return Some((now_ms - mins * 60_000, open_end));
            }
        }
    }
    if let Some(n_str) = token
        .strip_prefix("近")
        .and_then(|s| s.strip_suffix("小时"))
        .or_else(|| token.strip_suffix("小时内"))
    {
        if let Ok(hrs) = n_str.parse::<i64>() {
            if (1..=168).contains(&hrs) {
                return Some((now_ms - hrs * 3_600_000, open_end));
            }
        }
    }

    // 2. Calendar day / week / month / year ranges
    let week = today - Duration::days(today.weekday().num_days_from_monday() as i64);
    let month = today.with_day(1)?;
    let (start, end) = match token {
        "今天" | "today" => (today, today.succ_opt()?),
        "昨天" | "yesterday" => (today.pred_opt()?, today),
        "前天" => (today - Duration::days(2), today.pred_opt()?),
        "大前天" => (today - Duration::days(3), today - Duration::days(2)),
        "前几天" => (today - Duration::days(5), today),
        "本周" | "这周" => (week, week + Duration::days(7)),
        "上周" => (week - Duration::days(7), week),
        "本月" | "这个月" => (month, month.checked_add_months(Months::new(1))?),
        "上月" | "上个月" => (month.checked_sub_months(Months::new(1))?, month),
        "今年" => (
            NaiveDate::from_ymd_opt(today.year(), 1, 1)?,
            NaiveDate::from_ymd_opt(today.year() + 1, 1, 1)?,
        ),
        "去年" => (
            NaiveDate::from_ymd_opt(today.year() - 1, 1, 1)?,
            NaiveDate::from_ymd_opt(today.year(), 1, 1)?,
        ),
        _ => {
            // Dynamic `近N天` / `最近N天` / `N天内` (includes 近3天, 近7天, 近14天, 近30天)
            if let Some(n_str) = token
                .strip_prefix("最近")
                .or_else(|| token.strip_prefix("近"))
                .and_then(|s| s.strip_suffix('天'))
                .or_else(|| token.strip_suffix("天内"))
            {
                if let Ok(days) = n_str.parse::<i64>() {
                    if (1..=3650).contains(&days) {
                        return day_range(today - Duration::days(days - 1), today.succ_opt()?);
                    }
                }
            }

            // `上周一`..`上周日`
            if let Some(rest) = token
                .strip_prefix("上周")
                .or_else(|| token.strip_prefix("上星期"))
            {
                if let Some(wd) = parse_weekday_zh(rest) {
                    let d = week - Duration::days(7)
                        + Duration::days(wd.num_days_from_monday() as i64);
                    return day_range(d, d.succ_opt()?);
                }
            }

            // `周一`..`周日` / `星期一`..`星期日` -> most recent occurrence on or before `today`
            if let Some(rest) = token
                .strip_prefix('周')
                .or_else(|| token.strip_prefix("星期"))
            {
                if let Some(wd) = parse_weekday_zh(rest) {
                    let cur = today.weekday().num_days_from_monday() as i64;
                    let target = wd.num_days_from_monday() as i64;
                    let back = (cur - target).rem_euclid(7);
                    let d = today - Duration::days(back);
                    return day_range(d, d.succ_opt()?);
                }
            }

            // `YYYY年M月`
            if let Some((y_str, rest)) = token.split_once('年') {
                if let Some(m_str) = rest.strip_suffix('月') {
                    if let (Ok(y), Ok(m)) = (y_str.parse::<i32>(), m_str.parse::<u32>()) {
                        if (1970..=2100).contains(&y) && (1..=12).contains(&m) {
                            let s = NaiveDate::from_ymd_opt(y, m, 1)?;
                            return day_range(s, s.checked_add_months(Months::new(1))?);
                        }
                    }
                }
            }

            // `M月D日` / `M月D号`
            if let Some((m_str, rest)) = token.split_once('月') {
                if let Some(d_str) = rest.strip_suffix('日').or_else(|| rest.strip_suffix('号')) {
                    if let (Ok(m), Ok(day)) = (m_str.parse::<u32>(), d_str.parse::<u32>()) {
                        if let Some(d) = most_recent_month_day(today, m, day) {
                            return day_range(d, d.succ_opt()?);
                        }
                    }
                }
            }

            // `1月`..`12月` -> most recent occurrence of that month on or before `today`
            if let Some(m_str) = token.strip_suffix('月') {
                if !m_str.is_empty() && m_str.bytes().all(|b| b.is_ascii_digit()) {
                    if let Ok(m) = m_str.parse::<u32>() {
                        if (1..=12).contains(&m) {
                            let y = if m <= today.month() {
                                today.year()
                            } else {
                                today.year() - 1
                            };
                            let s = NaiveDate::from_ymd_opt(y, m, 1)?;
                            return day_range(s, s.checked_add_months(Months::new(1))?);
                        }
                    }
                }
            }

            // `YYYY-MM-DD`
            if token.len() == 10 && token.as_bytes()[4] == b'-' && token.as_bytes()[7] == b'-' {
                if let Ok(d) = NaiveDate::parse_from_str(token, "%Y-%m-%d") {
                    return day_range(d, d.succ_opt()?);
                }
            }

            // `YYYY-MM`
            if token.len() == 7 && token.as_bytes()[4] == b'-' {
                if let (Ok(y), Ok(m)) = (token[..4].parse::<i32>(), token[5..].parse::<u32>()) {
                    if (1970..=2100).contains(&y) && (1..=12).contains(&m) {
                        let s = NaiveDate::from_ymd_opt(y, m, 1)?;
                        return day_range(s, s.checked_add_months(Months::new(1))?);
                    }
                }
            }

            // `MM-DD` / `M-D` (e.g. `12-15`, `03-08`, `3-8`)
            if let Some((m_str, d_str)) = token.split_once('-') {
                if (1..=2).contains(&m_str.len())
                    && (1..=2).contains(&d_str.len())
                    && m_str.bytes().all(|b| b.is_ascii_digit())
                    && d_str.bytes().all(|b| b.is_ascii_digit())
                {
                    if let (Ok(m), Ok(day)) = (m_str.parse::<u32>(), d_str.parse::<u32>()) {
                        if let Some(d) = most_recent_month_day(today, m, day) {
                            return day_range(d, d.succ_opt()?);
                        }
                    }
                }
            }

            return None;
        }
    };
    day_range(start, end)
}

fn most_recent_month_day(today: NaiveDate, m: u32, day: u32) -> Option<NaiveDate> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    if let Some(cand) = NaiveDate::from_ymd_opt(today.year(), m, day) {
        if cand <= today {
            return Some(cand);
        }
    }
    NaiveDate::from_ymd_opt(today.year() - 1, m, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_now(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> DateTime<Local> {
        let nd = NaiveDate::from_ymd_opt(y, m, d)
            .unwrap()
            .and_hms_opt(hh, mm, 0)
            .unwrap();
        Local.from_local_datetime(&nd).earliest().unwrap()
    }

    #[test]
    fn chinese_date_ranges_and_literal_words() {
        let now = fixed_now(2026, 1, 1, 15, 30);
        assert_eq!(
            resolve_time_expr("昨天", now),
            resolve_time_expr("2025-12-31", now)
        );
        assert_eq!(
            resolve_time_expr("上月", now).unwrap().1,
            resolve_time_expr("今天", now).unwrap().0
        );
        assert_eq!(resolve_time_expr("上个月", now), resolve_time_expr("上月", now));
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

    #[test]
    fn parses_rich_natural_time_expressions() {
        // 2026-12-16 is a Wednesday
        let now = fixed_now(2026, 12, 16, 14, 30);
        let (a, b) = resolve_time_expr("刚才", now).unwrap();
        assert_eq!(now.timestamp_millis() - a, 15 * 60_000);
        assert!(b >= now.timestamp_millis());

        let (a, _) = resolve_time_expr("半小时内", now).unwrap();
        assert_eq!(now.timestamp_millis() - a, 30 * 60_000);

        assert_eq!(
            resolve_time_expr("今天上午", now),
            Some((
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(), 0, 0, 0).unwrap(),
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(), 12, 0, 0).unwrap(),
            ))
        );
        assert_eq!(
            resolve_time_expr("今天下午", now),
            Some((
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(), 12, 0, 0).unwrap(),
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(), 18, 0, 0).unwrap(),
            ))
        );
        assert_eq!(
            resolve_time_expr("今晚", now),
            Some((
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 16).unwrap(), 18, 0, 0).unwrap(),
                local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, 17).unwrap(), 0, 0, 0).unwrap(),
            ))
        );

        assert_eq!(
            resolve_time_expr("12-15", now),
            resolve_time_expr("2026-12-15", now)
        );
        assert_eq!(
            resolve_time_expr("周一", now),
            resolve_time_expr("2026-12-14", now)
        );
        // Friday is after Wednesday -> resolves to last Friday (2026-12-11)
        assert_eq!(
            resolve_time_expr("周五", now),
            resolve_time_expr("2026-12-11", now)
        );
        assert_eq!(
            resolve_time_expr("近3天", now).unwrap().0,
            resolve_time_expr("2026-12-14", now).unwrap().0
        );
        assert_eq!(
            resolve_time_expr("近14天", now).unwrap().0,
            resolve_time_expr("2026-12-03", now).unwrap().0
        );
        assert_eq!(
            resolve_time_expr("12月", now).unwrap().0,
            resolve_time_expr("2026-12-01", now).unwrap().0
        );
        assert_eq!(
            resolve_time_expr("今年", now).unwrap().0,
            resolve_time_expr("2026-01-01", now).unwrap().0
        );
        assert_eq!(
            resolve_time_expr("前几天", now).unwrap().1,
            resolve_time_expr("今天", now).unwrap().0
        );
    }

    #[test]
    fn parses_semantic_entities_color_and_numeric_ranges() {
        let q = ParsedQuery::parse("橙色 色号", 20).unwrap();
        assert_eq!(q.required_entities, entity_bits::COLOR);
        assert_eq!(q.color_filter, Some(ColorQueryKind::Family(ColorFamily::Orange)));
        assert!(q.color_strict);

        let q2 = ParsedQuery::parse("金额 >1000 浏览器", 20).unwrap();
        assert_eq!(
            q2.required_entities,
            entity_bits::AMOUNT | entity_bits::NUMBER
        );
        assert!(q2.numeric_range.unwrap().matches(12_800.5));
        assert!(!q2.numeric_range.unwrap().matches(1000.0));
        assert_eq!(q2.app_groups.len(), 1);
        assert_eq!(q2.app_groups[0].bit, app_group_bits::BROWSER);
        assert_eq!(q2.app_groups[0].text_fallback.as_deref(), Some("浏览器"));

        let q_strict = ParsedQuery::parse("app:设计 来源:微信", 20).unwrap();
        assert_eq!(q_strict.app.as_deref(), Some("wechat"));
        assert!(q_strict.app_strict);
        assert_eq!(q_strict.app_groups.len(), 1);
        assert_eq!(q_strict.app_groups[0].bit, app_group_bits::DESIGN);
        assert!(q_strict.app_groups[0].text_fallback.is_none());

        let q3 = ParsedQuery::parse("100..500", 20).unwrap();
        assert!(q3.numeric_range.unwrap().matches(100.0));
        assert!(q3.numeric_range.unwrap().matches(500.0));
        assert!(!q3.numeric_range.unwrap().matches(501.0));
    }
}
