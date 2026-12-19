use crate::error::{Result, StoreError};
use crate::models::{ColorFamily, ItemKind, SearchQuickChip, app_group_bits, entity_bits};
use chrono::{DateTime, Datelike, Duration, Local, Months, NaiveDate, TimeZone, Weekday};
use parking_lot::RwLock;
use regex::Regex;
use rustc_hash::FxHashMap;
use std::sync::OnceLock;

fn get_or_compile_regex(pat: &str) -> Result<Regex> {
    static CACHE: OnceLock<RwLock<FxHashMap<String, Regex>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(FxHashMap::default()));
    if let Some(re) = cache.read().get(pat) { return Ok(re.clone()); }
    let compiled = Regex::new(pat).map_err(|e| StoreError::InvalidQuery(e.to_string()))?;
    let mut w = cache.write();
    if w.len() >= 64 { w.clear(); }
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

pub fn default_search_chips() -> &'static [SearchQuickChip] { DEFAULT_SEARCH_CHIPS }

/// Temporary exclusions for the main feed. Never persisted or applied to capture.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeedFilter { pub files: bool, pub images: bool, pub text: bool }

impl FeedFilter {
    pub fn active(self) -> bool { self.files || self.images || self.text }
    pub fn excludes(self, kind: ItemKind) -> bool {
        match kind { ItemKind::Files => self.files, ItemKind::Image => self.images, _ => self.text }
    }
    pub fn toggled(mut self, kind: ItemKind) -> Self {
        match kind { ItemKind::Files => self.files = !self.files, ItemKind::Image => self.images = !self.images, _ => self.text = !self.text }
        self
    }
}

/// Numeric comparison or range filter (`>1000`, `>=100`, `<500`, `100..500`, `1万..5万`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NumericRange { pub min: Option<(f64, bool)>, pub max: Option<(f64, bool)> }

impl NumericRange {
    #[inline]
    pub fn matches(self, v: f64) -> bool {
        v.is_finite()
            && self.min.is_none_or(|(lo, inc)| if inc { v >= lo } else { v > lo })
            && self.max.is_none_or(|(hi, inc)| if inc { v <= hi } else { v < hi })
    }
}

/// Color family or temperature filter (`橙色`, `蓝色`, `暖色`, `冷色`, `color:orange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorQueryKind { Family(ColorFamily), Warm, Cool }

impl ColorQueryKind {
    #[inline]
    pub fn matches(self, family: Option<ColorFamily>) -> bool {
        family.is_some_and(|f| match self { Self::Family(t) => f == t, Self::Warm => f.is_warm(), Self::Cool => f.is_cool() })
    }
    pub fn label_zh(self) -> &'static str {
        match self { Self::Family(f) => f.label_zh(), Self::Warm => "暖色", Self::Cool => "冷色" }
    }
}

/// Application group alias filter (`浏览器`, `编辑器`, `终端`, `飞书`, `钉钉`, `文档`, `表格`, `设计`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppGroupFilter {
    pub bit: u16,
    /// Allow semantic fallback (e.g. `终端` matches terminal apps OR shell commands).
    pub include_semantic: bool,
    /// For bare natural keywords, also match searchable text; `None` for strict `app:` / `来源:`.
    pub text_fallback: Option<String>,
}

// (bit, include_semantic, query_aliases, exact_exe_stems, app_substrings)
const APP_GROUP_DEFS: &[(u16, bool, &[&str], &[&str], &[&str])] = &[
    (app_group_bits::BROWSER, false, &["浏览器", "browser"],
        &["chrome", "msedge", "edge", "firefox", "arc", "brave", "opera", "vivaldi", "safari", "zen", "360se", "360chrome", "qqbrowser", "quark", "chromium", "waterfox", "librewolf"],
        &["chrome", "msedge", "firefox"]),
    (app_group_bits::IDE, false, &["编辑器", "ide"],
        &["code", "code - insiders", "cursor", "antigravity", "idea", "idea64", "pycharm", "pycharm64", "clion", "clion64", "goland", "goland64", "webstorm", "webstorm64", "rider", "rider64", "rustrover", "rustrover64", "devenv", "sublime_text", "zed", "windsurf", "trae", "nvim", "nvim-qt", "gvim", "notepad++", "fleet", "studio64"],
        &["vscode", "antigravity", "jetbrains"]),
    (app_group_bits::TERMINAL, true, &["终端", "terminal"],
        &["windowsterminal", "wt", "pwsh", "powershell", "cmd", "wezterm", "wezterm-gui", "alacritty", "kitty", "mintty", "conemu", "conemu64", "tabby", "warp", "hyper", "bash", "wsl", "iterm2"],
        &["windowsterminal", "wezterm", "powershell"]),
    (app_group_bits::WECHAT, false, &["微信", "wechat", "weixin"], &[], &["wechat", "weixin"]),
    (app_group_bits::FEISHU, true, &["飞书", "feishu", "lark"], &["lark"], &["feishu", "larksuite"]),
    (app_group_bits::DINGTALK, true, &["钉钉", "dingtalk"], &[], &["dingtalk", "dingding"]),
    (app_group_bits::QQ, false, &[], &["qq", "tim", "qqnt"], &["qqnt"]),
    (app_group_bits::DOC, true, &["文档"],
        &["winword", "wps", "wpsoffice", "notion", "obsidian", "typora", "onenote", "logseq", "yuque", "soffice", "swriter", "acrobat", "acrord32", "foxitpdfreader", "sumatrapdf"],
        &["winword", "obsidian", "notion", "wps"]),
    (app_group_bits::SHEET, true, &["表格"], &["excel", "et", "wps", "wpsoffice", "scalc", "numbers"], &["excel", "wps"]),
    (app_group_bits::DESIGN, true, &["设计"],
        &["figma", "photoshop", "illustrator", "indesign", "xd", "sketch", "blender", "adobe premiere pro", "premiere", "afterfx", "resolve", "capcut", "jianyingpro", "mastergo", "pixso", "canva", "aseprite", "designer", "photo"],
        &["figma", "photoshop", "illustrator", "premiere", "jianying"]),
    (app_group_bits::MAIL, false, &["邮件"], &["outlook", "olk", "thunderbird", "foxmail", "mailmaster", "spark"], &["outlook", "foxmail"]),
];

/// Classify a lowercased `source_app` executable name into an `app_group_bits` bitmask.
pub fn classify_app_groups(app_lower: &str) -> u16 {
    if app_lower.is_empty() { return 0; }
    let stem = app_lower.strip_suffix(".exe").unwrap_or(app_lower).trim();
    APP_GROUP_DEFS.iter().fold(0u16, |acc, &(bit, _, _, stems, subs)| {
        if stems.contains(&stem) || subs.iter().any(|s| app_lower.contains(s)) { acc | bit } else { acc }
    })
}

/// Structured query parsed from user search bar input (filter syntax, natural time, entities,
/// colors, numeric ranges, `/regex/`, `"quoted literal"`, and free-text / Pinyin terms).
#[derive(Debug, Clone, Default)]
pub struct ParsedQuery {
    pub(crate) hidden: FeedFilter,
    pub app: Option<String>,
    /// True for explicit `app:...` / `来源:...`; false for bare natural `微信` (allows text fallback).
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

fn parse_bool(s: &str) -> Option<bool> {
    match s { "true" | "1" | "yes" => Some(true), "false" | "0" | "no" => Some(false), _ => None }
}

impl ParsedQuery {
    pub fn with_hidden(mut self, filter: FeedFilter) -> Self { self.hidden = filter; self }
    pub fn with_media_tag(mut self, category: crate::MediaTag) -> Self {
        self.media_only = true;
        self.media_tag = Some(category);
        self
    }

    pub fn parse(raw: &str, limit: usize) -> Result<Self> { Self::parse_inner(raw.trim(), limit, None) }
    pub fn parse_at(raw: &str, limit: usize, now: DateTime<Local>) -> Result<Self> { Self::parse_inner(raw.trim(), limit, Some(now)) }

    fn parse_inner(raw: &str, limit: usize, fixed_now: Option<DateTime<Local>>) -> Result<Self> {
        let mut q = Self { limit: limit.max(1), ..Default::default() };
        if raw.is_empty() { return Ok(q); }
        let mut cached_now = fixed_now;
        let mut get_now = || *cached_now.get_or_insert_with(Local::now);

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
            let lower = token.to_ascii_lowercase();
            if let Some((k, v)) = token.split_once(':') {
                let val = v.trim();
                if !val.is_empty() && apply_kv_filter(&mut q, &k.to_ascii_lowercase(), val, &mut get_now) { continue; }
            }
            if might_be_time_token(&lower) {
                if let Some((a, b)) = resolve_time_expr(&lower, get_now()) {
                    q.since_ms = Some(a);
                    q.before_ms = Some(b);
                    q.time_label = Some(token.to_string());
                    continue;
                }
            }
            if let Some(rng) = parse_numeric_range(token) {
                q.numeric_range = Some(rng);
                q.required_entities |= entity_bits::NUMBER;
                continue;
            }
            match lower.as_str() {
                "截图" | "图片" | "照片" => { q.kind = Some(ItemKind::Image); continue; }
                "文件" | "文件夹" => { q.kind = Some(ItemKind::Files); continue; }
                "收藏" | "置顶" => { q.pinned = Some(true); continue; }
                "微信" => { q.app = Some("wechat".into()); q.app_strict = false; q.app_raw = Some("微信".into()); continue; }
                _ => {}
            }
            if let Some(mut grp) = parse_app_group_alias(&lower) {
                if grp.bit == app_group_bits::WECHAT { q.app = Some("wechat".into()); q.app_strict = false; q.app_raw = Some(lower); }
                else { grp.text_fallback = Some(lower); q.app_groups.push(grp); }
                continue;
            }
            if let Some(bit) = parse_entity_keyword(&lower, false) {
                q.required_entities |= bit;
                if bit == entity_bits::COLOR && q.color_filter.is_some() { q.color_strict = true; }
                continue;
            }
            if let Some(cf) = parse_color_keyword(&lower) {
                q.color_filter = Some(cf);
                q.color_raw = Some(lower);
                if (q.required_entities & entity_bits::COLOR) != 0 { q.color_strict = true; }
                continue;
            }
            q.terms.push(token.to_string());
        }
        if (q.required_entities & entity_bits::COLOR) != 0 && q.color_filter.is_some() { q.color_strict = true; }
        Ok(q)
    }

    pub fn compiled_regex(&self) -> Result<Option<Regex>> {
        self.regex_pattern.as_deref().map(get_or_compile_regex).transpose()
    }

    pub fn is_empty_filter(&self) -> bool {
        self.since_ms.is_none() && self.before_ms.is_none() && self.app.is_none() && self.app_groups.is_empty()
            && !self.media_only && self.kind.is_none() && self.pinned.is_none() && self.vault.is_none()
            && self.tag.is_none() && self.group.is_none() && self.regex_pattern.is_none() && self.terms.is_empty()
            && self.required_entities == 0 && self.color_filter.is_none() && self.numeric_range.is_none()
    }
}

fn apply_kv_filter(q: &mut ParsedQuery, k_low: &str, val: &str, get_now: &mut impl FnMut() -> DateTime<Local>) -> bool {
    let val_low = val.to_ascii_lowercase();
    match k_low {
        "date" | "日期" => if let Some((a, b)) = resolve_time_expr(val, get_now()) {
            q.since_ms = Some(a); q.before_ms = Some(b); q.time_label = Some(val.to_string()); return true;
        },
        "app" | "来源" => {
            if let Some(mut grp) = parse_app_group_alias(&val_low) {
                if grp.bit == app_group_bits::WECHAT { q.app = Some("wechat".into()); q.app_strict = true; q.app_raw = None; }
                else { grp.include_semantic = false; grp.text_fallback = None; q.app_groups.push(grp); }
            } else { q.app = Some(val_low); q.app_strict = true; q.app_raw = None; }
            return true;
        }
        "type" | "kind" | "类型" => {
            q.kind = match val_low.as_str() {
                "text" | "txt" | "文本" => Some(ItemKind::Text),
                "rich" | "html" | "rtf" | "rich_text" | "富文本" => Some(ItemKind::RichText),
                "image" | "img" | "pic" | "png" | "图片" | "截图" => Some(ItemKind::Image),
                "file" | "files" | "folder" | "文件" => Some(ItemKind::Files),
                "snippet" | "tpl" | "模板" => Some(ItemKind::Snippet),
                _ => None,
            };
            return q.kind.is_some();
        }
        "pinned" | "pin" => { q.pinned = parse_bool(&val_low); return q.pinned.is_some(); }
        "vault" | "enc" | "encrypted" => { q.vault = parse_bool(&val_low); return q.vault.is_some(); }
        "tag" | "标签" => { q.tag = Some(val_low); return true; }
        "group" | "分组" => { q.group = Some(val.to_string()); return true; }
        "is" | "entity" | "实体" => if let Some(b) = parse_entity_keyword(&val_low, true) { q.required_entities |= b; return true; },
        "color" | "颜色" | "色号" => if let Some(cf) = parse_color_keyword(&val_low) {
            q.color_filter = Some(cf); q.color_strict = true; q.required_entities |= entity_bits::COLOR; return true;
        },
        "num" | "数值" | "数字" | "金额" | "价格" => if let Some(rng) = parse_numeric_range(val) {
            q.numeric_range = Some(rng);
            q.required_entities |= if matches!(k_low, "金额" | "价格") { entity_bits::AMOUNT } else { entity_bits::NUMBER };
            return true;
        },
        _ => {}
    }
    false
}

fn parse_app_group_alias(lower: &str) -> Option<AppGroupFilter> {
    APP_GROUP_DEFS.iter().find(|d| d.2.contains(&lower))
        .map(|&(bit, include_semantic, _, _, _)| AppGroupFilter { bit, include_semantic, text_fallback: None })
}

fn parse_entity_keyword(lower: &str, explicit: bool) -> Option<u32> {
    const MAP: &[(&[&str], u32, bool)] = &[
        (&["链接", "网址", "url"], entity_bits::URL, false),
        (&["邮箱", "email"], entity_bits::EMAIL, false),
        (&["色号", "颜色", "color"], entity_bits::COLOR, false),
        (&["代码", "code"], entity_bits::CODE, false),
        (&["json"], entity_bits::JSON, false), (&["sql"], entity_bits::SQL, false),
        (&["命令", "shell"], entity_bits::SHELL, false), (&["路径", "path"], entity_bits::PATH, false),
        (&["ip", "cidr"], entity_bits::IP, false), (&["手机", "手机号", "电话", "phone"], entity_bits::PHONE, false),
        (&["金额", "价格", "price", "money"], entity_bits::AMOUNT, false),
        (&["数值", "数字", "number"], entity_bits::NUMBER, false),
        (&["验证码", "otp", "2fa"], entity_bits::OTP, false), (&["uuid"], entity_bits::UUID, false),
        (&["报错", "堆栈", "异常", "stacktrace"], entity_bits::ERROR, false),
        (&["单号", "快递", "运单", "tracking"], entity_bits::ORDER, false),
        (&["百分比", "占比", "percent"], entity_bits::PERCENT, false),
        (&["环境变量", "env"], entity_bits::ENV_KEY, false),
        (&["时间戳", "timestamp"], entity_bits::TIMESTAMP, false),
        (&["长文本"], entity_bits::LONG_TEXT, false), (&["短文本"], entity_bits::SHORT_TEXT, false),
        (&["横图"], entity_bits::IMG_LANDSCAPE, false), (&["竖图"], entity_bits::IMG_PORTRAIT, false),
        (&["长图"], entity_bits::IMG_LONG, false), (&["方图"], entity_bits::IMG_SQUARE, false),
        (&["4k"], entity_bits::IMG_4K, false), (&["大图"], entity_bits::IMG_LARGE, false),
        (&["git", "hash", "commit", "哈希"], entity_bits::GIT_HASH, true),
        (&["error", "err"], entity_bits::ERROR, true), (&["order", "订单"], entity_bits::ORDER, true),
    ];
    MAP.iter().find(|&&(kws, _, exp_only)| (!exp_only || explicit) && kws.contains(&lower)).map(|&(_, bit, _)| bit)
}

fn parse_color_keyword(lower: &str) -> Option<ColorQueryKind> {
    use ColorFamily as F;
    use ColorQueryKind::{Cool, Family as Fam, Warm};
    const MAP: &[(&[&str], ColorQueryKind)] = &[
        (&["红色", "红", "深红", "大红", "red"], Fam(F::Red)),
        (&["橙色", "橘色", "橘红", "赤陶", "橙", "orange"], Fam(F::Orange)),
        (&["黄色", "金黄", "金色", "黄", "yellow", "gold"], Fam(F::Yellow)),
        (&["绿色", "翠绿", "草绿", "墨绿", "绿", "green"], Fam(F::Green)),
        (&["青色", "蓝绿", "青", "cyan", "teal"], Fam(F::Cyan)),
        (&["蓝色", "天蓝", "深蓝", "蓝", "blue"], Fam(F::Blue)),
        (&["紫色", "紫罗兰", "紫", "purple", "violet"], Fam(F::Purple)),
        (&["粉色", "粉红", "玫红", "洋红", "粉", "pink", "magenta"], Fam(F::Pink)),
        (&["棕色", "褐色", "咖啡色", "棕", "brown"], Fam(F::Brown)),
        (&["黑色", "纯黑", "黑", "black"], Fam(F::Black)),
        (&["白色", "纯白", "米白", "白", "white"], Fam(F::White)),
        (&["灰色", "深灰", "浅灰", "灰", "gray", "grey"], Fam(F::Gray)),
        (&["暖色", "暖色调", "warm"], Warm), (&["冷色", "冷色调", "cool"], Cool),
    ];
    MAP.iter().find(|&&(kws, _)| kws.contains(&lower)).map(|&(_, cf)| cf)
}

/// Parse human-friendly numbers with optional currency prefix, commas, and `k`/`w`/`千`/`万`/`亿`.
pub fn parse_human_number(raw: &str) -> Option<f64> {
    let mut s = raw.trim();
    for p in ["¥", "￥", "$", "€", "£"] { if let Some(r) = s.strip_prefix(p) { s = r.trim(); break; } }
    for suf in ["元", "块", "%", "％"] { if let Some(r) = s.strip_suffix(suf) { s = r.trim(); break; } }
    let mut mult = 1.0f64;
    for (suf, m) in [("亿", 1e8), ("万", 1e4), ("w", 1e4), ("W", 1e4), ("千", 1e3), ("k", 1e3), ("K", 1e3)] {
        if let Some(r) = s.strip_suffix(suf) { s = r; mult = m; break; }
    }
    if s.is_empty() { return None; }
    let clean: String = s.chars().filter(|&c| c != ',' && c != '_').collect();
    clean.parse::<f64>().ok().filter(|v| v.is_finite()).map(|v| v * mult)
}

/// Parse numeric comparison / range tokens (`>1000`, `>=100`, `<500`, `<=500`, `100..500`, `100..=500`).
pub fn parse_numeric_range(token: &str) -> Option<NumericRange> {
    for (pfx, is_min, inc) in [(">=", true, true), (">", true, false), ("<=", false, true), ("<", false, false)] {
        if let Some(rest) = token.strip_prefix(pfx) {
            let v = parse_human_number(rest)?;
            return Some(if is_min { NumericRange { min: Some((v, inc)), max: None } } else { NumericRange { min: None, max: Some((v, inc)) } });
        }
    }
    let (a, b) = token.split_once("..=").or_else(|| token.split_once(".."))?;
    if a.is_empty() || b.is_empty() { return None; }
    let (x, y) = (parse_human_number(a)?, parse_human_number(b)?);
    let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
    Some(NumericRange { min: Some((lo, true)), max: Some((hi, true)) })
}

fn local_ts_ms(d: NaiveDate, h: u32, m: u32, s: u32) -> Option<i64> {
    Some(Local.from_local_datetime(&d.and_hms_opt(h, m, s)?).earliest()?.timestamp_millis())
}
fn day_range(start: NaiveDate, end: NaiveDate) -> Option<(i64, i64)> {
    Some((local_ts_ms(start, 0, 0, 0)?, local_ts_ms(end, 0, 0, 0)?))
}
fn month_range(y: i32, m: u32) -> Option<(i64, i64)> {
    if !(1970..=2100).contains(&y) || !(1..=12).contains(&m) { return None; }
    let s = NaiveDate::from_ymd_opt(y, m, 1)?;
    day_range(s, s.checked_add_months(Months::new(1))?)
}
fn parse_weekday_zh(s: &str) -> Option<Weekday> {
    match s { "一" => Some(Weekday::Mon), "二" => Some(Weekday::Tue), "三" => Some(Weekday::Wed), "四" => Some(Weekday::Thu),
        "五" => Some(Weekday::Fri), "六" => Some(Weekday::Sat), "日" | "天" => Some(Weekday::Sun), _ => None }
}
fn most_recent_month_day(today: NaiveDate, m: u32, day: u32) -> Option<NaiveDate> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) { return None; }
    NaiveDate::from_ymd_opt(today.year(), m, day).filter(|&d| d <= today).or_else(|| NaiveDate::from_ymd_opt(today.year() - 1, m, day))
}

fn might_be_time_token(lower: &str) -> bool {
    let b = lower.as_bytes();
    if b.is_empty() { return false; }
    if b[0].is_ascii() { return b[0].is_ascii_digit() || matches!(lower, "today" | "yesterday" | "justnow"); }
    matches!(lower,
        "今天" | "昨天" | "前天" | "大前天" | "前几天" | "本周" | "这周" | "上周"
        | "本月" | "这个月" | "上月" | "上个月" | "今年" | "去年"
        | "刚才" | "刚刚" | "半小时内" | "半小时" | "一小时内" | "近一小时"
        | "今天上午" | "上午" | "今天中午" | "中午" | "今天下午" | "下午"
        | "今天晚上" | "今晚" | "晚上" | "昨天上午" | "昨天下午" | "昨天晚上" | "昨晚")
        || ["近", "最近", "周", "上周", "星期", "上星期"].iter().any(|p| lower.starts_with(p))
        || ["月", "日", "号", "天", "天内", "小时内", "分钟内"].iter().any(|s| lower.ends_with(s))
}

/// Resolve natural Chinese/English relative & calendar time expressions into `[since_ms, before_ms)`.
pub fn resolve_time_expr(token: &str, now: DateTime<Local>) -> Option<(i64, i64)> {
    let (today, now_ms) = (now.date_naive(), now.timestamp_millis());
    let open_end = now_ms.saturating_add(60_000);
    let yday = || today.pred_opt();
    match token {
        "刚才" | "刚刚" | "justnow" => return Some((now_ms - 15 * 60_000, open_end)),
        "半小时内" | "半小时" | "30分钟内" => return Some((now_ms - 30 * 60_000, open_end)),
        "一小时内" | "1小时内" | "近1小时" | "近一小时" => return Some((now_ms - 60 * 60_000, open_end)),
        "今天上午" | "上午" => return Some((local_ts_ms(today, 0, 0, 0)?, local_ts_ms(today, 12, 0, 0)?)),
        "今天中午" | "中午" => return Some((local_ts_ms(today, 11, 0, 0)?, local_ts_ms(today, 14, 0, 0)?)),
        "今天下午" | "下午" => return Some((local_ts_ms(today, 12, 0, 0)?, local_ts_ms(today, 18, 0, 0)?)),
        "今天晚上" | "今晚" | "晚上" => return Some((local_ts_ms(today, 18, 0, 0)?, local_ts_ms(today.succ_opt()?, 0, 0, 0)?)),
        "昨天上午" => { let y = yday()?; return Some((local_ts_ms(y, 0, 0, 0)?, local_ts_ms(y, 12, 0, 0)?)); }
        "昨天下午" => { let y = yday()?; return Some((local_ts_ms(y, 12, 0, 0)?, local_ts_ms(y, 18, 0, 0)?)); }
        "昨天晚上" | "昨晚" => { let y = yday()?; return Some((local_ts_ms(y, 18, 0, 0)?, local_ts_ms(today, 0, 0, 0)?)); }
        _ => {}
    }
    for (unit, max_n, ms_per) in [("分钟", 1440i64, 60_000i64), ("小时", 168, 3_600_000)] {
        let suf_in = format!("{unit}内");
        if let Some(n) = token.strip_prefix('近').and_then(|s| s.strip_suffix(unit)).or_else(|| token.strip_suffix(&suf_in)) {
            if let Ok(v) = n.parse::<i64>() { if (1..=max_n).contains(&v) { return Some((now_ms - v * ms_per, open_end)); } }
        }
    }
    let week = today - Duration::days(today.weekday().num_days_from_monday() as i64);
    let month = today.with_day(1)?;
    let (start, end) = match token {
        "今天" | "today" => (today, today.succ_opt()?),
        "昨天" | "yesterday" => (yday()?, today),
        "前天" => (today - Duration::days(2), yday()?),
        "大前天" => (today - Duration::days(3), today - Duration::days(2)),
        "前几天" => (today - Duration::days(5), today),
        "本周" | "这周" => (week, week + Duration::days(7)),
        "上周" => (week - Duration::days(7), week),
        "本月" | "这个月" => (month, month.checked_add_months(Months::new(1))?),
        "上月" | "上个月" => (month.checked_sub_months(Months::new(1))?, month),
        "今年" => (NaiveDate::from_ymd_opt(today.year(), 1, 1)?, NaiveDate::from_ymd_opt(today.year() + 1, 1, 1)?),
        "去年" => (NaiveDate::from_ymd_opt(today.year() - 1, 1, 1)?, NaiveDate::from_ymd_opt(today.year(), 1, 1)?),
        _ => return resolve_dynamic_date(token, today, week),
    };
    day_range(start, end)
}

fn resolve_dynamic_date(token: &str, today: NaiveDate, week: NaiveDate) -> Option<(i64, i64)> {
    if let Some(n) = token.strip_prefix("最近").or_else(|| token.strip_prefix('近')).and_then(|s| s.strip_suffix('天')).or_else(|| token.strip_suffix("天内")) {
        if let Ok(days) = n.parse::<i64>() { if (1..=3650).contains(&days) { return day_range(today - Duration::days(days - 1), today.succ_opt()?); } }
    }
    if let Some(wd) = token.strip_prefix("上周").or_else(|| token.strip_prefix("上星期")).and_then(parse_weekday_zh) {
        let d = week - Duration::days(7) + Duration::days(wd.num_days_from_monday() as i64);
        return day_range(d, d.succ_opt()?);
    }
    if let Some(wd) = token.strip_prefix('周').or_else(|| token.strip_prefix("星期")).and_then(parse_weekday_zh) {
        let back = (today.weekday().num_days_from_monday() as i64 - wd.num_days_from_monday() as i64).rem_euclid(7);
        let d = today - Duration::days(back);
        return day_range(d, d.succ_opt()?);
    }
    if let Some((y_s, rest)) = token.split_once('年') {
        if let Some(m_s) = rest.strip_suffix('月') {
            if let (Ok(y), Ok(m)) = (y_s.parse::<i32>(), m_s.parse::<u32>()) { return month_range(y, m); }
        }
    }
    if let Some((m_s, rest)) = token.split_once('月') {
        if let Some(d_s) = rest.strip_suffix('日').or_else(|| rest.strip_suffix('号')) {
            if let (Ok(m), Ok(day)) = (m_s.parse::<u32>(), d_s.parse::<u32>()) {
                if let Some(d) = most_recent_month_day(today, m, day) { return day_range(d, d.succ_opt()?); }
            }
        }
    }
    if let Some(m_s) = token.strip_suffix('月').filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) {
        let m = m_s.parse::<u32>().ok().filter(|m| (1..=12).contains(m))?;
        return month_range(if m <= today.month() { today.year() } else { today.year() - 1 }, m);
    }
    if token.len() == 10 && token.as_bytes()[4] == b'-' && token.as_bytes()[7] == b'-' {
        let d = NaiveDate::parse_from_str(token, "%Y-%m-%d").ok()?;
        return day_range(d, d.succ_opt()?);
    }
    if token.len() == 7 && token.as_bytes()[4] == b'-' {
        return month_range(token[..4].parse().ok()?, token[5..].parse().ok()?);
    }
    let (m_s, d_s) = token.split_once('-')?;
    if (1..=2).contains(&m_s.len()) && (1..=2).contains(&d_s.len())
        && m_s.bytes().chain(d_s.bytes()).all(|b| b.is_ascii_digit())
    {
        let d = most_recent_month_day(today, m_s.parse().ok()?, d_s.parse().ok()?)?;
        return day_range(d, d.succ_opt()?);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_now(y: i32, m: u32, d: u32, hh: u32, mm: u32) -> DateTime<Local> {
        Local.from_local_datetime(&NaiveDate::from_ymd_opt(y, m, d).unwrap().and_hms_opt(hh, mm, 0).unwrap()).earliest().unwrap()
    }

    #[test]
    fn chinese_date_ranges_and_literal_words() {
        let now = fixed_now(2026, 1, 1, 15, 30);
        assert_eq!(resolve_time_expr("昨天", now), resolve_time_expr("2025-12-31", now));
        assert_eq!(resolve_time_expr("上月", now).unwrap().1, resolve_time_expr("今天", now).unwrap().0);
        assert_eq!(resolve_time_expr("上个月", now), resolve_time_expr("上月", now));
        let q = ParsedQuery::parse("昨天 截图 微信 报价", 10).unwrap();
        assert_eq!((q.kind, q.terms), (Some(ItemKind::Image), vec!["报价".to_string()]));
        assert_eq!(ParsedQuery::parse("\"昨天\"", 10).unwrap().terms, vec!["昨天"]);
    }

    #[test]
    fn parses_filters_and_chinese_terms() {
        let q = ParsedQuery::parse("app:chrome type:image pinned:true 架构 /foo\\d+/", 50).unwrap();
        assert_eq!((q.app.as_deref(), q.kind, q.pinned), (Some("chrome"), Some(ItemKind::Image), Some(true)));
        assert_eq!((q.terms, q.regex_pattern.as_deref()), (vec!["架构".to_string()], Some("foo\\d+")));
    }

    #[test]
    fn parses_rich_natural_time_expressions() {
        let now = fixed_now(2026, 12, 16, 14, 30); // Wednesday
        let (a, b) = resolve_time_expr("刚才", now).unwrap();
        assert_eq!(now.timestamp_millis() - a, 15 * 60_000);
        assert!(b >= now.timestamp_millis());
        assert_eq!(now.timestamp_millis() - resolve_time_expr("半小时内", now).unwrap().0, 30 * 60_000);
        let ts = |d: u32, h: u32| local_ts_ms(NaiveDate::from_ymd_opt(2026, 12, d).unwrap(), h, 0, 0).unwrap();
        for (expr, lo, hi) in [("今天上午", ts(16, 0), ts(16, 12)), ("今天下午", ts(16, 12), ts(16, 18)), ("今晚", ts(16, 18), ts(17, 0))] {
            assert_eq!(resolve_time_expr(expr, now), Some((lo, hi)), "{expr}");
        }
        for (expr, iso) in [("12-15", "2026-12-15"), ("周一", "2026-12-14"), ("周五", "2026-12-11")] {
            assert_eq!(resolve_time_expr(expr, now), resolve_time_expr(iso, now), "{expr}");
        }
        for (expr, iso) in [("近3天", "2026-12-14"), ("近14天", "2026-12-03"), ("12月", "2026-12-01"), ("今年", "2026-01-01")] {
            assert_eq!(resolve_time_expr(expr, now).unwrap().0, resolve_time_expr(iso, now).unwrap().0, "{expr}");
        }
        assert_eq!(resolve_time_expr("前几天", now).unwrap().1, resolve_time_expr("今天", now).unwrap().0);
    }

    #[test]
    fn parses_semantic_entities_color_and_numeric_ranges() {
        let q = ParsedQuery::parse("橙色 色号", 20).unwrap();
        assert_eq!((q.required_entities, q.color_filter, q.color_strict), (entity_bits::COLOR, Some(ColorQueryKind::Family(ColorFamily::Orange)), true));
        let q2 = ParsedQuery::parse("金额 >1000 浏览器", 20).unwrap();
        assert_eq!(q2.required_entities, entity_bits::AMOUNT | entity_bits::NUMBER);
        assert!(q2.numeric_range.unwrap().matches(12_800.5) && !q2.numeric_range.unwrap().matches(1000.0));
        assert_eq!((q2.app_groups.len(), q2.app_groups[0].bit, q2.app_groups[0].text_fallback.as_deref()), (1, app_group_bits::BROWSER, Some("浏览器")));
        let q_strict = ParsedQuery::parse("app:设计 来源:微信", 20).unwrap();
        assert_eq!((q_strict.app.as_deref(), q_strict.app_strict), (Some("wechat"), true));
        assert_eq!((q_strict.app_groups.len(), q_strict.app_groups[0].bit, q_strict.app_groups[0].text_fallback.as_deref()), (1, app_group_bits::DESIGN, None));
        let q3 = ParsedQuery::parse("100..500", 20).unwrap();
        assert!(q3.numeric_range.unwrap().matches(100.0) && q3.numeric_range.unwrap().matches(500.0) && !q3.numeric_range.unwrap().matches(501.0));
    }
}
