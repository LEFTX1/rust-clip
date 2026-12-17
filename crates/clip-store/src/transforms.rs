use crate::error::{Result, StoreError};
use crate::models::{ColorFamily, DetectedMetadata, ItemKind};
use chrono::{DateTime, Local, TimeZone};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;
use url::Url;

/// Tracking query parameters stripped by `TransformKind::UrlStripTracking`.
const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "utm_reader",
    "fbclid",
    "gclid",
    "dclid",
    "yclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "ref_src",
    "ref_url",
    "si",
    "s",
    "t",
    // Chinese ecosystem tracking params (Bilibili / WeChat / Taobao / Xiaohongshu / Zhihu)
    "spm",
    "spm_id_from",
    "vd_source",
    "share_source",
    "share_medium",
    "share_plat",
    "share_session_id",
    "share_tag",
    "unique_k",
    "bbid",
    "ts",
    "from",
    "isappinstalled",
    "wxfrom",
    "chksm",
    "scene",
    "xsec_token",
    "xsec_source",
    "apptime",
    "share_from",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformKind {
    PlainText,
    HtmlToMarkdown,
    JsonPretty,
    JsonMinify,
    UrlStripTracking,
    UrlDecode,
    PathToForwardSlash,
    PathToBackslash,
    PathToWsl,
    QuotedPaths,
    TrimAndDedupeLines,
    TimestampToHuman,
    ExtractUrls,
    UpperCase,
    LowerCase,
    Base64Decode,
    Base64Encode,
}

impl TransformKind {
    pub fn label_zh(&self) -> &'static str {
        match self {
            Self::PlainText => "纯文本粘贴",
            Self::HtmlToMarkdown => "HTML → Markdown",
            Self::JsonPretty => "JSON 格式化",
            Self::JsonMinify => "JSON 压缩",
            Self::UrlStripTracking => "URL 去追踪参数",
            Self::UrlDecode => "URL 中文解码",
            Self::PathToForwardSlash => "路径 → 正斜杠 (/)",
            Self::PathToBackslash => "路径 → 反斜杠 (\\)",
            Self::PathToWsl => "路径 ↔ WSL (/mnt/)",
            Self::QuotedPaths => "带引号路径",
            Self::TrimAndDedupeLines => "按行去空去重",
            Self::TimestampToHuman => "时间戳 → 可读时间",
            Self::ExtractUrls => "提取全部链接",
            Self::UpperCase => "全部大写",
            Self::LowerCase => "全部小写",
            Self::Base64Decode => "Base64 解码",
            Self::Base64Encode => "Base64 编码",
        }
    }

    /// Context-aware Chinese action label for a card item kind (e.g. files paste as absolute paths).
    pub fn label_zh_for(&self, kind: ItemKind) -> &'static str {
        if kind == ItemKind::Files && matches!(self, Self::PlainText) {
            "粘贴绝对路径"
        } else {
            self.label_zh()
        }
    }
}

/// Apply a pre-paste transformation to plain text (and optional HTML source).
pub fn apply_transform(
    kind: TransformKind,
    text: &str,
    html_source: Option<&str>,
) -> Result<String> {
    match kind {
        TransformKind::PlainText => Ok(text.to_string()),
        TransformKind::HtmlToMarkdown => {
            let src = html_source.unwrap_or(text);
            Ok(html_to_markdown(src))
        }
        TransformKind::JsonPretty => {
            let val: serde_json::Value = serde_json::from_str(text.trim())
                .map_err(|e| StoreError::Transform(format!("非合法 JSON: {e}")))?;
            serde_json::to_string_pretty(&val).map_err(|e| StoreError::Transform(e.to_string()))
        }
        TransformKind::JsonMinify => {
            let val: serde_json::Value = serde_json::from_str(text.trim())
                .map_err(|e| StoreError::Transform(format!("非合法 JSON: {e}")))?;
            serde_json::to_string(&val).map_err(|e| StoreError::Transform(e.to_string()))
        }
        TransformKind::UrlStripTracking => strip_url_tracking(text),
        TransformKind::UrlDecode => Ok(percent_decode_utf8(text)),
        TransformKind::PathToForwardSlash => Ok(text.replace('\\', "/")),
        TransformKind::PathToBackslash => Ok(text.replace('/', "\\")),
        TransformKind::PathToWsl => Ok(convert_windows_wsl_path(text)),
        TransformKind::QuotedPaths => Ok(quote_path_lines(text)),
        TransformKind::TrimAndDedupeLines => {
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for line in text.lines() {
                let t = line.trim();
                if !t.is_empty() && seen.insert(t.to_string()) {
                    out.push(t);
                }
            }
            Ok(out.join("\n"))
        }
        TransformKind::TimestampToHuman => convert_timestamp_text(text),
        TransformKind::ExtractUrls => {
            let urls = extract_urls(text);
            if urls.is_empty() {
                Err(StoreError::Transform("文本中未检测到 URL".into()))
            } else {
                Ok(urls.join("\n"))
            }
        }
        TransformKind::UpperCase => Ok(text.to_uppercase()),
        TransformKind::LowerCase => Ok(text.to_lowercase()),
        TransformKind::Base64Decode => base64_decode_utf8(text.trim()),
        TransformKind::Base64Encode => Ok(base64_encode(text.as_bytes())),
    }
}

/// Suggest smart transformations for a specific item kind and its precomputed metadata.
pub fn suggested_transforms_for(
    kind: ItemKind,
    meta: &DetectedMetadata,
    has_html: bool,
) -> Vec<TransformKind> {
    if kind == ItemKind::Files {
        return vec![
            TransformKind::PlainText,
            TransformKind::QuotedPaths,
            TransformKind::PathToForwardSlash,
            TransformKind::PathToWsl,
        ];
    }
    suggested_transforms(meta, has_html)
}

/// Suggest the most relevant smart transformations for an item based on its precomputed metadata.
pub fn suggested_transforms(meta: &DetectedMetadata, has_html: bool) -> Vec<TransformKind> {
    let mut out = vec![TransformKind::PlainText];
    if has_html {
        out.push(TransformKind::HtmlToMarkdown);
    }
    if meta.is_json {
        out.push(TransformKind::JsonPretty);
        out.push(TransformKind::JsonMinify);
    }
    if meta.is_url {
        if meta.has_tracking_params {
            out.push(TransformKind::UrlStripTracking);
        }
        out.push(TransformKind::UrlDecode);
    }
    if meta.is_file_path {
        out.push(TransformKind::QuotedPaths);
        out.push(TransformKind::PathToForwardSlash);
        out.push(TransformKind::PathToBackslash);
        out.push(TransformKind::PathToWsl);
    }
    if meta.unix_timestamp_ms.is_some() {
        out.push(TransformKind::TimestampToHuman);
    }
    if meta.line_count > 1 {
        out.push(TransformKind::TrimAndDedupeLines);
    }
    out
}

/// Expand dynamic snippet placeholders (`{{date}}`, `{{time}}`, `{{datetime}}`, `{{timestamp}}`,
/// `{{uuid}}`, `{{clipboard}}`).
pub fn expand_snippet_variables(template: &str, current_clipboard: Option<&str>) -> String {
    if !template.contains("{{") {
        return template.to_string();
    }
    let now = Local::now();
    let mut out = template.to_string();
    if out.contains("{{date}}") {
        out = out.replace("{{date}}", &now.format("%Y-%m-%d").to_string());
    }
    if out.contains("{{time}}") {
        out = out.replace("{{time}}", &now.format("%H:%M:%S").to_string());
    }
    if out.contains("{{datetime}}") {
        out = out.replace("{{datetime}}", &now.format("%Y-%m-%d %H:%M:%S").to_string());
    }
    if out.contains("{{timestamp}}") {
        out = out.replace("{{timestamp}}", &now.timestamp().to_string());
    }
    while out.contains("{{uuid}}") {
        out = out.replacen("{{uuid}}", &uuid::Uuid::new_v4().to_string(), 1);
    }
    if out.contains("{{clipboard}}") {
        out = out.replace("{{clipboard}}", current_clipboard.unwrap_or(""));
    }
    out
}

/// Inspect text at ingest time and precompute lightweight smart badges & secret flags.
pub fn detect_smart_metadata(text: &str) -> DetectedMetadata {
    let trimmed = text.trim();
    let bytes = text.as_bytes();
    let char_count = if text.is_ascii() {
        bytes.len()
    } else {
        bytes.iter().filter(|&&b| (b & 0xC0) != 0x80).count()
    }
    .min(u32::MAX as usize) as u32;

    let line_count = if bytes.is_empty() {
        0
    } else {
        let nl = memchr::memchr_iter(b'\n', bytes).count();
        let lines = if bytes.last() == Some(&b'\n') {
            nl
        } else {
            nl + 1
        };
        lines.min(u32::MAX as usize) as u32
    };

    let mut meta = DetectedMetadata {
        char_count,
        line_count,
        ..Default::default()
    };

    if trimmed.is_empty() {
        return meta;
    }

    // 1. Color detection (#RGB, #RGBA, #RRGGBB, #RRGGBBAA, rgb/rgba, hsl/hsla)
    if trimmed.len() <= 48 {
        if let Some((rgba, hex)) = parse_color(trimmed) {
            meta.color_rgba = Some(rgba);
            meta.color_hex = Some(hex);
        }
    }

    // 2. Unix timestamp detection (10-digit sec or 13-digit ms)
    if trimmed.len() == 10 || trimmed.len() == 13 {
        if let Ok(num) = trimmed.parse::<i64>() {
            if let Some((ms, human)) = interpret_unix_timestamp(num, trimmed.len() == 13) {
                meta.unix_timestamp_ms = Some(ms);
                meta.timestamp_human = Some(human);
            }
        }
    }

    // 3. JSON detection (only check when wrapped in {} or [] and <= 256KB for speed)
    if trimmed.len() <= 256 * 1024
        && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
    {
        meta.is_json = serde_json::from_str::<serde_json::Value>(trimmed).is_ok();
    }

    // 4. URL & tracking params detection
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && !trimmed.contains(char::is_whitespace)
    {
        if let Ok(parsed) = Url::parse(trimmed) {
            meta.is_url = true;
            meta.has_tracking_params = parsed.query_pairs().any(|(k, _)| {
                let kl = k.to_ascii_lowercase();
                kl.starts_with("utm_") || TRACKING_PARAMS.contains(&kl.as_str())
            });
        }
    }

    // 5. File path detection (Windows drive path, UNC path, or WSL /mnt/ path)
    if !trimmed.contains('\n') && trimmed.len() <= 512 {
        let bytes = trimmed.as_bytes();
        let is_win_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/');
        let is_unc = trimmed.starts_with("\\\\");
        let is_wsl = trimmed.starts_with("/mnt/") && trimmed.len() >= 7;
        meta.is_file_path = is_win_drive || is_unc || is_wsl;
    }

    // 6. JWT token detection (3 base64url segments starting with eyJ)
    if trimmed.starts_with("eyJ") && !trimmed.contains(char::is_whitespace) {
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| p.len() >= 8) {
            meta.is_jwt = true;
        }
    }

    // 7. Sensitive secret detection (used to automatically redact/exclude from MCP)
    meta.is_sensitive_secret = looks_like_secret(trimmed) || meta.is_jwt;

    meta
}

pub fn looks_like_secret(text: &str) -> bool {
    if crate::auth_preview::is_auth_link(text) {
        return true;
    }
    let bytes = text.as_bytes();
    if memchr::memchr(b':', bytes).is_some()
        && crate::auth_preview::contains_embedded_auth_url(text)
    {
        return true;
    }
    // Ultra-fast SIMD pre-filter: all secret prefixes contain '-' or '_' or start with AKIA/AIza.
    if bytes.len() < 20 {
        return false;
    }
    let has_sigil = memchr::memchr3(b'-', b'_', b'A', bytes).is_some();
    if !has_sigil {
        return false;
    }
    static SECRET_RE: OnceLock<Regex> = OnceLock::new();
    let re = SECRET_RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            r"|sk-[A-Za-z0-9_-]{20,}",
            r"|sk-proj-[A-Za-z0-9_-]{20,}",
            r"|ghp_[A-Za-z0-9]{30,}",
            r"|github_pat_[A-Za-z0-9_]{30,}",
            r"|glpat-[A-Za-z0-9_-]{20,}",
            r"|AKIA[0-9A-Z]{16}",
            r"|xox[baprs]-[0-9A-Za-z-]{15,}",
            r"|AIza[0-9A-Za-z_-]{35})",
        ))
        .unwrap()
    });
    re.is_match(text)
}

pub fn parse_color(s: &str) -> Option<([u8; 4], String)> {
    let s = s.trim().trim_end_matches(';').trim();
    if let Some(hex) = s.strip_prefix('#') {
        let bytes = hex.as_bytes();
        let parse_hex = |slice: &str| u8::from_str_radix(slice, 16).ok();
        match bytes.len() {
            3 => {
                let r = parse_hex(&hex[0..1])? * 17;
                let g = parse_hex(&hex[1..2])? * 17;
                let b = parse_hex(&hex[2..3])? * 17;
                return Some(([r, g, b, 255], format!("#{r:02X}{g:02X}{b:02X}")));
            }
            4 => {
                let r = parse_hex(&hex[0..1])? * 17;
                let g = parse_hex(&hex[1..2])? * 17;
                let b = parse_hex(&hex[2..3])? * 17;
                let a = parse_hex(&hex[3..4])? * 17;
                return Some(([r, g, b, a], format!("#{r:02X}{g:02X}{b:02X}{a:02X}")));
            }
            6 => {
                let r = parse_hex(&hex[0..2])?;
                let g = parse_hex(&hex[2..4])?;
                let b = parse_hex(&hex[4..6])?;
                return Some(([r, g, b, 255], format!("#{r:02X}{g:02X}{b:02X}")));
            }
            8 => {
                let r = parse_hex(&hex[0..2])?;
                let g = parse_hex(&hex[2..4])?;
                let b = parse_hex(&hex[4..6])?;
                let a = parse_hex(&hex[6..8])?;
                return Some(([r, g, b, a], format!("#{r:02X}{g:02X}{b:02X}{a:02X}")));
            }
            _ => return None,
        }
    }

    let lower = s.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .or_else(|| lower.strip_prefix("rgb("))
        .and_then(|v| v.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner
            .split(|c: char| c == ',' || c == '/' || c.is_ascii_whitespace())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() == 3 || parts.len() == 4 {
            let r = parse_rgb_channel(parts[0])?;
            let g = parse_rgb_channel(parts[1])?;
            let b = parse_rgb_channel(parts[2])?;
            let a = if parts.len() == 4 {
                parse_alpha_channel(parts[3])?
            } else {
                255
            };
            let hex = if a == 255 {
                format!("#{r:02X}{g:02X}{b:02X}")
            } else {
                format!("#{r:02X}{g:02X}{b:02X}{a:02X}")
            };
            return Some(([r, g, b, a], hex));
        }
    }

    if let Some(inner) = lower
        .strip_prefix("hsla(")
        .or_else(|| lower.strip_prefix("hsl("))
        .and_then(|v| v.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner
            .split(|c: char| c == ',' || c == '/' || c.is_ascii_whitespace())
            .filter(|p| !p.is_empty())
            .collect();
        if parts.len() == 3 || parts.len() == 4 {
            let h_raw = parts[0].strip_suffix("deg").unwrap_or(parts[0]);
            let h = h_raw.parse::<f32>().ok()?;
            let s_pct = parts[1].strip_suffix('%')?.parse::<f32>().ok()?;
            let l_pct = parts[2].strip_suffix('%')?.parse::<f32>().ok()?;
            if !(0.0..=100.0).contains(&s_pct) || !(0.0..=100.0).contains(&l_pct) {
                return None;
            }
            let a = if parts.len() == 4 {
                parse_alpha_channel(parts[3])?
            } else {
                255
            };
            let (r, g, b) = hsl_to_rgb(h, s_pct / 100.0, l_pct / 100.0);
            let hex = if a == 255 {
                format!("#{r:02X}{g:02X}{b:02X}")
            } else {
                format!("#{r:02X}{g:02X}{b:02X}{a:02X}")
            };
            return Some(([r, g, b, a], hex));
        }
    }

    None
}

fn parse_rgb_channel(s: &str) -> Option<u8> {
    if let Some(pct) = s.strip_suffix('%') {
        let v = pct.parse::<f32>().ok()?;
        if (0.0..=100.0).contains(&v) {
            return Some((v * 2.55).round().clamp(0.0, 255.0) as u8);
        }
        return None;
    }
    if let Ok(u) = s.parse::<u8>() {
        return Some(u);
    }
    let f = s.parse::<f32>().ok()?;
    if (0.0..=255.0).contains(&f) {
        Some(f.round() as u8)
    } else {
        None
    }
}

fn parse_alpha_channel(s: &str) -> Option<u8> {
    if let Some(pct) = s.strip_suffix('%') {
        let v = pct.parse::<f32>().ok()?;
        if (0.0..=100.0).contains(&v) {
            return Some((v * 2.55).round().clamp(0.0, 255.0) as u8);
        }
        return None;
    }
    let v = s.parse::<f32>().ok()?;
    if (0.0..=1.0).contains(&v) {
        Some((v * 255.0).round().clamp(0.0, 255.0) as u8)
    } else if (0.0..=255.0).contains(&v) {
        Some(v.round() as u8)
    } else {
        None
    }
}

fn hsl_to_rgb(h_deg: f32, s: f32, l: f32) -> (u8, u8, u8) {
    let h = h_deg.rem_euclid(360.0);
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c / 2.0;
    let (r1, g1, b1) = match h as u32 {
        0..=59 => (c, x, 0.0),
        60..=119 => (x, c, 0.0),
        120..=179 => (0.0, c, x),
        180..=239 => (0.0, x, c),
        240..=299 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    (
        ((r1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        ((g1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
        ((b1 + m) * 255.0).round().clamp(0.0, 255.0) as u8,
    )
}

/// Classify an RGBA color into a perceptual human-memory color family (HSL space).
pub fn classify_color_family(rgba: [u8; 4]) -> ColorFamily {
    let r = rgba[0] as f32 / 255.0;
    let g = rgba[1] as f32 / 255.0;
    let b = rgba[2] as f32 / 255.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let d = max - min;
    let l = (max + min) * 0.5;
    let s = if d <= 1e-6 {
        0.0
    } else {
        d / (1.0 - (2.0 * l - 1.0).abs())
    };
    let h = if d <= 1e-6 {
        0.0
    } else if (max - r).abs() <= 1e-6 {
        60.0 * (((g - b) / d).rem_euclid(6.0))
    } else if (max - g).abs() <= 1e-6 {
        60.0 * (((b - r) / d) + 2.0)
    } else {
        60.0 * (((r - g) / d) + 4.0)
    };

    let l_pct = l * 100.0;
    let s_pct = s * 100.0;

    if l_pct <= 12.0 || (max <= 0.16 && d <= 0.08) {
        return ColorFamily::Black;
    }
    if (l_pct >= 94.0 && d <= 0.10) || (l_pct >= 92.0 && s_pct <= 25.0) {
        return ColorFamily::White;
    }
    if s_pct <= 12.0 || d <= 0.05 {
        return ColorFamily::Gray;
    }
    if (12.0..=42.0).contains(&h) && l_pct < 38.0 {
        return ColorFamily::Brown;
    }
    if h >= 335.0 || h < 12.0 {
        if l_pct >= 68.0 && s_pct >= 25.0 {
            ColorFamily::Pink
        } else {
            ColorFamily::Red
        }
    } else if h < 43.0 {
        ColorFamily::Orange
    } else if h < 69.0 {
        ColorFamily::Yellow
    } else if h < 163.0 {
        ColorFamily::Green
    } else if h < 199.0 {
        ColorFamily::Cyan
    } else if h < 256.0 {
        ColorFamily::Blue
    } else if h < 306.0 {
        ColorFamily::Purple
    } else {
        ColorFamily::Pink
    }
}

/// Fast zero-regex scan for a standalone or embedded color value (`#RRGGBB`, `rgb(...)`, `hsl(...)`)
/// inside short CSS/design lines (<= 200 bytes).
pub fn find_embedded_color(text: &str) -> Option<([u8; 4], String)> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        return None;
    }
    if let Some(c) = parse_color(trimmed) {
        return Some(c);
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                    end += 1;
                }
                let hex_len = end - (i + 1);
                let next_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
                if next_ok && matches!(hex_len, 6 | 8) {
                    if let Some(c) = parse_color(&trimmed[i..end]) {
                        return Some(c);
                    }
                }
            }
        } else if (bytes[i] == b'r' || bytes[i] == b'R' || bytes[i] == b'h' || bytes[i] == b'H')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let rest = &trimmed[i..];
            let rest_lower_prefix = rest.as_bytes();
            let is_fn = rest_lower_prefix
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"rgb(") || p.eq_ignore_ascii_case(b"hsl("))
                || rest_lower_prefix.get(..5).is_some_and(|p| {
                    p.eq_ignore_ascii_case(b"rgba(") || p.eq_ignore_ascii_case(b"hsla(")
                });
            if is_fn {
                if let Some(close) = rest.find(')') {
                    if close <= 44 {
                        if let Some(c) = parse_color(&rest[..=close]) {
                            return Some(c);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn interpret_unix_timestamp(val: i64, is_millis: bool) -> Option<(i64, String)> {
    let ms = if is_millis {
        val
    } else {
        val.checked_mul(1000)?
    };
    // Reasonable range: 2000-01-01 to 2100-01-01
    if !(946_684_800_000..=4_102_444_800_000).contains(&ms) {
        return None;
    }
    let dt: DateTime<Local> = Local.timestamp_millis_opt(ms).single()?;
    Some((ms, dt.format("%Y-%m-%d %H:%M:%S %:z").to_string()))
}

fn convert_timestamp_text(text: &str) -> Result<String> {
    let t = text.trim();
    if let Ok(num) = t.parse::<i64>() {
        let is_ms = t.len() >= 12;
        if let Some((_, human)) = interpret_unix_timestamp(num, is_ms) {
            return Ok(human);
        }
    }
    Err(StoreError::Transform(
        "请输入 10 位秒级或 13 位毫秒级 Unix 时间戳".into(),
    ))
}

fn strip_url_tracking(text: &str) -> Result<String> {
    let trimmed = text.trim();
    let mut parsed =
        Url::parse(trimmed).map_err(|e| StoreError::Transform(format!("非合法 URL: {e}")))?;

    let kept: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !kl.starts_with("utm_") && !TRACKING_PARAMS.contains(&kl.as_str())
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in kept {
            qp.append_pair(&k, &v);
        }
    }
    Ok(parsed.to_string())
}

fn quote_path_lines(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let unquoted = if line.len() >= 2 && line.starts_with('"') && line.ends_with('"') {
                &line[1..line.len() - 1]
            } else {
                line
            };
            format!("\"{unquoted}\"")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn convert_single_windows_wsl_path(text: &str) -> String {
    let t = text.trim().trim_matches('"');
    let bytes = t.as_bytes();
    // Windows C:\foo\bar -> /mnt/c/foo/bar
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = t[2..].replace('\\', "/");
        if rest.starts_with('/') {
            return format!("/mnt/{drive}{rest}");
        } else {
            return format!("/mnt/{drive}/{rest}");
        }
    }
    // WSL /mnt/c/foo/bar -> C:\foo\bar
    if let Some(rest) = t.strip_prefix("/mnt/") {
        let mut chars = rest.chars();
        if let Some(drive) = chars.next() {
            if drive.is_ascii_alphabetic() {
                let tail: String = chars.collect();
                if tail.is_empty() || tail.starts_with('/') {
                    return format!("{}:{}", drive.to_ascii_uppercase(), tail.replace('/', "\\"));
                }
            }
        }
    }
    t.replace('\\', "/")
}

fn convert_windows_wsl_path(text: &str) -> String {
    if !text.contains('\n') && !text.contains('\r') {
        return convert_single_windows_wsl_path(text);
    }
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(convert_single_windows_wsl_path)
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_urls(text: &str) -> Vec<String> {
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    let re = URL_RE.get_or_init(|| Regex::new(r#"https?://[^\s<>"'\)\]]+"#).unwrap());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let u = m.as_str().trim_end_matches(&['.', ',', ';', '!'][..]);
        if seen.insert(u.to_string()) {
            out.push(u.to_string());
        }
    }
    out
}

/// Convert CF_HTML or arbitrary HTML into clean Markdown.
pub fn html_to_markdown(raw: &str) -> String {
    // Strip Windows CF_HTML header envelope if present.
    let body = if let Some(start) = raw.find("<!--StartFragment-->") {
        let after = &raw[start + "<!--StartFragment-->".len()..];
        if let Some(end) = after.find("<!--EndFragment-->") {
            &after[..end]
        } else {
            after
        }
    } else {
        raw
    };

    static RE_SCRIPT: OnceLock<Regex> = OnceLock::new();
    static RE_A: OnceLock<Regex> = OnceLock::new();
    static RE_H: OnceLock<Regex> = OnceLock::new();
    static RE_STRONG: OnceLock<Regex> = OnceLock::new();
    static RE_EM: OnceLock<Regex> = OnceLock::new();
    static RE_CODE: OnceLock<Regex> = OnceLock::new();
    static RE_PRE: OnceLock<Regex> = OnceLock::new();
    static RE_LI: OnceLock<Regex> = OnceLock::new();
    static RE_BR: OnceLock<Regex> = OnceLock::new();
    static RE_BLOCK: OnceLock<Regex> = OnceLock::new();
    static RE_TAG: OnceLock<Regex> = OnceLock::new();
    static RE_BLANKS: OnceLock<Regex> = OnceLock::new();

    let s = RE_SCRIPT
        .get_or_init(|| Regex::new(r"(?is)<(script|style)[^>]*>.*?</(script|style)>").unwrap())
        .replace_all(body, "")
        .into_owned();

    let s = RE_PRE
        .get_or_init(|| Regex::new(r"(?is)<pre[^>]*>(.*?)</pre>").unwrap())
        .replace_all(&s, "\n```\n$1\n```\n")
        .into_owned();

    let s = RE_A
        .get_or_init(|| Regex::new(r#"(?is)<a[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>"#).unwrap())
        .replace_all(&s, "[$2]($1)")
        .into_owned();

    let s = RE_H
        .get_or_init(|| Regex::new(r"(?is)<h([1-6])[^>]*>(.*?)</h[1-6]>").unwrap())
        .replace_all(&s, |caps: &regex::Captures| {
            let level: usize = caps[1].parse().unwrap_or(1);
            format!("\n{} {}\n", "#".repeat(level), caps[2].trim())
        })
        .into_owned();

    let s = RE_STRONG
        .get_or_init(|| Regex::new(r"(?is)<(strong|b)[^>]*>(.*?)</(strong|b)>").unwrap())
        .replace_all(&s, "**$2**")
        .into_owned();

    let s = RE_EM
        .get_or_init(|| Regex::new(r"(?is)<(em|i)[^>]*>(.*?)</(em|i)>").unwrap())
        .replace_all(&s, "*$2*")
        .into_owned();

    let s = RE_CODE
        .get_or_init(|| Regex::new(r"(?is)<code[^>]*>(.*?)</code>").unwrap())
        .replace_all(&s, "`$1`")
        .into_owned();

    let s = RE_LI
        .get_or_init(|| Regex::new(r"(?is)<li[^>]*>(.*?)</li>").unwrap())
        .replace_all(&s, "\n- $1")
        .into_owned();

    let s = RE_BR
        .get_or_init(|| Regex::new(r"(?i)<br\s*/?>").unwrap())
        .replace_all(&s, "\n")
        .into_owned();

    let s = RE_BLOCK
        .get_or_init(|| Regex::new(r"(?i)</(p|div|blockquote|tr)>").unwrap())
        .replace_all(&s, "\n\n")
        .into_owned();

    let s = RE_TAG
        .get_or_init(|| Regex::new(r"<[^>]+>").unwrap())
        .replace_all(&s, "")
        .into_owned();

    let decoded = decode_html_entities(&s);
    RE_BLANKS
        .get_or_init(|| Regex::new(r"\n{3,}").unwrap())
        .replace_all(decoded.trim(), "\n\n")
        .into_owned()
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode_utf8(input: &str) -> Result<String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in clean {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(StoreError::Transform("非法 Base64 字符".into())),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(out)
        .map_err(|_| StoreError::Transform("Base64 解码结果不是 UTF-8 文本".into()))
}

/// Decode a JWT token's header & payload offline (without signature verification) for instant dev preview.
pub fn decode_jwt_preview(token: &str) -> Option<(String, Option<String>)> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header_raw = base64_decode_utf8(parts[0]).ok()?;
    let payload_raw = base64_decode_utf8(parts[1]).ok()?;
    let header_val: serde_json::Value = serde_json::from_str(&header_raw).ok()?;
    let payload_val: serde_json::Value = serde_json::from_str(&payload_raw).ok()?;

    let exp_status = payload_val.get("exp").and_then(|v| v.as_i64()).map(|exp| {
        let now = chrono::Utc::now().timestamp();
        let diff = exp - now;
        let abs = diff.abs();
        let span = if abs >= 86400 {
            format!("{}天{}小时", abs / 86400, (abs % 86400) / 3600)
        } else if abs >= 3600 {
            format!("{}小时{}分", abs / 3600, (abs % 3600) / 60)
        } else {
            format!("{}分{}秒", abs / 60, abs % 60)
        };
        if diff >= 0 {
            format!("有效 · 剩余 {span}")
        } else {
            format!("已过期 {span}")
        }
    });

    let combined = serde_json::json!({
        "header": header_val,
        "payload": payload_val,
    });
    let pretty = serde_json::to_string_pretty(&combined).ok()?;
    Some((pretty, exp_status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_utm_and_bilibili_tracking_params() {
        let raw = "https://www.bilibili.com/video/BV1xx411c7mD?p=2&vd_source=abc&spm_id_from=333.1007&utm_source=wechat";
        let cleaned = apply_transform(TransformKind::UrlStripTracking, raw, None).unwrap();
        assert_eq!(cleaned, "https://www.bilibili.com/video/BV1xx411c7mD?p=2");
    }

    #[test]
    fn converts_html_json_wsl_and_snippets() {
        let md = html_to_markdown(
            "<!--StartFragment--><h2>标题</h2><p>访问 <a href=\"https://rust-lang.org\"><strong>Rust</strong></a></p><!--EndFragment-->",
        );
        assert!(md.contains("## 标题"));
        assert!(md.contains("[**Rust**](https://rust-lang.org)"));

        let pretty =
            apply_transform(TransformKind::JsonPretty, r#"{"a":1,"b":[2,3]}"#, None).unwrap();
        assert!(pretty.contains("\n  \"a\": 1"));

        let wsl = apply_transform(TransformKind::PathToWsl, r"C:\Projects\rust-clip", None).unwrap();
        assert_eq!(wsl, "/mnt/c/Projects/rust-clip");
        let win = apply_transform(TransformKind::PathToWsl, &wsl, None).unwrap();
        assert_eq!(win, r"C:\Projects\rust-clip");

        let multi_paths = "E:\\video\\clip 01.mp4\nE:\\video\\clip 02.mp4";
        assert_eq!(
            apply_transform(TransformKind::QuotedPaths, multi_paths, None).unwrap(),
            "\"E:\\video\\clip 01.mp4\"\n\"E:\\video\\clip 02.mp4\""
        );
        assert_eq!(
            apply_transform(TransformKind::PathToWsl, multi_paths, None).unwrap(),
            "/mnt/e/video/clip 01.mp4\n/mnt/e/video/clip 02.mp4"
        );
        let file_tfs = suggested_transforms_for(ItemKind::Files, &DetectedMetadata::default(), false);
        assert_eq!(file_tfs[0], TransformKind::PlainText);
        assert_eq!(file_tfs[0].label_zh_for(ItemKind::Files), "粘贴绝对路径");
        assert!(file_tfs.contains(&TransformKind::QuotedPaths));

        let expanded = expand_snippet_variables(
            "id={{uuid}} clip={{clipboard}} date={{date}}",
            Some("hello"),
        );
        assert!(expanded.contains("clip=hello"));
        assert!(!expanded.contains("{{uuid}}"));
        assert!(!expanded.contains("{{date}}"));
    }

    #[test]
    fn detects_color_timestamp_and_secrets() {
        let c = detect_smart_metadata("#d97757");
        assert_eq!(c.color_rgba, Some([0xd9, 0x77, 0x57, 255]));

        let ts = detect_smart_metadata("1735689600");
        assert!(ts.timestamp_human.is_some());

        let sec = detect_smart_metadata("sk-proj-abcdefghijklmnopqrstuvwxyz123456");
        assert!(sec.is_sensitive_secret);

        let standalone_2fa =
            detect_smart_metadata("https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(standalone_2fa.is_sensitive_secret);

        let cred_line = detect_smart_metadata(
            "demo-user@example.test----Demo%!%Pass----https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        );
        assert!(cred_line.is_sensitive_secret);

        let normal_url = detect_smart_metadata("https://github.com/LEFTX1/rust-clip");
        assert!(!normal_url.is_sensitive_secret);

        let otp_inbox =
            detect_smart_metadata("https://otp.example.test/v1/code?token=demo_tok_1234567890");
        assert!(!otp_inbox.is_sensitive_secret);
    }

    #[test]
    fn parses_rgba_hsl_embedded_colors_and_families() {
        let (rgba, hex) = parse_color("rgba(217, 119, 87, 0.8)").unwrap();
        assert_eq!(rgba[0..3], [217, 119, 87]);
        assert!(hex.starts_with("#D97757"));
        assert_eq!(classify_color_family(rgba), ColorFamily::Orange);

        let (hsl_rgba, _) = parse_color("hsl(217, 91%, 60%)").unwrap();
        assert_eq!(classify_color_family(hsl_rgba), ColorFamily::Blue);

        let (green_rgba, _) = parse_color("#166534").unwrap();
        assert_eq!(classify_color_family(green_rgba), ColorFamily::Green);

        let (black_rgba, _) = parse_color("#111827").unwrap();
        assert_eq!(classify_color_family(black_rgba), ColorFamily::Black);

        let (white_rgba, _) = parse_color("#FAF8F3").unwrap();
        assert_eq!(classify_color_family(white_rgba), ColorFamily::White);

        let embedded = find_embedded_color("--brand-accent: #D97757;").unwrap();
        assert_eq!(embedded.1, "#D97757");
        assert_eq!(classify_color_family(embedded.0), ColorFamily::Orange);
    }
}
