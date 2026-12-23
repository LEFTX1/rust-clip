//! SSRF-safe Email OTP fetcher for account login links (`icmail` `/v1/code`, `/pickup`, `/mail`,
//! `tongsheep` `/api/v1/gpt/otp`, `/api/v1/otp`, `mail.oai.do` `/?email=...&format=json`,
//! `/api/v1/mailboxes/.../code`, and compatible JSON/text endpoints).
//!
//! Security & Privacy Invariants:
//! - Strictly HTTPS only (`parse_strict_https_url`), rejects URL credentials, loopback/private IPs,
//!   and `.local` / `.localhost` / `.internal` hosts.
//! - Bearer-authenticated `icmail` inbox queries and HTML->JSON fallbacks lock redirects to the exact same origin.
//! - Zero logging of tokens, emails, or OTP codes; callers scrub codes from RAM on drop.
//! - Rejects 4-digit calendar years (e.g. `2026` from OpenAI `"New sign-in"` security notices).

use crate::quota_plugins::parse_rfc3339_to_epoch_ms;
use crate::updater::{fetch_https_text_checked, parse_strict_https_url};
use chrono::DateTime;
use regex::Regex;
use serde_json::{Map, Value};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use url::Url;

const MAX_ICMAIL_INSPECT: usize = 6;
const OTP_KEYWORDS: &[&str] = &[
    "code", "otp", "verify", "verification", "passcode", "login code", "log-in code",
    "sign-in code", "one-time", "temporary", "auth code", "security code",
    "验证码", "登录码", "一次性", "动态码", "验证代码", "登录代码", "安全代码", "安全码",
];
const ALERT_KEYWORDS: &[&str] = &[
    "new sign-in", "new login", "suspicious activity", "password changed",
    "password was changed", "receipt", "invoice", "welcome to", "新登录", "安全提醒",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailOtpCode {
    pub code: String,
    pub received_at_ms: i64,
    pub subject: String,
    pub cursor: Option<i64>,
    pub message_id: Option<String>,
}

impl EmailOtpCode {
    fn plain(code: String) -> Self {
        Self { code, received_at_ms: 0, subject: String::new(), cursor: None, message_id: None }
    }

    pub fn formatted(&self) -> String {
        match self.code.len() {
            6 => format!("{} {}", &self.code[..3], &self.code[3..]),
            8 => format!("{} {}", &self.code[..4], &self.code[4..]),
            _ => self.code.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmailOtpPollOutcome {
    Code(EmailOtpCode),
    Empty,
    PermanentError(String),
    TransientError(String),
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

/// Validates that `raw` is a safe public HTTPS URL suitable for read-only email OTP polling.
pub fn is_safe_email_otp_url(raw: &str) -> bool {
    let Some(u) = parse_strict_https_url(raw) else { return false };
    let Some(host) = u.host_str().map(|h| h.trim_end_matches('.').to_ascii_lowercase()) else {
        return false;
    };
    if host.is_empty()
        || host == "localhost"
        || [".localhost", ".local", ".internal"].iter().any(|suf| host.ends_with(suf))
    {
        return false;
    }
    if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => !is_disallowed_ipv4(v4),
            IpAddr::V6(v6) => !is_disallowed_ipv6(v6),
        };
    }
    host.contains('.')
}

fn origin_of(u: &Url) -> Option<String> {
    Some(format!("{}://{}", u.scheme().to_ascii_lowercase(), u.host_str()?.to_ascii_lowercase()))
}

fn same_origin(url: &str, expected_origin: &str) -> bool {
    is_safe_email_otp_url(url)
        && Url::parse(url).ok().and_then(|u| origin_of(&u)).is_some_and(|o| o == expected_origin)
}

fn extract_icmail_endpoint(raw_url: &str) -> Option<(String, String)> {
    let u = parse_strict_https_url(raw_url)?;
    let path = u.path().trim_end_matches('/');
    if !matches!(path, "/v1/code" | "/pickup" | "/mail") {
        return None;
    }
    let find_tok = |pairs: url::form_urlencoded::Parse<'_>| {
        pairs.into_iter().find(|(k, _)| k.eq_ignore_ascii_case("token"))
            .map(|(_, v)| v.trim().to_string()).filter(|t| !t.is_empty())
    };
    let token = find_tok(u.query_pairs())
        .or_else(|| find_tok(url::form_urlencoded::parse(u.fragment()?.as_bytes())))?;
    if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some((origin_of(&u)?, token))
}

fn with_format_json_url(u: &Url, force_root_path: bool) -> Option<String> {
    let mut out = u.clone();
    out.set_fragment(None);
    if force_root_path {
        out.set_path("/");
    }
    let mut pairs: Vec<(String, String)> = out
        .query_pairs()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("format"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.push(("format".into(), "json".into()));
    {
        let mut qp = out.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    let s = out.to_string();
    is_safe_email_otp_url(&s).then_some(s)
}

fn build_generic_fetch_plan(raw_url: &str) -> (String, Option<String>) {
    let clean_url = raw_url.split_once('#').map_or(raw_url, |(base, _)| base);
    let Some(u) = parse_strict_https_url(clean_url) else {
        return (clean_url.to_string(), None);
    };
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    let path = u.path().trim_end_matches('/');
    let has_email_q = u.query_pairs().any(|(k, v)| k.eq_ignore_ascii_case("email") && !v.trim().is_empty());
    let has_format_q = u.query_pairs().any(|(k, _)| k.eq_ignore_ascii_case("format"));

    // `mail.oai.do` serves Next.js HTML on `/?email=...` & `/inbox?email=...`; JSON requires `/?email=...&format=json`.
    if host == "mail.oai.do" && has_email_q && matches!(path, "" | "/inbox") {
        if let Some(json_url) = with_format_json_url(&u, true) {
            return (json_url, None);
        }
    }

    // Mailbox code APIs (`/api/v1/mailboxes/{id}/code`) support `peek=1` (non-destructive) and bounded `wait_ms`.
    if path.starts_with("/api/v1/mailboxes/") && path.ends_with("/code") {
        let mut adjusted = u.clone();
        adjusted.set_fragment(None);
        let has_peek = u.query_pairs().any(|(k, _)| k.eq_ignore_ascii_case("peek"));
        let has_wait = u.query_pairs().any(|(k, _)| k.eq_ignore_ascii_case("wait_ms"));
        if !has_peek || !has_wait {
            let mut qp = adjusted.query_pairs_mut();
            if !has_peek {
                qp.append_pair("peek", "1");
            }
            if !has_wait {
                qp.append_pair("wait_ms", "1500");
            }
        }
        let s = adjusted.to_string();
        if is_safe_email_otp_url(&s) {
            return (s, None);
        }
    }

    // For other `?email=...` webmail viewer links, keep primary URL and prepare same-origin `format=json` fallback.
    let html_fallback = if has_email_q && !has_format_q {
        with_format_json_url(&u, path == "/inbox")
    } else {
        None
    };
    (clean_url.to_string(), html_fallback)
}

fn parse_timestamp_ms(val: &Value) -> i64 {
    if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return parse_rfc3339_to_epoch_ms(s)
            .or_else(|| DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis()))
            .or_else(|| DateTime::parse_from_rfc2822(s).ok().map(|d| d.timestamp_millis()))
            .unwrap_or(0);
    }
    let num = val.as_i64().map(|n| n as f64).or_else(|| val.as_f64().filter(|f| f.is_finite()));
    match num {
        Some(f) if f > 1_000_000_000_000.0 => f.round() as i64,
        Some(f) if f > 946_684_800.0 => (f * 1000.0).round() as i64,
        _ => 0,
    }
}

fn is_plausible_otp_code(raw: &str) -> bool {
    let s = raw.trim();
    if !(4..=8).contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(s.len() == 4 && s.parse::<u32>().is_ok_and(|y| (1900..=2099).contains(&y)))
}

fn subject_looks_like_otp(subject: &str) -> bool {
    let low = subject.to_ascii_lowercase();
    OTP_KEYWORDS.iter().any(|kw| low.contains(kw))
}

fn subject_looks_like_non_otp_alert(subject: &str) -> bool {
    if subject_looks_like_otp(subject) {
        return false;
    }
    let low = subject.to_ascii_lowercase();
    ALERT_KEYWORDS.iter().any(|kw| low.contains(kw))
}

fn is_block_html_tag(tag_buf: &str) -> bool {
    let name = tag_buf
        .trim_start()
        .trim_start_matches('/')
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or("");
    matches!(
        name.to_ascii_lowercase().as_str(),
        "br" | "p" | "div" | "tr" | "td" | "th" | "li" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
            | "section" | "article" | "table" | "blockquote" | "pre" | "hr"
    )
}

fn strip_html_tags(input: &str) -> String {
    let decoded = if input.contains('<') {
        static RE_SKIP: OnceLock<Regex> = OnceLock::new();
        let re = RE_SKIP.get_or_init(|| {
            Regex::new(r"(?is)<(?:style|script)[^>]*>.*?</(?:style|script)>").expect("valid skip regex")
        });
        let stripped = re.replace_all(input, " ");
        let mut out = String::with_capacity(stripped.len());
        let mut in_tag = false;
        let mut tag_buf = String::with_capacity(24);
        for ch in stripped.chars() {
            match ch {
                '<' => {
                    in_tag = true;
                    tag_buf.clear();
                }
                '>' if in_tag => {
                    in_tag = false;
                    out.push(if is_block_html_tag(&tag_buf) { '\n' } else { ' ' });
                    tag_buf.clear();
                }
                _ if in_tag => {
                    if tag_buf.len() < 24 {
                        tag_buf.push(ch);
                    }
                }
                _ => out.push(ch),
            }
        }
        [
            ("&nbsp;", " "),
            ("&#160;", " "),
            ("&amp;", "&"),
            ("&lt;", "<"),
            ("&gt;", ">"),
            ("&#39;", "'"),
            ("&#x27;", "'"),
            ("&quot;", "\""),
            ("&zwnj;", ""),
            ("&zwj;", ""),
        ]
        .iter()
        .fold(out, |s, (from, to)| s.replace(from, to))
    } else {
        input.to_string()
    };

    decoded
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Extract a genuine 6–8 digit OTP code from an email's subject/body without falling for
/// years, CSS colors, URL fragments, or generic login notification metadata.
pub fn extract_otp_from_email_text(subject: &str, body: &str) -> Option<String> {
    let cleaned = strip_html_tags(body);
    static RE_CTX: OnceLock<Regex> = OnceLock::new();
    let re_ctx = RE_CTX.get_or_init(|| {
        Regex::new(r"(?i)(?:verification|login|log-in|one-time|temporary|security|auth|authentication|sign[- ]?in)?\s*(?:code|otp|passcode|pin|验证码|登录码|动态码|安全码|验证代码|登录代码|安全代码|一次性代码|代码)[^\d]{0,36}?(\d{6,8})(?:[^\d]|$)")
            .expect("valid otp ctx regex")
    });
    for haystack in [cleaned.as_str(), subject] {
        if let Some(code) = re_ctx.captures(haystack).and_then(|c| c.get(1)).map(|m| m.as_str()) {
            if is_plausible_otp_code(code) {
                return Some(code.to_string());
            }
        }
    }
    if let Some(line) = cleaned.lines().map(str::trim).find(|t| (6..=8).contains(&t.len()) && is_plausible_otp_code(t)) {
        return Some(line.to_string());
    }
    if subject_looks_like_otp(subject) {
        static RE_6: OnceLock<Regex> = OnceLock::new();
        let re_6 = RE_6.get_or_init(|| Regex::new(r"\b(\d{6})\b").expect("valid 6-digit regex"));
        let bytes = cleaned.as_bytes();
        for m in re_6.find_iter(&cleaned) {
            let prev = m.start().checked_sub(1).map(|i| bytes[i]);
            let next = bytes.get(m.end()).copied();
            if !matches!(prev, Some(b'#' | b'-' | b'_' | b'/' | b'.'))
                && !matches!(next, Some(b'-' | b'_' | b'/' | b'.'))
                && is_plausible_otp_code(m.as_str())
            {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

fn first_ts(obj: &Map<String, Value>, keys: &[&str]) -> i64 {
    keys.iter().find_map(|k| obj.get(*k).map(parse_timestamp_ms).filter(|&ms| ms > 0)).unwrap_or(0)
}

fn extract_message_id(obj: &Map<String, Value>) -> Option<String> {
    ["id", "message_id", "messageId", "msg_id", "msgId", "uid"].iter().find_map(|k| {
        obj.get(*k).and_then(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
    })
}

fn extract_error_message(body: &str, fallback: String) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        let msg = val.get("error").and_then(|e| e.get("message").or(Some(e)))
            .or_else(|| val.get("message"))
            .or_else(|| val.get("msg"))
            .and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
        if let Some(m) = msg {
            return m.to_string();
        }
    }
    fallback
}

fn classify_error_message(msg: String) -> EmailOtpPollOutcome {
    let low = msg.to_ascii_lowercase();
    if [
        "暂未收到", "暂无邮件", "暂无验证码", "尚未收到", "没有邮件", "没有新邮件",
        "no email", "no mail", "no message", "no code", "empty", "not received", "waiting",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
        return EmailOtpPollOutcome::Empty;
    }
    if [
        "rate limit", "too many", "busy", "timeout", "timed out", "try again",
        "temporarily", "稍后", "频繁", "超时", "限流",
    ]
    .iter()
    .any(|kw| low.contains(kw))
    {
        return EmailOtpPollOutcome::TransientError(msg);
    }
    EmailOtpPollOutcome::PermanentError(msg)
}

fn has_truthy_error_field(obj: &Map<String, Value>) -> bool {
    let Some(err) = obj.get("error") else {
        return false;
    };
    match err {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.trim().is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}

fn parse_otp_entry(obj: &Map<String, Value>, allow_body: bool) -> Option<EmailOtpCode> {
    let subject = obj.get("subject").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let cursor = obj.get("cursor").and_then(|v| v.as_i64());
    let message_id = extract_message_id(obj);
    const TS_KEYS: &[&str] = &[
        "received_at", "receivedAt", "time", "created_at", "createdAt", "timestamp", "date",
        "sent_at", "sentAt",
    ];
    let direct = [
        "otp", "code", "verification_code", "verificationCode", "gpt_code", "gptCode",
        "verify_code", "verifyCode", "captcha",
    ]
    .iter()
    .find_map(|k| {
        obj.get(*k).and_then(|v| {
            v.as_str()
                .map(|s| s.trim().to_string())
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
    });
    if let Some(code) = direct.filter(|c| is_plausible_otp_code(c)) {
        let ts = first_ts(obj, TS_KEYS);
        return Some(EmailOtpCode { code, received_at_ms: ts, subject, cursor, message_id });
    }
    if !allow_body || subject_looks_like_non_otp_alert(&subject) {
        return None;
    }
    let body_code = ["text", "plain", "body", "content", "snippet", "body_html", "html"]
        .iter()
        .filter_map(|k| obj.get(*k).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
        .find_map(|body| extract_otp_from_email_text(&subject, body))
        .or_else(|| extract_otp_from_email_text(&subject, ""));
    let code = body_code?;
    let ts = first_ts(obj, TS_KEYS);
    Some(EmailOtpCode { code, received_at_ms: ts, subject, cursor, message_id })
}

fn find_otp_in_array(arr: &[Value], allow_bare_strings: bool) -> EmailOtpPollOutcome {
    for item in arr {
        if let Some(obj) = item.as_object() {
            if let Some(otp) = parse_otp_entry(obj, true) {
                return EmailOtpPollOutcome::Code(otp);
            }
        } else if allow_bare_strings && let Some(s) = item.as_str() && is_plausible_otp_code(s) {
            return EmailOtpPollOutcome::Code(EmailOtpCode::plain(s.trim().to_string()));
        }
    }
    EmailOtpPollOutcome::Empty
}

fn parse_otp_from_object(obj: &Map<String, Value>) -> Option<EmailOtpCode> {
    if let Some(otp) = parse_otp_entry(obj, true) {
        return Some(otp);
    }
    for key in ["message", "data", "mail", "latest", "email", "result", "item"] {
        if let Some(sub) = obj.get(key).and_then(|v| v.as_object()) {
            if let Some(otp) = parse_otp_entry(sub, true) {
                return Some(otp);
            }
            for nested in ["message", "latest", "mail", "item"] {
                if let Some(inner) = sub.get(nested).and_then(|v| v.as_object())
                    && let Some(otp) = parse_otp_entry(inner, true)
                {
                    return Some(otp);
                }
            }
            for arr_key in ["messages", "items", "emails", "mails", "list"] {
                if let Some(arr) = sub.get(arr_key).and_then(|v| v.as_array())
                    && let EmailOtpPollOutcome::Code(otp) = find_otp_in_array(arr, false)
                {
                    return Some(otp);
                }
            }
        }
    }
    for key in ["messages", "items", "data", "emails", "mails", "list", "results"] {
        if let Some(arr) = obj.get(key).and_then(|v| v.as_array())
            && let EmailOtpPollOutcome::Code(otp) = find_otp_in_array(arr, false)
        {
            return Some(otp);
        }
    }
    None
}

fn is_html_app_shell(trimmed: &str) -> bool {
    let low = trimmed.to_ascii_lowercase();
    let looks_html = low.starts_with("<!doctype") || low.starts_with("<html");
    if !looks_html {
        return false;
    }
    ["/_next/", "__next_f", "__nuxt", "<div id=\"app\"", "<div id=\"root\"", "<script"]
        .iter()
        .any(|marker| low.contains(marker))
}

/// Parses JSON array (`tongsheep`), JSON object (`mail.oai.do` `message`, `code`/`otp`/`messages`),
/// or plain text responses.
pub fn parse_generic_otp_response(body: &str) -> EmailOtpPollOutcome {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return EmailOtpPollOutcome::Empty;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = val.as_array() {
            return find_otp_in_array(arr, true);
        }
        if let Some(obj) = val.as_object() {
            if has_truthy_error_field(obj) {
                return classify_error_message(extract_error_message(trimmed, "取码链接无效或已过期".into()));
            }
            if let Some(otp) = parse_otp_from_object(obj) {
                return EmailOtpPollOutcome::Code(otp);
            }
            if obj.get("success") == Some(&Value::Bool(false)) {
                let msg = extract_error_message(trimmed, String::new());
                if !msg.is_empty() {
                    let low = msg.to_ascii_lowercase();
                    if ["无效", "过期", "失效", "不存在", "未授权", "invalid", "expired", "unauthorized", "forbidden", "unavailable"]
                        .iter()
                        .any(|kw| low.contains(kw))
                    {
                        return EmailOtpPollOutcome::PermanentError(msg);
                    }
                }
            }
            return EmailOtpPollOutcome::Empty;
        }
    }
    if is_html_app_shell(trimmed) {
        return EmailOtpPollOutcome::Empty;
    }
    if is_plausible_otp_code(trimmed) {
        return EmailOtpPollOutcome::Code(EmailOtpCode::plain(trimmed.to_string()));
    }
    extract_otp_from_email_text("", trimmed)
        .map(|code| EmailOtpPollOutcome::Code(EmailOtpCode::plain(code)))
        .unwrap_or(EmailOtpPollOutcome::Empty)
}

/// Parses an `icmail` `/v1/inbox/messages` list and orders up to `MAX_ICMAIL_INSPECT`
/// candidate `(cursor, subject, received_at_ms)` tuples: OTP-subject emails first,
/// skipping obvious non-OTP login alert emails.
pub fn rank_icmail_candidates(list_json: &str) -> std::result::Result<Vec<(i64, String, i64)>, ()> {
    let val: Value = serde_json::from_str(list_json).map_err(|_| ())?;
    let arr = val.get("messages").and_then(|v| v.as_array()).ok_or(())?;
    let mut all: Vec<(i64, String, i64)> = arr.iter().filter_map(|m| {
        let cursor = m.get("cursor").and_then(|v| v.as_i64())?;
        let subject = m.get("subject").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let ts = m.get("received_at")
            .or_else(|| m.get("created_at"))
            .map(parse_timestamp_ms)
            .unwrap_or(0);
        Some((cursor, subject, ts))
    }).collect();
    all.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
    all.truncate(MAX_ICMAIL_INSPECT);
    let (mut otp_first, mut others) = (Vec::new(), Vec::new());
    for row in all {
        if subject_looks_like_otp(&row.1) {
            otp_first.push(row);
        } else if !subject_looks_like_non_otp_alert(&row.1) {
            others.push(row);
        }
    }
    otp_first.extend(others);
    Ok(otp_first)
}

fn fetch_icmail_inbox(origin: &str, token: &str) -> Option<EmailOtpPollOutcome> {
    let auth_header = format!("Bearer {token}");
    let headers = [("Authorization", auth_header.as_str()), ("Accept", "application/json")];
    let check_origin = |u: &str| same_origin(u, origin);
    let (status, body) = match fetch_https_text_checked(&format!("{origin}/v1/inbox/messages"), 8, &headers, check_origin) {
        Ok(res) => res,
        Err(e) => return Some(EmailOtpPollOutcome::TransientError(e)),
    };
    if matches!(status, 401 | 403) {
        return Some(EmailOtpPollOutcome::PermanentError(extract_error_message(&body, "邮箱取码链接无效或已过期".into())));
    }
    if status == 404 {
        return None;
    }
    if !(200..=299).contains(&status) {
        let msg = if status >= 500 {
            format!("邮箱服务暂时异常 (HTTP {status})")
        } else {
            format!("邮箱列表读取失败 (HTTP {status})")
        };
        return Some(EmailOtpPollOutcome::TransientError(msg));
    }
    let candidates = rank_icmail_candidates(&body).ok()?;
    for (cursor, subject, received_at_ms) in candidates {
        let Ok((m_status, m_body)) = fetch_https_text_checked(&format!("{origin}/v1/inbox/messages/{cursor}"), 6, &headers, check_origin) else {
            continue;
        };
        let Ok(m_val) = serde_json::from_str::<Value>(&m_body) else { continue };
        if !(200..=299).contains(&m_status) {
            continue;
        }
        let code_opt = ["body", "text", "body_html", "html"]
            .iter()
            .filter_map(|k| m_val.get(*k).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
            .find_map(|body_txt| extract_otp_from_email_text(&subject, body_txt))
            .or_else(|| extract_otp_from_email_text(&subject, ""));
        if let Some(code) = code_opt {
            let message_id = m_val.as_object().and_then(extract_message_id);
            return Some(EmailOtpPollOutcome::Code(EmailOtpCode {
                code,
                received_at_ms,
                subject,
                cursor: Some(cursor),
                message_id,
            }));
        }
    }
    Some(EmailOtpPollOutcome::Empty)
}

/// Fetch the latest email verification code from a user-configured HTTPS OTP URL.
/// Supports `icmail` (`/v1/code`, `/pickup#token=...`, `/mail#token=...`), `tongsheep` (`/api/v1/gpt/otp`),
/// `mail.oai.do` (`/?email=...&format=json`), `/api/v1/mailboxes/.../code`, and generic JSON/text OTP endpoints.
pub fn fetch_email_otp(extra_link: &str) -> EmailOtpPollOutcome {
    let raw = extra_link.trim();
    if !is_safe_email_otp_url(raw) {
        return EmailOtpPollOutcome::PermanentError("接码链接无效或非安全 HTTPS 地址".into());
    }
    if let Some((origin, token)) = extract_icmail_endpoint(raw)
        && let Some(outcome) = fetch_icmail_inbox(&origin, &token)
    {
        return outcome;
    }
    let (primary_url, html_fallback) = build_generic_fetch_plan(raw);
    let headers = [("Accept", "application/json, text/plain;q=0.8")];
    let (status, body) = match fetch_https_text_checked(&primary_url, 8, &headers, is_safe_email_otp_url) {
        Ok(res) => res,
        Err(e) => return EmailOtpPollOutcome::TransientError(e),
    };
    if matches!(status, 401 | 403 | 404 | 410) {
        return EmailOtpPollOutcome::PermanentError(extract_error_message(&body, format!("取码链接无效或已过期 (HTTP {status})")));
    }
    if !(200..=299).contains(&status) {
        let msg = if status >= 500 || status == 429 {
            format!("取码服务暂时异常 (HTTP {status})")
        } else {
            format!("取码请求失败 (HTTP {status})")
        };
        return EmailOtpPollOutcome::TransientError(msg);
    }
    if is_html_app_shell(body.trim())
        && let Some(fb_url) = html_fallback
        && let Some(orig) = Url::parse(&primary_url).ok().and_then(|u| origin_of(&u))
        && let Ok((fb_status, fb_body)) = fetch_https_text_checked(&fb_url, 8, &headers, |u| same_origin(u, &orig))
    {
        if matches!(fb_status, 401 | 403 | 404 | 410) {
            return EmailOtpPollOutcome::PermanentError(extract_error_message(&fb_body, format!("取码链接无效或已过期 (HTTP {fb_status})")));
        }
        if (200..=299).contains(&fb_status) {
            return parse_generic_otp_response(&fb_body);
        }
    }
    parse_generic_otp_response(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmail_inbox_skips_new_signin_year_2026_and_extracts_185057() {
        let list_json = r#"{"email":"demo@example.test","messages":[
            {"subject":"New sign-in to your OpenAI account","received_at":"2026-12-19T19:50:09Z","cursor":28},
            {"subject":"Your temporary ChatGPT login code","received_at":"2026-12-19T19:47:42Z","cursor":27},
            {"subject":"Your temporary ChatGPT login code","received_at":"2026-12-19T19:45:56Z","cursor":26}
        ],"next_before":null}"#;
        let ranked = rank_icmail_candidates(list_json).unwrap();
        assert_eq!(ranked.iter().map(|r| r.0).collect::<Vec<_>>(), vec![27, 26]);
        let body = "Enter this temporary verification code to continue: 185057.\nChatGPT Log-in Code\nHi there,\nWe noticed a suspicious log-in on your account. If that was you, enter this code:\n185057\nBest,\nThe ChatGPT team";
        assert_eq!(extract_otp_from_email_text("Your temporary ChatGPT login code", body).as_deref(), Some("185057"));
        let html = "<div><p>If that was you, enter this code:</p><p style=\"font-size:24px\">940213</p></div>";
        assert_eq!(extract_otp_from_email_text("Your temporary ChatGPT login code", html).as_deref(), Some("940213"));
    }

    #[test]
    fn tongsheep_array_empty_and_error_parsing() {
        match parse_generic_otp_response(r#"[{"otp":"482910","time":"2026-12-20T03:50:00+08:00"}]"#) {
            EmailOtpPollOutcome::Code(c) => {
                assert_eq!((c.code.as_str(), c.formatted().as_str()), ("482910", "482 910"));
                assert!(c.received_at_ms > 0);
            }
            other => panic!("expected Code, got {other:?}"),
        }
        assert_eq!(parse_generic_otp_response("[]"), EmailOtpPollOutcome::Empty);
        match parse_generic_otp_response(r#"{"error":{"code":"INVALID_GPT_LINK","message":"GPT 取码链接无效或已过期"}}"#) {
            EmailOtpPollOutcome::PermanentError(msg) => assert!(msg.contains("无效或已过期")),
            other => panic!("expected PermanentError, got {other:?}"),
        }
    }

    #[test]
    fn rejects_four_digit_year_in_generic_code_field() {
        assert_eq!(parse_generic_otp_response(r#"{"code":"2026","cursor":28}"#), EmailOtpPollOutcome::Empty);
        match parse_generic_otp_response(r#"{"code":"185057","cursor":27}"#) {
            EmailOtpPollOutcome::Code(c) => assert_eq!(c.code, "185057"),
            other => panic!("expected Code, got {other:?}"),
        }
    }

    #[test]
    fn ssrf_guard_blocks_non_https_and_private_hosts() {
        for ok in [
            "https://otp.example.com/v1/code?token=demo_token",
            "https://mail.example.org/api/v1/gpt/otp?token=demo_token",
        ] {
            assert!(is_safe_email_otp_url(ok), "expected safe: {ok}");
        }
        for bad in [
            "http://otp.example.com/v1/code?token=1",
            "https://localhost/v1/code?token=1",
            "https://127.0.0.1/v1/code?token=1",
            "https://192.168.1.1/v1/code?token=1",
            "https://10.0.0.2/v1/code?token=1",
            "https://[::1]/v1/code?token=1",
            "https://user:pass@otp.example.com/v1/code",
        ] {
            assert!(!is_safe_email_otp_url(bad), "expected blocked: {bad}");
        }
    }

    #[test]
    fn extracts_token_from_v1_code_and_pickup_fragment() {
        assert_eq!(
            extract_icmail_endpoint("https://otp.example.com/v1/code?token=icm_demo123"),
            Some(("https://otp.example.com".into(), "icm_demo123".into()))
        );
        assert_eq!(
            extract_icmail_endpoint("https://otp.example.com/pickup#token=icm_demo456"),
            Some(("https://otp.example.com".into(), "icm_demo456".into()))
        );
        assert_eq!(
            extract_icmail_endpoint("https://otp.example.com/mail#token=icm_demo789"),
            Some(("https://otp.example.com".into(), "icm_demo789".into()))
        );
        assert!(extract_icmail_endpoint("https://otp.example.com/api/v1/gpt/otp?token=abc").is_none());
    }

    #[test]
    fn mail_oai_do_url_plan_and_json_message_parsing() {
        let (u1, fb1) = build_generic_fetch_plan("https://mail.oai.do/?email=demo%40hotmail.com");
        assert_eq!(u1, "https://mail.oai.do/?email=demo%40hotmail.com&format=json");
        assert!(fb1.is_none());

        let (u2, _) = build_generic_fetch_plan("https://mail.oai.do/inbox?email=demo%40hotmail.com");
        assert_eq!(u2, "https://mail.oai.do/?email=demo%40hotmail.com&format=json");

        let (u3, _) = build_generic_fetch_plan("https://ima3.example.top/api/v1/mailboxes/abc/code?token=xyz");
        assert!(u3.contains("peek=1"));
        assert!(u3.contains("wait_ms=1500"));

        // mail.oai.do OTP email JSON (with minified HTML and plain text)
        let otp_json = r#"{
            "email": "demo@example.com",
            "message": {
                "id": "AQMk-msg-1",
                "receivedAt": "2026-12-23T06:10:00Z",
                "folder": "inbox",
                "subject": "Your temporary ChatGPT login code",
                "html": "<table><tbody><tr><td><p>We noticed a suspicious log-in on your account. If that was you, enter this code:</p></td></tr><tr><td><p style=\"font-size:24px\">295129</p></td></tr></tbody></table>",
                "text": "Hi there,\n\nWe noticed a suspicious log-in on your account. If that was you, enter this code:\n\n295129\n\nBest,\nThe ChatGPT team"
            },
            "fetchedAt": "2026-12-23T06:11:00Z",
            "cached": false
        }"#;
        match parse_generic_otp_response(otp_json) {
            EmailOtpPollOutcome::Code(c) => {
                assert_eq!(c.code, "295129");
                assert_eq!(c.message_id.as_deref(), Some("AQMk-msg-1"));
                assert!(c.received_at_ms > 0);
                assert_eq!(c.subject, "Your temporary ChatGPT login code");
            }
            other => panic!("expected Code(295129), got {other:?}"),
        }

        // mail.oai.do minified HTML only (without text) must still extract 295129
        let html_only_json = r#"{
            "email": "demo@example.com",
            "message": {
                "id": "AQMk-msg-2",
                "receivedAt": "2026-12-23T06:10:00Z",
                "subject": "Your temporary ChatGPT login code",
                "html": "<div><table><tbody><tr><td><div><p>If that was you, enter this code:</p></div></td></tr><tr><td><div class=\"code-box\"><p>295129</p></div></td></tr></tbody></table></div>",
                "text": ""
            }
        }"#;
        match parse_generic_otp_response(html_only_json) {
            EmailOtpPollOutcome::Code(c) => assert_eq!(c.code, "295129"),
            other => panic!("expected Code(295129) from minified html, got {other:?}"),
        }

        // mail.oai.do non-OTP "New sign-in" alert returns Empty (never extracts year 2026)
        let alert_json = r#"{
            "email": "demo@example.com",
            "message": {
                "id": "AQMk-msg-alert",
                "receivedAt": "2026-12-23T06:11:44Z",
                "subject": "New sign-in to your OpenAI account",
                "text": "Hello, Time: December 23, 2026 at 3:11 PM (JST)"
            }
        }"#;
        assert_eq!(parse_generic_otp_response(alert_json), EmailOtpPollOutcome::Empty);

        // Next.js HTML app shell returns Empty (never scrapes random 6-digit tokens from scripts)
        let next_html = r#"<!DOCTYPE html><html><head><script src="/_next/static/chunks/123.js"></script></head><body><script>self.__next_f.push(["code: 999888"])</script></body></html>"#;
        assert_eq!(parse_generic_otp_response(next_html), EmailOtpPollOutcome::Empty);

        // Subject-only OTP & Chinese no-space OTP
        assert_eq!(extract_otp_from_email_text("Your ChatGPT code is 641209", "").as_deref(), Some("641209"));
        assert_eq!(extract_otp_from_email_text("登录验证", "您的验证码295129，5分钟内有效").as_deref(), Some("295129"));

        // ima3 non-code response & non-truthy error field
        assert_eq!(parse_generic_otp_response(r#"{"success":false,"message":"暂未收到验证码"}"#), EmailOtpPollOutcome::Empty);
        match parse_generic_otp_response(r#"{"error":false,"code":"482910"}"#) {
            EmailOtpPollOutcome::Code(c) => assert_eq!(c.code, "482910"),
            other => panic!("expected Code(482910), got {other:?}"),
        }
    }
}
