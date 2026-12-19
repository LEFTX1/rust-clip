//! SSRF-safe Email OTP fetcher for account login links (`icmail` `/v1/code` & `/pickup`,
//! `tongsheep` `/api/v1/gpt/otp`, `/api/v1/otp`, and compatible JSON/text endpoints).
//!
//! Security & Privacy Invariants:
//! - Strictly HTTPS only (`parse_strict_https_url`), rejects URL credentials, loopback/private IPs,
//!   and `.local` / `.localhost` / `.internal` hosts.
//! - Bearer-authenticated `icmail` inbox queries lock redirects to the exact same origin.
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
    "sign-in code", "one-time", "temporary", "验证码", "登录码", "一次性", "动态码",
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
}

impl EmailOtpCode {
    fn plain(code: String) -> Self {
        Self { code, received_at_ms: 0, subject: String::new(), cursor: None }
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
    if path != "/v1/code" && path != "/pickup" {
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

fn strip_html_tags(input: &str) -> String {
    if !input.contains('<') {
        return input.to_string();
    }
    static RE_SKIP: OnceLock<Regex> = OnceLock::new();
    let re = RE_SKIP.get_or_init(|| {
        Regex::new(r"(?is)<(?:style|script)[^>]*>.*?</(?:style|script)>").expect("valid skip regex")
    });
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in re.replace_all(input, " ").chars() {
        match ch {
            '<' => { in_tag = true; out.push(' '); }
            '>' => { in_tag = false; out.push(' '); }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    [("&nbsp;", " "), ("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&#39;", "'"), ("&quot;", "\"")]
        .iter().fold(out, |s, (from, to)| s.replace(from, to))
}

/// Extract a genuine 6–8 digit OTP code from an email's subject/body without falling for
/// years, CSS colors, URL fragments, or generic login notification metadata.
pub fn extract_otp_from_email_text(subject: &str, body: &str) -> Option<String> {
    let cleaned = strip_html_tags(body);
    static RE_CTX: OnceLock<Regex> = OnceLock::new();
    let re_ctx = RE_CTX.get_or_init(|| {
        Regex::new(r"(?i)(?:verification|login|log-in|one-time|temporary|security|auth|sign[- ]?in)?\s*(?:code|otp|passcode|pin|验证码|登录码)[^\d]{0,36}\b(\d{6,8})\b")
            .expect("valid otp ctx regex")
    });
    if let Some(code) = re_ctx.captures(&cleaned).and_then(|c| c.get(1)).map(|m| m.as_str()) {
        if is_plausible_otp_code(code) {
            return Some(code.to_string());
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

fn first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| obj.get(*k).and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()))
}

fn first_ts(obj: &Map<String, Value>, keys: &[&str]) -> i64 {
    keys.iter().find_map(|k| obj.get(*k).map(parse_timestamp_ms).filter(|&ms| ms > 0)).unwrap_or(0)
}

fn extract_error_message(body: &str, fallback: String) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        let msg = val.get("error").and_then(|e| e.get("message").or(Some(e)))
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty());
        if let Some(m) = msg {
            return m.to_string();
        }
    }
    fallback
}

fn parse_otp_entry(obj: &Map<String, Value>, allow_body: bool) -> Option<EmailOtpCode> {
    let subject = obj.get("subject").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let cursor = obj.get("cursor").and_then(|v| v.as_i64());
    let direct = ["otp", "code", "verification_code", "verificationCode"].iter().find_map(|k| {
        obj.get(*k).and_then(|v| v.as_str().map(|s| s.trim().to_string()).or_else(|| v.as_u64().map(|n| n.to_string())))
    });
    if let Some(code) = direct.filter(|c| is_plausible_otp_code(c)) {
        let ts = first_ts(obj, &["time", "received_at", "receivedAt", "created_at", "createdAt", "timestamp"]);
        return Some(EmailOtpCode { code, received_at_ms: ts, subject, cursor });
    }
    if !allow_body || subject_looks_like_non_otp_alert(&subject) {
        return None;
    }
    let body = first_str(obj, &["body", "text", "content", "plain", "body_html", "html"]).unwrap_or("");
    let code = extract_otp_from_email_text(&subject, body)?;
    let ts = first_ts(obj, &["received_at", "receivedAt", "time", "created_at", "date"]);
    Some(EmailOtpCode { code, received_at_ms: ts, subject, cursor })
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

/// Parses JSON array (`tongsheep`), JSON object (`code`/`otp`/`messages`), or plain text responses.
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
            if obj.get("error").is_some_and(|e| !e.is_null()) {
                return EmailOtpPollOutcome::PermanentError(extract_error_message(trimmed, "取码链接无效或已过期".into()));
            }
            if let Some(otp) = parse_otp_entry(obj, false)
                .or_else(|| obj.get("data").and_then(|v| v.as_object()).and_then(|d| parse_otp_entry(d, false)))
            {
                return EmailOtpPollOutcome::Code(otp);
            }
            for key in ["messages", "items", "data"] {
                if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                    return find_otp_in_array(arr, false);
                }
            }
            return EmailOtpPollOutcome::Empty;
        }
    }
    let low = trimmed.to_ascii_lowercase();
    if (low.starts_with("<!doctype") || low.starts_with("<html"))
        && (low.contains("<div id=\"app\"") || low.contains("<div id=\"root\""))
    {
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
        let ts = m.get("received_at").map(parse_timestamp_ms).unwrap_or(0);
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
        let body_txt = m_val.get("body").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty())
            .or_else(|| m_val.get("body_html").and_then(|v| v.as_str())).unwrap_or("");
        if let Some(code) = extract_otp_from_email_text(&subject, body_txt) {
            return Some(EmailOtpPollOutcome::Code(EmailOtpCode { code, received_at_ms, subject, cursor: Some(cursor) }));
        }
    }
    Some(EmailOtpPollOutcome::Empty)
}

/// Fetch the latest email verification code from a user-configured HTTPS OTP URL.
/// Supports `icmail` (`/v1/code` & `/pickup#token=...`), `tongsheep` (`/api/v1/gpt/otp`),
/// and generic JSON/text OTP endpoints.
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
    let clean_url = raw.split_once('#').map_or(raw, |(base, _)| base);
    let headers = [("Accept", "application/json, text/plain;q=0.8")];
    let (status, body) = match fetch_https_text_checked(clean_url, 8, &headers, is_safe_email_otp_url) {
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
        assert!(extract_icmail_endpoint("https://otp.example.com/api/v1/gpt/otp?token=abc").is_none());
    }
}
