//! Public X/Twitter global Reset research, Beijing time (`UTC+8`) schedule conversion,
//! and reversible offline account propagation for Codex (`@thsottiaux` / Tibo) and
//! Antigravity (`@_mohansolo` / Varun Mohan).
//!
//! Security & Compliance: strictly read-only public HTTPS feeds with explicit host/path
//! allowlists (`tokenusage.dev`, `varunreset.com`, `api.fxtwitter.com`). Zero cookies or
//! credentials sent; live quota verification stays 100% on official CLIs (`codex`, `agy`).

use super::*;
use crate::updater::{fetch_https_text_checked, parse_strict_https_url};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDate, NaiveTime, TimeZone, Utc, Weekday};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

const RESET_CACHE_TTL_MS: i64 = 180_000;
const BEIJING_OFFSET_SECS: i32 = 8 * 3600;
const TOKENUSAGE_RESETS_URL: &str = "https://tokenusage.dev/api/resets";
const TOKENUSAGE_ATOM_URL: &str = "https://tokenusage.dev/api/resets.atom";
const VARUN_STATUS_URL: &str = "https://varunreset.com/api/status";
const VARUN_RESETS_URL: &str = "https://varunreset.com/api/resets";
const VARUN_RSS_URL: &str = "https://varunreset.com/rss.xml";

struct ProviderSpec {
    id: &'static str,
    provider: &'static str,
    handle: &'static str,
    name: &'static str,
    role: &'static str,
    profile_url: &'static str,
    source_name: &'static str,
    source_url: &'static str,
}

const CODEX_SPEC: ProviderSpec = ProviderSpec {
    id: "codex", provider: "Codex", handle: "thsottiaux", name: "Tibo",
    role: "OpenAI Codex & ChatGPT 负责人", profile_url: "https://x.com/thsottiaux",
    source_name: "tokenusage.dev", source_url: "https://tokenusage.dev/resets",
};
const AGY_SPEC: ProviderSpec = ProviderSpec {
    id: "antigravity", provider: "Antigravity", handle: "_mohansolo", name: "Varun Mohan",
    role: "Google DeepMind / Antigravity 负责人", profile_url: "https://x.com/_mohansolo",
    source_name: "varunreset.com", source_url: "https://varunreset.com",
};

fn spec_for(pid: &str) -> &'static ProviderSpec {
    if pid == "antigravity" { &AGY_SPEC } else { &CODEX_SPEC }
}

fn normalize_provider_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "codex" | "openai" | "gpt" | "tibo" => Some("codex"),
        "antigravity" | "agy" | "gemini" | "varun" => Some("antigravity"),
        _ => None,
    }
}

fn checked_provider(provider: &str) -> Result<&'static str> {
    normalize_provider_id(provider).ok_or_else(|| CoreError::Other(format!("不支持的 Reset 调研源: {provider}")))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedResetSchedule {
    pub landing_ms: i64,
    pub raw_expr: String,
    pub source_tz: String,
    pub is_deadline: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetLeadInfo {
    pub provider_id: String,
    pub provider: String,
    pub handle: String,
    pub name: String,
    pub role: String,
    pub profile_url: String,
    pub source_name: String,
    pub source_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResetAnnouncement {
    pub id: String,
    pub reset_type: String,
    pub posted_at_ms: i64,
    pub posted_bjt: String,
    pub landing_ms: Option<i64>,
    pub landing_bjt: Option<String>,
    pub effective_ms: i64,
    pub effective_bjt: String,
    pub raw_time_expr: String,
    pub source_tz: String,
    pub is_deadline: bool,
    pub source_url: String,
    pub author: String,
    pub text: String,
    pub text_zh: String,
    pub models: Vec<String>,
    pub delta_days_from_prev: Option<f64>,
    pub likes: i64,
    pub views: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetAccountAuditRow {
    pub email: String,
    pub display_name: String,
    pub is_current: bool,
    pub last_seen_ms: i64,
    pub h5_pct: Option<f64>,
    pub w1_pct: Option<f64>,
    pub correlation_state: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResetAccountAudit {
    pub reset_id: String,
    pub effective_ms: i64,
    pub effective_bjt: String,
    pub is_upcoming: bool,
    #[serde(default)]
    pub scheduled: Option<ResetAnnouncement>,
    pub revertible_count: usize,
    pub verified_count: usize,
    pub propagated_count: usize,
    pub needs_propagation_count: usize,
    pub accounts: Vec<ResetAccountAuditRow>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResetResearchReport {
    pub ok: bool,
    pub provider_id: String,
    pub fetched_at_ms: i64,
    pub fetched_at_bjt: String,
    pub from_cache: bool,
    pub stale: bool,
    pub status_code: String,
    pub total_resets: usize,
    pub avg_interval_days: Option<f64>,
    pub last_interval_days: Option<f64>,
    pub drop_likelihood_pct: Option<i64>,
    pub warning: String,
    pub error: String,
    pub lead: ResetLeadInfo,
    pub selected: Option<ResetAnnouncement>,
    pub resets: Vec<ResetAnnouncement>,
    pub audit: ResetAccountAudit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CachedResetPayload {
    provider_id: String,
    fetched_at_ms: i64,
    status_code: String,
    total_resets: usize,
    avg_interval_days: Option<f64>,
    last_interval_days: Option<f64>,
    drop_likelihood_pct: Option<i64>,
    warning: String,
    resets: Vec<ResetAnnouncement>,
}

fn lead_for(pid: &str) -> ResetLeadInfo {
    let s = spec_for(pid);
    ResetLeadInfo {
        provider_id: s.id.into(), provider: s.provider.into(), handle: s.handle.into(), name: s.name.into(),
        role: s.role.into(), profile_url: s.profile_url.into(), source_name: s.source_name.into(), source_url: s.source_url.into(),
    }
}

fn reset_cache_path(quota_dir: &Path, pid: &str) -> PathBuf {
    quota_dir.join(format!("reset-research-{pid}.json"))
}

fn schedule_path(dir: &Path, pid: &str) -> PathBuf {
    dir.join(format!("scheduled-reset-{pid}.json"))
}

fn load_cached_payload(quota_dir: &Path, pid: &str) -> Option<CachedResetPayload> {
    fs::read_to_string(reset_cache_path(quota_dir, pid)).ok().and_then(|s| serde_json::from_str(&s).ok())
}

fn save_cached_payload(quota_dir: &Path, pid: &str, payload: &CachedResetPayload) {
    let _ = atomic_write_json(&reset_cache_path(quota_dir, pid), payload);
}

/// Validates read-only public HTTPS URLs allowed for Reset research.
pub fn is_allowed_reset_url(raw: &str) -> bool {
    let Some(u) = parse_strict_https_url(raw) else { return false };
    let Some(host) = u.host_str().map(|h| h.to_ascii_lowercase()) else { return false };
    let path = u.path();
    match host.as_str() {
        "tokenusage.dev" => matches!(path, "/api/resets" | "/api/resets.atom"),
        "varunreset.com" => matches!(path, "/api/status" | "/api/resets" | "/rss.xml"),
        "api.fxtwitter.com" => path.strip_prefix("/thsottiaux/status/").or_else(|| path.strip_prefix("/_mohansolo/status/"))
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())),
        _ => false,
    }
}

fn default_fetch_reset_text(url: &str, timeout_secs: u64) -> std::result::Result<String, String> {
    let headers = [("Accept", "application/json, application/xml, text/xml, */*")];
    let (status, body) = fetch_https_text_checked(url, timeout_secs, &headers, is_allowed_reset_url)?;
    if !(200..=299).contains(&status) { return Err(format!("HTTP {status}")); }
    Ok(body)
}

// ============================================================================
// Beijing Time (UTC+8) Formatting & Tweet Schedule Parsing
// ============================================================================

/// Format Unix epoch milliseconds strictly in Beijing Time (`UTC+8`).
pub fn format_beijing_time_ms(epoch_ms: i64, with_seconds: bool) -> String {
    if epoch_ms <= 0 { return String::new(); }
    let Some(dt) = FixedOffset::east_opt(BEIJING_OFFSET_SECS).and_then(|o| o.timestamp_millis_opt(epoch_ms).single()) else { return String::new() };
    dt.format(if with_seconds { "%Y-%m-%d %H:%M:%S" } else { "%Y-%m-%d %H:%M" }).to_string()
}

fn nth_sunday_of_month(year: i32, month: u32, nth: u32) -> NaiveDate {
    let first = NaiveDate::from_ymd_opt(year, month, 1).expect("valid month start");
    let offset = (Weekday::Sun.num_days_from_monday() as i32 - first.weekday().num_days_from_monday() as i32).rem_euclid(7) as u32;
    NaiveDate::from_ymd_opt(year, month, 1 + offset + (nth - 1) * 7).expect("valid nth sunday")
}

/// Exact US DST rule: 2nd Sunday of March 02:00 std -> 1st Sunday of November 02:00 DST.
fn us_offset_secs(utc_ms: i64, std_secs: i32, dst_secs: i32) -> i32 {
    let Some(year) = Utc.timestamp_millis_opt(utc_ms).single().map(|d| d.year()) else { return std_secs };
    let at = |m, n, off: i32| (nth_sunday_of_month(year, m, n).and_hms_opt(2, 0, 0).expect("valid").and_utc().timestamp() - off as i64) * 1000;
    if utc_ms >= at(3, 2, std_secs) && utc_ms < at(11, 1, dst_secs) { dst_secs } else { std_secs }
}

fn resolve_tz_offset(tz_raw: Option<&str>, ref_ms: i64) -> (i32, String) {
    let us_tz = |std_h: i32, dst_h: i32, sl: &str, dl: &str| {
        let off = us_offset_secs(ref_ms, std_h * 3600, dst_h * 3600);
        (off, if off == dst_h * 3600 { dl } else { sl }.into())
    };
    let Some(tok) = tz_raw.map(|s| s.trim().to_ascii_uppercase()) else { return us_tz(-8, -7, "PST (UTC-8)", "PDT (UTC-7)") };
    if let Some(rest) = tok.strip_prefix("UTC").or_else(|| tok.strip_prefix("GMT")) {
        if rest.is_empty() { return (0, "UTC".into()); }
        let sign = if rest.starts_with('-') { -1 } else { 1 };
        if let Ok(h) = rest.trim_start_matches(['+', '-']).parse::<i32>() && (0..=14).contains(&h) {
            return (sign * h * 3600, format!("UTC{}{h}", if sign > 0 { "+" } else { "-" }));
        }
    }
    match tok.as_str() {
        "PST" => (-8 * 3600, "PST (UTC-8)".into()), "PDT" => (-7 * 3600, "PDT (UTC-7)".into()),
        "MST" => (-7 * 3600, "MST (UTC-7)".into()), "MDT" => (-6 * 3600, "MDT (UTC-6)".into()),
        "CST" => (-6 * 3600, "CST (UTC-6)".into()), "CDT" => (-5 * 3600, "CDT (UTC-5)".into()),
        "EST" => (-5 * 3600, "EST (UTC-5)".into()), "EDT" => (-4 * 3600, "EDT (UTC-4)".into()),
        "MT" => us_tz(-7, -6, "MST (UTC-7)", "MDT (UTC-6)"),
        "CT" => us_tz(-6, -5, "CST (UTC-6)", "CDT (UTC-5)"),
        "ET" => us_tz(-5, -4, "EST (UTC-5)", "EDT (UTC-4)"),
        "BJT" | "HKT" | "SGT" => (8 * 3600, "UTC+8".into()),
        "JST" => (9 * 3600, "JST (UTC+9)".into()),
        _ => us_tz(-8, -7, "PST (UTC-8)", "PDT (UTC-7)"),
    }
}

fn is_deadline_prep(prep: &str) -> bool {
    matches!(prep.trim().to_ascii_lowercase().as_str(), "by" | "before" | "eod")
}

fn sentence_bounds(text: &str, match_start: usize, match_end: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    let is_sep = |b: u8| matches!(b, b'.' | b'!' | b'?' | b'\n' | b'\r');
    let (mut s, mut e) = (match_start, match_end);
    while s > 0 && !is_sep(bytes[s - 1]) { s -= 1; }
    while e < bytes.len() && !is_sep(bytes[e]) { e += 1; }
    (s, e)
}

fn local_day_before(text: &str, match_start: usize) -> Option<&'static str> {
    let (s, _) = sentence_bounds(text, match_start, match_start);
    let prefix = &text[s..match_start];
    let tail_start = prefix.char_indices().rev().nth(48).map_or(0, |(i, _)| i);
    let low = prefix[tail_start..].to_ascii_lowercase();
    if low.contains("tomorrow") || low.contains("tmr") { Some("tomorrow") }
    else if low.contains("tonight") { Some("tonight") }
    else if low.contains("today") { Some("today") }
    else { None }
}

fn day_hint_of(direct: Option<&str>, text: &str, start: usize, allow_tonight: bool) -> Option<&'static str> {
    match direct.map(str::to_ascii_lowercase).as_deref() {
        Some("tomorrow" | "tmr") => Some("tomorrow"),
        Some("today") => Some("today"),
        Some("tonight") if allow_tonight => Some("tonight"),
        _ => local_day_before(text, start),
    }
}

fn local_target_ms(posted_at_ms: i64, offset_secs: i32, h24: u32, min: u32, day_hint: Option<&str>, roll: bool) -> Option<i64> {
    let offset = FixedOffset::east_opt(offset_secs)?;
    let mut date = offset.timestamp_millis_opt(posted_at_ms).single()?.date_naive();
    if day_hint == Some("tomorrow") { date = date.succ_opt()?; }
    let time = NaiveTime::from_hms_opt(h24, min, 0)?;
    let mut utc_ms = offset.from_local_datetime(&date.and_time(time)).single()?.timestamp_millis();
    if roll && day_hint.is_none() && utc_ms < posted_at_ms - 5 * 60_000 {
        utc_ms = offset.from_local_datetime(&date.succ_opt()?.and_time(time)).single()?.timestamp_millis();
    }
    Some(utc_ms)
}

/// Extract a scheduled landing timestamp from a Reset tweet relative to its source timezone.
pub fn parse_reset_schedule(text: &str, posted_at_ms: i64) -> Option<ParsedResetSchedule> {
    if text.trim().is_empty() || posted_at_ms <= 0 { return None; }
    static RE_12H: OnceLock<Regex> = OnceLock::new();
    static RE_24H: OnceLock<Regex> = OnceLock::new();
    static RE_NAMED: OnceLock<Regex> = OnceLock::new();
    static RE_EOD: OnceLock<Regex> = OnceLock::new();
    static RE_REL: OnceLock<Regex> = OnceLock::new();

    let re_12h = RE_12H.get_or_init(|| Regex::new(
        r"(?i)(?:\b(tomorrow|tmr|today|tonight)\b\s+)?(?:\b(by|around|at|before|after|approx|about)\b\s+|~\s*)?\b(1[0-2]|0?[1-9])(?::([0-5]\d))?\s*(am|pm|a\.m\.|p\.m\.)(?:\s+\b(PST|PDT|PT|EST|EDT|ET|CST|CDT|CT|MST|MDT|MT|UTC(?:[+-]\d{1,2})?|GMT(?:[+-]\d{1,2})?|BJT|HKT|SGT|JST)\b)?",
    ).expect("valid 12h regex"));
    let mut best: Option<(i32, usize, ParsedResetSchedule)> = None;
    for cap in re_12h.captures_iter(text) {
        let (m, hr12) = (cap.get(0)?, cap.get(3)?.as_str().parse::<u32>().ok()?);
        let min = cap.get(4).and_then(|x| x.as_str().parse().ok()).unwrap_or(0);
        let is_pm = cap.get(5)?.as_str().to_ascii_lowercase().starts_with('p');
        let h24 = match (hr12, is_pm) { (12, false) => 0, (12, true) => 12, (h, true) => h + 12, (h, false) => h };
        let prep = cap.get(2).map_or("", |x| x.as_str());
        let tz_raw = cap.get(6).map(|x| x.as_str());
        let day_hint = day_hint_of(cap.get(1).map(|x| x.as_str()), text, m.start(), true);
        let (off, source_tz) = resolve_tz_offset(tz_raw, posted_at_ms);
        let Some(landing_ms) = local_target_ms(posted_at_ms, off, h24, min, day_hint, true) else { continue };
        let (ss, se) = sentence_bounds(text, m.start(), m.end());
        let sent_low = text[ss..se].to_ascii_lowercase();
        let score = if tz_raw.is_some() { 3 } else { 0 }
            + if ["reset", "land", "drop", "roll", "live", "activate"].iter().any(|kw| sent_low.contains(kw)) { 2 } else { 0 }
            + if !prep.is_empty() || day_hint.is_some() { 1 } else { 0 };
        let cand = ParsedResetSchedule { landing_ms, raw_expr: m.as_str().trim().to_string(), source_tz, is_deadline: is_deadline_prep(prep) };
        if best.as_ref().is_none_or(|(bs, bp, _)| score > *bs || (score == *bs && m.start() >= *bp)) {
            best = Some((score, m.start(), cand));
        }
    }
    if let Some((_, _, found)) = best { return Some(found); }

    let re_24h = RE_24H.get_or_init(|| Regex::new(
        r"(?i)(?:\b(tomorrow|tmr|today|tonight)\b\s+)?(?:\b(by|around|at|before|after)\b\s+)?\b([01]?\d|2[0-3]):([0-5]\d)\s+(PST|PDT|PT|EST|EDT|ET|CST|CDT|CT|MST|MDT|MT|UTC(?:[+-]\d{1,2})?|GMT(?:[+-]\d{1,2})?|BJT|HKT|SGT|JST)\b",
    ).expect("valid 24h regex"));
    if let Some(cap) = re_24h.captures(text) {
        let m = cap.get(0)?;
        let (off, source_tz) = resolve_tz_offset(cap.get(5).map(|x| x.as_str()), posted_at_ms);
        let day_hint = day_hint_of(cap.get(1).map(|x| x.as_str()), text, m.start(), true);
        let landing_ms = local_target_ms(posted_at_ms, off, cap.get(3)?.as_str().parse().ok()?, cap.get(4)?.as_str().parse().ok()?, day_hint, true)?;
        return Some(ParsedResetSchedule { landing_ms, raw_expr: m.as_str().trim().to_string(), source_tz, is_deadline: is_deadline_prep(cap.get(2).map_or("", |x| x.as_str())) });
    }

    let re_named = RE_NAMED.get_or_init(|| Regex::new(
        r"(?i)(?:\b(tomorrow|tmr|today)\b\s+)?(?:\b(by|around|at|before)\b\s+)?\b(noon|midnight)\b(?:\s+\b(PST|PDT|PT|EST|EDT|ET|CST|CDT|CT|MST|MDT|MT|UTC|GMT|BJT|JST)\b)?",
    ).expect("valid named regex"));
    if let Some(cap) = re_named.captures(text) {
        let m = cap.get(0)?;
        let is_noon = cap.get(3)?.as_str().eq_ignore_ascii_case("noon");
        let day_hint = day_hint_of(cap.get(1).map(|x| x.as_str()), text, m.start(), false);
        let (off, source_tz) = resolve_tz_offset(cap.get(4).map(|x| x.as_str()), posted_at_ms);
        let mut landing_ms = local_target_ms(posted_at_ms, off, if is_noon { 12 } else { 0 }, 0, day_hint, true)?;
        if !is_noon && day_hint.is_none() && landing_ms <= posted_at_ms { landing_ms += 86_400_000; }
        return Some(ParsedResetSchedule { landing_ms, raw_expr: m.as_str().trim().to_string(), source_tz, is_deadline: is_deadline_prep(cap.get(2).map_or("", |x| x.as_str())) });
    }

    let re_eod = RE_EOD.get_or_init(|| Regex::new(
        r"(?i)\b(EOD|end of (?:the )?day)\b(?:\s+\b(PST|PDT|PT|EST|EDT|ET|CST|CDT|CT|MST|MDT|MT|UTC|GMT|BJT|JST)\b)?",
    ).expect("valid eod regex"));
    if let Some(cap) = re_eod.captures(text) {
        let m = cap.get(0)?;
        let low = text.to_ascii_lowercase();
        let is_tmr = low.contains("tomorrow") || low.contains("tmr");
        let (off, source_tz) = resolve_tz_offset(cap.get(2).map(|x| x.as_str()), posted_at_ms);
        let landing_ms = local_target_ms(posted_at_ms, off, 23, 59, Some(if is_tmr { "tomorrow" } else { "today" }), false)?;
        let raw_expr = if is_tmr { format!("tomorrow {}", m.as_str().trim()) } else { m.as_str().trim().to_string() };
        return Some(ParsedResetSchedule { landing_ms, raw_expr, source_tz, is_deadline: true });
    }

    let re_rel = RE_REL.get_or_init(|| Regex::new(
        r"(?i)\bin\s+(?:about\s+|roughly\s+|~\s*)?(\d+(?:\.\d+)?)\s*(hours?|hrs?|hr|h|minutes?|mins?|min|m)\b",
    ).expect("valid relative regex"));
    if let Some(cap) = re_rel.captures(text) {
        let qty: f64 = cap.get(1)?.as_str().parse().ok()?;
        let mult = if cap.get(2)?.as_str().to_ascii_lowercase().starts_with('h') { 3_600_000.0 } else { 60_000.0 };
        let add_ms = (qty * mult).round() as i64;
        if add_ms > 0 && add_ms <= 7 * 86_400_000 {
            return Some(ParsedResetSchedule { landing_ms: posted_at_ms + add_ms, raw_expr: cap.get(0)?.as_str().trim().to_string(), source_tz: "相对时间".into(), is_deadline: false });
        }
    }
    None
}

fn enrich_announcement_times(item: &mut ResetAnnouncement) {
    item.posted_bjt = format_beijing_time_ms(item.posted_at_ms, false);
    if !item.text.trim().is_empty() && let Some(sched) = parse_reset_schedule(&item.text, item.posted_at_ms) {
        let bjt = format_beijing_time_ms(sched.landing_ms, false);
        item.landing_ms = Some(sched.landing_ms);
        item.landing_bjt = Some(bjt.clone());
        item.effective_ms = sched.landing_ms;
        item.effective_bjt = bjt;
        item.raw_time_expr = sched.raw_expr;
        item.source_tz = sched.source_tz;
        item.is_deadline = sched.is_deadline;
        return;
    }
    item.landing_ms = None;
    item.landing_bjt = None;
    item.raw_time_expr.clear();
    item.source_tz.clear();
    item.is_deadline = false;
    item.effective_ms = item.posted_at_ms;
    item.effective_bjt = item.posted_bjt.clone();
}

fn compute_deltas_and_avg(resets: &mut [ResetAnnouncement]) -> (Option<f64>, Option<f64>) {
    resets.sort_by(|a, b| b.posted_at_ms.cmp(&a.posted_at_ms));
    let (mut sum, mut cnt) = (0.0, 0usize);
    for i in 0..resets.len() {
        if resets[i].delta_days_from_prev.is_none() && i + 1 < resets.len() {
            let diff = resets[i].posted_at_ms - resets[i + 1].posted_at_ms;
            if diff > 0 { resets[i].delta_days_from_prev = Some(((diff as f64 / 86_400_000.0) * 10.0).round() / 10.0); }
        }
        if let Some(d) = resets[i].delta_days_from_prev.filter(|&d| d > 0.0) { sum += d; cnt += 1; }
    }
    (resets.first().and_then(|r| r.delta_days_from_prev), (cnt > 0).then(|| ((sum / cnt as f64) * 10.0).round() / 10.0))
}

// ============================================================================
// Lightweight Atom / RSS XML Extraction & Live Fetchers
// ============================================================================

fn extract_tag_text(block: &str, tag: &str) -> Option<String> {
    let start_idx = block.find(&format!("<{tag}"))?;
    let gt = block[start_idx..].find('>')? + start_idx + 1;
    let end_idx = block[gt..].find(&format!("</{tag}>"))? + gt;
    let mut s = block[gt..end_idx].trim().to_string();
    if let Some(inner) = s.strip_prefix("<![CDATA[").and_then(|x| x.strip_suffix("]]>")) { s = inner.trim().to_string(); }
    Some([("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&#39;", "'"), ("&apos;", "'")]
        .iter().fold(s, |acc, (a, b)| acc.replace(a, b)))
}

fn xml_blocks<'a>(mut rest: &'a str, tag: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut out = Vec::new();
    while let Some(s) = rest.find(&open) {
        let after = &rest[s + open.len()..];
        let Some(e) = after.find(&close) else { break };
        out.push(&after[..e]);
        rest = &after[e + close.len()..];
    }
    out
}

fn parse_rfc_to_ms(raw: &str) -> i64 {
    let s = raw.trim();
    if s.is_empty() { return 0; }
    parse_rfc3339_to_epoch_ms(s)
        .or_else(|| DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis()))
        .or_else(|| DateTime::parse_from_rfc2822(s).ok().map(|d| d.timestamp_millis()))
        .unwrap_or(0)
}

fn parse_tokenusage_atom(xml: &str) -> Vec<ResetAnnouncement> {
    xml_blocks(xml, "entry").into_iter().filter_map(|block| {
        let post_id = extract_tag_text(block, "id").unwrap_or_default().rsplit('/').next().unwrap_or("").trim().to_string();
        if post_id.is_empty() || !post_id.bytes().all(|b| b.is_ascii_digit()) { return None; }
        let title = extract_tag_text(block, "title").unwrap_or_default();
        let mut item = ResetAnnouncement {
            id: post_id.clone(),
            reset_type: if title.to_ascii_lowercase().contains("banked") { "banked" } else { "automatic" }.into(),
            posted_at_ms: parse_rfc_to_ms(&extract_tag_text(block, "published").unwrap_or_default()),
            source_url: format!("https://x.com/thsottiaux/status/{post_id}"),
            author: "thsottiaux".into(), models: vec!["Codex".into()], ..Default::default()
        };
        enrich_announcement_times(&mut item);
        Some(item)
    }).collect()
}

fn parse_varun_rss(xml: &str) -> Vec<ResetAnnouncement> {
    xml_blocks(xml, "item").into_iter().map(|block| {
        let title = extract_tag_text(block, "title").unwrap_or_default();
        let link = extract_tag_text(block, "link").unwrap_or_default();
        let posted_at_ms = parse_rfc_to_ms(&extract_tag_text(block, "pubDate").unwrap_or_default());
        let id = link.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("").trim().to_string();
        let lines: Vec<String> = extract_tag_text(block, "description").unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
        let text_zh = lines.iter().find(|l| l.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))).cloned().unwrap_or_default();
        let text = lines.iter().find(|l| **l != text_zh).cloned().unwrap_or(title);
        let mut item = ResetAnnouncement {
            id: if id.is_empty() { format!("rss_{posted_at_ms}") } else { id }, reset_type: "global".into(), posted_at_ms,
            source_url: if link.is_empty() { "https://x.com/_mohansolo".into() } else { link },
            author: "_mohansolo".into(), text, text_zh, models: vec!["Gemini".into()], ..Default::default()
        };
        enrich_announcement_times(&mut item);
        item
    }).collect()
}

fn enrich_from_fxtwitter(handle: &str, post_id: &str, timeout_secs: u64) -> Option<(String, String, i64, i64, i64)> {
    if post_id.is_empty() || !post_id.bytes().all(|b| b.is_ascii_digit()) { return None; }
    let raw = default_fetch_reset_text(&format!("https://api.fxtwitter.com/{handle}/status/{post_id}"), timeout_secs).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let tw = val.get("tweet")?;
    Some((
        tw.get("text").and_then(|v| v.as_str()).unwrap_or("").trim().to_string(),
        tw.get("url").and_then(|v| v.as_str()).filter(|s| s.starts_with("https://")).map(String::from)
            .unwrap_or_else(|| format!("https://x.com/{handle}/status/{post_id}")),
        tw.get("likes").and_then(|v| v.as_i64()).unwrap_or(0),
        tw.get("views").and_then(|v| v.as_i64()).unwrap_or(0),
        tw.get("created_timestamp").and_then(|v| v.as_i64()).map_or(0, |s| s * 1000),
    ))
}

fn fetch_codex_resets_payload(prior: Option<&CachedResetPayload>, force: bool) -> std::result::Result<CachedResetPayload, String> {
    let (mut warnings, mut resets, mut status_code) = (Vec::new(), Vec::new(), "MONITORING".to_string());
    if let Some(arr) = default_fetch_reset_text(TOKENUSAGE_RESETS_URL, 8).ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|val| val.get("resets").and_then(|v| v.as_array()).cloned())
    {
        for r in arr.into_iter().take(16) {
            let post_id = r.get("postId").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if post_id.is_empty() { continue; }
            let mut item = ResetAnnouncement {
                id: post_id.clone(),
                reset_type: r.get("resetType").and_then(|v| v.as_str()).unwrap_or("automatic").into(),
                posted_at_ms: r.get("postedAt").and_then(|v| v.as_str()).map_or(0, parse_rfc_to_ms),
                source_url: format!("https://x.com/thsottiaux/status/{post_id}"),
                author: "thsottiaux".into(), models: vec!["Codex".into()], ..Default::default()
            };
            if let Some(prev) = prior.and_then(|p| p.resets.iter().find(|x| x.id == post_id)) {
                item.text = prev.text.clone();
                item.likes = prev.likes;
                item.views = prev.views;
                if !prev.source_url.is_empty() { item.source_url = prev.source_url.clone(); }
            }
            resets.push(item);
        }
    }
    if resets.is_empty() && let Ok(xml) = default_fetch_reset_text(TOKENUSAGE_ATOM_URL, 8) {
        resets = parse_tokenusage_atom(&xml);
        if !resets.is_empty() { status_code = "ATOM_FALLBACK".into(); warnings.push("JSON 源不可用，已通过 Atom 备源解析"); }
    }
    if resets.is_empty() { return Err("无法拉取 tokenusage.dev 的 Tibo Reset 数据".into()); }

    let to_fetch: Vec<_> = resets.iter().enumerate().take(4)
        .filter(|(i, r)| r.text.trim().is_empty() || (*i == 0 && force)).map(|(i, r)| (i, r.id.clone())).collect();
    let handles: Vec<_> = to_fetch.into_iter().map(|(i, pid)| thread::spawn(move || (i, enrich_from_fxtwitter("thsottiaux", &pid, 6)))).collect();
    for h in handles {
        if let Ok((i, Some((text, url, likes, views, created_ms)))) = h.join() {
            let item = &mut resets[i];
            if !text.is_empty() { item.text = text; }
            item.source_url = url; item.likes = likes; item.views = views;
            if item.posted_at_ms <= 0 && created_ms > 0 { item.posted_at_ms = created_ms; }
        }
    }
    resets.iter_mut().for_each(enrich_announcement_times);
    let (last_d, avg_d) = compute_deltas_and_avg(&mut resets);
    let now_ms = now_epoch_ms();
    if let Some(first) = resets.first() {
        status_code = if first.effective_ms > now_ms { "UPCOMING" } else if now_ms - first.effective_ms < 86_400_000 { "FRESH_RESET" } else { "MONITORING" }.into();
    }
    Ok(CachedResetPayload {
        provider_id: "codex".into(), fetched_at_ms: now_ms, status_code, total_resets: resets.len(),
        avg_interval_days: avg_d, last_interval_days: last_d, drop_likelihood_pct: None, warning: warnings.join("；"), resets,
    })
}

fn normalize_varun_item(r: &Value) -> ResetAnnouncement {
    let gs = |k, def| r.get(k).and_then(|v| v.as_str()).unwrap_or(def).to_string();
    let mut item = ResetAnnouncement {
        id: gs("id", "").trim().to_string(), reset_type: "global".into(),
        posted_at_ms: r.get("announcedAt").and_then(|v| v.as_str()).map_or(0, parse_rfc_to_ms),
        source_url: gs("sourceUrl", "https://x.com/_mohansolo"), author: gs("author", "_mohansolo"),
        text: gs("text", ""), text_zh: gs("textZh", ""),
        models: r.get("models").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_else(|| vec!["Gemini".into()]),
        delta_days_from_prev: r.get("deltaDaysFromPrev").and_then(|v| v.as_f64()),
        likes: r.get("likes").and_then(|v| v.as_i64()).unwrap_or(0),
        views: r.get("views").and_then(|v| v.as_i64()).unwrap_or(0), ..Default::default()
    };
    enrich_announcement_times(&mut item);
    item
}

fn fetch_antigravity_resets_payload() -> std::result::Result<CachedResetPayload, String> {
    let h_st = thread::spawn(|| default_fetch_reset_text(VARUN_STATUS_URL, 8));
    let h_rs = thread::spawn(|| default_fetch_reset_text(VARUN_RESETS_URL, 8));
    let status_json = h_st.join().ok().and_then(|r| r.ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let resets_json = h_rs.join().ok().and_then(|r| r.ok()).and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let (mut warnings, mut status_code, mut total_resets, mut last_d, mut avg_d, mut drop_pct) = (Vec::new(), "MONITORING".to_string(), 0usize, None, None, None);
    if let Some(ref st) = status_json {
        if let Some(sc) = st.get("statusCode").and_then(|v| v.as_str()) { status_code = sc.to_string(); }
        total_resets = st.get("totalResets").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        last_d = st.get("lastIntervalDays").and_then(|v| v.as_f64());
        avg_d = st.get("avgIntervalDays").and_then(|v| v.as_f64());
        drop_pct = st.get("dropLikelihoodPct").and_then(|v| v.as_i64());
    }
    let mut resets: Vec<ResetAnnouncement> = resets_json.as_ref().and_then(|j| j.get("resets")).and_then(|v| v.as_array())
        .map(|a| a.iter().map(normalize_varun_item).collect()).unwrap_or_default();
    if resets.is_empty() && let Some(latest) = status_json.as_ref().and_then(|s| s.get("latest")).filter(|v| v.is_object()) {
        resets.push(normalize_varun_item(latest));
    }
    if resets.is_empty() && let Ok(xml) = default_fetch_reset_text(VARUN_RSS_URL, 8) {
        resets = parse_varun_rss(&xml);
        if !resets.is_empty() { status_code = "RSS_FALLBACK".into(); warnings.push("API 不可用，已通过 RSS 备源解析"); }
    }
    if resets.is_empty() { return Err("无法拉取 varunreset.com 的 Varun Reset 数据".into()); }
    if let Some(first) = resets.first_mut() && !first.id.is_empty() && !first.id.starts_with("rss_")
        && let Some((_, tw_url, likes, views, _)) = enrich_from_fxtwitter("_mohansolo", &first.id, 4)
    {
        if likes > 0 { first.likes = likes; }
        if views > 0 { first.views = views; }
        if !tw_url.is_empty() { first.source_url = tw_url; }
    }
    let (calc_last, calc_avg) = compute_deltas_and_avg(&mut resets);
    Ok(CachedResetPayload {
        provider_id: "antigravity".into(), fetched_at_ms: now_epoch_ms(), status_code,
        total_resets: if total_resets == 0 { resets.len() } else { total_resets },
        avg_interval_days: avg_d.or(calc_avg), last_interval_days: last_d.or(calc_last),
        drop_likelihood_pct: drop_pct, warning: warnings.join("；"), resets,
    })
}

// ============================================================================
// Unified Provider Reset Store (Audit / Undo History / Apply / Revert)
// ============================================================================

struct AccountSnapshot {
    email: String,
    display_name: String,
    is_current: bool,
    last_seen_ms: i64,
    h5_pct: Option<f64>,
    w1_pct: Option<f64>,
    backup_reset_id: Option<String>,
}

trait ResetStore: NativeState {
    fn snapshots(&self) -> Vec<AccountSnapshot>;
    fn undo_entries(&self) -> Vec<ResetAnnouncement>;
    fn apply_targets(&mut self, targets: &HashSet<String>, sel: &ResetAnnouncement, marks: &mut weekly::Marks, now_ms: i64) -> usize;
    fn revert_targets(&mut self, target_rid: Option<&str>, restore_mark: &mut dyn FnMut(&str, Option<i64>)) -> usize;
}

impl ResetStore for CodexPluginState {
    fn snapshots(&self) -> Vec<AccountSnapshot> {
        let cur_key = self.accounts.iter().filter(|a| a.off.is_empty()).max_by_key(|a| a.at).map(|a| normalize_account_key(&a.alias));
        self.accounts.iter().map(|a| {
            let key = normalize_account_key(&a.alias);
            AccountSnapshot {
                email: a.alias.clone(), display_name: email_short(&a.alias),
                is_current: cur_key.as_deref() == Some(key.as_str()), last_seen_ms: a.at, h5_pct: a.h, w1_pct: a.w,
                backup_reset_id: self.reset_backups.get(&key).map(|b| b.reset_id.clone()),
            }
        }).collect()
    }
    fn undo_entries(&self) -> Vec<ResetAnnouncement> {
        self.reset_history.iter().filter(|a| self.reset_backups.values().any(|b| b.reset_id == a.id)).cloned().collect()
    }
    fn apply_targets(&mut self, targets: &HashSet<String>, sel: &ResetAnnouncement, marks: &mut weekly::Marks, now_ms: i64) -> usize {
        let mut applied = 0usize;
        for acc in &mut self.accounts {
            let key = normalize_account_key(&acc.alias);
            if !targets.contains(&key) || self.reset_backups.contains_key(&key) { continue; }
            self.reset_backups.entry(key).or_insert_with(|| CodexResetBackup {
                reset_id: sel.id.clone(), propagated_at_ms: now_ms, prev_manual_until_ms: marks.remove(&weekly::key(Self::ID, &acc.alias)),
                prev_at: acc.at, prev_h: acc.h, prev_w: acc.w, prev_hr: acc.hr, prev_wr: acc.wr, prev_off: acc.off.clone(),
            });
            acc.h = Some(100.0); acc.w = Some(100.0); acc.hr = None; acc.wr = None; acc.off = "全局Reset推算".into();
            applied += 1;
        }
        self.reset_history.retain(|a| a.id != sel.id && self.reset_backups.values().any(|b| b.reset_id == a.id));
        self.reset_history.push(sel.clone());
        applied
    }
    fn revert_targets(&mut self, target_rid: Option<&str>, restore_mark: &mut dyn FnMut(&str, Option<i64>)) -> usize {
        let keys: Vec<String> = self.reset_backups.iter().filter(|(_, b)| target_rid.is_none_or(|r| b.reset_id == r)).map(|(k, _)| k.clone()).collect();
        let mut reverted = 0usize;
        for key in keys {
            if let Some(b) = self.reset_backups.remove(&key)
                && let Some(acc) = self.accounts.iter_mut().find(|a| normalize_account_key(&a.alias) == key)
                && acc.at == b.prev_at
            {
                restore_mark(&acc.alias, b.prev_manual_until_ms);
                acc.h = b.prev_h; acc.w = b.prev_w; acc.hr = b.prev_hr; acc.wr = b.prev_wr; acc.off = b.prev_off;
                reverted += 1;
            }
        }
        self.reset_history.retain(|a| self.reset_backups.values().any(|b| b.reset_id == a.id));
        reverted
    }
}

impl ResetStore for AgyPluginState {
    fn snapshots(&self) -> Vec<AccountSnapshot> {
        self.accounts.iter().map(|a| {
            let key = normalize_account_key(&a.email);
            AccountSnapshot {
                email: a.email.clone(),
                display_name: if !a.alias.trim().is_empty() { a.alias.trim().to_string() } else { a.email.split('@').next().unwrap_or(&a.email).to_string() },
                is_current: !self.current.is_empty() && self.current.eq_ignore_ascii_case(&a.email),
                last_seen_ms: a.last_seen_ms, h5_pct: a.h5_pct, w1_pct: a.wk_pct,
                backup_reset_id: self.reset_backups.get(&key).map(|b| b.reset_id.clone()),
            }
        }).collect()
    }
    fn undo_entries(&self) -> Vec<ResetAnnouncement> {
        self.reset_history.iter().filter(|a| self.reset_backups.values().any(|b| b.reset_id == a.id)).cloned().collect()
    }
    fn apply_targets(&mut self, targets: &HashSet<String>, sel: &ResetAnnouncement, marks: &mut weekly::Marks, now_ms: i64) -> usize {
        let mut applied = 0usize;
        for acc in &mut self.accounts {
            let key = normalize_account_key(&acc.email);
            if !targets.contains(&key) || self.reset_backups.contains_key(&key) { continue; }
            self.reset_backups.entry(key).or_insert_with(|| AgyResetBackup {
                reset_id: sel.id.clone(), propagated_at_ms: now_ms, prev_manual_until_ms: marks.remove(&weekly::key(Self::ID, &acc.email)),
                prev_last_seen_ms: acc.last_seen_ms, prev_h5_pct: acc.h5_pct, prev_h5_reset_ms: acc.h5_reset_ms, prev_wk_pct: acc.wk_pct, prev_wk_reset_ms: acc.wk_reset_ms,
            });
            acc.h5_pct = Some(100.0); acc.h5_reset_ms = 0; acc.wk_pct = Some(100.0); acc.wk_reset_ms = 0;
            applied += 1;
        }
        self.reset_history.retain(|a| a.id != sel.id && self.reset_backups.values().any(|b| b.reset_id == a.id));
        self.reset_history.push(sel.clone());
        applied
    }
    fn revert_targets(&mut self, target_rid: Option<&str>, restore_mark: &mut dyn FnMut(&str, Option<i64>)) -> usize {
        let keys: Vec<String> = self.reset_backups.iter().filter(|(_, b)| target_rid.is_none_or(|r| b.reset_id == r)).map(|(k, _)| k.clone()).collect();
        let mut reverted = 0usize;
        for key in keys {
            if let Some(b) = self.reset_backups.remove(&key)
                && let Some(acc) = self.accounts.iter_mut().find(|a| normalize_account_key(&a.email) == key)
                && acc.last_seen_ms == b.prev_last_seen_ms
            {
                restore_mark(&acc.email, b.prev_manual_until_ms);
                acc.h5_pct = b.prev_h5_pct; acc.h5_reset_ms = b.prev_h5_reset_ms; acc.wk_pct = b.prev_wk_pct; acc.wk_reset_ms = b.prev_wk_reset_ms;
                reverted += 1;
            }
        }
        self.reset_history.retain(|a| self.reset_backups.values().any(|b| b.reset_id == a.id));
        reverted
    }
}

fn check_state(dir: &Path, pid: &str) -> Result<()> {
    let bytes = fs::read(state_path(dir, pid))?;
    let valid = if pid == "codex" { serde_json::from_slice::<CodexPluginState>(&bytes).is_ok() } else { serde_json::from_slice::<AgyPluginState>(&bytes).is_ok() };
    if !valid { return Err(CoreError::Other("无法读取账号快照，已保留原文件".into())); }
    Ok(())
}

fn snapshots_for(dir: &Path, pid: &str) -> Vec<AccountSnapshot> {
    if pid == "antigravity" { load_antigravity_state(dir).snapshots() } else { load_codex_state(dir).snapshots() }
}

fn undo_history(dir: &Path, pid: &str) -> Vec<ResetAnnouncement> {
    if pid == "antigravity" { load_antigravity_state(dir).undo_entries() } else { load_codex_state(dir).undo_entries() }
}

fn audit_provider_accounts(quota_dir: &Path, pid: &str, selected: Option<&ResetAnnouncement>, now_ms: i64) -> ResetAccountAudit {
    let Some(sel) = selected else { return ResetAccountAudit::default() };
    let marks = weekly::read_marks(quota_dir).unwrap_or_default();
    let (mut verified_count, mut propagated_count, mut needs_propagation_count) = (0usize, 0usize, 0usize);
    let mut rows: Vec<ResetAccountAuditRow> = snapshots_for(quota_dir, pid).into_iter().map(|s| {
        let has_manual = weekly::has_active_mark(&marks, pid, &s.email, now_ms);
        let (st, reason) = if s.backup_reset_id.as_deref() == Some(sel.id.as_str()) {
            propagated_count += 1;
            ("propagated_pending", "已应用全局 Reset 推算，切号登录后自动实测校准")
        } else if s.last_seen_ms >= sel.effective_ms {
            verified_count += 1;
            ("verified_reset", "Reset 落地后已在线同步实时额度")
        } else if s.is_current {
            ("current", "当前账号等待实测，不扩散推算")
        } else if s.backup_reset_id.is_some() {
            ("other_reset", "已有其他公告的推算，请在对应记录撤销")
        } else if has_manual || s.h5_pct.is_some_and(|v| v < 99.0) || s.w1_pct.is_some_and(|v| v < 99.0) {
            needs_propagation_count += 1;
            if has_manual || s.w1_pct.is_some_and(|v| v <= WEEKLY_LOCK_PCT) {
                ("needs_propagation", "停留在旧周限锁定，可扩散推算解除")
            } else {
                ("needs_propagation", "最后活跃早于 Reset，本地仍为旧缓存")
            }
        } else {
            verified_count += 1;
            ("verified_reset", "本地已为满额状态")
        };
        ResetAccountAuditRow {
            email: s.email, display_name: s.display_name, is_current: s.is_current, last_seen_ms: s.last_seen_ms,
            h5_pct: s.h5_pct, w1_pct: s.w1_pct, correlation_state: st.into(), reason: reason.into(),
        }
    }).collect();
    rows.sort_by(|a, b| {
        let ord = |s: &str| match s { "needs_propagation" => 0, "propagated_pending" => 1, _ => 2 };
        ord(&a.correlation_state).cmp(&ord(&b.correlation_state)).then_with(|| a.display_name.cmp(&b.display_name))
    });
    ResetAccountAudit {
        reset_id: sel.id.clone(), effective_ms: sel.effective_ms, effective_bjt: sel.effective_bjt.clone(),
        is_upcoming: sel.effective_ms > now_ms, scheduled: read_schedule(quota_dir, pid).ok().flatten(),
        revertible_count: propagated_count, verified_count, propagated_count, needs_propagation_count, accounts: rows,
    }
}

fn build_report(quota_dir: &Path, pid: &str, payload: CachedResetPayload, from_cache: bool, stale: bool, reset_id: Option<&str>, now_ms: i64) -> ResetResearchReport {
    let mut resets = payload.resets;
    let history = undo_history(quota_dir, pid);
    for ann in &history {
        if !resets.iter().any(|a| a.id == ann.id) { resets.push(ann.clone()); }
    }
    if let Some(rest) = resets.get_mut(1..) { rest.sort_by_key(|a| !history.iter().any(|h| h.id == a.id)); }
    if let Ok(Some(plan)) = read_schedule(quota_dir, pid) {
        resets.retain(|item| item.id != plan.id);
        resets.insert(0, plan);
    }
    let selected = reset_id.map(str::trim).filter(|s| !s.is_empty()).and_then(|id| resets.iter().find(|r| r.id == id)).or_else(|| resets.first()).cloned();
    let audit = audit_provider_accounts(quota_dir, pid, selected.as_ref(), now_ms);
    ResetResearchReport {
        ok: true, provider_id: pid.into(), fetched_at_ms: payload.fetched_at_ms,
        fetched_at_bjt: format_beijing_time_ms(payload.fetched_at_ms, false), from_cache, stale,
        status_code: payload.status_code, total_resets: payload.total_resets, avg_interval_days: payload.avg_interval_days,
        last_interval_days: payload.last_interval_days, drop_likelihood_pct: payload.drop_likelihood_pct,
        warning: payload.warning, error: String::new(), lead: lead_for(pid), selected, resets, audit,
    }
}

/// Immediately read cached Reset research from disk (<2ms) without hitting the network.
pub fn load_cached_reset_research(quota_dir: &Path, provider_id: &str, reset_id: Option<&str>) -> Option<ResetResearchReport> {
    let pid = normalize_provider_id(provider_id)?;
    let payload = load_cached_payload(quota_dir, pid).unwrap_or_default();
    if payload.resets.is_empty() && read_schedule(quota_dir, pid).ok().flatten().is_none() && undo_history(quota_dir, pid).is_empty() {
        return None;
    }
    let now_ms = now_epoch_ms();
    let stale = now_ms.saturating_sub(payload.fetched_at_ms) >= RESET_CACHE_TTL_MS;
    Some(build_report(quota_dir, pid, payload, true, stale, reset_id, now_ms))
}

/// Fetch (or read fresh cache of) X global Reset research for `codex` or `antigravity`.
pub fn research_provider_reset(quota_dir: &Path, provider_id: &str, force: bool, reset_id: Option<&str>) -> ResetResearchReport {
    let pid = normalize_provider_id(provider_id).unwrap_or("codex");
    let now_ms = now_epoch_ms();
    let cached = load_cached_payload(quota_dir, pid);
    if !force && let Some(ref c) = cached && !c.resets.is_empty() && now_ms.saturating_sub(c.fetched_at_ms) < RESET_CACHE_TTL_MS {
        return build_report(quota_dir, pid, c.clone(), true, false, reset_id, now_ms);
    }
    let fetched = if pid == "antigravity" { fetch_antigravity_resets_payload() } else { fetch_codex_resets_payload(cached.as_ref(), force) };
    match fetched {
        Ok(payload) => { save_cached_payload(quota_dir, pid, &payload); build_report(quota_dir, pid, payload, false, false, reset_id, now_ms) }
        Err(err) => {
            if let Some(mut sp) = cached.filter(|c| !c.resets.is_empty()) {
                sp.warning = format!("在线刷新失败（{err}），已展示离线缓存");
                return build_report(quota_dir, pid, sp, true, true, reset_id, now_ms);
            }
            ResetResearchReport { ok: false, provider_id: pid.into(), error: err, lead: lead_for(pid), ..Default::default() }
        }
    }
}

pub(super) fn clear_schedule(dir: &Path, pid: &str) -> Result<()> {
    match fs::remove_file(schedule_path(dir, pid)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn read_schedule(dir: &Path, pid: &str) -> Result<Option<ResetAnnouncement>> {
    match fs::read(schedule_path(dir, pid)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(bytes) => serde_json::from_slice::<ResetAnnouncement>(&bytes).ok()
            .filter(|a| !a.id.is_empty() && a.effective_ms > 0).map(Some)
            .ok_or_else(|| CoreError::Other("定时扩散记录损坏".into())),
    }
}

/// Cancel only the specified pending job. A late click never undoes a completed estimate.
pub fn cancel_scheduled_reset(dir: &Path, provider: &str, rid: &str) -> Result<bool> {
    let pid = checked_provider(provider)?;
    let _guard = lock_quota_state(dir)?;
    if read_schedule(dir, pid)?.is_some_and(|a| a.id == rid) {
        fs::remove_file(schedule_path(dir, pid))?;
        return Ok(true);
    }
    Ok(false)
}

/// Resident worker executing due scheduled resets under the shared quota state lock.
pub fn run_due_reset(dir: &Path, provider: &str) -> Result<Option<usize>> {
    run_due_reset_at(dir, checked_provider(provider)?, now_epoch_ms())
}

fn run_due_reset_at(dir: &Path, pid: &str, now: i64) -> Result<Option<usize>> {
    if !schedule_path(dir, pid).try_exists()? || read_schedule(dir, pid)?.is_none_or(|a| a.effective_ms > now) { return Ok(None); }
    let _guard = lock_quota_state(dir)?;
    let Some(plan) = read_schedule(dir, pid)?.filter(|a| a.effective_ms <= now) else { return Ok(None) };
    let count = apply_reset(dir, pid, &plan, now)?;
    fs::remove_file(schedule_path(dir, pid))?;
    Ok(Some(count))
}

/// Queue future announcements without touching accounts; apply past/current announcements immediately.
pub fn propagate_provider_reset(quota_dir: &Path, provider_id: &str, reset_id: Option<&str>) -> Result<(usize, ResetResearchReport)> {
    let pid = checked_provider(provider_id)?;
    let report = load_cached_reset_research(quota_dir, pid, reset_id).unwrap_or_else(|| research_provider_reset(quota_dir, pid, false, reset_id));
    let Some(selected) = report.selected.as_ref().filter(|a| !a.id.is_empty() && a.effective_ms > 0 && reset_id.is_none_or(|id| id == a.id)) else {
        return Err(CoreError::Other("未找到指定的 Reset 公告，请重新调研".into()));
    };
    let _guard = lock_quota_state(quota_dir)?;
    let now = now_epoch_ms();
    let plan = read_schedule(quota_dir, pid)?;
    let applied = if selected.effective_ms > now {
        if plan.as_ref().is_some_and(|p| p.id != selected.id) { return Err(CoreError::Other("已有定时扩散，请先取消原预约".into())); }
        if plan.is_none() { atomic_write_json(&schedule_path(quota_dir, pid), selected)?; }
        0
    } else {
        let n = apply_reset(quota_dir, pid, selected, now)?;
        if plan.is_some_and(|p| p.id == selected.id) { fs::remove_file(schedule_path(quota_dir, pid))?; }
        n
    };
    Ok((applied, load_cached_reset_research(quota_dir, pid, Some(&selected.id)).unwrap_or(report)))
}

fn apply_in_store<S: ResetStore>(dir: &Path, targets: &HashSet<String>, sel: &ResetAnnouncement, marks: &mut weekly::Marks, now: i64) -> Result<usize> {
    let mut st = load_state::<S>(dir);
    let applied = st.apply_targets(targets, sel, marks, now);
    save_state(dir, &st)?;
    Ok(applied)
}

fn apply_reset(quota_dir: &Path, pid: &str, selected: &ResetAnnouncement, now_ms: i64) -> Result<usize> {
    check_state(quota_dir, pid)?;
    let audit = audit_provider_accounts(quota_dir, pid, Some(selected), now_ms);
    let targets: HashSet<String> = audit.accounts.iter().filter(|r| r.correlation_state == "needs_propagation").map(|r| normalize_account_key(&r.email)).collect();
    let mut marks = weekly::read_marks(quota_dir)?;
    if targets.is_empty() { return Ok(0); }
    let old_len = marks.len();
    let applied = if pid == "antigravity" {
        apply_in_store::<AgyPluginState>(quota_dir, &targets, selected, &mut marks, now_ms)?
    } else {
        apply_in_store::<CodexPluginState>(quota_dir, &targets, selected, &mut marks, now_ms)?
    };
    if marks.len() != old_len { weekly::save_marks(quota_dir, &marks)?; }
    Ok(applied)
}

fn revert_in_store<S: ResetStore>(dir: &Path, target_rid: Option<&str>, marks: &mut weekly::Marks, old_marks: &weekly::Marks, now: i64) -> Result<usize> {
    let mut st = load_state::<S>(dir);
    let mut restore = |email: &str, until: Option<i64>| {
        if let Some(t) = until.filter(|&t| t > now) {
            let v = marks.entry(weekly::key(S::ID, email)).or_default();
            if *v <= now { *v = t; }
        }
    };
    let reverted = st.revert_targets(target_rid, &mut restore);
    if marks != old_marks { weekly::save_marks(dir, marks)?; }
    save_state(dir, &st)?;
    Ok(reverted)
}

/// Revert pending (not yet live-verified) global Reset estimates back to pre-reset snapshots.
pub fn revert_provider_reset(quota_dir: &Path, provider_id: &str, reset_id: Option<&str>) -> Result<(usize, ResetResearchReport)> {
    let pid = checked_provider(provider_id)?;
    let _guard = lock_quota_state(quota_dir)?;
    check_state(quota_dir, pid)?;
    let mut marks = weekly::read_marks(quota_dir)?;
    let old_marks = marks.clone();
    let now = now_epoch_ms();
    let rid = reset_id.map(str::trim).filter(|s| !s.is_empty());
    let reverted = if pid == "antigravity" {
        revert_in_store::<AgyPluginState>(quota_dir, rid, &mut marks, &old_marks, now)?
    } else {
        revert_in_store::<CodexPluginState>(quota_dir, rid, &mut marks, &old_marks, now)?
    };
    let report = load_cached_reset_research(quota_dir, pid, reset_id).unwrap_or_else(|| ResetResearchReport {
        ok: true, provider_id: pid.into(), lead: lead_for(pid), ..Default::default()
    });
    Ok((reverted, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn seed_plan(dir: &Path, pid: &str) -> i64 {
        let now = now_epoch_ms();
        let due = now + 60_000;
        let ann = |id: &str, t| ResetAnnouncement { id: id.into(), posted_at_ms: now - 2000, effective_ms: t, effective_bjt: format_beijing_time_ms(t, false), ..Default::default() };
        save_cached_payload(dir, pid, &CachedResetPayload { provider_id: pid.into(), fetched_at_ms: now, resets: vec![ann("next", due), ann("old", now - 1000)], ..Default::default() });
        due
    }

    #[test]
    fn parses_all_real_tibo_tweets_into_exact_beijing_time() {
        let cases = [
            ("2026-12-19T05:41:43.000Z", "OK fine. Reset landing tomorrow by 4pm PST. Merry GPT-6.3 Astra.", Some(("2026-12-20 08:00", Some("PST (UTC-8)"), true))),
            ("2026-12-11T21:00:18.000Z", "Fun fact, 3X usage for GPT-6.3 Astra means that the resets hit 3X harder 👀\n\nAnother fun fact, today is OpenAI's 11th birthday. It's December 11. Tweet went out at 11:11.\n\nTwo reasons to celebrate. Reset lands by 8pm PST. Enjoy.", Some(("2026-12-12 12:00", None, true))),
            ("2026-12-03T07:47:17.000Z", "My dot just confirmed that the reset is done", None),
            ("2026-12-02T04:44:12.000Z", "Took a while longer to propagate, but all done. Tomorrow, we reset again. Will just say that it will by by EOD and not a specific time to give a little more flexibility.", Some(("2026-12-03 15:59", None, true))),
            ("2026-12-01T06:13:50.000Z", "Global reset tomorrow around 4pm PST. We're so back", Some(("2026-12-02 08:00", None, false))),
        ];
        assert_eq!(format_beijing_time_ms(parse_rfc_to_ms(cases[0].0), false), "2026-12-19 13:41");
        assert_eq!(format_beijing_time_ms(parse_rfc_to_ms(cases[2].0), false), "2026-12-03 15:47");
        for (posted, text, expected) in cases {
            let got = parse_reset_schedule(text, parse_rfc_to_ms(posted));
            match expected {
                None => assert!(got.is_none()),
                Some((bjt, tz, deadline)) => {
                    let s = got.unwrap();
                    assert_eq!(format_beijing_time_ms(s.landing_ms, false), bjt);
                    if let Some(t) = tz { assert_eq!(s.source_tz, t); }
                    assert_eq!(s.is_deadline, deadline);
                }
            }
        }
    }

    #[test]
    fn handles_pdt_summer_dst_and_relative_durations() {
        let summer_ms = parse_rfc_to_ms("2026-07-10T05:00:00Z");
        let s_pdt = parse_reset_schedule("Reset tomorrow by 4pm PT", summer_ms).unwrap();
        assert_eq!((s_pdt.source_tz.as_str(), format_beijing_time_ms(s_pdt.landing_ms, false).as_str()), ("PDT (UTC-7)", "2026-07-11 07:00"));
        let s_rel = parse_reset_schedule("Landing in 2 hours!", summer_ms).unwrap();
        assert_eq!((s_rel.landing_ms, format_beijing_time_ms(s_rel.landing_ms, false).as_str()), (summer_ms + 7_200_000, "2026-07-10 15:00"));
    }

    #[test]
    fn allowlist_restricts_reset_urls_strictly() {
        for ok in [
            "https://tokenusage.dev/api/resets", "https://tokenusage.dev/api/resets.atom",
            "https://varunreset.com/api/status", "https://varunreset.com/api/resets", "https://varunreset.com/rss.xml",
            "https://api.fxtwitter.com/thsottiaux/status/2134162240869916889",
            "https://api.fxtwitter.com/_mohansolo/status/2129336314948681895",
        ] { assert!(is_allowed_reset_url(ok), "expected allowed: {ok}"); }
        for bad in [
            "http://tokenusage.dev/api/resets", "https://evil.example/api/resets",
            "https://api.fxtwitter.com/otheruser/status/123", "https://api.fxtwitter.com/thsottiaux/status/../../x",
            "https://tokenusage.dev/api/other",
        ] { assert!(!is_allowed_reset_url(bad), "expected blocked: {bad}"); }
    }

    #[test]
    fn propagate_and_revert_codex_reset_preserves_current_and_restores_exact_state() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        install_quota_plugin(dir, "codex").unwrap();
        let (t_old, t_reset) = (now_epoch_ms() - 120_000, now_epoch_ms() - 60_000);
        save_codex_state(dir, &CodexPluginState {
            accounts: vec![
                CodexStoredAccount { id: "cur@example.test".into(), alias: "cur@example.test".into(), plan: "Plus".into(), at: t_reset + 10_000, h: Some(88.0), w: Some(70.0), hr: Some(t_reset + 3_600_000), wr: Some(t_reset + 86_400_000), off: String::new() },
                CodexStoredAccount { id: "stale@example.test".into(), alias: "stale@example.test".into(), plan: "Plus".into(), at: t_old, h: Some(0.0), w: Some(4.0), hr: Some(t_old + 3_600_000), wr: Some(t_old + 86_400_000), off: "离线缓存".into() },
            ],
            last_checked_ms: t_reset + 10_000, ..Default::default()
        }).unwrap();
        weekly::set_manual_week_limit(dir, "codex", "stale@example.test", t_old + 86_400_000, true).unwrap();
        let mut ann = ResetAnnouncement { id: "2134162240869916889".into(), reset_type: "automatic".into(), posted_at_ms: t_reset, text: "Reset done".into(), ..Default::default() };
        enrich_announcement_times(&mut ann);
        save_cached_payload(dir, "codex", &CachedResetPayload { provider_id: "codex".into(), fetched_at_ms: now_epoch_ms(), status_code: "FRESH_RESET".into(), total_resets: 1, resets: vec![ann], ..Default::default() });

        let (applied, rep_after) = propagate_provider_reset(dir, "codex", None).unwrap();
        assert_eq!((applied, rep_after.audit.propagated_count, rep_after.audit.revertible_count), (1, 1, 1));
        assert!(weekly::read_marks(dir).unwrap().is_empty());

        let panel = build_codex_panel(&builtin_plugin_manifests().remove(0), &load_codex_state(dir), t_reset + 20_000);
        let cur = panel.active_accounts.iter().find(|c| c.email == "cur@example.test").unwrap();
        let stale = panel.active_accounts.iter().find(|c| c.email == "stale@example.test").unwrap();
        assert!(cur.is_current && !stale.is_current && stale.status_note == "全局Reset推算");
        assert_eq!((stale.win_5h.as_ref().unwrap().remaining_pct, stale.win_1w.as_ref().unwrap().remaining_pct), (100.0, 100.0));

        let (reverted, rep_rev) = revert_provider_reset(dir, "codex", None).unwrap();
        assert_eq!((reverted, rep_rev.audit.revertible_count), (1, 0));
        let st_back = load_codex_state(dir);
        let back = st_back.accounts.iter().find(|a| a.alias == "stale@example.test").unwrap();
        assert_eq!((back.h, back.w, back.off.as_str()), (Some(0.0), Some(4.0), "离线缓存"));
        assert_eq!(weekly::read_marks(dir).unwrap()[&weekly::key("codex", "stale@example.test")], t_old + 86_400_000);
    }

    #[test]
    fn scheduled_codex_reset_can_be_cancelled_and_runs_only_once_at_deadline() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let due = seed_plan(dir, "codex");
        let mut state = CodexPluginState {
            accounts: ["offline", "refreshed", "current"].into_iter().map(|n| CodexStoredAccount {
                alias: n.into(), at: due - 100_000, h: Some(8.0), w: Some(2.0),
                off: if n == "current" { String::new() } else { "离线".into() }, ..Default::default()
            }).collect(), ..Default::default()
        };
        save_codex_state(dir, &state).unwrap();
        let before = fs::read(state_path(dir, "codex")).unwrap();
        assert!(propagate_provider_reset(dir, "codex", Some("missing")).is_err());
        for _ in 0..2 {
            let (count, report) = propagate_provider_reset(dir, "codex", Some("next")).unwrap();
            assert_eq!((count, report.audit.scheduled.unwrap().effective_ms, report.audit.needs_propagation_count), (0, due, 2));
        }
        assert_eq!(run_due_reset_at(dir, "codex", due - 1).unwrap(), None);
        assert!(!cancel_scheduled_reset(dir, "codex", "old").unwrap());
        assert!(cancel_scheduled_reset(dir, "codex", "next").unwrap());
        assert_eq!(run_due_reset_at(dir, "codex", due).unwrap(), None);
        assert_eq!(fs::read(state_path(dir, "codex")).unwrap(), before);

        propagate_provider_reset(dir, "codex", Some("next")).unwrap();
        state.accounts[1].at = due;
        save_codex_state(dir, &state).unwrap();
        assert_eq!(run_due_reset_at(dir, "codex", due).unwrap(), Some(1));
        assert_eq!(run_due_reset_at(dir, "codex", due + 1).unwrap(), None);
        assert!(!cancel_scheduled_reset(dir, "codex", "next").unwrap());
        let applied = load_codex_state(dir);
        assert_eq!((applied.accounts[0].h, applied.accounts[1].h, applied.accounts[2].h), (Some(100.0), Some(8.0), Some(8.0)));
        assert_eq!(load_cached_reset_research(dir, "codex", Some("old")).unwrap().audit.revertible_count, 0);
        assert_eq!(revert_provider_reset(dir, "codex", Some("old")).unwrap().0, 0);
        assert_eq!(revert_provider_reset(dir, "codex", Some("next")).unwrap().0, 1);
        assert_eq!(load_codex_state(dir).accounts[0].h, Some(8.0));
    }

    #[test]
    fn overdue_antigravity_plan_survives_feed_loss_and_restores_manual_mark() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let due = seed_plan(dir, "antigravity");
        let email = "offline@example.test";
        save_antigravity_state(dir, &AgyPluginState {
            accounts: vec![AgyStoredAccount { email: email.into(), last_seen_ms: due - 90_000, h5_pct: Some(11.0), wk_pct: Some(0.0), wk_reset_ms: due + 200_000, ..Default::default() }],
            ..Default::default()
        }).unwrap();
        weekly::set_manual_week_limit(dir, "antigravity", email, due + 300_000, true).unwrap();
        let marks = weekly::read_marks(dir).unwrap();
        propagate_provider_reset(dir, "antigravity", None).unwrap();
        assert_eq!(weekly::read_marks(dir).unwrap(), marks);
        fs::remove_file(reset_cache_path(dir, "antigravity")).unwrap();
        assert_eq!(run_due_reset_at(dir, "codex", due + 90_000).unwrap(), None);
        assert_eq!(run_due_reset_at(dir, "antigravity", due + 90_000).unwrap(), Some(1));
        let report = load_cached_reset_research(dir, "antigravity", None).unwrap();
        assert!(report.audit.revertible_count == 1 && report.audit.reset_id == "next" && report.audit.scheduled.is_none());
        assert!(weekly::read_marks(dir).unwrap().is_empty());
        assert_eq!(revert_provider_reset(dir, "antigravity", Some("next")).unwrap().0, 1);
        assert_eq!(weekly::read_marks(dir).unwrap(), marks);
        let st = load_antigravity_state(dir);
        assert_eq!((st.accounts[0].h5_pct, st.accounts[0].wk_reset_ms), (Some(11.0), due + 200_000));
    }

    #[test]
    fn failed_deadline_retries_and_revert_never_overwrites_a_live_sample() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path();
        let due = seed_plan(dir, "codex");
        propagate_provider_reset(dir, "codex", None).unwrap();
        fs::write(state_path(dir, "codex"), b"bad").unwrap();
        assert!(run_due_reset_at(dir, "codex", due).is_err());
        assert!(read_schedule(dir, "codex").unwrap().is_some());
        let mut sample = CodexStoredAccount { alias: "demo".into(), off: "offline".into(), h: Some(3.0), ..Default::default() };
        save_codex_state(dir, &CodexPluginState { accounts: vec![sample.clone()], ..Default::default() }).unwrap();
        assert_eq!(run_due_reset_at(dir, "codex", due + 1).unwrap(), Some(1));
        let mut state = load_codex_state(dir);
        sample.at = due + 2; sample.h = Some(73.0); sample.off.clear();
        apply_codex_probe_result(&mut state, Ok(sample), due + 2, None);
        save_codex_state(dir, &state).unwrap();
        assert_eq!(revert_provider_reset(dir, "codex", Some("next")).unwrap().0, 0);
        assert_eq!(load_codex_state(dir).accounts[0].h, Some(73.0));
    }
}
