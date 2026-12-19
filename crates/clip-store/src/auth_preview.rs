//! Redacted, display-only metadata. No access to clipboard handles, files,
//! cryptographic keys, or the network. Never return the label, account, or URI.
use std::borrow::Cow;

pub const MASK: &str = "2FA 配置 · 敏感内容已隐藏";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpHashAlgo { Sha1, Sha256, Sha512 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTotpUrl {
    /// Clean uppercase RFC 4648 Base32 secret (without padding/separators).
    pub secret: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpHashAlgo,
    pub host: String,
    /// Whether digits/period/algorithm differ from RFC 6238 defaults (6, 30, SHA1).
    pub has_custom_params: bool,
}

impl ParsedTotpUrl {
    /// Plain Base32 for default TOTP params, or canonical `otpauth://` URI for custom params.
    pub fn to_canonical_secret(&self) -> String {
        if !self.has_custom_params { return self.secret.clone(); }
        let algo = match self.algorithm { TotpHashAlgo::Sha1 => "SHA1", TotpHashAlgo::Sha256 => "SHA256", TotpHashAlgo::Sha512 => "SHA512" };
        format!("otpauth://totp/?secret={}&digits={}&period={}&algorithm={algo}", self.secret, self.digits, self.period)
    }
}

#[inline]
fn starts_with_ci(s: &str, prefix: &[u8]) -> bool {
    s.as_bytes().get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

fn is_valid_base32_secret(raw: &str, require_upper_or_digit_if_generic: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 { return None; }
    let stripped = trimmed.trim_end_matches('=');
    if stripped.contains('=') { return None; }
    let (mut clean, mut has_upper, mut has_lower, mut has_digit) = (String::with_capacity(stripped.len()), false, false, false);
    for ch in stripped.chars() {
        if matches!(ch, '-' | ' ') { continue; }
        if ch.is_ascii_uppercase() { has_upper = true; clean.push(ch); }
        else if ch.is_ascii_lowercase() { has_lower = true; clean.push(ch.to_ascii_uppercase()); }
        else if ('2'..='7').contains(&ch) { has_digit = true; clean.push(ch); }
        else { return None; }
    }
    if clean.len() < 16 || matches!(clean.len() % 8, 1 | 3 | 6) { return None; }
    if require_upper_or_digit_if_generic && has_lower && !has_upper && !has_digit { return None; }
    Some(clean)
}

fn is_known_totp_host(host: &str) -> bool {
    host == "2fa.live" || host.ends_with(".2fa.live")
        || ["2fa.", ".2fa.", "totp.", ".totp."].iter().any(|p| if p.starts_with('.') { host.contains(p) } else { host.starts_with(p) })
}

fn has_totp_path_keyword(seg: &str) -> bool {
    ["tok", "totp", "2fa"].iter().any(|k| seg.eq_ignore_ascii_case(k))
}

/// Parses an HTTP/HTTPS URL-wrapped Base32 TOTP secret. Rejects inbox/OTP retrieval URLs (`?token=...`).
pub fn parse_totp_url(raw: &str) -> Option<ParsedTotpUrl> {
    let trimmed = raw.trim();
    if !(12..=2048).contains(&trimmed.len()) || trimmed.contains(['\r', '\n', ' ', '\t'])
        || !(starts_with_ci(trimmed, b"https://") || starts_with_ci(trimmed, b"http://"))
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.username().is_empty() || parsed.password().is_some() { return None; }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() { return None; }
    let known_host = is_known_totp_host(&host);
    let (mut digits, mut period, mut algorithm) = (6u32, 30u64, TotpHashAlgo::Sha1);
    let (mut query_secret, mut has_inbox_param) = (None, false);
    for (k, v) in parsed.query_pairs().take(32) {
        if k.eq_ignore_ascii_case("secret") { query_secret = is_valid_base32_secret(&v, false); }
        else if k.eq_ignore_ascii_case("digits") { if let Ok(d) = v.parse::<u32>() { if (6..=8).contains(&d) { digits = d; } } }
        else if k.eq_ignore_ascii_case("period") { if let Ok(p) = v.parse::<u64>() { if (1..=3600).contains(&p) { period = p; } } }
        else if k.eq_ignore_ascii_case("algorithm") {
            algorithm = if v.eq_ignore_ascii_case("SHA256") { TotpHashAlgo::Sha256 }
                else if v.eq_ignore_ascii_case("SHA512") { TotpHashAlgo::Sha512 }
                else if v.eq_ignore_ascii_case("SHA1") { TotpHashAlgo::Sha1 } else { algorithm };
        } else if ["token", "access_token", "email", "mail", "code"].iter().any(|p| k.eq_ignore_ascii_case(p)) {
            has_inbox_param = true;
        }
    }
    let secret = if let Some(sec) = query_secret { sec } else {
        if has_inbox_param { return None; }
        let segments: Vec<&str> = parsed.path_segments().map(|i| i.filter(|s| !s.is_empty()).collect()).unwrap_or_default();
        let tail = segments.last().copied().and_then(|last| {
            let explicit = segments.len().checked_sub(2).and_then(|i| segments.get(i)).is_some_and(|p| has_totp_path_keyword(p));
            if explicit { is_valid_base32_secret(last, !known_host) }
            else if known_host && segments.len() == 1 { is_valid_base32_secret(last, false) }
            else { None }
        });
        let frag = if tail.is_none() && known_host && segments.is_empty() {
            parsed.fragment().and_then(|f| is_valid_base32_secret(f, false))
        } else { None };
        tail.or(frag)?
    };
    let has_custom_params = digits != 6 || period != 30 || algorithm != TotpHashAlgo::Sha1;
    Some(ParsedTotpUrl { secret, digits, period, algorithm, host, has_custom_params })
}

pub fn is_auth_link(text: &str) -> bool {
    let t = text.trim();
    starts_with_ci(t, b"otpauth://") || starts_with_ci(t, b"otpauth-migration://") || parse_totp_url(t).is_some()
}

/// Fast detector for multi-column credential lines containing an embedded auth/TOTP URL.
pub fn contains_embedded_auth_url(text: &str) -> bool {
    if is_auth_link(text) { return true; }
    if memchr::memchr(b':', text.as_bytes()).is_none() { return false; }
    let mut normalized = text.replace("----", " ");
    let mut cap = normalized.len().min(32768);
    while !normalized.is_char_boundary(cap) { cap -= 1; }
    normalized.truncate(cap);
    normalized
        .split(|c: char| c.is_whitespace() || "|,;\"'<>()[]".contains(c))
        .filter(|t| t.contains("://"))
        .take(256)
        .any(|t| is_auth_link(t.trim_end_matches(['.', ',', ';', ':', '!'])))
}

pub fn redact(text: &str) -> Cow<'_, str> { Cow::Borrowed(if is_auth_link(text) { MASK } else { text }) }

/// Restrict display to short service identifiers (never fall back to account label).
fn service(raw: &str) -> Option<String> {
    if raw.len() > 128 { return None; }
    let name = url::form_urlencoded::parse(raw.as_bytes()).next()?.0.trim().to_string();
    let invalid = name.is_empty() || name.chars().count() > 28
        || !name.chars().all(|c| c.is_alphanumeric() || " ._-".contains(c))
        || (name.len() >= 16 && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()));
    (!invalid).then_some(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPreview { pub title: String, pub description: String }

pub fn describe(text: &str) -> Option<AuthPreview> {
    if !is_auth_link(text) { return None; }
    let raw = text.trim();
    let generic = || AuthPreview { title: "2FA 配置".into(), description: "敏感内容已隐藏".into() };
    if raw.len() > 4096 || raw.contains(['\n', '\r']) { return Some(generic()); }
    if let Some(parsed) = parse_totp_url(raw) {
        let title = if parsed.host.is_empty() { "2FA 密钥链接".into() } else { format!("{} · 2FA", parsed.host) };
        return Some(AuthPreview { title, description: format!("TOTP · {} 位 · {} 秒周期", parsed.digits, parsed.period) });
    }
    if !starts_with_ci(raw, b"otpauth://") { return Some(AuthPreview { title: "2FA 迁移配置".into(), ..generic() }); }
    let Some((kind, rest)) = raw[10..].split_once('/') else { return Some(generic()); };
    let totp = kind.eq_ignore_ascii_case("totp");
    if !totp && !kind.eq_ignore_ascii_case("hotp") { return Some(generic()); }
    let Some((_, query)) = rest.split_once('?') else { return Some(generic()); };
    let (mut issuer, mut period) = (None, Some(30));
    for field in query.split('#').next().unwrap_or("").split('&').take(32) {
        let Some((k, v)) = field.split_once('=') else { continue; };
        if k.eq_ignore_ascii_case("issuer") { issuer = service(v); }
        else if k.eq_ignore_ascii_case("period") { period = v.parse::<u16>().ok().filter(|p| (1..=3600).contains(p)); }
    }
    let description = if totp { period.map_or_else(|| "TOTP · 周期未知".into(), |v| format!("TOTP · {v} 秒周期")) } else { "HOTP · 计次型".into() };
    Some(AuthPreview { title: issuer.unwrap_or_else(|| "2FA 配置".into()), description })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_contains_no_account_or_setup_parameters() {
        let s = " OTPAUTH://totp/example@invalid.test?secret=REDACTED&issuer=Demo%20Office&period=45";
        let info = describe(s).unwrap();
        assert_eq!((info.title.as_str(), info.description.as_str()), ("Demo Office", "TOTP · 45 秒周期"));
        assert!(!format!("{info:?}").contains("invalid") && !format!("{info:?}").contains("REDACTED"));
        assert_eq!(redact(s), MASK);
        assert_eq!(describe("otpauth://hotp/private?issuer=Test").unwrap().description, "HOTP · 计次型");
        assert_eq!(describe("otpauth://totp/private?issuer=a%40b.com").unwrap().title, "2FA 配置");
        assert!(is_auth_link("otpauth-migration://offline?data=REDACTED"));
        assert!(describe("https://example.com").is_none() && describe("普通文字").is_none() && describe("otpauth://").is_some());
    }

    #[test]
    fn parses_url_wrapped_totp_and_excludes_inbox_links() {
        let url = "https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let parsed = parse_totp_url(url).expect("should parse 2fa.live URL");
        assert_eq!((parsed.secret.as_str(), parsed.digits, parsed.period, parsed.algorithm, parsed.host.as_str(), parsed.has_custom_params),
            ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 6, 30, TotpHashAlgo::Sha1, "2fa.live", false));
        assert!(is_auth_link(url) && redact(url) == MASK);
        let preview = describe(url).expect("should describe 2fa.live link");
        assert_eq!(preview.title, "2fa.live · 2FA");
        assert!(!format!("{preview:?}").contains("GEZDGNBV"));
        assert_eq!(parse_totp_url("http://www.2fa.live/tok/jbswy3dpehpk3pxp/").unwrap().secret, "JBSWY3DPEHPK3PXP");
        let custom = parse_totp_url("https://totp.example.test/totp/MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK?digits=8&period=60&algorithm=SHA256").unwrap();
        assert_eq!((custom.digits, custom.period, custom.algorithm, custom.has_custom_params), (8, 60, TotpHashAlgo::Sha256, true));
        assert!(custom.to_canonical_secret().starts_with("otpauth://totp/"));
        assert_eq!(parse_totp_url("https://auth.example.test/helper?secret=JBSWY3DPEHPK3PXP").unwrap().secret, "JBSWY3DPEHPK3PXP");
        assert!(contains_embedded_auth_url("demo@example.test----Demo%!%Pass----https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        assert!(!contains_embedded_auth_url("demo@example.test----DemoPass----https://otp.example.test/api/code?token=GEZDGNBVGY3TQOJQ"));
        for bad in [
            "https://2fa.live/tok/", "https://2fa.live/tok/notbase32!1890",
            "https://example.test/2fa/authenticationsettings", "https://example.test/v1/otp?token=JBSWY3DPEHPK3PXP",
        ] { assert!(parse_totp_url(bad).is_none()); }
    }
}
