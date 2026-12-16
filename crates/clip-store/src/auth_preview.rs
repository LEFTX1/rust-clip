//! Redacted, display-only metadata. No access to clipboard handles, files,
//! cryptographic keys, or the network. Never return the label, account, or URI.
use std::borrow::Cow;

pub const MASK: &str = "2FA 配置 · 敏感内容已隐藏";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpHashAlgo {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTotpUrl {
    /// Clean uppercase RFC 4648 Base32 secret (without padding/separators).
    pub secret: String,
    pub digits: u32,
    pub period: u64,
    pub algorithm: TotpHashAlgo,
    /// Lowercase hostname of the wrapper URL (for non-sensitive display/index hints).
    pub host: String,
    /// Whether digits/period/algorithm differ from RFC 6238 defaults (6, 30, SHA1).
    pub has_custom_params: bool,
}

impl ParsedTotpUrl {
    /// Canonical storage format for an account vault entry: plain Base32 when using
    /// default TOTP parameters, or an `otpauth://` URI if custom parameters are present.
    pub fn to_canonical_secret(&self) -> String {
        if !self.has_custom_params {
            return self.secret.clone();
        }
        let algo = match self.algorithm {
            TotpHashAlgo::Sha1 => "SHA1",
            TotpHashAlgo::Sha256 => "SHA256",
            TotpHashAlgo::Sha512 => "SHA512",
        };
        format!(
            "otpauth://totp/?secret={}&digits={}&period={}&algorithm={}",
            self.secret, self.digits, self.period, algo
        )
    }
}

fn is_valid_base32_secret(raw: &str, require_upper_or_digit_if_generic: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    let stripped = trimmed.trim_end_matches('=');
    // Reject internal '=' padding after stripping trailing padding.
    if stripped.contains('=') {
        return None;
    }
    let mut clean = String::with_capacity(stripped.len());
    let mut has_upper = false;
    let mut has_lower = false;
    let mut has_b32_digit = false;
    for ch in stripped.chars() {
        if ch == '-' || ch == ' ' {
            continue;
        }
        if ch.is_ascii_uppercase() {
            has_upper = true;
            clean.push(ch);
        } else if ch.is_ascii_lowercase() {
            has_lower = true;
            clean.push(ch.to_ascii_uppercase());
        } else if ('2'..='7').contains(&ch) {
            has_b32_digit = true;
            clean.push(ch);
        } else {
            return None;
        }
    }
    // RFC 4648 Base32 secret length: >= 16 characters (>= 80-bit key), valid quintet remainder.
    if clean.len() < 16 || matches!(clean.len() % 8, 1 | 3 | 6) {
        return None;
    }
    // Avoid false positives on ordinary lowercase English words in generic URLs such as
    // `https://example.com/2fa/documentation` unless digits (2-7) or uppercase are present.
    if require_upper_or_digit_if_generic && has_lower && !has_upper && !has_b32_digit {
        return None;
    }
    Some(clean)
}

fn is_known_totp_host(host: &str) -> bool {
    host == "2fa.live"
        || host.ends_with(".2fa.live")
        || host.starts_with("2fa.")
        || host.contains(".2fa.")
        || host.starts_with("totp.")
        || host.contains(".totp.")
}

fn has_totp_path_keyword(seg: &str) -> bool {
    seg.eq_ignore_ascii_case("tok")
        || seg.eq_ignore_ascii_case("totp")
        || seg.eq_ignore_ascii_case("2fa")
}

/// Parses an HTTP/HTTPS URL-wrapped Base32 TOTP secret such as `https://2fa.live/tok/<BASE32>`,
/// `https://totp.example/tok/<BASE32>`, `https://<host>/{tok,totp,2fa}/<BASE32>`, or
/// `https://<host>/...?secret=<BASE32>`. Rejects inbox/OTP retrieval URLs (`?token=...`).
pub fn parse_totp_url(raw: &str) -> Option<ParsedTotpUrl> {
    let trimmed = raw.trim();
    if trimmed.len() < 12 || trimmed.len() > 2048 || trimmed.contains(['\r', '\n', ' ', '\t']) {
        return None;
    }
    let has_http_scheme = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
    if !has_http_scheme {
        return None;
    }

    let parsed = url::Url::parse(trimmed).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let known_host = is_known_totp_host(&host);

    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = TotpHashAlgo::Sha1;
    let mut query_secret: Option<String> = None;
    let mut has_inbox_param = false;

    for (k, v) in parsed.query_pairs().take(32) {
        if k.eq_ignore_ascii_case("secret") {
            query_secret = is_valid_base32_secret(&v, false);
        } else if k.eq_ignore_ascii_case("digits") {
            if let Ok(d) = v.parse::<u32>() {
                if (6..=8).contains(&d) {
                    digits = d;
                }
            }
        } else if k.eq_ignore_ascii_case("period") {
            if let Ok(p) = v.parse::<u64>() {
                if (1..=3600).contains(&p) {
                    period = p;
                }
            }
        } else if k.eq_ignore_ascii_case("algorithm") {
            if v.eq_ignore_ascii_case("SHA256") {
                algorithm = TotpHashAlgo::Sha256;
            } else if v.eq_ignore_ascii_case("SHA512") {
                algorithm = TotpHashAlgo::Sha512;
            } else if v.eq_ignore_ascii_case("SHA1") {
                algorithm = TotpHashAlgo::Sha1;
            }
        } else if k.eq_ignore_ascii_case("token")
            || k.eq_ignore_ascii_case("access_token")
            || k.eq_ignore_ascii_case("email")
            || k.eq_ignore_ascii_case("mail")
            || k.eq_ignore_ascii_case("code")
        {
            has_inbox_param = true;
        }
    }

    let secret = if let Some(sec) = query_secret {
        sec
    } else {
        if has_inbox_param {
            return None;
        }
        let segments: Vec<&str> = parsed
            .path_segments()
            .map(|iter| iter.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        let tail_secret = segments.last().copied().and_then(|last| {
            let explicit_path = segments
                .len()
                .checked_sub(2)
                .and_then(|idx| segments.get(idx))
                .is_some_and(|prev| has_totp_path_keyword(prev));
            if explicit_path {
                is_valid_base32_secret(last, !known_host)
            } else if known_host && segments.len() == 1 {
                is_valid_base32_secret(last, false)
            } else {
                None
            }
        });
        let frag_secret = if tail_secret.is_none() && known_host && segments.is_empty() {
            parsed
                .fragment()
                .and_then(|f| is_valid_base32_secret(f, false))
        } else {
            None
        };
        tail_secret.or(frag_secret)?
    };

    let has_custom_params =
        digits != 6 || period != 30 || algorithm != TotpHashAlgo::Sha1;

    Some(ParsedTotpUrl {
        secret,
        digits,
        period,
        algorithm,
        host,
        has_custom_params,
    })
}

pub fn is_auth_link(text: &str) -> bool {
    let trimmed = text.trim();
    let bytes = trimmed.as_bytes();
    if bytes
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth://"))
        || bytes
            .get(..20)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth-migration://"))
    {
        return true;
    }
    parse_totp_url(trimmed).is_some()
}

/// Fast detector for multi-column credential lines or notes containing an embedded
/// `otpauth://`, `otpauth-migration://`, or URL-wrapped TOTP secret (e.g. `https://2fa.live/tok/...`).
pub fn contains_embedded_auth_url(text: &str) -> bool {
    if is_auth_link(text) {
        return true;
    }
    if memchr::memchr(b':', text.as_bytes()).is_none() {
        return false;
    }
    let mut normalized = text.replace("----", " ");
    if normalized.len() > 32768 {
        normalized.truncate(32768);
    }
    for token in normalized
        .split(|c: char| c.is_whitespace() || matches!(c, '|' | ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']'))
        .filter(|t| t.contains("://"))
        .take(256)
    {
        let clean = token.trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '!'));
        if is_auth_link(clean) {
            return true;
        }
    }
    false
}

pub fn redact(text: &str) -> Cow<'_, str> {
    if is_auth_link(text) {
        Cow::Borrowed(MASK)
    } else {
        Cow::Borrowed(text)
    }
}

/// Restrict display to ordinary short service identifiers. Do not use the
/// account label as a fallback: many exporters put an email or ID there.
fn service(raw: &str) -> Option<String> {
    if raw.len() > 128 {
        return None;
    }
    let v = url::form_urlencoded::parse(raw.as_bytes()).next()?.0;
    let name = v.trim();
    if name.is_empty()
        || name.chars().count() > 28
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-".contains(c))
        || (name.len() >= 16
            && name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
    {
        return None;
    }
    Some(name.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPreview {
    pub title: String,
    pub description: String,
}

pub fn describe(text: &str) -> Option<AuthPreview> {
    if !is_auth_link(text) {
        return None;
    }
    let raw = text.trim();
    let generic = || AuthPreview {
        title: "2FA 配置".into(),
        description: "敏感内容已隐藏".into(),
    };
    if raw.len() > 4096 || raw.contains(['\n', '\r']) {
        return Some(generic());
    }
    if let Some(parsed) = parse_totp_url(raw) {
        let title = if parsed.host.is_empty() {
            "2FA 密钥链接".into()
        } else {
            format!("{} · 2FA", parsed.host)
        };
        return Some(AuthPreview {
            title,
            description: format!("TOTP · {} 位 · {} 秒周期", parsed.digits, parsed.period),
        });
    }
    if raw
        .as_bytes()
        .get(..10)
        .is_none_or(|p| !p.eq_ignore_ascii_case(b"otpauth://"))
    {
        return Some(AuthPreview {
            title: "2FA 迁移配置".into(),
            ..generic()
        });
    }
    let Some((kind, rest)) = raw[10..].split_once('/') else {
        return Some(generic());
    };
    let totp = kind.eq_ignore_ascii_case("totp");
    if !totp && !kind.eq_ignore_ascii_case("hotp") {
        return Some(generic());
    }
    let Some((_, query)) = rest.split_once('?') else {
        return Some(generic());
    };
    let mut issuer = None;
    let mut period = Some(30);
    for field in query.split('#').next().unwrap_or("").split('&').take(32) {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        if key.eq_ignore_ascii_case("issuer") {
            issuer = service(value)
        } else if key.eq_ignore_ascii_case("period") {
            period = value.parse::<u16>().ok().filter(|p| (1..=3600).contains(p));
        }
    }
    let title = issuer.unwrap_or_else(|| "2FA 配置".into());
    let description = if totp {
        period.map_or_else(
            || "TOTP · 周期未知".to_string(),
            |v| format!("TOTP · {v} 秒周期"),
        )
    } else {
        "HOTP · 计次型".to_string()
    };
    Some(AuthPreview { title, description })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_contains_no_account_or_setup_parameters() {
        let s =
            " OTPAUTH://totp/example@invalid.test?secret=REDACTED&issuer=Demo%20Office&period=45";
        let info = describe(s).unwrap();
        assert_eq!(info.title, "Demo Office");
        assert_eq!(info.description, "TOTP · 45 秒周期");
        assert!(!format!("{info:?}").contains("invalid"));
        assert!(!format!("{info:?}").contains("REDACTED"));
        assert_eq!(redact(s), MASK);
        assert_eq!(
            describe("otpauth://hotp/private?issuer=Test")
                .unwrap()
                .description,
            "HOTP · 计次型"
        );
        assert_eq!(
            describe("otpauth://totp/private?issuer=a%40b.com")
                .unwrap()
                .title,
            "2FA 配置"
        );
        assert!(is_auth_link("otpauth-migration://offline?data=REDACTED"));
        assert!(describe("https://example.com").is_none());
        assert!(describe("普通文字").is_none());
        assert!(describe("otpauth://").is_some());
    }

    #[test]
    fn parses_url_wrapped_totp_and_excludes_inbox_links() {
        let url = "https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let parsed = parse_totp_url(url).expect("should parse 2fa.live URL");
        assert_eq!(parsed.secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
        assert_eq!(parsed.algorithm, TotpHashAlgo::Sha1);
        assert_eq!(parsed.host, "2fa.live");
        assert!(!parsed.has_custom_params);
        assert!(is_auth_link(url));
        assert_eq!(redact(url), MASK);
        let preview = describe(url).expect("should describe 2fa.live link");
        assert_eq!(preview.title, "2fa.live · 2FA");
        assert!(!format!("{preview:?}").contains("GEZDGNBV"));

        let trailing_slash = parse_totp_url("http://www.2fa.live/tok/jbswy3dpehpk3pxp/").unwrap();
        assert_eq!(trailing_slash.secret, "JBSWY3DPEHPK3PXP");

        let custom = parse_totp_url(
            "https://totp.example.test/totp/MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK?digits=8&period=60&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(custom.digits, 8);
        assert_eq!(custom.period, 60);
        assert_eq!(custom.algorithm, TotpHashAlgo::Sha256);
        assert!(custom.has_custom_params);
        assert!(custom.to_canonical_secret().starts_with("otpauth://totp/"));

        let secret_param =
            parse_totp_url("https://auth.example.test/helper?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(secret_param.secret, "JBSWY3DPEHPK3PXP");

        // Embedded detection for credential lines without leaking inbox/normal URLs.
        assert!(contains_embedded_auth_url(
            "demo@example.test----Demo%!%Pass----https://2fa.live/tok/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        ));
        assert!(!contains_embedded_auth_url(
            "demo@example.test----DemoPass----https://otp.example.test/api/code?token=GEZDGNBVGY3TQOJQ"
        ));

        // Negative cases: inbox links, non-Base32 segments, generic English words.
        assert!(parse_totp_url("https://2fa.live/tok/").is_none());
        assert!(parse_totp_url("https://2fa.live/tok/notbase32!1890").is_none());
        assert!(parse_totp_url("https://example.test/2fa/authenticationsettings").is_none());
        assert!(parse_totp_url("https://example.test/v1/otp?token=JBSWY3DPEHPK3PXP").is_none());
    }
}
