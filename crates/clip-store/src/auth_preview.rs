//! Redacted, display-only metadata. No access to clipboard handles, files,
//! cryptographic keys, or the network. Never return the label, account, or URI.
use std::borrow::Cow;

pub const MASK: &str = "2FA 配置 · 敏感内容已隐藏";

pub fn is_auth_link(text: &str) -> bool {
    let bytes = text.trim_start().as_bytes();
    bytes
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth://"))
        || bytes
            .get(..20)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth-migration://"))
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
    if !raw.as_bytes()[..10].eq_ignore_ascii_case(b"otpauth://") {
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
}
