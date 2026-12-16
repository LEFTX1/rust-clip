//! Native Rust local account vault, RFC 6238 TOTP 2FA generator, flexible batch importer,
//! and data-only quota snapshot reader.
//!
//! Security & performance invariants:
//! - Default mode encrypts `accounts.v1` directly under the current Windows user via DPAPI
//!   (auto-unlock on open, zero plaintext on disk, unreadable on other PCs/users).
//! - Optional Master Password mode layers PBKDF2-HMAC-SHA256 (600,000 rounds) entropy atop DPAPI.
//! - Zero resident memory: the UI loads `AccountsVault` lazily when entering the Accounts tab
//!   and drops (scrubbing secrets) immediately on exit or hide.

use crate::engine::{CoreError, Result};
use clip_win32::crypto::{dpapi_protect, dpapi_unprotect, fill_random};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC_DPAPI: &[u8; 4] = b"RCD1";
const MAGIC_PASS: &[u8; 4] = b"RCP2";
const DPAPI_ENTROPY: &[u8] = b"RustClip-Accounts-DPAPI-v1";
const PBKDF2_ITERS: u32 = 600_000;
const MAX_VAULT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PLAIN_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    #[serde(default = "new_entry_id", alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Site")]
    pub site: String,
    #[serde(default, alias = "User")]
    pub user: String,
    #[serde(default, alias = "Password")]
    pub password: String,
    #[serde(default, alias = "Second")]
    pub second: String,
    #[serde(default, alias = "Provider")]
    pub provider: String,
    #[serde(default, alias = "Alias")]
    pub alias: String,
    #[serde(default, alias = "Category")]
    pub category: String,
    #[serde(default, alias = "Url")]
    pub url: String,
    #[serde(default, alias = "ExtraLink", alias = "OtpUrl")]
    pub extra_link: String,
    #[serde(default, alias = "Note")]
    pub note: String,
}

pub const ACCOUNT_CATEGORIES: &[&str] = &[
    "AI 开发",
    "开发与云",
    "邮箱账号",
    "社交与社区",
    "金融与交易",
    "办公与网盘",
    "购物与娱乐",
    "其他",
];

fn new_entry_id() -> String {
    let mut bytes = [0u8; 16];
    let _ = fill_random(&mut bytes);
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

impl AccountEntry {
    pub fn new(
        site: String,
        user: String,
        password: String,
        second: String,
        provider: String,
        alias: String,
    ) -> Self {
        let category = infer_category(&site, "", &user, &provider, "");
        Self {
            id: new_entry_id(),
            site,
            user,
            password,
            second,
            provider,
            alias,
            category,
            url: String::new(),
            extra_link: String::new(),
            note: String::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_details(
        site: String,
        user: String,
        password: String,
        second: String,
        provider: String,
        alias: String,
        category: String,
        url: String,
        extra_link: String,
        note: String,
    ) -> Self {
        let cat = if category.trim().is_empty() {
            infer_category(&site, &url, &user, &provider, &extra_link)
        } else {
            category.trim().to_string()
        };
        Self {
            id: new_entry_id(),
            site,
            user,
            password,
            second,
            provider,
            alias,
            category: cat,
            url,
            extra_link,
            note,
        }
    }

    pub fn effective_category(&self) -> String {
        if !self.category.trim().is_empty() {
            return self.category.trim().to_string();
        }
        infer_category(&self.site, &self.url, &self.user, &self.provider, &self.extra_link)
    }

    pub fn display_key(&self) -> String {
        format!("{} · {}", self.site, self.user)
    }

    pub fn masked_user(&self) -> String {
        let chars: Vec<char> = self.user.chars().collect();
        if chars.is_empty() {
            return "•••".into();
        }
        if chars.len() <= 5 {
            format!("{}•••", chars[0])
        } else {
            let tail: String = chars[chars.len() - 2..].iter().collect();
            format!("{}•••{tail}", chars[0])
        }
    }

    /// Mask sensitive query tokens in `extra_link` while keeping host + endpoint compact and readable.
    pub fn masked_extra_link(&self) -> String {
        let raw = self.extra_link.trim();
        if raw.is_empty() {
            return String::new();
        }
        let no_scheme = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .unwrap_or(raw);
        let (base, query_opt) = match no_scheme.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (no_scheme, None),
        };
        let host = base.split('/').next().unwrap_or(base);
        if let Some(query) = query_opt {
            if let Some((_, val)) = query.split('&').find_map(|p| p.split_once('=')) {
                let chars: Vec<char> = val.chars().collect();
                let masked = if chars.len() > 8 {
                    let head: String = chars[..4].iter().collect();
                    let tail: String = chars[chars.len() - 4..].iter().collect();
                    format!("{head}…{tail}")
                } else {
                    "••••".into()
                };
                return format!("{host} · {masked}");
            }
        }
        if base.chars().count() > 28 {
            let head: String = base.chars().take(26).collect();
            format!("{head}…")
        } else {
            base.to_string()
        }
    }
}

/// Live RFC 6238 TOTP code with remaining seconds in the current window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

impl TotpCode {
    pub fn formatted(&self) -> String {
        if self.code.len() == 6 {
            format!("{} {}", &self.code[..3], &self.code[3..])
        } else if self.code.len() == 8 {
            format!("{} {}", &self.code[..4], &self.code[4..])
        } else {
            self.code.clone()
        }
    }
}

/// Encrypted local account vault supporting DPAPI auto-unlock (default) and optional master password.
pub struct AccountsVault {
    path: PathBuf,
    key: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    use_password: bool,
    pub items: Vec<AccountEntry>,
}

impl Drop for AccountsVault {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.key {
            scrub_bytes(k);
        }
        for item in &mut self.items {
            scrub_string(&mut item.password);
            scrub_string(&mut item.second);
            scrub_string(&mut item.extra_link);
            scrub_string(&mut item.note);
        }
        self.items.clear();
    }
}

impl AccountsVault {
    pub fn open_dir(data_dir: &Path) -> PathBuf {
        data_dir.join("accounts")
    }

    pub fn quota_dir(data_dir: &Path) -> PathBuf {
        Self::open_dir(data_dir).join("quota")
    }

    pub fn new(accounts_dir: &Path) -> Result<Self> {
        fs::create_dir_all(accounts_dir)?;
        Ok(Self {
            path: accounts_dir.join("accounts.v1"),
            key: None,
            salt: None,
            use_password: false,
            items: Vec::new(),
        })
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn uses_password(&self) -> bool {
        self.use_password
    }

    pub fn requires_password(&self) -> bool {
        if !self.exists() {
            return false;
        }
        let Ok(bytes) = fs::read(&self.path) else {
            return true;
        };
        if bytes.len() < 4 {
            return true;
        }
        &bytes[..4] != MAGIC_DPAPI
    }

    /// Default zero-prompt open using Windows DPAPI tied to the current Windows user login.
    pub fn auto_open(&mut self) -> Result<()> {
        self.clear_key();
        self.use_password = false;
        if !self.exists() {
            self.items.clear();
            self.save(Vec::new())?;
            return Ok(());
        }
        let meta = fs::metadata(&self.path)?;
        if meta.len() > MAX_VAULT_BYTES {
            return Err(CoreError::Other("账号库文件超出大小上限".into()));
        }
        let data = fs::read(&self.path)?;
        if data.len() <= 4 || &data[..4] != MAGIC_DPAPI {
            return Err(CoreError::Other("当前账号库已开启主密码保护".into()));
        }
        let mut plain = dpapi_unprotect(&data[4..], Some(DPAPI_ENTROPY))?;
        let parsed: std::result::Result<Vec<AccountEntry>, _> = serde_json::from_slice(&plain);
        scrub_bytes(&mut plain);
        self.items = parsed.map_err(|_| CoreError::Other("账号库数据格式无效".into()))?;
        normalize_legacy_entries(&mut self.items);
        Ok(())
    }

    /// Unlock a master-password-protected vault (`RCP2` or legacy raw-salt format).
    pub fn unlock_with_password(&mut self, master: &str) -> Result<()> {
        if !self.exists() {
            return Err(CoreError::Other("账号库不存在".into()));
        }
        let meta = fs::metadata(&self.path)?;
        if meta.len() > MAX_VAULT_BYTES {
            return Err(CoreError::Other("账号库文件超出大小上限".into()));
        }
        let data = fs::read(&self.path)?;
        let (salt, cipher_offset) = if data.len() >= 29 && &data[..4] == MAGIC_PASS {
            (data[4..28].to_vec(), 28)
        } else if data.len() >= 25 && &data[..4] != MAGIC_DPAPI {
            (data[0..24].to_vec(), 24)
        } else {
            return Err(CoreError::Other("账号库格式不匹配".into()));
        };
        let key = pbkdf2_hmac_sha256(master.as_bytes(), &salt, PBKDF2_ITERS, 32);
        let mut plain = dpapi_unprotect(&data[cipher_offset..], Some(&key))
            .map_err(|_| CoreError::Other("主密码错误或当前 Windows 用户无权解密".into()))?;
        let parsed: std::result::Result<Vec<AccountEntry>, _> = serde_json::from_slice(&plain);
        scrub_bytes(&mut plain);
        let mut items = parsed.map_err(|_| CoreError::Other("账号库内容损坏".into()))?;
        normalize_legacy_entries(&mut items);
        self.clear_key();
        self.key = Some(key);
        self.salt = Some(salt);
        self.use_password = true;
        self.items = items;
        Ok(())
    }

    /// Enable or rotate optional master password (4+ chars) in-place with atomic write.
    pub fn enable_master_password(&mut self, master: &str) -> Result<()> {
        if master.trim().len() < 4 {
            return Err(CoreError::Other("主密码至少需要 4 个字符".into()));
        }
        let mut next_salt = vec![0u8; 24];
        fill_random(&mut next_salt)?;
        let next_key = pbkdf2_hmac_sha256(master.as_bytes(), &next_salt, PBKDF2_ITERS, 32);

        let prev_key = self.key.take();
        let prev_salt = self.salt.take();
        let prev_use = self.use_password;

        self.key = Some(next_key);
        self.salt = Some(next_salt);
        self.use_password = true;
        let snapshot = self.items.clone();
        match self.save(snapshot) {
            Ok(()) => {
                if let Some(mut old) = prev_key {
                    scrub_bytes(&mut old);
                }
                Ok(())
            }
            Err(e) => {
                self.clear_key();
                self.key = prev_key;
                self.salt = prev_salt;
                self.use_password = prev_use;
                Err(e)
            }
        }
    }

    /// Disable optional master password and re-encrypt under DPAPI auto-unlock atomically.
    pub fn disable_master_password(&mut self) -> Result<()> {
        let prev_key = self.key.take();
        let prev_salt = self.salt.take();
        let prev_use = self.use_password;
        self.use_password = false;
        let snapshot = self.items.clone();
        match self.save(snapshot) {
            Ok(()) => {
                if let Some(mut old) = prev_key {
                    scrub_bytes(&mut old);
                }
                Ok(())
            }
            Err(e) => {
                self.key = prev_key;
                self.salt = prev_salt;
                self.use_password = prev_use;
                Err(e)
            }
        }
    }

    /// Atomically encrypt and save `next` entries to disk.
    pub fn save(&mut self, next: Vec<AccountEntry>) -> Result<()> {
        let mut plain = serde_json::to_vec(&next)
            .map_err(|e| CoreError::Other(format!("序列化失败: {e}")))?;
        if plain.len() > MAX_PLAIN_BYTES {
            scrub_bytes(&mut plain);
            return Err(CoreError::Other("账号库数据超过 24 MB 上限".into()));
        }
        let cipher_res = if self.use_password {
            let Some(ref k) = self.key else {
                scrub_bytes(&mut plain);
                return Err(CoreError::Other("账号库未解锁".into()));
            };
            dpapi_protect(&plain, Some(k.as_slice()))
        } else {
            dpapi_protect(&plain, Some(DPAPI_ENTROPY))
        };
        scrub_bytes(&mut plain);
        let cipher = cipher_res?;

        let tmp = self.path.with_extension(format!("tmp-{}", new_entry_id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            if self.use_password {
                f.write_all(MAGIC_PASS)?;
                if let Some(ref s) = self.salt {
                    f.write_all(s)?;
                }
            } else {
                f.write_all(MAGIC_DPAPI)?;
            }
            f.write_all(&cipher)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(e) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        self.items = next;
        Ok(())
    }

    fn clear_key(&mut self) {
        if let Some(ref mut k) = self.key {
            scrub_bytes(k);
        }
        self.key = None;
        self.salt = None;
    }
}

fn scrub_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn scrub_string(s: &mut String) {
    // SAFETY: writing zeroes into UTF-8 bytes produces valid NUL UTF-8 bytes before clearing.
    unsafe {
        scrub_bytes(s.as_bytes_mut());
    }
    s.clear();
}

// ============================================================================
// Pure-Rust RFC 6238 TOTP 2FA Generator (zero extra crates!)
// ============================================================================

pub fn compute_totp_now(secret_or_uri: &str) -> Option<TotpCode> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    compute_totp(secret_or_uri, now)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TotpAlgo {
    Sha1,
    Sha256,
}

/// Normalizes a raw Base32 secret, `otpauth://` URI, or HTTP/HTTPS URL-wrapped TOTP link
/// (e.g. `https://2fa.live/tok/<BASE32>`) into canonical storage format.
pub fn normalize_2fa_secret(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(parsed) = clip_store::auth_preview::parse_totp_url(trimmed) {
        return parsed.to_canonical_secret();
    }
    trimmed.to_string()
}

fn normalize_legacy_entries(entries: &mut [AccountEntry]) -> bool {
    let mut changed = false;
    for entry in entries.iter_mut() {
        if !entry.second.trim().is_empty() {
            let norm = normalize_2fa_secret(&entry.second);
            if norm != entry.second {
                entry.second = norm;
                changed = true;
            }
        }
        if entry.second.trim().is_empty()
            && clip_store::auth_preview::parse_totp_url(&entry.extra_link).is_some()
        {
            entry.second = normalize_2fa_secret(&entry.extra_link);
            entry.extra_link.clear();
            changed = true;
        }
    }
    changed
}

/// Computes an RFC 6238 TOTP code at the specified unix timestamp.
/// Supports raw Base32, `otpauth://` URIs, and URL-wrapped TOTP links such as `https://2fa.live/tok/<BASE32>`.
pub fn compute_totp(secret_or_uri: &str, unix_secs: u64) -> Option<TotpCode> {
    let trimmed = secret_or_uri.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut secret_str = trimmed.to_string();
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algo = TotpAlgo::Sha1;

    if let Some(parsed) = clip_store::auth_preview::parse_totp_url(trimmed) {
        secret_str = parsed.secret;
        digits = parsed.digits;
        period = parsed.period;
        algo = match parsed.algorithm {
            clip_store::auth_preview::TotpHashAlgo::Sha1 => TotpAlgo::Sha1,
            clip_store::auth_preview::TotpHashAlgo::Sha256 => TotpAlgo::Sha256,
            clip_store::auth_preview::TotpHashAlgo::Sha512 => return None,
        };
    } else if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
        let (_, query) = trimmed.split_once('?')?;
        let mut found_secret = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let key = k.to_ascii_lowercase();
                let val = percent_decode(v);
                match key.as_str() {
                    "secret" => found_secret = Some(val),
                    "digits" => {
                        if let Ok(d) = val.parse::<u32>() {
                            if (6..=8).contains(&d) {
                                digits = d;
                            }
                        }
                    }
                    "period" => {
                        if let Ok(p) = val.parse::<u64>() {
                            if (1..=300).contains(&p) {
                                period = p;
                            }
                        }
                    }
                    "algorithm" => {
                        if val.eq_ignore_ascii_case("SHA256") {
                            algo = TotpAlgo::Sha256;
                        } else if val.eq_ignore_ascii_case("SHA1") {
                            algo = TotpAlgo::Sha1;
                        }
                    }
                    _ => {}
                }
            }
        }
        secret_str = found_secret?;
    }

    let key = decode_base32(&secret_str)?;
    if key.len() < 8 {
        return None;
    }

    let counter = (unix_secs / period).to_be_bytes();
    let hash: Vec<u8> = match algo {
        TotpAlgo::Sha1 => hmac_sha1(&key, &counter).to_vec(),
        TotpAlgo::Sha256 => hmac_sha256(&key, &counter).to_vec(),
    };
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = (((hash[offset] & 0x7f) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let modulo = 10u32.pow(digits);
    let otp = binary % modulo;
    let code = format!("{:0width$}", otp, width = digits as usize);
    let remaining_secs = period - (unix_secs % period);

    Some(TotpCode {
        code,
        remaining_secs,
        period,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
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

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8 + 1);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.chars() {
        if ch == ' ' || ch == '-' || ch == '=' || ch == '\t' || ch == '\r' || ch == '\n' {
            continue;
        }
        let val = match ch {
            'A'..='Z' => (ch as u32) - ('A' as u32),
            'a'..='z' => (ch as u32) - ('a' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

// ---- Minimal pure-Rust SHA-1 / SHA-256 / HMAC / PBKDF2 ----

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        block[..20].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);

    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&inner_hash);
    sha1(&outer)
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            chunk[4 * i],
            chunk[4 * i + 1],
            chunk[4 * i + 2],
            chunk[4 * i + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[derive(Clone)]
struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            sha256_compress(&mut self.h, &block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            sha256_compress(&mut self.h, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            sha256_compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        sha256_compress(&mut self.h, &block);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut st = Sha256State::new();
    st.update(data);
    st.finalize()
}

struct HmacSha256Key {
    inner_base: Sha256State,
    outer_base: Sha256State,
}

impl HmacSha256Key {
    fn new(key: &[u8]) -> Self {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let d = sha256(key);
            block[..32].copy_from_slice(&d);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = block[i] ^ 0x36;
            opad[i] = block[i] ^ 0x5c;
        }
        let mut inner_base = Sha256State::new();
        inner_base.update(&ipad);
        let mut outer_base = Sha256State::new();
        outer_base.update(&opad);
        Self {
            inner_base,
            outer_base,
        }
    }

    fn sign(&self, msg: &[u8]) -> [u8; 32] {
        let mut inner = self.inner_base.clone();
        inner.update(msg);
        let d = inner.finalize();
        let mut outer = self.outer_base.clone();
        outer.update(&d);
        outer.finalize()
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    HmacSha256Key::new(key).sign(msg)
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let hmac = HmacSha256Key::new(password);
    let blocks = dk_len.div_ceil(32);
    let mut out = Vec::with_capacity(blocks * 32);
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);

    for block_idx in 1..=(blocks as u32) {
        let len = salt_block.len();
        salt_block[len - 4..].copy_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac.sign(&salt_block);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac.sign(&u);
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

// ============================================================================
// Smart Auto-Categorization & Site Normalization
// ============================================================================

/// Infer one of the 8 smart categories from site, URL, username, provider, and extra link.
pub fn infer_category(
    site: &str,
    url: &str,
    user: &str,
    provider: &str,
    extra_link: &str,
) -> String {
    let hay = format!(
        "{} {} {} {}",
        site.to_ascii_lowercase(),
        url.to_ascii_lowercase(),
        provider.to_ascii_lowercase(),
        extra_link.to_ascii_lowercase()
    );
    let user_low = user.to_ascii_lowercase();

    // 1. AI & LLM Development
    if contains_any(
        &hay,
        &[
            "openai",
            "chatgpt",
            "codex",
            "claude",
            "anthropic",
            "gemini",
            "antigravity",
            "deepseek",
            "huggingface",
            "cursor",
            "windsurf",
            "perplexity",
            "poe.com",
            "midjourney",
            "runwayml",
            "x.ai",
            "grok",
            "groq",
            "mistral",
            "openrouter",
            "replicate",
            "siliconflow",
            "moonshot",
            "kimi",
            "zhipu",
            "bigmodel",
            "qwen",
            "tongyi",
            "ollama",
            "coze",
            "dify",
            "elevenlabs",
            "suno",
            "kling",
            "vidu",
            "heygen",
            "/gpt/otp",
            "/v1/code",
        ],
    ) {
        return "AI 开发".into();
    }

    // 2. Developer Tools & Cloud
    if contains_any(
        &hay,
        &[
            "github",
            "gitlab",
            "gitee",
            "bitbucket",
            "cloudflare",
            "vercel",
            "netlify",
            "amazonaws",
            "aws.amazon",
            "azure",
            "cloud.google",
            "console.cloud",
            "aliyun",
            "alibabacloud",
            "tencent.com",
            "qcloud",
            "huaweicloud",
            "digitalocean",
            "supabase",
            "docker",
            "npmjs",
            "crates.io",
            "pypi",
            "jetbrains",
            "figma",
            "linear.app",
            "sentry.io",
            "postman",
            "tailscale",
            "oracle",
            "vultr",
            "linode",
            "fly.io",
            "railway",
            "render.com",
            "heroku",
            "firebase",
            "mongodb",
            "neon.tech",
            "upstash",
            "resend",
            "namecheap",
            "namesilo",
            "porkbun",
            "godaddy",
            "localhost",
            "127.0.0.1",
            "developer.",
            "dev.",
        ],
    ) {
        return "开发与云".into();
    }

    // 3. Finance, Crypto & Payments
    if contains_any(
        &hay,
        &[
            "okx",
            "binance",
            "coinbase",
            "bybit",
            "bitget",
            "kraken",
            "gate.io",
            "kucoin",
            "polymarket",
            "hyperliquid",
            "metamask",
            "phantom",
            "stripe",
            "paypal",
            "alipay",
            "wise.com",
            "ibkr",
            "futu",
            "moomoo",
            "tigerbrokers",
            "robinhood",
            "schwab",
            "bank",
            "icbc",
            "cmbchina",
            "ccb.com",
            "boc.cn",
            "abchina",
            "unionpay",
            "xueqiu",
            "eastmoney",
            "tradingview",
        ],
    ) {
        return "金融与交易".into();
    }

    // 4. Social & Community
    if contains_any(
        &hay,
        &[
            "x.com",
            "twitter",
            "reddit",
            "discord",
            "telegram",
            "zhihu",
            "bilibili",
            "douyin",
            "tiktok",
            "xiaohongshu",
            "weibo",
            "wechat",
            "weixin",
            "instagram",
            "facebook",
            "linkedin",
            "threads.net",
            "v2ex",
            "linux.do",
            "nodeseek",
            "youtube",
            "twitch",
            "mastodon",
            "bsky.app",
            "bluesky",
            "slack",
            "nga.cn",
            "tieba",
            "hupu",
            "juejin",
            "csdn",
            "cnblogs",
            "segmentfault",
            "stackoverflow",
        ],
    ) {
        return "社交与社区".into();
    }

    // 5. Productivity & Cloud Storage
    if contains_any(
        &hay,
        &[
            "notion",
            "feishu",
            "larksuite",
            "dingtalk",
            "office.com",
            "microsoft",
            "live.com",
            "onedrive",
            "dropbox",
            "drive.google",
            "docs.google",
            "pan.baidu",
            "aliyundrive",
            "alipan",
            "quark.cn",
            "115.com",
            "wps.cn",
            "wps.com",
            "zoom.us",
            "trello",
            "atlassian",
            "jira",
            "confluence",
            "obsidian",
            "evernote",
            "yuque",
            "flomo",
            "canva",
            "mi.com",
            "xiaomi",
            "apple.com",
            "appleid",
        ],
    ) {
        return "办公与网盘".into();
    }

    // 6. Shopping, Gaming & Entertainment
    if contains_any(
        &hay,
        &[
            "taobao",
            "tmall",
            "jd.com",
            "pinduoduo",
            "amazon",
            "ebay",
            "shopee",
            "meituan",
            "ele.me",
            "12306",
            "ctrip",
            "steam",
            "epicgames",
            "xbox",
            "playstation",
            "sony",
            "nintendo",
            "riotgames",
            "valorant",
            "blizzard",
            "battle.net",
            "ubisoft",
            "ea.com",
            "mihoyo",
            "hoyoverse",
            "netflix",
            "spotify",
            "disneyplus",
            "iqiyi",
            "youku",
            "music.163",
            "douban",
            "imdb",
        ],
    ) {
        return "购物与娱乐".into();
    }

    // 7. Email Services (check site/url first, then fallback if site literally looks like a mail service)
    if contains_any(
        &hay,
        &[
            "mail.google",
            "gmail",
            "icloud",
            "outlook",
            "hotmail",
            "proton.me",
            "protonmail",
            "mail.qq",
            "qq.com",
            "163.com",
            "126.com",
            "yeah.net",
            "foxmail",
            "fastmail",
            "yahoo",
            "zoho",
            "yandex",
            "sina.com",
            "sohu.com",
            "mail.",
            "webmail",
        ],
    ) {
        return "邮箱账号".into();
    }

    // Fallback: if site is blank/generic and user is an email, still keep "其他" unless it's a mail site
    let _ = user_low;
    "其他".into()
}

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

/// Infer quota provider hint (`Codex` / `Antigravity`) when clearly identifiable.
pub fn infer_provider_hint(site: &str, url: &str, extra_link: &str) -> String {
    let hay = format!(
        "{} {} {}",
        site.to_ascii_lowercase(),
        url.to_ascii_lowercase(),
        extra_link.to_ascii_lowercase()
    );
    if contains_any(
        &hay,
        &["codex", "openai.com", "chatgpt.com", "/gpt/otp", "/v1/code"],
    ) {
        return "Codex".into();
    }
    if contains_any(&hay, &["antigravity", "agy"]) {
        return "Antigravity".into();
    }
    String::new()
}

/// Re-run smart categorization on all entries (optionally only filling empty / "其他" categories).
pub fn reclassify_accounts(entries: &mut [AccountEntry], force_all: bool) -> usize {
    let mut updated = 0usize;
    for e in entries {
        if force_all || e.category.trim().is_empty() || e.category.trim() == "其他" {
            let next = infer_category(&e.site, &e.url, &e.user, &e.provider, &e.extra_link);
            if next != e.category {
                e.category = next;
                updated += 1;
            }
        }
    }
    updated
}

// ============================================================================
// Flexible Paste & Browser CSV Importer
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportLayout {
    Auto,
    UserPass2Fa,
    UserPass2FaLink,
    SiteUserPass2Fa,
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub entries: Vec<AccountEntry>,
    pub separator: String,
    pub skipped_empty_password: usize,
    pub skipped_invalid_rows: usize,
    pub category_counts: Vec<(String, usize)>,
}

pub fn normalize_site(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "未分类".into();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("android://") {
        // Chrome/Edge exports Android app credentials as `android://<sig>@com.example.app/`
        if let Some((_, pkg_raw)) = trimmed.split_once('@') {
            let pkg = pkg_raw.trim_matches('/').trim();
            if !pkg.is_empty() {
                return prettify_android_package(pkg);
            }
        }
        return "Android App".into();
    }
    if lower.starts_with("https://") || lower.starts_with("http://") {
        let rest = &trimmed[trimmed.find("://").unwrap() + 3..];
        let host = rest
            .split(&['/', '?', '#'][..])
            .next()
            .unwrap_or("")
            .split('@')
            .next_back()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("");
        if !host.is_empty() {
            return clean_noisy_subdomain(&host.to_ascii_lowercase());
        }
    }
    trimmed.to_string()
}

fn clean_noisy_subdomain(host: &str) -> String {
    for prefix in ["www.", "m.", "login.", "auth.", "sso.", "passport.", "signin."] {
        if let Some(stripped) = host.strip_prefix(prefix) {
            if stripped.contains('.') {
                return stripped.to_string();
            }
        }
    }
    host.to_string()
}

fn prettify_android_package(pkg: &str) -> String {
    let low = pkg.to_ascii_lowercase();
    let known = [
        ("com.openai.chatgpt", "chatgpt.com"),
        ("com.github.android", "github.com"),
        ("com.tencent.mm", "WeChat"),
        ("com.tencent.mobileqq", "QQ"),
        ("com.twitter.android", "x.com"),
        ("com.discord", "discord.com"),
        ("org.telegram.messenger", "telegram.org"),
        ("com.zhihu.android", "zhihu.com"),
        ("tv.danmaku.bili", "bilibili.com"),
        ("com.xingin.xhs", "xiaohongshu.com"),
        ("com.eg.android.alipaygphone", "alipay.com"),
        ("com.okinc.okex", "okx.com"),
        ("com.binance.dev", "binance.com"),
        ("com.valvesoftware.android.steam.community", "steampowered.com"),
    ];
    for (p, label) in known {
        if low.starts_with(p) {
            return label.to_string();
        }
    }
    let parts: Vec<&str> = pkg.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 && matches!(parts[0], "com" | "org" | "net" | "io" | "cn" | "app") {
        format!("{}.{}", parts[1], parts[0])
    } else {
        pkg.to_string()
    }
}

/// Decode UTF-8 / UTF-8 BOM / UTF-16 LE / UTF-16 BE file bytes cleanly into a String.
pub fn decode_text_bytes(bytes: &[u8]) -> Result<String> {
    if bytes.len() % 2 != 0 && matches!(bytes, [0xff, 0xfe, ..] | [0xfe, 0xff, ..]) {
        return Err(CoreError::Other("UTF-16 文件不完整".into()));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&u16s)
            .map_err(|_| CoreError::Other("UTF-16 LE 文本解码失败".into()));
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u16s: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&u16s)
            .map_err(|_| CoreError::Other("UTF-16 BE 文本解码失败".into()));
    }
    let slice = if bytes.len() >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF {
        &bytes[3..]
    } else {
        bytes
    };
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| CoreError::Other("文件编码无效，请使用 UTF-8 或带 BOM 的 UTF-16".into()))
}

pub fn auto_separator(first_line: &str) -> Option<&'static str> {
    let mut visible = String::with_capacity(first_line.len());
    if first_line.contains('"') {
        let mut quoted = false;
        for c in first_line.chars() {
            if c == '"' {
                quoted = !quoted;
                visible.push('x');
            } else if !quoted {
                visible.push(c);
            }
        }
    } else {
        visible.push_str(first_line);
    }
    if visible.contains('\t') {
        return Some("\t");
    }
    if visible.contains(',')
        && (visible.to_ascii_lowercase().contains("password") || visible.contains("密码"))
    {
        return Some(",");
    }
    for s in [
        "----", "|||", "||", "|", "---", "--", "::", ",", ";", "：", " - ",
    ] {
        if visible.contains(s) {
            return Some(s);
        }
    }
    if visible.contains(':') && !visible.contains("://") {
        return Some(":");
    }
    if visible.contains('-') {
        return Some("-");
    }
    if visible.contains(' ') {
        return Some(" ");
    }
    None
}

fn split_records(data: &str, sep: &str) -> Result<Vec<Vec<String>>> {
    if sep.is_empty() {
        return Err(CoreError::Other("分隔符不能为空".into()));
    }
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut buf = String::new();
    let mut quote = false;
    let mut closed = false;
    let bytes = data.as_bytes();
    let sep_bytes = sep.as_bytes();
    let mut i = 0;

    while i <= bytes.len() {
        if i == bytes.len() {
            if quote {
                return Err(CoreError::Other("引号未闭合".into()));
            }
            row.push(std::mem::take(&mut buf));
            if row.len() > 1 || !row[0].trim().is_empty() {
                out.push(std::mem::take(&mut row));
            }
            break;
        }
        let ch = data[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if quote {
            if ch == '"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    buf.push('"');
                    i += 2;
                } else {
                    quote = false;
                    closed = true;
                    i += 1;
                }
            } else {
                buf.push(ch);
                i += ch_len;
            }
            continue;
        }
        if ch == '"' && buf.is_empty() && !closed {
            quote = true;
            i += 1;
            continue;
        }
        if ch == '\n' || ch == '\r' {
            row.push(std::mem::take(&mut buf));
            closed = false;
            if row.len() > 64 {
                return Err(CoreError::Other("列数过多".into()));
            }
            if row.len() > 1 || !row[0].trim().is_empty() {
                out.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
            i += 1;
            if ch == '\r' && i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            continue;
        }
        if i + sep_bytes.len() <= bytes.len() && &bytes[i..i + sep_bytes.len()] == sep_bytes {
            row.push(std::mem::take(&mut buf));
            closed = false;
            if row.len() > 64 {
                return Err(CoreError::Other("列数过多".into()));
            }
            i += sep_bytes.len();
            continue;
        }
        if closed {
            return Err(CoreError::Other("引号后出现意外字符".into()));
        }
        buf.push(ch);
        i += ch_len;
    }
    Ok(out)
}

fn find_header(headers: &[String], names: &[&str]) -> Option<usize> {
    headers
        .iter()
        .position(|h| names.iter().any(|&n| h.trim().eq_ignore_ascii_case(n)))
}

fn looks_like_2fa_secret(v: &str) -> bool {
    let t = v.trim();
    if t.len() >= 10 && t[..10].eq_ignore_ascii_case("otpauth://") {
        return true;
    }
    if clip_store::auth_preview::parse_totp_url(t).is_some() {
        return true;
    }
    let stripped = t.trim_end_matches('=');
    if stripped.contains('=') {
        return false;
    }
    let clean: String = stripped.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    clean.len() >= 16
        && !matches!(clean.len() % 8, 1 | 3 | 6)
        && clean
            .chars()
            .all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c))
}

fn looks_like_url(v: &str) -> bool {
    let l = v.trim().to_ascii_lowercase();
    l.starts_with("https://") || l.starts_with("http://") || l.starts_with("android://")
}

fn looks_like_email(v: &str) -> bool {
    let t = v.trim();
    if t.is_empty() || t.contains(' ') || looks_like_url(t) {
        return false;
    }
    if let Some((local, domain)) = t.split_once('@') {
        !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
    } else {
        false
    }
}

pub fn parse_import(
    raw_text: &str,
    sep_override: Option<&str>,
    default_site: &str,
    browser_csv: bool,
    layout: ImportLayout,
) -> Result<(Vec<AccountEntry>, String)> {
    let report = parse_import_detailed(raw_text, sep_override, default_site, browser_csv, layout)?;
    Ok((report.entries, report.separator))
}

pub fn parse_import_detailed(
    raw_text: &str,
    sep_override: Option<&str>,
    default_site: &str,
    browser_csv: bool,
    layout: ImportLayout,
) -> Result<ImportReport> {
    let text = raw_text
        .trim_start_matches('\u{FEFF}')
        .trim_end_matches(&['\r', '\n'][..]);
    if text.is_empty() || text.len() > 8 * 1024 * 1024 || text.contains('\0') {
        return Err(CoreError::Other("导入内容为空或超出 8 MB 限制".into()));
    }
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let sep: String = match sep_override {
        Some(s) if !s.is_empty() => s.to_string(),
        _ if browser_csv => ",".to_string(),
        _ => auto_separator(first_line)
            .ok_or_else(|| CoreError::Other("无法自动识别分隔符，请手动选择".into()))?
            .to_string(),
    };

    let rows = split_records(text, &sep)?;
    let mut result: Vec<AccountEntry> = Vec::new();
    let mut u_col: Option<usize> = None;
    let mut p_col: Option<usize> = None;
    let mut s_col: Option<usize> = None;
    let mut a_col: Option<usize> = None;
    let mut n_col: Option<usize> = None;
    let mut note_col: Option<usize> = None;
    let mut link_col: Option<usize> = None;
    let mut has_header = false;
    let mut explicit_site = false;
    let mut first_row_seen = false;
    let mut skipped_empty_password = 0usize;
    let skipped_invalid_rows = 0usize;

    for row in rows {
        if row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        if !first_row_seen {
            first_row_seen = true;
            u_col = find_header(
                &row,
                &[
                    "username",
                    "user",
                    "login_username",
                    "账号",
                    "邮箱",
                    "用户名",
                    "email",
                ],
            );
            p_col = find_header(&row, &["password", "login_password", "密码"]);
            if u_col.is_some() && p_col.is_some() {
                has_header = true;
                s_col = find_header(
                    &row,
                    &[
                        "url",
                        "login_uri",
                        "website",
                        "site",
                        "网站",
                        "应用",
                        "app",
                        "网址",
                    ],
                );
                a_col = find_header(
                    &row,
                    &["2fa", "totp", "login_totp", "otp", "2fa密钥", "验证码密钥"],
                );
                n_col = find_header(&row, &["name", "title", "名称", "标题"]);
                note_col = find_header(&row, &["note", "notes", "备注"]);
                link_col = find_header(
                    &row,
                    &["extra_link", "otp_url", "code_url", "接码链接", "验证码链接"],
                );
                continue;
            }
            if browser_csv {
                return Err(CoreError::Other("CSV 缺少用户名或密码表头".into()));
            }
            let first_url = row.first().is_some_and(|v| looks_like_url(v));
            let first_email = row.first().is_some_and(|v| looks_like_email(v));
            let third_is_2fa = row.get(2).is_some_and(|v| looks_like_2fa_secret(v));
            let fourth_is_extra_link = row.get(3).is_some_and(|v| {
                looks_like_url(v) && clip_store::auth_preview::parse_totp_url(v).is_none()
            });
            let looks_like_user_first = first_email || third_is_2fa || fourth_is_extra_link;

            explicit_site = match layout {
                ImportLayout::SiteUserPass2Fa => true,
                ImportLayout::UserPass2Fa | ImportLayout::UserPass2FaLink => false,
                ImportLayout::Auto => {
                    if row.len() >= 5 && !first_email {
                        true
                    } else if row.len() == 4 {
                        !looks_like_user_first
                    } else if row.len() == 3 {
                        first_url
                    } else {
                        false
                    }
                }
            };
            if layout == ImportLayout::Auto && sep == "-" && row.len() == 4 && !looks_like_user_first
            {
                return Err(CoreError::Other(
                    "连字符格式存在歧义，请明确指定分隔符或字段顺序".into(),
                ));
            }
        }

        let (site_raw, url_raw, user_val, pass_val, second_val, extra_link_val, note_val) =
            if has_header {
                let u = u_col.unwrap();
                let p = p_col.unwrap();
                let u_str = row.get(u).map(|s| s.trim()).unwrap_or("");
                let p_str = row.get(p).map(String::as_str).unwrap_or("");
                if browser_csv && (p_str.is_empty() || u_str.is_empty()) {
                    skipped_empty_password += 1;
                    continue;
                }
                if u_str.is_empty() || p_str.is_empty() {
                    return Err(CoreError::Other("存在空账号或空密码行".into()));
                }
                let raw_url = s_col
                    .and_then(|idx| row.get(idx))
                    .map(|s| s.trim())
                    .unwrap_or("");
                let raw_name = n_col
                    .and_then(|idx| row.get(idx))
                    .map(|s| s.trim())
                    .unwrap_or("");
                let site_pick = if !raw_url.is_empty() {
                    raw_url
                } else if !raw_name.is_empty() {
                    raw_name
                } else {
                    default_site
                };
                let mut sec = a_col
                    .and_then(|idx| row.get(idx))
                    .map(|s| normalize_2fa_secret(s))
                    .unwrap_or_default();
                let mut link = link_col
                    .and_then(|idx| row.get(idx))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                if sec.is_empty() && clip_store::auth_preview::parse_totp_url(&link).is_some() {
                    sec = normalize_2fa_secret(&link);
                    link.clear();
                }
                let note = note_col
                    .and_then(|idx| row.get(idx))
                    .map(|s| s.trim())
                    .unwrap_or("");
                let stored_url = if looks_like_url(raw_url) { raw_url } else { "" };
                (
                    site_pick.to_string(),
                    stored_url.to_string(),
                    u_str.to_string(),
                    p_str.to_string(),
                    sec.to_string(),
                    link.to_string(),
                    note.to_string(),
                )
            } else {
                // Headerless flexible row parsing: seamlessly handles mixed 2/3/4/5-column rows
                // such as `email----pass----2FA----https://otp.example.test/v1/code?token=...` mixed with
                // `email----pass----2FA` (without OTP URL).
                let min_cols = if explicit_site { 3 } else { 2 };
                if row.len() < min_cols {
                    if row.len() == 1 && row[0].trim().is_empty() {
                        continue;
                    }
                    return Err(CoreError::Other("列数不符合账号/密码格式，请核对分隔符".into()));
                }
                let (site_c, u_idx) = if explicit_site {
                    (row[0].trim().to_string(), 1usize)
                } else {
                    (String::new(), 0usize)
                };
                let p_idx = u_idx + 1;
                let u_str = row[u_idx].trim();
                let p_str = row[p_idx].as_str();
                if u_str.is_empty() || p_str.is_empty() {
                    return Err(CoreError::Other("存在空账号或空密码行".into()));
                }
                let mut sec = String::new();
                let mut link = String::new();
                let mut note = String::new();

                if let Some(c2) = row.get(p_idx + 1).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if clip_store::auth_preview::parse_totp_url(c2).is_some() {
                        sec = normalize_2fa_secret(c2);
                    } else if !explicit_site && looks_like_url(c2) {
                        link = c2.to_string();
                    } else {
                        if layout == ImportLayout::Auto
                            && matches!(sep.as_str(), "-" | " " | ":")
                            && !looks_like_2fa_secret(c2)
                        {
                            return Err(CoreError::Other(
                                "第 3 列不像 2FA 密钥（密码可能含分隔符），请用双引号包裹或手动指定分隔符"
                                    .into(),
                            ));
                        }
                        sec = normalize_2fa_secret(c2);
                    }
                }
                if let Some(c3) = row.get(p_idx + 2).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if sec.is_empty() && clip_store::auth_preview::parse_totp_url(c3).is_some() {
                        sec = normalize_2fa_secret(c3);
                    } else if looks_like_url(c3) || link.is_empty() {
                        link = c3.to_string();
                    } else {
                        note = c3.to_string();
                    }
                }
                if let Some(c4) = row.get(p_idx + 3).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if note.is_empty() {
                        note = c4.to_string();
                    }
                }
                let stored_url = if looks_like_url(&site_c) {
                    site_c.clone()
                } else {
                    String::new()
                };
                (
                    site_c,
                    stored_url,
                    u_str.to_string(),
                    p_str.to_string(),
                    sec,
                    link,
                    note,
                )
            };

        let inferred_provider = infer_provider_hint(&site_raw, &url_raw, &extra_link_val);
        let resolved_site = if !site_raw.trim().is_empty() {
            normalize_site(&site_raw)
        } else if !default_site.trim().is_empty() {
            normalize_site(default_site)
        } else if !inferred_provider.is_empty() {
            inferred_provider.clone()
        } else {
            "未分类".into()
        };

        let alias = if !inferred_provider.is_empty() {
            user_val.split('@').next().unwrap_or(&user_val).to_string()
        } else {
            String::new()
        };

        let category = infer_category(
            &resolved_site,
            &url_raw,
            &user_val,
            &inferred_provider,
            &extra_link_val,
        );

        let entry = AccountEntry::with_details(
            resolved_site,
            user_val,
            pass_val,
            second_val,
            inferred_provider,
            alias,
            category,
            url_raw,
            extra_link_val,
            note_val,
        );
        if entry.user.len() > 320
            || entry.site.len() > 255
            || entry.password.len() > 8192
            || entry.second.len() > 4096
            || entry.extra_link.len() > 4096
        {
            return Err(CoreError::Other("单条字段超长".into()));
        }
        if result.len() >= 5000 {
            return Err(CoreError::Other("单次最多导入 5000 条记录".into()));
        }
        result.push(entry);
    }

    if result.is_empty() {
        return Err(CoreError::Other("未识别到可导入的账号记录".into()));
    }

    // For headerless paste batches with no explicit default site, let sibling rows without
    // an OTP link inherit the dominant inferred provider/site (e.g. a 3-col Codex row mixed
    // alongside 4-col Codex rows that carry `/v1/code` or `/gpt/otp` links).
    if !has_header && default_site.trim().is_empty() {
        if let Some(batch_provider) = result
            .iter()
            .find(|e| !e.provider.is_empty())
            .map(|e| e.provider.clone())
        {
            for e in &mut result {
                if e.site == "未分类" && e.provider.is_empty() {
                    e.site = batch_provider.clone();
                    e.provider = batch_provider.clone();
                    if e.alias.is_empty() {
                        e.alias = e.user.split('@').next().unwrap_or(&e.user).to_string();
                    }
                    e.category = infer_category(&e.site, &e.url, &e.user, &e.provider, &e.extra_link);
                }
            }
        }
    }

    // Build sorted category summary counts
    let mut cat_counts: Vec<(String, usize)> = Vec::new();
    for &cat in ACCOUNT_CATEGORIES {
        let count = result.iter().filter(|e| e.category == cat).count();
        if count > 0 {
            cat_counts.push((cat.to_string(), count));
        }
    }
    for e in &result {
        if !cat_counts.iter().any(|(c, _)| c == &e.category) {
            let count = result.iter().filter(|x| x.category == e.category).count();
            cat_counts.push((e.category.clone(), count));
        }
    }

    Ok(ImportReport {
        entries: result,
        separator: sep,
        skipped_empty_password,
        skipped_invalid_rows,
        category_counts: cat_counts,
    })
}

// ============================================================================
// Targeted Edge / Chrome CSV Agent Credential Matcher
// ============================================================================

pub struct AgentBrowserMatch {
    pub entry: AccountEntry,
    pub source_domain: String,
}

impl Drop for AgentBrowserMatch {
    fn drop(&mut self) {
        scrub_string(&mut self.entry.password);
    }
}

#[derive(Default)]
pub struct AgentBrowserSyncReport {
    pub matches: Vec<AgentBrowserMatch>,
    pub total_rows: usize,
    pub skipped_empty: usize,
    pub conflicting_accounts: usize,
}

// Accept only a user-selected export. Do not keep the CSV in the popup or log its contents.
pub fn load_agent_browser_csv(
    path: &Path,
    targets: &[(String, String)],
) -> Result<AgentBrowserSyncReport> {
    use std::io::Read;
    const LIMIT: u64 = 8 * 1024 * 1024;
    if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("csv")) {
        return Err(CoreError::Other("请选择浏览器导出的 .csv 文件".into()));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    let result = file.take(LIMIT + 1).read_to_end(&mut bytes);
    let decoded = match result {
        Err(e) => Err(e.into()),
        Ok(n) if n as u64 > LIMIT => Err(CoreError::Other("CSV 文件超过 8 MiB".into())),
        Ok(_) => decode_text_bytes(&bytes),
    };
    scrub_bytes(&mut bytes);
    let mut text = decoded?;
    let report = match_browser_csv_for_agents(&text, targets);
    scrub_string(&mut text);
    report
}

fn browser_login_origin(raw: &str) -> Option<(&'static str, String)> {
    let url = url::Url::parse(raw).ok()?;
    if url.scheme() != "https" || url.port().is_some()
        || !url.username().is_empty() || url.password().is_some()
    {
        return None;
    }
    let host = url.domain()?;
    let provider = match host {
        "accounts.google.com" | "antigravity.google" => "Antigravity",
        "auth.openai.com" | "auth0.openai.com" | "openai.com" | "chat.openai.com"
        | "chatgpt.com" | "www.chatgpt.com" => "Codex",
        _ => return None,
    };
    Some((provider, host.to_owned()))
}

/// Only consider complete email addresses already present on the corresponding quota panel.
/// A conflicting export is ambiguous even if one row happens to appear first.
pub fn match_browser_csv_for_agents(
    raw_csv: &str,
    known_targets: &[(String, String)],
) -> Result<AgentBrowserSyncReport> {
    use std::collections::HashMap;
    let mut targets = HashMap::new();
    for (provider, user) in known_targets {
        let user = user.trim();
        if looks_like_email(user) && !user.contains(char::is_whitespace) {
            targets.insert((provider.to_ascii_lowercase(), user.to_ascii_lowercase()), user);
        }
    }

    let mut parsed = parse_import_detailed(raw_csv, None, "", true, ImportLayout::Auto)?;
    let mut report = AgentBrowserSyncReport {
        total_rows: parsed.entries.len() + parsed.skipped_empty_password,
        skipped_empty: parsed.skipped_empty_password,
        ..Default::default()
    };
    let mut matches = std::collections::BTreeMap::new();
    for row in &mut parsed.entries {
        let origin = browser_login_origin(&row.url);
        scrub_string(&mut row.url);
        scrub_string(&mut row.second);
        scrub_string(&mut row.extra_link);
        scrub_string(&mut row.note);
        let Some((provider, host)) = origin else {
            scrub_string(&mut row.password);
            continue;
        };
        let key = (provider.to_ascii_lowercase(), row.user.to_ascii_lowercase());
        let Some(&user) = targets.get(&key) else {
            scrub_string(&mut row.password);
            continue;
        };
        let entry = AccountEntry::with_details(
            provider.into(), user.into(), std::mem::take(&mut row.password), String::new(),
            provider.into(), user.split('@').next().unwrap_or_default().into(),
            "AI 开发".into(), format!("https://{host}/"), String::new(), String::new(),
        );
        let candidate = AgentBrowserMatch { entry, source_domain: host };
        matches.entry(key)
            .and_modify(|slot: &mut Option<AgentBrowserMatch>| {
                if slot.as_ref().is_some_and(|prev| prev.entry.password != candidate.entry.password) {
                    *slot = None;
                    report.conflicting_accounts += 1;
                }
            })
            .or_insert(Some(candidate));
    }
    report.matches = matches.into_values().flatten().collect();
    Ok(report)
}

pub fn merge_accounts(
    existing: &[AccountEntry],
    incoming: Vec<AccountEntry>,
) -> (Vec<AccountEntry>, usize) {
    let mut next = existing.to_vec();
    let mut keys: HashSet<String> = existing
        .iter()
        .map(|e| format!("{}\0{}", e.site.to_ascii_lowercase(), e.user.to_ascii_lowercase()))
        .collect();
    let mut added = 0usize;
    for e in incoming {
        let key = format!("{}\0{}", e.site.to_ascii_lowercase(), e.user.to_ascii_lowercase());
        if keys.insert(key) {
            next.push(e);
            added += 1;
        }
    }
    (next, added)
}

// ============================================================================
// Data-Only Quota Plugin Reader (`accounts/quota/*.quota.json`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct QuotaUsage {
    pub provider: String,
    pub alias: String,
    pub remaining: i32,
    pub updated: String,
    pub window: String,
    pub reset: String,
}

#[derive(Deserialize)]
struct QuotaFileJson {
    provider: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    accounts: Vec<QuotaRowJson>,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct QuotaRowJson {
    alias: String,
    remaining: i32,
    updated: String,
    #[serde(default)]
    window: String,
    #[serde(default)]
    reset: String,
}

pub fn read_quota_plugins(quota_dir: &Path) -> (Vec<QuotaUsage>, usize) {
    let _ = fs::create_dir_all(quota_dir);
    let mut rows = Vec::new();
    let mut invalid = 0usize;
    let Ok(entries) = fs::read_dir(quota_dir) else {
        return (rows, invalid);
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".quota.json"))
        {
            continue;
        }
        count += 1;
        if count > 64 {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            invalid += 1;
            continue;
        };
        if meta.file_type().is_symlink() || meta.len() > 262_144 {
            invalid += 1;
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            invalid += 1;
            continue;
        };
        let Ok(file) = serde_json::from_str::<QuotaFileJson>(&raw) else {
            invalid += 1;
            continue;
        };
        let provider = file.provider.trim();
        if provider.is_empty() || provider.len() > 48 {
            invalid += 1;
            continue;
        }
        if !file.enabled {
            continue;
        }
        let mut ok_file = true;
        let mut parsed_rows = Vec::new();
        for r in file.accounts {
            if r.remaining < 0
                || r.remaining > 100
                || r.alias.trim().is_empty()
                || r.alias.len() > 64
            {
                ok_file = false;
                break;
            }
            parsed_rows.push(QuotaUsage {
                provider: provider.to_string(),
                alias: r.alias.trim().to_string(),
                remaining: r.remaining,
                updated: r.updated,
                window: r.window,
                reset: r.reset,
            });
        }
        if ok_file {
            rows.extend(parsed_rows);
        } else {
            invalid += 1;
        }
    }
    (rows, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn rfc6238_totp_test_vectors_and_otpauth_uri() {
        // RFC 6238 SHA-1 test vector: ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let t = compute_totp(b32, 59).unwrap();
        assert_eq!(t.code, "287082");
        assert_eq!(t.remaining_secs, 1);

        let uri = "otpauth://totp/GitHub:demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30";
        let t8 = compute_totp(uri, 59).unwrap();
        assert_eq!(t8.code, "94287082");

        // Spaces & lowercase Base32 secret
        let spaced = compute_totp("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap();
        assert_eq!(spaced.code, "287082");
    }

    #[test]
    fn dpapi_auto_unlock_and_optional_master_password_roundtrip() {
        let dir = tempdir().unwrap();
        let mut vault = AccountsVault::new(dir.path()).unwrap();
        assert!(!vault.requires_password());
        vault.auto_open().unwrap();
        assert!(!vault.uses_password());
        let sample = vec![AccountEntry::new(
            "github.com".into(),
            "alice@example.com".into(),
            "s3cr3t-pass".into(),
            "JBSWY3DPEHPK3PXP".into(),
            "Codex".into(),
            "work".into(),
        )];
        vault.save(sample).unwrap();

        // Disk file contains no plaintext password or 2FA secret
        let raw = fs::read(dir.path().join("accounts.v1")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("s3cr3t-pass"));
        assert!(!text.contains("JBSWY3DPEHPK3PXP"));

        // Reopen with zero password
        let mut v2 = AccountsVault::new(dir.path()).unwrap();
        assert!(!v2.requires_password());
        v2.auto_open().unwrap();
        assert_eq!(v2.items.len(), 1);
        assert_eq!(v2.items[0].password, "s3cr3t-pass");

        // Enable optional master password (4+ chars)
        v2.enable_master_password("pin1234").unwrap();
        assert!(v2.uses_password());
        drop(v2);

        let mut v3 = AccountsVault::new(dir.path()).unwrap();
        assert!(v3.requires_password());
        assert!(v3.unlock_with_password("wrong").is_err());
        v3.unlock_with_password("pin1234").unwrap();
        assert_eq!(v3.items.len(), 1);
        assert_eq!(v3.items[0].second, "JBSWY3DPEHPK3PXP");

        // Switch back to auto-unlock
        v3.disable_master_password().unwrap();
        drop(v3);

        let mut v4 = AccountsVault::new(dir.path()).unwrap();
        assert!(!v4.requires_password());
        v4.auto_open().unwrap();
        assert_eq!(v4.items[0].user, "alice@example.com");
    }

    #[test]
    fn flexible_paste_and_browser_csv_import_and_dedup() {
        let (rows, sep) = parse_import(
            "alice-\"p-ss\"-JBSWY3DPEHPK3PXP",
            None,
            "https://github.com/login",
            false,
            ImportLayout::Auto,
        )
        .unwrap();
        assert_eq!(sep, "-");
        assert_eq!(rows[0].site, "github.com");
        assert_eq!(rows[0].password, "p-ss");
        assert_eq!(rows[0].second, "JBSWY3DPEHPK3PXP");

        let (csv, _) = parse_import(
            "\u{FEFF}name,url,username,password,note\r\nDemo,https://example.org/login,bob,\"a,b\"\"c\",\"x\ny\"\r\n",
            None,
            "",
            true,
            ImportLayout::Auto,
        )
        .unwrap();
        assert_eq!(csv.len(), 1);
        assert_eq!(csv[0].site, "example.org");
        assert_eq!(csv[0].password, "a,b\"c");

        let (merged, added) = merge_accounts(&csv, csv.clone());
        assert_eq!(added, 0);
        assert_eq!(merged.len(), 1);
    }

    #[test]
    fn mixed_four_dash_3col_and_4col_with_otp_link_and_blank_lines() {
        let sample = "\
alpha.user@example.test----DemoPass#01----JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP----https://otp.example.test/v1/code?token=demo_tok_1234567890\n\
\n\
beta.user@example.test----DemoPass#02----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n\
\n\
gamma.user@example.test----DemoPass#03----MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK----https://otp.example.test/api/v1/gpt/otp?token=demo_otp_987654\n";

        let report = parse_import_detailed(sample, None, "Codex", false, ImportLayout::Auto).unwrap();
        assert_eq!(report.separator, "----");
        assert_eq!(report.entries.len(), 3);

        assert_eq!(report.entries[0].site, "Codex");
        assert_eq!(report.entries[0].user, "alpha.user@example.test");
        assert_eq!(report.entries[0].password, "DemoPass#01");
        assert_eq!(report.entries[0].second, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");
        assert!(report.entries[0].extra_link.starts_with("https://otp.example.test/v1/code?token="));
        assert_eq!(report.entries[0].category, "AI 开发");
        assert_eq!(report.entries[0].provider, "Codex");
        assert!(report.entries[0].masked_extra_link().contains("demo…7890"));

        // 3-column row (no OTP link) seamlessly coexists with 4-column rows
        assert_eq!(report.entries[1].user, "beta.user@example.test");
        assert_eq!(report.entries[1].password, "DemoPass#02");
        assert_eq!(report.entries[1].second, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert!(report.entries[1].extra_link.is_empty());
        assert_eq!(report.entries[1].category, "AI 开发");

        // Auto-infer Codex site even when default_site is blank
        let auto_site = parse_import_detailed(sample, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!(auto_site.entries[0].site, "Codex");
        assert_eq!(auto_site.entries[2].site, "Codex");
    }

    #[test]
    fn browser_csv_skips_passkeys_handles_utf16_and_smart_categorizes() {
        let csv_text = "名称,网址,用户名,密码,备注\r\n\
OpenAI,https://auth.openai.com/login,dev@example.com,pw1,codex\r\n\
GitHub,https://www.github.com/login,octocat,pw2,\r\n\
PasskeyOnly,https://passkey.example.com,me,,no password row\r\n\
AndroidChat,android://hash123@com.openai.chatgpt/,me@example.com,pw3,\r\n\
OKX,https://www.okx.com/login,trader,pw4,\r\n\
Bili,https://passport.bilibili.com/login,up,pw5,\r\n";

        // Encode as UTF-16 LE with BOM
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for unit in csv_text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        let decoded = decode_text_bytes(&utf16).unwrap();
        let report = parse_import_detailed(&decoded, None, "", true, ImportLayout::Auto).unwrap();
        assert_eq!(report.skipped_empty_password, 1);
        assert_eq!(report.entries.len(), 5);
        assert_eq!(report.entries[0].site, "openai.com");
        assert_eq!(report.entries[0].category, "AI 开发");
        assert_eq!(report.entries[1].site, "github.com");
        assert_eq!(report.entries[1].category, "开发与云");
        assert_eq!(report.entries[2].site, "chatgpt.com");
        assert_eq!(report.entries[2].category, "AI 开发");
        assert_eq!(report.entries[3].site, "okx.com");
        assert_eq!(report.entries[3].category, "金融与交易");
        assert_eq!(report.entries[4].site, "bilibili.com");
        assert_eq!(report.entries[4].category, "社交与社区");
    }

    #[test]
    fn browser_csv_requires_known_email_and_matching_https_host() {
        let targets = vec![
            ("Antigravity".into(), "ava@example.org".into()),
            ("Codex".into(), "bob@example.org".into()),
            ("Codex".into(), "BOB@example.org".into()),
        ];
        let csv = "name,url,username,password,note\r\n\
Google,https://accounts.google.com/signin?continue=foo,AVA@example.org,\" part,one \",private\r\n\
OpenAI,https://auth.openai.com/,bob@example.org,demo,\r\n\
OpenAI,https://chatgpt.com/,bob@example.org,demo,\r\n\
Passkey,https://accounts.google.com/,ava@example.org,,\r\n\
Claude,https://claude.ai/,bob@example.org,skip,\r\n";
        let report = match_browser_csv_for_agents(csv, &targets).unwrap();
        assert_eq!(report.total_rows, 5);
        assert_eq!(report.skipped_empty, 1);
        assert_eq!(report.matches.len(), 2);
        let first = &report.matches[0].entry;
        assert_eq!(first.site, "Antigravity");
        assert_eq!(first.user, "ava@example.org");
        assert_eq!(first.password, " part,one ");
        assert!(first.note.is_empty());
        assert_eq!(first.url, "https://accounts.google.com/");
        assert_eq!(report.matches[1].entry.site, "Codex");
        assert_eq!(report.matches[1].entry.password, "demo");
        let bad = "name,url,username,password\n\
Google,https://accounts.google.com/,ava,no\n\
Google,https://accounts.google.com.example.org/,ava@example.org,no\n\
Google,https://example.org/?site=accounts.google.com,ava@example.org,no\n\
Google,https://accounts.google.com/,bob@example.org,no\n\
OpenAI,https://auth.openai.com/,unknown@example.org,no\n\
OpenAI,http://auth.openai.com/,bob@example.org,no\n\
OpenAI,https://auth.openai.com@example.org/,bob@example.org,no\n\
auth.openai.com,,bob@example.org,no\n";
        assert!(match_browser_csv_for_agents(bad, &targets).unwrap().matches.is_empty());
    }

    #[test]
    fn browser_csv_conflicts_stay_excluded_and_file_limits_apply() {
        let targets = vec![("Codex".into(), "bob@example.org".into())];
        let csv = "url,username,password\n\
https://auth.openai.com/,bob@example.org,one\n\
https://chatgpt.com/,bob@example.org,two\n\
https://auth.openai.com/,bob@example.org,one\n";
        let dir = tempdir().unwrap();
        let file = dir.path().join("export.CSV");
        fs::write(&file, csv).unwrap();
        let report = load_agent_browser_csv(&file, &targets).unwrap();
        assert!(report.matches.is_empty());
        assert_eq!(report.conflicting_accounts, 1);
        assert_eq!(fs::read_to_string(&file).unwrap(), csv);
        fs::write(&file, "not,a,header").unwrap();
        assert!(load_agent_browser_csv(&file, &targets).is_err());
        fs::write(&file, [0xff, 0xfe, 1]).unwrap();
        assert!(load_agent_browser_csv(&file, &targets).is_err());
        fs::File::create(&file).unwrap().set_len(8 * 1024 * 1024 + 1).unwrap();
        assert!(load_agent_browser_csv(&file, &targets).is_err());
    }

    #[test]
    fn browser_export_roundtrips_only_matched_rows_in_a_temporary_vault() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("demo.csv");
        let csv = "\u{feff}名称,网址,用户名,密码,备注\r\n\
            Demo,https://auth.openai.com/,demo@example.org,\"test,only\",\"two\nlines\"\r\n\
            Other,https://example.org/,demo@example.org,ignored,\r\n";
        fs::write(&path, csv).unwrap();
        let report = load_agent_browser_csv(&path, &[("Codex".into(), "demo@example.org".into())]).unwrap();
        let mut vault = AccountsVault::new(dir.path()).unwrap();
        vault.auto_open().unwrap();
        let (merged, added) = merge_accounts(&vault.items, report.matches.iter().map(|m| m.entry.clone()).collect());
        assert_eq!(added, 1);
        vault.save(merged).unwrap();
        drop(vault);
        let mut reopened = AccountsVault::new(dir.path()).unwrap();
        reopened.auto_open().unwrap();
        assert_eq!(reopened.items.len(), 1);
        assert_eq!(reopened.items[0].password, "test,only");
        assert!(reopened.items[0].note.is_empty());
        assert_eq!(fs::read_to_string(path).unwrap(), csv);
    }

    #[test]
    fn quota_plugin_reader_validates_and_filters() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("codex.quota.json"),
            r#"{"provider":"Codex","accounts":[{"alias":"work","remaining":68,"updated":"2026-12-13T08:00:00+08:00","window":"5h"}]}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("off.quota.json"),
            r#"{"provider":"Off","enabled":false}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("bad.quota.json"),
            r#"{"provider":"Bad","accounts":[{"alias":"x","remaining":500,"updated":"2026-12-13"}]}"#,
        )
        .unwrap();
        let (rows, invalid) = read_quota_plugins(dir.path());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].provider, "Codex");
        assert_eq!(rows[0].remaining, 68);
        assert_eq!(invalid, 1);
    }

    #[test]
    fn imports_and_computes_url_wrapped_totp_links() {
        let raw_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let url_totp = format!("https://2fa.live/tok/{raw_b32}");

        // 1. Live TOTP computation matches raw RFC 6238 vector byte-for-byte.
        let expected = compute_totp(raw_b32, 59).unwrap();
        let actual = compute_totp(&url_totp, 59).unwrap();
        assert_eq!(actual.code, expected.code);
        assert_eq!(actual.remaining_secs, expected.remaining_secs);

        // 2. 3-column email (with hyphen) + symbol-heavy password + 2fa.live URL.
        let line_3col = format!(
            "demo-hyphen@example.test----Demo%!%Symbol#Pass----{url_totp}"
        );
        let rep = parse_import_detailed(&line_3col, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!(rep.entries.len(), 1);
        let entry = &rep.entries[0];
        assert_eq!(entry.user, "demo-hyphen@example.test");
        assert_eq!(entry.password, "Demo%!%Symbol#Pass");
        assert_eq!(entry.second, raw_b32);
        assert!(entry.extra_link.is_empty());

        // 3. 4-column with 2fa.live + trailing inbox OTP link stays distinct from extra_link.
        let line_4col = format!(
            "second-demo@example.test----Pass#99----{url_totp}----https://otp.example.test/v1/code?token=demo_tok_123456"
        );
        let rep4 =
            parse_import_detailed(&line_4col, None, "Codex", false, ImportLayout::Auto).unwrap();
        assert_eq!(rep4.entries.len(), 1);
        let e4 = &rep4.entries[0];
        assert_eq!(e4.second, raw_b32);
        assert_eq!(
            e4.extra_link,
            "https://otp.example.test/v1/code?token=demo_tok_123456"
        );

        // 4. 4-column site-first format ending with 2fa.live TOTP link.
        let line_site = format!(
            "Codex----third-demo@example.test----Pass#88----https://2fa.live/tok/jbswy3dpehpk3pxp/"
        );
        let rep_site =
            parse_import_detailed(&line_site, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!(rep_site.entries.len(), 1);
        assert_eq!(rep_site.entries[0].site, "Codex");
        assert_eq!(rep_site.entries[0].user, "third-demo@example.test");
        assert_eq!(rep_site.entries[0].second, "JBSWY3DPEHPK3PXP");
        assert!(rep_site.entries[0].extra_link.is_empty());

        // 5. Headered CSV with 2fa.live inside extra_link column promotes cleanly.
        let csv = format!(
            "email,password,extra_link\ncsv-demo@example.test,Csv#Pass,{url_totp}"
        );
        let rep_csv = parse_import_detailed(&csv, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!(rep_csv.entries.len(), 1);
        assert_eq!(rep_csv.entries[0].second, raw_b32);
        assert!(rep_csv.entries[0].extra_link.is_empty());

        // 6. Legacy vault entries previously imported with URL in extra_link normalize cleanly.
        let mut legacy = vec![AccountEntry {
            id: "legacy-1".into(),
            site: "Codex".into(),
            user: "legacy@example.test".into(),
            password: "LegacyPass".into(),
            second: String::new(),
            provider: "Codex".into(),
            alias: String::new(),
            category: "AI 开发".into(),
            url: String::new(),
            extra_link: url_totp,
            note: String::new(),
        }];
        assert!(normalize_legacy_entries(&mut legacy));
        assert_eq!(legacy[0].second, raw_b32);
        assert!(legacy[0].extra_link.is_empty());
    }
}
