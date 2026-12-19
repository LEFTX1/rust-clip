//! Native Rust local account vault, RFC 6238 TOTP generator, batch importer & quota reader.
//! Default mode uses Windows DPAPI (`RCD1`); optional Master Password layers PBKDF2-HMAC-SHA256
//! (600,000 rounds, `RCP2`) atop DPAPI. UI loads lazily and scrubs secrets on drop.

use crate::engine::{CoreError, Result};
use clip_store::auth_preview::{TotpHashAlgo, parse_totp_url};
use clip_win32::crypto::{dpapi_protect, dpapi_unprotect, fill_random};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{SystemTime, UNIX_EPOCH};

const MAGIC_DPAPI: &[u8; 4] = b"RCD1";
const MAGIC_PASS: &[u8; 4] = b"RCP2";
const DPAPI_ENTROPY: &[u8] = b"RustClip-Accounts-DPAPI-v1";
const PBKDF2_ITERS: u32 = 600_000;
const MAX_VAULT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PLAIN_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    #[serde(default = "new_entry_id", alias = "Id")] pub id: String,
    #[serde(default, alias = "Site")] pub site: String,
    #[serde(default, alias = "User")] pub user: String,
    #[serde(default, alias = "Password")] pub password: String,
    #[serde(default, alias = "Second")] pub second: String,
    #[serde(default, alias = "Provider")] pub provider: String,
    #[serde(default, alias = "Alias")] pub alias: String,
    #[serde(default, alias = "Category")] pub category: String,
    #[serde(default, alias = "Url")] pub url: String,
    #[serde(default, alias = "ExtraLink", alias = "OtpUrl")] pub extra_link: String,
    #[serde(default, alias = "Note")] pub note: String,
}

pub const ACCOUNT_CATEGORIES: &[&str] = &[
    "AI 开发", "开发与云", "邮箱账号", "社交与社区", "金融与交易", "办公与网盘", "购物与娱乐", "其他",
];

fn new_entry_id() -> String {
    let mut b = [0u8; 16];
    let _ = fill_random(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn err(msg: impl Into<String>) -> CoreError { CoreError::Other(msg.into()) }

impl AccountEntry {
    pub fn new(site: String, user: String, password: String, second: String, provider: String, alias: String) -> Self {
        let category = infer_category(&site, "", &user, &provider, "");
        Self { id: new_entry_id(), site, user, password, second, provider, alias, category, url: String::new(), extra_link: String::new(), note: String::new() }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_details(
        site: String, user: String, password: String, second: String, provider: String,
        alias: String, category: String, url: String, extra_link: String, note: String,
    ) -> Self {
        let category = if category.trim().is_empty() { infer_category(&site, &url, &user, &provider, &extra_link) } else { category.trim().into() };
        Self { id: new_entry_id(), site, user, password, second, provider, alias, category, url, extra_link, note }
    }

    pub fn effective_category(&self) -> String {
        if !self.category.trim().is_empty() { self.category.trim().into() }
        else { infer_category(&self.site, &self.url, &self.user, &self.provider, &self.extra_link) }
    }

    pub fn display_key(&self) -> String { format!("{} · {}", self.site, self.user) }

    pub fn masked_user(&self) -> String {
        let c: Vec<char> = self.user.chars().collect();
        match c.len() {
            0 => "•••".into(),
            1..=5 => format!("{}•••", c[0]),
            n => format!("{}•••{}", c[0], c[n - 2..].iter().collect::<String>()),
        }
    }

    /// Mask sensitive query tokens in `extra_link` while keeping host compact and readable.
    pub fn masked_extra_link(&self) -> String {
        let raw = self.extra_link.trim();
        if raw.is_empty() { return String::new(); }
        let rest = raw.strip_prefix("https://").or_else(|| raw.strip_prefix("http://")).unwrap_or(raw);
        let (base, query) = rest.split_once('?').map_or((rest, None), |(b, q)| (b, Some(q)));
        let host = base.split('/').next().unwrap_or(base);
        if let Some((_, val)) = query.and_then(|q| q.split('&').find_map(|p| p.split_once('='))) {
            let c: Vec<char> = val.chars().collect();
            let masked = if c.len() > 8 {
                format!("{}…{}", c[..4].iter().collect::<String>(), c[c.len() - 4..].iter().collect::<String>())
            } else { "••••".into() };
            return format!("{host} · {masked}");
        }
        if base.chars().count() > 28 { format!("{}…", base.chars().take(26).collect::<String>()) } else { base.into() }
    }
}

/// Live RFC 6238 TOTP code with remaining seconds in the current window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode { pub code: String, pub remaining_secs: u64, pub period: u64 }

impl TotpCode {
    pub fn formatted(&self) -> String {
        match self.code.len() {
            6 => format!("{} {}", &self.code[..3], &self.code[3..]),
            8 => format!("{} {}", &self.code[..4], &self.code[4..]),
            _ => self.code.clone(),
        }
    }
}

/// Encrypted local account vault supporting DPAPI auto-unlock and optional master password.
pub struct AccountsVault {
    path: PathBuf,
    key: Option<Vec<u8>>,
    salt: Option<Vec<u8>>,
    use_password: bool,
    pub items: Vec<AccountEntry>,
}

impl Drop for AccountsVault {
    fn drop(&mut self) {
        self.clear_key();
        for it in &mut self.items {
            for s in [&mut it.password, &mut it.second, &mut it.extra_link, &mut it.note] { scrub_string(s); }
        }
        self.items.clear();
    }
}

impl AccountsVault {
    pub fn open_dir(data_dir: &Path) -> PathBuf { data_dir.join("accounts") }
    pub fn quota_dir(data_dir: &Path) -> PathBuf { Self::open_dir(data_dir).join("quota") }
    pub fn exists(&self) -> bool { self.path.exists() }
    pub fn uses_password(&self) -> bool { self.use_password }

    pub fn new(accounts_dir: &Path) -> Result<Self> {
        fs::create_dir_all(accounts_dir)?;
        Ok(Self { path: accounts_dir.join("accounts.v1"), key: None, salt: None, use_password: false, items: Vec::new() })
    }

    pub fn requires_password(&self) -> bool {
        self.exists() && fs::read(&self.path).map_or(true, |b| b.len() < 4 || &b[..4] != MAGIC_DPAPI)
    }

    fn read_checked(&self) -> Result<Vec<u8>> {
        if fs::metadata(&self.path)?.len() > MAX_VAULT_BYTES { return Err(err("账号库文件超出大小上限")); }
        Ok(fs::read(&self.path)?)
    }

    fn decode_entries(mut plain: Vec<u8>, bad_msg: &str) -> Result<Vec<AccountEntry>> {
        let parsed: std::result::Result<Vec<AccountEntry>, _> = serde_json::from_slice(&plain);
        scrub_bytes(&mut plain);
        let mut items = parsed.map_err(|_| err(bad_msg))?;
        normalize_legacy_entries(&mut items);
        Ok(items)
    }

    /// Default zero-prompt open using Windows DPAPI tied to the current Windows user login.
    pub fn auto_open(&mut self) -> Result<()> {
        self.clear_key();
        self.use_password = false;
        if !self.exists() {
            self.items.clear();
            return self.save(Vec::new());
        }
        let data = self.read_checked()?;
        if data.len() <= 4 || &data[..4] != MAGIC_DPAPI { return Err(err("当前账号库已开启主密码保护")); }
        self.items = Self::decode_entries(dpapi_unprotect(&data[4..], Some(DPAPI_ENTROPY))?, "账号库数据格式无效")?;
        Ok(())
    }

    /// Unlock a master-password-protected vault (`RCP2` or legacy raw-salt format).
    pub fn unlock_with_password(&mut self, master: &str) -> Result<()> {
        if !self.exists() { return Err(err("账号库不存在")); }
        let data = self.read_checked()?;
        let (salt, off) = if data.len() >= 29 && &data[..4] == MAGIC_PASS { (data[4..28].to_vec(), 28) }
            else if data.len() >= 25 && &data[..4] != MAGIC_DPAPI { (data[..24].to_vec(), 24) }
            else { return Err(err("账号库格式不匹配")); };
        let key = pbkdf2_hmac_sha256(master.as_bytes(), &salt, PBKDF2_ITERS, 32);
        let plain = dpapi_unprotect(&data[off..], Some(&key)).map_err(|_| err("主密码错误或当前 Windows 用户无权解密"))?;
        let items = Self::decode_entries(plain, "账号库内容损坏")?;
        self.clear_key();
        (self.key, self.salt, self.use_password, self.items) = (Some(key), Some(salt), true, items);
        Ok(())
    }

    fn rotate_mode(&mut self, next: Option<(Vec<u8>, Vec<u8>)>) -> Result<()> {
        let (pk, ps, pu) = (self.key.take(), self.salt.take(), self.use_password);
        match next {
            Some((k, s)) => { self.key = Some(k); self.salt = Some(s); self.use_password = true; }
            None => self.use_password = false,
        }
        let snap = self.items.clone();
        match self.save(snap) {
            Ok(()) => { if let Some(mut old) = pk { scrub_bytes(&mut old); } Ok(()) }
            Err(e) => { self.clear_key(); (self.key, self.salt, self.use_password) = (pk, ps, pu); Err(e) }
        }
    }

    /// Enable or rotate optional master password (4+ chars) in-place with atomic write.
    pub fn enable_master_password(&mut self, master: &str) -> Result<()> {
        if master.trim().len() < 4 { return Err(err("主密码至少需要 4 个字符")); }
        let mut salt = vec![0u8; 24];
        fill_random(&mut salt)?;
        let key = pbkdf2_hmac_sha256(master.as_bytes(), &salt, PBKDF2_ITERS, 32);
        self.rotate_mode(Some((key, salt)))
    }

    /// Disable optional master password and re-encrypt under DPAPI auto-unlock atomically.
    pub fn disable_master_password(&mut self) -> Result<()> { self.rotate_mode(None) }

    /// Atomically encrypt and save `next` entries to disk.
    pub fn save(&mut self, next: Vec<AccountEntry>) -> Result<()> {
        let mut plain = serde_json::to_vec(&next).map_err(|e| err(format!("序列化失败: {e}")))?;
        if plain.len() > MAX_PLAIN_BYTES { scrub_bytes(&mut plain); return Err(err("账号库数据超过 24 MB 上限")); }
        let entropy = if self.use_password {
            match self.key.as_deref() { Some(k) => k, None => { scrub_bytes(&mut plain); return Err(err("账号库未解锁")); } }
        } else { DPAPI_ENTROPY };
        let cipher_res = dpapi_protect(&plain, Some(entropy));
        scrub_bytes(&mut plain);
        let cipher = cipher_res?;
        let tmp = self.path.with_extension(format!("tmp-{}", new_entry_id()));
        let res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
            if self.use_password { f.write_all(MAGIC_PASS)?; if let Some(s) = &self.salt { f.write_all(s)?; } }
            else { f.write_all(MAGIC_DPAPI)?; }
            f.write_all(&cipher)?;
            f.sync_all()
        })();
        if let Err(e) = res.and_then(|_| fs::rename(&tmp, &self.path)) {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        self.items = next;
        Ok(())
    }

    fn clear_key(&mut self) {
        if let Some(ref mut k) = self.key { scrub_bytes(k); }
        self.key = None;
        self.salt = None;
    }
}

fn scrub_bytes(buf: &mut [u8]) {
    for b in buf { unsafe { std::ptr::write_volatile(b, 0) }; }
    compiler_fence(Ordering::SeqCst);
}
fn scrub_string(s: &mut String) { unsafe { scrub_bytes(s.as_bytes_mut()) }; s.clear(); }

// ---- Pure-Rust RFC 6238 TOTP 2FA Generator ----

pub fn compute_totp_now(secret_or_uri: &str) -> Option<TotpCode> {
    compute_totp(secret_or_uri, SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TotpAlgo { Sha1, Sha256 }

/// Normalize raw Base32, `otpauth://` URI, or URL-wrapped TOTP link (`2fa.live/tok/<BASE32>`).
pub fn normalize_2fa_secret(raw: &str) -> String {
    let t = raw.trim();
    parse_totp_url(t).map_or_else(|| t.to_string(), |p| p.to_canonical_secret())
}

fn normalize_legacy_entries(entries: &mut [AccountEntry]) -> bool {
    let mut changed = false;
    for e in entries {
        if !e.second.trim().is_empty() {
            let norm = normalize_2fa_secret(&e.second);
            if norm != e.second { e.second = norm; changed = true; }
        }
        if e.second.trim().is_empty() && parse_totp_url(&e.extra_link).is_some() {
            e.second = normalize_2fa_secret(&e.extra_link);
            e.extra_link.clear();
            changed = true;
        }
    }
    changed
}

/// Computes an RFC 6238 TOTP code at the specified unix timestamp.
pub fn compute_totp(secret_or_uri: &str, unix_secs: u64) -> Option<TotpCode> {
    let t = secret_or_uri.trim();
    if t.is_empty() { return None; }
    let (mut secret, mut digits, mut period, mut algo) = (t.to_string(), 6u32, 30u64, TotpAlgo::Sha1);
    if let Some(p) = parse_totp_url(t) {
        (secret, digits, period) = (p.secret, p.digits, p.period);
        algo = match p.algorithm { TotpHashAlgo::Sha1 => TotpAlgo::Sha1, TotpHashAlgo::Sha256 => TotpAlgo::Sha256, TotpHashAlgo::Sha512 => return None };
    } else if t.len() >= 10 && t[..10].eq_ignore_ascii_case("otpauth://") {
        let mut found = None;
        for pair in t.split_once('?')?.1.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let val = percent_decode(v);
                match k.to_ascii_lowercase().as_str() {
                    "secret" => found = Some(val),
                    "digits" => if let Ok(d) = val.parse::<u32>() { if (6..=8).contains(&d) { digits = d; } },
                    "period" => if let Ok(p) = val.parse::<u64>() { if (1..=300).contains(&p) { period = p; } },
                    "algorithm" if val.eq_ignore_ascii_case("SHA256") => algo = TotpAlgo::Sha256,
                    "algorithm" if val.eq_ignore_ascii_case("SHA1") => algo = TotpAlgo::Sha1,
                    _ => {}
                }
            }
        }
        secret = found?;
    }
    let key = decode_base32(&secret)?;
    if key.len() < 8 { return None; }
    let counter = (unix_secs / period).to_be_bytes();
    let hash: Vec<u8> = match algo { TotpAlgo::Sha1 => hmac_sha1(&key, &counter).to_vec(), TotpAlgo::Sha256 => hmac_sha256(&key, &counter).to_vec() };
    let off = (hash[hash.len() - 1] & 0x0f) as usize;
    let bin = (((hash[off] & 0x7f) as u32) << 24) | ((hash[off + 1] as u32) << 16) | ((hash[off + 2] as u32) << 8) | (hash[off + 3] as u32);
    Some(TotpCode { code: format!("{:0w$}", bin % 10u32.pow(digits), w = digits as usize), remaining_secs: period - (unix_secs % period), period })
}

fn percent_decode(input: &str) -> String {
    let (b, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

fn decode_base32(input: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::with_capacity(input.len() * 5 / 8 + 1), 0u32, 0u32);
    for ch in input.chars() {
        if matches!(ch, ' ' | '-' | '=' | '\t' | '\r' | '\n') { continue; }
        let v = match ch { 'A'..='Z' => ch as u32 - 'A' as u32, 'a'..='z' => ch as u32 - 'a' as u32, '2'..='7' => ch as u32 - '2' as u32 + 26, _ => return None };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 { bits -= 8; out.push(((buf >> bits) & 0xff) as u8); }
    }
    (!out.is_empty()).then_some(out)
}

// ---- Minimal pure-Rust SHA-1 / SHA-256 / HMAC / PBKDF2 ----

fn hmac_pads(key: &[u8], digest_fn: impl FnOnce(&[u8]) -> Vec<u8>) -> ([u8; 64], [u8; 64]) {
    let mut blk = [0u8; 64];
    if key.len() > 64 { let d = digest_fn(key); blk[..d.len()].copy_from_slice(&d); } else { blk[..key.len()].copy_from_slice(key); }
    (blk.map(|x| x ^ 0x36), blk.map(|x| x ^ 0x5c))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let (mut h, bit_len, mut msg) = ([0x67452301u32, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], (data.len() as u64) * 8, data.to_vec());
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for c in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes(c[4 * i..4 * i + 4].try_into().unwrap()); }
        for i in 16..80 { w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1); }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            (a, b, c, d, e) = (t, a, b.rotate_left(30), c, d);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e]) { *hi = hi.wrapping_add(v); }
    }
    let mut out = [0u8; 20];
    for (i, w) in h.iter().enumerate() { out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes()); }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let (ipad, opad) = hmac_pads(key, |k| sha1(k).to_vec());
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let mut outer = [0u8; 84];
    outer[..64].copy_from_slice(&opad);
    outer[64..].copy_from_slice(&sha1(&inner));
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

fn sha256_compress(st: &mut [u32; 8], chunk: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 { w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap()); }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        (a, b, c, d, e, f, g, h) = (t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g);
    }
    for (si, v) in st.iter_mut().zip([a, b, c, d, e, f, g, h]) { *si = si.wrapping_add(v); }
}

#[derive(Clone)]
struct Sha256State { h: [u32; 8], buf: [u8; 64], buf_len: usize, total_len: u64 }

impl Sha256State {
    fn new() -> Self {
        Self { h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19], buf: [0; 64], buf_len: 0, total_len: 0 }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need { self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data); self.buf_len += data.len(); return; }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let blk = self.buf;
            sha256_compress(&mut self.h, &blk);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 { sha256_compress(&mut self.h, data[..64].try_into().unwrap()); data = &data[64..]; }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
    }
    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 { self.buf[self.buf_len..64].fill(0); let blk = self.buf; sha256_compress(&mut self.h, &blk); self.buf_len = 0; }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        sha256_compress(&mut self.h, &blk);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() { out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes()); }
        out
    }
}

fn sha256(data: &[u8]) -> [u8; 32] { let mut s = Sha256State::new(); s.update(data); s.finalize() }

struct HmacSha256Key { inner_base: Sha256State, outer_base: Sha256State }
impl HmacSha256Key {
    fn new(key: &[u8]) -> Self {
        let (ipad, opad) = hmac_pads(key, |k| sha256(k).to_vec());
        let (mut inner_base, mut outer_base) = (Sha256State::new(), Sha256State::new());
        inner_base.update(&ipad);
        outer_base.update(&opad);
        Self { inner_base, outer_base }
    }
    fn sign(&self, msg: &[u8]) -> [u8; 32] {
        let (mut inner, mut outer) = (self.inner_base.clone(), self.outer_base.clone());
        inner.update(msg);
        outer.update(&inner.finalize());
        outer.finalize()
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] { HmacSha256Key::new(key).sign(msg) }

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let hmac = HmacSha256Key::new(password);
    let blocks = dk_len.div_ceil(32);
    let mut out = Vec::with_capacity(blocks * 32);
    let mut sb = [salt, &[0u8; 4]].concat();
    let slen = sb.len();
    for idx in 1..=(blocks as u32) {
        sb[slen - 4..].copy_from_slice(&idx.to_be_bytes());
        let mut u = hmac.sign(&sb);
        let mut t = u;
        for _ in 1..iterations { u = hmac.sign(&u); for (ti, ui) in t.iter_mut().zip(u) { *ti ^= ui; } }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

// ---- Smart Auto-Categorization & Site Normalization ----

const CATEGORY_RULES: &[(&str, &[&str])] = &[
    ("AI 开发", &[
        "openai", "chatgpt", "codex", "claude", "anthropic", "gemini", "antigravity", "deepseek",
        "huggingface", "cursor", "windsurf", "perplexity", "poe.com", "midjourney", "runwayml",
        "x.ai", "grok", "groq", "mistral", "openrouter", "replicate", "siliconflow", "moonshot",
        "kimi", "zhipu", "bigmodel", "qwen", "tongyi", "ollama", "coze", "dify", "elevenlabs",
        "suno", "kling", "vidu", "heygen", "/gpt/otp", "/v1/code",
    ]),
    ("开发与云", &[
        "github", "gitlab", "gitee", "bitbucket", "cloudflare", "vercel", "netlify", "amazonaws",
        "aws.amazon", "azure", "cloud.google", "console.cloud", "aliyun", "alibabacloud",
        "tencent.com", "qcloud", "huaweicloud", "digitalocean", "supabase", "docker", "npmjs",
        "crates.io", "pypi", "jetbrains", "figma", "linear.app", "sentry.io", "postman",
        "tailscale", "oracle", "vultr", "linode", "fly.io", "railway", "render.com", "heroku",
        "firebase", "mongodb", "neon.tech", "upstash", "resend", "namecheap", "namesilo",
        "porkbun", "godaddy", "localhost", "127.0.0.1", "developer.", "dev.",
    ]),
    ("金融与交易", &[
        "okx", "binance", "coinbase", "bybit", "bitget", "kraken", "gate.io", "kucoin",
        "polymarket", "hyperliquid", "metamask", "phantom", "stripe", "paypal", "alipay",
        "wise.com", "ibkr", "futu", "moomoo", "tigerbrokers", "robinhood", "schwab", "bank",
        "icbc", "cmbchina", "ccb.com", "boc.cn", "abchina", "unionpay", "xueqiu", "eastmoney",
        "tradingview",
    ]),
    ("社交与社区", &[
        "x.com", "twitter", "reddit", "discord", "telegram", "zhihu", "bilibili", "douyin",
        "tiktok", "xiaohongshu", "weibo", "wechat", "weixin", "instagram", "facebook", "linkedin",
        "threads.net", "v2ex", "linux.do", "nodeseek", "youtube", "twitch", "mastodon",
        "bsky.app", "bluesky", "slack", "nga.cn", "tieba", "hupu", "juejin", "csdn", "cnblogs",
        "segmentfault", "stackoverflow",
    ]),
    ("办公与网盘", &[
        "notion", "feishu", "larksuite", "dingtalk", "office.com", "microsoft", "live.com",
        "onedrive", "dropbox", "drive.google", "docs.google", "pan.baidu", "aliyundrive",
        "alipan", "quark.cn", "115.com", "wps.cn", "wps.com", "zoom.us", "trello", "atlassian",
        "jira", "confluence", "obsidian", "evernote", "yuque", "flomo", "canva", "mi.com",
        "xiaomi", "apple.com", "appleid",
    ]),
    ("购物与娱乐", &[
        "taobao", "tmall", "jd.com", "pinduoduo", "amazon", "ebay", "shopee", "meituan",
        "ele.me", "12306", "ctrip", "steam", "epicgames", "xbox", "playstation", "sony",
        "nintendo", "riotgames", "valorant", "blizzard", "battle.net", "ubisoft", "ea.com",
        "mihoyo", "hoyoverse", "netflix", "spotify", "disneyplus", "iqiyi", "youku", "music.163",
        "douban", "imdb",
    ]),
    ("邮箱账号", &[
        "mail.google", "gmail", "icloud", "outlook", "hotmail", "proton.me", "protonmail",
        "mail.qq", "qq.com", "163.com", "126.com", "yeah.net", "foxmail", "fastmail", "yahoo",
        "zoho", "yandex", "sina.com", "sohu.com", "mail.", "webmail",
    ]),
];

const ANDROID_PACKAGES: &[(&str, &str)] = &[
    ("com.openai.chatgpt", "chatgpt.com"), ("com.github.android", "github.com"),
    ("com.tencent.mm", "WeChat"), ("com.tencent.mobileqq", "QQ"),
    ("com.twitter.android", "x.com"), ("com.discord", "discord.com"),
    ("org.telegram.messenger", "telegram.org"), ("com.zhihu.android", "zhihu.com"),
    ("tv.danmaku.bili", "bilibili.com"), ("com.xingin.xhs", "xiaohongshu.com"),
    ("com.eg.android.alipaygphone", "alipay.com"), ("com.okinc.okex", "okx.com"),
    ("com.binance.dev", "binance.com"), ("com.valvesoftware.android.steam.community", "steampowered.com"),
];

fn contains_any(hay: &str, needles: &[&str]) -> bool { needles.iter().any(|n| hay.contains(n)) }

/// Infer one of the 8 smart categories from site, URL, username, provider, and extra link.
pub fn infer_category(site: &str, url: &str, _user: &str, provider: &str, extra_link: &str) -> String {
    let hay = format!("{} {} {} {}", site.to_ascii_lowercase(), url.to_ascii_lowercase(), provider.to_ascii_lowercase(), extra_link.to_ascii_lowercase());
    CATEGORY_RULES.iter().find(|(_, kw)| contains_any(&hay, kw)).map_or("其他", |(cat, _)| cat).into()
}

/// Infer quota provider hint (`Codex` / `Antigravity`) when clearly identifiable.
pub fn infer_provider_hint(site: &str, url: &str, extra_link: &str) -> String {
    let hay = format!("{} {} {}", site.to_ascii_lowercase(), url.to_ascii_lowercase(), extra_link.to_ascii_lowercase());
    if contains_any(&hay, &["codex", "openai.com", "chatgpt.com", "/gpt/otp", "/v1/code"]) { "Codex".into() }
    else if contains_any(&hay, &["antigravity", "agy"]) { "Antigravity".into() }
    else { String::new() }
}

/// Re-run smart categorization on all entries (optionally only filling empty / "其他").
pub fn reclassify_accounts(entries: &mut [AccountEntry], force_all: bool) -> usize {
    let mut updated = 0usize;
    for e in entries {
        if force_all || e.category.trim().is_empty() || e.category.trim() == "其他" {
            let next = infer_category(&e.site, &e.url, &e.user, &e.provider, &e.extra_link);
            if next != e.category { e.category = next; updated += 1; }
        }
    }
    updated
}

// ---- Flexible Paste & Browser CSV Importer ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportLayout { Auto, UserPass2Fa, UserPass2FaLink, SiteUserPass2Fa }

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub entries: Vec<AccountEntry>,
    pub separator: String,
    pub skipped_empty_password: usize,
    pub skipped_invalid_rows: usize,
    pub category_counts: Vec<(String, usize)>,
}

pub fn normalize_site(value: &str) -> String {
    let t = value.trim();
    if t.is_empty() { return "未分类".into(); }
    let low = t.to_ascii_lowercase();
    if low.starts_with("android://") {
        return t.split_once('@').map(|(_, pkg)| pkg.trim_matches('/').trim()).filter(|p| !p.is_empty())
            .map_or_else(|| "Android App".into(), prettify_android_package);
    }
    if low.starts_with("https://") || low.starts_with("http://") {
        let rest = &t[t.find("://").unwrap() + 3..];
        let host = rest.split(['/', '?', '#']).next().unwrap_or("").split('@').next_back().unwrap_or("").split(':').next().unwrap_or("");
        if !host.is_empty() {
            let h = host.to_ascii_lowercase();
            for p in ["www.", "m.", "login.", "auth.", "sso.", "passport.", "signin."] {
                if let Some(s) = h.strip_prefix(p).filter(|s| s.contains('.')) { return s.into(); }
            }
            return h;
        }
    }
    t.into()
}

fn prettify_android_package(pkg: &str) -> String {
    let low = pkg.to_ascii_lowercase();
    if let Some((_, label)) = ANDROID_PACKAGES.iter().find(|(p, _)| low.starts_with(p)) { return (*label).into(); }
    let parts: Vec<&str> = pkg.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() >= 2 && matches!(parts[0], "com" | "org" | "net" | "io" | "cn" | "app") { format!("{}.{}", parts[1], parts[0]) }
    else { pkg.into() }
}

/// Decode UTF-8 / UTF-8 BOM / UTF-16 LE / UTF-16 BE file bytes cleanly into a String.
pub fn decode_text_bytes(bytes: &[u8]) -> Result<String> {
    if let Some((rest, le)) = bytes.strip_prefix(&[0xFF, 0xFE]).map(|r| (r, true))
        .or_else(|| bytes.strip_prefix(&[0xFE, 0xFF]).map(|r| (r, false)))
    {
        if rest.len() % 2 != 0 { return Err(err("UTF-16 文件不完整")); }
        let u16s: Vec<u16> = rest.chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        return String::from_utf16(&u16s).map_err(|_| err(if le { "UTF-16 LE 文本解码失败" } else { "UTF-16 BE 文本解码失败" }));
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(slice).map(str::to_owned).map_err(|_| err("文件编码无效，请使用 UTF-8 或带 BOM 的 UTF-16"))
}

pub fn auto_separator(first_line: &str) -> Option<&'static str> {
    let visible = if first_line.contains('"') {
        let (mut v, mut q) = (String::with_capacity(first_line.len()), false);
        for c in first_line.chars() { if c == '"' { q = !q; v.push('x'); } else if !q { v.push(c); } }
        v
    } else { first_line.into() };
    if visible.contains('\t') { return Some("\t"); }
    if visible.contains(',') && (visible.to_ascii_lowercase().contains("password") || visible.contains("密码")) { return Some(","); }
    if let Some(s) = ["----", "|||", "||", "|", "---", "--", "::", ",", ";", "：", " - "].into_iter().find(|s| visible.contains(s)) { return Some(s); }
    if visible.contains(':') && !visible.contains("://") { Some(":") }
    else if visible.contains('-') { Some("-") }
    else if visible.contains(' ') { Some(" ") }
    else { None }
}

fn split_records(data: &str, sep: &str) -> Result<Vec<Vec<String>>> {
    if sep.is_empty() { return Err(err("分隔符不能为空")); }
    let (mut out, mut row, mut buf, mut quote, mut closed, mut i) = (Vec::new(), Vec::new(), String::new(), false, false, 0);
    let (bytes, sb) = (data.as_bytes(), sep.as_bytes());
    let flush_row = |out: &mut Vec<Vec<String>>, row: &mut Vec<String>, buf: &mut String| -> Result<()> {
        row.push(std::mem::take(buf));
        if row.len() > 64 { return Err(err("列数过多")); }
        if row.len() > 1 || !row[0].trim().is_empty() { out.push(std::mem::take(row)); } else { row.clear(); }
        Ok(())
    };
    while i < bytes.len() {
        let ch = data[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        if quote {
            if ch == '"' {
                if bytes.get(i + 1) == Some(&b'"') { buf.push('"'); i += 2; }
                else { quote = false; closed = true; i += 1; }
            } else { buf.push(ch); i += len; }
        } else if ch == '"' && buf.is_empty() && !closed { quote = true; i += 1; }
        else if ch == '\n' || ch == '\r' {
            flush_row(&mut out, &mut row, &mut buf)?;
            closed = false;
            i += if ch == '\r' && bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
        } else if bytes.len() - i >= sb.len() && &bytes[i..i + sb.len()] == sb {
            row.push(std::mem::take(&mut buf));
            closed = false;
            if row.len() > 64 { return Err(err("列数过多")); }
            i += sb.len();
        } else if closed { return Err(err("引号后出现意外字符")); }
        else { buf.push(ch); i += len; }
    }
    if quote { return Err(err("引号未闭合")); }
    flush_row(&mut out, &mut row, &mut buf)?;
    Ok(out)
}

fn find_header(headers: &[String], names: &[&str]) -> Option<usize> {
    headers.iter().position(|h| names.iter().any(|&n| h.trim().eq_ignore_ascii_case(n)))
}

fn looks_like_2fa_secret(v: &str) -> bool {
    let t = v.trim();
    if (t.len() >= 10 && t[..10].eq_ignore_ascii_case("otpauth://")) || parse_totp_url(t).is_some() { return true; }
    let stripped = t.trim_end_matches('=');
    if stripped.contains('=') { return false; }
    let clean: String = stripped.chars().filter(|c| !matches!(c, ' ' | '-')).collect();
    clean.len() >= 16 && !matches!(clean.len() % 8, 1 | 3 | 6) && clean.chars().all(|c| c.is_ascii_alphabetic() || ('2'..='7').contains(&c))
}

fn looks_like_url(v: &str) -> bool {
    let l = v.trim().to_ascii_lowercase();
    l.starts_with("https://") || l.starts_with("http://") || l.starts_with("android://")
}

fn looks_like_email(v: &str) -> bool {
    let t = v.trim();
    !t.is_empty() && !t.contains(' ') && !looks_like_url(t)
        && t.split_once('@').is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'))
}

fn strip_markdown_mailto_links(input: &str) -> String {
    input.lines().map(|line| {
        let t = line.trim();
        if let Some((label, rest)) = t.strip_prefix('[').and_then(|s| s.split_once("](mailto:")) {
            if let Some((_, tail)) = rest.split_once(')') { return format!("{label}{tail}"); }
        }
        line.to_string()
    }).collect::<Vec<_>>().join("\n")
}

pub fn parse_import(raw_text: &str, sep_override: Option<&str>, default_site: &str, browser_csv: bool, layout: ImportLayout) -> Result<(Vec<AccountEntry>, String)> {
    let r = parse_import_detailed(raw_text, sep_override, default_site, browser_csv, layout)?;
    Ok((r.entries, r.separator))
}

pub fn parse_import_detailed(raw_text: &str, sep_override: Option<&str>, default_site: &str, browser_csv: bool, layout: ImportLayout) -> Result<ImportReport> {
    let text = raw_text.trim_start_matches('\u{FEFF}').trim_end_matches(['\r', '\n']);
    if text.is_empty() || text.len() > 8 * 1024 * 1024 || text.contains('\0') { return Err(err("导入内容为空或超出 8 MB 限制")); }
    let norm_owned;
    let effective = if !browser_csv && text.contains("](mailto:") { norm_owned = strip_markdown_mailto_links(text); norm_owned.as_str() } else { text };
    let first_line = effective.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let best_line = effective.lines().map(str::trim).find(|l| l.contains("----"))
        .or_else(|| effective.lines().map(str::trim).find(|l| (l.contains('@') || l.contains("https://")) && auto_separator(l).is_some()))
        .unwrap_or(first_line);
    let sep: String = match sep_override {
        Some(s) if !s.is_empty() => s.into(),
        _ if browser_csv => ",".into(),
        _ => auto_separator(best_line).or_else(|| auto_separator(first_line)).ok_or_else(|| err("无法自动识别分隔符，请手动选择"))?.into(),
    };
    let rows = split_records(effective, &sep)?;
    let total_non_empty = rows.iter().filter(|r| !r.iter().all(|c| c.trim().is_empty())).count();
    let (mut result, mut cols, mut has_header, mut explicit_site, mut seen, mut skipped_empty) = (Vec::new(), [None; 7], false, false, false, 0usize);
    fn col_str(row: &[String], idx: Option<usize>) -> &str { idx.and_then(|i| row.get(i)).map(|s| s.trim()).unwrap_or("") }

    for row in rows {
        if row.iter().all(|c| c.trim().is_empty()) { continue; }
        if !seen {
            seen = true;
            cols[0] = find_header(&row, &["username", "user", "login_username", "账号", "邮箱", "用户名", "email"]);
            cols[1] = find_header(&row, &["password", "login_password", "密码"]);
            if cols[0].is_some() && cols[1].is_some() {
                has_header = true;
                cols[2] = find_header(&row, &["url", "login_uri", "website", "site", "网站", "应用", "app", "网址"]);
                cols[3] = find_header(&row, &["2fa", "totp", "login_totp", "otp", "2fa密钥", "验证码密钥"]);
                cols[4] = find_header(&row, &["name", "title", "名称", "标题"]);
                cols[5] = find_header(&row, &["note", "notes", "备注"]);
                cols[6] = find_header(&row, &["extra_link", "otp_url", "code_url", "接码链接", "验证码链接"]);
                continue;
            }
            if browser_csv { return Err(err("CSV 缺少用户名或密码表头")); }
            let first_url = row.first().is_some_and(|v| looks_like_url(v));
            let first_email = row.first().is_some_and(|v| looks_like_email(v));
            let user_first = first_email || row.get(2).is_some_and(|v| looks_like_2fa_secret(v))
                || row.get(3).is_some_and(|v| looks_like_url(v) && parse_totp_url(v).is_none());
            explicit_site = match layout {
                ImportLayout::SiteUserPass2Fa => true,
                ImportLayout::UserPass2Fa | ImportLayout::UserPass2FaLink => false,
                ImportLayout::Auto => (row.len() >= 5 && !first_email) || (row.len() == 4 && !user_first) || (row.len() == 3 && first_url),
            };
            if layout == ImportLayout::Auto && sep == "-" && row.len() == 4 && !user_first {
                return Err(err("连字符格式存在歧义，请明确指定分隔符或字段顺序"));
            }
        }

        let (site_raw, url_raw, user_val, pass_val, second_val, extra_link_val, note_val): (String, String, String, String, String, String, String) = if has_header {
            let u = col_str(&row, cols[0]);
            let p = cols[1].and_then(|i| row.get(i)).map(String::as_str).unwrap_or("");
            if browser_csv && (p.is_empty() || u.is_empty()) { skipped_empty += 1; continue; }
            if u.is_empty() || p.is_empty() { return Err(err("存在空账号或空密码行")); }
            let (raw_url, raw_name) = (col_str(&row, cols[2]), col_str(&row, cols[4]));
            let site_pick = if !raw_url.is_empty() { raw_url } else if !raw_name.is_empty() { raw_name } else { default_site };
            let mut sec = cols[3].and_then(|i| row.get(i)).map(|s| normalize_2fa_secret(s)).unwrap_or_default();
            let mut link = col_str(&row, cols[6]).to_string();
            if sec.is_empty() && parse_totp_url(&link).is_some() { sec = normalize_2fa_secret(&link); link.clear(); }
            (site_pick.into(), if looks_like_url(raw_url) { raw_url.into() } else { String::new() }, u.into(), p.into(), sec, link, col_str(&row, cols[5]).into())
        } else {
            let min_cols = if explicit_site { 3 } else { 2 };
            if row.len() < min_cols {
                if row.len() == 1 && (row[0].trim().is_empty() || (total_non_empty > 1 && !row[0].contains(&sep))) { continue; }
                return Err(err("列数不符合账号/密码格式，请核对分隔符"));
            }
            let (site_c, u_idx) = if explicit_site { (row[0].trim().to_string(), 1) } else { (String::new(), 0) };
            let (u, p) = (row[u_idx].trim(), row[u_idx + 1].as_str());
            if u.is_empty() || p.is_empty() { return Err(err("存在空账号或空密码行")); }
            let (mut sec, mut link, mut note) = (String::new(), String::new(), String::new());
            if let Some(c2) = row.get(u_idx + 2).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if parse_totp_url(c2).is_some() { sec = normalize_2fa_secret(c2); }
                else if !explicit_site && looks_like_url(c2) { link = c2.into(); }
                else {
                    if layout == ImportLayout::Auto && matches!(sep.as_str(), "-" | " " | ":") && !looks_like_2fa_secret(c2) {
                        return Err(err("第 3 列不像 2FA 密钥（密码可能含分隔符），请用双引号包裹或手动指定分隔符"));
                    }
                    sec = normalize_2fa_secret(c2);
                }
            }
            if let Some(c3) = row.get(u_idx + 3).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if sec.is_empty() && parse_totp_url(c3).is_some() { sec = normalize_2fa_secret(c3); }
                else if looks_like_url(c3) || link.is_empty() { link = c3.into(); }
                else { note = c3.into(); }
            }
            if let Some(c4) = row.get(u_idx + 4).map(|s| s.trim()).filter(|s| !s.is_empty()) { if note.is_empty() { note = c4.into(); } }
            let stored_url = if looks_like_url(&site_c) { site_c.clone() } else { String::new() };
            (site_c, stored_url, u.into(), p.into(), sec, link, note)
        };

        let provider = infer_provider_hint(&site_raw, &url_raw, &extra_link_val);
        let site = if !site_raw.trim().is_empty() { normalize_site(&site_raw) }
            else if !default_site.trim().is_empty() { normalize_site(default_site) }
            else if !provider.is_empty() { provider.clone() }
            else { "未分类".into() };
        let alias = if !provider.is_empty() { user_val.split('@').next().unwrap_or(&user_val).into() } else { String::new() };
        let category = infer_category(&site, &url_raw, &user_val, &provider, &extra_link_val);
        let entry = AccountEntry::with_details(site, user_val, pass_val, second_val, provider, alias, category, url_raw, extra_link_val, note_val);
        if entry.user.len() > 320 || entry.site.len() > 255 || entry.password.len() > 8192 || entry.second.len() > 4096 || entry.extra_link.len() > 4096 {
            return Err(err("单条字段超长"));
        }
        if result.len() >= 5000 { return Err(err("单次最多导入 5000 条记录")); }
        result.push(entry);
    }

    if result.is_empty() { return Err(err("未识别到可导入的账号记录")); }
    // Inherit dominant provider for headerless sibling rows lacking an OTP link.
    if !has_header && default_site.trim().is_empty() {
        if let Some(bp) = result.iter().find(|e| !e.provider.is_empty()).map(|e| e.provider.clone()) {
            for e in &mut result {
                if e.site == "未分类" && e.provider.is_empty() {
                    (e.site, e.provider) = (bp.clone(), bp.clone());
                    if e.alias.is_empty() { e.alias = e.user.split('@').next().unwrap_or(&e.user).into(); }
                    e.category = infer_category(&e.site, &e.url, &e.user, &e.provider, &e.extra_link);
                }
            }
        }
    }
    let mut category_counts: Vec<(String, usize)> = ACCOUNT_CATEGORIES.iter()
        .filter_map(|&c| { let n = result.iter().filter(|e| e.category == c).count(); (n > 0).then(|| (c.into(), n)) }).collect();
    for e in &result {
        if !category_counts.iter().any(|(c, _)| c == &e.category) {
            category_counts.push((e.category.clone(), result.iter().filter(|x| x.category == e.category).count()));
        }
    }
    Ok(ImportReport { entries: result, separator: sep, skipped_empty_password: skipped_empty, skipped_invalid_rows: 0, category_counts })
}

// ---- Targeted Edge / Chrome CSV Agent Credential Matcher ----

pub struct AgentBrowserMatch { pub entry: AccountEntry, pub source_domain: String }
impl Drop for AgentBrowserMatch { fn drop(&mut self) { scrub_string(&mut self.entry.password); } }

#[derive(Default)]
pub struct AgentBrowserSyncReport {
    pub matches: Vec<AgentBrowserMatch>,
    pub total_rows: usize,
    pub skipped_empty: usize,
    pub conflicting_accounts: usize,
}

/// Accept only a user-selected `.csv` export without persisting or logging its contents.
pub fn load_agent_browser_csv(path: &Path, targets: &[(String, String)]) -> Result<AgentBrowserSyncReport> {
    const LIMIT: u64 = 8 * 1024 * 1024;
    if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("csv")) { return Err(err("请选择浏览器导出的 .csv 文件")); }
    let mut bytes = Vec::new();
    let res = fs::File::open(path)?.take(LIMIT + 1).read_to_end(&mut bytes);
    let decoded = match res {
        Err(e) => Err(e.into()),
        Ok(n) if n as u64 > LIMIT => Err(err("CSV 文件超过 8 MiB")),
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
    if url.scheme() != "https" || url.port().is_some() || !url.username().is_empty() || url.password().is_some() { return None; }
    let host = url.domain()?;
    let provider = match host {
        "accounts.google.com" | "antigravity.google" => "Antigravity",
        "auth.openai.com" | "auth0.openai.com" | "openai.com" | "chat.openai.com" | "chatgpt.com" | "www.chatgpt.com" => "Codex",
        _ => return None,
    };
    Some((provider, host.to_owned()))
}

/// Match only complete emails already listed on the quota panel; conflicting exports stay excluded.
pub fn match_browser_csv_for_agents(raw_csv: &str, known_targets: &[(String, String)]) -> Result<AgentBrowserSyncReport> {
    let targets: HashMap<(String, String), &str> = known_targets.iter()
        .filter_map(|(p, u)| { let u = u.trim(); (looks_like_email(u) && !u.contains(char::is_whitespace)).then(|| ((p.to_ascii_lowercase(), u.to_ascii_lowercase()), u)) })
        .collect();
    let mut parsed = parse_import_detailed(raw_csv, None, "", true, ImportLayout::Auto)?;
    let mut report = AgentBrowserSyncReport { total_rows: parsed.entries.len() + parsed.skipped_empty_password, skipped_empty: parsed.skipped_empty_password, ..Default::default() };
    let mut matches: BTreeMap<(String, String), Option<AgentBrowserMatch>> = BTreeMap::new();
    for row in &mut parsed.entries {
        let origin = browser_login_origin(&row.url);
        for s in [&mut row.url, &mut row.second, &mut row.extra_link, &mut row.note] { scrub_string(s); }
        let Some((provider, host)) = origin else { scrub_string(&mut row.password); continue; };
        let key = (provider.to_ascii_lowercase(), row.user.to_ascii_lowercase());
        let Some(&user) = targets.get(&key) else { scrub_string(&mut row.password); continue; };
        let entry = AccountEntry::with_details(
            provider.into(), user.into(), std::mem::take(&mut row.password), String::new(), provider.into(),
            user.split('@').next().unwrap_or_default().into(), "AI 开发".into(), format!("https://{host}/"), String::new(), String::new(),
        );
        let cand = AgentBrowserMatch { entry, source_domain: host };
        matches.entry(key).and_modify(|slot| {
            if slot.as_ref().is_some_and(|p| p.entry.password != cand.entry.password) { *slot = None; report.conflicting_accounts += 1; }
        }).or_insert(Some(cand));
    }
    report.matches = matches.into_values().flatten().collect();
    Ok(report)
}

pub fn merge_accounts(existing: &[AccountEntry], incoming: Vec<AccountEntry>) -> (Vec<AccountEntry>, usize) {
    let key_of = |e: &AccountEntry| format!("{}\0{}", e.site.to_ascii_lowercase(), e.user.to_ascii_lowercase());
    let mut keys: HashSet<String> = existing.iter().map(key_of).collect();
    let (mut next, mut added) = (existing.to_vec(), 0usize);
    for e in incoming { if keys.insert(key_of(&e)) { next.push(e); added += 1; } }
    (next, added)
}

// ---- Data-Only Quota Plugin Reader (`accounts/quota/*.quota.json`) ----

#[derive(Debug, Clone)]
pub struct QuotaUsage { pub provider: String, pub alias: String, pub remaining: i32, pub updated: String, pub window: String, pub reset: String }

#[derive(Deserialize)]
struct QuotaFileJson { provider: String, #[serde(default = "default_true")] enabled: bool, #[serde(default)] accounts: Vec<QuotaRowJson> }
fn default_true() -> bool { true }

#[derive(Deserialize)]
struct QuotaRowJson { alias: String, remaining: i32, updated: String, #[serde(default)] window: String, #[serde(default)] reset: String }

pub fn read_quota_plugins(quota_dir: &Path) -> (Vec<QuotaUsage>, usize) {
    let _ = fs::create_dir_all(quota_dir);
    let (mut rows, mut invalid, mut count) = (Vec::new(), 0usize, 0usize);
    let Ok(entries) = fs::read_dir(quota_dir) else { return (rows, invalid); };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".quota.json")) { continue; }
        count += 1;
        if count > 64 { break; }
        let parsed = (|| -> Option<Option<Vec<QuotaUsage>>> {
            let meta = fs::symlink_metadata(&path).ok()?;
            if meta.file_type().is_symlink() || meta.len() > 262_144 { return None; }
            let file: QuotaFileJson = serde_json::from_str(&fs::read_to_string(&path).ok()?).ok()?;
            let provider = file.provider.trim();
            if provider.is_empty() || provider.len() > 48 { return None; }
            if !file.enabled { return Some(None); }
            let mut out = Vec::with_capacity(file.accounts.len());
            for r in file.accounts {
                if !(0..=100).contains(&r.remaining) || r.alias.trim().is_empty() || r.alias.len() > 64 { return None; }
                out.push(QuotaUsage { provider: provider.into(), alias: r.alias.trim().into(), remaining: r.remaining, updated: r.updated, window: r.window, reset: r.reset });
            }
            Some(Some(out))
        })();
        match parsed { Some(Some(v)) => rows.extend(v), Some(None) => {}, None => invalid += 1 }
    }
    (rows, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const RFC_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_totp_test_vectors_and_otpauth_uri() {
        let t = compute_totp(RFC_B32, 59).unwrap();
        assert_eq!((t.code.as_str(), t.remaining_secs), ("287082", 1));
        assert_eq!(compute_totp(&format!("otpauth://totp/GitHub:demo?secret={RFC_B32}&digits=8&period=30"), 59).unwrap().code, "94287082");
        assert_eq!(compute_totp("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap().code, "287082");
    }

    #[test]
    fn dpapi_auto_unlock_and_optional_master_password_roundtrip() {
        let dir = tempdir().unwrap();
        let mut vault = AccountsVault::new(dir.path()).unwrap();
        assert!(!vault.requires_password());
        vault.auto_open().unwrap();
        assert!(!vault.uses_password());
        vault.save(vec![AccountEntry::new("github.com".into(), "alice@example.com".into(), "s3cr3t-pass".into(), "JBSWY3DPEHPK3PXP".into(), "Codex".into(), "work".into())]).unwrap();
        let text = String::from_utf8_lossy(&fs::read(dir.path().join("accounts.v1")).unwrap()).into_owned();
        assert!(!text.contains("s3cr3t-pass") && !text.contains("JBSWY3DPEHPK3PXP"));

        let mut v2 = AccountsVault::new(dir.path()).unwrap();
        assert!(!v2.requires_password());
        v2.auto_open().unwrap();
        assert_eq!((v2.items.len(), v2.items[0].password.as_str()), (1, "s3cr3t-pass"));
        v2.enable_master_password("pin1234").unwrap();
        assert!(v2.uses_password());
        drop(v2);

        let mut v3 = AccountsVault::new(dir.path()).unwrap();
        assert!(v3.requires_password() && v3.unlock_with_password("wrong").is_err());
        v3.unlock_with_password("pin1234").unwrap();
        assert_eq!((v3.items.len(), v3.items[0].second.as_str()), (1, "JBSWY3DPEHPK3PXP"));
        v3.disable_master_password().unwrap();
        drop(v3);

        let mut v4 = AccountsVault::new(dir.path()).unwrap();
        assert!(!v4.requires_password());
        v4.auto_open().unwrap();
        assert_eq!(v4.items[0].user, "alice@example.com");
    }

    #[test]
    fn flexible_paste_and_browser_csv_import_and_dedup() {
        let (rows, sep) = parse_import("alice-\"p-ss\"-JBSWY3DPEHPK3PXP", None, "https://github.com/login", false, ImportLayout::Auto).unwrap();
        assert_eq!((sep.as_str(), rows[0].site.as_str(), rows[0].password.as_str(), rows[0].second.as_str()), ("-", "github.com", "p-ss", "JBSWY3DPEHPK3PXP"));
        let (csv, _) = parse_import("\u{FEFF}name,url,username,password,note\r\nDemo,https://example.org/login,bob,\"a,b\"\"c\",\"x\ny\"\r\n", None, "", true, ImportLayout::Auto).unwrap();
        assert_eq!((csv.len(), csv[0].site.as_str(), csv[0].password.as_str()), (1, "example.org", "a,b\"c"));
        let (merged, added) = merge_accounts(&csv, csv.clone());
        assert_eq!((added, merged.len()), (0, 1));
    }

    #[test]
    fn mixed_four_dash_3col_and_4col_with_otp_link_and_blank_lines() {
        let sample = "alpha.user@example.test----DemoPass#01----JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP----https://otp.example.test/v1/code?token=demo_tok_1234567890\n\n\
beta.user@example.test----DemoPass#02----GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n\n\
gamma.user@example.test----DemoPass#03----MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK----https://otp.example.test/api/v1/gpt/otp?token=demo_otp_987654\n";
        let r = parse_import_detailed(sample, None, "Codex", false, ImportLayout::Auto).unwrap();
        assert_eq!((r.separator.as_str(), r.entries.len()), ("----", 3));
        assert_eq!((r.entries[0].site.as_str(), r.entries[0].user.as_str(), r.entries[0].password.as_str(), r.entries[0].second.as_str(), r.entries[0].category.as_str(), r.entries[0].provider.as_str()), ("Codex", "alpha.user@example.test", "DemoPass#01", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "AI 开发", "Codex"));
        assert!(r.entries[0].extra_link.starts_with("https://otp.example.test/v1/code?token=") && r.entries[0].masked_extra_link().contains("demo…7890"));
        assert_eq!((r.entries[1].user.as_str(), r.entries[1].password.as_str(), r.entries[1].second.as_str(), r.entries[1].category.as_str()), ("beta.user@example.test", "DemoPass#02", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "AI 开发"));
        assert!(r.entries[1].extra_link.is_empty());
        let auto = parse_import_detailed(sample, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!((auto.entries[0].site.as_str(), auto.entries[2].site.as_str()), ("Codex", "Codex"));
    }

    #[test]
    fn browser_csv_skips_passkeys_handles_utf16_and_smart_categorizes() {
        let csv = "名称,网址,用户名,密码,备注\r\nOpenAI,https://auth.openai.com/login,dev@example.com,pw1,codex\r\nGitHub,https://www.github.com/login,octocat,pw2,\r\nPasskeyOnly,https://passkey.example.com,me,,no password row\r\nAndroidChat,android://hash123@com.openai.chatgpt/,me@example.com,pw3,\r\nOKX,https://www.okx.com/login,trader,pw4,\r\nBili,https://passport.bilibili.com/login,up,pw5,\r\n";
        let mut utf16 = vec![0xFFu8, 0xFE];
        for u in csv.encode_utf16() { utf16.extend_from_slice(&u.to_le_bytes()); }
        let r = parse_import_detailed(&decode_text_bytes(&utf16).unwrap(), None, "", true, ImportLayout::Auto).unwrap();
        assert_eq!((r.skipped_empty_password, r.entries.len()), (1, 5));
        let got: Vec<(&str, &str)> = r.entries.iter().map(|e| (e.site.as_str(), e.category.as_str())).collect();
        assert_eq!(got, vec![("openai.com", "AI 开发"), ("github.com", "开发与云"), ("chatgpt.com", "AI 开发"), ("okx.com", "金融与交易"), ("bilibili.com", "社交与社区")]);
    }

    #[test]
    fn browser_csv_requires_known_email_and_matching_https_host() {
        let targets = vec![("Antigravity".into(), "ava@example.org".into()), ("Codex".into(), "bob@example.org".into()), ("Codex".into(), "BOB@example.org".into())];
        let csv = "name,url,username,password,note\r\nGoogle,https://accounts.google.com/signin?continue=foo,AVA@example.org,\" part,one \",private\r\nOpenAI,https://auth.openai.com/,bob@example.org,demo,\r\nOpenAI,https://chatgpt.com/,bob@example.org,demo,\r\nPasskey,https://accounts.google.com/,ava@example.org,,\r\nClaude,https://claude.ai/,bob@example.org,skip,\r\n";
        let r = match_browser_csv_for_agents(csv, &targets).unwrap();
        assert_eq!((r.total_rows, r.skipped_empty, r.matches.len()), (5, 1, 2));
        let e0 = &r.matches[0].entry;
        assert_eq!((e0.site.as_str(), e0.user.as_str(), e0.password.as_str(), e0.url.as_str()), ("Antigravity", "ava@example.org", " part,one ", "https://accounts.google.com/"));
        assert!(e0.note.is_empty());
        assert_eq!((r.matches[1].entry.site.as_str(), r.matches[1].entry.password.as_str()), ("Codex", "demo"));
        let bad = "name,url,username,password\nGoogle,https://accounts.google.com/,ava,no\nGoogle,https://accounts.google.com.example.org/,ava@example.org,no\nGoogle,https://example.org/?site=accounts.google.com,ava@example.org,no\nGoogle,https://accounts.google.com/,bob@example.org,no\nOpenAI,https://auth.openai.com/,unknown@example.org,no\nOpenAI,http://auth.openai.com/,bob@example.org,no\nOpenAI,https://auth.openai.com@example.org/,bob@example.org,no\nauth.openai.com,,bob@example.org,no\n";
        assert!(match_browser_csv_for_agents(bad, &targets).unwrap().matches.is_empty());
    }

    #[test]
    fn browser_csv_conflicts_stay_excluded_and_file_limits_apply() {
        let targets = vec![("Codex".into(), "bob@example.org".into())];
        let csv = "url,username,password\nhttps://auth.openai.com/,bob@example.org,one\nhttps://chatgpt.com/,bob@example.org,two\nhttps://auth.openai.com/,bob@example.org,one\n";
        let dir = tempdir().unwrap();
        let file = dir.path().join("export.CSV");
        fs::write(&file, csv).unwrap();
        let r = load_agent_browser_csv(&file, &targets).unwrap();
        assert!(r.matches.is_empty() && r.conflicting_accounts == 1 && fs::read_to_string(&file).unwrap() == csv);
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
        let csv = "\u{feff}名称,网址,用户名,密码,备注\r\nDemo,https://auth.openai.com/,demo@example.org,\"test,only\",\"two\nlines\"\r\nOther,https://example.org/,demo@example.org,ignored,\r\n";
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
        assert_eq!((reopened.items.len(), reopened.items[0].password.as_str()), (1, "test,only"));
        assert!(reopened.items[0].note.is_empty() && fs::read_to_string(path).unwrap() == csv);
    }

    #[test]
    fn quota_plugin_reader_validates_and_filters() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("codex.quota.json"), r#"{"provider":"Codex","accounts":[{"alias":"work","remaining":68,"updated":"2026-12-13T08:00:00+08:00","window":"5h"}]}"#).unwrap();
        fs::write(dir.path().join("off.quota.json"), r#"{"provider":"Off","enabled":false}"#).unwrap();
        fs::write(dir.path().join("bad.quota.json"), r#"{"provider":"Bad","accounts":[{"alias":"x","remaining":500,"updated":"2026-12-13"}]}"#).unwrap();
        let (rows, invalid) = read_quota_plugins(dir.path());
        assert_eq!((rows.len(), rows[0].provider.as_str(), rows[0].remaining, invalid), (1, "Codex", 68, 1));
    }

    #[test]
    fn imports_and_computes_url_wrapped_totp_links() {
        let url_totp = format!("https://2fa.live/tok/{RFC_B32}");
        let (exp, act) = (compute_totp(RFC_B32, 59).unwrap(), compute_totp(&url_totp, 59).unwrap());
        assert_eq!((act.code, act.remaining_secs), (exp.code, exp.remaining_secs));

        let r3 = parse_import_detailed(&format!("demo-hyphen@example.test----Demo%!%Symbol#Pass----{url_totp}"), None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!((r3.entries.len(), r3.entries[0].user.as_str(), r3.entries[0].password.as_str(), r3.entries[0].second.as_str()), (1, "demo-hyphen@example.test", "Demo%!%Symbol#Pass", RFC_B32));
        assert!(r3.entries[0].extra_link.is_empty());

        let r4 = parse_import_detailed(&format!("second-demo@example.test----Pass#99----{url_totp}----https://otp.example.test/v1/code?token=demo_tok_123456"), None, "Codex", false, ImportLayout::Auto).unwrap();
        assert_eq!((r4.entries.len(), r4.entries[0].second.as_str(), r4.entries[0].extra_link.as_str()), (1, RFC_B32, "https://otp.example.test/v1/code?token=demo_tok_123456"));

        let rs = parse_import_detailed("Codex----third-demo@example.test----Pass#88----https://2fa.live/tok/jbswy3dpehpk3pxp/", None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!((rs.entries.len(), rs.entries[0].site.as_str(), rs.entries[0].user.as_str(), rs.entries[0].second.as_str()), (1, "Codex", "third-demo@example.test", "JBSWY3DPEHPK3PXP"));
        assert!(rs.entries[0].extra_link.is_empty());

        let rc = parse_import_detailed(&format!("email,password,extra_link\ncsv-demo@example.test,Csv#Pass,{url_totp}"), None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!((rc.entries.len(), rc.entries[0].second.as_str()), (1, RFC_B32));
        assert!(rc.entries[0].extra_link.is_empty());

        let mut legacy = vec![AccountEntry { id: "legacy-1".into(), site: "Codex".into(), user: "legacy@example.test".into(), password: "LegacyPass".into(), second: String::new(), provider: "Codex".into(), alias: String::new(), category: "AI 开发".into(), url: String::new(), extra_link: url_totp, note: String::new() }];
        assert!(normalize_legacy_entries(&mut legacy) && legacy[0].second == RFC_B32 && legacy[0].extra_link.is_empty());
    }

    #[test]
    fn imports_chat_log_paste_with_sender_timestamps_and_mailto_prefix() {
        let raw = "SenderName\n2026年12月13日 5:21\n[alpha.demo@example.test----DemoPass#](mailto:alpha.demo@example.test----DemoPass#)1234----JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP----https://otp.example.com/v1/code?token=icm_demo1\nSenderName\n2026年12月12日 4:10\nbeta.demo@example.test----Pass@2026$----MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK----https://otp2.example.org/api/v1/gpt/otp?token=gpt_demo2\n";
        let r = parse_import_detailed(raw, None, "", false, ImportLayout::Auto).unwrap();
        assert_eq!((r.separator.as_str(), r.entries.len()), ("----", 2));
        assert_eq!((r.entries[0].user.as_str(), r.entries[0].password.as_str(), r.entries[0].extra_link.as_str()), ("alpha.demo@example.test", "DemoPass#1234", "https://otp.example.com/v1/code?token=icm_demo1"));
        assert_eq!((r.entries[1].user.as_str(), r.entries[1].password.as_str(), r.entries[1].extra_link.as_str()), ("beta.demo@example.test", "Pass@2026$", "https://otp2.example.org/api/v1/gpt/otp?token=gpt_demo2"));
    }
}
