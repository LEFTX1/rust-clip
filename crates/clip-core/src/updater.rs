//! Security-hardened update checker and atomic cloud self-updater for RustClip.
//!
//! Uses `System32\curl.exe` (Schannel TLS, `-q` first, `--proto =https`, `--max-redirs 0`) and
//! `System32\tar.exe` with `CREATE_NO_WINDOW`, plus pure-Rust FIPS 180-4 SHA-256 verification.
//! Strictly locked to `LEFTX1/rust-clip` with manual per-hop redirect validation, PE `MZ` magic
//! check, atomic swap + rollback, and zero user-data transmission.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const REPO_OWNER: &str = "LEFTX1";
pub const REPO_NAME: &str = "rust-clip";
pub const REPO_SLUG: &str = "LEFTX1/rust-clip";
pub const DEFAULT_BRANCH: &str = "main";
pub const REPO_HTML_URL: &str = "https://github.com/LEFTX1/rust-clip";
pub const RELEASES_HTML_URL: &str = "https://github.com/LEFTX1/rust-clip/releases";
pub const RELEASE_LATEST_API_URL: &str = "https://api.github.com/repos/LEFTX1/rust-clip/releases/latest";
pub const COMMITS_MAIN_API_URL: &str = "https://api.github.com/repos/LEFTX1/rust-clip/commits/main";
pub const RAW_CARGO_TOML_URL: &str = "https://raw.githubusercontent.com/LEFTX1/rust-clip/main/Cargo.toml";
pub const RAW_CHANGELOG_URL: &str = "https://raw.githubusercontent.com/LEFTX1/rust-clip/main/docs/CHANGELOG.md";
pub const SOURCE_ZIP_URL: &str = "https://github.com/LEFTX1/rust-clip/archive/refs/heads/main.zip";

pub const UPDATE_CACHE_FILENAME: &str = "update-cache.json";
pub const CHECK_TTL_SECS: i64 = 6 * 3600;
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
pub const DOWNLOAD_TIMEOUT_SECS: u64 = 120;
const MAX_REDIRECT_HOPS: usize = 5;
const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_RELEASE_NOTES_CHARS: usize = 3200;
const MAX_RELEASE_NOTES_LINES: usize = 40;
const USER_AGENT: &str = concat!("RustClip/", env!("CARGO_PKG_VERSION"));
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn apply_update_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub fn current_app_version() -> &'static str { env!("CARGO_PKG_VERSION") }

pub fn now_epoch_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource { GitHubRelease, MainBranch }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateInstallMethod { ReleaseBinary, GitRebuild, SourceZipRebuild, AlreadyUpToDate }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub ok: bool,
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    #[serde(default)]
    pub has_newer_commit: bool,
    pub source: UpdateSource,
    #[serde(default)] pub release_tag: String,
    #[serde(default)] pub release_name: String,
    #[serde(default)] pub release_url: String,
    #[serde(default)] pub release_notes: String,
    #[serde(default)] pub published_at: String,
    #[serde(default)] pub asset_name: String,
    #[serde(default)] pub asset_url: String,
    #[serde(default)] pub asset_size: u64,
    #[serde(default)] pub checksums_url: String,
    #[serde(default)] pub local_commit_sha: String,
    #[serde(default)] pub remote_commit_sha: String,
    #[serde(default)] pub remote_commit_message: String,
    #[serde(default)] pub remote_commit_date: String,
    #[serde(default)] pub install_hint: String,
    pub checked_at_ms: i64,
    pub from_cache: bool,
    #[serde(default)] pub error: String,
}

impl UpdateCheckResult {
    pub fn has_windows_release(&self) -> bool {
        self.ok && self.source == UpdateSource::GitHubRelease
            && self.install_hint == "release_binary"
            && self.asset_name.eq_ignore_ascii_case("rust-clip-windows-x86_64.exe")
            && is_allowed_download_url(&self.asset_url) && is_allowed_download_url(&self.checksums_url)
    }

    pub fn has_any_cloud_update(&self) -> bool { self.ok && (self.has_update || self.has_newer_commit) }
    pub fn short_remote_sha(&self) -> &str { &self.remote_commit_sha[..self.remote_commit_sha.len().min(7)] }
    pub fn short_local_sha(&self) -> &str { &self.local_commit_sha[..self.local_commit_sha.len().min(7)] }

    fn base(current_version: &str, latest_version: String, source: UpdateSource, checked_at_ms: i64) -> Self {
        Self {
            ok: true, current_version: normalize_version_tag(current_version), latest_version,
            has_update: false, has_newer_commit: false, source,
            release_tag: String::new(), release_name: String::new(), release_url: String::new(),
            release_notes: String::new(), published_at: String::new(),
            asset_name: String::new(), asset_url: String::new(), asset_size: 0, checksums_url: String::new(),
            local_commit_sha: String::new(), remote_commit_sha: String::new(),
            remote_commit_message: String::new(), remote_commit_date: String::new(),
            install_hint: String::new(), checked_at_ms, from_cache: false, error: String::new(),
        }
    }

    fn err(
        cur_ver: &str, local_sha: &str, install_hint: &str, now_ms: i64,
        cached: Option<&Self>, error: String,
    ) -> Self {
        let mut r = Self::base(
            cur_ver,
            cached.map(|c| c.latest_version.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| cur_ver.to_string()),
            cached.map(|c| c.source).unwrap_or(UpdateSource::GitHubRelease),
            cached.map(|c| c.checked_at_ms).unwrap_or(now_ms),
        );
        r.ok = false;
        r.release_url = cached.map(|c| c.release_url.clone()).filter(|s| !s.is_empty()).unwrap_or_else(|| RELEASES_HTML_URL.to_string());
        if let Some(c) = cached {
            r.release_tag = c.release_tag.clone();
            r.release_name = c.release_name.clone();
            r.release_notes = c.release_notes.clone();
            r.published_at = c.published_at.clone();
            r.remote_commit_sha = c.remote_commit_sha.clone();
            r.remote_commit_message = c.remote_commit_message.clone();
            r.remote_commit_date = c.remote_commit_date.clone();
        }
        r.local_commit_sha = local_sha.to_string();
        r.install_hint = install_hint.to_string();
        r.error = error;
        r
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyResult {
    pub ok: bool,
    pub method: UpdateInstallMethod,
    pub previous_version: String,
    pub updated_version: String,
    pub target_exe: String,
    pub backup_exe: String,
    #[serde(default)] pub verified_sha256: String,
    pub relaunched: bool,
    pub restart_required: bool,
    pub message: String,
    #[serde(default)] pub error: String,
}

impl UpdateApplyResult {
    fn ok(
        method: UpdateInstallMethod, prev: &str, upd: String, target: &Path,
        backup: Option<&Path>, verified_sha256: String, restart_required: bool, message: String,
    ) -> Self {
        Self {
            ok: true, method, previous_version: prev.to_string(), updated_version: upd,
            target_exe: target.display().to_string(),
            backup_exe: backup.map(|p| p.display().to_string()).unwrap_or_default(),
            verified_sha256, relaunched: false, restart_required, message, error: String::new(),
        }
    }
    fn err(prev: &str, target: &str, error: String) -> Self {
        Self {
            ok: false, method: UpdateInstallMethod::AlreadyUpToDate,
            previous_version: prev.to_string(), updated_version: prev.to_string(),
            target_exe: target.to_string(), backup_exe: String::new(), verified_sha256: String::new(),
            relaunched: false, restart_required: false, message: String::new(), error,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApplyUpdateOptions {
    /// Only explicit developer requests may fall back to a local toolchain.
    pub allow_source_build: bool,
    pub data_dir: PathBuf,
    pub force_check: bool,
    pub force_reinstall: bool,
    pub relaunch: bool,
    pub target_exe_override: Option<PathBuf>,
    pub source_dir_override: Option<PathBuf>,
}

impl ApplyUpdateOptions {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(), force_check: true, force_reinstall: false, relaunch: true,
            target_exe_override: None, source_dir_override: None, allow_source_build: false,
        }
    }
}

// ── SemVer Parsing & Ordering ────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer { pub major: u64, pub minor: u64, pub patch: u64, pub prerelease: Option<String> }

fn parse_numeric_prefix(part: &str) -> Option<u64> {
    let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then(|| digits.parse().ok()).flatten()
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let clean = raw.trim().trim_start_matches(['v', 'V']);
        if clean.is_empty() || !clean.as_bytes()[0].is_ascii_digit() { return None; }
        let no_build = clean.split_once('+').map_or(clean, |(a, _)| a);
        let (core, prerelease) = match no_build.split_once('-') {
            Some((c, p)) if !p.trim().is_empty() => (c, Some(p.trim().to_string())),
            Some((c, _)) => (c, None),
            None => (no_build, None),
        };
        let mut parts = core.split('.');
        Some(Self {
            major: parse_numeric_prefix(parts.next()?)?,
            minor: parts.next().and_then(parse_numeric_prefix).unwrap_or(0),
            patch: parts.next().and_then(parse_numeric_prefix).unwrap_or(0),
            prerelease,
        })
    }
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let (mut ai, mut bi) = (a.split('.'), b.split('.'));
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != Ordering::Equal { return ord; }
            }
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| {
            match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => cmp_prerelease(a, b),
            }
        })
    }
}
impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> { Some(self.cmp(other)) }
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let Some(l) = SemVer::parse(latest) else { return false; };
    SemVer::parse(current).is_none_or(|c| l > c)
}

pub fn normalize_version_tag(raw: &str) -> String { raw.trim().trim_start_matches(['v', 'V']).to_string() }

// ── Strict URL & Remote Allowlist Validation ─────────────────────────────────

pub(crate) fn parse_strict_https_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    // Check raw path BEFORE `Url::parse` normalizes dot-segments or percent-encoded dots.
    let after = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("HTTPS://"))?;
    let path_lower = after.split(['?', '#']).next().unwrap_or(after).to_ascii_lowercase();
    if ["\\", "..", "%2e", "%5c"].iter().any(|bad| path_lower.contains(bad)) { return None; }
    let u = Url::parse(trimmed).ok()?;
    if !u.scheme().eq_ignore_ascii_case("https") || !u.username().is_empty() || u.password().is_some() || u.port().is_some() {
        return None;
    }
    if u.path().contains('\\') || u.path().contains("..") { return None; }
    if u.path_segments().is_some_and(|mut segs| segs.any(|s| s == "." || s == ".." || s.contains("%2e") || s.contains("%2E"))) {
        return None;
    }
    Some(u)
}

fn parsed_host_path(raw: &str) -> Option<(String, String)> {
    let u = parse_strict_https_url(raw)?;
    Some((u.host_str()?.to_ascii_lowercase(), u.path().to_ascii_lowercase()))
}

pub fn is_allowed_metadata_url(raw: &str) -> bool {
    parsed_host_path(raw).is_some_and(|(h, p)| match h.as_str() {
        "api.github.com" => p.starts_with("/repos/leftx1/rust-clip/"),
        "raw.githubusercontent.com" => p.starts_with("/leftx1/rust-clip/"),
        _ => false,
    })
}

pub fn is_allowed_download_url(raw: &str) -> bool {
    parsed_host_path(raw).is_some_and(|(h, p)| match h.as_str() {
        "github.com" => p.starts_with("/leftx1/rust-clip/releases/download/") || p.starts_with("/leftx1/rust-clip/archive/"),
        "codeload.github.com" => p.starts_with("/leftx1/rust-clip/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => !p.is_empty() && p != "/",
        _ => false,
    })
}

pub fn is_allowed_repo_html_url(raw: &str) -> bool {
    parsed_host_path(raw).is_some_and(|(h, p)| h == "github.com" && (p == "/leftx1/rust-clip" || p.starts_with("/leftx1/rust-clip/")))
}

pub fn is_allowed_git_remote(remote_url: &str) -> bool {
    let s = remote_url.trim().trim_end_matches('/');
    let stripped = s.strip_suffix(".git").unwrap_or(s);
    if let Some((h, p)) = parsed_host_path(stripped) {
        return h == "github.com" && p == "/leftx1/rust-clip";
    }
    stripped.eq_ignore_ascii_case("git@github.com:leftx1/rust-clip")
        || stripped.eq_ignore_ascii_case("ssh://git@github.com/leftx1/rust-clip")
}

// ── Pure-Rust FIPS 180-4 SHA-256 ─────────────────────────────────────────────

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

struct Sha256 { h: [u32; 8], buf: [u8; 64], buf_len: usize, total_bits: u64 }

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64], buf_len: 0, total_bits: 0,
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap()); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (dst, src) in self.h.iter_mut().zip([a, b, c, d, e, f, g, h]) { *dst = dst.wrapping_add(src); }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 { let blk = self.buf; self.compress(&blk); self.buf_len = 0; }
        }
        while data.len() >= 64 {
            let blk: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
    }
    fn finalize_hex(mut self) -> String {
        let total = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);
        self.h.iter().fold(String::with_capacity(64), |mut s, w| {
            use std::fmt::Write;
            let _ = write!(&mut s, "{w:08x}");
            s
        })
    }
}

pub fn sha256_hex_bytes(data: &[u8]) -> String { let mut h = Sha256::new(); h.update(data); h.finalize_hex() }

pub fn sha256_hex_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("打开待校验文件失败: {e}"))?;
    let (mut h, mut buf) = (Sha256::new(), vec![0u8; 64 * 1024]);
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取待校验文件失败: {e}"))?;
        if n == 0 { return Ok(h.finalize_hex()); }
        h.update(&buf[..n]);
    }
}

fn is_sha256_hex(s: &str) -> bool { s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) }

pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    let target = Path::new(filename).file_name().and_then(OsStr::to_str).unwrap_or(filename).trim();
    if target.is_empty() { return None; }
    for raw in text.trim_start_matches('\u{feff}').lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let (hash, rest) = line.split_once(|c: char| c.is_ascii_whitespace())?;
        if !is_sha256_hex(hash.trim()) { continue; }
        let cleaned = rest.trim().trim_start_matches('*').trim_start_matches("./").trim_start_matches(".\\").trim();
        let base = Path::new(cleaned).file_name().and_then(OsStr::to_str).unwrap_or(cleaned);
        if base.eq_ignore_ascii_case(target) { return Some(hash.trim().to_ascii_lowercase()); }
    }
    None
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x.to_ascii_lowercase() ^ y.to_ascii_lowercase())) == 0
}

pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if !is_sha256_hex(&expected) { return Err("无效的 SHA-256 校验值格式".into()); }
    let actual = sha256_hex_file(path)?;
    if !ct_eq_hex(&actual, &expected) {
        return Err(format!("SHA-256 校验失败：期望 {expected}，实际 {actual}（已中止更新）"));
    }
    Ok(actual)
}

pub fn verify_pe_magic(path: &Path) -> Result<(), String> {
    let mut f = File::open(path).map_err(|e| format!("无法打开可执行文件校验魔数: {e}"))?;
    let mut header = [0u8; 2];
    f.read_exact(&mut header).map_err(|_| "下载或构建的文件不完整（长度不足 2 字节）".to_string())?;
    if &header != b"MZ" { return Err("文件不是有效的 Windows PE 可执行文件（缺少 MZ 魔数）".into()); }
    Ok(())
}

// ── Metadata Parsers ─────────────────────────────────────────────────────────

pub fn parse_cargo_toml_version(toml_text: &str) -> Option<String> {
    let mut section = String::new();
    for raw in toml_text.trim_start_matches('\u{feff}').lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if matches!(section.as_str(), "workspace.package" | "package")
            && let Some((k, v)) = line.split_once('=')
            && k.trim() == "version"
        {
            let val = v.trim().trim_matches('"').trim_matches('\'').trim();
            if SemVer::parse(val).is_some() { return Some(normalize_version_tag(val)); }
        }
    }
    None
}

pub fn extract_changelog_section(changelog_md: &str, version: &str) -> String {
    if changelog_md.trim().is_empty() { return String::new(); }
    let clean_ver = normalize_version_tag(version);
    let lines: Vec<&str> = changelog_md.trim_start_matches('\u{feff}').lines().collect();
    let mut sections: Vec<(String, usize, usize)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("## ") {
            if let Some(last) = sections.last_mut() { last.2 = idx; }
            sections.push((t.to_string(), idx + 1, lines.len()));
        }
    }
    if sections.is_empty() { return truncate_notes(changelog_md); }
    let picked = (!clean_ver.is_empty())
        .then(|| sections.iter().find(|(h, _, _)| h.contains(&format!("[{clean_ver}]")) || h.contains(&format!("v{clean_ver}")) || h.contains(&clean_ver)))
        .flatten().or_else(|| sections.first());
    picked.map(|(_, s, e)| truncate_notes(&lines[*s..*e].join("\n"))).unwrap_or_default()
}

fn truncate_notes(raw: &str) -> String {
    let (mut out, mut total_chars, mut prev_blank, mut truncated) = (Vec::<String>::new(), 0usize, true, false);
    for raw_line in raw.lines() {
        let ln = raw_line.trim_end();
        if ln.trim().is_empty() {
            if !prev_blank && !out.is_empty() { out.push(String::new()); total_chars += 1; }
            prev_blank = true;
            continue;
        }
        prev_blank = false;
        if out.len() >= MAX_RELEASE_NOTES_LINES { truncated = true; break; }
        let add = ln.chars().count() + usize::from(!out.is_empty());
        if total_chars + add > MAX_RELEASE_NOTES_CHARS {
            if out.is_empty() {
                let prefix: String = ln.chars().take(MAX_RELEASE_NOTES_CHARS - 1).collect();
                out.push(format!("{}…", prefix.trim_end()));
            }
            truncated = true;
            break;
        }
        out.push(ln.to_string());
        total_chars += add;
    }
    while out.last().is_some_and(String::is_empty) { out.pop(); }
    if truncated && out.last().is_some_and(|s| !s.ends_with('…')) { out.push("…".into()); }
    out.join("\n")
}

fn json_str(v: &Value, key: &str) -> String { v.get(key).and_then(Value::as_str).unwrap_or("").trim().to_string() }
fn json_repo_url(v: &Value, fallback: &str) -> String {
    v.get("html_url").and_then(Value::as_str).filter(|u| is_allowed_repo_html_url(u)).unwrap_or(fallback).to_string()
}

fn select_release_assets(assets: &[Value]) -> ((String, String, u64), String) {
    let (mut best_prio, mut best, mut checksums) = (u8::MAX, (String::new(), String::new(), 0u64), String::new());
    for a in assets {
        let (name, url, size) = (json_str(a, "name"), json_str(a, "browser_download_url"), a.get("size").and_then(Value::as_u64).unwrap_or(0));
        if name.is_empty() || !is_allowed_download_url(&url) { continue; }
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "sha256sums.txt" | "sha256sums" | "checksums.txt") { checksums = url; continue; }
        let win_x64 = lower.contains("windows") && ["x86_64", "amd64", "x64"].iter().any(|k| lower.contains(k));
        let prio = if lower == "rust-clip-windows-x86_64.exe" { 0 }
            else if lower.ends_with(".exe") && win_x64 { 1 }
            else if lower.ends_with(".exe") && lower.contains("rust-clip") { 2 }
            else if lower == "rust-clip-windows-x86_64.zip" { 3 }
            else if lower.ends_with(".zip") && win_x64 { 4 }
            else { u8::MAX };
        if prio < best_prio { best_prio = prio; best = (name, url, size); }
    }
    (best, checksums)
}

pub fn parse_github_release_json(
    body: &str, current_version: &str, local_commit_sha: &str, install_hint_fallback: &str, now_ms: i64,
) -> Result<UpdateCheckResult, String> {
    let val: Value = serde_json::from_str(body).map_err(|e| format!("解析 GitHub Release JSON 失败: {e}"))?;
    if val.get("draft").and_then(Value::as_bool).unwrap_or(false) { return Err("跳过草稿 Release".into()); }
    let tag_name = json_str(&val, "tag_name");
    let latest_version = normalize_version_tag(&tag_name);
    if SemVer::parse(&latest_version).is_none() { return Err(format!("GitHub Release 缺少有效版本号: {tag_name}")); }
    let assets = val.get("assets").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let ((asset_name, asset_url, asset_size), checksums_url) = select_release_assets(assets);

    let mut r = UpdateCheckResult::base(current_version, latest_version.clone(), UpdateSource::GitHubRelease, now_ms);
    r.has_update = is_newer_version(&latest_version, current_version);
    r.release_name = val.get("name").and_then(Value::as_str).unwrap_or(&tag_name).trim().to_string();
    r.release_tag = tag_name;
    r.release_url = json_repo_url(&val, RELEASES_HTML_URL);
    r.published_at = json_str(&val, "published_at");
    r.release_notes = truncate_notes(val.get("body").and_then(Value::as_str).unwrap_or(""));
    r.install_hint = if asset_url.is_empty() { install_hint_fallback.into() } else { "release_binary".into() };
    (r.asset_name, r.asset_url, r.asset_size, r.checksums_url) = (asset_name, asset_url, asset_size, checksums_url);
    r.local_commit_sha = local_commit_sha.to_string();
    Ok(r)
}

pub fn parse_github_commit_json(body: &str) -> Result<(String, String, String, String), String> {
    let val: Value = serde_json::from_str(body).map_err(|e| format!("解析 GitHub Commit JSON 失败: {e}"))?;
    let sha = json_str(&val, "sha");
    if !is_hex_sha(&sha) { return Err("GitHub Commit JSON 缺少有效 sha".into()); }
    let commit = val.get("commit");
    let first_line = commit.and_then(|c| c.get("message")).and_then(Value::as_str)
        .unwrap_or("").trim().lines().next().unwrap_or("").trim().to_string();
    let date = commit.and_then(|c| c.get("committer").or_else(|| c.get("author")))
        .and_then(|a| a.get("date")).and_then(Value::as_str).unwrap_or("").trim().to_string();
    Ok((sha, first_line, date, json_repo_url(&val, REPO_HTML_URL)))
}

fn is_hex_sha(s: &str) -> bool { s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit()) }
fn commits_differ(local_sha: &str, remote_sha: &str) -> bool {
    let (l, r) = (local_sha.trim(), remote_sha.trim());
    l.len() >= 7 && r.len() >= 7 && !l[..l.len().min(r.len())].eq_ignore_ascii_case(&r[..l.len().min(r.len())])
}

// ── Proxy Detection & Secure Native HTTPS Transport (System32 curl.exe) ──────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse { pub status: u16, pub body: String }

pub(crate) fn system32_tool(name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        for root in [env::var("SystemRoot").ok(), env::var("WINDIR").ok(), Some(r"C:\Windows".into())].into_iter().flatten() {
            let p = PathBuf::from(root).join("System32").join(name);
            if p.is_file() { return p; }
        }
    }
    PathBuf::from(name)
}

pub(crate) fn configure_hidden_cmd(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

fn run_hidden(tool: impl AsRef<OsStr>, args: &[impl AsRef<OsStr>], cwd: Option<&Path>, label: &str) -> Result<Output, String> {
    let mut cmd = Command::new(tool);
    configure_hidden_cmd(&mut cmd);
    cmd.args(args);
    if let Some(dir) = cwd { cmd.current_dir(dir); }
    cmd.output().map_err(|e| format!("{label}: {e}"))
}

pub fn normalize_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let candidate = if trimmed.contains("://") { trimmed.to_string() } else { format!("http://{trimmed}") };
    let parsed = Url::parse(&candidate).ok()?;
    let valid_scheme = matches!(parsed.scheme().to_ascii_lowercase().as_str(), "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a");
    if !valid_scheme || parsed.host_str().unwrap_or("").is_empty() { return None; }
    let _ = parsed.port_or_known_default()?;
    Some(candidate.trim_end_matches('/').to_string())
}

pub fn parse_win_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() { return None; }
    if !trimmed.contains('=') { return normalize_proxy_url(trimmed); }
    let (mut http_proxy, mut socks_proxy) = (None, None);
    for part in trimmed.split(';') {
        let Some((scheme, addr)) = part.split_once('=') else { continue; };
        let (scheme, addr) = (scheme.trim().to_ascii_lowercase(), addr.trim());
        if addr.is_empty() { continue; }
        if scheme == "https" {
            if let Some(u) = normalize_proxy_url(addr) { return Some(u); }
        } else if scheme == "http" {
            http_proxy = normalize_proxy_url(addr);
        } else if scheme.starts_with("socks") && socks_proxy.is_none() {
            let s = if addr.contains("://") { addr.to_string() } else { format!("socks5://{addr}") };
            socks_proxy = normalize_proxy_url(&s);
        }
    }
    http_proxy.or(socks_proxy)
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<String> {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(h: isize, sub: *const u16, opts: u32, sam: u32, out: *mut isize) -> i32;
        fn RegQueryValueExW(h: isize, name: *const u16, res: *mut u32, ty: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegCloseKey(h: isize) -> i32;
    }
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<_>>();
    unsafe {
        let mut hkey: isize = 0;
        if RegOpenKeyExW(-0x7fff_ffff_isize, wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings").as_ptr(), 0, 0x20019, &mut hkey) != 0 {
            return None;
        }
        let (mut enabled, mut en_len, mut ty) = (0u32, 4u32, 0u32);
        let ok_en = RegQueryValueExW(hkey, wide("ProxyEnable").as_ptr(), std::ptr::null_mut(), &mut ty, (&mut enabled as *mut u32).cast(), &mut en_len) == 0 && enabled != 0;
        let mut buf = vec![0u16; 512];
        let mut byte_len = (buf.len() * 2) as u32;
        let ok_srv = ok_en && RegQueryValueExW(hkey, wide("ProxyServer").as_ptr(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr().cast(), &mut byte_len) == 0 && byte_len >= 2;
        RegCloseKey(hkey);
        ok_srv.then(|| parse_win_proxy_server(String::from_utf16_lossy(&buf[..(byte_len as usize / 2).min(buf.len())]).trim_end_matches('\0'))).flatten()
    }
}
#[cfg(not(windows))]
fn read_windows_system_proxy() -> Option<String> { None }

fn resolve_proxy_routes() -> Vec<Option<String>> {
    let mut routes = Vec::new();
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(val) = env::var(key) && let Some(norm) = normalize_proxy_url(&val) && !routes.contains(&Some(norm.clone())) {
            routes.push(Some(norm));
        }
    }
    if routes.is_empty() && let Some(sys_proxy) = read_windows_system_proxy() { routes.push(Some(sys_proxy)); }
    routes.push(None); // Direct fallback when a proxy fails to connect.
    routes
}

fn curl_single_hop_to_file(
    url: &str, dest: &Path, timeout_secs: u64, extra_headers: &[(&str, &str)], proxy: Option<&str>,
) -> Result<(u16, String), String> {
    let mut cmd = Command::new(system32_tool("curl.exe"));
    configure_hidden_cmd(&mut cmd);
    // `-q` MUST be first so `~/.curlrc` cannot alter TLS/headers/auth.
    cmd.arg("-q").arg("-sS")
        .args(["--proto", "=https", "--proto-redir", "=https", "--max-redirs", "0"])
        .args(["--connect-timeout", &timeout_secs.clamp(2, 10).to_string()])
        .args(["--max-time", &timeout_secs.max(3).to_string()])
        .args(["-A", USER_AGENT]);
    for (k, v) in extra_headers { cmd.arg("-H").arg(format!("{k}: {v}")); }
    match proxy {
        Some(p) => { cmd.args(["--proxy", p]); }
        None => { cmd.args(["--noproxy", "*"]); }
    }
    let out = cmd.arg("-o").arg(dest).args(["-w", "%{http_code}\n%{redirect_url}"]).arg(url)
        .output().map_err(|e| format!("调用系统 curl.exe 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() { format!("HTTPS 请求失败（退出码 {:?}）", out.status.code()) } else { stderr });
    }
    let meta = String::from_utf8_lossy(&out.stdout);
    let mut lines = meta.lines();
    let code_str = lines.next().unwrap_or("").trim();
    let status = code_str.parse::<u16>().map_err(|_| format!("无法解析 HTTP 状态码: {code_str}"))?;
    Ok((status, lines.next().unwrap_or("").trim().to_string()))
}

fn https_get_to_file_checked<V: Fn(&str) -> bool>(
    initial_url: &str, dest: &Path, timeout_secs: u64, extra_headers: &[(&str, &str)], allow_url: V,
) -> Result<u16, String> {
    if !allow_url(initial_url) { return Err(format!("拒绝访问未授权地址: {initial_url}")); }
    let mut last_err = String::new();
    for route in resolve_proxy_routes() {
        let (mut current_url, mut hops) = (initial_url.to_string(), 0usize);
        loop {
            if !allow_url(&current_url) {
                let _ = fs::remove_file(dest);
                return Err(format!("拒绝跳转至未授权地址: {current_url}"));
            }
            match curl_single_hop_to_file(&current_url, dest, timeout_secs, extra_headers, route.as_deref()) {
                Ok((status, redirect)) if matches!(status, 301 | 302 | 303 | 307 | 308) && !redirect.is_empty() => {
                    hops += 1;
                    if hops > MAX_REDIRECT_HOPS {
                        let _ = fs::remove_file(dest);
                        return Err("HTTPS 重定向次数超过上限".into());
                    }
                    let next_url = Url::parse(&current_url).and_then(|b| b.join(&redirect)).map(|u| u.to_string()).unwrap_or(redirect);
                    if !allow_url(&next_url) {
                        let _ = fs::remove_file(dest);
                        return Err(format!("拒绝跳转至未授权地址: {next_url}"));
                    }
                    current_url = next_url;
                }
                Ok((status, _)) => return Ok(status),
                Err(e) => { last_err = e; break; }
            }
        }
    }
    let _ = fs::remove_file(dest);
    Err(if last_err.is_empty() { "HTTPS 请求失败".into() } else { last_err })
}

pub(crate) fn fetch_https_text_checked<V: Fn(&str) -> bool>(
    url: &str, timeout_secs: u64, extra_headers: &[(&str, &str)], allow_url: V,
) -> Result<(u16, String), String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = env::temp_dir().join(format!("rust_clip_https_{}_{}.tmp", std::process::id(), seq));
    let status = https_get_to_file_checked(url, &tmp, timeout_secs, extra_headers, allow_url)?;
    let mut buf = Vec::new();
    let read_res = File::open(&tmp).and_then(|f| f.take((MAX_METADATA_BYTES + 1) as u64).read_to_end(&mut buf));
    let _ = fs::remove_file(&tmp);
    read_res.map_err(|e| format!("读取响应内容失败: {e}"))?;
    if buf.len() > MAX_METADATA_BYTES { return Err("响应超过安全大小上限 (2 MiB)".into()); }
    Ok((status, String::from_utf8_lossy(&buf).trim_start_matches('\u{feff}').to_string()))
}

fn default_fetch_metadata(url: &str, timeout_secs: u64) -> Result<HttpResponse, String> {
    let headers: &[(&str, &str)] = if url.starts_with("https://api.github.com/") {
        &[("Accept", "application/vnd.github+json"), ("X-GitHub-Api-Version", "2022-11-28"), ("Cache-Control", "no-cache")]
    } else {
        &[("Cache-Control", "no-cache")]
    };
    let (status, body) = fetch_https_text_checked(url, timeout_secs, headers, is_allowed_metadata_url)?;
    Ok(HttpResponse { status, body })
}

fn default_download_file(url: &str, dest: &Path, timeout_secs: u64) -> Result<(), String> {
    if let Some(parent) = dest.parent() { fs::create_dir_all(parent).map_err(|e| format!("创建下载目录失败: {e}"))?; }
    let part = dest.with_file_name(format!("{}.part", dest.file_name().and_then(OsStr::to_str).unwrap_or("asset")));
    let _ = fs::remove_file(&part);
    let status = https_get_to_file_checked(url, &part, timeout_secs, &[("Accept", "application/octet-stream")], is_allowed_download_url)?;
    if !(200..=299).contains(&status) {
        let _ = fs::remove_file(&part);
        return Err(format!("下载失败：服务器返回 HTTP {status}"));
    }
    let _ = fs::remove_file(dest);
    fs::rename(&part, dest).map_err(|e| { let _ = fs::remove_file(&part); format!("保存下载文件失败: {e}") })
}

// ── Local Cache & Git Environment Detection ──────────────────────────────────

pub fn update_cache_path(data_dir: &Path) -> PathBuf { data_dir.join(UPDATE_CACHE_FILENAME) }

pub fn load_cached_update_status(data_dir: &Path) -> Option<UpdateCheckResult> {
    let mut cached: UpdateCheckResult = serde_json::from_str(&fs::read_to_string(update_cache_path(data_dir)).ok()?).ok()?;
    cached.from_cache = true;
    Some(cached)
}

pub fn is_update_cache_stale(data_dir: &Path) -> bool {
    is_update_cache_stale_at(data_dir, current_app_version(), now_epoch_ms())
}

pub fn is_update_cache_stale_at(data_dir: &Path, current_version: &str, now_ms: i64) -> bool {
    let Some(c) = load_cached_update_status(data_dir) else { return true; };
    let age_ms = now_ms - c.checked_at_ms;
    !c.ok || c.current_version != normalize_version_tag(current_version) || !(0..CHECK_TTL_SECS * 1000).contains(&age_ms)
}

fn write_cache_atomic(data_dir: &Path, result: &UpdateCheckResult) {
    if fs::create_dir_all(data_dir).is_err() { return; }
    let (path, tmp) = (update_cache_path(data_dir), data_dir.join(format!(".{UPDATE_CACHE_FILENAME}.{}.tmp", std::process::id())));
    if let Ok(json) = serde_json::to_string_pretty(result) && fs::write(&tmp, json).is_ok() {
        if fs::rename(&tmp, &path).is_err() { let _ = fs::remove_file(&path); let _ = fs::rename(&tmp, &path); }
        let _ = fs::remove_file(&tmp);
    }
}

fn looks_like_rust_clip_repo(dir: &Path) -> bool {
    dir.join(".git").exists()
        && fs::read_to_string(dir.join("Cargo.toml")).is_ok_and(|s| s.contains("crates/clip-app") && s.contains("crates/clip-core"))
}

pub fn detect_git_repo_root(exe_path: Option<&Path>, source_override: Option<&Path>) -> Option<PathBuf> {
    if let Some(ov) = source_override.filter(|p| looks_like_rust_clip_repo(p)) { return Some(ov.to_path_buf()); }
    if let Some(found) = exe_path.and_then(|e| e.ancestors().skip(1).take(5).find(|a| looks_like_rust_clip_repo(a))) {
        return Some(found.to_path_buf());
    }
    env::var("LOCALAPPDATA").ok().map(|l| PathBuf::from(l).join("Programs").join("RustClip").join("src")).filter(|p| looks_like_rust_clip_repo(p))
}

fn read_git_head_sha(repo_root: &Path) -> Option<String> {
    let out = run_hidden("git", &["-C", &repo_root.to_string_lossy(), "rev-parse", "HEAD"], None, "git").ok()?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && is_hex_sha(&sha)).then_some(sha)
}

// ── Public Check-for-Updates API ─────────────────────────────────────────────

pub fn check_for_updates(data_dir: &Path, force: bool) -> UpdateCheckResult {
    check_release_with(data_dir, force, current_app_version(), now_epoch_ms(), default_fetch_metadata)
}

fn check_release_with(
    data_dir: &Path, force: bool, version: &str, now: i64,
    mut fetch: impl FnMut(&str, u64) -> Result<HttpResponse, String>,
) -> UpdateCheckResult {
    if !force && let Some(c) = load_cached_update_status(data_dir)
        && c.has_windows_release() && c.current_version == normalize_version_tag(version)
        && (0..CHECK_TTL_SECS * 1000).contains(&(now - c.checked_at_ms))
    {
        return c;
    }
    let error = |msg: &str| UpdateCheckResult::err(version, "", "release_binary", now, None, msg.to_owned());
    let response = match fetch(RELEASE_LATEST_API_URL, DEFAULT_TIMEOUT_SECS) {
        Ok(r) if r.status == 200 => r,
        Ok(r) if matches!(r.status, 403 | 429) => return error("GitHub 暂时限制访问，请稍后重试或手动下载 Windows 版。"),
        Ok(r) if r.status == 404 => return error("暂未找到正式发布的 Windows 版，请稍后再检查。"),
        _ => return error("暂时无法连接 GitHub，请重试或手动下载 Windows 版。"),
    };
    let Ok(release) = parse_github_release_json(&response.body, version, "", "release_binary", now) else {
        return error("无法读取正式版信息，请稍后重试或手动下载 Windows 版。");
    };
    if !release.has_windows_release() {
        return error("Windows 程序或校验文件尚未就绪，请稍后重试。");
    }
    write_cache_atomic(data_dir, &release);
    release
}

pub fn check_with_source_fallback(data_dir: &Path, force: bool) -> UpdateCheckResult {
    let repo_root = detect_git_repo_root(env::current_exe().ok().as_deref(), None);
    let local_sha = repo_root.as_deref().and_then(read_git_head_sha).unwrap_or_default();
    let hint = if repo_root.is_some() { "git_source" } else { "source_zip" };
    check_for_updates_with(data_dir, force, current_app_version(), &local_sha, hint, now_epoch_ms(), default_fetch_metadata)
}

pub fn check_for_updates_with<F: FnMut(&str, u64) -> Result<HttpResponse, String>>(
    data_dir: &Path, force: bool, current_version: &str, local_commit_sha: &str,
    install_hint_fallback: &str, now_ms: i64, mut fetch_fn: F,
) -> UpdateCheckResult {
    let cur_ver = normalize_version_tag(current_version);
    let cached = load_cached_update_status(data_dir);
    if !force && let Some(mut c) = cached.clone()
        && c.ok && c.current_version == cur_ver && (0..CHECK_TTL_SECS * 1000).contains(&(now_ms - c.checked_at_ms))
    {
        c.from_cache = true;
        c.local_commit_sha = local_commit_sha.to_string();
        if c.source == UpdateSource::MainBranch && !c.remote_commit_sha.is_empty() {
            c.has_newer_commit = commits_differ(local_commit_sha, &c.remote_commit_sha);
        }
        return c;
    }

    let rate_limited = match fetch_fn(RELEASE_LATEST_API_URL, DEFAULT_TIMEOUT_SECS) {
        Ok(resp) if resp.status == 200 => match parse_github_release_json(&resp.body, &cur_ver, local_commit_sha, install_hint_fallback, now_ms) {
            Ok(result) => { write_cache_atomic(data_dir, &result); return result; }
            Err(e) => { tracing::warn!(error = %e, "failed to parse GitHub release JSON; falling back to main branch"); false }
        },
        Ok(resp) if matches!(resp.status, 404 | 403 | 429) => matches!(resp.status, 403 | 429),
        Ok(resp) => return UpdateCheckResult::err(&cur_ver, local_commit_sha, install_hint_fallback, now_ms, cached.as_ref(), format!("GitHub Releases API 返回异常状态 HTTP {}", resp.status)),
        Err(e) => return UpdateCheckResult::err(&cur_ver, local_commit_sha, install_hint_fallback, now_ms, cached.as_ref(), format!("检查更新失败（无法连接 GitHub）：{e}")),
    };
    check_main_branch_fallback(data_dir, &cur_ver, local_commit_sha, install_hint_fallback, now_ms, rate_limited, &mut fetch_fn)
        .unwrap_or_else(|| UpdateCheckResult::err(&cur_ver, local_commit_sha, install_hint_fallback, now_ms, cached.as_ref(), "未能解析云端版本信息，请稍后重试".into()))
}

fn check_main_branch_fallback<F: FnMut(&str, u64) -> Result<HttpResponse, String>>(
    data_dir: &Path, cur_ver: &str, local_sha: &str, install_hint: &str, now_ms: i64, skip_api_commit: bool, fetch_fn: &mut F,
) -> Option<UpdateCheckResult> {
    let cargo_resp = fetch_fn(RAW_CARGO_TOML_URL, DEFAULT_TIMEOUT_SECS).ok().filter(|r| r.status == 200)?;
    let remote_ver = parse_cargo_toml_version(&cargo_resp.body)?;
    let empty_commit = || (String::new(), String::new(), String::new(), REPO_HTML_URL.to_string());
    let (remote_sha, commit_msg, commit_date, commit_url) = if !skip_api_commit {
        fetch_fn(COMMITS_MAIN_API_URL, DEFAULT_TIMEOUT_SECS).ok().filter(|r| r.status == 200)
            .and_then(|r| parse_github_commit_json(&r.body).ok()).unwrap_or_else(empty_commit)
    } else { empty_commit() };
    let changelog = fetch_fn(RAW_CHANGELOG_URL, DEFAULT_TIMEOUT_SECS).ok().filter(|r| r.status == 200)
        .map(|r| extract_changelog_section(&r.body, &remote_ver)).unwrap_or_default();

    let mut r = UpdateCheckResult::base(cur_ver, remote_ver.clone(), UpdateSource::MainBranch, now_ms);
    r.has_update = is_newer_version(&remote_ver, cur_ver);
    r.has_newer_commit = commits_differ(local_sha, &remote_sha);
    r.release_tag = format!("v{remote_ver}");
    r.release_name = format!("main 分支 (v{remote_ver})");
    r.release_url = commit_url;
    r.release_notes = if !changelog.is_empty() { changelog } else if !commit_msg.is_empty() { format!("最新主干提交：{commit_msg}") } else { String::new() };
    r.published_at = commit_date.clone();
    (r.local_commit_sha, r.remote_commit_sha, r.remote_commit_message, r.remote_commit_date) = (local_sha.into(), remote_sha, commit_msg, commit_date);
    r.install_hint = install_hint.into();
    write_cache_atomic(data_dir, &r);
    Some(r)
}

// ── Safe Archive Extraction (Zip-Slip Guard + System32 tar.exe) ──────────────

pub fn is_safe_archive_entry(entry: &str) -> bool {
    let t = entry.trim();
    let b = t.as_bytes();
    if t.is_empty() || t.contains('\0') || t.starts_with(['/', '\\']) || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
        return false;
    }
    let normalized = t.replace('\\', "/");
    let path = Path::new(&normalized);
    !normalized.split('/').any(|seg| seg == "..")
        && !path.is_absolute()
        && !path.components().any(|c| matches!(c, Component::ParentDir | Component::Prefix(_) | Component::RootDir))
}

fn safe_extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let tar = system32_tool("tar.exe");
    let list_out = run_hidden(&tar, &[OsStr::new("-tf"), zip_path.as_os_str()], None, "检查压缩包内容失败（tar.exe）")?;
    if !list_out.status.success() {
        return Err(format!("无法读取压缩包目录: {}", String::from_utf8_lossy(&list_out.stderr).trim()));
    }
    let mut entry_count = 0usize;
    for trimmed in String::from_utf8_lossy(&list_out.stdout).lines().map(str::trim).filter(|l| !l.is_empty()) {
        entry_count += 1;
        if !is_safe_archive_entry(trimmed) { return Err(format!("拒绝不安全的压缩包路径: {trimmed}")); }
    }
    if entry_count == 0 { return Err("压缩包为空".into()); }
    fs::create_dir_all(dest_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    let ex_out = run_hidden(&tar, &[OsStr::new("-xf"), zip_path.as_os_str(), OsStr::new("-C"), dest_dir.as_os_str()], None, "解压压缩包失败（tar.exe）")?;
    if !ex_out.status.success() {
        return Err(format!("解压更新包失败: {}", String::from_utf8_lossy(&ex_out.stderr).trim()));
    }
    Ok(())
}

fn find_exe_recursive(dir: &Path, max_depth: usize) -> Option<PathBuf> {
    let (mut subdirs, mut fallback) = (Vec::new(), None);
    for p in fs::read_dir(dir).ok()?.flatten().map(|e| e.path()) {
        if p.is_file() {
            let name = p.file_name().and_then(OsStr::to_str).unwrap_or("").to_ascii_lowercase();
            if matches!(name.as_str(), "rust-clip.exe" | "rust-clip-windows-x86_64.exe") { return Some(p); }
            if name.ends_with(".exe") && name.contains("rust-clip") && fallback.is_none() { fallback = Some(p); }
        } else if p.is_dir() && max_depth > 0 { subdirs.push(p); }
    }
    fallback.or_else(|| subdirs.into_iter().find_map(|s| find_exe_recursive(&s, max_depth - 1)))
}

// ── Atomic Binary Swap, Stale Cleanup & Safe Relaunch ────────────────────────

pub fn backup_path_for(target_exe: &Path) -> PathBuf {
    let fname = target_exe.file_name().and_then(OsStr::to_str).unwrap_or("rust-clip.exe");
    target_exe.with_file_name(format!("{fname}.old"))
}

pub fn cleanup_stale_old_binary_for(exe_path: &Path) -> bool {
    let old = backup_path_for(exe_path);
    let mut removed_old = old.exists() && fs::remove_file(&old).is_ok();
    if let (Some(parent), Some(base)) = (exe_path.parent(), exe_path.file_name().and_then(OsStr::to_str))
        && let Ok(entries) = fs::read_dir(parent)
    {
        let prefix = format!("{base}.");
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix) && (name.ends_with(".upd.tmp") || name.ends_with(".old"))
                && fs::remove_file(entry.path()).is_ok() && name.ends_with(".old")
            {
                removed_old = true;
            }
        }
    }
    removed_old
}

pub fn cleanup_stale_old_binary() -> bool {
    env::current_exe().ok().is_some_and(|exe| cleanup_stale_old_binary_for(&exe))
}

pub fn atomic_swap_executable(staged_exe: &Path, target_exe: &Path) -> Result<PathBuf, String> {
    verify_pe_magic(staged_exe)?;
    let parent = target_exe.parent().ok_or_else(|| "目标可执行文件路径缺少父目录".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败: {e}"))?;
    let base = target_exe.file_name().and_then(OsStr::to_str).unwrap_or("rust-clip.exe");
    let same_vol_tmp = target_exe.with_file_name(format!("{base}.{}.{}.upd.tmp", std::process::id(), now_epoch_ms()));
    fs::copy(staged_exe, &same_vol_tmp).map_err(|e| format!("复制更新程序到目标目录失败: {e}"))?;

    let mut backup = backup_path_for(target_exe);
    if backup.exists() && fs::remove_file(&backup).is_err() {
        backup = target_exe.with_file_name(format!("{base}.{}.old", std::process::id()));
        let _ = fs::remove_file(&backup);
    }
    let had_target = target_exe.exists();
    if had_target && let Err(e) = fs::rename(target_exe, &backup) {
        let _ = fs::remove_file(&same_vol_tmp);
        return Err(format!("备份正在运行的旧程序失败: {e}"));
    }
    if let Err(e) = fs::rename(&same_vol_tmp, target_exe) {
        if had_target { let _ = fs::rename(&backup, target_exe); }
        let _ = fs::remove_file(&same_vol_tmp);
        return Err(format!("替换新版本可执行文件失败（已回滚）: {e}"));
    }
    Ok(backup)
}

pub fn spawn_relaunch_after_update(target_exe: &Path, data_dir: Option<&Path>, wait_pid: u32) -> io::Result<()> {
    let mut cmd = Command::new(target_exe);
    configure_hidden_cmd(&mut cmd);
    if let Some(dir) = data_dir { cmd.arg("--data-dir").arg(dir); }
    cmd.arg("--minimized").arg("--wait-pid").arg(wait_pid.to_string()).spawn().map(|_| ())
}

// ── Public Cloud Pull Self-Update API ────────────────────────────────────────

fn tool_available(tool: &str) -> bool {
    run_hidden(tool, &["--version"], None, tool).is_ok_and(|o| o.status.success())
}

fn path_is_inside(path: &Path, dir: &Path) -> bool {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        .starts_with(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()))
}

pub fn apply_cloud_update(options: &ApplyUpdateOptions) -> UpdateApplyResult {
    let Some(target_exe) = options.target_exe_override.clone().or_else(|| env::current_exe().ok()) else {
        return UpdateApplyResult::err(current_app_version(), "", "无法定位当前运行的可执行文件路径".into());
    };
    let target_str = target_exe.display().to_string();
    let Ok(_guard) = apply_update_mutex().try_lock() else {
        return UpdateApplyResult::err(current_app_version(), &target_str, "已有更新任务正在进行中，请稍候".into());
    };
    let check = if options.allow_source_build {
        check_with_source_fallback(&options.data_dir, options.force_check)
    } else {
        check_for_updates(&options.data_dir, options.force_check)
    };
    if !check.ok { return UpdateApplyResult::err(&check.current_version, &target_str, check.error); }
    if !options.force_reinstall && !check.has_any_cloud_update() {
        return UpdateApplyResult::ok(
            UpdateInstallMethod::AlreadyUpToDate, &check.current_version, check.current_version.clone(),
            &target_exe, None, String::new(), false,
            format!("当前已是最新版本 v{}，无需更新（如需强制重装可使用 --force）", check.current_version),
        );
    }

    let run_stage = options.data_dir.join("updates").join("staging").join(format!("run-{}-{}", std::process::id(), now_epoch_ms()));
    if let Err(e) = fs::create_dir_all(&run_stage) {
        return UpdateApplyResult::err(&check.current_version, &target_str, format!("创建更新暂存目录失败: {e}"));
    }
    let res = if check.source == UpdateSource::GitHubRelease && !check.asset_url.is_empty() && is_allowed_download_url(&check.asset_url) {
        apply_release_binary_with(&check, &run_stage, &target_exe, default_download_file)
    } else if !options.allow_source_build {
        Err("Windows 程序尚未就绪，请稍后重试。".into())
    } else if let Some(repo) = detect_git_repo_root(Some(&target_exe), options.source_dir_override.as_deref()) {
        apply_git_source_rebuild(&check, &repo, &options.data_dir, &target_exe)
    } else {
        apply_source_zip_rebuild(&check, &run_stage, &options.data_dir, &target_exe, default_download_file)
    };
    let _ = fs::remove_dir_all(&run_stage);
    let mut final_res = match res {
        Ok(r) => r,
        Err(err) => return UpdateApplyResult::err(&check.current_version, &target_str, err),
    };

    let mut updated_cache = check.clone();
    updated_cache.current_version = final_res.updated_version.clone();
    (updated_cache.has_update, updated_cache.has_newer_commit, updated_cache.checked_at_ms) = (false, false, now_epoch_ms());
    write_cache_atomic(&options.data_dir, &updated_cache);

    if options.relaunch {
        final_res.restart_required = true;
        match spawn_relaunch_after_update(&target_exe, Some(&options.data_dir), std::process::id()) {
            Ok(()) => final_res.relaunched = true,
            Err(e) => final_res.message = format!("{}（自动拉起新进程失败：{e}，请手动重启 RustClip）", final_res.message),
        }
    }
    final_res
}

pub fn apply_release_binary_with<D: FnMut(&str, &Path, u64) -> Result<(), String>>(
    check: &UpdateCheckResult, staging_dir: &Path, target_exe: &Path, mut download_fn: D,
) -> Result<UpdateApplyResult, String> {
    if !is_allowed_download_url(&check.asset_url) {
        return Err(format!("拒绝从非授权地址下载更新包: {}", check.asset_url));
    }
    let asset_name = if check.asset_name.trim().is_empty() { "rust-clip-windows-x86_64.exe" } else { check.asset_name.trim() };
    let safe_name = Path::new(asset_name).file_name().and_then(OsStr::to_str)
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .ok_or_else(|| format!("非法资产文件名: {asset_name}"))?;
    fs::create_dir_all(staging_dir).map_err(|e| format!("创建暂存目录失败: {e}"))?;
    let downloaded_path = staging_dir.join(safe_name);
    download_fn(&check.asset_url, &downloaded_path, DOWNLOAD_TIMEOUT_SECS)?;

    let mut verified_sha256 = String::new();
    if !check.checksums_url.is_empty() {
        if !is_allowed_download_url(&check.checksums_url) {
            return Err(format!("拒绝从非授权地址下载校验清单: {}", check.checksums_url));
        }
        let sums_path = staging_dir.join("SHA256SUMS.txt");
        download_fn(&check.checksums_url, &sums_path, DEFAULT_TIMEOUT_SECS * 2)
            .map_err(|e| format!("下载 SHA256SUMS.txt 失败（强制校验已中止更新）: {e}"))?;
        let sums_text = fs::read_to_string(&sums_path).map_err(|e| format!("读取 SHA256SUMS.txt 失败: {e}"))?;
        let expected = parse_sha256sums(&sums_text, safe_name)
            .ok_or_else(|| format!("SHA256SUMS.txt 中未找到 {safe_name} 的校验值（强制校验已中止更新）"))?;
        verified_sha256 = verify_file_sha256(&downloaded_path, &expected)?;
    }
    let staged_exe = if safe_name.to_ascii_lowercase().ends_with(".zip") {
        let extract_dir = staging_dir.join("extracted");
        safe_extract_zip(&downloaded_path, &extract_dir)?;
        find_exe_recursive(&extract_dir, 3).ok_or_else(|| "更新压缩包中未找到 rust-clip.exe".to_string())?
    } else { downloaded_path };

    verify_pe_magic(&staged_exe)?;
    let backup = atomic_swap_executable(&staged_exe, target_exe)?;
    let label = if verified_sha256.is_empty() { "PE" } else { "SHA-256" };
    Ok(UpdateApplyResult::ok(
        UpdateInstallMethod::ReleaseBinary, &check.current_version, check.latest_version.clone(),
        target_exe, Some(&backup), verified_sha256, true,
        format!("已拉取并切换至预编译版本 v{}（{label} 校验通过）", check.latest_version),
    ))
}

fn build_and_swap_from_source(
    check: &UpdateCheckResult, repo_dir: &Path, build_target: &Path, target_exe: &Path,
    method: UpdateInstallMethod, msg_prefix: &str,
) -> Result<UpdateApplyResult, String> {
    let built_exe = run_cargo_release_build(repo_dir, build_target)?;
    let updated_ver = fs::read_to_string(repo_dir.join("Cargo.toml")).ok()
        .and_then(|s| parse_cargo_toml_version(&s)).unwrap_or_else(|| check.latest_version.clone());
    let backup = atomic_swap_executable(&built_exe, target_exe)?;
    Ok(UpdateApplyResult::ok(
        method, &check.current_version, updated_ver.clone(), target_exe, Some(&backup),
        sha256_hex_file(target_exe).unwrap_or_default(), true,
        format!("{msg_prefix} v{updated_ver}（本地数据已保留）"),
    ))
}

fn apply_git_source_rebuild(
    check: &UpdateCheckResult, repo_root: &Path, data_dir: &Path, target_exe: &Path,
) -> Result<UpdateApplyResult, String> {
    if !tool_available("git") { return Err("未检测到 git，无法从源码仓库拉取更新；请等待 GitHub Release 预编译包发布或安装 Git".into()); }
    if !tool_available("cargo") { return Err("未检测到 cargo（Rust 工具链），无法本地重新编译；请安装 Rust 或下载预编译 Release".into()); }
    let root = repo_root.to_string_lossy();
    let rem = run_hidden("git", &["-C", &root, "remote", "get-url", "origin"], None, "检查 Git remote 失败")?;
    let remote_url = String::from_utf8_lossy(&rem.stdout).trim().to_string();
    if !rem.status.success() || !is_allowed_git_remote(&remote_url) {
        return Err(format!("拒绝更新：本地仓库 origin ({remote_url}) 不是官方仓库 {REPO_HTML_URL}"));
    }
    let st = run_hidden("git", &["-C", &root, "status", "--porcelain"], None, "检查 Git 工作区状态失败")?;
    if !st.status.success() { return Err("执行 git status 失败，已中止更新".into()); }
    if !String::from_utf8_lossy(&st.stdout).trim().is_empty() {
        return Err("检测到本地源码目录存在未提交修改，为保护你的改动已中止自动更新；请先提交或暂存（git stash）后再试。".into());
    }
    let pull = run_hidden("git", &["-C", &root, "pull", "--ff-only", "origin", DEFAULT_BRANCH], None, "执行 git pull 失败")?;
    if !pull.status.success() {
        let stderr = String::from_utf8_lossy(&pull.stderr).trim().to_string();
        return Err(format!("git pull --ff-only origin main 失败: {}", if stderr.is_empty() { "分支存在分叉或网络异常" } else { &stderr }));
    }
    let repo_target = repo_root.join("target");
    let build_target = if path_is_inside(target_exe, &repo_target) { data_dir.join("updates").join("build-target") } else { repo_target };
    build_and_swap_from_source(check, repo_root, &build_target, target_exe, UpdateInstallMethod::GitRebuild, "已从云端 main 拉取源码并重新编译为")
}

fn apply_source_zip_rebuild<D: FnMut(&str, &Path, u64) -> Result<(), String>>(
    check: &UpdateCheckResult, staging_dir: &Path, data_dir: &Path, target_exe: &Path, mut download_fn: D,
) -> Result<UpdateApplyResult, String> {
    if !tool_available("cargo") {
        return Err("当前尚未发布预编译 Release 二进制包，且本机未安装 cargo（Rust 工具链），无法自动源码编译更新。请前往 GitHub Releases 页面或安装 Rust 工具链后重试。".into());
    }
    let (zip_path, extract_dir) = (staging_dir.join("rust-clip-main.zip"), staging_dir.join("src"));
    download_fn(SOURCE_ZIP_URL, &zip_path, DOWNLOAD_TIMEOUT_SECS)?;
    safe_extract_zip(&zip_path, &extract_dir)?;
    let repo_dir = fs::read_dir(&extract_dir).map_err(|e| format!("读取解压源码目录失败: {e}"))?
        .flatten().map(|e| e.path())
        .find(|p| p.is_dir() && p.join("Cargo.toml").is_file() && p.join("Cargo.lock").is_file())
        .ok_or_else(|| "源码压缩包中缺少 Cargo.toml / Cargo.lock".to_string())?;
    build_and_swap_from_source(check, &repo_dir, &data_dir.join("updates").join("build-target"), target_exe, UpdateInstallMethod::SourceZipRebuild, "已拉取云端源码包并编译切换至")
}

fn run_cargo_release_build(repo_root: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("创建编译目录失败: {e}"))?;
    let td = target_dir.to_string_lossy();
    let out = run_hidden("cargo", &["build", "--release", "--locked", "-p", "clip-app", "--target-dir", &td], Some(repo_root), "执行 cargo build 失败")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let summary = stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("cargo build --release --locked 失败: {summary}"));
    }
    let built = target_dir.join("release").join(if cfg!(windows) { "rust-clip.exe" } else { "rust-clip" });
    if !built.is_file() { return Err(format!("未找到编译输出二进制: {}", built.display())); }
    verify_pe_magic(&built)?;
    Ok(built)
}

// ── Unit Tests (100% Offline & Deterministic) ────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const ASSET_URL: &str = "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe";
    const SUMS_URL: &str = "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/SHA256SUMS.txt";

    fn sample_check(source: UpdateSource, asset_url: &str, checksums_url: &str, hint: &str) -> UpdateCheckResult {
        let mut c = UpdateCheckResult::base("0.1.0", "0.2.0".into(), source, 0);
        c.has_update = true;
        c.release_tag = "v0.2.0".into();
        c.release_name = "v0.2.0".into();
        c.release_url = RELEASES_HTML_URL.into();
        c.asset_name = "rust-clip-windows-x86_64.exe".into();
        c.asset_url = asset_url.into();
        c.checksums_url = checksums_url.into();
        c.install_hint = hint.into();
        c
    }

    #[test]
    fn semver_comparison_handles_tags_prereleases_and_invalid_inputs() {
        for (l, c, exp) in [
            ("0.2.0", "0.1.0", true), ("v0.2.0", "0.1.9", true), ("1.0.0", "0.99.99", true),
            ("0.2.0", "0.2.0-rc.1", true), ("0.2.0-beta.2", "0.2.0-beta.1", true),
            ("0.2.0-rc.1", "0.2.0-beta.9", true), ("0.1.0", "0.1.0", false),
            ("v0.1.0+build123", "0.1.0", false), ("0.1.0", "0.2.0", false),
            ("not-a-version", "0.1.0", false), ("", "0.1.0", false),
        ] {
            assert_eq!(is_newer_version(l, c), exp, "{l} vs {c}");
        }
    }

    #[test]
    fn url_allowlist_enforces_https_repo_lock_and_rejects_attacks() {
        for (u, ok) in [
            (RELEASE_LATEST_API_URL, true), (COMMITS_MAIN_API_URL, true), (RAW_CARGO_TOML_URL, true), (RAW_CHANGELOG_URL, true),
            ("http://api.github.com/repos/LEFTX1/rust-clip/releases/latest", false),
            ("https://api.github.com/repos/OTHER/rust-clip/releases/latest", false),
            ("https://api.github.com/repos/LEFTX1/rust-clip/../../OTHER/evil", false),
            ("https://user:pass@api.github.com/repos/LEFTX1/rust-clip/releases/latest", false),
            ("https://api.github.com:8443/repos/LEFTX1/rust-clip/releases/latest", false),
        ] { assert_eq!(is_allowed_metadata_url(u), ok, "meta {u}"); }
        for (u, ok) in [
            (ASSET_URL, true), (SOURCE_ZIP_URL, true),
            ("https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345/asset.exe", true),
            ("https://release-assets.githubusercontent.com/github-production-release-asset/abc/rust-clip.exe", true),
            ("https://codeload.github.com/LEFTX1/rust-clip/zip/refs/heads/main", true),
            ("http://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe", false),
            ("https://github.com/evil/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe", false),
            ("https://evil.example.test/rust-clip-windows-x86_64.exe", false),
            ("https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/%2e%2e/evil.exe", false),
            ("https://objects.githubusercontent.com/", false),
        ] { assert_eq!(is_allowed_download_url(u), ok, "dl {u}"); }
        for (u, ok) in [
            ("https://github.com/LEFTX1/rust-clip.git", true), ("https://github.com/LEFTX1/rust-clip", true),
            ("git@github.com:LEFTX1/rust-clip.git", true), ("https://github.com/someone-else/rust-clip.git", false),
            ("http://github.com/LEFTX1/rust-clip.git", false),
        ] { assert_eq!(is_allowed_git_remote(u), ok, "git {u}"); }
        for (u, ok) in [
            (REPO_HTML_URL, true), (RELEASES_HTML_URL, true),
            ("https://github.com/LEFTX1/rust-clip/releases/tag/v0.2.0", true),
            ("https://github.com/LEFTX1/rust-clip/commit/94a3926", true),
            ("https://github.com/LEFTX1/rust-clip-evil", false), ("https://github.com/LEFTX1/rust-clip-evil/releases", false),
            ("https://github.com/LEFTX1/rust-clip.evil", false), ("http://github.com/LEFTX1/rust-clip/releases", false),
            ("https://github.com/OTHER/rust-clip/releases", false), ("https://github.com/LEFTX1/rust-clip/../OTHER/evil", false),
        ] { assert_eq!(is_allowed_repo_html_url(u), ok, "html {u}"); }
    }

    #[test]
    fn sha256_matches_nist_vectors_and_verifies_files() {
        for (input, exp) in [
            (b"".as_slice(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc".as_slice(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".as_slice(), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        ] { assert_eq!(sha256_hex_bytes(input), exp); }
        let dir = tempfile::tempdir().unwrap();
        let (file, payload) = (dir.path().join("rust-clip-windows-x86_64.exe"), b"MZ\x90\x00synthetic-rust-clip-binary-payload-v0.2.0");
        fs::write(&file, payload).unwrap();
        let digest = sha256_hex_bytes(payload);
        let sums = format!("\u{feff}# RustClip checksums\n{digest}  rust-clip-windows-x86_64.exe\n{} *other.zip\n", "0".repeat(64));
        let parsed = parse_sha256sums(&sums, "rust-clip-windows-x86_64.exe").unwrap();
        assert_eq!((parsed.as_str(), verify_file_sha256(&file, &parsed).unwrap().as_str()), (digest.as_str(), digest.as_str()));
        assert!(verify_file_sha256(&file, &"f".repeat(64)).is_err());
    }

    #[test]
    fn customer_update_ignores_source_cache_and_never_fetches_main() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!ApplyUpdateOptions::new(dir.path()).allow_source_build);
        let cached = sample_check(UpdateSource::MainBranch, "", "", "git_source");
        write_cache_atomic(dir.path(), &cached);
        for status in [404, 403, 429, 500, 200] {
            let result = check_release_with(dir.path(), false, "0.1.0", 1000, |url, _| {
                assert_eq!(url, RELEASE_LATEST_API_URL);
                Ok(HttpResponse { status, body: "invalid".into() })
            });
            assert!(!result.ok && !result.has_any_cloud_update());
            assert!(!result.error.contains("cargo"));
        }
    }

    #[test]
    fn customer_update_requires_exe_and_checksum_before_offering_install() {
        let dir = tempfile::tempdir().unwrap();
        for (exe, sums) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut assets = vec![];
            if exe { assets.push(serde_json::json!({"name":"rust-clip-windows-x86_64.exe","browser_download_url":ASSET_URL})); }
            if sums { assets.push(serde_json::json!({"name":"SHA256SUMS.txt","browser_download_url":SUMS_URL})); }
            let body = serde_json::json!({"tag_name":"v0.2.0","assets":assets}).to_string();
            let result = check_release_with(dir.path(), true, "0.1.0", 1000, |url, _| {
                assert_eq!(url, RELEASE_LATEST_API_URL);
                Ok(HttpResponse { status: 200, body: body.clone() })
            });
            assert_eq!(result.has_any_cloud_update(), exe && sums);
            assert_eq!(result.has_windows_release(), exe && sums);
        }
        let cached = check_release_with(dir.path(), false, "0.1.0", 1100, |_, _| panic!("cache miss"));
        assert!(cached.from_cache && cached.has_windows_release());
    }

    #[test]
    fn release_json_and_404_main_branch_fallback_parsing_and_caching() {
        let dir = tempfile::tempdir().unwrap();
        let release_json = format!(r###"{{"tag_name":"v0.2.0","name":"RustClip v0.2.0","draft":false,"prerelease":false,"published_at":"2026-12-20T08:00:00Z","html_url":"https://github.com/LEFTX1/rust-clip/releases/tag/v0.2.0","body":"## Highlights\n- Added one-click cloud updater\n- Faster search","assets":[{{"name":"rust-clip-windows-x86_64.exe","size":12345678,"browser_download_url":"{ASSET_URL}"}},{{"name":"SHA256SUMS.txt","size":128,"browser_download_url":"{SUMS_URL}"}},{{"name":"evil.exe","size":99,"browser_download_url":"https://evil.example.test/evil.exe"}}]}}"###);
        let (mut calls, t0) = (0usize, 1_797_400_000_000i64);
        let res = check_for_updates_with(dir.path(), false, "0.1.0", "94a3926", "git_source", t0, |url, _| {
            calls += 1;
            assert_eq!(url, RELEASE_LATEST_API_URL);
            Ok(HttpResponse { status: 200, body: release_json.clone() })
        });
        assert!(res.ok && res.has_update && !res.from_cache && calls == 1);
        assert_eq!((res.source, res.latest_version.as_str(), res.asset_name.as_str()), (UpdateSource::GitHubRelease, "0.2.0", "rust-clip-windows-x86_64.exe"));
        assert!(res.checksums_url.ends_with("SHA256SUMS.txt"));

        let cached = check_for_updates_with(dir.path(), false, "0.1.0", "94a3926", "git_source", t0 + 60_000, |_, _| panic!("should use cache"));
        assert!(cached.from_cache && cached.latest_version == "0.2.0");

        let resp = HashMap::from([
            (RELEASE_LATEST_API_URL, HttpResponse { status: 404, body: r#"{"message":"Not Found"}"#.into() }),
            (RAW_CARGO_TOML_URL, HttpResponse { status: 200, body: "[workspace.package]\nversion = \"0.1.0\"\n[workspace.dependencies]\nchrono = { version = \"0.4\" }\n".into() }),
            (COMMITS_MAIN_API_URL, HttpResponse { status: 200, body: r#"{"sha":"abcdef1234567890","html_url":"https://github.com/LEFTX1/rust-clip/commit/abcdef1","commit":{"message":"feat: add updater\n\ndetails","committer":{"date":"2026-12-16T10:00:00Z"}}}"#.into() }),
            (RAW_CHANGELOG_URL, HttpResponse { status: 200, body: "# Changelog\n\n## [0.1.0] - 2026-12-16\n- Initial release\n".into() }),
        ]);
        let fb = check_for_updates_with(dir.path(), true, "0.1.0", "94a3926", "git_source", t0 + 120_000, |url, _| Ok(resp[url].clone()));
        assert!(fb.ok && !fb.has_update && fb.has_newer_commit && fb.release_notes.contains("Initial release"));
        assert_eq!((fb.source, fb.latest_version.as_str(), fb.short_remote_sha()), (UpdateSource::MainBranch, "0.1.0", "abcdef1"));
    }

    #[test]
    fn atomic_swap_and_release_apply_verify_sha256_and_cleanup_old() {
        let dir = tempfile::tempdir().unwrap();
        let (target_exe, staging) = (dir.path().join("rust-clip.exe"), dir.path().join("staging"));
        let (old_bytes, new_bytes) = (b"MZ\x90\x00OLD-VERSION-0.1.0", b"MZ\x90\x00NEW-VERSION-0.2.0-VERIFIED");
        fs::write(&target_exe, old_bytes).unwrap();
        let (new_sha, html) = (sha256_hex_bytes(new_bytes), b"<html>error</html>");
        let check = sample_check(UpdateSource::GitHubRelease, ASSET_URL, SUMS_URL, "release_binary");
        let run = |body: &[u8], sum: &str| apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") { fs::write(dest, format!("{sum}  rust-clip-windows-x86_64.exe\n")).unwrap(); }
            else { fs::write(dest, body).unwrap(); }
            Ok(())
        });

        assert!(run(new_bytes, &"1".repeat(64)).is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), old_bytes);
        assert!(run(html, &sha256_hex_bytes(html)).is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), old_bytes);

        let applied = run(new_bytes, &new_sha).unwrap();
        assert!(applied.ok && applied.method == UpdateInstallMethod::ReleaseBinary && applied.verified_sha256 == new_sha);
        assert_eq!(fs::read(&target_exe).unwrap(), new_bytes);
        let backup = backup_path_for(&target_exe);
        assert!(backup.is_file() && fs::read(&backup).unwrap() == old_bytes);
        assert!(cleanup_stale_old_binary_for(&target_exe) && !backup.exists());
    }

    #[test]
    fn zip_slip_guard_and_proxy_parsers_work() {
        for (e, ok) in [
            ("rust-clip-main/Cargo.toml", true), ("rust-clip.exe", true), ("../evil.exe", false),
            ("a/../../evil.exe", false), ("/etc/passwd", false), (r"\Windows\System32\evil.dll", false), (r"C:\evil.exe", false),
        ] { assert_eq!(is_safe_archive_entry(e), ok, "{e}"); }
        for (raw, exp) in [
            ("127.0.0.1:7890", Some("http://127.0.0.1:7890")),
            ("http=127.0.0.1:7890;https=127.0.0.1:7891", Some("http://127.0.0.1:7891")),
            ("bad proxy\nvalue", None),
        ] { assert_eq!(parse_win_proxy_server(raw).as_deref(), exp, "{raw}"); }
    }

    #[test]
    fn parse_cargo_toml_ignores_dependency_versions() {
        let toml = "[workspace]\nmembers = [\"crates/clip-core\"]\n[workspace.dependencies]\nchrono = { version = \"0.4\" }\ngpui = { version = \"0.3.0\" }\n[workspace.package]\nversion = \"0.2.5\"\nedition = \"2024\"\n";
        assert_eq!(parse_cargo_toml_version(toml), Some("0.2.5".into()));
    }

    #[test]
    fn offline_error_preserves_cache_and_rate_limit_falls_back_to_raw_cargo_toml() {
        let (dir, t0) = (tempfile::tempdir().unwrap(), 1_797_500_000_000i64);
        let rl = check_for_updates_with(dir.path(), true, "0.1.0", "94a3926", "git_source", t0, |url, _| match url {
            RELEASE_LATEST_API_URL => Ok(HttpResponse { status: 403, body: r#"{"message":"API rate limit exceeded"}"#.into() }),
            RAW_CARGO_TOML_URL => Ok(HttpResponse { status: 200, body: "[workspace.package]\nversion = \"0.3.0\"\n".into() }),
            RAW_CHANGELOG_URL => Ok(HttpResponse { status: 200, body: "## [0.3.0] - 2026-12-25\n- Big feature\n".into() }),
            other => panic!("should skip commits API when rate-limited: {other}"),
        });
        assert!(rl.ok && rl.has_update && rl.latest_version == "0.3.0" && rl.release_notes.contains("Big feature"));
        let off = check_for_updates_with(dir.path(), true, "0.1.0", "94a3926", "git_source", t0 + 10_000, |_, _| Err("Could not resolve host: api.github.com".into()));
        assert!(!off.ok && off.error.contains("无法连接 GitHub") && off.latest_version == "0.3.0");
        let persisted = load_cached_update_status(dir.path()).unwrap();
        assert!(persisted.ok && persisted.latest_version == "0.3.0");
    }

    #[test]
    fn release_apply_aborts_if_checksum_file_missing_entry_or_untrusted_url() {
        let dir = tempfile::tempdir().unwrap();
        let (target_exe, staging, orig) = (dir.path().join("rust-clip.exe"), dir.path().join("staging"), b"MZ\x90\x00ORIGINAL");
        fs::write(&target_exe, orig).unwrap();
        let evil = sample_check(UpdateSource::GitHubRelease, "https://evil.example.test/rust-clip-windows-x86_64.exe", "", "release_binary");
        assert!(apply_release_binary_with(&evil, &staging, &target_exe, |_, _, _| panic!("must not download untrusted URL")).is_err());
        let check = sample_check(UpdateSource::GitHubRelease, ASSET_URL, SUMS_URL, "release_binary");
        let missing = apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") { fs::write(dest, format!("{}  other-file.exe\n", "0".repeat(64))).unwrap(); }
            else { fs::write(dest, b"MZ\x90\x00NEW").unwrap(); }
            Ok(())
        });
        assert!(missing.is_err() && fs::read(&target_exe).unwrap() == orig);
    }

    #[test]
    fn git_source_rebuild_refuses_dirty_worktree_and_wrong_origin() {
        if !tool_available("git") { return; }
        let dir = tempfile::tempdir().unwrap();
        let (repo, data_dir, target_exe) = (dir.path().join("repo"), dir.path().join("data"), dir.path().join("rust-clip.exe"));
        fs::create_dir_all(&repo).unwrap();
        fs::write(&target_exe, b"MZ\x90\x00ORIG").unwrap();
        let run_git = |args: &[&str]| {
            let mut a = vec!["-C", repo.to_str().unwrap()];
            a.extend_from_slice(args);
            assert!(run_hidden("git", &a, None, "git").unwrap().status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["remote", "add", "origin", "https://github.com/evil/rust-clip.git"]);
        let mut dummy = sample_check(UpdateSource::MainBranch, "", "", "git_source");
        dummy.has_newer_commit = true;
        assert!(apply_git_source_rebuild(&dummy, &repo, &data_dir, &target_exe).unwrap_err().contains("不是官方仓库"));
        run_git(&["remote", "set-url", "origin", "https://github.com/LEFTX1/rust-clip.git"]);
        fs::write(repo.join("dirty.txt"), "uncommitted work").unwrap();
        assert!(apply_git_source_rebuild(&dummy, &repo, &data_dir, &target_exe).unwrap_err().contains("未提交修改"));
        assert!(repo.join("dirty.txt").is_file());
    }
}
