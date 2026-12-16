//! Security-hardened update checker and atomic cloud self-updater for RustClip.
//!
//! Architecture & Security Invariants:
//! - **Zero extra crate dependencies**: Uses Windows built-in `System32\curl.exe` (Schannel TLS)
//!   and `System32\tar.exe` (bsdtar zip inspection/extraction) with `CREATE_NO_WINDOW`, plus a
//!   pure-Rust FIPS 180-4 SHA-256 implementation.
//! - **Strict HTTPS & host allowlist**: Repo is locked to `LEFTX1/rust-clip`. Every redirect hop
//!   is validated manually against explicit host + path allowlists before following (`--max-redirs 0`,
//!   `--proto =https`, `-q` to ignore external `.curlrc`).
//! - **Zero user data exposure**: Never sends clipboard history, accounts, tokens, cookies, or
//!   telemetry in any HTTP request.
//! - **Integrity verification**: Validates PE magic (`MZ`) and enforces SHA-256 verification
//!   whenever `SHA256SUMS.txt` is published on the release.
//! - **Atomic binary swap**: Stages onto the target volume, renames running `<exe>` to `<exe>.old`,
//!   atomically moves staged `<exe>` into place (with automatic rollback on failure), and cleans up
//!   stale `<exe>.old` on next launch. Strictly preserves `%LOCALAPPDATA%\rust-clip` user data.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

pub const REPO_OWNER: &str = "LEFTX1";
pub const REPO_NAME: &str = "rust-clip";
pub const REPO_SLUG: &str = "LEFTX1/rust-clip";
pub const DEFAULT_BRANCH: &str = "main";
pub const REPO_HTML_URL: &str = "https://github.com/LEFTX1/rust-clip";
pub const RELEASES_HTML_URL: &str = "https://github.com/LEFTX1/rust-clip/releases";
pub const RELEASE_LATEST_API_URL: &str =
    "https://api.github.com/repos/LEFTX1/rust-clip/releases/latest";
pub const COMMITS_MAIN_API_URL: &str =
    "https://api.github.com/repos/LEFTX1/rust-clip/commits/main";
pub const RAW_CARGO_TOML_URL: &str =
    "https://raw.githubusercontent.com/LEFTX1/rust-clip/main/Cargo.toml";
pub const RAW_CHANGELOG_URL: &str =
    "https://raw.githubusercontent.com/LEFTX1/rust-clip/main/docs/CHANGELOG.md";
pub const SOURCE_ZIP_URL: &str =
    "https://github.com/LEFTX1/rust-clip/archive/refs/heads/main.zip";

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

/// Current compiled RustClip version (from workspace Cargo.toml).
pub fn current_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Current Unix epoch timestamp in milliseconds.
pub fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    GitHubRelease,
    MainBranch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateInstallMethod {
    ReleaseBinary,
    GitRebuild,
    SourceZipRebuild,
    AlreadyUpToDate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub ok: bool,
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    /// True when remote `main` has a different commit SHA than local git HEAD.
    #[serde(default)]
    pub has_newer_commit: bool,
    pub source: UpdateSource,
    #[serde(default)]
    pub release_tag: String,
    #[serde(default)]
    pub release_name: String,
    #[serde(default)]
    pub release_url: String,
    #[serde(default)]
    pub release_notes: String,
    #[serde(default)]
    pub published_at: String,
    #[serde(default)]
    pub asset_name: String,
    #[serde(default)]
    pub asset_url: String,
    #[serde(default)]
    pub asset_size: u64,
    #[serde(default)]
    pub checksums_url: String,
    #[serde(default)]
    pub local_commit_sha: String,
    #[serde(default)]
    pub remote_commit_sha: String,
    #[serde(default)]
    pub remote_commit_message: String,
    #[serde(default)]
    pub remote_commit_date: String,
    /// Hint describing the expected apply strategy: `"release_binary" | "git_source" | "source_zip"`.
    #[serde(default)]
    pub install_hint: String,
    pub checked_at_ms: i64,
    pub from_cache: bool,
    #[serde(default)]
    pub error: String,
}

impl UpdateCheckResult {
    /// Returns true if either a newer semver release or a newer cloud commit is available.
    pub fn has_any_cloud_update(&self) -> bool {
        self.ok && (self.has_update || self.has_newer_commit)
    }

    /// Short 7-char remote commit SHA if present.
    pub fn short_remote_sha(&self) -> &str {
        let s = self.remote_commit_sha.as_str();
        &s[..s.len().min(7)]
    }

    /// Short 7-char local commit SHA if present.
    pub fn short_local_sha(&self) -> &str {
        let s = self.local_commit_sha.as_str();
        &s[..s.len().min(7)]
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
    #[serde(default)]
    pub verified_sha256: String,
    pub relaunched: bool,
    pub restart_required: bool,
    pub message: String,
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct ApplyUpdateOptions {
    pub data_dir: PathBuf,
    /// Force a fresh cloud metadata lookup before applying.
    pub force_check: bool,
    /// Force reinstall/rebuild even when local version & commit already match cloud.
    pub force_reinstall: bool,
    /// If true, launch `<target_exe> --minimized --wait-pid <current_pid>` after atomic swap.
    pub relaunch: bool,
    /// Optional explicit target exe path (defaults to `std::env::current_exe()`).
    pub target_exe_override: Option<PathBuf>,
    /// Optional explicit git source directory (auto-detected from target exe when omitted).
    pub source_dir_override: Option<PathBuf>,
}

impl ApplyUpdateOptions {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            force_check: true,
            force_reinstall: false,
            relaunch: true,
            target_exe_override: None,
            source_dir_override: None,
        }
    }
}

// ── SemVer Parsing & Ordering ────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Option<Self> {
        let clean = raw.trim().trim_start_matches(['v', 'V']);
        if clean.is_empty() || !clean.as_bytes()[0].is_ascii_digit() {
            return None;
        }
        // Strip SemVer build metadata (+...)
        let no_build = clean.split_once('+').map(|(a, _)| a).unwrap_or(clean);
        let (core, pre) = match no_build.split_once('-') {
            Some((c, p)) if !p.trim().is_empty() => (c, Some(p.trim().to_string())),
            Some((c, _)) => (c, None),
            None => (no_build, None),
        };
        let mut parts = core.split('.');
        let major = parse_numeric_prefix(parts.next()?)?;
        let minor = parts.next().and_then(parse_numeric_prefix).unwrap_or(0);
        let patch = parts.next().and_then(parse_numeric_prefix).unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
            prerelease: pre,
        })
    }
}

fn parse_numeric_prefix(part: &str) -> Option<u64> {
    let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}

fn cmp_prerelease(a: &str, b: &str) -> Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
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
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => cmp_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Returns `true` if `latest` is strictly newer than `current` under SemVer 2.0 rules.
pub fn is_newer_version(latest: &str, current: &str) -> bool {
    let Some(l) = SemVer::parse(latest) else {
        return false;
    };
    let Some(c) = SemVer::parse(current) else {
        return true;
    };
    l > c
}

/// Strips leading `v`/`V` and surrounding whitespace from a version/tag string.
pub fn normalize_version_tag(raw: &str) -> String {
    raw.trim().trim_start_matches(['v', 'V']).to_string()
}

// ── Strict URL & Remote Allowlist Validation ─────────────────────────────────

fn parse_strict_https_url(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    // Check raw path BEFORE `Url::parse` normalizes dot-segments or percent-encoded dots.
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
    let path_part = after_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let path_lower = path_part.to_ascii_lowercase();
    if path_lower.contains('\\')
        || path_lower.contains("..")
        || path_lower.contains("%2e")
        || path_lower.contains("%5c")
    {
        return None;
    }
    let u = Url::parse(trimmed).ok()?;
    if !u.scheme().eq_ignore_ascii_case("https") {
        return None;
    }
    if !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    // Reject non-default explicit ports on GitHub endpoints.
    if u.port().is_some() {
        return None;
    }
    let raw_path = u.path();
    if raw_path.contains('\\') || raw_path.contains("..") {
        return None;
    }
    if let Some(segs) = u.path_segments() {
        for seg in segs {
            if seg == "." || seg == ".." || seg.contains("%2e") || seg.contains("%2E") {
                return None;
            }
        }
    }
    Some(u)
}

/// Validates read-only metadata URLs (strictly HTTPS, locked to `LEFTX1/rust-clip`).
pub fn is_allowed_metadata_url(raw: &str) -> bool {
    let Some(u) = parse_strict_https_url(raw) else {
        return false;
    };
    let Some(host) = u.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    let path_lower = u.path().to_ascii_lowercase();
    match host.as_str() {
        "api.github.com" => path_lower.starts_with("/repos/leftx1/rust-clip/"),
        "raw.githubusercontent.com" => path_lower.starts_with("/leftx1/rust-clip/"),
        _ => false,
    }
}

/// Validates binary/archive download URLs (strictly HTTPS, locked to `LEFTX1/rust-clip` or GitHub CDN).
pub fn is_allowed_download_url(raw: &str) -> bool {
    let Some(u) = parse_strict_https_url(raw) else {
        return false;
    };
    let Some(host) = u.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    let path_lower = u.path().to_ascii_lowercase();
    match host.as_str() {
        "github.com" => {
            path_lower.starts_with("/leftx1/rust-clip/releases/download/")
                || path_lower.starts_with("/leftx1/rust-clip/archive/")
        }
        "codeload.github.com" => path_lower.starts_with("/leftx1/rust-clip/"),
        "objects.githubusercontent.com" | "release-assets.githubusercontent.com" => {
            !path_lower.is_empty() && path_lower != "/"
        }
        _ => false,
    }
}

/// Validates human-facing GitHub HTML URLs strictly locked to `LEFTX1/rust-clip`.
pub fn is_allowed_repo_html_url(raw: &str) -> bool {
    let Some(u) = parse_strict_https_url(raw) else {
        return false;
    };
    let Some(host) = u.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    if host != "github.com" {
        return false;
    }
    let path_lower = u.path().to_ascii_lowercase();
    path_lower == "/leftx1/rust-clip" || path_lower.starts_with("/leftx1/rust-clip/")
}

/// Validates that a local git `origin` remote URL points to `LEFTX1/rust-clip`.
pub fn is_allowed_git_remote(remote_url: &str) -> bool {
    let s = remote_url.trim().trim_end_matches('/');
    let stripped = s.strip_suffix(".git").unwrap_or(s);
    if let Some(u) = parse_strict_https_url(stripped) {
        let host = u.host_str().map(|h| h.to_ascii_lowercase()).unwrap_or_default();
        return host == "github.com"
            && u.path().eq_ignore_ascii_case("/leftx1/rust-clip");
    }
    stripped.eq_ignore_ascii_case("git@github.com:leftx1/rust-clip")
        || stripped.eq_ignore_ascii_case("ssh://git@github.com/leftx1/rust-clip")
}

// ── Pure-Rust FIPS 180-4 SHA-256 ─────────────────────────────────────────────

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let total = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = String::with_capacity(64);
        for word in self.h {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

/// Computes lowercase hex SHA-256 digest of a byte slice.
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

/// Streams a file and computes its lowercase hex SHA-256 digest.
pub fn sha256_hex_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("打开待校验文件失败: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取待校验文件失败: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

/// Parses a `SHA256SUMS.txt` file and returns the expected lowercase 64-hex SHA-256 for `filename`.
pub fn parse_sha256sums(text: &str, filename: &str) -> Option<String> {
    let target = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(filename)
        .trim();
    if target.is_empty() {
        return None;
    }
    for raw_line in text.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim();
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let cleaned_name = rest
            .trim_start_matches('*')
            .trim_start_matches("./")
            .trim_start_matches(".\\")
            .trim();
        let candidate_base = Path::new(cleaned_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cleaned_name);
        if candidate_base.eq_ignore_ascii_case(target) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Constant-time comparison of two ASCII hex digests.
fn ct_eq_hex(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// Verifies a file matches its expected SHA-256 digest (hex). Returns the verified lowercase hex.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("无效的 SHA-256 校验值格式".to_string());
    }
    let actual = sha256_hex_file(path)?;
    if !ct_eq_hex(&actual, &expected) {
        return Err(format!(
            "SHA-256 校验失败：期望 {expected}，实际 {actual}（已中止更新）"
        ));
    }
    Ok(actual)
}

/// Verifies a Windows PE executable begins with the `MZ` magic bytes.
pub fn verify_pe_magic(path: &Path) -> Result<(), String> {
    let mut f = File::open(path).map_err(|e| format!("无法打开可执行文件校验魔数: {e}"))?;
    let mut header = [0u8; 2];
    f.read_exact(&mut header)
        .map_err(|_| "下载或构建的文件不完整（长度不足 2 字节）".to_string())?;
    if &header != b"MZ" {
        return Err("文件不是有效的 Windows PE 可执行文件（缺少 MZ 魔数）".to_string());
    }
    Ok(())
}

// ── Metadata Parsers (Release JSON, Commits JSON, Cargo.toml, CHANGELOG.md) ──

/// Extracts `[workspace.package]` or `[package]` `version = "..."` from a Cargo.toml string.
pub fn parse_cargo_toml_version(toml_text: &str) -> Option<String> {
    let mut section = String::new();
    for raw_line in toml_text.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if section == "workspace.package" || section == "package" {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == "version" {
                    let val = v.trim().trim_matches('"').trim_matches('\'').trim();
                    if SemVer::parse(val).is_some() {
                        return Some(normalize_version_tag(val));
                    }
                }
            }
        }
    }
    None
}

/// Extracts the changelog body for `version` (or the latest heading if not found) from `CHANGELOG.md`.
pub fn extract_changelog_section(changelog_md: &str, version: &str) -> String {
    if changelog_md.trim().is_empty() {
        return String::new();
    }
    let clean_ver = normalize_version_tag(version);
    let lines: Vec<&str> = changelog_md.trim_start_matches('\u{feff}').lines().collect();

    let mut sections: Vec<(String, usize, usize)> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with("## ") {
            if let Some(last) = sections.last_mut() {
                last.2 = idx;
            }
            sections.push((t.to_string(), idx + 1, lines.len()));
        }
    }
    if sections.is_empty() {
        return truncate_notes(changelog_md);
    }

    let picked = if !clean_ver.is_empty() {
        sections
            .iter()
            .find(|(hdr, _, _)| {
                hdr.contains(&format!("[{clean_ver}]"))
                    || hdr.contains(&format!("v{clean_ver}"))
                    || hdr.contains(&clean_ver)
            })
            .or_else(|| sections.first())
    } else {
        sections.first()
    };

    let Some((_, start, end)) = picked else {
        return String::new();
    };
    truncate_notes(&lines[*start..*end].join("\n"))
}

fn truncate_notes(raw: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut total_chars = 0usize;
    let mut prev_blank = true;
    let mut truncated = false;

    for raw_line in raw.lines() {
        let ln = raw_line.trim_end();
        if ln.trim().is_empty() {
            if !prev_blank && !out_lines.is_empty() {
                out_lines.push(String::new());
                total_chars += 1;
            }
            prev_blank = true;
            continue;
        }
        prev_blank = false;
        if out_lines.len() >= MAX_RELEASE_NOTES_LINES {
            truncated = true;
            break;
        }
        let add = ln.chars().count() + usize::from(!out_lines.is_empty());
        if total_chars + add > MAX_RELEASE_NOTES_CHARS {
            if out_lines.is_empty() {
                let prefix: String = ln.chars().take(MAX_RELEASE_NOTES_CHARS - 1).collect();
                out_lines.push(format!("{}…", prefix.trim_end()));
            }
            truncated = true;
            break;
        }
        out_lines.push(ln.to_string());
        total_chars += add;
    }
    while out_lines.last().is_some_and(|s| s.is_empty()) {
        out_lines.pop();
    }
    if truncated && !out_lines.is_empty() && !out_lines.last().unwrap().ends_with('…') {
        out_lines.push("…".to_string());
    }
    out_lines.join("\n")
}

/// Picks the best Windows x86_64 binary asset and optional `SHA256SUMS.txt` asset from GitHub Release JSON.
fn select_release_assets(assets: &[Value]) -> ((String, String, u64), String) {
    let mut best_priority = u8::MAX;
    let mut best_asset = (String::new(), String::new(), 0u64);
    let mut checksums_url = String::new();

    for asset in assets {
        let name = asset
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let url = asset
            .get("browser_download_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        if name.is_empty() || !is_allowed_download_url(url) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "sha256sums.txt" || lower == "sha256sums" || lower == "checksums.txt" {
            checksums_url = url.to_string();
            continue;
        }

        let is_win_x64 = lower.contains("windows")
            && (lower.contains("x86_64") || lower.contains("amd64") || lower.contains("x64"));
        let priority = if lower == "rust-clip-windows-x86_64.exe" {
            0
        } else if lower.ends_with(".exe") && is_win_x64 {
            1
        } else if lower.ends_with(".exe") && lower.contains("rust-clip") {
            2
        } else if lower == "rust-clip-windows-x86_64.zip" {
            3
        } else if lower.ends_with(".zip") && is_win_x64 {
            4
        } else {
            u8::MAX
        };
        if priority < best_priority {
            best_priority = priority;
            best_asset = (name.to_string(), url.to_string(), size);
        }
    }

    (best_asset, checksums_url)
}

/// Parses GitHub `/releases/latest` JSON into an `UpdateCheckResult`.
pub fn parse_github_release_json(
    body: &str,
    current_version: &str,
    local_commit_sha: &str,
    install_hint_fallback: &str,
    now_ms: i64,
) -> Result<UpdateCheckResult, String> {
    let val: Value =
        serde_json::from_str(body).map_err(|e| format!("解析 GitHub Release JSON 失败: {e}"))?;
    if val.get("draft").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err("跳过草稿 Release".to_string());
    }
    let tag_name = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let latest_version = normalize_version_tag(&tag_name);
    if SemVer::parse(&latest_version).is_none() {
        return Err(format!("GitHub Release 缺少有效版本号: {tag_name}"));
    }

    let release_name = val
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or(&tag_name)
        .trim()
        .to_string();
    let html_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| is_allowed_repo_html_url(u))
        .unwrap_or(RELEASES_HTML_URL)
        .to_string();
    let published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let release_notes = truncate_notes(val.get("body").and_then(|v| v.as_str()).unwrap_or(""));

    let assets = val
        .get("assets")
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    let ((asset_name, asset_url, asset_size), checksums_url) = select_release_assets(assets);
    let install_hint = if !asset_url.is_empty() {
        "release_binary".to_string()
    } else {
        install_hint_fallback.to_string()
    };

    let has_update = is_newer_version(&latest_version, current_version);

    Ok(UpdateCheckResult {
        ok: true,
        current_version: normalize_version_tag(current_version),
        latest_version,
        has_update,
        has_newer_commit: false,
        source: UpdateSource::GitHubRelease,
        release_tag: tag_name,
        release_name,
        release_url: html_url,
        release_notes,
        published_at,
        asset_name,
        asset_url,
        asset_size,
        checksums_url,
        local_commit_sha: local_commit_sha.to_string(),
        remote_commit_sha: String::new(),
        remote_commit_message: String::new(),
        remote_commit_date: String::new(),
        install_hint,
        checked_at_ms: now_ms,
        from_cache: false,
        error: String::new(),
    })
}

/// Parses GitHub `/commits/main` JSON into `(sha, first_line_message, commit_date, html_url)`.
pub fn parse_github_commit_json(body: &str) -> Result<(String, String, String, String), String> {
    let val: Value =
        serde_json::from_str(body).map_err(|e| format!("解析 GitHub Commit JSON 失败: {e}"))?;
    let sha = val
        .get("sha")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if sha.len() < 7 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("GitHub Commit JSON 缺少有效 sha".to_string());
    }
    let raw_msg = val
        .get("commit")
        .and_then(|c| c.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let first_line = raw_msg.lines().next().unwrap_or("").trim().to_string();
    let date = val
        .get("commit")
        .and_then(|c| c.get("committer").or_else(|| c.get("author")))
        .and_then(|a| a.get("date"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let html_url = val
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| is_allowed_repo_html_url(u))
        .unwrap_or(REPO_HTML_URL)
        .to_string();
    Ok((sha, first_line, date, html_url))
}

fn commits_differ(local_sha: &str, remote_sha: &str) -> bool {
    let l = local_sha.trim();
    let r = remote_sha.trim();
    if l.len() < 7 || r.len() < 7 {
        return false;
    }
    let cmp_len = l.len().min(r.len());
    !l[..cmp_len].eq_ignore_ascii_case(&r[..cmp_len])
}

// ── Proxy Detection & Secure Native HTTPS Transport (System32 curl.exe) ──────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

fn system32_tool(name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(root) = env::var("SystemRoot").or_else(|_| env::var("WINDIR")) {
            let p = PathBuf::from(root).join("System32").join(name);
            if p.is_file() {
                return p;
            }
        }
        let fallback = PathBuf::from(r"C:\Windows\System32").join(name);
        if fallback.is_file() {
            return fallback;
        }
    }
    PathBuf::from(name)
}

fn configure_hidden_cmd(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
}

pub fn normalize_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "http" | "https" | "socks5" | "socks5h" | "socks4" | "socks4a"
    ) {
        return None;
    }
    if parsed.host_str().unwrap_or("").is_empty() {
        return None;
    }
    let _ = parsed.port_or_known_default()?;
    Some(candidate.trim_end_matches('/').to_string())
}

pub fn parse_win_proxy_server(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('=') {
        return normalize_proxy_url(trimmed);
    }
    let mut http_proxy = None;
    let mut socks_proxy = None;
    for part in trimmed.split(';') {
        let Some((scheme, addr)) = part.split_once('=') else {
            continue;
        };
        let scheme = scheme.trim().to_ascii_lowercase();
        let addr = addr.trim();
        if addr.is_empty() {
            continue;
        }
        if scheme == "https" {
            if let Some(u) = normalize_proxy_url(addr) {
                return Some(u);
            }
        } else if scheme == "http" {
            http_proxy = normalize_proxy_url(addr);
        } else if scheme.starts_with("socks") && socks_proxy.is_none() {
            let s = if addr.contains("://") {
                addr.to_string()
            } else {
                format!("socks5://{addr}")
            };
            socks_proxy = normalize_proxy_url(&s);
        }
    }
    http_proxy.or(socks_proxy)
}

#[cfg(windows)]
fn read_windows_system_proxy() -> Option<String> {
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = -0x7fff_ffff_isize;
    const KEY_READ: u32 = 0x20019;

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: isize = 0;
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let mut enabled: u32 = 0;
        let mut enabled_len: u32 = std::mem::size_of::<u32>() as u32;
        let mut val_type: u32 = 0;
        let enable_name = to_wide("ProxyEnable");
        let rc_en = RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut enabled as *mut u32).cast::<u8>(),
            &mut enabled_len,
        );
        if rc_en != 0 || enabled == 0 {
            RegCloseKey(hkey);
            return None;
        }
        let server_name = to_wide("ProxyServer");
        let mut buf = vec![0u16; 512];
        let mut byte_len: u32 = (buf.len() * 2) as u32;
        let rc_srv = RegQueryValueExW(
            hkey,
            server_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        );
        RegCloseKey(hkey);
        if rc_srv != 0 || byte_len < 2 {
            return None;
        }
        let u16_len = (byte_len as usize / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..u16_len]);
        parse_win_proxy_server(s.trim_end_matches('\0'))
    }
}

#[cfg(not(windows))]
fn read_windows_system_proxy() -> Option<String> {
    None
}

/// Returns candidate proxy routes to try in order (`Some(proxy_url)` or `None` for direct).
fn resolve_proxy_routes() -> Vec<Option<String>> {
    let mut routes: Vec<Option<String>> = Vec::new();
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = env::var(key) {
            if let Some(norm) = normalize_proxy_url(&val) {
                if !routes.contains(&Some(norm.clone())) {
                    routes.push(Some(norm));
                }
            }
        }
    }
    if routes.is_empty() {
        if let Some(sys_proxy) = read_windows_system_proxy() {
            routes.push(Some(sys_proxy));
        }
    }
    // Always keep direct as fallback when a proxy fails to connect.
    routes.push(None);
    routes
}

fn curl_single_hop_to_file(
    url: &str,
    dest: &Path,
    timeout_secs: u64,
    extra_headers: &[(&str, &str)],
    proxy: Option<&str>,
) -> Result<(u16, String), String> {
    let curl = system32_tool("curl.exe");
    let mut cmd = Command::new(curl);
    configure_hidden_cmd(&mut cmd);
    // `-q` MUST be first so `~/.curlrc` cannot alter TLS/headers/auth.
    cmd.arg("-q")
        .arg("-sS")
        .args(["--proto", "=https"])
        .args(["--proto-redir", "=https"])
        .args(["--max-redirs", "0"])
        .args(["--connect-timeout", &timeout_secs.min(10).max(2).to_string()])
        .args(["--max-time", &timeout_secs.max(3).to_string()])
        .args(["-A", USER_AGENT]);
    for (k, v) in extra_headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    match proxy {
        Some(p) => {
            cmd.args(["--proxy", p]);
        }
        None => {
            cmd.args(["--noproxy", "*"]);
        }
    }
    cmd.arg("-o")
        .arg(dest)
        .args(["-w", "%{http_code}\n%{redirect_url}"])
        .arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("调用系统 curl.exe 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("HTTPS 请求失败（退出码 {:?}）", out.status.code())
        } else {
            stderr
        });
    }
    let meta = String::from_utf8_lossy(&out.stdout);
    let mut lines = meta.lines();
    let code_str = lines.next().unwrap_or("").trim();
    let redirect = lines.next().unwrap_or("").trim().to_string();
    let status = code_str
        .parse::<u16>()
        .map_err(|_| format!("无法解析 HTTP 状态码: {code_str}"))?;
    Ok((status, redirect))
}

/// Performs a strict HTTPS GET to `dest` with manual redirect validation at every hop.
fn https_get_to_file_checked<V>(
    initial_url: &str,
    dest: &Path,
    timeout_secs: u64,
    extra_headers: &[(&str, &str)],
    allow_url: V,
) -> Result<u16, String>
where
    V: Fn(&str) -> bool,
{
    if !allow_url(initial_url) {
        return Err(format!("拒绝访问未授权地址: {initial_url}"));
    }
    let routes = resolve_proxy_routes();
    let mut last_err = String::new();

    for route in &routes {
        let mut current_url = initial_url.to_string();
        let mut hops = 0usize;

        loop {
            if !allow_url(&current_url) {
                let _ = fs::remove_file(dest);
                return Err(format!("拒绝跳转至未授权地址: {current_url}"));
            }
            match curl_single_hop_to_file(
                &current_url,
                dest,
                timeout_secs,
                extra_headers,
                route.as_deref(),
            ) {
                Ok((status, redirect))
                    if matches!(status, 301 | 302 | 303 | 307 | 308) && !redirect.is_empty() =>
                {
                    hops += 1;
                    if hops > MAX_REDIRECT_HOPS {
                        let _ = fs::remove_file(dest);
                        return Err("HTTPS 重定向次数超过上限".to_string());
                    }
                    // Resolve relative redirects against current_url before allowlist check.
                    let next_url = Url::parse(&current_url)
                        .and_then(|base| base.join(&redirect))
                        .map(|u| u.to_string())
                        .unwrap_or(redirect);
                    if !allow_url(&next_url) {
                        let _ = fs::remove_file(dest);
                        return Err(format!("拒绝跳转至未授权地址: {next_url}"));
                    }
                    current_url = next_url;
                }
                Ok((status, _)) => return Ok(status),
                Err(e) => {
                    last_err = e;
                    break;
                }
            }
        }
    }

    let _ = fs::remove_file(dest);
    Err(if last_err.is_empty() {
        "HTTPS 请求失败".to_string()
    } else {
        last_err
    })
}

fn default_fetch_metadata(url: &str, timeout_secs: u64) -> Result<HttpResponse, String> {
    let tmp = env::temp_dir().join(format!(
        "rust_clip_meta_{}_{}.tmp",
        std::process::id(),
        now_epoch_ms()
    ));
    let headers: &[(&str, &str)] = if url.starts_with("https://api.github.com/") {
        &[
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", "2022-11-28"),
            ("Cache-Control", "no-cache"),
        ]
    } else {
        &[("Cache-Control", "no-cache")]
    };
    let status = https_get_to_file_checked(
        url,
        &tmp,
        timeout_secs,
        headers,
        is_allowed_metadata_url,
    )?;
    let mut f = File::open(&tmp).map_err(|e| format!("读取响应临时文件失败: {e}"))?;
    let mut buf = Vec::new();
    let mut limited = (&mut f).take((MAX_METADATA_BYTES + 1) as u64);
    let read_res = limited.read_to_end(&mut buf);
    drop(f);
    let _ = fs::remove_file(&tmp);
    read_res.map_err(|e| format!("读取响应内容失败: {e}"))?;
    if buf.len() > MAX_METADATA_BYTES {
        return Err("元数据响应超过安全大小上限 (2 MiB)".to_string());
    }
    let body = String::from_utf8_lossy(&buf)
        .trim_start_matches('\u{feff}')
        .to_string();
    Ok(HttpResponse { status, body })
}

fn default_download_file(url: &str, dest: &Path, timeout_secs: u64) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建下载目录失败: {e}"))?;
    }
    let part = dest.with_file_name(format!(
        "{}.part",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("asset")
    ));
    let _ = fs::remove_file(&part);
    let status = https_get_to_file_checked(
        url,
        &part,
        timeout_secs,
        &[("Accept", "application/octet-stream")],
        is_allowed_download_url,
    )?;
    if !(200..=299).contains(&status) {
        let _ = fs::remove_file(&part);
        return Err(format!("下载失败：服务器返回 HTTP {status}"));
    }
    let _ = fs::remove_file(dest);
    fs::rename(&part, dest).map_err(|e| {
        let _ = fs::remove_file(&part);
        format!("保存下载文件失败: {e}")
    })?;
    Ok(())
}

// ── Local Cache & Git Environment Detection ──────────────────────────────────

pub fn update_cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join(UPDATE_CACHE_FILENAME)
}

/// Reads cached update check result from `<data_dir>/update-cache.json` (zero network, <1ms).
pub fn load_cached_update_status(data_dir: &Path) -> Option<UpdateCheckResult> {
    let raw = fs::read_to_string(update_cache_path(data_dir)).ok()?;
    let mut cached: UpdateCheckResult = serde_json::from_str(&raw).ok()?;
    cached.from_cache = true;
    Some(cached)
}

/// Returns `true` if there is no fresh valid cache (< 6 hours) for the current version.
pub fn is_update_cache_stale(data_dir: &Path) -> bool {
    is_update_cache_stale_at(data_dir, current_app_version(), now_epoch_ms())
}

pub fn is_update_cache_stale_at(data_dir: &Path, current_version: &str, now_ms: i64) -> bool {
    let Some(cached) = load_cached_update_status(data_dir) else {
        return true;
    };
    if !cached.ok || cached.current_version != normalize_version_tag(current_version) {
        return true;
    }
    let age_ms = now_ms - cached.checked_at_ms;
    age_ms < 0 || age_ms >= CHECK_TTL_SECS * 1000
}

fn write_cache_atomic(data_dir: &Path, result: &UpdateCheckResult) {
    if fs::create_dir_all(data_dir).is_err() {
        return;
    }
    let path = update_cache_path(data_dir);
    let tmp = data_dir.join(format!(".{UPDATE_CACHE_FILENAME}.{}.tmp", std::process::id()));
    if let Ok(json) = serde_json::to_string_pretty(result) {
        if fs::write(&tmp, json).is_ok() {
            if fs::rename(&tmp, &path).is_err() {
                let _ = fs::remove_file(&path);
                let _ = fs::rename(&tmp, &path);
            }
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn looks_like_rust_clip_repo(dir: &Path) -> bool {
    if !dir.join(".git").exists() {
        return false;
    }
    let cargo = dir.join("Cargo.toml");
    fs::read_to_string(cargo)
        .map(|s| s.contains("crates/clip-app") && s.contains("crates/clip-core"))
        .unwrap_or(false)
}

/// Detects a RustClip git checkout directory from `exe_path` (e.g. `<repo>/target/release/rust-clip.exe`)
/// or the standard `install.ps1` source checkout `%LOCALAPPDATA%\Programs\RustClip\src`.
pub fn detect_git_repo_root(
    exe_path: Option<&Path>,
    source_override: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(ov) = source_override {
        if looks_like_rust_clip_repo(ov) {
            return Some(ov.to_path_buf());
        }
    }
    if let Some(exe) = exe_path {
        for anc in exe.ancestors().skip(1).take(5) {
            if looks_like_rust_clip_repo(anc) {
                return Some(anc.to_path_buf());
            }
        }
    }
    if let Ok(local_app) = env::var("LOCALAPPDATA") {
        let installed_src = PathBuf::from(local_app)
            .join("Programs")
            .join("RustClip")
            .join("src");
        if looks_like_rust_clip_repo(&installed_src) {
            return Some(installed_src);
        }
    }
    None
}

fn read_git_head_sha(repo_root: &Path) -> Option<String> {
    let mut cmd = Command::new("git");
    configure_hidden_cmd(&mut cmd);
    cmd.args(["-C", &repo_root.to_string_lossy(), "rev-parse", "HEAD"]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.len() >= 7 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(sha)
    } else {
        None
    }
}

// ── Public Check-for-Updates API ─────────────────────────────────────────────

/// Checks GitHub (`LEFTX1/rust-clip`) for newer releases or main-branch updates.
/// Respects the 6-hour cache in `<data_dir>/update-cache.json` unless `force == true`.
pub fn check_for_updates(data_dir: &Path, force: bool) -> UpdateCheckResult {
    let exe_opt = env::current_exe().ok();
    let repo_root = detect_git_repo_root(exe_opt.as_deref(), None);
    let local_sha = repo_root
        .as_deref()
        .and_then(read_git_head_sha)
        .unwrap_or_default();
    let install_hint = if repo_root.is_some() {
        "git_source"
    } else {
        "source_zip"
    };
    check_for_updates_with(
        data_dir,
        force,
        current_app_version(),
        &local_sha,
        install_hint,
        now_epoch_ms(),
        default_fetch_metadata,
    )
}

/// Deterministic, offline-testable core implementation of `check_for_updates`.
pub fn check_for_updates_with<F>(
    data_dir: &Path,
    force: bool,
    current_version: &str,
    local_commit_sha: &str,
    install_hint_fallback: &str,
    now_ms: i64,
    mut fetch_fn: F,
) -> UpdateCheckResult
where
    F: FnMut(&str, u64) -> Result<HttpResponse, String>,
{
    let cur_ver = normalize_version_tag(current_version);
    let cached = load_cached_update_status(data_dir);

    if !force {
        if let Some(mut c) = cached.clone() {
            let age_ms = now_ms - c.checked_at_ms;
            if c.ok
                && c.current_version == cur_ver
                && age_ms >= 0
                && age_ms < CHECK_TTL_SECS * 1000
            {
                c.from_cache = true;
                c.local_commit_sha = local_commit_sha.to_string();
                if c.source == UpdateSource::MainBranch && !c.remote_commit_sha.is_empty() {
                    c.has_newer_commit = commits_differ(local_commit_sha, &c.remote_commit_sha);
                }
                return c;
            }
        }
    }

    // 1. Query GitHub Releases latest endpoint first.
    match fetch_fn(RELEASE_LATEST_API_URL, DEFAULT_TIMEOUT_SECS) {
        Ok(resp) if resp.status == 200 => {
            match parse_github_release_json(
                &resp.body,
                &cur_ver,
                local_commit_sha,
                install_hint_fallback,
                now_ms,
            ) {
                Ok(result) => {
                    write_cache_atomic(data_dir, &result);
                    return result;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to parse GitHub release JSON; falling back to main branch");
                }
            }
        }
        Ok(resp) if matches!(resp.status, 404 | 403 | 429) => {
            // No Release published yet (404) or REST API rate-limited (403/429) -> fallback to main branch.
            let api_rate_limited = matches!(resp.status, 403 | 429);
            if let Some(result) = check_main_branch_fallback(
                data_dir,
                &cur_ver,
                local_commit_sha,
                install_hint_fallback,
                now_ms,
                api_rate_limited,
                &mut fetch_fn,
            ) {
                return result;
            }
        }
        Ok(resp) => {
            let err = format!("GitHub Releases API 返回异常状态 HTTP {}", resp.status);
            return build_error_result(
                &cur_ver,
                local_commit_sha,
                install_hint_fallback,
                now_ms,
                cached.as_ref(),
                err,
            );
        }
        Err(e) => {
            // Try raw Cargo.toml fallback once only if api.github.com failed? No — if offline, fail fast cleanly.
            let err = format!("检查更新失败（无法连接 GitHub）：{e}");
            return build_error_result(
                &cur_ver,
                local_commit_sha,
                install_hint_fallback,
                now_ms,
                cached.as_ref(),
                err,
            );
        }
    }

    // If release JSON parsing failed, still try main-branch fallback.
    if let Some(result) = check_main_branch_fallback(
        data_dir,
        &cur_ver,
        local_commit_sha,
        install_hint_fallback,
        now_ms,
        false,
        &mut fetch_fn,
    ) {
        return result;
    }

    build_error_result(
        &cur_ver,
        local_commit_sha,
        install_hint_fallback,
        now_ms,
        cached.as_ref(),
        "未能解析云端版本信息，请稍后重试".to_string(),
    )
}

fn check_main_branch_fallback<F>(
    data_dir: &Path,
    cur_ver: &str,
    local_commit_sha: &str,
    install_hint_fallback: &str,
    now_ms: i64,
    skip_api_commit: bool,
    fetch_fn: &mut F,
) -> Option<UpdateCheckResult>
where
    F: FnMut(&str, u64) -> Result<HttpResponse, String>,
{
    let cargo_resp = fetch_fn(RAW_CARGO_TOML_URL, DEFAULT_TIMEOUT_SECS).ok()?;
    if cargo_resp.status != 200 {
        return None;
    }
    let remote_ver = parse_cargo_toml_version(&cargo_resp.body)?;

    let (remote_sha, commit_msg, commit_date, commit_url) = if !skip_api_commit {
        match fetch_fn(COMMITS_MAIN_API_URL, DEFAULT_TIMEOUT_SECS) {
            Ok(c_resp) if c_resp.status == 200 => parse_github_commit_json(&c_resp.body)
                .unwrap_or_else(|_| (String::new(), String::new(), String::new(), REPO_HTML_URL.to_string())),
            _ => (String::new(), String::new(), String::new(), REPO_HTML_URL.to_string()),
        }
    } else {
        (String::new(), String::new(), String::new(), REPO_HTML_URL.to_string())
    };

    let changelog_notes = match fetch_fn(RAW_CHANGELOG_URL, DEFAULT_TIMEOUT_SECS) {
        Ok(ch) if ch.status == 200 => extract_changelog_section(&ch.body, &remote_ver),
        _ => String::new(),
    };
    let notes = if !changelog_notes.is_empty() {
        changelog_notes
    } else if !commit_msg.is_empty() {
        format!("最新主干提交：{commit_msg}")
    } else {
        String::new()
    };

    let has_update = is_newer_version(&remote_ver, cur_ver);
    let has_newer_commit = commits_differ(local_commit_sha, &remote_sha);

    let result = UpdateCheckResult {
        ok: true,
        current_version: cur_ver.to_string(),
        latest_version: remote_ver.clone(),
        has_update,
        has_newer_commit,
        source: UpdateSource::MainBranch,
        release_tag: format!("v{remote_ver}"),
        release_name: format!("main 分支 (v{remote_ver})"),
        release_url: commit_url,
        release_notes: notes,
        published_at: commit_date.clone(),
        asset_name: String::new(),
        asset_url: String::new(),
        asset_size: 0,
        checksums_url: String::new(),
        local_commit_sha: local_commit_sha.to_string(),
        remote_commit_sha: remote_sha,
        remote_commit_message: commit_msg,
        remote_commit_date: commit_date,
        install_hint: install_hint_fallback.to_string(),
        checked_at_ms: now_ms,
        from_cache: false,
        error: String::new(),
    };
    write_cache_atomic(data_dir, &result);
    Some(result)
}

fn build_error_result(
    cur_ver: &str,
    local_commit_sha: &str,
    install_hint_fallback: &str,
    now_ms: i64,
    cached: Option<&UpdateCheckResult>,
    error: String,
) -> UpdateCheckResult {
    UpdateCheckResult {
        ok: false,
        current_version: cur_ver.to_string(),
        latest_version: cached
            .map(|c| c.latest_version.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cur_ver.to_string()),
        has_update: false,
        has_newer_commit: false,
        source: cached.map(|c| c.source).unwrap_or(UpdateSource::GitHubRelease),
        release_tag: cached.map(|c| c.release_tag.clone()).unwrap_or_default(),
        release_name: cached.map(|c| c.release_name.clone()).unwrap_or_default(),
        release_url: cached
            .map(|c| c.release_url.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| RELEASES_HTML_URL.to_string()),
        release_notes: cached.map(|c| c.release_notes.clone()).unwrap_or_default(),
        published_at: cached.map(|c| c.published_at.clone()).unwrap_or_default(),
        asset_name: String::new(),
        asset_url: String::new(),
        asset_size: 0,
        checksums_url: String::new(),
        local_commit_sha: local_commit_sha.to_string(),
        remote_commit_sha: cached
            .map(|c| c.remote_commit_sha.clone())
            .unwrap_or_default(),
        remote_commit_message: cached
            .map(|c| c.remote_commit_message.clone())
            .unwrap_or_default(),
        remote_commit_date: cached
            .map(|c| c.remote_commit_date.clone())
            .unwrap_or_default(),
        install_hint: install_hint_fallback.to_string(),
        checked_at_ms: cached.map(|c| c.checked_at_ms).unwrap_or(now_ms),
        from_cache: false,
        error,
    }
}

// ── Safe Archive Extraction (Zip-Slip Guard + System32 tar.exe) ──────────────

/// Validates a single archive entry path to prevent zip-slip traversal attacks.
pub fn is_safe_archive_entry(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
    {
        return false;
    }
    // Reject Windows drive letters like `C:...`
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    let normalized = trimmed.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg == ".." {
            return false;
        }
    }
    let path = Path::new(&normalized);
    !path.is_absolute()
        && !path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::Prefix(_) | Component::RootDir
            )
        })
}

fn safe_extract_zip(zip_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let tar = system32_tool("tar.exe");

    // 1. Inspect every entry BEFORE extracting a single byte.
    let mut list_cmd = Command::new(&tar);
    configure_hidden_cmd(&mut list_cmd);
    list_cmd.arg("-tf").arg(zip_path);
    let list_out = list_cmd
        .output()
        .map_err(|e| format!("检查压缩包内容失败（tar.exe）: {e}"))?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr);
        return Err(format!("无法读取压缩包目录: {}", stderr.trim()));
    }
    let listing = String::from_utf8_lossy(&list_out.stdout);
    let mut entry_count = 0usize;
    for line in listing.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        entry_count += 1;
        if !is_safe_archive_entry(trimmed) {
            return Err(format!("拒绝不安全的压缩包路径: {trimmed}"));
        }
    }
    if entry_count == 0 {
        return Err("压缩包为空".to_string());
    }

    // 2. Extract into isolated staging directory.
    fs::create_dir_all(dest_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    let mut ex_cmd = Command::new(&tar);
    configure_hidden_cmd(&mut ex_cmd);
    ex_cmd.arg("-xf").arg(zip_path).arg("-C").arg(dest_dir);
    let ex_out = ex_cmd
        .output()
        .map_err(|e| format!("解压压缩包失败（tar.exe）: {e}"))?;
    if !ex_out.status.success() {
        let stderr = String::from_utf8_lossy(&ex_out.stderr);
        return Err(format!("解压更新包失败: {}", stderr.trim()));
    }
    Ok(())
}

fn find_exe_recursive(dir: &Path, max_depth: usize) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    let mut fallback_exe: Option<PathBuf> = None;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name == "rust-clip.exe" || name == "rust-clip-windows-x86_64.exe" {
                return Some(p);
            }
            if name.ends_with(".exe") && name.contains("rust-clip") && fallback_exe.is_none() {
                fallback_exe = Some(p);
            }
        } else if p.is_dir() && max_depth > 0 {
            subdirs.push(p);
        }
    }
    if fallback_exe.is_some() {
        return fallback_exe;
    }
    for sub in subdirs {
        if let Some(found) = find_exe_recursive(&sub, max_depth - 1) {
            return Some(found);
        }
    }
    None
}

// ── Atomic Binary Swap, Stale Cleanup & Safe Relaunch ────────────────────────

pub fn backup_path_for(target_exe: &Path) -> PathBuf {
    let fname = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rust-clip.exe");
    target_exe.with_file_name(format!("{fname}.old"))
}

/// Removes stale `<exe>.old` and leftover `*.upd.tmp` files adjacent to `exe_path`.
/// Returns `true` if a `.old` binary was found and removed.
pub fn cleanup_stale_old_binary_for(exe_path: &Path) -> bool {
    let mut removed_old = false;
    let old = backup_path_for(exe_path);
    if old.exists() && fs::remove_file(&old).is_ok() {
        removed_old = true;
    }
    if let (Some(parent), Some(base)) = (
        exe_path.parent(),
        exe_path.file_name().and_then(|n| n.to_str()),
    ) {
        let tmp_prefix = format!("{base}.");
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(&tmp_prefix)
                    && (name.ends_with(".upd.tmp") || name.ends_with(".old"))
                {
                    if fs::remove_file(entry.path()).is_ok() && name.ends_with(".old") {
                        removed_old = true;
                    }
                }
            }
        }
    }
    removed_old
}

/// Removes stale `<current_exe>.old` left over from a previous self-update.
pub fn cleanup_stale_old_binary() -> bool {
    let Ok(exe) = env::current_exe() else {
        return false;
    };
    cleanup_stale_old_binary_for(&exe)
}

/// Atomically swaps `staged_exe` into `target_exe` (even while `target_exe` is running on Windows).
///
/// Steps:
/// 1. Verify PE magic (`MZ`) on `staged_exe`.
/// 2. Copy `staged_exe` to a same-volume sibling temp file `<target>.<pid>.upd.tmp`.
/// 3. Rename running `<target>` -> `<target>.old`.
/// 4. Rename `<target>.<pid>.upd.tmp` -> `<target>` (rolling back `<target>.old` on failure).
pub fn atomic_swap_executable(staged_exe: &Path, target_exe: &Path) -> Result<PathBuf, String> {
    verify_pe_magic(staged_exe)?;
    let parent = target_exe
        .parent()
        .ok_or_else(|| "目标可执行文件路径缺少父目录".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("创建目标目录失败: {e}"))?;

    let base_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("rust-clip.exe");
    let same_vol_tmp = target_exe.with_file_name(format!(
        "{base_name}.{}.{}.upd.tmp",
        std::process::id(),
        now_epoch_ms()
    ));

    fs::copy(staged_exe, &same_vol_tmp)
        .map_err(|e| format!("复制更新程序到目标目录失败: {e}"))?;

    let mut backup = backup_path_for(target_exe);
    if backup.exists() && fs::remove_file(&backup).is_err() {
        // Previous `.old` is still locked; pick a unique `.old` name cleaned on next restart.
        backup = target_exe.with_file_name(format!("{base_name}.{}.old", std::process::id()));
        let _ = fs::remove_file(&backup);
    }

    let had_target = target_exe.exists();
    if had_target {
        if let Err(e) = fs::rename(target_exe, &backup) {
            let _ = fs::remove_file(&same_vol_tmp);
            return Err(format!("备份正在运行的旧程序失败: {e}"));
        }
    }

    if let Err(e) = fs::rename(&same_vol_tmp, target_exe) {
        if had_target {
            let _ = fs::rename(&backup, target_exe);
        }
        let _ = fs::remove_file(&same_vol_tmp);
        return Err(format!("替换新版本可执行文件失败（已回滚）: {e}"));
    }

    Ok(backup)
}

/// Spawns the newly swapped binary in minimized tray mode, waiting for `wait_pid` to release IPC.
pub fn spawn_relaunch_after_update(
    target_exe: &Path,
    data_dir: Option<&Path>,
    wait_pid: u32,
) -> io::Result<()> {
    let mut cmd = Command::new(target_exe);
    configure_hidden_cmd(&mut cmd);
    if let Some(dir) = data_dir {
        cmd.arg("--data-dir").arg(dir);
    }
    cmd.arg("--minimized")
        .arg("--wait-pid")
        .arg(wait_pid.to_string());
    cmd.spawn().map(|_| ())
}

// ── Public Cloud Pull Self-Update API ────────────────────────────────────────

fn tool_available(tool: &str) -> bool {
    let mut cmd = Command::new(tool);
    configure_hidden_cmd(&mut cmd);
    cmd.arg("--version");
    cmd.output().map(|o| o.status.success()).unwrap_or(false)
}

fn path_is_inside(path: &Path, dir: &Path) -> bool {
    let cp = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let cd = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    cp.starts_with(&cd)
}

/// Downloads and atomically applies an update from `LEFTX1/rust-clip`.
///
/// - **Path A (Prebuilt Release Binary — preferred)**: Downloads the Windows x86_64 `.exe` or `.zip`
///   asset from strictly allowlisted GitHub URLs, verifies mandatory SHA-256 when `SHA256SUMS.txt`
///   is published, verifies PE `MZ` magic, and atomically swaps the running binary.
/// - **Path B (Source Pull & Rebuild — fallback)**: When running inside a clean git checkout or
///   when no binary release asset exists yet, safely checks `git status --porcelain` (never
///   clobbering dirty changes), pulls `--ff-only origin main` (or downloads `main.zip`), builds
///   `cargo build --release --locked -p clip-app`, and atomically swaps the binary while strictly
///   preserving `%LOCALAPPDATA%\rust-clip`.
pub fn apply_cloud_update(options: &ApplyUpdateOptions) -> UpdateApplyResult {
    let target_exe = match options
        .target_exe_override
        .clone()
        .or_else(|| env::current_exe().ok())
    {
        Some(p) => p,
        None => {
            return UpdateApplyResult {
                ok: false,
                method: UpdateInstallMethod::AlreadyUpToDate,
                previous_version: current_app_version().to_string(),
                updated_version: current_app_version().to_string(),
                target_exe: String::new(),
                backup_exe: String::new(),
                verified_sha256: String::new(),
                relaunched: false,
                restart_required: false,
                message: String::new(),
                error: "无法定位当前运行的可执行文件路径".to_string(),
            };
        }
    };

    let _guard = match apply_update_mutex().try_lock() {
        Ok(g) => g,
        Err(_) => {
            return UpdateApplyResult {
                ok: false,
                method: UpdateInstallMethod::AlreadyUpToDate,
                previous_version: current_app_version().to_string(),
                updated_version: current_app_version().to_string(),
                target_exe: target_exe.display().to_string(),
                backup_exe: String::new(),
                verified_sha256: String::new(),
                relaunched: false,
                restart_required: false,
                message: String::new(),
                error: "已有更新任务正在进行中，请稍候".to_string(),
            };
        }
    };

    let check = check_for_updates(&options.data_dir, options.force_check);
    if !check.ok {
        return UpdateApplyResult {
            ok: false,
            method: UpdateInstallMethod::AlreadyUpToDate,
            previous_version: check.current_version.clone(),
            updated_version: check.current_version.clone(),
            target_exe: target_exe.display().to_string(),
            backup_exe: String::new(),
            verified_sha256: String::new(),
            relaunched: false,
            restart_required: false,
            message: String::new(),
            error: check.error,
        };
    }

    if !options.force_reinstall && !check.has_any_cloud_update() {
        return UpdateApplyResult {
            ok: true,
            method: UpdateInstallMethod::AlreadyUpToDate,
            previous_version: check.current_version.clone(),
            updated_version: check.current_version.clone(),
            target_exe: target_exe.display().to_string(),
            backup_exe: String::new(),
            verified_sha256: String::new(),
            relaunched: false,
            restart_required: false,
            message: format!(
                "当前已是最新版本 v{}，无需更新（如需强制重装可使用 --force）",
                check.current_version
            ),
            error: String::new(),
        };
    }

    let staging_root = options.data_dir.join("updates").join("staging");
    let run_stage = staging_root.join(format!("run-{}-{}", std::process::id(), now_epoch_ms()));
    if let Err(e) = fs::create_dir_all(&run_stage) {
        return fail_apply(&check, &target_exe, format!("创建更新暂存目录失败: {e}"));
    }

    // Path A: Prebuilt Release Binary (preferred whenever a release asset exists).
    let res = if check.source == UpdateSource::GitHubRelease
        && !check.asset_url.is_empty()
        && is_allowed_download_url(&check.asset_url)
    {
        apply_release_binary_with(
            &check,
            &run_stage,
            &target_exe,
            default_download_file,
        )
    } else {
        // Path B: Source Pull & Rebuild (Git checkout first, else main.zip archive).
        let repo_root = detect_git_repo_root(
            Some(&target_exe),
            options.source_dir_override.as_deref(),
        );
        if let Some(repo) = repo_root {
            apply_git_source_rebuild(&check, &repo, &options.data_dir, &target_exe)
        } else {
            apply_source_zip_rebuild(
                &check,
                &run_stage,
                &options.data_dir,
                &target_exe,
                default_download_file,
            )
        }
    };

    // Always clean up per-run staging directory (never touches DB/CAS/Vault/config!).
    let _ = fs::remove_dir_all(&run_stage);

    let mut final_res = match res {
        Ok(r) => r,
        Err(err) => return fail_apply(&check, &target_exe, err),
    };

    // Refresh update cache so next check/UI immediately knows the installed version.
    let mut updated_cache = check.clone();
    updated_cache.current_version = final_res.updated_version.clone();
    updated_cache.has_update = false;
    updated_cache.has_newer_commit = false;
    updated_cache.checked_at_ms = now_epoch_ms();
    write_cache_atomic(&options.data_dir, &updated_cache);

    if options.relaunch {
        match spawn_relaunch_after_update(
            &target_exe,
            Some(&options.data_dir),
            std::process::id(),
        ) {
            Ok(()) => {
                final_res.relaunched = true;
                final_res.restart_required = true;
            }
            Err(e) => {
                final_res.relaunched = false;
                final_res.restart_required = true;
                final_res.message = format!(
                    "{}（自动拉起新进程失败：{e}，请手动重启 RustClip）",
                    final_res.message
                );
            }
        }
    }

    final_res
}

fn fail_apply(check: &UpdateCheckResult, target_exe: &Path, error: String) -> UpdateApplyResult {
    UpdateApplyResult {
        ok: false,
        method: UpdateInstallMethod::AlreadyUpToDate,
        previous_version: check.current_version.clone(),
        updated_version: check.current_version.clone(),
        target_exe: target_exe.display().to_string(),
        backup_exe: String::new(),
        verified_sha256: String::new(),
        relaunched: false,
        restart_required: false,
        message: String::new(),
        error,
    }
}

/// Testable Path A implementation: download prebuilt asset, enforce SHA-256 (when published),
/// extract if `.zip`, verify PE `MZ` magic, and atomically swap `target_exe`.
pub fn apply_release_binary_with<D>(
    check: &UpdateCheckResult,
    staging_dir: &Path,
    target_exe: &Path,
    mut download_fn: D,
) -> Result<UpdateApplyResult, String>
where
    D: FnMut(&str, &Path, u64) -> Result<(), String>,
{
    if !is_allowed_download_url(&check.asset_url) {
        return Err(format!("拒绝从非授权地址下载更新包: {}", check.asset_url));
    }
    let asset_name = if check.asset_name.trim().is_empty() {
        "rust-clip-windows-x86_64.exe"
    } else {
        check.asset_name.trim()
    };
    // Prevent path traversal via crafted asset name.
    let safe_name = Path::new(asset_name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .ok_or_else(|| format!("非法资产文件名: {asset_name}"))?;

    fs::create_dir_all(staging_dir).map_err(|e| format!("创建暂存目录失败: {e}"))?;
    let downloaded_path = staging_dir.join(safe_name);
    download_fn(&check.asset_url, &downloaded_path, DOWNLOAD_TIMEOUT_SECS)?;

    let mut verified_sha256 = String::new();
    if !check.checksums_url.is_empty() {
        if !is_allowed_download_url(&check.checksums_url) {
            return Err(format!(
                "拒绝从非授权地址下载校验清单: {}",
                check.checksums_url
            ));
        }
        let sums_path = staging_dir.join("SHA256SUMS.txt");
        download_fn(&check.checksums_url, &sums_path, DEFAULT_TIMEOUT_SECS * 2)
            .map_err(|e| format!("下载 SHA256SUMS.txt 失败（强制校验已中止更新）: {e}"))?;
        let sums_text = fs::read_to_string(&sums_path)
            .map_err(|e| format!("读取 SHA256SUMS.txt 失败: {e}"))?;
        let expected = parse_sha256sums(&sums_text, safe_name).ok_or_else(|| {
            format!("SHA256SUMS.txt 中未找到 {safe_name} 的校验值（强制校验已中止更新）")
        })?;
        verified_sha256 = verify_file_sha256(&downloaded_path, &expected)?;
    }

    let staged_exe = if safe_name.to_ascii_lowercase().ends_with(".zip") {
        let extract_dir = staging_dir.join("extracted");
        safe_extract_zip(&downloaded_path, &extract_dir)?;
        find_exe_recursive(&extract_dir, 3)
            .ok_or_else(|| "更新压缩包中未找到 rust-clip.exe".to_string())?
    } else {
        downloaded_path.clone()
    };

    verify_pe_magic(&staged_exe)?;
    let backup = atomic_swap_executable(&staged_exe, target_exe)?;

    let msg = if verified_sha256.is_empty() {
        format!(
            "已拉取并切换至预编译版本 v{}（PE 校验通过）",
            check.latest_version
        )
    } else {
        format!(
            "已拉取并切换至预编译版本 v{}（SHA-256 校验通过）",
            check.latest_version
        )
    };

    Ok(UpdateApplyResult {
        ok: true,
        method: UpdateInstallMethod::ReleaseBinary,
        previous_version: check.current_version.clone(),
        updated_version: check.latest_version.clone(),
        target_exe: target_exe.display().to_string(),
        backup_exe: backup.display().to_string(),
        verified_sha256,
        relaunched: false,
        restart_required: true,
        message: msg,
        error: String::new(),
    })
}

fn apply_git_source_rebuild(
    check: &UpdateCheckResult,
    repo_root: &Path,
    data_dir: &Path,
    target_exe: &Path,
) -> Result<UpdateApplyResult, String> {
    if !tool_available("git") {
        return Err("未检测到 git，无法从源码仓库拉取更新；请等待 GitHub Release 预编译包发布或安装 Git".to_string());
    }
    if !tool_available("cargo") {
        return Err("未检测到 cargo（Rust 工具链），无法本地重新编译；请安装 Rust 或下载预编译 Release".to_string());
    }

    // 1. Verify origin remote points to LEFTX1/rust-clip.
    let mut rem_cmd = Command::new("git");
    configure_hidden_cmd(&mut rem_cmd);
    rem_cmd.args([
        "-C",
        &repo_root.to_string_lossy(),
        "remote",
        "get-url",
        "origin",
    ]);
    let rem_out = rem_cmd
        .output()
        .map_err(|e| format!("检查 Git remote 失败: {e}"))?;
    let remote_url = String::from_utf8_lossy(&rem_out.stdout).trim().to_string();
    if !rem_out.status.success() || !is_allowed_git_remote(&remote_url) {
        return Err(format!(
            "拒绝更新：本地仓库 origin ({remote_url}) 不是官方仓库 {REPO_HTML_URL}"
        ));
    }

    // 2. Strictly refuse to clobber dirty uncommitted work.
    let mut st_cmd = Command::new("git");
    configure_hidden_cmd(&mut st_cmd);
    st_cmd.args(["-C", &repo_root.to_string_lossy(), "status", "--porcelain"]);
    let st_out = st_cmd
        .output()
        .map_err(|e| format!("检查 Git 工作区状态失败: {e}"))?;
    if !st_out.status.success() {
        return Err("执行 git status 失败，已中止更新".to_string());
    }
    if !String::from_utf8_lossy(&st_out.stdout).trim().is_empty() {
        return Err(
            "检测到本地源码目录存在未提交修改，为保护你的改动已中止自动更新；请先提交或暂存（git stash）后再试。"
                .to_string(),
        );
    }

    // 3. Fast-forward pull origin main.
    let mut pull_cmd = Command::new("git");
    configure_hidden_cmd(&mut pull_cmd);
    pull_cmd.args([
        "-C",
        &repo_root.to_string_lossy(),
        "pull",
        "--ff-only",
        "origin",
        DEFAULT_BRANCH,
    ]);
    let pull_out = pull_cmd
        .output()
        .map_err(|e| format!("执行 git pull 失败: {e}"))?;
    if !pull_out.status.success() {
        let stderr = String::from_utf8_lossy(&pull_out.stderr).trim().to_string();
        return Err(format!(
            "git pull --ff-only origin main 失败: {}",
            if stderr.is_empty() {
                "分支存在分叉或网络异常"
            } else {
                &stderr
            }
        ));
    }

    // 4. Build release binary into a non-colliding target dir if running from `<repo>/target`.
    let repo_target = repo_root.join("target");
    let build_target = if path_is_inside(target_exe, &repo_target) {
        data_dir.join("updates").join("build-target")
    } else {
        repo_target
    };
    let built_exe = run_cargo_release_build(repo_root, &build_target)?;
    let updated_ver = fs::read_to_string(repo_root.join("Cargo.toml"))
        .ok()
        .and_then(|s| parse_cargo_toml_version(&s))
        .unwrap_or_else(|| check.latest_version.clone());

    let backup = atomic_swap_executable(&built_exe, target_exe)?;

    Ok(UpdateApplyResult {
        ok: true,
        method: UpdateInstallMethod::GitRebuild,
        previous_version: check.current_version.clone(),
        updated_version: updated_ver.clone(),
        target_exe: target_exe.display().to_string(),
        backup_exe: backup.display().to_string(),
        verified_sha256: sha256_hex_file(target_exe).unwrap_or_default(),
        relaunched: false,
        restart_required: true,
        message: format!("已从云端 main 拉取源码并重新编译为 v{updated_ver}（本地数据已保留）"),
        error: String::new(),
    })
}

fn apply_source_zip_rebuild<D>(
    check: &UpdateCheckResult,
    staging_dir: &Path,
    data_dir: &Path,
    target_exe: &Path,
    mut download_fn: D,
) -> Result<UpdateApplyResult, String>
where
    D: FnMut(&str, &Path, u64) -> Result<(), String>,
{
    if !tool_available("cargo") {
        return Err(
            "当前尚未发布预编译 Release 二进制包，且本机未安装 cargo（Rust 工具链），无法自动源码编译更新。请前往 GitHub Releases 页面或安装 Rust 工具链后重试。"
                .to_string(),
        );
    }
    let zip_path = staging_dir.join("rust-clip-main.zip");
    download_fn(SOURCE_ZIP_URL, &zip_path, DOWNLOAD_TIMEOUT_SECS)?;
    let extract_dir = staging_dir.join("src");
    safe_extract_zip(&zip_path, &extract_dir)?;

    let repo_dir = fs::read_dir(&extract_dir)
        .map_err(|e| format!("读取解压源码目录失败: {e}"))?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir() && p.join("Cargo.toml").is_file() && p.join("Cargo.lock").is_file())
        .ok_or_else(|| "源码压缩包中缺少 Cargo.toml / Cargo.lock".to_string())?;

    let build_target = data_dir.join("updates").join("build-target");
    let built_exe = run_cargo_release_build(&repo_dir, &build_target)?;
    let updated_ver = fs::read_to_string(repo_dir.join("Cargo.toml"))
        .ok()
        .and_then(|s| parse_cargo_toml_version(&s))
        .unwrap_or_else(|| check.latest_version.clone());

    let backup = atomic_swap_executable(&built_exe, target_exe)?;

    Ok(UpdateApplyResult {
        ok: true,
        method: UpdateInstallMethod::SourceZipRebuild,
        previous_version: check.current_version.clone(),
        updated_version: updated_ver.clone(),
        target_exe: target_exe.display().to_string(),
        backup_exe: backup.display().to_string(),
        verified_sha256: sha256_hex_file(target_exe).unwrap_or_default(),
        relaunched: false,
        restart_required: true,
        message: format!("已拉取云端源码包并编译切换至 v{updated_ver}（本地数据已保留）"),
        error: String::new(),
    })
}

fn run_cargo_release_build(repo_root: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(target_dir).map_err(|e| format!("创建编译目录失败: {e}"))?;
    let mut cmd = Command::new("cargo");
    configure_hidden_cmd(&mut cmd);
    cmd.args(["build", "--release", "--locked", "-p", "clip-app", "--target-dir"])
        .arg(target_dir)
        .current_dir(repo_root);
    let out = cmd
        .output()
        .map_err(|e| format!("执行 cargo build 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let tail: Vec<&str> = stderr.lines().rev().take(6).collect();
        let summary = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(format!("cargo build --release --locked 失败: {summary}"));
    }
    let exe_name = if cfg!(windows) {
        "rust-clip.exe"
    } else {
        "rust-clip"
    };
    let built = target_dir.join("release").join(exe_name);
    if !built.is_file() {
        return Err(format!("未找到编译输出二进制: {}", built.display()));
    }
    verify_pe_magic(&built)?;
    Ok(built)
}

// ── Unit Tests (100% Offline & Deterministic) ────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn semver_comparison_handles_tags_prereleases_and_invalid_inputs() {
        assert!(is_newer_version("0.2.0", "0.1.0"));
        assert!(is_newer_version("v0.2.0", "0.1.9"));
        assert!(is_newer_version("1.0.0", "0.99.99"));
        assert!(is_newer_version("0.2.0", "0.2.0-rc.1"));
        assert!(is_newer_version("0.2.0-beta.2", "0.2.0-beta.1"));
        assert!(is_newer_version("0.2.0-rc.1", "0.2.0-beta.9"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("v0.1.0+build123", "0.1.0"));
        assert!(!is_newer_version("0.1.0", "0.2.0"));
        assert!(!is_newer_version("not-a-version", "0.1.0"));
        assert!(!is_newer_version("", "0.1.0"));
    }

    #[test]
    fn url_allowlist_enforces_https_repo_lock_and_rejects_attacks() {
        // Metadata allowlist
        assert!(is_allowed_metadata_url(RELEASE_LATEST_API_URL));
        assert!(is_allowed_metadata_url(COMMITS_MAIN_API_URL));
        assert!(is_allowed_metadata_url(RAW_CARGO_TOML_URL));
        assert!(is_allowed_metadata_url(RAW_CHANGELOG_URL));
        assert!(!is_allowed_metadata_url(
            "http://api.github.com/repos/LEFTX1/rust-clip/releases/latest"
        ));
        assert!(!is_allowed_metadata_url(
            "https://api.github.com/repos/OTHER/rust-clip/releases/latest"
        ));
        assert!(!is_allowed_metadata_url(
            "https://api.github.com/repos/LEFTX1/rust-clip/../../OTHER/evil"
        ));
        assert!(!is_allowed_metadata_url(
            "https://user:pass@api.github.com/repos/LEFTX1/rust-clip/releases/latest"
        ));
        assert!(!is_allowed_metadata_url(
            "https://api.github.com:8443/repos/LEFTX1/rust-clip/releases/latest"
        ));

        // Download allowlist
        assert!(is_allowed_download_url(
            "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe"
        ));
        assert!(is_allowed_download_url(
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345/asset.exe"
        ));
        assert!(is_allowed_download_url(
            "https://release-assets.githubusercontent.com/github-production-release-asset/abc/rust-clip.exe"
        ));
        assert!(is_allowed_download_url(SOURCE_ZIP_URL));
        assert!(is_allowed_download_url(
            "https://codeload.github.com/LEFTX1/rust-clip/zip/refs/heads/main"
        ));
        assert!(!is_allowed_download_url(
            "http://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://github.com/evil/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://evil.example.test/rust-clip-windows-x86_64.exe"
        ));
        assert!(!is_allowed_download_url(
            "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/%2e%2e/evil.exe"
        ));
        assert!(!is_allowed_download_url("https://objects.githubusercontent.com/"));

        // Git remote allowlist
        assert!(is_allowed_git_remote("https://github.com/LEFTX1/rust-clip.git"));
        assert!(is_allowed_git_remote("https://github.com/LEFTX1/rust-clip"));
        assert!(is_allowed_git_remote("git@github.com:LEFTX1/rust-clip.git"));
        assert!(!is_allowed_git_remote("https://github.com/someone-else/rust-clip.git"));
        assert!(!is_allowed_git_remote("http://github.com/LEFTX1/rust-clip.git"));

        // Repo HTML URL allowlist (strict path boundary)
        assert!(is_allowed_repo_html_url(REPO_HTML_URL));
        assert!(is_allowed_repo_html_url(RELEASES_HTML_URL));
        assert!(is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip/releases/tag/v0.2.0"
        ));
        assert!(is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip/commit/94a3926"
        ));
        assert!(!is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip-evil"
        ));
        assert!(!is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip-evil/releases"
        ));
        assert!(!is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip.evil"
        ));
        assert!(!is_allowed_repo_html_url(
            "http://github.com/LEFTX1/rust-clip/releases"
        ));
        assert!(!is_allowed_repo_html_url(
            "https://github.com/OTHER/rust-clip/releases"
        ));
        assert!(!is_allowed_repo_html_url(
            "https://github.com/LEFTX1/rust-clip/../OTHER/evil"
        ));
    }

    #[test]
    fn sha256_matches_nist_vectors_and_verifies_files() {
        // FIPS 180-4 / NIST standard vectors
        assert_eq!(
            sha256_hex_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rust-clip-windows-x86_64.exe");
        let payload = b"MZ\x90\x00synthetic-rust-clip-binary-payload-v0.2.0";
        fs::write(&file, payload).unwrap();
        let digest = sha256_hex_bytes(payload);

        let sums = format!(
            "\u{feff}# RustClip checksums\n\
             {digest}  rust-clip-windows-x86_64.exe\n\
             0000000000000000000000000000000000000000000000000000000000000000 *other.zip\n"
        );
        let parsed = parse_sha256sums(&sums, "rust-clip-windows-x86_64.exe").unwrap();
        assert_eq!(parsed, digest);
        assert_eq!(verify_file_sha256(&file, &parsed).unwrap(), digest);

        // Tampered file fails verification
        let wrong = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        assert!(verify_file_sha256(&file, wrong).is_err());
    }

    #[test]
    fn release_json_and_404_main_branch_fallback_parsing_and_caching() {
        let dir = tempfile::tempdir().unwrap();
        let release_json = r###"{
            "tag_name": "v0.2.0",
            "name": "RustClip v0.2.0",
            "draft": false,
            "prerelease": false,
            "published_at": "2026-12-20T08:00:00Z",
            "html_url": "https://github.com/LEFTX1/rust-clip/releases/tag/v0.2.0",
            "body": "## Highlights\n- Added one-click cloud updater\n- Faster search",
            "assets": [
                {
                    "name": "rust-clip-windows-x86_64.exe",
                    "size": 12345678,
                    "browser_download_url": "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 128,
                    "browser_download_url": "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/SHA256SUMS.txt"
                },
                {
                    "name": "evil.exe",
                    "size": 99,
                    "browser_download_url": "https://evil.example.test/evil.exe"
                }
            ]
        }"###;

        let mut calls = 0usize;
        let t0 = 1_797_400_000_000i64;
        let res = check_for_updates_with(
            dir.path(),
            false,
            "0.1.0",
            "94a3926",
            "git_source",
            t0,
            |url, _| {
                calls += 1;
                assert_eq!(url, RELEASE_LATEST_API_URL);
                Ok(HttpResponse {
                    status: 200,
                    body: release_json.to_string(),
                })
            },
        );
        assert!(res.ok);
        assert!(res.has_update);
        assert_eq!(res.source, UpdateSource::GitHubRelease);
        assert_eq!(res.latest_version, "0.2.0");
        assert_eq!(res.asset_name, "rust-clip-windows-x86_64.exe");
        assert!(res.checksums_url.ends_with("SHA256SUMS.txt"));
        assert!(!res.from_cache);
        assert_eq!(calls, 1);

        // Within 6h TTL, non-forced check hits cache with zero network calls.
        let cached = check_for_updates_with(
            dir.path(),
            false,
            "0.1.0",
            "94a3926",
            "git_source",
            t0 + 60_000,
            |_, _| panic!("should use cache"),
        );
        assert!(cached.from_cache);
        assert_eq!(cached.latest_version, "0.2.0");

        // Forced check bypasses cache; simulate 404 (no release yet) -> fallback to main branch!
        let mut responses = HashMap::new();
        responses.insert(
            RELEASE_LATEST_API_URL,
            HttpResponse {
                status: 404,
                body: r#"{"message":"Not Found"}"#.to_string(),
            },
        );
        responses.insert(
            RAW_CARGO_TOML_URL,
            HttpResponse {
                status: 200,
                body: "[workspace.package]\nversion = \"0.1.0\"\n[workspace.dependencies]\nchrono = { version = \"0.4\" }\n".to_string(),
            },
        );
        responses.insert(
            COMMITS_MAIN_API_URL,
            HttpResponse {
                status: 200,
                body: r#"{"sha":"abcdef1234567890","html_url":"https://github.com/LEFTX1/rust-clip/commit/abcdef1","commit":{"message":"feat: add updater\n\ndetails","committer":{"date":"2026-12-16T10:00:00Z"}}}"#.to_string(),
            },
        );
        responses.insert(
            RAW_CHANGELOG_URL,
            HttpResponse {
                status: 200,
                body: "# Changelog\n\n## [0.1.0] - 2026-12-16\n- Initial release\n".to_string(),
            },
        );

        let fallback = check_for_updates_with(
            dir.path(),
            true,
            "0.1.0",
            "94a3926",
            "git_source",
            t0 + 120_000,
            |url, _| Ok(responses.get(url).unwrap().clone()),
        );
        assert!(fallback.ok);
        assert_eq!(fallback.source, UpdateSource::MainBranch);
        assert_eq!(fallback.latest_version, "0.1.0");
        assert!(!fallback.has_update);
        assert!(fallback.has_newer_commit);
        assert_eq!(fallback.short_remote_sha(), "abcdef1");
        assert!(fallback.release_notes.contains("Initial release"));
    }

    #[test]
    fn atomic_swap_and_release_apply_verify_sha256_and_cleanup_old() {
        let dir = tempfile::tempdir().unwrap();
        let target_exe = dir.path().join("rust-clip.exe");
        let staging = dir.path().join("staging");

        let old_bytes = b"MZ\x90\x00OLD-VERSION-0.1.0";
        let new_bytes = b"MZ\x90\x00NEW-VERSION-0.2.0-VERIFIED";
        let new_sha = sha256_hex_bytes(new_bytes);
        fs::write(&target_exe, old_bytes).unwrap();

        let check = UpdateCheckResult {
            ok: true,
            current_version: "0.1.0".into(),
            latest_version: "0.2.0".into(),
            has_update: true,
            has_newer_commit: false,
            source: UpdateSource::GitHubRelease,
            release_tag: "v0.2.0".into(),
            release_name: "v0.2.0".into(),
            release_url: RELEASES_HTML_URL.into(),
            release_notes: String::new(),
            published_at: String::new(),
            asset_name: "rust-clip-windows-x86_64.exe".into(),
            asset_url: "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe".into(),
            asset_size: new_bytes.len() as u64,
            checksums_url: "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/SHA256SUMS.txt".into(),
            local_commit_sha: String::new(),
            remote_commit_sha: String::new(),
            remote_commit_message: String::new(),
            remote_commit_date: String::new(),
            install_hint: "release_binary".into(),
            checked_at_ms: 0,
            from_cache: false,
            error: String::new(),
        };

        // 1. Mismatched checksum MUST fail and leave original binary intact!
        let bad = apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") {
                fs::write(
                    dest,
                    "1111111111111111111111111111111111111111111111111111111111111111  rust-clip-windows-x86_64.exe\n",
                )
                .unwrap();
            } else {
                fs::write(dest, new_bytes).unwrap();
            }
            Ok(())
        });
        assert!(bad.is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), old_bytes);

        // 2. Non-PE payload (even with matching SHA-256) MUST fail!
        let html_bytes = b"<html>error</html>";
        let html_sha = sha256_hex_bytes(html_bytes);
        let non_pe = apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") {
                fs::write(dest, format!("{html_sha}  rust-clip-windows-x86_64.exe\n")).unwrap();
            } else {
                fs::write(dest, html_bytes).unwrap();
            }
            Ok(())
        });
        assert!(non_pe.is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), old_bytes);

        // 3. Valid PE + valid SHA-256 swaps atomically and creates `.old` backup!
        let applied = apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") {
                fs::write(dest, format!("{new_sha}  rust-clip-windows-x86_64.exe\n")).unwrap();
            } else {
                fs::write(dest, new_bytes).unwrap();
            }
            Ok(())
        })
        .unwrap();
        assert!(applied.ok);
        assert_eq!(applied.method, UpdateInstallMethod::ReleaseBinary);
        assert_eq!(applied.verified_sha256, new_sha);
        assert_eq!(fs::read(&target_exe).unwrap(), new_bytes);

        let backup = backup_path_for(&target_exe);
        assert!(backup.is_file());
        assert_eq!(fs::read(&backup).unwrap(), old_bytes);

        // 4. Startup cleanup deletes `.old` cleanly.
        assert!(cleanup_stale_old_binary_for(&target_exe));
        assert!(!backup.exists());
    }

    #[test]
    fn zip_slip_guard_and_proxy_parsers_work() {
        assert!(is_safe_archive_entry("rust-clip-main/Cargo.toml"));
        assert!(is_safe_archive_entry("rust-clip.exe"));
        assert!(!is_safe_archive_entry("../evil.exe"));
        assert!(!is_safe_archive_entry("a/../../evil.exe"));
        assert!(!is_safe_archive_entry("/etc/passwd"));
        assert!(!is_safe_archive_entry(r"\Windows\System32\evil.dll"));
        assert!(!is_safe_archive_entry(r"C:\evil.exe"));

        assert_eq!(
            parse_win_proxy_server("127.0.0.1:7890"),
            Some("http://127.0.0.1:7890".to_string())
        );
        assert_eq!(
            parse_win_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891"),
            Some("http://127.0.0.1:7891".to_string())
        );
        assert_eq!(parse_win_proxy_server("bad proxy\nvalue"), None);
    }

    #[test]
    fn parse_cargo_toml_ignores_dependency_versions() {
        let toml = r#"
[workspace]
members = ["crates/clip-core"]

[workspace.dependencies]
chrono = { version = "0.4" }
gpui = { version = "0.3.0" }

[workspace.package]
version = "0.2.5"
edition = "2024"
"#;
        assert_eq!(parse_cargo_toml_version(toml), Some("0.2.5".to_string()));
    }

    #[test]
    fn offline_error_preserves_cache_and_rate_limit_falls_back_to_raw_cargo_toml() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = 1_797_500_000_000i64;

        // First seed a valid cache via 403 rate-limited API + raw Cargo.toml fallback.
        let rate_limited = check_for_updates_with(
            dir.path(),
            true,
            "0.1.0",
            "94a3926",
            "git_source",
            t0,
            |url, _| {
                if url == RELEASE_LATEST_API_URL {
                    Ok(HttpResponse {
                        status: 403,
                        body: r#"{"message":"API rate limit exceeded"}"#.to_string(),
                    })
                } else if url == RAW_CARGO_TOML_URL {
                    Ok(HttpResponse {
                        status: 200,
                        body: "[workspace.package]\nversion = \"0.3.0\"\n".to_string(),
                    })
                } else if url == RAW_CHANGELOG_URL {
                    Ok(HttpResponse {
                        status: 200,
                        body: "## [0.3.0] - 2026-12-25\n- Big feature\n".to_string(),
                    })
                } else {
                    panic!("should skip commits API when rate-limited: {url}");
                }
            },
        );
        assert!(rate_limited.ok);
        assert!(rate_limited.has_update);
        assert_eq!(rate_limited.latest_version, "0.3.0");
        assert!(rate_limited.release_notes.contains("Big feature"));

        // Now go offline with force=true: error result returned, valid cache preserved on disk!
        let offline = check_for_updates_with(
            dir.path(),
            true,
            "0.1.0",
            "94a3926",
            "git_source",
            t0 + 10_000,
            |_, _| Err("Could not resolve host: api.github.com".to_string()),
        );
        assert!(!offline.ok);
        assert!(offline.error.contains("无法连接 GitHub"));
        assert_eq!(offline.latest_version, "0.3.0");
        let persisted = load_cached_update_status(dir.path()).unwrap();
        assert!(persisted.ok);
        assert_eq!(persisted.latest_version, "0.3.0");
    }

    #[test]
    fn release_apply_aborts_if_checksum_file_missing_entry_or_untrusted_url() {
        let dir = tempfile::tempdir().unwrap();
        let target_exe = dir.path().join("rust-clip.exe");
        let staging = dir.path().join("staging");
        let orig = b"MZ\x90\x00ORIGINAL";
        fs::write(&target_exe, orig).unwrap();

        let mut check = UpdateCheckResult {
            ok: true,
            current_version: "0.1.0".into(),
            latest_version: "0.2.0".into(),
            has_update: true,
            has_newer_commit: false,
            source: UpdateSource::GitHubRelease,
            release_tag: "v0.2.0".into(),
            release_name: "v0.2.0".into(),
            release_url: RELEASES_HTML_URL.into(),
            release_notes: String::new(),
            published_at: String::new(),
            asset_name: "rust-clip-windows-x86_64.exe".into(),
            asset_url: "https://evil.example.test/rust-clip-windows-x86_64.exe".into(),
            asset_size: 100,
            checksums_url: String::new(),
            local_commit_sha: String::new(),
            remote_commit_sha: String::new(),
            remote_commit_message: String::new(),
            remote_commit_date: String::new(),
            install_hint: "release_binary".into(),
            checked_at_ms: 0,
            from_cache: false,
            error: String::new(),
        };

        // Untrusted asset URL rejected before any download runs.
        assert!(
            apply_release_binary_with(&check, &staging, &target_exe, |_, _, _| {
                panic!("must not download untrusted URL")
            })
            .is_err()
        );

        // Missing entry in SHA256SUMS.txt aborts update.
        check.asset_url = "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/rust-clip-windows-x86_64.exe".into();
        check.checksums_url = "https://github.com/LEFTX1/rust-clip/releases/download/v0.2.0/SHA256SUMS.txt".into();
        let missing_sum = apply_release_binary_with(&check, &staging, &target_exe, |url, dest, _| {
            if url.ends_with("SHA256SUMS.txt") {
                fs::write(dest, "0000000000000000000000000000000000000000000000000000000000000000  other-file.exe\n").unwrap();
            } else {
                fs::write(dest, b"MZ\x90\x00NEW").unwrap();
            }
            Ok(())
        });
        assert!(missing_sum.is_err());
        assert_eq!(fs::read(&target_exe).unwrap(), orig);
    }

    #[test]
    fn git_source_rebuild_refuses_dirty_worktree_and_wrong_origin() {
        if !tool_available("git") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let data_dir = dir.path().join("data");
        let target_exe = dir.path().join("rust-clip.exe");
        fs::write(&target_exe, b"MZ\x90\x00ORIG").unwrap();

        let run_git = |args: &[&str]| {
            let mut c = Command::new("git");
            configure_hidden_cmd(&mut c);
            c.arg("-C").arg(&repo).args(args);
            let out = c.output().unwrap();
            assert!(out.status.success(), "git {:?} failed", args);
        };
        run_git(&["init"]);
        run_git(&["remote", "add", "origin", "https://github.com/evil/rust-clip.git"]);

        let dummy_check = UpdateCheckResult {
            ok: true,
            current_version: "0.1.0".into(),
            latest_version: "0.2.0".into(),
            has_update: true,
            has_newer_commit: true,
            source: UpdateSource::MainBranch,
            release_tag: "v0.2.0".into(),
            release_name: "main".into(),
            release_url: REPO_HTML_URL.into(),
            release_notes: String::new(),
            published_at: String::new(),
            asset_name: String::new(),
            asset_url: String::new(),
            asset_size: 0,
            checksums_url: String::new(),
            local_commit_sha: String::new(),
            remote_commit_sha: String::new(),
            remote_commit_message: String::new(),
            remote_commit_date: String::new(),
            install_hint: "git_source".into(),
            checked_at_ms: 0,
            from_cache: false,
            error: String::new(),
        };

        // 1. Wrong origin must be rejected!
        let err_origin = apply_git_source_rebuild(&dummy_check, &repo, &data_dir, &target_exe)
            .unwrap_err();
        assert!(err_origin.contains("不是官方仓库"));

        // 2. Correct origin + dirty untracked file must be rejected without touching repo!
        run_git(&["remote", "set-url", "origin", "https://github.com/LEFTX1/rust-clip.git"]);
        fs::write(repo.join("dirty.txt"), "uncommitted work").unwrap();
        let err_dirty = apply_git_source_rebuild(&dummy_check, &repo, &data_dir, &target_exe)
            .unwrap_err();
        assert!(err_dirty.contains("未提交修改"));
        assert!(repo.join("dirty.txt").is_file());
    }
}
