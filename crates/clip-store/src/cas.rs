use crate::error::Result;
use parking_lot::RwLock;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Payloads at or above 4KB are Zstd-compressed unless already in a compressed format (e.g. PNG).
pub const COMPRESS_THRESHOLD: usize = 4 * 1024;
/// Fast Zstd level tuned for sub-millisecond clipboard capture with strong compression ratio.
pub const ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Clone)]
pub struct CasStoredMeta {
    pub blake3: String,
    pub raw_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
}

#[derive(Debug, Default)]
struct CasIndexState {
    /// BLAKE3 32-byte digest -> `(stored_size, compressed)` for zero-syscall deduplication!
    known: FxHashMap<[u8; 32], (u64, bool)>,
    /// Shard prefixes `(p1 << 8) | p2` already known to exist on disk (avoids repeated `create_dir_all`).
    created_shards: FxHashSet<u16>,
}

/// Content-Addressed Storage backed by BLAKE3 sharded directories + optional Zstd compression,
/// accelerated by an in-memory lock-free-read dedup index and O(1) atomic usage counters.
///
/// Layout: `<root>/objects/<h[0..2]>/<h[2..4]>/<blake3_hex>.zst` or `.raw`.
#[derive(Debug, Clone)]
pub struct CasStore {
    objects_dir: PathBuf,
    index: Arc<RwLock<CasIndexState>>,
    object_count: Arc<AtomicU64>,
    disk_bytes: Arc<AtomicU64>,
    counter_seq: Arc<AtomicU64>,
}

impl CasStore {
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self> {
        let objects_dir = root_dir.as_ref().join("objects");
        fs::create_dir_all(&objects_dir)?;

        let store = Self {
            objects_dir,
            index: Arc::new(RwLock::new(CasIndexState::default())),
            object_count: Arc::new(AtomicU64::new(0)),
            disk_bytes: Arc::new(AtomicU64::new(0)),
            counter_seq: Arc::new(AtomicU64::new(1)),
        };

        // Pre-populate dedup index & O(1) counters once on startup.
        store.rescan_index()?;
        Ok(store)
    }

    pub fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    /// Store raw bytes in CAS, deduplicating by BLAKE3 hash (zero NTFS syscalls on cache hit!)
    /// and auto-compressing payloads >= 4KB.
    pub fn put(&self, data: &[u8]) -> Result<CasStoredMeta> {
        let digest = blake3::hash(data);
        let key = *digest.as_bytes();
        let raw_size = data.len() as u64;

        // Ultra-fast O(1) in-memory dedup check (ZERO NTFS `stat` syscalls!)
        if let Some(&(stored_size, compressed)) = self.index.read().known.get(&key) {
            return Ok(CasStoredMeta {
                blake3: digest.to_hex().to_string(),
                raw_size,
                stored_size,
                compressed,
            });
        }

        let hash = digest.to_hex().to_string();

        // Secondary disk check (in case another process wrote an object after startup).
        let zst_path = self.object_path(&hash, true);
        if let Ok(meta) = fs::metadata(&zst_path) {
            let sz = meta.len();
            self.record_known(key, sz, true, false);
            return Ok(CasStoredMeta {
                blake3: hash,
                raw_size,
                stored_size: sz,
                compressed: true,
            });
        }
        let raw_path = self.object_path(&hash, false);
        if let Ok(meta) = fs::metadata(&raw_path) {
            let sz = meta.len();
            self.record_known(key, sz, false, false);
            return Ok(CasStoredMeta {
                blake3: hash,
                raw_size,
                stored_size: sz,
                compressed: false,
            });
        }

        let should_compress = data.len() >= COMPRESS_THRESHOLD && !is_already_compressed(data);
        let compressed_buf;
        let (target_path, to_write, compressed): (PathBuf, &[u8], bool) = if should_compress {
            compressed_buf = zstd::bulk::compress(data, ZSTD_LEVEL)?;
            if compressed_buf.len() + 64 < data.len() {
                (zst_path, compressed_buf.as_slice(), true)
            } else {
                (raw_path, data, false)
            }
        } else {
            (raw_path, data, false)
        };

        let shard_id = ((key[0] as u16) << 8) | (key[1] as u16);
        let shard_exists = self.index.read().created_shards.contains(&shard_id);
        if !shard_exists {
            if let Some(parent) = target_path.parent() {
                fs::create_dir_all(parent)?;
            }
            self.index.write().created_shards.insert(shard_id);
        }

        // Atomic write via sibling temp file + rename (fast atomic counter instead of UUID RNG).
        let seq = self.counter_seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".t-{}-{seq}", std::process::id());
        let tmp_path = target_path.with_file_name(tmp_name);
        if let Err(err) =
            fs::write(&tmp_path, to_write).and_then(|_| fs::rename(&tmp_path, &target_path))
        {
            let _ = fs::remove_file(&tmp_path);
            if !target_path.is_file() {
                return Err(err.into());
            }
        }

        let stored_size = to_write.len() as u64;
        self.record_known(key, stored_size, compressed, true);

        Ok(CasStoredMeta {
            blake3: hash,
            raw_size,
            stored_size,
            compressed,
        })
    }

    /// Read original raw bytes back from CAS by BLAKE3 hex hash.
    pub fn get(&self, hash: &str) -> Result<Vec<u8>> {
        if let Some(key) = decode_hex_32(hash) {
            if let Some(&(_, compressed)) = self.index.read().known.get(&key) {
                let path = self.object_path(hash, compressed);
                if compressed {
                    let file = fs::File::open(&path)?;
                    return Ok(zstd::stream::decode_all(file)?);
                } else {
                    return Ok(fs::read(&path)?);
                }
            }
        }

        let zst_path = self.object_path(hash, true);
        if zst_path.exists() {
            let file = fs::File::open(&zst_path)?;
            let decoded = zstd::stream::decode_all(file)?;
            return Ok(decoded);
        }
        let raw_path = self.object_path(hash, false);
        let data = fs::read(&raw_path)?;
        Ok(data)
    }

    pub fn exists(&self, hash: &str) -> bool {
        if let Some(key) = decode_hex_32(hash) {
            if self.index.read().known.contains_key(&key) {
                return true;
            }
        }
        self.object_path(hash, true).exists() || self.object_path(hash, false).exists()
    }

    /// Garbage-collect CAS objects whose hashes are no longer referenced by SQLite.
    pub fn gc_unreferenced(&self, live_hashes: &HashSet<String>) -> Result<(u64, u64)> {
        let mut removed_count = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut removed_keys = Vec::new();
        self.visit_objects(|hash, path, size, _| {
            if !live_hashes.contains(hash) && fs::remove_file(path).is_ok() {
                removed_count += 1;
                reclaimed_bytes += size;
                if let Some(k) = decode_hex_32(hash) {
                    removed_keys.push(k);
                }
            }
        })?;
        if !removed_keys.is_empty() {
            let mut st = self.index.write();
            for k in removed_keys {
                st.known.remove(&k);
            }
            self.object_count.fetch_sub(
                removed_count.min(self.object_count.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
            self.disk_bytes.fetch_sub(
                reclaimed_bytes.min(self.disk_bytes.load(Ordering::Relaxed)),
                Ordering::Relaxed,
            );
        }
        Ok((removed_count, reclaimed_bytes))
    }

    /// O(1) instant total object count and disk bytes across CAS (ZERO filesystem walk!).
    pub fn disk_usage(&self) -> Result<(u64, u64)> {
        Ok((
            self.object_count.load(Ordering::Relaxed),
            self.disk_bytes.load(Ordering::Relaxed),
        ))
    }

    fn record_known(&self, key: [u8; 32], stored_size: u64, compressed: bool, is_new: bool) {
        let mut st = self.index.write();
        let inserted = st.known.insert(key, (stored_size, compressed)).is_none();
        if inserted || is_new {
            if inserted {
                self.object_count.fetch_add(1, Ordering::Relaxed);
                self.disk_bytes.fetch_add(stored_size, Ordering::Relaxed);
            }
        }
    }

    fn rescan_index(&self) -> Result<()> {
        let mut count = 0u64;
        let mut bytes = 0u64;
        let mut state = CasIndexState::default();
        self.visit_objects(|hash, _, size, compressed| {
            count += 1;
            bytes += size;
            if let Some(key) = decode_hex_32(hash) {
                let shard_id = ((key[0] as u16) << 8) | (key[1] as u16);
                state.created_shards.insert(shard_id);
                state.known.insert(key, (size, compressed));
            }
        })?;
        *self.index.write() = state;
        self.object_count.store(count, Ordering::Relaxed);
        self.disk_bytes.store(bytes, Ordering::Relaxed);
        Ok(())
    }

    fn visit_objects(&self, mut f: impl FnMut(&str, &Path, u64, bool)) -> Result<()> {
        if !self.objects_dir.exists() {
            return Ok(());
        }
        for l1 in fs::read_dir(&self.objects_dir)? {
            let l1 = l1?;
            if !l1.file_type()?.is_dir() {
                continue;
            }
            for l2 in fs::read_dir(l1.path())? {
                let l2 = l2?;
                if !l2.file_type()?.is_dir() {
                    continue;
                }
                for obj in fs::read_dir(l2.path())? {
                    let obj = obj?;
                    if !obj.file_type()?.is_file() {
                        continue;
                    }
                    let path = obj.path();
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if stem.starts_with('.') {
                        continue;
                    }
                    let compressed = path.extension().and_then(|e| e.to_str()) == Some("zst");
                    let size = obj.metadata().map(|m| m.len()).unwrap_or(0);
                    f(stem, &path, size, compressed);
                }
            }
        }
        Ok(())
    }

    fn object_path(&self, hash: &str, compressed: bool) -> PathBuf {
        let (p1, p2) = if hash.len() >= 4 {
            (&hash[0..2], &hash[2..4])
        } else {
            ("00", "00")
        };
        let ext = if compressed { "zst" } else { "raw" };
        self.objects_dir
            .join(p1)
            .join(p2)
            .join(format!("{hash}.{ext}"))
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Skip Zstd compression on already-compressed media formats to avoid burning CPU for ~0% savings.
fn is_already_compressed(data: &[u8]) -> bool {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return true;
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return true;
    }
    if data.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || data.starts_with(&[0x1F, 0x8B])
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cas_deduplicates_and_compresses_text() {
        let dir = tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();

        let big_text = "RustClip BLAKE3 + Zstd CAS test payload!\n".repeat(400);
        let m1 = cas.put(big_text.as_bytes()).unwrap();
        assert!(m1.compressed);
        assert!(m1.stored_size < m1.raw_size / 5);

        let m2 = cas.put(big_text.as_bytes()).unwrap();
        assert_eq!(m1.blake3, m2.blake3);

        let loaded = cas.get(&m1.blake3).unwrap();
        assert_eq!(loaded, big_text.as_bytes());
        assert_eq!(cas.disk_usage().unwrap().0, 1);
    }
}
