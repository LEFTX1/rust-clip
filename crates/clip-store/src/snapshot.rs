use crate::cas::CasStore;
use crate::error::Result;
use crate::models::FileSnapshotEntry;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy)]
pub struct FileSnapshotConfig {
    pub enabled: bool,
    pub max_single_file_bytes: u64,
    pub max_batch_bytes: u64,
    pub max_files_per_copy: usize,
    pub budget_bytes: u64,
}

impl Default for FileSnapshotConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_single_file_bytes: 10 << 20,
            max_batch_bytes: 30 << 20,
            max_files_per_copy: 10,
            budget_bytes: 2048 << 20,
        }
    }
}

pub fn path_entry(raw: &str) -> FileSnapshotEntry {
    FileSnapshotEntry {
        original_path: raw.into(),
        file_name: raw
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(raw)
            .into(),
        size_bytes: 0,
        is_dir: false,
        blake3_snapshot: None,
        snapshotted: false,
        modified_at_ms: None,
    }
}

/// Safely probe a local fixed-drive path's modification timestamp (ms since Unix epoch)
/// without ever following reparse points, cloud placeholders, or network shares.
pub fn probe_local_mtime_ms(path: &Path) -> Option<i64> {
    let meta = inspect_local(path)?;
    system_time_to_ms(meta.modified().ok()?)
}

fn system_time_to_ms(t: std::time::SystemTime) -> Option<i64> {
    t.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
}

#[cfg(windows)]
fn local_candidate(path: &Path) -> bool {
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows::core::PCWSTR;
    let Some(std::path::Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let std::path::Prefix::Disk(drive) = prefix.kind() else {
        return false;
    };
    if !path.is_absolute() {
        return false;
    }
    let root = [drive as u16, 58, 92, 0];
    // DRIVE_FIXED only. Explicitly exclude mapped shares, UNC and device paths.
    unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) == 3 }
}
#[cfg(not(windows))]
fn local_candidate(path: &Path) -> bool {
    path.is_absolute()
}

fn unsafe_attributes(attrs: u32) -> bool {
    // REPARSE_POINT, OFFLINE, RECALL_ON_OPEN and RECALL_ON_DATA_ACCESS.
    attrs & (0x400 | 0x1000 | 0x40000 | 0x400000) != 0
}
fn safe_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        !unsafe_attributes(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        !meta.file_type().is_symlink()
    }
}
fn inspect_local(path: &Path) -> Option<fs::Metadata> {
    if !local_candidate(path) {
        return None;
    }
    // Inspect parents from the root down so a junction never redirects a
    // backup probe to a network or cloud folder.
    let mut prefix = PathBuf::new();
    for part in path.parent()?.components() {
        prefix.push(part.as_os_str());
        if matches!(part, std::path::Component::Normal(_))
            && !safe_meta(&fs::symlink_metadata(&prefix).ok()?)
        {
            return None;
        }
        if matches!(part, std::path::Component::ParentDir) {
            return None;
        }
    }
    let meta = fs::symlink_metadata(path).ok()?;
    safe_meta(&meta).then_some(meta)
}

fn read_bounded(
    path: &Path,
    size: u64,
    modified: Option<std::time::SystemTime>,
) -> Option<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_OPEN_NO_RECALL.0);
    }
    let f = opts.open(path).ok()?;
    let valid = || {
        f.metadata().is_ok_and(|m| {
            m.is_file() && safe_meta(&m) && m.len() == size && m.modified().ok() == modified
        })
    };
    if !valid() {
        return None;
    }
    let mut data = Vec::with_capacity(size as usize);
    (&f).take(size + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 == size && valid()).then_some(data)
}

#[cfg(windows)]
fn enough_space(cas: &CasStore) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::{Win32::Storage::FileSystem::GetDiskFreeSpaceExW, core::PCWSTR};
    let root: Vec<_> = cas
        .objects_dir()
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let mut free = 0;
    unsafe {
        GetDiskFreeSpaceExW(PCWSTR(root.as_ptr()), Some(&mut free), None, None).is_ok()
            && free >= (512 << 20)
    }
}
#[cfg(not(windows))]
fn enough_space(_: &CasStore) -> bool {
    true
}

pub fn inspect_and_snapshot_files(
    paths: &[String],
    cas: &CasStore,
    cfg: FileSnapshotConfig,
) -> Vec<FileSnapshotEntry> {
    inspect_cancellable(paths, cas, cfg, || true)
}

pub(crate) fn inspect_cancellable(
    paths: &[String],
    cas: &CasStore,
    cfg: FileSnapshotConfig,
    active: impl Fn() -> bool,
) -> Vec<FileSnapshotEntry> {
    let mut entries: Vec<_> = paths.iter().map(|p| path_entry(p)).collect();
    if !cfg.enabled || paths.len() > cfg.max_files_per_copy || !active() {
        return entries;
    }
    let mut remaining = cfg.max_batch_bytes;
    let can_save = enough_space(cas);
    for entry in &mut entries {
        if !active() {
            break;
        }
        let path = Path::new(&entry.original_path);
        let Some(meta) = inspect_local(path) else {
            continue;
        };
        entry.is_dir = meta.is_dir();
        entry.modified_at_ms = meta.modified().ok().and_then(system_time_to_ms);
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();
        entry.size_bytes = size;
        if !can_save
            || size == 0
            || size > remaining
            || size > cfg.max_single_file_bytes.min(30 << 20)
            || cas.disk_usage().map_or(true, |(_, used)| {
                used.saturating_add(size) > cfg.budget_bytes
            })
        {
            continue;
        }
        remaining -= size;
        let Some(bytes) = read_bounded(path, size, meta.modified().ok()) else {
            continue;
        };
        if !active() {
            break;
        }
        if let Ok(saved) = cas.put(&bytes) {
            entry.blake3_snapshot = Some(saved.blake3);
            entry.snapshotted = true;
        }
    }
    entries
}

/// Resolve a list of `FileSnapshotEntry` into real existing paths ready for `CF_HDROP`.
///
/// If an original file still exists on disk, its original path is preserved.
/// If it was deleted or moved AND we hold a CAS snapshot, it is transparently materialized
/// into `<restore_root>/<hash_prefix>/<original_filename>` so Explorer/WeChat/IDEs can paste it!
pub fn resolve_or_materialize_files(
    entries: &[FileSnapshotEntry],
    cas: &CasStore,
    restore_root: &Path,
) -> Result<Vec<PathBuf>> {
    let mut resolved = Vec::with_capacity(entries.len());

    for entry in entries {
        let orig = PathBuf::from(&entry.original_path);
        if entry.blake3_snapshot.is_none() || orig.exists() {
            resolved.push(orig);
            continue;
        }
        if let Some(hash) = &entry.blake3_snapshot {
            let prefix = &hash[..hash.len().min(12)];
            let safe_name = sanitize_filename(&entry.file_name);
            let target_dir = restore_root.join(prefix);
            fs::create_dir_all(&target_dir)?;
            let target_file = target_dir.join(safe_name);
            if !target_file.exists() {
                let data = cas.get(hash)?;
                fs::write(&target_file, data)?;
            }
            resolved.push(target_file);
        }
    }

    Ok(resolved)
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            _ => c,
        })
        .collect();
    if cleaned.is_empty() {
        "restored_file.bin".into()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn budget_count_and_size_are_independent() {
        let dir = tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let paths: Vec<_> = (0..11)
            .map(|i| {
                let p = dir.path().join(format!("{i}.bin"));
                fs::write(&p, [i as u8; 32]).unwrap();
                p.to_string_lossy().to_string()
            })
            .collect();
        let mut cfg = FileSnapshotConfig::default();
        assert!(
            inspect_and_snapshot_files(&paths, &cas, cfg)
                .iter()
                .all(|e| !e.snapshotted)
        );
        cfg.max_single_file_bytes = 31;
        assert!(!inspect_and_snapshot_files(&paths[..1], &cas, cfg)[0].snapshotted);
        cfg.max_single_file_bytes = 32;
        cfg.max_batch_bytes = 64;
        assert_eq!(
            inspect_and_snapshot_files(&paths[..4], &cas, cfg)
                .iter()
                .filter(|e| e.snapshotted)
                .count(),
            2
        );
        cfg.budget_bytes = 90;
        assert!(!inspect_and_snapshot_files(&paths[3..4], &cas, cfg)[0].snapshotted);
        assert_eq!(cas.disk_usage().unwrap(), (2, 64));
        assert!(inspect_cancellable(&paths[..1], &cas, cfg, || false)[0].size_bytes == 0);
    }
    #[cfg(windows)]
    #[test]
    fn remote_and_cloud_paths_are_excluded() {
        for p in [
            r"\\server\share\f",
            r"\\?\UNC\server\share\f",
            r"C:relative",
            r"relative",
        ] {
            assert!(!local_candidate(Path::new(p)));
        }
        for attrs in [0x400, 0x1000, 0x40000, 0x400000] {
            assert!(unsafe_attributes(attrs))
        }
        assert!(!unsafe_attributes(0x20));
    }

    #[test]
    fn restores_deleted_file_from_cas_snapshot() {
        let dir = tempdir().unwrap();
        let cas = CasStore::open(dir.path()).unwrap();
        let src_file = dir.path().join("important_note.txt");
        fs::write(&src_file, b"hello preserved file snapshot").unwrap();

        let entries = inspect_and_snapshot_files(
            &[src_file.to_string_lossy().into_owned()],
            &cas,
            FileSnapshotConfig::default(),
        );
        assert_eq!(entries.len(), 1);
        assert!(entries[0].snapshotted);
        assert!(entries[0].modified_at_ms.is_some());

        // Simulate user deleting the source file later!
        fs::remove_file(&src_file).unwrap();
        assert!(!src_file.exists());

        let restore_dir = dir.path().join("restored");
        let restored = resolve_or_materialize_files(&entries, &cas, &restore_dir).unwrap();
        assert_eq!(restored.len(), 1);
        assert!(restored[0].exists());
        assert_eq!(
            fs::read(&restored[0]).unwrap(),
            b"hello preserved file snapshot"
        );
    }
}
