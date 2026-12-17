//! Hybrid storage engine for RustClip:
//! SQLite WAL + FTS5 (`trigram`) + BLAKE3/Zstd CAS + File Snapshots + DPAPI/ChaCha20 Vault + Transforms.

pub mod auth_preview;
pub mod cas;
pub mod crypto;
pub mod db;
pub mod error;
pub mod index;
pub mod models;
mod media;
pub use media::MediaTag;
pub mod pinyin;
pub mod query;
pub mod snapshot;
pub mod transforms;

pub use cas::CasStore;
pub use crypto::{MasterKeyProtector, VaultCrypto};
pub use db::ClipStore;
pub use error::{Result, StoreError};
pub use index::explain_item_match;
pub use models::*;
pub use query::{
    AppGroupFilter, ColorQueryKind, FeedFilter, NumericRange, ParsedQuery, classify_app_groups,
    default_search_chips,
};
pub use snapshot::{
    FileSnapshotConfig, inspect_and_snapshot_files, probe_local_mtime_ms,
    resolve_or_materialize_files,
};
pub use transforms::{
    TransformKind, apply_transform, classify_color_family, decode_jwt_preview,
    detect_smart_metadata, expand_snippet_variables, html_to_markdown, looks_like_secret,
    suggested_transforms, suggested_transforms_for,
};

/// Fast SIMD BLAKE3 digest helper shared with `clip-core`.
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}
