use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Text,
    RichText,
    Image,
    Files,
    Snippet,
}

impl ItemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::RichText => "rich_text",
            Self::Image => "image",
            Self::Files => "files",
            Self::Snippet => "snippet",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "rich_text" => Self::RichText,
            "image" => Self::Image,
            "files" => Self::Files,
            "snippet" => Self::Snippet,
            _ => Self::Text,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipFormatRef {
    pub format_kind: String, // "text" | "html" | "rtf" | "image" | "file"
    pub blake3: String,
    pub raw_size: u64,
    pub stored_size: u64,
    pub compressed: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileSnapshotEntry {
    pub original_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub blake3_snapshot: Option<String>,
    pub snapshotted: bool,
    #[serde(default)]
    pub modified_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedMetadata {
    /// Large selections store the path list once, in the normal file payload.
    #[serde(default)]
    pub bulk_count: usize,
    #[serde(skip)]
    pub bulk_tags: u16,
    #[serde(skip)]
    pub bulk_names: Option<std::sync::Arc<str>>,
    pub color_rgba: Option<[u8; 4]>,
    pub color_hex: Option<String>,
    pub unix_timestamp_ms: Option<i64>,
    pub timestamp_human: Option<String>,
    pub is_json: bool,
    pub is_url: bool,
    pub has_tracking_params: bool,
    pub is_file_path: bool,
    pub is_jwt: bool,
    pub is_sensitive_secret: bool,
    pub char_count: u32,
    pub line_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipItem {
    pub id: i64,
    pub content_hash: String,
    pub kind: ItemKind,
    pub preview_text: String,
    pub source_app: Option<String>,
    pub source_path: Option<String>,
    pub window_title: Option<String>,
    pub formats: Vec<ClipFormatRef>,
    pub file_entries: Vec<FileSnapshotEntry>,
    pub pinned: bool,
    pub group_name: Option<String>,
    pub tags: Vec<String>,
    pub hotkey_slot: Option<u8>,
    pub is_encrypted: bool,
    pub is_sensitive: bool,
    pub use_count: u64,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: Option<i64>,
    pub meta: DetectedMetadata,
}

#[derive(Debug, Clone)]
pub struct NewPayloadInput {
    pub format_kind: String,
    pub bytes: Vec<u8>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct IngestItemRequest {
    pub kind: ItemKind,
    pub preview_text: String,
    pub source_app: Option<String>,
    pub source_path: Option<String>,
    pub window_title: Option<String>,
    pub payloads: Vec<NewPayloadInput>,
    pub file_entries: Vec<FileSnapshotEntry>,
    pub pinned: bool,
    pub group_name: Option<String>,
    pub tags: Vec<String>,
    pub hotkey_slot: Option<u8>,
    pub encrypt_in_vault: bool,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnippetRecord {
    pub id: i64,
    pub title: String,
    pub group_name: String,
    pub template: String,
    pub hotkey_slot: Option<u8>,
    pub tags: Vec<String>,
    pub use_count: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreStats {
    pub total_items: u64,
    pub pinned_items: u64,
    pub vault_items: u64,
    pub image_items: u64,
    pub file_items: u64,
    pub snippet_count: u64,
    pub cas_objects: u64,
    pub cas_disk_bytes: u64,
    pub cas_raw_bytes: u64,
    pub db_size_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_hot_items: u64,
    pub max_age_days: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_hot_items: 5_000,
            max_age_days: 90,
        }
    }
}
