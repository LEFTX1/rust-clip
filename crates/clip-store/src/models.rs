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

/// Bitmask flags for semantic content entities, text length buckets, and image geometry.
pub mod entity_bits {
    pub const URL: u32 = 1 << 0;
    pub const EMAIL: u32 = 1 << 1;
    pub const COLOR: u32 = 1 << 2;
    pub const CODE: u32 = 1 << 3;
    pub const JSON: u32 = 1 << 4;
    pub const SQL: u32 = 1 << 5;
    pub const SHELL: u32 = 1 << 6;
    pub const PATH: u32 = 1 << 7;
    pub const IP: u32 = 1 << 8;
    pub const PHONE: u32 = 1 << 9;
    pub const AMOUNT: u32 = 1 << 10;
    pub const NUMBER: u32 = 1 << 11;
    pub const OTP: u32 = 1 << 12;
    pub const UUID: u32 = 1 << 13;
    pub const GIT_HASH: u32 = 1 << 14;
    pub const ERROR: u32 = 1 << 15;
    pub const ORDER: u32 = 1 << 16;
    pub const PERCENT: u32 = 1 << 17;
    pub const ENV_KEY: u32 = 1 << 18;
    pub const LONG_TEXT: u32 = 1 << 19;
    pub const SHORT_TEXT: u32 = 1 << 20;
    pub const IMG_LANDSCAPE: u32 = 1 << 21;
    pub const IMG_PORTRAIT: u32 = 1 << 22;
    pub const IMG_LONG: u32 = 1 << 23;
    pub const IMG_SQUARE: u32 = 1 << 24;
    pub const IMG_4K: u32 = 1 << 25;
    pub const IMG_LARGE: u32 = 1 << 26;
    pub const TIMESTAMP: u32 = 1 << 27;

    pub const COUNT: usize = 28;

    /// Concise human-readable Chinese label for an entity bit index (`0..COUNT`).
    pub fn label_zh(bit_index: usize) -> &'static str {
        match 1u32 << bit_index {
            URL => "链接",
            EMAIL => "邮箱",
            COLOR => "色号",
            CODE => "代码",
            JSON => "JSON",
            SQL => "SQL",
            SHELL => "命令",
            PATH => "路径",
            IP => "IP",
            PHONE => "手机号",
            AMOUNT => "金额",
            NUMBER => "数值",
            OTP => "验证码",
            UUID => "UUID",
            GIT_HASH => "Git Hash",
            ERROR => "报错/堆栈",
            ORDER => "单号",
            PERCENT => "百分比",
            ENV_KEY => "环境变量",
            LONG_TEXT => "长文本",
            SHORT_TEXT => "短文本",
            IMG_LANDSCAPE => "横图",
            IMG_PORTRAIT => "竖图",
            IMG_LONG => "长图",
            IMG_SQUARE => "方图",
            IMG_4K => "4K",
            IMG_LARGE => "大图",
            TIMESTAMP => "时间戳",
            _ => "语义",
        }
    }
}

/// Bitmask flags for application groups (browser, IDE, terminal, IM, office, design).
pub mod app_group_bits {
    pub const BROWSER: u16 = 1 << 0;
    pub const IDE: u16 = 1 << 1;
    pub const TERMINAL: u16 = 1 << 2;
    pub const WECHAT: u16 = 1 << 3;
    pub const FEISHU: u16 = 1 << 4;
    pub const DINGTALK: u16 = 1 << 5;
    pub const DOC: u16 = 1 << 6;
    pub const SHEET: u16 = 1 << 7;
    pub const DESIGN: u16 = 1 << 8;
    pub const MAIL: u16 = 1 << 9;
    pub const QQ: u16 = 1 << 10;

    pub fn label_zh(bit: u16) -> &'static str {
        match bit {
            BROWSER => "浏览器",
            IDE => "编辑器",
            TERMINAL => "终端",
            WECHAT => "微信",
            FEISHU => "飞书",
            DINGTALK => "钉钉",
            DOC => "文档",
            SHEET => "表格",
            DESIGN => "设计",
            MAIL => "邮件",
            QQ => "QQ",
            _ => "应用",
        }
    }
}

/// Perceptual HSL color family for human-memory color recall ("橙色 色号", "蓝色").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ColorFamily {
    Red = 1,
    Orange = 2,
    Yellow = 3,
    Green = 4,
    Cyan = 5,
    Blue = 6,
    Purple = 7,
    Pink = 8,
    Brown = 9,
    Black = 10,
    White = 11,
    Gray = 12,
}

impl ColorFamily {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Red),
            2 => Some(Self::Orange),
            3 => Some(Self::Yellow),
            4 => Some(Self::Green),
            5 => Some(Self::Cyan),
            6 => Some(Self::Blue),
            7 => Some(Self::Purple),
            8 => Some(Self::Pink),
            9 => Some(Self::Brown),
            10 => Some(Self::Black),
            11 => Some(Self::White),
            12 => Some(Self::Gray),
            _ => None,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Red => "红色",
            Self::Orange => "橙色",
            Self::Yellow => "黄色",
            Self::Green => "绿色",
            Self::Cyan => "青色",
            Self::Blue => "蓝色",
            Self::Purple => "紫色",
            Self::Pink => "粉色",
            Self::Brown => "棕色",
            Self::Black => "黑色",
            Self::White => "白色",
            Self::Gray => "灰色",
        }
    }

    pub fn is_warm(self) -> bool {
        matches!(
            self,
            Self::Red | Self::Orange | Self::Yellow | Self::Pink | Self::Brown
        )
    }

    pub fn is_cool(self) -> bool {
        matches!(self, Self::Green | Self::Cyan | Self::Blue | Self::Purple)
    }
}

/// Concise human-readable reason explaining why a clipboard item matched a search query.
///
/// SECURITY INVARIANT: Never contains Vault ciphertext/plaintext or sensitive/2FA secret bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchReason {
    pub kind: &'static str,
    pub detail: String,
}

/// One-click search quick-filter chip for UI recall bars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuickChip {
    pub label: &'static str,
    pub query: &'static str,
    pub category: &'static str,
}
