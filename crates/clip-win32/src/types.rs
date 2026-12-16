use serde::{Deserialize, Serialize};

/// Tag stamped into `dwExtraInfo` of all synthetic `SendInput` events so our
/// `WH_KEYBOARD_LL` hook recognizes and ignores our own injected keystrokes.
pub const RUST_CLIP_INPUT_TAG: usize = 0x5243_4C50; // "RCLP"

/// Registered clipboard format name placed during self-writes to suppress capture loops.
pub const RUST_CLIP_IGNORE_FORMAT: &str = "RustClip.InternalWrite";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RectI32 {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl RectI32 {
    pub fn width(&self) -> i32 {
        (self.right - self.left).max(0)
    }

    pub fn height(&self) -> i32 {
        (self.bottom - self.top).max(0)
    }

    pub fn intersects(&self, other: RectI32) -> bool {
        self.width() > 0
            && self.height() > 0
            && other.width() > 0
            && other.height() > 0
            && self.left < other.right
            && self.right > other.left
            && self.top < other.bottom
            && self.bottom > other.top
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAppInfo {
    pub pid: u32,
    pub process_name: String,
    pub process_path: Option<String>,
    pub window_title: String,
    pub window_class: String,
    pub is_elevated: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyFlags {
    pub exclude_monitor: bool,
    pub can_include_history: bool,
    pub can_upload_cloud: bool,
    pub viewer_ignore: bool,
}

impl PrivacyFlags {
    /// Returns true if the clipboard content should be completely excluded from history.
    pub fn should_skip_history(&self) -> bool {
        self.exclude_monitor || !self.can_include_history || self.viewer_ignore
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardFormatKind {
    PlainText,
    Html,
    Rtf,
    ImagePng { width: u32, height: u32 },
    FileList,
}

impl ClipboardFormatKind {
    pub fn tag(&self) -> &'static str {
        match self {
            Self::PlainText => "text",
            Self::Html => "html",
            Self::Rtf => "rtf",
            Self::ImagePng { .. } => "image",
            Self::FileList => "file",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardPayload {
    pub kind: ClipboardFormatKind,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedClipboard {
    pub sequence_number: u32,
    pub source_app: Option<SourceAppInfo>,
    pub privacy: PrivacyFlags,
    pub payloads: Vec<ClipboardPayload>,
    /// File paths decoded from `CF_HDROP` (mirrors `FileList` payload for convenience).
    pub file_paths: Vec<String>,
}

impl CapturedClipboard {
    pub fn plain_text(&self) -> Option<&str> {
        self.payloads.iter().find_map(|p| {
            if matches!(p.kind, ClipboardFormatKind::PlainText) {
                std::str::from_utf8(&p.bytes).ok()
            } else {
                None
            }
        })
    }

    pub fn image_png(&self) -> Option<(&[u8], u32, u32)> {
        self.payloads.iter().find_map(|p| {
            if let ClipboardFormatKind::ImagePng { width, height } = p.kind {
                Some((p.bytes.as_slice(), width, height))
            } else {
                None
            }
        })
    }

    pub fn is_empty(&self) -> bool {
        self.payloads.is_empty() && self.file_paths.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaretSource {
    UiaTextPattern2,
    GuiThreadInfo,
    CursorFallback,
    ForegroundCenterFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaretAnchor {
    pub x: i32,
    pub y: i32,
    pub height: i32,
    pub source: CaretSource,
    pub monitor_work_area: RectI32,
    pub dpi: u32,
    /// Bounding rectangle (physical screen px) of the focused chat/input box,
    /// when detected and within reasonable composer bounds (`None` for full-window
    /// editors/documents or when undetected).
    #[serde(default)]
    pub input_box: Option<RectI32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyEvent {
    TogglePopup,
    PasteStackPop,
    OutsideClickDismiss,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowSnapshot {
    pub hwnd_raw: isize,
    pub pid: u32,
    pub process_name: String,
    pub window_class: String,
    pub window_title: String,
    pub is_elevated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PasteKeyChord {
    CtrlV,
    CtrlShiftV,
    ShiftInsert,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasteOutcome {
    Pasted {
        chord: PasteKeyChord,
        focus_restored: bool,
    },
    CopiedOnlyElevatedTarget {
        process_name: String,
    },
    ClipboardWriteOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemBackdrop {
    Auto,
    Mica,
    Acrylic,
    MicaAlt,
}
