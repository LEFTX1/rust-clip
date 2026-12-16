//! File-type filters are computed from already available names, never from file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaTag {
    Picture,
    Document,
    Pdf,
    Sheet,
    Slides,
    Video,
    Audio,
    Archive,
    Code,
    Other,
}

impl MediaTag {
    pub const ALL: [Self; 10] = [
        Self::Picture,
        Self::Document,
        Self::Pdf,
        Self::Sheet,
        Self::Slides,
        Self::Video,
        Self::Audio,
        Self::Archive,
        Self::Code,
        Self::Other,
    ];
    pub(crate) fn bit(self) -> u16 {
        1 << self as u8
    }
    pub(crate) fn from_ext(ext: &str) -> Self {
        let mut buf = [0u8; 12];
        if ext.len() > buf.len() {
            return Self::Other;
        }
        let lower = if ext.bytes().any(|b| b.is_ascii_uppercase()) {
            let slice = &mut buf[..ext.len()];
            slice.copy_from_slice(ext.as_bytes());
            slice.make_ascii_lowercase();
            std::str::from_utf8(slice).unwrap_or("")
        } else {
            ext
        };
        match lower {
            "png" | "jpg" | "jpeg" | "heic" | "heif" | "webp" | "bmp" | "avif" | "gif" | "tif"
            | "tiff" | "ico" | "svg" | "psd" | "dng" | "raw" => Self::Picture,
            "doc" | "docx" | "docm" | "txt" | "md" | "rtf" | "odt" | "wps" | "pages" | "epub"
            | "markdown" => Self::Document,
            "pdf" => Self::Pdf,
            "csv" | "tsv" | "xls" | "xlsx" | "xlsb" | "xlsm" | "ods" | "numbers" | "et" => {
                Self::Sheet
            }
            "ppt" | "pptx" | "ppsx" | "pptm" | "odp" | "key" | "dps" => Self::Slides,
            "mp4" | "mkv" | "mov" | "avi" | "flv" | "webm" | "m4v" | "wmv" | "mpg" | "mpeg"
            | "m2ts" | "3gp" => Self::Video,
            "wav" | "mp3" | "m4a" | "flac" | "wma" | "aac" | "ogg" | "opus" | "aiff" => Self::Audio,
            "zip" | "rar" | "7z" | "gz" | "bz2" | "xz" | "tar" | "tgz" | "zst" | "cab" => {
                Self::Archive
            }
            "py" | "js" | "ts" | "rs" | "cpp" | "h" | "hpp" | "c" | "cs" | "java" | "go"
            | "php" | "sh" | "ps1" | "kt" | "swift" | "html" | "css" | "sql" | "json" | "yaml"
            | "yml" | "xml" | "toml" | "vue" | "tsx" | "jsx" | "bat" | "rb" => Self::Code,
            _ => Self::Other,
        }
    }

    pub(crate) fn ext(name: &str) -> &str {
        name.rsplit_once('.')
            .filter(|(base, _)| !base.is_empty())
            .map_or("", |(_, ext)| ext)
    }
}
