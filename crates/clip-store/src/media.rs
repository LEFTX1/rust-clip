//! File-type filters are computed from already available names, never from file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaTag { Picture, Document, Pdf, Sheet, Slides, Video, Audio, Archive, Code, Other }

const EXT_GROUPS: &[(MediaTag, &[&str])] = &[
    (MediaTag::Picture, &["png", "jpg", "jpeg", "heic", "heif", "webp", "bmp", "avif", "gif", "tif", "tiff", "ico", "svg", "psd", "dng", "raw"]),
    (MediaTag::Document, &["doc", "docx", "docm", "txt", "md", "rtf", "odt", "wps", "pages", "epub", "markdown"]),
    (MediaTag::Pdf, &["pdf"]),
    (MediaTag::Sheet, &["csv", "tsv", "xls", "xlsx", "xlsb", "xlsm", "ods", "numbers", "et"]),
    (MediaTag::Slides, &["ppt", "pptx", "ppsx", "pptm", "odp", "key", "dps"]),
    (MediaTag::Video, &["mp4", "mkv", "mov", "avi", "flv", "webm", "m4v", "wmv", "mpg", "mpeg", "m2ts", "3gp"]),
    (MediaTag::Audio, &["wav", "mp3", "m4a", "flac", "wma", "aac", "ogg", "opus", "aiff"]),
    (MediaTag::Archive, &["zip", "rar", "7z", "gz", "bz2", "xz", "tar", "tgz", "zst", "cab"]),
    (MediaTag::Code, &["py", "js", "ts", "rs", "cpp", "h", "hpp", "c", "cs", "java", "go", "php", "sh", "ps1", "kt", "swift", "html", "css", "sql", "json", "yaml", "yml", "xml", "toml", "vue", "tsx", "jsx", "bat", "rb"]),
];

impl MediaTag {
    pub const ALL: [Self; 10] = [
        Self::Picture, Self::Document, Self::Pdf, Self::Sheet, Self::Slides,
        Self::Video, Self::Audio, Self::Archive, Self::Code, Self::Other,
    ];
    pub(crate) fn bit(self) -> u16 { 1 << self as u8 }
    pub(crate) fn from_ext(ext: &str) -> Self {
        let mut buf = [0u8; 12];
        if ext.len() > buf.len() { return Self::Other; }
        let lower = if ext.bytes().any(|b| b.is_ascii_uppercase()) {
            buf[..ext.len()].copy_from_slice(ext.as_bytes());
            buf[..ext.len()].make_ascii_lowercase();
            std::str::from_utf8(&buf[..ext.len()]).unwrap_or("")
        } else { ext };
        EXT_GROUPS.iter().find(|(_, exts)| exts.contains(&lower)).map_or(Self::Other, |&(t, _)| t)
    }
    pub(crate) fn ext(name: &str) -> &str {
        name.rsplit_once('.').filter(|(base, _)| !base.is_empty()).map_or("", |(_, ext)| ext)
    }
}
