use gpui::{AssetSource, Result, SharedString};
use std::borrow::Cow;

/// Zero-IO compile-time embedded 24x24 vector SVG icon atlas tinted via `.text_color(...)`.
pub struct RustClipAssets;

macro_rules! ic { ($b:expr) => { concat!(r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#000000" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round">"##, $b, "</svg>").as_bytes() }; }
macro_rules! icf { ($b:expr) => { concat!(r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="#000000" stroke="none">"##, $b, "</svg>").as_bytes() }; }

const ICONS: &[(&str, &[u8])] = &[
    ("icons/longshot.svg", ic!(r#"<path d="M8 3H4v5m12-5h4v5M4 16v5h4m12-5v5h-4M12 6v12m-4-4 4 4 4-4"/>"#)),
    ("icons/filter.svg", ic!(r#"<path d="M3 5h18l-7 8v5l-4 2v-7z"/>"#)),
    ("icons/filter-on.svg", icf!(r#"<path d="M2 4h20l-7.8 9v5.8L9.8 21v-8z"/>"#)),
    ("icons/photo.svg", ic!(r#"<rect x="3" y="4" width="18" height="16" rx="3"/><circle cx="8.5" cy="9" r="1.6"/><path d="m4 17 4-4 3 3 5-6 5 6"/>"#)),
    ("icons/text.svg", ic!(r#"<path d="M4 7V4h16v3M12 4v16M8 20h8"/>"#)),
    ("icons/brand.svg", ic!(r#"<rect x="8" y="3" width="13" height="15" rx="3"/><path d="M5 7H4a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h10M12 8h5M12 12h3"/>"#)),
    ("icons/grip.svg", icf!(r#"<circle cx="9" cy="6.5" r="1.5"/><circle cx="15" cy="6.5" r="1.5"/><circle cx="9" cy="12" r="1.5"/><circle cx="15" cy="12" r="1.5"/><circle cx="9" cy="17.5" r="1.5"/><circle cx="15" cy="17.5" r="1.5"/>"#)),
    ("icons/clipboard.svg", ic!(r#"<rect x="8" y="2.5" width="8" height="4" rx="1.2"/><path d="M16 4.5h2a2 2 0 0 1 2 2v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2h2"/><path d="M9 12h6"/><path d="M9 16h4"/>"#)),
    ("icons/search.svg", ic!(r#"<circle cx="11" cy="11" r="7"/><path d="m20.5 20.5-4.35-4.35"/>"#)),
    ("icons/pin.svg", ic!(r#"<path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/>"#)),
    ("icons/pin-filled.svg", concat!(r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="#000000" stroke="#000000" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 17v5" fill="none"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>"##).as_bytes()),
    ("icons/layers.svg", ic!(r#"<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m2 12 8.58 3.91a2 2 0 0 0 1.66 0L22 12"/><path d="m2 17 8.58 3.91a2 2 0 0 0 1.66 0L22 17"/>"#)),
    ("icons/sliders.svg", ic!(r#"<line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/>"#)),
    ("icons/x.svg", ic!(r#"<path d="M18 6 6 18"/><path d="m6 6 12 12"/>"#)),
    ("icons/star.svg", ic!(r#"<polygon points="12 2.5 15.09 8.76 22 9.77 17 14.64 18.18 21.52 12 18.27 5.82 21.52 7 14.64 2 9.77 8.91 8.76 12 2.5"/>"#)),
    ("icons/star-filled.svg", icf!(r#"<polygon points="12 2.5 15.09 8.76 22 9.77 17 14.64 18.18 21.52 12 18.27 5.82 21.52 7 14.64 2 9.77 8.91 8.76 12 2.5"/>"#)),
    ("icons/more.svg", icf!(r#"<circle cx="5.5" cy="12" r="1.75"/><circle cx="12" cy="12" r="1.75"/><circle cx="18.5" cy="12" r="1.75"/>"#)),
    ("icons/trash.svg", ic!(r#"<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>"#)),
    ("icons/file.svg", ic!(r#"<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>"#)),
    ("icons/folder.svg", ic!(r#"<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>"#)),
    ("icons/lock.svg", ic!(r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#)),
    ("icons/key.svg", ic!(r#"<circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>"#)),
    ("icons/link.svg", ic!(r#"<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>"#)),
    ("icons/clock.svg", ic!(r#"<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/>"#)),
    ("icons/code.svg", ic!(r#"<polyline points="8 6 2 12 8 18"/><polyline points="16 6 22 12 16 18"/>"#)),
    ("icons/shield.svg", ic!(r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>"#)),
    ("icons/copy.svg", ic!(r#"<rect width="13" height="13" x="9" y="9" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>"#)),
    ("icons/sun.svg", ic!(r#"<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>"#)),
    ("icons/moon.svg", ic!(r#"<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>"#)),
    ("icons/sparkles.svg", ic!(r#"<path d="m12 3-1.9 5.8a2 2 0 0 1-1.3 1.3L3 12l5.8 1.9a2 2 0 0 1 1.3 1.3L12 21l1.9-5.8a2 2 0 0 1 1.3-1.3L21 12l-5.8-1.9a2 2 0 0 1-1.3-1.3Z"/>"#)),
    ("icons/check.svg", ic!(r#"<polyline points="20 6 9 17 4 12"/>"#)),
    ("icons/alert.svg", ic!(r#"<circle cx="12" cy="12" r="9"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/>"#)),
    ("icons/check-square.svg", ic!(r#"<rect x="3" y="3" width="18" height="18" rx="3.5"/><path d="m8 12.2 2.8 2.8L16.5 9"/>"#)),
    ("icons/chevron-down.svg", ic!(r#"<path d="m6 9 6 6 6-6"/>"#)),
    ("icons/chevron-up.svg", ic!(r#"<path d="m18 15-6-6-6 6"/>"#)),
    ("icons/arrow-up-down.svg", ic!(r#"<path d="m7 15 3 3 3-3"/><path d="M10 18V6"/><path d="m17 9-3-3-3 3"/><path d="M14 6v12"/>"#)),
    ("icons/list-ordered.svg", ic!(r#"<line x1="10" x2="21" y1="6" y2="6"/><line x1="10" x2="21" y1="12" y2="12"/><line x1="10" x2="21" y1="18" y2="18"/><path d="M4 6h1v4"/><path d="M4 10h2"/><path d="M6 18H4c0-1 2-2 2-3s-1-1.5-2-1"/>"#)),
    ("icons/user.svg", ic!(r#"<circle cx="12" cy="8" r="4"/><path d="M4 20a8 8 0 0 1 16 0"/>"#)),
    ("icons/plus.svg", ic!(r#"<path d="M12 5v14"/><path d="M5 12h14"/>"#)),
    ("icons/eye.svg", ic!(r#"<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>"#)),
    ("icons/eye-off.svg", ic!(r#"<path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c6.5 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.53 13.53 0 0 0 2 12s3.5 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/>"#)),
    ("icons/upload.svg", ic!(r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>"#)),
    ("icons/activity.svg", ic!(r#"<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>"#)),
    ("icons/edit.svg", ic!(r#"<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/>"#)),
    ("icons/minus.svg", ic!(r#"<path d="M5 12h14"/>"#)),
    ("icons/maximize.svg", ic!(r#"<polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" x2="14" y1="3" y2="10"/><line x1="3" x2="10" y1="21" y2="14"/>"#)),
    ("icons/minimize.svg", ic!(r#"<polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" x2="21" y1="10" y2="3"/><line x1="3" x2="10" y1="21" y2="14"/>"#)),
    ("icons/resize-grip.svg", ic!(r#"<path d="M19 11 11 19"/><path d="M19 16 16 19"/>"#)),
    ("icons/plug.svg", ic!(r#"<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>"#)),
    ("icons/refresh.svg", ic!(r#"<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/>"#)),
    ("icons/globe.svg", ic!(r#"<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M11.5 3a15 15 0 0 0 0 18"/><path d="M12.5 3a15 15 0 0 1 0 18"/>"#)),
    ("icons/external-link.svg", ic!(r#"<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>"#)),
    ("icons/zap.svg", ic!(r#"<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>"#)),
];

impl AssetSource for RustClipAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(ICONS.iter().find(|(n, _)| *n == path).map(|(_, b)| Cow::Borrowed(*b)))
    }
    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(ICONS.iter().filter(|(n, _)| n.starts_with(path)).map(|(n, _)| SharedString::from(*n)).collect())
    }
}
