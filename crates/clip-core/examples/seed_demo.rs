//! Seeds a specified directory with rich sample clipboard items (PNG + file snapshot + color + CJK + URL).
//! Usage: `cargo run -p clip-core --example seed_demo -- <dir>`

use clip_store::{ClipStore, FileSnapshotEntry, IngestItemRequest, ItemKind, NewPayloadInput};
use clip_win32::dib::encode_rgba_to_png;
use std::path::PathBuf;

fn generate_demo_gradient_png() -> Vec<u8> {
    let (w, h) = (480u32, 240u32);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            let (fx, fy) = (x as f32 / w as f32, y as f32 / h as f32);
            let r = (28.0 + 210.0 * fx * (1.0 - fy * 0.45)) as u8;
            let g = (38.0 + 95.0 * (1.0 - fx) + 65.0 * fy) as u8;
            let b = (78.0 + 145.0 * (1.0 - fx) * (1.0 - fy * 0.25)) as u8;
            let in_card = x > 56 && x < 424 && y > 44 && y < 196;
            let on_border = in_card && (x < 58 || x > 422 || y < 46 || y > 194);
            let in_pill = x > 82 && x < 180 && y > 72 && y < 98;
            let in_line = (x > 82 && x < 340 && y > 120 && y < 132) || (x > 82 && x < 268 && y > 148 && y < 160);
            let px = if on_border { [255, 255, 255, 180] }
                else if in_pill { [240, 128, 96, 255] }
                else if in_line { [235, 242, 252, 230] }
                else if in_card { [(r as u16 / 3 + 12) as u8, (g as u16 / 3 + 16) as u8, (b as u16 / 3 + 24) as u8, 255] }
                else { [r, g, b, 255] };
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }
    encode_rgba_to_png(&rgba, w, h).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn seed(
    store: &ClipStore, kind: ItemKind, preview: &str, app: &str, title: &str,
    fmt: &str, bytes: Vec<u8>, dims: Option<(u32, u32)>,
    file_entries: Vec<FileSnapshotEntry>, pinned: bool, hotkey_slot: Option<u8>,
) {
    let (width, height) = dims.map_or((None, None), |(w, h)| (Some(w), Some(h)));
    store.ingest(IngestItemRequest {
        kind, preview_text: preview.into(), source_app: Some(app.into()), source_path: None,
        window_title: Some(title.into()),
        payloads: vec![NewPayloadInput { format_kind: fmt.into(), bytes, width, height }],
        file_entries, pinned, group_name: None, tags: Vec::new(),
        hotkey_slot, encrypt_in_vault: false, expires_at: None,
    }).unwrap();
}

fn file_entry(name: &str, size_bytes: u64, hash: &str) -> FileSnapshotEntry {
    FileSnapshotEntry {
        original_path: format!(r"C:\Projects\RustClip\{name}"), file_name: name.into(),
        size_bytes, is_dir: false, blake3_snapshot: Some(hash.into()),
        snapshotted: true, modified_at_ms: None,
    }
}

fn main() {
    let dir = std::env::args().nth(1).map(PathBuf::from).expect("pass target data dir");
    let store = ClipStore::open(&dir, None).unwrap();

    let url = "https://www.bilibili.com/video/BV1RustClip?p=2&vd_source=abc123&spm_id_from=333.1007&utm_source=wechat";
    seed(&store, ItemKind::Text, url, "chrome.exe", "Bilibili", "text", url.as_bytes().to_vec(), None, vec![], false, None);
    seed(&store, ItemKind::Text, "#f08060", "Figma.exe", "Design System", "text", b"#f08060".to_vec(), None, vec![], false, None);
    seed(
        &store, ItemKind::Files, "RustClip_Architecture.pdf 等 2 个文件", "explorer.exe", "Downloads", "file",
        b"C:\\Projects\\RustClip\\RustClip_Architecture.pdf\nC:\\Projects\\RustClip\\release_notes.md".to_vec(),
        None,
        vec![file_entry("RustClip_Architecture.pdf", 2_450_000, "aabbccddeeff"), file_entry("release_notes.md", 18_432, "112233445566")],
        false, None,
    );
    seed(&store, ItemKind::Image, "[图片 480×240]", "SnippingTool.exe", "截图工具", "image", generate_demo_gradient_png(), Some((480, 240)), vec![], false, None);
    let note = "周五 14:30 设计评审\n请带上最新的交互原型和测试报告。";
    seed(&store, ItemKind::Text, note, "WeChat.exe", "文件传输助手", "text", note.as_bytes().to_vec(), None, vec![], true, Some(1));
    println!("seeded 5 rich v2 demo items into {}", dir.display());
}
