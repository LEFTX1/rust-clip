//! Seeds a specified directory with rich sample clipboard items (including a live PNG image
//! + file snapshot + color + Chinese text + URL) for visual UI inspection.
//! Usage: `cargo run -p clip-core --example seed_demo -- <dir>`

use clip_store::{ClipStore, FileSnapshotEntry, IngestItemRequest, ItemKind, NewPayloadInput};
use clip_win32::dib::encode_rgba_to_png;
use std::path::PathBuf;

fn generate_demo_gradient_png() -> Vec<u8> {
    let w = 480u32;
    let h = 240u32;
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h {
        for x in 0..w {
            let idx = ((y * w + x) * 4) as usize;
            let fx = x as f32 / w as f32;
            let fy = y as f32 / h as f32;
            // Warm sunset -> deep cobalt glass card artwork
            let r = (28.0 + 210.0 * fx * (1.0 - fy * 0.45)) as u8;
            let g = (38.0 + 95.0 * (1.0 - fx) + 65.0 * fy) as u8;
            let b = (78.0 + 145.0 * (1.0 - fx) * (1.0 - fy * 0.25)) as u8;
            // Crisp floating UI mockup bar inside the screenshot
            let in_card = x > 56 && x < 424 && y > 44 && y < 196;
            let on_border = in_card && (x < 58 || x > 422 || y < 46 || y > 194);
            let in_pill = x > 82 && x < 180 && y > 72 && y < 98;
            let in_line1 = x > 82 && x < 340 && y > 120 && y < 132;
            let in_line2 = x > 82 && x < 268 && y > 148 && y < 160;
            if on_border {
                rgba[idx..idx + 4].copy_from_slice(&[255, 255, 255, 180]);
            } else if in_pill {
                rgba[idx..idx + 4].copy_from_slice(&[240, 128, 96, 255]);
            } else if in_line1 || in_line2 {
                rgba[idx..idx + 4].copy_from_slice(&[235, 242, 252, 230]);
            } else if in_card {
                rgba[idx..idx + 4].copy_from_slice(&[
                    (r as u16 / 3 + 12) as u8,
                    (g as u16 / 3 + 16) as u8,
                    (b as u16 / 3 + 24) as u8,
                    255,
                ]);
            } else {
                rgba[idx..idx + 4].copy_from_slice(&[r, g, b, 255]);
            }
        }
    }
    encode_rgba_to_png(&rgba, w, h).unwrap()
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .expect("pass target data dir");
    let store = ClipStore::open(&dir, None).unwrap();

    // 1. URL with tracking params
    store
        .ingest(IngestItemRequest {
            kind: ItemKind::Text,
            preview_text: "https://www.bilibili.com/video/BV1RustClip?p=2&vd_source=abc123&spm_id_from=333.1007&utm_source=wechat".into(),
            source_app: Some("chrome.exe".into()),
            source_path: None,
            window_title: Some("Bilibili".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "text".into(),
                bytes: b"https://www.bilibili.com/video/BV1RustClip?p=2&vd_source=abc123&spm_id_from=333.1007&utm_source=wechat".to_vec(),
                width: None,
                height: None,
            }],
            file_entries: Vec::new(),
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();

    // 2. Color card
    store
        .ingest(IngestItemRequest {
            kind: ItemKind::Text,
            preview_text: "#f08060".into(),
            source_app: Some("Figma.exe".into()),
            source_path: None,
            window_title: Some("Design System".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "text".into(),
                bytes: b"#f08060".to_vec(),
                width: None,
                height: None,
            }],
            file_entries: Vec::new(),
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();

    // 3. File item with CAS snapshot
    store
        .ingest(IngestItemRequest {
            kind: ItemKind::Files,
            preview_text: "RustClip_Architecture.pdf 等 2 个文件".into(),
            source_app: Some("explorer.exe".into()),
            source_path: None,
            window_title: Some("Downloads".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "file".into(),
                bytes: b"C:\\Projects\\RustClip\\RustClip_Architecture.pdf\nC:\\Projects\\RustClip\\release_notes.md".to_vec(),
                width: None,
                height: None,
            }],
            file_entries: vec![
                FileSnapshotEntry {
                    original_path: "C:\\Projects\\RustClip\\RustClip_Architecture.pdf".into(),
                    file_name: "RustClip_Architecture.pdf".into(),
                    size_bytes: 2_450_000,
                    is_dir: false,
                    blake3_snapshot: Some("aabbccddeeff".into()),
                    snapshotted: true,
                    modified_at_ms: None,
                },
                FileSnapshotEntry {
                    original_path: "C:\\Projects\\RustClip\\release_notes.md".into(),
                    file_name: "release_notes.md".into(),
                    size_bytes: 18_432,
                    is_dir: false,
                    blake3_snapshot: Some("112233445566".into()),
                    snapshotted: true,
                    modified_at_ms: None,
                },
            ],
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();

    // 4. Direct GPU Image Preview card!
    let png = generate_demo_gradient_png();
    store
        .ingest(IngestItemRequest {
            kind: ItemKind::Image,
            preview_text: "[图片 480×240]".into(),
            source_app: Some("SnippingTool.exe".into()),
            source_path: None,
            window_title: Some("截图工具".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "image".into(),
                bytes: png,
                width: Some(480),
                height: Some(240),
            }],
            file_entries: Vec::new(),
            pinned: false,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: None,
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();
    // 5. Pinned Chinese text note
    store
        .ingest(IngestItemRequest {
            kind: ItemKind::Text,
            preview_text: "周五 14:30 设计评审\n请带上最新的交互原型和测试报告。".into(),
            source_app: Some("WeChat.exe".into()),
            source_path: None,
            window_title: Some("文件传输助手".into()),
            payloads: vec![NewPayloadInput {
                format_kind: "text".into(),
                bytes: "周五 14:30 设计评审\n请带上最新的交互原型和测试报告。".as_bytes().to_vec(),
                width: None,
                height: None,
            }],
            file_entries: Vec::new(),
            pinned: true,
            group_name: None,
            tags: Vec::new(),
            hotkey_slot: Some(1),
            encrypt_in_vault: false,
            expires_at: None,
        })
        .unwrap();

    println!("seeded 5 rich v2 demo items into {}", dir.display());
}
