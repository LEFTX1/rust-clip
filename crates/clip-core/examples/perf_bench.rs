//! Repeatable Release-mode performance benchmark for RustClip hot paths.
//! Run with: `cargo run --release -p clip-core --example perf_bench`

use clip_store::{ClipStore, IngestItemRequest, ItemKind, NewPayloadInput, detect_smart_metadata};
use clip_win32::caret::detect_caret_anchor;
use clip_win32::dib::dib_to_png;
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn bench_median(iters: usize, mut f: impl FnMut()) -> Duration {
    for _ in 0..iters.clamp(1, 5) { f(); }
    let mut times: Vec<_> = (0..iters).map(|_| { let t0 = Instant::now(); f(); t0.elapsed() }).collect();
    times.sort_unstable();
    times[times.len() / 2]
}

fn fmt_us(d: Duration) -> String {
    let us = d.as_secs_f64() * 1_000_000.0;
    if us >= 1000.0 { format!("{:.3} ms", us / 1000.0) } else { format!("{:.2} µs", us) }
}

fn build_synthetic_4k_dib() -> Vec<u8> {
    let (w, h) = (3840usize, 2160usize);
    let stride = w * 4;
    let mut dib = vec![0u8; 40 + stride * h];
    dib[0..4].copy_from_slice(&40u32.to_le_bytes());
    dib[4..8].copy_from_slice(&(w as i32).to_le_bytes());
    dib[8..12].copy_from_slice(&(h as i32).to_le_bytes());
    dib[12..14].copy_from_slice(&1u16.to_le_bytes());
    dib[14..16].copy_from_slice(&32u16.to_le_bytes());
    for y in 0..h {
        let band = ((y / 48) % 6) as u8;
        let row = &mut dib[40 + y * stride..40 + (y + 1) * stride];
        for x in 0..w {
            let p = x * 4;
            let accent = if (x % 640) < 20 { 40u8 } else { 0 };
            row[p..p + 4].copy_from_slice(&[28u8.wrapping_add(band * 6), 24u8.wrapping_add(band * 4).wrapping_add(accent), 20u8.wrapping_add(band * 5), 0]);
        }
    }
    dib
}

fn main() {
    let dir = tempdir().unwrap();
    let store = ClipStore::open(dir.path(), None).unwrap();
    let apps = ["Code.exe", "chrome.exe", "WeChat.exe", "WindowsTerminal.exe", "Obsidian.exe"];
    let t_seed = Instant::now();
    for i in 0..10_000usize {
        let app = apps[i % apps.len()];
        let text = if i == 4242 {
            "RustClip 黄金针测试条目 Win+V 极速剪贴板架构 benchmark_needle_4242".to_string()
        } else {
            format!("第 {i} 条历史记录：在 {app} 中复制了一段关于系统开发与数据库优化的片段 payload_{i}")
        };
        let bytes = if i < 500 { format!("CAS_UNIQUE_{i}_").repeat(300).into_bytes() } else { text.as_bytes().to_vec() };
        store.ingest(IngestItemRequest {
            kind: ItemKind::Text, preview_text: text, source_app: Some(app.into()), source_path: None,
            window_title: Some("Workspace".into()),
            payloads: vec![NewPayloadInput { format_kind: "text".into(), bytes, width: None, height: None }],
            file_entries: Vec::new(), pinned: i < 10, group_name: None,
            tags: if i % 100 == 0 { vec!["work".into()] } else { Vec::new() },
            hotkey_slot: None, encrypt_in_vault: false, expires_at: None,
        }).unwrap();
    }
    let seed_elapsed = t_seed.elapsed();

    let t_open = Instant::now();
    let store = ClipStore::open(dir.path(), None).unwrap();
    let open_elapsed = t_open.elapsed();

    let d_default_feed = bench_median(200, || assert_eq!(store.search("", 50, false, true).unwrap().len(), 50));
    let d_default_feed_arc = bench_median(500, || assert_eq!(store.search_arc("", 50, false, true).unwrap().len(), 50));
    let d_search_2char = bench_median(50, || assert_eq!(store.search("针测", 50, false, true).unwrap().len(), 1));
    let d_search_3char_app = bench_median(200, || assert_eq!(store.search("黄金针测试 app:WeChat", 50, false, true).unwrap().len(), 1));
    let d_search_regex = bench_median(50, || assert_eq!(store.search("/benchmark_needle_\\d+/", 50, false, true).unwrap().len(), 1));

    let big_payload = "Repeated 100KB clipboard text block for CAS dedup benchmark.\n".repeat(1650);
    let _ = store.cas().put(big_payload.as_bytes()).unwrap();
    let d_cas_dedup = bench_median(500, || { std::hint::black_box(store.cas().put(big_payload.as_bytes()).unwrap()); });

    let code_sample = "pub fn handle_clipboard_event(ctx: &mut Context) -> Result<()> {\n    let value = 42;\n    Ok(())\n}\n".repeat(45);
    let d_meta = bench_median(500, || { std::hint::black_box(detect_smart_metadata(&code_sample)); });
    let d_stats = bench_median(10, || assert_eq!(store.stats().unwrap().total_items, 10_000));

    let dib_4k = build_synthetic_4k_dib();
    let d_dib_4k = bench_median(5, || {
        let (png, w, h) = dib_to_png(&dib_4k).unwrap();
        assert_eq!((w, h), (3840, 2160));
        std::hint::black_box(png.len());
    });
    let d_caret = bench_median(25, || { std::hint::black_box(detect_caret_anchor()); });

    let rows = [
        ("Seed 10K items (incl. CAS)", seed_elapsed),
        ("Cold open DB + Index", open_elapsed),
        ("[A] Default feed (top 50)", d_default_feed),
        ("[A'] Default feed (Arc)", d_default_feed_arc),
        ("[B] 2-char CJK ('针测')", d_search_2char),
        ("[C] 3+char+app FTS5", d_search_3char_app),
        ("[D] Regex (/needle_\\d+/)", d_search_regex),
        ("[E] CAS 100KB dedup put", d_cas_dedup),
        ("[F] Metadata detect (4KB)", d_meta),
        ("[G] store.stats() (10K)", d_stats),
        ("[H] 4K CF_DIB -> PNG", d_dib_4k),
        ("[I] Live Caret Anchor", d_caret),
    ];
    println!("============================================================");
    println!("  RustClip Release Performance Benchmark (10,000 items)");
    println!("============================================================");
    for (label, d) in rows { println!("  {label:<27}: {}", fmt_us(d)); }
    println!("============================================================");
}
