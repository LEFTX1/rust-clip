//! cargo run --release -p clip-store --example history_bench
//! Deterministic, in-memory tests of the index used by the resident GPUI window.
use clip_store::{ClipItem, ItemKind, ParsedQuery, index::HotSearchIndex};
use std::{hint::black_box, time::Instant};

fn item(id: i64) -> ClipItem {
    let kind = match id % 50 {
        0 => ItemKind::Image,
        1 => ItemKind::Files,
        _ => ItemKind::Text,
    };
    ClipItem {
        id,
        content_hash: id.to_string(),
        kind,
        preview_text: format!(
            "项目进度 报告 版本更新 和数据库开发 第 {id} 项 https://example.org/report/{id}"
        ),
        source_app: Some(
            if id % 3 == 0 {
                "chrome.exe"
            } else {
                "WeChat.exe"
            }
            .into(),
        ),
        source_path: None,
        window_title: None,
        formats: vec![],
        file_entries: vec![],
        pinned: id % 1000 == 0,
        group_name: None,
        tags: vec![],
        hotkey_slot: None,
        is_encrypted: false,
        is_sensitive: false,
        use_count: 1,
        created_at: id,
        last_used_at: id,
        expires_at: None,
        meta: Default::default(),
    }
}
fn measure(name: &str, mut run: impl FnMut() -> i64) {
    let check = run();
    let mut times = Vec::new();
    for _ in 0..31 {
        let mut n = 0;
        let t = Instant::now();
        loop {
            black_box(run());
            n += 1;
            if n >= 1024 || t.elapsed().as_micros() >= 800 {
                break;
            }
        }
        times.push(t.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    times.sort_by(f64::total_cmp);
    println!("{name},{:.4},{:.4},{check}", times[15], times[29]);
}
fn main() {
    let mut idx = HotSearchIndex::build_from_items((1..=50_000).map(item).collect());
    println!("operation,median_us,p95_us,check");
    for (name, query, offset) in [
        ("first", "", 0),
        ("deep", "", 49152),
        ("pinned", "pinned:true", 0),
        ("images", "type:image", 0),
        ("files", "type:file", 0),
        ("vault", "vault:true", 0),
        ("common", "项目", 0),
        ("multi", "项目 报告 app:chrome", 0),
        ("rare", "report/49152", 0),
    ] {
        measure(name, || {
            let mut q = ParsedQuery::parse(black_box(query), 257).unwrap();
            q.offset = offset;
            let found = idx.search_arc(&q, query == "vault:true", true).unwrap();
            found.len() as i64 * 1_000_000
                + found.first().map_or(0, |it| it.id) * 10
                + found.last().map_or(0, |it| it.id)
        });
    }
    for offset in [0, 47000] {
        measure(
            if offset == 0 {
                "hide_files"
            } else {
                "hide_files_deep"
            },
            || {
                let mut q =
                    ParsedQuery::parse("", 257)
                        .unwrap()
                        .with_hidden(clip_store::FeedFilter {
                            files: true,
                            ..Default::default()
                        });
                q.offset = offset;
                let found = idx.search_arc(&q, false, true).unwrap();
                found.len() as i64 * 1_000_000
                    + found.first().map_or(0, |it| it.id) * 10
                    + found.last().map_or(0, |it| it.id)
            },
        );
    }
    measure("photo_filter", || {
        let q = ParsedQuery::parse("", 257)
            .unwrap()
            .with_media_tag(clip_store::MediaTag::Picture);
        let found = idx.search_arc(&q, false, true).unwrap();
        debug_assert!(found.iter().all(|i| i.kind == ItemKind::Image));
        found.len() as i64 * 1_000_000
            + found.first().map_or(0, |it| it.id) * 10
            + found.last().map_or(0, |it| it.id)
    });
    let mut stamp = 50000;
    measure("touch", || {
        stamp += 1;
        let mut entry = item(100);
        entry.last_used_at = stamp;
        idx.upsert(entry);
        idx.get_arc(100).unwrap().id
    });
}
