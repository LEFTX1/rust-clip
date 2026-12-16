//! Compare eager vs visible-only display metadata on the same synthetic history.
//! Neither path generates codes or accesses the OS clipboard.
use clip_store::auth_preview::describe;
use std::{hint::black_box, time::Instant};
fn measure(items: &[String]) -> (usize, f64) {
    let mut times = Vec::new();
    let mut hits = 0;
    for _ in 0..21 {
        let start = Instant::now();
        let n = if items.len() <= 8 { 2000 } else { 1 };
        for _ in 0..n {
            hits = black_box(items)
                .iter()
                .filter(|s| black_box(describe(s)).is_some())
                .count();
        }
        times.push(start.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
    times.sort_by(f64::total_cmp);
    (hits, times[10])
}
fn main() {
    let items: Vec<_> = (0..50_000)
        .map(|i| {
            if i % 100 == 0 {
                format!("otpauth://totp/demo-{i}?issuer=Demo%20Office&period=30")
            } else {
                format!("项目记录 {i} 设计讨论")
            }
        })
        .collect();
    println!("scope,items,recognized,median_us");
    for (scope, range) in [
        ("entire_history", 0..50000),
        ("first_page", 0..256),
        ("visible", 0..6),
        ("one_new_row", 100..101),
    ] {
        let rows = &items[range];
        let (hits, us) = measure(rows);
        println!("{scope},{},{hits},{us:.4}", rows.len());
    }
}
