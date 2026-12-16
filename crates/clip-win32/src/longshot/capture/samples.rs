use super::*;
use std::path::PathBuf;
fn check_sample(label: &str, img: RgbaImage) {
    let (w, h) = img.dimensions();
    let vh = h * 55 / 100;
    let mut strip = Strip::new(imageops::crop_imm(&img, 0, 0, w, vh).to_image());
    let mut results = vec![];
    for pos in [(h - vh) / 3, 2 * (h - vh) / 3, h - vh] {
        let part = imageops::crop_imm(&img, 0, pos, w, vh).to_image();
        results.push(strip.append(&part, true, true, 0).unwrap());
    }
    assert!(strip.data == *img.as_raw(), "pixel mismatch {label}");
    println!(
        "{label} {w}x{h}: {results:?} exact={}",
        strip.data == *img.as_raw()
    );
}
#[test]
#[ignore = "manual verification on local PNGs"]
fn real_frames() {
    let dir = PathBuf::from(std::env::var("RC_SAMPLES").unwrap());
    let load = |name: &str| image::open(dir.join(name)).unwrap().into_rgba8();
    if let Ok(p) = std::env::var("RC_STILL") {
        check_sample("still", image::open(p).unwrap().into_rgba8());
    }
    if dir.join("ref.png").exists() {
        let reference = load("ref.png");
        for up in [false, true] {
            let base = if up { 6 } else { 0 };
            let mut first = load(&format!("back{base}.png"));
            orient(&mut first, up);
            let mut strip = Strip::new(first);
            strip.pointer_row = Some(if up { 741 - 360 } else { 360 });
            for j in base + 1..=base + 6 {
                let mut part = load(&format!("back{j}.png"));
                orient(&mut part, up);
                assert!(matches!(
                    strip.append(&part, true, true, 0).unwrap(),
                    Match::Seam { .. }
                ));
            }
            let mut stitched =
                RgbaImage::from_raw(strip.width, strip.height() as u32, strip.data).unwrap();
            orient(&mut stitched, up);
            assert_eq!(stitched.dimensions(), reference.dimensions());
            let different = stitched
                .pixels()
                .zip(reference.pixels())
                .filter(|(a, b)| a != b)
                .count();
            println!(
                "actual scrolling up={up}: {different} changed pixels out of {}",
                stitched.width() * stitched.height()
            );
            // Edge full-page and viewport rasterizers can round individual
            // color channels differently by one unit.
            let max = stitched
                .as_raw()
                .iter()
                .zip(reference.as_raw())
                .map(|(a, b)| a.abs_diff(*b))
                .max()
                .unwrap();
            println!("max channel difference {max}");
            assert!(different < 50 && max <= 1);
        }
    }
    for i in 0..4 {
        let Ok(text) = std::fs::read_to_string(dir.join(format!("{i}.txt"))) else {
            continue;
        };
        let ys: Vec<usize> = text
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let mut frames = (0..ys.len())
            .map(|j| load(&format!("{i}-{j}.png")))
            .collect::<Vec<_>>();
        let expected = frames[0].height() as usize + ys.last().unwrap() - ys[0];
        for up in [false, true] {
            let mut strip = Strip::new(frames[0].clone());
            for j in 1..ys.len() {
                let m = strip.append(&frames[j], true, true, 0).unwrap();
                let k = if up { ys.len() - j } else { j };
                let delta = ys[k] - ys[k - 1];
                println!("Edge {i} up={up} {j}: expected {delta} got {m:?}");
                assert!(matches!(m,Match::Seam{shift,..} if shift==delta));
            }
            println!("Edge {i} up={up} actual height {}", strip.height());
            assert_eq!(strip.height(), expected);
            frames.reverse();
            for f in &mut frames {
                orient(f, true);
            }
        }
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn PrintWindow(hwnd: HWND, dc: HDC, flags: u32) -> i32;
}
// Read-only, no input. Never write window pixels to disk.
#[test]
#[ignore = "local, explicitly provided window and PID"]
fn passive_sample() {
    unsafe {
        let _ = SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        for arg in std::env::var("RC_WINDOWS").unwrap().split(',') {
            let (a, b) = arg.split_once('/').unwrap();
            let window = HWND(a.parse::<usize>().unwrap() as _);
            let mut pid = 0;
            GetWindowThreadProcessId(window, Some(&mut pid));
            if pid != b.parse::<u32>().unwrap() {
                println!("stale {a}");
                continue;
            }
            let mut r = RECT::default();
            GetClientRect(window, &mut r).unwrap();
            println!(
                "{a} {}x{} minimized={}",
                r.right,
                r.bottom,
                IsIconic(window).as_bool()
            );
            if r.right < 400 || r.bottom < 360 || r.right > 5400 || r.bottom > 3000 {
                continue;
            }
            let dc = GetDC(None);
            let mem = CreateCompatibleDC(Some(dc));
            let bmp = CreateCompatibleBitmap(dc, r.right, r.bottom);
            let old = SelectObject(mem, bmp.into());
            let ok = PrintWindow(window, mem, 3) != 0;
            if ok {
                let img = read_surface(
                    mem,
                    RECT {
                        left: r.right * 42 / 100,
                        top: r.bottom / 9,
                        right: r.right - 12,
                        bottom: r.bottom * 76 / 100,
                    },
                )
                .unwrap();
                let stats = signatures(&img);
                println!(
                    "nonflat rows {}",
                    stats
                        .iter()
                        .filter(|row| diff(row, &[row[0]; N]) > 1)
                        .count()
                );
                check_sample(a, img);
            }
            SelectObject(mem, old);
            let _ = DeleteObject(bmp.into());
            let _ = DeleteDC(mem);
            ReleaseDC(None, dc);
        }
    }
}
