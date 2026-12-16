//! Vertical screenshot composition. All offsets are source pixels.
mod guides;
use crate::{Result, Win32Error, dib};
pub use guides::LineGuides;
use image::{Rgba, RgbaImage, imageops};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Smart,
    Fit,
    Original,
}
pub struct Output {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub joins: usize,
    pub pages: usize,
    pub note: &'static str,
}
impl Output {
    pub fn crop_rows(&self, top: u32, bottom: u32) -> Result<Self> {
        self.crop_rect(0, top, self.width, bottom)
    }
    pub fn crop_rect(&self, left: u32, top: u32, right: u32, bottom: u32) -> Result<Self> {
        if left >= right || top >= bottom || bottom > self.height || right > self.width {
            return Err(Win32Error::Image("裁剪范围无效".into()));
        }
        let rgba = image::load_from_memory_with_format(&self.png, image::ImageFormat::Png)
            .map_err(|e| Win32Error::Image(e.to_string()))?
            .into_rgba8();
        if rgba.dimensions() != (self.width, self.height) {
            return Err(Win32Error::Image("长图尺寸异常".into()));
        }
        let (width, height) = (right - left, bottom - top);
        let crop = imageops::crop_imm(&rgba, left, top, width, height).to_image();
        Ok(Self {
            png: dib::encode_rgba_to_png(&crop, width, height)?,
            height,
            width,
            pages: self.pages,
            joins: self.joins,
            note: "已裁剪",
        })
    }
}
const MAX_PIXELS: u64 = 32 * 1024 * 1024;

fn check(w: u32, h: u32) -> Result<()> {
    if w == 0 || h == 0 || w > 16384 || h > 65535 || w as u64 * h as u64 > MAX_PIXELS {
        return Err(Win32Error::Image(format!(
            "图片尺寸超限 {w} × {h}，请缩小选区或分段拼接"
        )));
    }
    Ok(())
}

fn finish(img: RgbaImage, joins: usize, pages: usize, note: &'static str) -> Result<Output> {
    let (width, height) = img.dimensions();
    let png = dib::encode_rgba_to_png(&img, width, height)?;
    Ok(Output {
        png,
        width,
        height,
        joins,
        pages,
        note,
    })
}

// A row signature samples the middle 90%, rejecting flat areas as evidence.
// Keep colour channels separate to distinguish text on similarly bright backgrounds.
const N: usize = 48;
type Row = [[u8; 3]; N];
fn signatures(img: &RgbaImage) -> Vec<Row> {
    let w = img.width() as usize;
    let xs: [usize; N] = std::array::from_fn(|i| (w * (5 * N + 90 * i) / (100 * N)).min(w - 1) * 4);
    img.as_raw()
        .chunks_exact(w * 4)
        .map(|r| {
            std::array::from_fn(|i| {
                let x = xs[i];
                [r[x], r[x + 1], r[x + 2]]
            })
        })
        .collect()
}
fn diff(a: &Row, b: &Row) -> usize {
    a.iter()
        .zip(b)
        .filter(|(a, b)| (0..3).any(|c| a[c].abs_diff(b[c]) > 13))
        .count()
}
#[derive(Debug, PartialEq)]
enum Match {
    Same,
    Seam { shift: usize, cut: usize },
    Uncertain,
}

fn find(a: &[Row], b: &[Row]) -> Match {
    let h = a.len().min(b.len());
    if h < 24 {
        return Match::Uncertain;
    }
    let changed: Vec<_> = (0..h).map(|i| diff(&a[i], &b[i]) >= 2).collect();
    if a.len() == b.len() && changed.iter().filter(|&&v| v).count() <= h / 200 {
        return Match::Same;
    }
    // Ignore sticky bars when scoring, but keep them in the first/last frame.
    let (start, end) = if a.len() == b.len() {
        (
            changed.iter().position(|v| *v).unwrap_or(0),
            changed.iter().rposition(|v| *v).map_or(h, |i| i + 1),
        )
    } else {
        (0, a.len())
    };
    let min_overlap = (h / 8).clamp(22, 96);
    if end <= start + min_overlap {
        return Match::Uncertain;
    }
    let mut best = (0usize, 0, 0);
    let mut second = 0;
    let mut exact_matches = 0;
    let first = 1.max(a.len().saturating_sub(b.len()));
    for shift in first..=end - start - min_overlap {
        let stop = (end - shift).min(b.len());
        let mut good = 0usize;
        let mut bad = 0;
        let mut evidence = 0;
        let stride = ((stop - start) / 96).max(1);
        for i in (start..stop).step_by(stride) {
            let d = diff(&a[i + shift], &b[i]);
            if d <= 1 {
                good += 1;
                if changed.get(i).copied().unwrap_or(false)
                    && diff(&a[i + shift], &a[i + shift - 1]) >= 1
                {
                    evidence += 1;
                }
            } else if d > 3 {
                bad += 1;
            }
            if bad > 20 {
                break;
            }
        }
        if good < 15 || bad * 6 > good || evidence < 5 {
            continue;
        }
        // Identically repeating rows can yield plausible offsets one or more
        // periods apart. Avoid silently selecting the wrong page length.
        if bad == 0
            && evidence >= 10
            && good >= 24
            && good == (stop - start).div_ceil(stride)
            && (start..stop).all(|y| diff(&a[y + shift], &b[y]) <= 1)
        {
            exact_matches += 1;
            if exact_matches > 1 {
                return Match::Uncertain;
            }
        }
        let tested = (stop - start).div_ceil(stride);
        let score = (evidence * 8 + good).saturating_sub(bad * 12) * 100 / tested
            + if good == tested { 350 } else { 0 };
        if score > best.0 {
            second = best.0;
            best = (score, shift, stop);
        } else {
            second = second.max(score);
        }
    }
    let (score, shift, stop) = best;
    if score == 0 || second * 100 >= score * 94 {
        return Match::Uncertain;
    }
    let mismatches = (start..stop)
        .filter(|&y| diff(&a[y + shift], &b[y]) > 3)
        .count();
    if mismatches * 9 > stop - start {
        return Match::Uncertain;
    }
    let center = (start + stop) / 2;
    // A seam should sit in matching pixels, away from sticky headers and footers.
    let cut = (start + 2..stop - 2)
        .min_by_key(|&i| {
            let errors: usize = (i - 2..=i + 2).map(|y| diff(&a[y + shift], &b[y])).sum();
            errors * h + i.abs_diff(center)
        })
        .unwrap_or(center);
    if diff(&a[cut + shift], &b[cut]) > 2 {
        return Match::Uncertain;
    }
    Match::Seam { shift, cut }
}

struct Strip {
    data: Vec<u8>,
    width: u32,
    prev: Vec<Row>,
    pointer_row: Option<usize>,
    joins: usize,
    pages: usize,
}
impl Strip {
    fn new(frame: RgbaImage) -> Self {
        Self {
            width: frame.width(),
            prev: signatures(&frame),
            pointer_row: None,
            data: frame.into_raw(),
            joins: 0,
            pages: 1,
        }
    }
    fn height(&self) -> usize {
        self.data.len() / (4 * self.width as usize)
    }
    // A hover button may appear anywhere along the hovered text line.
    // Move a seam only across a small isolated difference surrounded by
    // identical rows. Always use real scanlines, never fill or erase pixels.
    fn avoid_hover(&self, frame: &RgbaImage, shift: usize, cut: usize, row: usize) -> usize {
        let h = frame.height() as usize;
        let w = self.width as usize;
        if shift < 36
            || shift >= h
            || self.prev.len() != h
            || frame.width() != self.width
            || row >= h
        {
            return cut;
        }
        let overlap = h - shift;
        let base = self.height() - overlap;
        let mut low = 0;
        let mut high = overlap;
        let radius = (shift / 2).min(116);
        let stride = w * 4;
        for previous in [false, true] {
            let offset = if previous { shift } else { 0 };
            let start = row.saturating_sub(radius + offset);
            let end = (row + radius + 1).saturating_sub(offset).min(overlap);
            if end <= start + 10 {
                continue;
            }
            let mut first = end;
            let mut last = 0;
            for y in start..end {
                let old = &self.data[(base + y) * stride..(base + y + 1) * stride];
                let new = &frame.as_raw()[y * stride..(y + 1) * stride];
                if old == new {
                    continue;
                }
                let mut x0 = w;
                for (x, (a, b)) in old.chunks_exact(4).zip(new.chunks_exact(4)).enumerate() {
                    if (0..3).any(|k| a[k].abs_diff(b[k]) > 13) {
                        x0 = x0.min(x);
                        if x - x0 > 128.min(w / 3) {
                            return cut;
                        }
                    }
                }
                if x0 < w {
                    first = first.min(y);
                    last = y;
                }
            }
            if first >= last || first < start + 5 || last + 5 >= end || last - first > 88 {
                continue;
            }
            if previous {
                high = high.min(first - 3);
            } else {
                low = low.max(last + 3);
            }
        }
        if low <= high {
            cut.clamp(low, high)
        } else {
            cut
        }
    }
    fn append(
        &mut self,
        frame: &RgbaImage,
        smart: bool,
        strict: bool,
        gap: usize,
    ) -> Result<Match> {
        let sig = signatures(frame);
        let mut found = if smart && sig.len() <= 8192 && self.prev.len() <= 8192 {
            find(&self.prev, &sig)
        } else {
            Match::Uncertain
        };
        if !strict && matches!(found, Match::Same) && !self.data.ends_with(frame.as_raw()) {
            return self.append(frame, false, false, gap);
        }
        if strict && !matches!(found, Match::Seam { .. }) {
            return Ok(found);
        }
        if strict && let (Some(row), Match::Seam { shift, cut }) = (self.pointer_row, &mut found) {
            *cut = self.avoid_hover(frame, *shift, *cut, row);
        }
        let (trim, skip, pad) = match found {
            Match::Same if smart => {
                self.pages += 1;
                self.joins += 1;
                return Ok(found);
            }
            Match::Seam { shift, cut } => (self.prev.len() - shift - cut, cut, 0),
            _ => (0, 0, gap),
        };
        let keep = self.height() - trim;
        check(self.width, (keep + pad + sig.len() - skip) as u32)?;
        let stride = self.width as usize * 4;
        self.data.truncate(keep * stride);
        self.data.resize((keep + pad) * stride, 255);
        self.data
            .extend_from_slice(&frame.as_raw()[skip * stride..]);
        self.prev = sig;
        self.joins += usize::from(matches!(found, Match::Seam { .. }));
        self.pages += 1;
        Ok(found)
    }
    fn finish(self, note: &'static str) -> Result<Output> {
        let h = self.height() as u32;
        let frame = RgbaImage::from_raw(self.width, h, self.data)
            .ok_or_else(|| Win32Error::Image("长图数据无效".into()))?;
        finish(frame, self.joins, self.pages, note)
    }
}

pub fn compose(pngs: &[&[u8]], mode: Mode, gap: bool) -> Result<Output> {
    let mut width = 0;
    for png in pngs {
        let (w, h) = dib::read_png_dimensions(png)?;
        check(w, h)?;
        width = width.max(w);
    }
    let mut strip: Option<Strip> = None;
    let mut prev_w = 0;
    for png in pngs {
        let (w, h) = dib::read_png_dimensions(png)?;
        let target_h = if mode == Mode::Original {
            h
        } else {
            ((width as u64 * h as u64 + w as u64 / 2) / w as u64).max(1) as u32
        };
        check(width, target_h)?;
        let src = image::load_from_memory_with_format(png, image::ImageFormat::Png)
            .map_err(|e| Win32Error::Image(e.to_string()))?
            .into_rgba8();
        let frame = if width == w {
            src
        } else if mode == Mode::Original {
            let mut base = RgbaImage::from_pixel(width, h, Rgba([255, 255, 255, 255]));
            imageops::replace(&mut base, &src, ((width - w) / 2) as i64, 0);
            base
        } else {
            imageops::resize(&src, width, target_h, imageops::FilterType::CatmullRom)
        };
        if let Some(out) = strip.as_mut() {
            out.append(
                &frame,
                mode == Mode::Smart && prev_w == w,
                false,
                if gap { 12 } else { 0 },
            )?;
        } else {
            strip = Some(Strip::new(frame));
        }
        prev_w = w;
    }
    strip
        .ok_or_else(|| Win32Error::InvalidArg("请选择图片".into()))?
        .finish("")
}

mod capture;
pub use capture::capture_scroll;

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn scene(w: u32, h: u32) -> RgbaImage {
        RgbaImage::from_fn(w, h, |x, y| {
            let v = (x + 12345 * y).wrapping_mul(0x730b07bd);
            Rgba([(v >> 16) as u8, (v >> 8) as u8, v as u8, 255])
        })
    }
    fn png(img: &RgbaImage) -> Vec<u8> {
        dib::encode_rgba_to_png(img, img.width(), img.height()).unwrap()
    }
    #[test]
    fn localized_hover_does_not_survive_a_clean_overlap() {
        let img = scene(640, 650);
        let first = imageops::crop_imm(&img, 0, 0, 640, 450).to_image();
        let mut next = imageops::crop_imm(&img, 0, 200, 640, 450).to_image();
        for y in 172..192 {
            for x in 615..640 {
                next.put_pixel(x, y, Rgba([240, 240, 240, 255]));
            }
        }
        let mut strip = Strip::new(first);
        strip.pointer_row = Some(185);
        assert!(matches!(
            strip.append(&next, true, true, 0).unwrap(),
            Match::Seam { shift: 200, .. }
        ));
        assert!(strip.data == *img.as_raw());
    }
    #[test]
    fn overlapping_screens_remove_only_common_pixels() {
        let img = scene(130, 800);
        let part = |y| png(&imageops::crop_imm(&img, 0, y, 130, 350).to_image());
        let a = part(0);
        let b = part(220);
        let c = part(450);
        let out = compose(&[&a, &b, &b, &c], Mode::Smart, false).unwrap();
        assert_eq!(out.joins, 3);
        let crop = out.crop_rows(175, 377).unwrap();
        assert_eq!(crop.height, 202);
        assert_eq!(
            dib::decode_png_to_rgba(&crop.png).unwrap().0,
            *imageops::crop_imm(&img, 0, 175, 130, 202)
                .to_image()
                .as_raw()
        );
        assert!(out.crop_rows(300, 250).is_err());
        let part = out.crop_rect(13, 91, 115, 760).unwrap();
        assert_eq!((part.width, part.height), (102, 669));
        assert!(
            dib::decode_png_to_rgba(&part.png).unwrap().0
                == *imageops::crop_imm(&img, 13, 91, 102, 669)
                    .to_image()
                    .as_raw()
        );
        assert!(out.crop_rect(0, 10, 131, 400).is_err());
        assert_eq!(dib::decode_png_to_rgba(&out.png).unwrap().0, *img.as_raw());
    }
    #[test]
    fn repeated_and_unrelated_frames_do_not_get_cropped() {
        let a = RgbaImage::from_pixel(122, 130, Rgba([255, 255, 255, 255]));
        let b = scene(122, 127);
        let out = compose(&[&png(&a), &png(&b)], Mode::Smart, false).unwrap();
        assert_eq!((out.height, out.joins), (257, 0));
        let mut b = a.clone();
        b.put_pixel(0, 0, Rgba([0, 0, 0, 255]));
        assert_eq!(
            compose(&[&png(&a), &png(&b)], Mode::Smart, false)
                .unwrap()
                .height,
            260
        );
    }
    #[test]
    fn sparse_text_and_fixed_controls_have_a_unique_offset() {
        let doc = RgbaImage::from_fn(800, 1600, |x, y| {
            let line = y / 27;
            let ink = x > 32
                && x < (200 + (line * 223) % 550)
                && y % 27 < 15
                && x % 13 < 10
                && ((x / 3 + y * 5 + line * 7).wrapping_mul(0x7b769b5d) >> 30) > 1;
            if ink {
                Rgba([30, 40, 50, 255])
            } else {
                Rgba([252, 252, 252, 255])
            }
        });
        let render = |at| {
            let mut frame = RgbaImage::from_pixel(800, 740, Rgba([51, 51, 51, 255]));
            imageops::replace(
                &mut frame,
                &imageops::crop_imm(&doc, 0, at, 800, 640).to_image(),
                0,
                60,
            );
            frame
        };
        let mut strip = Strip::new(render(0));
        for y in [225, 443, 671, 892, 960] {
            assert!(
                matches!(
                    strip.append(&render(y), true, true, 0).unwrap(),
                    Match::Seam { .. }
                ),
                "y={y}"
            );
        }
        let mut expected = RgbaImage::from_pixel(800, 1700, Rgba([51, 51, 51, 255]));
        imageops::replace(&mut expected, &doc, 0, 60);
        assert!(strip.data == *expected.as_raw());
    }
    #[test]
    fn periodic_rows_do_not_produce_a_false_seam() {
        let frame = |i: u32| {
            RgbaImage::from_fn(160, 360, |_, y| {
                let g = (((y + i) % 24) * 69) as u8;
                Rgba([g, g, g, 255])
            })
        };
        assert_eq!(
            find(&signatures(&frame(0)), &signatures(&frame(13))),
            Match::Uncertain
        );
    }
    #[test]
    fn different_widths_respect_fit_and_original_modes() {
        let a = png(&scene(200, 100));
        let b = png(&scene(100, 125));
        let fit = compose(&[&a, &b], Mode::Smart, false).unwrap();
        assert_eq!((fit.width, fit.height), (200, 350));
        let original = compose(&[&a, &b], Mode::Original, true).unwrap();
        assert_eq!((original.width, original.height), (200, 237));
        assert!(check(8192, 8192).is_err());
    }
}
