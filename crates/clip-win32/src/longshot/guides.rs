//! Line boundaries in source coordinates, shared by capture and the crop editor.
use image::RgbaImage;

#[derive(Default)]
pub struct LineGuides {
    // Half-open ranges of contiguous ink. Stored once, queried during drags.
    lines: Vec<(usize, usize)>,
    height: usize,
}
fn edge(a: &[u8], b: &[u8]) -> bool {
    a[0].abs_diff(b[0]) >= 32 || a[1].abs_diff(b[1]) >= 32 || a[2].abs_diff(b[2]) >= 32
}
impl LineGuides {
    pub fn from_image(img: &RgbaImage) -> Self {
        Self::region(img, 0, img.width(), 0, img.height())
    }
    pub(super) fn region(img: &RgbaImage, l: u32, r: u32, t: u32, b: u32) -> Self {
        let (l, r, t, b) = (l as usize, r as usize, t as usize, b as usize);
        let mut lines = Vec::<(usize, usize)>::new();
        let w = img.width() as usize;
        for y in t..b {
            let row = &img.as_raw()[(y * w + l) * 4..(y * w + r) * 4];
            let mut count = 0;
            for i in (4..row.len()).step_by(4) {
                if edge(&row[i..], &row[i - 4..]) {
                    count += 1;
                    if count >= 4 {
                        break;
                    }
                }
            }
            if count >= 4 {
                if let Some(last) = lines.last_mut()
                    && y - t <= last.1 + 1
                {
                    last.1 = y - t + 1;
                } else {
                    lines.push((y - t, y - t + 1));
                }
            }
        }
        Self {
            lines,
            height: b - t,
        }
    }
    // Only expand. Large uninterrupted bands (photos, tables) stay exact.
    pub fn snap(&self, top: usize, bottom: usize) -> (usize, usize) {
        let mut result = (top, bottom);
        for (v, upper) in [(top, true), (bottom, false)] {
            let i = self.lines.partition_point(|&(_, b)| b < v);
            if let Some(&(a, b)) = self.lines.get(i)
                && a <= v
                && b - a <= 64
            {
                if upper {
                    let prev = if i == 0 { 0 } else { self.lines[i - 1].1 };
                    result.0 = a - ((a - prev) / 2).min(4);
                } else {
                    let next = self.lines.get(i + 1).map_or(self.height, |p| p.0);
                    result.1 = b + ((next - b) / 2).min(4);
                }
            }
        }
        result
    }
    pub fn line_at(&self, y: usize) -> Option<(usize, usize)> {
        let i = self.lines.partition_point(|&(_, b)| b < y);
        let (a, b) = self
            .lines
            .iter()
            .skip(i.saturating_sub(1))
            .take(2)
            .copied()
            .min_by_key(|&(a, b)| a.saturating_sub(y) + y.saturating_sub(b))?;
        if a.saturating_sub(y) + y.saturating_sub(b) > 10 || b - a > 90 {
            return None;
        }
        Some(self.snap(a, b))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_themes_and_dense_photos() {
        for bg in [16, 247] {
            let mut img = RgbaImage::from_pixel(240, 230, image::Rgba([bg, bg, bg, 255]));
            for y in (14..30).chain(36..54).chain(78..210) {
                for x in (42..200).step_by(7) {
                    img.put_pixel(x, y, image::Rgba([128, 128, 128, 255]));
                }
            }
            let g = LineGuides::from_image(&img);
            assert_eq!(g.snap(22, 44), (10, 58));
            assert_eq!(g.line_at(31), Some((10, 33)));
            assert_eq!(g.snap(0, 230), (0, 230));
            assert_eq!(g.snap(100, 140), (100, 140));
            assert_eq!(g.snap(5, 65), (5, 65));
        }
    }
}
