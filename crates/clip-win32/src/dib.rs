use crate::error::{Result, Win32Error};
use std::ffi::c_void;
use std::io::Cursor;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::OnceLock;

const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;

/// Whether a file path looks like a common raster image file we can preview.
pub fn is_supported_image_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "bmp" | "gif" | "tif" | "tiff" | "webp" | "ico"
    )
}

/// Whether a file path is a static raster image safe to decode into clipboard PNG + CF_DIB
/// without losing animation (e.g. excludes `.gif`).
pub fn is_static_image_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "bmp" | "tif" | "tiff"
    )
}

/// Inspect PNG dimensions cleanly without decoding the full pixel buffer.
pub fn read_png_dimensions(png_bytes: &[u8]) -> Result<(u32, u32)> {
    if png_bytes.len() >= 24
        && &png_bytes[0..8] == b"\x89PNG\r\n\x1a\n"
        && &png_bytes[12..16] == b"IHDR"
    {
        let width = u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
        let height = u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]);
        if width > 0 && height > 0 {
            return Ok((width, height));
        }
    }

    let decoder = png::Decoder::new(Cursor::new(png_bytes));
    let reader = decoder
        .read_info()
        .map_err(|e| Win32Error::Image(format!("invalid PNG header: {e}")))?;
    let info = reader.info();
    Ok((info.width, info.height))
}

/// Convert Windows `CF_DIB` / `CF_DIBV5` raw memory bytes into lossless PNG bytes.
///
/// Optimized hot paths:
/// - 64-bit SWAR alpha presence scan: when a 32-bit `BI_RGB` GDI screenshot has all-zero
///   alpha bytes (the common Windows screenshot case), encodes directly to compact 24-bit RGB
///   PNG (25% less memory & deflate input) in a single pass with zero alpha fixup pass!
/// - 64-bit SWAR BGRA->RGBA channel swizzle when alpha is present.
/// - `png::Compression::Fastest` (`fdeflate` SIMD) + `Filter::NoFilter` for multi-GB/s encoding.
pub fn dib_to_png(dib: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    if dib.len() < 40 {
        return Err(Win32Error::Image("DIB shorter than BITMAPINFOHEADER (40B)".into()));
    }

    let header_size = u32::from_le_bytes(dib[0..4].try_into().unwrap()) as usize;
    if header_size < 40 || dib.len() < header_size {
        return Err(Win32Error::Image(format!(
            "invalid DIB header size {header_size} (buf={})",
            dib.len()
        )));
    }

    let width_i32 = i32::from_le_bytes(dib[4..8].try_into().unwrap());
    let height_i32 = i32::from_le_bytes(dib[8..12].try_into().unwrap());
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().unwrap());
    let compression = u32::from_le_bytes(dib[16..20].try_into().unwrap());
    let clr_used = u32::from_le_bytes(dib[32..36].try_into().unwrap()) as usize;

    if width_i32 <= 0 || height_i32 == 0 {
        return Err(Win32Error::Image(format!(
            "invalid DIB dimensions {width_i32}x{height_i32}"
        )));
    }
    let width = width_i32 as u32;
    let top_down = height_i32 < 0;
    let height = height_i32.unsigned_abs();

    if width > 16384 || height > 16384 {
        return Err(Win32Error::Image(format!(
            "DIB dimensions {width}x{height} exceed 16384px safety cap"
        )));
    }

    let mut r_mask: u32 = 0x00FF_0000;
    let mut g_mask: u32 = 0x0000_FF00;
    let mut b_mask: u32 = 0x0000_00FF;
    let mut a_mask: u32 = 0xFF00_0000;

    let extra_masks = if header_size == 40 && compression == BI_BITFIELDS {
        if dib.len() < 52 {
            return Err(Win32Error::Image("truncated BI_BITFIELDS masks".into()));
        }
        r_mask = u32::from_le_bytes(dib[40..44].try_into().unwrap());
        g_mask = u32::from_le_bytes(dib[44..48].try_into().unwrap());
        b_mask = u32::from_le_bytes(dib[48..52].try_into().unwrap());
        a_mask = !(r_mask | g_mask | b_mask);
        12usize
    } else if header_size >= 56 && (compression == BI_BITFIELDS || header_size >= 108) {
        r_mask = u32::from_le_bytes(dib[40..44].try_into().unwrap());
        g_mask = u32::from_le_bytes(dib[44..48].try_into().unwrap());
        b_mask = u32::from_le_bytes(dib[48..52].try_into().unwrap());
        a_mask = u32::from_le_bytes(dib[52..56].try_into().unwrap());
        0usize
    } else {
        0usize
    };

    let palette_bytes = if bit_count <= 8 {
        let colors = if clr_used == 0 {
            1usize << bit_count
        } else {
            clr_used
        };
        colors * 4
    } else {
        clr_used * 4
    };

    let pixel_offset = header_size + extra_masks + palette_bytes;
    let stride = (((width as usize) * (bit_count as usize) + 31) / 32) * 4;
    let required = pixel_offset + stride * (height as usize);
    if dib.len() < required {
        return Err(Win32Error::Image(format!(
            "truncated DIB pixels: have {}, need {}",
            dib.len(),
            required
        )));
    }

    let pixels = &dib[pixel_offset..required];
    let w = width as usize;
    let h = height as usize;

    match (bit_count, compression) {
        (24, BI_RGB) => {
            let mut rgb = vec![0u8; w * h * 3];
            for y in 0..h {
                let src_y = if top_down { y } else { h - 1 - y };
                let src_row = &pixels[src_y * stride..src_y * stride + w * 3];
                let dst_row = &mut rgb[y * w * 3..(y + 1) * w * 3];
                for (s, d) in src_row.chunks_exact(3).zip(dst_row.chunks_exact_mut(3)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                }
            }
            let png_bytes = encode_rgb_to_png(&rgb, width, height)?;
            Ok((png_bytes, width, height))
        }
        (32, BI_RGB) => {
            // Fast 64-bit SWAR scan to check whether alpha channel carries any non-zero or non-255 data.
            let (any_non_zero, any_non_255) = scan_alpha_32bpp_swar(pixels);
            if !any_non_zero || !any_non_255 {
                // Opaque image (either all-0 GDI screenshot or all-255 opaque) -> compact 24-bit RGB fast path!
                let mut rgb = vec![0u8; w * h * 3];
                for y in 0..h {
                    let src_y = if top_down { y } else { h - 1 - y };
                    let src_row = &pixels[src_y * stride..src_y * stride + w * 4];
                    let dst_row = &mut rgb[y * w * 3..(y + 1) * w * 3];
                    for (s, d) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(3)) {
                        d[0] = s[2];
                        d[1] = s[1];
                        d[2] = s[0];
                    }
                }
                let png_bytes = encode_rgb_to_png(&rgb, width, height)?;
                return Ok((png_bytes, width, height));
            }

            // True alpha-blended 32bpp image -> 64-bit SWAR BGRA -> RGBA channel swizzle!
            let mut rgba = vec![0u8; w * h * 4];
            for y in 0..h {
                let src_y = if top_down { y } else { h - 1 - y };
                let src_row = &pixels[src_y * stride..src_y * stride + w * 4];
                let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
                swizzle_bgra_to_rgba_swar(src_row, dst_row);
            }
            let png_bytes = encode_rgba_to_png(&rgba, width, height)?;
            Ok((png_bytes, width, height))
        }
        (32, BI_BITFIELDS) => {
            let r_shift = r_mask.trailing_zeros();
            let g_shift = g_mask.trailing_zeros();
            let b_shift = b_mask.trailing_zeros();
            let a_shift = a_mask.trailing_zeros();
            let has_alpha_mask = a_mask != 0;
            let mut any_non_zero_alpha = false;
            let mut rgba = vec![0u8; w * h * 4];

            for y in 0..h {
                let src_y = if top_down { y } else { h - 1 - y };
                let src_row = &pixels[src_y * stride..src_y * stride + w * 4];
                let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
                for (s_px, d_px) in src_row.chunks_exact(4).zip(dst_row.chunks_exact_mut(4)) {
                    let v = u32::from_le_bytes([s_px[0], s_px[1], s_px[2], s_px[3]]);
                    d_px[0] = ((v & r_mask) >> r_shift) as u8;
                    d_px[1] = ((v & g_mask) >> g_shift) as u8;
                    d_px[2] = ((v & b_mask) >> b_shift) as u8;
                    let a = if has_alpha_mask {
                        ((v & a_mask) >> a_shift) as u8
                    } else {
                        255
                    };
                    d_px[3] = a;
                    any_non_zero_alpha |= a != 0;
                }
            }
            if has_alpha_mask && !any_non_zero_alpha {
                for px in rgba.chunks_exact_mut(4) {
                    px[3] = 255;
                }
            }
            let png_bytes = encode_rgba_to_png(&rgba, width, height)?;
            Ok((png_bytes, width, height))
        }
        _ => Err(Win32Error::Image(format!(
            "unsupported DIB format: bpp={bit_count}, compression={compression}"
        ))),
    }
}

/// 64-bit SWAR scan over 32-bit BGRA bytes returning `(any_non_zero_alpha, any_non_255_alpha)`.
#[inline]
fn scan_alpha_32bpp_swar(bytes: &[u8]) -> (bool, bool) {
    const ALPHA_MASK_U64: u64 = 0xFF00_0000_FF00_0000;
    let mut or_acc = 0u64;
    let mut and_acc = ALPHA_MASK_U64;

    let mut chunks = bytes.chunks_exact(8);
    for c in chunks.by_ref() {
        let w = u64::from_le_bytes(c.try_into().unwrap());
        or_acc |= w & ALPHA_MASK_U64;
        and_acc &= w & ALPHA_MASK_U64;
    }
    let rem = chunks.remainder();
    let mut rem_non_zero = false;
    let mut rem_non_255 = false;
    for px in rem.chunks_exact(4) {
        rem_non_zero |= px[3] != 0;
        rem_non_255 |= px[3] != 255;
    }
    (
        or_acc != 0 || rem_non_zero,
        and_acc != ALPHA_MASK_U64 || rem_non_255,
    )
}

/// 64-bit SWAR BGRA -> RGBA swizzle (2 pixels per 64-bit ALU operation).
#[inline]
fn swizzle_bgra_to_rgba_swar(src: &[u8], dst: &mut [u8]) {
    let mut s_chunks = src.chunks_exact(8);
    let mut d_chunks = dst.chunks_exact_mut(8);
    for (s, d) in s_chunks.by_ref().zip(d_chunks.by_ref()) {
        let w = u64::from_le_bytes(s.try_into().unwrap());
        let swapped = (w & 0xFF00_FF00_FF00_FF00)
            | ((w & 0x00FF_0000_00FF_0000) >> 16)
            | ((w & 0x0000_00FF_0000_00FF) << 16);
        d.copy_from_slice(&swapped.to_le_bytes());
    }
    for (s, d) in s_chunks
        .remainder()
        .chunks_exact(4)
        .zip(d_chunks.into_remainder().chunks_exact_mut(4))
    {
        d[0] = s[2];
        d[1] = s[1];
        d[2] = s[0];
        d[3] = s[3];
    }
}

/// Encode opaque RGB8 pixels to ultra-fast lossless PNG using SIMD `fdeflate` (`Compression::Fastest`).
pub fn encode_rgb_to_png(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((width as usize * height as usize / 2).min(2 * 1024 * 1024));
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::Filter::Sub);
        let mut writer = encoder
            .write_header()
            .map_err(|e| Win32Error::Image(format!("PNG header write failed: {e}")))?;
        writer
            .write_image_data(rgb)
            .map_err(|e| Win32Error::Image(format!("PNG encode failed: {e}")))?;
    }
    Ok(out)
}

/// Encode RGBA8 pixels to ultra-fast lossless PNG using SIMD `fdeflate` (`Compression::Fastest`).
pub fn encode_rgba_to_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((width as usize * height as usize / 2).min(2 * 1024 * 1024));
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        encoder.set_filter(png::Filter::Sub);
        let mut writer = encoder
            .write_header()
            .map_err(|e| Win32Error::Image(format!("PNG header write failed: {e}")))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| Win32Error::Image(format!("PNG encode failed: {e}")))?;
    }
    Ok(out)
}

/// Decode PNG bytes back to a 32-bit bottom-up `CF_DIB` buffer (for broad Win32 paste compatibility).
pub fn png_to_dib(png_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| Win32Error::Image(format!("PNG decode info failed: {e}")))?;

    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| Win32Error::Image("PNG output buffer size overflow".into()))?;
    let mut raw = vec![0u8; buf_size];
    let info = reader
        .next_frame(&mut raw)
        .map_err(|e| Win32Error::Image(format!("PNG frame decode failed: {e}")))?;
    let bytes = &raw[..info.buffer_size()];
    let w = info.width as usize;
    let h = info.height as usize;

    let stride = w * 4;
    let mut dib = Vec::with_capacity(40 + stride * h);
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(info.width as i32).to_le_bytes());
    dib.extend_from_slice(&(info.height as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&BI_RGB.to_le_bytes());
    dib.extend_from_slice(&((stride * h) as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    dib.resize(40 + stride * h, 0);
    let dst = &mut dib[40..];

    match info.color_type {
        png::ColorType::Rgba => {
            for y in 0..h {
                let src_row = &bytes[y * w * 4..(y + 1) * w * 4];
                let dst_y = h - 1 - y;
                let dst_row = &mut dst[dst_y * stride..(dst_y + 1) * stride];
                swizzle_bgra_to_rgba_swar(src_row, dst_row);
            }
        }
        png::ColorType::Rgb => {
            for y in 0..h {
                let src_row = &bytes[y * w * 3..(y + 1) * w * 3];
                let dst_y = h - 1 - y;
                let dst_row = &mut dst[dst_y * stride..(dst_y + 1) * stride];
                for (s, d) in src_row.chunks_exact(3).zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = s[2];
                    d[1] = s[1];
                    d[2] = s[0];
                    d[3] = 255;
                }
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for y in 0..h {
                let src_row = &bytes[y * w * 2..(y + 1) * w * 2];
                let dst_y = h - 1 - y;
                let dst_row = &mut dst[dst_y * stride..(dst_y + 1) * stride];
                for (s, d) in src_row.chunks_exact(2).zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = s[0];
                    d[1] = s[0];
                    d[2] = s[0];
                    d[3] = s[1];
                }
            }
        }
        png::ColorType::Grayscale => {
            for y in 0..h {
                let src_row = &bytes[y * w..(y + 1) * w];
                let dst_y = h - 1 - y;
                let dst_row = &mut dst[dst_y * stride..(dst_y + 1) * stride];
                for (&g, d) in src_row.iter().zip(dst_row.chunks_exact_mut(4)) {
                    d[0] = g;
                    d[1] = g;
                    d[2] = g;
                    d[3] = 255;
                }
            }
        }
        other => {
            return Err(Win32Error::Image(format!(
                "unexpected decoded PNG color type: {other:?}"
            )));
        }
    }

    Ok(dib)
}

pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32)> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| Win32Error::Image(format!("PNG decode info failed: {e}")))?;
    let buf_size = reader
        .output_buffer_size()
        .ok_or_else(|| Win32Error::Image("PNG output buffer size overflow".into()))?;
    let mut raw = vec![0u8; buf_size];
    let info = reader
        .next_frame(&mut raw)
        .map_err(|e| Win32Error::Image(format!("PNG frame decode failed: {e}")))?;
    let bytes = &raw[..info.buffer_size()];
    let w = info.width;
    let h = info.height;
    let pixels = (w as usize)
        .checked_mul(h as usize)
        .ok_or_else(|| Win32Error::Image("PNG dimension overflow".into()))?;
    let mut rgba = Vec::with_capacity(pixels.saturating_mul(4));
    match info.color_type {
        png::ColorType::Rgba => rgba.extend_from_slice(bytes),
        png::ColorType::Rgb => {
            for px in bytes.chunks_exact(3) {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            for px in bytes.chunks_exact(2) {
                rgba.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
        }
        png::ColorType::Grayscale => {
            for &g in bytes {
                rgba.extend_from_slice(&[g, g, g, 255]);
            }
        }
        other => {
            return Err(Win32Error::Image(format!(
                "unexpected decoded PNG color type: {other:?}"
            )));
        }
    }
    Ok((rgba, w, h))
}

/// Stitch multiple PNG images vertically into one lossless long PNG (on-demand for multi-select merge).
pub fn stitch_pngs_vertical(
    pngs: &[&[u8]],
    gap_px: u32,
    bg_rgba: [u8; 4],
) -> Result<(Vec<u8>, u32, u32)> {
    if pngs.is_empty() {
        return Err(Win32Error::InvalidArg("没有可拼接的图片".into()));
    }
    if pngs.len() == 1 {
        let (w, h) = read_png_dimensions(pngs[0])?;
        return Ok((pngs[0].to_vec(), w, h));
    }

    const MAX_DIM: u32 = 16_384;
    const MAX_OUT_BYTES: u64 = 128 * 1024 * 1024;

    let mut decoded = Vec::with_capacity(pngs.len());
    let mut max_w = 0u32;
    let mut total_h = 0u64;
    for (idx, bytes) in pngs.iter().enumerate() {
        let (rgba, w, h) = decode_png_to_rgba(bytes)?;
        max_w = max_w.max(w);
        total_h += h as u64;
        if idx > 0 {
            total_h += gap_px as u64;
        }
        decoded.push((rgba, w, h));
    }

    if max_w == 0 || total_h == 0 || max_w > MAX_DIM || total_h > 24_000 {
        return Err(Win32Error::Image(format!(
            "拼接后的长图尺寸过大（{max_w}×{total_h}），请减少选中图片数量"
        )));
    }
    let out_h = total_h as u32;
    let out_bytes = (max_w as u64) * (out_h as u64) * 4;
    if out_bytes > MAX_OUT_BYTES {
        return Err(Win32Error::Image(format!(
            "拼接后的长图占用内存超过 128 MB（{max_w}×{out_h}），请减少选中图片数量"
        )));
    }

    let mut canvas = vec![0u8; out_bytes as usize];
    for px in canvas.chunks_exact_mut(4) {
        px.copy_from_slice(&bg_rgba);
    }

    let dst_stride = (max_w as usize) * 4;
    let mut cur_y = 0usize;
    for (rgba, w, h) in decoded {
        let src_stride = (w as usize) * 4;
        let x_off = ((max_w - w) as usize / 2) * 4;
        for row in 0..h as usize {
            let src_start = row * src_stride;
            let dst_start = (cur_y + row) * dst_stride + x_off;
            canvas[dst_start..dst_start + src_stride]
                .copy_from_slice(&rgba[src_start..src_start + src_stride]);
        }
        cur_y += h as usize + gap_px as usize;
    }

    let png = encode_rgba_to_png(&canvas, max_w, out_h)?;
    Ok((png, max_w, out_h))
}

// ---- Windows built-in GDI+ zero-dependency raster image loader (.jpg/.png/.bmp/.gif/.tiff) ----

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: *const c_void,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

#[repr(C)]
struct GpRect {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

#[repr(C)]
struct BitmapData {
    width: u32,
    height: u32,
    stride: i32,
    pixel_format: i32,
    scan0: *mut u8,
    reserved: usize,
}

#[repr(C)]
struct PropertyItemHeader {
    id: u32,
    length: u32,
    type_: u16,
    value: *const u8,
}

const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;
const IMAGE_LOCK_MODE_READ: u32 = 1;
const INTERPOLATION_HIGH_QUALITY_BICUBIC: i32 = 7;
const PROPERTY_TAG_ORIENTATION: u32 = 0x0112;

#[link(name = "gdiplus")]
unsafe extern "system" {
    fn GdiplusStartup(
        token: *mut usize,
        input: *const GdiplusStartupInput,
        output: *mut c_void,
    ) -> i32;
    fn GdipCreateBitmapFromFile(filename: *const u16, bitmap: *mut *mut c_void) -> i32;
    fn GdipCreateBitmapFromScan0(
        width: i32,
        height: i32,
        stride: i32,
        format: i32,
        scan0: *mut u8,
        bitmap: *mut *mut c_void,
    ) -> i32;
    fn GdipGetImageWidth(image: *mut c_void, width: *mut u32) -> i32;
    fn GdipGetImageHeight(image: *mut c_void, height: *mut u32) -> i32;
    fn GdipGetPropertyItemSize(image: *mut c_void, prop_id: u32, size: *mut u32) -> i32;
    fn GdipGetPropertyItem(
        image: *mut c_void,
        prop_id: u32,
        prop_size: u32,
        buffer: *mut c_void,
    ) -> i32;
    fn GdipImageRotateFlip(image: *mut c_void, rf_type: i32) -> i32;
    fn GdipGetImageGraphicsContext(image: *mut c_void, graphics: *mut *mut c_void) -> i32;
    fn GdipSetInterpolationMode(graphics: *mut c_void, mode: i32) -> i32;
    fn GdipDrawImageRectI(
        graphics: *mut c_void,
        image: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> i32;
    fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
    fn GdipBitmapLockBits(
        bitmap: *mut c_void,
        rect: *const GpRect,
        flags: u32,
        format: i32,
        locked_data: *mut BitmapData,
    ) -> i32;
    fn GdipBitmapUnlockBits(bitmap: *mut c_void, locked_data: *mut BitmapData) -> i32;
    fn GdipDisposeImage(image: *mut c_void) -> i32;
}

fn ensure_gdiplus() -> Result<()> {
    static INIT: OnceLock<std::result::Result<usize, i32>> = OnceLock::new();
    let res = INIT.get_or_init(|| {
        let input = GdiplusStartupInput {
            gdiplus_version: 1,
            debug_event_callback: std::ptr::null(),
            suppress_background_thread: 0,
            suppress_external_codecs: 0,
        };
        let mut token = 0usize;
        let status = unsafe { GdiplusStartup(&mut token, &input, std::ptr::null_mut()) };
        if status == 0 { Ok(token) } else { Err(status) }
    });
    match res {
        Ok(_) => Ok(()),
        Err(code) => Err(Win32Error::Image(format!("GdiplusStartup failed ({code})"))),
    }
}

struct GpBitmapGuard(*mut c_void);
impl Drop for GpBitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = GdipDisposeImage(self.0);
            }
        }
    }
}

struct GpGraphicsGuard(*mut c_void);
impl Drop for GpGraphicsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = GdipDeleteGraphics(self.0);
            }
        }
    }
}

fn apply_exif_orientation(bitmap: *mut c_void) {
    let mut size = 0u32;
    let st = unsafe { GdipGetPropertyItemSize(bitmap, PROPERTY_TAG_ORIENTATION, &mut size) };
    if st != 0 || size < std::mem::size_of::<PropertyItemHeader>() as u32 || size > 1024 {
        return;
    }
    let mut buf = vec![0u8; size as usize];
    let st = unsafe {
        GdipGetPropertyItem(
            bitmap,
            PROPERTY_TAG_ORIENTATION,
            size,
            buf.as_mut_ptr() as *mut c_void,
        )
    };
    if st != 0 {
        return;
    }
    let hdr = unsafe { &*(buf.as_ptr() as *const PropertyItemHeader) };
    if hdr.length < 2 || hdr.value.is_null() {
        return;
    }
    let orient = unsafe { u16::from_le_bytes([*hdr.value, *hdr.value.add(1)]) };
    // GDI+ RotateFlipType values for EXIF Orientation 2..=8
    let rf = match orient {
        2 => 4, // RotateNoneFlipX
        3 => 2, // Rotate180FlipNone
        4 => 6, // RotateNoneFlipY
        5 => 5, // Rotate90FlipX
        6 => 1, // Rotate90FlipNone
        7 => 7, // Rotate270FlipX
        8 => 3, // Rotate270FlipNone
        _ => return,
    };
    unsafe {
        let _ = GdipImageRotateFlip(bitmap, rf);
    }
}

/// Load a raster image file (`.jpg`, `.jpeg`, `.png`, `.bmp`, `.gif`, `.tiff`) via built-in
/// Windows GDI+ and encode it as PNG.
///
/// Returns `(png_bytes, original_width, original_height)`. When `max_edge` is `Some(cap)`,
/// images larger than `cap` pixels on either edge are smoothly downscaled for memory-efficient
/// thumbnails while still reporting the true original pixel dimensions.
pub fn load_image_file_as_png(path: &Path, max_edge: Option<u32>) -> Result<(Vec<u8>, u32, u32)> {
    const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
    let meta = std::fs::metadata(path)
        .map_err(|e| Win32Error::Image(format!("无法读取图片文件: {e}")))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(Win32Error::Image("图片文件为空或不存在".into()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(Win32Error::Image(format!(
            "图片文件过大（{} MB）",
            meta.len() / (1024 * 1024)
        )));
    }

    // Fast path for full-res PNG files: return original lossless PNG directly.
    if max_edge.is_none()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
    {
        let raw = std::fs::read(path)
            .map_err(|e| Win32Error::Image(format!("读取 PNG 失败: {e}")))?;
        if let Ok((w, h)) = read_png_dimensions(&raw) {
            return Ok((raw, w, h));
        }
    }

    ensure_gdiplus()?;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut raw_bmp: *mut c_void = std::ptr::null_mut();
    let st = unsafe { GdipCreateBitmapFromFile(wide.as_ptr(), &mut raw_bmp) };
    if st != 0 || raw_bmp.is_null() {
        return Err(Win32Error::Image(format!("GDI+ 打开图片失败 (code={st})")));
    }
    let src_guard = GpBitmapGuard(raw_bmp);
    apply_exif_orientation(src_guard.0);

    let mut orig_w = 0u32;
    let mut orig_h = 0u32;
    unsafe {
        let sw = GdipGetImageWidth(src_guard.0, &mut orig_w);
        let sh = GdipGetImageHeight(src_guard.0, &mut orig_h);
        if sw != 0 || sh != 0 || orig_w == 0 || orig_h == 0 {
            return Err(Win32Error::Image("无法获取图片尺寸".into()));
        }
    }
    if orig_w > 16_384 || orig_h > 16_384 {
        return Err(Win32Error::Image(format!(
            "图片尺寸 {orig_w}×{orig_h} 超出安全上限"
        )));
    }

    let (dst_w, dst_h) = match max_edge {
        Some(cap) if cap > 0 && orig_w.max(orig_h) > cap => {
            if orig_w >= orig_h {
                let h = ((orig_h as u64 * cap as u64 + orig_w as u64 / 2) / orig_w as u64)
                    .max(1) as u32;
                (cap, h)
            } else {
                let w = ((orig_w as u64 * cap as u64 + orig_h as u64 / 2) / orig_h as u64)
                    .max(1) as u32;
                (w, cap)
            }
        }
        _ => (orig_w, orig_h),
    };

    let mut scaled_guard: Option<GpBitmapGuard> = None;
    let lock_bmp = if dst_w != orig_w || dst_h != orig_h {
        let mut dst_bmp: *mut c_void = std::ptr::null_mut();
        let st = unsafe {
            GdipCreateBitmapFromScan0(
                dst_w as i32,
                dst_h as i32,
                0,
                PIXEL_FORMAT_32BPP_ARGB,
                std::ptr::null_mut(),
                &mut dst_bmp,
            )
        };
        if st != 0 || dst_bmp.is_null() {
            return Err(Win32Error::Image(format!("创建缩略图失败 (code={st})")));
        }
        let guard = GpBitmapGuard(dst_bmp);
        let mut gfx: *mut c_void = std::ptr::null_mut();
        let sg = unsafe { GdipGetImageGraphicsContext(guard.0, &mut gfx) };
        if sg != 0 || gfx.is_null() {
            return Err(Win32Error::Image(format!("创建绘制上下文失败 (code={sg})")));
        }
        let gfx_guard = GpGraphicsGuard(gfx);
        unsafe {
            let _ = GdipSetInterpolationMode(gfx_guard.0, INTERPOLATION_HIGH_QUALITY_BICUBIC);
            let sd = GdipDrawImageRectI(gfx_guard.0, src_guard.0, 0, 0, dst_w as i32, dst_h as i32);
            if sd != 0 {
                return Err(Win32Error::Image(format!("缩放图片失败 (code={sd})")));
            }
        }
        drop(gfx_guard);
        let ptr = guard.0;
        scaled_guard = Some(guard);
        ptr
    } else {
        src_guard.0
    };

    let rect = GpRect {
        x: 0,
        y: 0,
        width: dst_w as i32,
        height: dst_h as i32,
    };
    let mut bd = BitmapData {
        width: 0,
        height: 0,
        stride: 0,
        pixel_format: 0,
        scan0: std::ptr::null_mut(),
        reserved: 0,
    };
    let st = unsafe {
        GdipBitmapLockBits(
            lock_bmp,
            &rect,
            IMAGE_LOCK_MODE_READ,
            PIXEL_FORMAT_32BPP_ARGB,
            &mut bd,
        )
    };
    if st != 0 || bd.scan0.is_null() {
        return Err(Win32Error::Image(format!("锁定图片像素失败 (code={st})")));
    }

    let w = dst_w as usize;
    let h = dst_h as usize;
    let row_bytes = w * 4;
    let mut bgra = vec![0u8; row_bytes * h];
    for y in 0..h {
        let src_ptr = unsafe { bd.scan0.offset((y as isize) * (bd.stride as isize)) };
        let src_row = unsafe { std::slice::from_raw_parts(src_ptr, row_bytes) };
        bgra[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src_row);
    }
    unsafe {
        let _ = GdipBitmapUnlockBits(lock_bmp, &mut bd);
    }
    drop(scaled_guard);
    drop(src_guard);

    let (any_non_zero, any_non_255) = scan_alpha_32bpp_swar(&bgra);
    let png = if !any_non_zero || !any_non_255 {
        let mut rgb = vec![0u8; w * h * 3];
        for (s, d) in bgra.chunks_exact(4).zip(rgb.chunks_exact_mut(3)) {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
        }
        encode_rgb_to_png(&rgb, dst_w, dst_h)?
    } else {
        let mut rgba = vec![0u8; row_bytes * h];
        swizzle_bgra_to_rgba_swar(&bgra, &mut rgba);
        encode_rgba_to_png(&rgba, dst_w, dst_h)?
    };

    Ok((png, orig_w, orig_h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_png_dib_png_preserves_dimensions_and_pixels() {
        let mut rgba = Vec::with_capacity(4 * 2 * 4);
        for i in 0..8u8 {
            rgba.extend_from_slice(&[i * 30, 255 - i * 20, i * 15, 255]);
        }
        let png = encode_rgba_to_png(&rgba, 4, 2).unwrap();
        assert_eq!(read_png_dimensions(&png).unwrap(), (4, 2));

        let dib = png_to_dib(&png).unwrap();
        let (png2, w, h) = dib_to_png(&dib).unwrap();
        assert_eq!((w, h), (4, 2));
        assert_eq!(read_png_dimensions(&png2).unwrap(), (4, 2));
    }

    #[test]
    fn zero_alpha_32bpp_gdi_dib_becomes_opaque() {
        let mut dib = vec![0u8; 40 + 4];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib[14..16].copy_from_slice(&32u16.to_le_bytes());
        dib[40..44].copy_from_slice(&[10, 20, 30, 0]);

        let (png, w, h) = dib_to_png(&dib).unwrap();
        assert_eq!((w, h), (1, 1));
        let mut dec = png::Decoder::new(Cursor::new(&png)).read_info().unwrap();
        let mut out = vec![0u8; dec.output_buffer_size().unwrap()];
        dec.next_frame(&mut out).unwrap();
        // Compact RGB24 opaque output (R=30, G=20, B=10)
        assert_eq!(&out[..3], &[30, 20, 10]);
    }

    #[test]
    fn stitch_pngs_vertical_merges_mixed_widths_cleanly() {
        let a = encode_rgba_to_png(&[255, 0, 0, 255, 255, 0, 0, 255], 2, 1).unwrap();
        let b = encode_rgba_to_png(
            &[
                0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255, 0, 255,
            ],
            4,
            1,
        )
        .unwrap();
        let (stitched, w, h) =
            stitch_pngs_vertical(&[a.as_slice(), b.as_slice()], 2, [255, 255, 255, 255]).unwrap();
        assert_eq!((w, h), (4, 4));
        let (rgba, dw, dh) = decode_png_to_rgba(&stitched).unwrap();
        assert_eq!((dw, dh), (4, 4));
        // Top row centered: white, red, red, white
        assert_eq!(&rgba[0..4], &[255, 255, 255, 255]);
        assert_eq!(&rgba[4..8], &[255, 0, 0, 255]);
        // Bottom row (row 3): all green
        assert_eq!(&rgba[3 * 16..3 * 16 + 4], &[0, 255, 0, 255]);
    }

    #[test]
    fn load_image_file_as_png_decodes_and_scales_bmp_and_png() {
        let tmp = std::env::temp_dir().join(format!(
            "rust_clip_img_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        // 1. Write a 64x32 PNG and test both full-res fast path and max_edge=16 downscale
        let mut rgba = Vec::with_capacity(64 * 32 * 4);
        for _ in 0..(64 * 32) {
            rgba.extend_from_slice(&[20, 140, 240, 255]);
        }
        let png_bytes = encode_rgba_to_png(&rgba, 64, 32).unwrap();
        let png_path = tmp.join("sample.png");
        std::fs::write(&png_path, &png_bytes).unwrap();

        let (full, ow, oh) = load_image_file_as_png(&png_path, None).unwrap();
        assert_eq!((ow, oh), (64, 32));
        assert_eq!(read_png_dimensions(&full).unwrap(), (64, 32));

        let (thumb, tw, th) = load_image_file_as_png(&png_path, Some(16)).unwrap();
        assert_eq!((tw, th), (64, 32));
        assert_eq!(read_png_dimensions(&thumb).unwrap(), (16, 8));

        // 2. Write a real 4x4 24-bit BMP file and verify GDI+ decode
        let bmp_path = tmp.join("sample.bmp");
        let dib = png_to_dib(&encode_rgba_to_png(&[[200u8, 50, 10, 255]; 16].concat(), 4, 4).unwrap())
            .unwrap();
        let mut bmp = Vec::with_capacity(14 + dib.len());
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&((14 + dib.len()) as u32).to_le_bytes());
        bmp.extend_from_slice(&0u32.to_le_bytes());
        bmp.extend_from_slice(&(54u32).to_le_bytes());
        bmp.extend_from_slice(&dib);
        std::fs::write(&bmp_path, &bmp).unwrap();

        let (bmp_png, bw, bh) = load_image_file_as_png(&bmp_path, None).unwrap();
        assert_eq!((bw, bh), (4, 4));
        let (dec, dw, dh) = decode_png_to_rgba(&bmp_png).unwrap();
        assert_eq!((dw, dh), (4, 4));
        assert_eq!(&dec[0..3], &[200, 50, 10]);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
